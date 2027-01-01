"""Adapter tests: REST, MCP framing, SDK, native-host framing.

Run: python3 -m unittest tests.test_adapters -v   (from repo root)
Uses a temp DB + ephemeral loopback ports; never touches the real DB.
"""
import importlib.util
import io
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def http(method, url, body=None, headers=None, raw=None):
    data = raw if raw is not None else (
        json.dumps(body).encode() if body is not None else None)
    req = urllib.request.Request(url, data=data, method=method,
                                 headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, dict(r.headers), json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), json.loads(e.read() or b"null")


class RestServer:
    def __enter__(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmp.name, "broker.sqlite3")
        from broker.core import Broker
        seed = Broker(self.db)
        self.agent_token = seed.register("agent-test", "agent")
        self.human_token = seed.register("human-test", "human")
        seed.db.close()
        self.port = free_port()
        self.base = f"http://127.0.0.1:{self.port}"
        env = dict(os.environ, UACF_BROKER_DB=self.db,
                   UACF_BROKER_PORT=str(self.port))
        env.pop("UACF_AUTO_APPROVE", None)  # must NOT be defaulted on
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "broker.rest_adapter"], cwd=ROOT, env=env,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.time() + 10
        while time.time() < deadline:
            try:
                status, _, body = http("GET", self.base + "/health")
                if status == 200 and isinstance(body, dict) and body.get("ok") is True:
                    return self
            except Exception:
                pass
            time.sleep(0.05)
        raise RuntimeError("REST server did not start")

    def __exit__(self, *exc):
        self.proc.terminate()
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        self.tmp.cleanup()


JSON = {"Content-Type": "application/json"}


class RestTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = RestServer().__enter__()

    @classmethod
    def tearDownClass(cls):
        cls.srv.__exit__()

    def auth(self, token=None, scheme="Bearer"):
        return {**JSON, "Authorization": f"{scheme} {token or self.srv.agent_token}"}

    def test_health_ok_and_no_store(self):
        status, headers, body = http("GET", self.srv.base + "/health?x=1")
        self.assertEqual((status, body), (200, {"ok": True, "service": "uacf-broker", "version": "0.3.0"}))
        self.assertEqual(headers.get("Cache-Control"), "no-store")

    def test_unknown_route_404(self):
        status, _, body = http("POST", self.srv.base + "/v1/nope", {}, self.auth())
        self.assertEqual((status, body), (404, {"error": "not_found"}))

    def test_query_string_and_lowercase_bearer(self):
        status, _, body = http("POST", self.srv.base + "/v1/inventory?src=t",
                               {}, self.auth(scheme="bearer"))
        self.assertEqual(status, 200)
        self.assertIsInstance(body, list)

    def test_invalid_token_403_sanitized(self):
        status, _, body = http("POST", self.srv.base + "/v1/inventory", {},
                               self.auth(token="wrong-secret-value"))
        self.assertEqual((status, body), (403, {"error": "invalid_token"}))
        self.assertNotIn("wrong-secret-value", json.dumps(body))

    def test_missing_token_403(self):
        status, _, body = http("POST", self.srv.base + "/v1/inventory", {}, JSON)
        self.assertEqual((status, body), (403, {"error": "missing_token"}))

    def test_human_only_route_rejects_agent_403(self):
        status, _, body = http("POST", self.srv.base + "/v1/human/takeover",
                               {"workspace_id": "ws-x"}, self.auth())
        self.assertEqual((status, body), (403, {"error": "human_only"}))

    def test_not_found_404(self):
        status, _, body = http("POST", self.srv.base + "/v1/command-status",
                               {"command_id": "cmd-nope"}, self.auth())
        self.assertEqual((status, body), (404, {"error": "command_not_found"}))

    def test_bad_json_400_and_non_dict_400(self):
        status, _, body = http("POST", self.srv.base + "/v1/inventory",
                               raw=b"{nope", headers=self.auth())
        self.assertEqual((status, body), (400, {"error": "bad_json"}))
        status, _, body = http("POST", self.srv.base + "/v1/inventory",
                               raw=b"[1,2]", headers=self.auth())
        self.assertEqual((status, body), (400, {"error": "bad_request"}))

    def test_missing_field_400_sanitized(self):
        status, _, body = http("POST", self.srv.base + "/v1/claims",
                               {"conversation_id": "c"}, self.auth())
        self.assertEqual((status, body), (400, {"error": "bad_request"}))

    def test_content_type_required(self):
        status, _, body = http("POST", self.srv.base + "/v1/inventory", {},
                               {"Content-Type": "text/plain",
                                "Authorization": f"Bearer {self.srv.agent_token}"})
        self.assertEqual((status, body), (415, {"error": "unsupported_media_type"}))

    def test_body_cap_413(self):
        big = json.dumps({"pad": "x" * (70 * 1024)}).encode()
        status, _, body = http("POST", self.srv.base + "/v1/inventory",
                               raw=big, headers=self.auth())
        self.assertEqual((status, body), (413, {"error": "payload_too_large"}))

    def test_no_auto_approve_by_default_claim_pending(self):
        status, _, body = http("POST", self.srv.base + "/v1/claims",
                               {"conversation_id": "c1", "tab_ids": [4242]},
                               self.auth())
        self.assertEqual(status, 200)
        self.assertEqual(body["state"], "pending")

    def test_approve_risky_with_tab_id_accepted(self):
        # Human token + tab_id in body must not 400/crash regardless of
        # whether core's approve_risky accepts tab_id yet.
        status, _, body = http(
            "POST", self.srv.base + "/v1/human/approve-risky",
            {"workspace_id": "ws-missing", "action": "pay", "tab_id": 7},
            self.auth(token=self.srv.human_token))
        self.assertEqual((status, body), (404, {"error": "workspace_not_found"}))


    def test_claim_status_status_list_routes(self):
        status, _, claim = http("POST", self.srv.base + "/v1/claims",
                                {"conversation_id": "cs1", "tab_ids": [7777],
                                 "urls": ["https://cs.example/"]}, self.auth())
        self.assertEqual(status, 200)
        status, _, body = http("POST", self.srv.base + "/v1/claims/status",
                               {"claim_id": claim["claim_id"]}, self.auth())
        self.assertEqual((status, body["state"]), (200, "pending"))
        status, _, body = http("POST", self.srv.base + "/v1/human/approve-claim",
                               {"claim_id": claim["claim_id"]},
                               self.auth(token=self.srv.human_token))
        self.assertEqual(status, 200); wid = body["id"]
        status, _, body = http("POST", self.srv.base + "/v1/status",
                               {"workspace_id": wid}, self.auth())
        self.assertEqual((status, body["id"]), (200, wid))
        status, _, body = http("POST", self.srv.base + "/v1/workspaces/list",
                               {}, self.auth())
        self.assertEqual(status, 200)
        self.assertIn(wid, [w["id"] for w in body])
        status, _, body = http("POST", self.srv.base + "/v1/status", {}, self.auth())
        self.assertEqual(status, 200); self.assertIsInstance(body, list)


class SdkTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = RestServer().__enter__()

    @classmethod
    def tearDownClass(cls):
        cls.srv.__exit__()

    def test_request_workspace_goes_to_claims_pending(self):
        from broker.sdk import UACFClient
        c = UACFClient(self.srv.base, self.srv.agent_token)
        out = c.request_workspace("conv", [5151])
        self.assertEqual(out["state"], "pending")  # claim, not direct ws
        self.assertIn("claim_id", out)

    def test_error_code_propagated(self):
        from broker.sdk import UACFClient, UACFError
        c = UACFClient(self.srv.base, "bad-token")
        with self.assertRaises(UACFError) as cm:
            c.inventory()
        self.assertEqual(cm.exception.code, "invalid_token")
        self.assertEqual(cm.exception.status, 403)

    def test_helpers_exist_for_all_actions(self):
        from broker.sdk import ACTIONS, UACFClient
        for action in ACTIONS:
            self.assertTrue(callable(getattr(UACFClient, action)), action)
        for name in ("open", "inventory", "command_status", "claim",
                     "request_claim", "open_workspace", "claim_status",
                     "status", "list_workspaces"):
            self.assertTrue(callable(getattr(UACFClient, name)), name)


def run_mcp(lines, env_extra=None):
    env = dict(os.environ, UACF_BROKER_AUTOSTART="0",
               UACF_BROKER_URL="http://127.0.0.1:9")
    env.pop("UACF_AGENT_TOKEN", None)
    env.update(env_extra or {})
    proc = subprocess.run(
        [sys.executable, "-m", "broker.mcp_server"], cwd=ROOT, env=env,
        input="\n".join(lines) + "\n", capture_output=True, text=True, timeout=15)
    out = [json.loads(l) for l in proc.stdout.splitlines() if l.strip()]
    return out, proc.stderr, proc.returncode


    def test_claim_status_status_list_sdk(self):
        from broker.sdk import UACFClient
        c = UACFClient(self.srv.base, self.srv.agent_token)
        claim = c.request_claim("sdk-cs", [8888])
        self.assertEqual(c.claim_status(claim["claim_id"])["state"], "pending")
        self.assertIsInstance(c.status(), list)
        self.assertIsInstance(c.list_workspaces(), list)


class McpTests(unittest.TestCase):
    def test_framing_initialize_list_unknown_notification_blank_badjson(self):
        out, stderr, rc = run_mcp([
            "",  # blank line ignored
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
            json.dumps({"jsonrpc": "2.0", "id": 3, "method": "no/such"}),
            "{bad json",
            json.dumps({"id": 4, "method": "tools/list"}),  # no jsonrpc -> -32600
            json.dumps({"jsonrpc": "2.0", "id": 5, "method": "tools/call",
                        "params": {"name": "nope", "arguments": {}}}),
            json.dumps({"jsonrpc": "2.0", "id": 6, "method": "tools/call",
                        "params": {"name": "uacf_command",
                                   "arguments": {"workspace_id": "w", "tab_id": 1,
                                                 "action": "explode"}}}),
        ])
        self.assertEqual(rc, 0)
        self.assertIn("UACF_AGENT_TOKEN", stderr)  # missing-token warning
        self.assertEqual(len(out), 7)  # blank + notification produced none
        by_id = {m.get("id"): m for m in out}
        self.assertEqual(by_id[1]["result"]["serverInfo"]["name"], "uacf")
        tools = by_id[2]["result"]["tools"]
        self.assertEqual(len(tools), 8)
        cmd = next(t for t in tools if t["name"] == "uacf_command")
        self.assertIn("navigate", cmd["inputSchema"]["properties"]["action"]["enum"])
        self.assertEqual(by_id[3]["error"]["code"], -32601)
        self.assertEqual(by_id[None]["error"]["code"], -32700)
        self.assertEqual(by_id[4]["error"]["code"], -32600)
        self.assertEqual(by_id[5]["error"]["code"], -32602)
        self.assertEqual(by_id[6]["error"]["code"], -32602)

    def test_broker_error_is_tool_error_with_code(self):
        with RestServer() as srv:
            out, _, _ = run_mcp(
                [json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                             "params": {"name": "uacf_inventory", "arguments": {}}})],
                {"UACF_BROKER_URL": srv.base, "UACF_AGENT_TOKEN": "bad"})
        result = out[0]["result"]
        self.assertTrue(result["isError"])
        self.assertEqual(json.loads(result["content"][0]["text"]),
                         {"error": "invalid_token"})

    def test_paused_by_human_visible(self):
        from broker import mcp_server
        orig = mcp_server.call
        mcp_server.call = lambda n, a: (_ for _ in ()).throw(
            mcp_server.BrokerError(
                "paused_by_human_wait_for_done_do_not_reclaim", status=409))
        try:
            resp = mcp_server.handle_message(json.dumps(
                {"jsonrpc": "2.0", "id": 9, "method": "tools/call",
                 "params": {"name": "uacf_command",
                            "arguments": {"workspace_id": "w", "tab_id": 1,
                                          "action": "navigate",
                                          "params": {"url": "https://x.test"}}}}))
        finally:
            mcp_server.call = orig
        self.assertTrue(resp["result"]["isError"])
        self.assertIn("paused_by_human", resp["result"]["content"][0]["text"])

    def test_mcp_tools_json_exactly_matches_server(self):
        from broker.mcp_server import TOOLS
        with open(os.path.join(ROOT, "broker", "mcp_tools.json")) as f:
            doc = json.load(f)
        self.assertEqual(doc["tools"], TOOLS)
        self.assertEqual(len(doc["tools"]), 8)


def load_native():
    path = os.path.join(ROOT, "native-host", "uacf_native_host.py")
    spec = importlib.util.spec_from_file_location("uacf_native_host", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def frame(obj):
    data = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
    return struct.pack("<I", len(data)) + data


class NativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native = load_native()

    def test_read_frame_roundtrip_and_eof(self):
        stream = io.BytesIO(frame({"kind": "hello"}) + frame({"kind": "inventory", "tabs": []}))
        self.assertEqual(self.native.read_frame(stream), {"kind": "hello"})
        self.assertEqual(self.native.read_frame(stream)["kind"], "inventory")
        self.assertIsNone(self.native.read_frame(stream))

    def test_frame_cap_16mib(self):
        stream = io.BytesIO(struct.pack("<I", 16 * 1024 * 1024 + 1))
        with self.assertRaises(self.native.FrameTooLarge):
            self.native.read_frame(stream)
        self.assertEqual(self.native.MAX_FRAME, 16 * 1024 * 1024)

    def test_non_dict_and_bad_broker_ack_error_never_raise(self):
        sent = []
        self.native.handle_message([1, 2], send_fn=sent.append)
        self.native.handle_message("junk", send_fn=sent.append)
        self.assertEqual([s["error"] for s in sent],
                         ["invalid_message", "invalid_message"])
        self.assertTrue(all(s["ok"] is False for s in sent))

    def test_human_op_error_sanitized_code_only(self):
        class Boom:
            def extension_human_op(self, msg):
                raise RuntimeError("secret path /home/x token=abc")
        sent = []
        orig = self.native.broker
        self.native.broker = Boom()
        try:
            self.native.handle_message(
                {"kind": "human_op", "op": "approve_claim", "request_id": "r1"},
                send_fn=sent.append)
        finally:
            self.native.broker = orig
        self.assertEqual(sent[0]["result"], {"error": "human_op_failed"})
        self.assertNotIn("secret", json.dumps(sent))

    def test_send_size_guard(self):
        buf = io.BytesIO()
        ok = self.native.send({"data": "x" * (self.native.MAX_FRAME + 1)}, stream=buf)
        self.assertFalse(ok)
        buf.seek(0)
        self.assertEqual(self.native.read_frame(buf),
                         {"kind": "error", "error": "message_too_large"})

    def test_shared_default_db_path(self):
        self.assertTrue(self.native._default_db.endswith(
            os.path.join("Documents", "UACF", "uacf-broker.sqlite3")))



class Loop3AdapterTests(unittest.TestCase):
    def test_mcp_notification_tools_call_never_executes(self):
        from broker import mcp_server
        calls = []
        orig = mcp_server.call
        mcp_server.call = lambda n, a: calls.append((n, a)) or {}
        try:
            resp = mcp_server.handle_message(json.dumps(
                {"jsonrpc": "2.0", "method": "tools/call",
                 "params": {"name": "uacf_release",
                            "arguments": {"workspace_id": "w"}}}))
        finally:
            mcp_server.call = orig
        self.assertIsNone(resp); self.assertEqual(calls, [])

    def test_mcp_health_service_mismatch_rejected(self):
        from broker import mcp_server
        class Resp:
            status = 200
            def __init__(self, body): self._b = json.dumps(body).encode()
            def read(self): return self._b
            def __enter__(self): return self
            def __exit__(self, *a): return False
        orig = mcp_server.urllib.request.urlopen
        try:
            mcp_server.urllib.request.urlopen = lambda *a, **k: Resp({"ok": True, "service": "other"})
            self.assertFalse(mcp_server._health_ok("http://127.0.0.1:8765"))
            mcp_server.urllib.request.urlopen = lambda *a, **k: Resp({"ok": True, "service": "uacf-broker", "version": "0.3.0"})
            self.assertTrue(mcp_server._health_ok("http://127.0.0.1:8765"))
            mcp_server.urllib.request.urlopen = lambda *a, **k: Resp({"ok": True})
            self.assertTrue(mcp_server._health_ok("http://127.0.0.1:8765"))
        finally:
            mcp_server.urllib.request.urlopen = orig

    def test_mcp_autostart_env_strips_secrets(self):
        from broker import mcp_server
        captured = {}
        class FakePopen:
            def __init__(self, *a, **k): captured.update(k)
        health = iter([False, True])
        orig_popen, orig_health = mcp_server.subprocess.Popen, mcp_server._health_ok
        old = {k: os.environ.get(k) for k in
               ("UACF_AUTO_APPROVE", "UACF_AGENT_TOKEN", "UACF_BROKER_URL", "UACF_BROKER_AUTOSTART")}
        os.environ.update(UACF_AUTO_APPROVE="1", UACF_AGENT_TOKEN="secret",
                          UACF_BROKER_URL="http://127.0.0.1:18765", UACF_BROKER_AUTOSTART="1")
        mcp_server.subprocess.Popen = FakePopen
        mcp_server._health_ok = lambda base, timeout=0.5: next(health)
        try:
            self.assertTrue(mcp_server.ensure_broker())
        finally:
            mcp_server.subprocess.Popen, mcp_server._health_ok = orig_popen, orig_health
            for k, v in old.items():
                os.environ.pop(k, None) if v is None else os.environ.update({k: v})
        self.assertNotIn("UACF_AUTO_APPROVE", captured["env"])
        self.assertNotIn("UACF_AGENT_TOKEN", captured["env"])
        self.assertEqual(captured["env"]["UACF_BROKER_PORT"], "18765")

    def test_admin_provision_defaults_per_type(self):
        import contextlib
        from broker import admin
        from broker.core import Broker
        with tempfile.TemporaryDirectory() as d:
            db = os.path.join(d, "b.sqlite3")
            old = os.environ.get("UACF_BROKER_DB"); os.environ["UACF_BROKER_DB"] = db
            try:
                tokens = {}
                for pid, typ in [("adm-agent", "agent"), ("adm-human", "human"),
                                 ("uacf-watcher", "watcher")]:
                    buf = io.StringIO()
                    with contextlib.redirect_stdout(buf):
                        self.assertEqual(admin.main(["provision", pid, "--type", typ]), 0)
                    tokens[pid] = buf.getvalue().strip()
            finally:
                os.environ.pop("UACF_BROKER_DB", None) if old is None else os.environ.update(UACF_BROKER_DB=old)
            b = Broker(db)
            self.assertEqual(b.auth(tokens["adm-agent"])["scopes"], ["browser"])
            self.assertEqual(b.auth(tokens["adm-human"])["scopes"], ["human"])
            self.assertEqual(b.auth(tokens["uacf-watcher"])["scopes"], ["intent"])
            b.db.close()

    def test_native_tab_removed_assigned_error_unknown(self):
        native = load_native()
        class FakeBroker:
            def __init__(self): self.events = []; self.results = []
            def extension_event(self, msg): self.events.append(msg["kind"])
            def record_result(self, cid, msg): self.results.append(cid); return {"recorded": True}
            def record_inventory(self, tabs): self.events.append("inventory")
        fake = FakeBroker(); orig = native.broker; native.broker = fake
        sent = []
        try:
            native.handle_message({"kind": "tab_removed", "workspace_id": "w", "tab_id": 3}, send_fn=sent.append)
            native.handle_message({"kind": "assigned", "command_id": "cmd-1",
                                   "workspace": {"workspace_id": "w", "tab_ids": [3]}}, send_fn=sent.append)
            native.handle_message({"kind": "error", "command_id": "cmd-2", "error": "x"}, send_fn=sent.append)
            native.handle_message({"kind": "error", "error": "x"}, send_fn=sent.append)
            native.handle_message({"kind": "bogus"}, send_fn=sent.append)
            native.handle_message({"kind": "hello"}, send_fn=sent.append)
        finally:
            native.broker = orig
        self.assertEqual(fake.events, ["tab_removed", "assigned"])
        self.assertEqual(fake.results, ["cmd-1", "cmd-2"])
        self.assertEqual([s["ok"] for s in sent], [True, True, True, False, False, True])

if __name__ == "__main__":
    unittest.main()
