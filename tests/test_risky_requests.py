"""Risky-approval pending requests: broker denial + extension block ->
sidepanel/human approve or deny -> identical retry consumes once."""
import importlib.util
import io
import os
import struct
import sys
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
os.environ.pop("UACF_AUTO_APPROVE", None)
from broker.core import Broker, UACFError  # noqa: E402


class RiskyRequests(unittest.TestCase):
    def setUp(self):
        self.b = Broker(":memory:")
        self.a = self.b.register("claude-a")
        self.h = self.b.register("marcus", "human")
        c = self.b.request_claim(self.a, "c1", [101], ["https://bank.example/"])
        self.ws = self.b.approve_claim(self.h, c["claim_id"])
        self.wid = self.ws["id"]

    def deny_pay(self):
        with self.assertRaises(UACFError) as e:
            self.b.enqueue_command(self.a, self.wid, 101, "click_ref",
                                   {"ref": 3, "label": "Pay now"})
        self.assertEqual(e.exception.code, "risky_action_requires_human_approval")

    def test_broker_denial_creates_pending_and_dedupes(self):
        self.deny_pay(); self.deny_pay()
        pending = self.b.pending_risky(self.h)
        self.assertEqual(len(pending), 1)
        r = pending[0]
        self.assertEqual((r["risk_category"], r["label"], r["label_source"]),
                         ("pay", "Pay now", "agent"))
        self.assertNotIn("params_hash", r)

    def test_approve_then_identical_retry_consumes_once(self):
        self.deny_pay()
        rid = self.b.pending_risky(self.h)[0]["id"]
        # Agent token can never approve.
        with self.assertRaises(UACFError) as e:
            self.b.approve_risky_request(self.a, rid)
        self.assertEqual(e.exception.code, "human_only")
        out = self.b.extension_human_op({"op": "approve_risky_request", "request_id": rid})
        self.assertEqual(out["risky_request"]["state"], "approved")
        cmd = self.b.enqueue_command(self.a, self.wid, 101, "click_ref",
                                     {"ref": 3, "label": "Pay now"})
        self.assertTrue(cmd["risky_approved"])
        self.assertEqual(cmd["risky_category"], "pay")
        self.assertEqual(self.b.risky_request_status(self.a, rid)["state"], "consumed")
        # One use only: next identical attempt is a fresh pending request.
        self.deny_pay()
        self.assertEqual(len(self.b.pending_risky(self.h)), 1)

    def test_category_mismatch_not_consumed(self):
        self.deny_pay()
        rid = self.b.pending_risky(self.h)[0]["id"]
        self.b.approve_risky_request(self.h, rid)
        with self.assertRaises(UACFError):
            self.b.enqueue_command(self.a, self.wid, 101, "click_ref",
                                   {"ref": 3, "label": "Delete account"})
        # Pay approval still approved (not burned); delete is its own request.
        self.assertEqual(self.b.risky_request_status(self.h, rid)["state"], "approved")
        cats = [r["risk_category"] for r in self.b.pending_risky(self.h)]
        self.assertEqual(cats, ["delete"])

    def test_deny_cooldown_blocks_renag(self):
        self.deny_pay()
        rid = self.b.pending_risky(self.h)[0]["id"]
        self.b.deny_risky_request(self.h, rid)
        with self.assertRaises(UACFError) as e:
            self.b.enqueue_command(self.a, self.wid, 101, "click_ref",
                                   {"ref": 3, "label": "Pay now"})
        self.assertEqual(e.exception.code, "risky_denied_by_human")
        self.assertEqual(self.b.pending_risky(self.h), [])

    def test_extension_block_creates_fingerprint_request_sdk_path(self):
        # SDK sends no label: broker enqueues, extension DOM fence blocks.
        cmd = self.b.enqueue_command(self.a, self.wid, 101, "click_ref", {"ref": 5})
        self.assertFalse(cmd["risky_approved"])
        req = self.b.extension_event({
            "kind": "risky_blocked", "command_id": cmd["command_id"],
            "workspace_id": self.wid, "tab_id": 101, "epoch": self.ws["epoch"],
            "action": "click_ref", "risk_category": "delete",
            "fingerprint": "abc-def-42", "label": "Log out", "ref": 5})
        self.assertEqual(req["label_source"], "extension")
        self.assertEqual(req["fingerprint"], "abc-def-42")
        self.b.approve_risky_request(self.h, req["id"])
        retry = self.b.enqueue_command(self.a, self.wid, 101, "click_ref", {"ref": 5})
        self.assertTrue(retry["risky_approved"])
        self.assertEqual(retry["risky_category"], "delete")
        self.assertEqual(retry["risky_fingerprint"], "abc-def-42")

    def test_type_text_change_does_not_consume(self):
        cmd = self.b.enqueue_command(self.a, self.wid, 101, "type_ref",
                                     {"ref": 2, "text": "hunter2"})
        req = self.b.extension_event({
            "kind": "risky_blocked", "command_id": cmd["command_id"],
            "workspace_id": self.wid, "tab_id": 101, "epoch": self.ws["epoch"],
            "action": "type_ref", "risk_category": "password",
            "fingerprint": "fp1", "label": "Password", "ref": 2})
        self.b.approve_risky_request(self.h, req["id"])
        other = self.b.enqueue_command(self.a, self.wid, 101, "type_ref",
                                       {"ref": 2, "text": "different"})
        self.assertFalse(other["risky_approved"])  # params_hash differs
        same = self.b.enqueue_command(self.a, self.wid, 101, "type_ref",
                                      {"ref": 2, "text": "hunter2"})
        self.assertTrue(same["risky_approved"])
        # Typed text is never stored on the request row.
        row = self.b.db.execute("SELECT * FROM risky_requests").fetchone()
        self.assertNotIn("hunter2", str(dict(row)))

    def test_expiry_and_epoch_fence(self):
        self.deny_pay()
        rid = self.b.pending_risky(self.h)[0]["id"]
        self.b.db.execute("UPDATE risky_requests SET expires=? WHERE id=?",
                          (time.time() - 1, rid))
        self.assertEqual(self.b.pending_risky(self.h), [])
        with self.assertRaises(UACFError) as e:
            self.b.approve_risky_request(self.h, rid)
        self.assertEqual(e.exception.code, "risky_request_not_pending")
        # Takeover expires pending requests (epoch fence).
        self.deny_pay()
        self.assertEqual(len(self.b.pending_risky(self.h)), 1)
        self.b.takeover(self.h, self.wid)
        self.assertEqual(self.b.pending_risky(self.h), [])

    def test_legacy_approve_risky_dedupes_and_binds_category(self):
        one = self.b.approve_risky(self.h, self.wid, "pay", tab_id=101)
        two = self.b.approve_risky(self.h, self.wid, "pay", tab_id=101)
        self.assertTrue(two.get("deduped"))
        self.assertEqual(one["approval_id"], two["approval_id"])
        cmd = self.b.enqueue_command(self.a, self.wid, 101, "click_ref",
                                     {"ref": 3, "label": "Pay now"})
        self.assertEqual(cmd["risky_category"], "pay")


class NativeHostRisky(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path = os.path.join(ROOT, "native-host", "uacf_native_host.py")
        spec = importlib.util.spec_from_file_location("uacf_native_host_risky", path)
        cls.native = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.native)

    def test_outbound_cap_is_chrome_1mb_and_keeps_request_id(self):
        buf = io.BytesIO()
        big = {"kind": "human_op_result", "request_id": "r9",
               "result": {"data": "x" * (self.native.MAX_OUTBOUND + 1)}}
        self.assertFalse(self.native.send(big, stream=buf))
        buf.seek(0)
        frame = self.native.read_frame(buf)
        self.assertEqual(frame["request_id"], "r9")
        self.assertEqual(frame["result"], {"error": "message_too_large"})

    def test_risky_blocked_routed_to_broker(self):
        seen = []

        class FakeBroker:
            def extension_event(self, msg):
                seen.append(msg)

        orig = self.native.broker
        self.native.broker = FakeBroker()
        try:
            sent = []
            self.native.handle_message(
                {"kind": "risky_blocked", "workspace_id": "ws-1"},
                send_fn=sent.append)
        finally:
            self.native.broker = orig
        self.assertEqual(len(seen), 1)
        self.assertEqual(sent[0], {"kind": "ack", "for": "risky_blocked", "ok": True})


if __name__ == "__main__":
    unittest.main()
