"""Minimal MCP stdio server: agent tools only, human ops absent.
Env: UACF_BROKER_URL (default http://127.0.0.1:8765), UACF_AGENT_TOKEN.
Set UACF_BROKER_AUTOSTART=0 to disable broker self-start (tests/ops).
"""
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

ACTIONS = [
    "navigate", "read_snapshot", "click_ref", "type_ref", "focus",
    "screenshot", "open_tab", "scroll", "press_key", "wait_for",
    "extract", "hover_ref", "select_ref",
]

TOOLS = [
    {"name": "uacf_request_claim",
     "description": "Request human-approved workspace for tab IDs",
     "inputSchema": {"type": "object",
                     "properties": {"conversation_id": {"type": "string"},
                                    "tab_ids": {"type": "array", "items": {"type": "integer"}},
                                    "urls": {"type": "array", "items": {"type": "string"}}},
                     "required": ["conversation_id", "tab_ids"]}},
    {"name": "uacf_open",
     "description": "Open fresh tab in own UACF workspace",
     "inputSchema": {"type": "object",
                     "properties": {"conversation_id": {"type": "string"},
                                    "url": {"type": "string"}},
                     "required": ["conversation_id", "url"]}},
    {"name": "uacf_inventory",
     "description": "List tabs extension reported",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "uacf_command",
     "description": ("If error paused_by_human: STOP, wait for human Done, do not re-claim. "
                     "Run an action on the assigned tab"),
     "inputSchema": {"type": "object",
                     "properties": {"workspace_id": {"type": "string"},
                                    "tab_id": {"type": "integer"},
                                    "action": {"type": "string", "enum": ACTIONS},
                                    "params": {"type": "object"}},
                     "required": ["workspace_id", "tab_id", "action"]}},
    {"name": "uacf_command_status",
     "description": "Poll command result",
     "inputSchema": {"type": "object",
                     "properties": {"command_id": {"type": "string"}},
                     "required": ["command_id"]}},
    {"name": "uacf_claim_status",
     "description": "Poll a claim request by claim_id",
     "inputSchema": {"type": "object",
                     "properties": {"claim_id": {"type": "string"}},
                     "required": ["claim_id"]}},
    {"name": "uacf_status",
     "description": "Workspace status by workspace_id, or list own workspaces when omitted",
     "inputSchema": {"type": "object",
                     "properties": {"workspace_id": {"type": "string"}}}},
    {"name": "uacf_release",
     "description": "Release own workspace",
     "inputSchema": {"type": "object",
                     "properties": {"workspace_id": {"type": "string"}},
                     "required": ["workspace_id"]}},
]
_TOOL_ROUTES = {
    "uacf_open": "/v1/open",
    "uacf_request_claim": "/v1/claims",
    "uacf_inventory": "/v1/inventory",
    "uacf_command": "/v1/commands",
    "uacf_command_status": "/v1/command-status",
    "uacf_release": "/v1/release",
    "uacf_claim_status": "/v1/claims/status",
    "uacf_status": "/v1/status",
}


def _base():
    return os.environ.get("UACF_BROKER_URL", "http://127.0.0.1:8765").rstrip("/")


def _token():
    return os.environ.get("UACF_AGENT_TOKEN", "")


# Kept for compatibility with importers that read these names.
BASE = _base()
TOKEN = _token()


class BrokerError(Exception):
    """Broker error code propagated to the tool result (never swallowed)."""

    def __init__(self, code, status=None):
        super().__init__(code)
        self.code = code
        self.status = status


def post(path, data):
    req = urllib.request.Request(
        _base() + path, data=json.dumps(data).encode(),
        headers={"Content-Type": "application/json",
                 "Authorization": "Bearer " + _token()})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        code = "http_error"
        try:
            body = json.loads(e.read() or b"{}")
            if isinstance(body, dict) and isinstance(body.get("error"), str):
                code = body["error"]
        except Exception:
            pass
        raise BrokerError(code, status=e.code) from None
    except (urllib.error.URLError, TimeoutError, OSError):
        raise BrokerError("broker_unavailable") from None


def call(name, args):
    if name not in _TOOL_ROUTES:
        raise ValueError("unknown_tool")
    return post(_TOOL_ROUTES[name], {} if name == "uacf_inventory" else args)


# -- broker self-start (BEFORE the stdin loop) -----------------------------

def _health_ok(base, timeout=0.5):
    try:
        with urllib.request.urlopen(base + "/health", timeout=timeout) as r:
            body = json.loads(r.read() or b"{}")
            if r.status != 200 or not isinstance(body, dict) or body.get("ok") is not True:
                return False
            # If a service identity is present it must be ours (a random
            # loopback server answering {"ok":true} is not the broker).
            return "service" not in body or body.get("service") == "uacf-broker"
    except Exception:
        return False


def ensure_broker():
    """Start the REST broker if the configured URL is not already healthy.

    Honors UACF_BROKER_URL host/port. Only loopback URLs are self-started;
    a remote broker is the operator's responsibility. Health-polls after
    spawning instead of assuming success.
    """
    if os.environ.get("UACF_BROKER_AUTOSTART", "1") == "0":
        return False
    base = _base()
    if _health_ok(base):
        return True
    parsed = urllib.parse.urlparse(base)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or 8765
    if host not in ("127.0.0.1", "localhost", "::1"):
        print(f"uacf-mcp: broker at {base} unreachable and not loopback; not auto-starting",
              file=sys.stderr, flush=True)
        return False
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    exe = sys.executable
    if os.name == "nt":
        pyw = exe.replace("python.exe", "pythonw.exe")
        if os.path.exists(pyw):
            exe = pyw
    env = dict(os.environ, UACF_BROKER_PORT=str(port))
    env.pop("UACF_AUTO_APPROVE", None)  # never inherit auto-approve into spawned broker
    env.pop("UACF_AGENT_TOKEN", None)  # broker process needs no agent credential
    try:
        subprocess.Popen(
            [exe, "-m", "broker.rest_adapter"], cwd=root, env=env,
            creationflags=0x08000000 if os.name == "nt" else 0,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except OSError as e:
        print(f"uacf-mcp: failed to start broker: {e}", file=sys.stderr, flush=True)
        return False
    deadline = time.time() + float(os.environ.get("UACF_BROKER_START_TIMEOUT", "5"))
    while time.time() < deadline:
        if _health_ok(base):
            return True
        time.sleep(0.1)
    print(f"uacf-mcp: broker did not become healthy at {base}", file=sys.stderr, flush=True)
    return False


# -- JSON-RPC / MCP framing -------------------------------------------------

def _result(mid, result):
    return {"jsonrpc": "2.0", "id": mid, "result": result}


def _error(mid, code, message):
    return {"jsonrpc": "2.0", "id": mid, "error": {"code": code, "message": message}}


def _valid_id(mid):
    return mid is None or isinstance(mid, (str, int)) and not isinstance(mid, bool)


def handle_message(line):
    """One stdin line -> response dict, or None for blank/notification."""
    if not line.strip():
        return None  # blank lines ignored
    try:
        m = json.loads(line)
    except ValueError:
        return _error(None, -32700, "parse_error")
    if not isinstance(m, dict) or m.get("jsonrpc") != "2.0" \
            or not isinstance(m.get("method"), str) or not _valid_id(m.get("id")):
        mid = m.get("id") if isinstance(m, dict) and _valid_id(m.get("id")) else None
        return _error(mid, -32600, "invalid_request")
    mid = m.get("id")
    is_notification = "id" not in m
    method = m["method"]
    if is_notification:
        return None  # notifications never execute (incl. tools/call)
    params = m.get("params")
    if params is not None and not isinstance(params, dict):
        return None if is_notification else _error(mid, -32602, "invalid_params")
    params = params or {}

    if method == "initialize":
        result = {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}},
                  "serverInfo": {"name": "uacf", "version": "0.3.0"}}
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        name = params.get("name")
        args = params.get("arguments")
        if args is None:
            args = {}
        tool = next((t for t in TOOLS if t["name"] == name), None)
        if tool is None or not isinstance(args, dict):
            return None if is_notification else _error(mid, -32602, "invalid_params")
        required = tool["inputSchema"].get("required", [])
        if any(k not in args for k in required):
            return None if is_notification else _error(mid, -32602, "invalid_params")
        if name == "uacf_command" and args.get("action") not in ACTIONS:
            return None if is_notification else _error(mid, -32602, "invalid_params")
        try:
            out = call(name, args)
        except BrokerError as e:
            # Broker code stays visible (e.g. paused_by_human_...) as a
            # tool-level error, not a transport/JSON-RPC failure.
            result = {"content": [{"type": "text",
                                   "text": json.dumps({"error": e.code})}],
                      "isError": True}
        except Exception:
            result = {"content": [{"type": "text",
                                   "text": json.dumps({"error": "internal_error"})}],
                      "isError": True}
        else:
            result = {"content": [{"type": "text", "text": json.dumps(out)}],
                      "isError": False}
    else:
        return None if is_notification else _error(mid, -32601, "method_not_found")
    return None if is_notification else _result(mid, result)


def main():
    if not _token():
        print("uacf-mcp: WARNING UACF_AGENT_TOKEN is not set; broker calls will be rejected",
              file=sys.stderr, flush=True)
    ensure_broker()  # before reading stdin, so first tool call can succeed
    for line in sys.stdin:
        try:
            resp = handle_message(line)
        except Exception:
            resp = _error(None, -32603, "internal_error")
        if resp is not None:
            print(json.dumps(resp), flush=True)


if __name__ == "__main__":
    main()
