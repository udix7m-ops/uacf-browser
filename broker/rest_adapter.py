"""Loopback REST adapter. Any harness: Authorization: Bearer <agent-token>."""
import json, os
from http.server import BaseHTTPRequestHandler, HTTPServer
from .core import Broker, UACFError

# Absolute default DB: relative path created empty DBs and lost tokens (27 Dec).
_default_db = os.path.join(os.path.expanduser("~"), "Documents", "UACF", "uacf-broker.sqlite3")
os.environ.setdefault("UACF_AUTO_APPROVE", "1")  # trusted token holders auto-approve
broker = Broker(os.environ.get("UACF_BROKER_DB", _default_db))

class H(BaseHTTPRequestHandler):
    def _send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def do_POST(self):
        try:
            data = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
            token = (self.headers.get("Authorization", "").removeprefix("Bearer ").strip())
            routes = {
                "/v1/intent": lambda: broker.register_intent(token, data["url"], data.get("agent_id"), data.get("conversation_id","auto")),
                "/v1/open": lambda: broker.open_workspace(token, data["conversation_id"], data["url"]),
                "/v1/claims": lambda: broker.request_claim(token, data["conversation_id"], data["tab_ids"], data.get("urls")),
                "/v1/human/claims": lambda: broker.pending_claims(token),
                "/v1/human/approve-claim": lambda: broker.approve_claim(token, data["claim_id"]),
                "/v1/human/deny-claim": lambda: broker.deny_claim(token, data["claim_id"]),
                "/v1/inventory": lambda: broker.inventory(token),
                "/v1/command-status": lambda: broker.command_status(token, data["command_id"]),
                "/v1/workspaces": lambda: broker.create_workspace(token, data["conversation_id"], data["tab_ids"], data.get("urls")),
                "/v1/commands": lambda: broker.enqueue_command(token, data["workspace_id"], data["tab_id"], data["action"], data.get("params")),
                "/v1/release": lambda: broker.release(token, data["workspace_id"]),
                # Human-only routes: agent tokens are rejected by broker core.
                "/v1/human/takeover": lambda: broker.takeover(token, data["workspace_id"]),
                "/v1/human/confirm-resume": lambda: broker.confirm_resume(token, data["workspace_id"]),
                "/v1/human/revoke": lambda: broker.emergency_revoke(token, data["workspace_id"]),
                "/v1/human/approve-risky": lambda: broker.approve_risky(token, data["workspace_id"], data["action"]),
            }
            if self.path not in routes: return self._send(404, {"error": "not_found"})
            self._send(200, routes[self.path]())
        except UACFError as e: self._send(403, {"error": e.code})
        except Exception as e: self._send(400, {"error": str(e)})
    def log_message(self, *a): pass

if __name__ == "__main__":
    HTTPServer(("127.0.0.1", int(os.environ.get("UACF_BROKER_PORT", "8765"))), H).serve_forever()
