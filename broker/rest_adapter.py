"""Loopback REST adapter. Any harness: Authorization: Bearer <agent-token>.

Shared DB default: ~/Documents/UACF/uacf-broker.sqlite3 (same file the
native host uses); UACF_BROKER_DB overrides. Auto-approve is NEVER enabled
by default here: UACF_AUTO_APPROVE must be set explicitly by the operator.
"""
import inspect
import json
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

from .core import Broker, UACFError

MAX_BODY = 64 * 1024  # 64 KiB request-body cap
REQUEST_TIMEOUT = 10  # seconds, per connection

_default_db = os.path.join(os.path.expanduser("~"), "Documents", "UACF", "uacf-broker.sqlite3")
_db_path = os.environ.get("UACF_BROKER_DB", _default_db)
if _db_path != ":memory:":
    os.makedirs(os.path.dirname(os.path.abspath(_db_path)), exist_ok=True)
broker = Broker(_db_path)

_SAFE_CODE = re.compile(r"^[a-z0-9_]+$")


def _status_for(code):
    """Map a broker error code to a sensible HTTP status."""
    if code.endswith("_not_found") or code == "not_found":
        return 404
    if (
        "paused_by_human" in code
        or "stale" in code
        or code in {
            "tab_already_assigned", "claim_not_pending", "risky_request_not_pending", "principal_exists",
            "permit_already_used", "permit_expired", "workspace_not_active",
            "not_in_human_control", "origin_locked_by_other_workspace",
        }
    ):
        return 409  # conflict / paused / stale
    if code == "rate_limited":
        return 429
    if code.startswith("bad_") or code in {
        "no_tabs", "agent_required", "unknown_action", "unknown_human_op",
        "bad_request",
    }:
        return 400
    # auth, human-only, scope, ownership, risky-approval and other denials
    return 403


def _approve_risky(token, data):
    """Pass tab_id through when the caller supplied it (and core accepts it)."""
    if "tab_id" in data:
        params = list(inspect.signature(broker.approve_risky).parameters.values())
        names = [p.name for p in params]
        if "tab_id" in names:
            return broker.approve_risky(token, data["workspace_id"], data["action"], tab_id=data["tab_id"])
        if any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in params) or len(params) >= 4:
            return broker.approve_risky(token, data["workspace_id"], data["action"], data["tab_id"])
    return broker.approve_risky(token, data["workspace_id"], data["action"])


def _routes(token, data):
    return {
        "/v1/intent": lambda: broker.register_intent(token, data["url"], data.get("agent_id"), data.get("conversation_id", "auto")),
        "/v1/open": lambda: broker.open_workspace(token, data["conversation_id"], data["url"]),
        "/v1/claims": lambda: broker.request_claim(token, data["conversation_id"], data["tab_ids"], data.get("urls")),
        "/v1/human/claims": lambda: broker.pending_claims(token),
        "/v1/human/approve-claim": lambda: broker.approve_claim(token, data["claim_id"]),
        "/v1/human/deny-claim": lambda: broker.deny_claim(token, data["claim_id"]),
        "/v1/inventory": lambda: broker.inventory(token),
        "/v1/command-status": lambda: broker.command_status(token, data["command_id"]),
        "/v1/claims/status": lambda: broker.claim_status(token, data["claim_id"]),
        "/v1/status": lambda: broker.status(token, data.get("workspace_id")),
        "/v1/workspaces/list": lambda: broker.list_workspaces(token),
        "/v1/workspaces": lambda: broker.create_workspace(token, data["conversation_id"], data["tab_ids"], data.get("urls")),
        "/v1/commands": lambda: broker.enqueue_command(token, data["workspace_id"], data["tab_id"], data["action"], data.get("params")),
        "/v1/release": lambda: broker.release(token, data["workspace_id"]),
        # Human-only routes: agent tokens are rejected by broker core.
        "/v1/human/takeover": lambda: broker.takeover(token, data["workspace_id"]),
        "/v1/human/confirm-resume": lambda: broker.confirm_resume(token, data["workspace_id"]),
        "/v1/human/revoke": lambda: broker.emergency_revoke(token, data["workspace_id"]),
        "/v1/human/approve-risky": lambda: _approve_risky(token, data),
        "/v1/human/risky": lambda: {"risky_requests": broker.pending_risky(token)},
        "/v1/human/approve-risky-request": lambda: {"risky_request": broker.approve_risky_request(token, data["request_id"])},
        "/v1/human/deny-risky-request": lambda: broker.deny_risky_request(token, data["request_id"]),
        "/v1/risky/status": lambda: broker.risky_request_status(token, data["request_id"]),
    }


class H(BaseHTTPRequestHandler):
    timeout = REQUEST_TIMEOUT
    server_version = "UACF/0.4"

    def _send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Pragma", "no-cache")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _path(self):
        path = urlparse(self.path).path  # query-string tolerant routing
        return path.rstrip("/") or "/"

    def do_GET(self):
        if self._path() == "/health":
            return self._send(200, {"ok": True, "service": "uacf-broker", "version": "0.4.0"})
        return self._send(404, {"error": "not_found"})

    def do_POST(self):
        try:
            ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
            if ctype != "application/json":
                return self._send(415, {"error": "unsupported_media_type"})
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                return self._send(400, {"error": "bad_request"})
            if length < 0:
                return self._send(400, {"error": "bad_request"})
            if length > MAX_BODY:
                self.close_connection = True
                return self._send(413, {"error": "payload_too_large"})
            raw = self.rfile.read(length) if length else b"{}"
            try:
                data = json.loads(raw or b"{}")
            except (ValueError, UnicodeDecodeError):
                return self._send(400, {"error": "bad_json"})
            if not isinstance(data, dict):
                return self._send(400, {"error": "bad_request"})
            auth = self.headers.get("Authorization") or ""
            parts = auth.split(None, 1)
            token = parts[1].strip() if len(parts) == 2 and parts[0].lower() == "bearer" else ""
            routes = _routes(token, data)
            path = self._path()
            if path not in routes:
                return self._send(404, {"error": "not_found"})
            self._send(200, routes[path]())
        except UACFError as e:
            code = e.code if isinstance(e.code, str) and _SAFE_CODE.match(e.code) else "forbidden"
            self._send(_status_for(code), {"error": code})
        except (KeyError, TypeError, ValueError):
            self._send(400, {"error": "bad_request"})  # sanitized, no internals
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception:
            try:
                self._send(500, {"error": "internal_error"})  # sanitized
            except Exception:
                pass

    def log_message(self, *a):
        pass


def make_server(host="127.0.0.1", port=None):
    if port is None:
        port = int(os.environ.get("UACF_BROKER_PORT", "8765"))
    server = ThreadingHTTPServer((host, port), H)
    server.daemon_threads = True
    return server


if __name__ == "__main__":
    make_server().serve_forever()
