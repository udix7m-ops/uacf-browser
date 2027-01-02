"""Python SDK for any harness. Token stays in the harness process, never in model context."""
import json
import urllib.error
import urllib.request


class UACFError(Exception):
    """Broker/transport error carrying the broker's error code (e.g.
    'paused_by_human_wait_for_done_do_not_reclaim', 'invalid_token')."""

    def __init__(self, code, status=None):
        super().__init__(code)
        self.code = code
        self.status = status


UACFClientError = UACFError

ACTIONS = [
    "navigate", "read_snapshot", "click_ref", "type_ref", "focus",
    "screenshot", "open_tab", "scroll", "press_key", "wait_for",
    "extract", "hover_ref", "select_ref",
]


class UACFClient:
    def __init__(self, base_url, token, timeout=30):
        self.base = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout

    def _post(self, path, data):
        req = urllib.request.Request(
            self.base + path, data=json.dumps(data).encode(),
            headers={"Content-Type": "application/json",
                     "Authorization": f"Bearer {self.token}"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                return json.loads(r.read() or b"null")
        except urllib.error.HTTPError as e:
            code = "http_error"
            try:
                body = json.loads(e.read() or b"{}")
                if isinstance(body, dict) and isinstance(body.get("error"), str):
                    code = body["error"]
            except Exception:
                pass
            raise UACFError(code, status=e.code) from None
        except (urllib.error.URLError, TimeoutError, OSError):
            raise UACFError("broker_unavailable") from None

    # -- workspace acquisition -------------------------------------------
    def request_workspace(self, conversation_id, tab_ids, urls=None):
        """Request a human-approved claim (NOT direct workspace creation)."""
        return self._post("/v1/claims", {"conversation_id": conversation_id,
                                         "tab_ids": tab_ids, "urls": urls})

    def claim(self, conversation_id, tab_ids, urls=None):
        return self.request_workspace(conversation_id, tab_ids, urls)

    def request_claim(self, conversation_id, tab_ids, urls=None):
        return self.request_workspace(conversation_id, tab_ids, urls)

    def open(self, conversation_id, url):
        return self._post("/v1/open", {"conversation_id": conversation_id, "url": url})

    def open_workspace(self, conversation_id, url):
        return self.open(conversation_id, url)

    def inventory(self):
        return self._post("/v1/inventory", {})

    def command_status(self, command_id):
        return self._post("/v1/command-status", {"command_id": command_id})

    def risky_request_status(self, request_id):
        """Poll a risky-approval request (pending/approved/denied/...).
        Approval is human-only; after 'approved', retry the same command."""
        return self._post("/v1/risky/status", {"request_id": request_id})

    def claim_status(self, claim_id):
        return self._post("/v1/claims/status", {"claim_id": claim_id})

    def status(self, workspace_id=None):
        return self._post("/v1/status", {"workspace_id": workspace_id} if workspace_id else {})

    def workspace_status(self, workspace_id):
        return self.status(workspace_id)

    def list_workspaces(self):
        return self._post("/v1/workspaces/list", {})

    def release(self, workspace_id):
        return self._post("/v1/release", {"workspace_id": workspace_id})

    # -- commands ---------------------------------------------------------
    def command(self, workspace_id, tab_id, action, params=None):
        return self._post("/v1/commands", {"workspace_id": workspace_id,
                                           "tab_id": tab_id, "action": action,
                                           "params": params or {}})

    def navigate(self, ws, tab, url):
        return self.command(ws, tab, "navigate", {"url": url})

    def read_snapshot(self, ws, tab, offset=None):
        return self.command(ws, tab, "read_snapshot",
                            {} if offset is None else {"offset": offset})

    def click_ref(self, ws, tab, ref):
        return self.command(ws, tab, "click_ref", {"ref": ref})

    def type_ref(self, ws, tab, ref, text):
        return self.command(ws, tab, "type_ref", {"ref": ref, "text": text})

    def focus(self, ws, tab):
        return self.command(ws, tab, "focus")

    def screenshot(self, ws, tab):
        return self.command(ws, tab, "screenshot")

    def open_tab(self, ws, tab, url):
        return self.command(ws, tab, "open_tab", {"url": url})

    def scroll(self, ws, tab, dy=600):
        return self.command(ws, tab, "scroll", {"dy": dy})

    def press_key(self, ws, tab, key="Enter"):
        return self.command(ws, tab, "press_key", {"key": key})

    def wait_for(self, ws, tab, text):
        return self.command(ws, tab, "wait_for", {"text": text})

    def extract(self, ws, tab):
        return self.command(ws, tab, "extract")

    def hover_ref(self, ws, tab, ref):
        return self.command(ws, tab, "hover_ref", {"ref": ref})

    def select_ref(self, ws, tab, ref, value):
        return self.command(ws, tab, "select_ref", {"ref": ref, "value": value})

    # No takeover/confirm/reset/approve methods: human-only by design.
