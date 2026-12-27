"""Python SDK for any harness. Token stays in the harness process, never in model context."""
import json, urllib.request

class UACFClient:
    def __init__(self, base_url, token):
        self.base = base_url.rstrip("/"); self.token = token
    def _post(self, path, data):
        req = urllib.request.Request(self.base + path, data=json.dumps(data).encode(),
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {self.token}"})
        with urllib.request.urlopen(req, timeout=30) as r: return json.loads(r.read())
    def request_workspace(self, conversation_id, tab_ids, urls=None):
        return self._post("/v1/workspaces", {"conversation_id": conversation_id, "tab_ids": tab_ids, "urls": urls})
    def command(self, workspace_id, tab_id, action, params=None):
        return self._post("/v1/commands", {"workspace_id": workspace_id, "tab_id": tab_id, "action": action, "params": params or {}})
    def navigate(self, ws, tab, url): return self.command(ws, tab, "navigate", {"url": url})
    def read_snapshot(self, ws, tab): return self.command(ws, tab, "read_snapshot")
    def click_ref(self, ws, tab, ref): return self.command(ws, tab, "click_ref", {"ref": ref})
    def type_ref(self, ws, tab, ref, text): return self.command(ws, tab, "type_ref", {"ref": ref, "text": text})
    def screenshot(self, ws, tab): return self.command(ws, tab, "screenshot")
    def release(self, ws): return self._post("/v1/release", {"workspace_id": ws})
    # No takeover/confirm/reset/approve methods: human-only by design.
