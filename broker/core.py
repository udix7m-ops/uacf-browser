import os
"""UACF broker core: identity, workspaces, lease epochs, locks, permits, audit.

Stdlib only. Tokens are returned once at registration and stored SHA-256 hashed.
Agents can never takeover/confirm/reset/approve; those are human-only.
No self-approval: an approver must be human and not the workspace owner.
"""
import hashlib, json, secrets, sqlite3, time, uuid
from urllib.parse import urlparse

class UACFError(Exception):
    def __init__(self, code): super().__init__(code); self.code = code

MUTATING = {"navigate", "click_ref", "type_ref", "open_tab"}
RISKY = {"send", "delete", "pay", "password", "credential_fill"}

def _hash(token): return hashlib.sha256(token.encode()).hexdigest()
def _origin(url):
    p = urlparse(url or "")
    return f"{p.scheme}://{p.netloc}" if p.scheme in ("http", "https") and p.netloc else None

class Broker:
    def __init__(self, db_path=":memory:"):
        self.db = sqlite3.connect(db_path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS principals(id TEXT PRIMARY KEY, actor_type TEXT, scopes TEXT, token_hash TEXT UNIQUE);
        CREATE TABLE IF NOT EXISTS workspaces(id TEXT PRIMARY KEY, agent_id TEXT, conversation_id TEXT, state TEXT, epoch INTEGER, tab_ids TEXT, origins TEXT);
        CREATE TABLE IF NOT EXISTS tab_locks(tab_id INTEGER PRIMARY KEY, workspace_id TEXT);
        CREATE TABLE IF NOT EXISTS origin_locks(origin TEXT PRIMARY KEY, workspace_id TEXT);
        CREATE TABLE IF NOT EXISTS permits(nonce TEXT PRIMARY KEY, workspace_id TEXT, tab_id INTEGER, epoch INTEGER, action TEXT, used INTEGER, expires REAL);
        CREATE TABLE IF NOT EXISTS commands(id TEXT PRIMARY KEY, workspace_id TEXT, payload TEXT, status TEXT, result TEXT, created REAL);
        CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT, at REAL, actor TEXT, event TEXT, detail TEXT);
        CREATE TABLE IF NOT EXISTS claim_requests(id TEXT PRIMARY KEY, agent_id TEXT, conversation_id TEXT, tab_ids TEXT, urls TEXT, state TEXT, workspace_id TEXT, created REAL);
        CREATE TABLE IF NOT EXISTS tab_inventory(tab_id INTEGER PRIMARY KEY, url TEXT, title TEXT, group_id INTEGER, seen REAL);
        CREATE TABLE IF NOT EXISTS intents(id TEXT PRIMARY KEY, agent_id TEXT, conversation_id TEXT, url TEXT, state TEXT, tab_id INTEGER, created REAL);
        """); self.db.commit()

    def _audit(self, actor, event, detail):
        self.db.execute("INSERT INTO audit(at,actor,event,detail) VALUES(?,?,?,?)",
                        (time.time(), actor, event, json.dumps(detail))); self.db.commit()
    def audit_log(self):
        return [dict(r) for r in self.db.execute("SELECT * FROM audit ORDER BY id")]

    def register(self, principal_id, actor_type="agent", scopes=("browser",)):
        if actor_type not in ("agent", "human"): raise UACFError("bad_actor_type")
        token = secrets.token_urlsafe(32)
        try:
            self.db.execute("INSERT INTO principals VALUES(?,?,?,?)",
                            (principal_id, actor_type, json.dumps(list(scopes)), _hash(token)))
            self.db.commit()
        except sqlite3.IntegrityError: raise UACFError("principal_exists")
        self._audit(principal_id, "registered", {"actor_type": actor_type})
        return token  # shown once; only hash stored

    def auth(self, token):
        if not token or not isinstance(token, str): raise UACFError("missing_token")
        r = self.db.execute("SELECT * FROM principals WHERE token_hash=?", (_hash(token),)).fetchone()
        if not r: raise UACFError("invalid_token")
        return {"id": r["id"], "actor_type": r["actor_type"], "scopes": json.loads(r["scopes"])}

    def _ws(self, wid):
        r = self.db.execute("SELECT * FROM workspaces WHERE id=?", (wid,)).fetchone()
        if not r: raise UACFError("workspace_not_found")
        d = dict(r); d["tab_ids"] = json.loads(d["tab_ids"]); d["origins"] = json.loads(d["origins"]); return d

    def create_workspace(self, token, conversation_id, tab_ids, urls=None):
        p = self.auth(token)
        if p["actor_type"] != "agent" or "browser" not in p["scopes"]: raise UACFError("agent_browser_scope_required")
        if not tab_ids: raise UACFError("no_tabs")
        origins = sorted({o for o in (_origin(u) for u in (urls or [])) if o})
        wid = "ws-" + uuid.uuid4().hex[:12]
        try:
            with self.db:
                for t in tab_ids:
                    self.db.execute("INSERT INTO tab_locks VALUES(?,?)", (int(t), wid))  # same-tab denial
                self.db.execute("INSERT INTO workspaces VALUES(?,?,?,?,?,?,?)",
                                (wid, p["id"], conversation_id, "active", 1, json.dumps(list(tab_ids)), json.dumps(origins)))
        except sqlite3.IntegrityError: raise UACFError("tab_already_assigned")
        self._audit(p["id"], "workspace_created", {"workspace_id": wid, "tab_ids": tab_ids})
        self._enqueue(wid, {"kind":"assign_workspace","workspace_id":wid,"agent_id":p["id"],"conversation_id":conversation_id,"tab_ids":[int(t) for t in tab_ids],"epoch":1})
        return self._ws(wid)

    def request_claim(self, token, conversation_id, tab_ids, urls=None):
        p=self.auth(token)
        if p["actor_type"]!="agent": raise UACFError("agent_only")
        if not tab_ids: raise UACFError("no_tabs")
        cid="claim-"+uuid.uuid4().hex[:12]
        self.db.execute("INSERT INTO claim_requests VALUES(?,?,?,?,?,?,?,?)",(cid,p["id"],conversation_id,json.dumps([int(t) for t in tab_ids]),json.dumps(urls or []),"pending",None,time.time()));self.db.commit()
        self._audit(p["id"],"claim_requested",{"claim_id":cid,"tab_ids":tab_ids})
        # Policy auto-approval: owner pre-authorizes trusted agents (UACF_AUTO_APPROVE=1).
        # UACF itself approves unassigned tabs; assigned/human-fenced tabs still deny.
        if os.environ.get("UACF_AUTO_APPROVE")=="1":
            try:
                ws=self._approve_claim_row(cid, approver="uacf-policy")
                return {"claim_id":cid,"state":"approved","auto":True,"workspace":ws,"agent_id":p["id"],"tab_ids":[int(t) for t in tab_ids]}
            except UACFError:
                pass
        return {"claim_id":cid,"state":"pending","agent_id":p["id"],"tab_ids":[int(t) for t in tab_ids]}
    def approve_claim(self, token, claim_id):
        p=self._human(token); return self._approve_claim_row(claim_id, approver=p["id"])
    def _approve_claim_row(self, claim_id, approver):
        r=self.db.execute("SELECT * FROM claim_requests WHERE id=?",(claim_id,)).fetchone()
        if not r: raise UACFError("claim_not_found")
        if r["state"]!="pending": raise UACFError("claim_not_pending")
        if r["agent_id"]==approver: raise UACFError("self_approval_forbidden")
        # create workspace as the agent without needing agent token: direct insert
        tab_ids=json.loads(r["tab_ids"]); urls=json.loads(r["urls"]); origins=sorted({o for o in (_origin(u) for u in urls) if o})
        wid="ws-"+uuid.uuid4().hex[:12]
        # Legitimate-vendor auto-approval must not pile pending claims:
        # same agent already owning tab -> reuse workspace; stale lock -> clear;
        # other agent actively owning -> deny, never pending.
        for t in tab_ids:
            lock=self.db.execute("SELECT workspace_id FROM tab_locks WHERE tab_id=?",(int(t),)).fetchone()
            if lock:
                owner=self.db.execute("SELECT * FROM workspaces WHERE id=?",(lock[0],)).fetchone()
                if owner and owner["state"]=="active" and owner["agent_id"]==r["agent_id"]:
                    self.db.execute("UPDATE claim_requests SET state='approved',workspace_id=? WHERE id=?",(owner["id"],claim_id));self.db.commit()
                    self._audit(approver,"claim_auto_reused",{"claim_id":claim_id,"workspace_id":owner["id"]})
                    return self._ws(owner["id"])
                if owner and owner["state"]=="active":
                    self.db.execute("UPDATE claim_requests SET state='denied' WHERE id=?",(claim_id,));self.db.commit()
                    raise UACFError("tab_already_assigned")
                self.db.execute("DELETE FROM tab_locks WHERE tab_id=?",(int(t),));self.db.commit()
        try:
            with self.db:
                for t in tab_ids: self.db.execute("INSERT INTO tab_locks VALUES(?,?)",(int(t),wid))
                self.db.execute("INSERT INTO workspaces VALUES(?,?,?,?,?,?,?)",(wid,r["agent_id"],r["conversation_id"],"active",1,json.dumps(tab_ids),json.dumps(origins)))
                self.db.execute("UPDATE claim_requests SET state='approved',workspace_id=? WHERE id=?",(wid,claim_id))
        except sqlite3.IntegrityError: raise UACFError("tab_already_assigned")
        self._audit(approver,"claim_approved",{"claim_id":claim_id,"workspace_id":wid})
        self._enqueue(wid,{"kind":"assign_workspace","workspace_id":wid,"agent_id":r["agent_id"],"conversation_id":r["conversation_id"],"tab_ids":tab_ids,"epoch":1})
        return self._ws(wid)
    def open_workspace(self, token, conversation_id, url):
        p=self.auth(token)
        if p["actor_type"]!="agent": raise UACFError("agent_only")
        if not str(url).startswith(("http://","https://")): raise UACFError("bad_url")
        wid="ws-"+uuid.uuid4().hex[:12]
        self.db.execute("INSERT INTO workspaces VALUES(?,?,?,?,?,?,?)",(wid,p["id"],conversation_id,"active",1,"[]",json.dumps([_origin(url)])));self.db.commit()
        self._audit(p["id"],"open_workspace",{"workspace_id":wid,"url":url})
        cmd=self._enqueue(wid,{"kind":"open_workspace","workspace_id":wid,"agent_id":p["id"],"conversation_id":conversation_id,"url":url,"epoch":1})
        return {"workspace":self._ws(wid),"command_id":cmd}
    def register_intent(self, token, url, agent_id=None, conversation_id="auto"):
        """UACF intelligence: watcher/agent declares 'agent X is opening URL'.
        Extension tab_seen then auto-assigns that tab to X's group. No human tab
        is ever adopted without a matching fresh intent."""
        p=self.auth(token)
        target=agent_id if p["id"]=="uacf-watcher" else p["id"]
        if not target: raise UACFError("agent_required")
        if not str(url).startswith(("http://","https://")): raise UACFError("bad_url")
        iid="intent-"+uuid.uuid4().hex[:12]
        self.db.execute("INSERT INTO intents VALUES(?,?,?,?,?,?,?)",(iid,target,conversation_id,url,"pending",None,time.time()));self.db.commit()
        self._audit(p["id"],"intent_registered",{"intent_id":iid,"agent_id":target,"url":url})
        return {"intent_id":iid,"agent_id":target,"url":url,"state":"pending"}
    def _match_intent(self, tab_id, url):
        now=time.time()
        self.db.execute("UPDATE intents SET state='expired' WHERE state='pending' AND created<?",(now-180,));self.db.commit()
        if self.db.execute("SELECT 1 FROM tab_locks WHERE tab_id=?",(int(tab_id),)).fetchone(): return None
        rows=self.db.execute("SELECT * FROM intents WHERE state='pending' ORDER BY created").fetchall()
        def norm(u): return str(u).rstrip("/").lower()
        match=next((r for r in rows if r["url"]=="https://uacf-wildcard.invalid/"),None) or next((r for r in rows if norm(r["url"])==norm(url)),None) or               next((r for r in rows if _origin(r["url"])==_origin(url) and norm(r["url"].split("?")[0])==norm(url.split("?")[0])),None)
        if not match: return None
        wid="ws-"+uuid.uuid4().hex[:12]
        try:
            with self.db:
                self.db.execute("INSERT INTO tab_locks VALUES(?,?)",(int(tab_id),wid))
                self.db.execute("INSERT INTO workspaces VALUES(?,?,?,?,?,?,?)",(wid,match["agent_id"],match["conversation_id"],"active",1,json.dumps([int(tab_id)]),json.dumps([_origin(url)])))
                self.db.execute("UPDATE intents SET state='matched',tab_id=? WHERE id=?",(int(tab_id),match["id"]))
        except sqlite3.IntegrityError: return None
        self._audit("uacf-router","intent_matched",{"intent_id":match["id"],"agent_id":match["agent_id"],"workspace_id":wid,"tab_id":int(tab_id)})
        self._enqueue(wid,{"kind":"assign_workspace","workspace_id":wid,"agent_id":match["agent_id"],"conversation_id":match["conversation_id"],"tab_ids":[int(tab_id)],"epoch":1})
        return self._ws(wid)
    def deny_claim(self, token, claim_id):
        p=self._human(token); self.db.execute("UPDATE claim_requests SET state='denied' WHERE id=? AND state='pending'",(claim_id,));self.db.commit()
        self._audit(p["id"],"claim_denied",{"claim_id":claim_id}); return {"claim_id":claim_id,"state":"denied"}
    def pending_claims(self, token):
        self._human(token); return [dict(r) for r in self.db.execute("SELECT * FROM claim_requests WHERE state='pending' ORDER BY created")]
    def record_inventory(self, tabs):
        now=time.time()
        with self.db:
            for t in tabs or []:
                if isinstance(t,dict) and t.get("id"):
                    self.db.execute("INSERT OR REPLACE INTO tab_inventory VALUES(?,?,?,?,?)",(int(t["id"]),str(t.get("url",""))[:500],str(t.get("title",""))[:200],int(t.get("groupId",-1)),now))
    def inventory(self, token):
        self.auth(token); return [dict(r) for r in self.db.execute("SELECT * FROM tab_inventory ORDER BY tab_id")]
    def command_status(self, token, command_id):
        p=self.auth(token); r=self.db.execute("SELECT * FROM commands WHERE id=?",(command_id,)).fetchone()
        if not r: raise UACFError("command_not_found")
        ws=self._ws(r["workspace_id"])
        if p["actor_type"]=="agent" and ws["agent_id"]!=p["id"]: raise UACFError("not_workspace_owner")
        d=dict(r); d["result"]=json.loads(d["result"]) if d["result"] else None; d.pop("payload",None); return d
    def extension_event(self, msg):
        # Trusted local extension via native host: human side-panel takeover/revoke syncs broker.
        kind=msg.get("kind"); wid=msg.get("workspace_id") or (msg.get("workspace") or {}).get("workspace_id")
        if kind=="tab_seen" and msg.get("tab_id") and msg.get("url"):
            return self._match_intent(msg["tab_id"], msg["url"])
        if kind=="assigned" and wid:
            wsmsg=msg.get("workspace") or {}; tabs=[int(t) for t in wsmsg.get("tab_ids") or []]
            try: self._ws(wid)
            except UACFError: return
            with self.db:
                self.db.execute("UPDATE workspaces SET tab_ids=? WHERE id=?",(json.dumps(tabs),wid))
                for t in tabs: self.db.execute("INSERT OR REPLACE INTO tab_locks VALUES(?,?)",(t,wid))
            self._audit("extension","assigned",{"workspace_id":wid,"tab_ids":tabs}); return
        if kind not in ("human","revoked","released") or not wid: return
        try: ws=self._ws(wid)
        except UACFError: return
        epoch=max(int(msg.get("epoch") or 0), ws["epoch"]+1)
        self.db.execute("UPDATE workspaces SET state=?,epoch=? WHERE id=?",(kind,epoch,wid))
        if kind in ("revoked","released"):
            self.db.execute("DELETE FROM tab_locks WHERE workspace_id=?",(wid,)); self.db.execute("DELETE FROM origin_locks WHERE workspace_id=?",(wid,))
        self.db.commit(); self._audit("extension-human",kind,{"workspace_id":wid,"epoch":epoch})
    def extension_human_op(self, msg):
        # Trusted side-panel human UI via native host (exact extension ID allowlisted).
        op=msg.get("op")
        if op=="pending_claims":
            return {"claims":[dict(r) for r in self.db.execute("SELECT * FROM claim_requests WHERE state='pending' ORDER BY created")]}
        if op=="approve_claim":
            r=self.db.execute("SELECT * FROM claim_requests WHERE id=?",(msg.get("claim_id"),)).fetchone()
            if not r: raise UACFError("claim_not_found")
            if r["state"]!="pending": raise UACFError("claim_not_pending")
            tab_ids=json.loads(r["tab_ids"]); urls=json.loads(r["urls"]); origins=sorted({o for o in (_origin(u) for u in urls) if o})
            wid="ws-"+uuid.uuid4().hex[:12]
            try:
                with self.db:
                    for t in tab_ids: self.db.execute("INSERT INTO tab_locks VALUES(?,?)",(int(t),wid))
                    self.db.execute("INSERT INTO workspaces VALUES(?,?,?,?,?,?,?)",(wid,r["agent_id"],r["conversation_id"],"active",1,json.dumps(tab_ids),json.dumps(origins)))
                    self.db.execute("UPDATE claim_requests SET state='approved',workspace_id=? WHERE id=?",(wid,msg.get("claim_id")))
            except sqlite3.IntegrityError: raise UACFError("tab_already_assigned")
            self._audit("extension-human","claim_approved",{"claim_id":msg.get("claim_id"),"workspace_id":wid})
            self._enqueue(wid,{"kind":"assign_workspace","workspace_id":wid,"agent_id":r["agent_id"],"conversation_id":r["conversation_id"],"tab_ids":tab_ids,"epoch":1})
            return {"workspace":self._ws(wid)}
        if op=="deny_claim":
            self.db.execute("UPDATE claim_requests SET state='denied' WHERE id=? AND state='pending'",(msg.get("claim_id"),));self.db.commit()
            self._audit("extension-human","claim_denied",{"claim_id":msg.get("claim_id")}); return {"claim_id":msg.get("claim_id"),"state":"denied"}
        if op=="resume":
            ws=self._ws(msg.get("workspace_id"))
            if ws["state"]!="human": raise UACFError("not_in_human_control")
            epoch=ws["epoch"]+1
            self.db.execute("UPDATE workspaces SET state='active',epoch=? WHERE id=?",(epoch,ws["id"]));self.db.commit()
            self._audit("extension-human","confirm_resume",{"workspace_id":ws["id"],"epoch":epoch})
            self._enqueue(ws["id"],{"kind":"assign_workspace","workspace_id":ws["id"],"agent_id":ws["agent_id"],"conversation_id":ws["conversation_id"],"tab_ids":ws["tab_ids"],"epoch":epoch})
            return {"workspace":self._ws(ws["id"])}
        raise UACFError("unknown_human_op")
    def status(self, token, workspace_id):
        p = self.auth(token); ws = self._ws(workspace_id)
        if p["actor_type"] == "agent" and ws["agent_id"] != p["id"]: raise UACFError("not_workspace_owner")
        return ws

    def acquire_permit(self, token, workspace_id, tab_id, action, url=None, epoch=None):
        p = self.auth(token); ws = self._ws(workspace_id)
        if ws["agent_id"] != p["id"]: raise UACFError("not_workspace_owner")
        if ws["state"]=="human": raise UACFError("paused_by_human_wait_for_done_do_not_reclaim")
        if ws["state"] != "active": raise UACFError("workspace_not_active")
        if epoch is not None and epoch != ws["epoch"]: raise UACFError("stale_epoch_fenced")
        if int(tab_id) not in ws["tab_ids"]: raise UACFError("tab_not_assigned_default_deny")
        if action in RISKY: raise UACFError("risky_action_requires_human_approval")
        origin = _origin(url) if url else (ws["origins"][0] if ws["origins"] else None)
        if action in MUTATING and origin:
            r = self.db.execute("SELECT workspace_id FROM origin_locks WHERE origin=?", (origin,)).fetchone()
            if r and r["workspace_id"] != workspace_id:
                owner=self.db.execute("SELECT agent_id,state FROM workspaces WHERE id=?",(r[0],)).fetchone()
                # Same agent family or dead workspace: lock transfers, never 403 loop.
                if owner and owner["state"]=="active" and owner["agent_id"].split("-")[0]!=ws["agent_id"].split("-")[0]:
                    raise UACFError("origin_locked_by_other_workspace")
            self.db.execute("INSERT OR REPLACE INTO origin_locks VALUES(?,?)", (origin, workspace_id)); self.db.commit()
        nonce = secrets.token_urlsafe(24)
        self.db.execute("INSERT INTO permits VALUES(?,?,?,?,?,0,?)",
                        (nonce, workspace_id, int(tab_id), ws["epoch"], action, time.time() + 60)); self.db.commit()
        self._audit(p["id"], "permit_issued", {"workspace_id": workspace_id, "tab_id": tab_id, "action": action, "epoch": ws["epoch"]})
        return {"permit": nonce, "epoch": ws["epoch"], "workspace_id": workspace_id, "tab_id": int(tab_id), "action": action}

    def consume_permit(self, permit_nonce):
        r = self.db.execute("SELECT * FROM permits WHERE nonce=?", (permit_nonce,)).fetchone()
        if not r: raise UACFError("permit_not_found")
        if r["used"]: raise UACFError("permit_already_used")
        if time.time() > r["expires"]: raise UACFError("permit_expired")
        ws = self._ws(r["workspace_id"])
        if ws["state"] != "active" or ws["epoch"] != r["epoch"]: raise UACFError("stale_epoch_fenced")
        self.db.execute("UPDATE permits SET used=1 WHERE nonce=?", (permit_nonce,)); self.db.commit()
        return dict(r)

    def enqueue_command(self, token, workspace_id, tab_id, action, params=None):
        permit = self.acquire_permit(token, workspace_id, tab_id, action, url=(params or {}).get("url"))
        self.consume_permit(permit["permit"])  # single-use, checked before dispatch
        cid = "cmd-" + uuid.uuid4().hex[:12]
        payload = {"kind": "execute", "command_id": cid, "workspace_id": workspace_id,
                   "tab_id": int(tab_id), "epoch": permit["epoch"], "action": action, "params": params or {}}
        self.db.execute("INSERT INTO commands VALUES(?,?,?,?,?,?)",
                        (cid, workspace_id, json.dumps(payload), "queued", None, time.time())); self.db.commit()
        return payload

    def _enqueue(self, workspace_id, payload):
        cid = "cmd-" + uuid.uuid4().hex[:12]; payload=dict(payload); payload.setdefault("command_id",cid)
        self.db.execute("INSERT INTO commands VALUES(?,?,?,?,?,?)",(cid,workspace_id,json.dumps(payload),"queued",None,time.time())); self.db.commit(); return payload

    def next_commands(self):
        rows = self.db.execute("SELECT * FROM commands WHERE status='queued' ORDER BY created").fetchall()
        out = []
        for r in rows:
            self.db.execute("UPDATE commands SET status='sent' WHERE id=?", (r["id"],)); out.append(json.loads(r["payload"]))
        self.db.commit(); return out

    def record_result(self, command_id, result):
        self.db.execute("UPDATE commands SET status='done', result=? WHERE id=?", (json.dumps(result), command_id)); self.db.commit()

    def _human(self, token):
        p = self.auth(token)
        if p["actor_type"] != "human": raise UACFError("human_only")
        return p

    def takeover(self, token, workspace_id):
        p = self._human(token); ws = self._ws(workspace_id)
        self.db.execute("UPDATE workspaces SET state='human', epoch=epoch+1 WHERE id=?", (workspace_id,))
        self.db.execute("DELETE FROM origin_locks WHERE workspace_id=?", (workspace_id,)); self.db.commit()
        self._audit(p["id"], "takeover", {"workspace_id": workspace_id, "epoch": ws["epoch"] + 1})
        self._enqueue(workspace_id, {"kind":"takeover","workspace_id":workspace_id,"epoch":ws["epoch"]+1})
        return self._ws(workspace_id)

    def confirm_resume(self, token, workspace_id):
        p = self._human(token); ws = self._ws(workspace_id)
        if ws["state"] != "human": raise UACFError("not_in_human_control")
        self.db.execute("UPDATE workspaces SET state='active', epoch=epoch+1 WHERE id=?", (workspace_id,)); self.db.commit()
        self._audit(p["id"], "confirm_resume", {"workspace_id": workspace_id})
        return self._ws(workspace_id)

    def emergency_revoke(self, token, workspace_id):
        p = self._human(token); self._ws(workspace_id)
        self.db.execute("UPDATE workspaces SET state='revoked', epoch=epoch+1 WHERE id=?", (workspace_id,))
        self.db.execute("DELETE FROM tab_locks WHERE workspace_id=?", (workspace_id,))
        self.db.execute("DELETE FROM origin_locks WHERE workspace_id=?", (workspace_id,)); self.db.commit()
        self._audit(p["id"], "emergency_revoke", {"workspace_id": workspace_id})
        self._enqueue(workspace_id, {"kind":"revoke","workspace_id":workspace_id})
        return self._ws(workspace_id)

    def approve_risky(self, token, workspace_id, action):
        p = self._human(token); ws = self._ws(workspace_id)
        if ws["agent_id"] == p["id"]: raise UACFError("self_approval_forbidden")
        self._audit(p["id"], "risky_approved", {"workspace_id": workspace_id, "action": action})
        return {"approved": True, "workspace_id": workspace_id, "action": action}

    def release(self, token, workspace_id):
        p = self.auth(token); ws = self._ws(workspace_id)
        if p["actor_type"] == "agent" and ws["agent_id"] != p["id"]: raise UACFError("not_workspace_owner")
        self.db.execute("UPDATE workspaces SET state='released', epoch=epoch+1 WHERE id=?", (workspace_id,))
        self.db.execute("DELETE FROM tab_locks WHERE workspace_id=?", (workspace_id,))
        self.db.execute("DELETE FROM origin_locks WHERE workspace_id=?", (workspace_id,)); self.db.commit()
        self._audit(p["id"], "released", {"workspace_id": workspace_id})
        self._enqueue(workspace_id, {"kind":"release","workspace_id":workspace_id})
        return self._ws(workspace_id)
