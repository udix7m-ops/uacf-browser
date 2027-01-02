"""UACF broker core: identity, workspaces, lease epochs, locks, permits, audit.
Stdlib only. Tokens returned once, stored SHA-256 hashed. Human-only ops are
human-only. Default-deny: existing tabs need human-approved claims
(auto-approve only via explicit UACF_AUTO_APPROVE=1), human-taken tabs can
never be claimed away, revoked/released are terminal, queued executes are
re-fenced at dispatch.
"""
import functools, hashlib, json, os, re, secrets, sqlite3, threading, time, uuid
from contextlib import contextmanager
from urllib.parse import urlparse

class UACFError(Exception):
    def __init__(self, code): super().__init__(code); self.code = code

ACTIONS = {"navigate","read_snapshot","click_ref","type_ref","focus","screenshot","open_tab","press_key","scroll","wait_for","extract","hover_ref","select_ref"}
RISKY = {"send","delete","pay","password","credential_fill"}
MUTATING = {"navigate","click_ref","type_ref","open_tab","press_key","select_ref","hover_ref"} | RISKY
RESERVED_IDS = {"uacf-policy","extension-human","uacf-router"}
SCOPES = {"browser","intent","human"}
_RISK = [("pay",re.compile(r"\b(pay|payment|checkout|purchase|buy now|place order|billing|invoice|transfer money|send money)\b",re.I)),
("delete",re.compile(r"\b(delete|remove|erase|discard|trash|destroy|wipe|purge|unsubscribe|deactivate|close account)\b",re.I)),
("password",re.compile(r"\b(password|passcode|credential|one[- ]time code|otp)\b",re.I)),
("send",re.compile(r"\b(send|submit|post|publish|share|reply|forward|upload)\b",re.I))]
COMMAND_TTL=120; CLAIM_TTL=600; INTENT_TTL=30; ORIGIN_LOCK_TTL=1800; RISKY_TTL=600
RISKY_REQUEST_TTL=300; RISKY_APPROVED_TTL=120; RISKY_DENY_COOLDOWN=120; MAX_PENDING_RISKY=20
MAX_PENDING_CLAIMS=20; MAX_PENDING_INTENTS=20; MAX_ACTIVE_WORKSPACES=50; MAX_QUEUED_COMMANDS=200
_URL_RISK=[("pay",{"pay","payment","payments","checkout"}),("delete",{"delete","deletion"}),("password",{"password","passwd"}),("send",{"send"})]

def _hash(t): return hashlib.sha256(t.encode()).hexdigest()
def _origin(url):
    try: p=urlparse(url or "")
    except Exception: return None
    if p.scheme not in ("http","https") or not p.hostname: return None
    h=p.hostname.lower().rstrip(".")
    if not h: return None
    try: port=p.port
    except Exception: return None
    if port and not ((p.scheme=="http" and port==80) or (p.scheme=="https" and port==443)): h=f"{h}:{port}"
    return f"{p.scheme}://{h}"
def _norm_url(url):
    o=_origin(url)
    if not o: return None
    p=urlparse(url); return o+(p.path or "/")+(("?"+p.query) if p.query else "")
def _valid_url(u): return isinstance(u,str) and len(u)<=4096 and _origin(u) is not None
def _tab_ids(v):
    if not isinstance(v,(list,tuple)) or not v or len(v)>100: raise UACFError("bad_tab_ids")
    out=[]
    for t in v:
        if isinstance(t,bool) or not isinstance(t,int) or t<=0: raise UACFError("bad_tab_ids")
        if t not in out: out.append(t)
    return out
def _conv(v):
    c=str(v).strip()[:200] if v is not None else ""
    return c or "auto"
def _is_tab(v): return isinstance(v,int) and not isinstance(v,bool) and v>0
def _locked(fn):
    @functools.wraps(fn)
    def w(self,*a,**k):
        with self._lock: return fn(self,*a,**k)
    return w

class Broker:
    def __init__(self, db_path=":memory:"):
        self._lock=threading.RLock()
        self._db_path=db_path
        if db_path!=":memory:":
            _dir=os.path.dirname(os.path.abspath(db_path)); os.makedirs(_dir,exist_ok=True)
            if os.name=="posix":
                try: os.chmod(_dir,0o700)
                except OSError: pass
        self.db=sqlite3.connect(db_path,check_same_thread=False,isolation_level=None)
        self.db.row_factory=sqlite3.Row
        self.db.execute("PRAGMA busy_timeout=5000")
        if db_path!=":memory:":
            try: self.db.execute("PRAGMA journal_mode=WAL")
            except sqlite3.Error: pass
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
        CREATE TABLE IF NOT EXISTS risky_approvals(id TEXT PRIMARY KEY, workspace_id TEXT, tab_id INTEGER, action TEXT, epoch INTEGER, approver TEXT, used INTEGER, expires REAL);
        CREATE TABLE IF NOT EXISTS risky_requests(id TEXT PRIMARY KEY, workspace_id TEXT, agent_id TEXT, tab_id INTEGER, epoch INTEGER, action TEXT, risk_category TEXT, ref INTEGER, fingerprint TEXT, label TEXT, label_source TEXT, origin TEXT, params_hash TEXT, state TEXT, created REAL, expires REAL, decided_by TEXT, decided_at REAL);
        """)
        for table,col,ddl in [("principals","created","ALTER TABLE principals ADD COLUMN created REAL"),("principals","expires","ALTER TABLE principals ADD COLUMN expires REAL"),("principals","revoked","ALTER TABLE principals ADD COLUMN revoked INTEGER DEFAULT 0"),("workspaces","created","ALTER TABLE workspaces ADD COLUMN created REAL"),("workspaces","last_action","ALTER TABLE workspaces ADD COLUMN last_action REAL"),("origin_locks","expires","ALTER TABLE origin_locks ADD COLUMN expires REAL")]:
            if col not in {r[1] for r in self.db.execute(f"PRAGMA table_info({table})")}: self.db.execute(ddl)
        if "owner" not in {r[1] for r in self.db.execute("PRAGMA table_info(tab_inventory)")}: self.db.execute("ALTER TABLE tab_inventory ADD COLUMN owner TEXT")
        if "fingerprint" not in {r[1] for r in self.db.execute("PRAGMA table_info(risky_approvals)")}: self.db.execute("ALTER TABLE risky_approvals ADD COLUMN fingerprint TEXT")
        if db_path!=":memory:" and os.name=="posix":
            for _f in (db_path,db_path+"-wal",db_path+"-shm"):
                try: os.chmod(_f,0o600)
                except OSError: pass
    @contextmanager
    def _tx(self):
        self.db.execute("BEGIN IMMEDIATE")
        try: yield; self.db.execute("COMMIT")
        except Exception:
            try: self.db.execute("ROLLBACK")
            except sqlite3.Error: pass
            raise
    def _audit(self,actor,event,detail):
        self.db.execute("INSERT INTO audit(at,actor,event,detail) VALUES(?,?,?,?)",(time.time(),actor,event,json.dumps(detail)))
    @_locked
    def audit_log(self,token=None):
        if token is None: raise UACFError("human_only")
        self._human(token)
        return [dict(r) for r in self.db.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 1000")][::-1]
    @_locked
    def register(self,principal_id,actor_type="agent",scopes=None,ttl_seconds=None):
        if not isinstance(principal_id,str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}",principal_id): raise UACFError("bad_principal_id")
        if principal_id in RESERVED_IDS: raise UACFError("reserved_principal_id")
        if actor_type not in ("agent","human","watcher"): raise UACFError("bad_actor_type")
        if principal_id=="uacf-watcher" and actor_type!="watcher": raise UACFError("reserved_principal_id")
        if scopes is None: scopes={"agent":("browser",),"human":("human",),"watcher":("intent",)}[actor_type]
        scopes=tuple(scopes or ())
        if not scopes or not set(scopes)<=SCOPES: raise UACFError("bad_scopes")
        if actor_type=="watcher" and set(scopes)!={"intent"}: raise UACFError("watcher_intent_scope_only")
        if actor_type!="watcher" and "intent" in scopes: raise UACFError("intent_scope_watcher_only")
        if actor_type!="human" and "human" in scopes: raise UACFError("human_scope_human_only")
        token=secrets.token_urlsafe(32); expires=time.time()+ttl_seconds if ttl_seconds else None
        try: self.db.execute("INSERT INTO principals(id,actor_type,scopes,token_hash,created,expires,revoked) VALUES(?,?,?,?,?,?,0)",(principal_id,actor_type,json.dumps(list(scopes)),_hash(token),time.time(),expires))
        except sqlite3.IntegrityError: raise UACFError("principal_exists")
        self._audit(principal_id,"registered",{"actor_type":actor_type,"scopes":list(scopes)}); return token
    def auth(self,token):
        if not token or not isinstance(token,str): raise UACFError("missing_token")
        r=self.db.execute("SELECT * FROM principals WHERE token_hash=?",(_hash(token),)).fetchone()
        if not r: raise UACFError("invalid_token")
        if r["revoked"]: raise UACFError("token_revoked")
        if r["expires"] is not None and time.time()>r["expires"]: raise UACFError("token_expired")
        return {"id":r["id"],"actor_type":r["actor_type"],"scopes":json.loads(r["scopes"])}
    def _agent(self,token):
        p=self.auth(token)
        if p["actor_type"]!="agent" or "browser" not in p["scopes"]: raise UACFError("agent_browser_scope_required")
        return p
    def _human(self,token):
        p=self.auth(token)
        if p["actor_type"]!="human" or "human" not in p["scopes"]: raise UACFError("human_only")
        return p
    def _principal_active(self,principal_id):
        r=self.db.execute("SELECT * FROM principals WHERE id=?",(principal_id,)).fetchone()
        return bool(r) and not r["revoked"] and not (r["expires"] is not None and time.time()>r["expires"])
    def _agent_active_row(self,principal_id):
        r=self.db.execute("SELECT * FROM principals WHERE id=?",(principal_id,)).fetchone()
        return bool(r) and r["actor_type"]=="agent" and "browser" in json.loads(r["scopes"]) and not r["revoked"] and not (r["expires"] is not None and time.time()>r["expires"])
    @_locked
    def revoke_principal(self,token,principal_id):
        p=self._human(token); return self._revoke_principal(principal_id,p["id"])
    def _revoke_principal(self,principal_id,actor="admin-cli"):
        cur=self.db.execute("UPDATE principals SET revoked=1 WHERE id=?",(principal_id,))
        if not cur.rowcount: raise UACFError("principal_not_found")
        ws_ids=[r[0] for r in self.db.execute("SELECT id FROM workspaces WHERE agent_id=?",(principal_id,))]
        for wid in ws_ids:
            self.db.execute("UPDATE commands SET status='cancelled' WHERE workspace_id=? AND status='queued' AND payload LIKE '%\"execute\"%'",(wid,))
            self.db.execute("UPDATE risky_approvals SET expires=0 WHERE workspace_id=? AND used=0",(wid,))
        self.db.execute("UPDATE risky_approvals SET expires=0 WHERE approver=? AND used=0",(principal_id,))
        self.db.execute("UPDATE risky_requests SET state='expired' WHERE agent_id=? AND state IN ('pending','approved')",(principal_id,))
        self.db.execute("UPDATE risky_requests SET state='expired' WHERE decided_by=? AND state='approved'",(principal_id,))
        self.db.execute("UPDATE claim_requests SET state='expired' WHERE agent_id=? AND state='pending'",(principal_id,))
        self.db.execute("UPDATE intents SET state='expired' WHERE agent_id=? AND state='pending'",(principal_id,))
        self._audit(actor,"principal_revoked",{"principal_id":principal_id}); return {"principal_id":principal_id,"revoked":True}
    @_locked
    def rotate_token(self,token,principal_id):
        p=self._human(token); return self._rotate_token(principal_id,p["id"])
    def _rotate_token(self,principal_id,actor="admin-cli"):
        if not self.db.execute("SELECT 1 FROM principals WHERE id=?",(principal_id,)).fetchone(): raise UACFError("principal_not_found")
        token=secrets.token_urlsafe(32)
        self.db.execute("UPDATE principals SET token_hash=?,revoked=0,expires=NULL WHERE id=?",(_hash(token),principal_id))
        self._audit(actor,"principal_rotated",{"principal_id":principal_id}); return token
    def list_principals(self):
        return [{"id":r["id"],"actor_type":r["actor_type"],"scopes":json.loads(r["scopes"]),"created":r["created"],"expires":r["expires"],"revoked":bool(r["revoked"])} for r in self.db.execute("SELECT * FROM principals ORDER BY id")]
    def _ws(self,wid):
        if not isinstance(wid,str) or not wid: raise UACFError("workspace_not_found")
        r=self.db.execute("SELECT * FROM workspaces WHERE id=?",(wid,)).fetchone()
        if not r: raise UACFError("workspace_not_found")
        d=dict(r); d["tab_ids"]=json.loads(d["tab_ids"]); d["origins"]=json.loads(d["origins"]); return d
    def _cleanup(self):
        now=time.time()
        self.db.execute("UPDATE claim_requests SET state='expired' WHERE state='pending' AND created<?",(now-CLAIM_TTL,))
        self.db.execute("UPDATE intents SET state='expired' WHERE state='pending' AND created<?",(now-INTENT_TTL,))
        self.db.execute("DELETE FROM tab_inventory WHERE seen<?",(now-120,))
        self.db.execute("DELETE FROM origin_locks WHERE expires IS NOT NULL AND expires<?",(now,))
        self.db.execute("UPDATE risky_requests SET state='expired' WHERE state IN ('pending','approved') AND expires<?",(now,))
        self.db.execute("DELETE FROM risky_requests WHERE state IN ('denied','expired','consumed') AND created<?",(now-86400,))
        self.db.execute("DELETE FROM risky_approvals WHERE expires>0 AND expires<?",(now-86400,))
    def _auto(self): return os.environ.get("UACF_AUTO_APPROVE")=="1"
    def _new_ws(self,agent_id,conversation_id,tab_ids,origins):
        n=self.db.execute("SELECT COUNT(*) FROM workspaces WHERE agent_id=? AND state IN ('active','human')",(agent_id,)).fetchone()[0]
        if n>=MAX_ACTIVE_WORKSPACES: raise UACFError("rate_limited")
        wid="ws-"+uuid.uuid4().hex[:16]; now=time.time()
        self.db.execute("INSERT INTO workspaces(id,agent_id,conversation_id,state,epoch,tab_ids,origins,created,last_action) VALUES(?,?,?,?,1,?,?,?,?)",(wid,agent_id,_conv(conversation_id),"active",json.dumps(tab_ids),json.dumps(origins),now,now))
        return wid
    def _check_origin_lock(self,origin,agent_id,workspace_id=None):
        if not origin: return
        self._cleanup()
        r=self.db.execute("SELECT workspace_id,expires FROM origin_locks WHERE origin=?",(origin,)).fetchone()
        if r and r["workspace_id"]!=workspace_id and (not r["expires"] or r["expires"]>time.time()):
            owner=self.db.execute("SELECT agent_id,state FROM workspaces WHERE id=?",(r[0],)).fetchone()
            if owner and owner["state"] in ("active","human") and owner["agent_id"]!=agent_id:
                raise UACFError("origin_locked_by_other_workspace")
    def _enqueue(self,workspace_id,payload):
        if payload.get("kind")=="execute":
            n=self.db.execute("SELECT COUNT(*) FROM commands WHERE workspace_id=? AND status='queued'",(workspace_id,)).fetchone()[0]
            if n>=MAX_QUEUED_COMMANDS: raise UACFError("rate_limited")
        cid="cmd-"+uuid.uuid4().hex[:16]; payload=dict(payload); payload.setdefault("command_id",cid)
        self.db.execute("INSERT INTO commands VALUES(?,?,?,?,?,?)",(cid,workspace_id,json.dumps(payload),"queued",None,time.time())); return payload
    # ---- workspaces / claims ----
    @_locked
    def create_workspace(self,token,conversation_id,tab_ids,urls=None):
        p=self._agent(token); tab_ids=_tab_ids(tab_ids); conversation_id=_conv(conversation_id)
        if not self._auto(): raise UACFError("human_approval_required")
        origins=sorted({o for o in (_origin(u) for u in (urls or [])) if o})
        for o in origins: self._check_origin_lock(o,p["id"])
        with self._tx():
            for t in tab_ids:
                if self.db.execute("SELECT 1 FROM tab_locks WHERE tab_id=?",(t,)).fetchone(): raise UACFError("tab_already_assigned")
            wid=self._new_ws(p["id"],conversation_id,tab_ids,origins)
            for t in tab_ids: self.db.execute("INSERT INTO tab_locks VALUES(?,?)",(t,wid))
        self._audit(p["id"],"workspace_created_auto",{"workspace_id":wid,"tab_ids":tab_ids})
        self._enqueue(wid,{"kind":"assign_workspace","workspace_id":wid,"agent_id":p["id"],"conversation_id":conversation_id,"tab_ids":tab_ids,"epoch":1})
        return self._ws(wid)
    @_locked
    def request_claim(self,token,conversation_id,tab_ids,urls=None):
        p=self._agent(token); tab_ids=_tab_ids(tab_ids); self._cleanup(); conversation_id=_conv(conversation_id)
        urls=[u for u in (urls or []) if _valid_url(u)][:100]
        dup=self.db.execute("SELECT * FROM claim_requests WHERE agent_id=? AND conversation_id=? AND tab_ids=? AND state='pending'",(p["id"],conversation_id,json.dumps(tab_ids))).fetchone()
        if dup: return {"claim_id":dup["id"],"state":"pending","agent_id":p["id"],"tab_ids":tab_ids,"deduped":True}
        if self.db.execute("SELECT COUNT(*) FROM claim_requests WHERE agent_id=? AND state='pending'",(p["id"],)).fetchone()[0]>=MAX_PENDING_CLAIMS: raise UACFError("rate_limited")
        cid="claim-"+uuid.uuid4().hex[:16]
        self.db.execute("INSERT INTO claim_requests VALUES(?,?,?,?,?,?,?,?)",(cid,p["id"],conversation_id,json.dumps(tab_ids),json.dumps(urls),"pending",None,time.time()))
        self._audit(p["id"],"claim_requested",{"claim_id":cid,"tab_ids":tab_ids})
        if self._auto():
            try:
                ws=self._approve_claim_row(cid,approver="uacf-policy")
                return {"claim_id":cid,"state":"approved","auto":True,"workspace":ws,"agent_id":p["id"],"tab_ids":tab_ids}
            except UACFError as e:
                if e.code=="tab_already_assigned":
                    self.db.execute("UPDATE claim_requests SET state='denied' WHERE id=? AND state='pending'",(cid,))
                    return {"claim_id":cid,"state":"denied","error":e.code,"agent_id":p["id"],"tab_ids":tab_ids}
        return {"claim_id":cid,"state":"pending","agent_id":p["id"],"tab_ids":tab_ids}
    @_locked
    def approve_claim(self,token,claim_id):
        p=self._human(token); return self._approve_claim_row(claim_id,approver=p["id"])
    def _approve_claim_row(self,claim_id,approver):
        self._cleanup()
        with self._tx():
            r=self.db.execute("SELECT * FROM claim_requests WHERE id=?",(claim_id,)).fetchone()
            if not r: raise UACFError("claim_not_found")
            if r["state"]!="pending": raise UACFError("claim_not_pending")
            if r["agent_id"]==approver: raise UACFError("self_approval_forbidden")
            if not self._agent_active_row(r["agent_id"]): raise UACFError("agent_not_active")
            tab_ids=_tab_ids(json.loads(r["tab_ids"])); urls=json.loads(r["urls"])
            claimed=sorted({o for o in (_origin(u) for u in urls) if o})
            self.db.execute("DELETE FROM tab_inventory WHERE seen<?",(time.time()-120,))
            inv_origins=sorted({o for o in (_origin(row[0]) for row in (self.db.execute("SELECT url FROM tab_inventory WHERE tab_id=?",(t,)).fetchone() for t in tab_ids) if row) if o})
            if inv_origins:
                if claimed and not set(inv_origins)<=set(claimed): raise UACFError("inventory_origin_mismatch")
                origins=sorted(set(inv_origins)|set(claimed)) if len(inv_origins)<len(tab_ids) else inv_origins
            else: origins=claimed
            for o in origins: self._check_origin_lock(o,r["agent_id"])
            owners=[]
            for t in tab_ids:
                lock=self.db.execute("SELECT workspace_id FROM tab_locks WHERE tab_id=?",(t,)).fetchone()
                if lock:
                    owner=self.db.execute("SELECT * FROM workspaces WHERE id=?",(lock[0],)).fetchone()
                    if owner and owner["state"] in ("active","human"):
                        if owner["state"]=="active" and owner["agent_id"]==r["agent_id"]: owners.append(owner["id"]); continue
                        raise UACFError("tab_already_assigned")
                    self.db.execute("DELETE FROM tab_locks WHERE tab_id=?",(t,))  # terminal/orphan lock only
            if owners and len(owners)==len(tab_ids) and len(set(owners))==1:
                wid=owners[0]
                self.db.execute("UPDATE claim_requests SET state='approved',workspace_id=? WHERE id=? AND state='pending'",(wid,claim_id))
                self._audit(approver,"claim_reused",{"claim_id":claim_id,"workspace_id":wid}); return self._ws(wid)
            if owners: raise UACFError("tab_already_assigned")  # partial reuse: all-or-nothing
            wid=self._new_ws(r["agent_id"],r["conversation_id"],tab_ids,origins)
            for t in tab_ids: self.db.execute("INSERT INTO tab_locks VALUES(?,?)",(t,wid))
            cur=self.db.execute("UPDATE claim_requests SET state='approved',workspace_id=? WHERE id=? AND state='pending'",(wid,claim_id))
            if not cur.rowcount: raise UACFError("claim_not_pending")
        self._audit(approver,"claim_approved",{"claim_id":claim_id,"workspace_id":wid})
        self._enqueue(wid,{"kind":"assign_workspace","workspace_id":wid,"agent_id":r["agent_id"],"conversation_id":r["conversation_id"],"tab_ids":tab_ids,"epoch":1})
        return self._ws(wid)
    @_locked
    def deny_claim(self,token,claim_id):
        p=self._human(token)
        cur=self.db.execute("UPDATE claim_requests SET state='denied' WHERE id=? AND state='pending'",(claim_id,))
        if not cur.rowcount: raise UACFError("claim_not_pending")
        self._audit(p["id"],"claim_denied",{"claim_id":claim_id}); return {"claim_id":claim_id,"state":"denied"}
    @_locked
    def pending_claims(self,token):
        self._human(token); self._cleanup()
        return [dict(r) for r in self.db.execute("SELECT * FROM claim_requests WHERE state='pending' ORDER BY created")]
    @_locked
    def open_workspace(self,token,conversation_id,url):
        p=self._agent(token); conversation_id=_conv(conversation_id)
        if not _valid_url(url): raise UACFError("bad_url")
        self._check_origin_lock(_origin(url),p["id"])
        wid=self._new_ws(p["id"],conversation_id,[],[_origin(url)])
        self._audit(p["id"],"open_workspace",{"workspace_id":wid,"origin":_origin(url)})
        cmd=self._enqueue(wid,{"kind":"open_workspace","workspace_id":wid,"agent_id":p["id"],"conversation_id":conversation_id,"url":url,"epoch":1})
        return {"workspace":self._ws(wid),"command_id":cmd["command_id"]}
    @_locked
    def claim_status(self,token,claim_id):
        p=self.auth(token); self._cleanup()
        if p["actor_type"]=="human" and "human" not in p["scopes"]: raise UACFError("human_only")
        if p["actor_type"] not in ("agent","human"): raise UACFError("human_only")
        r=self.db.execute("SELECT * FROM claim_requests WHERE id=?",(claim_id,)).fetchone()
        if not r: raise UACFError("claim_not_found")
        if p["actor_type"]=="agent" and r["agent_id"]!=p["id"]: raise UACFError("not_workspace_owner")
        d=dict(r); d["tab_ids"]=json.loads(d["tab_ids"]); d["urls"]=json.loads(d["urls"])
        if d.get("workspace_id"):
            try: d["workspace"]=self._ws(d["workspace_id"])
            except UACFError: pass
        return d
    @_locked
    def list_workspaces(self,token):
        p=self.auth(token)
        if p["actor_type"]=="human":
            if "human" not in p["scopes"]: raise UACFError("human_only")
            rows=self.db.execute("SELECT * FROM workspaces ORDER BY created").fetchall()
        elif p["actor_type"]=="agent":
            if "browser" not in p["scopes"]: raise UACFError("agent_browser_scope_required")
            rows=self.db.execute("SELECT * FROM workspaces WHERE agent_id=? ORDER BY created",(p["id"],)).fetchall()
        else: raise UACFError("human_only")
        out=[]
        for r in rows:
            d=dict(r); d["tab_ids"]=json.loads(d["tab_ids"]); d["origins"]=json.loads(d["origins"]); out.append(d)
        return out
    # ---- intents (watcher) ----
    @_locked
    def register_intent(self,token,url,agent_id=None,conversation_id="auto"):
        p=self.auth(token); self._cleanup(); conversation_id=_conv(conversation_id)
        if not _valid_url(url) or ".invalid" in url: raise UACFError("bad_url")
        if p["actor_type"]!="watcher" or set(p["scopes"])!={"intent"}: raise UACFError("watcher_only")
        target=agent_id
        if not target: raise UACFError("agent_required")
        if not self._agent_active_row(target): raise UACFError("agent_not_found")
        norm=_norm_url(url)
        dup=self.db.execute("SELECT * FROM intents WHERE agent_id=? AND url=? AND state='pending'",(target,norm)).fetchone()
        if dup: return {"intent_id":dup["id"],"agent_id":target,"url":norm,"state":"pending","deduped":True}
        if self.db.execute("SELECT COUNT(*) FROM intents WHERE agent_id=? AND state='pending'",(target,)).fetchone()[0]>=MAX_PENDING_INTENTS: raise UACFError("rate_limited")
        iid="intent-"+uuid.uuid4().hex[:16]
        self.db.execute("INSERT INTO intents VALUES(?,?,?,?,?,?,?)",(iid,target,conversation_id,norm,"pending",None,time.time()))
        self._audit(p["id"],"intent_registered",{"intent_id":iid,"agent_id":target,"origin":_origin(url)})
        return {"intent_id":iid,"agent_id":target,"url":norm,"state":"pending"}
    def _match_intent(self,tab_id,url):
        self._cleanup()
        if not _is_tab(tab_id) or not _valid_url(url): return None
        if self.db.execute("SELECT 1 FROM tab_locks WHERE tab_id=?",(tab_id,)).fetchone(): return None
        norm=_norm_url(url)
        match=self.db.execute("SELECT * FROM intents WHERE state='pending' AND url=? ORDER BY created LIMIT 1",(norm,)).fetchone()
        if not match: return None
        if not self._agent_active_row(match["agent_id"]):
            self.db.execute("UPDATE intents SET state='expired' WHERE id=? AND state='pending'",(match["id"],)); return None
        try: self._check_origin_lock(_origin(url),match["agent_id"])
        except UACFError: return None
        with self._tx():
            if self.db.execute("SELECT 1 FROM tab_locks WHERE tab_id=?",(tab_id,)).fetchone(): return None
            cur=self.db.execute("UPDATE intents SET state='matched',tab_id=? WHERE id=? AND state='pending'",(tab_id,match["id"]))
            if not cur.rowcount: return None
            wid=self._new_ws(match["agent_id"],match["conversation_id"],[tab_id],[_origin(url)])
            self.db.execute("INSERT INTO tab_locks VALUES(?,?)",(tab_id,wid))
        self._audit("uacf-router","intent_matched",{"intent_id":match["id"],"agent_id":match["agent_id"],"workspace_id":wid,"tab_id":tab_id})
        self._enqueue(wid,{"kind":"assign_workspace","workspace_id":wid,"agent_id":match["agent_id"],"conversation_id":match["conversation_id"],"tab_ids":[tab_id],"epoch":1})
        return self._ws(wid)
    # ---- inventory / status ----
    @_locked
    def record_inventory(self,tabs):
        if not isinstance(tabs,(list,tuple)): raise UACFError("bad_inventory")
        now=time.time()
        with self._tx():
            for t in list(tabs)[:500]:
                if isinstance(t,dict) and _is_tab(t.get("id")):
                    gid=t.get("groupId"); gid=gid if isinstance(gid,int) and not isinstance(gid,bool) else -1
                    raw=str(t.get("url",""))[:500]
                    try:
                        _u=urlparse(raw); clean=_u._replace(query="",fragment="").geturl() if _u.scheme else raw.split("?")[0].split("#")[0]
                    except Exception: clean=raw.split("?")[0].split("#")[0]
                    owner=t.get("owner") or t.get("agent_id") or t.get("workspace_id")
                    owner=str(owner)[:200] if owner is not None else None
                    self.db.execute("INSERT INTO tab_inventory(tab_id,url,title,group_id,seen,owner) VALUES(?,?,?,?,?,?) ON CONFLICT(tab_id) DO UPDATE SET url=excluded.url,title=excluded.title,group_id=excluded.group_id,seen=excluded.seen,owner=COALESCE(excluded.owner,tab_inventory.owner)",(t["id"],clean[:500],str(t.get("title",""))[:200],gid,now,owner))
    @_locked
    def inventory(self,token):
        _p=self.auth(token)
        if _p["actor_type"]=="agent": self._agent(token)
        else: self._human(token)
        self._cleanup()
        return [dict(r) for r in self.db.execute("SELECT * FROM tab_inventory ORDER BY tab_id LIMIT 500")]
    @_locked
    def status(self,token,workspace_id=None):
        if not workspace_id: return self.list_workspaces(token)
        p=self.auth(token); ws=self._ws(workspace_id)
        if p["actor_type"]=="agent" and ws["agent_id"]!=p["id"]: raise UACFError("not_workspace_owner")
        if p["actor_type"]=="human" and "human" not in p["scopes"]: raise UACFError("human_only")
        if p["actor_type"] not in ("agent","human"): raise UACFError("human_only")
        return ws
    @_locked
    def command_status(self,token,command_id):
        p=self.auth(token); r=self.db.execute("SELECT * FROM commands WHERE id=?",(command_id,)).fetchone()
        if not r: raise UACFError("command_not_found")
        ws=self._ws(r["workspace_id"])
        if p["actor_type"]=="agent" and ws["agent_id"]!=p["id"]: raise UACFError("not_workspace_owner")
        if p["actor_type"]=="human" and "human" not in p["scopes"]: raise UACFError("human_only")
        if p["actor_type"] not in ("agent","human"): raise UACFError("human_only")
        d=dict(r); d["result"]=json.loads(d["result"]) if d["result"] else None; d.pop("payload",None); return d
    # ---- extension channel (native host, allowlisted extension id) ----
    @_locked
    def extension_event(self,msg):
        if not isinstance(msg,dict): return None
        kind=msg.get("kind"); wid=msg.get("workspace_id") or (msg.get("workspace") or {}).get("workspace_id") if isinstance(msg.get("workspace"),dict) else msg.get("workspace_id")
        if kind=="tab_seen":
            return self._match_intent(msg.get("tab_id"),msg.get("url"))
        if kind=="tab_removed" and wid and _is_tab(msg.get("tab_id")):
            try: ws=self._ws(wid)
            except UACFError: return None
            tabs=[t for t in ws["tab_ids"] if t!=msg["tab_id"]]
            with self._tx():
                self.db.execute("UPDATE workspaces SET tab_ids=? WHERE id=?",(json.dumps(tabs),wid))
                self.db.execute("DELETE FROM tab_locks WHERE tab_id=? AND workspace_id=?",(msg["tab_id"],wid))
            self._audit("extension","tab_removed",{"workspace_id":wid,"tab_id":msg["tab_id"]}); return None
        if kind=="assigned" and wid:
            wsmsg=msg.get("workspace") or {}
            try: tabs=_tab_ids(wsmsg.get("tab_ids")); ws=self._ws(wid)
            except UACFError: return None
            if ws["state"]!="active": return None
            if len([t for t in tabs if t not in ws["tab_ids"]])>1: return None
            with self._tx():
                for t in tabs:
                    lock=self.db.execute("SELECT workspace_id FROM tab_locks WHERE tab_id=?",(t,)).fetchone()
                    if lock and lock[0]!=wid:
                        owner=self.db.execute("SELECT state FROM workspaces WHERE id=?",(lock[0],)).fetchone()
                        if owner and owner["state"] in ("active","human"): raise UACFError("tab_already_assigned")
                        self.db.execute("DELETE FROM tab_locks WHERE tab_id=?",(t,))
                for t in ws["tab_ids"]:
                    if t not in tabs: self.db.execute("DELETE FROM tab_locks WHERE tab_id=? AND workspace_id=?",(t,wid))
                for t in tabs: self.db.execute("INSERT OR REPLACE INTO tab_locks VALUES(?,?)",(t,wid))
                self.db.execute("UPDATE workspaces SET tab_ids=?,last_action=? WHERE id=?",(json.dumps(tabs),time.time(),wid))
            self._audit("extension","assigned",{"workspace_id":wid,"tab_ids":tabs}); return None
        if kind=="risky_blocked" and wid:
            # Extension DOM fence blocked a command: record the pending
            # request with the authoritative category/fingerprint/label.
            try: ws=self._ws(wid)
            except UACFError: return None
            tab_id=msg.get("tab_id"); action=msg.get("action"); category=msg.get("risk_category")
            if ws["state"]!="active" or not _is_tab(tab_id) or tab_id not in ws["tab_ids"]: return None
            if msg.get("epoch")!=ws["epoch"]: return None
            if action not in ACTIONS or category not in RISKY: return None
            fingerprint=msg.get("fingerprint")
            fingerprint=fingerprint[:128] if isinstance(fingerprint,str) and fingerprint else None
            label=msg.get("label")
            label=re.sub(r"[\x00-\x1f\x7f]"," ",label).strip()[:120] if isinstance(label,str) and label.strip() else None
            ref=msg.get("ref") if isinstance(msg.get("ref"),int) and not isinstance(msg.get("ref"),bool) and msg.get("ref")>=0 else None
            params={}
            cid=msg.get("command_id")
            if isinstance(cid,str):
                row=self.db.execute("SELECT payload FROM commands WHERE id=? AND workspace_id=?",(cid,wid)).fetchone()
                if row:
                    try: params=json.loads(row[0]).get("params") or {}
                    except Exception: params={}
            ph=self._params_hash(action,tab_id,params)
            if self._denied_recently(wid,tab_id,action,ph): return None
            try:
                return self._create_risky_request(ws,tab_id,action,category,ph,label,"extension",ref=ref,fingerprint=fingerprint)
            except UACFError:
                return None
        if kind not in ("human","revoked","released") or not wid: return None
        try: ws=self._ws(wid)
        except UACFError: return None
        epoch_in=msg.get("epoch")
        if not isinstance(epoch_in,int) or isinstance(epoch_in,bool): return None
        if epoch_in==ws["epoch"] and ws["state"]==kind: return None  # idempotent replay
        if ws["state"] in ("revoked","released"): return None  # terminal
        if kind=="human" and ws["state"]!="active": return None
        if epoch_in!=ws["epoch"]+1: return None  # only next epoch, no jumps/replays
        epoch=epoch_in
        with self._tx():
            self.db.execute("UPDATE workspaces SET state=?,epoch=? WHERE id=?",(kind,epoch,wid))
            self.db.execute("UPDATE risky_requests SET state='expired' WHERE workspace_id=? AND state IN ('pending','approved')",(wid,))
            if kind in ("revoked","released"):
                self.db.execute("DELETE FROM tab_locks WHERE workspace_id=?",(wid,))
                self.db.execute("DELETE FROM origin_locks WHERE workspace_id=?",(wid,))
                self.db.execute("UPDATE commands SET status='cancelled' WHERE workspace_id=? AND status='queued'",(wid,))
            if kind=="human":
                self.db.execute("DELETE FROM origin_locks WHERE workspace_id=?",(wid,))
        self._audit("extension-human",kind,{"workspace_id":wid,"epoch":epoch}); return None
    # ---- risky approval requests (pending queue for the human) ----
    # A risky action the human has not approved becomes a pending request
    # (created at broker denial, or reported by the extension when its DOM
    # fence blocks). Approval is one-use and bound to workspace+tab+epoch+
    # action+category+params_hash, plus the element fingerprint when the
    # extension reported it. The agent retries the identical command after
    # approval; approval itself executes nothing and stores no typed text
    # (params are hashed, label is capped, URL query is stripped).
    def _params_hash(self,action,tab_id,params):
        drop={"label","text_label","aria_label","name","title","element","target","snapshot_generation","ref"}
        canon={k:v for k,v in sorted((params or {}).items()) if k not in drop}
        return hashlib.sha256(json.dumps([action,tab_id,canon],sort_keys=True,default=str).encode()).hexdigest()
    def _risky_label(self,params):
        for k in ("label","text_label","aria_label","name","title","element","target"):
            v=(params or {}).get(k)
            if isinstance(v,str) and v.strip(): return re.sub(r"[\x00-\x1f\x7f]"," ",v).strip()[:120]
        return None
    def _risky_public(self,row):
        d=dict(row); d.pop("params_hash",None); return d
    def _create_risky_request(self,ws,tab_id,action,category,params_hash,label,label_source,ref=None,fingerprint=None,origin=None):
        now=time.time(); self._cleanup()
        dup=self.db.execute("SELECT * FROM risky_requests WHERE workspace_id=? AND tab_id=? AND epoch=? AND action=? AND risk_category=? AND params_hash=? AND state='pending'",(ws["id"],tab_id,ws["epoch"],action,category,params_hash)).fetchone()
        if dup:
            # Extension report upgrades an agent-labelled request with the
            # authoritative fingerprint/label for the same command.
            if fingerprint and not dup["fingerprint"]:
                self.db.execute("UPDATE risky_requests SET fingerprint=?,label=?,label_source='extension',ref=? WHERE id=?",(fingerprint,label,ref,dup["id"]))
                dup=self.db.execute("SELECT * FROM risky_requests WHERE id=?",(dup["id"],)).fetchone()
            return self._risky_public(dup)
        if self.db.execute("SELECT COUNT(*) FROM risky_requests WHERE agent_id=? AND state='pending'",(ws["agent_id"],)).fetchone()[0]>=MAX_PENDING_RISKY: raise UACFError("rate_limited")
        rid="risky-"+uuid.uuid4().hex[:16]
        if origin is None:
            inv=self.db.execute("SELECT url FROM tab_inventory WHERE tab_id=?",(tab_id,)).fetchone()
            origin=_origin(inv[0]) if inv else (ws["origins"][0] if ws["origins"] else None)
        self.db.execute("INSERT INTO risky_requests VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (rid,ws["id"],ws["agent_id"],tab_id,ws["epoch"],action,category,ref,fingerprint,label,label_source,origin,params_hash,"pending",now,now+RISKY_REQUEST_TTL,None,None))
        self._audit(ws["agent_id"],"risky_requested",{"request_id":rid,"workspace_id":ws["id"],"tab_id":tab_id,"action":action,"risk":category,"label_source":label_source})
        return self._risky_public(self.db.execute("SELECT * FROM risky_requests WHERE id=?",(rid,)).fetchone())
    def _denied_recently(self,workspace_id,tab_id,action,params_hash):
        return self.db.execute("SELECT 1 FROM risky_requests WHERE workspace_id=? AND tab_id=? AND action=? AND params_hash=? AND state='denied' AND decided_at>? LIMIT 1",
            (workspace_id,tab_id,action,params_hash,time.time()-RISKY_DENY_COOLDOWN)).fetchone() is not None
    def _approved_risky_request(self,workspace_id,tab_id,epoch,action,params_hash,risk):
        rows=self.db.execute("SELECT * FROM risky_requests WHERE workspace_id=? AND tab_id=? AND epoch=? AND action=? AND params_hash=? AND state='approved' AND expires>? ORDER BY expires",
            (workspace_id,tab_id,epoch,action,params_hash,time.time())).fetchall()
        for r in rows:
            if risk is None or r["risk_category"]==risk: return r
        return None
    @_locked
    def pending_risky(self,token):
        self._human(token); self._cleanup()
        return [self._risky_public(r) for r in self.db.execute("SELECT * FROM risky_requests WHERE state='pending' ORDER BY created")]
    def _approve_risky_request_row(self,request_id,approver):
        self._cleanup()
        r=self.db.execute("SELECT * FROM risky_requests WHERE id=?",(request_id,)).fetchone()
        if not r: raise UACFError("risky_request_not_found")
        if r["state"]!="pending": raise UACFError("risky_request_not_pending")
        if r["agent_id"]==approver: raise UACFError("self_approval_forbidden")
        ws=self._ws(r["workspace_id"])
        if ws["state"]!="active" or ws["epoch"]!=r["epoch"]: raise UACFError("workspace_not_active")
        if not self._agent_active_row(ws["agent_id"]): raise UACFError("agent_not_active")
        now=time.time()
        cur=self.db.execute("UPDATE risky_requests SET state='approved',decided_by=?,decided_at=?,expires=? WHERE id=? AND state='pending'",(approver,now,now+RISKY_APPROVED_TTL,request_id))
        if not cur.rowcount: raise UACFError("risky_request_not_pending")
        self._audit(approver,"risky_request_approved",{"request_id":request_id,"workspace_id":r["workspace_id"],"risk":r["risk_category"]})
        return self._risky_public(self.db.execute("SELECT * FROM risky_requests WHERE id=?",(request_id,)).fetchone())
    @_locked
    def approve_risky_request(self,token,request_id):
        p=self._human(token); return self._approve_risky_request_row(request_id,p["id"])
    def _deny_risky_request_row(self,request_id,approver):
        self._cleanup()
        r=self.db.execute("SELECT * FROM risky_requests WHERE id=?",(request_id,)).fetchone()
        if not r: raise UACFError("risky_request_not_found")
        cur=self.db.execute("UPDATE risky_requests SET state='denied',decided_by=?,decided_at=? WHERE id=? AND state='pending'",(approver,time.time(),request_id))
        if not cur.rowcount: raise UACFError("risky_request_not_pending")
        self._audit(approver,"risky_request_denied",{"request_id":request_id,"workspace_id":r["workspace_id"],"risk":r["risk_category"]})
        return {"request_id":request_id,"state":"denied"}
    @_locked
    def deny_risky_request(self,token,request_id):
        p=self._human(token); return self._deny_risky_request_row(request_id,p["id"])
    @_locked
    def risky_request_status(self,token,request_id):
        p=self.auth(token); self._cleanup()
        if p["actor_type"] not in ("agent","human"): raise UACFError("human_only")
        if p["actor_type"]=="human" and "human" not in p["scopes"]: raise UACFError("human_only")
        r=self.db.execute("SELECT * FROM risky_requests WHERE id=?",(request_id,)).fetchone()
        if not r: raise UACFError("risky_request_not_found")
        if p["actor_type"]=="agent" and r["agent_id"]!=p["id"]: raise UACFError("not_workspace_owner")
        return self._risky_public(r)
    @_locked
    def extension_human_op(self,msg):
        if not isinstance(msg,dict): raise UACFError("bad_message")
        op=msg.get("op")
        if op=="pending_claims":
            self._cleanup()
            return {"claims":[dict(r) for r in self.db.execute("SELECT * FROM claim_requests WHERE state='pending' ORDER BY created")]}
        if op=="approve_claim":
            return {"workspace":self._approve_claim_row(msg.get("claim_id"),approver="extension-human")}
        if op=="deny_claim":
            cur=self.db.execute("UPDATE claim_requests SET state='denied' WHERE id=? AND state='pending'",(msg.get("claim_id"),))
            if not cur.rowcount: raise UACFError("claim_not_pending")
            self._audit("extension-human","claim_denied",{"claim_id":msg.get("claim_id")})
            return {"claim_id":msg.get("claim_id"),"state":"denied"}
        if op=="pending_risky":
            self._cleanup()
            return {"risky_requests":[self._risky_public(r) for r in self.db.execute("SELECT * FROM risky_requests WHERE state='pending' ORDER BY created")]}
        if op=="approve_risky_request":
            return {"risky_request":self._approve_risky_request_row(msg.get("request_id"),approver="extension-human")}
        if op=="deny_risky_request":
            return self._deny_risky_request_row(msg.get("request_id"),approver="extension-human")
        if op=="resume":
            ws=self._ws(msg.get("workspace_id"))
            if ws["state"]!="human": raise UACFError("not_in_human_control")
            epoch=ws["epoch"]+1
            self.db.execute("UPDATE workspaces SET state='active',epoch=? WHERE id=? AND state='human'",(epoch,ws["id"]))
            self._audit("extension-human","confirm_resume",{"workspace_id":ws["id"],"epoch":epoch})
            self._enqueue(ws["id"],{"kind":"resume","workspace_id":ws["id"],"agent_id":ws["agent_id"],"conversation_id":ws["conversation_id"],"tab_ids":ws["tab_ids"],"epoch":epoch})
            return {"workspace":self._ws(ws["id"])}
        raise UACFError("unknown_human_op")
    # ---- permits / commands ----
    def _derive_risk(self,action,params):
        if action in ("navigate","open_tab"):
            try: path=urlparse(str((params or {}).get("url",""))).path.lower()
            except Exception: path=""
            tokens=set(re.split(r"[^a-z]+",path))
            for name,words in _URL_RISK:
                if tokens & words: return name
            return None
        if action in ("click_ref","type_ref","press_key","select_ref"):
            text=" ".join(str((params or {}).get(k,"")) for k in ("label","text_label","aria_label","name","title","element","target"))
            # type_ref text is user content, not a label: only check label-ish keys above
            for name,pat in _RISK:
                if pat.search(text): return name
        return None
    @_locked
    def acquire_permit(self,token,workspace_id,tab_id,action,url=None,epoch=None):
        p=self._agent(token); ws=self._ws(workspace_id)
        if not isinstance(action,str) or action not in ACTIONS: raise UACFError("unknown_action")
        if ws["agent_id"]!=p["id"]: raise UACFError("not_workspace_owner")
        if ws["state"]=="human": raise UACFError("paused_by_human_wait_for_done_do_not_reclaim")
        if ws["state"]!="active": raise UACFError("workspace_not_active")
        if epoch is not None and (isinstance(epoch,bool) or epoch!=ws["epoch"]): raise UACFError("stale_epoch_fenced")
        if not _is_tab(tab_id) or tab_id not in ws["tab_ids"]: raise UACFError("tab_not_assigned_default_deny")
        lock=self.db.execute("SELECT workspace_id FROM tab_locks WHERE tab_id=?",(tab_id,)).fetchone()
        if not lock or lock[0]!=workspace_id: raise UACFError("tab_not_assigned_default_deny")
        self._cleanup()
        if action in MUTATING:
            inv=self.db.execute("SELECT url FROM tab_inventory WHERE tab_id=?",(tab_id,)).fetchone()
            source=_origin(inv[0]) if inv else None
            if action in ("navigate","open_tab"):
                dest=_origin(url) if url else None
                origins=[o for o in dict.fromkeys([source,dest]) if o]
            else:
                # params.url is ignored for non-navigation: source tab origin only
                origins=[source or (ws["origins"][0] if ws["origins"] else None)]
                origins=[o for o in origins if o]
            for origin in origins: self._check_origin_lock(origin,ws["agent_id"],workspace_id)
            for origin in origins:
                self.db.execute("INSERT OR REPLACE INTO origin_locks VALUES(?,?,?)",(origin,workspace_id,time.time()+ORIGIN_LOCK_TTL))
        nonce=secrets.token_urlsafe(24)
        self.db.execute("INSERT INTO permits VALUES(?,?,?,?,?,0,?)",(nonce,workspace_id,tab_id,ws["epoch"],action,time.time()+60))
        self.db.execute("UPDATE workspaces SET last_action=? WHERE id=?",(time.time(),workspace_id))
        self._audit(p["id"],"permit_issued",{"workspace_id":workspace_id,"tab_id":tab_id,"action":action,"epoch":ws["epoch"]})
        return {"permit":nonce,"epoch":ws["epoch"],"workspace_id":workspace_id,"tab_id":tab_id,"action":action}
    @_locked
    def consume_permit(self,permit_nonce):
        r=self.db.execute("SELECT * FROM permits WHERE nonce=?",(permit_nonce,)).fetchone()
        if not r: raise UACFError("permit_not_found")
        if r["used"]: raise UACFError("permit_already_used")
        if time.time()>r["expires"]: raise UACFError("permit_expired")
        ws=self._ws(r["workspace_id"])
        if ws["state"]!="active" or ws["epoch"]!=r["epoch"]: raise UACFError("stale_epoch_fenced")
        cur=self.db.execute("UPDATE permits SET used=1 WHERE nonce=? AND used=0",(permit_nonce,))
        if not cur.rowcount: raise UACFError("permit_already_used")
        return dict(r)
    @_locked
    def enqueue_command(self,token,workspace_id,tab_id,action,params=None):
        if params is None: params={}
        if not isinstance(params,dict) or len(json.dumps(params))>65536: raise UACFError("bad_params")
        params={k:v for k,v in params.items() if k not in ("risky_approved","risk_category")}
        if not isinstance(action,str) or action not in ACTIONS: raise UACFError("unknown_action")
        if not _is_tab(tab_id): raise UACFError("tab_not_assigned_default_deny")
        if action in ("navigate","open_tab") and not _valid_url(params.get("url")): raise UACFError("bad_url")
        risk=self._derive_risk(action,params)
        ph=self._params_hash(action,tab_id,params)
        ws=self._ws(workspace_id)
        approved_req=self._approved_risky_request(workspace_id,tab_id,ws["epoch"],action,ph,risk)
        legacy=None
        if risk and not approved_req:
            legacy=self.db.execute("SELECT * FROM risky_approvals WHERE workspace_id=? AND epoch=? AND used=0 AND expires>? AND tab_id=? AND action=? ORDER BY expires LIMIT 1",(workspace_id,ws["epoch"],time.time(),tab_id,risk)).fetchone()
        if not approved_req and not legacy:
            if self._denied_recently(workspace_id,tab_id,action,ph):
                raise UACFError("risky_denied_by_human")
            if risk:
                # Record a pending request for the sidepanel BEFORE raising,
                # so the human approves something concrete, not a category.
                origin=None
                if action in ("navigate","open_tab"):
                    u=urlparse(str(params.get("url",""))); origin=(_origin(params.get("url")) or "")+(u.path or "")
                req=self._create_risky_request(ws,tab_id,action,risk,ph,self._risky_label(params) or (params.get("url") if action in ("navigate","open_tab") else None),"agent",ref=params.get("ref") if isinstance(params.get("ref"),int) else None,origin=origin)
                self._audit("broker","risky_denied",{"workspace_id":workspace_id,"tab_id":tab_id,"action":action,"risk":risk,"request_id":req["id"]})
                raise UACFError("risky_action_requires_human_approval")
        permit=self.acquire_permit(token,workspace_id,tab_id,action,url=params.get("url") if action in ("navigate","open_tab") else None)
        self.consume_permit(permit["permit"]); epoch=permit["epoch"]
        risky_approved=False; risky_category=None; risky_fingerprint=None
        if approved_req:
            cur=self.db.execute("UPDATE risky_requests SET state='consumed' WHERE id=? AND state='approved' AND expires>?",(approved_req["id"],time.time()))
            if not cur.rowcount: raise UACFError("risky_action_requires_human_approval")
            risky_approved=True; risky_category=approved_req["risk_category"]; risky_fingerprint=approved_req["fingerprint"]
            self._audit("broker","risky_request_consumed",{"request_id":approved_req["id"],"workspace_id":workspace_id,"risk":risky_category})
        elif legacy:
            cur=self.db.execute("UPDATE risky_approvals SET used=1 WHERE id=? AND used=0",(legacy["id"],))
            if not cur.rowcount: raise UACFError("risky_action_requires_human_approval")
            risky_approved=True; risky_category=risk; risky_fingerprint=legacy["fingerprint"]
        payload={"kind":"execute","workspace_id":workspace_id,"tab_id":tab_id,"epoch":epoch,"action":action,"params":params,"risky_approved":risky_approved,"risky_category":risky_category,"risky_fingerprint":risky_fingerprint}
        payload=self._enqueue(workspace_id,payload)
        self._audit(self.auth(token)["id"],"command_enqueued",{"workspace_id":workspace_id,"command_id":payload["command_id"],"action":action,"risk":risk})
        return payload
    @_locked
    def next_commands(self):
        rows=self.db.execute("SELECT * FROM commands WHERE status='queued' ORDER BY created").fetchall(); out=[]
        for r in rows:
            payload=json.loads(r["payload"]); kind=payload.get("kind")
            if time.time()-r["created"]>COMMAND_TTL and kind=="execute":
                self.db.execute("UPDATE commands SET status='cancelled' WHERE id=? AND status='queued'",(r["id"],)); continue
            if kind=="execute":
                try: ws=self._ws(r["workspace_id"])
                except UACFError: ws=None
                lock=self.db.execute("SELECT workspace_id FROM tab_locks WHERE tab_id=?",(payload.get("tab_id"),)).fetchone()
                if not ws or ws["state"]!="active" or ws["epoch"]!=payload.get("epoch") or not lock or lock[0]!=r["workspace_id"] or not self._agent_active_row(ws["agent_id"]):
                    self.db.execute("UPDATE commands SET status='cancelled' WHERE id=? AND status='queued'",(r["id"],))
                    self._audit("broker","command_cancelled_stale",{"command_id":r["id"],"workspace_id":r["workspace_id"]}); continue
            cur=self.db.execute("UPDATE commands SET status='sent' WHERE id=? AND status='queued'",(r["id"],))
            if cur.rowcount: out.append(payload)
        return out
    @_locked
    def record_result(self,command_id,result):
        if not isinstance(result,dict): result={"result":result}
        cur=self.db.execute("UPDATE commands SET status='done',result=? WHERE id=? AND status='sent'",(json.dumps(result)[:262144],command_id))
        return {"recorded":bool(cur.rowcount)}
    # ---- human ops ----
    @_locked
    def takeover(self,token,workspace_id):
        p=self._human(token); ws=self._ws(workspace_id)
        if ws["state"]=="human": return ws
        if ws["state"]!="active": raise UACFError("workspace_not_active")
        with self._tx():
            self.db.execute("UPDATE workspaces SET state='human',epoch=epoch+1 WHERE id=? AND state='active'",(workspace_id,))
            self.db.execute("DELETE FROM origin_locks WHERE workspace_id=?",(workspace_id,))
            self.db.execute("UPDATE risky_requests SET state='expired' WHERE workspace_id=? AND state IN ('pending','approved')",(workspace_id,))
        self._audit(p["id"],"takeover",{"workspace_id":workspace_id,"epoch":ws["epoch"]+1})
        self._enqueue(workspace_id,{"kind":"takeover","workspace_id":workspace_id,"epoch":ws["epoch"]+1})
        return self._ws(workspace_id)
    @_locked
    def confirm_resume(self,token,workspace_id):
        p=self._human(token); ws=self._ws(workspace_id)
        if ws["state"]!="human": raise UACFError("not_in_human_control")
        epoch=ws["epoch"]+1
        self.db.execute("UPDATE workspaces SET state='active',epoch=? WHERE id=? AND state='human'",(epoch,workspace_id))
        self._audit(p["id"],"confirm_resume",{"workspace_id":workspace_id,"epoch":epoch})
        self._enqueue(workspace_id,{"kind":"resume","workspace_id":workspace_id,"agent_id":ws["agent_id"],"conversation_id":ws["conversation_id"],"tab_ids":ws["tab_ids"],"epoch":epoch})
        return self._ws(workspace_id)
    @_locked
    def emergency_revoke(self,token,workspace_id):
        p=self._human(token); ws=self._ws(workspace_id)
        if ws["state"]=="revoked": return ws
        if ws["state"]=="released": raise UACFError("workspace_not_active")
        with self._tx():
            self.db.execute("UPDATE workspaces SET state='revoked',epoch=epoch+1 WHERE id=?",(workspace_id,))
            self.db.execute("DELETE FROM tab_locks WHERE workspace_id=?",(workspace_id,))
            self.db.execute("DELETE FROM origin_locks WHERE workspace_id=?",(workspace_id,))
            self.db.execute("UPDATE commands SET status='cancelled' WHERE workspace_id=? AND status='queued' AND payload LIKE '%\"execute\"%'",(workspace_id,))
            self.db.execute("UPDATE risky_requests SET state='expired' WHERE workspace_id=? AND state IN ('pending','approved')",(workspace_id,))
        self._audit(p["id"],"emergency_revoke",{"workspace_id":workspace_id})
        self._enqueue(workspace_id,{"kind":"revoke","workspace_id":workspace_id})
        return self._ws(workspace_id)
    @_locked
    def approve_risky(self,token,workspace_id,action,tab_id=None):
        p=self._human(token); ws=self._ws(workspace_id)
        if ws["agent_id"]==p["id"]: raise UACFError("self_approval_forbidden")
        if ws["state"]!="active": raise UACFError("workspace_not_active")
        if not self._agent_active_row(ws["agent_id"]): raise UACFError("agent_not_active")
        if not isinstance(action,str) or action not in RISKY: raise UACFError("unknown_action")
        if not _is_tab(tab_id) or tab_id not in ws["tab_ids"]: raise UACFError("tab_not_assigned_default_deny")
        dup=self.db.execute("SELECT id FROM risky_approvals WHERE workspace_id=? AND tab_id=? AND action=? AND epoch=? AND used=0 AND expires>? ORDER BY expires LIMIT 1",(workspace_id,tab_id,action,ws["epoch"],time.time())).fetchone()
        if dup: return {"approved":True,"workspace_id":workspace_id,"action":action,"tab_id":tab_id,"approval_id":dup[0],"expires_in":RISKY_TTL,"deduped":True}
        if self.db.execute("SELECT COUNT(*) FROM risky_approvals WHERE approver=? AND used=0 AND expires>?",(p["id"],time.time())).fetchone()[0]>=MAX_PENDING_RISKY: raise UACFError("rate_limited")
        aid="risk-"+uuid.uuid4().hex[:16]
        self.db.execute("INSERT INTO risky_approvals(id,workspace_id,tab_id,action,epoch,approver,used,expires,fingerprint) VALUES(?,?,?,?,?,?,0,?,NULL)",(aid,workspace_id,tab_id,action,ws["epoch"],p["id"],time.time()+RISKY_TTL))
        self._audit(p["id"],"risky_approved",{"workspace_id":workspace_id,"action":action,"tab_id":tab_id,"approval_id":aid})
        return {"approved":True,"workspace_id":workspace_id,"action":action,"tab_id":tab_id,"approval_id":aid,"expires_in":RISKY_TTL}
    @_locked
    def release(self,token,workspace_id):
        p=self.auth(token); ws=self._ws(workspace_id)
        if p["actor_type"]=="agent" and ws["agent_id"]!=p["id"]: raise UACFError("not_workspace_owner")
        if p["actor_type"]=="human" and "human" not in p["scopes"]: raise UACFError("human_only")
        if p["actor_type"] not in ("agent","human"): raise UACFError("human_only")
        if p["actor_type"]=="agent" and ws["state"]=="human": raise UACFError("paused_by_human_wait_for_done_do_not_reclaim")
        if ws["state"] in ("revoked","released"): return ws
        with self._tx():
            self.db.execute("UPDATE workspaces SET state='released',epoch=epoch+1 WHERE id=?",(workspace_id,))
            self.db.execute("DELETE FROM tab_locks WHERE workspace_id=?",(workspace_id,))
            self.db.execute("DELETE FROM origin_locks WHERE workspace_id=?",(workspace_id,))
        self._audit(p["id"],"released",{"workspace_id":workspace_id})
        self._enqueue(workspace_id,{"kind":"release","workspace_id":workspace_id})
        return self._ws(workspace_id)
