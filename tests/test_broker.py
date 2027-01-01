import os, stat, tempfile, unittest
os.environ.pop("UACF_AUTO_APPROVE",None)
from broker.core import Broker, UACFError
class T(unittest.TestCase):
    def setUp(self):
        os.environ.pop("UACF_AUTO_APPROVE",None)
        self.b=Broker(":memory:")
        self.a=self.b.register("claude-a"); self.a2=self.b.register("claude-b")
        self.h=self.b.register("marcus","human"); self.w=self.b.register("uacf-watcher","watcher",("intent",))
    def claim(self,tok=None,tab=101,conv="c1"):
        c=self.b.request_claim(tok or self.a,conv,[tab],["https://bank.example/"])
        self.assertEqual(c["state"],"pending")
        return self.b.approve_claim(self.h,c["claim_id"])
    def test_direct_workspace_gated(self):
        with self.assertRaises(UACFError) as e: self.b.create_workspace(self.a,"c",[1])
        self.assertEqual(e.exception.code,"human_approval_required")
    def test_auto_approve_opt_in_only_and_human_tab_safe(self):
        ws=self.claim(); self.b.takeover(self.h,ws["id"])
        os.environ["UACF_AUTO_APPROVE"]="1"
        try:
            r=self.b.request_claim(self.a2,"c2",[101],["https://bank.example/"])
            self.assertEqual(r["state"],"denied")
            self.assertEqual(self.b._ws(ws["id"])["state"],"human")
        finally: os.environ.pop("UACF_AUTO_APPROVE",None)
    def test_wildcard_rejected_exact_intent_only(self):
        with self.assertRaises(UACFError): self.b.register_intent(self.a,"https://uacf-wildcard.invalid/")
        self.b.register_intent(self.w,"https://example.com/a?x=1",agent_id="claude-a")
        self.assertIsNone(self.b.extension_event({"kind":"tab_seen","tab_id":9,"url":"https://example.com/a?x=2"}))
        ws=self.b.extension_event({"kind":"tab_seen","tab_id":9,"url":"https://example.com/a?x=1"})
        self.assertEqual(ws["agent_id"],"claude-a")
    def test_unknown_and_risky_gate_and_approval_consumed(self):
        ws=self.claim()
        with self.assertRaises(UACFError): self.b.enqueue_command(self.a,ws["id"],101,"nope",{})
        with self.assertRaises(UACFError) as e: self.b.enqueue_command(self.a,ws["id"],101,"click_ref",{"ref":1,"label":"Pay now"})
        self.assertEqual(e.exception.code,"risky_action_requires_human_approval")
        self.b.approve_risky(self.h,ws["id"],"pay",tab_id=101)
        cmd=self.b.enqueue_command(self.a,ws["id"],101,"click_ref",{"ref":1,"label":"Pay now"})
        self.assertTrue(cmd["risky_approved"])
        with self.assertRaises(UACFError): self.b.enqueue_command(self.a,ws["id"],101,"click_ref",{"ref":1,"label":"Pay now"})
    def test_queued_cancelled_after_revoke_and_takeover(self):
        ws=self.claim(); cmd=self.b.enqueue_command(self.a,ws["id"],101,"navigate",{"url":"https://evil.example/"})
        self.b.emergency_revoke(self.h,ws["id"])
        kinds=[c["kind"] for c in self.b.next_commands()]
        self.assertNotIn("execute",kinds); self.assertIn("revoke",kinds)
        self.assertEqual(self.b.command_status(self.h,cmd["command_id"])["status"],"cancelled")
    def test_assigned_no_steal_revoked_terminal(self):
        ws=self.claim(); ws2=self.claim(self.a2,202,"c2")
        with self.assertRaises(UACFError):
            self.b.extension_event({"kind":"assigned","workspace":{"workspace_id":ws2["id"],"tab_ids":[101]}})
        self.b.emergency_revoke(self.h,ws["id"])
        self.b.extension_event({"kind":"human","workspace_id":ws["id"],"epoch":99})
        self.assertEqual(self.b._ws(ws["id"])["state"],"revoked")
        with self.assertRaises(UACFError): self.b.extension_human_op({"op":"resume","workspace_id":ws["id"]})
    def test_origin_exact_agent_only(self):
        ws=self.claim(); ws2=self.claim(self.a2,202,"c2")
        self.b.acquire_permit(self.a,ws["id"],101,"navigate",url="https://same.example/x")
        with self.assertRaises(UACFError) as e: self.b.acquire_permit(self.a2,ws2["id"],202,"navigate",url="https://same.example/y")
        self.assertEqual(e.exception.code,"origin_locked_by_other_workspace")
    def test_scope_reserved_revoke_rotate(self):
        with self.assertRaises(UACFError) as e: self.b.register("noscope","agent",("intent",))
        self.assertEqual(e.exception.code,"intent_scope_watcher_only")
        with self.assertRaises(UACFError): self.b.register("uacf-policy")
        self.b.revoke_principal(self.h,"claude-b")
        with self.assertRaises(UACFError): self.b.auth(self.a2)
        tok=self.b.rotate_token(self.h,"claude-b"); self.assertEqual(self.b.auth(tok)["id"],"claude-b")
    def test_claim_dedupe_and_partial_reuse_denied(self):
        ws=self.claim()
        c1=self.b.request_claim(self.a,"cx",[101,303]); c2=self.b.request_claim(self.a,"cx",[101,303])
        self.assertEqual(c1["claim_id"],c2["claim_id"])
        with self.assertRaises(UACFError): self.b.approve_claim(self.h,c1["claim_id"])
    def test_record_result_first_wins(self):
        ws=self.claim(); cmd=self.b.enqueue_command(self.a,ws["id"],101,"read_snapshot",{})
        self.b.next_commands()
        self.assertTrue(self.b.record_result(cmd["command_id"],{"ok":True})["recorded"])
        self.assertFalse(self.b.record_result(cmd["command_id"],{"ok":False})["recorded"])
    def test_open_and_assigned(self):
        r=self.b.open_workspace(self.a,"c","https://example.com/")
        ws=r["workspace"]
        self.b.extension_event({"kind":"assigned","workspace":{"workspace_id":ws["id"],"tab_ids":[777]}})
        self.assertEqual(self.b._ws(ws["id"])["tab_ids"],[777])
        cmd=self.b.enqueue_command(self.a,ws["id"],777,"read_snapshot",{}); self.assertEqual(cmd["action"],"read_snapshot")
    def test_bad_inputs(self):
        for bad in ([0],[-1],["x"],[True],[]):
            with self.assertRaises(UACFError): self.b.request_claim(self.a,"c",bad)
        ws=self.claim()
        with self.assertRaises(UACFError): self.b.enqueue_command(self.a,ws["id"],101,"navigate",{"url":"file:///etc/passwd"})

class Loop3(unittest.TestCase):
    def setUp(self):
        os.environ.pop("UACF_AUTO_APPROVE",None)
        self.b=Broker(":memory:")
        self.a=self.b.register("claude-a"); self.a2=self.b.register("claude-b")
        self.h=self.b.register("marcus","human"); self.w=self.b.register("uacf-watcher","watcher",("intent",))
    def claim(self,tok=None,tab=101,conv="c1"):
        c=self.b.request_claim(tok or self.a,conv,[tab],["https://bank.example/"])
        self.assertEqual(c["state"],"pending")
        return self.b.approve_claim(self.h,c["claim_id"])
    def code(self,fn,*a,**k):
        with self.assertRaises(UACFError) as e: fn(*a,**k)
        return e.exception.code
    def test_risky_strip_named_approve_consumption(self):
        ws=self.claim()
        self.assertEqual(self.code(self.b.enqueue_command,self.a,ws["id"],101,"pay",{}),"unknown_action")
        self.assertEqual(self.code(self.b.approve_risky,self.h,ws["id"],"click_ref",tab_id=101),"unknown_action")
        self.assertEqual(self.code(self.b.approve_risky,self.h,ws["id"],"pay"),"tab_not_assigned_default_deny")
        self.assertEqual(self.code(self.b.approve_risky,self.h,ws["id"],"pay",tab_id=True),"tab_not_assigned_default_deny")
        self.b.approve_risky(self.h,ws["id"],"pay",tab_id=101)
        # approval for pay must not be consumed by a delete-risk click
        self.assertEqual(self.code(self.b.enqueue_command,self.a,ws["id"],101,"click_ref",{"label":"Delete"}),"risky_action_requires_human_approval")
        cmd=self.b.enqueue_command(self.a,ws["id"],101,"click_ref",{"label":"Pay now","risky_approved":True,"risk_category":"send"})
        self.assertTrue(cmd["risky_approved"]); self.assertNotIn("risky_approved",cmd["params"]); self.assertNotIn("risk_category",cmd["params"])
        # stripped risk_category alone does not gate a benign click
        cmd2=self.b.enqueue_command(self.a,ws["id"],101,"click_ref",{"label":"Open","risk_category":"pay","risky_approved":True})
        self.assertFalse(cmd2["risky_approved"]); self.assertNotIn("risk_category",cmd2["params"])
    def test_navigate_url_path_risk(self):
        ws=self.claim()
        for url,risk in [("https://example.com/account/delete","delete"),("https://example.com/pay-now","pay"),("https://example.com/send","send"),("https://example.com/password/reset","password")]:
            self.assertEqual(self.code(self.b.enqueue_command,self.a,ws["id"],101,"navigate",{"url":url}),"risky_action_requires_human_approval",url)
            self.b.approve_risky(self.h,ws["id"],risk,tab_id=101)
            self.assertTrue(self.b.enqueue_command(self.a,ws["id"],101,"navigate",{"url":url})["risky_approved"])
        self.assertEqual(self.code(self.b.enqueue_command,self.a,ws["id"],101,"open_tab",{"url":"https://example.com/delete"}),"risky_action_requires_human_approval")
        # risk word only in query does not gate
        self.assertFalse(self.b.enqueue_command(self.a,ws["id"],101,"navigate",{"url":"https://example.com/home?next=/delete"})["risky_approved"])
    def test_intent_watcher_only_reserved_match_recheck(self):
        self.assertEqual(self.code(self.b.register_intent,self.a,"https://example.com/x",agent_id="claude-a"),"watcher_only")
        self.assertEqual(self.code(self.b.register_intent,self.h,"https://example.com/x",agent_id="claude-a"),"watcher_only")
        b2=Broker(":memory:")
        self.assertEqual(self.code(b2.register,"uacf-watcher","agent"),"reserved_principal_id")
        self.assertEqual(self.code(b2.register,"w2","watcher",("browser",)),"watcher_intent_scope_only")
        # expired target at match time
        tok=b2.register("agent-x"); w=b2.register("uacf-watcher","watcher")
        b2.register_intent(w,"https://example.com/exp",agent_id="agent-x")
        b2.db.execute("UPDATE principals SET expires=0 WHERE id='agent-x'")
        self.assertIsNone(b2.extension_event({"kind":"tab_seen","tab_id":5,"url":"https://example.com/exp"}))
        self.assertEqual(b2.db.execute("SELECT state FROM intents").fetchone()[0],"expired")
        # revoked target: cascade expires intent, match denied
        self.b.register_intent(self.w,"https://example.com/rev",agent_id="claude-a")
        self.b.revoke_principal(self.h,"claude-a")
        self.assertIsNone(self.b.extension_event({"kind":"tab_seen","tab_id":6,"url":"https://example.com/rev"}))
    def test_claim_status_status_list(self):
        c=self.b.request_claim(self.a,"c1",[101],["https://bank.example/"])
        st=self.b.claim_status(self.a,c["claim_id"]); self.assertEqual(st["state"],"pending"); self.assertEqual(st["tab_ids"],[101])
        self.assertEqual(self.code(self.b.claim_status,self.a2,c["claim_id"]),"not_workspace_owner")
        self.assertEqual(self.code(self.b.claim_status,self.w,c["claim_id"]),"human_only")
        ws=self.b.approve_claim(self.h,c["claim_id"])
        self.assertEqual(self.b.claim_status(self.h,c["claim_id"])["workspace"]["id"],ws["id"])
        self.assertEqual(self.b.status(self.a,ws["id"])["id"],ws["id"])
        self.assertEqual([w["id"] for w in self.b.list_workspaces(self.a)],[ws["id"]])
        self.assertEqual(self.b.list_workspaces(self.a2),[])
        self.assertEqual([w["id"] for w in self.b.status(self.a)],[ws["id"]])
        self.assertEqual(self.code(self.b.claim_status,self.a,"claim-nope"),"claim_not_found")
    def test_origin_trailing_dot_and_params_url_ignored(self):
        ws=self.claim(); ws2=self.claim(self.a2,202,"c2")
        self.b.record_inventory([{"id":101,"url":"https://same.example./a?x=1"},{"id":202,"url":"https://same.example/b"}])
        self.b.acquire_permit(self.a,ws["id"],101,"click_ref")
        # params.url pointing elsewhere must not bypass source-origin lock
        self.assertEqual(self.code(self.b.enqueue_command,self.a2,ws2["id"],202,"click_ref",{"url":"https://free.example/"}),"origin_locked_by_other_workspace")
        # navigate checks source AND destination
        self.assertEqual(self.code(self.b.enqueue_command,self.a2,ws2["id"],202,"navigate",{"url":"https://free.example/"}),"origin_locked_by_other_workspace")
        ws3=self.claim(self.a2,303,"c3"); self.b.record_inventory([{"id":303,"url":"https://free.example/"}])
        self.assertEqual(self.code(self.b.enqueue_command,self.a2,ws3["id"],303,"navigate",{"url":"https://same.example./x"}),"origin_locked_by_other_workspace")
        self.assertEqual(self.code(self.b.open_workspace,self.a2,"c9","https://same.example./"),"origin_locked_by_other_workspace")
        c=self.b.request_claim(self.a2,"c10",[404],["https://same.example/"])
        self.assertEqual(self.code(self.b.approve_claim,self.h,c["claim_id"]),"origin_locked_by_other_workspace")
    def test_claim_inventory_mismatch_and_derive(self):
        self.b.record_inventory([{"id":555,"url":"https://evil.example/x?token=1"}])
        c=self.b.request_claim(self.a,"c1",[555],["https://bank.example/"])
        self.assertEqual(self.code(self.b.approve_claim,self.h,c["claim_id"]),"inventory_origin_mismatch")
        self.b.record_inventory([{"id":556,"url":"https://derive.example./p?q=1"}])
        c2=self.b.request_claim(self.a,"c2",[556])
        ws=self.b.approve_claim(self.h,c2["claim_id"]); self.assertEqual(ws["origins"],["https://derive.example"])
    def test_revoke_cascade_and_rotate_expiry(self):
        ws=self.claim(); cmd=self.b.enqueue_command(self.a,ws["id"],101,"read_snapshot",{})
        c=self.b.request_claim(self.a,"cx",[909])
        self.b.register_intent(self.w,"https://example.com/i",agent_id="claude-a")
        self.b.approve_risky(self.h,ws["id"],"pay",tab_id=101)
        self.b.revoke_principal(self.h,"claude-a")
        self.assertEqual(self.b.command_status(self.h,cmd["command_id"])["status"],"cancelled")
        self.assertEqual(self.b.claim_status(self.h,c["claim_id"])["state"],"expired")
        self.assertEqual(self.b.db.execute("SELECT state FROM intents").fetchone()[0],"expired")
        self.assertEqual(self.b.db.execute("SELECT expires FROM risky_approvals").fetchone()[0],0)
        self.assertNotIn("execute",[x["kind"] for x in self.b.next_commands()])
        tok=self.b.register("ttl-agent",ttl_seconds=60)
        self.b.db.execute("UPDATE principals SET expires=0 WHERE id='ttl-agent'")
        tok2=self.b.rotate_token(self.h,"ttl-agent"); self.assertEqual(self.b.auth(tok2)["id"],"ttl-agent")
        self.assertIsNone([p for p in self.b.list_principals() if p["id"]=="ttl-agent"][0]["expires"])
    def test_next_and_approve_recheck_principal_active(self):
        ws=self.claim(); cmd=self.b.enqueue_command(self.a,ws["id"],101,"read_snapshot",{})
        self.b.db.execute("UPDATE principals SET expires=0 WHERE id='claude-a'")
        self.assertNotIn("execute",[x["kind"] for x in self.b.next_commands()])
        self.assertEqual(self.b.command_status(self.h,cmd["command_id"])["status"],"cancelled")
        c=self.b.request_claim(self.a2,"c2",[202]); self.b.db.execute("UPDATE principals SET expires=0 WHERE id='claude-b'")
        self.assertEqual(self.code(self.b.approve_claim,self.h,c["claim_id"]),"agent_not_active")
        ws2=self.claim(self.a,303,"c3") if False else None
        b2=Broker(":memory:"); a=b2.register("a1"); h=b2.register("h1","human")
        cc=b2.request_claim(a,"c",[1]); w=b2.approve_claim(h,cc["claim_id"])
        b2.db.execute("UPDATE principals SET expires=0 WHERE id='a1'")
        self.assertEqual(self.code(b2.approve_risky,h,w["id"],"pay",tab_id=1),"agent_not_active")
    def test_agent_release_from_human_denied(self):
        ws=self.claim(); self.b.takeover(self.h,ws["id"])
        self.assertEqual(self.code(self.b.release,self.a,ws["id"]),"paused_by_human_wait_for_done_do_not_reclaim")
        self.assertEqual(self.b.release(self.h,ws["id"])["state"],"released")
    def test_human_scope_defaults(self):
        scopes={p["id"]:p["scopes"] for p in self.b.list_principals()}
        self.assertEqual(scopes["marcus"],["human"]); self.assertEqual(scopes["claude-a"],["browser"]); self.assertEqual(scopes["uacf-watcher"],["intent"])
        ws=self.claim(); fake=self.b.register("fake-human","human",("browser",))
        self.assertEqual(self.code(self.b.takeover,fake,ws["id"]),"human_only")
        self.assertEqual(self.code(self.b.register,"a-human","agent",("human",)),"human_scope_human_only")
    def test_inventory_strip_owner_validate(self):
        self.b.record_inventory([{"id":101,"url":"https://bank.example/path?token=secret#frag","title":"t","owner":"claude-a"},{"id":True,"url":"https://x.example/"}])
        self.b.record_inventory([{"id":101,"url":"https://bank.example/other?z=1"}])
        inv=self.b.inventory(self.a); self.assertEqual(len(inv),1)
        self.assertEqual(inv[0]["url"],"https://bank.example/other"); self.assertEqual(inv[0]["owner"],"claude-a")
        self.assertEqual(self.code(self.b.record_inventory,"nope"),"bad_inventory")
        self.assertEqual(self.code(self.b.record_inventory,None),"bad_inventory")
    def test_extension_epoch_strict_idempotent(self):
        ws=self.claim()
        self.b.extension_event({"kind":"human","workspace_id":ws["id"],"epoch":3}); self.assertEqual(self.b._ws(ws["id"])["state"],"active")
        self.b.extension_event({"kind":"human","workspace_id":ws["id"]}); self.assertEqual(self.b._ws(ws["id"])["state"],"active")
        self.b.extension_event({"kind":"human","workspace_id":ws["id"],"epoch":True}); self.assertEqual(self.b._ws(ws["id"])["state"],"active")
        self.b.extension_event({"kind":"human","workspace_id":ws["id"],"epoch":2}); self.assertEqual(self.b._ws(ws["id"])["state"],"human")
        self.b.extension_event({"kind":"human","workspace_id":ws["id"],"epoch":2}); self.assertEqual(self.b._ws(ws["id"])["epoch"],2)
        self.b.extension_event({"kind":"revoked","workspace_id":ws["id"],"epoch":3}); self.assertEqual(self.b._ws(ws["id"])["state"],"revoked")
        self.b.extension_event({"kind":"revoked","workspace_id":ws["id"],"epoch":3}); self.assertEqual(self.b._ws(ws["id"])["epoch"],3)
    def test_assigned_delta_at_most_one(self):
        r=self.b.open_workspace(self.a,"c","https://example.com/"); ws=r["workspace"]
        self.b.extension_event({"kind":"assigned","workspace":{"workspace_id":ws["id"],"tab_ids":[1,2]}}); self.assertEqual(self.b._ws(ws["id"])["tab_ids"],[])
        self.b.extension_event({"kind":"assigned","workspace":{"workspace_id":ws["id"],"tab_ids":[1]}}); self.assertEqual(self.b._ws(ws["id"])["tab_ids"],[1])
        self.b.extension_event({"kind":"assigned","workspace":{"workspace_id":ws["id"],"tab_ids":[1,2,3]}}); self.assertEqual(self.b._ws(ws["id"])["tab_ids"],[1])
        self.b.extension_event({"kind":"assigned","workspace":{"workspace_id":ws["id"],"tab_ids":[1,2]}}); self.assertEqual(self.b._ws(ws["id"])["tab_ids"],[1,2])
    def test_rate_caps(self):
        for i in range(20): self.b.request_claim(self.a,f"c{i}",[1000+i])
        self.assertEqual(self.code(self.b.request_claim,self.a,"cX",[9999]),"rate_limited")
        for i in range(20): self.b.register_intent(self.w,f"https://example.com/{i}",agent_id="claude-b")
        self.assertEqual(self.code(self.b.register_intent,self.w,"https://example.com/x",agent_id="claude-b"),"rate_limited")
        b2=Broker(":memory:"); a=b2.register("a1")
        for i in range(50): b2.open_workspace(a,f"c{i}","https://example.com/")
        self.assertEqual(self.code(b2.open_workspace,a,"cX","https://example.com/"),"rate_limited")
        ws=self.claim(self.a2,101,"cq"); self.b.next_commands()  # drain assign
        for i in range(200): self.b.enqueue_command(self.a2,ws["id"],101,"read_snapshot",{})
        self.assertEqual(self.code(self.b.enqueue_command,self.a2,ws["id"],101,"read_snapshot",{}),"rate_limited")
    @unittest.skipUnless(os.name=="posix","posix only")
    def test_db_perms(self):
        with tempfile.TemporaryDirectory() as d:
            sub=os.path.join(d,"uacf"); db=os.path.join(sub,"b.sqlite3"); Broker(db).db.close()
            self.assertEqual(stat.S_IMODE(os.stat(sub).st_mode),0o700)
            self.assertEqual(stat.S_IMODE(os.stat(db).st_mode),0o600)
    def test_conv_truncate_dedupe_and_bool_tab(self):
        conv="x"*250
        c1=self.b.request_claim(self.a,conv,[101]); c2=self.b.request_claim(self.a,conv+"y",[101])
        self.assertEqual(c1["claim_id"],c2["claim_id"])
        ws=self.b.approve_claim(self.h,c1["claim_id"]); self.assertEqual(len(ws["conversation_id"]),200)
        self.assertEqual(self.code(self.b.enqueue_command,self.a,ws["id"],True,"read_snapshot",{}),"tab_not_assigned_default_deny")
        self.assertEqual(self.code(self.b.acquire_permit,self.a,ws["id"],True,"read_snapshot"),"tab_not_assigned_default_deny")
        self.assertIsNone(self.b.extension_event({"kind":"tab_seen","tab_id":True,"url":"https://example.com/"}))
if __name__=="__main__": unittest.main()
