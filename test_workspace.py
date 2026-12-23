import http.client, json, unittest
from unittest import mock
from test_multiprovider import Cases, app

class WorkspaceTests(Cases):
    def rpc(self, method,path,obj=None,cookie=None,csrf=None,member=None,origin=True):
        headers={"Host":app.DOMAIN,"X-Forwarded-Proto":"https"}
        if origin:headers["Origin"]="https://"+app.DOMAIN
        if cookie:headers["Cookie"]=cookie
        if csrf:headers["X-Webmail-CSRF"]=csrf
        if member:headers["X-Webmail-Member"]=member
        if obj is not None:headers["Content-Type"]="application/json"
        c=http.client.HTTPConnection("127.0.0.1",self.srv.server_port,timeout=5)
        c.request(method,path,json.dumps(obj) if obj is not None else None,headers)
        r=c.getresponse(); data=r.read(); hdr=dict(r.getheaders()); c.close()
        return r.status,json.loads(data),hdr

    def initial(self):
        code,body,h=self.login("same@example.test","aliyun")
        self.assertEqual(code,200)
        legacy=h["Set-Cookie"].split(";",1)[0]
        code,info,h=self.rpc("POST","/api/workspace/start",cookie=legacy)
        self.assertEqual(code,200,(info,h))
        ws=h["Set-Cookie"].split(";",1)[0]
        self.assertEqual(len(info["members"]),1)
        return ws+"; "+legacy,info

    def test_workspace_legacy_and_two_isolated_browsers(self):
        one,a=self.initial(); two,b=self.initial()
        self.assertNotEqual(a["members"][0]["id"],b["members"][0]["id"])
        extra={"provider":"qq","email":"fixture@qq.com","password":"synthetic-password"}
        code,p,_=self.rpc("POST","/api/workspace/add",extra,one)
        self.assertEqual(code,403)
        code,a,_=self.rpc("POST","/api/workspace/add",extra,one,a["csrf"])
        self.assertEqual(code,200,a); self.assertEqual(len(a["members"]),2)
        added=a["members"][1]["id"]
        code,b,_=self.rpc("GET","/api/workspace",cookie=two)
        self.assertEqual(code,200);self.assertEqual(len(b["members"]),1)
        self.assertEqual(self.rpc("GET","/api/message?uid=7&uid_validity=3",cookie=two,member=added)[0],404)
        self.assertEqual(self.rpc("POST","/api/send",{"to":"receiver@test.invalid"},two,b["csrf"],added)[0],404)
        code,a2,_=self.rpc("POST","/api/workspace/remove",{"member_id":added},one,a["csrf"])
        self.assertEqual(code,200,a2);self.assertEqual(len(a2["members"]),1)
        self.assertEqual(self.rpc("GET","/api/message?uid=7&uid_validity=3",cookie=one,member=added)[0],404)
        self.assertEqual(self.rpc("GET","/api/workspace",cookie=two)[0],200)

    def test_unified_inbox_unique_member_and_uid_validity(self):
        one,a=self.initial()
        code,a,_=self.rpc("POST","/api/workspace/add",{"provider":"qq","email":"same@qq.com","password":"synthetic-password"},one,a["csrf"])
        self.assertEqual(code,200,a)
        class C:
            def select(self,folder,readonly=False):
                if not readonly:raise AssertionError("expected read-only")
                return "OK",[b"1"]
            def response(self,_):return "UIDVALIDITY",[b"12"]
            def fetch(self,*_):return "OK",[b"1 (UID 7)"]
        class Box:
            def __init__(self,provider,fp):self.provider,self.credential_fingerprint=provider,fp
            def run(self,fn):return fn(C(),{"inbox":"INBOX"})
        with app.db() as c: identities={m["email"]:app.workspace.identity(c,m["email"]) for m in a["members"]}
        with mock.patch.object(app,"mailbox_for",side_effect=lambda e: Box(*identities[e])), mock.patch.object(app,"fetch_headers",return_value=[{"uid":7,"date":"2026-12-23 12:30"}]):
            status,result,_=self.rpc("GET","/api/workspace/inbox?page=1",cookie=one)
        self.assertEqual(status,200,result)
        self.assertEqual({x["member_id"] for x in result["items"]},{m["id"] for m in a["members"]})
        self.assertTrue(all((x["uid"],x["uid_validity"])==(7,12) for x in result["items"]))
        self.assertFalse(result["has_more"])

    def test_stale_members_reclaim_slots_without_touching_other_workspace(self):
        one,a=self.initial(); two,b=self.initial()
        def add(cookie,info,address,secret="synthetic-password"):
            return self.rpc("POST","/api/workspace/add",{"provider":"qq","email":address,"password":secret},cookie,info["csrf"])
        addresses=[f"seat{x}@qq.com" for x in range(9)]
        for addr in addresses:
            code,a,_=add(one,a,addr)
            self.assertEqual(code,200,a)
        self.assertEqual(len(a["members"]),10)
        code,b,_=add(two,b,addresses[0]);self.assertEqual(code,200,b)
        self.assertEqual(self.login(addresses[0],"qq","synthetic-rotated-password")[0],200)
        code,current,_=self.rpc("GET","/api/workspace",cookie=one)
        self.assertEqual(code,200);self.assertEqual(len(current["members"]),9)
        code,a,_=add(one,current,"four@qq.com")
        self.assertEqual(code,200,a);self.assertEqual(len(a["members"]),10)
        with app.db() as c:
            wid1=app.workspace.digest(one.split("=",1)[1].split(";",1)[0])
            wid2=app.workspace.digest(two.split("=",1)[1].split(";",1)[0])
            self.assertIsNone(c.execute("SELECT 1 FROM browser_members WHERE wid=? AND email=?",(wid1,addresses[0])).fetchone())
            self.assertIsNotNone(c.execute("SELECT 1 FROM browser_members WHERE wid=? AND email=?",(wid2,addresses[0])).fetchone())
            self.assertEqual(c.execute("SELECT provider FROM provider_credentials WHERE email=?",(addresses[0],)).fetchone()["provider"],"qq")
        code,b,_=self.rpc("POST","/api/workspace/start",cookie=two)
        self.assertEqual(code,200,b);self.assertEqual(len(b["members"]),1)
        with app.db() as c:
            self.assertIsNone(c.execute("SELECT 1 FROM browser_members WHERE wid=? AND email=?",(wid2,addresses[0])).fetchone())
            self.assertIsNotNone(c.execute("SELECT 1 FROM provider_credentials WHERE email=?",(addresses[0],)).fetchone())

    def test_rejected_draft_append_preserves_prior_uid(self):
        class Conn:
            capabilities=("UIDPLUS",)
            def select(self,*args): return "OK",[]
            def append(self,*args): return "NO",[b"fixture quota"]
            def uid(self,*args): raise AssertionError("old draft must not be touched")
            def expunge(self): raise AssertionError("no expunge")
        class Box:
            email="fixture@test.invalid"
            expected=("drafts",5)
            def run(self, fn): return fn(Conn(), {"drafts":"Drafts"})
        with mock.patch.object(app.workspace,"ScopedMailbox",Box):
            with self.assertRaises(ValueError):
                app.save_draft(Box(),"","","draft","fixture",17)

    def test_ten_members_all_preview_and_eleventh_no_provider_egress(self):
        one,a=self.initial()
        two,second=self.initial()
        for index in range(9):
            code,a,_=self.rpc("POST","/api/workspace/add",{"provider":"qq","email":f"preview{index}@qq.com","password":"synthetic-password"},one,a["csrf"])
            self.assertEqual(code,200,a)
        self.assertEqual(a["member_limit"],10)
        self.assertEqual(len(a["members"]),10)
        before=list(self.f.events)
        code,result,_=self.rpc("POST","/api/workspace/add",{"provider":"qq","email":"overflow@qq.com","password":"synthetic-password"},one,a["csrf"])
        self.assertEqual((code,result["error"]),(400,"workspace_full"))
        self.assertEqual(self.f.events,before)
        self.assertEqual(len(self.rpc("GET","/api/workspace",cookie=two)[1]["members"]),1)
        class C:
            def select(self,folder,readonly=False): return "OK",[b"1"]
            def response(self,_): return "UIDVALIDITY",[b"12"]
            def fetch(self,*_): return "OK",[b"1 (UID 7)"]
        class Box:
            def __init__(self,provider,fp): self.provider,self.credential_fingerprint=provider,fp
            def run(self,fn): return fn(C(),{"inbox":"INBOX"})
        with app.db() as c: identities={m["email"]:app.workspace.identity(c,m["email"]) for m in a["members"]}
        with mock.patch.object(app,"mailbox_for",side_effect=lambda e:Box(*identities[e])), mock.patch.object(app,"fetch_headers",return_value=[{"uid":7,"date":"2026-12-23 12:30"}]):
            status,result,_=self.rpc("GET","/api/workspace/inbox?page=1",cookie=one)
        self.assertEqual(status,200,result)
        self.assertEqual(result["partial"],[])
        self.assertEqual({row["member_id"] for row in result["items"]},{m["id"] for m in a["members"]})

    def test_single_account_old_history_only_fetches_requested_range(self):
        calls=[]
        class C:
            def select(self,folder,readonly=False):
                self_nonlocal.assertTrue(readonly)
                return "OK",[b"5000"]
            def fetch(self,seq,fields):
                calls.append(seq)
                return "OK",[b"1 (UID 77)"]
        class Box:
            def run(self,fn): return fn(C(),{"inbox":"INBOX"})
        self_nonlocal=self
        with mock.patch.object(app,"fetch_headers",return_value=[{"uid":77}]), mock.patch.object(app,"enrich_headers",side_effect=lambda c,x:x):
            result=app.list_workspace_folder_page(Box(),"inbox",100)
        self.assertEqual(calls,["1:50"])
        self.assertEqual((result["page"],result["total"],result["pages"]),(100,5000,100))

    def test_inbox_slow_account_budget_and_per_group_limit(self):
        from collections import deque
        import threading
        import time
        lock=threading.Lock()
        slow=threading.Event()
        exited=threading.Event()
        active=maximum=0
        def fetch(row):
            nonlocal active,maximum
            with lock: active+=1; maximum=max(active,maximum)
            try:
                if row["mid"]=="slow": slow.wait(2)
                else: time.sleep(0.008)
                return [row]
            finally:
                with lock: active-=1
                if row["mid"]=="slow": exited.set()
        try:
            with mock.patch.object(app.workspace,"INBOX_DEADLINE",0.4):
                rows,partial=app.workspace.collect_inbox("synthetic-group",deque([{"mid":"slow"}]+[{"mid":str(i)} for i in range(9)]),fetch)
            self.assertEqual(partial,["slow"])
            self.assertEqual(len(rows),9)
            self.assertLessEqual(maximum,2)
        finally:
            slow.set()
            self.assertTrue(exited.wait(2))

    def test_same_workspace_tabs_hold_distinct_snapshot_ids(self):
        one,a=self.initial(); two,b=self.initial()
        class C:
            def select(self,*args,**kwargs):return "OK",[b"1"]
            def response(self,*args):return "UIDVALIDITY",[b"12"]
            def fetch(self,*args):return "OK",[b"1 (UID 7)"]
        with app.db() as db: identity=app.workspace.identity(db,a["members"][0]["email"])
        class Box:
            provider,credential_fingerprint=identity
            def run(self,fn):return fn(C(),{"inbox":"INBOX"})
        def rows(tag):return [{"uid":n,"date":"2026-12-23 12:30","subject":tag} for n in range(1,26)]
        with mock.patch.object(app,"mailbox_for",return_value=Box()),mock.patch.object(app,"fetch_headers",return_value=rows("first")):
            code,tab1,_=self.rpc("GET","/api/workspace/inbox?page=1",cookie=one)
        self.assertEqual(code,200,tab1)
        with mock.patch.object(app,"mailbox_for",return_value=Box()),mock.patch.object(app,"fetch_headers",return_value=rows("second")):
            code,tab2,_=self.rpc("GET","/api/workspace/inbox?page=1",cookie=one)
        self.assertEqual(code,200,tab2)
        self.assertNotEqual(tab1["snapshot_id"],tab2["snapshot_id"])
        for tab,tag in [(tab1,"first"),(tab2,"second")]:
            path="/api/workspace/inbox?page=2&snapshot_id="+tab["snapshot_id"]
            status,page,_=self.rpc("GET",path,cookie=one)
            self.assertEqual(status,200,page)
            self.assertEqual({item["subject"] for item in page["items"]},{tag})
            self.assertEqual(self.rpc("GET",path,cookie=two)[0],409)
        self.assertEqual(self.rpc("GET","/api/workspace/inbox?page=2",cookie=one)[0],409)

    def test_search_utf8_quoted_term_and_validation(self):
        self.assertEqual(app.imap_search_term('中文"abc'), '"中文\\"abc"'.encode())
        self.assertEqual(app.imap_search_term("a"+chr(92)+"b"),b'"a'+bytes([92,92])+b'b"')
        for bad in ("a"+chr(10),"a"+chr(13),"a"+chr(0),"x"*257):
            with self.assertRaises(ValueError): app.imap_search_term(bad)
        calls=[]
        class C:
            def select(self,*a,**kw):return "OK",[]
            def uid(self,*a):
                calls.append(a)
                return ("NO",[]) if len(calls)==1 else ("OK",[b""])
        class B:
            def run(self,fn):return fn(C(),{"inbox":"INBOX"})
        out=app.list_folder(B(),"inbox",query="中文")
        self.assertEqual(out["messages"],[])
        self.assertTrue(all(c[0:3]==("SEARCH","CHARSET","UTF-8") and "中文".encode() in c[3] for c in calls))

    def test_scoped_read_revocation_does_not_set_seen_or_return_body(self):
        events=[]; live=True
        class C:
            def select(self,*a,**kw):return "OK",[]
            def response(self,*a):return "UIDVALIDITY",[b"7"]
            def uid(self,*a):
                nonlocal live
                events.append(a)
                if a[0]!="FETCH":raise AssertionError("revoked read performed write")
                live=False
                return "OK",[(b"fixture",b"Subject: private fixture\r\n\r\nhello")]
        class B:
            def run(self,fn):return fn(C(),{"inbox":"INBOX"})
        box=app.workspace.ScopedMailbox(app,None,B(),("raw","member","email","fingerprint"))
        box.expect("inbox",7)
        with mock.patch.object(app.workspace,"current",side_effect=lambda *a:live):
            with self.assertRaises(ValueError): app.get_message(box,"inbox",1,peek=False)
        self.assertEqual(events,[("FETCH","1","(UID BODYSTRUCTURE)")])
