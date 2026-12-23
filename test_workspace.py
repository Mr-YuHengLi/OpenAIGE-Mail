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
        addresses=["one@qq.com","two@qq.com","three@qq.com"]
        for addr in addresses:
            code,a,_=add(one,a,addr)
            self.assertEqual(code,200,a)
        self.assertEqual(len(a["members"]),4)
        code,b,_=add(two,b,addresses[0]);self.assertEqual(code,200,b)
        self.assertEqual(self.login(addresses[0],"qq","synthetic-rotated-password")[0],200)
        code,current,_=self.rpc("GET","/api/workspace",cookie=one)
        self.assertEqual(code,200);self.assertEqual(len(current["members"]),3)
        code,a,_=add(one,current,"four@qq.com")
        self.assertEqual(code,200,a);self.assertEqual(len(a["members"]),4)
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
