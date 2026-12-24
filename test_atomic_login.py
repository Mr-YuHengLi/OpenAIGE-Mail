from contextlib import closing
from unittest import mock
import http.client,json,time,unittest
import app
from test_workspace import WorkspaceTests

class Login(WorkspaceTests):
    def modern(self,address="first@example.test",cookie=None,origin=True,headers=None):
        h={"Host":app.DOMAIN,"X-Forwarded-Proto":"https","Content-Type":"application/json","X-Webmail-Login":"workspace-v1","Sec-Fetch-Site":"same-origin"}
        if origin:h["Origin"]="https://"+app.DOMAIN
        if cookie:h["Cookie"]=cookie
        h.update(headers or {})
        c=http.client.HTTPConnection("127.0.0.1",self.srv.server_port,timeout=5)
        c.request("POST","/api/login",json.dumps({"provider":"aliyun","email":address,"password":"synthetic-only"}),h)
        r=c.getresponse();data=json.loads(r.read());cookies=[v for k,v in r.getheaders() if k.lower()=="set-cookie"];c.close()
        return r.status,data,cookies
    def cookie(self,cookies):
        found=[v for v in cookies if v.startswith(app.workspace.COOKIE+"=")]
        self.assertEqual(len(found),1)
        self.assertIn("HttpOnly",found[0]);self.assertIn("SameSite=Strict",found[0]);self.assertIn("Secure",found[0])
        self.assertIn(app.workspace.CLEARED_LEGACY,cookies)
        return found[0].split(";",1)[0]
    def test_modern_login_and_relogin_stale_cookie(self):
        status,r,cookies=self.modern()
        self.assertEqual(status,200,r)
        first=self.cookie(cookies);self.assertEqual(r["workspace_login"],"workspace-v1")
        self.assertEqual(self.rpc("GET","/api/workspace",cookie=first)[1]["members"],r["members"])
        with closing(app.db()) as c:
            self.assertEqual(c.execute("SELECT count(*) FROM sessions").fetchone()[0],0)
            self.assertEqual(c.execute("SELECT count(*) FROM provider_sessions").fetchone()[0],0)
        self.assertEqual(self.modern(cookie=first)[0],409)
        self.assertEqual(self.rpc("POST","/api/logout",{},first,r["csrf"])[0],200)
        self.assertEqual(self.rpc("GET","/api/workspace",cookie=first)[0],401)
        status,r2,cookies=self.modern("second@example.test",cookie=first)
        self.assertEqual(status,200,r2)
        second=self.cookie(cookies);self.assertNotEqual(first,second)
        self.assertEqual([m["email"] for m in r2["members"]],["second@example.test"])
        self.assertEqual(self.rpc("GET","/api/workspace",cookie=second)[1]["members"],r2["members"])
    def test_single_malformed_cookie_recovery(self):
        for cookie in [app.workspace.COOKIE+"=",app.workspace.COOKIE+"=stale-invalid"]:
            status,r,cookies=self.modern(cookie=cookie)
            self.assertEqual(status,200,r)
            self.assertEqual(self.rpc("GET","/api/workspace",cookie=self.cookie(cookies))[1]["members"],r["members"])
    def test_legacy_bearer_exactly_cleared(self):
        s,r,h=self.login("legacy@example.test","aliyun")
        self.assertEqual(s,200);old=h["Set-Cookie"].split(";",1)[0]
        s,r,h=self.login("other@example.test","aliyun");unrelated=h["Set-Cookie"].split(";",1)[0]
        s,r,h=self.modern("new@example.test",cookie=old)
        self.assertEqual(s,200,r);cookie=self.cookie(h)
        self.assertFalse(self.rpc("GET","/api/me",cookie=old)[1].get("email"))
        self.assertEqual(self.rpc("GET","/api/me",cookie=unrelated)[1]["email"],"other@example.test")
        self.assertEqual(self.rpc("GET","/api/workspace",cookie=cookie)[1]["members"],r["members"])
    def test_rejected_origin_and_duplicate_cookie(self):
        with mock.patch.object(app,"verify_login") as verify:
            self.assertEqual(self.modern(origin=False)[0],403)
            self.assertEqual(self.modern(headers={"Sec-Fetch-Site":"same-site"})[0],403)
            self.assertEqual(self.modern(headers={"X-Webmail-CSRF":"forged"})[0],403)
            raw=app.workspace.rnd()
            status,result,cookies=self.modern(cookie=f"{app.workspace.COOKIE}={raw}; {app.workspace.COOKIE}={raw}")
            self.assertEqual((status,result["error"]),(409,"workspace_cookie_ambiguous"))
            self.assertEqual(cookies,[app.workspace.CLEARED_COOKIE])
            verify.assert_not_called()
    def test_active_workspace_cas(self):
        status,r,cookies=self.modern("first@example.test")
        self.assertEqual(status,200,r)
        raw=app.workspace.rnd();cookie=app.workspace.COOKIE+"="+raw
        def racing(*_):
            with app._db_lock,app.db() as c:
                ident=app.workspace.identity(c,"first@example.test")
                wid=app.workspace.digest(raw)
                c.execute("INSERT INTO browser_workspaces VALUES(?,?,1)",(wid,time.time()+3600))
                c.execute("INSERT INTO browser_members VALUES(?,?,?,?,?)",(wid,app.workspace.rnd(),"first@example.test",*ident))
        with mock.patch.object(app,"verify_login",side_effect=racing):
            status,r,cookies=self.modern("second@example.test",cookie=cookie)
        self.assertEqual(status,409,r);self.assertEqual(cookies,[])
        self.assertEqual(self.rpc("GET","/api/workspace",cookie=cookie)[1]["members"][0]["email"],"first@example.test")
        with closing(app.db()) as c:self.assertIsNone(app.workspace.identity(c,"second@example.test"))

def load_tests(loader,tests,pattern):
    return unittest.TestSuite([Login(n) for n in Login.__dict__ if n.startswith("test_")])
if __name__=="__main__":unittest.main()
