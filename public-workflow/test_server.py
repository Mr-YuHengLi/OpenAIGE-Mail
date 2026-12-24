"""Actual HTTP entrypoint tests on loopback; synthetic first-party data only."""
import base64, contextlib, hashlib, http.client, json, re, secrets,socket,tempfile, threading,time,unittest
from pathlib import Path
from urllib.parse import urlencode,urlsplit,parse_qs
from server import App,Config,HTTPServer,READ,WRITE

ORIGIN="https://workflow.example.test"
CLIENT="workflow-test-client"
CALLBACK="https://chatgpt.com/connector_platform_oauth_redirect"
PWD="synthetic-long-passphrase"
def challenge(v):
    return base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).decode().rstrip("=")
class HTTPTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.app=App(Config(ORIGIN,CLIENT,CALLBACK,Path(self.tmp.name),True,False))
        self.addCleanup(self.app.workspace.close);self.a=self.app.auth.create_user("user-a",PWD);self.b=self.app.auth.create_user("user-b",PWD)
        self.s=HTTPServer(("127.0.0.1",0),self.app)
        threading.Thread(target=self.s.serve_forever,kwargs={"poll_interval":.03},daemon=True).start()
        self.addCleanup(self.s.server_close);self.addCleanup(self.s.shutdown)
    def req(self,method,path,obj=None,*,cookie=None,csrf=None,actor=None,bearer=None,form=False,origin=True,extra=None):
        headers={"Host":"workflow.example.test","X-Forwarded-Proto":"https"}
        if origin:headers["Origin"]=ORIGIN
        if cookie:headers["Cookie"]=cookie
        if csrf:headers["X-Workflow-CSRF"]=csrf
        if actor:headers["X-Workflow-Account"]=actor
        if bearer:headers["Authorization"]="Bearer "+bearer
        if obj is None:body=None
        elif form:headers["Content-Type"]="application/x-www-form-urlencoded";body=urlencode(obj)
        else:headers["Content-Type"]="application/json";body=json.dumps(obj)
        headers.update(extra or {})
        c=http.client.HTTPConnection("127.0.0.1",self.s.server_port,timeout=5)
        c.request(method,path,body,headers)
        r=c.getresponse();raw=r.read();meta=dict(r.getheaders());code=r.status;c.close()
        parsed=json.loads(raw) if raw and "application/json" in meta.get("Content-Type","") else raw.decode()
        return code,parsed,meta
    def login(self,name="user-a",old=None):
        code,data,h=self.req("POST","/api/login",{"username":name,"password":PWD},cookie=old)
        self.assertEqual(code,200,data)
        return h["Set-Cookie"].split(";",1)[0],data
    def api(self,method,path,obj=None,session=None):
        cookie,data=session
        return self.req(method,path,obj,cookie=cookie,actor=data["user"]["id"],csrf=data["csrf"])
    def authorize(self,session=None,scope=READ,decision="allow"):
        verifier=secrets.token_urlsafe(48)
        q={"client_id":CLIENT,"redirect_uri":CALLBACK,"resource":self.app.config.resource,"response_type":"code","scope":scope,"state":"fixed-test-state","code_challenge_method":"S256","code_challenge":challenge(verifier)}
        cookie=session[0] if session else None
        code,page,h=self.req("GET","/oauth/authorize?"+urlencode(q),cookie=cookie)
        self.assertEqual(code,200,page);ticket=re.search(r'name="ticket" value="([^"]+)"',page)[1];form_csrf=re.search(r'name="csrf" value="([^"]+)"',page)[1]
        if not session:
            cookie=h["Set-Cookie"].split(";",1)[0]
            old=cookie
            code,page,h=self.req("POST","/oauth/login",{"ticket":ticket,"csrf":form_csrf,"username":"user-a","password":PWD},cookie=cookie,form=True)
            self.assertEqual(code,200,page);cookie=h["Set-Cookie"].split(";",1)[0];self.assertNotEqual(old,cookie)
            form_csrf=re.search(r'name="csrf" value="([^"]+)"',page)[1]
            self.assertNotEqual(self.req("POST","/oauth/consent",{"ticket":ticket,"csrf":form_csrf,"decision":"allow"},cookie=old,form=True)[0],303)
        code,data,h=self.req("POST","/oauth/consent",{"ticket":ticket,"csrf":form_csrf,"decision":decision},cookie=cookie,form=True)
        self.assertEqual(code,303,data)
        loc=urlsplit(h["Location"]);self.assertEqual(loc.scheme+"://"+loc.netloc+loc.path,CALLBACK)
        result={k:v[0] for k,v in parse_qs(loc.query).items()}
        self.assertEqual(result["state"],q["state"]);self.assertEqual(result["iss"],ORIGIN)
        return result,verifier
    def exchange(self,result,verifier):
        data={"client_id":CLIENT,"resource":self.app.config.resource,"grant_type":"authorization_code","redirect_uri":CALLBACK,"code":result["code"],"code_verifier":verifier}
        return self.req("POST","/oauth/token",data,form=True)
    def mcp(self,method,args=None,bearer=None):
        return self.req("POST","/mcp-workflow",{"jsonrpc":"2.0","id":1,"method":method,"params":args or {}},bearer=bearer,origin=False)
    def call(self,name,args,bearer):
        return self.mcp("tools/call",{"name":name,"arguments":args},bearer)
    def test_absolute_request_deadline_slow_trickle(self):
        self.s.request_deadline=.45
        # Partial body forever: every byte is much faster than the idle
        # timeout. Absolute budget must nevertheless close the connection.
        with socket.create_connection(("127.0.0.1",self.s.server_port),timeout=2) as client:
            start=time.monotonic()
            client.sendall(b"POST /api/login HTTP/1.1\r\nHost: workflow.example.test\r\nX-Forwarded-Proto: https\r\nOrigin: https://workflow.example.test\r\nContent-Type: application/json\r\nContent-Length: 1024\r\n\r\n")
            client.settimeout(.03)
            closed=False
            while time.monotonic()-start<1.5:
                try:
                    client.sendall(b"x")
                    if not client.recv(4096):closed=True;break
                except socket.timeout:pass
                except OSError:closed=True;break
                time.sleep(.025)
            self.assertTrue(closed)
            self.assertLess(time.monotonic()-start,1.5)
        # Deadline is cancellable and subsequent healthy requests work.
        self.s.request_deadline=30
        code,_,headers=self.req("GET","/api/session")
        self.assertEqual(code,200)
        self.assertEqual(headers["Connection"],"close")
    def test_browser_tenant_stale_session(self):
        a=self.login();created=self.api("POST","/api/items",{"title":"Alpha project"},a)
        self.assertEqual(created[0],200,created);item=created[1]["item"]
        self.assertEqual(self.api("GET","/api/items",session=a)[1]["items"][0]["id"],item["id"])
        b=self.login("user-b",a[0])
        code,result,_=self.req("GET","/api/items",cookie=b[0],csrf=a[1]["csrf"],actor=a[1]["user"]["id"])
        self.assertEqual((code,result["code"]),(409,"session_changed"))
        self.assertNotIn("items",result)
        self.assertEqual(self.req("GET","/api/items",cookie=b[0])[0],409)
        self.assertEqual(self.api("GET","/api/items/"+item["id"],session=b)[0],404)
        self.assertEqual(self.api("PATCH","/api/items/"+item["id"],{"title":"Other"},b)[0],404)
        self.assertEqual(self.api("GET","/api/items",session=b)[1]["items"],[])
    def test_discovery_scope_and_local_draft(self):
        self.assertEqual(self.mcp("initialize",{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"fixture","version":"1"}})[0],200)
        tools=self.mcp("tools/list")[1]["result"]["tools"];self.assertEqual(len(tools),6)
        self.assertEqual(self.call("list_work_items",{},None)[0],401)
        code,t,_=self.exchange(*self.authorize(scope=READ))
        self.assertEqual(code,200,t);access=t["access_token"]
        self.assertEqual(self.call("create_work_item",{"title":"Test project"},access)[0],403)
        code,t,_=self.exchange(*self.authorize(scope=READ+" "+WRITE))
        self.assertEqual(code,200,t);access=t["access_token"]
        result=self.call("create_work_item",{"title":"Test project"},access)[1]["result"]["structuredContent"]
        item=result["item"]
        draft=self.call("create_followup_draft",{"item_id":item["id"],"template":"follow_up","tone":"neutral","purpose":"check_status"},access)[1]["result"]["structuredContent"]["draft"]
        self.assertEqual(draft["item_id"],item["id"])
        self.assertNotIn("body",draft)
        failure=self.call("create_followup_draft",{"item_id":item["id"],"template":"follow_up","tone":"neutral","purpose":"check_status","body":"secret"},access)[1]
        self.assertEqual(failure["error"]["code"],-32602) if "error" in failure else self.assertTrue(failure["result"]["isError"])
    def test_pkce_refresh_replay_revokes(self):
        result,v=self.authorize(scope=READ)
        self.assertEqual(self.exchange(result,secrets.token_urlsafe(48))[0],400)
        code,t,_=self.exchange(result,v);self.assertEqual(code,200,t)
        self.assertEqual(self.exchange(result,v)[0],400)
        refresh={"client_id":CLIENT,"resource":self.app.config.resource,"grant_type":"refresh_token","refresh_token":t["refresh_token"]}
        code,fresh,_=self.req("POST","/oauth/token",refresh,form=True);self.assertEqual(code,200,fresh)
        self.assertEqual(self.req("POST","/oauth/token",refresh,form=True)[0],400)
        self.assertEqual(self.call("list_work_items",{},fresh["access_token"])[0],401)
    def test_explicit_revoke_and_logout(self):
        a=self.login();code,t,_=self.exchange(*self.authorize(a));self.assertEqual(code,200,t)
        self.assertEqual(self.api("POST","/api/logout",{},a)[0],200)
        self.assertEqual(self.call("list_work_items",{},t["access_token"])[0],200)
        a=self.login();self.assertEqual(self.api("POST","/api/revoke",{},a)[0],200)
        self.assertEqual(self.call("list_work_items",{},t["access_token"])[0],401)
        self.assertEqual(self.api("POST","/api/register",{"username":"new-user","password":PWD},a)[0],403)
    def test_optional_signup_rate_cap(self):
        from dataclasses import replace
        self.app.config=replace(self.app.config,signup_enabled=True,signup_cap=3)
        self.assertTrue(self.req("GET","/api/session")[1]["signup_enabled"])
        code,data,h=self.req("POST","/api/register",{"username":"new-user","password":PWD})
        self.assertEqual(code,200,data);self.assertTrue(data["authenticated"])
        self.assertEqual(self.req("POST","/api/register",{"username":"fourth","password":PWD})[0],429)
        self.assertEqual(self.req("POST","/api/register",{"username":"bad-origin","password":PWD},origin=False)[0],403)
        self.assertEqual(self.req("POST","/api/login",{"username":"new-user","password":PWD})[0],200)
    def test_config_binding_revoke(self):
        result,v=self.authorize();code,t,_=self.exchange(result,v);self.assertEqual(code,200,t)
        from auth import AuthStore
        other=AuthStore(self.app.config.data_dir/"auth.sqlite3");other.bind_oauth("new-config")
        self.assertEqual(self.call("list_work_items",{},t["access_token"])[0],401)
    def test_oauth_metadata_and_invalid_resource(self):
        code,m,_=self.req("GET","/.well-known/oauth-authorization-server")
        self.assertEqual(code,200);self.assertEqual(m["issuer"],ORIGIN)
        self.assertEqual(m["code_challenge_methods_supported"],["S256"])
        self.assertTrue(m["authorization_response_iss_parameter_supported"])
        code,p,_=self.req("GET","/.well-known/oauth-protected-resource/mcp-workflow")
        self.assertEqual(p["resource"],self.app.config.resource)
        q={"client_id":CLIENT,"redirect_uri":CALLBACK,"resource":"https://wrong.example.com/mcp","response_type":"code","state":"fixture","code_challenge_method":"S256","code_challenge":"a"*43}
        code,_,h=self.req("GET","/oauth/authorize?"+urlencode(q))
        self.assertEqual(code,303);returned=parse_qs(urlsplit(h["Location"]).query)
        self.assertEqual(returned["error"],["invalid_target"]);self.assertEqual(returned["iss"],[ORIGIN]);self.assertEqual(returned["state"],["fixture"])
        q["redirect_uri"]="https://wrong.example.com/callback"
        code,_,h=self.req("GET","/oauth/authorize?"+urlencode(q));self.assertEqual(code,400);self.assertNotIn("Location",h)
    def test_authorize_denial(self):
        result,v=self.authorize(decision="deny")
        self.assertEqual(result["error"],"access_denied");self.assertNotIn("code",result)
if __name__=="__main__":unittest.main()

