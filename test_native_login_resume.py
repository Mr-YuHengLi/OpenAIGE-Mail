"""Loopback-only native login continuation; mock credentials/provider."""
import os,re,sqlite3,unittest
from urllib.parse import urlencode,urlsplit,parse_qs
from unittest.mock import patch
from mail_workspace_mcp import NATIVE_CLIENT,NATIVE_ISSUER,NATIVE_RESOURCE
from test_workspace_mcp import Harness,A,KEY_A,ORIGIN,PROOF,workspace_start,mids
ACTION=getattr(__import__("mail_workspace_mcp"),"NATIVE_ACTIONS_ISSUER",None)
READ_CB="https://mail.example.chatgpt.site/workspace/callback"
class Resume(unittest.TestCase):
 def setUp(self):
  env=patch.dict(os.environ,{"WORKSPACE_MAIL_NATIVE_READ_ENABLED":"1","WORKSPACE_MAIL_NATIVE_REDIRECT_URI":READ_CB,
    "WORKSPACE_MAIL_NATIVE_ACTIONS_ENABLED":"1" if ACTION else "0"})
  env.start();self.addCleanup(env.stop);self.h=Harness(writes="0",sends="0");self.addCleanup(self.h.close)
 def query(self,path):
  m=__import__("mail_workspace_mcp")
  client,resource,callback=(m.NATIVE_ACTIONS_CLIENT,m.NATIVE_ACTIONS_RESOURCE,m.NATIVE_ACTIONS_CALLBACK) if path==ACTION else (NATIVE_CLIENT,NATIVE_RESOURCE,READ_CB)
  return path+"/authorize?"+urlencode({"client_id":client,"resource":ORIGIN+resource,"redirect_uri":callback,"response_type":"code",
           "scope":"mail.read","code_challenge":PROOF,"code_challenge_method":"S256","state":"resume-fixture"})
 def begin(self,path=NATIVE_ISSUER,cookie=None):
  st,h,b=self.h.request("GET",self.query(path),cookie=cookie);self.assertEqual(st,200)
  self.assertEqual(h["Referrer-Policy"],"same-origin");self.assertEqual(h["Cache-Control"],"no-store")
  self.assertIn("beginNativeOAuthLogin();",b);self.assertIn("()=>completeNativeOAuthLogin()",b);self.assertNotIn("enterMailApp();\n</script>",b)
  t=re.search(r'const resumeTicket="([^"]+)";',b)[1]
  c=h["Set-Cookie"];self.assertIn("HttpOnly",c);self.assertIn("SameSite=Strict",c);self.assertIn("Secure",c)
  return t,c.split(";",1)[0]
 def submit(self,path,t,c,origin=ORIGIN,decision="resume"):
  return self.h.form(path+"/resume-login",{"ticket":t,"decision":decision},cookie=c,origin=origin)
 def start(self,legacy):
  st,h,info=self.h.request("POST","/api/workspace/start",{},origin=ORIGIN,cookie=legacy)
  self.assertEqual(st,200,info);return h["Set-Cookie"].split(";",1)[0],info
 def empty(self):
  with self.h.app.db() as c:
   self.assertEqual(c.execute("SELECT COUNT(*) FROM ws_mcp_grants").fetchone()[0],0)
 def test_ordinary_legacy_login_is_not_repeat_loop(self):
  for path in (NATIVE_ISSUER,)+( (ACTION,) if ACTION else () ):
   with self.subTest(path=path):
    old=self.h.login(A,"aliyun",KEY_A)
    ticket,rc=self.begin(path,old)
    self.assertEqual(self.submit(path,ticket,rc+"; "+old)[0],403)
    wc,info=self.start(old+"; "+rc)
    self.assertEqual(self.submit(path,ticket,wc)[0],403)
    for bad in (None,"null","https://example.invalid"):
     self.assertEqual(self.submit(path,ticket,rc+"; "+wc,origin=bad)[0],403)
    st,h,_=self.submit(path,ticket,rc+"; "+wc);self.assertEqual(st,303);self.assertEqual(h["Referrer-Policy"],"no-referrer")
    u=urlsplit(h["Location"]);self.assertEqual(u.path,path+"/authorize");self.assertEqual(parse_qs(u.query)["state"],["resume-fixture"])
    st,h,page=self.h.request("GET",h["Location"],cookie=wc);self.assertEqual(st,200);self.assertIn('type="checkbox"',page);self.assertNotIn(' checked',page)
    self.assertEqual(self.submit(path,ticket,rc+"; "+wc)[0],410);self.empty()
 def test_new_login_cancel_expiry_and_mismatched_context(self):
  ticket,rc=self.begin()
  self.assertEqual(self.submit(NATIVE_ISSUER,ticket,rc,origin="https://elsewhere.invalid")[0],403)
  self.assertEqual(self.submit(NATIVE_ISSUER,ticket,rc)[0],403)
  session=self.h.login(A,"aliyun",KEY_A);wc,_=self.start(session+"; "+rc)
  if ACTION:self.assertEqual(self.submit(ACTION,ticket,rc+"; "+wc)[0],403)
  self.assertEqual(self.submit(NATIVE_ISSUER,ticket,rc+"; "+wc)[0],303);self.empty()
  t,rc=self.begin();with_db=self.h.app.db()
  with with_db as c:c.execute("UPDATE ws_mcp_login_resumes SET expires=0")
  self.assertEqual(self.submit(NATIVE_ISSUER,t,rc+"; "+wc)[0],410)
  t,rc=self.begin()
  st,h,_=self.submit(NATIVE_ISSUER,t,rc,decision="cancel");self.assertEqual(st,303)
  u=urlsplit(h["Location"]);self.assertEqual(u.scheme+"://"+u.netloc+u.path,READ_CB)
  self.assertEqual(parse_qs(u.query)["error"],["access_denied"]);self.empty()
  self.assertEqual(self.submit(NATIVE_ISSUER,t,rc,decision="cancel")[0],410)
 def test_normal_webmail_has_no_injected_ai_grant_menu(self):
  _,_,b=self.h.request("GET","/");self.assertIn("enterMailApp();",b)
  self.assertFalse('href="'+NATIVE_ISSUER+"/manage" in b);self.assertFalse('href="/mail-workspace-oauth/manage' in b)
  legacy=self.h.login(A,"aliyun",KEY_A);wc,_=self.start(legacy)
  self.assertEqual(self.h.request("GET",NATIVE_ISSUER+"/manage",cookie=wc)[0],200)
if __name__=="__main__":unittest.main()
