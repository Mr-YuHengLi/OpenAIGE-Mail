"""Local-only synthetic consent and revoke regression on both OAuth clients."""
import os,re,unittest
from urllib.parse import urlencode
from unittest.mock import patch
from mail_workspace_mcp import NATIVE_CLIENT,NATIVE_ISSUER,NATIVE_RESOURCE,ISSUER_PATH
from test_workspace_mcp import Harness,A,KEY_A,ORIGIN,workspace_start,mids
RED="https://mail.example.chatgpt.site/workspace/callback"
class ConsentReferrer(unittest.TestCase):
 def setUp(self):
  patcher=patch.dict(os.environ,{"WORKSPACE_MAIL_NATIVE_READ_ENABLED":"1","WORKSPACE_MAIL_NATIVE_REDIRECT_URI":RED})
  patcher.start();self.addCleanup(patcher.stop)
  self.h=Harness(writes="0",sends="0");self.addCleanup(self.h.close)
  self.cookie,i=workspace_start(self.h,self.h.login(A,"aliyun",KEY_A));self.mid=mids(i)[A]
 def browser_form(self,path,values,origin=ORIGIN):
  return self.h.form(path,values,cookie=self.cookie,origin=origin)
 def test_both_clients_authorize_and_revoke_keep_origin_checks(self):
  for issuer,path in [(ISSUER_PATH,self.h.auth_query()),(NATIVE_ISSUER,self.h.auth_query().replace(ISSUER_PATH,NATIVE_ISSUER,1).split("?")[0]+"?"+urlencode({"client_id":NATIVE_CLIENT,"resource":ORIGIN+NATIVE_RESOURCE,"redirect_uri":RED,"response_type":"code","scope":"mail.read","code_challenge_method":"S256","code_challenge":__import__("test_workspace_mcp").PROOF,"state":"fixture-state"}))]:
   with self.subTest(client=issuer):
    status,h,_=self.h.request("GET",path);self.assertEqual((status,h["Referrer-Policy"]),(200,"same-origin" if issuer==NATIVE_ISSUER else "no-referrer"))
    status,h,b=self.h.request("GET",path,cookie=self.cookie);self.assertEqual((status,h["Referrer-Policy"]),(200,"same-origin"));self.assertIn("no-store",h["Cache-Control"])
    nonce=re.search(r'name="nonce" value="([^"]+)"',b)[1];args={"nonce":nonce,"decision":"allow","member_"+self.mid:"mail.read"}
    for bad in (None,"null","https://unrelated.invalid"):
     status,h,_=self.browser_form(issuer+"/consent",args,bad);self.assertEqual((status,h["Referrer-Policy"]),(403,"no-referrer"))
    # Browser Fetch Metadata is still checked even with exact Origin.
    status,h,_=self.h.request("POST",issuer+"/consent",urlencode(args).encode(),cookie=self.cookie,origin=ORIGIN,extras=(("Content-Type","application/x-www-form-urlencoded"),("Sec-Fetch-Site","cross-site")))
    self.assertEqual((status,h["Referrer-Policy"]),(403,"no-referrer"))
    status,h,_=self.browser_form(issuer+"/consent",args);self.assertEqual((status,h["Referrer-Policy"]),(303,"no-referrer"))
    status,h,b=self.h.request("GET",issuer+"/manage",cookie=self.cookie);self.assertEqual((status,h["Referrer-Policy"]),(200,"same-origin"))
    n=re.search(r'name="nonce" value="([^"]+)"',b)[1];args={"nonce":n,"account_id":self.mid}
    for bad in (None,"null","https://unrelated.invalid"):
     self.assertEqual(self.browser_form(issuer+"/disconnect",args,bad)[0],403)
    status,h,_=self.browser_form(issuer+"/disconnect",args);self.assertEqual((status,h["Referrer-Policy"]),(303,"no-referrer"))
if __name__=="__main__":unittest.main()
