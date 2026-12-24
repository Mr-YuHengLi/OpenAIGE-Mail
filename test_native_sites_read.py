"""Loopback-only, two independent synthetic OAuth clients; never a real mailbox."""
import os
import re
import unittest
from unittest.mock import patch
from urllib.parse import urlencode,parse_qs,urlsplit
from test_workspace_mcp import Harness,A,B,C,KEY_A,ORIGIN,PROOF,VERIFIER,workspace_start,workspace_add,mids
from mail_workspace_mcp import NATIVE_CLIENT,NATIVE_ISSUER,NATIVE_RESOURCE,DEFAULT_CLIENT,ISSUER_PATH,RESOURCE_PATH,OFFICIAL_REDIRECT
RED="https://mail.example.chatgpt.site/workspace/callback"
class Native(unittest.TestCase):
    def setUp(self):
        self.stack=patch.dict(os.environ,{"WORKSPACE_MAIL_NATIVE_READ_ENABLED":"1","WORKSPACE_MAIL_NATIVE_REDIRECT_URI":RED})
        self.stack.start();self.addCleanup(self.stack.stop)
        self.h=Harness();self.addCleanup(self.h.close)
        self.cookie,i=workspace_start(self.h,self.h.login(A,"aliyun",KEY_A))
        st,i,_=workspace_add(self.h,self.cookie,i,B);self.assertEqual(st,200)
        self.members=mids(i)
    def start(self,**kw):
        q={"client_id":NATIVE_CLIENT,"resource":ORIGIN+NATIVE_RESOURCE,"redirect_uri":RED,"response_type":"code","scope":"mail.read","code_challenge":PROOF,"code_challenge_method":"S256","state":"opaque-synthetic-state"}
        return self.h.request("GET",NATIVE_ISSUER+"/authorize?"+urlencode({**q,**kw}),cookie=self.cookie)
    def native_code(self):
        st,_,body=self.start();self.assertEqual(st,200);self.assertIn("只读",body);self.assertNotIn('value="mail.write"',body)
        n=re.search('name="nonce" value="([^"]+)"',body)[1]
        st,h,_=self.h.form(NATIVE_ISSUER+"/consent",{"nonce":n,"decision":"allow","member_"+self.members[A]:"mail.read"},cookie=self.cookie,origin=ORIGIN)
        self.assertEqual(st,303);p=urlsplit(h["Location"]);self.assertEqual(p.scheme+"://"+p.netloc+p.path,RED)
        q=parse_qs(p.query);self.assertEqual(q["iss"],[ORIGIN+NATIVE_ISSUER]);return q["code"][0]
    def exchange(self,code,**kw):
        q={"client_id":NATIVE_CLIENT,"resource":ORIGIN+NATIVE_RESOURCE,"redirect_uri":RED,"grant_type":"authorization_code","code_verifier":VERIFIER,"code":code}
        return self.h.form(NATIVE_ISSUER+"/token",{**q,**kw})
    def read(self,g,name="list_mailboxes",args=None):
        return self.h.request("POST",NATIVE_RESOURCE,{"jsonrpc":"2.0","method":"tools/call","id":1,"params":{"name":name,"arguments":args or {}}},token=g)
    def test_two_predefined_clients_are_isolated_scope_is_read_only(self):
        self.assertEqual(self.start(redirect_uri=OFFICIAL_REDIRECT)[0],400)
        self.assertEqual(self.start(redirect_uri=RED+"?elsewhere=1")[0],400)
        self.assertEqual(self.start(client_id=DEFAULT_CLIENT)[0],400)
        st,hd,_=self.start(scope="mail.read mail.write");self.assertEqual(st,303);self.assertIn("invalid_scope",hd["Location"])
        self.assertEqual(self.h.authorize(self.cookie)[0][:4],"gwn_")
        d=self.h.connect(self.cookie,selected={self.members[A]:["mail.read"]})
        c=self.native_code()
        self.assertEqual(self.h.exchange(c)[0],400)
        self.assertEqual(self.exchange(c,resource=ORIGIN+RESOURCE_PATH)[0],400)
        self.assertEqual(self.exchange(c,code_verifier="z"*43)[0],400)
        st,_,g=self.exchange(c);self.assertEqual(st,200);self.assertEqual(g["scope"],"mail.read");self.assertEqual(self.exchange(c)[0],400)
        self.assertEqual(self.read(d["access_token"])[0],401);self.assertEqual(self.h.tool("list_mailboxes",token=g["access_token"])[0],401)
        st,_,x=self.read(g["access_token"]);self.assertEqual(st,200);self.assertEqual([m["email"] for m in x["result"]["structuredContent"]["mailboxes"]],[A])
        self.assertEqual(self.read(g["access_token"],"send_approved")[0],400)
        st,_,x=self.h.request("POST",NATIVE_RESOURCE,{"jsonrpc":"2.0","id":1,"method":"tools/list"});self.assertEqual(st,200);self.assertFalse(any(t["name"]=="create_draft" for t in x["result"]["tools"]))
        self.assertEqual(self.h.form(NATIVE_ISSUER+"/revoke",{"client_id":NATIVE_CLIENT,"resource":ORIGIN+NATIVE_RESOURCE,"token":g["refresh_token"]})[0],200);self.assertEqual(self.read(g["access_token"])[0],401)
        self.assertFalse(self.h.tool("list_mailboxes",token=d["access_token"])[2]["result"]["isError"])
    def test_per_client_browser_revocation_cancels_pending_native_codes_but_preserves_desktop(self):
        nc=self.native_code();st,_,n=self.exchange(nc);self.assertEqual(st,200);n2=self.native_code()
        d=self.h.connect(self.cookie,selected={self.members[A]:["mail.read"]});dc=self.h.code(self.cookie,selected={self.members[A]:["mail.read"]})
        st,h,x=self.h.request("GET",NATIVE_ISSUER+"/manage",cookie=self.cookie);self.assertEqual(st,200)
        self.assertIn("管理原生 ChatGPT 多邮箱（只读）授权",x)
        st,_,desktop=self.h.request("GET",ISSUER_PATH+"/manage",cookie=self.cookie);self.assertEqual(st,200);self.assertIn("管理桌面多邮箱工作区授权",desktop)
        # The normal mail UI no longer advertises AI authorization. The two private,
        # authenticated management endpoints above still exist and are isolated.
        st,_,landing=self.h.request("GET","/",cookie=self.cookie);self.assertEqual(st,200)
        self.assertNotIn("工作区 AI 邮箱授权",landing)
        self.assertNotIn(NATIVE_ISSUER+"/manage",landing);self.assertNotIn(ISSUER_PATH+"/manage",landing)
        nonce=re.search('name="nonce" value="([^"]+)"',x)[1]
        st,_,_=self.h.form(NATIVE_ISSUER+"/disconnect",{"nonce":nonce,"account_id":self.members[A]},cookie=self.cookie,origin=ORIGIN);self.assertEqual(st,303)
        self.assertEqual(self.read(n["access_token"])[0],401);self.assertEqual(self.exchange(n2)[0],400)
        self.assertEqual(self.h.exchange(dc)[0],200);self.assertFalse(self.h.tool("list_mailboxes",token=d["access_token"])[2]["result"]["isError"])
if __name__=="__main__":unittest.main()
