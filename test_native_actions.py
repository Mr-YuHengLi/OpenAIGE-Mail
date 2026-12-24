"""Three explicitly separate clients; local synthetic IMAP/SMTP only."""
import os,re,unittest
from urllib.parse import urlencode,urlsplit,parse_qs
from unittest.mock import patch
from mail_workspace_mcp import (NATIVE_ACTIONS_CLIENT as CLIENT,NATIVE_ACTIONS_ISSUER as PATH,NATIVE_ACTIONS_RESOURCE as RESOURCE,
    NATIVE_ACTIONS_CALLBACK as CALLBACK,NATIVE_CLIENT,NATIVE_ISSUER,NATIVE_RESOURCE,ISSUER_PATH,RESOURCE_PATH,OFFICIAL_REDIRECT)
from test_workspace_mcp import Harness,A,B,C,KEY_A,ORIGIN,PROOF,VERIFIER,TO,BODY,IDEM,workspace_start,workspace_add,mids
SCOPE="mail.read mail.write mail.send"
NATIVE_CB="https://mail.example.chatgpt.site/workspace/callback"
class Actions(unittest.TestCase):
 def setup(self,enabled="1",send="1"):
  env=patch.dict(os.environ,{"WORKSPACE_MAIL_NATIVE_ACTIONS_ENABLED":enabled,"WORKSPACE_MAIL_NATIVE_ACTIONS_SEND_ENABLED":send,
    "WORKSPACE_MAIL_NATIVE_READ_ENABLED":"1","WORKSPACE_MAIL_NATIVE_REDIRECT_URI":NATIVE_CB})
  env.start();self.addCleanup(env.stop)
  # Old desktop remains read-only. Third client toggles independent of that setting.
  self.h=Harness(writes="0",sends="0");self.addCleanup(self.h.close)
  self.cookie,i=workspace_start(self.h,self.h.login(A,"aliyun",KEY_A))
  st,i,_=workspace_add(self.h,self.cookie,i,B);self.assertEqual(st,200);self.m=mids(i)
  self.other,_=workspace_start(self.h,self.h.login(C,"aliyun",self.h.f.secret[C][1]))
 def begin(self,path=PATH,client=CLIENT,resource=RESOURCE,callback=CALLBACK,scope=SCOPE):
  q={"client_id":client,"resource":ORIGIN+resource,"redirect_uri":callback,"response_type":"code","scope":scope,
    "code_challenge":PROOF,"code_challenge_method":"S256","state":"synthetic-action-state"}
  return self.h.request("GET",path+"/authorize?"+urlencode(q),cookie=self.cookie)
 def code(self,chosen,path=PATH,client=CLIENT,resource=RESOURCE,callback=CALLBACK,scope=SCOPE):
  st,h,b=self.begin(path,client,resource,callback,scope);self.assertEqual(st,200);self.assertEqual(h["Referrer-Policy"],"same-origin")
  self.assertNotRegex(b,r'type="checkbox"[^>]* checked')
  nonce=re.search(r'name="nonce" value="([^"]+)"',b)[1]
  st,h,b=self.h.form(path+"/consent",{"nonce":nonce,"decision":"allow",**{"member_"+self.m[m]:v for m,v in chosen.items()}},origin=ORIGIN,cookie=self.cookie)
  self.assertEqual(st,303,(st,b));self.assertEqual(h["Referrer-Policy"],"no-referrer");u=urlsplit(h["Location"])
  self.assertEqual(u.scheme+"://"+u.netloc+u.path,callback)
  return parse_qs(u.query)["code"][0]
 def exchange(self,code,path=PATH,client=CLIENT,resource=RESOURCE,callback=CALLBACK,**more):
  return self.h.form(path+"/token",{"client_id":client,"resource":ORIGIN+resource,"redirect_uri":callback,
    "grant_type":"authorization_code","code":code,"code_verifier":VERIFIER,**more})
 def grant(self,chosen,path=PATH,client=CLIENT,resource=RESOURCE,callback=CALLBACK,scope=SCOPE):
  code=self.code(chosen,path,client,resource,callback,scope)
  st,_,b=self.exchange(code,path,client,resource,callback);self.assertEqual(st,200,b)
  self.assertEqual(set(b["scope"].split()),set().union(*[set(v) for v in chosen.values()]))
  return b
 def readgrant(self):
  return self.grant({A:("mail.read",)},NATIVE_ISSUER,NATIVE_CLIENT,NATIVE_RESOURCE,NATIVE_CB,"mail.read")
 def rpc(self,resource,method,params=None,token=None):
  return self.h.request("POST",resource,{"jsonrpc":"2.0","id":1,"method":method,"params":params or {}},token=token)
 def call(self,g,name,args=None,resource=RESOURCE,status=200,error=None):
  st,_,b=self.rpc(resource,"tools/call",{"name":name,"arguments":args or {}},g);self.assertEqual(st,status,b)
  if status!=200:return b
  r=b["result"]
  if error:self.assertTrue(r["isError"],b);self.assertIn(error,r["content"][0]["text"]);return r
  self.assertFalse(r["isError"],b);return r["structuredContent"]
 def listnames(self,resource=RESOURCE):
  st,_,b=self.rpc(resource,"tools/list");self.assertEqual(st,200)
  return {t["name"] for t in b["result"]["tools"]}
 def create(self,g,who=A):
  return self.call(g,"create_draft",{"account_id":self.m[who],"to":TO,"subject":"Synthetic action draft","body":BODY})
 def sendargs(self,d,who=A,idem=IDEM):
  return {"account_id":self.m[who],"draft_id":d["draft_id"],"expected_from":who,"idempotency_key":idem}
 def stage(self,g,d,who=A,idem=IDEM):
  a=self.sendargs(d,who,idem);r=self.call(g,"request_send_review",a);self.assertEqual(r["state"],"review_pending")
  url=urlsplit(r["review_url"]);self.assertEqual((url.scheme+"://"+url.netloc,url.path),(ORIGIN,PATH+"/review-send"))
  return a,url.path+"?"+url.query
 def review(self,path):
  st,h,b=self.h.request("GET",path,cookie=self.cookie);self.assertEqual(st,200);self.assertEqual(h["Referrer-Policy"],"same-origin")
  self.assertIn('action="'+PATH+'/confirm-send"',b);return re.search(r'name="nonce" value="([^"]+)"',b)[1],b
 def decide(self,d,nonce,origin=ORIGIN,decision="approve",path=PATH):
  return self.h.form(path+"/confirm-send",{"draft":d["draft_id"],"nonce":nonce,"decision":decision},cookie=self.cookie,origin=origin)
 def test_disabled_by_default_even_with_old_and_read_connections(self):
  self.setup(enabled="0")
  self.assertEqual(self.rpc(RESOURCE,"tools/list")[0],404)
  self.assertNotIn("send_approved",self.listnames(NATIVE_RESOURCE))
  self.assertNotIn("send_approved",self.listnames(RESOURCE_PATH))
 def test_independent_write_default_no_send(self):
  self.setup(send="0")
  names=self.listnames();self.assertIn("create_draft",names);self.assertIn("set_read",names);self.assertNotIn("send_approved",names)
  st,_,b=self.begin();self.assertEqual(st,303) # unsupported send scope
  grant=self.grant({A:("mail.write",)},scope="mail.read mail.write")
  d=self.create(grant["access_token"]);self.assertEqual(d["from"],A);self.assertFalse(d["sent"])
  self.assertEqual(self.call(grant["access_token"],"request_send_review",self.sendargs(d),status=400)["error"],"unknown_tool")
  self.assertFalse(self.h.f.smtp_accepted)
 def test_explicit_granular_three_clients_and_send_once(self):
  self.setup()
  # Separate clients and callback binding; no access migration.
  desktop=self.h.connect(self.cookie,scope="mail.read",selected={self.m[A]:("mail.read",)})
  read=self.readgrant()
  self.assertEqual(self.begin(callback=NATIVE_CB)[0],400)
  self.assertEqual(self.begin(client=NATIVE_CLIENT)[0],400)
  self.assertEqual(self.call(read["access_token"],"list_mailboxes",status=401)["error"],"authorization_required")
  code=self.code({A:tuple(SCOPE.split()),B:("mail.read",)})
  self.assertEqual(self.exchange(code,callback=NATIVE_CB)[0],400)
  st,_,g=self.exchange(code);self.assertEqual(st,200);self.assertEqual(g["scope"],SCOPE);t=g["access_token"]
  self.assertEqual(self.exchange(code)[0],400)
  boxes={m["email"]:m["scopes"] for m in self.call(t,"list_mailboxes")["mailboxes"]}
  self.assertEqual(boxes,{A:SCOPE.split(),B:["mail.read"]})
  self.assertEqual(self.call(t,"list_mailboxes",resource=NATIVE_RESOURCE,status=401)["error"],"authorization_required")
  self.call(t,"create_draft",{"account_id":self.m[B],"to":TO,"subject":"No write","body":"No write"},status=403)
  ref=self.call(t,"list_mail",{"account_id":self.m[A]})["messages"][0]["message_ref"]
  self.assertEqual(self.call(t,"read_mail",{"account_id":self.m[A],"message_ref":ref})["text"],"body-only-"+A)
  self.assertFalse(self.h.f.read_flags);self.assertTrue(self.call(t,"set_read",{"account_id":self.m[A],"message_ref":ref,"read":True})["read"])
  self.call(t,"set_read",{"account_id":self.m[B],"message_ref":ref,"read":True},status=403)
  d=self.create(t);args,path=self.stage(t,d)
  self.assertEqual(self.call(t,"send_approved",args,error="Review this exact draft")["structuredContent"]["code"],"approval_required")
  self.assertEqual(self.h.request("GET",path,cookie=self.other)[0],404)
  self.assertEqual(self.h.request("GET",path.replace(PATH,ISSUER_PATH),cookie=self.cookie)[0],404)
  nonce,b=self.review(path);self.assertIn(A,b);self.assertIn(TO,b);self.assertIn("&lt;script&gt;",b)
  self.assertNotIn(B,b)
  for bad in (None,"null","https://unrelated.invalid"):
   self.assertEqual(self.decide(d,nonce,origin=bad)[0],403)
  self.assertEqual(self.decide(d,nonce,path=ISSUER_PATH)[0],403)
  self.assertEqual(self.decide(d,nonce)[0],200);self.assertFalse(self.h.f.smtp_accepted)
  self.assertEqual(self.decide(d,nonce)[0],403)
  self.call(t,"send_approved",{**args,"expected_from":B},error="Approval does not match this draft")
  for _ in range(2):
   result=self.call(t,"send_approved",args);self.assertTrue(result["provider_accepted"]);self.assertFalse(result["retry_automatically"])
  self.assertEqual(len(self.h.f.smtp_accepted),1);self.assertEqual(self.h.f.smtp_accepted[0][0],A)
  self.assertEqual(self.call(t,"send_status",{"account_id":self.m[A],"draft_id":d["draft_id"]})["state"],"provider_accepted")
  st,_,b=self.h.form(PATH+"/revoke",{"client_id":CLIENT,"resource":ORIGIN+RESOURCE,"token":g["refresh_token"]});self.assertEqual(st,200)
  self.call(t,"list_mailboxes",status=401)
  self.call(read["access_token"],"list_mailboxes",resource=NATIVE_RESOURCE)
  self.call(desktop["access_token"],"list_mailboxes",resource=RESOURCE_PATH)
 def test_action_revocation_before_dispatch_keeps_readonly(self):
  self.setup()
  onlyread=self.readgrant()
  g=self.grant({A:tuple(SCOPE.split()),B:("mail.read",)});t=g["access_token"]
  d=self.create(t);args,path=self.stage(t,d);nonce,_=self.review(path);self.assertEqual(self.decide(d,nonce)[0],200)
  status,h,b=self.h.request("GET",PATH+"/manage",cookie=self.cookie);self.assertEqual((status,h["Referrer-Policy"]),(200,"same-origin"))
  n=re.search(r'name="nonce" value="([^"]+)"',b)[1]
  self.assertEqual(self.h.form(PATH+"/disconnect",{"nonce":n,"account_id":self.m[A]},origin=ORIGIN,cookie=self.cookie)[0],303)
  self.call(t,"send_approved",args,status=403)
  self.assertFalse(self.h.f.smtp_accepted);self.assertEqual([m["email"] for m in self.call(t,"list_mailboxes")["mailboxes"]],[B])
  self.call(onlyread["access_token"],"list_mailboxes",resource=NATIVE_RESOURCE)
 def test_send_switch_preserves_exact_previous_status_after_refresh(self):
  self.setup()
  g=self.grant({A:tuple(SCOPE.split()),B:("mail.read",)});t=g["access_token"]
  d=self.create(t);args,path=self.stage(t,d);nonce,_=self.review(path)
  self.assertEqual(self.decide(d,nonce)[0],200)
  self.assertTrue(self.call(t,"send_approved",args)["provider_accepted"])
  # Instantiate the actual post-restart adapter against the same synthetic DB;
  # route the native action namespace to it. Other client routes stay intact.
  from mail_workspace_mcp import WorkspaceAdapter
  adapter=WorkspaceAdapter(self.h.app,client=CLIENT,redirect=CALLBACK,
     accounts=(A,B),write=True,send=False,native_actions=True)
  base_get,base_post=self.h.app.Handler.do_GET,self.h.app.Handler.do_POST
  def wrapped(base):
   def route(h):
    u=urlsplit(h.path)
    if u.path.startswith(PATH+"/") or u.path==RESOURCE:
     if not adapter.dispatch(h,u):h.send_json(404,{"error":"not_found"})
    else:base(h)
   return route
  with patch.object(self.h.app.Handler,"do_GET",wrapped(base_get)),patch.object(self.h.app.Handler,"do_POST",wrapped(base_post)):
   names=self.listnames();self.assertIn("send_status",names);self.assertNotIn("send_approved",names);self.assertNotIn("request_send_review",names)
   query={"account_id":self.m[A],"draft_id":d["draft_id"]}
   self.assertEqual(self.call(t,"send_status",query)["state"],"provider_accepted")
   self.call(t,"send_status",{**query,"account_id":self.m[B]},status=403)
   self.call(t,"send_approved",args,status=400)
   self.assertEqual(self.h.request("GET",path,cookie=self.cookie)[0],404)
   self.assertEqual(self.begin()[0],303)
   self.assertEqual(self.decide(d,nonce)[0],404)
   # Refresh the existing token without requesting narrower scopes; preserve
   # existing per-account send entitlement for reconciliation ONLY.
   st,_,new=self.h.form(PATH+"/token",{"client_id":CLIENT,"resource":ORIGIN+RESOURCE,
                 "grant_type":"refresh_token","refresh_token":g["refresh_token"]})
   self.assertEqual(st,200);self.assertEqual(new["scope"],SCOPE)
   self.assertEqual(self.call(new["access_token"],"send_status",query)["state"],"provider_accepted")
   self.call(new["access_token"],"send_approved",args,status=400)
   # A new consent during pause gets no mail.send entitlement.
   write=self.grant({A:("mail.read","mail.write")},scope="mail.read mail.write")
   self.call(write["access_token"],"send_status",query,status=403)
   self.assertEqual(self.h.form(PATH+"/revoke",{"client_id":CLIENT,"resource":ORIGIN+RESOURCE,"token":new["refresh_token"]})[0],200)
   self.call(new["access_token"],"send_status",query,status=401)
  self.assertEqual(len(self.h.f.smtp_accepted),1)
if __name__=="__main__":unittest.main()
