"""Four-action menu and contextual mail controls, real Edge synthetic routes."""
import os,json,re,threading,time
from pathlib import Path
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from urllib.parse import urlsplit,parse_qs
from playwright.sync_api import sync_playwright,expect
ROOT=Path(__file__).resolve().parents[1];HTML=Path(os.environ.get("HTML_PATH",str(ROOT/"patched/webmail.html"))).read_bytes()
A="a"*43;B="b"*43;C="c"*43;TOKEN="d"*64
CSP="default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; frame-ancestors *; base-uri 'self'; form-action 'self'"
build=re.search(rb'<meta name="oa-webmail-build" content="([a-f0-9]{12})"',HTML)
members=[];version=1;logged=True;calls=[]
PROVIDERS={"default":"auto","providers":[{"id":"qq","label":"QQ 邮箱","enabled":True,"auth":"app_password","domains":["qq.com"],"hint":"授权码"},{"id":"aliyun","label":"阿里企业邮箱","enabled":True,"auth":"password_or_app_password","domains":[],"hint":"邮箱密码"}]}
def workspace():return {"members":members,"member_limit":10,"csrf":TOKEN,"version":version}
def row(m=A,i=0,f="inbox"):
 return {"uid":17+i,"uid_validity":401 if m==A else 402 if m==B else 403,"member_id":m,"folder":f,"subject":"Synthetic row "+str(i),"from":"Sender <sender@example.invalid>","to":"a@example.invalid","date":"2026-12-22 14:25","read":True}
class Handler(BaseHTTPRequestHandler):
 def log_message(self,*_):pass
 def respond(self,x,status=200,ctype="application/json; charset=utf-8"):
  b=x if isinstance(x,bytes) else json.dumps(x).encode()
  self.send_response(status);self.send_header("Content-Type",ctype);self.send_header("Content-Length",str(len(b)));self.send_header("Content-Security-Policy",CSP);self.send_header("Cache-Control","no-store");self.end_headers()
  try:self.wfile.write(b)
  except (BrokenPipeError,ConnectionResetError):pass
 def do_POST(self):
  global logged,version
  path=urlsplit(self.path).path;d=json.loads(self.rfile.read(int(self.headers.get("Content-Length","0"))) or b"{}");m=self.headers.get("X-Webmail-Member")
  calls.append(("POST",path,m,d));assert self.headers.get("X-Webmail-CSRF")==TOKEN
  if path=="/api/workspace/add":
   assert d=={"email":"fixture@qq.com","provider":"qq","password":"fixture-code"};members.append({"id":C,"email":d["email"],"provider":"qq"});version+=1
   return self.respond(workspace())
  if path=="/api/action":
   assert m==B and d=={"folder":"inbox","action":"read","uids":[17],"uid_validity":402},(m,d)
   return self.respond({"ok":True})
  if path=="/api/logout":
   logged=False;return self.respond({"ok":True})
  return self.respond({},403)
 def do_GET(self):
  u=urlsplit(self.path);q=parse_qs(u.query);path=u.path;m=self.headers.get("X-Webmail-Member",A);calls.append(("GET",self.path,m,None))
  if path=="/":return self.respond(HTML,ctype="text/html; charset=utf-8")
  if path=="/api/ui-version":return self.respond({"build":build[1].decode() if build else "deadbeef0123"})
  if path=="/api/providers":return self.respond(PROVIDERS)
  if path=="/api/workspace":return self.respond(workspace() if logged else {"error":"not logged"},200 if logged else 401)
  if path=="/api/me":return self.respond({"email":"a@example.invalid"} if logged else {"error":"not logged"},200 if logged else 401)
  if path=="/api/folders":return self.respond({"folders":[{"key":"inbox","name":"INBOX","role":"inbox"},{"key":"drafts","name":"Drafts","role":"drafts"},{"key":"trash","name":"Trash","role":"trash"}]})
  if path=="/api/list":
   f=q.get("folder",["inbox"])[0]
   return self.respond({"messages":[row(m,i,f) for i in range(3)],"uid_validity":row(m)["uid_validity"],"folder_snapshot_id":"fixture","pages":1,"total":3,"unread":0})
  if path=="/api/workspace/inbox":return self.respond({"items":[row(A),row(B)],"snapshot_id":"fixture","total":2,"has_more":False})
  if path=="/api/message":
   d=dict(row(m,int(q["uid"][0])-17,q["folder"][0]),text="Original email body 123456",html="<p>Original email body 123456</p>",attachments=[],fromAddresses=["sender@example.invalid"],toAddresses=["a@example.invalid"],ccAddresses=[],replyToAddresses=["sender@example.invalid"],messageId="<id@fixture.invalid>",references=[])
   return self.respond(d)
  if path=="/api/compose/limits":return self.respond({"smtp_message_bytes":100000000})
  return self.respond({},404)
server=ThreadingHTTPServer(("127.0.0.1",0),Handler);threading.Thread(target=server.serve_forever,daemon=True).start()
origin=f"http://127.0.0.1:{server.server_port}"
def wait(p,expr,ms=10000):
 until=time.monotonic()+ms/1000
 while time.monotonic()<until:
  if p.evaluate(expr):return
  p.wait_for_timeout(80)
 raise AssertionError(expr)
def menu(p,reader=False):
 p.locator("#readerMoreTrigger" if reader else "#mailMoreTrigger").click()
 d=p.locator("#mailMore");d.wait_for()
 assert d.locator(".mail-more-item").all_text_contents()==["添加账号","切换账号","退出登录","开源代码"],d.inner_text()
 assert d.locator(".oa-build-footer").count()==0
 assert d.get_by_role("link",name="开源代码").get_attribute("href")=="https://github.com/Mr-YuHengLi/OpenAIGE-Mail"
 return d
def run(b,w):
 global members,version,logged
 members=[{"id":A,"email":"a@example.invalid","provider":"aliyun"},{"id":B,"email":"b@example.invalid","provider":"aliyun"}];version=1;logged=True;calls.clear()
 c=b.new_context(timezone_id="Asia/Shanghai",viewport={"width":w,"height":844 if w<900 else 900},is_mobile=w<900,has_touch=w<900,device_scale_factor=1,locale="zh-CN",service_workers="block")
 out=[];errors=[];c.route("**/*",lambda r:r.continue_() if r.request.url.startswith(origin+"/") else (out.append(r.request.url),r.abort()))
 c.add_init_script("Object.defineProperty(globalThis,'Translator',{value:undefined,configurable:true});Object.defineProperty(globalThis,'LanguageDetector',{value:undefined,configurable:true});Object.defineProperty(globalThis,'Worker',{value:undefined,configurable:true})")
 p=c.new_page();p.set_default_timeout(10000);p.on("pageerror",lambda e:errors.append(str(e)));p.goto(origin+"/");p.wait_for_selector(".topbar")
 try:
  if build:assert p.locator("#mailBuildZone .oa-build-footer").count()==1
  d=menu(p);d.get_by_role("button",name="添加账号",exact=True).click()
  expect(p.locator("#accountSheetTitle")).to_have_text("添加邮箱")
  assert p.locator("#mailAccounts form").count()==1 and p.locator("#accountAdd").count()==0
  expect(p.locator("#provider")).to_be_enabled();p.locator("#em").fill("fixture@qq.com")
  p.locator("#pw").fill("fixture-code");expect(p.locator("#loginBtn")).to_be_enabled();p.locator("#loginBtn").click()
  wait(p,"activeMember==="+json.dumps(C)+"&&folder==='inbox'");p.locator(".row-open").first.wait_for()
  d=menu(p);d.get_by_role("button",name="切换账号",exact=True).click()
  expect(p.locator("#accountSheetTitle")).to_have_text("切换账号");assert p.locator("#mailMore").count()==0 and p.locator("dialog[open]").count()==1
  current=p.locator('[data-switch-member="'+C+'"]');assert current.get_attribute("aria-current")=="true" and current.locator(".selected-account-mark").count()==1
  assert current.locator(".selected-account-mark").evaluate("(e)=>getComputedStyle(e).backgroundColor")!="rgba(0, 0, 0, 0)"
  entries=p.locator(".account-sheet-entry");assert entries.count()==3
  boxes=[entries.nth(i).bounding_box() for i in range(3)];assert all(boxes[i]["y"]+boxes[i]["height"]<=boxes[i+1]["y"]+1 for i in range(2))
  p.locator('[data-switch-member="'+B+'"]').click();wait(p,"activeMember==="+json.dumps(B)+"&&rowRefs.size===3")
  p.locator(".row-open").first.wait_for();p.wait_for_timeout(200)
  # Toolbar independent of account menu, normal list fits phone width.
  for id in ("mailSearchToggle","refreshBtn","mailSelectToggle"):
   btn=p.locator("#"+id);assert btn.is_visible()
   box=btn.bounding_box();assert box["x"]>=0 and box["x"]+box["width"]<=w+1
   if w<900:assert box["height"]>=44
  p.locator("#mailSearchToggle").click();expect(p.locator("#q")).to_be_visible()
  p.locator("#q").fill("synthetic");p.locator("#q").press("Enter");wait(p,"query==='synthetic'");p.wait_for_timeout(300)
  p.locator(".search-stop").click();wait(p,"query===''");p.wait_for_timeout(300)
  assert p.locator("#mailSearchToggle").get_attribute("aria-expanded")=="false"
  old=len(calls);p.locator("#refreshBtn").click();p.wait_for_timeout(300)
  assert any("/api/list?" in q and "force=1" in q for _,q,_,_ in calls[old:])
  # Selection has contextual operations, and account dialog remains exactly four items even while selected.
  p.locator("#mailSelectToggle").click();p.locator(".row-open").first.click()
  assert p.evaluate("selected.size")==1
  assert p.get_by_role("button",name="标为已读",exact=True).is_visible()
  d=menu(p);assert d.get_by_role("button",name="标为已读",exact=True).count()==0
  d.locator("[data-more-close]").click()
  p.get_by_role("button",name="标为已读",exact=True).click();wait(p,"!mailSelectMode&&selected.size===0");p.wait_for_timeout(300)
  # Reader operations preserved and automatic translation preference lives outside the account menu.
  p.locator(".row-open").first.click();p.locator("#mbody .mbody").wait_for()
  assert p.get_by_role("button",name="回复",exact=True).is_visible() and p.get_by_role("button",name="转发",exact=True).is_visible()
  unread=p.get_by_role("button",name="标为未读",exact=True);assert unread.locator("span").inner_text()=="标为未读" and unread.locator("svg circle").count()==1
  t=p.locator("#readerAutoToggle");expect(t).to_be_visible();assert t.get_attribute("aria-pressed")=="true"
  t.click();assert t.get_attribute("aria-pressed")=="false"
  if w<900:d=menu(p,True);d.locator("[data-more-close]").click()
  assert p.locator("#mbody").inner_text().find("123456")>=0
  p.locator("#readBack").click();p.locator(".row-open").first.wait_for()
  if w<900:assert p.locator(".phone-toolbar button").is_visible()
  else:assert p.locator(".compose-btn").is_visible()
  # All-Inbox exposes only refresh list command, no forbidden cross-mailbox batch selection.
  p.evaluate("inboxAll()");p.locator(".row-all").first.wait_for()
  assert p.locator("#mailSearchToggle").count()==0 and p.locator("#mailSelectToggle").count()==0 and p.locator("#refreshBtn").is_visible()
  d=menu(p);d.get_by_role("button",name="退出登录",exact=True).click()
  p.locator("#loginForm").wait_for();assert any(x[1]=="/api/logout" for x in calls)
  assert not out and not errors,(out,errors)
  print("PASS",w,"four menu actions, direct add/switch, scoped contextual bulk, search/refresh, reader/toggle, logout, version outside",flush=True)
 finally:c.close()
try:
 with sync_playwright() as pw:
  b=pw.chromium.launch(executable_path=r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",headless=True,args=["--no-proxy-server","--disable-background-networking","--disable-component-update","--disable-sync","--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"])
  for w in (320,390,1440):run(b,w)
  b.close()
finally:server.shutdown()
