import http.server,json,threading
from pathlib import Path
from playwright.sync_api import sync_playwright
html=Path("webmail.html").read_bytes()
requests=[]
class H(http.server.BaseHTTPRequestHandler):
    def respond(self,status,body,ctype="application/json"):
        self.send_response(status);self.send_header("Referrer-Policy","no-referrer");self.send_header("Content-Type",ctype);self.send_header("Content-Length",str(len(body)));self.end_headers();self.wfile.write(body)
    def do_GET(self):
        if self.path in ("/","/mail-native-workspace-oauth"):self.respond(200,html,"text/html; charset=utf-8")
        elif self.path=="/api/me":self.respond(200,b'{"email":null}')
        elif self.path=="/api/workspace":self.respond(401,b'{"error":"workspace_required"}')
        elif self.path=="/api/providers":self.respond(404,b'{}')
        else:self.respond(404,b'{}')
    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length","0")))
        requests.append({k:self.headers.get(k) for k in ("Origin","Referer","Sec-Fetch-Mode","Sec-Fetch-Site","X-Webmail-Login","X-Webmail-Upgrade")})
        self.respond(401,b'{"error":"synthetic refusal"}')
    def log_message(self,*_):pass
s=http.server.ThreadingHTTPServer(("127.0.0.1",0),H)
threading.Thread(target=s.serve_forever,daemon=True).start()
url=f"http://127.0.0.1:{s.server_port}"
with sync_playwright() as p:
    b=p.chromium.launch(channel="msedge",headless=True)
    page=b.new_page(viewport={"width":390,"height":844},is_mobile=True,has_touch=True)
    page.add_init_script("""const v=new EventTarget();Object.assign(v,{height:844,width:390,offsetTop:0,offsetLeft:0,scale:1});Object.defineProperty(window,'visualViewport',{value:v});window.__vv=v;""")
    page.goto(url);page.locator("#em").fill("fixture@example.test")
    page.locator("#provider").select_option("aliyun");page.locator("#pw").fill("synthetic-only")
    page.locator("#pw").focus()
    page.evaluate("Object.assign(__vv,{height:340,width:384,offsetTop:220,offsetLeft:6});__vv.dispatchEvent(new Event('resize'))")
    page.wait_for_timeout(180)
    geom=page.evaluate("""()=>{const w=document.querySelector('.login-wrap'),p=document.querySelector('#pw'),r=w.getBoundingClientRect(),f=p.getBoundingClientRect();return {cls:w.classList.contains('login-keyboard'),top:r.top,left:r.left,w:r.width,h:r.height,pt:f.top,pb:f.bottom,scroll:w.scrollTop,body:window.scrollY}}""")
    print("keyboard",json.dumps(geom));assert geom["cls"] and abs(geom["top"]-220)<2 and abs(geom["left"]-6)<2 and abs(geom["w"]-384)<2 and abs(geom["h"]-340)<2
    assert geom["pt"]>=geom["top"]-2 and geom["pb"]<=geom["top"]+geom["h"]+2 and geom["body"]==0
    page.evaluate("__vv.dispatchEvent(new Event('scroll'));__vv.dispatchEvent(new Event('resize'))")
    page.wait_for_timeout(100)
    assert abs(page.locator(".login-wrap").evaluate("el=>el.scrollTop")-geom["scroll"])<3
    page.locator("#pw").blur()
    page.evaluate("Object.assign(__vv,{height:844,width:390,offsetTop:0,offsetLeft:0});__vv.dispatchEvent(new Event('resize'))")
    page.wait_for_timeout(100);assert not page.locator(".login-wrap").evaluate("el=>el.classList.contains('login-keyboard')")
    page.locator("#loginBtn").click()
    page.wait_for_timeout(150)
    print("actual login headers",json.dumps(requests[-1]));assert requests[-1]["Origin"]==url and requests[-1]["Referer"]==url+"/" and requests[-1]["X-Webmail-Login"]=="workspace-v1"
    page.evaluate("""async()=>{try{await upgradeMailbox({provider:'aliyun',email:'fixture@example.test',upgrade_csrf:'1234567890.'+'a'.repeat(64)})}catch{}}""")
    print("legacy upgrade actual headers",json.dumps(requests[-1]))
    assert requests[-1]["Origin"]==url and requests[-1]["Referer"]==url+"/" and requests[-1]["X-Webmail-Upgrade"]=="single-v1"
    # The native path does not request direct workspace login or leak a native
    # OAuth query referrer; this is a synthetic page, not actual OAuth.
    page.goto(url+"/mail-native-workspace-oauth");page.locator("#em").fill("fixture@example.test");page.locator("#provider").select_option("aliyun");page.locator("#pw").fill("synthetic-only");page.locator("#loginBtn").click()
    page.wait_for_timeout(150);print("native legacy headers",json.dumps(requests[-1]))
    assert requests[-1]["Origin"]==url and requests[-1]["Referer"] is None and requests[-1]["X-Webmail-Login"] is None
    b.close()
s.shutdown()
