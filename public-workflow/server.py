"""OpenAIGE first-party workflow server; not an email connector."""
from __future__ import annotations
import argparse, html, http.server, ipaddress, json, os, re, secrets, socket, ssl, sys, threading
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import parse_qsl,urlsplit,urlencode
from auth import AuthStore,Denied,GrantError,RateLimited,COOKIE,SESSION_TTL,READ,WRITE,csrf,scope_string,valid_token
from workspace import WorkspaceStore
ROOT=Path(__file__).resolve().parent
BODY_LIMIT=32768
ID=re.compile(r"[0-9a-f]{32}\Z")
CLIENT=re.compile(r"[A-Za-z0-9._~-]{12,128}\Z")
STATE=re.compile(r"[\x21-\x7e]{1,1024}\Z")
CHALLENGE=re.compile(r"[A-Za-z0-9_-]{43}\Z")
PROTOCOLS=("2025-03-26","2025-06-18","2025-11-25")
class APIError(Exception):
    def __init__(self,status,code,message):self.status,self.code,self.message=status,code,message
@dataclass(frozen=True)
class Config:
    origin:str
    client_id:str
    callback:str
    data_dir:Path
    trust_proxy:bool=False
    signup_enabled:bool=False
    signup_cap:int=100
    def __post_init__(self):
        o=urlsplit(self.origin)
        if (o.scheme!="https" or not o.hostname or self.origin!="https://"+o.hostname or
            not re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",o.hostname)):
            raise ValueError("configure an exact HTTPS DNS origin")
        try:ipaddress.ip_address(o.hostname)
        except ValueError:pass
        else:raise ValueError("configure a DNS origin, not an IP")
        if not CLIENT.fullmatch(self.client_id):raise ValueError("invalid OAuth client ID")
        u=urlsplit(self.callback)
        if u.scheme!="https" or not u.hostname or u.username or u.password or u.fragment or u.query or not u.path or any(ord(c)<33 or ord(c)>126 for c in self.callback):
            raise ValueError("configure an exact HTTPS callback")
        if not 1<=self.signup_cap<=1000:raise ValueError("invalid signup cap")
    @property
    def resource(self):return self.origin+"/mcp-workflow"
    @property
    def metadata(self):return self.origin+"/.well-known/oauth-protected-resource/mcp-workflow"
    @property
    def host(self):return urlsplit(self.origin).netloc
def from_env():
    return Config(os.environ["PUBLIC_WORKFLOW_ORIGIN"],os.environ["PUBLIC_WORKFLOW_CLIENT_ID"],os.environ["PUBLIC_WORKFLOW_REDIRECT_URI"],
        Path(os.environ["PUBLIC_WORKFLOW_DATA_DIR"]),os.environ.get("PUBLIC_WORKFLOW_TRUST_PROXY")=="1",
        os.environ.get("PUBLIC_WORKFLOW_SIGNUP_ENABLED")=="1",int(os.environ.get("PUBLIC_WORKFLOW_SIGNUP_CAP","100")))

def properties():
    return {
        "title":{"type":"string","minLength":1,"maxLength":100},
        "category":{"type":"string","enum":["inquiry","support","project","general"]},
        "due_date":{"type":["string","null"],"pattern":"^\\d{4}-\\d{2}-\\d{2}$"},
        "status":{"type":"string","enum":["open","done"]},
        "contact_alias":{"type":"string","maxLength":24},
        "priority":{"type":"string","enum":["normal","high"]},
    }
ITEM_ID={"type":"string","pattern":"^[0-9a-f]{32}$"}
PAGE={"limit":{"type":"integer","minimum":1,"maximum":50},"offset":{"type":"integer","minimum":0,"maximum":1000}}
DRAFT_FIELDS={"item_id":ITEM_ID,"template":{"type":"string","enum":["follow_up","status_update","acknowledgement"]},
              "tone":{"type":"string","enum":["neutral","formal","friendly"]},
              "purpose":{"type":"string","enum":["check_status","request_update","confirm_next_step","thank"]}}
def tool(name,description,props,required,*,write=False,destructive=False):
    scopes=[READ]+([WRITE] if write else [])
    security=[{"type":"oauth2","scopes":scopes}]
    return {"name":name,"description":description,"inputSchema":{"type":"object","properties":props,"required":required,"additionalProperties":False},
            "annotations":{"readOnlyHint":not write,"destructiveHint":destructive,"openWorldHint":False},
            "securitySchemes":security,"_meta":{"securitySchemes":security}}
TOOLS=[
    tool("list_work_items","List structured work items in the connected account; not email messages.",PAGE,[]),
    tool("get_work_item","Read one structured work item in the connected account.",{"item_id":ITEM_ID},["item_id"]),
    tool("create_work_item","Create one work item from a non-sensitive short label and structured fields.",properties(),["title"],write=True),
    tool("update_work_item","Update the selected work item; supplied fields replace existing values.",{"item_id":ITEM_ID,**properties()},["item_id"],write=True,destructive=True),
    tool("create_followup_draft","Create a local structured follow-up template for a work item; does not send email or store a free-text body.",DRAFT_FIELDS,list(DRAFT_FIELDS),write=True),
    tool("list_due","List open work items due by the requested date.",{"date":{"type":"string","pattern":"^\\d{4}-\\d{2}-\\d{2}$"},**PAGE},["date"]),
]
TOOLS_BY_NAME={t["name"]:t for t in TOOLS}
def no_dups(pairs):
    out={}
    for k,v in pairs:
        if k in out:raise ValueError("duplicate field")
        out[k]=v
    return out
def query(text,max_fields=20):
    return no_dups(parse_qsl(text,keep_blank_values=True,strict_parsing=True,max_num_fields=max_fields)) if text else {}
def fields(obj,allowed,required=()):
    if not isinstance(obj,dict) or set(obj)-set(allowed) or not set(required)<=set(obj):raise ValueError("invalid fields")
def page(args,*,strings=False):
    if strings:
        for key in ("limit","offset"):
            if key in args and not re.fullmatch(r"[0-9]{1,4}",args[key]):raise ValueError("invalid page")
    limit=int(args.get("limit",50)) if strings else args.get("limit",50)
    offset=int(args.get("offset",0)) if strings else args.get("offset",0)
    if type(limit) is not int or type(offset) is not int or not 1<=limit<=50 or not 0<=offset<=1000:raise ValueError("invalid page")
    return {"limit":limit,"offset":offset}
class App:
    def __init__(self,config):
        self.config=config
        self.auth=AuthStore(config.data_dir/"auth.sqlite3")
        self.auth.bind_oauth(json.dumps([config.origin,config.client_id,config.callback,config.resource],separators=(",",":")))
        self.workspace=WorkspaceStore(config.data_dir/"workspace.sqlite3")
    def invoke(self,user,name,args):
        store=self.workspace
        fields(args,TOOLS_BY_NAME[name]["inputSchema"]["properties"],TOOLS_BY_NAME[name]["inputSchema"]["required"])
        if name=="list_work_items":return {"items":store.list_items(user,**page(args))}
        if name=="get_work_item":return {"item":store.get_item(user,args["item_id"])}
        if name=="create_work_item":return {"item":store.create_item(user,args)}
        if name=="update_work_item":
            payload={k:v for k,v in args.items() if k!="item_id"}
            if not payload:raise ValueError("no changes")
            return {"item":store.update_item(user,args["item_id"],payload)}
        if name=="create_followup_draft":return {"draft":store.create_draft(user,args["item_id"],{k:v for k,v in args.items() if k!="item_id"})}
        if name=="list_due":return {"items":store.list_due(user,args["date"],**page(args))}
        raise ValueError("unknown tool")
class HTTPServer(http.server.ThreadingHTTPServer):
    daemon_threads=True
    request_deadline=30.0
    def __init__(self,address,app):
        self.app=app;self.workers=threading.BoundedSemaphore(32)
        super().__init__(address,Handler)
    def process_request(self,request,client_address):
        if not self.workers.acquire(False):
            try:
                request.settimeout(1)
                request.sendall(b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
            except OSError:pass
            self.shutdown_request(request);return
        try:super().process_request(request,client_address)
        except BaseException:self.workers.release();raise
    def process_request_thread(self,request,client_address):
        # Absolute connection budget, not an idle read timeout: a slow
        # continuous sender cannot hold a worker indefinitely.
        def expire():
            try:request.shutdown(socket.SHUT_RDWR)
            except OSError:pass
        timer=threading.Timer(self.request_deadline,expire)
        timer.daemon=True
        try:
            timer.start()
            super().process_request_thread(request,client_address)
        finally:
            timer.cancel()
            self.workers.release()
class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version="HTTP/1.1"
    server_version="OpenAIGE-Workflow"
    def setup(self):
        self.request.settimeout(15)
        super().setup()
    def log_message(self,*_):pass
    @property
    def app(self):return self.server.app
    @property
    def cfg(self):return self.app.config
    def secure(self):
        if isinstance(self.connection,ssl.SSLSocket):return True
        return self.cfg.trust_proxy and self.client_address[0] in ("127.0.0.1","::1") and self.headers.get_all("X-Forwarded-Proto",[])==["https"]
    def ip(self):
        if self.cfg.trust_proxy and self.client_address[0] in ("127.0.0.1","::1"):
            values=self.headers.get_all("X-Real-IP",[])
            if len(values)==1:
                try:return str(ipaddress.ip_address(values[0]))
                except ValueError:pass
        return self.client_address[0]
    def valid_host(self):return self.secure() and self.headers.get_all("Host",[])==[self.cfg.host]
    def origin(self):
        if self.headers.get_all("Origin",[])!=[self.cfg.origin] or self.headers.get_all("Sec-Fetch-Site",[]) not in ([],["same-origin"]):
            raise APIError(403,"origin_rejected","请求来源无效。")
    def session_cookie(self):
        values=[part.strip().split("=",1)[1] for value in self.headers.get_all("Cookie",[]) for part in value.split(";") if part.strip().startswith(COOKIE+"=")]
        return values[0] if len(values)==1 and valid_token(values[0]) else None
    def require_session(self,write=False,form_csrf=None):
        raw=self.session_cookie();user=self.app.auth.session(raw)
        if not user or not user["id"]:raise APIError(401,"login_required","请登录工作台。")
        expected=self.headers.get_all("X-Workflow-Account",[])
        if expected and expected!=[user["id"]]:raise APIError(409,"session_changed","工作台账号已变化，请重新登录。")
        if write:
            self.origin()
            values=self.headers.get_all("X-Workflow-CSRF",[]) if form_csrf is None else [form_csrf]
            if len(values)!=1 or not re.fullmatch(r"[0-9a-f]{64}",values[0]) or not secrets.compare_digest(values[0],csrf(raw)):raise APIError(403,"csrf_rejected","会话验证失败。")
        return raw,user
    def cookie(self,raw):
        return f"{COOKIE}={raw}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age={SESSION_TTL}"
    def respond(self,status,body=b"",ctype="application/json; charset=utf-8",headers=None):
        if isinstance(body,str):body=body.encode("utf-8")
        self.close_connection=True
        self.send_response(status)
        self.send_header("Content-Type",ctype)
        self.send_header("Content-Length",str(len(body)))
        self.send_header("Cache-Control","no-store")
        self.send_header("Referrer-Policy","same-origin")
        self.send_header("X-Content-Type-Options","nosniff")
        self.send_header("X-Frame-Options","DENY")
        self.send_header("Content-Security-Policy","default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
        self.send_header("Strict-Transport-Security","max-age=31536000")
        self.send_header("Connection","close")
        for k,v in (headers or {}).items():self.send_header(k,v)
        self.end_headers()
        if body and self.command!="HEAD":self.wfile.write(body)
    def json(self,status,body,headers=None):self.respond(status,json.dumps(body,ensure_ascii=False,separators=(",",":")).encode(),headers=headers)
    def error_json(self,status,code,message):self.json(status,{"code":code,"error":message})
    def body(self,mime):
        values=self.headers.get_all("Content-Length",[])
        ctype=self.headers.get_all("Content-Type",[])
        if (len(values)!=1 or not re.fullmatch(r"[0-9]{1,6}",values[0]) or int(values[0])>BODY_LIMIT
                or self.headers.get_all("Transfer-Encoding",[]) or len(ctype)!=1 or ctype[0].split(";",1)[0].strip().lower()!=mime):
            raise APIError(400,"invalid_request","请求格式无效。")
        size=int(values[0]);raw=self.rfile.read(size)
        if len(raw)!=size:raise ValueError("truncated body")
        return raw.decode("utf8","strict")
    def json_body(self):
        return json.loads(self.body("application/json"),object_pairs_hook=no_dups,parse_constant=lambda _:(_ for _ in ()).throw(ValueError("nonfinite")))
    def form(self):return query(self.body("application/x-www-form-urlencoded"))
    def do_GET(self):self.dispatch()
    def do_HEAD(self):self.dispatch()
    def do_POST(self):self.dispatch()
    def do_PATCH(self):self.dispatch()
    def do_DELETE(self):self.dispatch()
    def dispatch(self):
        self.close_connection=True
        try:
            if not self.valid_host():return self.error_json(403,"host_rejected","需要配置的 HTTPS 地址。")
            if not self.path.startswith("/") or self.path.startswith("//") or len(self.path)>8192:raise ValueError("invalid URI")
            u=urlsplit(self.path)
            if u.scheme or u.netloc or u.fragment:raise ValueError("invalid URI")
            if u.path=="/mcp-workflow":return self.mcp()
            if u.path.startswith("/oauth/") or u.path.startswith("/.well-known/"):
                return self.oauth(u)
            if u.path.startswith("/api/"):return self.api(u)
            if u.path in ("/","/index.html") and self.command in ("GET","HEAD"):
                if u.query:raise ValueError("unexpected query")
                return self.respond(200,(ROOT/"index.html").read_bytes(),"text/html; charset=utf-8")
            if u.path in ("/privacy","/terms","/support") and self.command in ("GET","HEAD") and not u.query:
                path=ROOT/(u.path[1:]+".html")
                if path.is_file():return self.respond(200,path.read_bytes(),"text/html; charset=utf-8")
            return self.error_json(404,"not_found","页面不存在。")
        except APIError as e:self.error_json(e.status,e.code,e.message)
        except RateLimited:self.error_json(429,"rate_limited","操作过于频繁，请稍后重试。")
        except Denied:self.error_json(401,"login_required","请重新登录。")
        except (ValueError,TypeError,UnicodeError):self.error_json(400,"invalid_request","请求或字段不符合限制。")
        except KeyError:self.error_json(404,"not_found","项目不存在。")
        except (BrokenPipeError,ConnectionResetError):pass
        except Exception:
            # Never log raw exceptions, passwords, OAuth tokens or content.
            try:self.error_json(500,"temporarily_unavailable","服务暂时不可用。")
            except OSError:pass
    def session_response(self,raw,user):
        return {"authenticated":True,"user":user,"csrf":csrf(raw),"signup_enabled":self.cfg.signup_enabled}
    def api(self,u):
        path=u.path;method=self.command
        if path=="/api/session" and method=="GET" and not u.query:
            raw=self.session_cookie();user=self.app.auth.session(raw)
            return self.json(200,self.session_response(raw,user) if user and user["id"] else {"authenticated":False,"signup_enabled":self.cfg.signup_enabled})
        if path in ("/api/login","/api/register") and method=="POST" and not u.query:
            self.origin();data=self.json_body();fields(data,("username","password"),("username","password"))
            try:
                if path.endswith("register"):
                    if not self.cfg.signup_enabled:return self.error_json(403,"signup_disabled","暂未开放自主注册。")
                    user=self.app.auth.register(data["username"],data["password"],self.ip(),self.cfg.signup_cap)
                else:user=self.app.auth.login(data["username"],data["password"],self.ip())
            except RateLimited:raise
            except Denied:return self.error_json(401,"invalid_login","账号或密码不正确。")
            except ValueError:return self.error_json(409,"signup_unavailable","无法创建账号，请检查输入。")
            raw=self.app.auth.new_session(user["id"],old=self.session_cookie())
            return self.json(200,self.session_response(raw,user),{"Set-Cookie":self.cookie(raw)})
        raw,user=self.require_session(write=method!="GET")
        uid=user["id"];store=self.app.workspace
        if method=="GET" and (path.startswith("/api/items") or path.startswith("/api/drafts")):
            supplied=self.headers.get_all("X-Workflow-CSRF",[])
            if (self.headers.get_all("X-Workflow-Account",[])!=[uid] or len(supplied)!=1
                    or not re.fullmatch(r"[0-9a-f]{64}",supplied[0]) or not secrets.compare_digest(supplied[0],csrf(raw))):
                raise APIError(409,"session_changed","工作台账号或会话已变化，请重新加载。")
        if path in ("/api/logout","/api/revoke") and method=="POST" and not u.query:
            fields(self.json_body(),())
            if path.endswith("logout"):
                self.app.auth.logout(raw)
                return self.json(200,{"ok":True},{"Set-Cookie":COOKIE+"=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0"})
            self.app.auth.revoke_user(uid);return self.json(200,{"ok":True})
        if path=="/api/items":
            if method=="GET":
                args=query(u.query);fields(args,PAGE)
                return self.json(200,{"items":store.list_items(uid,**page(args,strings=True))})
            if method=="POST" and not u.query:
                data=self.json_body();fields(data,properties(),("title",))
                return self.json(200,{"item":store.create_item(uid,data)})
        m=re.fullmatch(r"/api/items/([0-9a-f]{32})",path)
        if m and not u.query:
            if method=="GET":return self.json(200,{"item":store.get_item(uid,m[1])})
            if method=="PATCH":
                data=self.json_body();fields(data,properties())
                if not data:raise ValueError("empty patch")
                return self.json(200,{"item":store.update_item(uid,m[1],data)})
            if method=="DELETE":
                store.delete_item(uid,m[1]);return self.json(200,{"ok":True})
        if path=="/api/drafts":
            if method=="GET":
                args=query(u.query);fields(args,("item_id","limit","offset"))
                return self.json(200,{"drafts":store.list_drafts(uid,args.get("item_id") or None,**page(args,strings=True))})
            if method=="POST" and not u.query:
                data=self.json_body();fields(data,DRAFT_FIELDS,DRAFT_FIELDS)
                return self.json(200,{"draft":store.create_draft(uid,data["item_id"],{k:v for k,v in data.items() if k!="item_id"})})
        m=re.fullmatch(r"/api/drafts/([0-9a-f]{32})",path)
        if m and method=="DELETE" and not u.query:
            store.delete_draft(uid,m[1]);return self.json(200,{"ok":True})
        return self.error_json(404,"not_found","接口不存在。")
    def auth_metadata(self):
        return {"issuer":self.cfg.origin,"authorization_endpoint":self.cfg.origin+"/oauth/authorize",
                "token_endpoint":self.cfg.origin+"/oauth/token","revocation_endpoint":self.cfg.origin+"/oauth/revoke",
                "response_types_supported":["code"],"response_modes_supported":["query"],"grant_types_supported":["authorization_code","refresh_token"],
                "token_endpoint_auth_methods_supported":["none"],"revocation_endpoint_auth_methods_supported":["none"],
                "code_challenge_methods_supported":["S256"],"scopes_supported":[READ,WRITE],
                "authorization_response_iss_parameter_supported":True}
    def validate_client(self,q,*,redirect=False,resource_required=True):
        if q.get("client_id")!=self.cfg.client_id:raise GrantError("invalid_client")
        if redirect and q.get("redirect_uri")!=self.cfg.callback:raise GrantError("invalid_request")
        if q.get("resource",None if resource_required else self.cfg.resource)!=self.cfg.resource:raise GrantError("invalid_target")
    def auth_redirect(self,result):
        result=dict(result,iss=self.cfg.origin)
        return self.respond(303,b"","text/plain",{"Location":self.cfg.callback+"?"+urlencode(result)})
    def oauth_page(self,raw,ticket,*,cookie=None,error=""):
        pending=self.app.auth.pending(raw,ticket);user=self.app.auth.session(raw)
        hidden=''.join(f'<input type="hidden" name="{k}" value="{html.escape(v,quote=True)}">' for k,v in (("ticket",ticket),("csrf",csrf(raw))))
        if user and user["id"]:
            scope=html.escape(pending["scope"])
            body=f'<h1>授权 OpenAIGE 工作台</h1><p>以 {html.escape(user["username"])} 登录。</p><p>授权范围：{scope}。只访问本工作台的结构化项目，不访问第三方邮箱，也不会发送邮件。</p><form action="/oauth/consent" method="post">{hidden}<button name="decision" value="allow">允许授权</button><button name="decision" value="deny">拒绝</button></form>'
        else:
            body=f'<h1>登录 OpenAIGE 工作台</h1><p>请输入本站账号。不是邮箱密码，不会连接邮箱。</p><form action="/oauth/login" method="post">{hidden}<label>本站用户名<input name="username" autocomplete="username" required maxlength="32"></label><label>本站密码<input type="password" name="password" autocomplete="current-password" required maxlength="256"></label><button>登录</button></form>'
        page='<!doctype html><html lang="zh"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>OpenAIGE 工作台授权</title><style>body{font:16px system-ui;max-width:440px;margin:8vh auto;padding:24px;color:#18202d}label,input{display:block;width:100%;box-sizing:border-box;margin:8px 0}input,button{font:inherit;padding:12px}button{margin:8px}</style>'+body+f'<p role="alert">{html.escape(error)}</p></html>'
        return self.respond(200,page,"text/html; charset=utf-8",{"Set-Cookie":self.cookie(cookie)} if cookie else None)
    def oauth(self,u):
        path=u.path;method=self.command
        if method=="GET" and not u.query and path=="/.well-known/oauth-authorization-server":return self.json(200,self.auth_metadata())
        if method=="GET" and not u.query and path=="/.well-known/oauth-protected-resource/mcp-workflow":
            return self.json(200,{"resource":self.cfg.resource,"authorization_servers":[self.cfg.origin],"scopes_supported":[READ,WRITE],"bearer_methods_supported":["header"],"resource_name":"OpenAIGE Mail Workflows"})
        if path=="/oauth/authorize" and method=="GET":
            q=query(u.query);fields(q,("client_id","redirect_uri","resource","response_type","response_mode","scope","state","code_challenge","code_challenge_method"),("client_id","redirect_uri","response_type","state","code_challenge","code_challenge_method"))
            if q["client_id"]!=self.cfg.client_id or q["redirect_uri"]!=self.cfg.callback or not STATE.fullmatch(q["state"]):
                return self.json(400,{"error":"invalid_request"})
            try:
                self.validate_client(q,redirect=True)
                if q["response_type"]!="code" or q.get("response_mode","query")!="query" or q["code_challenge_method"]!="S256" or not CHALLENGE.fullmatch(q["code_challenge"]):raise GrantError("invalid_request")
                scope=scope_string(q.get("scope"))
            except GrantError as e:return self.auth_redirect({"error":str(e),"state":q["state"]})
            self.app.auth.reserve_oauth(self.ip())
            raw=self.session_cookie();new=None
            if self.app.auth.session(raw) is None:raw=new=self.app.auth.new_session()
            ticket=self.app.auth.begin(raw,q["code_challenge"],q["state"],scope)
            return self.oauth_page(raw,ticket,cookie=new)
        if path in ("/oauth/login","/oauth/consent") and method=="POST" and not u.query:
            self.origin();q=self.form()
            required=("ticket","csrf","username","password") if path.endswith("login") else ("ticket","csrf","decision")
            fields(q,required,required)
            raw=self.session_cookie()
            if self.app.auth.session(raw) is None or not re.fullmatch(r"[0-9a-f]{64}",q["csrf"]) or not secrets.compare_digest(q["csrf"],csrf(raw)):raise APIError(403,"csrf_rejected","授权请求已失效。")
            self.app.auth.pending(raw,q["ticket"])
            if path.endswith("login"):
                try:user=self.app.auth.login(q["username"],q["password"],self.ip())
                except RateLimited:raise
                except Denied:return self.oauth_page(raw,q["ticket"],error="账号或密码不正确。")
                new=self.app.auth.new_session(user["id"],old=raw,rebind_ticket=q["ticket"])
                return self.oauth_page(new,q["ticket"],cookie=new)
            if q["decision"] not in ("allow","deny"):raise ValueError("invalid decision")
            return self.auth_redirect(self.app.auth.authorize(raw,q["ticket"],q["decision"]=="allow"))
        if path in ("/oauth/token","/oauth/revoke") and method=="POST" and not u.query:
            if self.headers.get_all("Authorization",[]):return self.json(400,{"error":"invalid_client"})
            try:
                q=self.form()
                if path.endswith("revoke"):
                    fields(q,("client_id","token","token_type_hint","resource"),("client_id","token"))
                    self.validate_client(q,resource_required=False);self.app.auth.revoke(q["token"]);return self.json(200,{})
                grant=q.get("grant_type")
                if grant=="authorization_code":
                    fields(q,("client_id","resource","grant_type","code","code_verifier","redirect_uri"),("client_id","grant_type","code","code_verifier","redirect_uri"))
                    self.validate_client(q,redirect=True)
                    return self.json(200,self.app.auth.exchange(q["code"],q["code_verifier"]))
                if grant=="refresh_token":
                    fields(q,("client_id","resource","grant_type","refresh_token","scope"),("client_id","grant_type","refresh_token"))
                    self.validate_client(q)
                    return self.json(200,self.app.auth.refresh(q["refresh_token"],q.get("scope")))
                return self.json(400,{"error":"unsupported_grant_type"})
            except GrantError as e:return self.json(400,{"error":str(e)})
            except (ValueError,KeyError):return self.json(400,{"error":"invalid_request"})
        return self.error_json(404,"not_found","接口不存在。")
    def challenge(self,status=401,scope=None):
        value=f'Bearer resource_metadata="{self.cfg.metadata}"'
        if scope:value+=f', error="insufficient_scope", scope="{scope}"'
        else:value+=', error="invalid_token"'
        return self.json(status,{"error":"insufficient_scope" if scope else "invalid_token"},{"WWW-Authenticate":value})
    def mcp(self):
        if self.command!="POST":return self.json(405,{"error":"method_not_allowed"},{"Allow":"POST"})
        if urlsplit(self.path).query:return self.json(400,{"error":"invalid_request"})
        origins=self.headers.get_all("Origin",[])
        if origins and origins!=[self.cfg.origin]:return self.json(403,{"error":"origin_rejected"})
        vals=self.headers.get_all("Authorization",[])
        m=re.fullmatch(r"Bearer ([A-Za-z0-9_-]{43})",vals[0],re.I) if len(vals)==1 else None
        raw=m[1] if m else None
        try:req=self.json_body()
        except (ValueError,APIError):return self.json(400,{"jsonrpc":"2.0","id":None,"error":{"code":-32700,"message":"Parse error"}})
        if not isinstance(req,dict) or req.get("jsonrpc")!="2.0" or set(req)-{"jsonrpc","id","method","params"} or not isinstance(req.get("method"),str):
            return self.json(400,{"jsonrpc":"2.0","id":None,"error":{"code":-32600,"message":"Invalid request"}})
        ident=req.get("id")
        if "id" in req and (type(ident) not in (int,str) or isinstance(ident,str) and len(ident)>100):
            return self.json(400,{"jsonrpc":"2.0","id":None,"error":{"code":-32600,"message":"Invalid request"}})
        method=req["method"];params=req.get("params",{})
        if "id" not in req:
            return self.respond(202) if method=="notifications/initialized" else self.json(400,{"error":"invalid_request"})
        def result(value):return self.json(200,{"jsonrpc":"2.0","id":ident,"result":value})
        def rpc_error(code,message):return self.json(200,{"jsonrpc":"2.0","id":ident,"error":{"code":code,"message":message}})
        try:
            if method=="initialize":
                fields(params,("protocolVersion","capabilities","clientInfo","_meta"),("protocolVersion","capabilities","clientInfo"))
                version=params["protocolVersion"] if params["protocolVersion"] in PROTOCOLS else PROTOCOLS[-1]
                return result({"protocolVersion":version,"capabilities":{"tools":{"listChanged":False}},"serverInfo":{"name":"openaige-mail-workflows","version":"1.0.0"}})
            if method=="ping":fields(params,("_meta",));return result({})
            if method=="tools/list":fields(params,("_meta",));return result({"tools":TOOLS})
            if method!="tools/call":return rpc_error(-32601,"Method not found")
            fields(params,("name","arguments","_meta"),("name",))
            name=params["name"];args=params.get("arguments",{})
            if name not in TOOLS_BY_NAME:return rpc_error(-32602,"Unknown tool")
            required=TOOLS_BY_NAME[name]["securitySchemes"][0]["scopes"]
            # Revalidate before each tool; revoke/refresh and data operations are
            # isolated. No bearer or first-party password enters tool args.
            with self.app.auth.authorized(raw) as grant:
                if not grant:return self.challenge()
                if not set(required)<=set(grant["scope"].split()):return self.challenge(403," ".join(required))
                value=self.app.invoke(grant["user_id"],name,args)
            return result({"content":[{"type":"text","text":json.dumps(value,ensure_ascii=False)}],"structuredContent":value})
        except KeyError:return result({"isError":True,"content":[{"type":"text","text":"Work item not found."}]})
        except (ValueError,TypeError):return result({"isError":True,"content":[{"type":"text","text":"Invalid structured fields or limit. Do not provide email content or restricted information."}]})
        except Exception:return rpc_error(-32603,"Internal error")
def main(argv=None):
    parser=argparse.ArgumentParser(description="OpenAIGE first-party mail workflow service (no email connector)")
    sub=parser.add_subparsers(dest="cmd",required=True)
    serve=sub.add_parser("serve");serve.add_argument("--port",type=int,default=8927)
    for command in ("create-user","seed-demo"):
        x=sub.add_parser(command);x.add_argument("--username",required=True)
    args=parser.parse_args(argv);app=App(from_env())
    if args.cmd=="serve":
        HTTPServer(("127.0.0.1",args.port),app).serve_forever()
        return 0
    password=secrets.token_urlsafe(24);user=app.auth.create_user(args.username,password)
    if args.cmd=="seed-demo":
        one=app.workspace.create_item(user["id"],{"title":"Project kickoff","category":"project","priority":"normal"})
        app.workspace.create_item(user["id"],{"title":"Support followup","category":"support","priority":"high"})
        app.workspace.create_draft(user["id"],one["id"],{"template":"follow_up","tone":"neutral","purpose":"check_status"})
    print("First-party local credential (displayed once; do not publish):")
    print(user["username"]);print(password)
    return 0
if __name__=="__main__":raise SystemExit(main())
