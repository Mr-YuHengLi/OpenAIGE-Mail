"""Loopback fixture. An inert provider simulates SMTP and no real mail is sent."""
import base64
import contextlib
import gc
import hashlib
import http.client
import imaplib
import importlib.util
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlencode, urlsplit

from mail_workspace_mcp import AS_PATH, DEFAULT_CLIENT, ISSUER_PATH, OFFICIAL_REDIRECT, PRM_PATH, RESOURCE_PATH
import browser_workspace as web
from mail_mcp import CLIENT as PRIVATE_CLIENT


ORIGIN = "https://webmail.synthetic.invalid"
HOST = "webmail.synthetic.invalid"
PUBLIC = ORIGIN + RESOURCE_PATH
ISSUER = ORIGIN + ISSUER_PATH
PRIVATE = ORIGIN + "/mcp-mail"
OWNER = "owner@synthetic.invalid"
A = "fixture-a@mailbox-a.invalid"
B = "fixture-b@mailbox-b.invalid"
C = "fixture-c@mailbox-c.invalid"
D = "fixture-d@mailbox-d.invalid"
E = "fixture-e@mailbox-e.invalid"
EXTRA = tuple(f"fixture-{n}@mailbox-{n}.invalid" for n in range(6,11))
LIMIT_REACHED = "fixture-eleven@mailbox-eleven.invalid"
HISTORY = ("mail.read","mail.history")
ATTACHMENT = ("mail.read","mail.attachments")
EXTENDED = ("mail.read","mail.history","mail.attachments")
KEY_A = "Synthetic-test-a-only"
KEY_B = "Synthetic-test-b-only"
KEY_OWNER = "Synthetic-owner-only"
VERIFIER = "a" * 43
WRONG = "b" * 43
PROOF = base64.urlsafe_b64encode(hashlib.sha256(VERIFIER.encode()).digest()).decode().rstrip("=")
UID = 42
VALIDITY = 123


class Providers:
    """Replace all provider network entry points with exact fake accounts."""
    def __init__(self):
        self.secret = {A: ("aliyun", KEY_A), B: ("tencent_exmail", KEY_B), OWNER: ("aliyun", KEY_OWNER),
                       C: ("aliyun", "fixture-c-test"), D: ("aliyun","fixture-d-test"), E: ("aliyun","fixture-e-test")}
        self.secret.update({m:("aliyun","synthetic-key-"+str(i)) for i,m in enumerate((*EXTRA,LIMIT_REACHED))})
        self.events = []
        self.folder_lists={}
        self.totals={}
        self.multipart=set()
        self.with_unsolicited=set()
        self.suffix_uid=set()
        self.attachment_text={}

        self.before_body = None
        self.before_exists = None
        self.validity = VALIDITY
        self.subject_override = {}
        self.body_override = {}
        self.smtp_before_send = None
        self.smtp_after_handoff = None
        self.smtp_accepted = []
        self.read_flags = {}

    def fetch_fixture(self, provider, account, secret, *, timeout):
        if self.secret.get(account) != (provider, secret):
            raise imaplib.IMAP4.error("fixture credentials rejected")
        self.events.append(("imap", account, provider))
        f = self
        subject = self.subject_override.get(account, f"private {account}")
        head = (f"From: Fixture <sender@fixture.invalid>\r\nTo: {account}\r\n"
                f"Subject: {subject}\r\nMessage-ID: <fixture-42@fixture.invalid>\r\n\r\n").encode()
        body = self.body_override.get(account, f"body-only-{account}").encode()

        class FakeIMAP:
            def __init__(self):
                self.selected = None
                self.readonly = True

            def list(self):
                return "OK", f.folder_lists.get(account,[b'(\\Inbox) "/" "INBOX"', b'(\\Sent) "/" "Sent"'])

            def select(self, name, readonly=False):
                self.selected = name
                self.readonly = readonly
                f.events.append(("select_readonly" if readonly else "select_write", name, account))
                return "OK", [str(f.totals.get(account,1)).encode()]

            def response(self, item):
                assert item == "UIDVALIDITY"
                return item, [str(f.validity).encode()]

            def fetch(self, seq, query):
                assert self.selected is not None and query == "(UID)", (seq, query)
                f.events.append(("sequence_fetch",account,self.selected,seq))
                return "OK", [b"1 (UID 42)"]

            def uid(self, verb, ids, query, *extra):
                assert self.selected is not None and ids == str(UID), (verb, ids, query)
                if verb == "STORE":
                    assert not self.readonly and len(extra)==1 and extra[0]=="(\\Seen)"
                    f.read_flags[account] = query == "+FLAGS.SILENT"
                    return "OK", [b"done"]
                assert verb == "FETCH"
                if query == "(UID)":
                    if f.before_exists:f.before_exists()
                    return "OK", [b"1 (UID 42)"]
                assert self.readonly
                if query == "(BODYSTRUCTURE)":
                    main=b'("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL "7BIT" 100 2 NIL NIL NIL NIL)'
                    memo=b'("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL "7BIT" 200 5 NIL ("ATTACHMENT" ("FILENAME" "memo.txt")) NIL NIL)'
                    binpart=b'("APPLICATION" "OCTET-STREAM" NIL NIL NIL "BASE64" 4444 NIL ("ATTACHMENT" ("FILENAME" "binary.zip")) NIL NIL)'
                    parts=b'('+main+memo+binpart+b' "MIXED")' if account in f.multipart else main
                    response=b'1 (UID 42 BODYSTRUCTURE '+parts+b')'
                    if account in f.with_unsolicited:
                        other=b'("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL "7BIT" 11 1 NIL ("ATTACHMENT" ("FILENAME" "different.txt")) NIL NIL)'
                        return "OK",[b'2 (UID 9 BODYSTRUCTURE '+other+b')',response]
                    return "OK", [response]
                assert "BODY.PEEK[" in query, ("non-PEEK command", query)
                f.events.append(("peek", account, query))
                if "[1]" in query:
                    if f.before_body:f.before_body()
                    return "OK", [(b"1 (UID 42 BODY[1]", body), b")"]
                if "[2]" in query:
                    return "OK", [(b"1 (UID 42 BODY[2]",f.attachment_text.get(account,b"Synthetic note")),b")"]
                if account in f.suffix_uid:
                    return "OK", [(b"1 (BODY[HEADER.FIELDS]",head),b" UID 42 FLAGS (\\Seen))"]
                return "OK", [(b"1 (UID 42 FLAGS () BODY[HEADER.FIELDS]", head), b")"]

            def logout(self):
                return "BYE", []

            def shutdown(self):
                f.events.append(("closed", account))

        return FakeIMAP()

    @contextlib.contextmanager
    def smtp_fixture(self, provider, account, secret, *, timeout):
        if self.secret.get(account) != (provider, secret):
            raise AssertionError("unexpected SMTP use")
        self.events.append(("smtp_login_only", account))
        if self.smtp_before_send:
            self.smtp_before_send()
        fixture=self
        class FakeSMTP:
            def send_message(self,msg,*,from_addr,to_addrs):
                fixture.events.append(("smtp_handoff",from_addr,tuple(to_addrs)))
                if fixture.smtp_after_handoff:
                    fixture.smtp_after_handoff()
                fixture.smtp_accepted.append((from_addr,list(to_addrs),str(msg["Subject"]),msg.get_content().strip(),
                                             str(msg.get("In-Reply-To",""))))
                return {}
        yield FakeSMTP()


class Harness:
    def __init__(self, mode="1", writes="1", sends="1"):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=False)
        self.stack = contextlib.ExitStack()
        self.stack.callback(self.tmp.cleanup)
        self.stack.callback(gc.collect)
        self.stack.enter_context(patch.dict(os.environ, {"WEBMAIL_DATA": self.tmp.name, "WEBMAIL_DOMAIN": HOST,
            "WORKSPACE_MAIL_MCP_ENABLED":mode, "WORKSPACE_MAIL_MCP_WRITE_ENABLED":writes,
            "WORKSPACE_MAIL_MCP_SEND_ENABLED":sends,"WORKSPACE_MAIL_MCP_ACCOUNTS":",".join((A,B,C,D,E,*EXTRA)),
            "WORKSPACE_MAIL_MCP_CLIENT_ID":DEFAULT_CLIENT, "WORKSPACE_MAIL_MCP_REDIRECT_URI":OFFICIAL_REDIRECT,
             "WEBMAIL_MCP_ENABLED":"1", "WEBMAIL_MCP_ALIYUN_ACCOUNT":OWNER}))
        spec = importlib.util.spec_from_file_location("wm_synth_public", Path(__file__).with_name("app.py"))
        self.app = importlib.util.module_from_spec(spec)
        self.stack.enter_context(patch.dict(sys.modules, {spec.name: self.app}))
        spec.loader.exec_module(self.app)
        self.f = Providers()
        self.stack.enter_context(patch.object(self.app.providers, "PINNED", {OWNER:"aliyun"}))
        self.stack.enter_context(patch.object(self.app.providers, "imap_login", self.f.fetch_fixture))
        self.stack.enter_context(patch.object(self.app.providers, "smtp_login", self.f.smtp_fixture))
        self.app.init_db()
        self.app._attach_mail_mcp()
        self.mcp = self.app._attach_workspace_mail_mcp()

        class Quiet(self.app.Handler):
            def log_message(self, *args):
                pass

        self.srv = self.app.ThreadingHTTPServer(("127.0.0.1", 0), Quiet)
        self.worker = threading.Thread(target=self.srv.serve_forever, kwargs={"poll_interval": .05}, daemon=True)
        self.worker.start()
        self.stack.callback(self.stop)

    def stop(self):
        self.srv.shutdown()
        self.srv.server_close()
        self.worker.join(3)

    def close(self):
        self.stack.close()

    def request(self, method, path, payload=None, *, cookie=None, origin=None, token=None, secure=True, extras=()):
        if not isinstance(payload, bytes):
            if payload is not None:
                payload = json.dumps(payload).encode()
        with contextlib.closing(http.client.HTTPConnection("127.0.0.1", self.srv.server_port, timeout=5)) as conn:
            conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
            conn.putheader("Host", HOST)
            if secure:
                conn.putheader("X-Forwarded-Proto", "https")
            if cookie:
                conn.putheader("Cookie", cookie)
            if origin:
                conn.putheader("Origin", origin)
            if token:
                conn.putheader("Authorization", "Bearer " + token)
            for k, v in extras:
                conn.putheader(k, v)
            if payload is not None:
                conn.putheader("Content-Length", str(len(payload)))
                if not any(k.lower() == "content-type" for k, _ in extras):
                    conn.putheader("Content-Type", "application/json")
            conn.endheaders(payload)
            r = conn.getresponse()
            data = r.read()
            if "application/json" in r.headers.get("Content-Type", ""):
                data = json.loads(data)
            else:
                data = data.decode("utf-8")
            return r.status, r.headers, data

    def form(self, endpoint, values, **kw):
        return self.request("POST", endpoint, urlencode(values, doseq=True).encode(),
                            extras=(("Content-Type", "application/x-www-form-urlencoded"),), **kw)

    def login(self, account, provider, secret):
        status, h, body = self.request("POST", "/api/login", {"email": account, "provider": provider, "password": secret},
                                       origin=ORIGIN)
        assert status == 200 and body["email"] == account, body
        return h["Set-Cookie"].split(";", 1)[0]

    def auth_query(self, *, private=False, **changes):
        values = {
            "client_id": PRIVATE_CLIENT if private else DEFAULT_CLIENT,
            "resource": PRIVATE if private else PUBLIC,
            "redirect_uri": OFFICIAL_REDIRECT,
            "response_type": "code", "scope": "mail.read", "code_challenge": PROOF,
            "code_challenge_method": "S256", "state": "synthetic-state",
        }
        return ("/mail-oauth/authorize" if private else ISSUER_PATH + "/authorize") + "?" + urlencode(
            {**values, **changes}, doseq=True,
        )

    def authorize(self, cookie, private=False, **changes):
        status, hdr, body = self.request("GET", self.auth_query(private=private, **changes), cookie=cookie)
        assert status == 200, (status, body)
        m = re.search(r'name="nonce" value="([^"]+)"', body)
        assert m, body
        return m[1], hdr, body

    def consent(self, nonce, cookie, *, private=False, decision="allow", origin=ORIGIN, selected=None):
        picked={} if not selected else {"member_"+k:v for k,v in selected.items()}
        return self.form(("/mail-oauth" if private else ISSUER_PATH) + "/consent",
                         {"nonce": nonce, "decision": decision, **picked}, cookie=cookie, origin=origin)

    def code(self, cookie, private=False, scope="mail.read", selected=None):
        nonce, _, _ = self.authorize(cookie, private=private,scope=scope)
        status, h, b = self.consent(nonce, cookie, private=private,selected=selected)
        assert status == 303, (status, b)
        callback = urlsplit(h["Location"])
        assert (callback.scheme, callback.netloc, callback.path) == ("https", "chatgpt.com", "/connector_platform_oauth_redirect")
        result = parse_qs(callback.query)
        assert result["iss"] == ([ORIGIN] if private else [ISSUER]) and result["state"] == ["synthetic-state"]
        return result["code"][0]

    def exchange(self, code, *, private=False, **changes):
        return self.form(("/mail-oauth" if private else ISSUER_PATH) + "/token", {
            "client_id": PRIVATE_CLIENT if private else DEFAULT_CLIENT, "resource": PRIVATE if private else PUBLIC,
            "grant_type": "authorization_code", "code": code, "redirect_uri": OFFICIAL_REDIRECT,
            "code_verifier": VERIFIER, **changes,
        })

    def connect(self, cookie, private=False, scope="mail.read", selected=None):
        status, _, body = self.exchange(self.code(cookie, private, scope,selected), private=private)
        assert status == 200, body
        return body

    def refresh(self, refresh, **changes):
        return self.form(ISSUER_PATH + "/token", {
            "client_id": DEFAULT_CLIENT, "resource": PUBLIC, "grant_type": "refresh_token",
            "refresh_token": refresh, **changes,
        })

    def rpc(self, method, params=None, *, token=None, private=False, **kw):
        return self.request("POST", "/mcp-mail" if private else RESOURCE_PATH,
                            {"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}},
                            token=token, **kw)

    def tool(self, name, args=None, *, token=None, private=False, **kw):
        return self.rpc("tools/call", {"name": name, "arguments": args or {}}, token=token, private=private, **kw)

    def profile(self, token):
        status, _, out = self.tool("get_profile", token=token)
        assert status == 200 and not out["result"]["isError"], out
        return out["result"]["structuredContent"]






ALL="mail.read mail.history mail.attachments mail.write mail.send"
READ=("mail.read",)
WRITE=("mail.write",)
SEND=("mail.write","mail.send")
ALL_RIGHTS=tuple(ALL.split())
TO="outbound@synthetic.invalid"
BODY="Synthetic mail <script>do not run</script>"
IDEM="synthetic-idempotency-0001"

def cookie(header,name):
    for value in header.get_all("Set-Cookie",[]):
        if value.startswith(name+"="):
            return value.split(";",1)[0]
    raise AssertionError("cookie absent")

def workspace_start(h, legacy):
    st,headers,data=h.request("POST","/api/workspace/start",{},cookie=legacy,origin=ORIGIN)
    assert st==200,data
    return cookie(headers,web.COOKIE),data

def workspace_add(h,browser,info,addr):
    provider,key=h.f.secret[addr]
    status,headers,data=h.request("POST","/api/workspace/add",{"email":addr,"provider":provider,"password":key},
                     cookie=browser,origin=ORIGIN,extras=(("X-Webmail-CSRF",info["csrf"]),))
    return status,data,headers

def workspace_remove(h,browser,info,mid):
    status,headers,data=h.request("POST","/api/workspace/remove",{"member_id":mid},cookie=browser,origin=ORIGIN,
                     extras=(("X-Webmail-CSRF",info["csrf"]),))
    return status,data,headers

def mids(info):
    return {m["email"]:m["id"] for m in info["members"]}


class DefaultAndReadOnly(unittest.TestCase):
    def test_unlinked_known_tool_requests_consent_without_returning_mail(self):
        h=Harness()
        self.addCleanup(h.close)
        for tool in ("get_profile","list_mailboxes","list_mail"):
            status,_,body=h.tool(tool)
            self.assertEqual(status,200)
            result=body["result"]
            self.assertTrue(result["isError"])
            self.assertNotIn("structuredContent",result)
            challenge=result["_meta"]["mcp/www_authenticate"][0]
            self.assertIn("resource_metadata=",challenge)
            self.assertIn("mail.read",challenge)
        self.assertEqual(h.tool("get_profile",token="invalid-test")[0],401)

    def test_default_disabled_preserves_workspace_browser_and_legacy_routes(self):
        h=Harness(mode="",writes="",sends="")
        self.addCleanup(h.close)
        self.assertIsNone(h.mcp)
        self.assertEqual(h.request("GET",AS_PATH)[0],404)
        self.assertEqual(h.request("GET",RESOURCE_PATH)[0],404)
        self.assertEqual(h.request("GET","/.well-known/oauth-authorization-server")[0],200)
        legacy=h.login(A,"aliyun",KEY_A)
        browser,info=workspace_start(h,legacy)
        self.assertEqual(list(mids(info)),[A])
        self.assertNotIn("工作区 AI 邮箱授权",h.request("GET","/",cookie=browser)[2])
        with contextlib.closing(h.app.db()) as c:
            self.assertFalse(c.execute("SELECT 1 FROM sqlite_master WHERE name LIKE 'ws_mcp_%'").fetchall())

    def test_enabled_readonly_discovery_and_same_site_continuation(self):
        h=Harness(writes="",sends="")
        self.addCleanup(h.close)
        expected = {"get_profile","list_mailboxes","list_folders","list_mail","search_mail","read_mail","list_attachments","read_text_attachment"}
        self.assertEqual({t["name"] for t in h.rpc("tools/list")[2]["result"]["tools"]},expected)
        self.assertEqual(h.request("GET",AS_PATH)[2]["scopes_supported"],["mail.read","mail.history","mail.attachments"])
        self.assertEqual(h.request("GET",PRM_PATH)[2]["authorization_servers"],[ISSUER])
        a=h.login(A,"aliyun",KEY_A)
        w,data=workspace_start(h,a)
        self.assertIn("SameSite=Strict",h.request("POST","/api/workspace/start",{},cookie=a,origin=ORIGIN)[1]
                      .get("Set-Cookie",""))  # Fresh browser context for this request.
        status,_,page=h.request("GET",h.auth_query())  # Cross-site top-level request without Strict cookie.
        self.assertEqual(status,200)
        self.assertIn("继续",page)
        self.assertIn("/mail-workspace-oauth/authorize?",page)
        self.assertNotIn('name="nonce"',page)
        status,nil,err=h.request("GET",h.auth_query(scope=ALL),cookie=w)
        self.assertEqual(status,303)
        self.assertEqual(parse_qs(urlsplit(nil["Location"]).query)["error"],["invalid_scope"])
        self.assertIn("工作区 AI 邮箱授权",h.request("GET","/",cookie=w)[2])
        token=h.connect(w,selected={mids(data)[A]:READ})["access_token"]
        self.assertEqual(h.rpc("tools/list")[0],200)
        self.assertEqual(h.tool("get_profile",token=token)[0],200)
        self.assertEqual(h.tool("send_approved",{"account_id":mids(data)[A]},token=token)[0],403)


class WorkspaceFlow(unittest.TestCase):
    def setUp(self):
        self.h=Harness()
        self.addCleanup(self.h.close)
        ls=self.h.login(A,"aliyun",KEY_A)
        self.w,self.info=workspace_start(self.h,ls)
        status,ip,_=workspace_add(self.h,self.w,self.info,B)
        self.assertEqual(status,200,ip)
        self.info=ip
        self.mid=mids(ip)
        self.other,self.o_info=workspace_start(self.h,self.h.login(C,"aliyun",self.h.f.secret[C][1]))
        self.owner=self.h.login(OWNER,"aliyun",KEY_OWNER)

    def connect(self, rights=None, scope=ALL):
        rights=rights if rights is not None else {A:READ,B:ALL_RIGHTS}
        return self.h.connect(self.w,scope=scope,selected={self.mid[a]:p for a,p in rights.items()})

    def call(self,name,token,args=None,status=200,error=None):
        s,_,r=self.h.tool(name,args,token=token)
        self.assertEqual(s,status,r)
        if status!=200:return r
        res=r["result"]
        if error:
            self.assertTrue(res["isError"],r)
            self.assertIn(error,res["content"][0]["text"])
            return res
        self.assertFalse(res["isError"],r)
        return res["structuredContent"]

    def list(self,token):
        return {x["email"]:x for x in self.call("list_mailboxes",token)["mailboxes"]}

    def create(self,token,account,body=BODY):
        return self.call("create_draft",token,{"account_id":self.mid[account],"to":TO,"subject":"Synthetic draft","body":body})

    def staged(self,token,account,draft,key=IDEM):
        args={"account_id":self.mid[account],"draft_id":draft["draft_id"],"expected_from":account,"idempotency_key":key}
        r=self.call("request_send_review",token,args)
        self.assertEqual(r["state"],"review_pending")
        u=urlsplit(r["review_url"])
        return args,u.path+"?"+u.query

    def review(self,path,browser=None):
        code,_,html=self.h.request("GET",path,cookie=browser or self.w)
        self.assertEqual(code,200,html)
        return re.search(r'name="nonce" value="([^"]+)"',html)[1],html

    def decide(self,draft,nonce,browser=None,origin=ORIGIN):
        return self.h.form(ISSUER_PATH+"/confirm-send",
            {"draft":draft["draft_id"],"nonce":nonce,"decision":"approve"},cookie=browser or self.w,origin=origin)

    def test_one_grant_many_members_separate_scopes_and_explicit_ids(self):
        token=self.connect({A:READ,B:SEND})["access_token"]
        lst=self.list(token)
        self.assertEqual(set(lst),{A,B})
        self.assertEqual(lst[A]["scopes"],["mail.read"])
        self.assertEqual(lst[B]["scopes"],["mail.write","mail.send"])
        self.assertEqual(lst[A]["account_id"],self.mid[A])
        self.assertEqual(lst[B]["account_id"],self.mid[B])
        self.assertEqual(self.call("list_mail",token,{},status=400)["error"],"account_id_required")
        self.assertEqual(self.call("list_mail",token,{"account_id":mids(self.o_info)[C]},status=403)["error"],"mailbox_not_authorized")
        self.assertEqual(self.call("list_mail",token,{"account_id":self.mid[B]},status=403)["error"],"insufficient_scope")
        self.assertEqual(self.call("create_draft",token,{"account_id":self.mid[A],"to":TO,"subject":"x","body":"x"},
                                   status=403)["error"],"insufficient_scope")
        a=self.call("list_mail",token,{"account_id":self.mid[A]})
        self.assertIn(A,a["messages"][0]["subject"])
        self.assertEqual(self.create(token,B)["account_id"],self.mid[B])
        self.assertFalse(self.h.f.smtp_accepted)

    def test_scope_echo_cannot_undo_which_members_or_rights_were_checked(self):
        s={self.mid[A]:READ}
        code=self.h.code(self.w,scope=ALL,selected=s)
        status,_,data=self.h.exchange(code,scope=ALL)
        self.assertEqual(status,200,data)
        self.assertEqual(data["scope"],"mail.read")
        self.assertEqual(set(self.list(data["access_token"])),{A})
        self.assertEqual(self.h.exchange(code)[2]["error"],"invalid_grant")

    def test_write_right_is_required_at_send_review_and_after_scope_narrow(self):
        source=self.h.code(self.w,scope=ALL,selected={self.mid[A]:ALL_RIGHTS})
        self.assertEqual(self.h.exchange(source,scope="mail.send")[2]["error"],"invalid_scope")
        issued=self.h.exchange(source)[2]
        access=issued["access_token"]
        draft=self.create(access,A)
        args,path=self.staged(access,A,draft)
        self.assertEqual(self.decide(draft,self.review(path)[0])[0],200)
        self.assertEqual(self.h.refresh(issued["refresh_token"],scope="mail.send")[2]["error"],"invalid_grant")
        smaller=self.h.refresh(issued["refresh_token"],scope="mail.read mail.send")[2]
        self.assertEqual(smaller["scope"],"mail.read")
        access=smaller["access_token"]
        self.assertEqual(self.list(access)[A]["scopes"], list(READ))
        self.assertEqual(self.call("send_approved",access,args,status=403)["error"],"insufficient_scope")
        self.assertFalse(self.h.f.smtp_accepted)

    def test_scope_refresh_retains_remaining_members_profile_and_revokes_replay(self):
        t=self.connect({A:READ,B:SEND})
        gid=self.call("get_profile",t["access_token"])["id"]
        status,data,_=workspace_remove(self.h,self.w,self.info,self.mid[B])
        self.assertEqual(status,200,data)
        self.assertEqual(set(self.list(t["access_token"])),{A})
        status,_,next_token=self.h.refresh(t["refresh_token"],scope=t["scope"])
        self.assertEqual(status,200,next_token)
        self.assertEqual(next_token["scope"],"mail.read")
        self.assertEqual(self.call("get_profile",next_token["access_token"])["id"],gid)
        self.assertEqual(self.h.refresh(t["refresh_token"])[2]["error"],"invalid_grant")
        self.assertEqual(self.h.tool("get_profile",token=next_token["access_token"])[0],401)

    def test_new_workspace_member_does_not_inherit_and_cannot_insert_on_old_form(self):
        chosen=self.connect({A:READ})["access_token"]
        nonce,_,before=self.h.authorize(self.w,scope=ALL)
        self.assertNotIn(C,before)
        status,latest,_=workspace_add(self.h,self.w,self.info,C)
        self.assertEqual(status,200,latest)
        cm=mids(latest)[C]
        self.assertEqual(set(self.list(chosen)),{A})
        self.assertEqual(self.h.consent(nonce,self.w,selected={self.mid[A]:READ,cm:READ})[0],400)
        self.assertEqual(self.call("list_mail",chosen,{"account_id":cm},status=403)["error"],"mailbox_not_authorized")
        self.mid=mids(latest)
        approved=self.connect({A:READ,C:READ})["access_token"]
        self.assertEqual(set(self.list(approved)),{A,C})

    def test_ten_members_full_consent_and_stable_account_identity(self):
        for addr in (C,D,E,*EXTRA):
            st,info,_=workspace_add(self.h,self.w,self.info,addr)
            self.assertEqual(st,200,info)
            self.info=info; self.mid=mids(info)
        self.assertEqual(len(self.mid),10)
        st,info,_=workspace_add(self.h,self.w,self.info,LIMIT_REACHED)
        self.assertEqual(st,400,info)
        selected={m:ALL_RIGHTS for m in self.mid}
        token1=self.connect(selected)["access_token"]
        token2=self.connect(selected)["access_token"]
        self.assertEqual(len(self.list(token1)),10)
        self.assertEqual(self.list(token1),self.list(token2))
        self.assertEqual(self.call("get_profile",token1),self.call("get_profile",token2))
        self.h.f.events.clear()
        self.call("list_mail",token1,{"account_id":self.mid[EXTRA[-1]]})
        self.assertEqual([e[1] for e in self.h.f.events if e[0]=="imap"],[EXTRA[-1]])

    def test_histories_are_opt_in_and_custom_folder_ref_does_not_cross_grants(self):
        old=self.connect({A:READ,B:READ})["access_token"]
        fresh=self.connect({A:HISTORY,B:HISTORY})["access_token"]
        folders=[b'(\\Inbox) "/" "INBOX"',b'(\\Sent) "/" "Sent"',b'(\\Drafts) "/" "Drafts"',
                 b'(\\Trash) "/" "Trash"',b'(\\Archive) "/" "Archive"',b'() "/" "Projects/2024"',
                 b'(\\Noselect) "/" "Notes"']
        self.h.f.folder_lists[A]=folders
        self.h.f.folder_lists[B]=folders
        self.h.f.totals[A]=4200
        self.assertEqual(self.call("list_folders",old,{"account_id":self.mid[A]},status=403)["error"],"insufficient_scope")
        self.assertEqual(self.call("list_mail",old,{"account_id":self.mid[A],"page":101},status=403)["error"],"insufficient_scope")
        out=self.call("list_folders",fresh,{"account_id":self.mid[A]})
        self.assertEqual({r["role"] for r in out["folders"]},{"inbox","sent","drafts","trash","archive","custom"})
        custom=next(r["folder"] for r in out["folders"] if r["role"]=="custom")
        self.assertNotIn("Projects",custom)
        got=self.call("list_mail",fresh,{"account_id":self.mid[A],"folder":custom,"page":101})
        self.assertIn(("sequence_fetch",A,'"Projects/2024"',"2181:2200"),self.h.f.events)
        ref=got["messages"][0]["message_ref"]
        self.call("read_mail",old,{"account_id":self.mid[A],"message_ref":ref},error="not valid for this mailbox")
        self.call("read_mail",fresh,{"account_id":self.mid[B],"message_ref":ref},error="not valid for this mailbox")
        self.assertEqual(self.call("read_mail",fresh,{"account_id":self.mid[A],"message_ref":ref})["folder"],custom)
        self.call("list_mail",fresh,{"account_id":self.mid[A],"folder":"Projects/2024"},error="Invalid request")
        self.h.f.folder_lists[A]=[b'(\\Inbox) "/" "INBOX"']
        self.call("read_mail",fresh,{"account_id":self.mid[A],"message_ref":ref},error="Folder no longer available")

    def test_known_folder_remap_invalidates_its_old_ref_even_if_uid_validity_matches(self):
        token=self.connect({A:HISTORY})["access_token"]
        self.h.f.folder_lists[A]=[b'(\\Archive) "/" "Archive A"']
        ref=self.call("list_mail",token,{"account_id":self.mid[A],"folder":"archive"})["messages"][0]["message_ref"]
        self.h.f.folder_lists[A]=[b'(\\Archive) "/" "Archive B"']
        self.call("read_mail",token,{"account_id":self.mid[A],"message_ref":ref},error="Folder no longer available")

    def test_provider_uid_after_literal_preserves_readonly_metadata_and_exact_ref(self):
        token=self.connect({A:READ})["access_token"]
        self.h.f.suffix_uid.add(A)
        a=self.call("list_mail",token,{"account_id":self.mid[A]})["messages"][0]
        self.assertTrue(a["read"])
        self.assertIn(A,a["subject"])
        out=self.call("read_mail",token,{"account_id":self.mid[A],"message_ref":a["message_ref"]})
        self.assertEqual(out["text"],f"body-only-{A}")
        self.assertNotIn(A,self.h.f.read_flags)

    def test_protected_parent_body_and_folder_are_not_disclosed(self):
        access=self.connect({A:EXTENDED})["access_token"]
        self.h.f.multipart.add(A)
        self.h.f.folder_lists[A]=[b'(\\Archive) "/" "Password reset"']
        self.assertNotIn("archive",{item["folder"] for item in self.call("list_folders",access,{"account_id":self.mid[A]})["folders"]})
        self.call("list_mail",access,{"account_id":self.mid[A],"folder":"archive"},error="Folder no longer available")
        cue={"account_id":self.mid[A]}
        ref=self.call("list_mail",access,cue)["messages"][0]["message_ref"]
        att=self.call("list_attachments",access,{**cue,"message_ref":ref})["attachments"]
        selected=next(v["attachment_ref"] for v in att if v["text_available"])
        self.h.f.body_override[A]="This synthetic login message has a temporary password: dummy5678"
        self.call("read_mail",access,{**cue,"message_ref":ref},error="Authentication-related content")
        self.call("list_attachments",access,{**cue,"message_ref":ref},error="Authentication-related content")
        self.call("read_text_attachment",access,{**cue,"attachment_ref":selected},error="Authentication-related content")

    def test_attachments_additional_scope_one_selected_bounded_text_no_binary_or_secrets(self):
        token=self.connect({A:EXTENDED,B:EXTENDED})["access_token"]
        narrow=self.connect({A:READ})["access_token"]
        self.h.f.multipart.add(A)
        self.h.f.with_unsolicited.add(A)
        old=self.call("list_mail",narrow,{"account_id":self.mid[A]})["messages"][0]["message_ref"]
        self.assertEqual(self.call("list_attachments",narrow,{"account_id":self.mid[A],"message_ref":old},status=403)["error"],"insufficient_scope")
        ref=self.call("list_mail",token,{"account_id":self.mid[A]})["messages"][0]["message_ref"]
        info=self.call("list_attachments",token,{"account_id":self.mid[A],"message_ref":ref})["attachments"]
        self.assertEqual({x["filename"] for x in info},{"memo.txt","binary.zip"})
        textref=next(x["attachment_ref"] for x in info if x["filename"]=="memo.txt")
        self.assertIsNone(next(x["attachment_ref"] for x in info if x["filename"]=="binary.zip"))
        self.assertFalse(any(e[0]=="peek" and "[2]" in e[2] for e in self.h.f.events))
        self.call("read_text_attachment",token,{"account_id":self.mid[B],"attachment_ref":textref},error="not valid for this mailbox")
        self.assertEqual(self.call("read_text_attachment",token,{"account_id":self.mid[A],"attachment_ref":textref})["text"],"Synthetic note")
        self.h.f.attachment_text[A]=b"This fixture contains a temporary password: nope12345"
        self.call("read_text_attachment",token,{"account_id":self.mid[A],"attachment_ref":textref},error="Authentication-related content")
        self.h.f.attachment_text[A]=b"A"*32769
        self.call("read_text_attachment",token,{"account_id":self.mid[A],"attachment_ref":textref},error="too large")
        self.assertNotIn(A,self.h.f.read_flags)

    def test_consent_pkce_csrf_cookie_duplicates_and_wrong_workspace(self):
        nonce,_,markup=self.h.authorize(self.w,scope=ALL)
        self.assertIn("type=\"checkbox\"",markup)
        self.assertNotIn("checked",markup)
        self.assertNotIn(C,markup)
        selected={self.mid[A]:READ}
        self.assertEqual(self.h.consent(nonce,self.w,origin="https://other.invalid",selected=selected)[0],403)
        self.assertEqual(self.h.consent(nonce,self.other,selected=selected)[0],403)
        self.assertEqual(self.h.consent(nonce,self.w,selected={self.mid[A]:("mail.read","mail.read")})[0],400)
        nonce,_,_=self.h.authorize(self.w,scope=ALL)
        st,header,_=self.h.consent(nonce,self.w,selected=selected)
        self.assertEqual(st,303)
        callback=urlsplit(header["Location"])
        claims=parse_qs(callback.query)
        self.assertEqual(claims["iss"],[ISSUER])
        self.assertEqual(claims["state"],["synthetic-state"])
        self.assertEqual(self.h.consent(nonce,self.w,selected=selected)[0],403)
        self.assertEqual(self.h.exchange(claims["code"][0],code_verifier=WRONG)[2]["error"],"invalid_grant")
        self.assertEqual(self.h.exchange(claims["code"][0])[0],200)
        page=self.h.request("GET",self.h.auth_query(),cookie=self.w,extras=(("Cookie",self.other),))
        self.assertNotIn('name="nonce"',page[2])

    def test_per_member_browser_disconnect_and_stale_code_cannot_restore(self):
        access=self.connect({A:ALL_RIGHTS,B:READ})["access_token"]
        code=self.h.code(self.w,scope=ALL,selected={self.mid[B]:READ})
        status,_,markup=self.h.request("GET",ISSUER_PATH+"/manage",cookie=self.w)
        self.assertEqual(status,200)
        nonce=re.search(r'name="nonce" value="([^"]+)"',markup)[1]
        self.assertIn(B,markup)
        self.assertEqual(self.h.form(ISSUER_PATH+"/disconnect",{"nonce":nonce,"account_id":self.mid[B]},
                                      cookie=self.other,origin=ORIGIN)[0],403)
        self.assertEqual(self.h.form(ISSUER_PATH+"/disconnect",{"nonce":nonce,"account_id":self.mid[B]},
                                      cookie=self.w,origin=ORIGIN)[0],303)
        self.assertEqual(set(self.list(access)),{A})
        self.assertEqual(self.h.exchange(code)[2]["error"],"invalid_grant")
        self.assertEqual(self.call("list_mail",access,{"account_id":self.mid[A]})["account_id"],self.mid[A])

    def test_credential_rotation_revokes_just_one_member_and_drafts(self):
        access=self.connect({A:ALL_RIGHTS,B:READ})["access_token"]
        draft=self.create(access,A)
        args,path=self.staged(access,A,draft)
        mark,markup=self.review(path)
        self.assertIn(A,markup)
        self.assertNotIn(B,markup)
        self.h.f.secret[A]=("aliyun",KEY_A+"-rotated")
        status,info,_=workspace_add(self.h,self.w,self.info,A)
        self.assertEqual(status,200,info)
        self.assertEqual(mids(info)[A],self.mid[A])
        self.assertEqual(set(self.list(access)),{B})
        self.assertEqual(self.decide(draft,mark)[0],403)
        self.assertEqual(self.call("send_approved",access,args,status=403)["error"],"mailbox_not_authorized")
        with contextlib.closing(self.h.app.db()) as c:
            self.assertIsNone(c.execute("SELECT id FROM ws_mcp_drafts WHERE id=?",(draft["draft_id"],)).fetchone())
        self.assertFalse(self.h.f.smtp_accepted)
        self.assertEqual(self.call("list_mail",access,{"account_id":self.mid[B]})["account_id"],self.mid[B])

    def test_refs_and_replies_never_cross_even_with_one_grant(self):
        access=self.connect({A:ALL_RIGHTS,B:ALL_RIGHTS})["access_token"]
        out=self.call("list_mail",access,{"account_id":self.mid[A]})
        r=out["messages"][0]["message_ref"]
        a=self.call("read_mail",access,{"account_id":self.mid[A],"message_ref":r})
        self.assertEqual(a["text"],f"body-only-{A}")
        self.call("read_mail",access,{"account_id":self.mid[B],"message_ref":r},error="not valid for this mailbox")
        self.call("set_read",access,{"account_id":self.mid[B],"message_ref":r,"read":True},error="not valid for this mailbox")
        self.assertTrue(self.call("set_read",access,{"account_id":self.mid[A],"message_ref":r,"read":True})["read"])
        self.assertEqual(self.h.f.read_flags,{A:True})
        draft=self.call("prepare_reply",access,{"account_id":self.mid[A],"message_ref":r,"body":"A reply"})
        self.assertEqual(draft["to"],"sender@fixture.invalid")
        self.assertEqual(draft["account_id"],self.mid[A])
        self.assertFalse(self.h.f.smtp_accepted)

    def test_removed_workspace_member_is_not_removed_from_another_workspace(self):
        h=self.h
        local=self.connect({A:READ,B:READ})["access_token"]
        second,view=workspace_start(h,h.login(A,"aliyun",KEY_A))
        aid=mids(view)[A]
        another=h.connect(second,scope="mail.read",selected={aid:READ})["access_token"]
        self.assertNotEqual(aid,self.mid[A])
        status,_,_=workspace_remove(h,self.w,self.info,self.mid[A])
        self.assertEqual(status,200)
        self.assertEqual(set(self.list(local)),{B})
        self.assertEqual(set(self.list(another)),{A})
        self.assertEqual(self.call("list_mail",another,{"account_id":aid})["account_id"],aid)

    def test_unlink_during_body_fetch_suppresses_inflight_text_but_not_other_member(self):
        access=self.connect({A:READ,B:READ})["access_token"]
        ref=self.call("list_mail",access,{"account_id":self.mid[A]})["messages"][0]["message_ref"]
        def unlink():
            assert workspace_remove(self.h,self.w,self.info,self.mid[A])[0]==200
        self.h.f.before_body=unlink
        status,_,body=self.h.tool("read_mail",{"account_id":self.mid[A],"message_ref":ref},token=access)
        self.assertEqual((status,body["error"]),(403,"mailbox_authorization_changed"))
        self.assertNotIn("body-only",json.dumps(body))
        self.assertEqual(set(self.list(access)),{B})

    def test_revocation_during_existence_fetch_prevents_flag_write(self):
        access=self.connect({A:ALL_RIGHTS,B:READ})["access_token"]
        ref=self.call("list_mail",access,{"account_id":self.mid[A]})["messages"][0]["message_ref"]
        def unlink():
            assert workspace_remove(self.h,self.w,self.info,self.mid[A])[0]==200
        self.h.f.before_exists=unlink
        self.call("set_read",access,{"account_id":self.mid[A],"message_ref":ref,"read":True},
                  error="Mail flag could not be updated")
        self.assertNotIn(A,self.h.f.read_flags)
        self.assertIn(B,self.list(access))

    def test_send_attempt_budget_survives_revoke_and_regrant_for_same_address(self):
        with patch("mail_workspace_actions.SEND_MAX_HOUR",1):
            access=self.connect({A:ALL_RIGHTS,B:ALL_RIGHTS})["access_token"]
            first=self.create(access,A)
            args,path=self.staged(access,A,first)
            self.assertEqual(self.decide(first,self.review(path)[0])[0],200)
            self.assertTrue(self.call("send_approved",access,args)["provider_accepted"])
            _,_,ui=self.h.request("GET",ISSUER_PATH+"/manage",cookie=self.w)
            nonce=re.search(r'name="nonce" value="([^"]+)"',ui)[1]
            self.assertEqual(self.h.form(ISSUER_PATH+"/disconnect",{"nonce":nonce,"account_id":self.mid[A]},
                                          cookie=self.w,origin=ORIGIN)[0],303)
            new=self.connect({A:ALL_RIGHTS,B:ALL_RIGHTS})["access_token"]
            second=self.create(new,A)
            args,path=self.staged(new,A,second)
            self.assertEqual(self.decide(second,self.review(path)[0])[0],200)
            self.call("send_approved",new,args,error="Sending is temporarily paused")
            third=self.create(new,B)
            args,path=self.staged(new,B,third)
            self.assertEqual(self.decide(third,self.review(path)[0])[0],200)
            self.assertTrue(self.call("send_approved",new,args)["provider_accepted"])
        self.assertEqual([row[0] for row in self.h.f.smtp_accepted],[A,B])

    def test_long_header_is_bounded_and_not_reported_to_ai(self):
        access=self.connect({A:READ,B:READ})["access_token"]
        self.h.f.subject_override[A]="Long synthetic subject".ljust(8500,"a")
        listed=self.call("list_mail",access,{"account_id":self.mid[A]})
        self.assertEqual(listed["messages"],[])
        searched=self.call("search_mail",access,{"account_id":self.mid[A],"query":"synthetic subject"})
        self.assertEqual(searched["messages"],[])
        self.assertIn(B,self.call("list_mail",access,{"account_id":self.mid[B]})["messages"][0]["subject"])
        self.assertTrue(all("<0.8193>" in e[2] for e in self.h.f.events if e[0]=="peek"))

    def test_unlink_other_member_preserves_approved_sender_and_update_has_no_scope_adoption(self):
        access=self.connect({A:ALL_RIGHTS,B:READ})["access_token"]
        draft=self.create(access,A)
        args,path=self.staged(access,A,draft)
        nonce,_=self.review(path)
        self.assertEqual(self.decide(draft,nonce)[0],200)
        status,info,_=workspace_remove(self.h,self.w,self.info,self.mid[B])
        self.assertEqual(status,200,info)
        self.assertEqual(set(self.list(access)),{A})
        self.assertTrue(self.call("send_approved",access,args)["provider_accepted"])
        self.assertEqual(self.h.f.smtp_accepted[0][0],A)

    def test_send_preview_one_member_owner_confirmation_exact_canonical_data(self):
        access=self.connect({A:ALL_RIGHTS,B:ALL_RIGHTS})["access_token"]
        draft=self.create(access,A)
        args,path=self.staged(access,A,draft)
        self.call("send_approved",access,args,error="Review this exact draft")
        self.call("send_approved",access,{**args,"confirm":True},error="Invalid request")
        self.call("send_approved",access,{**args,"account_id":self.mid[B],"expected_from":B},error="Draft not available")
        self.assertEqual(self.h.request("GET",path,cookie=self.other)[0],404)
        no_cookie=self.h.request("GET",path)
        self.assertNotIn(BODY,no_cookie[2])
        self.assertIn("继续",no_cookie[2])
        nonce,markup=self.review(path)
        self.assertIn(A,markup)
        self.assertIn(TO,markup)
        self.assertIn("&lt;script&gt;",markup)
        self.assertNotIn(B,markup)
        self.assertEqual(self.decide(draft,nonce,browser=self.other)[0],403)
        self.assertEqual(self.decide(draft,nonce,origin="https://other.invalid")[0],403)
        self.assertEqual(self.decide(draft,nonce)[0],200)
        self.assertEqual(self.decide(draft,nonce)[0],403)
        self.assertFalse(self.h.f.smtp_accepted)
        actual=self.call("send_approved",access,args)
        self.assertEqual((actual["account_id"],actual["state"],actual["delivery_proven"]),(self.mid[A],"provider_accepted",False))
        self.assertTrue(self.call("send_approved",access,args)["provider_accepted"])
        self.assertEqual(self.h.f.smtp_accepted,[(A,[TO],"Synthetic draft",BODY,"")])

    def test_concurrent_send_and_timeout_use_existing_claim_not_repeat(self):
        access=self.connect({A:ALL_RIGHTS,B:READ})["access_token"]
        draft=self.create(access,A)
        args,path=self.staged(access,A,draft)
        nonce,_=self.review(path)
        self.assertEqual(self.decide(draft,nonce)[0],200)
        ready,free=threading.Event(),threading.Event()
        def pause_then_timeout():
            ready.set()
            free.wait(3)
            raise TimeoutError("fixture SMTP acknowledgement unknown")
        self.h.f.smtp_after_handoff=pause_then_timeout
        output=[]
        worker=threading.Thread(target=lambda:output.append(self.h.tool("send_approved",args,token=access)))
        worker.start()
        self.assertTrue(ready.wait(3))
        try:self.assertEqual(self.call("send_approved",access,args)["state"],"dispatching")
        finally:free.set();worker.join(4)
        self.assertEqual(output[0][2]["result"]["structuredContent"]["state"],"delivery_unknown")
        self.assertEqual(self.call("send_approved",access,args)["state"],"delivery_unknown")
        self.assertEqual(sum(e[0]=="smtp_handoff" for e in self.h.f.events),1)

    def test_legacy_owner_token_is_independent_and_workspace_logout_revokes_all_group_members(self):
        old=self.h.connect(self.owner,private=True)["access_token"]
        new=self.connect({A:READ,B:READ})["access_token"]
        self.assertEqual(self.h.tool("mail_account",token=old,private=True)[0],200)
        self.assertEqual(self.h.tool("get_profile",token=old)[0],401)
        self.assertEqual(self.h.tool("mail_account",token=new,private=True)[0],401)
        st,_,_=self.h.request("POST","/api/logout",{},cookie=self.w,origin=ORIGIN,
                              extras=(("X-Webmail-CSRF",self.info["csrf"]),))
        self.assertEqual(st,200)
        self.assertEqual(self.h.tool("list_mailboxes",token=new)[0],401)
        self.assertEqual(self.h.tool("mail_account",token=old,private=True)[0],200)


if __name__=="__main__":
    unittest.main(verbosity=2)
