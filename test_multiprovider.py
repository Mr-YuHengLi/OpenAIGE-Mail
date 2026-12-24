"""Isolated stdlib HTTP acceptance, mocked provider endpoints, no real account or email."""
import contextlib
import gc
import hashlib
import http.client
import imaplib
import io
import json
import os
from pathlib import Path
import smtplib
import sqlite3
import ssl
import tempfile
import threading
import time
import unittest
from unittest import mock

_TMP = tempfile.TemporaryDirectory(prefix="wm-provider-synthetic-")
os.environ["WEBMAIL_DATA"] = _TMP.name
os.environ["WEBMAIL_MCP_ENABLED"] = "1"
os.environ["WEBMAIL_MCP_ALIYUN_ACCOUNT"] = "office@example.invalid"
import app
import mail_mcp
import mail_providers as mp


class Fixture:
    def __init__(self):
        self.events = []
        self.fail = None
        self.advertises_tls = True

    def imap(self, host, port, *, ssl_context, timeout):
        self.events.append(("imap", host, port, ssl_context))
        if self.fail == "cert":
            raise ssl.SSLCertVerificationError("fixture certificate")
        f = self
        class I:
            capabilities=("IMAP4REV1", "ID")
            def login(self, addr, secret):
                f.events.append(("imap_auth", host, addr))
                if f.fail == "imap_auth":
                    raise imaplib.IMAP4.error("provider authentication refused")
            def _simple_command(self, cmd, blob):
                f.events.append(("imap_id", host, cmd))
                return "OK", []
            def _untagged_response(self, *args): return "OK", []
            def shutdown(self): pass
            def logout(self): f.events.append(("imap_logout", host)); return "BYE", []
            def noop(self): return "OK", []
            def select(self, name, readonly=False):
                f.events.append(("imap_select", host, bool(readonly))); return "OK", [b"0"]
            def list(self): return "OK", [b'(\\Inbox) "/" "INBOX"', b'(\\Sent) "/" "Sent"']
            def uid(self, *args): return "OK", [b""]
            def append(self,*args): f.events.append(("imap_append",host)); return "OK",[b""]
        return I()

    def smtp(self, host, port, *, timeout, context=None):
        self.events.append(("smtp", host, port, context))
        f = self
        class S:
            secure = context is not None
            def __enter__(self): return self
            def __exit__(self,*args): return False
            def ehlo(self): f.events.append(("ehlo", host)); return 250,b"ok"
            def has_extn(self,key): return key=="starttls" and f.advertises_tls
            def starttls(self,context):
                f.events.append(("starttls",host,context))
                if f.fail=="smtp_cert":
                    raise ssl.SSLCertVerificationError("mock STARTTLS certificate")
                self.secure=True
                return 220,b"go"
            def login(self,addr,passwd):
                if not self.secure: raise AssertionError("AUTH before TLS")
                f.events.append(("smtp_auth",host,addr))
                if f.fail=="smtp_auth":
                    raise smtplib.SMTPAuthenticationError(535,b"fixture password rejected")
            def send_message(self,em):
                f.events.append(("smtp_send", host, str(em["Subject"])))
        return S()


class Cases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        app._attach_mail_mcp()
        class Quiet(app.Handler):
            def log_message(self,*args): pass
        cls.srv = app.ThreadingHTTPServer(("127.0.0.1",0), Quiet)
        cls.servethread = threading.Thread(target=cls.srv.serve_forever, daemon=True)
        cls.servethread.start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        cls.servethread.join(5)

    def setUp(self):
        self.sub = tempfile.TemporaryDirectory(dir=_TMP.name)
        self.addCleanup(Cases._cleanup_temp_db,self)
        self.addCleanup(gc.collect)
        self.addCleanup(mock.patch.stopall)
        mock.patch.object(app,"DB_PATH",str(Path(self.sub.name)/"db.sqlite3")).start()
        app._boxes.clear()
        app._recent_failures.clear()
        app._active_logins.clear()
        self.f = Fixture()
        mock.patch.object(mp.imaplib,"IMAP4_SSL",self.f.imap).start()
        mock.patch.object(mp.smtplib,"SMTP_SSL",self.f.smtp).start()
        mock.patch.object(mp.smtplib,"SMTP",self.f.smtp).start()
        app.init_db()

    def _cleanup_temp_db(self):
        # SQLite connection context managers commit but do not close.
        # HTTP/worker cleanup can briefly retain handles after response delivery,
        # especially on Windows. Retry only the transient sharing violation,
        # still fail if the handles did not close within a bounded interval.
        deadline=time.monotonic()+2.0
        while True:
            gc.collect()
            try:
                self.sub.cleanup()
                return
            except PermissionError as exc:
                if getattr(exc,"winerror",None)!=32 or time.monotonic()>=deadline:
                    raise
                time.sleep(0.05)

    def http(self, method, path, obj=None, cookie=None, secure=True):
        h={"Host":"webmail.synthetic.invalid"}
        if secure: h["X-Forwarded-Proto"]="https"
        if cookie: h["Cookie"]=cookie
        body=None
        if obj is not None:
            body=json.dumps(obj).encode()
            h["Content-Type"]="application/json"
        c=http.client.HTTPConnection("127.0.0.1",self.srv.server_port,timeout=5)
        c.request(method,path,body,h)
        r=c.getresponse()
        data=r.read()
        h=dict(r.getheaders())
        c.close()
        return r.status, json.loads(data) if data and "application/json" in h.get("Content-Type","") else data, h

    def login(self, email, provider, password="synthetic-fixture", **kwargs):
        obj={"email":email,"password":password}; obj.update(kwargs)
        if provider is not ...: obj["provider"]=provider
        return self.http("POST","/api/login",obj)

    def test_public_catalog(self):
        code,data,_=self.http("GET","/api/providers")
        self.assertEqual(code,200)
        self.assertEqual(data["default"],"aliyun"); self.assertEqual(len(data["providers"]),9)
        self.assertEqual([p["id"] for p in data["providers"] if not p["enabled"]],["outlook"])
        for p in data["providers"]:
            self.assertEqual(set(p),{"id","label","auth","domains","hint","enabled"})

    def test_credentials_require_https_and_fixed_provider(self):
        for pid in [None,"","bad",[],{},123]:
            self.assertEqual(self.login("test@corp.invalid",pid)[0],400)
        for param in ["host","imap_host","port","starttls","imaps","verify_tls","redirect","smtp_port","tls"]:
            self.assertEqual(self.login("test@corp.invalid","aliyun",**{param:"example.invalid"})[0],400)
        self.assertEqual(self.login("example@outlook.com","outlook")[1]["code"],"oauth_unavailable")
        self.assertEqual(self.http("POST","/api/login",{"email":"fixture@corp.invalid","password":"fake"},secure=False)[0],403)
        with mock.patch.object(mp,"PINNED",{"office@example.invalid":"aliyun"}):
            for addr,pid in [("fixture@gmail.com","qq"),("a@example.invalid","netease163"),("office@example.invalid","tencent_exmail")]:
                self.assertEqual(self.login(addr,pid)[0],401)
        self.assertEqual(self.f.events,[])

    def test_eight_provider_logins_sessions_and_registry(self):
        cases={
            "aliyun":("a@corp.invalid","imap.qiye.aliyun.com","smtp.qiye.aliyun.com",465),
            "qq":("b@foxmail.com","imap.qq.com","smtp.qq.com",465),
            "netease163":("c@163.com","imap.163.com","smtp.163.com",465),
            "netease126":("d@126.com","imap.126.com","smtp.126.com",465),
            "tencent_exmail":("e@corp.invalid","imap.exmail.qq.com","smtp.exmail.qq.com",465),
            "gmail":("f@gmail.com","imap.gmail.com","smtp.gmail.com",465),
            "icloud":("g@icloud.com","imap.mail.me.com","smtp.mail.me.com",587),
            "yahoo":("h@yahoo.com","imap.mail.yahoo.com","smtp.mail.yahoo.com",465),
        }
        for pid,(addr,imap,smtp,port) in cases.items():
            with self.subTest(provider=pid):
                self.f.events.clear()
                code,out,headers=self.login(addr, ... if pid=="aliyun" else pid)
                self.assertEqual((code,out["provider"]),(200,pid))
                self.assertTrue(all(x in headers["Set-Cookie"] for x in ("HttpOnly","Secure","SameSite")))
                self.assertNotIn("synthetic-fixture",json.dumps(out))
                self.assertEqual([e[1:3] for e in self.f.events if e[0]=="imap"],[(imap,993)])
                self.assertEqual([e[1:3] for e in self.f.events if e[0]=="smtp"],[(smtp,port)])
                self.assertEqual([e[1:] for e in self.f.events if e[0]=="smtp_auth"],[(smtp,addr)])
                for event in self.f.events:
                    if event[0] in ("smtp","imap","starttls") and isinstance(event[-1],ssl.SSLContext):
                        self.assertTrue(event[-1].check_hostname)
                        self.assertEqual(event[-1].verify_mode,ssl.CERT_REQUIRED)
                        self.assertGreaterEqual(event[-1].minimum_version,ssl.TLSVersion.TLSv1_2)
                if pid in ("netease163","netease126"):
                    kinds=[e[0] for e in self.f.events]
                    self.assertLess(kinds.index("imap_id"),kinds.index("imap_select"))
                self.assertFalse(any(x[0]=="smtp_send" for x in self.f.events))
                cookie=headers["Set-Cookie"].split(";",1)[0]
                self.assertEqual(self.http("GET","/api/me",cookie=cookie)[1]["provider"],pid)
                self.assertEqual(self.http("GET","/api/list?folder=inbox&force=1",cookie=cookie)[1]["total"],0)
                self.assertEqual(app.provider_for(addr),pid)
                self.assertEqual(app.mailbox_for(addr).provider,pid)
                self.assertEqual(self.http("POST","/api/logout",{},cookie=cookie)[0],200)
                self.assertEqual(self.http("GET","/api/list",cookie=cookie)[0],401)

    def test_netease_localized_folder_keeps_original_wire_name(self):
        import base64
        def enc(s):return "&"+base64.b64encode(s.encode("utf-16-be")).decode().replace("/",",").rstrip("=")+"-"
        wire=enc("已发送")
        c=mock.Mock()
        c.list.return_value=("OK", [f'() "/" "{wire}"'.encode(),f'() "/" "{enc("草稿箱")}"'.encode()])
        found=app.Mailbox("x@126.com","fixture","netease126")._discover(c)
        self.assertEqual(found["sent"],wire); self.assertEqual(found["drafts"],enc("草稿箱"))

    def test_submission_routing_and_gmail_no_duplicate(self):
        code,_,h=self.login("t@gmail.com","gmail")
        self.assertEqual(code,200)
        cookie=h["Set-Cookie"].split(";",1)[0]
        self.f.events.clear()
        self.assertEqual(self.http("POST","/api/send",{"to":"nobody@example.invalid","subject":"fixture","body":"fake"},cookie)[0],200)
        self.assertEqual([e[1] for e in self.f.events if e[0]=="smtp_send"],["smtp.gmail.com"])
        self.assertFalse(any(e[0]=="imap_append" for e in self.f.events))
        self.f.events.clear()
        _,_,h=self.login("t@126.com","netease126")
        cookie=h["Set-Cookie"].split(";",1)[0]
        self.assertEqual(self.http("POST","/api/send",{"to":"nobody@example.invalid","subject":"fixture","body":"fake"},cookie)[0],200)
        self.assertEqual([e[1] for e in self.f.events if e[0]=="smtp_send"],["smtp.126.com"])
        self.assertTrue(any(e[0]=="imap_append" for e in self.f.events))

    def test_starttls_fail_closed(self):
        self.f.advertises_tls=False
        self.assertEqual(self.login("a@icloud.com","icloud")[0],503)
        self.assertFalse(any(e[0]=="smtp_auth" for e in self.f.events))
        self.f.advertises_tls=True; self.f.fail="smtp_cert"
        self.assertEqual(self.login("a@icloud.com","icloud")[0],503)
        self.assertFalse(any(e[0]=="smtp_auth" for e in self.f.events))
        self.f.fail=None; self.f.events.clear()
        self.assertEqual(self.login("a@icloud.com","icloud")[0],200)
        self.assertEqual([e[0] for e in self.f.events if e[0] in ('smtp','ehlo','starttls','smtp_auth')],['smtp','ehlo','starttls','ehlo','smtp_auth'])

    def test_bad_upstream_password_or_tls_no_side_effects(self):
        for err,status in [("imap_auth",401),("smtp_auth",401),("cert",503)]:
            self.f.fail=err
            code,obj,headers=self.login("a@qq.com","qq")
            self.assertEqual(code,status);self.assertNotIn("Set-Cookie",headers)
            self.assertNotIn("fixture",repr(obj))
            self.assertIsNone(app.provider_for("a@qq.com"))
        self.assertFalse(any(e[0]=="smtp_send" for e in self.f.events))

    def test_additive_legacy_migration_and_mcp_fingerprint(self):
        addr="office@example.invalid"; old="old-fixture"; raw="a"*44
        # Synthesize unmodified legacy DB (no network, data never from live accounts).
        with app.db() as c:
            for trigger in ["wm_no_external_shadow","wm_no_legacy_shadow","wm_fixed_external","wm_fixed_legacy"]:
                c.execute("DROP TRIGGER "+trigger)
            for table in ["provider_sessions","provider_credentials"]:
                c.execute("DROP TABLE "+table)
            enc=app.encrypt(old)
            c.execute("INSERT INTO credentials(email,enc,display) VALUES (?,?,?)",(addr,enc,"Demo"))
            c.execute("INSERT INTO sessions VALUES(?,?,?)",(hashlib.sha256(raw.encode()).hexdigest(),addr,time.time()+86400))
            c.execute("INSERT INTO cache VALUES(?,?,?)",("legacy|key","{}",time.time()))
        app.init_db();app.init_db()
        adapter=mail_mcp.Adapter(app,allowed_accounts={addr})
        before=adapter.credential(addr)
        h=type("H",(),{"headers":{"Cookie":"wm_session="+raw}})
        self.assertIsNotNone(adapter.session(h))
        self.assertEqual(self.http("GET","/api/me",cookie="wm_session="+raw)[1]["provider"],"aliyun")
        self.assertEqual(self.login(addr,...,old)[0],200)
        self.assertEqual(adapter.credential(addr),before)
        self.assertIsNotNone(adapter.session(h))
        self.f.events.clear();self.assertEqual(self.login(addr,"tencent_exmail",old)[0],401)
        self.assertEqual(self.f.events,[])
        self.assertEqual(self.login(addr,"aliyun","new-fixture")[0],200)
        self.assertNotEqual(adapter.credential(addr),before)
        self.assertIsNone(adapter.session(h))
        with app.db() as c:
            self.assertEqual(c.execute("SELECT display FROM credentials").fetchone()[0],"Demo")
            self.assertEqual(c.execute("SELECT COUNT(*) FROM cache WHERE k='legacy|key'").fetchone()[0],0)
        self.assertEqual(app.cache_get("legacy|key")[0], {})

    def test_unique_binding_preflight_and_legacy_rollback_isolation(self):
        addr="user@business.invalid"
        code,_,h=self.login(addr,"tencent_exmail");self.assertEqual(code,200)
        self.f.events.clear()
        self.assertEqual(self.login(addr,...)[0],401);self.assertEqual(self.f.events,[])
        self.assertEqual(self.login(addr,"gmail")[0],401);self.assertEqual(self.f.events,[])
        with app.db() as c:
            self.assertEqual(c.execute("SELECT count(*) FROM credentials").fetchone()[0],0)
            self.assertEqual(c.execute("SELECT count(*) FROM sessions").fetchone()[0],0)
            with self.assertRaises(sqlite3.IntegrityError):
                c.execute("INSERT INTO credentials VALUES(?,?,'test')", (addr,"fake"))
            with self.assertRaises(sqlite3.IntegrityError):
                c.execute("UPDATE provider_credentials SET provider='gmail' WHERE email=?", (addr,))
        with self.assertRaises(app.ProviderMismatch):
            app.accept_verified(addr,"another-fixture","aliyun")
        adapter=mail_mcp.Adapter(app,allowed_accounts={"office@example.invalid"})
        cookie=h["Set-Cookie"].split(";",1)[0]
        self.assertIsNone(adapter.session(type("H",(),{"headers":{"Cookie":cookie}})))
        self.assertIsNone(adapter.credential(addr))

    def test_exact_cache_prefix(self):
        for k in ["a_b@corp.invalid|list|1","axb@corp.invalid|list|1","a%b@corp.invalid|list|1"]:
            app.cache_set(k,{"demo":True})
        self.assertEqual(self.login("a_b@corp.invalid","aliyun")[0],200)
        self.assertIsNone(app.cache_get("a_b@corp.invalid|list|1")[0])
        self.assertIsNotNone(app.cache_get("axb@corp.invalid|list|1")[0])
        self.assertIsNotNone(app.cache_get("a%b@corp.invalid|list|1")[0])

    def test_failed_budgets_concurrency_and_no_gate_stick(self):
        self.f.fail="imap_auth"
        for _ in range(5): self.assertEqual(self.login("test@corp.invalid","aliyun")[0],401)
        self.assertEqual(self.login("test@corp.invalid","aliyun")[0],429)
        self.f.fail=None
        with app._login_gate_lock: app._active_logins.update("ABCD")
        self.assertEqual(self.login("new@corp.invalid","aliyun")[0],429)
        with app._login_gate_lock:
            app._active_logins.clear()
            app._recent_failures.extend([time.monotonic()]*40)
        self.assertEqual(self.login("new@corp.invalid","aliyun")[0],429)
        with app._login_gate_lock:
            app._recent_failures.clear();app._recent_failures.extend([time.monotonic()-61]*40)
        self.assertEqual(self.login("new@corp.invalid","aliyun")[0],200)
        self.assertFalse(app._active_logins)

    def test_simultaneous_first_binding_before_egress(self):
        started, release = threading.Event(),threading.Event()
        original=app.verify_login
        def wait_verify(*args):
            started.set()
            if not release.wait(4): raise RuntimeError("test timing")
            return original(*args)
        with mock.patch.object(app,"verify_login",side_effect=wait_verify):
            result=[]
            t=threading.Thread(target=lambda:result.append(self.login("same@corp.invalid","tencent_exmail")))
            t.start();self.assertTrue(started.wait(3))
            try: self.assertEqual(self.login("same@corp.invalid","aliyun")[0],429)
            finally:release.set();t.join(4)
            self.assertEqual(result[0][0],200)
        self.assertEqual(app.provider_for("same@corp.invalid"),"tencent_exmail")
        self.assertFalse(any(e[0]=="imap" and e[1]=="imap.qiye.aliyun.com" for e in self.f.events))


if __name__=="__main__":
    unittest.main()
