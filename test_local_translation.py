"""Real HTTP handler with synthetic IMAP and local translator, no real mail."""
import contextlib
import gc
import http.client
import importlib.util
import json
import os
from pathlib import Path
import re
import socket
import struct
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from urllib.parse import urlencode

import local_translation as local
from test_mail_parts import Mailbox as FetchFixture, text

HOST="webmail.synthetic.invalid"
ORIGIN="https://"+HOST
A="alpha@example.invalid"; B="beta@example.invalid"
UID=7; VALID=33
SOURCE="Hello, your meeting is tomorrow. Please meet at the office."
RESULT="\u4f60\u597d\uff0c\u8bf7\u660e\u5929\u5230\u529e\u516c\u5ba4\u53c2\u52a0\u4f1a\u8bae\u3002"


class Sock:
    def __init__(self):self.timeout=30
    def gettimeout(self):return self.timeout
    def settimeout(self,value):self.timeout=value


class MailFixture(FetchFixture):
    def __init__(self):
        super().__init__(text(SOURCE.encode()),{"1":SOURCE.encode()})
        self.valid=VALID; self.sock=Sock(); self.missing=False; self.catalog=[]
        self.selects=[]; self.commands=[]
        self.source(SOURCE)
        self.catalog=[b'(\\Inbox) "/" INBOX',b'(\\Sent) "/" Sent',b'(\\Drafts) "/" Drafts',b'(\\Trash) "/" Trash',
                      b'(\\Archive) "/" "Fixture History"']

    def source(self,value,kind="PLAIN",subject="Synthetic regular note"):
        raw=value.encode("utf-8"); self.structure=text(raw,kind); self.values={"1":raw}
        self.headers=f"From: Fake <contact@example.invalid>\r\nSubject: {subject}\r\n\r\n".encode()

    def noop(self):return "OK",[]
    def list(self):return "OK",self.catalog
    def select(self,wire,readonly=False):
        self.selects.append((wire,readonly)); return "OK",[b"1"]
    def response(self,what):return what,[str(self.valid).encode()]
    def uid(self,cmd,val,op):
        self.commands.append((cmd,val,op))
        if op=="(UID)":return "OK",([] if self.missing else [b"1 (UID 7)"])
        return super().uid(cmd,val,op)
    def shutdown(self):pass


class WorkerFixture:
    def __init__(self):
        self.healthy=True; self.calls=[]; self.callback=None; self.fail=None
    def ready(self):return self.healthy
    def translate(self,text):
        self.calls.append(text)
        if self.callback:self.callback()
        if self.fail:raise self.fail
        return RESULT


class TranslationFlow(unittest.TestCase):
    def setUp(self):
        self.stack=contextlib.ExitStack(); self.addCleanup(self.stack.close)
        tmp=self.stack.enter_context(tempfile.TemporaryDirectory()); self.stack.callback(gc.collect)
        self.stack.enter_context(patch.dict(os.environ,{"WEBMAIL_DOMAIN":HOST,"WEBMAIL_DATA":tmp,
                                                       "WEBMAIL_LOCAL_TRANSLATION":"0"}))
        selected=Path(os.environ.get("OPENAIGE_TRANSLATION_TEST_APP",str(Path(__file__).with_name("app.py"))))
        spec=importlib.util.spec_from_file_location("fixture_translate_app",selected); self.app=importlib.util.module_from_spec(spec)
        self.stack.enter_context(patch.dict(sys.modules,{spec.name:self.app})); spec.loader.exec_module(self.app)
        self.app.DOMAIN=HOST; self.app.init_db(); self.ws=self.app.workspace
        self.cookie,self.other_cookie=self.ws.rnd(),self.ws.rnd()
        self.mids={A:self.ws.rnd(),B:self.ws.rnd()}; self.other_mid=self.ws.rnd()
        self.work=WorkerFixture(); self.local=local.LocalTranslation(self.work,enabled=True)
        self.app._local_translation=self.local
        self.stack.callback(self.local.clear)
        self.fakes={A:MailFixture(),B:MailFixture()}; self.boxes={}
        with self.app.db() as db:
            for token in (self.cookie,self.other_cookie):db.execute("INSERT INTO browser_workspaces VALUES(?,?,1)",(self.ws.digest(token),time.time()+3600))
            for name in (A,B):
                enc=self.app.encrypt("synthetic secret unused by fake")
                db.execute("INSERT INTO credentials(email,enc) VALUES(?,?)",(name,enc))
                fp=self.ws.digest(enc)
                box=self.app.Mailbox(name,"unused",provider="aliyun"); box.credential_fingerprint=fp
                box.conn=self.fakes[name]; box.folders=box._discover(box.conn); self.boxes[name]=box
                db.execute("INSERT INTO browser_members VALUES(?,?,?,?,?)",(self.ws.digest(self.cookie),self.mids[name],name,"aliyun",fp))
                if name==A:db.execute("INSERT INTO browser_members VALUES(?,?,?,?,?)",(self.ws.digest(self.other_cookie),self.other_mid,name,"aliyun",fp))
        self.stack.enter_context(patch.object(self.app,"mailbox_for",side_effect=self.boxes.get))
        self.stack.enter_context(patch.object(self.app.providers,"imap_login",side_effect=AssertionError("no external login")))
        self.stack.enter_context(patch.object(self.app.providers,"smtp_login",side_effect=AssertionError("no external sending")))
        self.stack.enter_context(patch.object(self.app,"translate_text",side_effect=AssertionError("no external translation fallback")))
        class Quiet(self.app.Handler):
            def log_message(self,*args):pass
        s=self.app.ThreadingHTTPServer(("127.0.0.1",0),Quiet); self.s=s
        t=threading.Thread(target=s.serve_forever,kwargs={"poll_interval":.025},daemon=True); t.start()
        def close():s.shutdown();s.server_close();t.join(1)
        self.stack.callback(close)

    def http(self,method,path,data=None,*,cookie=None,member=None,csrf=True,secure=True,origin=ORIGIN,host=HOST):
        h={"Host":host}
        if secure:h["X-Forwarded-Proto"]="https"
        if origin:h["Origin"]=origin
        if cookie:
            h["Cookie"]=self.ws.COOKIE+"="+cookie
            if csrf and method=="POST":h["X-Webmail-CSRF"]=self.ws.csrf(cookie)
        if member:h["X-Webmail-Member"]=member
        if data is not None:h["Content-Type"]="application/json"
        body=None if data is None else (data if isinstance(data,str) else json.dumps(data))
        with contextlib.closing(http.client.HTTPConnection("127.0.0.1",self.s.server_port,timeout=3)) as c:
            c.request(method,path,body=body,headers=h); r=c.getresponse()
            return r.status,dict(r.getheaders()),json.loads(r.read())

    def detail(self,folder="inbox",member=A,*,cookie=None,member_id=None):
        query=urlencode({"folder":folder,"uid":UID,"uid_validity":VALID,"peek":1})
        st,h,data=self.http("GET","/api/message?"+query,cookie=cookie or self.cookie,member=member_id or self.mids[member])
        self.assertEqual(st,200,data)
        return data

    def body(self,folder="inbox",member=A,**where):
        d=self.detail(folder,member,**where)
        return {"folder":folder,"uid":UID,"uid_validity":d["uid_validity"],"translation_ref":d["translation_ref"]}

    def post(self,body,**more):
        return self.http("POST",local.MESSAGE_ROUTE,body,**({"cookie":self.cookie,"member":self.mids[A]}|more))

    def test_default_off_and_no_public_mailbox_metadata(self):
        self.app._local_translation=local.LocalTranslation(WorkerFixture())
        s,h,b=self.http("GET",local.CAPABILITY_ROUTE,cookie=None,origin=None)
        self.assertEqual((s,b),(200,{"ready":False,"mode":"off","target":"zh-Hans"})); self.assertEqual(h["Cache-Control"],"no-store")
        self.assertNotIn("translation_ref",self.detail()); self.assertEqual(self.detail()["text"],SOURCE)
        self.assertEqual(self.http("GET",local.CAPABILITY_ROUTE,origin="https://other.invalid")[0],403)
        self.assertEqual(self.http("GET",local.CAPABILITY_ROUTE,secure=False)[0],403)

    def test_ready_success_never_reads_body_again_or_translates_other_metadata(self):
        self.assertEqual(self.http("GET",local.CAPABILITY_ROUTE,origin=None)[2],{"ready":True,"mode":"local","target":"zh-Hans"})
        b=self.body(); self.fakes[A].commands.clear()
        status,h,data=self.post(b)
        self.assertEqual((status,data),(200,{"status":"translated","text":RESULT,"source":"en","target":"zh-Hans"}))
        self.assertEqual(h["Cache-Control"],"no-store"); self.assertEqual(self.work.calls,[SOURCE])
        self.assertTrue(all(v[2]=="(UID)" for v in self.fakes[A].commands)); self.assertEqual(len(self.fakes[A].commands),2)
        self.assertTrue(all(read_only for _,read_only in self.fakes[A].selects)); self.assertEqual(self.fakes[B].commands,[])

    def test_post_rejects_client_text_unknown_fields_unauthorized_same_uid(self):
        b=self.body()
        self.assertEqual(self.post(b|{"text":"Fake custom text"})[0],400)
        self.assertEqual(self.post(b|{"csrf":"invented"})[0],400)
        self.assertEqual(self.post(b,csrf=False)[0],403)
        self.assertEqual(self.post(b,origin="https://other.invalid")[0],403)
        self.assertEqual(self.post(b,host="other.invalid")[0],403)
        self.assertEqual(self.post(b,member=None)[0],403)
        self.assertEqual(self.post(b,member=self.mids[B])[0],409)
        self.assertEqual(self.post(b,cookie=self.other_cookie,member=self.other_mid)[0],409)
        self.assertEqual(self.post(b|{"uid":UID+1})[0],409)
        self.assertEqual(self.post(b|{"uid_validity":VALID+1})[0],409)
        self.assertEqual(self.post(b|{"folder":"sent"})[0],409)
        self.assertEqual(self.work.calls,[])
        self.assertEqual(self.post(b)[0],200)

    def test_all_selected_standard_and_custom_folders(self):
        data=self.http("GET","/api/folders",cookie=self.cookie,member=self.mids[A])[2]
        custom=next(x["key"] for x in data["folders"] if x["role"]=="archive")
        for folder in ("inbox","sent","drafts","trash",custom):
            self.assertEqual(self.post(self.body(folder))[2]["text"],RESULT)
        self.assertEqual(self.work.calls,[SOURCE]*5)
        self.assertEqual(self.fakes[B].commands,[])

    def test_validity_reset_deleted_uid_and_catalog_remap(self):
        b=self.body(); self.fakes[A].valid+=1
        self.assertEqual(self.post(b)[0],409); self.fakes[A].valid=VALID
        b=self.body(); self.fakes[A].missing=True
        self.assertEqual(self.post(b)[0],409); self.fakes[A].missing=False
        b=self.body("sent"); self.fakes[A].catalog[1]=b'(\\Sent) "/" NewSent'
        self.assertEqual(self.post(b)[0],409)
        self.assertFalse(self.work.calls)

    def test_revoke_while_translating_no_data_leaves_handler(self):
        b=self.body()
        def remove():
            with self.app.db() as c:c.execute("DELETE FROM browser_members WHERE mid=?",(self.mids[A],))
        self.work.callback=remove
        st,_,out=self.post(b)
        self.assertEqual(st,409); self.assertNotIn("text",out); self.assertEqual(self.work.calls,[SOURCE])
        self.assertEqual(self.post(b)[0],404)

    def test_folder_validity_changes_during_worker_and_output_is_suppressed(self):
        b=self.body(); self.work.callback=lambda:setattr(self.fakes[A],"valid",VALID+1)
        st,_,out=self.post(b); self.assertEqual(st,409); self.assertNotIn("text",out)

    def test_html_and_security_prose_are_local_and_original_is_preserved(self):
        im=self.fakes[A]
        html="<p>Hello, please review your meeting agenda.</p><script>DO_NOT_TRANSLATE</script><a href='https://example.invalid/test'>Read the details</a>"
        im.source(html,"HTML","Fixture note")
        d=self.detail()
        self.assertIn("please review",d["html"])
        self.assertNotIn("DO_NOT_TRANSLATE",d["html"])
        self.assertEqual(self.post(self.body())[0],200)
        self.assertIn("please review",self.work.calls[-1])
        self.assertNotIn("DO_NOT_TRANSLATE",self.work.calls[-1])
        self.assertNotIn("example.invalid",self.work.calls[-1])
        text="We received a request to reset your password. If you did not make this request, please ignore it.\nVerification code: 123456\nhttps://example.invalid/private-code"
        im.source(text,"PLAIN","Password reset")
        self.assertEqual(self.detail()["text"],text)
        self.assertEqual(self.post(self.body())[0],200)
        self.assertIn("please ignore it",self.work.calls[-1])
        self.assertNotIn("123456",self.work.calls[-1])
        self.assertNotIn("example.invalid",self.work.calls[-1])

    def test_secret_only_and_oversized_content_are_not_translated(self):
        im=self.fakes[A]
        for msg in ("Hello, use this verification code: 123456", "Hello there!"*3000):
            im.source(msg); self.assertNotIn("translation_ref",self.detail())
        im.source("\u4eca\u5929\u6709\u4f1a\u8bae\uff0c\u8bf7\u6309\u65f6\u53c2\u52a0\u3002")
        self.assertEqual(self.post(self.body())[2],{"status":"not_needed"}); self.assertFalse(self.work.calls)

    def test_unavailable_busy_and_retry_keep_original(self):
        b=self.body(); self.work.fail=TimeoutError("synthetic deadline")
        self.assertEqual(self.post(b)[0],503)
        self.assertEqual(self.detail()["text"],SOURCE)
        self.work.fail=None
        self.assertTrue(self.local.work.acquire(False))
        try:self.assertEqual(self.post(b)[0],429)
        finally:self.local.work.release()
        self.assertEqual(self.post(b)[0],200)
        self.assertEqual(self.post(b)[0],409)
        self.work.healthy=False; self.local.healthy_after=0
        # A cold/restarting worker must not erase the eligible reference.
        before=list(self.work.calls)
        cold=self.body()
        self.assertEqual(self.http("GET",local.CAPABILITY_ROUTE,origin=None)[2]["ready"],False)
        self.assertEqual(self.post(cold)[0],503)
        self.assertEqual(self.work.calls,before)
        self.assertEqual(self.detail()["text"],SOURCE)
        self.work.healthy=True; self.local.healthy_after=0
        self.assertEqual(self.post(cold)[2]["text"],RESULT)
        self.assertEqual(len(self.work.calls),len(before)+1)

    def test_expired_reference_payload_is_evicted_without_another_request(self):
        with patch.object(local,"REF_TTL",.06):self.body()
        until=time.monotonic()+1
        while self.local.refs and time.monotonic()<until:time.sleep(.015)
        self.assertFalse(self.local.refs)

    def snapshot_refs(self):
        with self.local.ref_lock:return set(self.local.refs)

    def digest_ref(self,d):return local._digest(d["translation_ref"])

    def other_ref(self):return self.body(cookie=self.other_cookie,member_id=self.other_mid)

    def workspace_post(self,path,payload,**more):
        return self.http("POST",path,payload,**({"cookie":self.cookie}|more))

    def test_successful_logout_drops_only_its_workspace_before_response(self):
        own1=self.body(); own2=self.body(member=B); other=self.other_ref()
        self.assertEqual(len(self.snapshot_refs()),3)
        self.assertEqual(self.workspace_post("/api/logout",{},csrf=False)[0],403)
        self.assertEqual(len(self.snapshot_refs()),3)
        self.assertEqual(self.workspace_post("/api/logout",{})[0],200)
        self.assertEqual(self.snapshot_refs(),{self.digest_ref(other)})
        self.assertNotEqual(self.post(own1)[0],200); self.assertNotEqual(self.post(own2,member=self.mids[B])[0],200)
        self.assertEqual(self.post(other,cookie=self.other_cookie,member=self.other_mid)[2]["text"],RESULT)

    def test_unlink_one_mailbox_keeps_other_member_and_same_mailbox_in_other_workspace(self):
        removed=self.body(); kept=self.body(member=B); other=self.other_ref()
        self.assertEqual(self.workspace_post("/api/workspace/remove",{"member_id":self.mids[A]},csrf=False)[0],403)
        self.assertEqual(len(self.snapshot_refs()),3)
        revoked=self.workspace_post("/api/workspace/remove",{"member_id":self.mids[A]})
        self.assertEqual(revoked[0],200,revoked[2]); self.assertNotIn(self.digest_ref(removed),self.snapshot_refs())
        self.assertEqual(self.snapshot_refs(),{self.digest_ref(kept),self.digest_ref(other)})
        self.assertEqual(self.post(kept,member=self.mids[B])[2]["text"],RESULT)
        self.assertEqual(self.post(other,cookie=self.other_cookie,member=self.other_mid)[2]["text"],RESULT)

    def test_last_mailbox_removal_has_no_retained_refs_for_its_browser(self):
        alt=self.other_ref(); kept=self.body()
        r=self.workspace_post("/api/workspace/remove",{"member_id":self.other_mid},cookie=self.other_cookie)
        self.assertEqual(r[0],200,r[2]); self.assertEqual(r[2]["members"],[])
        self.assertEqual(self.snapshot_refs(),{self.digest_ref(kept)})
        self.assertNotEqual(self.post(alt,cookie=self.other_cookie,member=self.other_mid)[0],200)

    def test_credential_refresh_prunes_only_displaced_identity_in_mutating_workspace(self):
        old=self.body(); kept=self.body(member=B); other=self.other_ref()
        with patch.object(self.app,"verify_login",return_value=None):
            s,_,out=self.workspace_post("/api/workspace/add",{"email":A,"password":"new synthetic credential","provider":"aliyun"})
        self.assertEqual(s,200,out); self.assertNotIn(self.digest_ref(old),self.snapshot_refs())
        self.assertEqual(self.snapshot_refs(),{self.digest_ref(kept),self.digest_ref(other)})
        self.assertEqual(self.post(kept,member=self.mids[B])[2]["text"],RESULT)
        # The app already invalidates the displaced credential globally. Its
        # existing authorization checks remain authoritative in other browsers.
        self.assertNotEqual(self.post(other,cookie=self.other_cookie,member=self.other_mid)[0],200)

    def test_revocation_prevents_late_preparing_reference_and_does_not_clear_other_browser(self):
        other=self.other_ref()
        self.local.healthy_after=0
        ready=threading.Event(); release=threading.Event(); out=[]
        original_plain=local._plain_text
        def wait_for_revocation(data):
            ready.set()
            if not release.wait(2):raise TimeoutError()
            return original_plain(data)
        query=urlencode({"folder":"inbox","uid":UID,"uid_validity":VALID,"peek":1})
        def get_mine():out.append(self.http("GET","/api/message?"+query,cookie=self.cookie,member=self.mids[A]))
        with patch.object(local,"_plain_text",side_effect=wait_for_revocation):
            t=threading.Thread(target=get_mine); t.start()
            try:
                self.assertTrue(ready.wait(1))
                self.assertEqual(self.workspace_post("/api/logout",{})[0],200)
                self.assertEqual(self.snapshot_refs(),{self.digest_ref(other)})
            finally:release.set(); t.join(3)
        self.assertFalse(t.is_alive()); self.assertNotEqual(out[0][0],200)
        self.assertNotIn("translation_ref",out[0][2]); self.assertEqual(self.snapshot_refs(),{self.digest_ref(other)})

    def test_already_started_worker_cannot_return_output_after_real_unlink(self):
        old=self.body(); other=self.other_ref(); observed=[]
        def remove_in_flight():
            observed.append(self.workspace_post("/api/workspace/remove",{"member_id":self.mids[A]})[0])
            observed.append(self.snapshot_refs())
        self.work.callback=remove_in_flight
        code,_,out=self.post(old)
        self.assertEqual(observed,[200,{self.digest_ref(other)}]); self.assertEqual(code,409)
        self.assertNotIn("text",out)

    def test_reference_ages_and_is_bounded(self):
        first=self.body(); number=local.MAX_PER_WORKSPACE
        for _ in range(number):self.body()
        self.assertEqual(len(self.local.refs),number)
        self.assertEqual(self.post(first)[0],409)
        fresh=self.body()
        next(iter(self.local.refs.values())).expires=0
        for item in self.local.refs.values():item.expires=0
        self.assertEqual(self.post(fresh)[0],409)
        self.assertFalse(self.work.calls)


class WireTest(unittest.TestCase):
    def fake(self,payload,uid=4242):
        class Wire:
            def __init__(self):self.data=bytearray(payload); self.sent=None; self.path=None
            def __enter__(self):return self
            def __exit__(self,*_):pass
            def settimeout(self,sec):self.sec=sec
            def connect(self,path):self.path=path
            def getsockopt(self,*_):return struct.pack("3i",11,uid,4242)
            def sendall(self,v):self.sent=v
            def recv(self,n):
                n=min(n,5); b=bytes(self.data[:n]); del self.data[:n]; return b
        w=Wire()
        with patch.object(local,"_socket_owners",return_value={4242}),patch.object(socket,"SO_PEERCRED",17,create=True),patch.object(socket,"AF_UNIX",1,create=True),patch.object(socket,"socket",return_value=w) as s:
            yield w,s
    fake=contextlib.contextmanager(fake)

    def response(self,doc):
        raw=json.dumps(doc,ensure_ascii=False).encode(); return struct.pack("!I",len(raw))+raw

    def test_trusted_fixed_socket_and_text_only_protocol(self):
        sample=self.response({"v":1,"status":"translated","text":RESULT})
        with self.fake(sample) as (w,make_socket):
            self.assertEqual(local.LocalClient().translate(SOURCE),RESULT)
        self.assertEqual(w.path,local.SOCKET_PATH); self.assertEqual(make_socket.call_args.args,(1,socket.SOCK_STREAM))
        size=struct.unpack("!I",w.sent[:4])[0]
        self.assertEqual(json.loads(w.sent[4:]),{"v":1,"op":"translate","text":SOURCE}); self.assertEqual(size,len(w.sent[4:]))

    def test_bad_peer_oversize_and_malformed_result_fail_closed(self):
        sample=self.response({"v":1,"status":"translated","text":RESULT})
        with self.fake(sample,uid=42) as (w,_):
            with self.assertRaises(OSError):local.LocalClient().translate(SOURCE)
        self.assertIsNone(w.sent)
        with self.fake(struct.pack("!I",local.MAX_FRAME+1)):
            with self.assertRaises(ValueError):local.LocalClient().translate(SOURCE)
        with self.fake(self.response({"v":1,"status":"translated","text":RESULT,"url":"invalid"})):
            with self.assertRaises(ValueError):local.LocalClient().translate(SOURCE)


if __name__=="__main__":
    def loopback(event,args):
        if ((event=="socket.connect" and (not isinstance(args[1],tuple) or args[1][0]!="127.0.0.1"))
                or (event=="socket.getaddrinfo" and args[0]!="127.0.0.1")):
            raise AssertionError("synthetic tests may only use IPv4 loopback")
    sys.addaudithook(loopback)
    unittest.main(verbosity=2)
