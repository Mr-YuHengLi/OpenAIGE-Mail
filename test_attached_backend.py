import base64,email,hashlib,http.client,io,json,re,struct,time,unittest
from email import policy
from email.parser import BytesParser
from contextlib import ExitStack
from unittest import mock
import socket
# Import the existing repo fixture first: it sets a synthetic WEBMAIL_DATA before app import.
import test_mail_drafts as test_drafts
import app,mail_draft_attachments as a
from imap_draft_stream import append_literal

class MailIMAP(test_drafts.Imap):
    def uid(self,op,u,*args):
        if op!="FETCH" or u.isdigit() and int(u) not in self.box or args[0]=="(UID FLAGS)":
            return super().uid(op,u,*args)
        raw=self.box[int(u)]
        msg=BytesParser(policy=policy.default).parsebytes(raw)
        if not msg.is_multipart():return super().uid(op,u,*args)
        items=list(msg.iter_parts())
        bodies=[x.get_payload().encode("ascii") for x in items]
        spec=args[0]
        if spec=="(UID BODYSTRUCTURE)":
            plain=f'("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL "QUOTED-PRINTABLE" {len(bodies[0])} 1)'
            attachments=[]
            for x,b in zip(items[1:],bodies[1:]):
                typ,sub=x.get_content_type().upper().split("/")
                name=x.get_filename()
                attachments.append(f'("{typ}" "{sub}" NIL NIL NIL "BASE64" {len(b)} NIL ("ATTACHMENT" ("FILENAME" "{name}")))')
            shape="("+plain+" "+" ".join(attachments)+' "MIXED")'
            return "OK",[f"1 (UID {u} BODYSTRUCTURE {shape})".encode()]
        match=re.fullmatch(r'\(UID BODY.PEEK\[(\d+)\]<([0-9]+)\.([0-9]+)>\)',spec)
        if not match:return super().uid(op,u,*args)
        path,off,n=map(int,match.groups())
        v=bodies[path-1][off:off+n]
        return "OK",[(f"1 (UID {u} BODY[{path}]<{off}> {{{len(v)}}}".encode(),v),b")"]

class Backend(test_drafts.DraftHTTP):
    def setUp(self):
        super().setUp()
        self.imap=MailIMAP();self.imap.parent=self.box;self.box.conn=self.imap;self.box._connect=self.imap.connect
        def append(conn,name,size,chunks,guard,deadline,**opts):
            guard();payload=b"".join(chunks)
            assert len(payload)==size
            return conn.append(name,r"(\Draft)",0,payload)
        self.patch=mock.patch("imap_draft_stream.append_literal",side_effect=append);self.patch.start();self.addCleanup(self.patch.stop)
    def stream(self,path,data,uploads=()):
        files=[dict(filename=n,size=len(b)) for n,b in uploads]
        payload=json.dumps(dict(data,files=files)).encode()
        wire=struct.pack("!I",len(payload))+payload+b"".join(b for n,b in uploads)
        c=http.client.HTTPConnection("127.0.0.1",self.srv.server_port,timeout=10)
        headers={"Host":app.DOMAIN,"X-Forwarded-Proto":"https","Origin":"https://"+app.DOMAIN,"Cookie":self.cookie,"X-Webmail-CSRF":self.info["csrf"],"X-Webmail-Member":self.member,"Content-Type":"application/vnd.openaige.mail-stream"}
        c.request("POST",path,wire,headers);r=c.getresponse();result=r.status,json.loads(r.read());c.close();return result
    def test_attached_roundtrip(self):
        files=[("one.bin",b"\0hello"*15000),("two.bin",bytes(range(256))*80)]
        status,r=self.stream("/api/draft",dict(self.first,bcc="hidden@example.test",retainedRefs=[]),files)
        self.assertEqual(status,200,r);self.assertEqual(len(r["attachmentRefs"]),2)
        self.assertEqual(self.read(r["uid"])[1]["attachmentRefs"],r["attachmentRefs"])
        keep=r["attachmentRefs"][1]["ref"]
        status,r2=self.stream("/api/draft",dict(self.advance(r),retainedRefs=[keep],bcc="hidden@example.test"))
        self.assertEqual(status,200,r2);self.assertEqual(len(r2["attachmentRefs"]),1)
        self.assertNotIn(r["uid"],self.imap.box)
        m=BytesParser(policy=policy.default).parsebytes(self.imap.box[r2["uid"]])
        self.assertEqual([p.get_payload(decode=True) for p in m.iter_attachments()],[files[1][1]])
        # Legacy JSON replacement cannot remove retained files silently.
        self.assertNotEqual(self.post(self.advance(r2))[0],200)
        forged=dict(self.advance(r2),retainedRefs=[keep])
        self.assertNotEqual(self.stream("/api/draft",forged)[0],200)
        self.assertIn(r2["uid"],self.imap.box)
    def test_send_retained(self):
        data=bytes(range(256))*400
        status,r=self.stream("/api/draft",dict(self.first,bcc="hidden@example.test",retainedRefs=[]),[("hold.bin",data)])
        self.assertEqual(status,200,r)
        request=dict(self.advance(r),retainedRefs=[r["attachmentRefs"][0]["ref"]],bcc="hidden@example.test",revision=r["revision"])
        status,_,_=self.rpc("POST","/api/send",request,cookie=self.cookie,csrf=self.info["csrf"],member=self.member)
        self.assertEqual(status,400)
        self.assertIn(r["uid"],self.imap.box)
        captured=[]
        def submit(smtp,source,sender,rec,size,guard):
            raw=b"".join(source);self.assertEqual(len(raw),size);captured.append((rec,raw))
        with mock.patch.object(app.providers,"smtp_login",return_value=mock.MagicMock()),mock.patch.object(app.providers,"imap_login",side_effect=OSError("no synthetic Sent")),mock.patch("attachment_stream.submit",side_effect=submit):
            status,result=self.stream("/api/send",request)
        self.assertEqual(status,200,result);self.assertTrue(result["ok"])
        self.assertEqual(result["draft_copy"],"removed")
        rec,raw=captured[0]
        self.assertIn("hidden@example.test",rec)
        msg=BytesParser(policy=policy.default).parsebytes(raw)
        self.assertIsNone(msg["Bcc"]);self.assertEqual(next(msg.iter_attachments()).get_payload(decode=True),data)
        self.assertNotIn(r["uid"],self.imap.box)
    def test_send_definite_refusal_preserves(self):
        status,r=self.stream("/api/draft",dict(self.first,retainedRefs=[]),[("hold.bin",b"test")])
        self.assertEqual(status,200,r)
        request=dict(self.advance(r),retainedRefs=[r["attachmentRefs"][0]["ref"]],revision=r["revision"])
        import attachment_stream
        with mock.patch.object(app.providers,"smtp_login",return_value=mock.MagicMock()),mock.patch("attachment_stream.submit",side_effect=attachment_stream.ProviderRejected("recipient",550)):
            status,result=self.stream("/api/send",request)
        self.assertEqual(status,422,result)
        self.assertIn(r["uid"],self.imap.box)
    def test_eai_reopen_bcc(self):
        address="客户@example.test"
        status,r=self.stream("/api/draft",dict(self.first,to="",bcc=address,retainedRefs=[]),[("x.bin",b"x")])
        self.assertEqual(status,200,r)
        status,opened=self.read(r["uid"])
        self.assertEqual(status,200,opened)
        self.assertEqual(opened["bcc"],address)
        self.assertEqual(opened["attachmentRefs"],r["attachmentRefs"])
        self.assertTrue(opened["draft_ref"])
        status,replaced=self.stream("/api/draft",dict(self.advance(opened),to="",bcc=address,retainedRefs=[opened["attachmentRefs"][0]["ref"]]))
        self.assertEqual(status,200,replaced)
    def test_zero_byte(self):
        status,r=self.stream("/api/draft",dict(self.first,retainedRefs=[]),[("zero.bin",b"")])
        self.assertEqual(status,200,r)
        self.assertEqual(len(r["attachmentRefs"]),1)
    def test_forged_cross_member(self):
        self.assertEqual(self.post(dict(self.first,retainedRefs=["f"*64]))[0],400)
        status,r=self.stream("/api/draft",dict(self.first,retainedRefs=["f"*64]))
        self.assertNotEqual(status,200,r)
        self.assertFalse(self.imap.box)

class Unit(unittest.TestCase):
    def setUp(self):
        self.addCleanup(mock.patch.stopall)
        mock.patch.object(socket.socket,"connect",test_drafts._localhost_connect).start()
        mock.patch.object(socket,"getaddrinfo",test_drafts._localhost_getaddrinfo).start()

    def test_smtputf8_bcc_and_exact_dedup(self):
        import attachment_stream as stream
        international="客户@example.test"
        rec,size,mime=a.mime_plan("me@example.test",{"bcc":international,"body":"body"},[],draft=False)
        raw=b"".join(mime())
        self.assertEqual(rec,[international])
        self.assertIsNone(BytesParser(policy=policy.default).parsebytes(raw)["Bcc"])
        self.assertNotIn(international.encode(),raw)
        smtp=mock.Mock();smtp.esmtp_features={"size":"9999999"}
        smtp.has_extn.side_effect=lambda key:key in ("size",)
        with self.assertRaises(stream.ProviderCapability):stream.submit(smtp,a.mime_lines(mime()),"me@example.test",rec,size,lambda:None)
        smtp.mail.assert_not_called()
        smtp.has_extn.side_effect=lambda key:key in ("size","smtputf8")
        smtp.mail.return_value=(250,b"ok");smtp.rcpt.return_value=(250,b"ok");smtp.docmd.return_value=(354,b"go");smtp.getreply.return_value=(250,b"ok")
        stream.submit(smtp,a.mime_lines(mime()),"me@example.test",rec,size,lambda:None)
        self.assertIn("SMTPUTF8",smtp.mail.call_args.kwargs["options"])
        smtp.rcpt.assert_called_once_with(international)
        rec,_,_=a.mime_plan("me@example.test",{"to":"Person@example.test","cc":"person@example.test","bcc":"Person@example.test"},[],draft=False)
        self.assertEqual(rec,["Person@example.test","person@example.test"])
        with self.assertRaises(ValueError):
            a.mime_plan("me@example.test",{"to":", ".join(f"x{i}@example.test" for i in range(101))},[],draft=False)
    def test_filename_rfc2231_latin1(self):
        body=[b"TEXT",b"PLAIN",[b"CHARSET",b"UTF-8"],None,None,b"7BIT",b"1",b"1"]
        attachment=[b"APPLICATION",b"OCTET-STREAM",None,None,None,b"BASE64",b"4",None,[b"ATTACHMENT",[b"FILENAME*",b"iso-8859-1''caf%E9.pdf"]]]
        tree=[body,attachment,b"MIXED"]
        p=a.simple_parts(tree)[0]
        self.assertEqual(p.filename,"café.pdf")
        with a.EncryptedStage() as stage:
            stage.put(b"foo")
            _,_,chunks=a.mime_plan("me@example.test",{"body":"sample"},[(p.filename,p.ctype,stage)],draft=True)
            m=BytesParser(policy=policy.default).parsebytes(b"".join(chunks()))
            self.assertEqual(next(m.iter_attachments()).get_filename(),"café.pdf")
    def test_large_retained_stream(self):
        # 27 MiB raw decoded, >25 MiB encoded legacy cap. Synthetic arithmetic
        # source generates exact base64 bytes without allocating entire part.
        count=9*1024*1024
        p=type("Part",(),{"size":4*count,"path":"2"})()
        class HashSink:
            def __init__(self):self.size=0;self.hash=hashlib.sha256()
            def put(self,b):self.size+=len(b);self.hash.update(b)
        def fetch(conn,uid,guard,path,offset,length):
            self.assertLessEqual(length,65536)
            return b"A"*min(length,p.size-offset)
        sink=HashSink()
        with mock.patch.object(a.mail_parts,"_fetch",side_effect=fetch):
            a.stage_base64(None,"1",p,sink,lambda:None,time.monotonic()+20)
        expect=hashlib.sha256()
        for _ in range(27):expect.update(b"\0"*(1024*1024))
        self.assertEqual(sink.size,27*1024*1024)
        self.assertEqual(sink.hash.digest(),expect.digest())
    def test_encrypted_stage_mime_send(self):
        payload=bytes(range(256))*1000
        with a.EncryptedStage() as stage:
            for off in range(0,len(payload),a.CHUNK):stage.put(payload[off:off+a.CHUNK])
            stage.file.seek(0);self.assertNotIn(payload[:100],stage.file.read())
            rec,size,mime=a.mime_plan("me@example.test",{"bcc":"hidden@example.test","body":"reply"},[("x.bin","application/octet-stream",stage)],draft=False)
            raw=b"".join(mime());self.assertEqual(size,len(raw))
            msg=BytesParser(policy=policy.default).parsebytes(raw)
            self.assertIsNone(msg["Bcc"]);self.assertEqual(rec,["hidden@example.test"])
            self.assertEqual(next(msg.iter_attachments()).get_payload(decode=True),payload)
            self.assertEqual(b"".join(a.mime_lines(mime())),raw)
            stage.file.seek(5);stage.file.write(b"corrupt");stage.file.flush()
            with self.assertRaises(Exception):list(stage.chunks())
def load_tests(loader,tests,pattern):
    return unittest.TestSuite([Backend("test_attached_roundtrip"),Backend("test_zero_byte"),Backend("test_forged_cross_member"),Backend("test_send_retained"),Backend("test_send_definite_refusal_preserves"),Backend("test_eai_reopen_bcc"),Unit("test_encrypted_stage_mime_send"),Unit("test_large_retained_stream"),Unit("test_smtputf8_bcc_and_exact_dedup"),Unit("test_filename_rfc2231_latin1")])
if __name__=="__main__":unittest.main()
