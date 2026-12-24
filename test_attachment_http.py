"""HTTP + genuine loopback SMTP wire; synthetic data only."""
import contextlib, http.client, json, smtplib, socketserver, struct, threading, unittest
from unittest import mock
import test_multiprovider as fixtures
import app, attachment_stream as a

class Wire(socketserver.StreamRequestHandler):
    def handle(self):
        def emit(b):self.wfile.write(b+b"\r\n")
        emit(b"220 synthetic")
        while True:
            line=self.rfile.readline()
            if not line: return
            if line.upper().startswith(b"EHLO"):
                emit(b"250-synthetic");emit(b"250 SIZE "+str(self.server.limit).encode())
            elif line.upper().startswith(b"MAIL"):
                self.server.mail.append(line);emit(str(getattr(self.server,"sender_code",250)).encode()+b" synthetic")
            elif line.upper().startswith(b"RCPT"):emit(str(getattr(self.server,"recipient_code",250)).encode()+b" synthetic")
            elif line==b"DATA\r\n":
                code=getattr(self.server,"data_code",354);emit(str(code).encode()+b" synthetic")
                if code!=354:continue
                count=0
                while True:
                    x=self.rfile.readline()
                    if not x:return
                    if x==b".\r\n":break
                    count+=len(x)-(x.startswith(b".."))
                final=getattr(self.server,"final_code",250)
                if final==250:self.server.sent.append(count)
                emit(str(final).encode()+b" synthetic")
            elif line.upper().startswith(b"QUIT"):
                emit(b"500 quit refused" if getattr(self.server,"bad_quit",False) else b"221 bye");return
            else:emit(b"250 ok")

class ImapWire(socketserver.StreamRequestHandler):
    def handle(self):
        def emit(b):self.wfile.write(b+b"\r\n")
        emit(b"* OK synthetic")
        while True:
            line=self.rfile.readline()
            if not line:return
            tag,cmd,*rest=line.strip().split(maxsplit=2)
            cmd=cmd.upper()
            if cmd==b"CAPABILITY":emit(b"* CAPABILITY IMAP4rev1")
            elif cmd==b"LIST":
                emit(b'* LIST (\\Sent) "/" "Sent"');emit(b'* LIST (\\Inbox) "/" "INBOX"')
            elif cmd==b"APPEND":
                if getattr(self.server,"reject",False):
                    emit(tag+b" NO quota");continue
                size=int(line.rsplit(b"{",1)[1].split(b"}",1)[0])
                emit(b"+ ready");n=size
                while n:
                    chunk=self.rfile.read(min(n,65536))
                    if not chunk:return
                    n-=len(chunk)
                if self.rfile.read(2)!=b"\r\n":return
                self.server.saved.append(size)
            emit(tag+b" OK accepted")
class HTTP(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixtures.Cases.setUpClass.__func__(cls)
    @classmethod
    def tearDownClass(cls):
        fixtures.Cases.tearDownClass.__func__(cls)
    http=fixtures.Cases.http
    login=fixtures.Cases.login
    def setUp(self):
        fixtures.Cases.setUp(self)
        self.wire=socketserver.ThreadingTCPServer(("127.0.0.1",0),Wire)
        self.wire.limit=50000000;self.wire.mail=[];self.wire.sent=[]
        self.thread=threading.Thread(target=self.wire.serve_forever,daemon=True);self.thread.start()
        self.addCleanup(self.wire.server_close);self.addCleanup(self.wire.shutdown)
        status,payload,headers=self.login("fixture@corp.invalid","aliyun")
        self.assertEqual(status,200)
        self.cookie=headers["Set-Cookie"].split(";")[0]
        @contextlib.contextmanager
        def login(*args,**kw):
            s=REAL_SMTP("127.0.0.1",self.wire.server_address[1],timeout=10)
            s.ehlo()
            try:yield s
            finally:
                code,msg=s.quit()
                if code!=221:raise smtplib.SMTPResponseException(code,msg)
        mock.patch.object(app.providers,"smtp_login",login).start()
        self.imapwire=socketserver.ThreadingTCPServer(("127.0.0.1",0),ImapWire)
        self.imapwire.saved=[]
        self.imapthread=threading.Thread(target=self.imapwire.serve_forever,daemon=True);self.imapthread.start()
        self.addCleanup(self.imapwire.server_close);self.addCleanup(self.imapwire.shutdown)
        def imap_login(*args,**kwargs):
            import imaplib
            c=imaplib.IMAP4("127.0.0.1",self.imapwire.server_address[1],timeout=10)
            c.login("fixture@corp.invalid","synthetic")
            return c
        mock.patch.object(app.providers,"imap_login",imap_login).start()
    def request_stream(self,n,draft=None):
        m=json.dumps({"to":"target@example.invalid","body":"synthetic body","files":[{"filename":"fixture.txt","size":n}],"draftUid":draft}).encode()
        raw=struct.pack("!I",len(m))+m+b"x"*n
        c=http.client.HTTPConnection("127.0.0.1",self.srv.server_port,timeout=30)
        h={"Host":"webmail.synthetic.invalid","X-Forwarded-Proto":"https","Cookie":self.cookie,"Content-Type":a.CONTENT_TYPE}
        try:
            c.request("POST","/api/send",raw,h)
            r=c.getresponse(); return r.status,json.loads(r.read())
        finally:c.close()
    def test_stream_actual_wire(self):
        code,cap,_=self.http("GET","/api/compose/limits",cookie=self.cookie)
        self.assertEqual((code,cap["smtp_message_bytes"]),(200,50000000))
        self.assertFalse(self.wire.mail)
        status,result=self.request_stream(26*1024*1024)
        self.assertEqual(status,200);self.assertEqual(result["sent_copy"],"saved");self.assertEqual(self.imapwire.saved,self.wire.sent)
        self.assertEqual(len(self.wire.sent),1)
        self.assertIn(b"size="+str(self.wire.sent[0]).encode(),self.wire.mail[0])
    def test_size_refusal(self):
        self.wire.limit=500
        status,result=self.request_stream(1024)
        self.assertEqual(status,413);self.assertFalse(self.wire.mail);self.assertFalse(self.wire.sent)
    def test_quit_failure_still_accepted(self):
        self.wire.bad_quit=True
        status,result=self.request_stream(1024)
        self.assertEqual(status,200);self.assertTrue(result["ok"]);self.assertEqual(len(self.wire.sent),1)
    def test_truncated_input_never_sends(self):
        m=json.dumps({"to":"target@example.invalid","files":[{"filename":"fixture.txt","size":1024}]}).encode()
        c=http.client.HTTPConnection("127.0.0.1",self.srv.server_port,timeout=10)
        c.putrequest("POST","/api/send");c.putheader("X-Forwarded-Proto","https");c.putheader("Cookie",self.cookie)
        c.putheader("Content-Type",a.CONTENT_TYPE);c.putheader("Content-Length",str(4+len(m)+1024));c.endheaders()
        c.send(struct.pack("!I",len(m))+m+b"x");c.sock.shutdown(1)
        r=c.getresponse();self.assertEqual(r.status,400);r.read();c.close()
        self.assertFalse(self.wire.mail);self.assertFalse(self.wire.sent)
        status,result=self.request_stream(1024);self.assertEqual(status,200)
    def test_sent_refusal_no_resend(self):
        self.imapwire.reject=True
        status,result=self.request_stream(1024)
        self.assertEqual(status,200);self.assertEqual(result["sent_copy"],"not_saved")
        self.assertEqual(len(self.wire.sent),1)
        self.assertEqual(self.imapwire.saved,[])
    def test_legacy_draft_preserved(self):
        with mock.patch.object(app,"move_messages") as remove:
            status,result=self.request_stream(1024,draft=7)
            self.assertEqual(status,200)
            self.assertEqual(result["draft_copy"],"preserved_or_unconfirmed")
            self.assertEqual(len(self.wire.sent),1)
            remove.assert_not_called()
    def test_numeric_rejections(self):
        for stage,code in (("sender",550),("recipient",553),("data",554),("final",451)):
            with self.subTest(stage=stage):
                attr=stage+"_code";setattr(self.wire,attr,code)
                status,result=self.request_stream(100)
                self.assertEqual(status,422)
                self.assertEqual(result["smtp_code"],code)
                self.assertEqual(result["code"],"provider_rejected")
                self.assertFalse(self.wire.sent)
                delattr(self.wire,attr)
REAL_SMTP=smtplib.SMTP
if __name__=="__main__":
    unittest.main()

