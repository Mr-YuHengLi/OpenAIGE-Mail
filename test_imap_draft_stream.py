import hashlib, imaplib, socket, socketserver, threading, time, unittest
from unittest import mock
_REAL_CONNECT=socket.socket.connect
_REAL_GETADDRINFO=socket.getaddrinfo
def _loopback_connect(sock,address):
    if sock.family not in (socket.AF_INET,socket.AF_INET6) or not isinstance(address,tuple) or address[0] not in ("127.0.0.1","::1"):
        raise AssertionError("non-loopback blocked")
    return _REAL_CONNECT(sock,address)
def _loopback_getaddrinfo(host,*args,**kwargs):
    if host not in ("127.0.0.1","::1","localhost",None):raise AssertionError("external name resolution blocked")
    return _REAL_GETADDRINFO(host,*args,**kwargs)
from imap_draft_stream import append_literal,AppendUncertain

class Wire(socketserver.StreamRequestHandler):
    def line(self,x):self.wfile.write(x+b"\r\n")
    def handle(self):
        s=self.server;self.line(b"* OK synthetic")
        while True:
            line=self.rfile.readline(4096)
            if not line:return
            tag,cmd,*args=line.rstrip().split()
            if cmd==b"CAPABILITY":self.line(b"* CAPABILITY IMAP4rev1 UIDPLUS")
            elif cmd==b"LOGIN":pass
            elif cmd==b"APPEND":
                s.commands+=1
                if s.reject:
                    self.line(tag+b" NO [OVERQUOTA] no space");continue
                self.line(b"+ ready")
                n=int(args[-1][1:-1]);h=hashlib.sha256()
                while n:
                    d=self.rfile.read(min(4096,n))
                    if not d:return
                    h.update(d);n-=len(d)
                if self.rfile.read(2)!=b"\r\n":return
                s.committed.append(h.hexdigest())
                if s.lose:return
                self.line(tag+b" OK [APPENDUID 553 42] saved");continue
            else:raise AssertionError(cmd)
            self.line(tag+b" OK complete")

class Tests(unittest.TestCase):
    def setUp(self):
        self.addCleanup(mock.patch.stopall)
        mock.patch.object(socket.socket,"connect",_loopback_connect).start()
        mock.patch.object(socket,"getaddrinfo",_loopback_getaddrinfo).start()
        self.s=socketserver.ThreadingTCPServer(("127.0.0.1",0),Wire);self.s.daemon_threads=True
        self.addCleanup(self.s.server_close)
        self.s.committed=[];self.s.commands=0;self.s.reject=False;self.s.lose=False
        self.thread=threading.Thread(target=self.s.serve_forever,kwargs={"poll_interval":.01},daemon=True)
        self.thread.start()
        self.addCleanup(self.thread.join,2)
        self.addCleanup(self.s.shutdown)
        self.c=imaplib.IMAP4(*self.s.server_address,timeout=3)
        self.addCleanup(self.close_connection)
        self.c.login("synthetic","synthetic")
    def close_connection(self):
        try:self.c.shutdown()
        except (OSError,imaplib.IMAP4.error):pass
    def call(self,n,chunks,guard=lambda:None):
        return append_literal(self.c,b'"Drafts"',n,chunks,guard,time.monotonic()+10)
    def test_large_exact(self):
        sample=b"0123456789abcdef"*4096
        # 4 MiB without constructing entire literal in either peer.
        self.assertEqual(self.call(len(sample)*64,(sample for _ in range(64)))[0],"OK")
        expected=hashlib.sha256()
        for _ in range(64):expected.update(sample)
        self.assertEqual(self.s.committed,[expected.hexdigest()])
        self.assertEqual(self.c.response("APPENDUID")[1],[b"553 42"])
    def test_reject_no_body_read(self):
        self.s.reject=True
        def never():
            raise AssertionError("provider already rejected")
            yield b"x"
        self.assertEqual(self.call(1,never())[0],"NO")
        self.assertEqual(self.s.commands,1);self.assertFalse(self.s.committed)
    def test_lost_confirm(self):
        self.s.lose=True
        with self.assertRaises(AppendUncertain):self.call(1,[b"x"])
        self.assertEqual(self.s.commands,1);self.assertEqual(len(self.s.committed),1)
    def test_short_does_not_commit(self):
        with self.assertRaises(AppendUncertain):self.call(2,[b"x"])
        self.assertEqual(self.s.commands,1);self.assertFalse(self.s.committed)
    def test_revocation(self):
        def revoked():
            if self.s.commands:raise ValueError("revoked")
        with self.assertRaises(AppendUncertain):self.call(1,[b"x"],revoked)
        self.assertEqual(self.s.commands,1);self.assertFalse(self.s.committed)
if __name__=="__main__":unittest.main()
