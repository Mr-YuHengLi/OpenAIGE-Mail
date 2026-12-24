"""Only a genuinely changed valid UIDVALIDITY produces 409; auth stays closed."""
import http.client
import json
import threading
import unittest
from http.server import ThreadingHTTPServer
from unittest import mock
from test_read400_http import Read400HTTP, ReadWire, BODY


class ScopedWire(ReadWire):
    def __init__(self, validity=b"41", changes_to=None):
        super().__init__(message_id=b"<valid@example.invalid>")
        self.initial, self.changed = validity, changes_to
        self.pending = None
        self.fetches = self.selections = 0

    def select(self, folder, readonly=True):
        assert folder=='"INBOX"' and readonly
        self.pending=self.initial
        self.selections+=1
        return "OK",[]

    def response(self,name):
        assert name=="UIDVALIDITY"
        value=self.pending;self.pending=None
        return "UIDVALIDITY",[value]

    def uid(self,*args):
        self.fetches+=1
        result=super().uid(*args)
        if self.changed is not None:
            self.pending=self.changed;self.changed=None
        return result


class Box:
    def __init__(self,wire):
        self.wire=wire

    def run(self,fn):
        return fn(self.wire,{"inbox":"INBOX"})


class ValidityHTTP(Read400HTTP):
    def request_scoped(self, wire, param="41", *, current=True):
        a=self.app
        record=("fixture_cookie","fixture_member","fixture@example.invalid","fixture_fp")
        def auth(h):
            h.workspace_record=record
            return record[2], a.workspace.ScopedMailbox(a,h,Box(wire),record)
        with mock.patch.object(a.Handler,"require_auth",auth), \
             mock.patch.object(a.workspace,"current",return_value=current), \
             mock.patch.object(a.providers,"imap_login",side_effect=AssertionError("network IMAP")), \
             mock.patch.object(a.providers,"smtp_login",side_effect=AssertionError("network SMTP")):
            server=ThreadingHTTPServer(("127.0.0.1",0),a.Handler)
            thread=threading.Thread(target=server.serve_forever,daemon=True)
            thread.start()
            try:
                c=http.client.HTTPConnection("127.0.0.1",server.server_port,timeout=5)
                try:
                    path="/api/message?uid=7&folder=inbox&peek=1"
                    if param is not None:path += "&uid_validity="+param
                    c.request("GET",path)
                    r=c.getresponse()
                    return r.status,json.loads(r.read())
                finally:c.close()
            finally:
                server.shutdown();server.server_close();thread.join(timeout=5)

    def test_valid_selected_uid_mismatch(self):
        w=ScopedWire(validity=b"42")
        status,obj=self.request_scoped(w)
        self.assertEqual((status,obj),(409,{"error":"message_index_changed"}))
        self.assertEqual(w.fetches,0)

    def test_valid_inflight_uid_mismatch(self):
        w=ScopedWire(changes_to=b"42")
        status,obj=self.request_scoped(w)
        self.assertEqual((status,obj),(409,{"error":"message_index_changed"}))
        self.assertEqual(w.fetches,1)

    def test_absent_malformed_invalid_not_409(self):
        for v in (None,b"garbage",b"0",b"4294967296"):
            with self.subTest(v=v):
                w=ScopedWire(validity=v)
                status,obj=self.request_scoped(w)
                self.assertEqual(status,400)
                self.assertNotEqual(obj.get("error"),"message_index_changed")
                self.assertEqual(w.fetches,0)
        for param in (None,"x","0"):
            w=ScopedWire()
            status,obj=self.request_scoped(w,param)
            self.assertEqual(status,400)
            self.assertEqual(w.selections,0)

    def test_revoked_scope_stays_fail_closed(self):
        w=ScopedWire(validity=b"42")
        status,obj=self.request_scoped(w,current=False)
        self.assertEqual(status,400)
        self.assertNotEqual(obj.get("error"),"message_index_changed")
        self.assertEqual(w.selections,0)

    def test_valid_scope_preserves_original(self):
        w=ScopedWire()
        status,obj=self.request_scoped(w)
        self.assertEqual(status,200)
        self.assertEqual(obj["text"],BODY.decode())


if __name__=="__main__":
    unittest.main()
