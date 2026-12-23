"""Synthetic, loopback-only regression. From history-review/: python -B backend/test_history.py."""
import gc
import http.client
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
from urllib.parse import urlencode

HERE = Path(__file__).resolve().parent
if "--baseline" in sys.argv:
    sys.argv.remove("--baseline")
    sys.path.insert(0, str(HERE.parent.parent / "input-1821" / "backend"))
_TMP = tempfile.TemporaryDirectory(dir=HERE, prefix="synthetic-history-")
os.environ["WEBMAIL_DATA"] = _TMP.name
os.environ["WEBMAIL_DOMAIN"] = "webmail.example.invalid"
def local_only(event, args):
    if event == "socket.connect" and args[1][0] != "127.0.0.1":
        raise AssertionError("only loopback is permitted")
    if event == "socket.getaddrinfo" and args[0] != "127.0.0.1":
        raise AssertionError("no external lookup")
sys.addaudithook(local_only)
import app
ws = app.workspace


class FakeMailbox:
    provider = "aliyun"
    def __init__(self, email, fingerprint, count):
        self.email = email
        self.credential_fingerprint = fingerprint
        self.uids = [3 * n + 7 for n in range(count)]
        self.validity = 41
        self.events = []
        self.after_select = None
        self.missing_headers = False

    def run(self, fn):
        return fn(self, {"inbox":"INBOX", "sent":"Sent", "drafts":"Drafts", "trash":"Trash"})

    def select(self, folder, readonly=False):
        if not readonly:
            raise AssertionError("read-only listing required")
        self.events.append(("select", folder))
        if self.after_select:
            self.after_select()
        return "OK", [str(len(self.uids)).encode()]

    def response(self, what):
        assert what == "UIDVALIDITY"
        return what, [str(self.validity).encode()]

    def fetch(self, seq, fields):
        self.events.append(("seq", seq))
        assert fields == "(UID)"
        indexes = []
        for piece in seq.split(","):
            bounds = list(map(int, piece.split(":")))
            indexes.extend(range(bounds[0], bounds[-1] + 1))
        return "OK", [f"{i} (UID {self.uids[i-1]})".encode() for i in indexes if 0 < i <= len(self.uids)]

    def uid(self, command, *args):
        if command == "SEARCH":
            self.events.append(("search",))
            return "OK", [" ".join(map(str, self.uids)).encode()]
        ids, fields = args
        if command != "FETCH" or "BODY.PEEK[HEADER.FIELDS" not in fields:
            self.events.append(("forbidden_content",))
            raise AssertionError("listing must not fetch message content or set flags")
        wanted = list(map(int, ids.split(",")))
        self.events.append(("headers", len(wanted)))
        if self.missing_headers:
            return "OK", []
        return "OK", [(f"1 (UID {uid} FLAGS ())".encode(), 
                       f"Subject: test-{self.email[0]}-{uid}\r\n\r\n".encode()) for uid in wanted]


class HistoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        class Quiet(app.Handler):
            def log_message(self, *args): pass
        cls.srv = app.ThreadingHTTPServer(("127.0.0.1", 0), Quiet)
        cls.thread = threading.Thread(target=cls.srv.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        cls.thread.join(5)
        gc.collect()

    def setUp(self):
        self.addCleanup(gc.collect)
        self.addCleanup(mock.patch.stopall)
        mock.patch.object(app, "DB_PATH", str(Path(_TMP.name) / (ws.rnd() + ".db"))).start()
        app.init_db()
        self.wid, self.mid, self.other = ws.rnd(), ws.rnd(), ws.rnd()
        self.boxes = {}
        with app.db() as db:
            db.execute("INSERT INTO browser_workspaces VALUES(?,?,1)", (ws.digest(self.wid), time.time()+3600))
            for member, n in [(self.mid,120),(self.other,15)]:
                email = ("alpha" if member == self.mid else "beta") + "@example.invalid"
                stub = "fixture:" + email
                self.boxes[email] = FakeMailbox(email, ws.digest(stub), n)
                db.execute("INSERT INTO credentials(email,enc) VALUES(?,?)", (email, stub))
                db.execute("INSERT INTO browser_members VALUES(?,?,?,?,?)", (ws.digest(self.wid), member, email, "aliyun", ws.digest(stub)))
        self.a, self.b = self.boxes.values()
        mock.patch.object(app, "mailbox_for", side_effect=self.boxes.get).start()

    def get(self, path, member=None, expect=200):
        headers = {"Cookie":ws.COOKIE+"="+self.wid, "Host":app.DOMAIN, "X-Forwarded-Proto":"https"}
        if member:
            headers["X-Webmail-Member"] = member
        con = http.client.HTTPConnection("127.0.0.1", self.srv.server_port, timeout=5)
        try:
            con.request("GET", path, headers=headers)
            result = con.getresponse()
            payload = json.loads(result.read())
            self.assertEqual(result.status, expect, (result.status,payload.get("error")))
            self.assertEqual(result.getheader("Cache-Control"), "no-store")
            if expect != 200:
                self.assertNotIn("messages",payload)
                self.assertNotIn("items",payload)
            return payload
        finally:
            con.close()

    def page(self, page, token=None, member=None, folder="inbox", query="", expect=200):
        args = {"folder":folder, "q":query, "page":page}
        if token is not None:
            args["folder_snapshot_id"] = token
        return self.get("/api/list?"+urlencode(args), member or self.mid, expect)

    def revoke(self, mid):
        with app.db() as db:
            db.execute("DELETE FROM browser_members WHERE wid=? AND mid=?",(ws.digest(self.wid),mid))
            db.execute("UPDATE browser_workspaces SET revision=revision+1 WHERE wid=?",(ws.digest(self.wid),))

    def ids(self, result):
        return [m["uid"] for m in result["messages"]]

    def test_header_uid_and_seen_after_imap_literal(self):
        class Wire:
            def uid(self, *_):
                return "OK", [
                    (b"1 (BODY[HEADER.FIELDS (SUBJECT)] {16}", b"Subject: first\r\n\r\n"),
                    b" UID 7 FLAGS (\\Seen))",
                    (b"2 (UID 8 BODY[HEADER.FIELDS (SUBJECT)] {17}", b"Subject: second\r\n\r\n"),
                    b" FLAGS (\\seen))"]
        rows = app.fetch_headers(Wire(), "INBOX", [8, 7])
        self.assertEqual([(r["uid"],r["subject"],r["read"]) for r in rows],[(8,"second",True),(7,"first",True)])

    def test_header_no_cross_link_to_unsolicited_response(self):
        class Wire:
            def uid(self, *_):
                return "OK", [
                    (b"1 (BODY[HEADER.FIELDS (SUBJECT)] {16}", b"Subject: first\r\n\r\n"),
                    b"2 (UID 7 FLAGS (\\Seen))",
                    (b"3 (UID 9 BODY[HEADER.FIELDS (SUBJECT)] {17}", b"Subject: second\r\n\r\n"),
                    b" FLAGS (\\SeenElse))"]
        rows = app.fetch_headers(Wire(), "INBOX", [7, 9])
        self.assertEqual([(r["uid"],r["read"]) for r in rows],[(9,False)])

    def test_folder_append_new_mail_while_turning_pages(self):
        expected = self.a.uids[::-1]
        p1 = self.page(1)
        token = p1.get("folder_snapshot_id")
        self.a.uids.extend([999, 1024])
        p2 = self.page(2, token)
        p3 = self.page(3, token)
        self.assertEqual(self.ids(p1)+self.ids(p2)+self.ids(p3), expected)
        self.assertEqual((p1["total"],p2["total"],p3["total"]), (120,120,120))
        self.assertEqual(self.ids(self.page(1, token)), self.ids(p1))
        self.assertEqual(self.ids(self.page(1))[:2], [1024,999])
        self.assertEqual([e[1] for e in self.a.events if e[0]=="seq"][:3], ["71:120","21:70,120","1:20,120"])
        self.assertTrue(token)
        self.assertEqual(p2["folder_snapshot_id"],token)

    def test_large_folder_bounded_old_page_no_body(self):
        self.a.uids = list(range(1,5001))
        result = self.page(100)
        self.assertEqual(self.ids(result), list(range(50,0,-1)))
        self.assertEqual(self.a.events[0][0],"select")
        self.assertEqual([e for e in self.a.events if e[0]=="headers"], [("headers",50)])
        self.assertFalse(any(e[0] in ("search","forbidden_content") for e in self.a.events))
        self.assertEqual(self.ids(self.page(101, result["folder_snapshot_id"])), [])

    def test_append_plus_expunge_same_total_and_uidvalidity_reset(self):
        token = self.page(1)["folder_snapshot_id"]
        self.a.uids.pop(0)
        self.a.uids.append(1001)
        self.assertEqual(self.page(2, token, expect=409)["error"], "folder_snapshot_expired")
        token = self.page(1)["folder_snapshot_id"]
        self.a.validity += 1
        self.assertEqual(self.page(2, token, expect=409)["error"], "folder_snapshot_expired")

    def test_search_headers_only_and_frozen_new_mail(self):
        expected=self.a.uids[::-1]
        first = self.page(1,query="example")
        self.a.uids.append(901)
        p2 = self.page(2,first.get("folder_snapshot_id"),query="example")
        self.assertEqual(self.ids(first)+self.ids(p2), expected[:100])
        self.assertFalse(any(e[0]=="forbidden_content" for e in self.a.events))
        self.a.uids.pop(0)
        self.page(2,first["folder_snapshot_id"],query="example",expect=409)

    def test_folder_handle_bound_to_member_folder_query_and_ttl(self):
        token = self.page(1)["folder_snapshot_id"]
        self.page(2, token, member=self.other, expect=409)
        self.page(2, token, folder="sent", expect=409)
        self.page(2, token, query="query", expect=409)
        self.page(2, "", expect=409)
        self.assertEqual(self.b.events, [])
        with ws.folder_lock:
            saved = ws.folder_windows[token]
            ws.folder_windows[token] = (time.monotonic()-1,*saved[1:])
        self.page(2, token, expect=409)
        self.assertEqual(len([e for e in self.a.events if e[0]=="select"]),1)
        self.revoke(self.mid)
        self.page(2, token, expect=404)
        self.assertEqual(self.page(1,member=self.other)["total"],15)

    def test_stale_provider_response_not_silent_empty(self):
        self.a.missing_headers = True
        self.page(1, expect=409)

    def test_aggregate_back_to_first_page_keeps_tab_history(self):
        first = self.get("/api/workspace/inbox?page=1")
        self.assertEqual(first["total"],75)
        self.a.uids.append(1017)
        fresh = self.get("/api/workspace/inbox?page=1")
        self.assertNotEqual(first["snapshot_id"],fresh["snapshot_id"])
        self.assertNotEqual(self.ids(first),self.ids(fresh))
        again = self.get("/api/workspace/inbox?page=1&snapshot_id="+first["snapshot_id"])
        self.assertEqual(first["snapshot_id"], again["snapshot_id"])
        self.assertEqual(first["messages"], again["messages"])
        self.get("/api/workspace/inbox?page=2", expect=409)
        self.get("/api/workspace/inbox?snapshot_id=", expect=409)
        self.assertFalse(any(e[0]=="forbidden_content" for e in self.a.events+self.b.events))

    def test_aggregate_revoked_after_cache_lookup(self):
        first = self.get("/api/workspace/inbox?page=1")
        original = ws.inbox_page
        def change_just_before_send(*args):
            self.revoke(self.mid)
            return original(*args)
        with mock.patch.object(ws,"inbox_page",side_effect=change_just_before_send):
            result = self.get("/api/workspace/inbox?page=2&snapshot_id="+first["snapshot_id"], expect=409)
        self.assertEqual(result["error"], "workspace_changed")
        self.get("/api/workspace/inbox?page=2&snapshot_id="+first["snapshot_id"], expect=409)

    def test_aggregate_revocation_during_select_stops_provider_reads(self):
        self.a.after_select = lambda: self.revoke(self.mid)
        self.get("/api/workspace/inbox?page=1", expect=409)
        self.assertEqual([e[0] for e in self.a.events],["select"])

    def test_new_windows_expire_oldest_without_breaking_other_account(self):
        first = self.page(1)
        for _ in range(16):
            recent = self.page(1)
        self.page(2,first["folder_snapshot_id"],expect=409)
        self.assertEqual(self.page(2,recent["folder_snapshot_id"])["total"],120)
        self.assertEqual(self.page(1,member=self.other)["total"],15)


if __name__ == "__main__":
    unittest.main(verbosity=2)

