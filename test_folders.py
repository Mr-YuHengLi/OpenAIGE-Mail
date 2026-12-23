import test_mail_parts as part_fixture
import base64
"""Run from integration root: python -B history-review/folders/test_folders.py"""
import base64
import http.client
import json
import unittest
from unittest import mock
from urllib.parse import urlencode
import test_history as harness  # synthetic SQLite workspace; loopback HTTP only
import mail_folders as mf
import mail_mcp

app, ws = harness.app, harness.ws


def mod7(name):
    data = base64.b64encode(name.encode("utf-16-be")).decode().replace("/", ",").rstrip("=")
    return "&" + data + "-"


def listing(name):
    return b'() "/" "' + name.encode() + b'"'


def catalog(rows, account="a@example.invalid", provider="aliyun", utf8=False):
    conn = mock.Mock()
    conn.utf8_enabled = utf8
    conn.list.return_value = "OK", rows
    return app.Mailbox(account,"not-a-password",provider)._discover(conn)


class FolderParsing(unittest.TestCase):
    def test_roles_and_localized_hierarchy(self):
        sent = mod7("已发送")
        nested = "Work Inbox/" + mod7("本周") + " &- Docs"
        items = [listing(nested), b'() NIL INBOX', b'() "/" "Drafts"', listing(sent),
                 b'(\\Archive \\HasChildren) "/" "Mail Archive"', b'(\\Trash) "/" "Bin"',
                 b'(\\Junk) "/" Spam', b'(\\All) "/" "[Mail]/All Mail"', b'(\\Flagged) "/" Stars']
        result = catalog(items)
        self.assertEqual(result["sent"], sent)
        self.assertEqual([r["key"] for r in result.rows[:4]],["inbox","sent","drafts","trash"])
        self.assertEqual([r["role"] for r in result.rows[4:]],["custom","archive","junk","all","flagged"])
        self.assertEqual(result.rows[4]["name"],"Work Inbox/本周 & Docs")
        self.assertEqual(result[result.rows[4]["key"]],nested)
        self.assertTrue(all(mf.custom_key(r["key"]) for r in result.rows[4:]))
        self.assertTrue(all(set(r) == {"key","role","name"} for r in result.rows))

    def test_literal_escaped_quotes_and_backslashes_utf8(self):
        literal = b'Expenses/July "2026"'
        raw = [(b'() "/" {'+str(len(literal)).encode()+b'}', literal), b'', 
               br'() "/" "Foo \"Bar\" \\ Path"',listing("文件夹/发票")]
        result = catalog(raw, utf8=True)
        names = [r["name"] for r in result.rows]
        self.assertEqual(names,[literal.decode(), 'Foo "Bar" \\ Path', "文件夹/发票"])
        self.assertEqual(app.qname(names[1]),r'"Foo \"Bar\" \\ Path"')
        self.assertEqual(app.qname(names[2]), '"文件夹/发票"'.encode())
        self.assertEqual(catalog([listing("X&-Y")],utf8=True).rows[0]["name"],"X&-Y")

    def test_exclude_hidden_bad_rows_and_controls(self):
        rows = [b'(\\NOSELECT) "/" "Folder"', b'(\\NonExistent) "/" "Missing"', b'(\\HasChildren) "/" "Legal"',
                (b'() "/" {20}', b'short'), (b'() "/" {3}', b'a\rb'), listing("Plain\x00Text"),
                listing(mod7("A\x1fB")),listing(mod7("A\u202eB")), b'() "/" "unterminated', b'() "/" ""']
        self.assertEqual([r["name"] for r in catalog(rows).rows],["Legal"])

    def test_identifiers_bound_to_account_provider_and_wire(self):
        def key(wire="Same", **kw):
            return catalog([listing(wire)],**kw).rows[0]["key"]
        self.assertRegex(key(),r"^f_[0-9a-f]{32}$")
        self.assertEqual(key(),key())
        self.assertEqual(len({key(),key("same"),key(provider="qq"),key(account="b@example.invalid"),key(mod7("Same"))}),5)

    def test_no_duplicate_canonical_roles_or_guessed_folders(self):
        result = catalog([listing("Sent"),listing("INBOX"),listing("inbox"),b'(\\Sent) "/" "Outbox"',listing("Team/Sent")])
        self.assertEqual([r["key"] for r in result.rows[:2]],["inbox","sent"])
        self.assertEqual(result["sent"],"Outbox")
        self.assertEqual([r["role"] for r in result.rows[2:]],["custom","custom"])
        self.assertNotIn("drafts",[r["key"] for r in result.rows])
        self.assertFalse(catalog([]).available)


class FolderProvider(harness.FakeMailbox):
    def __init__(self, fake):
        super().__init__(fake.email, fake.credential_fingerprint, 68)
        self.custom = "Personal Files/" + mod7("归档资料")
        self.listing = [b'(\\Inbox) "/" INBOX', listing(self.custom), b'(\\Archive) "/" "Archive"']
        self.list_status = "OK"
        text=b"synthetic text"; image=base64.b64encode(b"synthetic attachment")
        self.part_wire=part_fixture.Mailbox(part_fixture.multi("MIXED",part_fixture.text(text),part_fixture.image(image,cid="part1")),{"1":text,"2":image})
        self.after_list = None

    def list(self):
        self.events.append(("list",))
        if self.after_list:
            self.after_list()
        return self.list_status, self.listing

    def noop(self):
        return "OK",[]

    def uid(self, command, *args):
        if command=="FETCH" and args[1].startswith("(UID BODY"):
            self.events.append(("opened",args[0]))
            return self.part_wire.uid(command,*args)
        return super().uid(command,*args)


class FolderAPI(unittest.TestCase):
    setUpClass = classmethod(harness.HistoryTests.setUpClass.__func__)
    tearDownClass = classmethod(harness.HistoryTests.tearDownClass.__func__)
    get = harness.HistoryTests.get
    revoke = harness.HistoryTests.revoke
    page = harness.HistoryTests.page

    def setUp(self):
        harness.HistoryTests.setUp(self)
        self.peers = {e:FolderProvider(f) for e,f in self.boxes.items()}
        self.a,self.b = self.peers.values()
        for account, provider in self.peers.items():
            box = app.Mailbox(account,"synthetic-only")
            box.credential_fingerprint = provider.credential_fingerprint
            self.boxes[account] = box
        mock.patch.object(app.providers,"imap_login",side_effect=lambda p,e,*a,**kw:self.peers[e]).start()

    def key(self, member=None):
        rows = self.get("/api/folders",member or self.mid)["folders"]
        self.assertEqual([r["name"] for r in rows],["INBOX","Personal Files/归档资料","Archive"])
        return rows[1]["key"]

    def direct(self, method, path, payload=None):
        h = {"Cookie":ws.COOKIE+"="+self.wid,"Host":app.DOMAIN,"Origin":"https://"+app.DOMAIN,
             "X-Forwarded-Proto":"https","X-Webmail-Member":self.mid,"X-Webmail-CSRF":ws.csrf(self.wid),
             "Content-Type":"application/json"}
        con = http.client.HTTPConnection("127.0.0.1",self.srv.server_port,timeout=5)
        try:
            con.request(method,path,body=json.dumps(payload) if payload is not None else None,headers=h)
            r=con.getresponse()
            return r.status,r.read()
        finally:
            con.close()

    def test_selected_only_and_foreign_key_denied_before_select(self):
        self.get("/api/folders",expect=400)
        a = self.key()
        self.assertEqual(self.b.events,[])
        b = self.key(self.other)
        self.assertNotEqual(a,b)
        self.page(1,member=self.other,folder=a,expect=400)
        self.page(1,folder=self.a.custom,expect=400)
        self.get("/api/folders?folder=anything",self.mid,expect=400)
        self.assertEqual(self.b.events,[("list",)])
        self.assertEqual(self.a.events,[("list",)])

    def test_history_snapshot_and_ondemand_readonly_message_attachment_cid(self):
        folder = self.key()
        first = self.page(1,folder=folder)
        self.assertEqual((first["total"],first["pages"]),(68,2))
        self.assertEqual(self.a.events[1], ("select", '"'+self.a.custom+'"'))
        self.a.uids.append(1001)
        second = self.page(2,first["folder_snapshot_id"],folder=folder)
        self.assertEqual(len(second["messages"]),18)
        self.assertFalse(any(e[0]=="opened" for e in self.a.events))
        params = urlencode({"folder":folder,"uid":7,"uid_validity":41})
        msg = self.get("/api/message?"+params,self.mid)
        self.assertEqual(msg["text"], "synthetic text")
        self.assertEqual(msg["folder"],folder)
        self.assertNotIn(("2",0),self.a.part_wire.calls)
        idx=msg["attachments"][0]["idx"]
        self.assertEqual(self.direct("GET","/api/attachment?"+params+"&idx="+str(idx)), (200,b"synthetic attachment"))
        self.assertEqual(self.direct("GET","/api/cid?"+params+"&cid=part1"), (200,b"synthetic attachment"))
        self.get("/api/message?"+params,self.other,expect=400)
        self.a.validity += 1
        self.get("/api/message?"+params,self.mid,expect=400)
        self.assertFalse(any(e[0]=="forbidden_content" for e in self.a.events))
        self.assertEqual(self.b.events,[("list",)])

    def test_actions_and_private_mcp_retain_original_scope(self):
        key = self.key()
        payload = {"action":"read","folder":key,"uids":[7],"uid_validity":41}
        self.assertEqual(self.direct("POST","/api/action",payload)[0],400)
        self.assertNotIn(key,app.FOLDER_KEYS)
        self.assertNotIn(key,mail_mcp.FOLDERS)
        with self.assertRaises(ValueError):
            mail_mcp.Adapter.call(None,"synthetic@example.invalid","list_mail",{"folder":key})
        self.assertEqual(self.a.events,[("list",)])

    def test_refresh_and_failed_listing_do_not_offer_old_names(self):
        key = self.key()
        self.a.listing = [listing("INBOX")]
        self.assertEqual(self.get("/api/folders",self.mid)["folders"],[{"name":"INBOX","key":"inbox","role":"inbox"}])
        self.page(1,folder=key,expect=400)
        self.a.list_status = "NO"
        self.get("/api/folders",self.mid,expect=503)
        self.assertEqual(self.a.events,[("list",)]*3)

    def test_revoked_member_response_does_not_return_folders(self):
        self.key()
        self.a.after_list = lambda: self.revoke(self.mid)
        result=self.get("/api/folders",self.mid,expect=400)
        self.assertNotIn("folders",result)
        self.get("/api/folders",self.mid,expect=404)
        self.key(self.other)


if __name__ == "__main__":
    unittest.main(verbosity=2)


class AttachmentBoundaries(unittest.TestCase):
    def test_download_permit_covers_response_and_releases_on_disconnect(self):
        import threading
        from unittest.mock import patch
        from types import SimpleNamespace
        entered=[threading.Event(),threading.Event()]
        release=threading.Event()
        recorded=[]
        def handler(event):
            def send(*args,**kw):
                event.set()
                release.wait(3)
                raise BrokenPipeError("fixture")
            return SimpleNamespace(require_auth=lambda:("fixture@example.invalid",object()),send_bytes=send)
        def invoke(fn,h,qs):
            try:fn(h,qs)
            except BrokenPipeError:recorded.append(True)
        with patch.object(app,"get_attachment",return_value=("f.png","image/png",b"data")) as wire:
            workers=[
                threading.Thread(target=invoke,args=(app.Handler.api_cid,handler(entered[0]),{"uid":["7"],"cid":["cid"]})),
                threading.Thread(target=invoke,args=(lambda h,qs:app.Handler.api_attachment(h,qs,False),handler(entered[1]),{"uid":["7"],"idx":["1"]})),
            ]
            for w in workers:w.start()
            try:
                self.assertTrue(all(e.wait(2) for e in entered))
                with self.assertRaises(app.AttachmentBusy):
                    app.Handler.api_cid(handler(threading.Event()),{"uid":["7"],"cid":["cid"]})
                self.assertEqual(wire.call_count,2)
            finally:
                release.set()
                for w in workers:w.join(2)
            self.assertEqual(len(recorded),2)
            # A disconnected client must not consume either future permit.
            for _ in range(2): self.assertTrue(app._attachment_slots.acquire(blocking=False))
            for _ in range(2): app._attachment_slots.release()

    def test_unsolicited_uidvalidity_switch_during_unpinned_list_rejected(self):
        from unittest.mock import patch
        class Conn:
            def __init__(self):self.replies=iter([[b"7"],[None],[b"8"]])
            def select(self,*args,**kwargs):return "OK",[b"1"]
            def response(self,*args):return "UIDVALIDITY",next(self.replies)
            def fetch(self,*args):return "OK",[b"1 (UID 9)"]
        class Box:
            def run(self,fn):return fn(Conn(),{"inbox":"INBOX"})
        box=app.workspace.ScopedMailbox(app,None,Box(),("raw","mid","mail","fp"))
        def work(conn,folders):
            conn.select(app.qname(folders["inbox"]),readonly=True)
            return conn.fetch("1:1","(UID)")
        with patch.object(app.workspace,"current",return_value=True):
            with self.assertRaisesRegex(ValueError,"stale mailbox UID"):
                box.run(work)
