"""Synthetic compatibility regressions: strict scope/section/range preserved."""
import base64
import re
import unittest
from unittest import mock

import mail_parts as parts
from test_mail_parts import text, multi
from test_read400_http import Read400HTTP

HEAD = (b"From: Synthetic <from@example.invalid>\r\n"
        b"To: target@example.invalid\r\nSubject: compatibility\r\n\r\n")
OLD = parts.HEADER_FIELDS_COMPAT
NEW = parts.HEADER_FIELDS_OPTIONAL
BODY = b"Synthetic body 123456"


class Wire:
    def __init__(self, *, advertised=None, data=BODY, encoding="7BIT",
                 header_mode="", body_mode="", nested=False):
        self.raw = data
        tree = text(data, encoding=encoding, size=advertised)
        self.tree = multi("MIXED", tree) if nested else tree
        self.header_mode, self.body_mode = header_mode, body_mode
        self.calls = []

    def select(self, folder, readonly=True):
        assert folder == '"INBOX"' and readonly
        return "OK", []

    def uid(self, command, uid, query):
        assert command == "FETCH" and uid == "7"
        if query == "(UID BODYSTRUCTURE)":
            self.calls.append(("structure", 0))
            return "OK", [b"4 (UID 7 BODYSTRUCTURE " + self.tree + b")"]
        match = re.fullmatch(r"\(UID BODY\.PEEK\[(.+)\]<([0-9]+)\.([0-9]+)>\)", query)
        assert match, query
        section, offset, count = match[1], int(match[2]), int(match[3])
        self.calls.append((section, offset))
        mode = self.header_mode if section == NEW else self.body_mode if section == "1" else ""
        if mode == "unsupported":
            return "NO", [b"unsupported"]
        if mode == "bad":
            import imaplib
            raise imaplib.IMAP4.error("UID command error: BAD [synthetic]")
        returned, origin, actual_uid = section, offset, b"7"
        source = HEAD if section == OLD else b"Message-ID: <id@example.invalid>\r\n\r\n" if section == NEW else self.raw
        if mode in ("alternate", "wrong_uid", "wrong_offset", "duplicate"):
            returned = OLD if section == NEW else "TEXT"
            # This data MUST NEVER be used from the unexpected section.
            source = b"Subject: do not consume\r\n\r\n" if section == NEW else b"fake"
            if mode == "wrong_uid": actual_uid = b"8"
            if mode == "wrong_offset": origin = 1
        if mode == "arbitrary_subset":
            returned = "HEADER.FIELDS (FROM SUBJECT)"
        data = source[offset:offset + count]
        line = f"4 (UID {actual_uid.decode()} BODY[{returned}]<{origin}> {{{len(data)}}}".encode()
        if mode == "duplicate":
            return "OK", [(line, data), (line, data), b")"]
        return "OK", [(line, data), b")"]


class Box:
    def __init__(self, wire):
        self.wire = wire

    def run(self, fn):
        return fn(self.wire, {"inbox": "INBOX"})


class Compat(unittest.TestCase):
    def test_header_compat_discards_optional_response_after_exact_base(self):
        for mode in ("unsupported", "bad", "alternate"):
            with self.subTest(mode=mode):
                wire = Wire(header_mode=mode)
                out = parts.read_message(wire, 7)
                self.assertTrue(out["reply_headers_incomplete"])
                self.assertEqual(str(out["headers"]["Subject"]), "compatibility")
                self.assertEqual(out["text"], BODY.decode())
                self.assertEqual(wire.calls, [("structure",0),(OLD,0),(NEW,0),("1",0)])

    def test_body_text_only_for_single_root(self):
        for mode in ("unsupported", "bad", "alternate"):
            with self.subTest(mode=mode):
                wire = Wire(body_mode=mode)
                out = parts.read_message(wire, 7)
                self.assertFalse(out["reply_headers_incomplete"])
                self.assertTrue(out["body_compatibility"])
                self.assertEqual(out["text"], BODY.decode())
                self.assertEqual(wire.calls, [("structure",0),(OLD,0),(NEW,0),("1",0),("TEXT",0)])
        for mode in ("unsupported", "alternate"):
            wire = Wire(body_mode=mode, nested=True)
            with self.assertRaises(parts.MailPartError):
                parts.read_message(wire, 7)
            self.assertNotIn(("TEXT",0),wire.calls)

    def test_wrong_uid_origin_subset_duplicate_never_compatible(self):
        for mode in ("wrong_uid", "wrong_offset", "duplicate", "arbitrary_subset"):
            with self.subTest(mode=mode):
                wire=Wire(header_mode=mode)
                result=parts.read_message(wire,7)
                self.assertTrue(result["reply_headers_incomplete"])
                self.assertEqual(result["text"],BODY.decode())
                self.assertEqual(wire.calls.count((OLD,0)),1)
        for mode in ("wrong_uid", "wrong_offset", "duplicate"):
            wire=Wire(body_mode=mode)
            with self.assertRaises(parts.MailPartError):
                parts.read_message(wire,7)
            self.assertNotIn(("TEXT",0),wire.calls)

    def test_size_mismatch_and_missing_padding_still_rejected(self):
        for adverse in (3, len(BODY)+3):
            with self.subTest(adverse=adverse):
                with self.assertRaises(parts.MailPartError):
                    parts.read_message(Wire(advertised=adverse),7)
        data=base64.b64encode(b"test").rstrip(b"=")
        with self.assertRaises(parts.MailPartError):
            parts.read_message(Wire(data=data,encoding="BASE64"),7)

    def test_revoked_during_alternate_never_retried(self):
        wire=Wire(header_mode="alternate")
        def guard():
            if (NEW,0) in wire.calls:
                raise PermissionError("revoked")
        with self.assertRaises(PermissionError):
            parts.read_message(wire,7,guard=guard)
        self.assertNotIn(("1",0),wire.calls)


class CompatHTTP(Read400HTTP):
    def test_http_old_subset_visible_original(self):
        status,result=self.request_message(Box(Wire(header_mode="alternate")))
        self.assertEqual(status,200)
        self.assertTrue(result["reply_headers_incomplete"])
        self.assertEqual(result["subject"],"compatibility")
        self.assertEqual(result["text"],BODY.decode())
        self.assertNotIn("draft_ref",result)

    def test_incomplete_headers_or_body_prevent_draft_receipt(self):
        app=self.app
        class DraftWire(Wire):
            def select(self, folder,readonly=True):
                assert folder=='"Drafts"' and readonly
                return "OK",[]
        for mode in ({"header_mode":"alternate"},{"body_mode":"alternate"}):
            wire=DraftWire(**mode)
            scope=app.workspace.ScopedMailbox(app,None,None,("raw","member","draft@example.invalid","fp"))
            def run(fn):
                return fn(wire,{"drafts":"Drafts"})
            with mock.patch.object(scope,"run",run),mock.patch.object(scope,"guard",return_value=True),mock.patch.object(app.mail_drafts,"read") as issue:
                got=app.get_message(scope,"drafts",7,peek=True)
                issue.assert_not_called()
                self.assertNotIn("draft_ref",got)
                self.assertNotIn("bcc",got)
                self.assertEqual(got["text"],BODY.decode())


if __name__=="__main__":unittest.main()
