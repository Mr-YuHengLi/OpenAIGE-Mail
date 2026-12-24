"""Synthetic FETCH transcript tests, no real accounts or network access."""
import base64
import quopri
import re
import unittest
from unittest.mock import patch

import mail_parts as parts


HEADERS = (b"From: Example <test@example.invalid>\r\nTo: User <me@example.invalid>\r\n"
           b"Subject: =?UTF-8?B?6YKu5Lu2?=\r\n\r\n")


def text(data, subtype="PLAIN", encoding="7BIT", charset="UTF-8", cid="NIL", size=None):
    n = len(data) if size is None else size
    return (f'("TEXT" "{subtype}" ("CHARSET" "{charset}") {cid} NIL "{encoding}" '
            f'{n} 1 NIL NIL NIL NIL)').encode("ascii")


def image(data, cid="logo", subtype="PNG"):
    return (f'("IMAGE" "{subtype}" NIL "<{cid}>" NIL "BASE64" {len(data)} NIL '
            '("inline" NIL) NIL NIL)').encode("ascii")


def file(data, name=b'"scan.pdf"', size=None):
    n = len(data) if size is None else size
    return (b'("APPLICATION" "PDF" NIL NIL NIL "BASE64" ' + str(n).encode() +
            b' NIL ("ATTACHMENT" ("FILENAME" ' + name + b')) NIL NIL)')


def multi(kind, *children, params=b"NIL"):
    return b"(" + b"".join(children) + b' "' + kind.encode("ascii") + b'" ' + params + b" NIL NIL NIL)"


class Mailbox:
    def __init__(self, structure, values=None):
        self.structure = structure
        self.values = values or {}
        self.headers = HEADERS
        self.calls = []
        self.response_uid = "7"
        self.offset_adjust = 0
        self.prefix = []

    def uid(self, command, uid, query):
        assert command == "FETCH" and uid == "7"
        if query == "(UID BODYSTRUCTURE)":
            self.calls.append(("structure", 0))
            if isinstance(self.structure, list):
                return "OK", self.structure
            return "OK", [b"42 (UID " + self.response_uid.encode() + b" BODYSTRUCTURE " + self.structure + b")"]
        match = re.fullmatch(r"\(UID BODY\.PEEK\[([][A-Z0-9. ()-]+)\]<([0-9]+)\.([0-9]+)>\)", query)
        assert match, query
        section, offset, count = match[1], int(match[2]), int(match[3])
        assert section in (parts.HEADER_FIELDS_COMPAT,parts.HEADER_FIELDS_OPTIONAL) or re.fullmatch(r"[1-9][0-9]*(?:\.[1-9][0-9]*)*", section)
        assert 0 < count <= max(parts.CHUNK, parts.MAX_HEADERS + 1)
        self.calls.append((section, offset))
        source = self.headers if section == parts.HEADER_FIELDS_COMPAT else b"\r\n" if section == parts.HEADER_FIELDS_OPTIONAL else self.values[section]
        if source is None:
            return "OK", [None]
        data = source[offset:offset + count]
        line = f"42 (BODY[{section}]<{offset+self.offset_adjust}> {{{len(data)}}}".encode("ascii")
        return "OK", self.prefix + [(line, data), b" UID " + self.response_uid.encode() + b")"]


def nested():
    plain = b"NOT REQUESTED"
    html = quopri.encodestring("<p>订单</p>".encode())
    logo = base64.b64encode(b"inline image")
    pdf = base64.encodebytes(b"download on click")
    structure = multi("MIXED", multi("RELATED", multi("ALTERNATIVE", text(plain),
                      text(html, "HTML", "QUOTED-PRINTABLE")), image(logo)), file(pdf))
    return Mailbox(structure, {"1.1.2": html, "1.2": logo, "2": pdf})


class PartReads(unittest.TestCase):
    def test_one_body_only(self):
        m = nested()
        m.prefix = [b"3 (FLAGS (\\Seen))"]
        result = parts.read_message(m, 7)
        self.assertEqual(result["html"], "<p>订单</p>")
        self.assertEqual(result["text"], "")
        self.assertEqual(str(result["headers"]["Subject"]), "邮件")
        self.assertEqual([p["idx"] for p in result["attachments"]], [6, 7])
        self.assertEqual(result["attachments"][0]["cid"], "logo")
        self.assertEqual(result["attachments"][1]["size"], len(m.values["2"]))
        self.assertEqual(m.calls, [("structure", 0), (parts.HEADER_FIELDS_COMPAT, 0), (parts.HEADER_FIELDS_OPTIONAL, 0), ("1.1.2", 0)])

    def test_single_attachment(self):
        m = nested()
        self.assertEqual(parts.read_attachment(m, "7", index=7), ("scan.pdf", "application/pdf", b"download on click"))
        self.assertEqual(m.calls, [("structure", 0), ("2", 0)])

    def test_single_cid(self):
        m = nested()
        self.assertEqual(parts.read_attachment(m, 7, cid="logo"), ("attachment", "image/png", b"inline image"))
        self.assertEqual(m.calls, [("structure", 0), ("1.2", 0)])

    def test_alternative_and_body_not_downloadable(self):
        for idx in (1, 2, 3, 4, 5, 8):
            m = nested()
            self.assertIsNone(parts.read_attachment(m, 7, index=idx))
            self.assertEqual(m.calls, [("structure", 0)])

    def test_related_start_and_uid_suffix(self):
        raw = b"<b>only this root</b>"
        m = Mailbox(multi("RELATED", image(b"AAAA"), text(raw, "html", cid='"<root>"'),
                          params=b'("start" "<root>")'), {"2": raw})
        self.assertEqual(parts.read_message(m, 7)["html"], raw.decode())
        self.assertEqual(m.calls[-1], ("2", 0))

    def test_literal_and_escaped_quote(self):
        ident = "报告".encode("utf-8") + b' (UID 99 "BODY[3]")'
        first = file(b"AAAA", b"{%d}" % len(ident))
        head, tail = first.split(b"}")
        m = Mailbox([(b"42 (BODYSTRUCTURE (" + head + b"}", ident),
                     tail + file(b"AAAA", b'"A \\"B\\".pdf"') + b' "mixed") UID 7)'])
        msg = parts.read_message(m, 7)
        self.assertEqual([a["filename"] for a in msg["attachments"]], [ident.decode(), 'A "B".pdf'])
        self.assertEqual(m.calls, [("structure", 0), (parts.HEADER_FIELDS_COMPAT, 0), (parts.HEADER_FIELDS_OPTIONAL, 0)])

    def test_extended_filename_and_mime_words(self):
        names = file(b"AAAA").replace(b'"FILENAME" "scan.pdf"',
            b'"filename*0*" "utf-8\'\'%E6%8A" "filename*1*" "%A5%E5%91%8A.pdf"')
        m = Mailbox(multi("mixed", names, file(b"A", b'"=?utf-8?B?6YKu5Lu2?="')))
        self.assertEqual([a["filename"] for a in parts.read_message(m, 7)["attachments"]], ["报告.pdf", "邮件"])

    def test_embedded_message_opaque(self):
        embedded = b'("MESSAGE" "RFC822" NIL NIL NIL "7BIT" 4 NIL ' + text(b"hide") + b" 2 NIL NIL)"
        m = Mailbox(multi("mixed", embedded, file(b"AAAA")), {"1": b"body"})
        result = parts.read_message(m, 7)
        self.assertEqual(result["text"], "")
        self.assertEqual([a["idx"] for a in result["attachments"]], [2, 4])
        self.assertIsNone(parts.read_attachment(m, 7, index=3))
        self.assertEqual(parts.read_attachment(m, 7, index=2)[2], b"body")

    def test_alternative_oversized_or_unknown(self):
        for part in (text(b"", "HTML", size=parts.MAX_BODY + 1), text(b"a", "HTML", encoding="unknown")):
            raw = "正文".encode("gbk")
            m = Mailbox(multi("alternative", text(raw, charset="GB2312"), part), {"1": raw})
            self.assertEqual(parts.read_message(m, 7)["text"], "正文")
            self.assertEqual(m.calls[-1], ("1", 0))

    def test_only_eligible_cids(self):
        for body in (multi("mixed", image(b"AA=="), image(b"AA==")), image(b"AA==", subtype="SVG+XML"),
                     text(b"xx", "HTML", cid='"<logo>"')):
            m = Mailbox(body)
            self.assertIsNone(parts.read_attachment(m, 7, cid="logo"))
            self.assertEqual(m.calls, [("structure", 0)])

    def test_boundaries(self):
        for body, request in (
            (file(b"", size=parts.MAX_ATTACHMENT + 1), dict(index=1)),
            (image(b"x"*(parts.MAX_INLINE + 1)), dict(cid="logo")),
            (text(b"", size=parts.MAX_BODY + 1), {})):
            m = Mailbox(body)
            with self.assertRaises(parts.MailPartLimit):
                if request:
                    parts.read_attachment(m, 7, **request)
                else:
                    parts.read_message(m, 7)
            self.assertEqual(m.calls, [("structure", 0)])
        m = nested()
        m.headers = b"X" * (parts.MAX_HEADERS + 2)
        with self.assertRaises(parts.MailPartLimit):
            parts.read_message(m, 7)
        self.assertEqual(len(m.calls), 2)

    def test_chunked_ranges_guarded(self):
        calls = []
        original = b"fragmented data"
        data = base64.encodebytes(original)
        m = Mailbox(file(data), {"1": data})
        with patch.object(parts, "CHUNK", 6):
            received = parts.read_attachment(m, 7, index=1, guard=lambda: calls.append(len(m.calls)))
        self.assertEqual(received[2], original)
        self.assertEqual(m.calls[1:], [("1", i) for i in range(0, len(data), 6)])
        self.assertEqual(calls, [n for i in range(len(m.calls)) for n in (i, i + 1)] + [len(m.calls)])

    def test_revoke_before_or_after_any_fetch(self):
        for boundary in range(5):
            m = nested()
            def check():
                if len(m.calls) == boundary:
                    raise PermissionError("revoked")
            with self.assertRaises(PermissionError):
                parts.read_message(m, 7, guard=check)
            self.assertEqual(len(m.calls), boundary)
        m = nested()
        with self.assertRaises(PermissionError):
            parts.read_attachment(m, 7, cid="logo", guard=lambda: len(m.calls) < 2)
        self.assertEqual(len(m.calls), 2)

    def test_uid_and_range_mismatch(self):
        m = nested()
        m.response_uid = "8"
        with self.assertRaises(parts.MailPartError):
            parts.read_message(m, 7)
        m = nested()
        m.offset_adjust = 1
        with self.assertRaises(parts.MailPartError):
            parts.read_attachment(m, 7, cid="logo")

    def test_no_unverified_bytes(self):
        for data in (b"AAA", b"AAAAA", b"!!!!"):
            m = Mailbox(file(b"AAAA"), {"1": data})
            with self.assertRaises(parts.MailPartError):
                parts.read_attachment(m, 7, index=1)

    def test_missing_message_or_section(self):
        self.assertIsNone(parts.read_message(Mailbox([None]), 7))
        self.assertIsNone(parts.read_attachment(Mailbox([None]), 7, index=2))
        self.assertIsNone(parts.read_message(Mailbox(text(b"body"), {"1": None}), 7))

    def test_no_client_controlled_paths(self):
        m = nested()
        for invalid in ("7:*", "7 8", 0, 4294967296, True, "1\r\n"):
            with self.assertRaises(ValueError):
                parts.read_message(m, invalid)
        for invalid in ("1.2", "7", -1, 0, True):
            self.assertIsNone(parts.read_attachment(m, 7, index=invalid))
        with self.assertRaises(ValueError):
            parts.read_attachment(m, 7, index=7, cid="logo")
        self.assertEqual(m.calls, [])

    def test_parser_bounds_and_shape(self):
        for rows in ([b"1 (UID 7 BODYSTRUCTURE (NIL))"],
                     [b"1 (BODYSTRUCTURE " + text(b"") + b")"],
                     [b"1 (UID 7 UID 7 BODYSTRUCTURE " + text(b"") + b")"],
                     [b"1 (UID 7 BODYSTRUCTURE ("],
                     [b'1 (UID 7 BODYSTRUCTURE ("incomplete)'],
                     [(b"1 (UID 7 BODYSTRUCTURE {3}", b"bad data"), b")"]):
            with self.assertRaises(parts.MailPartError):
                parts.read_message(Mailbox(rows), 7)
        for root in (b"(" * 100 + b")"*100, b"X"*parts.MAX_STRUCTURE,
                     multi("mixed", *(text(b"") for _ in range(parts.MAX_PARTS)))):
            with self.assertRaises(parts.MailPartLimit):
                parts.read_message(Mailbox(root), 7)


class ImapProtocol(unittest.TestCase):
    def test_imaplib_literal_frames(self):
        import imaplib
        import io

        class Wire(imaplib.IMAP4):
            # Entirely in-memory transport. The standard imaplib parses every FETCH frame.
            def open(self, *args, **kwargs):
                self.commands = []
                self.file = io.BytesIO(b"* PREAUTH fixture ready\r\n")

            def read(self, size):
                return self.file.read(size)

            def readline(self):
                return self.file.readline()

            def shutdown(self):
                self.file.close()

            def send(self, data):
                tag, command = data.rstrip(b"\r\n").split(b" ", 1)
                if command == b"CAPABILITY":
                    rsp = b"* CAPABILITY IMAP4rev1"
                else:
                    self.commands.append(command)
                    if command == b"UID FETCH 7 (UID BODYSTRUCTURE)":
                        rsp = (b"* 42 FETCH (BODYSTRUCTURE (" + text(b"test") +
                               file(b"dGV4", b"{8}\r\ntest.pdf") + b' "mixed") UID 7)')
                    elif command == b"UID FETCH 7 (UID BODY.PEEK[HEADER.FIELDS (FROM TO CC SUBJECT DATE)]<0.65537>)":
                        rsp = b"* 42 FETCH (UID 7 BODY[HEADER.FIELDS (FROM TO CC SUBJECT DATE)]<0> {%d}\r\n%s)" % (len(HEADERS), HEADERS)
                    elif command == b"UID FETCH 7 (UID BODY.PEEK[HEADER.FIELDS (BCC REPLY-TO MESSAGE-ID IN-REPLY-TO REFERENCES)]<0.%d>)" % (65537-len(HEADERS)):
                        rsp = b"* 42 FETCH (UID 7 BODY[HEADER.FIELDS (BCC REPLY-TO MESSAGE-ID IN-REPLY-TO REFERENCES)]<0> {2}\r\n\r\n)"
                    elif command == b"UID FETCH 7 (UID BODY.PEEK[1]<0.5>)":
                        rsp = b"* 42 FETCH (BODY[1]<0> {4}\r\ntest UID 7)"
                    elif command == b"UID FETCH 7 (UID BODY.PEEK[2]<0.5>)":
                        rsp = b"* 42 FETCH (BODY[2]<0> {4}\r\ndGV4 UID 7)"
                    else:
                        raise AssertionError(command)
                self.file = io.BytesIO(rsp + b"\r\n" + tag + b" OK fixture completed\r\n")

        conn = Wire()
        self.addCleanup(conn.shutdown)
        conn.state = "SELECTED"
        msg = parts.read_message(conn, 7)
        self.assertEqual(msg["text"], "test")
        self.assertEqual(msg["attachments"][0]["filename"], "test.pdf")
        self.assertEqual(len(conn.commands), 4)
        self.assertEqual(parts.read_attachment(conn, 7, index=3), ("test.pdf", "application/pdf", b"tex"))
        self.assertEqual(len(conn.commands), 6)


if __name__ == "__main__":
    unittest.main(verbosity=2)
