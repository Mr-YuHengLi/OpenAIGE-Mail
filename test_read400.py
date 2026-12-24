"""Synthetic regression for reordered IMAP HEADER.FIELDS + malformed reply headers."""
import unittest
from email.parser import BytesHeaderParser
from email.policy import default

import mail_parts
import mail_reply_headers

RAW = (
    b"From: Alice <alice@example.invalid>\r\n"
    b"To: Bob <bob@example.invalid>\r\n"
    b"Subject: synthetic body\r\n"
    b"Reply-To: reply@example.invalid\r\n"
    b"Message-ID: <ok@example.invalid>\r\n\r\n"
)
# Some servers return the requested field names in a different order.
# The former exact-string comparison rejected this semantically identical set.
ORDERED = b"BCC CC DATE FROM IN-REPLY-TO MESSAGE-ID REFERENCES REPLY-TO SUBJECT TO"


class HeaderWire:
    def __init__(self, fields=ORDERED, uid=b"7", offset=b"<0>",
                 header_type=b"HEADER.FIELDS", raw=RAW, duplicate=False):
        self.fields, self.response_uid, self.offset = fields, uid, offset
        self.header_type, self.raw, self.duplicate = header_type, raw, duplicate

    def uid(self, *args):
        assert args[0] == "FETCH" and args[1] == "7"
        tag = b"BODY[" + self.header_type + b" (" + self.fields + b")]" + self.offset
        suffix = b" {" + str(len(self.raw)).encode() + b"}"
        line = b"1 (UID " + self.response_uid + b" " + tag + suffix
        if self.duplicate:
            return "OK", [(line, self.raw), (b" " + tag + suffix, self.raw), b")"]
        return "OK", [(line, self.raw), b")"]


def get_headers(wire):
    return mail_parts._fetch(wire, "7", None, mail_parts.HEADER_FIELDS,
                             0, mail_parts.MAX_HEADERS + 1)


def parse_reply(raw):
    return mail_reply_headers.read_fields(
        BytesHeaderParser(policy=default).parsebytes(raw)
    )


class Read400Regression(unittest.TestCase):
    def test_reordered_field_set(self):
        self.assertEqual(get_headers(HeaderWire()), RAW)

    def test_exact_case_quoted_and_unpartial_field_set(self):
        exact = mail_parts.HEADER_FIELDS.split("(", 1)[1].rstrip(")").encode()
        self.assertEqual(get_headers(HeaderWire(exact)), RAW)
        self.assertEqual(get_headers(HeaderWire(ORDERED.lower())), RAW)
        quoted = b"  ".join(b'"' + field + b'"' for field in ORDERED.split())
        self.assertEqual(get_headers(HeaderWire(quoted)), RAW)
        self.assertEqual(get_headers(HeaderWire(offset=b"")), RAW)

    def test_wrong_field_set_uid_origin_or_duplicate_rejected(self):
        cases = {
            "duplicate field": HeaderWire(ORDERED + b" BCC"),
            "missing field": HeaderWire(ORDERED.replace(b"BCC ", b"")),
            "unexpected field": HeaderWire(ORDERED + b" X-SECRET"),
            "different UID": HeaderWire(uid=b"8"),
            "different partial origin": HeaderWire(offset=b"<1>"),
            "negated header list": HeaderWire(header_type=b"HEADER.FIELDS.NOT"),
            "duplicate FETCH item": HeaderWire(duplicate=True),
        }
        for label, wire in cases.items():
            with self.subTest(label=label):
                with self.assertRaises(mail_parts.MailPartError):
                    get_headers(wire)

    def test_no_range_escape(self):
        with self.assertRaises(mail_parts.MailPartLimit):
            get_headers(HeaderWire(raw=b"x" * (mail_parts.MAX_HEADERS + 2)))

    def test_malformed_optional_message_id_is_ignored(self):
        # Accessing these malformed IDs via the default header registry could
        # previously raise IndexError in Python 3.12 and block the whole email.
        for bad in (b"<@>", b"<"):
            with self.subTest(bad=bad):
                out = parse_reply(RAW.replace(b"<ok@example.invalid>", bad))
                self.assertEqual(out["messageId"], "")
                self.assertEqual(out["replyToAddresses"], ["reply@example.invalid"])
                self.assertEqual(out["fromAddresses"], ["alice@example.invalid"])

    def test_valid_thread_metadata_unchanged(self):
        raw = RAW.replace(
            b"\r\n\r\n",
            b"\r\nIn-Reply-To: <parent@example.invalid>\r\n"
            b"References: <root@example.invalid>\r\n <parent@example.invalid>\r\n\r\n",
        )
        out = parse_reply(raw)
        self.assertEqual(out["messageId"], "<ok@example.invalid>")
        self.assertEqual(out["inReplyTo"], "<parent@example.invalid>")
        self.assertEqual(out["references"], ["<root@example.invalid>", "<parent@example.invalid>"])

    def test_duplicate_ids_and_reply_to_fail_closed(self):
        raw = RAW.replace(
            b"\r\n\r\n",
            b"\r\nReply-To: second@example.invalid\r\n"
            b"Message-ID: <other@example.invalid>\r\n\r\n",
        )
        out = parse_reply(raw)
        self.assertEqual(out["messageId"], "")
        self.assertEqual(out["replyToAddresses"], [])

    def test_invalid_encoded_id_does_not_break_display(self):
        out = parse_reply(RAW.replace(b"<ok@example.invalid>", b"<x@>\xff"))
        self.assertEqual(out["messageId"], "")
        self.assertEqual(out["replyToAddresses"], ["reply@example.invalid"])


if __name__ == "__main__":
    unittest.main()
