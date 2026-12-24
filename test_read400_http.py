"""Real loopback HTTP Handler; synthetic IMAP fixtures, no provider connection.

Run from the repository with python -m unittest discover. An isolated app
module and temporary data path are created locally inside the test, never
from an existing user's database or environment-supplied fixture path.
"""
import http.client
import importlib.util
import json
import os
import re
import sys
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from unittest import mock

import mail_parts

BODY = b"Synthetic original body; not a real email."
ORDERED = "BCC CC DATE FROM IN-REPLY-TO MESSAGE-ID REFERENCES REPLY-TO SUBJECT TO"


class ReadWire:
    def __init__(self, fields=ORDERED, message_id=b"<@>"):
        self.fields, self.message_id = fields, message_id

    def select(self, folder, readonly=True):
        assert folder == '"INBOX"' and readonly
        return "OK", []

    def uid(self, command, uid, query):
        assert command == "FETCH" and uid == "7"
        if query == "(UID BODYSTRUCTURE)":
            wire = (b'42 (UID 7 BODYSTRUCTURE ("TEXT" "PLAIN" ("CHARSET" "UTF-8") '
                    b'NIL NIL "7BIT" ' + str(len(BODY)).encode() + b" 1 NIL NIL NIL NIL))")
            return "OK", [wire]
        match = re.fullmatch(r"\(UID BODY\.PEEK\[(.+)\]<([0-9]+)\.([0-9]+)>\)", query)
        assert match, query
        section, offset, count = match[1], int(match[2]), int(match[3])
        if section == mail_parts.HEADER_FIELDS_COMPAT:
            payload = (b"From: Synthetic <sender@example.invalid>\r\n"
                       b"To: reader@example.invalid\r\nSubject: Read regression\r\n\r\n")
            section = getattr(self,"base_response","HEADER.FIELDS (CC DATE FROM SUBJECT TO)")
        elif section == mail_parts.HEADER_FIELDS_OPTIONAL:
            payload = b"Message-ID: " + self.message_id + b"\r\n\r\n"
            optional = {"BCC","IN-REPLY-TO","MESSAGE-ID","REFERENCES","REPLY-TO"}
            section = "HEADER.FIELDS (" + " ".join(x for x in self.fields.split() if x in optional) + ")"
        else:
            assert section == "1", section
            payload = BODY
        data = payload[offset:offset + count]
        tag = f"42 (BODY[{section}]<{offset}> {{{len(data)}}}".encode("ascii")
        return "OK", [(tag, data), b" UID 7)"]


class ReadBox:
    def __init__(self, fields=ORDERED, message_id=b"<@>"):
        self.wire = ReadWire(fields, message_id)

    def run(self, fn):
        return fn(self.wire, {"inbox": "INBOX"})


class Read400HTTP(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Load the current repository's real app.py, without importing the
        # main app module into the shared unittest process or altering it.
        data = tempfile.TemporaryDirectory(prefix="oa-read400-db-")
        cls.addClassCleanup(data.cleanup)
        source = importlib.util.find_spec("app").origin
        name = "_read400_http_fixture_app"
        spec = importlib.util.spec_from_file_location(name, source)
        cls.app = importlib.util.module_from_spec(spec)
        # The real Handler references its own module for final scope checks.
        # Keep only this unique fixture name registered for the test lifetime.
        if name in sys.modules:
            raise AssertionError("fixture module already loaded")
        sys.modules[name] = cls.app
        cls.addClassCleanup(sys.modules.pop, name, None)
        with mock.patch.dict(os.environ, {
            "WEBMAIL_DATA": data.name,
            "WEBMAIL_DOMAIN": "webmail.example.invalid",
        }):
            spec.loader.exec_module(cls.app)

    def request_message(self, box):
        app = self.app
        with mock.patch.object(app.Handler, "require_auth",
                               lambda handler: ("fixture@example.invalid", box)), \
             mock.patch.object(app, "cache_get", return_value=(None, 0)), \
             mock.patch.object(app, "cache_set"), \
             mock.patch.object(app, "cache_del_prefix"), \
             mock.patch.object(app.providers, "imap_login",
                               side_effect=AssertionError("unexpected network IMAP")), \
             mock.patch.object(app.providers, "smtp_login",
                               side_effect=AssertionError("unexpected network SMTP")):
            server = ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                client = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=5)
                try:
                    client.request("GET", "/api/message?uid=7&folder=inbox&peek=1")
                    result = client.getresponse()
                    return result.status, json.loads(result.read())
                finally:
                    client.close()
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=5)

    def test_reordered_and_malformed_id_return_200_original_body(self):
        status, result = self.request_message(ReadBox())
        self.assertEqual(status, 200)
        self.assertEqual(result["text"], BODY.decode())
        self.assertEqual(result["messageId"], "")

    def test_reordered_and_valid_id_return_200(self):
        status, result = self.request_message(ReadBox(message_id=b"<valid@example.invalid>"))
        self.assertEqual(status, 200)
        self.assertEqual(result["text"], BODY.decode())
        self.assertEqual(result["messageId"], "<valid@example.invalid>")

    def test_unexpected_mandatory_field_still_rejected(self):
        box=ReadBox()
        box.wire.base_response="HEADER.FIELDS (FROM TO CC SUBJECT DATE X-UNEXPECTED)"
        status, result = self.request_message(box)
        self.assertEqual(status, 400)
        self.assertNotIn("text", result)

    def test_missing_optional_field_degrades_only_reply(self):
        status, result = self.request_message(ReadBox(fields=ORDERED.replace("BCC ", "")))
        self.assertEqual(status, 200)
        self.assertEqual(result["text"], BODY.decode())
        self.assertTrue(result["reply_headers_incomplete"])
        self.assertEqual(result["messageId"], "")


if __name__ == "__main__":
    unittest.main()
