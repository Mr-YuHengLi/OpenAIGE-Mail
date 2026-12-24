"""Synthetic split-header regression: no unverified routing data reaches the UI."""
import contextlib, io, re, unittest
from unittest import mock
import mail_parts as p
from test_mail_parts import text, multi
from test_read400_http import Read400HTTP

BASE, EXTRA = p.HEADER_FIELDS_COMPAT, p.HEADER_FIELDS_OPTIONAL
SUBSET="HEADER.FIELDS (FROM SUBJECT DATE)"
BODY=b"Verified synthetic body 123456"
PRIMARY=b"From: Alice <from@example.invalid>\r\nTo: Bob <to@example.invalid>\r\nSubject: verified original\r\n\r\n"
OPTIONAL=b"Reply-To: Reply <reply@example.invalid>\r\nMessage-ID: <id@example.invalid>\r\n\r\n"

class Wire:
    def __init__(self,base="",extra="",optional=OPTIONAL):
        self.base,self.extra,self.optional=base,extra,optional
        self.calls=[]
    def select(self,folder,readonly=True):
        assert readonly
        return "OK",[]
    def uid(self,command,uid,query):
        assert command=="FETCH" and uid=="7"
        if query=="(UID BODYSTRUCTURE)":
            self.calls.append(("structure",0))
            return "OK",[b"4 (UID 7 BODYSTRUCTURE "+text(BODY)+b")"]
        m=re.fullmatch(r"\(UID BODY\.PEEK\[(.+)\]<([0-9]+)\.([0-9]+)>\)",query)
        section,offset,count=m[1],int(m[2]),int(m[3])
        self.calls.append((section,offset))
        source=PRIMARY if section==BASE else self.optional if section==EXTRA else BODY
        if section==SUBSET:source=b"From: Alice <from@example.invalid>\r\nSubject: verified original\r\n\r\n"
        mode=self.base if section==BASE else self.extra if section==EXTRA else ""
        uidout="7";origin=f"<{offset}>";meta=b""
        if mode=="subset":
            section="HEADER.FIELDS (DATE SUBJECT FROM)" if section==BASE else "HEADER.FIELDS (MESSAGE-ID REPLY-TO)"
            source=b"Subject: decoy not accepted\r\n\r\n"
        if mode=="unknown":section=section[:-1]+" X-SECRET-SYNTHETIC)"
        if mode=="duplicate_field":section=section[:-1]+(" FROM)" if section==BASE else " MESSAGE-ID)")
        if mode=="wrong_uid":uidout="8"
        if mode=="wrong_origin":origin="<1>"
        if mode=="no_origin":origin=""
        if mode=="metadata":meta=b' RFC822.SIZE 56 INTERNALDATE "24-Dec-2026 12:00:00 +0800"'
        if mode=="invalid_metadata":meta=b' RFC822.SIZE "not a number"'
        if mode=="unexpected_key":meta=b' X-PRIVATE-SYNTHETIC "secret@example.invalid"'
        if mode=="NO":return "NO",[b"fixture refused"]
        if mode=="BAD":
            import imaplib
            raise imaplib.IMAP4.error("UID command error: BAD [synthetic]")
        if mode=="short":source=source[:-1]
        data=source[offset:offset+count]
        line=b"4 (UID "+uidout.encode()+meta+f" BODY[{section}]{origin} {{{len(data)}}}".encode()
        if mode=="duplicate_key":return "OK",[(line,data),(line,data),b")"]
        return "OK",[(line,data),b")"]

class Box:
    def __init__(self,w):self.w=w
    def run(self,fn):return fn(self.w,{"inbox":"INBOX"})

class HeaderSplit(unittest.TestCase):
    def test_full_metadata_and_optional_scope(self):
        for mode in ("","no_origin","metadata"):
            w=Wire(mode,mode);out=p.read_message(w,7)
            self.assertFalse(out["reply_headers_incomplete"])
            self.assertEqual(str(out["headers"]["Reply-To"]),"Reply <reply@example.invalid>")
            self.assertEqual(out["text"],BODY.decode())
            self.assertEqual(w.calls,[("structure",0),(BASE,0),(EXTRA,0),("1",0)])
    def test_primary_subset_discards_then_exact_rerequest(self):
        w=Wire(base="subset");out=p.read_message(w,7)
        self.assertTrue(out["reply_headers_incomplete"])
        self.assertEqual(str(out["headers"]["Subject"]),"verified original")
        self.assertEqual(out["text"],BODY.decode())
        self.assertEqual(w.calls,[("structure",0),(BASE,0),(SUBSET,0),("1",0)])
    def test_unverified_optional_never_consumed(self):
        for mode in ("subset","unknown","duplicate_field","wrong_uid","wrong_origin",
                     "invalid_metadata","unexpected_key","NO","BAD","duplicate_key","short"):
            with self.subTest(mode=mode):
                out=p.read_message(Wire(extra=mode),7)
                self.assertTrue(out["reply_headers_incomplete"])
                self.assertNotIn("Reply-To",out["headers"])
                self.assertEqual(str(out["headers"]["Subject"]),"verified original")
                self.assertEqual(out["text"],BODY.decode())
    def test_primary_bad_scope_never_reused(self):
        for mode in ("wrong_uid","wrong_origin","unknown","duplicate_field",
                     "duplicate_key","invalid_metadata","unexpected_key"):
            w=Wire(base=mode)
            with self.assertRaises(p.MailPartError):p.read_message(w,7)
            self.assertEqual(w.calls,[("structure",0),(BASE,0)])
    def test_optional_injected_primary_or_invalid_explicit_reply_to(self):
        for raw in (b"From: pretend@example.invalid\r\n"+OPTIONAL,
                    b"Reply-To: broken@\r\n\r\n",
                    b"Reply-To: first@example.invalid\r\nReply-To: second@example.invalid\r\n\r\n",
                    b"Reply-To: \r\n\r\n"):
            out=p.read_message(Wire(optional=raw),7)
            self.assertTrue(out["reply_headers_incomplete"])
            self.assertNotIn("Reply-To",out["headers"])
            self.assertEqual(str(out["headers"]["From"]),"Alice <from@example.invalid>")
            self.assertEqual(out["text"],BODY.decode())
        self.assertFalse(p.read_message(Wire(optional=b"\r\n"),7)["reply_headers_incomplete"])
    def test_revocation_during_optional_not_degraded(self):
        w=Wire(extra="unknown")
        def guard():
            if (EXTRA,0) in w.calls:raise PermissionError("revoked")
        with self.assertRaises(PermissionError):p.read_message(w,7,guard)
        self.assertNotIn(("1",0),w.calls)
    def test_diagnostics_shape_only(self):
        sink=io.StringIO()
        with mock.patch.object(p,"_HEADER_DIAG_SEEN",set()), contextlib.redirect_stderr(sink):
            p.read_message(Wire(extra="unknown"),7)
            p.read_message(Wire(extra="unexpected_key"),7)
        log=sink.getvalue()
        self.assertIn("phase=optional reason=unknown_key",log)
        self.assertIn("unknown_field=1",log)
        for secret in ("X-SECRET-SYNTHETIC","X-PRIVATE-SYNTHETIC","secret@example.invalid","123456"):
            self.assertNotIn(secret,log)

class HeaderSplitHTTP(unittest.TestCase):
    @classmethod
    def setUpClass(cls):Read400HTTP.setUpClass.__func__(cls)
    request_message=Read400HTTP.request_message
    def test_optional_variants_return_original_http(self):
        for w in (Wire(extra="subset"),Wire(extra="wrong_uid"),Wire(extra="wrong_origin"),
                  Wire(extra="unknown"),Wire(extra="BAD"),Wire(optional=b"Reply-To: broken@\r\n\r\n")):
            code,result=self.request_message(Box(w))
            self.assertEqual(code,200)
            self.assertEqual(result["text"],BODY.decode())
            self.assertTrue(result["reply_headers_incomplete"])
            self.assertEqual(result["replyToAddresses"],[])
            self.assertEqual(result["messageId"],"")
    def test_no_draft_receipt_incomplete_headers(self):
        a=self.app
        for w in (Wire(extra="subset"),Wire(optional=b"Reply-To: broken@\r\n\r\n")):
            scope=a.workspace.ScopedMailbox(a,None,None,("raw","member","draft@example.invalid","fp"))
            with mock.patch.object(scope,"run",lambda fn:fn(w,{"drafts":"Drafts"})), \
                 mock.patch.object(scope,"guard",return_value=True),mock.patch.object(a.mail_drafts,"read") as issue:
                got=a.get_message(scope,"drafts",7,peek=True)
                issue.assert_not_called()
                self.assertTrue(got["reply_headers_incomplete"])
                self.assertNotIn("draft_ref",got)
                self.assertNotIn("bcc",got)
                self.assertEqual(got["text"],BODY.decode())

if __name__=="__main__":unittest.main()
