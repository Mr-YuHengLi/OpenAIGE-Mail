import unittest, io, tempfile
from email import policy
from email.parser import BytesParser
import mail_reply_headers as h
import attachment_stream as s
class ReplyCore(unittest.TestCase):
    def test_read(self):
        m=BytesParser(policy=policy.default).parsebytes(b"From: from@example.org\r\nReply-To: one@example.org, two@example.org\r\nTo: self@example.org, other@example.org\r\nCc: third@example.org\r\nBcc: hidden@example.org\r\nMessage-ID: <a@example.org>\r\nReferences: <first@example.org> <previous@example.org>\r\n\r\n")
        f=h.read_fields(m)
        self.assertEqual(f["replyToAddresses"],["one@example.org","two@example.org"])
        self.assertEqual(f["toAddresses"],["self@example.org","other@example.org"])
        self.assertEqual(f["messageId"],"<a@example.org>")
        self.assertEqual(f["references"],["<first@example.org>","<previous@example.org>"])
        self.assertEqual(f["bcc"],"")
        self.assertEqual(h.read_fields(m,True)["bcc"],"hidden@example.org")
    def test_stream_envelope(self):
        with tempfile.TemporaryFile() as out:
            recipients,size=s.compose(io.BytesIO(b""),out,"self@example.org",{"to":"one@example.org","cc":"two@example.org","bcc":"ONE@example.org, hidden@example.org","body":"Hello","inReplyTo":"<a@example.org>","references":["<first@example.org>"]},[])
            msg=BytesParser(policy=policy.default).parsebytes(out.read())
            self.assertEqual(recipients,["one@example.org","two@example.org","ONE@example.org","hidden@example.org"]) # local parts may differ by case
            self.assertIsNone(msg["Bcc"])
            self.assertEqual(str(msg["In-Reply-To"]),"<a@example.org>")
            self.assertEqual(str(msg["References"]),"<first@example.org> <a@example.org>")
    def test_injection(self):
        from email.message import EmailMessage
        for fields in [{"inReplyTo":"<a@example.org>\r\nBcc: attack@x.org"},{"inReplyTo":"<a@example.org>","references":["x\r\nBcc: a@x.org"]}]:
            with self.assertRaises(ValueError):h.validated_thread_headers(EmailMessage(),fields)
    def test_bounded(self):
        from email.message import EmailMessage
        m=EmailMessage(); h.validated_thread_headers(m,{"inReplyTo":"<last@example.org>","references":[f"<id{i}@example.org>" for i in range(100)]})
        ids=str(m["References"]).split()
        self.assertEqual(len(ids),30)
        self.assertEqual(ids[0],"<id0@example.org>")
        self.assertEqual(ids[-1],"<last@example.org>")
if __name__=="__main__":unittest.main()
