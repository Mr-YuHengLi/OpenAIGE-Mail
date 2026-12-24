import io,time,unittest
from contextlib import ExitStack
from unittest import mock
import socket
# The repo fixture must set synthetic WEBMAIL_DATA before the application or helpers import.
import test_mail_drafts as draft_fixtures
import test_attached_backend as fixtures
import app,mail_draft_attachments as a,mail_drafts as d
class Names(unittest.TestCase):
    def setUp(self):
        self.addCleanup(mock.patch.stopall)
        mock.patch.object(socket.socket,"connect",draft_fixtures._localhost_connect).start()
        mock.patch.object(socket,"getaddrinfo",draft_fixtures._localhost_getaddrinfo).start()
    def test_names_refused_before_any_staging_or_read(self):
        for name in [" leading.pdf","trailing.pdf ","\u3000中文.pdf","a/b.pdf","a\\b.pdf","=?UTF-8?B?Zm9v?=.pdf","\ud800.pdf"]:
            for draft in (True,False):
                reader=mock.Mock()
                with self.subTest(name=repr(name),draft=draft),ExitStack() as stack,mock.patch.object(a,"EncryptedStage") as stage:
                    with self.assertRaises(d.DraftError) as result:
                        a.uploaded(reader,[{"filename":"first-good.pdf","size":2},{"filename":name,"size":3}],stack,lambda:None,time.monotonic()+10,draft=draft)
                    self.assertEqual(result.exception.status,422)
                    self.assertEqual(result.exception.code,"draft_invalid" if draft else "stream_not_sent")
                    stage.assert_not_called();reader.read.assert_not_called()
    def test_valid_names_preserved(self):
        for name in ["报告.pdf","café.pdf","a b.pdf","a+b(2026).pdf","emoji-🐉.txt","=?.txt"]:
            with self.subTest(name=name),ExitStack() as stack:
                sources=a.uploaded(io.BytesIO(b"abc"),[{"filename":name,"size":3}],stack,lambda:None,time.monotonic()+10)
                self.assertEqual(sources[0][0],name)
                self.assertEqual(b"".join(sources[0][2].chunks()),b"abc")
class HTTP(fixtures.Backend):
    def test_invalid_replacement_preserves_old_draft(self):
        status,r=self.stream("/api/draft",dict(self.first,retainedRefs=[]),[("original.bin",b"original")])
        self.assertEqual(status,200,r)
        before=dict(self.imap.box);trace=list(self.imap.trace)
        request=dict(self.advance(r),retainedRefs=[r["attachmentRefs"][0]["ref"]])
        status,result=self.stream("/api/draft",request,[(" trailing.bin ",b"new")])
        self.assertEqual((status,result["code"]),(422,"draft_invalid"))
        self.assertIn("重命名",result["error"])
        self.assertEqual(self.imap.box,before);self.assertEqual(self.imap.trace,trace)
        request["revision"]=r["revision"]
        with mock.patch.object(app.providers,"smtp_login") as smtp:
            status,result=self.stream("/api/send",request,[(" trailing.bin ",b"new")])
            self.assertEqual((status,result["code"]),(422,"stream_not_sent"))
            smtp.assert_not_called()
        self.assertEqual(self.imap.box,before);self.assertEqual(self.imap.trace,trace)
def load_tests(loader,tests,pattern):
    return unittest.TestSuite([Names("test_names_refused_before_any_staging_or_read"),Names("test_valid_names_preserved"),HTTP("test_invalid_replacement_preserves_old_draft")])
if __name__=="__main__":unittest.main()
