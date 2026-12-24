import attachment_stream as a, io, tempfile, json, struct, unittest, email.parser, email.policy
class SMTP:
    esmtp_features={"size":"50000000"}
    def __init__(self): self.buffer=bytearray(); self.mailopts=None
    def has_extn(self,k): return k in self.esmtp_features
    def mail(self,sender,options): self.mailopts=options;return 250,b"ok"
    def rcpt(self,address): return 250,b"ok"
    def docmd(self,cmd): return 354,b"go"
    def send(self,data): self.buffer.extend(data)
    def getreply(self): return 250,b"ok"
    def close(self): pass
class Test(unittest.TestCase):
    def test_file_over_old_cap(self):
        n=20*1024*1024
        raw=b"z"*n
        d={"to":"a@example.invalid","body":"hello","files":[{"filename":"sample.txt","size":n}]}
        meta=json.dumps(d).encode()
        r=io.BytesIO(struct.pack("!I",len(meta))+meta+raw)
        d,files=a.metadata(r,4+len(meta)+n)
        with tempfile.TemporaryFile() as out:
            rec,size=a.compose(r,out,"sender@example.invalid",d,files,50000000)
            s=SMTP();a.submit(s,out,"sender@example.invalid",rec,size,lambda:None)
            msg=email.parser.BytesParser(policy=email.policy.default).parsebytes(s.buffer[:-3])
            self.assertEqual(next(msg.iter_attachments()).get_payload(decode=True),raw)
            self.assertEqual(s.mailopts,["size="+str(size)])
    def test_limit(self):
        with tempfile.TemporaryFile() as out:
            with self.assertRaises(a.ProviderLimit):a.compose(io.BytesIO(b"a"),out,"s@example.invalid",{"to":"a@example.invalid"},[{"filename":"a","size":1}],1)
if __name__=="__main__":unittest.main()

