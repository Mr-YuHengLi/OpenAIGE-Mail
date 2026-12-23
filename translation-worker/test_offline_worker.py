import json, os, socket, struct, threading, time, unittest
from unittest import mock
import offline_worker as w

class Tokenizer:
    def encode(self, text, out_type=str): return text.split()
    def decode(self, pieces): return " ".join(pieces)
class Translator:
    def __init__(self): self.seen=[]
    def translate_batch(self, xs, **kw):
        self.seen+=xs
        assert len(xs)==1 and len(xs[0])<=256 and xs[0][0]==w.LANGUAGE_PREFIX
        return [type("Result",(),{"hypotheses":[["测试翻译"]]})()]
class TestWorker(unittest.TestCase):
    def setUp(self):
        self.translator=Translator()
        self.engine=w.Engine(Tokenizer(),Tokenizer(),self.translator)
        self.worker=w.Worker(self.engine,1234,peer_checker=lambda c:1234,timeout_exit=lambda _:None)
    def exchange(self, message, worker=None):
        a,b=socket.socketpair()
        worker=worker or self.worker
        def call():
            with b: worker.handle(b)
        t=threading.Thread(target=call);t.start()
        try:
            with a:
                a.settimeout(1)
                raw=message if isinstance(message,bytes) else json.dumps(message).encode()
                try:
                    a.sendall(struct.pack("!I",len(raw))+raw)
                    n=struct.unpack("!I",w.receive(a,4,time.monotonic()+1))[0]
                    return json.loads(w.receive(a,n,time.monotonic()+1))
                except (EOFError,OSError):return None
        finally:t.join(1)
    def test_health(self):
        self.assertEqual(self.exchange({"v":1,"op":"health"}),w.READY)
    def test_protocol_translate(self):
        self.assertEqual(self.exchange({"v":1,"op":"translate","text":"Hello world\n\nThank you"})["text"],"测试翻译\n\n测试翻译")
        self.assertEqual(self.translator.seen,[[w.LANGUAGE_PREFIX,"Hello","world"],[w.LANGUAGE_PREFIX,"Thank","you"]])
    def test_no_need(self):
        self.assertEqual(self.exchange({"v":1,"op":"translate","text":"中文"}),w.NOT_NEEDED)
    def test_peer_rejected(self):
        denied=w.Worker(self.engine,1234,peer_checker=lambda c:0)
        self.assertIsNone(self.exchange({"v":1,"op":"health"},denied))
        with self.assertRaises(w.Rejected):w.Worker(self.engine,0)
    def test_kernel_peercred(self):
        a,b=socket.socketpair()
        try:self.assertEqual(w.peer_uid(a),os.getuid())
        finally:a.close();b.close()
    def test_bad_schema(self):
        for m in [b'{"v":1,"v":1,"op":"health"}',{"v":True,"op":"health"},{"v":1,"op":"health","text":"x"},
                  {"v":1,"op":"translate","text":"a"*8193},{"v":1,"op":"translate","text":"abc\x00"}]:
            self.assertIsNone(self.exchange(m))
    def test_bound_and_no_partial(self):
        r=self.exchange({"v":1,"op":"translate","text":"word "*256})
        self.assertEqual(r,w.UNAVAILABLE); self.assertEqual(self.translator.seen,[])
        r=self.exchange({"v":1,"op":"translate","text":"very very long."*1000})
        self.assertIsNone(r)
    def test_busy_independent_health(self):
        self.worker.inference.acquire()
        try:
            self.assertEqual(self.exchange({"v":1,"op":"translate","text":"Hello here"}),w.BUSY)
            self.assertEqual(self.exchange({"v":1,"op":"health"}),w.READY)
        finally:self.worker.inference.release()
    def test_error_no_leak(self):
        with mock.patch.object(self.engine,"translate",side_effect=Exception("synthetic private text")):
            self.assertEqual(self.exchange({"v":1,"op":"translate","text":"Hello here"}),w.UNAVAILABLE)
    def test_decoding_limit(self):
        with mock.patch.object(self.translator,"translate_batch",return_value=[type("Result",(),{"hypotheses":[["x"]*256]})()]):
            self.assertEqual(self.exchange({"v":1,"op":"translate","text":"Hello here"}),w.UNAVAILABLE)
    def test_timeout_hook(self):
        expired=threading.Event()
        def slow(_):
            expired.wait(0.5)
            return "测试"
        guarded=w.Worker(type("Mock",(),{"translate":staticmethod(slow)})(),1234,lambda _:1234,lambda code:expired.set() if code==70 else None)
        with mock.patch.object(w,"TIMEOUT_INFERENCE",.05):
            self.exchange({"v":1,"op":"translate","text":"Hello"},guarded)
        self.assertTrue(expired.is_set())

if __name__=="__main__":unittest.main()
