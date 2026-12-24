# SPDX-License-Identifier: AGPL-3.0-only
"""Local English to Simplified Chinese translation transport; never reads mailbox data."""
import json
import os
from pathlib import Path
import pwd
import re
import socket
import stat
import struct
import threading
import time

SOCKET_PATH = "/run/openaige-mail-translate/translate.sock"
MODEL_PATH = Path("/opt/openaige-mail-translate/model")
APP_USER = "webmail"
MAX_TEXT, MAX_REPLY, MAX_FRAME = 8192, 20000, 24000
MAX_SOURCE, MAX_OUTPUT = 256,256
MAX_TOKENS, MAX_SEGMENTS, MAX_LINES = 1024,12,64
MAX_CONNECTIONS = 4
TIMEOUT_READ, TIMEOUT_WRITE, TIMEOUT_INFERENCE = 1.0,.35,14.0
LANGUAGE_PREFIX = ">>cmn_Hans<<"
READY={"v":1,"status":"ready"}
BUSY={"v":1,"status":"busy"}
UNAVAILABLE={"v":1,"status":"unavailable"}
NOT_NEEDED={"v":1,"status":"not_needed"}

class Rejected(ValueError): pass

def request(raw):
    def pairs(items):
        out={}
        for k,v in items:
            if k in out: raise Rejected()
            out[k]=v
        return out
    def reject(_): raise Rejected()
    x=json.loads(raw.decode("utf-8"),object_pairs_hook=pairs,parse_constant=reject)
    if not isinstance(x,dict) or type(x.get("v")) is not int or x["v"]!=1: raise Rejected()
    if x.get("op")=="health" and set(x)=={"v","op"}: return ("health",None)
    if x.get("op")!="translate" or set(x)!={"v","op","text"}: raise Rejected()
    t=x["text"]
    if (not isinstance(t,str) or not t.strip() or not 1<=len(t.encode("utf-8"))<=MAX_TEXT
            or any(ord(c)<32 and c not in "\n\r\t" for c in t)): raise Rejected()
    return ("translate",t)

def receive(conn,n,deadline):
    buf=bytearray()
    while len(buf)<n:
        remaining=deadline-time.monotonic()
        if remaining<=0: raise TimeoutError()
        conn.settimeout(remaining)
        data=conn.recv(n-len(buf))
        if not data: raise EOFError()
        buf.extend(data)
    return bytes(buf)

def frame(conn):
    deadline=time.monotonic()+TIMEOUT_READ
    n=struct.unpack("!I",receive(conn,4,deadline))[0]
    if not 1<=n<=MAX_FRAME: raise Rejected()
    return receive(conn,n,deadline)

def send(conn,reply):
    data=json.dumps(reply,ensure_ascii=False,separators=(",",":"),allow_nan=False).encode("utf-8")
    if not 1<=len(data)<=MAX_FRAME: data=b'{"v":1,"status":"unavailable"}'
    conn.settimeout(TIMEOUT_WRITE)
    conn.sendall(struct.pack("!I",len(data))+data)

def peer_uid(conn):
    return struct.unpack("3i",conn.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,struct.calcsize("3i")))[1]

def root_owned(p,is_dir=False):
    s=p.lstat()
    kind=stat.S_ISDIR if is_dir else stat.S_ISREG
    if not kind(s.st_mode) or s.st_uid!=0 or s.st_mode&0o022: raise Rejected()
    return p

class Engine:
    def __init__(self,source,target,translator):
        self.source=source;self.target=target;self.translator=translator
    @classmethod
    def load(cls):
        # Local-only fixed model archive layout. No download, remote code or fallback.
        import ctranslate2 as ct
        import sentencepiece as sp
        root_owned(MODEL_PATH,True)
        ct2=root_owned(MODEL_PATH/"ct2",True)
        spdir=root_owned(MODEL_PATH/"source",True)
        for d in (ct2,spdir):
            for p in d.iterdir(): root_owned(p)
        src=sp.SentencePieceProcessor(model_file=str(root_owned(spdir/"source.spm")))
        tgt=sp.SentencePieceProcessor(model_file=str(root_owned(spdir/"target.spm")))
        engine=ct.Translator(str(ct2),device="cpu",compute_type="int8",inter_threads=1,intra_threads=1,max_queued_batches=1)
        return cls(src,tgt,engine)
    def chunks(self,text):
        lines=text.replace("\r\n","\n").replace("\r","\n").split("\n")
        if len(lines)>MAX_LINES: raise Rejected()
        rows=[];count=0;total=0
        for line in lines:
            if not line.strip(): rows.append([]);continue
            original=self.source.encode(line,out_type=str)
            parts=[original] if len(original)<MAX_SOURCE else [
                self.source.encode(x,out_type=str) for x in re.split(r"(?<=[.!?])\s+",line) if x.strip()]
            # No silent truncation, no incomplete results presented as complete.
            if not parts or any(not p or len(p)>=MAX_SOURCE for p in parts): raise Rejected()
            rows.append([[LANGUAGE_PREFIX]+p for p in parts])
            count+=len(parts);total+=sum(len(x)+1 for x in parts)
            if count>MAX_SEGMENTS or total>MAX_TOKENS: raise Rejected()
        return rows
    def translate(self,text):
        if not any(c.isascii() and c.isalpha() for c in text): return None
        lines=[]
        for row in self.chunks(text):
            pieces=[]
            for src in row:
                tokens=self.translator.translate_batch([src],beam_size=1,max_input_length=MAX_SOURCE,
                    max_decoding_length=MAX_OUTPUT,max_batch_size=1,return_end_token=False)[0].hypotheses[0]
                if not tokens or len(tokens)>=MAX_OUTPUT: raise Rejected()
                t=self.target.decode(tokens)
                if not isinstance(t,str) or not t.strip() or any(ord(c)<32 and c not in "\n\r\t" for c in t):
                    raise Rejected()
                pieces.append(t)
            lines.append(" ".join(pieces))
        result="\n".join(lines)
        if not result.strip() or len(result.encode("utf-8"))>MAX_REPLY: raise Rejected()
        return result

class Worker:
    def __init__(self,engine,uid,peer_checker=peer_uid,timeout_exit=os._exit):
        if uid<=0: raise Rejected()
        self.engine=engine;self.uid=uid;self.peer_checker=peer_checker;self.timeout_exit=timeout_exit
        self.connections=threading.BoundedSemaphore(MAX_CONNECTIONS)
        self.inference=threading.BoundedSemaphore(1)
    def handle(self,c):
        try:
            # The trusted webmail process performs session/member/body authorization.
            # This independent worker sees framed plain text only, no session tokens.
            if self.peer_checker(c)!=self.uid: return
            op,body=request(frame(c))
            if op=="health": send(c,READY);return
            if not self.inference.acquire(False): send(c,BUSY);return
            done=threading.Event()
            def deadline():
                if not done.wait(TIMEOUT_INFERENCE): self.timeout_exit(70)
            threading.Thread(target=deadline,daemon=True).start()
            try:
                try:
                    result=self.engine.translate(body)
                    reply=NOT_NEEDED if result is None else {"v":1,"status":"translated","text":result}
                except Exception:
                    reply=UNAVAILABLE
                send(c,reply)
            finally:
                done.set();self.inference.release()
        except (OSError,ValueError,EOFError,UnicodeError,RecursionError):
            return
    def serve(self,listener):
        while True:
            c,_=listener.accept()
            if not self.connections.acquire(False):
                c.close();continue
            def task(conn):
                try:
                    with conn: self.handle(conn)
                finally: self.connections.release()
            try: threading.Thread(target=task,args=(c,),daemon=True).start()
            except BaseException:
                c.close();self.connections.release();raise

def main():
    # Only a systemd-owned listener; no wildcard/IP binding or caller paths.
    if not hasattr(socket,"SO_PEERCRED") or os.geteuid()==0: raise Rejected()
    if os.environ.get("LISTEN_PID")!=str(os.getpid()) or os.environ.get("LISTEN_FDS")!="1": raise Rejected()
    with socket.socket(fileno=3) as sock:
        if sock.family!=socket.AF_UNIX or sock.type!=socket.SOCK_STREAM or sock.getsockname()!=SOCKET_PATH or not sock.getsockopt(socket.SOL_SOCKET,socket.SO_ACCEPTCONN): raise Rejected()
        uid=pwd.getpwnam(APP_USER).pw_uid
        if uid in (0,os.geteuid()): raise Rejected()
        Worker(Engine.load(),uid).serve(sock)

if __name__=="__main__":
    try: main()
    except Exception: raise SystemExit(78) from None
