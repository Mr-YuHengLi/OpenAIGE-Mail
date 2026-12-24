"""Opt-in on-device-server translation transport. No external translation fallback."""
from collections import OrderedDict
from contextlib import closing
from dataclasses import dataclass
from html.parser import HTMLParser
import hashlib
import hmac
import imaplib
import json
import os
import re
import secrets
import socket
import sqlite3
import stat
import struct
import threading
import time
import urllib.parse

import browser_workspace as workspace

CAPABILITY_ROUTE = "/api/translation/capability"
MESSAGE_ROUTE = "/api/translation/message"
SOCKET_PATH = "/run/openaige-mail-translate/translate.sock"
PEER_ACCOUNT = "openaige-mail-translate"
TARGET = "zh-Hans"
MAX_TEXT = 8192
MAX_REPLY = 20000
MAX_FRAME = 24000
HTTP_BODY_MAX = 768
REF_TTL = 180
MAX_REFS = 48
MAX_PER_WORKSPACE = 5
MAX_ATTEMPTS = 2
UID_MAX = 4294967295
CHECK_TIMEOUT = 2.8
HEALTH_TIMEOUT = .35
TRANSLATE_TIMEOUT = 16.0
TOKEN = re.compile(r"[A-Za-z0-9_-]{43}\Z")
UID_ROW = re.compile(rb"\d{1,10} \(UID (\d{1,10})\)\Z",re.I)
SENSITIVE = re.compile(
    r"verification code|one.time (?:code|password|passcode)|reset (?:your )?password|password reset|"
    r"sign.in code|login code|security code|magic (?:sign.in )?link|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|"
    r"\b(?:OTP|2FA|MFA)\b|(?:temporary |initial |app )?password\s*(?:is|:|=)\s*\S{4,}|"
    r"\b(?:code|pin|token)\s*(?:is|:|=)\s*\d{4,9}\b|\u9a8c\u8bc1\u7801|\u52a8\u6001\u7801|\u91cd\u7f6e\u5bc6\u7801|\u5e94\u7528\u5bc6\u7801", re.I)
ENGLISH = {"a","after","and","are","can","could","dear","for","from","have","hello","here","how","in",
           "is","it","me","meeting","of","on","order","our","payment","please","regards","thanks","thank",
           "the","their","there","this","to","update","us","was","we","will","with","you","your"}


class LocalBusy(Exception): pass
class StaleMessage(Exception): pass


def _pairs(items):
    result={}
    for k,v in items:
        if k in result:raise ValueError("duplicate field")
        result[k]=v
    return result


def _constant(_):
    raise ValueError("non-finite value")


def _json(raw):
    return json.loads(raw.decode("utf-8"),object_pairs_hook=_pairs,parse_constant=_constant)


def _valid_uid(value):
    return type(value) is int and 1 <= value <= UID_MAX


def _budget(deadline):
    remain=deadline-time.monotonic()
    if remain<=0:raise TimeoutError()
    return remain


def _digest(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _socket_owners():
    # One fixed path, permission-protected. Never resolve hosts or accept a URL.
    if not hasattr(socket,"AF_UNIX") or not hasattr(socket,"SO_PEERCRED"):
        raise OSError("worker transport unavailable")
    import pwd
    uids={0}
    try:uids.add(pwd.getpwnam(PEER_ACCOUNT).pw_uid)
    except KeyError:pass
    directory=os.lstat(os.path.dirname(SOCKET_PATH)); endpoint=os.lstat(SOCKET_PATH)
    if (not stat.S_ISDIR(directory.st_mode) or directory.st_uid not in uids or directory.st_mode & 0o022
            or not stat.S_ISSOCK(endpoint.st_mode) or endpoint.st_uid not in uids or endpoint.st_mode & 0o007):
        raise OSError("worker transport unavailable")
    return uids


def _receive(sock,n,deadline):
    chunks=[]
    while n:
        sock.settimeout(_budget(deadline))
        data=sock.recv(n)
        if not data:raise OSError("local worker closed")
        chunks.append(data); n-=len(data)
    return b"".join(chunks)


class LocalClient:
    def handshake(self,wanted,text=None):
        if wanted not in ("health","translate"):raise ValueError("unknown request")
        if wanted=="translate" and (not isinstance(text,str) or not 1<=len(text.encode("utf-8"))<=MAX_TEXT):
            raise ValueError("text must be bounded")
        if wanted=="health" and text is not None:raise ValueError("unexpected field")
        deadline=time.monotonic()+(HEALTH_TIMEOUT if wanted=="health" else TRANSLATE_TIMEOUT)
        owners=_socket_owners()
        request={"v":1,"op":wanted}
        if wanted=="translate":request["text"]=text
        body=json.dumps(request,ensure_ascii=False,separators=(",",":")).encode("utf-8")
        if not body or len(body)>MAX_FRAME:raise ValueError("frame too large")
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as sock:
            sock.settimeout(_budget(deadline)); sock.connect(SOCKET_PATH)
            peer=sock.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,struct.calcsize("3i"))
            if struct.unpack("3i",peer)[1] not in owners:raise OSError("worker identity rejected")
            sock.settimeout(_budget(deadline)); sock.sendall(struct.pack("!I",len(body))+body)
            size=struct.unpack("!I",_receive(sock,4,deadline))[0]
            if not size or size>MAX_FRAME:raise ValueError("unprocessable worker response")
            data=_json(_receive(sock,size,deadline))
        return data

    def ready(self):
        reply=self.handshake("health")
        return isinstance(reply,dict) and type(reply.get("v")) is int and reply=={"v":1,"status":"ready"}

    def translate(self,text):
        data=self.handshake("translate",text)
        if data=={"v":1,"status":"not_needed"}:return None
        if data=={"v":1,"status":"busy"}:raise LocalBusy()
        if (not isinstance(data,dict) or set(data)!={"v","status","text"}
                or type(data["v"]) is not int or data["v"]!=1 or data["status"]!="translated"
                or not isinstance(data["text"],str) or not 1<=len(data["text"].encode("utf-8"))<=MAX_REPLY
                or not data["text"].strip() or any(ord(c)<32 and c not in "\n\r\t" for c in data["text"])):
            raise ValueError("unprocessable worker response")
        return data["text"]


class _ReadableHTML(HTMLParser):
    """Extract bounded visible prose only; no attributes, fetches or execution."""
    _blocked = {"script", "style", "head", "template", "noscript", "iframe", "object", "svg", "form"}
    _blocks = {"p", "div", "br", "li", "tr", "h1", "h2", "h3", "h4", "blockquote", "section", "article"}
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts = []
        self.blocked = []
    def handle_starttag(self, tag, attrs):
        if self.blocked:
            if tag in self._blocked:self.blocked.append(tag)
            return
        if tag in self._blocked:
            self.blocked.append(tag)
            return
        if tag in self._blocks:self.parts.append("\n")
    def handle_endtag(self, tag):
        if self.blocked:
            if tag == self.blocked[-1]:self.blocked.pop()
            return
        if tag in self._blocks:self.parts.append("\n")
    def handle_data(self, text):
        if not self.blocked:self.parts.append(text)


def _security_prose(text):
    # A security notification is not a reason to hide its ordinary prose.
    # Keep possible credential contents in the original view only.
    if re.search(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----",text,re.I):return None
    kept=[]
    for line in text.splitlines():
        if re.search(r"\b(?:password|passcode|pin|token|code|secret)\s*(?:is|:|=)\s*\S",line,re.I):
            continue
        line=re.sub(r"https?://\S+|\S+@\S+|\S*\d\S*|[A-Za-z0-9_-]{20,}"," [Original detail retained] ",line)
        words=re.findall(r"\b[A-Za-z]+\b",line.lower())
        if len(words)>=4 and len(set(words)&ENGLISH)>=2:
            kept.append(line.strip())
    return "\n".join(kept).strip() or None


def _plain_text(data):
    text=data.get("text")
    if type(text) is not str or not text.strip():
        markup=data.get("html")
        if type(markup) is not str or not markup.strip() or len(markup)>65536:return None
        try:
            parser=_ReadableHTML();parser.feed(markup);parser.close()
            text="".join(parser.parts)
        except (ValueError,UnicodeError):return None
    if not text.strip() or len(text)>MAX_TEXT:return None
    try:
        text=text.replace("\r\n","\n").replace("\r","\n").strip()
        if len(text.encode("utf-8"))>MAX_TEXT or any(ord(ch)<32 and ch not in "\n\t" for ch in text):return None
    except UnicodeError:return None
    if any(SENSITIVE.search(str(data.get(k) or "")) for k in ("subject","from")) or SENSITIVE.search(text):
        text=_security_prose(text)
    if not text or len(text.encode("utf-8"))>MAX_TEXT:return None
    return text


def _looks_english(text):
    words=re.findall(r"\b[A-Za-z]+(?:['-][A-Za-z]+)*\b",text[:MAX_TEXT].lower())
    if not words:return False
    ascii_letters=sum(c.isascii() and c.isalpha() for c in text)
    all_letters=sum(c.isalpha() for c in text)
    return ascii_letters*10 >= max(1,all_letters)*8 and bool(set(words)&ENGLISH)


@dataclass
class Ref:
    session: str
    member: str
    credential: str
    folder: str
    wire: str
    uid: int
    validity: int
    text: str | None
    expires: float
    attempts: int = 0

    def matches(self,box,fields):
        raw,member,_,fingerprint=box.record
        return (hmac.compare_digest(self.session,_digest(raw)) and self.member==member
                and hmac.compare_digest(self.credential,fingerprint) and self.folder==fields["folder"]
                and self.uid==fields["uid"] and self.validity==fields["uid_validity"])


class LocalTranslation:
    def __init__(self,client=None,*,enabled=None):
        self.enabled=(os.environ.get("WEBMAIL_LOCAL_TRANSLATION")=="1") if enabled is None else enabled
        self.client=client or LocalClient()
        self.ref_lock=threading.Lock(); self.refs=OrderedDict(); self.expirer=None
        self.health_lock=threading.Lock(); self.healthy_after=0.; self.healthy=False
        self.work=threading.BoundedSemaphore(1)

    def ready(self):
        if not self.enabled:return False
        if self.healthy_after>time.monotonic():return self.healthy
        if not self.health_lock.acquire(False):return False
        try:
            if self.healthy_after<=time.monotonic():
                try:self.healthy=bool(self.client.ready())
                except (OSError,ValueError,TypeError,UnicodeError):self.healthy=False
                self.healthy_after=time.monotonic()+3
            return self.healthy
        finally:self.health_lock.release()

    @staticmethod
    def same_host(app,h):
        return h.is_https and h.headers.get_all("Host",[]) in ([app.DOMAIN],[app.DOMAIN+":443"])

    def capability(self,app,h):
        if (not self.same_host(app,h) or urllib.parse.urlsplit(h.path).query
                or h.headers.get_all("Origin",[]) not in ([],["https://"+app.DOMAIN])
                or h.headers.get_all("Sec-Fetch-Site",[]) not in ([],["same-origin"],["none"])):
            return h.send_json(403,{"error":"local_translation_unavailable"})
        ready=self.ready()
        h.send_json(200,{"ready":ready,"mode":"local" if ready else "off","target":TARGET})

    def expire(self,now):
        for key,entry in tuple(self.refs.items()):
            if entry.expires<=now:self.refs.pop(key,None)

    def _reap(self):
        with self.ref_lock:
            self.expirer=None
            now=time.monotonic()
            self.expire(now)
            self._schedule_locked(now)

    def _schedule_locked(self,now):
        if self.expirer is not None or not self.refs:return
        delay=max(.01,min(value.expires for value in self.refs.values())-now)
        self.expirer=threading.Timer(delay,self._reap)
        self.expirer.daemon=True
        self.expirer.start()

    def clear(self):
        with self.ref_lock:
            self.refs.clear()
            if self.expirer is not None:self.expirer.cancel(); self.expirer=None

    def prune_workspace(self,app,raw,*,logged_out=False):
        """Called after a successful existing Webmail workspace mutation.

        Other browser workspaces are never consulted or discarded here.
        """
        if not self.enabled or not raw:return
        session=_digest(raw)
        with self.ref_lock:
            owned=[(key,entry) for key,entry in self.refs.items()
                   if hmac.compare_digest(session,entry.session)]
            if not owned:return
            current=set()
            if not logged_out:
                try:
                    with closing(app.db()) as db:
                        # One authorization snapshot also checks existing credential identity.
                        db.execute("BEGIN")
                        state=workspace.state(db,raw)
                        if state:current={(m["mid"],m["fingerprint"]) for m in state[1]}
                except sqlite3.Error:
                    # Not worth preserving stale ephemeral text on an ambiguous
                    # snapshot. This affects only the mutating browser workspace.
                    pass
            for key,entry in owned:
                if (entry.member,entry.credential) not in current:self.refs.pop(key,None)

    def register(self,app,box,folder,uid,msg):
        if not self.enabled or not isinstance(box,workspace.ScopedMailbox) or not _valid_uid(uid):return
        wire=getattr(box,"local_translation_wire",None); valid=box.validity
        if not wire or not _valid_uid(valid) or box.expected!=(folder,valid):return
        text=_plain_text(msg)
        # Keep an eligible, session-bound short-lived reference even when
        # the local worker is warming up. Readiness is checked before any
        # actual translation in message(); never switch to external here.
        if text is None:return
        raw,member,_,fingerprint=box.record
        session=_digest(raw); token=secrets.token_urlsafe(32); now=time.monotonic()
        bound=Ref(session,member,fingerprint,folder,_digest(wire),uid,valid,text if _looks_english(text) else None,now+REF_TTL)
        with self.ref_lock:
            # The committed logout/pruning callback uses this same lock. A
            # late message response cannot reinsert a revoked reference.
            box.guard()
            self.expire(now)
            per_user=[key for key,value in self.refs.items() if hmac.compare_digest(value.session,session)]
            for old in per_user[:max(0,len(per_user)-MAX_PER_WORKSPACE+1)]:self.refs.pop(old,None)
            self.refs[_digest(token)]=bound
            while len(self.refs)>MAX_REFS:self.refs.popitem(last=False)
            self._schedule_locked(now)
        msg["translation_ref"]=token
        msg.setdefault("uid_validity",valid)

    @staticmethod
    def read_http(h):
        content,length=h.headers.get_all("Content-Type",[]),h.headers.get_all("Content-Length",[])
        if (len(content)!=1 or content[0].split(";",1)[0].strip().lower()!="application/json" or len(length)!=1
                or not re.fullmatch(r"\d{1,3}",length[0]) or not 2<=int(length[0])<=HTTP_BODY_MAX
                or h.headers.get_all("Transfer-Encoding",[])):
            raise ValueError("invalid translation request")
        old=h.connection.gettimeout(); h.connection.settimeout(2)
        try:
            size=int(length[0]); data=h.rfile.read(size)
            if len(data)!=size:raise ValueError("invalid translation request")
        finally:h.connection.settimeout(old)
        fields=_json(data)
        if (not isinstance(fields,dict) or set(fields)!={"folder","uid","uid_validity","translation_ref"}
                or not isinstance(fields["folder"],str) or not 1<=len(fields["folder"])<=40
                or not _valid_uid(fields["uid"]) or not _valid_uid(fields["uid_validity"])
                or not isinstance(fields["translation_ref"],str) or not TOKEN.fullmatch(fields["translation_ref"])):
            raise ValueError("invalid translation request")
        return fields

    @staticmethod
    def verify_message(app,box,entry):
        # Reuse only the authenticated connection of the already-opened
        # mailbox. No new login, no body/attachments, read-only SELECT + UID.
        box.guard()
        deadline=time.monotonic()+CHECK_TIMEOUT
        base=box.box
        if not base.lock.acquire(timeout=.18):raise LocalBusy()
        try:
            conn=base.conn
            if conn is None or getattr(conn,"sock",None) is None:raise StaleMessage()
            wire=base.folders.get(entry.folder) if base.folders is not None else None
            if not wire or not hmac.compare_digest(_digest(wire),entry.wire):raise StaleMessage()
            peer=conn.sock; previous=peer.gettimeout()
            try:
                # Re-resolve the legitimate catalogue before selecting. Do not
                # use a browser folder name as a wire command argument.
                peer.settimeout(_budget(deadline)); actual=base._discover(conn)
                current=actual.get(entry.folder)
                if (not current or not hmac.compare_digest(_digest(current),entry.wire)
                        or (entry.folder!="inbox" and not getattr(actual,"available",False))):raise StaleMessage()
                box.guard()
                peer.settimeout(_budget(deadline)); status,_=conn.select(app.qname(current),readonly=True)
                _,values=conn.response("UIDVALIDITY")
                if status!="OK" or not values or values[0] is None or int(values[0])!=entry.validity:raise StaleMessage()
                box.guard()
                peer.settimeout(_budget(deadline)); status,rows=conn.uid("FETCH",str(entry.uid),"(UID)")
                matches=[m for line in rows or () if isinstance(line,bytes) for m in [UID_ROW.fullmatch(line)]
                         if m and int(m[1])==entry.uid]
                _,values=conn.response("UIDVALIDITY")
                if status!="OK" or len(matches)!=1 or (values and values[0] is not None and int(values[0])!=entry.validity):
                    raise StaleMessage()
            except (OSError,imaplib.IMAP4.abort):
                # A timed-out IMAP read may leave this one live connection in
                # an ambiguous protocol state. Allow normal Webmail to reconnect.
                base.conn=None
                try:conn.shutdown()
                except (OSError,imaplib.IMAP4.error):pass
                raise StaleMessage() from None
            finally:
                if base.conn is conn:peer.settimeout(previous)
        finally:base.lock.release()
        box.guard()

    def message(self,app,h):
        if (not self.same_host(app,h) or urllib.parse.urlsplit(h.path).query
                or h.headers.get_all("Origin",[])!=["https://"+app.DOMAIN]
                or h.headers.get_all("Sec-Fetch-Site",[]) not in ([],["same-origin"])
                or len(h.headers.get_all("X-Webmail-Member",[]))!=1
                or not workspace.mutation(app,h,workspace.auth_cookie(h))):
            return h.send_json(403,{"error":"local_translation_unauthorized"})
        match=h.require_auth()
        if not match:return
        _,box=match
        if not isinstance(box,workspace.ScopedMailbox):return h.send_json(403,{"error":"local_translation_unauthorized"})
        try:fields=self.read_http(h)
        except (ValueError,TypeError,TimeoutError,UnicodeError):return h.send_json(400,{"error":"invalid_translation_request"})
        if not app.readable_folder(box,fields["folder"]):return h.send_json(400,{"error":"invalid_translation_request"})
        key=_digest(fields["translation_ref"])
        now=time.monotonic()
        with self.ref_lock:
            self.expire(now)
            entry=self.refs.get(key)
            usable=(entry is not None and entry.attempts<MAX_ATTEMPTS and entry.matches(box,fields))
        if not usable:return h.send_json(409,{"error":"translation_reference_expired"})
        if not self.ready():return h.send_json(503,{"error":"local_translation_unavailable"})
        if not self.work.acquire(False):return h.send_json(429,{"error":"local_translation_busy"},{"Retry-After":"2"})
        try:
            self.verify_message(app,box,entry)
            with self.ref_lock:
                latest=self.refs.get(key)
                if latest is not entry or entry.expires<=time.monotonic() or entry.attempts>=MAX_ATTEMPTS:
                    raise StaleMessage()
                entry.attempts+=1
            if entry.text is None:
                box.guard()
                return h.send_json(200,{"status":"not_needed"})
            box.guard()
            translated=self.client.translate(entry.text)
            self.verify_message(app,box,entry)
            box.guard()
            with self.ref_lock:
                if self.refs.get(key) is not entry or entry.expires<=time.monotonic():raise StaleMessage()
            if translated is None:return h.send_json(200,{"status":"not_needed"})
            return h.send_json(200,{"status":"translated","text":translated,"source":"en","target":TARGET})
        except LocalBusy:
            return h.send_json(429,{"error":"local_translation_busy"},{"Retry-After":"2"})
        except StaleMessage:
            with self.ref_lock:self.refs.pop(key,None)
            return h.send_json(409,{"error":"translation_reference_expired"})
        except (OSError,TypeError,ValueError,imaplib.IMAP4.error):
            try:box.guard()
            except ValueError:return h.send_json(409,{"error":"translation_reference_expired"})
            return h.send_json(503,{"error":"local_translation_unavailable"})
        finally:self.work.release()
