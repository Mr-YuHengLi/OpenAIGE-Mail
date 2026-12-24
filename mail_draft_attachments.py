"""Scoped attachment draft backend: provider refs and ephemeral encrypted staging."""
import base64, hashlib, hmac, re, shutil, tempfile, time, os, struct
from contextlib import ExitStack
from email import policy
from email.message import EmailMessage
from email.errors import NonASCIILocalPartDefect
import email.utils
import mail_parts
import attachment_stream as stream
import mail_drafts
from imap_draft_stream import append_literal

CHUNK=57*1024
def _check_deadline(guard, deadline):
    guard()
    if time.monotonic()>deadline: raise stream.ResourceBusy()

class EncryptedStage:
    """Authenticated per-record encrypted spool. Key never saved; close discards."""
    def __init__(self):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        self.aead=AESGCM(AESGCM.generate_key(bit_length=256))
        self.file=tempfile.TemporaryFile(mode="w+b")
        self.count=0;self.size=0;self.hash=hashlib.sha256()
    def __enter__(self):return self
    def __exit__(self,*_):self.close()
    def close(self):
        try:self.file.close()
        except OSError:pass
        finally:self.aead=None
    def put(self, data):
        if not data:return
        if len(data)>CHUNK: raise ValueError("stage segment")
        if shutil.disk_usage(tempfile.gettempdir()).free < len(data)+256*1024*1024: raise stream.ResourceBusy()
        n=self.count.to_bytes(12,"big")
        c=self.aead.encrypt(n,data,b"openaige-draft-stage-v1")
        self.file.write(struct.pack("!I",len(c)));self.file.write(c)
        self.count+=1;self.size+=len(data);self.hash.update(data)
    def chunks(self,guard=lambda:None,deadline=None):
        self.file.seek(0)
        for i in range(self.count):
            if deadline is not None:_check_deadline(guard,deadline)
            else:guard()
            n=struct.unpack("!I",self.file.read(4))[0]
            if not 16<n<=CHUNK+16: raise ValueError("stage integrity")
            data=self.aead.decrypt(i.to_bytes(12,"big"),self.file.read(n),b"openaige-draft-stage-v1")
            yield data
        if self.file.read(1):raise ValueError("stage trailing data")

def simple_parts(tree):
    """Only our round-trippable plain + flat base64 attachment MIME shape."""
    if not tree or not isinstance(tree[0],list):return None
    n=0
    while n<len(tree) and isinstance(tree[n],list):n+=1
    if n<2 or n==len(tree) or mail_parts._bytes(tree[n]).lower()!=b"mixed":return None
    if any(not x or isinstance(x[0],list) for x in tree[:n]):return None
    body,files=mail_parts._plan(tree)
    if not body or body.ctype!="text/plain" or body.path!="1" or len(files)!=n-1:return None
    for p,node in zip(files,tree[1:n]):
        # Require explicit attachment disposition with filename; do not rewrite
        # a provider's unlabelled related/alternative/content structure.
        disp_pos=9 if p.ctype.startswith("text/") else 8
        disp=node[disp_pos] if len(node)>disp_pos else None
        if (not isinstance(disp,list) or len(disp)<2 or mail_parts._bytes(disp[0]).lower()!=b"attachment"
                or not mail_parts._filename(mail_parts._params(disp[1]),b"filename")
                or p.encoding!="base64" or p.cid or p.ctype.startswith(("message/","multipart/")) or not p.filename):return None
    return files

def _ref(box,wire,uid,p):
    return mail_drafts._mac(box,"part",box.record,wire,box.validity,uid,p.idx,p.path,p.size,p.filename,p.ctype,p.encoding)

def descriptors(box,wire,uid,files):
    return [dict(p.metadata(),ref=_ref(box,wire,uid,p)) for p in files]

def _retained(box,conn,wire,uid,requested,stack,deadline):
    if not isinstance(requested,list) or any(not isinstance(x,str) or not re.fullmatch("[0-9a-f]{64}",x) for x in requested) or len(set(requested))!=len(requested):
        raise ValueError("invalid attachment references")
    if uid is None:
        if requested:raise ValueError("unexpected attachment reference")
        return []
    actual=mail_parts._fetch(conn,str(uid),box.guard)
    if not actual:raise ValueError("draft part disappeared")
    safe=simple_parts(actual)
    if safe is None:
        body,files=mail_parts._plan(actual)
        if files or not body or body.ctype!="text/plain" or isinstance(actual[0],list):raise ValueError("noneditable draft MIME")
        if requested:raise ValueError("unexpected attachment reference")
        return []
    index={_ref(box,wire,uid,p):p for p in safe}
    results=[]
    for token in requested:
        p=index.get(token)
        if p is None:raise ValueError("invalid attachment reference")
        stage=stack.enter_context(EncryptedStage())
        stage_base64(conn,str(uid),p,stage,box.guard,deadline)
        results.append((p.filename,p.ctype,stage))
    return results

def stage_base64(conn,uid,p,stage,guard,deadline):
    """Decode a server-derived base64 MIME part incrementally, exact octets."""
    offset=0;tail=b"";ended=False
    while offset<p.size:
        _check_deadline(guard,deadline)
        count=min(65536,p.size-offset+1)
        raw=mail_parts._fetch(conn,uid,guard,p.path,offset,count)
        if raw is None or len(raw)!=min(count,p.size-offset):raise ValueError("part changed")
        offset+=len(raw)
        clean=raw.translate(None,b" \t\r\n")
        if ended and clean:raise ValueError("invalid base64 trailer")
        tail+=clean
        while len(tail)>=4:
            take=min(len(tail)//4*4,CHUNK//3*4)
            current,tail=tail[:take],tail[take:]
            data=base64.b64decode(current,validate=True)
            if b"=" in current:
                if tail or not current.endswith(b"="):raise ValueError("invalid base64 padding")
                ended=True
            stage.put(data)
    if tail:raise ValueError("truncated base64")

def _validate_upload_names(files, *, draft):
    # APPEND verification uses mail_parts._filename to resolve provider metadata.
    # Refuse a filename that this existing read contract would normalize before
    # writing anything; do not silently rename new uploads or retained refs.
    for file in files:
        name=file["filename"]
        try:
            same=(isinstance(name,str) and bool(name) and
                  mail_parts._filename({b"filename":name.encode("utf-8")},b"filename")==name)
        except (UnicodeError,ValueError,TypeError):
            same=False
        if not same:
            raise mail_drafts.DraftError(
                "draft_invalid" if draft else "stream_not_sent",
                "附件文件名不能包含首尾空白、路径符号或会被邮件服务商转换的字符。请重命名附件后重新添加。",
                422)

def uploaded(reader,files,stack,guard,deadline,*,draft=True):
    _validate_upload_names(files,draft=draft)
    result=[]
    for f in files:
        stage=stack.enter_context(EncryptedStage())
        remaining=f["size"]
        while remaining:
            _check_deadline(guard,deadline)
            data=stream.read_exact(reader,min(remaining,CHUNK),deadline)
            stage.put(data);remaining-=len(data)
        result.append((f["filename"],"application/octet-stream",stage))
    return result

def mime_plan(sender,d,attachments,draft=True,guard=lambda:None):
    """Construct replayable MIME plan. Bcc appears only in Drafts; no SMTP yet."""
    values={k:d.get(k,"") for k in ("to","cc","bcc","subject","body")}
    if any(not isinstance(v,str) for v in values.values()) or any(re.search(r"[\0-\x1f\x7f]",values[k]) for k in ("to","cc","bcc","subject")):
        raise ValueError("invalid message fields")
    if not attachments and not any(v.strip() for v in values.values()):raise ValueError("empty draft")
    msg=EmailMessage(policy=policy.SMTP);msg["From"]=sender
    msg["To"]=values["to"]
    if values["cc"]:msg["Cc"]=values["cc"]
    bcc=EmailMessage(policy=policy.SMTP)
    if values["bcc"]:bcc["Bcc"]=values["bcc"]
    recipients=[]
    for header in (msg["To"],msg["Cc"],bcc["Bcc"]):
        if header:
            if any(not isinstance(x,NonASCIILocalPartDefect) for x in header.defects):raise ValueError("invalid recipient")
            for address in header.addresses:
                if not address.username or not address.domain:raise ValueError("invalid recipient")
                if address.addr_spec not in recipients:recipients.append(address.addr_spec)
    if len(recipients)>100 or (not draft and not recipients):raise ValueError("recipient count")
    if draft and values["bcc"]:msg["Bcc"]=values["bcc"]
    msg["Subject"]=values["subject"];msg["Date"]=email.utils.formatdate(localtime=True)
    parent=d.get("inReplyTo","")
    refs=mail_drafts._thread(parent,d.get("references",[]))
    if parent:
        msg["In-Reply-To"]=parent;msg["References"]=" ".join(refs)
    msg.set_content(values["body"],cte="quoted-printable")
    wire_policy=policy.SMTPUTF8 if not (sender+"".join(recipients)).isascii() else policy.SMTP
    text_mime=msg.as_bytes(policy=wire_policy)
    head,sep,body=text_mime.partition(b"\r\n\r\n")
    if not sep or len(head)>mail_parts.MAX_HEADERS or len(body)>mail_parts.MAX_BODY:raise ValueError("draft text too large")
    if not attachments:
        raw=text_mime
        return recipients,len(raw),lambda: (raw[i:i+65536] for i in range(0,len(raw),65536))
    msg.make_mixed()
    raw=msg.as_bytes(policy=wire_policy)
    boundary=msg.get_boundary().encode("ascii")
    end=b"--"+boundary+b"--\r\n"
    assert raw.endswith(end)
    initial=raw[:-len(end)]
    headers=[]
    for name,ctype,stage in attachments:
        if not re.fullmatch(r"[A-Za-z0-9!#$%&'*+.^_`|~-]+/[A-Za-z0-9!#$%&'*+.^_`|~-]+",ctype):raise ValueError("attachment content type")
        h=EmailMessage(policy=policy.SMTP);h["Content-Type"]=ctype;h["Content-Transfer-Encoding"]="base64"
        h.add_header("Content-Disposition","attachment",filename=name)
        headers.append(b"--"+boundary+b"\r\n"+h.as_bytes())
    exact=len(raw)+sum(len(h)+stream.encoded_length(a[2].size) for h,a in zip(headers,attachments))
    def chunks():
        deadline=time.monotonic()+300
        for i in range(0,len(initial),65536):
            _check_deadline(guard,deadline);yield initial[i:i+65536]
        for hdr,(_,_,stage) in zip(headers,attachments):
            yield hdr
            tail=b""
            for data in stage.chunks(guard,deadline):
                tail+=data
                n=len(tail)//57*57
                # <= 78 KiB encoded so subdivide into ~58KiB blocks.
                encoded=base64.encodebytes(tail[:n]).replace(b"\n",b"\r\n")
                tail=tail[n:]
                for i in range(0,len(encoded),65536):yield encoded[i:i+65536]
            if tail:yield base64.encodebytes(tail).replace(b"\n",b"\r\n")
        yield end
    return recipients,exact,chunks
def save_stream(box,data,files,reader):
    """Server-only entry point; metadata framing and HTTP permissions validated by caller."""
    deadline=time.monotonic()+300
    with ExitStack() as stack:
        fresh=uploaded(reader,files,stack,box.guard,deadline)
        requested=data.get("retainedRefs",[])
        def prepared(conn,wire,uid):
            old=_retained(box,conn,wire,uid,requested,stack,deadline)
            _,size,chunks=mime_plan(box.email,data,[*old,*fresh],draft=True,guard=box.guard)
            return size,chunks,[(name,ctype,stage.size,stage.hash.digest()) for name,ctype,stage in [*old,*fresh]]
        return mail_drafts.save(box,data,prepared=prepared)
def prepare_submission(box,data,files,reader,stack):
    """Caller already holds the exact mail_drafts.sent_target lease."""
    deadline=time.monotonic()+300
    fresh=uploaded(reader,files,stack,box.guard,deadline,draft=False)
    old_uid=data.get("draftUid")
    prior=[]
    if old_uid is not None:
        def read(conn,folders):
            wire=mail_drafts._wire(folders)
            conn.select(box.a.qname(wire),readonly=True)
            mail_drafts._verify(box,wire,data,data["revision"])
            mail_drafts._present(conn,old_uid)
            if getattr(box.h,"_draft_submission",None)!=(box,mail_drafts._resource(box,wire,old_uid)):
                raise ValueError("missing exact draft submission lease")
            return _retained(box,conn,wire,old_uid,data.get("retainedRefs",[]),stack,deadline)
        prior=box.run(read)
    elif data.get("retainedRefs"):
        raise ValueError("unexpected attachment references")
    return mime_plan(box.email,data,[*prior,*fresh],draft=False,guard=box.guard)

def mime_lines(chunks):
    """SMTP DATA iterator: preserve exact CRLF MIME, no unbounded bytes."""
    buffered=b""
    for chunk in chunks:
        buffered+=chunk
        lines=buffered.split(b"\r\n")
        buffered=lines.pop()
        for line in lines:yield line+b"\r\n"
        if len(buffered)>65536:raise ValueError("overlong MIME line")
    if buffered:raise ValueError("unterminated MIME")

def verify_new_parts(conn,uid,parts,expected,guard,deadline):
    """Do not delete old draft if provider rewrote, dropped or truncated data."""
    if len(parts)!=len(expected):return False
    class HashSink:
        def __init__(self):self.size=0;self.hash=hashlib.sha256()
        def put(self,data):self.size+=len(data);self.hash.update(data)
    for p,(name,ctype,size,digest) in zip(parts,expected):
        if p.filename!=name or p.ctype!=ctype:return False
        sink=HashSink()
        stage_base64(conn,str(uid),p,sink,guard,deadline)
        if sink.size!=size or not hmac.compare_digest(sink.hash.digest(),digest):return False
    return True
