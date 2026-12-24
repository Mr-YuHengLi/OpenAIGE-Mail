"""Isolated streamed SMTP submission. No attachment path supplied by callers."""
import base64, email.policy, email.utils, email.parser, json, os, shutil, smtplib, struct, tempfile, threading, time
from email.message import EmailMessage
from email.errors import NonASCIILocalPartDefect
from mail_reply_headers import validated_thread_headers

SLOTS = threading.BoundedSemaphore(1)
CONTENT_TYPE = "application/vnd.openaige.mail-stream"
class ProviderLimit(Exception):
    def __init__(self,limit=None,size=None,code=None):
        self.limit,self.size,self.code=limit,size,code
        super().__init__("provider size")
class ProviderRejected(Exception):
    def __init__(self,stage,code):
        self.stage,self.code=stage,code
        super().__init__("provider rejected submission")
class ProviderCapability(Exception): pass
class ResourceBusy(Exception): pass
class DeliveryUncertain(Exception): pass

def smtp_size(smtp):
    raw=smtp.esmtp_features.get("size","").strip()
    if raw.isascii() and raw.isdecimal() and len(raw)<=20:
        return int(raw) or None
    return None

def encoded_length(n):
    q,r=divmod(n,57)
    return q*78 + ((r+2)//3*4+2 if r else 0)

def read_exact(reader,n,deadline=None):
    chunks=[]; left=n
    while left:
        if deadline and time.monotonic()>deadline: raise ResourceBusy()
        chunk=getattr(reader,"read1",reader.read)(min(left,65536))
        if not chunk: raise ValueError("short request")
        chunks.append(chunk); left-=len(chunk)
    return b"".join(chunks)

def metadata(reader,length,deadline=None):
    if length<4: raise ValueError("short request")
    n=struct.unpack("!I",read_exact(reader,4,deadline))[0]
    if not 0<n<=25*1024*1024 or n+4>length: raise ValueError("metadata invalid")
    d=json.loads(read_exact(reader,n,deadline))
    if not isinstance(d,dict): raise ValueError("metadata invalid")
    files=d.get("files")
    if not isinstance(files,list) or len(files)>100 or files and n>262144: raise ValueError("file metadata")
    total=0
    for f in files:
        if not isinstance(f,dict) or set(f)!={"filename","size"} or type(f["size"]) is not int or f["size"]<0: raise ValueError("file")
        name=f["filename"]
        if not isinstance(name,str) or not name or len(name)>255 or any(ord(c)<32 or ord(c)==127 for c in name): raise ValueError("file name")
        total+=f["size"]
    if total!=length-n-4: raise ValueError("length mismatch")
    return d, files

def compose(reader, out, sender, d, files, limit=None, guard=lambda:None):
    msg=EmailMessage(policy=email.policy.SMTP)
    for key in ("to","cc","bcc","subject","body"):
        if not isinstance(d.get(key,""),str): raise ValueError("invalid message")
    msg["From"]=sender
    if d.get("to"):msg["To"]=d["to"]
    if d.get("cc"): msg["Cc"]=d["cc"]
    msg["Subject"]=d.get("subject","");msg["Date"]=email.utils.formatdate(localtime=True)
    validated_thread_headers(msg,d)
    recipients=[]
    temporary=EmailMessage(policy=email.policy.SMTP)
    if d.get("bcc"):temporary["Bcc"]=d["bcc"]
    for header in (msg["To"],msg["Cc"],temporary["Bcc"]):
        if header:
            if any(not isinstance(defect,NonASCIILocalPartDefect) for defect in header.defects): raise ValueError("invalid address")
            for address in header.addresses:
                if not address.username or not address.domain: raise ValueError("invalid address")
                if address.addr_spec not in recipients:recipients.append(address.addr_spec)
    if not recipients or len(recipients)>100: raise ValueError("recipient count")
    msg.set_content(d.get("body",""),cte="quoted-printable")
    policy=email.policy.SMTPUTF8 if not (sender+"".join(recipients)).isascii() else email.policy.SMTP
    if not files:
        data=msg.as_bytes(policy=policy)
        if limit is not None and len(data)>limit:raise ProviderLimit(limit,len(data))
        if len(data)>max(0,shutil.disk_usage(tempfile.gettempdir()).free-256*1024*1024):raise ResourceBusy()
        guard();out.write(data);out.seek(0);return recipients,len(data)
    msg.make_mixed()
    initial=msg.as_bytes(policy=policy)
    boundary=msg.get_boundary().encode("ascii")
    end=b"--"+boundary+b"--\r\n"
    if not initial.endswith(end): raise ValueError("MIME boundary")
    headers=[]
    for f in files:
        h=EmailMessage(policy=email.policy.SMTP)
        h["Content-Type"]="application/octet-stream"
        h["Content-Transfer-Encoding"]="base64"
        h.add_header("Content-Disposition","attachment",filename=f["filename"])
        headers.append(b"--"+boundary+b"\r\n"+h.as_bytes())
    exact=len(initial)+sum(len(h)+encoded_length(f["size"]) for h,f in zip(headers,files))
    if limit is not None and exact>limit: raise ProviderLimit(limit,exact)
    free=shutil.disk_usage(os.path.dirname(out.name) if isinstance(out.name,str) else tempfile.gettempdir()).free
    if exact>max(0,free-256*1024*1024): raise ResourceBusy()
    out.write(initial[:-len(end)])
    deadline=time.monotonic()+300
    for h,f in zip(headers,files):
        out.write(h);left=f["size"]
        while left:
            if time.monotonic()>deadline: raise ResourceBusy()
            guard()
            n=min(left,57*1024)
            b=read_exact(reader,n,deadline)
            out.write(base64.encodebytes(b).replace(b"\n",b"\r\n"))
            left-=len(b)
    out.write(end)
    if out.tell()!=exact: raise ValueError("length disagreement")
    out.seek(0)
    return recipients,exact

def submit(smtp, source, sender, recipients, size, guard):
    limit=smtp_size(smtp)
    if limit is not None and size>limit: raise ProviderLimit(limit,size)
    guard()
    options=["size="+str(size)] if smtp.has_extn("size") else []
    if not (sender+"".join(recipients)).isascii():
        if not smtp.has_extn("smtputf8"):raise ProviderCapability()
        options.extend(("SMTPUTF8","BODY=8BITMIME"))
    code,_=smtp.mail(sender,options=options)
    if code==552: raise ProviderLimit(limit,size,code)
    if code!=250: raise ProviderRejected("sender",code)
    for address in recipients:
        code,_=smtp.rcpt(address)
        if code not in (250,251):
            try:smtp.rset()
            except Exception:smtp.close()
            raise ProviderRejected("recipient",code)
    guard()
    code,_=smtp.docmd("DATA")
    if code!=354: raise ProviderRejected("data_start",code)
    try:
        deadline=time.monotonic()+300
        block=bytearray()
        for line in source:
            if line.startswith(b"."): line=b"."+line
            block.extend(line)
            if len(block)>=65536:
                if time.monotonic()>deadline: raise ResourceBusy()
                guard();smtp.send(block);block.clear()
        if block:
            guard();smtp.send(block)
        guard()
        smtp.send(b".\r\n")
        code,_=smtp.getreply()
    except Exception as e:
        smtp.close()
        raise DeliveryUncertain() from e
    if code==552: raise ProviderLimit(limit,size,code)
    if 400<=code<=599: raise ProviderRejected("data_end",code)
    if code!=250: raise DeliveryUncertain()


def append_sent(conn, mailbox, source, size, guard):
    """APPEND one existing CRLF MIME spool once, without loading whole message.
    Fresh authenticated imaplib connection only; caller owns shutdown.
    """
    import imaplib, mmap
    if not isinstance(conn,imaplib.IMAP4) or conn.utf8_enabled:
        raise ValueError("unsupported IMAP stream")
    # Folder must come from trusted server discovery, never browser input.
    if any(c in mailbox for c in (b"\r",b"\n",b"\0")) if isinstance(mailbox,bytes) else any(c in mailbox for c in ("\r","\n","\0")):
        raise ValueError("invalid IMAP folder")
    source.flush();source.seek(0)
    with mmap.mmap(source.fileno(),size,access=mmap.ACCESS_READ) as literal:
        original_send=conn.send
        deadline=time.monotonic()+90
        def bounded_send(data):
            if data is literal:
                for offset in range(0,size,65536):
                    if time.monotonic()>deadline:raise ResourceBusy()
                    guard();original_send(literal[offset:offset+65536])
            else:original_send(data)
        conn.send=bounded_send
        conn.literal=literal
        try:
            guard()
            status,_=conn._simple_command("APPEND",mailbox,"(\\Seen)",imaplib.Time2Internaldate(time.time()))
            return status=="OK"
        finally:
            conn.literal=None
            conn.send=original_send
