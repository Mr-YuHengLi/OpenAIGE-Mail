#!/usr/bin/env python3
"""Openaige Webmail — multi-provider mail client.

Pure Python stdlib. Official, fixed IMAP/SMTP endpoints from mail_providers.
Login with mailbox address and password accepted by the mail provider.
Credentials are encrypted at rest (key file 0600); sessions are random tokens
stored hashed. No password or mail body is ever written to logs.
"""
import base64, email, email.policy, email.utils, gzip, hashlib, hmac, html
import imaplib, io, json, os, quopri, re, secrets, smtplib, sqlite3, ssl, sys
import threading, time, urllib.parse, urllib.request
from collections import deque
from datetime import datetime, timezone
import mail_providers as providers
import browser_workspace as workspace
import sys
from email.message import EmailMessage
from html.parser import HTMLParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DATA_DIR = os.path.abspath(os.environ.get("WEBMAIL_DATA", ".webmail-data"))
HTTP_PORT = int(os.environ.get("WEBMAIL_HTTP_PORT", "8917"))
HTTPS_PORT = int(os.environ.get("WEBMAIL_HTTPS_PORT", "8918"))
# Extra HTTP listener for the OPS panel upstream whitelist (ports 10000-59999).
# OPS site "webmail" proxies to this port; 8917/8918 stay as the direct entry.
OPS_HTTP_PORT = int(os.environ.get("WEBMAIL_OPS_HTTP_PORT", "0"))
DOMAIN = os.environ.get("WEBMAIL_DOMAIN", "webmail.example.test")
MAX_BODY = 25 * 1024 * 1024
SESSION_DAYS = 30
LIST_STALE = 90          # seconds before a cached list is refreshed in bg
PAGE_SIZE = 50

os.makedirs(DATA_DIR, exist_ok=True)
DB_PATH = os.path.join(DATA_DIR, "webmail.db")
KEY_PATH = os.path.join(DATA_DIR, "secret.key")
TLS_DIR = os.path.join(DATA_DIR, "tls")

# ---------------------------------------------------------------- crypto ---
def _load_key():
    if os.path.exists(KEY_PATH):
        with open(KEY_PATH, "rb") as f:
            return f.read()
    key = secrets.token_bytes(32)
    fd = os.open(KEY_PATH, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(key)
    return key

KEY = _load_key()

def encrypt(plain: str) -> str:
    data = plain.encode()
    nonce = secrets.token_bytes(16)
    stream = hashlib.shake_256(KEY + nonce).digest(len(data))
    ct = bytes(a ^ b for a, b in zip(data, stream))
    tag = hmac.new(KEY, nonce + ct, hashlib.sha256).digest()
    return base64.b64encode(nonce + tag + ct).decode()

def decrypt(token: str) -> str:
    raw = base64.b64decode(token)
    nonce, tag, ct = raw[:16], raw[16:48], raw[48:]
    if not hmac.compare_digest(tag, hmac.new(KEY, nonce + ct, hashlib.sha256).digest()):
        raise ValueError("bad credential blob")
    stream = hashlib.shake_256(KEY + nonce).digest(len(ct))
    return bytes(a ^ b for a, b in zip(ct, stream)).decode()

# -------------------------------------------------------------------- db ---
_db_lock = threading.Lock()
def db():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with _db_lock, db() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS credentials(
          email TEXT PRIMARY KEY, enc TEXT NOT NULL, display TEXT DEFAULT '');
        CREATE TABLE IF NOT EXISTS sessions(
          token_hash TEXT PRIMARY KEY, email TEXT NOT NULL, expires REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS cache(
          k TEXT PRIMARY KEY, v TEXT NOT NULL, ts REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS login_fails(
          k TEXT PRIMARY KEY, n INTEGER NOT NULL, until REAL NOT NULL);
        -- Legacy records stay byte-for-byte in their original Aliyun-only tables.
        CREATE TABLE IF NOT EXISTS provider_credentials(
          email TEXT PRIMARY KEY, provider TEXT NOT NULL CHECK(provider <> 'aliyun'), enc TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS provider_sessions(
          token_hash TEXT PRIMARY KEY, email TEXT NOT NULL, expires REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS mcp_account_pin(email TEXT PRIMARY KEY);
        CREATE TRIGGER IF NOT EXISTS wm_no_external_shadow BEFORE INSERT ON provider_credentials
          WHEN EXISTS (SELECT 1 FROM mcp_account_pin WHERE email=NEW.email) OR EXISTS (SELECT 1 FROM credentials WHERE email=NEW.email)
          BEGIN SELECT RAISE(ABORT,'mailbox binding conflict'); END;
        CREATE TRIGGER IF NOT EXISTS wm_no_legacy_shadow BEFORE INSERT ON credentials
          WHEN EXISTS (SELECT 1 FROM provider_credentials WHERE email=NEW.email)
          BEGIN SELECT RAISE(ABORT,'mailbox binding conflict'); END;
        CREATE TRIGGER IF NOT EXISTS wm_fixed_external BEFORE UPDATE OF email,provider ON provider_credentials
          WHEN NEW.email <> OLD.email OR NEW.provider <> OLD.provider
          BEGIN SELECT RAISE(ABORT,'mailbox binding conflict'); END;
        CREATE TRIGGER IF NOT EXISTS wm_fixed_legacy BEFORE UPDATE OF email ON credentials
          WHEN NEW.email <> OLD.email
          BEGIN SELECT RAISE(ABORT,'mailbox binding conflict'); END;
        """)

    with _db_lock, db() as c:
        workspace.init(c)
        c.execute("BEGIN IMMEDIATE")
        c.execute("DELETE FROM mcp_account_pin")
        for address in providers.PINNED:
            if c.execute("SELECT 1 FROM provider_credentials WHERE email=?",(address,)).fetchone():
                raise RuntimeError("MCP account is already bound to another provider")
            c.execute("INSERT INTO mcp_account_pin(email) VALUES(?)",(address,))

def cache_get(k):
    with db() as c:
        r = c.execute("SELECT v,ts FROM cache WHERE k=?", (k,)).fetchone()
    return (json.loads(r["v"]), r["ts"]) if r else (None, 0)

def cache_set(k, v):
    with _db_lock, db() as c:
        c.execute("INSERT OR REPLACE INTO cache(k,v,ts) VALUES(?,?,?)",
                  (k, json.dumps(v, ensure_ascii=False), time.time()))

def cache_del_prefix(prefix):
    with _db_lock, db() as c:
        c.execute("DELETE FROM cache WHERE substr(k,1,length(?))=?", (prefix, prefix))

# ------------------------------------------------------------------ imap ---
FOLDER_KEYS = ["inbox", "sent", "drafts", "trash"]
SPECIAL = {"inbox": ("\\Inbox", ["INBOX"]),
           "sent": ("\\Sent", ["Sent", "Sent Messages", "已发送", "已发送邮件", "Sent Items"]),
           "drafts": ("\\Drafts", ["Drafts", "草稿箱", "Draft"]),
           "trash": ("\\Trash", ["Trash", "Deleted Messages", "已删除", "Deleted Items", "垃圾箱"])}

class Mailbox:
    """One reused IMAP connection per account, serialized with a lock."""
    def __init__(self, email_addr, password, provider=providers.DEFAULT):
        self.email, self.password, self.provider = email_addr, password, provider
        self.lock = threading.RLock()
        self.conn = None
        self.folders = None

    def _connect(self):
        conn = providers.imap_login(self.provider, self.email, self.password, timeout=30)
        self.conn = conn
        self.folders = self._discover(conn)
        return conn

    def _discover(self, conn):
        found = {}
        try:
            typ, data = conn.list()
            if typ == "OK":
                for raw in data or []:
                    line = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw)
                    m = re.match(r'\(([^)]*)\)\s+"([^"]*)"\s+"?([^"]+)"?\s*$', line)
                    if not m:
                        continue
                    flags, name = m.group(1), m.group(3)
                    # Match localized RFC 3501 modified UTF-7 names but keep the original
                    # IMAP name for SELECT, APPEND and MOVE.
                    def decode_name(match):
                        token = match.group(1)
                        if not token:
                            return "&"
                        try:
                            return base64.b64decode(token.replace(",", "/") + "=" * (-len(token) % 4), validate=True).decode("utf-16-be")
                        except (ValueError, UnicodeError):
                            return match.group(0)
                    display_name = re.sub(r"&([A-Za-z0-9+,]*)-", decode_name, name)
                    for key, (special, _names) in SPECIAL.items():
                        if special.lower() in flags.lower():
                            found[key] = name
                    for key, (_s, names) in SPECIAL.items():
                        if display_name in names and key not in found:
                            found[key] = name
        except Exception:
            pass
        for key, (_s, names) in SPECIAL.items():
            found.setdefault(key, names[0])
        return found

    def run(self, fn):
        with self.lock:
            for attempt in (1, 2):
                try:
                    if self.conn is None:
                        self._connect()
                    else:
                        self.conn.noop()
                    return fn(self.conn, self.folders)
                except (imaplib.IMAP4.abort, OSError, ssl.SSLError):
                    self.conn = None
                    if attempt == 2:
                        raise
            raise RuntimeError("unreachable")

_boxes = {}
_boxes_lock = threading.Lock()
def provider_for(email_addr):
    """Authoritative immutable binding; never infer a provider from MX or user email."""
    with db() as c:
        rows = c.execute("SELECT 'aliyun' AS provider FROM credentials WHERE email=? "
                         "UNION ALL SELECT provider FROM provider_credentials WHERE email=?",
                         (email_addr, email_addr)).fetchall()
    if len(rows) == 1 and rows[0]["provider"] in providers.PROVIDERS:
        return rows[0]["provider"]
    if rows:
        raise ValueError("invalid mailbox binding")
    return None


def mailbox_for(email_addr):
    with _boxes_lock:
        if email_addr in _boxes:
            return _boxes[email_addr]
        with db() as c:
            rows = c.execute("SELECT 'aliyun' AS provider,enc FROM credentials WHERE email=? "
                             "UNION ALL SELECT provider,enc FROM provider_credentials WHERE email=?",
                             (email_addr,email_addr)).fetchall()
        if len(rows) != 1:
            return None
        row = rows[0]
        spec = providers.PROVIDERS.get(row["provider"])
        if not spec or not providers.permits(spec, email_addr, stored=spec.id):
            return None
        box = Mailbox(email_addr, decrypt(row["enc"]), spec.id)
        box.credential_fingerprint=workspace.digest(row["enc"])
        _boxes[email_addr] = box
        return box


def qname(name):
    return '"' + name.replace("\\", "\\\\").replace('"', '\\"') + '"'

def decode_hdr(value):
    if not value:
        return ""
    try:
        return str(email.header.make_header(email.header.decode_header(value)))
    except Exception:
        return value

def addr_str(value):
    if not value:
        return ""
    name, addr = email.utils.parseaddr(decode_hdr(value))
    return f"{name} <{addr}>" if name and addr else (addr or name or decode_hdr(value))

def parse_date(value):
    try:
        dt = email.utils.parsedate_to_datetime(value)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone().strftime("%Y-%m-%d %H:%M")
    except Exception:
        return value or ""

def fetch_headers(conn, folder_name, uids):
    if not uids:
        return []
    typ, data = conn.uid("FETCH", ",".join(str(u) for u in uids),
                         "(FLAGS INTERNALDATE BODY.PEEK[HEADER.FIELDS (FROM TO CC SUBJECT DATE)])")
    if typ != "OK":
        return []
    out = {}
    i = 0
    while i < len(data):
        item = data[i]
        if isinstance(item, tuple):
            meta = item[0].decode("utf-8", "replace")
            m = re.search(r"UID (\d+)", meta)
            if m:
                uid = int(m.group(1))
                flags = re.search(r"FLAGS \(([^)]*)\)", meta)
                msg = email.message_from_bytes(item[1], policy=email.policy.default)
                out[uid] = {
                    "uid": uid,
                    "from": addr_str(str(msg.get("From", ""))),
                    "to": addr_str(str(msg.get("To", ""))),
                    "cc": addr_str(str(msg.get("Cc", ""))),
                    "subject": decode_hdr(str(msg.get("Subject", ""))) or "(无主题)",
                    "date": parse_date(str(msg.get("Date", ""))),
                    "read": bool(flags and "\\Seen" in flags.group(1)),
                }
        i += 1
    return [out[u] for u in uids if u in out]

def _snippet(raw):
    try:
        text = quopri.decodestring(raw or b"").decode("utf-8", "replace")
    except Exception:
        text = (raw or b"").decode("utf-8", "replace")
    text = re.sub(r"(?is)<(script|style).*?</\1>", " ", text)
    text = re.sub(r"(?s)<[^>]+>", " ", text)
    text = html.unescape(text)
    text = re.sub(r"\s+", " ", text).strip()
    # Skip base64 blobs / boundary junk that leaked from multipart part 1.
    if len(text) > 40 and " " not in text[:40]:
        return ""
    return text[:90]

def enrich_headers(conn, msgs):
    """Best-effort: add has_attach + snippet. Never break the list."""
    if not msgs:
        return msgs
    try:
        uids = [m["uid"] for m in msgs]
        typ, data = conn.uid("FETCH", ",".join(str(u) for u in uids),
                             "(BODYSTRUCTURE BODY.PEEK[1]<0.700>)")
        if typ != "OK" or not data:
            return msgs
        by_uid = {m["uid"]: m for m in msgs}
        cur = None
        for item in data:
            if isinstance(item, tuple):
                meta = item[0] or b""
                m = re.search(rb"UID (\d+)", meta)
                if m:
                    cur = int(m.group(1))
                if cur in by_uid:
                    if b'"attachment"' in meta.lower():
                        by_uid[cur]["has_attach"] = True
                    if b"BODY[1]" in meta and not by_uid[cur].get("snippet"):
                        snip = _snippet(item[1])
                        if snip:
                            by_uid[cur]["snippet"] = snip
            elif isinstance(item, (bytes, bytearray)):
                m = re.search(rb"UID (\d+)", bytes(item))
                if m:
                    cur = int(m.group(1))
                if cur in by_uid and b'"attachment"' in bytes(item).lower():
                    by_uid[cur]["has_attach"] = True
    except Exception:
        pass
    for m in msgs:
        m.setdefault("has_attach", False)
        m.setdefault("snippet", "")
    return msgs

def imap_search_term(query):
    if not isinstance(query,str) or len(query)>256 or any(ord(c)<32 or 127<=ord(c)<=159 for c in query):
        raise ValueError("invalid search term")
    return ("\"" + query.replace("\\", "\\\\").replace('\"', '\\\"') + "\"").encode("utf-8")

def list_folder(box, key, page=1, query=""):
    term=imap_search_term(query) if query else None
    def work(conn, folders):
        conn.select(qname(folders[key]), readonly=True)
        if term:
            criteria=b"(OR OR OR FROM "+term+b" TO "+term+b" SUBJECT "+term+b" BODY "+term+b")"
            fallback=b"(OR FROM "+term+b" SUBJECT "+term+b")"
            if getattr(conn,"utf8_enabled",False):
                typ,data=conn.uid("SEARCH",None,criteria)
                if typ!="OK": typ,data=conn.uid("SEARCH",None,fallback)
            else:
                typ,data=conn.uid("SEARCH","CHARSET","UTF-8",criteria)
                if typ!="OK": typ,data=conn.uid("SEARCH","CHARSET","UTF-8",fallback)
                if typ!="OK" and query.isascii(): typ,data=conn.uid("SEARCH",None,fallback)
            if typ!="OK": raise ValueError("mailbox search not supported by provider")
        else:
            typ, data = conn.uid("SEARCH", None, "ALL")
        uids = [int(x) for x in (data[0].split() if data and data[0] else [])]
        uids.sort(reverse=True)
        total = len(uids)
        start = (page - 1) * PAGE_SIZE
        page_uids = uids[start:start + PAGE_SIZE]
        msgs = enrich_headers(conn, fetch_headers(conn, folders[key], page_uids))
        unread = None
        if key == "inbox" and not query:
            typ, data = conn.uid("SEARCH", None, "UNSEEN")
            unread = len(data[0].split()) if typ == "OK" and data and data[0] else 0
        return {"folder": key, "page": page, "total": total,
                "pages": max(1, (total + PAGE_SIZE - 1) // PAGE_SIZE),
                "unread": unread, "messages": msgs}
    return box.run(work)

def list_workspace_folder_page(box, key, page):
    """Read just the requested sequence range, allowing access to older pages."""
    def work(conn,folders):
        folder=folders[key]
        typ,counts=conn.select(qname(folder), readonly=True)
        if typ!="OK": raise ValueError("could not open folder")
        total=int(counts[0])
        end=total-(page-1)*PAGE_SIZE
        if end<1: messages=[]
        else:
            begin=max(1,end-PAGE_SIZE+1)
            typ,data=conn.fetch(f"{begin}:{end}","(UID)")
            if typ!="OK": raise ValueError("could not list folder page")
            ids=[]
            for row in data or []:
                found=re.search(rb"\bUID (\d+)\b",row) if isinstance(row,bytes) else None
                if found: ids.append(int(found[1]))
            if len(ids)>PAGE_SIZE: raise ValueError("invalid folder page")
            messages=enrich_headers(conn,fetch_headers(conn,folder,sorted(set(ids),reverse=True)))
        return {"folder":key,"page":page,"total":total,"pages":max(1,(total+PAGE_SIZE-1)//PAGE_SIZE),
                "unread":None,"messages":messages}
    return box.run(work)

def get_message(box, key, uid, peek=False):

    def work(conn, folders):
        conn.select(qname(folders[key]), readonly=peek)
        typ, data = conn.uid('FETCH', str(uid), '(BODY.PEEK[])' if peek or isinstance(box,workspace.ScopedMailbox) else '(RFC822)')
        if typ != 'OK' or not data or (not isinstance(data[0], tuple)):
            return None
        raw = data[0][1]
        if not peek:
            conn.uid('STORE', str(uid), '+FLAGS', '(\\Seen)')
        return raw
    raw = box.run(work)
    if raw is None:
        return None
    msg = email.message_from_bytes(raw, policy=email.policy.default)
    text, html_body, attachments = ('', '', [])
    idx = 0
    for part in msg.walk():
        idx += 1
        ctype = part.get_content_type()
        disp = str(part.get('Content-Disposition', ''))
        fname = part.get_filename()
        if fname or 'attachment' in disp:
            payload = part.get_payload(decode=True) or b''
            attachments.append({'idx': idx, 'filename': decode_hdr(fname or 'attachment'), 'contentType': ctype, 'size': len(payload), 'cid': (part.get('Content-ID') or '').strip('<>')})
        elif ctype == 'text/plain' and (not text):
            try:
                text = part.get_content()
            except Exception:
                text = (part.get_payload(decode=True) or b'').decode('utf-8', 'replace')
        elif ctype == 'text/html' and (not html_body):
            try:
                html_body = part.get_content()
            except Exception:
                html_body = (part.get_payload(decode=True) or b'').decode('utf-8', 'replace')
    return {'uid': uid, 'folder': key, 'from': addr_str(str(msg.get('From', ''))), 'to': addr_str(str(msg.get('To', ''))), 'cc': addr_str(str(msg.get('Cc', ''))), 'subject': decode_hdr(str(msg.get('Subject', ''))) or '(无主题)', 'date': parse_date(str(msg.get('Date', ''))), 'text': text, 'html': sanitize_html(html_body, key, uid) if html_body else '', 'attachments': attachments}

def get_attachment(box, key, uid, want_idx):
    def work(conn, folders):
        conn.select(qname(folders[key]), readonly=True)
        typ, data = conn.uid("FETCH", str(uid), "(RFC822)")
        if typ != "OK" or not data or not isinstance(data[0], tuple):
            return None
        return data[0][1]
    raw = box.run(work)
    if raw is None:
        return None
    msg = email.message_from_bytes(raw, policy=email.policy.default)
    idx = 0
    for part in msg.walk():
        idx += 1
        if idx == want_idx:
            return (decode_hdr(part.get_filename() or "attachment"),
                    part.get_content_type(),
                    part.get_payload(decode=True) or b"")
    return None

# ------------------------------------------------------------ html clean ---
DROP_TAGS = {"script", "style", "iframe", "form", "object", "embed", "link",
             "meta", "base", "title", "noscript", "svg", "math", "video", "audio"}
class Sanitizer(HTMLParser):
    def __init__(self, folder, uid):
        super().__init__(convert_charrefs=True)
        self.out, self.skip, self.folder, self.uid = [], 0, folder, uid
    def handle_starttag(self, tag, attrs):
        allowed = {'p','br','div','span','strong','b','em','i','u','s','del','blockquote','pre','code','h1','h2','h3','h4','h5','h6','ul','ol','li','table','thead','tbody','tfoot','tr','td','th','caption','hr','a','img','small','sub','sup','center'}
        if tag in DROP_TAGS:
            self.skip += 1
            return
        if self.skip or tag not in allowed:
            return
        keep = []
        for k, v in attrs:
            k, v = k.lower(), v or ''
            if k == 'href' and tag == 'a':
                # Only human-opened explicit external links, no forms or internal API links.
                if v == v.strip() and not any(ord(c) < 32 or ord(c) == 127 for c in v):
                    try:
                        u = urllib.parse.urlsplit(v)
                        if (u.scheme in ('http','https') and u.hostname and not u.username and not u.password) or (u.scheme == 'mailto' and u.path):
                            keep.extend([(k, v), ('target','_blank'), ('rel','noopener noreferrer')])
                    except ValueError:
                        pass
            elif k == 'src' and tag == 'img':
                if v.startswith('cid:'):
                    keep.append((k, f'/api/cid?folder={urllib.parse.quote(self.folder)}&uid={self.uid}&cid=' + urllib.parse.quote(v[4:], safe='')))
                elif re.match(r'^data:image/(png|jpeg|gif|webp|bmp|avif);base64,[A-Za-z0-9+/=\r\n]+$', v, re.I) and len(v) <= 2*1024*1024:
                    keep.append((k, v))
                # Never fetch a tracking pixel or an arbitrary URL from the server.
            elif k in ('alt','title','width','height','colspan','rowspan','align','bgcolor','color'):
                keep.append((k, v))
        attr = ''.join(f' {k}="{html.escape(v, quote=True)}"' for k, v in keep)
        self.out.append(f'<{tag}{attr}>')
    def handle_endtag(self, tag):
        if tag in DROP_TAGS:
            self.skip = max(0, self.skip - 1)
            return
        if not self.skip and tag in {'p','div','span','strong','b','em','i','u','s','del','blockquote','pre','code','h1','h2','h3','h4','h5','h6','ul','ol','li','table','thead','tbody','tfoot','tr','td','th','caption','a','small','sub','sup','center'}:
            self.out.append(f'</{tag}>')
    def handle_data(self, data):
        if not self.skip:
            self.out.append(html.escape(data))

def sanitize_html(raw, folder, uid):
    s = Sanitizer(folder, uid)
    try:
        s.feed(raw)
    except Exception:
        return ""
    return "".join(s.out)

# ------------------------------------------------------------- translate ---
def is_mostly_chinese(text):
    cjk = sum(1 for ch in text if "\u4e00" <= ch <= "\u9fff")
    letters = sum(1 for ch in text if ch.isalpha())
    return letters > 0 and cjk / letters > 0.3

def translate_text(text):
    """MyMemory free API; returns None on any failure (never fabricates)."""
    chunks, cur = [], ""
    for para in text.split("\n"):
        while len(para) > 450:
            chunks.append(para[:450]); para = para[450:]
        if len(cur) + len(para) + 1 > 450:
            chunks.append(cur); cur = para
        else:
            cur = cur + "\n" + para if cur else para
    if cur:
        chunks.append(cur)
    out = []
    for chunk in chunks[:40]:
        if not chunk.strip():
            out.append(chunk); continue
        qs = urllib.parse.urlencode({"q": chunk, "langpair": "en|zh-CN"})
        req = urllib.request.Request(
            "https://api.mymemory.translated.net/get?" + qs,
            headers={"User-Agent": "openaige-webmail/1.0"})
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
        translated = (data.get("responseData") or {}).get("translatedText", "")
        if not translated or "QUERY LENGTH LIMIT" in translated.upper() \
                or "INVALID" in translated.upper():
            return None
        out.append(translated)
    return "\n".join(out)

# ------------------------------------------------------------------ smtp ---
def build_message(sender, to, cc, subject, body, attachments):
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = to
    if cc:
        msg["Cc"] = cc
    msg["Subject"] = subject
    msg["Date"] = email.utils.formatdate(localtime=True)
    msg.set_content(body)
    for att in attachments or []:
        data = base64.b64decode(att["data"])
        maintype, _, subtype = (att.get("contentType") or "application/octet-stream").partition("/")
        msg.add_attachment(data, maintype=maintype or "application",
                           subtype=subtype or "octet-stream",
                           filename=att.get("filename") or "attachment")
    return msg

def send_mail(box, to, cc, subject, body, attachments):
    msg = build_message(box.email, to, cc, subject, body, attachments)
    with providers.smtp_login(box.provider, box.email, box.password, timeout=30) as s:
        if isinstance(box, workspace.ScopedMailbox): box.guard()
        s.send_message(msg)
    # Gmail has already saved an SMTP copy; avoid a duplicate IMAP APPEND.
    if providers.PROVIDERS[box.provider].sends_to_sent:
        return
    # Save a copy into Sent (best effort; the send already succeeded).
    try:
        def work(conn, folders):
            conn.append(qname(folders["sent"]), "(\\Seen)",
                        imaplib.Time2Internaldate(time.time()), msg.as_bytes())
        box.run(work)
    except Exception:
        pass

def save_draft(box, to, cc, subject, body, replace_uid=None):
    msg = build_message(box.email, to, cc, subject, body, [])
    def work(conn, folders):
        if replace_uid and isinstance(box,workspace.ScopedMailbox):
            conn.select(qname(folders["drafts"]))
            if not scoped_imap_cap(conn,"UIDPLUS"): raise ValueError("targeted deletion unavailable")
        typ, data = conn.append(qname(folders["drafts"]), "(\\Draft)",
                                imaplib.Time2Internaldate(time.time()), msg.as_bytes())
        if typ != "OK": raise ValueError("draft append not confirmed")
        new_uid = None
        append_validity=None
        receipt=(data or [])
        if isinstance(box,workspace.ScopedMailbox):
            _, extra=conn.response("APPENDUID")
            if extra and isinstance(extra[0],bytes) and re.fullmatch(rb"[0-9]+ [0-9]+",extra[0]):
                receipt=[b"APPENDUID "+extra[0]]
        if receipt and isinstance(receipt[0],bytes):
            m = re.search(rb"APPENDUID (\d+) (\d+)", receipt[0])
            if m: append_validity,new_uid=map(int,m.groups())
        if replace_uid and isinstance(box,workspace.ScopedMailbox):
            # The new draft already exists. With no trustworthy receipt, keep the old draft.
            if append_validity==box.expected[1] and new_uid!=replace_uid and new_uid and 1<=new_uid<=4294967295:
                scoped_delete_uids(conn,str(replace_uid))
        elif replace_uid:
            conn.select(qname(folders["drafts"]))
            conn.uid("STORE", str(replace_uid), "+FLAGS", "(\\Deleted)")
            conn.expunge()
        return new_uid
    return box.run(work)

def scoped_imap_cap(conn, capability):
    return capability in {v.decode("ascii", "replace").upper() if isinstance(v,bytes) else str(v).upper() for v in conn.capabilities}

def scoped_delete_uids(conn, uidset):
    if not scoped_imap_cap(conn,"UIDPLUS"): raise ValueError("targeted deletion unavailable")
    typ,_=conn.uid("STORE",uidset,"+FLAGS","(\\Deleted)")
    if typ!="OK": raise ValueError("mail deletion not confirmed")
    typ,_=conn.uid("EXPUNGE",uidset)
    if typ!="OK": raise ValueError("mail deletion not confirmed")

def move_messages(box, key, uids, dest_key=None, permanent=False):
    def work(conn, folders):
        conn.select(qname(folders[key]))
        uidset = ",".join(str(u) for u in uids)
        if isinstance(box,workspace.ScopedMailbox):
            if dest_key and not permanent and scoped_imap_cap(conn,"MOVE"):
                typ,_=conn.uid("MOVE",uidset,qname(folders[dest_key]))
                if typ!="OK": raise ValueError("mail move not confirmed")
                return
            if not scoped_imap_cap(conn,"UIDPLUS"): raise ValueError("targeted deletion unavailable")
            if dest_key and not permanent:
                typ,_=conn.uid("COPY",uidset,qname(folders[dest_key]))
                if typ!="OK": raise ValueError("mail copy not confirmed")
            scoped_delete_uids(conn,uidset)
            return
        if dest_key and not permanent:
            typ, _ = conn.uid("MOVE", uidset, qname(folders[dest_key]))
            if typ != "OK":  # fallback COPY + delete
                conn.uid("COPY", uidset, qname(folders[dest_key]))
                conn.uid("STORE", uidset, "+FLAGS", "(\\Deleted)")
                conn.expunge()
        else:
            conn.uid("STORE", uidset, "+FLAGS", "(\\Deleted)")
            conn.expunge()
    box.run(work)

def mark_messages(box, key, uids, read):
    def work(conn, folders):
        conn.select(qname(folders[key]))
        conn.uid("STORE", ",".join(str(u) for u in uids),
                 "+FLAGS" if read else "-FLAGS", "(\\Seen)")
    box.run(work)

# ------------------------------------------------------------------ auth ---
def verify_login(email_addr, password, provider=providers.DEFAULT):
    conn = providers.imap_login(provider, email_addr, password, timeout=12)
    try:
        # NetEase can require client identification before permitting mailbox access.
        if provider in ("netease163", "netease126"):
            typ, _ = conn.select("INBOX", readonly=True)
            if typ != "OK":
                raise imaplib.IMAP4.error("mailbox unavailable")
    finally:
        try:
            conn.logout()
        except Exception:
            pass
    # Authentication only; do not send, retrieve or store a test email.
    with providers.smtp_login(provider, email_addr, password, timeout=12):
        pass


class ProviderMismatch(Exception):
    pass


_login_gate_lock = threading.Lock()
_active_logins = set()
_recent_failures = deque(maxlen=40)


def reserve_login(email_addr):
    with _login_gate_lock:
        now = time.monotonic()
        while _recent_failures and _recent_failures[0] + 60 <= now:
            _recent_failures.popleft()
        if len(_recent_failures) == _recent_failures.maxlen:
            return max(1, int(_recent_failures[0] + 60 - now) + 1)
        if email_addr in _active_logins or len(_active_logins) >= 4:
            return 2
        _active_logins.add(email_addr)
        return 0


def release_login(email_addr, failed=False):
    with _login_gate_lock:
        if failed:
            _recent_failures.append(time.monotonic())
        _active_logins.discard(email_addr)


def accept_verified(email_addr, password, provider, admission=None):
    # CAS at the persistence boundary in addition to the preflight binding check.
    # Old server builds never see foreign passwords or their sessions (safe rollback).
    with _db_lock, db() as c:
        c.execute("BEGIN IMMEDIATE")
        ali = c.execute("SELECT enc FROM credentials WHERE email=?", (email_addr,)).fetchone()
        other = c.execute("SELECT provider,enc FROM provider_credentials WHERE email=?", (email_addr,)).fetchone()
        if ((ali and other) or (ali and provider != providers.DEFAULT)
                or (other and other["provider"] != provider)
                or providers.PINNED.get(email_addr, provider) != provider):
            raise ProviderMismatch()
        record = ali or other
        same_secret = record and hmac.compare_digest(decrypt(record["enc"]).encode(), password.encode())
        if not same_secret:
            enc = encrypt(password)
            if provider == providers.DEFAULT:
                c.execute("INSERT INTO credentials(email,enc) VALUES(?,?) "
                          "ON CONFLICT(email) DO UPDATE SET enc=excluded.enc", (email_addr, enc))
            elif other:
                c.execute("UPDATE provider_credentials SET enc=? WHERE email=? AND provider=?",
                          (enc, email_addr, provider))
            else:
                c.execute("INSERT INTO provider_credentials(email,provider,enc) VALUES(?,?,?)",
                          (email_addr, provider, enc))
            if record:
                c.execute("DELETE FROM sessions WHERE email=?", (email_addr,))
                c.execute("DELETE FROM provider_sessions WHERE email=?", (email_addr,))
        if admission is not None:
            workspace.admit(c,admission,email_addr,provider)
            return None
        # Old office OAuth grants bind to the ciphertext; do not rewrite on unchanged login.
        token = secrets.token_urlsafe(32)
        args = (hashlib.sha256(token.encode()).hexdigest(), email_addr, time.time()+SESSION_DAYS*86400)
        if provider == providers.DEFAULT:
            c.execute("INSERT INTO sessions(token_hash,email,expires) VALUES(?,?,?)", args)
        else:
            c.execute("INSERT INTO provider_sessions(token_hash,email,expires) VALUES(?,?,?)", args)
    return token


def login_locked(key):
    with db() as c:
        r = c.execute("SELECT n,until FROM login_fails WHERE k=?", (key,)).fetchone()
    return bool(r and r["until"] > time.time())

def login_fail(key):
    with _db_lock, db() as c:
        r = c.execute("SELECT n FROM login_fails WHERE k=?", (key,)).fetchone()
        n = (r["n"] + 1) if r else 1
        until = time.time() + 600 if n >= 5 else 0
        if n >= 5:
            n = 0
        c.execute("INSERT OR REPLACE INTO login_fails(k,n,until) VALUES(?,?,?)", (key, n, until))

def login_ok(key):
    with _db_lock, db() as c:
        c.execute("DELETE FROM login_fails WHERE k=?", (key,))

def session_token(handler):
    values = re.findall(r"(?:^|;\s*)wm_session=([A-Za-z0-9_-]+)(?=;|$)",handler.headers.get("Cookie",""))
    return values[0] if len(values)==1 else None

def session_email(handler):
    cookie = handler.headers.get("Cookie", "")
    values = re.findall(r"(?:^|;\s*)wm_session=([A-Za-z0-9_-]+)(?=;|$)", cookie)
    if len(values) != 1:
        return None
    th = hashlib.sha256(values[0].encode()).hexdigest()
    with db() as c:
        rows = c.execute("SELECT email,expires FROM sessions WHERE token_hash=? UNION ALL "
                         "SELECT email,expires FROM provider_sessions WHERE token_hash=?", (th, th)).fetchall()
    if len(rows) != 1 or rows[0]["expires"] < time.time():
        return None
    return rows[0]["email"]


def cert_ready():
    return os.path.exists(os.path.join(TLS_DIR, "fullchain.pem")) and \
           os.path.exists(os.path.join(TLS_DIR, "privkey.pem"))

with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "webmail.html"), encoding="utf-8") as _html:
    INDEX_HTML = _html.read()

# --------------------------------------------------------------- handler ---
class Handler(BaseHTTPRequestHandler):
    server_version = "webmail"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # path only, never query/credentials
        sys.stderr.write("%s %s %s\n" % (self.client_address[0], self.command,
                                         self.path.split("?")[0]))

    @property
    def is_https(self):
        return isinstance(self.connection, ssl.SSLSocket) or \
            (self.client_address[0] in ("127.0.0.1", "::1")
             and self.headers.get("X-Forwarded-Proto") == "https")

    def send_bytes(self, code, body, ctype, extra=None, cache=None):
        record=getattr(self,"workspace_record",None)
        if record and 200 <= code < 300:
            if not workspace.current(sys.modules[__name__],record):
                code,body,ctype,extra,cache=409,b'{"error":"workspace_changed"}',"application/json",None,"no-store"
        if isinstance(body, str):
            body = body.encode()
        headers = {
            "Content-Type": ctype,
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "X-Frame-Options": "DENY",
            "Content-Security-Policy": "default-src 'self'; img-src 'self' data:; "
                "style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; "
                "frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
        }
        if self.is_https:
            headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        if cache:
            headers["Cache-Control"] = cache
        if extra:
            headers.update(extra)
        if not getattr(self, "no_response_compression", False) and len(body) > 1024 and "gzip" in self.headers.get("Accept-Encoding", "") \
                and ctype.startswith(("text/", "application/json")):
            body = gzip.compress(body, 6)
            headers["Content-Encoding"] = "gzip"
            headers["Vary"] = "Accept-Encoding"
        headers["Content-Length"] = str(len(body))
        self.send_response(code)
        if self.close_connection and "Connection" not in headers: headers["Connection"]="close"
        for k, v in headers.items():
            if k == "Set-Cookie" and isinstance(v,list):
                for cookie in v: self.send_header(k,cookie)
            else: self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def send_json(self, code, obj, extra=None):
        self.send_bytes(code, json.dumps(obj, ensure_ascii=False),
                        "application/json; charset=utf-8", extra, "no-store")

    def read_json(self):
        if self.headers.get('Content-Type', '').split(';', 1)[0].strip().lower() != 'application/json':
            raise ValueError('请求必须是 JSON')
        length = int(self.headers.get('Content-Length') or 0)
        if length < 0 or length > MAX_BODY:
            raise ValueError('请求过大或长度无效')
        raw = self.rfile.read(length) if length else b'{}'
        obj = json.loads(raw.decode('utf-8'))
        if not isinstance(obj, dict):
            raise ValueError('请求必须是 JSON 对象')
        return obj

    def require_auth(self):
        selected = workspace.selected(sys.modules[__name__], self)
        if selected is not None:
            status, record = selected
            if status != 200:
                self.send_json(status, {"error":"workspace_member_required"})
                return None
            box = mailbox_for(record[2])
            if not box or box.credential_fingerprint!=record[3] or not workspace.current(sys.modules[__name__],record):
                self.send_json(409, {"error":"workspace_changed"})
                return None
            self.workspace_record=record
            return record[2], workspace.ScopedMailbox(sys.modules[__name__], self, box, record)
        email_addr = session_email(self)
        if not email_addr:
            self.send_json(401, {"error": "未登录"})
            return None
        box = mailbox_for(email_addr)
        if not box:
            self.send_json(401, {"error": "未登录"})
            return None
        return email_addr, box

    def do_GET(self):
        self.workspace_record=None
        parsed = urllib.parse.urlparse(self.path)
        path, qs = (parsed.path, urllib.parse.parse_qs(parsed.query))
        if cert_ready() and (not self.is_https) and (self.headers.get('Host', '').split(':')[0] == DOMAIN):
            self.send_bytes(308, b'', 'text/plain', {'Location': f'https://{DOMAIN}{self.path}'})
            return
        try:
            if path in ('/', '/index.html'):
                self.send_bytes(200, INDEX_HTML, 'text/html; charset=utf-8', cache='no-cache')
            elif path == '/api/workspace':
                workspace.info(sys.modules[__name__],self,workspace.auth_cookie(self))
            elif path == '/api/workspace/inbox':
                workspace.inbox(sys.modules[__name__],self,qs)
            elif path == '/api/providers':
                self.send_json(200, providers.registry())
            elif path == '/api/me':
                email_addr = session_email(self)
                self.send_json(200, {'email': email_addr, 'https': cert_ready(),
                                     'provider': provider_for(email_addr) if email_addr else None})
            elif path == '/api/list':
                self.api_list(qs)
            elif path == '/api/message':
                self.api_message(qs)
            elif path == '/api/attachment':
                self.api_attachment(qs, inline=False)
            elif path == '/api/cid':
                self.api_cid(qs)
            elif path == '/api/img':
                self.api_img(qs)
            elif path == '/healthz':
                self.send_bytes(200, b'ok', 'text/plain')
            else:
                self.send_json(404, {'error': 'not found'})
        except (BrokenPipeError, ConnectionResetError):
            pass
        except (ValueError, TypeError, KeyError):
            self.send_json(400, {'error': '请求格式错误'})
        except Exception:
            self.send_json(500, {'error': '邮件服务暂时不可用，请稍后重试'})

    def do_HEAD(self):
        self.do_GET()

    def do_POST(self):
        self.close_connection=True # Unread or rejected request bodies cannot reach a subsequent request.
        self.workspace_record=None
        path = urllib.parse.urlparse(self.path).path
        origin = self.headers.get('Origin')
        if self.headers.get('Sec-Fetch-Site') == 'cross-site' or (origin and origin != 'https://' + DOMAIN):
            return self.send_json(403, {'error': '拒绝跨站请求'})
        try:
            if path == '/api/login':
                raw=workspace.auth_cookie(self)
                if raw:
                    with db() as c:
                        if workspace.state(c,raw): return self.send_json(409,{'error':'active_workspace_use_add_or_logout'})
                self.api_login()
            elif path == '/api/workspace/start':
                workspace.start(sys.modules[__name__],self)
            elif path == '/api/workspace/add':
                _, admission = workspace.add_check(sys.modules[__name__],self)
                if admission: self.api_login(admission)
            elif path == '/api/workspace/remove':
                workspace.remove(sys.modules[__name__],self)
            elif path == '/api/logout':
                self.api_logout()
            elif path == '/api/send':
                self.api_send()
            elif path == '/api/draft':
                self.api_draft()
            elif path == '/api/action':
                self.api_action()
            elif path == '/api/translate':
                self.api_translate()
            else:
                self.send_json(404, {'error': 'not found'})
        except (BrokenPipeError, ConnectionResetError):
            pass
        except (ValueError, TypeError, KeyError):
            self.send_json(400, {'error': '请求格式错误'})
        except Exception:
            self.send_json(500, {'error': '邮件服务暂时不可用，请稍后重试'})

    # --- endpoints ---
    def api_login(self, admission=None):
        if not self.is_https:
            self.close_connection = True
            return self.send_json(403, {"error": "请使用 HTTPS 登录"})
        size = int(self.headers.get("Content-Length") or 0)
        if size < 0 or size > 8192:
            self.close_connection = True
            return self.send_json(413, {"error": "登录请求过大"})
        data = self.read_json()
        if set(data) - {"email", "password", "provider"}:
            return self.send_json(400, {"error": "仅接受邮箱类型、邮箱账号和登录凭据"})
        pid = data["provider"] if "provider" in data else providers.DEFAULT
        if not isinstance(pid, str) or pid not in providers.PROVIDERS:
            return self.send_json(400, {"error": "不支持的邮箱类型"})
        p = providers.PROVIDERS[pid]
        if not p.enabled:
            return self.send_json(400, {"error": p.hint, "code": "oauth_unavailable"})
        email_addr = data.get("email")
        password = data.get("password")
        if isinstance(email_addr, str):
            email_addr = email_addr.strip().lower()
        label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
        if (not isinstance(email_addr, str) or len(email_addr) > 254
                or not re.fullmatch(r"[^@\s\x00-\x1f\x7f]{1,64}@"+label+r"(?:\."+label+r")+", email_addr)
                or not isinstance(password, str) or not 1 <= len(password) <= 1024
                or any(ch in password for ch in "\0\r\n")):
            return self.send_json(400, {"error": "请输入有效的邮箱账号和登录凭据"})
        # Google displays app passwords in groups of four; accept its presentation
        # form without trimming or modifying any other provider's passwords.
        if pid == "gmail" and re.fullmatch(r"[a-zA-Z0-9]{4}(?: [a-zA-Z0-9]{4}){3}", password):
            password = password.replace(" ", "")
        key = f"{self.client_address[0]}|{email_addr}"
        if login_locked(key):
            return self.send_json(429, {"error": "尝试过于频繁，请稍后重试"})
        wait = reserve_login(email_addr)
        if wait:
            return self.send_json(429, {"error": "登录繁忙，请稍后再试"}, {"Retry-After": str(wait)})
        failed = False
        try:
            if not providers.permits(p, email_addr, stored=provider_for(email_addr)):
                raise ProviderMismatch()
            if admission:
                workspace.preflight_admission(sys.modules[__name__],admission,email_addr)
            verify_login(email_addr, password, pid)
            token = accept_verified(email_addr, password, pid, admission)
            login_ok(key)
            with _boxes_lock:
                _boxes.pop(email_addr, None)
            cache_del_prefix(email_addr + "|")
        except workspace.WorkspaceLimit:
            return self.send_json(400,{"error":"workspace_full","member_limit":workspace.MAX_MEMBERS})
        except (ssl.SSLError, OSError, imaplib.IMAP4.abort, smtplib.SMTPServerDisconnected,
                smtplib.SMTPNotSupportedError) as err:
            # SMTPException inherits OSError. SMTPAuthenticationError is handled below
            # by classifying it before deciding whether credentials were rejected.
            if isinstance(err, smtplib.SMTPAuthenticationError) and 500 <= err.smtp_code < 600:
                failed = True
                login_fail(key)
                return self.send_json(401, {"error": "邮箱类型、账号或登录凭据不匹配"})
            failed = True
            return self.send_json(503, {"error": "暂时无法安全连接到该邮箱服务商，请稍后再试"})
        except (imaplib.IMAP4.error, ProviderMismatch, UnicodeError):
            failed = True
            login_fail(key)
            return self.send_json(401, {"error": "邮箱类型、账号或登录凭据不匹配"})
        finally:
            release_login(email_addr, failed)
        if admission:
            return workspace.info(sys.modules[__name__], self, admission[0])
        cookie = (f"wm_session={token}; Path=/; HttpOnly; SameSite=Lax; "
                  f"Max-Age={SESSION_DAYS * 86400}; Secure")
        self.send_json(200, {"ok": True, "email": email_addr, "provider": pid}, {"Set-Cookie": cookie})

    def api_logout(self):
        raw=workspace.auth_cookie(self)
        if raw and not workspace.mutation(sys.modules[__name__], self, raw):
            return self.send_json(403, {"error":"workspace_csrf"})
        if raw:
            with _db_lock, db() as c:
                c.execute("DELETE FROM browser_members WHERE wid=?", (workspace.digest(raw),))
                c.execute("DELETE FROM browser_workspaces WHERE wid=?", (workspace.digest(raw),))
        cookie = self.headers.get("Cookie", "")
        m = re.search(r"wm_session=([A-Za-z0-9_\-]+)", cookie)
        if m:
            th = hashlib.sha256(m.group(1).encode()).hexdigest()
            with _db_lock, db() as c:
                c.execute("DELETE FROM sessions WHERE token_hash=?", (th,))
                c.execute("DELETE FROM provider_sessions WHERE token_hash=?", (th,))
        self.send_json(200, {"ok": True},
                       {"Set-Cookie": [workspace.CLEARED_COOKIE,workspace.CLEARED_LEGACY] if raw else workspace.CLEARED_LEGACY})

    def api_list(self, qs):
        auth = self.require_auth()
        if not auth:
            return
        email_addr, box = auth
        key = qs.get("folder", ["inbox"])[0]
        if key not in FOLDER_KEYS:
            return self.send_json(400, {"error": "bad folder"})
        page = max(1, int(qs.get("page", ["1"])[0]))
        raw_query=qs.get("q", [""])[0]
        if raw_query: imap_search_term(raw_query)
        query=raw_query.strip()
        force = qs.get("force", ["0"])[0] == "1"
        ck = f"{email_addr}|list|{key}|{page}|{query}"
        cached, ts = (None, 0) if isinstance(box, workspace.ScopedMailbox) else cache_get(ck)
        if cached and not force:
            cached["stale"] = time.time() - ts > LIST_STALE
            return self.send_json(200, cached)
        result = list_workspace_folder_page(box,key,page) if isinstance(box,workspace.ScopedMailbox) and not query else list_folder(box, key, page, query)
        if isinstance(box, workspace.ScopedMailbox):
            for row in result["messages"]: row["uid_validity"] = box.validity
            result["uid_validity"] = box.validity
        else: cache_set(ck, result)
        result["stale"] = False
        self.send_json(200, result)

    def api_message(self, qs):
        auth = self.require_auth()
        if not auth:
            return
        email_addr, box = auth
        key = qs.get('folder', ['inbox'])[0]
        uid = int(qs.get('uid', ['0'])[0])
        if key not in FOLDER_KEYS or not uid:
            return self.send_json(400, {'error': 'bad request'})
        if isinstance(box, workspace.ScopedMailbox): box.expect(key, qs.get('uid_validity',[None])[0])
        peek = qs.get('peek', ['0'])[0] == '1'
        ck = f'{email_addr}|msgv2|{key}|{uid}'
        cached, _ts = (None, 0) if isinstance(box, workspace.ScopedMailbox) else cache_get(ck)
        if cached:
            if not peek:
                threading.Thread(target=lambda: mark_messages(box, key, [uid], True), daemon=True).start()
            return self.send_json(200, cached)
        msg = get_message(box, key, uid, peek=peek)
        if not msg:
            return self.send_json(404, {'error': '邮件不存在'})
        if not isinstance(box, workspace.ScopedMailbox) and len(json.dumps(msg)) < 1500000:
            cache_set(ck, msg)
        if not peek:
            cache_del_prefix(f'{email_addr}|list|{key}|')
        self.send_json(200, msg)

    def api_attachment(self, qs, inline):
        auth = self.require_auth()
        if not auth:
            return
        _email, box = auth
        key = qs.get('folder', ['inbox'])[0]
        uid, idx = (int(qs.get('uid', ['0'])[0]), int(qs.get('idx', ['0'])[0]))
        if isinstance(box, workspace.ScopedMailbox): box.expect(key, qs.get('uid_validity',[None])[0])
        got = get_attachment(box, key, uid, idx)
        if not got:
            return self.send_json(404, {'error': '附件不存在'})
        fname, ctype, data = got
        safe_inline = ctype in ('image/png', 'image/jpeg', 'image/gif', 'image/webp', 'image/bmp', 'image/avif')
        if inline and not safe_inline:
            return self.send_json(415, {'error': '不支持内联预览此附件，请下载查看'})
        disp = 'inline' if inline else 'attachment'
        self.send_bytes(200, data, ctype or 'application/octet-stream', {'Content-Disposition': f"{disp}; filename*=UTF-8''{urllib.parse.quote(fname)}"}, cache='private, no-store')

    def api_cid(self, qs):
        auth = self.require_auth()
        if not auth:
            return
        email_addr, box = auth
        key = qs.get('folder', ['inbox'])[0]
        uid, cid = (int(qs.get('uid', ['0'])[0]), qs.get('cid', [''])[0])
        ck = f'{email_addr}|msgv2|{key}|{uid}'
        if isinstance(box, workspace.ScopedMailbox): box.expect(key, qs.get('uid_validity',[None])[0])
        cached, _ = (None,0) if isinstance(box, workspace.ScopedMailbox) else cache_get(ck)
        msg = cached or get_message(box, key, uid, peek=True)
        for att in (msg or {}).get('attachments', []):
            if att.get('cid') == cid:
                qs2 = {'folder': [key], 'uid': [str(uid)], 'idx': [str(att['idx'])], 'uid_validity':qs.get('uid_validity',[None])}
                return self.api_attachment(qs2, inline=True)
        self.send_json(404, {'error': '图片不存在'})

    def api_img(self, qs):
        if not self.require_auth():
            return
        return self.send_json(403, {'error': '为保护邮箱隐私，已禁止自动加载远程图片；原邮件不受影响'})

    def api_send(self):
        auth = self.require_auth()
        if not auth:
            return
        email_addr, box = auth
        data = self.read_json()
        to = (data.get("to") or "").strip()
        if not to:
            return self.send_json(400, {"error": "请填写收件人"})
        if isinstance(box, workspace.ScopedMailbox):
            if data.get("draftUid") is not None:
                if type(data["draftUid"])!=int or not 1<=data["draftUid"]<=4294967295: raise ValueError("invalid draft UID")
                box.expect("drafts",data.get("uid_validity"))
                box.check_folder()
            box.guard()
        send_mail(box, to, (data.get("cc") or "").strip(),
                  data.get("subject") or "", data.get("body") or "",
                  data.get("attachments") or [])
        self.workspace_record=None # SMTP already succeeded; never report false failure and invite duplicate sends.
        if data.get("draftUid"):
            try:
                move_messages(box, "drafts", [int(data["draftUid"])], permanent=True)
            except Exception:
                pass
        cache_del_prefix(f"{email_addr}|list|")
        self.send_json(200, {"ok": True})

    def api_draft(self):
        auth = self.require_auth()
        if not auth:
            return
        email_addr, box = auth
        data = self.read_json()
        if isinstance(box, workspace.ScopedMailbox):
            if data.get("draftUid") is not None:
                if type(data["draftUid"])!=int or not 1<=data["draftUid"]<=4294967295: raise ValueError("invalid draft UID")
                box.expect("drafts",data.get("uid_validity"))
            box.guard()
        uid = save_draft(box, (data.get("to") or "").strip(),
                         (data.get("cc") or "").strip(), data.get("subject") or "",
                         data.get("body") or "",
                         int(data["draftUid"]) if data.get("draftUid") else None)
        cache_del_prefix(f"{email_addr}|list|drafts|")
        self.send_json(200, {"ok": True, "uid": uid})

    def api_action(self):
        auth = self.require_auth()
        if not auth:
            return
        email_addr, box = auth
        data = self.read_json()
        key, action = (data.get('folder'), data.get('action'))
        raw_uids=data.get("uids")
        if isinstance(box,workspace.ScopedMailbox) and (not isinstance(raw_uids,list) or not 1<=len(raw_uids)<=100 or
                any(type(uid)!=int or not 1<=uid<=4294967295 for uid in raw_uids)):
            return self.send_json(400,{"error":"invalid_uids"})
        uids = [int(u) for u in raw_uids or []]
        if key not in FOLDER_KEYS or not uids:
            return self.send_json(400, {'error': 'bad request'})
        if isinstance(box, workspace.ScopedMailbox): box.expect('drafts' if action=='delete_draft' else key, data.get('uid_validity'))
        if action == 'read':
            mark_messages(box, key, uids, True)
        elif action == 'unread':
            mark_messages(box, key, uids, False)
        elif action == 'trash':
            move_messages(box, key, uids, dest_key='trash')
        elif action == 'restore':
            move_messages(box, key, uids, dest_key='inbox')
        elif action == 'delete':
            if key != 'trash':
                return self.send_json(400, {'error': '只能在回收站彻底删除'})
            move_messages(box, key, uids, permanent=True)
        elif action == 'delete_draft':
            move_messages(box, 'drafts', uids, permanent=True)
        else:
            return self.send_json(400, {'error': 'bad action'})
        cache_del_prefix(f'{email_addr}|list|')
        for u in uids:
            cache_del_prefix(f'{email_addr}|msgv2|{key}|{u}')
        self.send_json(200, {'ok': True})

    def api_translate(self):
        auth = self.require_auth()
        if not auth:
            return
        email_addr, _box = auth
        data = self.read_json()
        key, uid = (data.get('folder'), int(data.get('uid') or 0))
        if isinstance(_box, workspace.ScopedMailbox):
            _box.expect(key,data.get('uid_validity')); _box.check_folder()
        ck = f'{email_addr}|zh|{key}|{uid}'
        if isinstance(_box,workspace.ScopedMailbox):
            ck = f'{email_addr}|workspace-zh|{key}|{_box.expected[1]}|{uid}|{workspace.digest(str(data.get("text","")))}'
        cached, _ = cache_get(ck)
        if cached:
            return self.send_json(200, cached)
        text = data.get('text') or ''
        if not text.strip():
            return self.send_json(400, {'error': '没有可翻译的正文'})
        if is_mostly_chinese(text):
            return self.send_json(200, {'translated': None, 'note': '原文已是中文'})
        if data.get('confirmExternal') is not True:
            return self.send_json(403, {'error': '翻译需要明确同意将正文发送给外部翻译服务'})
        if os.environ.get('WEBMAIL_EXTERNAL_TRANSLATION') != '1':
            return self.send_json(403, {'error': 'external translation disabled'})
        try:
            translated = translate_text(text[:20000])
        except Exception:
            translated = None
        if translated is None:
            return self.send_json(200, {'translated': None, 'note': '翻译服务暂时不可用，已显示原文'})
        result = {'translated': translated}
        cache_set(ck, result)
        self.send_json(200, result)

def main():
    init_db()
    http = ThreadingHTTPServer(("127.0.0.1", HTTP_PORT), Handler)
    threading.Thread(target=http.serve_forever, daemon=True).start()
    print(f"webmail http 127.0.0.1:{HTTP_PORT}", flush=True)
    if OPS_HTTP_PORT and OPS_HTTP_PORT != HTTP_PORT:
        ops_http = ThreadingHTTPServer(("127.0.0.1", OPS_HTTP_PORT), Handler)
        threading.Thread(target=ops_http.serve_forever, daemon=True).start()
        print(f"webmail ops http 127.0.0.1:{OPS_HTTP_PORT}", flush=True)
    if cert_ready():
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(os.path.join(TLS_DIR, "fullchain.pem"),
                            os.path.join(TLS_DIR, "privkey.pem"))
        https = ThreadingHTTPServer(("127.0.0.1", HTTPS_PORT), Handler)
        https.socket = ctx.wrap_socket(https.socket, server_side=True)
        print(f"webmail https 127.0.0.1:{HTTPS_PORT}", flush=True)
        https.serve_forever()
    else:
        print("webmail: no TLS cert yet, https listener off", flush=True)
        threading.Event().wait()

def _attach_mail_mcp():
    # Independent pilot; only the dedicated office mailbox can authorize.
    from mail_mcp import Adapter
    if not providers.PINNED:
        return
    adapter = Adapter(sys.modules[__name__], allowed_accounts=set(providers.PINNED))
    old_get, old_post = Handler.do_GET, Handler.do_POST
    def get(handler):
        parsed = urllib.parse.urlparse(handler.path)
        if parsed.path == "/mail-oauth/authorize":
            if len(handler.path) > 8192:
                handler.send_json(414, {"error": "invalid_request"})
                return
            try:
                params = urllib.parse.parse_qs(parsed.query, keep_blank_values=True, max_num_fields=20)
            except ValueError:
                handler.send_json(400, {"error": "invalid_request"})
                return
        else:
            params = None
        if not adapter.dispatch(handler, parsed.path, params):
            old_get(handler)
    def post(handler):
        if not adapter.dispatch(handler, urllib.parse.urlparse(handler.path).path):
            old_post(handler)
    Handler.do_GET, Handler.do_POST = get, post

def _attach_workspace_mail_mcp():
    if os.environ.get("WORKSPACE_MAIL_MCP_ENABLED") != "1":
        return None
    from mail_workspace_mcp import attach
    return attach(sys.modules[__name__])


if __name__ == "__main__":
    _attach_mail_mcp()
    _attach_workspace_mail_mcp()
    main()
