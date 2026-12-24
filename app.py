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
from mail_cache import SecureMailCache
import mail_folders
import mail_parts
import mail_reply_headers
import mail_drafts
from email.errors import NonASCIILocalPartDefect
import local_translation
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
_local_translation = local_translation.LocalTranslation()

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

_cache_store = SecureMailCache(db, KEY)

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
    _cache_store.prepare()

def cache_get(k):
    return _cache_store.get(k)

def cache_set(k, v):
    _cache_store.set(k, v)

def cache_del_prefix(prefix):
    _cache_store.delete_prefix(prefix)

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
        return mail_folders.discover(conn, self.email, self.provider, SPECIAL)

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


def readable_folder(box, key):
    return key in FOLDER_KEYS or (isinstance(box, workspace.ScopedMailbox) and mail_folders.custom_key(key))


def qname(name):
    quoted = '"' + name.replace("\\", "\\\\").replace('"', '\\"') + '"'
    return quoted if quoted.isascii() else quoted.encode("utf-8")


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
                         "(UID FLAGS INTERNALDATE BODY.PEEK[HEADER.FIELDS (FROM TO CC SUBJECT DATE)])")
    if typ != "OK":
        return []
    out = {}
    wanted = set(uids)
    for i, item in enumerate(data or []):
        if not isinstance(item, tuple) or len(item) != 2 or not isinstance(item[0], bytes):
            continue
        # imaplib splits a literal from the trailing fields of the same FETCH.
        # Never attach a separate unsolicited sequence response to this header.
        meta = item[0]
        tail = data[i + 1] if i + 1 < len(data) else None
        if isinstance(tail, bytes) and tail.startswith((b" ", b"\t", b")")):
            meta += tail
        ids = re.findall(rb"\bUID (\d+)\b", meta, re.I)
        if len(ids) != 1 or int(ids[0]) not in wanted:
            continue
        uid = int(ids[0])
        flags = re.search(rb"\bFLAGS \(([^)]*)\)", meta, re.I)
        msg = email.message_from_bytes(item[1], policy=email.policy.default)
        out[uid] = {
            "uid": uid,
            "from": addr_str(str(msg.get("From", ""))),
            "to": addr_str(str(msg.get("To", ""))),
            "cc": addr_str(str(msg.get("Cc", ""))),
            "subject": decode_hdr(str(msg.get("Subject", ""))) or "(无主题)",
            "date": parse_date(str(msg.get("Date", ""))),
            "read": bool(flags and b"\\seen" in flags.group(1).lower().split()),
        }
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
        window = getattr(box, "history_window", None)
        if window:
            uids = window.search(folders[key], uids)
        total = len(uids)
        start = (page - 1) * PAGE_SIZE
        page_uids = uids[start:start + PAGE_SIZE]
        msgs = fetch_headers(conn, folders[key], page_uids)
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
        window=getattr(box,"history_window",None)
        end=total-(page-1)*PAGE_SIZE
        if window:
            total,ids=window.page(conn,folder,total,page,PAGE_SIZE)
            messages=fetch_headers(conn,folder,ids)
        elif end<1: messages=[]
        else:
            begin=max(1,end-PAGE_SIZE+1)
            typ,data=conn.fetch(f"{begin}:{end}","(UID)")
            if typ!="OK": raise ValueError("could not list folder page")
            ids=[]
            for row in data or []:
                found=re.search(rb"\bUID (\d+)\b",row) if isinstance(row,bytes) else None
                if found: ids.append(int(found[1]))
            if len(ids)>PAGE_SIZE: raise ValueError("invalid folder page")
            messages=fetch_headers(conn,folder,sorted(set(ids),reverse=True))
        return {"folder":key,"page":page,"total":total,"pages":max(1,(total+PAGE_SIZE-1)//PAGE_SIZE),
                "unread":None,"messages":messages}
    return box.run(work)

def get_message(box, key, uid, peek=False):
    readonly = peek or key not in FOLDER_KEYS
    def work(conn, folders):
        typ, _ = conn.select(qname(folders[key]), readonly=readonly)
        if typ != "OK": return None
        part = mail_parts.read_message(conn, uid, guard=getattr(box, "guard", None))
        if (part is not None and key=="drafts" and isinstance(box,workspace.ScopedMailbox)
                and not part.get("reply_headers_incomplete") and not part.get("body_compatibility")):
            part["editable_draft"]=mail_drafts.read(box,conn,folders,uid,part)
        if part is not None and _local_translation.enabled and isinstance(box, workspace.ScopedMailbox):
            box.local_translation_wire = folders[key]
        if part is not None and not readonly:
            conn.uid("STORE", str(uid), "+FLAGS", "(\\Seen)")
        return part
    part = box.run(work)
    if part is None: return None
    msg=part["headers"]
    reply_fields=mail_reply_headers.read_fields(msg,False)
    if part.get("reply_headers_incomplete"):
        # No inferred Reply-To or thread ID in an incomplete header snapshot.
        reply_fields.update(replyToAddresses=[], messageId="", inReplyTo="", references=[])
    if key=="drafts":reply_fields.pop("bcc",None)
    return {"uid":uid,"folder":key,"from":addr_str(str(msg.get("From",""))),
            "to":addr_str(str(msg.get("To",""))),"cc":addr_str(str(msg.get("Cc",""))),
            "subject":decode_hdr(str(msg.get("Subject",""))) or "(无主题)",
            "date":parse_date(str(msg.get("Date",""))),"text":part["text"],
            "html":sanitize_html(part["html"],key,uid) if part["html"] else "",
            "attachments":part["attachments"], "reply_headers_incomplete":part.get("reply_headers_incomplete",False),
            **reply_fields, **part.get("editable_draft",{})}

_attachment_slots=threading.BoundedSemaphore(2)
class AttachmentBusy(ValueError): pass

def get_attachment(box, key, uid, want_idx=None, *, cid=None):
    def work(conn, folders):
        typ,_=conn.select(qname(folders[key]),readonly=True)
        if typ!="OK":return None
        return mail_parts.read_attachment(conn,uid,index=want_idx,cid=cid,guard=getattr(box,"guard",None))
    return box.run(work)

# ------------------------------------------------------------ html clean ---
DROP_TAGS = {"script", "style", "iframe", "form", "object", "embed", "link",
             "meta", "base", "title", "noscript", "svg", "math", "video", "audio"}
class Sanitizer(HTMLParser):
    # Void elements never own children. In particular, ordinary <meta>, <link>,
    # <base> and <embed> have no end tag to resume parsing the message at.
    _VOID = frozenset("area base br col embed hr img input link meta param source track wbr".split())
    _HIDDEN = (DROP_TAGS | {"applet", "button", "canvas", "frameset", "select",
                           "template", "textarea"}) - _VOID
    _VISIBLE = frozenset(("p br div span strong b em i u s del blockquote pre code "
                          "h1 h2 h3 h4 h5 h6 ul ol li table thead tbody tfoot tr td th "
                          "caption hr a img small sub sup center").split())

    def __init__(self, folder, uid):
        super().__init__(convert_charrefs=True)
        self.out, self.folder, self.uid = [], folder, uid
        self._head = False
        self._hidden, self._depth = None, 0

    def _end_head(self):
        self._head = False
        # A missing metadata closer should not swallow a real body. Do not let
        # a stray head/body boundary inside a form or frame expose its content.
        if self._hidden in ("title", "noscript", "template"):
            self._hidden, self._depth = None, 0

    def handle_starttag(self, tag, attrs):
        if tag == "body" and self._head:
            self._end_head()
        # Only the outer omitted element can end suppression. Count its own
        # nested copies, not unrelated tags or unmatched closing tags.
        if self._hidden:
            if tag == self._hidden:
                self._depth += 1
            return
        if tag == "head":
            self._head = True
            return
        if tag in self._HIDDEN:
            self._hidden, self._depth = tag, 1
            return
        if tag not in self._VISIBLE:
            return
        self._head = False  # implicit end of head, e.g. <head><meta ...><p>
        keep, seen = [], set()
        for k, v in attrs:
            if k in seen:
                continue
            seen.add(k)
            v = v or ""
            if tag == "a" and k == "href":
                if v != v.strip() or "\\" in v or re.search(r"[\x00-\x1f\x7f]", v):
                    continue
                try:
                    u = urllib.parse.urlsplit(v)
                    if ((u.scheme in ("http", "https") and u.hostname and
                         u.username is None and u.password is None) or
                            (u.scheme == "mailto" and u.path)):
                        keep.extend([(k, v), ("target", "_blank"), ("rel", "noopener noreferrer")])
                except ValueError:
                    continue
            elif tag == "img" and k == "src":
                if v[:4].lower() == "cid:":
                    try:
                        cid = urllib.parse.unquote(v[4:], errors="strict")
                    except UnicodeError:
                        continue
                    if cid and not re.search(r"[\x00-\x1f\x7f]", cid):
                        query = urllib.parse.urlencode({"folder": self.folder, "uid": self.uid, "cid": cid})
                        keep.append((k, "/api/cid?" + query))
                elif len(v) <= 2*1024*1024 and v[:11].lower() == "data:image/":
                    v = v.replace("\r", "").replace("\n", "")
                    if re.fullmatch(r"data:image/(?:png|jpeg|gif|webp|bmp|avif);base64,[a-z0-9+/]+={0,2}",
                                    v, re.I | re.ASCII) and len(v.split(",", 1)[1]) % 4 == 0:
                        keep.append((k, v))
                # No arbitrary URLs, remote tracking pixels, SVG or data HTML.
            elif k == "style" and tag in ("div","p","td","th","h1","h2","h3","h4","blockquote"):
                spacing = {}
                for part in v[:1024].lower().split(";"):
                    prop, _, value = part.partition(":")
                    prop, value = prop.strip(), value.strip()
                    if prop == "text-align" and value in ("left","right","center","justify","start","end"):
                        spacing["align"] = value
                    elif prop in ("padding","margin","padding-top","padding-bottom","margin-top","margin-bottom"):
                        vals = value.split()
                        if 1 <= len(vals) <= (4 if "-" not in prop else 1) and all(
                                re.fullmatch(r"(?:0|[0-9]{1,2}px)", s) for s in vals):
                            spacing[prop] = " ".join(str(min(40,int(s.removesuffix("px")))) for s in vals)
                keep.extend(("data-oa-" + p, x) for p, x in spacing.items())
            elif k in ("alt", "title", "width", "height", "colspan", "rowspan", "align", "bgcolor", "color"):
                keep.append((k, v))
            elif k == "role" and tag == "table" and v.lower() in ("presentation", "none"):
                keep.append((k, v))
            elif k == "dir" and v.lower() in ("ltr", "rtl", "auto"):
                keep.append((k, v.lower()))
        attr = "".join(f' {k}="{html.escape(v, quote=True)}"' for k, v in keep)
        self.out.append(f"<{tag}{attr}>")

    def handle_endtag(self, tag):
        if tag == "head" and self._head:
            self._end_head()
        if self._hidden:
            if tag == self._hidden:
                self._depth -= 1
                if not self._depth:
                    self._hidden = None
            return
        if tag in self._VISIBLE and tag not in self._VOID:
            self.out.append(f"</{tag}>")

    def handle_data(self, data):
        if not self._hidden:
            if self._head and not data.isspace():
                self._head = False
            self.out.append(html.escape(data))


def sanitize_html(raw, folder, uid):
    s = Sanitizer(folder, uid)
    try:
        s.feed(raw)
        s.close()
    except Exception:
        return ""
    result = "".join(s.out)
    return "" if result.isspace() else result


# ------------------------------------------------------------- translate ---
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
def build_message(sender, to, cc, subject, body, attachments, *, compose_fields=None, draft=False):
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = to
    if cc:
        msg["Cc"] = cc
    msg["Subject"] = subject
    msg["Date"] = email.utils.formatdate(localtime=True)
    if compose_fields:
        mail_reply_headers.validated_thread_headers(msg,compose_fields)
        if draft and compose_fields.get("bcc"):
            msg["Bcc"]=compose_fields["bcc"]
            if any(not isinstance(defect,NonASCIILocalPartDefect) for defect in msg["Bcc"].defects):raise ValueError("invalid Bcc")
    msg.set_content(body)
    for att in attachments or []:
        data = base64.b64decode(att["data"])
        maintype, _, subtype = (att.get("contentType") or "application/octet-stream").partition("/")
        msg.add_attachment(data, maintype=maintype or "application",
                           subtype=subtype or "octet-stream",
                           filename=att.get("filename") or "attachment")
    return msg

def send_mail(box, to, cc, subject, body, attachments, *, compose_fields=None):
    msg = build_message(box.email, to, cc, subject, body, attachments, compose_fields=compose_fields)
    bcc=(compose_fields or {}).get("bcc","")
    envelope=None
    if bcc:
        temporary=EmailMessage()
        temporary["Bcc"]=bcc
        if any(not isinstance(defect,NonASCIILocalPartDefect) for defect in temporary["Bcc"].defects):raise ValueError("invalid Bcc")
        envelope=list(dict.fromkeys(mail_reply_headers.addresses(msg,"To")+mail_reply_headers.addresses(msg,"Cc")+mail_reply_headers.addresses(temporary,"Bcc")))
        if not envelope: raise ValueError("invalid recipients")
    with providers.smtp_login(box.provider, box.email, box.password, timeout=30) as s:
        if isinstance(box, workspace.ScopedMailbox): box.guard()
        s.send_message(msg, to_addrs=envelope) if envelope is not None else s.send_message(msg)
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

def save_draft(box, to, cc, subject, body, replace_uid=None, *, request=None):
    if not isinstance(box, workspace.ScopedMailbox) or request is None:
        raise ValueError("authenticated draft revision required")
    return mail_drafts.save(box, dict(request, to=to, cc=cc, subject=subject, body=body, draftUid=replace_uid))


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


def accept_verified(email_addr, password, provider, admission=None, *, modern_login=None):
    # CAS at the persistence boundary in addition to the preflight binding check.
    # Old server builds never see foreign passwords or their sessions (safe rollback).
    with _db_lock, db() as c:
        c.execute("BEGIN IMMEDIATE")
        if modern_login is not None:
            if admission is not None:raise ValueError("conflicting login mode")
            workspace.check_login_slot(c,modern_login[0])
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
        if modern_login is not None:
            return workspace.create_verified_workspace(c,modern_login[0],email_addr,provider,modern_login[1])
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

# UI build identity derives from the exact current INDEX_HTML, including any HTML
# release changes. The raw literal remains untouched for OAuth/Muse rendering.
_WEBMAIL_BUILD_MARKER = '__OA_WEBMAIL_BUILD__'

def webmail_ui_build():
    return hashlib.sha256(INDEX_HTML.encode("utf-8")).hexdigest()[:12]

def webmail_index_html():
    marker = '<meta name="oa-webmail-build" content="' + _WEBMAIL_BUILD_MARKER + '">'
    if INDEX_HTML.count(marker) != 1:
        return INDEX_HTML
    return INDEX_HTML.replace(marker, '<meta name="oa-webmail-build" content="' +
                              webmail_ui_build() + '">', 1)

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
        # Revalidate after serialization/compression, for cached pages too.
        if 200 <= code < 300 and not workspace.current_response(sys.modules[__name__], self):
            return self.send_json(409, {"error": "workspace_changed"})
        mutation=getattr(self,"_local_translation_workspace_mutation",None) if self.command=="POST" else None
        if mutation and 200<=code<300:
            self._local_translation_workspace_mutation=None
            _local_translation.prune_workspace(sys.modules[__name__],workspace.auth_cookie(self),logged_out=mutation=="/api/logout")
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
                self.send_bytes(200, webmail_index_html(), 'text/html; charset=utf-8', cache='no-store, max-age=0')
            elif path == '/api/ui-version':
                self.send_json(200, {'build': webmail_ui_build()}, {'Cache-Control': 'no-store, max-age=0'})
            elif path == '/api/workspace':
                workspace.info(sys.modules[__name__],self,workspace.auth_cookie(self))
            elif path == '/api/workspace/inbox':
                try:
                    workspace.inbox(sys.modules[__name__],self,urllib.parse.parse_qs(parsed.query,keep_blank_values=True))
                finally:
                    self.inbox_record=None
            elif path == '/api/compose/limits':
                self.api_attachment_limits()
            elif path == '/api/providers':
                self.send_json(200, providers.registry())
            elif path == '/api/me':
                email_addr = session_email(self)
                provider = provider_for(email_addr) if email_addr else None
                self.send_json(200, {'email': email_addr, 'https': cert_ready(), 'provider': provider,
                                     **workspace.upgrade_offer(sys.modules[__name__], self, email_addr, provider)})
            elif path == '/api/folders':
                self.api_folders(qs)
            elif path == '/api/list':
                self.api_list(qs)
            elif path == '/api/message':
                self.api_message(qs)
            elif path == local_translation.CAPABILITY_ROUTE:
                _local_translation.capability(sys.modules[__name__],self)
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
        except AttachmentBusy:
            self.send_json(429,{'error':'attachment_busy'},{'Retry-After':'2'})
        except workspace.MessageIndexChanged:
            if path == '/api/message':
                self.send_json(409, {'error': 'message_index_changed'})
            else:
                self.send_json(400, {'error': '请求格式错误'})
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
        self._local_translation_workspace_mutation = path if path in (
            "/api/logout","/api/workspace/remove","/api/workspace/add","/api/workspace/start") else None
        origin = self.headers.get('Origin')
        if self.headers.get('Sec-Fetch-Site') == 'cross-site' or (origin and origin != 'https://' + DOMAIN):
            return self.send_json(403, {'error': '拒绝跨站请求'})
        try:
            if path == '/api/login':
                raw=workspace.auth_cookie(self)
                if "X-Webmail-Login" in self.headers:
                    if not workspace.modern_login_request(sys.modules[__name__],self):
                        return self.send_json(403,{"error":"workspace_login_rejected"})
                    if len(workspace.cookie_values(self,workspace.COOKIE))>1:
                        return self.send_json(409,{"error":"workspace_cookie_ambiguous"},{"Set-Cookie":workspace.CLEARED_COOKIE})
                    # A single malformed/expired clear cookie is not an identity;
                    # a new verified login can safely overwrite it.
                    with db() as c:
                        try:workspace.check_login_slot(c,raw)
                        except workspace.ActiveWorkspace:return self.send_json(409,{"error":"active_workspace_use_add_or_logout"})
                    self.api_login(modern_login=(raw or None,workspace.previous_legacy_cookie(self)))
                else:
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
                try:self.api_send()
                finally:mail_drafts.finish_submission(self)
            elif path == '/api/draft':
                self.api_draft()
            elif path == '/api/action':
                self.api_action()
            elif path == '/api/translate':
                self.api_translate()
            elif path == local_translation.MESSAGE_ROUTE:
                _local_translation.message(sys.modules[__name__],self)
            else:
                self.send_json(404, {'error': 'not found'})
        except (BrokenPipeError, ConnectionResetError):
            pass
        except (ValueError, TypeError, KeyError):
            self.send_json(400, {'error': '请求格式错误'})
        except Exception:
            self.send_json(500, {'error': '邮件服务暂时不可用，请稍后重试'})

    # --- endpoints ---
    def api_login(self, admission=None, *, modern_login=None):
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
            token = accept_verified(email_addr, password, pid, admission, modern_login=modern_login) if modern_login is not None else accept_verified(email_addr, password, pid, admission)
            login_ok(key)
            with _boxes_lock:
                _boxes.pop(email_addr, None)
            cache_del_prefix(email_addr + "|")
        except workspace.ActiveWorkspace:
            return self.send_json(409,{"error":"active_workspace_use_add_or_logout"})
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
        if modern_login is not None:
            return workspace.verified_workspace_response(sys.modules[__name__],self,token,email_addr,pid)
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

    def api_folders(self, qs):
        auth = self.require_auth()
        if not auth:
            return
        _, box = auth
        if not isinstance(box, workspace.ScopedMailbox):
            return self.send_json(403, {"error":"workspace_required"})
        if set(qs) - {"member"}:
            return self.send_json(400, {"error":"bad request"})
        folders = mail_folders.current_catalog(box)
        if folders is None:
            return self.send_json(503, {"error":"folder_list_unavailable"})
        self.send_json(200, {"folders":folders})

    def api_list(self, qs):
        auth = self.require_auth()
        if not auth:
            return
        email_addr, box = auth
        key = qs.get("folder", ["inbox"])[0]
        if not readable_folder(box, key):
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
        try:
            if isinstance(box, workspace.ScopedMailbox):
                tokens=urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query,keep_blank_values=True).get("folder_snapshot_id")
                box.history_window=workspace.FolderWindow(box,key,query,tokens)
            result = list_workspace_folder_page(box,key,page) if isinstance(box,workspace.ScopedMailbox) and not query else list_folder(box, key, page, query)
            if isinstance(box, workspace.ScopedMailbox):
                result["folder_snapshot_id"]=box.history_window.publish(result,PAGE_SIZE)
        except workspace.FolderExpired:
            return self.send_json(409,{"error":"folder_snapshot_expired"})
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
        if not readable_folder(box, key) or not uid:
            return self.send_json(400, {'error': 'bad request'})
        if isinstance(box, workspace.ScopedMailbox): box.expect(key, qs.get('uid_validity',[None])[0])
        peek = key not in FOLDER_KEYS or qs.get('peek', ['0'])[0] == '1'
        ck = f'{email_addr}|msgv6|{key}|{uid}'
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
        if isinstance(box, workspace.ScopedMailbox) and self.headers.get_all("X-Webmail-Member",[]) == [box.record[1]]:
            _local_translation.register(sys.modules[__name__],box,key,uid,msg)
        if "translation_ref" in msg:
            compression_disabled=getattr(self,"no_response_compression",False)
            self.no_response_compression=True
            try:return self.send_json(200,msg)
            finally:self.no_response_compression=compression_disabled
        self.send_json(200, msg)

    def api_attachment(self, qs, inline):
        auth = self.require_auth()
        if not auth:
            return
        _email, box = auth
        if not _attachment_slots.acquire(blocking=False):raise AttachmentBusy()
        try:
            key = qs.get('folder', ['inbox'])[0]
            if not readable_folder(box, key):
                return self.send_json(400, {"error":"bad folder"})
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
        finally:
            _attachment_slots.release()

    def api_cid(self, qs):
        auth=self.require_auth()
        if not auth:return
        _email,box=auth
        if not _attachment_slots.acquire(blocking=False):raise AttachmentBusy()
        try:
            key=qs.get("folder",["inbox"])[0]
            if not readable_folder(box,key):return self.send_json(400,{"error":"bad folder"})
            uid,cid=int(qs.get("uid",["0"])[0]),qs.get("cid",[""])[0]
            if isinstance(box,workspace.ScopedMailbox):box.expect(key,qs.get("uid_validity",[None])[0])
            got=get_attachment(box,key,uid,cid=cid)
            if not got:return self.send_json(404,{"error":"image not found"})
            _filename,ctype,data=got
            self.send_bytes(200,data,ctype,cache="private, no-store")
        finally:
            _attachment_slots.release()

    def api_img(self, qs):
        if not self.require_auth():
            return
        return self.send_json(403, {'error': '为保护邮箱隐私，已禁止自动加载远程图片；原邮件不受影响'})

    def api_attachment_limits(self):
        import attachment_stream as stream
        auth=self.require_auth()
        if not auth: return
        _,box=auth
        if not stream.SLOTS.acquire(False):
            return self.send_json(503,{"error":"邮件服务暂忙，请稍后再试"})
        try:
            with providers.smtp_login(box.provider,box.email,box.password,timeout=15) as smtp:
                if isinstance(box,workspace.ScopedMailbox): box.guard()
                limit=stream.smtp_size(smtp)
            self.send_json(200,{"smtp_message_bytes":limit,"source":"smtp_size" if limit else "not_advertised"})
        finally:
            stream.SLOTS.release()

    def api_send_stream(self,email_addr,box):
        import attachment_stream as stream
        import tempfile
        self.close_connection=True
        if not self.is_https:
            return self.send_json(403,{"error":"请使用 HTTPS"})
        if not stream.SLOTS.acquire(False):
            return self.send_json(503,{"error":"发送资源暂忙，请稍后再试","code":"stream_not_sent"})
        try:
            self.connection.settimeout(15)
            length=int(self.headers.get("Content-Length","-1"))
            if self.headers.get("Transfer-Encoding"): raise ValueError("unsupported transfer encoding")
            def guard():
                if isinstance(box,workspace.ScopedMailbox): box.guard()
                else:
                    current=mailbox_for(email_addr)
                    if session_email(self)!=email_addr or not current or current.credential_fingerprint!=box.credential_fingerprint: raise ValueError("session changed")
            data,files=stream.metadata(self.rfile,length,time.monotonic()+15)
            guard()
            draft_uid=data.get("draftUid")
            if draft_uid is not None:
                if type(draft_uid)!=int or not 1<=draft_uid<=4294967295:raise ValueError("invalid draft UID")
                if isinstance(box,workspace.ScopedMailbox):
                    box.expect("drafts",data.get("uid_validity"))
                    mail_drafts.sent_target(box,data)
            from contextlib import ExitStack
            with ExitStack() as stack:
                attachment_draft="retainedRefs" in data
                if attachment_draft:
                    if not isinstance(box,workspace.ScopedMailbox):raise ValueError("unscoped attachment draft")
                    import mail_draft_attachments as attached
                    from imap_draft_stream import append_literal
                    rec,size,chunks=attached.prepare_submission(box,data,files,self.rfile,stack)
                    out=attached.mime_lines(chunks())
                else:
                    out=stack.enter_context(tempfile.TemporaryFile(mode="w+b"))
                    rec,size=stream.compose(self.rfile,out,email_addr,data,files,guard=guard)
                guard()
                if draft_uid is not None and isinstance(box,workspace.ScopedMailbox):mail_drafts.sent_target(box,data)
                # Connect only after the entire submission body was received.
                delivered=False;submission_outcome=None
                try:
                    with providers.smtp_login(box.provider,box.email,box.password,timeout=30) as smtp:
                        try:
                            stream.submit(smtp,out,email_addr,rec,size,guard)
                            delivered=True
                            self._draft_submission_consumed=True
                        except (stream.DeliveryUncertain,stream.ProviderLimit,stream.ProviderRejected,stream.ProviderCapability) as exc:
                            submission_outcome=exc
                            if isinstance(exc,stream.DeliveryUncertain):self._draft_submission_consumed=True
                except Exception:
                    if not delivered and submission_outcome is None: raise
                # Context-manager QUIT/close errors cannot replace known SMTP outcome.
                if isinstance(submission_outcome,stream.DeliveryUncertain):
                    self.workspace_record=None
                    return self.send_json(200,{"ok":False,"delivery_unknown":True})
                if submission_outcome is not None:raise submission_outcome
                sent_copy="provider" if providers.PROVIDERS[box.provider].sends_to_sent else "not_saved"
                if sent_copy=="not_saved":
                    imap_conn=None
                    try:
                        guard()
                        imap_conn=providers.imap_login(box.provider,box.email,box.password,timeout=20)
                        folders=box._discover(imap_conn)
                        if attachment_draft:
                            status,_=append_literal(imap_conn,qname(folders["sent"]),size,chunks(),guard,time.monotonic()+300,sent=True)
                            if status=="OK":sent_copy="saved"
                        elif stream.append_sent(imap_conn,qname(folders["sent"]),out,size,guard):
                            sent_copy="saved"
                    except Exception:
                        pass # SMTP succeeded: never retry submission or ambiguous APPEND.
                    finally:
                        if imap_conn is not None:
                            try:imap_conn.shutdown()
                            except Exception:pass
            self.workspace_record=None
            draft_copy="not_applicable"
            if draft_uid is not None:
                draft_copy="preserved_or_unconfirmed"
                if isinstance(box,workspace.ScopedMailbox):
                    try:
                        guard()
                        mail_drafts.sent_target(box,data,remove=True)
                        draft_copy="removed"
                    except Exception:pass
            try:cache_del_prefix(f"{email_addr}|list|")
            except Exception:pass # already accepted, cache failure cannot imply send failure.
            self.send_json(200,{"ok":True,"sent_copy":sent_copy,"draft_copy":draft_copy})
        except stream.ProviderLimit as e:
            msg="邮件服务商拒绝此邮件大小或存储容量"
            if e.code:msg+=f"（SMTP {e.code}）"
            if e.limit is not None and e.size is not None:msg+=f"：邮件 {e.size} 字节，服务商公布的 SIZE 为 {e.limit} 字节"
            self.send_json(413,{"error":msg,"code":"provider_size","smtp_message_bytes":e.limit,"message_bytes":e.size,"smtp_code":e.code})
        except stream.ProviderCapability:
            self.send_json(422,{"error":"邮件服务商未公布 SMTPUTF8 国际化邮箱支持","code":"stream_not_sent"})
        except stream.ProviderRejected as e:
            stage_names={"sender":"发件人","recipient":"收件人","data_start":"邮件提交","data_end":"邮件内容"}
            msg=f"邮件服务商拒绝{stage_names.get(e.stage,'发送')}（SMTP {e.code}）"
            self.send_json(422,{"error":msg,"code":"provider_rejected","smtp_code":e.code,"stage":e.stage})
        except mail_drafts.DraftError as exc:
            self.send_json(exc.status,{"code":exc.code,"error":str(exc)})
        except stream.ResourceBusy:
            self.send_json(503,{"error":"本机临时发送资源不足，请稍后再试","code":"stream_not_sent"})
        except (ValueError,TypeError,KeyError,ImportError):
            self.send_json(400,{"error":"邮件格式或当前邮箱授权无效","code":"stream_not_sent"})
        finally:
            stream.SLOTS.release()

    def api_send(self):
        auth = self.require_auth()
        if not auth:
            return
        email_addr, box = auth
        if self.headers.get("Content-Type","").split(";",1)[0].strip().lower()=="application/vnd.openaige.mail-stream":
            return self.api_send_stream(email_addr,box)
        data = self.read_json()
        if "retainedRefs" in data:
            return self.send_json(400, {"code":"stream_not_sent","error":"请使用支持附件草稿的编辑器发送。"})
        to = (data.get("to") or "").strip()
        if not any((to,(data.get("cc") or "").strip(),(data.get("bcc") or "").strip())):
            return self.send_json(400, {"error": "请填写收件人"})
        if isinstance(box, workspace.ScopedMailbox):
            if data.get("draftUid") is not None:
                if type(data["draftUid"])!=int or not 1<=data["draftUid"]<=4294967295: raise ValueError("invalid draft UID")
                box.expect("drafts",data.get("uid_validity"))
                try:mail_drafts.sent_target(box,data)
                except mail_drafts.DraftError as exc:
                    return self.send_json(exc.status,{"code":exc.code,"error":str(exc)})
            box.guard()
        # Legacy send_mail cannot distinguish all post-DATA failures; a claimed draft
        # is conservatively consumed before dispatch to prevent replay.
        if getattr(self,"_draft_submission",None):self._draft_submission_consumed=True
        send_mail(box, to, (data.get("cc") or "").strip(),
                  data.get("subject") or "", data.get("body") or "",
                  data.get("attachments") or [], compose_fields=data)
        self.workspace_record=None # SMTP already succeeded; never report false failure and invite duplicate sends.
        result={"ok":True}
        if data.get("draftUid"):
            result["draft_copy"]="preserved_or_unconfirmed"
            if isinstance(box,workspace.ScopedMailbox):
                try:
                    mail_drafts.sent_target(box,data,remove=True)
                    result["draft_copy"]="removed"
                except Exception:pass
        try:cache_del_prefix(f"{email_addr}|list|")
        except Exception:pass
        self.send_json(200,result)

    def api_draft(self):
        auth = self.require_auth()
        if not auth:
            return
        email_addr, box = auth
        if not isinstance(box, workspace.ScopedMailbox):
            return self.send_json(409, {"code":"draft_unsupported", "error":"请重新登录并选择发件邮箱。"})
        streamed=self.headers.get("Content-Type","").split(";",1)[0].strip().lower()=="application/vnd.openaige.mail-stream"
        import attachment_stream as stream
        if streamed:
            import mail_draft_attachments as attached
            self.close_connection=True
            if not self.is_https:
                return self.send_json(403,{"code":"draft_unsupported","error":"附件草稿需要 HTTPS 安全连接。"})
            if not stream.SLOTS.acquire(False):
                return self.send_json(503,{"code":"draft_not_written","error":"草稿服务暂忙，请稍后重试。"})
        try:
            if streamed:
                self.connection.settimeout(15)
                if self.headers.get("Transfer-Encoding"):raise ValueError("unsupported transfer encoding")
                length=int(self.headers.get("Content-Length","-1"))
                data,files=stream.metadata(self.rfile,length,time.monotonic()+15)
                box.guard()
                result=attached.save_stream(box,data,files,self.rfile)
            else:
                data = self.read_json()
                if "retainedRefs" in data:
                    return self.send_json(400,{"code":"draft_unsupported","error":"附件草稿需要分段上传请求。"})
                result = save_draft(box, data.get("to",""), data.get("cc",""), data.get("subject",""),
                                    data.get("body",""), data.get("draftUid"), request=data)
        except mail_drafts.DraftError as exc:
            return self.send_json(exc.status, {"code":exc.code, "error":str(exc)})
        except ImportError:
            if not streamed:raise
            return self.send_json(409,{"code":"draft_unsupported","error":"服务器缺少附件草稿加密组件，附件尚未保存，请保留页面内容。" })
        except (ValueError, OSError, stream.ResourceBusy):
            if not streamed:raise
            return self.send_json(409,{"code":"draft_not_written","error":"附件草稿未写入，请保留编辑内容后重试。"})
        finally:
            if streamed:stream.SLOTS.release()
        try:
            cache_del_prefix(f"{email_addr}|list|drafts|")
        except Exception:
            pass
        self.send_json(200, result)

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
            cache_del_prefix(f'{email_addr}|msgv6|{key}|{u}')
        self.send_json(200, {'ok': True})

    def api_translate(self):
        auth = self.require_auth()
        if not auth:
            return
        email_addr, _box = auth
        data = self.read_json()
        key, uid = (data.get('folder'), int(data.get('uid') or 0))
        if not readable_folder(_box, key):
            return self.send_json(400, {"error":"bad folder"})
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
