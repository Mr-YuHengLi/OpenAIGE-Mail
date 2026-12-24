"""First-party work-item and structured-draft storage.

No email-provider integration, recipient addresses, raw messages, credentials,
access tokens or unrestricted draft bodies are part of this data model.
The caller supplies an authenticated, opaque user identity; do not accept it
from a request body. Filters are intentionally conservative but cannot detect
all sensitive information. Users must not put private information in labels.
"""
from contextlib import contextmanager
from datetime import date, datetime, timezone
from pathlib import Path
import os
import stat
import re
import secrets
import sqlite3
import threading
import unicodedata


CATEGORIES = frozenset(("inquiry", "support", "project", "general"))
STATUSES = frozenset(("open", "done"))
PRIORITIES = frozenset(("normal", "high"))
TEMPLATES = frozenset(("follow_up", "status_update", "acknowledgement"))
TONES = frozenset(("neutral", "formal", "friendly"))
PURPOSES = frozenset(("check_status", "request_update", "confirm_next_step", "thank"))
MAX_ITEMS = 500
MAX_DRAFTS = 1000
MAX_DRAFTS_PER_ITEM = 20
MAX_PAGE_SIZE = 100
MAX_OFFSET = 1000
TITLE_MAX = 100
ALIAS_MAX = 24
_ITEM_FIELDS = frozenset(("title", "category", "due_date", "status", "contact_alias", "priority"))
_DRAFT_FIELDS = frozenset(("template", "tone", "purpose"))
_OWNER = re.compile(r"[A-Za-z0-9._:-]{1,128}\Z")
_ID = re.compile(r"[0-9a-f]{32}\Z")
_ISO_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}\Z")
_DOMAIN = re.compile(r"(?<![a-z0-9-])(?:[a-z0-9-]+\.)+[a-z]{2,63}(?![a-z0-9-])", re.I)
_PRIVATE = re.compile(
    r"(?i)(?:\b(?:password|passcode|passwd|otp|totp|pin|cvv|cvc|ssn|passport|"
    r"api[ -]?key|secret[ -]?key|access[ -]?token|bearer[ -]?token|"
    r"private[ -]?key|recovery[ -]?code|credit[ -]?card|bank[ -]?account|"
    r"routing[ -]?number|government[ -]?id|social[ -]?security|"
    r"health[ -]?record|medical[ -]?record|patient[ -]?id|diagnosis|prescription)\b"
    r"|密码|口令|验证码|动态码|身份验证|身份证|护照|银行卡|卡号|信用卡|账户号码|"
    r"银行账号|银行帐号|收款账号|收款帐号|密钥|私钥|恢复码|令牌|病历|诊断|病情|"
    r"处方|医疗记录|医保号码|社保号码|住址|电话号码|手机号码)"
)
_FORBIDDEN = frozenset("@＠<>\\/|#＃$¥￥€£¢")
_SAFE_PUNCTUATION = frozenset(" -_+().,!?;:、·。，“”‘’【】（）！？；：")
_ITEM_COLUMNS = ("id", "title", "category", "due_date", "status", "contact_alias",
                 "priority", "created_at", "updated_at")
_DRAFT_COLUMNS = ("id", "item_id", "template", "tone", "purpose", "created_at")


def _owner(value):
    # An internal stable opaque actor ID is not a recipient or email address.
    if type(value) is not str or not _OWNER.fullmatch(value):
        raise ValueError("invalid owner identity")
    return value


def _id(value):
    # Return a uniform not-found error for malformed, missing and foreign IDs.
    if type(value) is not str or not _ID.fullmatch(value):
        raise KeyError("not found")
    return value


def _label(value, limit, *, required=False):
    if type(value) is not str or len(value) > limit * 2:
        raise ValueError("invalid label")
    # Reject line breaks, invisible characters, and controls before trimming.
    if any(unicodedata.category(ch).startswith("C") or unicodedata.category(ch) in ("Zl", "Zp")
           for ch in value):
        raise ValueError("labels must be single-line text")
    clean = unicodedata.normalize("NFKC", value).strip()
    if len(clean) > limit or (required and not clean):
        raise ValueError("invalid label length")
    if not clean:
        return ""
    # Allow short human-readable labels, not markup, addresses, paths or bodies.
    if any(ch in _FORBIDDEN or not (unicodedata.category(ch)[0] in "LMN" or ch in _SAFE_PUNCTUATION)
           for ch in clean):
        raise ValueError("label contains unsupported or private-data markers")
    if _PRIVATE.search(clean) or _DOMAIN.search(clean):
        raise ValueError("label may contain private information")
    folded = clean.casefold()
    if folded.startswith(("http:", "https:", "mailto:", "tel:", "ftp:", "www.")):
        raise ValueError("links and actual contact addresses are not allowed")
    # Remove normal separators to recognize split card/phone/verification codes.
    # Digit-rich labels are not needed: dates belong in the dedicated date field.
    compact = re.sub(r"[\s().,_+\-、·:]", "", clean)
    if re.search(r"\d{4,}", compact) or sum(ch.isdigit() for ch in clean) >= 7:
        raise ValueError("numbers that may identify accounts or codes are not allowed")
    return clean


def _enum(value, choices):
    if type(value) is not str or value not in choices:
        raise ValueError("invalid option")
    return value


def _due_date(value, *, required=False):
    if not required and value in (None, ""):
        return None
    if type(value) is not str or not _ISO_DATE.fullmatch(value):
        raise ValueError("invalid date")
    try:
        return date.fromisoformat(value).isoformat()
    except ValueError:
        raise ValueError("invalid date") from None


def _page(limit, offset):
    if (type(limit) is not int or not 1 <= limit <= MAX_PAGE_SIZE or
            type(offset) is not int or not 0 <= offset <= MAX_OFFSET):
        raise ValueError("invalid page")
    return limit, offset


def _stamp():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _payload(payload, fields):
    if type(payload) is not dict or len(payload) > len(fields) or any(
        type(k) is not str or k not in fields for k in payload
    ):
        raise ValueError("unsupported fields")
    return payload


def _item_values(payload, *, creating=False):
    payload = _payload(payload, _ITEM_FIELDS)
    if creating:
        if "title" not in payload:
            raise ValueError("title is required")
        values = {"category": "general", "due_date": None, "status": "open",
                  "contact_alias": "", "priority": "normal"}
    else:
        values = {}
        if not payload:
            raise ValueError("empty update")
    for key, val in payload.items():
        if key == "title":
            values[key] = _label(val, TITLE_MAX, required=True)
        elif key == "contact_alias":
            values[key] = "" if val is None else _label(val, ALIAS_MAX)
        elif key == "category":
            values[key] = _enum(val, CATEGORIES)
        elif key == "status":
            values[key] = _enum(val, STATUSES)
        elif key == "priority":
            values[key] = _enum(val, PRIORITIES)
        elif key == "due_date":
            values[key] = _due_date(val)
    return values


def _draft_values(payload):
    payload = _payload(payload, _DRAFT_FIELDS)
    return {
        "template": _enum(payload.get("template", "follow_up"), TEMPLATES),
        "tone": _enum(payload.get("tone", "neutral"), TONES),
        "purpose": _enum(payload.get("purpose", "check_status"), PURPOSES),
    }


class WorkspaceStore:
    """Thread-safe SQLite storage. The API must independently authenticate user."""
    def __init__(self, path):
        if str(path) != ":memory:":
            target = Path(path)
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            # Precreate SQLite's main database with owner-only permissions.
            # SQLite derives WAL/SHM permissions from that database on POSIX.
            # An existing data directory must be service-private at deployment.
            try:
                fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            except FileExistsError:
                info = target.lstat()
                if not stat.S_ISREG(info.st_mode):
                    raise ValueError("workspace database must be a regular file") from None
                if os.name == "posix" and (stat.S_IMODE(info.st_mode) & 0o077 or info.st_uid != os.geteuid()):
                    raise ValueError("workspace database permissions must be owner-only") from None
            else:
                os.close(fd)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(path), timeout=10, isolation_level=None,
                                     check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys=ON")
        self._conn.execute("PRAGMA busy_timeout=10000")
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.executescript("""
            CREATE TABLE IF NOT EXISTS workflow_items (
                id TEXT PRIMARY KEY, owner TEXT NOT NULL, title TEXT NOT NULL,
                category TEXT NOT NULL CHECK(category IN ('inquiry','support','project','general')),
                due_date TEXT,
                status TEXT NOT NULL CHECK(status IN ('open','done')),
                contact_alias TEXT NOT NULL,
                priority TEXT NOT NULL CHECK(priority IN ('normal','high')),
                created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
                UNIQUE(owner,id)
            );
            CREATE TABLE IF NOT EXISTS workflow_drafts (
                id TEXT PRIMARY KEY, owner TEXT NOT NULL, item_id TEXT NOT NULL,
                template TEXT NOT NULL CHECK(template IN ('follow_up','status_update','acknowledgement')),
                tone TEXT NOT NULL CHECK(tone IN ('neutral','formal','friendly')),
                purpose TEXT NOT NULL CHECK(purpose IN ('check_status','request_update','confirm_next_step','thank')),
                created_at TEXT NOT NULL,
                FOREIGN KEY(owner,item_id) REFERENCES workflow_items(owner,id) ON DELETE CASCADE
            );
            CREATE INDEX IF NOT EXISTS workflow_item_owner_time
                ON workflow_items(owner,updated_at DESC,id DESC);
            CREATE INDEX IF NOT EXISTS workflow_item_due
                ON workflow_items(owner,status,due_date,id);
            CREATE INDEX IF NOT EXISTS workflow_draft_owner_time
                ON workflow_drafts(owner,created_at DESC,id DESC);
            CREATE INDEX IF NOT EXISTS workflow_draft_owner_item
                ON workflow_drafts(owner,item_id,created_at DESC,id DESC);
        """)

    def close(self):
        with self._lock:
            self._conn.close()

    @contextmanager
    def _transaction(self):
        # The immediate write lock protects per-owner quota checks across
        # multiple processes/store objects as well as per-process threads.
        with self._lock:
            with self._conn:
                self._conn.execute("BEGIN IMMEDIATE")
                yield self._conn

    @staticmethod
    def _find(conn, user, item_id):
        row = conn.execute(
            "SELECT " + ",".join(_ITEM_COLUMNS) + " FROM workflow_items WHERE owner=? AND id=?",
            (user,item_id),
        ).fetchone()
        if row is None:
            raise KeyError("not found")
        return dict(row)

    def list_items(self, user, limit=50, offset=0):
        user = _owner(user)
        limit, offset = _page(limit,offset)
        with self._lock:
            rows = self._conn.execute(
                "SELECT " + ",".join(_ITEM_COLUMNS) +
                " FROM workflow_items WHERE owner=? ORDER BY updated_at DESC,id DESC LIMIT ? OFFSET ?",
                (user,limit,offset),
            ).fetchall()
        return [dict(row) for row in rows]

    def get_item(self, user, item_id):
        with self._lock:
            return self._find(self._conn,_owner(user),_id(item_id))

    def create_item(self, user, payload):
        user = _owner(user)
        values = _item_values(payload, creating=True)
        now = _stamp()
        item_id = secrets.token_hex(16)
        with self._transaction() as c:
            if c.execute("SELECT count(*) FROM workflow_items WHERE owner=?", (user,)).fetchone()[0] >= MAX_ITEMS:
                raise ValueError("workspace item limit reached")
            c.execute(
                "INSERT INTO workflow_items(id,owner,title,category,due_date,status,contact_alias,priority,"
                "created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (item_id,user,values["title"],values["category"],values["due_date"],
                 values["status"],values["contact_alias"],values["priority"],now,now),
            )
            return self._find(c,user,item_id)

    def update_item(self, user, item_id, payload):
        user, item_id = _owner(user), _id(item_id)
        values = _item_values(payload)
        with self._transaction() as c:
            old = self._find(c,user,item_id)
            if all(old[k] == v for k,v in values.items()):
                return old
            # Only static field names from the immutable allowlist reach SQL.
            keys = sorted(values)
            assert all(k in _ITEM_FIELDS for k in keys)
            c.execute(
                "UPDATE workflow_items SET " + ",".join(k+"=?" for k in keys) +
                ",updated_at=? WHERE owner=? AND id=?",
                [*(values[k] for k in keys),_stamp(),user,item_id],
            )
            return self._find(c,user,item_id)

    def delete_item(self, user, item_id):
        user, item_id = _owner(user), _id(item_id)
        with self._transaction() as c:
            if c.execute("DELETE FROM workflow_items WHERE owner=? AND id=?", (user,item_id)).rowcount != 1:
                raise KeyError("not found")
            # SQLite composite foreign key removes the owner's associated drafts.

    def create_draft(self, user, item_id, payload):
        user, item_id = _owner(user), _id(item_id)
        values = _draft_values(payload)
        draft_id, now = secrets.token_hex(16), _stamp()
        with self._transaction() as c:
            self._find(c,user,item_id)
            if (c.execute("SELECT count(*) FROM workflow_drafts WHERE owner=?", (user,)).fetchone()[0] >= MAX_DRAFTS or
                    c.execute("SELECT count(*) FROM workflow_drafts WHERE owner=? AND item_id=?",
                              (user,item_id)).fetchone()[0] >= MAX_DRAFTS_PER_ITEM):
                raise ValueError("workspace draft limit reached")
            c.execute(
                "INSERT INTO workflow_drafts(id,owner,item_id,template,tone,purpose,created_at) "
                "VALUES(?,?,?,?,?,?,?)",
                (draft_id,user,item_id,values["template"],values["tone"],values["purpose"],now),
            )
            return dict(c.execute(
                "SELECT " + ",".join(_DRAFT_COLUMNS) + " FROM workflow_drafts WHERE owner=? AND id=?",
                (user,draft_id),
            ).fetchone())

    def list_drafts(self, user, item_id=None, limit=50, offset=0):
        user = _owner(user)
        limit, offset = _page(limit,offset)
        where, args = "owner=?", [user]
        with self._lock:
            if item_id is not None:
                item_id = _id(item_id)
                self._find(self._conn,user,item_id)
                where += " AND item_id=?"
                args.append(item_id)
            rows = self._conn.execute(
                "SELECT " + ",".join(_DRAFT_COLUMNS) + " FROM workflow_drafts WHERE " + where +
                " ORDER BY created_at DESC,id DESC LIMIT ? OFFSET ?", [*args,limit,offset],
            ).fetchall()
        return [dict(row) for row in rows]

    def delete_draft(self, user, draft_id):
        user,draft_id = _owner(user),_id(draft_id)
        with self._transaction() as c:
            if c.execute("DELETE FROM workflow_drafts WHERE owner=? AND id=?", (user,draft_id)).rowcount != 1:
                raise KeyError("not found")

    def list_due(self, user, date, limit=50, offset=0):
        user = _owner(user)
        day = _due_date(date, required=True)
        limit, offset = _page(limit,offset)
        with self._lock:
            rows = self._conn.execute(
                "SELECT " + ",".join(_ITEM_COLUMNS) + " FROM workflow_items "
                "WHERE owner=? AND status='open' AND due_date IS NOT NULL AND due_date<=? "
                "ORDER BY due_date ASC,CASE priority WHEN 'high' THEN 0 ELSE 1 END,id ASC LIMIT ? OFFSET ?",
                (user,day,limit,offset),
            ).fetchall()
        return [dict(row) for row in rows]
