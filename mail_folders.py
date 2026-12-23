"""Read-only IMAP folder discovery for one authenticated browser mailbox.

Public keys are identifiers, not capabilities. A key must resolve through the
current member's provider LIST catalogue; no browser field becomes an IMAP name.
"""
import base64
import hashlib
import imaplib
import re

_KEY = re.compile(r"f_[0-9a-f]{32}\Z")
_PREFIX = re.compile(rb'^\(([^()\r\n]*)\) +(?:NIL|"(?:[^"\\\r\n]|\\["\\])") +(.+)$', re.I)
_QUOTED = re.compile(rb'"((?:[^"\\\r\n]|\\["\\])*)"(?: +\(.*\))?')
_ATOM = re.compile(rb'([^\x00-\x20\x7f(){}%*"\\]+)(?: +\(.*\))?')
_LITERAL = re.compile(rb'\{(\d{1,9})\+?\}')
_UTF7 = re.compile(r"&([A-Za-z0-9+,]*)-")
_UNSAFE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069]")
_EXTRA = {
    "\\archive": "archive", "\\all": "all", "\\allmail": "all",
    "\\junk": "junk", "\\spam": "junk", "\\flagged": "flagged", "\\starred": "flagged"
}
_ALIASES = {
    "archive": "archive", "archives": "archive", "归档": "archive", "封存": "archive",
    "spam": "junk", "junk": "junk", "junk email": "junk", "垃圾邮件": "junk",
    "starred": "flagged", "已加星标": "flagged", "all mail": "all", "所有邮件": "all"
}


def custom_key(value):
    return isinstance(value, str) and _KEY.fullmatch(value) is not None


def _key(account, provider, wire):
    encoded = "\0".join(("mail-folder/v1", account, provider, wire)).encode("utf-8")
    return "f_" + hashlib.sha256(encoded).hexdigest()[:32]


def _decode(match):
    value = match[1].replace(",", "/")
    if not value:
        return "&"
    return base64.b64decode(value + "=" * (-len(value) % 4), validate=True).decode("utf-16-be")


def _record(raw, utf8):
    literal = isinstance(raw, tuple) and len(raw) == 2
    header = raw[0] if literal else raw
    if not isinstance(header, bytes):
        return
    parts = _PREFIX.fullmatch(header)
    if not parts:
        return
    flags = frozenset(parts[1].decode("ascii").lower().split())
    if flags.intersection(("\\noselect", "\\nonexistent")):
        return
    tail = parts[2]
    if literal:
        size = _LITERAL.fullmatch(tail)
        payload = raw[1]
        if not size or not isinstance(payload, bytes) or int(size[1]) != len(payload):
            return
    elif (quoted := _QUOTED.fullmatch(tail)):
        payload = re.sub(rb'\\(["\\])', rb'\1', quoted[1])
    elif (atom := _ATOM.fullmatch(tail)):
        payload = atom[1]
    else:
        return
    wire = payload.decode("utf-8")
    name = wire if utf8 else _UTF7.sub(_decode, wire)
    if not name.strip() or _UNSAFE.search(wire) or _UNSAFE.search(name):
        return
    return flags, wire, name


class Catalog(dict):
    """The four legacy names remain internal fallbacks, never claimed as discovered."""
    def __init__(self, special):
        super().__init__((key, names[0]) for key, (_, names) in special.items())
        self.rows = []
        self.available = False


def discover(conn, account, provider, special):
    result = Catalog(special)
    try:
        status, data = conn.list()
    except imaplib.IMAP4.abort:
        raise
    except imaplib.IMAP4.error:
        return result
    if status != "OK" or not isinstance(data,(list,tuple)) or len(data)>2048:
        return result
    def supported_row(raw):
        fields=raw if isinstance(raw,tuple) else (raw,)
        return all(isinstance(v,(bytes,str)) and len(v)<=8192 for v in fields)
    if any(not supported_row(row) for row in data if row is not None):
        return result
    utf8 = getattr(conn, "utf8_enabled", False) is True
    found = {}
    for raw in data or []:
        try:
            row = _record(raw, utf8)
        except (UnicodeError, ValueError):
            continue
        if row:
            flags, wire, name = row
            ident = "INBOX" if wire.upper() == "INBOX" else wire
            if ident in found:
                old_flags, wire, name = found[ident]
                flags |= old_flags
            found[ident] = (flags, wire, name)
    if not found:
        return result

    # Exact INBOX wins. Explicit attributes outrank localized aliases. Never
    # promote a nested path just because its last component is named "Sent".
    fixed = {flag.lower(): key for key, (flag, _) in special.items()}
    aliases = {alias.casefold(): key for key, (_, names) in special.items() for alias in names}
    chosen = {}
    ordered = []
    for ident, (flags, wire, name) in found.items():
        if ident == "INBOX":
            role, rank = "inbox", 3
        else:
            roles = {value for flag, value in (fixed | _EXTRA).items() if flag in flags}
            if len(roles) == 1:
                role, rank = next(iter(roles)), 2
            elif roles:
                role, rank = "custom", 0
            else:
                role, rank = aliases.get(name.casefold(), _ALIASES.get(name.casefold(), "custom")), 1
        if role in special and rank > chosen.get(role, (0, None))[0]:
            chosen[role] = rank, wire
        ordered.append((wire, name, role))
    for wire, name, role in ordered:
        if role in special and chosen[role][1] == wire:
            key = role
        else:
            key = _key(account, provider, wire)
            if role in special:
                role = "custom"
        result[key] = wire
        result.rows.append({"key":key, "name":name, "role":role})
    result.rows.sort(key=lambda row: (list(special).index(row["key"]) if row["key"] in special else len(special)))
    result.available = True
    return result


def current_catalog(scoped):
    """Refresh on subsequent visits; reuse LIST from a new IMAP connection."""
    prior = scoped.box.folders
    def work(conn, folders):
        if prior is folders:
            scoped.guard()
            folders = scoped.box._discover(conn)
            scoped.box.folders = folders
        return folders.rows if folders.available else None
    return scoped.run(work)
