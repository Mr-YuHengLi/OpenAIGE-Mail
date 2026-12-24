"""Selective IMAP reads for an already selected mailbox. No cache or flag changes.

The caller owns SELECT, UIDVALIDITY, revocation and sanitizing the selected HTML.
The limits below apply to transfer-encoded octets, not decoded attachment sizes.
"""
import base64
import binascii
import imaplib
from dataclasses import dataclass
from email.header import decode_header
from email.parser import BytesHeaderParser
from email.policy import default
import quopri
import re
import sys
import threading
from urllib.parse import unquote_to_bytes
import mail_reply_headers


MAX_STRUCTURE = 256 * 1024
MAX_HEADERS = 64 * 1024
MAX_BODY = 2 * 1024 * 1024
MAX_ATTACHMENT = 25 * 1024 * 1024
MAX_INLINE = 5 * 1024 * 1024
CHUNK = 1024 * 1024
MAX_PARTS = 512
MAX_DEPTH = 24
HEADER_FIELDS = "HEADER.FIELDS (FROM TO CC BCC REPLY-TO SUBJECT DATE MESSAGE-ID IN-REPLY-TO REFERENCES)"
HEADER_FIELDS_COMPAT = "HEADER.FIELDS (FROM TO CC SUBJECT DATE)"
HEADER_FIELDS_OPTIONAL = "HEADER.FIELDS (BCC REPLY-TO MESSAGE-ID IN-REPLY-TO REFERENCES)"
_BASE_NAMES = (b"FROM", b"TO", b"CC", b"SUBJECT", b"DATE")
_OPTIONAL_NAMES = (b"BCC", b"REPLY-TO", b"MESSAGE-ID", b"IN-REPLY-TO", b"REFERENCES")
_KNOWN_HEADER_NAMES = _BASE_NAMES + _OPTIONAL_NAMES
_HEADER_DIAG_LOCK = threading.Lock()
_HEADER_DIAG_SEEN = set()
INLINE_IMAGES = {"image/png", "image/jpeg", "image/gif", "image/webp", "image/bmp", "image/avif"}
_ENCODINGS = {"base64", "quoted-printable", "7bit", "8bit", "binary"}
_SECTION = re.compile(rb"BODY\[[^\]\r\n]*\](?:<[0-9]{1,10}>)?", re.I)
# A HEADER.FIELDS response is a named set of header fields, not a body
# section path. Providers may echo those names in a different order/case.
_HEADER_FIELDS_KEY = re.compile(rb"BODY\[HEADER\.FIELDS \(([^()]*)\)\](<[0-9]{1,10}>)?\Z")
_HEADER_FIELD_NAME = re.compile(rb"[A-Z0-9-]{1,64}\Z")
_ATOM = re.compile(rb'[^ \t()\r\n"{}\x00]+')
_QUOTED = re.compile(rb'[^"\\\r\n]*')
_MARKER = re.compile(rb"\{([0-9]{1,10})\+?\}\Z")
_MIME_TOKEN = re.compile(rb"[a-zA-Z0-9!#$%&'*+.^_\x60|~-]{1,127}\Z")


class MailPartError(ValueError):
    """A missing, ambiguous or unsupported IMAP response. Never echo wire data."""


class MailPartLimit(MailPartError):
    """The requested operation exceeds a read budget."""


class MailPartUnsupported(MailPartError):
    """A recognized, narrowly recoverable alternate response; no bytes accepted."""


class MailPartHeaderSubset(MailPartUnsupported):
    """An exact mandatory-field subset may be explicitly requested once."""
    def __init__(self, names):
        super().__init__("header response subset")
        self.names = names  # only static, validated field tokens


def _require(ok):
    if not ok:
        raise MailPartError("invalid IMAP part response")


def _guard(guard):
    if guard is not None and guard() is False:
        raise PermissionError("mailbox access changed")


def _uid(value):
    if type(value) is str and re.fullmatch(r"[1-9][0-9]{0,9}", value):
        value = int(value)
    if type(value) is not int or not 1 <= value <= 4294967295:
        raise ValueError("invalid UID")
    return str(value)


def _quoted(line, pos):
    """Read a quoted value without interpreting any of its bytes as IMAP syntax."""
    out = bytearray()
    while pos < len(line):
        end = _QUOTED.match(line, pos).end()
        out.extend(line[pos:end])
        _require(end < len(line))
        if line[end] == 34:
            return bytes(out), end + 1
        _require(line[end] == 92 and end + 1 < len(line) and line[end + 1] in (34, 92))
        out.append(line[end + 1])
        pos = end + 2
    raise MailPartError("unterminated IMAP string")


def _parse(data, limit):
    """Parse imaplib FETCH lines and (line, opaque literal) segments in one pass."""
    stack = [[]]
    count = 0
    if len(data) > 4096:
        raise MailPartLimit("too many IMAP response segments")
    for row in data:
        if row is None:
            continue
        literal = None
        if isinstance(row, tuple):
            _require(len(row) == 2 and all(isinstance(v, bytes) for v in row))
            line, literal = row
            limit -= len(literal)
        else:
            _require(isinstance(row, bytes))
            line = row
        limit -= len(line)
        if limit < 0:
            raise MailPartLimit("IMAP response too large")
        if literal is not None:
            marker = _MARKER.search(line)
            _require(marker and int(marker[1]) == len(literal))
            line = line[:marker.start()]
        pos = 0
        while pos < len(line):
            c = line[pos]
            if c in (32, 9):
                pos += 1
                continue
            count += 1
            if count > 32768 or len(stack) > MAX_DEPTH + 8:
                raise MailPartLimit("IMAP response too complex")
            if c == 40:
                stack[-1].append([])
                stack.append(stack[-1][-1])
                pos += 1
            elif c == 41:
                _require(len(stack) > 1)
                stack.pop()
                pos += 1
            elif c == 34:
                value, pos = _quoted(line, pos + 1)
                stack[-1].append(value)
            else:
                match = _SECTION.match(line, pos) or _ATOM.match(line, pos)
                _require(match)
                token = match[0]
                stack[-1].append(None if token.upper() == b"NIL" else token)
                pos = match.end()
        if literal is not None:
            stack[-1].append(literal)
    _require(len(stack) == 1 and len(stack[0]) % 2 == 0)
    return stack[0]


def _canonical_fetch_key(value):
    key = b" ".join(value.upper().split())
    match = _HEADER_FIELDS_KEY.fullmatch(key)
    if not match:
        return key
    fields = []
    for token in match.group(1).split():
        # RFC header field names are astrings; allow a quoted name only when
        # its complete content is a valid simple header name. No escapes.
        if token.startswith(b'"') and token.endswith(b'"'):
            token = token[1:-1]
        _require(_HEADER_FIELD_NAME.fullmatch(token))
        fields.append(token)
    _require(fields and len(fields) == len(set(fields)))
    return b"BODY[HEADER.FIELDS (" + b" ".join(sorted(fields)) + b")]" + (match.group(2) or b"")


def _header_phase(section):
    if section == HEADER_FIELDS_COMPAT:
        return "base"
    if section == HEADER_FIELDS_OPTIONAL:
        return "optional"
    if section == HEADER_FIELDS:
        return "expanded"
    if section is not None and section.startswith("HEADER.FIELDS ("):
        return "subset"
    return ""


def _diagnose_header_key(phase, raw, reason):
    """Emit a bounded shape-only diagnostic, never the wire or header values."""
    if not phase:
        return
    key = b" ".join(raw.upper().split()) if isinstance(raw, bytes) else b""
    shape = _HEADER_FIELDS_KEY.fullmatch(key)
    mask = field_count = unknown = duplicate = 0
    origin = "invalid"
    if shape:
        raw_names = shape.group(1).split()
        names = [x[1:-1] if x.startswith(b'"') and x.endswith(b'"') else x for x in raw_names]
        field_count = len(names)
        duplicate = int(len(set(names)) != field_count)
        for i, known in enumerate(_KNOWN_HEADER_NAMES):
            if known in names:
                mask |= 1 << i
        unknown = int(any(x not in _KNOWN_HEADER_NAMES for x in names))
        origin = "absent" if shape.group(2) is None else "zero" if shape.group(2) == b"<0>" else "other"
    stamp = (phase, reason, int(key.startswith(b"BODY[HEADER")), origin,
             field_count, mask, unknown, duplicate)
    # At most 128 distinct diagnostic shapes per process. No timestamps/UIDs
    # or values under application control are included in the log message.
    with _HEADER_DIAG_LOCK:
        if stamp in _HEADER_DIAG_SEEN or len(_HEADER_DIAG_SEEN) >= 128:
            return
        _HEADER_DIAG_SEEN.add(stamp)
    sys.stderr.write("mail_header_shape phase=%s reason=%s body_header=%d origin=%s fields=%d known_mask=%03x unknown_field=%d duplicate_field=%d\n" % stamp)


def _legacy_subset(key):
    match = _HEADER_FIELDS_KEY.fullmatch(key)
    if not match or match.group(2) not in (None, b"<0>"):
        return None
    fields = set(match.group(1).split())
    if fields and fields < set(_BASE_NAMES):
        return tuple(field for field in _BASE_NAMES if field in fields)
    return None


def _header_metadata(name, value):
    """Discard only well-typed fixed unsolicited metadata on header reads."""
    if not isinstance(value, bytes):
        return False
    if name == b"RFC822.SIZE":
        return re.fullmatch(rb"[0-9]{1,12}",value) is not None
    if name == b"INTERNALDATE":
        return re.fullmatch(
            rb"(?: [1-9]|0[1-9]|[12][0-9]|3[01])-(?:JAN|FEB|MAR|APR|MAY|JUN|JUL|AUG|SEP|OCT|NOV|DEC)-[0-9]{4} "
            rb"(?:[01][0-9]|2[0-3]):[0-5][0-9]:(?:[0-5][0-9]|60) [+-](?:[01][0-9]|2[0-3])[0-5][0-9]",
            value, re.I) is not None
    return False


def _fetch(conn, uid, guard, section=None, offset=0, count=0, compat=None, legacy_subset=False):
    if section is None:
        spec, keys, budget = "BODYSTRUCTURE", {b"BODYSTRUCTURE"}, MAX_STRUCTURE
    else:
        base = "BODY[" + section + "]"
        spec = f"BODY.PEEK[{section}]<{offset}.{count}>"
        keys = {f"{base}<{offset}>".encode("ascii")}
        if offset == 0:
            keys.add(base.encode("ascii"))
        budget = count + 8192
    keys = {_canonical_fetch_key(value) for value in keys}
    phase = _header_phase(section)
    if legacy_subset:
        _require(section == HEADER_FIELDS_COMPAT and offset == 0)
    alternate = set()
    subsets = {}
    if compat is not None:
        # Only the two explicit read-only compatibility requests may be retried.
        _require(offset == 0 and ((section == HEADER_FIELDS and compat == HEADER_FIELDS_COMPAT) or
                                 (section == "1" and compat == "TEXT")))
        alternate = {_canonical_fetch_key(f"BODY[{compat}]{origin}".encode("ascii"))
                     for origin in ("<0>", "")}
    _guard(guard)
    try:
        try:
            status, data = conn.uid("FETCH", uid, "(UID " + spec + ")")
        except imaplib.IMAP4.error as exc:
            # imaplib raises on a tagged BAD. Do not retry abort/auth/network errors.
            if alternate and type(exc) is imaplib.IMAP4.error and str(exc).startswith("UID command error: BAD "):
                raise MailPartUnsupported("read command not supported") from None
            raise
    finally:
        _guard(guard)
    if alternate and status in ("BAD", "NO"):
        raise MailPartUnsupported("read command not supported")
    _require(status == "OK" and isinstance(data, (list, tuple)))
    rows = _parse(data, budget)
    found = False
    used_alternate = False
    matched_subset = None
    result = None
    for i in range(0, len(rows), 2):
        seq, fields = rows[i:i + 2]
        _require(isinstance(seq, bytes) and seq.isdigit() and isinstance(fields, list) and not len(fields) % 2)
        record = {}
        for j in range(0, len(fields), 2):
            raw_name = fields[j]
            value = fields[j + 1]
            _require(isinstance(raw_name, bytes))
            try:
                name = _canonical_fetch_key(raw_name)
            except MailPartError:
                _diagnose_header_key(phase, raw_name, "malformed_key")
                raise
            if name in record:
                _diagnose_header_key(phase, raw_name, "duplicate_key")
                raise MailPartError("duplicate FETCH key")
            if name not in keys and name not in alternate and name not in (b"UID", b"FLAGS", b"MODSEQ"):
                subset = _legacy_subset(name) if legacy_subset else None
                if subset:
                    subsets[name] = subset
                    _diagnose_header_key(phase, raw_name, "known_subset")
                elif not (phase and _header_metadata(name, value)):
                    _diagnose_header_key(phase, raw_name, "unknown_key")
                    raise MailPartError("invalid FETCH key")
            record[name] = value
        targets = (keys | alternate | subsets.keys()).intersection(record)
        if not targets:  # unsolicited flag updates never supply the requested data
            _require(b"FLAGS" in record or b"MODSEQ" in record)
            continue
        _require(len(targets) == 1 and not found and record.get(b"UID") == uid.encode("ascii"))
        found = True
        target = targets.pop()
        used_alternate = target in alternate
        matched_subset = subsets.get(target)
        result = record[target]
    if result is not None:
        _require(isinstance(result, list if section is None else bytes))
        if section is not None and len(result) > count:
            raise MailPartLimit("provider exceeded requested range")
    if matched_subset is not None:
        _require(isinstance(result, bytes))
        # All rows, target uniqueness, exact UID, origin and literal bounds
        # have already been checked. Never consume an unexpected subset.
        raise MailPartHeaderSubset(matched_subset)
    if used_alternate:
        # Even a well-formed alternate response is not consumed. Obtain it by
        # an explicit fresh request for exactly that UID, section and range.
        raise MailPartUnsupported("alternate read section")
    return result


def _decode(raw, charset):
    charset = str(charset or "utf-8").strip().lower().replace("_", "-")
    if charset in ("gb2312", "gbk", "x-gbk"):
        charset = "gb18030"
    # Never dispatch arbitrary message-provided codec names or compression codecs.
    if not re.fullmatch(r"(?:utf-?(?:8(?:-sig)?|16|32)(?:-?[bl]e)?|(?:us-)?ascii|gb18030|"
                        r"big5(?:hkscs)?|latin-?[0-9]{1,2}|iso-?8859-?[0-9]{1,2}|windows-125[0-8]|"
                        r"cp(?:125[0-8]|932|949|950)|euc-(?:jp|kr)|iso-2022-jp|shift-jis|koi8-[ru])", charset):
        charset = "utf-8"
    try:
        return raw.decode(charset, "replace")
    except (LookupError, UnicodeError):
        return raw.decode("utf-8", "replace")


def _bytes(value):
    _require(isinstance(value, bytes))
    return value


def _params(node):
    if node is None:
        return {}
    _require(isinstance(node, list) and len(node) % 2 == 0)
    return {_bytes(node[i]).lower(): _bytes(node[i + 1] or b"") for i in range(0, len(node), 2)}


def _filename(params, key):
    # RFC 2231 extended parameters, including split UTF-8 sequences.
    extended = params.get(key + b"*")
    if extended is None and (key + b"*0*" in params or key + b"*0" in params):
        pieces = []
        for i in range(len(params)):
            stem = key + b"*" + str(i).encode("ascii")
            piece = params.get(stem + b"*", params.get(stem))
            if piece is None:
                break
            pieces.append(piece)
        extended = b"".join(pieces)
    if extended is not None:
        pieces = extended.split(b"'", 2)
        charset = pieces[0].decode("ascii", "ignore") if len(pieces) == 3 else "utf-8"
        value = _decode(unquote_to_bytes(pieces[-1]), charset)
    else:
        value = params.get(key, b"").decode("utf-8", "replace")
        if "=?" in value:
            try:
                value = "".join(_decode(v, enc) if isinstance(v, bytes) else v
                                for v, enc in decode_header(value[:4096]))
            except (ValueError, LookupError, UnicodeError):
                pass
    return re.sub(r"[\x00-\x1f\x7f/\\]", "_", value).strip()[:255]


def _cid(raw):
    value = _bytes(raw or b"").decode("utf-8", "replace").strip().strip("<>")
    return "" if len(value) > 998 or re.search(r"[\x00-\x1f\x7f]", value) else value


@dataclass
class _Part:
    idx: int
    path: str
    ctype: str
    size: int
    encoding: str
    charset: str
    filename: str
    cid: str

    def metadata(self):
        return {"idx": self.idx, "filename": self.filename, "contentType": self.ctype,
                "size": self.size, "sizeEstimated": True, "cid": self.cid}


def _plan(structure):
    """Preserve the old 1-based message.walk() positions, never trust client paths."""
    counter = 0
    attachments = []

    def visit(node, path="", depth=0, hidden=False, as_file=False):
        nonlocal counter
        counter += 1
        if counter > MAX_PARTS or depth > MAX_DEPTH:
            raise MailPartLimit("too many MIME parts")
        idx = counter
        _require(isinstance(node, list) and node)
        multi = isinstance(node[0], list)
        if multi:
            n = 0
            while n < len(node) and isinstance(node[n], list):
                n += 1
            _require(n < len(node))
            sub = _bytes(node[n]).lower()
            params = _params(node[n + 1] if len(node) > n + 1 else None)
            disp_pos = n + 2
        else:
            _require(len(node) >= 7)
            main, sub = _bytes(node[0]).lower(), _bytes(node[1]).lower()
            _require(_MIME_TOKEN.fullmatch(main) and _MIME_TOKEN.fullmatch(sub))
            ctype = (main + b"/" + sub).decode("ascii")
            params = _params(node[2])
            embedded = ctype in ("message/rfc822", "message/global")
            disp_pos = 11 if embedded else 9 if main == b"text" else 8
        disp = node[disp_pos] if len(node) > disp_pos else None
        if disp is not None:
            _require(isinstance(disp, list) and disp)
        disposition = _bytes(disp[0]).lower() if disp else b""
        filename = _filename(_params(disp[1]), b"filename") if disp and len(disp) > 1 else ""
        filename = filename or _filename(params, b"name")
        as_file = as_file or bool(filename) or disposition == b"attachment"
        if multi:
            root = 0
            if sub == b"related" and params.get(b"start"):
                start = _cid(params[b"start"])
                for pos, child in enumerate(node[:n]):
                    if len(child) > 3 and not isinstance(child[0], list) and _cid(child[3]) == start:
                        root = pos
                        break
            chosen = None
            for pos, child in enumerate(node[:n]):
                file_only = as_file or (sub == b"related" and pos != root)
                if chosen and sub != b"alternative":
                    file_only = True
                item = visit(child, f"{path}.{pos + 1}" if path else str(pos + 1),
                             depth + 1, hidden, file_only)
                if item and (chosen is None or _rank(item) >= _rank(chosen)):
                    chosen = item
            return chosen

        if embedded and len(node) > 8 and isinstance(node[8], list):
            # The inner message belongs to the attached .eml, not the open mail.
            visit(node[8], path, depth + 1, hidden=True)
        if hidden:
            return None
        _require(re.fullmatch(rb"[0-9]{1,12}", _bytes(node[6])))
        encoding = _bytes(node[5] or b"7bit").decode("ascii", "replace").lower()
        part = _Part(idx, path or "1", ctype, int(node[6]), encoding,
                     params.get(b"charset", b"").decode("ascii", "ignore"),
                     filename or ("message.eml" if embedded else "attachment"), _cid(node[3]))
        if not as_file and ctype in ("text/plain", "text/html"):
            return part
        attachments.append(part)
        return None

    return visit(structure), attachments


def _rank(part):
    return (part.size <= MAX_BODY and part.encoding in _ENCODINGS, part.size > 0, part.ctype == "text/html")


def _payload(conn, uid, part, limit, guard, *, section=None, compat=None):
    if part.size > limit:
        raise MailPartLimit("MIME part too large")
    if part.encoding not in _ENCODINGS:
        raise MailPartError("unsupported transfer encoding")
    raw = bytearray()
    while len(raw) < part.size:
        # Request one extra octet on the last range to detect understated sizes.
        count = min(CHUNK, part.size - len(raw) + 1)
        chunk = _fetch(conn, uid, guard, section or part.path, len(raw), count,
                       compat=compat if not raw else None)
        if chunk is None:
            return None
        _require(len(chunk) == min(count, part.size - len(raw)))
        raw.extend(chunk)
    if part.encoding == "base64":
        try:
            return base64.b64decode(raw.translate(None, b" \t\r\n"), validate=True)
        except binascii.Error as exc:
            raise MailPartError("invalid MIME base64") from exc
    if part.encoding == "quoted-printable":
        return quopri.decodestring(raw)
    return bytes(raw)


def _header_message(raw, names):
    # Preserve raw/folded values and permit ordinary malformed *values* to be
    # handled by existing email header helpers; do not trust names outside the
    # exact requested set, malformed blocks or bytes after the header section.
    parsed = BytesHeaderParser(policy=default).parsebytes(raw)
    allowed = {name.decode("ascii") for name in names}
    clean = BytesHeaderParser(policy=default).parsebytes(b"\r\n")
    terminated = raw in (b"\r\n", b"\n") or raw.endswith((b"\r\n\r\n", b"\n\n"))
    valid = terminated and not parsed.defects and not parsed.get_payload()
    for key, value in parsed.raw_items():
        if key.upper() in allowed:
            clean.set_raw(key, value)
        else:
            valid = False
    return clean, valid


def _read_headers(M, uid, guard):
    base_incomplete = False
    names = _BASE_NAMES
    try:
        raw = _fetch(M, uid, guard, HEADER_FIELDS_COMPAT, 0, MAX_HEADERS + 1,
                     legacy_subset=True)
    except MailPartHeaderSubset as exc:
        # Only static known names from a response whose UID, singleton target,
        # origin and range were already verified. Re-request EXACTLY once.
        names = exc.names
        _require(names and set(names) < set(_BASE_NAMES))
        section = "HEADER.FIELDS (" + b" ".join(names).decode("ascii") + ")"
        raw = _fetch(M, uid, guard, section, 0, MAX_HEADERS + 1)
        base_incomplete = True
    if raw is None:
        return None
    if len(raw) > MAX_HEADERS:
        raise MailPartLimit("headers too large")
    headers, valid = _header_message(raw, names)
    base_incomplete = base_incomplete or not valid
    # Keep both header reads within the original aggregate budget. If the
    # mandatory read wasn't complete, supplemental data cannot restore it.
    remaining = MAX_HEADERS - len(raw)
    if base_incomplete or remaining <= 0:
        return headers, True
    try:
        optional = _fetch(M, uid, guard, HEADER_FIELDS_OPTIONAL, 0, remaining + 1)
    except MailPartError:
        # The entire optional response has been rejected; no unverified bytes
        # or recipient/thread metadata are used. Continue the separately
        # validated mandatory read. Guard/network exceptions are NOT swallowed.
        _guard(guard)
        return headers, True
    except imaplib.IMAP4.error as exc:
        if type(exc) is imaplib.IMAP4.error and str(exc).startswith("UID command error: BAD "):
            _guard(guard)
            return headers, True
        raise
    if optional is None or len(optional) > remaining:
        return headers, True
    supplement, valid = _header_message(optional, _OPTIONAL_NAMES)
    if not valid:
        return headers, True
    # An explicitly supplied but unusable Reply-To is not the same as an
    # absent Reply-To. Never let a UI infer the From address in this case.
    if (any(key.lower() == "reply-to" for key, _ in supplement.raw_items())
            and not mail_reply_headers.addresses(supplement, "Reply-To")):
        return headers, True
    for key, value in supplement.raw_items():
        headers.set_raw(key, value)
    return headers, False


def read_message(M, uid, guard=None):
    """Fetch verified mandatory headers, independent optional metadata, and one body."""
    uid = _uid(uid)
    structure = _fetch(M, uid, guard)
    if structure is None:
        return None
    body, files = _plan(structure)
    if body and body.size > MAX_BODY:
        raise MailPartLimit("message body too large")
    got = _read_headers(M, uid, guard)
    if got is None:
        return None
    headers, incomplete = got
    result = {"headers": headers, "text": "", "html": "", "attachments": [p.metadata() for p in files],
              "reply_headers_incomplete": incomplete}
    if body:
        single_root = not isinstance(structure[0], list) and body.path == "1" and body.idx == 1
        try:
            raw = _payload(M, uid, body, MAX_BODY, guard, compat="TEXT" if single_root else None)
        except MailPartUnsupported:
            if not single_root:
                raise
            raw = _payload(M, uid, body, MAX_BODY, guard, section="TEXT")
            result["body_compatibility"] = True
        if raw is None:
            return None
        result["html" if body.ctype == "text/html" else "text"] = _decode(raw, body.charset)
    _guard(guard)
    return result


def read_attachment(M, uid, index=None, cid=None, guard=None):
    """Resolve one eligible attachment by server-derived index or unique raster CID."""
    uid = _uid(uid)
    if (index is None) == (cid is None):
        raise ValueError("select one attachment")
    if index is not None and (type(index) is not int or not 1 <= index <= MAX_PARTS):
        return None
    if cid is not None and (type(cid) is not str or not cid or len(cid) > 998 or re.search(r"[\x00-\x1f\x7f]", cid)):
        return None
    structure = _fetch(M, uid, guard)
    if structure is None:
        return None
    _, files = _plan(structure)
    if cid is not None:
        match = [p for p in files if p.cid == cid]
        if len(match) != 1 or match[0].ctype not in INLINE_IMAGES:
            return None
    else:
        match = [p for p in files if p.idx == index]
        if not match:
            return None
    part = match[0]
    raw = _payload(M, uid, part, MAX_INLINE if cid is not None else MAX_ATTACHMENT, guard)
    _guard(guard)
    return None if raw is None else (part.filename, part.ctype, raw)
