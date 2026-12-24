"""Selective IMAP reads for an already selected mailbox. No cache or flag changes.

The caller owns SELECT, UIDVALIDITY, revocation and sanitizing the selected HTML.
The limits below apply to transfer-encoded octets, not decoded attachment sizes.
"""
import base64
import binascii
from dataclasses import dataclass
from email.header import decode_header
from email.parser import BytesHeaderParser
from email.policy import default
import quopri
import re
from urllib.parse import unquote_to_bytes


MAX_STRUCTURE = 256 * 1024
MAX_HEADERS = 64 * 1024
MAX_BODY = 2 * 1024 * 1024
MAX_ATTACHMENT = 25 * 1024 * 1024
MAX_INLINE = 5 * 1024 * 1024
CHUNK = 1024 * 1024
MAX_PARTS = 512
MAX_DEPTH = 24
HEADER_FIELDS = "HEADER.FIELDS (FROM TO CC BCC REPLY-TO SUBJECT DATE MESSAGE-ID IN-REPLY-TO REFERENCES)"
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


def _fetch(conn, uid, guard, section=None, offset=0, count=0):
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
    _guard(guard)
    try:
        status, data = conn.uid("FETCH", uid, "(UID " + spec + ")")
    finally:
        _guard(guard)
    _require(status == "OK" and isinstance(data, (list, tuple)))
    rows = _parse(data, budget)
    found = False
    result = None
    for i in range(0, len(rows), 2):
        seq, fields = rows[i:i + 2]
        _require(isinstance(seq, bytes) and seq.isdigit() and isinstance(fields, list) and not len(fields) % 2)
        record = {}
        for j in range(0, len(fields), 2):
            name = fields[j]
            _require(isinstance(name, bytes))
            name = _canonical_fetch_key(name)
            _require(name not in record and (name in keys or name in (b"UID", b"FLAGS", b"MODSEQ")))
            record[name] = fields[j + 1]
        targets = keys.intersection(record)
        if not targets:  # unsolicited flag updates never supply the requested data
            _require(b"FLAGS" in record or b"MODSEQ" in record)
            continue
        _require(len(targets) == 1 and not found and record.get(b"UID") == uid.encode("ascii"))
        found = True
        result = record[targets.pop()]
    if result is not None:
        _require(isinstance(result, list if section is None else bytes))
        if section is not None and len(result) > count:
            raise MailPartLimit("provider exceeded requested range")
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


def _payload(conn, uid, part, limit, guard):
    if part.size > limit:
        raise MailPartLimit("MIME part too large")
    if part.encoding not in _ENCODINGS:
        raise MailPartError("unsupported transfer encoding")
    raw = bytearray()
    while len(raw) < part.size:
        # Request one extra octet on the last range to detect understated sizes.
        count = min(CHUNK, part.size - len(raw) + 1)
        chunk = _fetch(conn, uid, guard, part.path, len(raw), count)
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


def read_message(M, uid, guard=None):
    """Fetch a header subset, one preferred text section, and attachment metadata."""
    uid = _uid(uid)
    structure = _fetch(M, uid, guard)
    if structure is None:
        return None
    body, files = _plan(structure)
    if body and body.size > MAX_BODY:
        raise MailPartLimit("message body too large")
    raw_headers = _fetch(M, uid, guard, HEADER_FIELDS, 0, MAX_HEADERS + 1)
    if raw_headers is None:
        return None
    if len(raw_headers) > MAX_HEADERS:
        raise MailPartLimit("headers too large")
    result = {"headers": BytesHeaderParser(policy=default).parsebytes(raw_headers),
              "text": "", "html": "", "attachments": [p.metadata() for p in files]}
    if body:
        raw = _payload(M, uid, body, MAX_BODY, guard)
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
