"""Browser drafts only. No SMTP, credentials, plaintext spool, or implicit replay."""
from contextlib import closing
from email import policy
from email.errors import NonASCIILocalPartDefect, UndecodableBytesDefect
from email.message import EmailMessage
import hmac
import imaplib
import json
import re
import sqlite3
import time

import mail_parts


class DraftError(ValueError):
    def __init__(self, code, message, status=409):
        super().__init__(message)
        self.code, self.status = code, status


def _conflict():
    return DraftError("draft_conflict", "草稿或邮箱已变化。请复制修改并核对草稿箱，不要重复保存。")


def _unknown():
    return DraftError("draft_unknown", "草稿写入或旧稿清理结果未确认。请复制修改、检查草稿箱，勿重复提交。")


def _mac(box, *args):
    payload = json.dumps(["browser-draft-v1", *args], separators=(",", ":")).encode()
    return hmac.digest(box.a.KEY, payload, "sha256").hex()


def _number(n):
    return type(n) is int and 0 < n <= 0xffffffff


def _wire(folders):
    wire = folders.get("drafts")
    if (not wire or wire.upper() == "INBOX" or
            any(wire == folders.get(k) for k in ("sent", "trash", "inbox")) or
            (hasattr(folders, "rows") and not any(r["key"] == "drafts" for r in folders.rows))):
        raise DraftError("draft_unsupported", "未确认服务商的草稿箱，未写入。")
    return wire


def _receipt(box, wire, uid, save_id, revision):
    return dict(member_id=box.record[1], uid=uid, uid_validity=box.validity,
                save_id=save_id, revision=revision,
                draft_ref=_mac(box, "receipt", box.record, wire, box.validity, uid, save_id, revision))


def _verify(box, wire, data, previous):
    uid, sid = data["draftUid"], data["save_id"]
    ref = data.get("draft_ref")
    if (not _number(uid) or data["uid_validity"] != box.validity or
            not isinstance(ref, str) or not re.fullmatch("[0-9a-f]{64}", ref) or
            not hmac.compare_digest(ref, _receipt(box, wire, uid, sid, previous)["draft_ref"])):
        raise _conflict()


_ATOM = r"[A-Za-z0-9!#$%&'*+\-/=?^_\x60{|}~]+"
_DOT = _ATOM + r"(?:\." + _ATOM + r")*"
_ID = re.compile("<" + _DOT + "@" + _DOT + ">")


def _thread(parent, refs):
    if (not isinstance(refs, list) or len(refs) > 30 or not isinstance(parent, str) or
            (refs and not parent) or any(not isinstance(x, str) or len(x) > 998 or
            not _ID.fullmatch(x) for x in (refs + ([parent] if parent else [])))):
        raise ValueError("invalid thread")
    if not parent:
        return []
    items = [*dict.fromkeys(x for x in refs if x!=parent),parent]
    while len(items) > 30 or len(" ".join(items)) > 7000:
        items.pop(1)
    return items


def _address_header_valid(msg,key):
    """Safely recover RFC 6532 addresses from BytesHeaderParser surrogates."""
    try:
        h=msg[key]
        if not h:return True
        if not all(isinstance(x,(NonASCIILocalPartDefect,UndecodableBytesDefect)) for x in h.defects):
            return False
        if any(isinstance(x,UndecodableBytesDefect) for x in h.defects):
            raw=[v for k,v in msg.raw_items() if k.lower()==key.lower()]
            if len(raw)!=1:return False
            # Strict decode: never 'repair' invalid provider bytes or silently
            # replace characters. Reparse the parser's unfolded Unicode display.
            raw[0].encode("utf-8","surrogateescape").decode("utf-8","strict")
            if "\ufffd" in str(h):return False
            check=EmailMessage(policy=policy.SMTPUTF8);check[key]=str(h);h=check[key]
        return all(isinstance(x,NonASCIILocalPartDefect) for x in h.defects)
    except (ValueError,UnicodeError,TypeError,IndexError,RecursionError):
        return False


def read(box, conn, folders, uid, part):
    """Only a verified, plain single-part Drafts message can be replaced."""
    try:
        if part["html"] or "\ufffd" in part["text"]:
            return {}
        wire = _wire(folders)
        tree = mail_parts._fetch(conn, str(uid), box.guard)
        if not tree:
            return {}
        body, files = mail_parts._plan(tree)
        attached=[]
        if isinstance(tree[0],list):
            from mail_draft_attachments import simple_parts, descriptors
            safe=simple_parts(tree)
            if safe is None:return {}
            attached=descriptors(box,wire,uid,safe)
        elif files or not body or body.ctype != "text/plain":
            return {}
        # Batch2 requests these bounded fields with the main header FETCH.
        # If a different edition does not request them, never guess an omitted Bcc.
        fields=set(re.findall(r"[A-Z][A-Z-]*",mail_parts.HEADER_FIELDS.upper()))
        if not {"BCC","IN-REPLY-TO","REFERENCES"}.issubset(fields):
            return {}
        headers=extra=part["headers"]
        if headers.defects:
            return {}
        for src, keys in ((extra, ("Bcc", "References", "In-Reply-To")),
                          (headers, ("To", "Cc", "Subject", "From"))):
            for key in keys:
                if len(src.get_all(key, [])) > 1:
                    return {}
                if key in src:
                    if key in ("To","Cc","Bcc","From"):
                        if not _address_header_valid(src,key):return {}
                    elif src[key].defects:return {}
        parent = str(extra.get("In-Reply-To", "")).strip()
        refs = _thread(parent, str(extra.get("References", "")).split())
        sid = _mac(box, "reopen", box.record, wire, box.validity, uid)[:32]
        return {**_receipt(box, wire, uid, sid, 0), "to": str(headers.get("To", "")),
                "cc": str(headers.get("Cc", "")), "bcc": str(extra.get("Bcc", "")),
                "inReplyTo": parent, "references": refs, "attachmentRefs": attached}
    except (ValueError, TypeError, UnicodeError, IndexError):
        return {}  # Readable but not safely round-trippable; keep original untouched.


def _message(box, data):
    to, cc, bcc, subject, body = (data.get(k, "") for k in ("to", "cc", "bcc", "subject", "body"))
    if (not all(isinstance(s, str) for s in (to, cc, bcc, subject, body)) or
            not any(s.strip() for s in (to, cc, bcc, subject, body)) or
            data.get("attachments") or data.get("files") or
            any(re.search(r"[\0-\x1f\x7f]", v) for v in (to, cc, bcc, subject))):
        raise ValueError("invalid draft")
    msg = box.a.build_message(box.email, to, cc, subject, body, [])
    if bcc:
        msg["Bcc"] = bcc  # Draft-only MIME. Never pass this message to SMTP.
    recipients=[]
    for key in ("To", "Cc", "Bcc"):
        if key in msg and not _address_header_valid(msg,key):
            raise ValueError("incomplete address")
        if msg[key]:
            for address in msg[key].addresses:
                if not address.username or not address.domain:raise ValueError("invalid address")
                if address.addr_spec not in recipients:recipients.append(address.addr_spec)
    if len(recipients)>100:raise ValueError("recipient count")
    parent = data.get("inReplyTo", "")
    refs = _thread(parent, data.get("references", []))
    if parent:
        msg["In-Reply-To"] = parent
        msg["References"] = " ".join(refs)
    payload = msg.as_bytes(policy=policy.SMTPUTF8 if not (box.email+"".join(recipients)).isascii() else policy.SMTP)
    head, sep, text = payload.partition(b"\r\n\r\n")
    if not sep or len(head) > mail_parts.MAX_HEADERS or len(text) > mail_parts.MAX_BODY:
        raise DraftError("draft_size", "文字草稿过大，未保存。请精简后手动保存。", 413)
    return payload


def _resource(box, wire, uid):
    # Shared by all authorized tabs/browser workspaces for this same real mailbox.
    return _mac(box, "replacing", box.provider, box.email, wire, box.validity, uid)


def _claim(box, tags, release=False):
    # Commit before APPEND. Store only keyed, opaque operation/resource IDs.
    # A crash, lost reply or concurrent tab cannot replay a consumed revision.
    with box.a._db_lock, closing(box.a.db()) as c, c:
        if release:
            c.executemany("DELETE FROM browser_draft_writes WHERE tag=?", [(t,) for t in tags])
            return
        c.execute("CREATE TABLE IF NOT EXISTS browser_draft_writes(tag TEXT PRIMARY KEY, expires INTEGER NOT NULL)")
        c.execute("CREATE INDEX IF NOT EXISTS browser_draft_expiry ON browser_draft_writes(expires)")
        now = int(time.time())
        c.execute("DELETE FROM browser_draft_writes WHERE expires < ?", (now,))
        try:
            c.executemany("INSERT INTO browser_draft_writes VALUES (?,?)",
                          [(t, now + box.a.workspace.TTL + 60) for t in tags])
        except sqlite3.IntegrityError:
            raise _conflict() from None


def _present(conn, uid):
    status, rows = conn.uid("FETCH", str(uid), "(UID FLAGS)")
    if status != "OK" or not rows or len(rows) != 1 or not isinstance(rows[0], bytes):
        raise _conflict()
    ids = re.findall(rb"\bUID (\d+)\b", rows[0], re.I)
    if ids != [str(uid).encode()] or b"\\deleted" in rows[0].lower():
        raise _conflict()


def _appenduid(conn, result, validity, previous):
    _, extra = conn.response("APPENDUID")
    codes = {v for v in (extra or []) if v is not None}
    for v in result or ():
        if isinstance(v, bytes) and v.upper().startswith(b"[APPENDUID"):
            m = re.match(rb"^\[APPENDUID ([0-9]+ [0-9]+)\](?: |$)", v, re.I)
            if not m:
                raise _unknown()
            codes.add(m[1])
    if len(codes) != 1 or not re.fullmatch(rb"[1-9][0-9]{0,9} [1-9][0-9]{0,9}", next(iter(codes))):
        raise _unknown()
    val, uid = map(int, codes.pop().split())
    if val != validity or not _number(uid) or uid <= (previous or 0):
        raise _unknown()
    return uid


def save(box, data, *, prepared=None):
    sid, rev, old = data.get("save_id"), data.get("revision"), data.get("draftUid")
    if (not isinstance(sid, str) or not re.fullmatch("[0-9a-f]{32}", sid) or
            not _number(rev) or data.get("member_id") != box.record[1]):
        raise _conflict()
    if old is not None:
        if not _number(old) or not _number(data.get("uid_validity")):
            raise _conflict()
        box.expect("drafts", data["uid_validity"])
    elif rev != 1 or data.get("uid_validity") is not None or data.get("draft_ref") is not None:
        raise _conflict()
    try:
        payload = _message(box, data) if prepared is None else None
    except DraftError:
        raise
    except Exception:
        raise DraftError("draft_invalid", "请补全地址或检查草稿字段。未写入草稿箱。", 422) from None
    started = False

    def work(conn, folders):
        nonlocal started
        if started:
            raise _unknown()
        wire = _wire(folders)
        if not box.a.scoped_imap_cap(conn, "UIDPLUS"):
            raise DraftError("draft_unsupported", "该邮箱未提供 UIDPLUS，已停用草稿保存。")
        name = box.a.qname(wire)
        conn.select(name)
        if not _number(box.validity):
            raise _conflict()
        tags = [_mac(box, "save", box.record, sid, rev)]
        if old is not None:
            _verify(box, wire, data, rev - 1)
            _present(conn, old)
            if prepared is None:
                actual=mail_parts._fetch(conn,str(old),box.guard)
                if not actual or isinstance(actual[0],list):
                    raise DraftError("draft_unsupported","此草稿含附件，请使用支持附件的编辑器。")
            tags.append(_resource(box, wire, old))
        plan=None
        if prepared is not None:
            plan=prepared(conn,wire,old)
        conn.response("APPENDUID")  # discard receipts belonging to earlier operations
        conn.check_validity()
        box.guard()
        _claim(box, tags)
        started = True
        try:
            if plan is None:
                status, result = conn.append(name, r"(\Draft)", imaplib.Time2Internaldate(time.time()), payload)
            else:
                from imap_draft_stream import append_literal
                size,chunks,expected=plan
                status,result=append_literal(conn,name,size,chunks(),box.guard,time.monotonic()+300)
            if status == "NO":
                _claim(box, tags, release=True)
                raise DraftError("draft_rejected", "服务商未接受草稿，原稿保留。请检查容量后手动保存。", 422)
            if status != "OK":
                raise _unknown()
            uid = _appenduid(conn, result, box.validity, old)
            conn.check_validity()
            box.guard()
            attached=[]
            if plan is not None:
                from mail_draft_attachments import simple_parts, descriptors, verify_new_parts
                conn.select(name)
                actual=mail_parts._fetch(conn,str(uid),box.guard)
                if not actual:raise _unknown()
                safe=simple_parts(actual)
                if expected:
                    if safe is None or not verify_new_parts(conn,uid,safe,expected,box.guard,time.monotonic()+300):raise _unknown()
                    attached=descriptors(box,wire,uid,safe)
                else:
                    if safe is not None or isinstance(actual[0],list):raise _unknown()
            if old is not None:
                # Re-select before targeted cleanup; never issue an unscoped EXPUNGE.
                conn.select(name)
                try:
                    _present(conn, uid)
                except DraftError:
                    raise _unknown() from None
                box.a.scoped_delete_uids(conn, str(old))
            return {"ok": True, **_receipt(box, wire, uid, sid, rev), "attachmentRefs":attached}
        except DraftError:
            raise
        except Exception:
            # Mailbox.run retries transport failures. Never let one escape after APPEND.
            broken, box.box.conn = box.box.conn, None
            try:
                broken.shutdown()
            except Exception:
                pass
            raise _unknown() from None

    try:
        return box.run(work)
    except DraftError:
        raise
    except Exception:
        if started:
            raise _unknown() from None
        raise DraftError("draft_not_written", "未写入。请核对邮箱、草稿版本及服务商可用性。", 409) from None


def sent_target(box, data, *, remove=False):
    """Verify the exact current receipt, not just a matching numeric UID."""
    def work(conn, folders):
        wire = _wire(folders)
        conn.select(box.a.qname(wire), readonly=not remove)
        _verify(box, wire, data, data.get("revision"))
        _present(conn, data["draftUid"])
        if not remove and "retainedRefs" not in data:
            actual=mail_parts._fetch(conn,str(data["draftUid"]),box.guard)
            if not actual or isinstance(actual[0],list):
                raise DraftError("draft_unsupported","此草稿含附件，请使用支持附件的编辑器。")
        tag = _resource(box, wire, data["draftUid"])
        lease = getattr(box.h, "_draft_submission", None)
        if remove:
            if lease != (box, tag):
                raise _conflict()
            box.a.scoped_delete_uids(conn, str(data["draftUid"]))
        elif not lease:
            _claim(box, [tag])
            box.h._draft_submission = (box, tag)
        elif lease != (box, tag):
            raise _conflict()
    if (not isinstance(data.get("save_id"), str) or not _number(data.get("uid_validity"))
            or "draft_ref" not in data):
        raise _conflict()
    box.run(work)


def finish_submission(handler):
    # Do not hold an IMAP or SQLite lock through a slow upload/SMTP transfer.
    lease = vars(handler).pop("_draft_submission", None)
    consumed = vars(handler).pop("_draft_submission_consumed",False)
    if lease and not consumed:
        box, tag = lease
        try:
            _claim(box, [tag], release=True)
        except sqlite3.Error:
            pass  # lease fails closed until expiry; never reinterpret a delivery result
