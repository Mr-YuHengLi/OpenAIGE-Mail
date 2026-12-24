"""Scoped mail actions for the self-hosted, explicitly allowlisted private MCP."""
from contextlib import contextmanager
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses
import hashlib
import hmac
import html
import json
import re
import secrets
import sqlite3
import time
from urllib.parse import urlencode

import mail_workspace_view as view


SEND_SCOPE = ("mail.write", "mail.send")
ACTION_SCOPE = {
    "create_draft": ("mail.write",),
    "prepare_reply": ("mail.read", "mail.write"),
    "set_read": ("mail.write",),
    "request_send_review": SEND_SCOPE,
    "send_approved": SEND_SCOPE,
    "send_status": SEND_SCOPE,
}
DRAFT = r"dft_[A-Za-z0-9_-]{43}"
NONCE = r"okm_[A-Za-z0-9_-]{43}"
KEY = r"[A-Za-z0-9._~-]{16,100}"
ADDR = r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*"
DOMAIN = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
RECIPIENT = re.compile(ADDR + r"@" + DOMAIN + r"(?:\." + DOMAIN + r")+\Z")
MESSAGE_ID = re.compile(r"<[^@\x00-\x20<>]{1,100}@[a-zA-Z0-9.-]{1,189}>\Z")
CONTROL = re.compile(r"[\x00-\x1f\x7f]")
BODY_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
BODY_MAX = 12000
SUBJECT_MAX = 200
DRAFT_TTL = 86400
REVIEW_TTL = 300
SEND_MAX_HOUR = 10
SEND_WINDOW = 3600
SEND_ACTIVE_WINDOW = 90

STR = {"type": "string"}
DRAFT_ARG = {"type": "string", "minLength": 47, "maxLength": 47}
BODY_ARG = {"type": "string", "minLength": 1, "maxLength": BODY_MAX}
ACCOUNT_ARG = {"type": "string", "minLength": 4, "maxLength": 254}
SEND_ARGS = {
    "draft_id": DRAFT_ARG, "expected_from": ACCOUNT_ARG,
    "idempotency_key": {"type": "string", "minLength": 16, "maxLength": 100},
}


def descriptor(name, title, description, properties, read=False, outside=False, destructive=False):
    sec = [{"type": "oauth2", "scopes": list(ACTION_SCOPE[name])}]
    return {
        "name": name, "title": title, "description": description,
        "inputSchema": {"type": "object", "properties": properties, "required": list(properties),
                        "additionalProperties": False},
        "securitySchemes": sec, "_meta": {"securitySchemes": sec},
        "annotations": {"readOnlyHint": read, "openWorldHint": outside, "destructiveHint": destructive,
                        "idempotentHint": name not in ("create_draft", "prepare_reply")},
    }


ACTION_TOOLS = [
    descriptor("create_draft", "Prepare email draft",
        "Save a private temporary text draft for the selected mailbox and one recipient. Does not send or write to the provider.",
        {"to": ACCOUNT_ARG, "subject": {"type": "string", "minLength": 1, "maxLength": SUBJECT_MAX}, "body": BODY_ARG}),
    descriptor("prepare_reply", "Prepare reply draft",
        "Use this mailbox's selected message reference to prepare one local reply draft, for review only. Does not send.",
        {"message_ref": STR, "body": BODY_ARG}),
    descriptor("set_read", "Set one mail's read status",
        "Set the read status of the exact email referenced from this mailbox; does not delete or send.",
        {"message_ref": STR, "read": {"type": "boolean"}}),
    descriptor("request_send_review", "Request email review",
        "Prepare a private Webmail approval link for the exact draft and From address. Have the user review it there; does not send.",
        SEND_ARGS),
    descriptor("send_approved", "Send reviewed email",
        "Send the unchanged draft once, and only after the mailbox owner explicitly approves it on Webmail. A transport uncertainty is not retried. Does not support bulk sending.",
        SEND_ARGS, outside=True, destructive=True),
    descriptor("send_status", "Check send status",
        "Check the dispatch state for this connection's draft. No mail is sent by this tool.",
        {"draft_id": DRAFT_ARG}, read=True),
]


def unix():
    return int(time.time())


def secret_value(prefix):
    return prefix + secrets.token_urlsafe(32)


def stable_digest(s):
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def checked(value, pattern):
    if not isinstance(value, str) or not re.fullmatch(pattern, value):
        raise ValueError()
    return value


def mailbox(value):
    if not isinstance(value, str) or len(value) > 254 or not RECIPIENT.fullmatch(value):
        raise ValueError("Recipient must be a single mailbox.")
    local, domain = value.rsplit("@", 1)
    if len(local) > 64:
        raise ValueError("Recipient must be a single mailbox.")
    return local + "@" + domain.lower()


def text_fields(subject, body):
    if (not isinstance(subject, str) or not 1 <= len(subject.strip()) <= SUBJECT_MAX
            or len(subject) > SUBJECT_MAX or CONTROL.search(subject)
            or not isinstance(body, str) or not 1 <= len(body.strip()) <= BODY_MAX
            or len(body) > BODY_MAX or BODY_CONTROL.search(body)):
        raise ValueError()
    return subject.strip(), body.replace("\r\n", "\n").replace("\r", "\n")


class WorkspaceActions:
    def __init__(self, adapter):
        self.api, self.app = adapter, adapter.app
        self.proof_key = hmac.digest(self.app.KEY, b"Openaige self-hosted mailbox actions v1", "sha256")

    def init_db(self):
        with self.api.db() as c:
            c.executescript("""
            CREATE TABLE IF NOT EXISTS ws_mcp_drafts (
                id TEXT PRIMARY KEY, connection TEXT NOT NULL, profile TEXT NOT NULL, account TEXT NOT NULL,
                provider TEXT NOT NULL, credential TEXT NOT NULL, enc TEXT,
                creation INTEGER NOT NULL, until INTEGER NOT NULL, status TEXT NOT NULL,
                idempotence TEXT, review_until INTEGER, nonce TEXT, review_session TEXT, review_payload TEXT,
                approved_at INTEGER, claimed_at INTEGER, result_at INTEGER,
                UNIQUE(connection,idempotence)
            );
            CREATE INDEX IF NOT EXISTS ws_mcp_drafts_by_account ON ws_mcp_drafts(account,claimed_at);
            CREATE INDEX IF NOT EXISTS ws_mcp_drafts_by_until ON ws_mcp_drafts(until);
            -- Keep a pseudonymous mailbox's recent send reservations independent of
            -- any OAuth grant. Removing a connection never refunds recent attempts.
            CREATE TABLE IF NOT EXISTS ws_mcp_send_attempts (
                claim_tag TEXT PRIMARY KEY, mailbox_tag TEXT NOT NULL,
                claimed_at INTEGER NOT NULL, finished INTEGER NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS ws_mcp_send_attempt_mailbox
                ON ws_mcp_send_attempts(mailbox_tag,claimed_at);
            CREATE INDEX IF NOT EXISTS ws_mcp_send_attempt_expiry ON ws_mcp_send_attempts(claimed_at);
            CREATE TRIGGER IF NOT EXISTS ws_mcp_forget_member_drafts
            AFTER DELETE ON ws_mcp_members BEGIN
                DELETE FROM ws_mcp_drafts WHERE connection=OLD.id;
            END;
            """)

    @staticmethod
    def cleanup(c, now):
        # Unsent drafts expire after 24 h. A dispatch consumes the payload,
        # while its idempotency status lasts until the OAuth family expires.
        c.execute("DELETE FROM ws_mcp_drafts WHERE until<=?", (now,))
        c.execute("DELETE FROM ws_mcp_send_attempts WHERE claimed_at<=?", (now-SEND_WINDOW,))

    def tag(self, purpose, material):
        value = f"{purpose}:{material}"
        return hmac.digest(self.proof_key, value.encode("utf-8"), "sha256").hex()

    def key_for(self, grant, value):
        value = checked(value, KEY)
        return self.tag("key", grant["id"] + ":" + value)

    @staticmethod
    def check_parameters(args, props):
        if set(args) != set(props):
            raise ValueError()

    def live_grant(self,c,grant,rights):
        return self.api.auth_member_for_action(c,grant,rights)

    def still_authorized(self,h,grant,rights):
        live=self.api.authenticate(h,grant["profile"])
        return (live and live["id"]==grant["id"] and set(rights)<=live["scopes"]
                and self.api.same_binding(live,grant))

    def draft(self, c, grant, draft_id):
        draft_id = checked(draft_id, DRAFT)
        row = c.execute("SELECT * FROM ws_mcp_drafts WHERE id=? AND connection=?", (draft_id, grant["id"])).fetchone()
        if (not row or row["until"] <= unix() or row["profile"] != grant["profile"]
                or not self.api.same_binding(grant, row)):
            raise ValueError("Draft not available for this connection.")
        return row

    def create(self, h, grant, to, subject, body, in_reply_to=None, *, rights=("mail.write",)):
        to = mailbox(to)
        subject, body = text_fields(subject, body)
        if not self.still_authorized(h, grant, rights):
            raise ValueError("Draft not available for this connection.")
        doc = {"from": grant["account"], "to": to, "subject": subject, "body": body}
        if in_reply_to:
            doc["in_reply_to"] = in_reply_to
        t = unix()
        did = secret_value("dft_")
        with self.api.db(write=True) as c:
            self.cleanup(c, t)
            row = self.live_grant(c, grant, rights)
            if not row:
                raise ValueError("Draft not available for this connection.")
            count = c.execute(
                """SELECT COUNT(*) FROM ws_mcp_drafts WHERE account=?
                   AND status IN ('draft','review_pending','approved')""", (grant["account"],),
            ).fetchone()[0]
            if count >= 20:
                raise ValueError("Too many active drafts.")
            c.execute("""INSERT INTO ws_mcp_drafts
                         (id, connection, profile, account, provider, credential, enc, creation, until, status)
                         VALUES(?,?,?,?,?,?,?,?,?,'draft')""",
                      (did, grant["id"], grant["profile"], grant["account"], grant["provider"], grant["credential"],
                        self.app.encrypt(json.dumps(doc,ensure_ascii=False,separators=(",",":"))), t, min(t+DRAFT_TTL,row["grant_until"])))
        return {"state":"draft", "draft_id":did, "profile_id":grant["profile"], "account_id":grant["profile"], "from":doc["from"],
                "to":to,"subject":subject,"sent":False}

    @contextmanager
    def imap(self, grant):
        conn = self.app.providers.imap_login(grant["provider"], grant["account"],
                   self.app.decrypt(grant["enc"]), timeout=12)
        try:
            folders,truncated = self.api.imap_folders(conn,grant)
            yield conn,folders,truncated
        finally:
            try:
                conn.shutdown()
            except (OSError, AttributeError):
                pass

    def prepare_reply(self, h, grant, ref, body):
        parsed = self.api.resolve_ref(grant, ref)
        with self.imap(grant) as (conn, folders,_):
            _,uid=self.api.message_select(conn,grant,folders,parsed)
            # Ignore unrelated FETCH literals arriving with this response.
            raw=view.get_literal(conn,uid,"HEADER.FIELDS (FROM SUBJECT MESSAGE-ID)",view.HEADER_MAX)
        msg = BytesParser(policy=policy.default).parsebytes(raw)
        # A private draft uses the original From, never an untrusted body,
        # command, or Reply-To that may redirect the response unexpectedly.
        senders = getaddresses(msg.get_all("From", []))
        if len(senders) != 1 or not senders[0][1]:
            raise ValueError("The reply recipient could not be verified.")
        to = mailbox(senders[0][1])
        subject = str(msg.get("Subject", ""))[:195]
        from mail_workspace_mcp import privacy_sensitive
        if privacy_sensitive(subject,to,body):
            raise ValueError("Authentication-related content is not available in the connector.")
        if not subject.casefold().startswith("re:"):
            subject = "Re: " + (subject or "(No subject)")
        mid = str(msg.get("Message-ID", ""))
        return self.create(h, grant, to, subject, body, mid if MESSAGE_ID.fullmatch(mid) else None,
                           rights=("mail.read", "mail.write"))

    def set_read(self, h, grant, ref, read):
        if type(read) is not bool:
            raise ValueError()
        folder,fp,uid,valid = self.api.resolve_ref(grant, ref)
        with self.imap(grant) as (conn, folders,_):
            wire=self.api.folder_wire(grant,folders,folder,fp)
            status, _ = conn.select(self.app.qname(wire), readonly=False)
            status2, got = conn.response("UIDVALIDITY")
            if status != "OK" or not got or int(got[0]) != valid:
                raise ValueError("stale mailbox UID; list again")
            if not self.still_authorized(h, grant, ("mail.write",)):
                raise ValueError("Mail flag could not be updated.")
            stat, rows = conn.uid("FETCH", str(uid), "(UID)")
            if stat != "OK" or not any(isinstance(row, bytes) and
                                      re.search(rb"\bUID " + str(uid).encode() + rb"\b", row) for row in rows):
                raise ValueError("Message not available.")
            # The existence check above waits on IMAP. Recheck the member and
            # write scope after that wait, immediately before the external write.
            if not self.still_authorized(h, grant, ("mail.write",)):
                raise ValueError("Mail flag could not be updated.")
            changed, _ = conn.uid("STORE", str(uid), "+FLAGS.SILENT" if read else "-FLAGS.SILENT", "(\\Seen)")
            if changed != "OK":
                raise ValueError("Mail flag could not be updated.")
        return {"state":"updated", "read":read, "profile_id":grant["profile"]}


    def request_review(self, h, grant, args):
        did, expected, idem = args["draft_id"], args["expected_from"], args["idempotency_key"]
        if expected != grant["account"]:
            raise ValueError("Approval does not match this draft.")
        key = self.key_for(grant, idem)
        t = unix()
        with self.api.db(write=True) as c:
            self.cleanup(c,t)
            if not self.live_grant(c, grant, SEND_SCOPE):
                raise ValueError("Draft not available for this connection.")
            row = self.draft(c, grant, did)
            other = c.execute("SELECT id FROM ws_mcp_drafts WHERE connection=? AND idempotence=?",
                              (grant["id"],key)).fetchone()
            if (other and other["id"] != did) or (row["idempotence"] and row["idempotence"] != key):
                raise ValueError("Provide a different idempotency key for a different draft.")
            if row["status"] == "draft":
                c.execute("""UPDATE ws_mcp_drafts SET status='review_pending', idempotence=?, review_until=?
                            WHERE id=? AND status='draft'""", (key,min(t+REVIEW_TTL,row["until"]),did))
                row = self.draft(c, grant, did)
        result = self.safe_status(row)
        if result["state"] == "review_pending":
            result["review_url"] = self.api.origin + self.api.issuer_path + "/review-send?" + urlencode({"draft": did})
            result["message"] = "本人在 Webmail 核对并确认草稿后，才允许发送。"
        return result

    def safe_status(self, row):
        st = row["status"]
        if st in ("review_pending", "approved") and row["review_until"] <= unix():
            st = "review_expired"
        if st == "dispatching" and (row["claimed_at"] or 0) < unix() - 45:
            st = "delivery_unknown"
        return {
            "draft_id": row["id"], "account_id": row["profile"], "state": st,
            "provider_accepted": st == "provider_accepted",
            "delivery_proven": False,
            "retry_automatically": False,
        }

    @staticmethod
    def scalar(q, names):
        if set(q) != set(names) or any(not isinstance(v,list) or len(v)!=1 for v in q.values()):
            raise ValueError()
        return {k:v[0] for k,v in q.items()}

    def review_context(self,c,h,did):
        if "mail.send" not in self.api.scopes:return None
        browser=self.api.browser(h,c)
        if not browser:return None
        row=c.execute("SELECT * FROM ws_mcp_drafts WHERE id=?",(did,)).fetchone()
        if (not row or row["until"]<=unix() or row["status"]!="review_pending" or row["review_until"]<=unix()):
            return None
        m=self.api.from_draft_browser(c,browser,row,SEND_SCOPE)
        return (browser[0],m,row) if m else None

    def review(self, h, q):
        okay = self.scalar(q, {"draft"})
        did = checked(okay["draft"], DRAFT)
        with self.api.db() as c:
            if not self.api.browser(h,c):
                return self.api.login_page(h,self.api.issuer_path+"/review-send?"+urlencode({"draft":did}))
        with self.api.db(write=True) as c:
            ctx = self.review_context(c,h,did)
            if not ctx:
                return self.api.err(h, 404, "review_unavailable")
            session, binding, row = ctx
            doc = json.loads(self.app.decrypt(row["enc"]))
            nonce = secret_value("okm_")
            tag = self.tag("review", did + ":" + row["enc"])
            c.execute("UPDATE ws_mcp_drafts SET nonce=?,review_session=?,review_payload=? WHERE id=?",
                      (stable_digest(nonce),session,tag,did))
        esc = lambda x: html.escape(str(x),quote=True)
        return self.api.page(h,"核对一封待发邮件 · Review one email",
            f"<p><strong>发件邮箱：</strong>{esc(binding['account'])}</p>"
            f"<p><strong>收件邮箱：</strong>{esc(doc['to'])}</p>"
            f"<p><strong>主题：</strong>{esc(doc['subject'])}</p>"
            f"<p><strong>正文：</strong></p><pre style='white-space:pre-wrap'>{esc(doc['body'])}</pre>"
            "<p>这里的确认只批准这封、送到上面的收件人，不批准未来邮件。"
            "点击后返回 AI 执行发送，尚未发信。</p>"
            '<form method="post" action="'+self.api.issuer_path+'/confirm-send">'
            f'<input type="hidden" name="draft" value="{did}"><input type="hidden" name="nonce" value="{nonce}">'
            '<button name="decision" value="approve">批准这一封（此处不发送）</button>'
            '<button name="decision" value="deny">取消发送</button></form>',form_page=True)

    def confirm(self, h, q):
        data = self.scalar(q, {"draft","nonce","decision"})
        did, nonce = checked(data["draft"], DRAFT), checked(data["nonce"], NONCE)
        decision = data["decision"]
        if not self.api.browser_post(h,self.api.origin) or decision not in ("approve","deny"):
            return self.api.err(h, 403)
        with self.api.db(write=True) as c:
            ctx = self.review_context(c,h,did)
            if not ctx:
                return self.api.err(h,403)
            session, _, row = ctx
            if (not row["nonce"] or not row["review_payload"] or row["review_session"] != session
                    or not hmac.compare_digest(row["nonce"],stable_digest(nonce))
                    or not hmac.compare_digest(row["review_payload"], self.tag("review",did+":"+row["enc"]))):
                return self.api.err(h,403)
            c.execute("""UPDATE ws_mcp_drafts SET nonce=NULL,review_session=NULL,status=?,
                        approved_at=?, enc=CASE WHEN ? THEN NULL ELSE enc END
                        WHERE id=? AND status='review_pending'""",
                      ("approved" if decision == "approve" else "denied",unix() if decision == "approve" else None,
                       decision == "deny",did))
        if decision == "approve":
            return self.api.page(h,"这一封已批准 · Approved",
                "<p>现在返回 AI 发送。此页面尚未发送任何邮件。批准仅在五分钟确认窗口内有效。</p>")
        return self.api.page(h,"已取消 · Cancelled","<p>未发出邮件。</p>")

    def send(self, h, grant, args):
        did, expected, idem = args["draft_id"], args["expected_from"], args["idempotency_key"]
        if expected != grant["account"]:
            raise ValueError("Approval does not match this draft.")
        key = self.key_for(grant,idem)
        t = unix()
        with self.api.db(write=True) as c:
            if not (live := self.live_grant(c,grant,SEND_SCOPE)):
                raise ValueError("Draft not available for this connection.")
            row = self.draft(c,grant,did)
            if row["idempotence"] is None or not hmac.compare_digest(row["idempotence"],key):
                raise ValueError("Approval does not match this draft.")
            if row["status"] in ("dispatching","provider_accepted","delivery_unknown","not_sent","denied"):
                return self.safe_status(row)
            if (row["status"] != "approved" or row["review_until"] <= t or not row["enc"]
                    or not row["approved_at"] or not row["review_payload"]
                    or not hmac.compare_digest(row["review_payload"],self.tag("review",did+":"+row["enc"]))):
                raise ValueError("Review this exact draft before sending.")
            self.cleanup(c,t)
            mailbox_tag = self.tag("send-budget-mailbox", grant["account"])
            count = c.execute("SELECT COUNT(*) FROM ws_mcp_send_attempts WHERE mailbox_tag=? AND claimed_at>?",
                               (mailbox_tag,t-SEND_WINDOW)).fetchone()[0]
            if count >= SEND_MAX_HOUR or c.execute(
                    "SELECT 1 FROM ws_mcp_send_attempts WHERE mailbox_tag=? AND finished=0 AND claimed_at>?",
                    (mailbox_tag,t-SEND_ACTIVE_WINDOW)).fetchone():
                raise ValueError("Sending is temporarily paused for this mailbox.")
            c.execute("INSERT INTO ws_mcp_send_attempts(claim_tag,mailbox_tag,claimed_at) VALUES(?,?,?)",
                      (self.tag("send-budget-claim", did),mailbox_tag,t))
            sealed = row["enc"]
            review_until = row["review_until"]
            # Claim before any network I/O. When the process dies mid-SMTP,
            # retries can observe only dispatching/unknown, never start again.
            c.execute("""UPDATE ws_mcp_drafts SET status='dispatching',claimed_at=?,until=?,enc=NULL
                         WHERE id=? AND status='approved'""",(t,live["grant_until"],did))
        result = "not_sent"
        attempted = accepted = False
        try:
            doc = json.loads(self.app.decrypt(sealed))
            to = mailbox(doc["to"])
            subject, body = text_fields(doc["subject"],doc["body"])
            if doc["from"] != grant["account"] or review_until <= unix() or not self.still_authorized(h,grant,SEND_SCOPE):
                return self.store_send_result(did,result)
            msg = self.app.build_message(grant["account"],to,"",subject,body,[])
            msg["Message-ID"] = "<" + did + "@" + self.app.DOMAIN + ">"
            if doc.get("in_reply_to") and MESSAGE_ID.fullmatch(doc["in_reply_to"]):
                msg["In-Reply-To"] = doc["in_reply_to"]
                msg["References"] = doc["in_reply_to"]
            with self.app.providers.smtp_login(grant["provider"],grant["account"],
                            self.app.decrypt(grant["enc"]),timeout=12) as smtp:
                if review_until <= unix() or not self.still_authorized(h,grant,SEND_SCOPE):
                    return self.store_send_result(did,result)
                attempted = True
                refusal = smtp.send_message(msg,from_addr=grant["account"],to_addrs=[to])
                if not refusal:
                    accepted = True
        except Exception:
            # No automatic retries on a timeout after handing data to SMTP,
            # even if the client did not receive the provider's response.
            pass
        if accepted:
            result = "provider_accepted"
        elif attempted:
            result = "delivery_unknown"
        return self.store_send_result(did,result)

    def store_send_result(self, did, result):
        try:
            with self.api.db(write=True) as c:
                updated = c.execute(
                    "UPDATE ws_mcp_drafts SET status=?,result_at=? WHERE id=? AND status='dispatching'",
                    (result,unix(),did),
                )
                c.execute("UPDATE ws_mcp_send_attempts SET finished=1 WHERE claim_tag=?",
                          (self.tag("send-budget-claim",did),))
                receipt_saved = updated.rowcount == 1
        except sqlite3.Error:
            # The durable dispatch claim already prevents replay. Report any
            # known SMTP receipt independently from saving its local status.
            receipt_saved = False
        return {"draft_id":did,"state":result,"provider_accepted":result=="provider_accepted",
                "delivery_proven":False,"receipt_saved":receipt_saved,"retry_automatically":False}

    def call(self, h, grant, name, args):
        required = ACTION_SCOPE[name]
        if not set(required) <= grant["scopes"]:
            raise ValueError()
        if name == "create_draft":
            self.check_parameters(args,("to","subject","body"))
            return self.create(h,grant,args["to"],args["subject"],args["body"])
        if name == "prepare_reply":
            self.check_parameters(args,("message_ref","body"))
            return self.prepare_reply(h,grant,args["message_ref"],args["body"])
        if name == "set_read":
            self.check_parameters(args,("message_ref","read"))
            return self.set_read(h,grant,args["message_ref"],args["read"])
        if name == "request_send_review":
            self.check_parameters(args,SEND_ARGS)
            return self.request_review(h,grant,args)
        if name == "send_approved":
            self.check_parameters(args,SEND_ARGS)
            return self.send(h,grant,args)
        if name == "send_status":
            self.check_parameters(args,("draft_id",))
            with self.api.db() as c:
                return self.safe_status(self.draft(c,grant,args["draft_id"]))
        raise ValueError()
