"""EXPERIMENTAL: bounded IMAP APPEND literal transport, no content persistence.

Not wired into production. Caller must serialize access, pin UIDVALIDITY and
workspace/receipt, resolve source parts before APPEND, and convert any failure
after command transmission to an unknown outcome (never replay).
"""
import imaplib, re, time

class AppendUncertain(ValueError):
    """Connection is unusable and APPEND must not be replayed."""

def append_literal(conn, mailbox, size, chunks, guard, deadline, *, sent=False):
    """APPEND preencoded CRLF MIME bytes; each chunk must be <= 64 KiB.

    No full-message memory allocation, no temporary file. Synchronizing literal:
    a provider NO before continuation is returned as a tagged rejection. Any
    exception after wire command closes connection to avoid protocol desync.
    """
    if type(size) is not int or size<1 or conn.state not in ("AUTH","SELECTED") or conn.utf8_enabled:
        raise ValueError("unsupported APPEND transport")
    if conn.literal is not None: raise ValueError("literal already pending")
    if isinstance(mailbox,str): mailbox=mailbox.encode(conn._encoding)
    if not isinstance(mailbox,bytes) or not re.fullmatch(rb'"(?:[^"\\\x00-\x1f\x7f]|\\["\\])*"',mailbox):
        raise ValueError("unsafe mailbox")
    # Preserve imaplib command machinery, including tagged responses.
    if 'READ-ONLY' in conn.untagged_responses and not conn.is_readonly:
        raise conn.readonly("mailbox status changed to READ-ONLY")
    for key in ("OK","NO","BAD"):conn.untagged_responses.pop(key,None)
    guard()
    if time.monotonic()>deadline:raise TimeoutError("deadline")
    tag=conn._new_tag()
    date=imaplib.Time2Internaldate(time.time()).encode("ascii")
    flags=b" (\\Seen) " if sent else b" (\\Draft) "
    command=tag+b" APPEND "+mailbox+flags+date+b" {"+str(size).encode("ascii")+b"}\r\n"
    try:
        conn.send(command)
        while conn._get_response():
            if conn.tagged_commands[tag]:
                return conn._command_complete("APPEND",tag)
            guard()
            if time.monotonic()>deadline:raise TimeoutError("deadline")
        total=0
        for data in chunks:
            guard()
            if time.monotonic()>deadline:raise TimeoutError("deadline")
            if type(data) is not bytes or not data or len(data)>65536 or total+len(data)>size:
                raise ValueError("invalid literal segment")
            conn.send(data)
            total+=len(data)
        if total!=size:raise ValueError("truncated literal")
        guard()
        conn.send(b"\r\n")
        return conn._command_complete("APPEND",tag)
    except BaseException as exc:
        # Do not let Box.run reconnect and replay. A dead connection may receive
        # an APPENDUID only after our network loss: the draft must be reconciled.
        try:conn.shutdown()
        except Exception:pass
        if isinstance(exc,(KeyboardInterrupt,SystemExit)):raise
        raise AppendUncertain("APPEND not confirmed") from None
