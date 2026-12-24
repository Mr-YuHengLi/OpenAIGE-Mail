"""Validated address and bounded RFC Message-ID fields for browser compose."""
import re
from email.errors import MessageError, NonASCIILocalPartDefect

# Conservative dot-atom subset. Invalid legacy identifiers are ignored on read.
_ID = re.compile(r"<[A-Za-z0-9!#$%&'*+\-/=?^_`{|}~]+(?:\.[A-Za-z0-9!#$%&'*+\-/=?^_`{|}~]+)*@[A-Za-z0-9!#$%&'*+\-/=?^_`{|}~]+(?:\.[A-Za-z0-9!#$%&'*+\-/=?^_`{|}~]+)*>")
def ids(value):
    if not isinstance(value,str) or len(value)>65536:
        return []
    result=[]
    seen=set()
    for token in value.split():
        if len(token)<=998 and _ID.fullmatch(token) and token not in seen:
            seen.add(token)
            result.append(token)
    return result

def addresses(msg, name):
    try:
        headers=msg.get_all(name,[])
        if len(headers)!=1:return []
        h=headers[0]
        if not h or any(not isinstance(defect,NonASCIILocalPartDefect) for defect in h.defects):return []
        return [a.addr_spec for a in h.addresses if a.username and a.domain and not any(ord(c)<32 or ord(c)==127 for c in a.addr_spec)]
    except (AttributeError,ValueError,TypeError,IndexError,RecursionError,MessageError):
        return []

def _thread_ids(msg, name):
    # Headerregistry parses fields lazily. Even malformed Message-ID values
    # can throw IndexError on Python 3.12. Read the raw unfolded-safe ID
    # tokens instead; invalid/duplicate optional metadata must not hide mail.
    try:
        raw=[value for key,value in msg.raw_items() if key.lower()==name.lower()]
        if len(raw)!=1:return []
        return ids(raw[0])
    except (AttributeError,ValueError,TypeError,IndexError,RecursionError,MessageError):
        return []

def read_fields(msg, draft=False):
    ref=_thread_ids(msg,"References")
    parent=_thread_ids(msg,"In-Reply-To")
    mid=_thread_ids(msg,"Message-ID")
    return {"replyToAddresses":addresses(msg,"Reply-To"),"fromAddresses":addresses(msg,"From"),
            "toAddresses":addresses(msg,"To"),"ccAddresses":addresses(msg,"Cc"),
            "bcc":", ".join(addresses(msg,"Bcc")) if draft else "",
            "messageId":mid[0] if len(mid)==1 else "",
            "inReplyTo":parent[-1] if parent else "",
            "references":bounded(ref)}

def bounded(items):
    # Retain root + most recent ancestry; keep generated field below ~7KiB.
    if not items: return []
    out=[items[0]]
    for item in reversed(items[1:]):
        if len(out)>=30 or sum(map(len,out))+len(item)+len(out)>7000: break
        out.insert(1,item)
    return out

def validated_thread_headers(msg,d):
    parent=d.get("inReplyTo","")
    refs=d.get("references",[])
    if not isinstance(parent,str) or (parent and (len(parent)>998 or not _ID.fullmatch(parent))):
        raise ValueError("invalid In-Reply-To")
    if not isinstance(refs,list) or len(refs)>256 or any(not isinstance(x,str) or len(x)>998 or not _ID.fullmatch(x) for x in refs):
        raise ValueError("invalid References")
    if parent:
        normalized=bounded([*dict.fromkeys(x for x in refs if x!=parent),parent])
        msg["In-Reply-To"]=parent
        msg["References"]=" ".join(normalized)
    elif refs:
        raise ValueError("References without parent")
