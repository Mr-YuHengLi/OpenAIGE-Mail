"""Validated address and bounded RFC Message-ID fields for browser compose."""
import re
from email.errors import NonASCIILocalPartDefect

# Conservative dot-atom subset. Invalid legacy identifiers are ignored on read.
_ID = re.compile(r"<[A-Za-z0-9!#$%&'*+\-/=?^_`{|}~]+(?:\.[A-Za-z0-9!#$%&'*+\-/=?^_`{|}~]+)*@[A-Za-z0-9!#$%&'*+\-/=?^_`{|}~]+(?:\.[A-Za-z0-9!#$%&'*+\-/=?^_`{|}~]+)*>")
def ids(value):
    if not isinstance(value,str) or len(value)>65536:
        return []
    result=[]
    for token in value.split():
        if len(token)<=998 and _ID.fullmatch(token) and token not in result:
            result.append(token)
    return result

def addresses(msg, name):
    try:
        h=msg[name]
        if not h or any(not isinstance(defect,NonASCIILocalPartDefect) for defect in h.defects):return []
        return [a.addr_spec for a in h.addresses if a.username and a.domain and not any(ord(c)<32 or ord(c)==127 for c in a.addr_spec)]
    except (AttributeError,ValueError,TypeError):
        return []

def read_fields(msg, draft=False):
    ref=ids(str(msg.get("References","")))
    parent=ids(str(msg.get("In-Reply-To","")))
    mid=ids(str(msg.get("Message-ID","")))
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
