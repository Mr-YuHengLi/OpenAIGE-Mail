"""Browser-scoped mailbox memberships. Does not change legacy or MCP session tokens."""
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from collections import OrderedDict, deque
import hashlib
import hmac
import re
import secrets
import threading
import time
import urllib.parse as u

COOKIE = "__Host-wm_workspace"
TTL = 30 * 86400
CLEARED_COOKIE = COOKIE+"=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0"
CLEARED_LEGACY = "wm_session=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0"
MAX_MEMBERS = 10
PAGE = 20
RECENT = 60
RX = re.compile(r"[A-Za-z0-9_-]{43}\Z")
GLOBAL_INBOX_WORKERS = 4
pool = ThreadPoolExecutor(max_workers=GLOBAL_INBOX_WORKERS, thread_name_prefix="workspace-inbox")
GROUP_INBOX_WORKERS = 2
INBOX_DEADLINE = 12
gate = threading.Condition()
active_total = 0
active_groups = {}
refreshing = set()
snapshots = OrderedDict()
snapshot_lock = threading.Lock()

def digest(s): return hashlib.sha256(s.encode()).hexdigest()
def rnd(): return secrets.token_urlsafe(32)
def csrf(s): return digest("webmail/workspace-csrf/v1:" + s)
def cookie_values(h,name):
    return [part.strip().split("=",1)[1] for value in h.headers.get_all("Cookie",[]) for part in value.split(";") if part.strip().startswith(name+"=")]
def auth_cookie(h):
    vals=cookie_values(h,COOKIE)
    return vals[0] if len(vals)==1 and RX.fullmatch(vals[0]) else "" if vals else None
def previous_legacy_cookie(h):
    vals=cookie_values(h,"wm_session")
    return vals[0] if len(vals)==1 and RX.fullmatch(vals[0]) else None

def init(c):
    c.executescript("""
      CREATE TABLE IF NOT EXISTS browser_workspaces(wid TEXT PRIMARY KEY, expires REAL NOT NULL, revision INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS browser_members(wid TEXT NOT NULL, mid TEXT NOT NULL,
        email TEXT NOT NULL, provider TEXT NOT NULL, fingerprint TEXT NOT NULL,
        PRIMARY KEY(wid,mid),UNIQUE(wid,email));
      CREATE INDEX IF NOT EXISTS browser_workspaces_expiry ON browser_workspaces(expires);
    """)

def identity(c,email):
    rows=c.execute("SELECT 'aliyun' AS provider, enc FROM credentials WHERE email=? UNION ALL SELECT provider, enc FROM provider_credentials WHERE email=?",(email,email)).fetchall()
    return (rows[0]["provider"],digest(rows[0]["enc"])) if len(rows)==1 else None

def state(c, raw):
    if not raw: return None
    wid=digest(raw)
    w=c.execute("SELECT revision FROM browser_workspaces WHERE wid=? AND expires>?",(wid,time.time())).fetchone()
    if not w: return None
    members=c.execute("SELECT mid,email,provider,fingerprint FROM browser_members WHERE wid=? ORDER BY rowid",(wid,)).fetchall()
    return (w["revision"], [m for m in members if identity(c,m["email"])==(m["provider"],m["fingerprint"])])

def info(a,h,raw,extra=None):
    if not h.is_https: return h.send_json(403,{"error":"https_required"})
    with a.db() as c: view=state(c, raw)
    if not view: return h.send_json(401,{"error":"workspace_required"})
    return h.send_json(200,{"version":view[0],"csrf":csrf(raw),"member_limit":MAX_MEMBERS,"members":[{"id":m["mid"],"email":m["email"],"provider":m["provider"]} for m in view[1]]}, extra)

def origin(a,h):
    return h.is_https and h.headers.get("Origin")=="https://"+a.DOMAIN and h.headers.get("Sec-Fetch-Site")!="cross-site"

class ActiveWorkspace(ValueError): pass

def modern_login_request(a,h):
    """Opt-in only; validated browser origin, never a legacy/MCP exchange."""
    return (h.is_https and h.headers.get_all("Origin",[])==["https://"+a.DOMAIN]
            and h.headers.get_all("Sec-Fetch-Site",[]) in ([],["same-origin"])
            and h.headers.get_all("X-Webmail-Login",[])==["workspace-v1"]
            and not any(key in h.headers for key in ("X-Webmail-Member","X-Webmail-CSRF","X-Webmail-Upgrade")))

def check_login_slot(c,prior):
    if prior:
        view=state(c,prior)
        if view and view[1]:raise ActiveWorkspace("active workspace")

def create_verified_workspace(c, prior, email, provider, previous_legacy):
    """In existing credential acceptance transaction; no new legacy bearer."""
    check_login_slot(c,prior)
    ident=identity(c,email)
    if not ident or ident[0]!=provider:raise ValueError("identity changed")
    if prior:
        # Delete only the specifically presented expired/empty workspace, never
        # another valid account or a workspace not attached to this browser.
        wid=digest(prior)
        c.execute("DELETE FROM browser_members WHERE wid=?",(wid,))
        c.execute("DELETE FROM browser_workspaces WHERE wid=?",(wid,))
    now=time.time()
    c.execute("DELETE FROM browser_members WHERE wid IN (SELECT wid FROM browser_workspaces WHERE expires<=?)",(now,))
    c.execute("DELETE FROM browser_workspaces WHERE expires<=?",(now,))
    if previous_legacy:
        sid=digest(previous_legacy)
        c.execute("DELETE FROM sessions WHERE token_hash=?",(sid,))
        c.execute("DELETE FROM provider_sessions WHERE token_hash=?",(sid,))
    raw=rnd();mid=rnd()
    c.execute("INSERT INTO browser_workspaces VALUES(?,?,1)",(digest(raw),now+TTL))
    c.execute("INSERT INTO browser_members VALUES(?,?,?,?,?)",(digest(raw),mid,email,*ident))
    return raw

def verified_workspace_response(a,h,raw,email,provider):
    with a.db() as c:view=state(c,raw)
    if (not view or view[0]!=1 or len(view[1])!=1
            or view[1][0]["email"]!=email or view[1][0]["provider"]!=provider):
        return h.send_json(409,{"error":"workspace_changed"})
    m=view[1][0]
    h.workspace_record=(raw,m["mid"],email,m["fingerprint"])
    cookie=f"{COOKIE}={raw}; Path=/; HttpOnly; SameSite=Strict; Max-Age={TTL}; Secure"
    return h.send_json(200,{"ok":True,"email":email,"provider":provider,"workspace_login":"workspace-v1",
                            "version":1,"csrf":csrf(raw),"member_limit":MAX_MEMBERS,
                            "members":[{"id":m["mid"],"email":email,"provider":provider}]},
                       {"Set-Cookie":[cookie,CLEARED_LEGACY]})

def mutation(a,h,raw):
    vals=h.headers.get_all("X-Webmail-CSRF",[])
    return origin(a,h) and raw and len(vals)==1 and hmac.compare_digest(vals[0],csrf(raw))

def prune_members(c,raw,view,preserve=None):
    wid=digest(raw)
    valid={m["mid"] for m in view[1]}
    dropped=0
    for row in c.execute("SELECT mid,email FROM browser_members WHERE wid=?",(wid,)).fetchall():
        if row["email"]!=preserve and row["mid"] not in valid:
            dropped+=c.execute("DELETE FROM browser_members WHERE wid=? AND mid=?",(wid,row["mid"])).rowcount
    return dropped

def _legacy(a, h, c):
    """One unambiguous existing browser login; never infer the account from a form."""
    if not h.is_https or auth_cookie(h) is not None or len(h.headers.get_all("Cookie", [])) != 1:
        return None
    tokens = [v.strip() for v in h.headers["Cookie"].split(";") if v.strip().startswith("wm_session=")]
    token = a.session_token(h)
    if len(tokens) != 1 or not token or not RX.fullmatch(token):
        return None
    sid = digest(token)
    rows = c.execute("SELECT email,expires FROM sessions WHERE token_hash=? UNION ALL "
                     "SELECT email,expires FROM provider_sessions WHERE token_hash=?", (sid, sid)).fetchall()
    if len(rows) != 1 or rows[0]["expires"] <= time.time() + 1:
        return None
    email = rows[0]["email"]
    ident = identity(c, email)
    if not ident:
        return None
    return (sid, email, *ident, rows[0]["expires"])


def _proof(a, login, stamp):
    payload = a.json.dumps(["browser-single-v1", stamp, *login], separators=(",", ":")).encode()
    return hmac.new(a.KEY, payload, hashlib.sha256).hexdigest()


def upgrade_offer(a, h, email, provider):
    if not email or h.headers.get("Sec-Fetch-Site") not in (None, "same-origin"):
        return {}
    with a.db() as c:
        login = _legacy(a, h, c)
    if not login or login[1:3] != (email, provider):
        return {}
    stamp = int(time.time())
    return {"upgrade_csrf": str(stamp) + "." + _proof(a, login, stamp)}


def _upgrade_single(a, h):
    # This path only exchanges a live, single-member legacy login. No mailbox
    # network call, password, credential mutation, grant or client-supplied email.
    proof = h.headers.get_all("X-Webmail-CSRF", [])
    if (not origin(a, h) or h.headers.get_all("Origin") != ["https://" + a.DOMAIN]
            or h.headers.get_all("Sec-Fetch-Site", []) not in ([], ["same-origin"])
            or h.headers.get_all("X-Webmail-Upgrade") != ["single-v1"]
            or "X-Webmail-Member" in h.headers or h.path != "/api/workspace/start"
            or len(proof) != 1 or not re.fullmatch(r"[0-9]{10}\.[0-9a-f]{64}", proof[0])):
        return h.send_json(403, {"error": "upgrade_rejected"})
    if h.headers.get_all("Content-Length", []) != ["2"] or h.read_json() != {}:
        return h.send_json(400, {"error": "unexpected_upgrade_data"})
    stamp, signature = proof[0].split(".")
    with a._db_lock, a.db() as c:
        c.execute("BEGIN IMMEDIATE")
        login = _legacy(a, h, c)
        if not login:
            return h.send_json(409, {"error": "session_changed"})
        now = time.time()
        if not 0 <= now-int(stamp) < 120 or not hmac.compare_digest(signature, _proof(a, login, int(stamp))):
            return h.send_json(403, {"error": "upgrade_rejected"})
        sid, email, provider, fingerprint, expiry = login
        # The session-specific member anchor is used only to serialize creation.
        # Never reissue an existing workspace cookie to a legacy bearer: it may
        # have acquired additional members since the original exchange.
        mid = a.base64.urlsafe_b64encode(hmac.digest(
            a.KEY, b"browser-single-member-v1:" + sid.encode(), "sha256")).decode().rstrip("=")
        if c.execute("SELECT 1 FROM browser_members WHERE mid=? LIMIT 1", (mid,)).fetchone():
            return h.send_json(409, {"error": "upgrade_already_started"})
        raw = rnd()
        deadline = min(now + TTL, expiry)
        c.execute("INSERT INTO browser_workspaces VALUES(?,?,1)", (digest(raw), deadline))
        c.execute("INSERT INTO browser_members VALUES(?,?,?,?,?)", (digest(raw),mid,email,provider,fingerprint))
    h.workspace_record = (raw, mid, email, fingerprint)
    return h.send_json(200, {"version": 1, "csrf": csrf(raw), "member_limit": MAX_MEMBERS,
                            "members": [{"id": mid, "email": email, "provider": provider}]},
                       {"Set-Cookie": f"{COOKIE}={raw}; Path=/; HttpOnly; SameSite=Strict; Max-Age={int(deadline-now)}; Secure"})


def start(a,h):
    if "X-Webmail-Upgrade" in h.headers:
        return _upgrade_single(a, h)
    if not origin(a,h): return h.send_json(403,{"error":"origin_rejected"})
    existing=auth_cookie(h)
    if existing:
        with a._db_lock,a.db() as c:
            c.execute("BEGIN IMMEDIATE")
            view=state(c,existing)
            if view and prune_members(c,existing,view):
                c.execute("UPDATE browser_workspaces SET revision=revision+1 WHERE wid=?",(digest(existing),))
        if view: return info(a,h,existing)
    email=a.session_email(h)
    if not email: return h.send_json(401,{"error":"login_required"})
    raw=rnd()
    with a._db_lock,a.db() as c:
        c.execute("BEGIN IMMEDIATE")
        ident=identity(c,email)
        if not ident or a.session_email(h)!=email: return h.send_json(401,{"error":"login_required"})
        c.execute("DELETE FROM browser_members WHERE wid IN (SELECT wid FROM browser_workspaces WHERE expires<=?)",(time.time(),))
        c.execute("DELETE FROM browser_workspaces WHERE expires<=?",(time.time(),))
        c.execute("INSERT INTO browser_workspaces VALUES(?,?,1)",(digest(raw),time.time()+TTL))
        c.execute("INSERT INTO browser_members VALUES(?,?,?,?,?)",(digest(raw),rnd(),email,*ident))
    return info(a,h,raw,{"Set-Cookie":f"{COOKIE}={raw}; Path=/; HttpOnly; SameSite=Strict; Max-Age={TTL}; Secure"})

class WorkspaceLimit(ValueError): pass

def preflight_admission(a,admission,email):
    raw,revision=admission
    with a.db() as c:
        view=state(c,raw)
    if not view or view[0]!=revision: raise ValueError("workspace changed")
    if len(view[1])>=MAX_MEMBERS and not any(m["email"]==email for m in view[1]):
        raise WorkspaceLimit("workspace full")

def add_check(a,h):
    raw=auth_cookie(h)
    if not mutation(a,h,raw): return h.send_json(403,{"error":"workspace_csrf"}),None
    with a.db() as c: view=state(c,raw)
    if not view: return h.send_json(401,{"error":"workspace_required"}),None
    return None,(raw,view[0])

def admit(c, admission,email,provider):
    raw, rev=admission
    view=state(c,raw)
    if not view or view[0]!=rev: raise ValueError("workspace changed")
    wid=digest(raw)
    ident=identity(c,email)
    if not ident or ident[0]!=provider: raise ValueError("identity changed")
    prune_members(c,raw,view,preserve=email)
    old=c.execute("SELECT mid FROM browser_members WHERE wid=? AND email=?",(wid,email)).fetchone()
    if not old and c.execute("SELECT count(*) FROM browser_members WHERE wid=?",(wid,)).fetchone()[0]>=MAX_MEMBERS: raise WorkspaceLimit("workspace full")
    if old: c.execute("UPDATE browser_members SET fingerprint=? WHERE wid=? AND mid=?",(ident[1],wid,old["mid"]))
    else: c.execute("INSERT INTO browser_members VALUES(?,?,?,?,?)",(wid,rnd(),email,*ident))
    c.execute("UPDATE browser_workspaces SET revision=revision+1 WHERE wid=?",(wid,))

def remove(a,h):
    raw=auth_cookie(h)
    if not mutation(a,h,raw): return h.send_json(403,{"error":"workspace_csrf"})
    body=h.read_json(); member=body.get("member_id")
    if set(body)!={"member_id"} or not isinstance(member,str) or not RX.fullmatch(member): return h.send_json(400,{"error":"invalid_member"})
    gone=False
    with a._db_lock,a.db() as c:
        c.execute("BEGIN IMMEDIATE")
        if not state(c,raw): return h.send_json(401,{"error":"workspace_required"})
        target=c.execute("SELECT email FROM browser_members WHERE wid=? AND mid=?",(digest(raw),member)).fetchone()
        if not target: return h.send_json(404,{"error":"invalid_member"})
        legacy=a.session_token(h)
        is_anchor=legacy and a.session_email(h)==target["email"]
        if is_anchor:
            for table in ("sessions","provider_sessions"):
                c.execute("DELETE FROM "+table+" WHERE token_hash=?",(digest(legacy),))
        c.execute("DELETE FROM browser_members WHERE wid=? AND mid=?",(digest(raw),member))
        c.execute("UPDATE browser_workspaces SET revision=revision+1 WHERE wid=?",(digest(raw),))
        if not c.execute("SELECT 1 FROM browser_members WHERE wid=?",(digest(raw),)).fetchone():
            c.execute("DELETE FROM browser_workspaces WHERE wid=?",(digest(raw),))
            # Suppress implicit re-entry through this browser's original legacy session.
            token=a.session_token(h)
            if token:
                for table in ("sessions","provider_sessions"):
                    c.execute("DELETE FROM "+table+" WHERE token_hash=?",(digest(token),))
            gone=True
    if gone: return h.send_json(200,{"version":0,"csrf":"","member_limit":MAX_MEMBERS,"members":[]},{"Set-Cookie":[CLEARED_COOKIE,CLEARED_LEGACY]})
    return info(a,h,raw,{"Set-Cookie":CLEARED_LEGACY} if is_anchor else None)

def selected(a,h):
    raw=auth_cookie(h)
    qs=u.parse_qs(u.urlsplit(h.path).query,keep_blank_values=True)
    if raw is None:
        return (401,None) if ("X-Webmail-Member" in h.headers or "X-Webmail-CSRF" in h.headers or "member" in qs) else None
    if not h.is_https: return (403,None)
    if h.command=="POST" and not mutation(a,h,raw): return (403,None)
    vals=h.headers.get_all("X-Webmail-Member",[])+qs.get("member",[])
    if len(vals)!=1 or not RX.fullmatch(vals[0]): return (400,None)
    with a.db() as c: view=state(c,raw)
    if not view: return (401,None)
    for m in view[1]:
        if m["mid"]==vals[0]: return (200,(raw,m["mid"],m["email"],m["fingerprint"]))
    return (404,None)

def current(a,record):
    raw,mid,email,fp=record
    with a.db() as c:
        view=state(c,raw)
    return view and any((x["mid"],x["email"],x["fingerprint"])==(mid,email,fp) for x in view[1])

# An opaque page handle is not a grant: authorization is checked on each request.
# Retain only a bounded marker, never messages, query text or a complete UID list.
FOLDER_TTL = 900
folder_windows = OrderedDict()
folder_lock = threading.Lock()


class FolderExpired(Exception):
    pass


class FolderWindow:
    def __init__(self, box, key, query, tokens):
        raw, mid, _, fp = box.record
        self.box = box
        self.scope = (digest(raw), mid, fp, key, digest(query))
        self.previous = self.candidate = None
        self.token = None
        if tokens is not None:
            if len(tokens) != 1 or not RX.fullmatch(tokens[0]):
                raise FolderExpired()
            self.token = tokens[0]
            with folder_lock:
                entry = folder_windows.get(self.token)
            if not entry or entry[0] <= time.monotonic() or entry[1] != self.scope:
                raise FolderExpired()
            self.previous = entry[2]

    def identity(self, folder):
        valid = self.box.validity
        if not isinstance(valid, int) or not 1 <= valid <= 4294967295:
            raise FolderExpired()
        ident = (digest(folder), valid)
        if self.previous and self.previous[0] != ident:
            raise FolderExpired()
        return ident

    def page(self, conn, folder, count, page, size):
        ident = self.identity(folder)
        total = self.previous[1] if self.previous else count
        if total < 0 or count < total:
            raise FolderExpired()
        end = max(0, total - (page - 1) * size)
        begin = max(1, end - size + 1)
        # In the same read as this page, pin the sequence number of the original
        # highest UID. Appends leave it intact; an EXPUNGE shifts or removes it.
        # A separate SELECT/FETCH of the marker could race with a deletion.
        seq = f"{begin}:{end}" if end else ""
        if total > end:
            seq = (seq + "," if seq else "") + str(total)
        rows = {}
        if seq:
            typ, data = conn.fetch(seq, "(UID)")
            if typ != "OK":
                raise ValueError("could not list folder page")
            for line in data or []:
                hit = re.match(rb"^(\d+)\s+\(.*?\bUID (\d+)\b", line) if isinstance(line, bytes) else None
                if hit:
                    n, uid = map(int, hit.groups())
                    if n == total or begin <= n <= end:
                        if not 1 <= uid <= 4294967295 or (n in rows and rows[n] != uid):
                            raise FolderExpired()
                        rows[n] = uid
        if len(rows) != end - begin + 1 + int(total > end):
            raise FolderExpired()
        ids = [rows[n] for n in range(end, begin - 1, -1)]
        if any(a <= b for a, b in zip(ids, ids[1:])):
            raise FolderExpired()
        self.candidate = (ident, total, rows.get(total, 0))
        if self.previous and self.candidate != self.previous:
            raise FolderExpired()
        return total, ids

    def search(self, folder, uids):
        ident = self.identity(folder)
        if self.previous:
            uids = [uid for uid in uids if uid <= self.previous[2]]
        self.candidate = (ident, len(uids), uids[0] if uids else 0,
                          digest(",".join(map(str, uids))))
        if self.previous and self.candidate != self.previous:
            raise FolderExpired()
        return uids

    def publish(self, result, size):
        expected = min(size, max(0, result["total"] - (result["page"] - 1) * size))
        if not self.candidate or len(result["messages"]) != expected:
            raise FolderExpired()
        if self.token:
            return self.token
        token = rnd()
        with folder_lock:
            now = time.monotonic()
            for k, entry in list(folder_windows.items()):
                if entry[0] <= now:
                    folder_windows.pop(k, None)
            folder_windows[token] = (now + FOLDER_TTL, self.scope, self.candidate)
            own = [k for k, entry in folder_windows.items() if entry[1][0] == self.scope[0]]
            for k in own[:-16]:
                folder_windows.pop(k, None)
            while len(folder_windows) > 512:
                folder_windows.popitem(last=False)
        return token


def view_signature(view):
    return (view[0], tuple((m["mid"], m["fingerprint"]) for m in view[1])) if view else None


def current_response(a, h):
    record = getattr(h, "workspace_record", None)
    if record and not current(a, record):
        return False
    inbox = getattr(h, "inbox_record", None)
    if inbox:
        raw, signature = inbox
        with a.db() as c:
            return view_signature(state(c, raw)) == signature
    return True



def inbox(a,h,qs):
    raw=auth_cookie(h)
    if not h.is_https: return h.send_json(403,{"error":"https_required"})
    try:
        if set(qs)-{"page","snapshot_id"} or len(qs.get("page",["1"]))!=1 or len(qs.get("snapshot_id",[""]))!=1: raise ValueError()
        page=int(qs.get("page",["1"])[0])
        if not 1<=page<=MAX_MEMBERS*RECENT//PAGE: raise ValueError()
    except ValueError: return h.send_json(400,{"error":"invalid_page"})
    with a.db() as c: view=state(c,raw)
    if not view:return h.send_json(401,{"error":"workspace_required"})
    signature=view_signature(view)
    key=digest(raw)
    h.inbox_record=(raw,signature)
    if page>1 or "snapshot_id" in qs:
        snapshot_id=qs.get("snapshot_id",[""])[0]
        if not RX.fullmatch(snapshot_id):return h.send_json(409,{"error":"inbox_snapshot_expired"})
        with snapshot_lock:
            cached=snapshots.get((key,snapshot_id))
        if not cached or cached[0]<=time.monotonic() or cached[1]!=signature:
            return h.send_json(409,{"error":"inbox_snapshot_expired"})
        return inbox_page(h,cached[2],cached[3],page,view[0],snapshot_id)
    def fetch(m):
        record=(raw,m["mid"],m["email"],m["fingerprint"])
        if not current(a,record): return None
        box=a.mailbox_for(m["email"])
        if not box or box.provider!=m["provider"] or box.credential_fingerprint!=m["fingerprint"]: return None
        def work(conn,folders):
            folder=folders["inbox"]
            typ,raw_count=conn.select(a.qname(folder),readonly=True)
            if typ!="OK": return None
            validity=scoped.validity
            if not 1<=validity<=4294967295: return None
            count=int(raw_count[0])
            if not count: return []
            typ,data=conn.fetch(f"{max(1,count-RECENT+1)}:{count}","(UID)")
            if typ!="OK": return None
            ids=[]
            for line in data:
                hit=re.search(rb"\bUID (\d+)\b",line) if isinstance(line,bytes) else None
                if hit: ids.append(int(hit[1]))
            if len(ids)>RECENT:return None
            return [{**{k:(str(x.get(k) or "")[:512] if k not in ("uid","read") else x.get(k)) for k in ("uid","read","date","from","to","cc","subject")},"member_id":m["mid"],"email":m["email"],"folder":"inbox","uid_validity":validity}
                    for x in a.fetch_headers(conn,folder,sorted(set(ids),reverse=True))]
        scoped=ScopedMailbox(a,h,box,record)
        return scoped.run(work)
    with gate:
        if key in refreshing:
            return h.send_json(429,{"error":"inbox_refresh_in_progress"},{"Retry-After":"2"})
        refreshing.add(key)
    try:
        with snapshot_lock:
            prior=next((v for k,v in reversed(snapshots.items()) if k[0]==key and v[0]>time.monotonic()),None)
        # Prefer previous partial members on refresh so slow providers cannot
        # permanently starve accounts later in the enrollment order.
        first=set(prior[3]) if prior and prior[1]==signature else set()
        queue=deque(sorted(view[1],key=lambda m:m["mid"] not in first))
        items,partial=collect_inbox(key,queue,fetch)
    finally:
        with gate:
            refreshing.discard(key)
    with a.db() as c: final=state(c,raw)
    if view_signature(final)!=signature:
        return h.send_json(409,{"error":"workspace_changed"})
    items.sort(key=lambda x:(str(x.get("date") or ""),x["member_id"],x["uid"]),reverse=True)
    snapshot_id=rnd()
    with snapshot_lock:
        t=time.monotonic()
        for old, val in list(snapshots.items()):
            if val[0]<=t: snapshots.pop(old,None)
        snapshots[(key,snapshot_id)]=(t+90,signature,items,partial)
        own=[k for k in snapshots if k[0]==key]
        for stale in own[:-3]: snapshots.pop(stale,None)
        while len(snapshots)>32: snapshots.popitem(last=False)
    return inbox_page(h,items,partial,page,view[0],snapshot_id)

def collect_inbox(group,queue,fetch):
    global active_total
    deadline=time.monotonic()+INBOX_DEADLINE
    futures={}; items=[]; partial=[]
    def run(m):
        global active_total
        try: return fetch(m)
        finally:
            with gate:
                active_total-=1
                active_groups[group]-=1
                if not active_groups[group]: del active_groups[group]
                gate.notify_all()
    while queue or futures:
        remaining=deadline-time.monotonic()
        if remaining<=0: break
        with gate:
            while queue and active_total<GLOBAL_INBOX_WORKERS and active_groups.get(group,0)<GROUP_INBOX_WORKERS:
                m=queue.popleft()
                active_total+=1
                active_groups[group]=active_groups.get(group,0)+1
                try: futures[pool.submit(run,m)]=m["mid"]
                except RuntimeError:
                    active_total-=1
                    active_groups[group]-=1
                    if not active_groups[group]: del active_groups[group]
                    partial.append(m["mid"])
            if not futures and queue:
                gate.wait(min(remaining,0.1))
                continue
        if futures:
            done,_=wait(futures,timeout=min(remaining,0.1),return_when=FIRST_COMPLETED)
            for f in done:
                mid=futures.pop(f)
                try: rows=f.result()
                except Exception: rows=None
                if rows is None: partial.append(mid)
                else: items.extend(rows)
    partial.extend(m["mid"] for m in queue)
    partial.extend(futures.values())
    return items,partial

def inbox_page(h,items,partial,page,version,snapshot_id):
    total=len(items); offset=(page-1)*PAGE; page_items=items[offset:offset+PAGE]
    return h.send_json(200,{"items":page_items,"messages":page_items,"page":page,"total":total,
        "pages":max(1,(total+PAGE-1)//PAGE),"has_more":offset+PAGE<total,"partial":sorted(partial),
        "recent_per_account":RECENT,"version":version,"snapshot_id":snapshot_id})

class MessageIndexChanged(ValueError):
    """An authenticated mailbox returned a different, valid UIDVALIDITY."""


class ScopedMailbox:
    def __init__(self,a,h,box,record):
        self.a,self.h,self.box,self.record=a,h,box,record
        self.validity=None
        self.expected=None
    def __getattr__(self,k): return getattr(self.box,k)
    def guard(self):
        if not current(self.a,self.record): raise ValueError("workspace changed")
    def expect(self,folder,val):
        if not self.a.readable_folder(self,folder) or type(val) not in (str,int): raise ValueError("invalid UID validity")
        val=int(val)
        if not 1<=val<=4294967295: raise ValueError("invalid UID validity")
        self.expected=(folder,val)
    def check_folder(self):
        return self.run(lambda c,folders:c.select(self.a.qname(folders[self.expected[0]]),readonly=True))
    def run(self,fn):
        self.guard()
        def run(conn,folders):
            self.guard()
            outer=self
            class Guarded:
                selected_name=None
                selected_validity=None
                def __getattr__(self,k):return getattr(conn,k)
                def check_validity(self):
                    if self.selected_name is None or self.selected_validity is None:
                        return
                    _,raw=conn.response("UIDVALIDITY")
                    if raw and raw[0] is not None:
                        observed=int(raw[0])
                        if not 1<=observed<=4294967295: raise ValueError("invalid UID validity")
                        if observed!=self.selected_validity:
                            raise MessageIndexChanged("stale mailbox UID")
                def select(self,name,readonly=False):
                    status,data=conn.select(name,readonly=readonly)
                    if status!="OK":raise ValueError("mailbox cannot be selected")
                    self.selected_name=name
                    _,raw=conn.response("UIDVALIDITY")
                    if not raw or raw[0] is None:raise ValueError("missing UID validity")
                    self.selected_validity=int(raw[0])
                    if not 1<=self.selected_validity<=4294967295: raise ValueError("invalid UID validity")
                    if outer.expected is None or name==outer.a.qname(folders[outer.expected[0]]):
                        outer.validity=self.selected_validity
                        if outer.expected and outer.validity!=outer.expected[1]:
                            raise MessageIndexChanged("stale mailbox UID")
                    return status,data
                def uid(self,*args):
                    outer.guard()
                    self.check_validity()
                    result=conn.uid(*args)
                    self.check_validity()
                    return result
                def fetch(self,*args,**kwargs):
                    outer.guard()
                    self.check_validity()
                    result=conn.fetch(*args,**kwargs)
                    self.check_validity()
                    return result
                def append(self,*args,**kwargs):
                    outer.guard()
                    return conn.append(*args,**kwargs)
                def expunge(self,*args,**kwargs):
                    outer.guard()
                    return conn.expunge(*args,**kwargs)
            result=fn(Guarded(),folders)
            self.guard()
            return result
        return self.box.run(run)
