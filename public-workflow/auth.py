"""First-party workflow identity and OAuth state. No mailbox/provider imports."""
from __future__ import annotations
import base64, hashlib, hmac, os, re, secrets, sqlite3, stat, threading, time
from contextlib import contextmanager
from pathlib import Path

COOKIE="__Host-oa_workflow"
SESSION_TTL=8*3600
PENDING_TTL=300
CODE_TTL=120
ACCESS_TTL=3600
REFRESH_TTL=30*86400
ITERATIONS=600_000
TOKEN=re.compile(r"[A-Za-z0-9_-]{43}\Z")
VERIFIER=re.compile(r"[A-Za-z0-9._~-]{43,128}\Z")
USERNAME=re.compile(r"[a-z0-9][a-z0-9._-]{2,31}\Z")
READ="workflow.read"
WRITE="workflow.write"
SCOPE=(READ,WRITE)
DUMMY_SALT=b"\0"*16
LOGIN_PARALLEL=threading.BoundedSemaphore(2)

class Denied(ValueError):pass
class RateLimited(Denied):pass
class GrantError(Denied):pass

def now():return int(time.time())
def token():return secrets.token_urlsafe(32)
def digest(value):return hashlib.sha256(value.encode("ascii")).hexdigest()
def csrf(raw):return hashlib.sha256(("openaige-workflow-csrf-v1:"+raw).encode("ascii")).hexdigest()
def b64(data):return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")
def valid_token(value):return isinstance(value,str) and TOKEN.fullmatch(value) is not None
def normalized_user(value):
    if not isinstance(value,str) or not value.isascii():raise ValueError("invalid username")
    value=value.lower()
    if not USERNAME.fullmatch(value):raise ValueError("invalid username")
    return value
def password_valid(value):
    return isinstance(value,str) and 12<=len(value)<=256 and not any(ord(c)<32 or ord(c)==127 or 0xd800<=ord(c)<=0xdfff for c in value)
def password_hash(value,salt):
    return hashlib.pbkdf2_hmac("sha256",value.encode("utf-8"),salt,ITERATIONS)
def scope_string(value,default=READ):
    if value is None or value=="":value=default
    if not isinstance(value,str) or len(value)>100:raise GrantError("invalid_scope")
    fields=value.split(" ")
    if not fields or len(set(fields))!=len(fields) or any(x not in SCOPE for x in fields) or WRITE in fields and READ not in fields:
        raise GrantError("invalid_scope")
    return " ".join(x for x in SCOPE if x in fields)

class AuthStore:
    def __init__(self,path):
        self.path=Path(path)
        self.binding=None
        self.path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        if not self.path.exists():
            flags=os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,"O_NOFOLLOW",0)
            fd=os.open(self.path,flags,0o600);os.close(fd)
        info=self.path.lstat()
        if not stat.S_ISREG(info.st_mode):raise ValueError("invalid auth database")
        if os.name=="posix" and (stat.S_IMODE(info.st_mode)&0o077 or info.st_uid!=os.geteuid()):
            raise ValueError("unsafe auth database ownership or permissions")
        with self.db(write=True) as c:
            c.executescript("""
            CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY,username TEXT UNIQUE NOT NULL,salt BLOB NOT NULL,password BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY,user_id TEXT,expires INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS auth_requests(ticket TEXT PRIMARY KEY,session_hash TEXT NOT NULL,challenge TEXT NOT NULL,state TEXT NOT NULL,scope TEXT NOT NULL,expires INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS codes(code_hash TEXT PRIMARY KEY,user_id TEXT NOT NULL,challenge TEXT NOT NULL,scope TEXT NOT NULL,expires INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS families(id TEXT PRIMARY KEY,user_id TEXT NOT NULL,scope TEXT NOT NULL,expires INTEGER NOT NULL,revoked INTEGER NOT NULL DEFAULT 0);
            CREATE TABLE IF NOT EXISTS access_tokens(token_hash TEXT PRIMARY KEY,family TEXT NOT NULL,expires INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS refresh_tokens(token_hash TEXT PRIMARY KEY,family TEXT NOT NULL,used INTEGER NOT NULL DEFAULT 0);
            CREATE TABLE IF NOT EXISTS rate_limit(bucket TEXT PRIMARY KEY,count INTEGER NOT NULL,until INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY,value BLOB NOT NULL);
            """)
            c.execute("INSERT OR IGNORE INTO meta VALUES('rate_key',?)",(secrets.token_bytes(32),))
            self.rate_key=bytes(c.execute("SELECT value FROM meta WHERE key='rate_key'").fetchone()[0])
        try:os.chmod(self.path,0o600)
        except OSError:pass
    @contextmanager
    def db(self,write=False):
        c=sqlite3.connect(self.path,timeout=10,isolation_level=None)
        c.row_factory=sqlite3.Row
        c.execute("PRAGMA busy_timeout=10000")
        try:
            if write:c.execute("BEGIN IMMEDIATE")
            yield c
            if write:c.commit()
        except BaseException:
            if write:c.rollback()
            raise
        finally:c.close()
    def create_user(self,username,password,*,cap=None):
        username=normalized_user(username)
        if not password_valid(password):raise ValueError("invalid password")
        salt=secrets.token_bytes(16)
        uid=token()
        hashed=password_hash(password,salt)
        try:
            with self.db(write=True) as c:
                if cap is not None and c.execute("SELECT count(*) FROM users").fetchone()[0]>=cap:raise RateLimited("signup temporarily unavailable")
                c.execute("INSERT INTO users VALUES(?,?,?,?)",(uid,username,salt,hashed))
        except sqlite3.IntegrityError:raise ValueError("username already exists") from None
        return {"id":uid,"username":username}
    def _buckets(self,username,ip):
        return [hmac.digest(self.rate_key,("user:"+username).encode(),"sha256").hex(),
                hmac.digest(self.rate_key,("ip:"+ip).encode(),"sha256").hex()]
    def _reserve_login(self,keys):
        stamp=now()
        with self.db(write=True) as c:
            c.execute("DELETE FROM rate_limit WHERE until<=?",(stamp,))
            for key in keys:
                r=c.execute("SELECT count FROM rate_limit WHERE bucket=?",(key,)).fetchone()
                if r and r[0]>=10:raise RateLimited("try later")
            for key in keys:
                c.execute("INSERT INTO rate_limit VALUES(?,1,?) ON CONFLICT(bucket) DO UPDATE SET count=count+1",(key,stamp+900))
    def register(self,username,password,ip,cap):
        username=normalized_user(username)
        self._reserve_login(self._buckets("register:"+username,"register:"+ip))
        if not LOGIN_PARALLEL.acquire(False):raise RateLimited("try later")
        try:return self.create_user(username,password,cap=cap)
        finally:LOGIN_PARALLEL.release()
    def bind_oauth(self,binding):
        with self.db(write=True) as c:
            old=c.execute("SELECT value FROM meta WHERE key='oauth_binding'").fetchone()
            material=binding.encode("utf8")
            if old and bytes(old[0])!=material:
                c.execute("DELETE FROM codes")
                c.execute("DELETE FROM auth_requests")
                c.execute("UPDATE families SET revoked=1")
            c.execute("INSERT OR REPLACE INTO meta VALUES('oauth_binding',?)",(material,))
            self.binding=material
    def _check_binding(self,c):
        if self.binding is not None:
            current=c.execute("SELECT value FROM meta WHERE key='oauth_binding'").fetchone()
            if current is None or not hmac.compare_digest(bytes(current[0]),self.binding):raise GrantError("invalid_grant")
    def reserve_oauth(self,ip):
        self._reserve_login([hmac.digest(self.rate_key,("oauth:"+ip).encode(),"sha256").hex()])
    def login(self,username,password,ip):
        valid_user=True
        try:username=normalized_user(username)
        except ValueError:username="invalid-user";valid_user=False
        keys=self._buckets(username,ip)
        self._reserve_login(keys)
        if not LOGIN_PARALLEL.acquire(False):raise RateLimited("try later")
        try:
            with self.db() as c:r=c.execute("SELECT * FROM users WHERE username=?",(username,)).fetchone()
            safe=valid_user and password_valid(password)
            candidate=password_hash(password if safe else "invalid-password",bytes(r["salt"]) if r else DUMMY_SALT)
            if not safe or not hmac.compare_digest(candidate,bytes(r["password"]) if r else b"\0"*32) or not r:
                raise Denied("invalid credentials")
            # Do not reset the IP budget on success; retain abuse rate controls.
            with self.db(write=True) as c:c.execute("DELETE FROM rate_limit WHERE bucket=?",(keys[0],))
            return {"id":r["id"],"username":r["username"]}
        finally:LOGIN_PARALLEL.release()
    @staticmethod
    def _clean(c):
        stamp=now()
        for table in ("sessions","auth_requests","codes","access_tokens"):
            c.execute(f"DELETE FROM {table} WHERE expires<=?",(stamp,))
        c.execute("DELETE FROM refresh_tokens WHERE family IN (SELECT id FROM families WHERE expires<=?)",(stamp,))
        c.execute("DELETE FROM families WHERE expires<=?",(stamp,))
    def new_session(self,user_id=None,*,old=None,rebind_ticket=None):
        raw=token();hashed=digest(raw)
        with self.db(write=True) as c:
            self._clean(c)
            if user_id and not c.execute("SELECT 1 FROM users WHERE id=?",(user_id,)).fetchone():raise Denied("login required")
            if rebind_ticket:
                if not valid_token(old):raise Denied("invalid request")
                result=c.execute("UPDATE auth_requests SET session_hash=? WHERE ticket=? AND session_hash=? AND expires>?",
                                 (hashed,digest(rebind_ticket),digest(old),now()))
                if result.rowcount!=1:raise Denied("invalid request")
            if valid_token(old):
                c.execute("DELETE FROM auth_requests WHERE session_hash=?",(digest(old),))
                c.execute("DELETE FROM sessions WHERE token_hash=?",(digest(old),))
            c.execute("INSERT INTO sessions VALUES(?,?,?)",(hashed,user_id,now()+(SESSION_TTL if user_id else PENDING_TTL)))
        return raw
    def session(self,raw):
        if not valid_token(raw):return None
        with self.db() as c:
            r=c.execute("SELECT s.user_id,u.username FROM sessions s LEFT JOIN users u ON s.user_id=u.id WHERE s.token_hash=? AND s.expires>?",(digest(raw),now())).fetchone()
        return None if r is None else {"id":r["user_id"],"username":r["username"]}
    def logout(self,raw):
        if not valid_token(raw):return
        with self.db(write=True) as c:
            c.execute("DELETE FROM auth_requests WHERE session_hash=?",(digest(raw),))
            c.execute("DELETE FROM sessions WHERE token_hash=?",(digest(raw),))
    def begin(self,raw,challenge,state,scope):
        if not valid_token(raw) or self.session(raw) is None:raise Denied("invalid session")
        ticket=token()
        with self.db(write=True) as c:
            self._check_binding(c)
            self._clean(c)
            count=c.execute("SELECT count(*) FROM auth_requests WHERE session_hash=?",(digest(raw),)).fetchone()[0]
            if count>=8:raise RateLimited("too many requests")
            c.execute("INSERT INTO auth_requests VALUES(?,?,?,?,?,?)",(digest(ticket),digest(raw),challenge,state,scope,now()+PENDING_TTL))
        return ticket
    def pending(self,raw,ticket):
        if not valid_token(raw) or not valid_token(ticket) or self.session(raw) is None:raise Denied("invalid request")
        with self.db() as c:
            r=c.execute("SELECT challenge,state,scope FROM auth_requests WHERE ticket=? AND session_hash=? AND expires>?",(digest(ticket),digest(raw),now())).fetchone()
        if not r:raise Denied("invalid request")
        return dict(r)
    def authorize(self,raw,ticket,allow):
        if not valid_token(raw) or not valid_token(ticket):raise Denied("invalid request")
        code=token()
        with self.db(write=True) as c:
            self._check_binding(c)
            user=c.execute("SELECT user_id FROM sessions WHERE token_hash=? AND expires>?",(digest(raw),now())).fetchone()
            r=c.execute("SELECT challenge,state,scope FROM auth_requests WHERE ticket=? AND session_hash=? AND expires>?",(digest(ticket),digest(raw),now())).fetchone()
            if not user or not user["user_id"] or not r:raise Denied("invalid request")
            c.execute("DELETE FROM auth_requests WHERE ticket=?",(digest(ticket),))
            if allow:c.execute("INSERT INTO codes VALUES(?,?,?,?,?)",(digest(code),user["user_id"],r["challenge"],r["scope"],now()+CODE_TTL))
            return {"state":r["state"],"code":code} if allow else {"state":r["state"],"error":"access_denied"}
    @staticmethod
    def _issue(c,family,scope):
        access=token();refresh=token()
        c.execute("INSERT INTO access_tokens VALUES(?,?,?)",(digest(access),family,now()+ACCESS_TTL))
        c.execute("INSERT INTO refresh_tokens VALUES(?,?,0)",(digest(refresh),family))
        return {"access_token":access,"refresh_token":refresh,"token_type":"Bearer","expires_in":ACCESS_TTL,"scope":scope}
    def exchange(self,code,verifier):
        if not valid_token(code) or not isinstance(verifier,str) or not VERIFIER.fullmatch(verifier):raise GrantError("invalid_grant")
        challenge=b64(hashlib.sha256(verifier.encode("ascii")).digest())
        with self.db(write=True) as c:
            self._check_binding(c)
            self._clean(c)
            r=c.execute("SELECT * FROM codes WHERE code_hash=?",(digest(code),)).fetchone()
            if not r or not hmac.compare_digest(challenge,r["challenge"]):raise GrantError("invalid_grant")
            c.execute("DELETE FROM codes WHERE code_hash=?",(digest(code),))
            family=token()
            c.execute("INSERT INTO families(id,user_id,scope,expires) VALUES(?,?,?,?)",(family,r["user_id"],r["scope"],now()+REFRESH_TTL))
            return self._issue(c,family,r["scope"])
    def refresh(self,raw,requested_scope=None):
        if not valid_token(raw):raise GrantError("invalid_grant")
        replay=False;result=None
        with self.db(write=True) as c:
            self._check_binding(c)
            self._clean(c)
            r=c.execute("SELECT t.used,f.* FROM refresh_tokens t JOIN families f ON f.id=t.family WHERE t.token_hash=?",(digest(raw),)).fetchone()
            if not r or r["revoked"]:raise GrantError("invalid_grant")
            if r["used"]:
                c.execute("UPDATE families SET revoked=1 WHERE id=?",(r["id"],))
                replay=True
            else:
                scope=scope_string(requested_scope,r["scope"])
                if not set(scope.split()).issubset(r["scope"].split()):raise GrantError("invalid_scope")
                c.execute("UPDATE refresh_tokens SET used=1 WHERE token_hash=?",(digest(raw),))
                if scope!=r["scope"]:
                    c.execute("UPDATE families SET scope=? WHERE id=?",(scope,r["id"]))
                result=self._issue(c,r["id"],scope)
        if replay:raise GrantError("invalid_grant")
        return result
    @contextmanager
    def authorized(self,raw):
        # Serialize the scope check and short data operation with revocation.
        # A revoke completed before this transaction starts cannot be bypassed.
        if not valid_token(raw):
            yield None;return
        with self.db(write=True) as c:
            try:self._check_binding(c)
            except GrantError:
                yield None;return
            r=c.execute("SELECT f.id AS family,f.user_id,f.scope FROM access_tokens a JOIN families f ON f.id=a.family WHERE a.token_hash=? AND a.expires>? AND f.expires>? AND f.revoked=0",(digest(raw),now(),now())).fetchone()
            yield dict(r) if r else None
    def access(self,raw):
        with self.authorized(raw) as grant:return grant
    def revoke(self,raw):
        if not valid_token(raw):return
        with self.db(write=True) as c:
            key=digest(raw)
            r=c.execute("SELECT family FROM access_tokens WHERE token_hash=? UNION ALL SELECT family FROM refresh_tokens WHERE token_hash=?",(key,key)).fetchone()
            if r:c.execute("UPDATE families SET revoked=1 WHERE id=?",(r["family"],))
    def revoke_user(self,user_id):
        with self.db(write=True) as c:c.execute("UPDATE families SET revoked=1 WHERE user_id=?",(user_id,))
