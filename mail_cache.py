"""Bounded, optional AES-GCM cache. Mail, credentials and sessions are not modified."""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import logging
import math
import secrets
import sqlite3
import struct
import threading
import time
from collections import OrderedDict
from contextlib import closing

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.exceptions import InvalidTag, UnsupportedAlgorithm
except (ImportError, OSError):
    AESGCM = None
    InvalidTag = ValueError
    UnsupportedAlgorithm = RuntimeError

PREFIX = "@wm-cache-v1/"
VALUE_PREFIX = "wm-cache-aesgcm-v1:"
MAX_KEY_BYTES = 4096
MAX_VALUE_BYTES = 1_500_000
MAX_ROWS = 256
MAX_TOTAL_BYTES = 16 * 1024 * 1024
# Server-side cache expires even when callers' own refresh logic was permissive.
TTL = 900.0
MISS = (None, 0)
LOG = logging.getLogger(__name__)
RETRY_MAX_SECONDS = 60


class SecureMailCache:
    def __init__(self, connect, root_key, *, persistent=True, clock=time.time):
        self._connect = connect
        self._clock = clock
        self._lock = threading.RLock()
        self._mem = OrderedDict()
        self._mem_bytes = 0
        # Domain-separated derived keys; never rewrite the existing credential key.
        self._index_key = hmac.new(root_key, b"OpenAIGE-Mail cache blind index v1", hashlib.sha256).digest()
        self._aead = None
        if persistent and AESGCM is not None and len(root_key) == 32:
            try:
                key = hmac.new(root_key, b"OpenAIGE-Mail cache AES-256-GCM v1", hashlib.sha256).digest()
                self._aead = AESGCM(key)
            except (ValueError, OSError, UnsupportedAlgorithm):
                self._aead = None
        self._disk_enabled = False
        self._state = "pending"
        self._next_retry = 0.0
        self._retry_delay = 1.0
        self._purge_required = False

    def status(self):
        """Expose only non-sensitive maintenance state; no cache contents."""
        with self._lock:
            return self._state

    def _defer(self, *, purge=False, aead_failure=False):
        self._disk_enabled = False
        self._purge_required |= purge
        if aead_failure:
            self._aead = None
        if self._state != "pending":
            LOG.warning("mail cache maintenance pending; persistence disabled")
        self._state = "pending"
        self._next_retry = time.monotonic() + self._retry_delay
        self._retry_delay = min(RETRY_MAX_SECONDS, self._retry_delay * 2)

    def _maybe_prepare(self):
        if self._state == "pending" and time.monotonic() >= self._next_retry:
            self.prepare()

    def _conn(self):
        c = self._connect()
        try:
            # Cache work must not hold a request for the app database's 10s timeout.
            c.execute("PRAGMA busy_timeout=75")
            c.execute("PRAGMA secure_delete=ON")
            c.execute("PRAGMA temp_store=MEMORY")
            return c
        except Exception:
            c.close()
            raise

    def _blind(self, raw_key, *, scope=False):
        if not isinstance(raw_key, str) or not raw_key or len(raw_key.encode("utf-8")) > MAX_KEY_BYTES:
            raise ValueError("invalid cache key")
        trailing = scope and raw_key.endswith("|")
        parts = raw_key[:-1].split("|") if trailing else raw_key.split("|")
        if len(parts) > 64:
            raise ValueError("overcomplex cache key")
        # A cumulative digest hides the address, search term, and UID. The
        # hierarchical representation permits the existing account/folder
        # invalidation operations. Equality and path length remain observable.
        chain = b"OpenAIGE-Mail cache path v1"
        path = []
        for part in parts:
            data = part.encode("utf-8")
            chain = hmac.new(self._index_key, chain + struct.pack(">I", len(data)) + data, hashlib.sha256).digest()
            path.append(chain.hex())
        return PREFIX + "/".join(path) + ("/" if trailing else "")

    @staticmethod
    def _valid_time(ts, now):
        return isinstance(ts, (float, int)) and math.isfinite(ts) and now - TTL < ts <= now + 5.0

    @staticmethod
    def _json(value):
        raw = json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")
        if len(raw) > MAX_VALUE_BYTES:
            raise ValueError("oversize cache value")
        return raw

    @staticmethod
    def _aad(key, ts):
        return b"OpenAIGE-Mail cache value v1\0" + key.encode("ascii") + b"\0" + struct.pack(">d", float(ts))

    def _seal(self, k, raw, ts):
        nonce = secrets.token_bytes(12)
        ct = self._aead.encrypt(nonce, raw, self._aad(k, ts))
        return VALUE_PREFIX + base64.b64encode(nonce + ct).decode("ascii")

    def _open_value(self, k, value, ts):
        if self._aead is None or not isinstance(value, str) or not value.startswith(VALUE_PREFIX):
            raise ValueError("unsupported cache envelope")
        enc = value[len(VALUE_PREFIX):]
        if len(enc) > 2 * MAX_VALUE_BYTES:
            raise ValueError("oversize envelope")
        raw = base64.b64decode(enc, validate=True)
        if len(raw) < 28 or len(raw) > MAX_VALUE_BYTES + 28:
            raise ValueError("invalid cache envelope")
        msg = self._aead.decrypt(raw[:12], raw[12:], self._aad(k, ts))
        if len(msg) > MAX_VALUE_BYTES:
            raise ValueError("oversize cache value")
        return msg

    def _mem_remove(self, key):
        old = self._mem.pop(key, None)
        if old:
            self._mem_bytes -= len(key) + len(old[0])

    def _mem_prune(self, now):
        for k, (_, ts) in list(self._mem.items()):
            if not self._valid_time(ts, now):
                self._mem_remove(k)
        while len(self._mem) > MAX_ROWS or self._mem_bytes > MAX_TOTAL_BYTES:
            self._mem_remove(next(iter(self._mem)))

    def _mem_put(self, k, raw, ts):
        self._mem_remove(k)
        self._mem[k] = (raw, ts)
        self._mem_bytes += len(k) + len(raw)
        self._mem_prune(self._clock())

    @staticmethod
    def _scope_delete(conn, k, prefix):
        if prefix:
            conn.execute("DELETE FROM cache WHERE substr(k,1,length(?))=?", (k, k))
        else:
            conn.execute("DELETE FROM cache WHERE k=?", (k,))

    @staticmethod
    def _trim_disk(conn, now):
        conn.execute(
            "DELETE FROM cache WHERE typeof(k)<>'text' OR typeof(v)<>'text' OR typeof(ts) NOT IN ('integer','real') OR ts<=? OR ts>? "
            "OR length(CAST(v AS BLOB))>? OR length(CAST(k AS BLOB))>?",
            (now-TTL, now+5.0, 2*MAX_VALUE_BYTES, 65*MAX_KEY_BYTES)
        )
        conn.execute("DELETE FROM cache WHERE k IN (SELECT k FROM cache ORDER BY ts DESC,k DESC LIMIT -1 OFFSET ?)", (MAX_ROWS,))
        used = 0
        evict = []
        for k,n in conn.execute("SELECT k,length(CAST(k AS BLOB))+length(CAST(v AS BLOB)) FROM cache ORDER BY ts DESC,k DESC"):
            used += n
            if used > MAX_TOTAL_BYTES:
                evict.append((k,))
        conn.executemany("DELETE FROM cache WHERE k=?", evict)

    def _legacy_bytes(self, value):
        if not isinstance(value, str):
            raise ValueError("invalid legacy cache value")
        return self._json(json.loads(value))

    def prepare(self):
        """Run only after cache table initialization. Cache rows are disposable."""
        with self._lock:
            now = self._clock()
            try:
                with closing(self._conn()) as c, c:
                    c.execute("BEGIN IMMEDIATE")
                    self._trim_disk(c, now)
                    if self._purge_required:
                        c.execute("DELETE FROM cache")
                    # Only bounded cache rows are read, never credentials, sessions or mail.
                    rows = c.execute(
                        "SELECT k,v,ts FROM cache WHERE substr(k,1,?)<>? "
                        "AND length(CAST(k AS BLOB))<=? ORDER BY ts DESC",
                        (len(PREFIX), PREFIX, MAX_KEY_BYTES)
                    ).fetchall()
                    for raw_key, value, ts in rows:
                        try:
                            k = self._blind(raw_key)
                            raw = self._legacy_bytes(value)
                            if self._valid_time(ts, now):
                                if self._aead is not None:
                                    c.execute("INSERT OR IGNORE INTO cache(k,v,ts) VALUES (?,?,?)",
                                              (k, self._seal(k, raw, ts), ts))
                                else:
                                    self._mem_put(k, raw, ts)
                        except (ValueError, TypeError, UnicodeError, OverflowError, RecursionError):
                            pass
                        c.execute("DELETE FROM cache WHERE k=?", (raw_key,))
                    # Malformed legacy rows must not survive the migration.
                    c.execute("DELETE FROM cache WHERE substr(k,1,?)<>?", (len(PREFIX), PREFIX))
                    # Keep only valid new-format envelopes; verify bounded entries.
                    # A forged plaintext marker cannot survive as a cache value.
                    if self._aead is not None:
                        for k, value, ts in c.execute("SELECT k,v,ts FROM cache").fetchall():
                            try:
                                self._open_value(k, value, ts)
                            except (ValueError, TypeError, UnicodeError, InvalidTag, binascii.Error):
                                c.execute("DELETE FROM cache WHERE k=?", (k,))
                    else:
                        # Missing optional AEAD: all persistent cache entries become misses.
                        # This is disposable cache only, not mailbox or login data.
                        c.execute("DELETE FROM cache")
                    self._trim_disk(c, now)
                # Do not announce success until the transaction commits.
                self._disk_enabled = self._aead is not None
                self._state = "encrypted" if self._disk_enabled else "volatile"
                self._purge_required = False
                self._retry_delay = 1.0
                self._next_retry = 0.0
                LOG.info("mail cache maintenance complete: %s", self._state)
            except UnsupportedAlgorithm:
                self._defer(purge=True, aead_failure=True)
            except (sqlite3.Error, OSError, ValueError, OverflowError, RecursionError):
                # Don't break sign-in/startup if the optional cache is unavailable.
                self._defer()
                LOG.warning("mail cache maintenance incomplete; will retry")

    def get(self, raw_key):
        with self._lock:
            self._maybe_prepare()
            try:
                k = self._blind(raw_key)
            except (ValueError, TypeError, UnicodeError):
                return MISS
            now = self._clock()
            self._mem_prune(now)
            if k in self._mem:
                raw, ts = self._mem[k]
                self._mem.move_to_end(k)
                try:
                    return json.loads(raw), ts
                except (ValueError, UnicodeError, RecursionError):
                    self._mem_remove(k)
                    return MISS
            if not self._disk_enabled:
                return MISS
            try:
                with closing(self._conn()) as c, c:
                    r = c.execute("SELECT v,ts FROM cache WHERE k=? AND length(CAST(v AS BLOB))<=?",
                                  (k, 2*MAX_VALUE_BYTES)).fetchone()
                    if r:
                        value, ts = r
                        try:
                            if not self._valid_time(ts, now):
                                raise ValueError("expired cache")
                            raw = self._open_value(k, value, ts)
                            result = json.loads(raw)
                        except (ValueError, TypeError, UnicodeError, binascii.Error, InvalidTag, RecursionError):
                            c.execute("DELETE FROM cache WHERE k=?", (k,))
                            return MISS
                        self._mem_put(k, raw, ts)
                        return result, ts
                    # A legacy writer/rollback may have left a row since prepare.
                    r = c.execute("SELECT v,ts FROM cache WHERE k=? AND length(CAST(v AS BLOB))<=?",
                                  (raw_key, MAX_VALUE_BYTES)).fetchone()
                    if r:
                        value, ts = r
                        try:
                            if not self._valid_time(ts, now):
                                raise ValueError("expired legacy cache")
                            raw = self._legacy_bytes(value)
                            result = json.loads(raw)
                            c.execute("INSERT OR REPLACE INTO cache(k,v,ts) VALUES (?,?,?)",
                                      (k, self._seal(k, raw, ts), ts))
                            self._mem_put(k, raw, ts)
                        except (ValueError, TypeError, UnicodeError, OverflowError, RecursionError):
                            result = None
                        c.execute("DELETE FROM cache WHERE k=?", (raw_key,))
                        self._trim_disk(c, now)
                        return (result, ts) if result is not None else MISS
                    # Remove oversized entries without reading them.
                    c.execute("DELETE FROM cache WHERE k IN (?,?)", (k, raw_key))
                    return MISS
            except UnsupportedAlgorithm:
                self._defer(purge=True, aead_failure=True)
                return MISS
            except (sqlite3.Error, OSError, ValueError, OverflowError, RecursionError):
                self._defer(purge=True)
                return MISS

    def set(self, raw_key, value):
        with self._lock:
            self._maybe_prepare()
            try:
                k, raw = self._blind(raw_key), self._json(value)
                ts = self._clock()
                self._mem_put(k, raw, ts)
            except (ValueError, TypeError, UnicodeError, OverflowError, RecursionError):
                self.delete_prefix(raw_key)
                return
            if not self._disk_enabled:
                self._purge_required |= self._state == "pending"
                return
            try:
                with closing(self._conn()) as c, c:
                    c.execute("BEGIN IMMEDIATE")
                    c.execute("INSERT OR REPLACE INTO cache(k,v,ts) VALUES (?,?,?)",
                              (k, self._seal(k, raw, ts), ts))
                    c.execute("DELETE FROM cache WHERE k=?", (raw_key,))
                    self._trim_disk(c, ts)
            except UnsupportedAlgorithm:
                self._defer(purge=True, aead_failure=True)
            except (sqlite3.Error, OSError, ValueError, OverflowError, RecursionError):
                # The cache does not determine provider send/draft/mark success.
                self._defer(purge=True)

    def delete_prefix(self, raw_scope):
        with self._lock:
            self._maybe_prepare()
            try:
                prefix = raw_scope.endswith("|")
                scope = self._blind(raw_scope, scope=True)
            except (AttributeError, ValueError, TypeError, UnicodeError):
                # Conservative: don't trust any cached results when a scope fails.
                self._defer(purge=True)
                self._mem.clear()
                self._mem_bytes = 0
                return
            for k in list(self._mem):
                if (k.startswith(scope) if prefix else k == scope):
                    self._mem_remove(k)
            if self._state == "pending":
                self._purge_required = True
                return
            # Attempt disk invalidation even if reads are disabled: e.g. if
            # an earlier cache write failed, don't resurrect stale rows on restart.
            try:
                with closing(self._conn()) as c, c:
                    c.execute("BEGIN IMMEDIATE")
                    self._scope_delete(c, scope, prefix)
                    self._scope_delete(c, raw_scope, prefix)
            except (sqlite3.Error, OSError, ValueError, OverflowError, RecursionError):
                self._defer(purge=True)
