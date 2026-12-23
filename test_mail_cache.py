"""Synthetic cache-only tests; no mail server, production DB or provider login is used."""
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import mail_cache as m

class ClosingConnection(sqlite3.Connection):
    def __exit__(self, *args):
        try:
            return super().__exit__(*args)
        finally:
            self.close()


class CacheTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.path=Path(self.tmp.name)/"synthetic.sqlite"
        self.key=b"K"*32
        self.now=1700000000.0
        with self.connect() as c:
            c.executescript("""
                CREATE TABLE cache(k TEXT PRIMARY KEY,v TEXT NOT NULL,ts REAL NOT NULL);
                CREATE TABLE credentials(email TEXT PRIMARY KEY, enc TEXT);
                CREATE TABLE sessions(token_hash TEXT PRIMARY KEY, email TEXT);
                INSERT INTO credentials VALUES ('fixture','fixture-ciphertext');
                INSERT INTO sessions VALUES ('synthetic-token-hash','fixture');
            """)
        self.addCleanup(self.tmp.cleanup)

    def connect(self):
        return sqlite3.connect(self.path, timeout=.05, factory=ClosingConnection)

    def make(self, **kw):
        return m.SecureMailCache(self.connect, self.key, clock=lambda:self.now, **kw)

    def rows(self):
        with self.connect() as c:
            return c.execute("SELECT k,v,ts FROM cache ORDER BY k").fetchall()

    def legacy(self,key,value,ts=None):
        with self.connect() as c:
            c.execute("INSERT OR REPLACE INTO cache VALUES(?,?,?)",
                      (key,json.dumps(value,ensure_ascii=False),self.now if ts is None else ts))

    def assert_fixture(self):
        with self.connect() as c:
            self.assertEqual(c.execute("SELECT * FROM credentials").fetchall(),[("fixture","fixture-ciphertext")])
            self.assertEqual(c.execute("SELECT * FROM sessions").fetchall(),[("synthetic-token-hash","fixture")])

    @unittest.skipIf(m.AESGCM is None,"optional AES-GCM package not installed")
    def test_authenticated_roundtrip_and_no_cleartext_index(self):
        key="owner@example.test|list|inbox|1|SYNTH_SEARCH_TERM"
        value={"subject":"SYNTH_SECRET_BODY","message":"中文"}
        c=self.make(); c.prepare(); c.set(key,value)
        rows=self.rows()
        self.assertEqual(len(rows),1)
        self.assertTrue(rows[0][0].startswith(m.PREFIX))
        self.assertTrue(rows[0][1].startswith(m.VALUE_PREFIX))
        for clear in ("owner@example.test","SYNTH_SEARCH_TERM","SYNTH_SECRET_BODY"):
            self.assertNotIn(clear,str(rows))
        other=self.make(); other.prepare()
        self.assertEqual(other.get(key), (value,self.now))
        # Fresh instance with a distinct root cannot recover the prior value.
        wrong=m.SecureMailCache(self.connect,b"X"*32,clock=lambda:self.now)
        self.assertEqual(wrong.get(key),m.MISS)
        self.assert_fixture()

    @unittest.skipIf(m.AESGCM is None,"optional AES-GCM package not installed")
    def test_ciphertext_swapping_tampering_timestamp_rejected(self):
        a,b="a@example.test|msgv2|inbox|1","b@example.test|msgv2|inbox|1"
        c=self.make(); c.set(a,{"body":"A"});c.set(b,{"body":"B"})
        ka,kb=c._blind(a),c._blind(b)
        with self.connect() as conn:
            value=conn.execute("SELECT v FROM cache WHERE k=?",(ka,)).fetchone()[0]
            conn.execute("UPDATE cache SET v=? WHERE k=?",(value,kb))
        self.assertEqual(self.make().get(b),m.MISS)
        c.set(b,{"body":"new"})
        with self.connect() as conn:
            conn.execute("UPDATE cache SET ts=ts-1 WHERE k=?",(kb,))
        self.assertEqual(self.make().get(b),m.MISS)
        c.set(b,{"body":"newer"})
        with self.connect() as conn:
            conn.execute("UPDATE cache SET v=? WHERE k=?",(m.VALUE_PREFIX+"notvalid",kb))
        self.assertEqual(self.make().get(b),m.MISS)

    @unittest.skipIf(m.AESGCM is None,"optional AES-GCM package not installed")
    def test_legacy_migration_only_cache_and_ttl(self):
        key="a@example.test|msgv2|inbox|1"
        self.legacy(key, {"body":"LEGACY_SYNTH"}, self.now-100)
        self.legacy("a@example.test|msgv2|inbox|2", {"body":"expired"}, self.now-m.TTL-1)
        c=self.make();c.prepare()
        rows=self.rows()
        self.assertEqual(len(rows),1)
        self.assertNotIn("LEGACY_SYNTH",str(rows))
        self.assertNotIn("a@example.test",str(rows))
        self.assertEqual(c.get(key),({"body":"LEGACY_SYNTH"},self.now-100))
        self.now += m.TTL
        self.assertEqual(c.get(key), m.MISS)
        self.assertEqual(self.make().get(key),m.MISS)
        self.assert_fixture()

    def test_disabled_persistence_legacy_compat_and_new_values_ram_only(self):
        key="a@example.test|msgv2|inbox|1"
        self.legacy(key,{"body":"fixture"})
        c=self.make(persistent=False);c.prepare()
        self.assertEqual(c.get(key)[0],{"body":"fixture"})
        self.assertEqual(self.rows(),[])
        c.set("a@example.test|list|inbox|1|synthetic",{"messages":[]})
        self.assertEqual(self.rows(),[])
        self.assertEqual(self.make(persistent=False).get(key),m.MISS)
        self.assert_fixture()

    def test_account_folder_and_exact_message_invalidation(self):
        for enabled in (False,True):
            c=self.make(persistent=enabled);c.prepare()
            for k in ("a@example.test|msgv2|inbox|1","a@example.test|msgv2|inbox|11",
                      "a@example.test|list|inbox|1|query|part","a@example.test|list|sent|1|",
                      "b@example.test|list|inbox|1|search","a@example.testx|list|inbox|1|"):
                c.set(k,{"key":k})
            c.delete_prefix("a@example.test|msgv2|inbox|1")
            self.assertEqual(c.get("a@example.test|msgv2|inbox|1"),m.MISS)
            self.assertNotEqual(c.get("a@example.test|msgv2|inbox|11"),m.MISS)
            c.delete_prefix("a@example.test|list|inbox|")
            self.assertEqual(c.get("a@example.test|list|inbox|1|query|part"),m.MISS)
            self.assertNotEqual(c.get("a@example.test|list|sent|1|"),m.MISS)
            c.delete_prefix("a@example.test|")
            self.assertNotEqual(c.get("b@example.test|list|inbox|1|search"),m.MISS)
            self.assertNotEqual(c.get("a@example.testx|list|inbox|1|"),m.MISS)
            self.assertEqual(c.get("a@example.test|msgv2|inbox|11"),m.MISS)

    def test_cache_failure_never_surfaces_as_io_failure(self):
        key="a@example.test|msgv2|inbox|1"
        def broken():
            raise sqlite3.OperationalError("synthetic busy")
        c=m.SecureMailCache(broken,self.key,clock=lambda:self.now)
        c.prepare()
        c.set(key,{"body":"fixture"})
        self.assertEqual(c.get(key)[0],{"body":"fixture"})
        c.delete_prefix("a@example.test|")
        self.assertEqual(c.get(key),m.MISS)
        self.assert_fixture()
        # A DB failure after a hypothetical successful provider action does
        # not throw, and durable reads are suppressed for this process.
        c=self.make();c.prepare();c.set(key,{"body":"stale"})
        c._connect=broken
        c.delete_prefix("a@example.test|")
        self.assertEqual(c.get(key),m.MISS)
        self.assertFalse(c._disk_enabled)

    def test_value_count_size_and_expiry_bounds(self):
        with mock.patch.object(m,"MAX_ROWS",3), mock.patch.object(m,"MAX_TOTAL_BYTES",3000):
            c=self.make();c.prepare()
            for i in range(10):
                c.set(f"a@example.test|msgv2|inbox|{i}", {"body":"x"*400})
                self.now += .1
            self.assertLessEqual(len(c._mem),3)
            self.assertLessEqual(c._mem_bytes,3000)
            rows=self.rows()
            self.assertLessEqual(len(rows),3)
            self.assertLessEqual(sum(len(k.encode())+len(v.encode()) for k,v,_ in rows),3000)
            self.now+=m.TTL+1
            self.assertEqual(c.get("a@example.test|msgv2|inbox|9"),m.MISS)
            c.prepare()
            self.assertEqual(self.rows(),[])

    def test_cache_read_returns_copy(self):
        key="a@example.test|list|inbox|1|"
        c=self.make(persistent=False);c.prepare();c.set(key,{"messages":[]})
        value,_=c.get(key); value["messages"].append("modified")
        self.assertEqual(c.get(key)[0],{"messages":[]})

    @unittest.skipIf(m.AESGCM is None,"optional AES-GCM package not installed")
    def test_lock_retry_migration_status_and_bad_envelopes(self):
        key="a@example.test|msgv2|inbox|1"
        self.legacy(key,{"body":"fixture"})
        c=self.make()
        lock=self.connect()
        lock.execute("BEGIN IMMEDIATE")
        with mock.patch.object(m.time,"monotonic",return_value=100.0):
            c.prepare()
            self.assertEqual(c.status(),"pending")
            self.assertEqual(c.get(key),m.MISS)
        lock.rollback(); lock.close()
        with self.connect() as conn:
            conn.execute("INSERT INTO cache VALUES(?,?,?)",(m.PREFIX+"bogus","clear fixture",self.now))
        with mock.patch.object(m.time,"monotonic",return_value=102.0):
            self.assertEqual(c.get(key)[0],{"body":"fixture"})
            self.assertEqual(c.status(),"encrypted")
        rows=self.rows()
        self.assertEqual(len(rows),1)
        self.assertTrue(rows[0][1].startswith(m.VALUE_PREFIX))

    @unittest.skipIf(m.AESGCM is None,"optional AES-GCM package not installed")
    def test_unavailable_aead_cleanly_retries_as_volatile(self):
        key="a@example.test|msgv2|inbox|1"
        c=self.make();c.prepare()
        c.set(key,{"body":"fixture"})
        c._aead=mock.Mock()
        c._aead.encrypt.side_effect=m.UnsupportedAlgorithm("synthetic unsupported")
        with mock.patch.object(m.time,"monotonic",return_value=200.0):
            c.set(key,{"body":"new"})
            self.assertEqual(c.status(),"pending")
        with mock.patch.object(m.time,"monotonic",return_value=202.0):
            self.assertEqual(c.get(key)[0],{"body":"new"})
            self.assertEqual(c.status(),"volatile")
            self.assertEqual(self.rows(),[])

    @unittest.skipIf(m.AESGCM is None,"optional AES-GCM package not installed")
    def test_pending_invalidation_never_remigrates_stale_data(self):
        key="a@example.test|msgv2|inbox|1"
        self.legacy(key,{"body":"fixture"})
        c=self.make()
        lock=self.connect()
        lock.execute("BEGIN IMMEDIATE")
        with mock.patch.object(m.time,"monotonic",return_value=300.0):
            c.prepare()
            c.delete_prefix("a@example.test|")
            self.assertEqual(c.status(),"pending")
        lock.rollback();lock.close()
        with mock.patch.object(m.time,"monotonic",return_value=302.0):
            self.assertEqual(c.get(key),m.MISS)
            self.assertEqual(c.status(),"encrypted")
        self.assertEqual(self.rows(),[])
        self.assert_fixture()

if __name__=="__main__":
    unittest.main()
