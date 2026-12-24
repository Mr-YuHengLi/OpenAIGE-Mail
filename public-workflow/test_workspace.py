"""Synthetic only: cross-tenant, input minimization, transactions and limits."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import os
import stat
import sqlite3
import tempfile
import unittest
from unittest import mock

import workspace as ws

A, B = "actor:A", "actor:B"
DRAFT = {"template":"follow_up","tone":"formal","purpose":"request_update"}


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix="oa-workflow-synthetic-")
        self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/"workflow.sqlite3"
        self.store=ws.WorkspaceStore(self.path)
        self.addCleanup(self.store.close)

    def create(self, user=A, title="项目跟进", **other):
        return self.store.create_item(user,{"title":title,**other})

    def test_persistence_and_defaults(self):
        x=self.create(contact_alias="项目A")
        self.assertEqual(x["category"],"general")
        self.assertEqual(x["status"],"open")
        self.assertEqual(x["priority"],"normal")
        self.assertIsNone(x["due_date"])
        self.assertRegex(x["id"],r"^[0-9a-f]{32}$")
        self.assertNotIn("owner",x)
        self.assertNotIn("user",x)
        self.assertEqual(self.store.get_item(A,x["id"]),x)
        another=ws.WorkspaceStore(self.path)
        try:self.assertEqual(another.list_items(A),[x])
        finally:another.close()

    def test_owner_isolation_all_operations(self):
        one=self.create(A,"项目A")
        two=self.create(B,"项目B")
        first=self.store.create_draft(A,one["id"],DRAFT)
        second=self.store.create_draft(B,two["id"],DRAFT)
        self.assertEqual(self.store.list_items(A),[one])
        self.assertEqual(self.store.list_items(B),[two])
        self.assertEqual(self.store.list_drafts(A),[first])
        self.assertEqual(self.store.list_drafts(B),[second])
        self.assertNotIn("owner",first)
        for call in (
            lambda:self.store.get_item(B,one["id"]),
            lambda:self.store.update_item(B,one["id"],{"status":"done"}),
            lambda:self.store.delete_item(B,one["id"]),
            lambda:self.store.create_draft(B,one["id"],DRAFT),
            lambda:self.store.list_drafts(B,one["id"]),
            lambda:self.store.delete_draft(B,first["id"]),
            lambda:self.store.get_item(B,"0"*32),
            lambda:self.store.get_item(B,"malicious"),
        ):
            with self.subTest(call=call):
                with self.assertRaisesRegex(KeyError,"not found"):call()
        self.assertEqual(self.store.get_item(A,one["id"]),one)
        self.assertEqual(self.store.list_drafts(A),[first])
        self.assertEqual(self.store.list_drafts(B),[second])

    def test_updates_immutability_and_due(self):
        item=self.create(due_date="2026-12-23",priority="high")
        other=self.create(due_date="2026-12-24")
        self.create(due_date="2026-12-25")
        self.create(B,due_date="2026-12-22")
        self.create(status="done",due_date="2026-12-20")
        self.create()
        self.assertEqual([x["id"] for x in self.store.list_due(A,"2026-12-24")],
                         [item["id"],other["id"]])
        unchanged=self.store.update_item(A,item["id"],{"title":item["title"]})
        self.assertEqual(unchanged,item)
        updated=self.store.update_item(A,item["id"],{"status":"done","category":"support","contact_alias":None})
        self.assertEqual(updated["id"],item["id"])
        self.assertEqual(updated["created_at"],item["created_at"])
        self.assertEqual(updated["status"],"done")
        self.assertEqual(updated["contact_alias"],"")
        self.assertEqual([x["id"] for x in self.store.list_due(A,"2026-12-24")],[other["id"]])
        for key in ("id","owner","user","created_at","updated_at","password","draft"):
            with self.subTest(key=key):
                with self.assertRaises(ValueError):
                    self.store.update_item(A,item["id"],{key:"forged"})
                with self.assertRaises(ValueError):
                    self.store.create_item(A,{"title":"跟进",key:"forged"})
        with self.assertRaises(ValueError):self.store.update_item(A,item["id"],{})

    def test_cascade_and_no_other_owner_delete(self):
        ia,ib=self.create(A),self.create(B)
        da=self.store.create_draft(A,ia["id"],{})
        db=self.store.create_draft(B,ib["id"],DRAFT)
        self.store.delete_item(A,ia["id"])
        self.assertEqual(self.store.list_items(A),[])
        self.assertEqual(self.store.list_drafts(A),[])
        self.assertEqual(self.store.list_drafts(B),[db])
        with self.assertRaises(KeyError):self.store.delete_draft(A,da["id"])
        self.store.delete_draft(B,db["id"])
        self.assertEqual(self.store.list_drafts(B),[])

    def test_structured_draft_allowlist(self):
        item=self.create()
        d=self.store.create_draft(A,item["id"],DRAFT)
        self.assertEqual({k:d[k] for k in DRAFT},DRAFT)
        for key in ("to","recipient","from","subject","body","content","raw","email",
                    "attachment","password","otp","credit_card","access_token","owner","id","item_id"):
            with self.subTest(key=key):
                with self.assertRaises(ValueError):
                    self.store.create_draft(A,item["id"],{**DRAFT,key:"not allowed"})
        for key in DRAFT:
            with self.assertRaises(ValueError):
                self.store.create_draft(A,item["id"],{**DRAFT,key:"not-an-enum"})
        self.assertEqual(self.store.list_drafts(A,item["id"]),[d])
        defaults=self.store.create_draft(A,item["id"],{})
        self.assertEqual(defaults["template"],"follow_up")
        self.assertEqual(defaults["tone"],"neutral")
        self.assertEqual(defaults["purpose"],"check_status")
        self.assertTrue(set(defaults)=={"id","item_id","template","tone","purpose","created_at"})

    def test_invalid_labels_no_store(self):
        cases=("", " "*20, "a"*101, "hello@example.invalid", "hello＠example.invalid",
               "https://example.invalid", "example.invalid", "www.example",
               "OTP 123456","验 证 码 1234","密码 secret","api key",
               "信用卡 1234 5678 9012 3456","4111-1111-1111-1111",
               "身份证 123456789012345678","call 13800138000",
               "short\nmessage body","zero\u200bwidth","<markup>","\x00invalid",
               "病历","Medical record", "CVV", "bank account",
               "金额 ¥3","cost $3", "ＰＡＳＳＷＯＲＤ")
        for title in cases:
            with self.subTest(title=title):
                with self.assertRaises(ValueError):self.create(title=title)
        for alias in ("真实地址 hello@example.invalid","网址 https://example.invalid",
                      "123456","身份证","A"*25,"name\nsecond"):
            with self.subTest(alias=alias):
                with self.assertRaises(ValueError):self.create(contact_alias=alias)
        self.assertEqual(self.store.list_items(A),[])
        self.assertEqual(self.create(title="  项目（A）跟进  ")["title"],"项目(A)跟进")

    def test_payload_date_enum_and_page(self):
        for payload in (None,[],{},{"title":False},{"title":"项目","category":"invoice"},
                        {"title":"项目","status":True},{"title":"项目","priority":"urgent"},
                        {"title":"项目","due_date":"2026-02-29"},
                        {"title":"项目","due_date":"20261224"},
                        {"title":"项目","due_date":"2026-13-01"},
                        {"title":"项目","due_date":True},
                        {"title":"项目","due_date":[]},
                        {"title":"项目","body":"sensitive message"}):
            with self.subTest(payload=payload):
                with self.assertRaises(ValueError):self.store.create_item(A,payload)
        for day in ("",None,"2026-99-01","20261224"):
            with self.assertRaises(ValueError):self.store.list_due(A,day)
        for limit,offset in ((True,0),(0,0),(101,0),(50,-1),(50,1001),(50,False)):
            for fn in (
                lambda:self.store.list_items(A,limit,offset),
                lambda:self.store.list_drafts(A,None,limit,offset),
                lambda:self.store.list_due(A,"2026-12-24",limit,offset),
            ):
                with self.assertRaises(ValueError):fn()
        self.assertEqual(self.create(due_date="2024-02-29")["due_date"],"2024-02-29")
        self.assertIsNone(self.create(due_date="")["due_date"])

    def test_parameterization_and_foreign_key(self):
        item=self.create(title="项目 A; 再确认")
        self.assertEqual(self.store.get_item(A,item["id"])["title"],"项目 A; 再确认")
        for owner in ("x' OR 1=1--","mail@example.invalid","a\n", "a"*129):
            with self.assertRaises(ValueError):self.store.list_items(owner)
        with self.assertRaises(KeyError):self.store.get_item(A,"' OR 1=1--")
        with self.assertRaises(ValueError):self.create(title="'; DROP TABLE workflow_items; --")
        with self.assertRaises(sqlite3.IntegrityError):
            with self.store._transaction() as c:
                c.execute("INSERT INTO workflow_drafts VALUES(?,?,?,?,?,?,?)",
                          ("0"*32,B,item["id"],"follow_up","neutral","check_status","now"))
        self.assertEqual(self.store.list_items(A),[item])

    def test_pagination_limits_and_owner_independent(self):
        a=self.create(title="项目A")
        b=self.create(title="项目B")
        order=sorted([a,b],key=lambda x:(x["updated_at"],x["id"]),reverse=True)
        self.assertEqual(self.store.list_items(A,1,0),order[:1])
        self.assertEqual(self.store.list_items(A,1,1),order[1:])
        with mock.patch.object(ws,"MAX_ITEMS",2):
            with self.assertRaises(ValueError):self.create()
            self.create(B)
        with mock.patch.object(ws,"MAX_DRAFTS_PER_ITEM",1),mock.patch.object(ws,"MAX_DRAFTS",2):
            d1=self.store.create_draft(A,a["id"],DRAFT)
            with self.assertRaises(ValueError):self.store.create_draft(A,a["id"],DRAFT)
            d2=self.store.create_draft(A,b["id"],DRAFT)
            order=sorted([d1,d2],key=lambda x:(x["created_at"],x["id"]),reverse=True)
            self.assertEqual(self.store.list_drafts(A,None,1,0),order[:1])
            self.assertEqual(self.store.list_drafts(A,None,1,1),order[1:])

    def test_database_rejects_directory_and_private_posix_mode(self):
        directory=Path(self.tmp.name)/"not.sqlite"
        directory.mkdir()
        with self.assertRaises((ValueError, OSError)):
            ws.WorkspaceStore(directory)
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(self.path.stat().st_mode),0o600)
            exposed=Path(self.tmp.name)/"too-open.sqlite"
            exposed.touch(mode=0o600)
            exposed.chmod(0o644)
            with self.assertRaises(ValueError):ws.WorkspaceStore(exposed)

    def test_concurrent_stores_enforce_quota(self):
        second=ws.WorkspaceStore(self.path)
        self.addCleanup(second.close)
        with mock.patch.object(ws,"MAX_ITEMS",12):
            def attempt(i):
                store=second if i%2 else self.store
                try:return store.create_item(A,{"title":"并发项目"})["id"]
                except ValueError:return None
            with ThreadPoolExecutor(max_workers=12) as pool:
                results=list(pool.map(attempt,range(40)))
            valid=[x for x in results if x]
            self.assertEqual(len(valid),12)
            self.assertEqual(len(set(valid)),12)
            self.assertEqual(len(self.store.list_items(A)),12)
            self.assertEqual(second.list_items(B),[])
        item=self.store.list_items(A)[0]
        with mock.patch.object(ws,"MAX_DRAFTS_PER_ITEM",5):
            def draft_attempt(i):
                store=second if i%2 else self.store
                try:return store.create_draft(A,item["id"],DRAFT)["id"]
                except ValueError:return None
            with ThreadPoolExecutor(max_workers=10) as pool:
                got=[x for x in pool.map(draft_attempt,range(20)) if x]
            self.assertEqual(len(got),5)
            self.assertEqual(len(set(got)),5)

if __name__=="__main__":
    unittest.main()
