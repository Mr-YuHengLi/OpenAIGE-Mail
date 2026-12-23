"""Adverse interleavings against the synthetic mailbox fixture only."""
import json
import os
import re
import unittest
from unittest.mock import patch

import test_workspace_mcp as f


class Review(unittest.TestCase):
    setUp=f.WorkspaceFlow.setUp
    connect=f.WorkspaceFlow.connect
    call=f.WorkspaceFlow.call
    list=f.WorkspaceFlow.list
    create=f.WorkspaceFlow.create
    staged=f.WorkspaceFlow.staged
    review=f.WorkspaceFlow.review
    decide=f.WorkspaceFlow.decide

    def ref(self,token,account=f.A):
        return self.call("list_mail",token,{"account_id":self.mid[account]})["messages"][0]["message_ref"]

    def revoke_one(self,account):
        st,_,page=self.h.request("GET",f.ISSUER_PATH+"/manage",cookie=self.w)
        self.assertEqual(st,200)
        nonce=re.search(r'name="nonce" value="([^"]+)"',page)[1]
        self.assertEqual(self.h.form(f.ISSUER_PATH+"/disconnect",{"nonce":nonce,"account_id":self.mid[account]},
                                    cookie=self.w,origin=f.ORIGIN)[0],303)

    def test_same_mailbox_reference_is_connection_specific(self):
        t1=self.connect({f.A:f.READ})["access_token"]
        t2=self.connect({f.A:f.WRITE})["access_token"]
        r=self.ref(t1)
        self.call("set_read",t2,{"account_id":self.mid[f.A],"message_ref":r,"read":True},
                  error="not valid for this mailbox")
        self.assertFalse(self.h.f.read_flags)

    def test_old_reference_invalid_after_disconnect_then_reconnect(self):
        t1=self.connect({f.A:f.READ,f.B:f.READ})["access_token"]
        r=self.ref(t1)
        self.revoke_one(f.A)
        self.assertEqual(set(self.list(t1)),{f.B})
        t2=self.connect({f.A:f.READ})["access_token"]
        self.call("read_mail",t2,{"account_id":self.mid[f.A],"message_ref":r},
                  error="not valid for this mailbox")
        fresh=self.ref(t2)
        self.assertIn(f.A,self.call("read_mail",t2,{"account_id":self.mid[f.A],"message_ref":fresh})["text"])

    def test_grant_refresh_keeps_own_reference(self):
        g=self.connect({f.A:f.READ})
        r=self.ref(g["access_token"])
        _,_,rotated=self.h.refresh(g["refresh_token"])
        self.assertIn(f.A,self.call("read_mail",rotated["access_token"],
                      {"account_id":self.mid[f.A],"message_ref":r})["text"])

    def test_access_rotation_before_commit_cannot_leave_orphan_draft(self):
        g=self.connect({f.A:f.ALL_RIGHTS})
        actions=self.h.mcp.actions
        original=actions.still_authorized
        rotated=[]
        def after_auth(*a):
            okay=original(*a)
            if okay and not rotated:
                st,_,new=self.h.refresh(g["refresh_token"])
                self.assertEqual(st,200)
                rotated.append(new["access_token"])
            return okay
        with patch.object(actions,"still_authorized",after_auth):
            st,_,out=self.h.tool("create_draft",{"account_id":self.mid[f.A],"to":f.TO,"subject":"s","body":"b"},
                                 token=g["access_token"])
        self.assertTrue(rotated)
        self.assertTrue(st==403 or (st==200 and out["result"]["isError"]))
        with self.h.mcp.db() as c:
            self.assertEqual(c.execute("SELECT count(*) FROM ws_mcp_drafts").fetchone()[0],0)
        self.assertEqual(self.create(rotated[0],f.A)["state"],"draft")

    def test_access_rotation_before_send_claim_does_not_consume_approval(self):
        g=self.connect({f.A:f.ALL_RIGHTS})
        old=g["access_token"]
        d=self.create(old,f.A)
        params,path=self.staged(old,f.A,d)
        self.assertEqual(self.decide(d,self.review(path)[0])[0],200)
        actions=self.h.mcp.actions
        original=actions.call
        rotated=[]
        def after_auth(*a):
            st,_,new=self.h.refresh(g["refresh_token"])
            self.assertEqual(st,200)
            rotated.append(new["access_token"])
            return original(*a)
        with patch.object(actions,"call",after_auth):
            st,_,out=self.h.tool("send_approved",params,token=old)
        self.assertTrue(rotated)
        self.assertFalse(self.h.f.smtp_accepted)
        with self.h.mcp.db() as c:
            self.assertEqual(c.execute("SELECT status FROM ws_mcp_drafts WHERE id=?",(d["draft_id"],)).fetchone()[0],
                             "approved")
            self.assertEqual(c.execute("SELECT count(*) FROM ws_mcp_send_attempts").fetchone()[0],0)
        self.assertTrue(st==403 or (st==200 and out["result"]["isError"]))
        self.assertEqual(self.call("send_approved",rotated[0],params)["state"],"provider_accepted")
        self.assertEqual(len(self.h.f.smtp_accepted),1)

    def test_denied_draft_never_reactivates(self):
        token=self.connect({f.A:f.ALL_RIGHTS})["access_token"]
        d=self.create(token,f.A)
        p,path=self.staged(token,f.A,d)
        nonce=self.review(path)[0]
        st,_,_=self.h.form(f.ISSUER_PATH+"/confirm-send",
            {"draft":d["draft_id"],"nonce":nonce,"decision":"deny"},cookie=self.w,origin=f.ORIGIN)
        self.assertEqual(st,200)
        self.assertEqual(self.decide(d,nonce)[0],403)
        self.assertEqual(self.call("send_approved",token,p)["state"],"denied")
        self.assertFalse(self.h.f.smtp_accepted)

    def test_expired_approval_keeps_outbox_empty(self):
        token=self.connect({f.A:f.ALL_RIGHTS})["access_token"]
        d=self.create(token,f.A)
        p,path=self.staged(token,f.A,d)
        self.assertEqual(self.decide(d,self.review(path)[0])[0],200)
        with self.h.mcp.db(write=True) as c:
            c.execute("UPDATE ws_mcp_drafts SET review_until=0 WHERE id=?",(d["draft_id"],))
        self.call("send_approved",token,p,error="Review this exact draft")
        self.assertFalse(self.h.f.smtp_accepted)

    def test_revocation_at_inert_handoff_keeps_other_mailbox_active(self):
        token=self.connect({f.A:f.ALL_RIGHTS,f.B:f.READ})["access_token"]
        d=self.create(token,f.A)
        p,path=self.staged(token,f.A,d)
        self.assertEqual(self.decide(d,self.review(path)[0])[0],200)
        self.h.f.smtp_before_send=lambda:self.revoke_one(f.A)
        st,_,out=self.h.tool("send_approved",p,token=token)
        self.assertIn(st,(200,403))
        self.assertFalse(self.h.f.smtp_accepted)
        self.assertFalse(any(e[0]=="smtp_handoff" for e in self.h.f.events))
        self.assertEqual(set(self.list(token)),{f.B})

    def test_workspace_expiration_blocks_approval_refresh_and_read(self):
        g=self.connect({f.A:f.ALL_RIGHTS})
        t=g["access_token"]
        d=self.create(t,f.A)
        p,path=self.staged(t,f.A,d)
        nonce=self.review(path)[0]
        with self.h.mcp.db(write=True) as c:
            c.execute("UPDATE browser_workspaces SET expires=0")
        self.assertEqual(self.decide(d,nonce)[0],403)
        self.assertEqual(self.h.tool("list_mail",{"account_id":self.mid[f.A]},token=t)[0],401)
        self.assertEqual(self.h.tool("send_approved",p,token=t)[0],401)
        self.assertEqual(self.h.refresh(g["refresh_token"])[2]["error"],"invalid_grant")
        self.assertFalse(self.h.f.smtp_accepted)

    def test_cross_connection_same_address_draft_denied(self):
        t1=self.connect({f.A:f.ALL_RIGHTS})["access_token"]
        t2=self.connect({f.A:f.ALL_RIGHTS})["access_token"]
        d=self.create(t1,f.A)
        p,path=self.staged(t1,f.A,d)
        self.assertEqual(self.decide(d,self.review(path)[0])[0],200)
        self.call("send_approved",t2,p,error="Draft not available")
        self.assertFalse(self.h.f.smtp_accepted)

    def test_reused_idempotency_key_cannot_send_two_drafts(self):
        t=self.connect({f.A:f.ALL_RIGHTS})["access_token"]
        d=self.create(t,f.A)
        p,path=self.staged(t,f.A,d)
        self.assertEqual(self.decide(d,self.review(path)[0])[0],200)
        self.assertTrue(self.call("send_approved",t,p)["provider_accepted"])
        other=self.create(t,f.A,"another synthetic draft")
        self.call("request_send_review",t,{**p,"draft_id":other["draft_id"]},error="different idempotency key")
        self.assertEqual(len(self.h.f.smtp_accepted),1)



    def test_enabled_html_both_management_entry_points(self):
        st,_,page=self.h.request("GET","/",cookie=self.w)
        self.assertEqual(st,200)
        self.assertEqual(page.count('href="/mail-workspace-oauth/manage"'),2)
        start=page.index('id="accountAdd"')
        self.assertIn('href="/mail-workspace-oauth/manage"',page[start:start+430])

    def test_missing_enable_is_noop_even_with_other_options(self):
        app=self.h.app
        methods=(app.Handler.do_GET,app.Handler.do_POST)
        markup=app.INDEX_HTML
        with patch.dict(os.environ):
            os.environ.pop("WORKSPACE_MAIL_MCP_ENABLED",None)
            with patch.object(app,"init_db",side_effect=AssertionError("Disabled feature initialized DB")):
                self.assertIsNone(app._attach_workspace_mail_mcp())
        self.assertEqual((app.Handler.do_GET,app.Handler.do_POST),methods)
        self.assertEqual(app.INDEX_HTML,markup)

    def test_narrowing_hides_deep_ref_without_revoking_other_member(self):
        self.h.f.totals[f.A]=4400
        g=self.connect({f.A:f.EXTENDED,f.B:f.SEND})
        base={"account_id":self.mid[f.A]}
        ref=self.call("list_mail",g["access_token"],{**base,"page":101})["messages"][0]["message_ref"]
        st,_,n=self.h.refresh(g["refresh_token"],scope="mail.read mail.write mail.send")
        self.assertEqual(st,200)
        t=n["access_token"]
        self.assertEqual(self.list(t)[f.A]["scopes"],list(f.READ))
        self.assertEqual(self.list(t)[f.B]["scopes"],list(f.SEND))
        self.call("read_mail",t,{**base,"message_ref":ref},status=403)
        self.call("list_folders",t,base,status=403)
        self.call("list_attachments",t,{**base,"message_ref":ref},status=403)
        self.assertEqual(self.create(t,f.B)["state"],"draft")

    def test_reply_uses_selected_message_header_not_another_literal(self):
        t=self.connect({f.A:f.ALL_RIGHTS})["access_token"]
        ref=self.ref(t)
        original=self.h.app.providers.imap_login
        def synth(*args,**kw):
            conn=original(*args,**kw)
            uid=conn.uid
            def synthetic_uid(verb,ids,query,*extra):
                st,data=uid(verb,ids,query,*extra)
                if "FROM SUBJECT MESSAGE-ID" in query:
                    other=b"From: Another <other@wrong.invalid>\r\nSubject: Wrong message\r\n\r\n"
                    data=[(b"2 (UID 9 BODY[HEADER.FIELDS]",other),b")",*data]
                return st,data
            conn.uid=synthetic_uid
            return conn
        with patch.object(self.h.app.providers,"imap_login",synth):
            result=self.call("prepare_reply",t,{"account_id":self.mid[f.A],"message_ref":ref,"body":"Draft only"})
        self.assertEqual(result["to"],"sender@fixture.invalid")
        self.assertFalse(self.h.f.smtp_accepted)

    def test_named_inline_attachment_is_not_a_plain_message_body(self):
        t=self.connect({f.A:f.READ})["access_token"]
        ref=self.ref(t)
        original=self.h.app.providers.imap_login
        def synth(*args,**kw):
            conn=original(*args,**kw)
            uid=conn.uid
            def synthetic_uid(verb,ids,query,*extra):
                if query=="(BODYSTRUCTURE)":
                    return "OK",[b'1 (UID 42 BODYSTRUCTURE ("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL "7BIT" 40 1 NIL ("INLINE" ("FILENAME" "notes.txt")) NIL NIL))']
                return uid(verb,ids,query,*extra)
            conn.uid=synthetic_uid
            return conn
        with patch.object(self.h.app.providers,"imap_login",synth):
            st,_,out=self.h.tool("read_mail",{"account_id":self.mid[f.A],"message_ref":ref},token=t)
        self.assertEqual(st,200)
        self.assertTrue(out["result"]["isError"])
        self.assertNotIn("body-only-",json.dumps(out))
        self.assertFalse(any(e[0]=="peek" and "[1]" in e[2] for e in self.h.f.events))
