"""Only loopback HTTP and in-process synthetic IMAP. No external account/SMTP."""
import concurrent.futures, contextlib, email, email.parser, email.policy, imaplib, re, secrets, threading, unittest
from unittest import mock
import test_workspace as legacy
import app
import socket

_REAL_CONNECT=socket.socket.connect
_REAL_GETADDRINFO=socket.getaddrinfo

def _localhost_connect(sock, address):
    if sock.family not in (socket.AF_INET,socket.AF_INET6) or not isinstance(address,tuple) or address[0] not in ('127.0.0.1','::1'):
        raise AssertionError('draft fixture attempted a non-loopback connection')
    return _REAL_CONNECT(sock,address)

def _localhost_getaddrinfo(host,*args,**kwargs):
    if host not in ('127.0.0.1','::1','localhost',None):
        raise AssertionError('draft fixture attempted external name resolution')
    return _REAL_GETADDRINFO(host,*args,**kwargs)

class Imap:
    capabilities=('IMAP4rev1','UIDPLUS')
    def __init__(self):
        self.validity=553
        self.box={}
        self.uidnext=71
        self.receipt=None
        self.selected=None
        self.trace=[]
        self.mode=''
        self.shutdowns=0
        self.connections=0
        self.wire='Drafts'
    def shutdown(self):
        self.shutdowns+=1
    def connect(self):
        self.connections+=1
        self.parent.conn=self
        return self
    def noop(self):return 'OK',[]
    def select(self,name,readonly=False):
        assert name=='"'+self.wire+'"'
        self.selected=self.validity
        return 'OK',[b'0']
    def response(self,name):
        if name=='UIDVALIDITY':
            val,self.selected=self.selected,None
        else:
            assert name=='APPENDUID'
            val,self.receipt=self.receipt,None
        return name,[str(val).encode() if val is not None else None]
    def append(self,name,flags,when,msg):
        assert flags==r'(\Draft)' and name=='"'+self.wire+'"'
        self.trace.append('append')
        if self.mode=='reject':return 'NO', [b'quota']
        uid=self.uidnext;self.uidnext+=1
        self.box[uid]=msg
        self.receipt=f'{self.validity} {uid}'
        if self.mode=='abort':raise imaplib.IMAP4.abort('lost')
        if self.mode=='reset':raise ConnectionResetError()
        if self.mode=='none':self.receipt=None
        if self.mode=='gone':self.box.pop(uid)
        if self.mode=='tag':
            self.receipt=None
            return 'OK',[f'[APPENDUID {self.validity} {uid}] done'.encode()]
        if self.mode=='bad':self.receipt=f'{self.validity+1} {uid}'
        if self.mode=='same':self.receipt=f'{self.validity} {uid-1}'
        if self.mode=='malformed':self.receipt='553 71:80'
        if self.mode=='conflicting':return 'OK',[b'[APPENDUID 553 54321]']
        if self.mode=='changed':self.validity+=1
        if self.mode=='drop':self.drop()
        if self.mode=='wait':
            self.enter.set()
            assert self.release.wait(3)
        return 'OK', [b'written']
    def uid(self,op,u,*args):
        assert str(int(u))==u
        uid=int(u)
        if op=='STORE':
            if 'Seen' in args[-1]: return 'OK',[]
            assert args==('+FLAGS',r'(\Deleted)')
            self.trace.append(('mark',uid))
            if self.mode=='store_fail':return 'NO',[]
            return 'OK',[]
        if op=='EXPUNGE':
            self.trace.append(('purge',uid))
            if self.mode=='expunge_fail':raise OSError('lost')
            self.box.pop(uid,None)
            return 'OK',[]
        assert op=='FETCH'
        if uid not in self.box:return 'OK',[None]
        spec=args[0]
        if spec=='(UID FLAGS)':
            return 'OK',[f'1 (UID {uid} FLAGS (\\Draft))'.encode()]
        raw=self.box[uid]; head,_,body=raw.partition(b'\r\n\r\n')
        if spec=='(UID BODYSTRUCTURE)':
            shape=f'("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL "7BIT" {len(body)} 1)'
            if self.mode=='multipart':
                shape=f'({shape} ("IMAGE" "PNG" NIL NIL NIL "BASE64" 20) "MIXED")'
            return 'OK',[f'1 (UID {uid} BODYSTRUCTURE {shape})'.encode()]
        match=re.fullmatch(r'\(UID BODY.PEEK\[(.*)\]<([0-9]+)\.([0-9]+)>\)',spec)
        assert match,spec
        section,offset,count=match.groups()
        if section=='1':v=body
        else:
            keys=section.split('(')[1].rstrip(')').split()
            v=b''.join(x+b'\r\n' for x in head.split(b'\r\n') if x.partition(b':')[0].decode().upper() in keys)+b'\r\n'
        v=v[int(offset):int(offset)+int(count)]
        return 'OK',[(f'1 (UID {uid} BODY[{section}]<{offset}> {{{len(v)}}}'.encode(),v),b')']
    def expunge(self):
        self.trace.append('global_expunge')
        raise AssertionError('unscoped deletion')

class DraftHTTP(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        legacy.WorkspaceTests.setUpClass.__func__(cls)
    @classmethod
    def tearDownClass(cls):
        legacy.WorkspaceTests.tearDownClass.__func__(cls)
    rpc=legacy.WorkspaceTests.rpc
    initial=legacy.WorkspaceTests.initial
    login=legacy.WorkspaceTests.login
    http=legacy.WorkspaceTests.http
    def setUp(self):
        legacy.WorkspaceTests.setUp(self)
        self.addCleanup(mock.patch.stopall)
        mock.patch.object(socket.socket,"connect",_localhost_connect).start()
        mock.patch.object(socket,"getaddrinfo",_localhost_getaddrinfo).start()
        self.cookie,self.info=self.initial()
        self.member=self.info['members'][0]['id']
        self.email=self.info['members'][0]['email']
        self.imap=Imap()
        self.box=app.Mailbox(self.email,'fixture-only')
        with contextlib.closing(app.db()) as c:
            self.box.provider,self.box.credential_fingerprint=app.workspace.identity(c,self.email)
        self.box.conn=self.imap
        self.box.folders={'drafts':'Drafts'}
        self.imap.parent=self.box
        self.box._connect=self.imap.connect
        mock.patch.object(app,'mailbox_for',side_effect=lambda addr:self.box if addr==self.email else None).start()
        self.first=dict(member_id=self.member,save_id=secrets.token_hex(16),revision=1,draftUid=None,
                        to='person@example.test',subject='original',body='draft-only-12345')
    def post(self,d,**opts):
        params=dict(cookie=self.cookie,csrf=self.info['csrf'],member=self.member)
        params.update(opts)
        return self.rpc('POST','/api/draft',d,**params)[:2]
    def read(self,uid):
        return self.rpc('GET',f'/api/message?folder=drafts&uid={uid}&uid_validity=553&peek=1',
                        cookie=self.cookie,member=self.member)[:2]
    def advance(self,receipt):
        return dict(self.first,subject='new',body='second',save_id=receipt['save_id'],
                    draftUid=receipt['uid'],uid_validity=receipt['uid_validity'],
                    revision=receipt['revision']+1,draft_ref=receipt['draft_ref'])
    def saved(self):
        status,r=self.post(self.first)
        self.assertEqual(status,200,r)
        self.assertEqual((r['member_id'],r['uid'],r['uid_validity'],r['revision']),(self.member,71,553,1))
        return r
    def test_full_cycle(self):
        self.imap.box[21]=b'unrelated'
        r=self.saved()
        status,x=self.post(self.advance(r))
        self.assertEqual((status,x.get('uid'),x.get('uid_validity'),x.get('revision')),(200,72,553,2))
        self.assertEqual(self.imap.trace,['append','append',('mark',71),('purge',71)])
        self.assertEqual(sorted(self.imap.box),[21,72])
        status,x=self.read(72)
        self.assertEqual(status,200,x)
        self.assertTrue(x['draft_ref'])
        self.assertEqual(x['text'].strip(),'second')
        self.assertEqual(self.post(self.advance(x))[0],200)
        self.assertEqual(sorted(self.imap.box),[21,73])
        with contextlib.closing(app.db()) as c:
            self.assertEqual({t[1] for t in c.execute('pragma table_info(browser_draft_writes)')},{'tag','expires'})
            self.assertTrue(all(re.fullmatch(r'[a-f0-9]{64}',t[0]) for t in c.execute('select tag from browser_draft_writes')))
    def test_bcc_and_reply_round_trip(self):
        self.first.update(cc='friend@example.test, cc@example.test',bcc='quiet@example.test',
                          inReplyTo='<parent@example.test>',references=['<root@example.test>'])
        r=self.saved()
        status,msg=self.read(r['uid'])
        self.assertEqual(status,200,msg)
        self.assertEqual(msg['bcc'],self.first['bcc'])
        self.assertEqual(msg['cc'],self.first['cc'])
        self.assertEqual(msg['inReplyTo'],self.first['inReplyTo'])
        self.assertEqual(msg['references'],['<root@example.test>','<parent@example.test>'])
        draft=email.parser.BytesParser(policy=email.policy.default).parsebytes(self.imap.box[71])
        self.assertEqual(draft['Bcc'],self.first['bcc'])
        self.assertEqual(len(list(draft.iter_attachments())),0)
    def test_attachments_no_authority(self):
        self.saved()
        self.imap.mode='multipart'
        status,msg=self.read(71)
        self.assertEqual(status,200,msg)
        self.assertNotIn('draft_ref',msg)
        self.assertNotIn('bcc',msg)
    def test_no_blanks_or_header_confusion(self):
        for diff in [dict(to='',subject='  ',body='\n'),dict(attachments=[{}]),dict(files=[{}]),
                     dict(bcc='test@host\r\nTo: changed@host'),dict(inReplyTo='bad'),
                     dict(references=['<x@y>']),dict(inReplyTo='<ok@ok>',references=['<x@y>']*31),
                     dict(inReplyTo='<ok@ok>',references=['<x@y>\r\nBcc: invalid']),
                     dict(inReplyTo='<a..b@host>'),dict(to='partial@')]:
            status,r=self.post(dict(self.first,**diff))
            self.assertGreaterEqual(status,400,(diff.keys(),r))
        self.assertEqual(self.imap.trace,[])
        status,r=self.post(dict(self.first,to='',body='writing'))
        self.assertEqual(status,200,r)
    def test_scope_and_csrf(self):
        for opts in [dict(csrf=None),dict(origin=False),dict(member='x'*43),dict(cookie=None),dict(cookie=self.cookie.split('; ')[1],member=None,csrf=None)]:
            self.assertGreaterEqual(self.post(self.first,**opts)[0],400)
        self.assertEqual(self.post(dict(self.first,member_id='x'*43))[0],409)
        self.assertEqual(self.imap.trace,[])
    def test_wrong_owner_or_wire_or_revision(self):
        newer=self.advance(self.saved())
        for diff in [dict(uid_validity=554),dict(draftUid=72),dict(draft_ref='a'*64),
                     dict(revision=1),dict(draft_ref=None),dict(save_id='b'*32)]:
            self.assertEqual(self.post(dict(newer,**diff))[0],409)
        other,info=self.initial()
        oid=info['members'][0]['id']
        self.assertEqual(self.post(dict(newer,member_id=oid),member=oid,cookie=other,csrf=info['csrf'])[0],409)
        self.imap.wire=self.box.folders['drafts']='DraftCopy'
        self.assertEqual(self.post(newer)[0],409)
        self.assertEqual(self.imap.trace,['append'])
    def test_retry_conflict_across_tabs(self):
        r=self.saved()
        status,copy=self.read(r['uid'])
        self.assertEqual(status,200)
        self.assertEqual(self.post(self.first)[0],409)
        self.assertEqual(self.post(self.advance(r))[0],200)
        self.assertEqual(self.post(self.advance(copy))[0],409)
        self.assertEqual(self.imap.trace.count('append'),2)
    def test_concurrent_duplicate(self):
        self.imap.mode='wait'
        self.imap.enter=threading.Event();self.imap.release=threading.Event()
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            first=pool.submit(self.post,self.first)
            self.assertTrue(self.imap.enter.wait(2))
            second=pool.submit(self.post,self.first)
            self.imap.release.set()
            self.assertEqual((first.result()[0],second.result()[0]),(200,409))
        self.assertEqual(self.imap.trace,['append'])
    def test_incomplete_targets(self):
        n=self.advance(self.saved())
        self.imap.box.clear()
        self.assertEqual(self.post(n)[0],409)
        self.assertEqual(self.imap.trace,['append'])
    def test_definite_rejection_preserves_then_manual_retry(self):
        newer=self.advance(self.saved())
        self.imap.mode='reject'
        self.assertEqual(self.post(newer)[1]['code'],'draft_rejected')
        self.assertEqual(self.imap.trace,['append','append'])
        self.assertEqual(list(self.imap.box),[71])
        self.imap.mode='tag'
        self.assertEqual(self.post(newer)[0],200)
        self.assertEqual(list(self.imap.box),[72])
    def test_uidplus_required(self):
        self.imap.capabilities=()
        self.assertEqual(self.post(self.first)[1]['code'],'draft_unsupported')
        self.imap.capabilities=('UIDPLUS',)
        self.box.folders=app.mail_folders.Catalog(app.SPECIAL)
        self.assertEqual(self.post(self.first)[1]['code'],'draft_unsupported')
        self.assertEqual(self.imap.trace,[])
    def test_cache_does_not_undo_write(self):
        with mock.patch.object(app,'cache_del_prefix',side_effect=RuntimeError):
            self.saved()
        self.assertEqual(self.imap.trace,['append'])
    def test_revoked_in_append(self):
        def drop():
            with contextlib.closing(app.db()) as c,c:
                c.execute("delete from browser_members")
        newer=self.advance(self.saved())
        self.imap.mode='drop';self.imap.drop=drop
        self.assertEqual(self.post(newer)[1]['code'],'draft_unknown')
        self.assertEqual(self.imap.trace,['append','append'])
    def test_proof_for_send(self):
        r=self.saved()
        meta=dict(self.first,draftUid=r['uid'],draft_ref=r['draft_ref'],uid_validity=553)
        def submit(v):
            return self.rpc('POST','/api/send',v,self.cookie,self.info['csrf'],self.member)[:2]
        with mock.patch.object(app,'send_mail') as fake:
            self.assertGreaterEqual(submit(dict(meta,draftUid=80))[0],400)
            self.assertGreaterEqual(submit(dict(meta,draft_ref='0'*64))[0],400)
            fake.assert_not_called()
            self.assertEqual(submit(meta)[0],200)
            self.assertEqual(self.imap.trace,['append',('mark',71),('purge',71)])
            self.assertGreaterEqual(submit(meta)[0],400)
            fake.assert_called_once()
    def test_other_tab_write_excluded_while_sending(self):
        r=self.saved()
        meta=dict(self.first,draftUid=r['uid'],draft_ref=r['draft_ref'],uid_validity=553)
        entered, release = threading.Event(), threading.Event()
        def intercepted(*a,**kwargs):
            entered.set();assert release.wait(3)
        def submit():
            return self.rpc('POST','/api/send',meta,self.cookie,self.info['csrf'],self.member)[0]
        with mock.patch.object(app,'send_mail',side_effect=intercepted) as fake:
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                first=pool.submit(submit)
                try:
                    self.assertTrue(entered.wait(2))
                    self.assertEqual(self.post(self.advance(r))[0],409)
                    self.assertGreaterEqual(submit(),400)
                    self.assertEqual(self.imap.trace,['append'])
                finally: release.set()
                self.assertEqual(first.result(),200)
            fake.assert_called_once()
    def test_failed_receipt_never_reappends(self):
        for mode in ('abort','reset','none','bad','same','malformed','conflicting','gone','changed','store_fail','expunge_fail'):
            with self.subTest(mode=mode):
                self.imap.mode='';self.imap.validity=553
                status,r=self.post(dict(self.first,save_id=secrets.token_hex(16)))
                self.assertEqual(status,200,r)
                newer=self.advance(r)
                self.imap.mode=mode
                self.imap.receipt='553 998'
                self.imap.trace.clear()
                status,fail=self.post(newer)
                self.assertEqual((status,fail.get('code')),(409,'draft_unknown'),fail)
                self.assertEqual(self.imap.trace.count('append'),1)
                self.assertIn(r['uid'],self.imap.box)
                if mode not in ('store_fail','expunge_fail'):self.assertEqual(self.imap.trace,['append'])
                self.imap.mode='';self.imap.validity=553
                self.assertEqual(self.post(newer)[0],409)
                self.assertEqual(self.imap.trace.count('append'),1)


"""Actual imaplib with a synthetic loopback IMAP peer (no provider or customer data)."""
import imaplib
import socketserver
import threading
import unittest

class Wire(socketserver.StreamRequestHandler):
    def line(self,b):
        self.wfile.write(b+b'\r\n')
    def handle(self):
        state=self.server
        self.line(b'* OK synthetic')
        while True:
            line=self.rfile.readline(4096)
            if not line:return
            tag,cmd,*args=line.rstrip().split()
            if cmd==b'CAPABILITY':
                self.line(b'* CAPABILITY IMAP4rev1 UIDPLUS')
            elif cmd in (b'LOGIN',b'NOOP'):pass
            elif cmd in (b'SELECT',b'EXAMINE'):
                self.line(b'* 2 EXISTS')
                self.line(b'* OK [UIDVALIDITY 553] assigned')
            elif cmd==b'APPEND':
                n=int(args[-1][1:-1])
                self.line(b'+ ready')
                raw=self.rfile.read(n)
                if self.rfile.read(2)!=b'\r\n':raise ValueError('bad frame')
                state.trace.append('append')
                state.seq+=1
                state.messages[state.seq]=raw
                if state.lose:return
                self.line(tag+b' OK [APPENDUID 553 '+str(state.seq).encode()+b'] accepted')
                continue
            elif cmd==b'UID':
                op=args[0];uid=int(args[1])
                if op==b'FETCH':
                    if uid in state.messages:
                        if args[2:]==[b'(UID',b'FLAGS)']:
                            self.line(b'* 1 FETCH (UID '+args[1]+b' FLAGS (\\Draft))')
                        elif args[2:]==[b'(UID',b'BODYSTRUCTURE)']:
                            # The attachment-aware editor verifies the previous draft's actual MIME
                            # structure before any text-only replacement. Reflect our synthetic
                            # stored literal rather than fabricating missing BODYSTRUCTURE.
                            raw=state.messages[uid]
                            message=email.parser.BytesParser(policy=email.policy.default).parsebytes(raw)
                            assert not message.is_multipart() and message.get_content_type()=="text/plain"
                            payload=raw.partition(b"\r\n\r\n")[2]
                            charset=(message.get_content_charset() or "us-ascii").upper()
                            cte=(message.get("Content-Transfer-Encoding") or "7bit").upper()
                            shape=f'("TEXT" "PLAIN" ("CHARSET" "{charset}") NIL NIL "{cte}" {len(payload)} {payload.count(bytes([10]))})'.encode()
                            self.line(b'* 1 FETCH (UID '+args[1]+b' BODYSTRUCTURE '+shape+b')')
                        else:raise AssertionError("unexpected fixture FETCH")
                elif op==b'STORE':
                    assert args[2:]==[b'+FLAGS',b'(\\Deleted)']
                    state.trace.append(('mark',uid))
                elif op==b'EXPUNGE':
                    state.trace.append(('purge',uid))
                    state.messages.pop(uid)
                    self.line(b'* 1 EXPUNGE')
                else: raise AssertionError('unexpected command')
            elif cmd==b'LOGOUT':
                self.line(b'* BYE done')
                self.line(tag+b' OK done')
                return
            else:
                state.trace.append('unexpected')
                self.line(tag+b' BAD unavailable')
                continue
            self.line(tag+b' OK complete')

class ActualIMAP(DraftHTTP):
    def setUp(self):
        super().setUp()
        self.peer=s=socketserver.ThreadingTCPServer(('127.0.0.1',0),Wire)
        s.daemon_threads=True
        s.trace=[];s.seq=70;s.messages={9:b'other'};s.lose=False
        self.thread=threading.Thread(target=s.serve_forever,args=(.03,),daemon=True)
        self.thread.start()
        self.addCleanup(s.server_close)
        self.addCleanup(s.shutdown)
        self.connections=0
        def connect():
            self.connections+=1
            c=imaplib.IMAP4(*s.server_address,timeout=3)
            c.login('synthetic','synthetic')
            self.box.conn=c
            return c
        self.box.conn=None
        self.box._connect=connect
        self.addCleanup(self.end)
    def end(self):
        if self.box.conn is not None:self.box.conn.shutdown()
    def test_tagged_uidplus(self):
        self.first.update(subject='双语内容',to='',body='开始编辑。')
        receipt=self.saved()
        self.assertEqual(receipt['uid_validity'],553)
        status,receipt=self.post(self.advance(receipt))
        self.assertEqual(status,200,receipt)
        self.assertEqual(receipt['uid'],72)
        self.assertEqual(self.peer.trace,['append','append',('mark',71),('purge',71)])
        self.assertEqual(sorted(self.peer.messages),[9,72])
        self.assertIn(b'second',self.peer.messages[72])
    def test_peer_close_after_append(self):
        changes=self.advance(self.saved())
        self.peer.lose=True
        status,r=self.post(changes)
        self.assertEqual((status,r['code']),(409,'draft_unknown'))
        self.assertEqual(self.connections,1)
        self.assertEqual(self.peer.trace,['append','append'])
        self.assertEqual(sorted(self.peer.messages),[9,71,72])
        self.assertEqual(self.post(changes)[0],409)
        self.assertEqual(self.peer.trace,['append','append'])


"""Only wire contract: optional exact sibling ReplyCore code, never call real SMTP."""
import contextlib, email.parser, email.policy, hashlib, http.client, importlib.util, json, os, struct, sys, types, unittest
from unittest import mock
from pathlib import Path
import app

class Contract(DraftHTTP):
    def send_stub(self,stream,d,outcome='accepted'):
        fields=json.dumps(dict(d,files=[])).encode()
        wire=struct.pack("!I",len(fields))+fields
        h={"Host":app.DOMAIN,"Origin":"https://"+app.DOMAIN,"X-Forwarded-Proto":"https",
           "X-Webmail-Member":self.member,"X-Webmail-CSRF":self.info["csrf"],"Cookie":self.cookie,
           "Content-Type":stream.CONTENT_TYPE}
        captured=[]
        def collect(smtp,out,addr,rcpts,size,guard):
            guard()
            out.seek(0)
            captured.append((rcpts,out.read()))
            if outcome=='unknown':raise stream.DeliveryUncertain()
            if outcome=='reject':raise stream.ProviderRejected('recipient',550)
        with mock.patch.dict(sys.modules,{"attachment_stream":stream}), \
             mock.patch.object(stream,'submit',side_effect=collect), \
             mock.patch.object(app.providers,'smtp_login',return_value=contextlib.nullcontext(None)), \
             mock.patch.object(app.providers,'imap_login',side_effect=AssertionError):
            with contextlib.closing(http.client.HTTPConnection('127.0.0.1',self.srv.server_port,timeout=5)) as c:
                c.request('POST','/api/send',wire,h)
                r=c.getresponse()
                return r.status,json.loads(r.read()),captured
    def test_scoped_stream_receipt(self):
        import attachment_stream
        receipt=self.saved()
        meta=dict(self.first,draftUid=receipt['uid'],draft_ref=receipt['draft_ref'],uid_validity=553)
        status,r,captured=self.send_stub(attachment_stream,dict(meta,uid_validity=552))
        self.assertGreaterEqual(status,400)
        self.assertFalse(captured)
        self.assertEqual(list(self.imap.box),[71])
        status,r,captured=self.send_stub(attachment_stream,meta)
        self.assertEqual((status,r.get('draft_copy'),len(captured)),(200,'removed',1))
        self.assertEqual(self.imap.trace,['append',('mark',71),('purge',71)])
    def test_replycore_envelope(self):
        import attachment_stream as stream
        self.first.update(bcc='private@example.test',inReplyTo='<parent@example.test>',references=['<root@example.test>'])
        self.saved()
        _,reopened=self.read(71)
        meta=dict(self.first,draftUid=reopened['uid'],uid_validity=553,revision=reopened['revision'],
                  draft_ref=reopened['draft_ref'],save_id=reopened['save_id'],bcc=reopened['bcc'],
                  inReplyTo=reopened['inReplyTo'],references=reopened['references'])
        status,r,captured=self.send_stub(stream,meta)
        self.assertEqual((status,r.get('draft_copy'),len(captured)),(200,'removed',1))
        rcpts,raw=captured[0]
        self.assertIn('private@example.test',rcpts)
        self.assertNotIn(b'private@example.test',raw)
        m=email.parser.BytesParser(policy=email.policy.default).parsebytes(raw)
        self.assertNotIn('Bcc',m)
        self.assertEqual(m['In-Reply-To'],'<parent@example.test>')
        self.assertEqual(m['References'],'<root@example.test> <parent@example.test>')
        self.assertEqual(self.imap.trace,['append',('mark',71),('purge',71)])
    def test_consumed_receipt_cannot_resend_when_cleanup_fails(self):
        import attachment_stream as stream
        receipt=self.saved()
        meta=dict(self.first,draftUid=receipt['uid'],draft_ref=receipt['draft_ref'],uid_validity=553)
        self.imap.mode='store_fail'
        status,result,captured=self.send_stub(stream,meta)
        self.assertEqual((status,result['draft_copy'],len(captured)),(200,'preserved_or_unconfirmed',1))
        status,result,captured=self.send_stub(stream,meta)
        self.assertEqual((status,result['code'],len(captured)),(409,'draft_conflict',0))
    def test_unknown_receipt_cannot_resend(self):
        import attachment_stream as stream
        receipt=self.saved()
        meta=dict(self.first,draftUid=receipt['uid'],draft_ref=receipt['draft_ref'],uid_validity=553)
        status,result,captured=self.send_stub(stream,meta,'unknown')
        self.assertEqual((status,result['delivery_unknown'],len(captured)),(200,True,1))
        status,result,captured=self.send_stub(stream,meta)
        self.assertEqual((status,result['code'],len(captured)),(409,'draft_conflict',0))
    def test_definitive_reject_releases_receipt(self):
        import attachment_stream as stream
        receipt=self.saved()
        meta=dict(self.first,draftUid=receipt['uid'],draft_ref=receipt['draft_ref'],uid_validity=553)
        status,result,captured=self.send_stub(stream,meta,'reject')
        self.assertEqual((status,result['smtp_code']),(422,550))
        status,result,captured=self.send_stub(stream,meta)
        self.assertEqual((status,result['draft_copy'],len(captured)),(200,'removed',1))
def load_tests(loader,tests,pattern):
    # Subclasses reuse a synthetic environment without inheriting unrelated test cases.
    return unittest.TestSuite(cls(name) for cls in (DraftHTTP,ActualIMAP,Contract)
                              for name in cls.__dict__ if name.startswith("test_"))

if __name__=="__main__":
    unittest.main()
