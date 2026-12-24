"""Synthetic cross-provider protocol matrix; never claims captured vendor transcripts.
All vendor IDs use the same independent IMAP shapes. No actual account/login/network.
"""
import base64,contextlib,email,http.client,imaplib,quopri,re,secrets,socket,ssl,unittest
from unittest import mock
# Import repo fixture FIRST to bind app data to temporary synthetic files.
import test_mail_drafts as draft_fixture
import test_workspace as workspace_fixture
import app,mail_parts as parts,mail_providers as providers
from test_mail_parts import text as structure_text, file as structure_file, multi as structure_multi

PROVIDERS = {
 "aliyun":("fixture@enterprise.invalid","imap.qiye.aliyun.com","smtp.qiye.aliyun.com",465,"password_or_app_password"),
 "qq":("fixture@qq.com","imap.qq.com","smtp.qq.com",465,"app_password"),
 "netease163":("fixture@163.com","imap.163.com","smtp.163.com",465,"app_password"),
 "netease126":("fixture@126.com","imap.126.com","smtp.126.com",465,"app_password"),
 "tencent_exmail":("fixture@enterprise2.invalid","imap.exmail.qq.com","smtp.exmail.qq.com",465,"password_or_app_password"),
 "gmail":("fixture@gmail.com","imap.gmail.com","smtp.gmail.com",465,"app_password"),
 "icloud":("fixture@icloud.com","imap.mail.me.com","smtp.mail.me.com",587,"app_password"),
 "yahoo":("fixture@yahoo.com","imap.mail.yahoo.com","smtp.mail.yahoo.com",465,"app_password"),
}
CORE={"FROM","TO","CC","SUBJECT","DATE"}
FIELDS={
 "FROM":b"From: Example <author@example.invalid>",
 "TO":b"To: owner@example.invalid",
 "CC":b"Cc: other@example.invalid",
 "SUBJECT":b"Subject: =?UTF-8?B?5rWL6K+V?=",
 "DATE":b"Date: Tue, 22 Dec 2026 12:00:00 +0000",
 "REPLY-TO":b"Reply-To: reply@example.invalid",
 "MESSAGE-ID":b"Message-ID: <message@example.invalid>",
 "IN-REPLY-TO":b"In-Reply-To: <parent@example.invalid>",
 "REFERENCES":b"References: <root@example.invalid> <parent@example.invalid>",
 "BCC":b"Bcc: hidden@example.invalid",
}
class Shape:
 def __init__(self):
  self.mode="normal";self.validity=553;self.uidplus=True;self.calls=[];self.append_count=0
  self.body("UTF-8","7BIT","Synthetic text")
 def body(self,charset,encoding,expected):
  raw=expected.encode("gb18030" if charset=="GBK" else charset)
  self.raw=base64.b64encode(raw) if encoding=="BASE64" else quopri.encodestring(raw) if encoding=="QUOTED-PRINTABLE" else raw
  self.structure=structure_text(self.raw,encoding=encoding,charset=charset);self.expected=expected
  self.attachment=None
 def multipart(self):
  self.body("UTF-8","QUOTED-PRINTABLE","Synthetic multipart body")
  self.attachment=b"synthetic file bytes\0\xff"
  self.structure=structure_multi("MIXED",self.structure,structure_file(base64.b64encode(self.attachment)))

class IMAP:
 def __init__(self,state):self.s=state;self.receipt=None
 @property
 def capabilities(self):return ("IMAP4REV1","ID")+(("UIDPLUS",) if self.s.uidplus else ())
 def login(self,addr,secret):assert addr.endswith((".com",".invalid")) and secret=="synthetic-fixture"
 def _simple_command(self,cmd,blob):assert cmd=="ID";self.s.calls.append(("id",));return "OK",[]
 def _untagged_response(self,*args):return "OK",[]
 def shutdown(self):pass
 def logout(self):return "BYE",[]
 def noop(self):return "OK",[]
 def list(self):return "OK",[b'(\\Inbox) "/" "INBOX"',b'(\\Sent) "/" "Sent"',b'(\\Drafts) "/" "Drafts"',b'(\\Trash) "/" "Trash"']
 def select(self,folder,readonly=False):self.s.calls.append(("select",folder,readonly));return "OK",[b"1"]
 def response(self,name):
  if name=="UIDVALIDITY":return name,[str(self.s.validity).encode()]
  if name=="APPENDUID":
   value=self.receipt;self.receipt=None
   return name,[value] if value else [None]
  return name,[None]
 def append(self,mailbox,flags,date,payload):
  self.s.append_count+=1
  self.receipt=f"{self.s.validity} 71".encode()
  return "OK",[b"[APPENDUID "+self.receipt+b"] accepted"]
 def uid(self,command,uid,spec):
  self.s.calls.append((command,uid,spec));assert command=="FETCH" and uid=="7"
  mode=self.s.mode
  if spec=="(UID BODYSTRUCTURE)":
   return "OK",[b"42 (UID 7 BODYSTRUCTURE "+self.s.structure+b")"]
  match=re.fullmatch(r"\(UID BODY\.PEEK\[(.+)\]<(\d+)\.(\d+)>\)",spec)
  assert match,spec
  section,begin,count=match.groups();begin=int(begin);count=int(count)
  if section.startswith("HEADER.FIELDS"):
   names=section.split("(",1)[1].rstrip(")").split()
   mandatory=bool(CORE.intersection(names))
   optional=bool(set(names)-CORE)
   if mode=="enhanced_no" and optional:return "NO",[b"synthetic unsupported"]
   if mode=="optional_bad" and optional and not mandatory:raise imaplib.IMAP4.error("UID command error: BAD synthetic unsupported")
   if mode=="subset_echo" and optional:
    if not mandatory:return "NO",[b"synthetic unsupported"]
    echoed=sorted(CORE)
   else:echoed=list(names)
   if mode=="core_subset_echo" and set(names)==CORE:echoed=["FROM","SUBJECT"]
   if mode=="optional_subset_echo" and optional and not mandatory:echoed=["REPLY-TO"]
   if mode=="duplicate_echo" and mandatory:echoed.append(echoed[0])
   if mode=="extra_echo" and mandatory:echoed.append("X-UNREQUESTED")
   if mode=="optional_duplicate_echo" and optional and not mandatory:echoed.append(echoed[0])
   if mode=="optional_extra_echo" and optional and not mandatory:echoed.append("X-UNREQUESTED")
   # All ordinary literal content is restricted to fields requested in this exact synthetic response.
   lines=[FIELDS[n] for n in names if n in FIELDS and not(mode=="missing_subject" and n=="SUBJECT") and not(mode=="missing_reply_to" and n=="REPLY-TO") and not(mode=="malformed_optional" and n=="MESSAGE-ID")]
   if mode=="duplicate_payload":
    if "REPLY-TO" in names:lines.append(b"Reply-To: duplicate@example.invalid")
    if "MESSAGE-ID" in names:lines.append(b"Message-ID: <duplicate@example.invalid>")
   if mode=="malformed_optional" and "MESSAGE-ID" in names:lines.append(b"Message-ID: <a@>")
   if mode=="optional_extra_payload" and optional and not mandatory:lines.append(b"From: unexpected@example.invalid")
   raw=b"\r\n".join(lines)+b"\r\n\r\n"
   data=raw[begin:begin+count]
   echo="header.fields ("+" ".join('"'+n.lower()+'"' for n in reversed(echoed))+")"
   prefix=[b"3 (FLAGS (\\Seen))"] if mode=="unsolicited_flags" else []
   origin="" if mode=="zero_origin_omitted" and begin==0 else f"<{begin}>"
   return "OK",prefix+[(f"42 (BODY[{echo}]{origin} {{{len(data)}}}".encode(),data),b" UID 7)"]
  if section not in ("1","TEXT","2"):raise AssertionError(spec)
  source=base64.b64encode(self.s.attachment) if section=="2" and self.s.attachment is not None else self.s.raw
  data=source[begin:begin+count]
  if mode=="truncated_body":data=b""
  echo="TEXT" if mode=="body_text" and section=="1" else section
  offset=begin+1 if mode=="offset_bad" else begin
  tail=b" UID 8)" if mode=="wrong_uid" else b")" if mode=="missing_uid" else b" UID 7)"
  origin="" if mode=="zero_origin_omitted" and begin==0 else f"<{offset}>"
  return "OK",[(f"42 (BODY[{echo}]{origin} {{{len(data)}}}".encode(),data),tail]

class Matrix(unittest.TestCase):
 @classmethod
 def setUpClass(cls):workspace_fixture.WorkspaceTests.setUpClass.__func__(cls)
 @classmethod
 def tearDownClass(cls):workspace_fixture.WorkspaceTests.tearDownClass.__func__(cls)
 rpc=workspace_fixture.WorkspaceTests.rpc
 login=workspace_fixture.WorkspaceTests.login
 http=workspace_fixture.WorkspaceTests.http
 def setUp(self):
  workspace_fixture.WorkspaceTests.setUp(self)
  self.addCleanup(mock.patch.stopall)
  mock.patch.object(socket.socket,"connect",draft_fixture._localhost_connect).start()
  mock.patch.object(socket,"getaddrinfo",draft_fixture._localhost_getaddrinfo).start()
  self.shape=Shape();self.hosts=[]
  def fake(host,port,*,ssl_context,timeout):
   self.hosts.append((host,port,ssl_context,timeout));return IMAP(self.shape)
  mock.patch.object(providers.imaplib,"IMAP4_SSL",side_effect=fake).start()
 def establish(self,pid):
  address,imap,smtp,port,auth=PROVIDERS[pid]
  settings=providers.PROVIDERS[pid]
  self.assertEqual((settings.imap,settings.smtp,settings.smtp_port,settings.auth),(imap,smtp,port,auth))
  status,result,headers=self.login(address,pid)
  self.assertEqual(status,200,result)
  legacy=headers["Set-Cookie"].split(";",1)[0]
  status,info,headers=self.rpc("POST","/api/workspace/start",cookie=legacy)
  self.assertEqual(status,200,info)
  cookie=headers["Set-Cookie"].split(";",1)[0]+"; "+legacy
  self.assertEqual(info["members"][0]["provider"],pid)
  self.cookie,self.info,self.member=cookie,info,info["members"][0]["id"]
  with providers.smtp_login(pid,address,"synthetic-fixture",timeout=5):pass
  self.assertTrue(any(e[0]=="smtp" and e[1:3]==(smtp,port) for e in self.f.events))
  contexts=[e[3] for e in self.f.events if e[0]=="smtp" and e[1:3]==(smtp,port) and e[3] is not None]
  if port==587:contexts.extend(e[2] for e in self.f.events if e[0]=="starttls" and e[1]==smtp)
  self.assertTrue(contexts)
  for ctx in contexts:
   self.assertTrue(ctx.check_hostname);self.assertEqual(ctx.verify_mode,ssl.CERT_REQUIRED)
   self.assertGreaterEqual(ctx.minimum_version,ssl.TLSVersion.TLSv1_2)
  return imap
 def read(self,validity=553):
  return self.rpc("GET",f"/api/message?folder=inbox&uid=7&uid_validity={validity}&peek=1",cookie=self.cookie,member=self.member)[:2]
 def draft(self):
  data={"member_id":self.member,"save_id":secrets.token_hex(16),"revision":1,"draftUid":None,
        "subject":"synthetic draft","body":"fixture only","to":"target@example.invalid"}
  return self.rpc("POST","/api/draft",data,self.cookie,self.info["csrf"],self.member)[:2]
 def exercise(self,pid):
  imap=self.establish(pid)
  for mode in ("normal","unsolicited_flags","missing_subject","missing_reply_to","enhanced_no","optional_bad","subset_echo","core_subset_echo","body_text","zero_origin_omitted","duplicate_payload","malformed_optional","optional_extra_payload","optional_duplicate_echo","optional_extra_echo","optional_subset_echo"):
   with self.subTest(provider=pid,shape=mode):
    self.shape.mode=mode
    self.shape.body("GBK","BASE64","测试正文") if mode=="normal" else self.shape.body("UTF-8","QUOTED-PRINTABLE","Synthetic text.")
    before=len(self.shape.calls);status,msg=self.read()
    self.assertEqual(status,200,msg)
    self.assertEqual(msg["text"],self.shape.expected)
    queries=[re.search(r"HEADER\.FIELDS \(([^)]*)\)",v[2]).group(1) for v in self.shape.calls[before:] if v[0]=="FETCH" and "HEADER.FIELDS (" in v[2]]
    self.assertTrue(queries);self.assertEqual(set(queries[0].split()),CORE)
    if mode=="normal":
     self.assertEqual(len(queries),2)
     self.assertEqual(set(queries[1].split()),set(FIELDS)-CORE)
     self.assertEqual(msg["subject"],"测试")
     self.assertEqual(msg["replyToAddresses"],["reply@example.invalid"])
    if mode in ("enhanced_no","optional_bad","subset_echo","core_subset_echo","missing_reply_to","duplicate_payload","optional_extra_payload","optional_duplicate_echo","optional_extra_echo","optional_subset_echo"):
     self.assertFalse(msg.get("replyToAddresses"))
    if mode in ("enhanced_no","optional_bad","subset_echo","core_subset_echo","duplicate_payload","optional_extra_payload","optional_duplicate_echo","optional_extra_echo","optional_subset_echo"):
     self.assertTrue(msg.get("reply_headers_incomplete"),mode)
    if mode in ("duplicate_payload","malformed_optional"):self.assertFalse(msg.get("messageId"))
    if mode=="optional_extra_payload":self.assertEqual(msg.get("fromAddresses"),["author@example.invalid"])
    if mode in ("optional_duplicate_echo","optional_extra_echo"):
     optional_only=any(v[0]=="FETCH" and "HEADER.FIELDS (" in v[2] and not CORE.intersection(v[2].split("HEADER.FIELDS (",1)[1].split(")",1)[0].split()) for v in self.shape.calls)
     if optional_only:self.assertFalse(msg.get("replyToAddresses"))
    # Incoming Bcc must never be revealed to another recipient.
    self.assertFalse(msg.get("bcc"))
  for mode in ("duplicate_echo","extra_echo","offset_bad","wrong_uid","missing_uid","truncated_body"):
   with self.subTest(provider=pid,rejected_shape=mode):
    self.shape.mode=mode
    status,msg=self.read()
    self.assertGreaterEqual(status,400,(status,msg))
    self.assertNotIn("text",msg)
  self.shape.mode="normal";self.shape.multipart()
  before=len(self.shape.calls)
  status,msg=self.read()
  self.assertEqual(status,200,msg)
  self.assertEqual(msg["text"],self.shape.expected)
  self.assertEqual(len(msg["attachments"]),1)
  self.assertFalse(any(v[0]=="FETCH" and "BODY.PEEK[2]" in v[2] for v in self.shape.calls[before:]))
  idx=msg["attachments"][0]["idx"]
  with contextlib.closing(http.client.HTTPConnection("127.0.0.1",self.srv.server_port,timeout=5)) as c:
   c.request("GET",f"/api/attachment?folder=inbox&uid=7&uid_validity=553&idx={idx}",
             headers={"Host":app.DOMAIN,"X-Forwarded-Proto":"https","Cookie":self.cookie,"X-Webmail-Member":self.member})
   response=c.getresponse();self.assertEqual(response.status,200);self.assertEqual(response.read(),self.shape.attachment)
  self.shape.validity=554
  before=len([v for v in self.shape.calls if v[0]=="FETCH"])
  status,msg=self.read(553)
  self.assertGreaterEqual(status,400,msg)
  self.assertEqual(len([v for v in self.shape.calls if v[0]=="FETCH"]),before)
  self.shape.validity=553
  self.shape.uidplus=False
  status,msg=self.draft()
  self.assertGreaterEqual(status,400,msg);self.assertEqual(self.shape.append_count,0)
  self.shape.uidplus=True
  status,msg=self.draft()
  self.assertEqual(status,200,msg);self.assertTrue(msg.get("draft_ref"));self.assertEqual(self.shape.append_count,1)
  self.assertTrue(self.hosts)
  for host,port,ctx,timeout in self.hosts:
   self.assertEqual((host,port),(imap,993))
   self.assertTrue(ctx.check_hostname);self.assertEqual(ctx.verify_mode,ssl.CERT_REQUIRED)
   self.assertGreaterEqual(ctx.minimum_version,ssl.TLSVersion.TLSv1_2)
  self.assertFalse(any(v[0]=="smtp_send" for v in self.f.events))
  self.assertEqual(any(v[0]=="id" for v in self.shape.calls),providers.PROVIDERS[pid].send_imap_id)
 def test_outlook_requires_oauth(self):
  p=providers.PROVIDERS["outlook"]
  self.assertEqual(p.auth,"oauth2");self.assertFalse(p.enabled)
  status,result,_=self.login("fixture@outlook.com","outlook")
  self.assertGreaterEqual(status,400);self.assertEqual(result.get("code"),"oauth_unavailable")
  self.assertFalse(self.hosts)

def case(pid):
 def run(self):self.exercise(pid)
 return run
for _pid in PROVIDERS:setattr(Matrix,"test_"+_pid,case(_pid))
if __name__=="__main__":unittest.main()

