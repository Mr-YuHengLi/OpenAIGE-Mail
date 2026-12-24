const fs=require('fs'),assert=require('assert'),vm=require('vm');
const html=fs.readFileSync("webmail.html","utf8"),src=html.slice(html.indexOf("function originalQuoteText"),html.indexOf("/* ---------- compose ---------- */",html.indexOf("function originalQuoteText")));
let captured=null;
const cur={from:"sender@example.org",fromAddresses:["sender@example.org"],replyToAddresses:["reply@example.org"],toAddresses:["SELF@example.org","peer@example.org","REPLY@example.org"],ccAddresses:["Peer@example.org","helper@example.org"],subject:"Re: note",date:"today",text:"English original",messageId:"<id@example.org>",references:["<root@example.org>"],attachments:[{}]};
let ctx={cur,curRef:{member:"m",folder:"inbox"},allInbox:false,me:"self@example.org",memberAccount:()=>({email:"self@example.org"}),fixedFolderKey:()=>true,parseAddr:x=>({email:x}),compose:x=>captured=x,toast:()=>{},Set,Array};
vm.createContext(ctx);vm.runInContext(src,ctx);
vm.runInContext("reply()",ctx);assert.equal(captured.to,"reply@example.org");assert.equal(captured.cc,"");
vm.runInContext("reply(true)",ctx);assert.equal(captured.to,"reply@example.org, peer@example.org");assert.equal(captured.cc,"helper@example.org");assert.equal(captured.inReplyTo,"<id@example.org>");assert(captured.body.includes("English original"));
vm.runInContext("forward()",ctx);assert.equal(captured.originalAttachmentCount,1);assert(!captured.inReplyTo);
console.log("reply/all/forward synthetic passed");

