const fs=require("fs"),assert=require("assert"),vm=require("vm");
const h=fs.readFileSync("webmail.html","utf8"),a=h.indexOf("let mailboxEntryEpoch=0"),b=h.indexOf("/* ---------- shell ---------- */",a);
const source=h.slice(a,b);
let resolveLogout,calls=0,clears=0,shown=0,installed=0,requests=0;
const ws={members:[{id:"member",email:"a@example.test",provider:"aliyun"}],version:1,csrf:"a".repeat(64)};
let ctx={parseMailWorkspace:x=>x,memberAccount:()=>null,workspaceMutation:()=>{calls++;return new Promise(r=>resolveLogout=r)},clearWorkspaceView:()=>{clears++},toast:()=>{},installWorkspace:()=>{installed++;ctx.me="a@example.test";return true},showDefaultMailbox:()=>shown++,api:async()=>{requests++;return ws},me:null,workspaceAvailable:false,allInbox:false};
vm.createContext(ctx);vm.runInContext(source,ctx);
(async()=>{
 const a=vm.runInContext("logout()",ctx),b=vm.runInContext("logout()",ctx);
 assert.equal(calls,1);resolveLogout();await Promise.all([a,b]);assert.equal(clears,1);
 const stale=vm.runInContext("logout()",ctx);vm.runInContext("++mailboxEntryEpoch",ctx);resolveLogout();await stale;assert.equal(clears,1);
 ctx.data={...ws,email:"a@example.test",provider:"aliyun",workspace_login:"workspace-v1"};ctx.entered={email:"A@example.test",provider:"aliyun"};
 await vm.runInContext("completeMailboxLogin(data,entered)",ctx);
 assert.equal(requests,1);assert.equal(shown,1);assert.equal(installed,1);
 ctx.api=async()=>{throw Object.assign(new Error("offline"),{status:503})};
 await assert.rejects(vm.runInContext("completeMailboxLogin(data,entered)",ctx),/暂时不可用/);assert.equal(clears,1);assert.equal(shown,1);
 console.log("atomic login, single-flight logout, stale epoch, retained error path synthetic passed")
})().catch(e=>{console.error(e);process.exitCode=1});
