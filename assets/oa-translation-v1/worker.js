/* Openaige isolated local-only English→Chinese worker. Model files delivered by main
 * as fixed verified static asset byte arrays; worker has no content/network endpoint.
 * Serve this worker with restrictive CSP: default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'none'.
 */
"use strict";
const FILES=[
 [42992955,"ce4486f728641a36269a245248dcb53405e76d96d9eba68dcb4172f29521e092",256],
 [6506248,"4a5e5827788060f1d718a8132b69440929387514a045796e9b77f935db68c055",64],
 [806952,"bd9b65504acc6d9726dd281f7defc2adb7c2c22d0688fe2f84697de25197c8c5",64],
 [772004,"aded6993c36e440284d11cec3f6b8aef9c0e43188a772d80be342a713adf223d",64]
];
let state="empty",service,model;
const send=(id,value)=>self.postMessage({id,...value});
const sha=async buffer=>Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",buffer)),x=>x.toString(16).padStart(2,"0")).join("");
async function aligned(Module,buffer,entry){
 const [size,hash,alignment]=entry;
 const reader=new Blob([buffer]).stream().pipeThrough(new DecompressionStream("gzip")).getReader();
 const bytes=new Uint8Array(size);let offset=0;
 try{
  while(true){const {done,value}=await reader.read();if(done)break;
   if(offset+value.length>size)throw new Error("asset size");
   bytes.set(value,offset);offset+=value.length;
  }
 }finally{await reader.cancel().catch(()=>{})}
 if(offset!==size||await sha(bytes)!==hash)throw new Error("asset integrity");
 const mem=new Module.AlignedMemory(size,alignment);mem.getByteArrayView().set(bytes);return mem
}
async function init(buffers){
 if(!Array.isArray(buffers)||buffers.length!==5||buffers.some(b=>!(b instanceof ArrayBuffer)))throw new Error("asset protocol");
 // Bounded WASM linear heap; renderer/WASM wrapper JS allocations are separate.
 const wasm=buffers[0];buffers[0]=null;
 const Module=await new Promise((resolve,reject)=>{
  self.Module={wasmBinary:wasm,wasmMemory:new WebAssembly.Memory({initial:256,maximum:12288}),
   print(){},printErr(){},onAbort(){reject(new Error("engine init"))},
   onRuntimeInitialized(){resolve(self.Module)}};
  // Fixed versioned same-origin static JS. No external scripts or model registry.
  importScripts("engine.js")
 });
 // Avoid retaining source ArrayBuffer after instantiation.
 delete Module.wasmBinary;
 const mem=[];let vocab;
 try{
  for(let i=0;i<FILES.length;i++){mem.push(await aligned(Module,buffers[i+1],FILES[i]));buffers[i+1]=null}
  vocab=new Module.AlignedMemoryList();vocab.push_back(mem[2]);vocab.push_back(mem[3]);
  service=new Module.BlockingService({cacheSize:0});
  const config=`beam-size: 1
normalize: 1.0
word-penalty: 0
max-length-break: 128
mini-batch-words: 256
workspace: 64
max-length-factor: 2.0
skip-cost: true
cpu-threads: 0
quiet: true
quiet-translation: true
gemm-precision: int8shiftAlphaAll
`;
  model=new Module.TranslationModel(config,mem[0],mem[1],vocab,null);
  // Emscripten aligned buffers are C++ shared ownership inputs; retain until worker termination.
  self._oaModelMemory=[...mem,vocab];
 }catch(e){try{vocab?.delete()}catch{}for(const m of mem){try{m.delete()}catch{}}throw e}
}
function infer(text){
 if(typeof text!=="string"||!text.trim()||[...text].length>450||text.length>900)throw new Error("input limit");
 const module=self.Module, arr=new module.VectorString(), opts=new module.VectorResponseOptions();
 let result,response;
 try{
  arr.push_back(text);result=service.translate(model,arr,opts);
  if(result.size()!==1)throw new Error("output count");
  response=result.get(0);const translated=response.getTranslatedText();
  if(typeof translated!=="string"||!translated.trim()||translated.length>7200)throw new Error("output");
  return translated
 }finally{
  try{response?.delete()}catch{}try{result?.delete()}catch{}try{arr.delete()}catch{}try{opts.delete()}catch{}
 }
}
self.onmessage=async event=>{
 const d=event.data;
 if(!d||!Number.isSafeInteger(d.id)||d.id<1)return;
 if(d.type==="init"&&state==="empty"){
  state="loading";try{await init(d.buffers);state="ready";send(d.id,{ok:true})}
  catch{state="failed";send(d.id,{ok:false,code:"engine_unavailable"})}
 }else if(d.type==="translate"&&state==="ready"){
  state="running";try{const text=infer(d.text);state="ready";send(d.id,{ok:true,text})}
  catch{state="failed";send(d.id,{ok:false,code:"translation_unavailable"})}
 }else send(d.id,{ok:false,code:"worker_not_ready"})
};
