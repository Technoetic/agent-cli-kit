import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { spawn } from 'node:child_process';
import http from 'node:http';
import { scaffoldAgentCliProject } from '../lib/scaffold.mjs';

test('generated entry point: bounded JSON/NDJSON, pagination, schema, structured errors', async () => {
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'agk-read-'));
  const calls=[];
  let mode='normal';
  const server=http.createServer((req,res)=>{
    calls.push(req.url);
    if(mode==='error'){res.writeHead(429,{'Retry-After':'12'});res.end('private raw upstream');return;}
    if(mode==='large'){res.writeHead(200,{'Content-Type':'application/json'});res.end('x'.repeat(1024*1024+1));return;}
    res.setHeader('Content-Type','application/json');
    if(mode==='interrupted'){res.write('{"items":[');setImmediate(()=>res.destroy());return;}
    if(mode==='exactbytes'||mode==='overbytes'){
      const head='{"items":[{"id":"1","ignored":"',tail='"}],"truncated":false,"next_cursor":null}';
      const available=1024*1024-Buffer.byteLength(head+tail);
      const block='한😀', unit=Buffer.byteLength(block);
      const value=block.repeat(Math.floor(available/unit))+'a'.repeat(available%unit)+(mode==='overbytes'?'a':'');
      res.end(head+value+tail);return;
    }
    if(mode==='empty'){res.end(JSON.stringify({items:[],truncated:false,next_cursor:null}));return;}
    if(mode==='badjson'){res.end('{');return;}
    const next=mode==='final'?null:'abc.def';
    const items=mode==='oversizepage'?[{id:'1'},{id:'2'}]:[{id:'1',private:'not selected'}];
    res.end(JSON.stringify({items,truncated:mode==='badcursor'?false:next!==null,next_cursor:next}));
  });
  try {
    await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
    scaffoldAgentCliProject({outDir:dir});
    // Isolated dependency shim points at checkout and adds the v0.2 export; no production overrides.
    const pkg=path.join(dir,'node_modules','agent-cli-kit');
    fs.mkdirSync(pkg,{recursive:true});
    const lib=fileURLToPath(new URL('../lib',import.meta.url));
    for(const name of fs.readdirSync(lib)) if(name.endsWith('.mjs')) fs.copyFileSync(path.join(lib,name),path.join(pkg,name));
    fs.writeFileSync(path.join(pkg,'package.json'),JSON.stringify({name:'agent-cli-kit',type:'module',exports:{'./read-result':'./read-result.mjs'}}));
    // Test-only fetch wrapper maps guarded HTTPS URL to the synthetic loopback HTTP service.
    // The generated command retains its pinned HTTPS target and redirect=error.
    const preload=path.join(dir,'loopback.mjs');
    fs.writeFileSync(preload,`const original=globalThis.fetch;
      globalThis.fetch=(url,opts)=>{if(url.hostname!=='api.example.com'||opts.redirect!=='error'||opts.method!=='GET')throw Error('unexpected');
      return original('http://127.0.0.1:${server.address().port}'+url.pathname+url.search,opts);};`);
    const run=(...args)=>new Promise((resolve,reject)=>{
      const child=spawn(process.execPath,['--import',pathToFileURL(preload).href,path.join(dir,'cli','read-cli.mjs'),...args],{env:{...process.env,NODE_USE_ENV_PROXY:'0',NO_PROXY:'127.0.0.1'}});
      let out='',err='';child.stdout.on('data',x=>out+=x);child.stderr.on('data',x=>err+=x);
      child.on('error',reject);child.on('close',code=>resolve({code,out,err}));
    });
    for(const a of ['schema','--help']){const r=await run(a);assert.equal(r.code,0,r.err);assert.equal(JSON.parse(r.out).contract,'agent-cli-kit/read-result/v1');}
    assert.equal(calls.length,0);
    for(const args of [['--token','secret'],['work-orders','list','--page-size','101'],['work-orders','list','--fields','secret'],['work-orders','get','..']]){
      const r=await run(...args);assert.equal(r.code,64);assert.equal(JSON.parse(r.out).exit_code,64);assert.ok(!r.out.includes('"secret"'));
    }
    assert.equal(calls.length,0);
    const args=['work-orders','list','--fields','id','--page-size','1'];
    let r=await run(...args);
    assert.equal(r.code,0);assert.deepEqual(JSON.parse(r.out),{ok:true,items:[{id:'1'}],count:1,truncated:true,next_cursor:'abc.def'});
    assert.equal(calls[0],'/v1/agent/ro/work-orders?fields=id&page_size=1');
    mode='final';r=await run(...args,'--format','ndjson','--cursor','abc.def');
    assert.equal(r.code,0);assert.deepEqual(r.out.trim().split('\n').map(JSON.parse),[{type:'item',data:{id:'1'}},{type:'meta',ok:true,count:1,truncated:false,next_cursor:null}]);
    assert.ok(calls[1].includes('cursor=abc.def'));
    mode='normal';r=await run(...args,'--format','ndjson');
    assert.equal(r.out,JSON.stringify({type:'item',data:{id:'1'}})+'\n'+JSON.stringify({type:'meta',ok:true,count:1,truncated:true,next_cursor:'abc.def'})+'\n');
    mode='empty';r=await run(...args,'--format','ndjson');
    assert.equal(r.code,0);assert.equal(r.out,JSON.stringify({type:'meta',ok:true,count:0,truncated:false,next_cursor:null})+'\n');
    mode='interrupted';r=await run(...args,'--format','ndjson');
    assert.equal(r.code,69);assert.equal(r.out.trim().split('\n').length,1);assert.equal(JSON.parse(r.out).ok,false);
    mode='exactbytes';r=await run(...args,'--format','ndjson');assert.equal(r.code,0);assert.equal(r.out.trim().split('\n').length,2);
    mode='overbytes';r=await run(...args,'--format','ndjson');assert.equal(r.code,65);assert.equal(r.out.trim().split('\n').length,1);assert.equal(JSON.parse(r.out).error_code,'RESULT_TOO_LARGE');
    for(const m of ['badcursor','oversizepage','badjson','large']){
      mode=m;r=await run(...args);assert.equal(r.code,65);assert.equal(JSON.parse(r.out).ok,false);
    }
    mode='error';r=await run(...args);assert.equal(r.code,75);assert.equal(JSON.parse(r.out).retry_after_sec,12);assert.ok(!r.out.includes('private raw upstream'));
  } finally {
    await new Promise(resolve=>server.close(resolve));fs.rmSync(dir,{recursive:true,force:true});
  }
});

test('generated CLI uses real loopback credential broker without possessing the credential', async () => {
  const {createCredentialInjectingProxy}=await import('../lib/proxy.mjs');
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'agk-broker-'));
  const secret='fixture-only-broker-credential-123456789';
  const seen=[];
  const service=http.createServer((req,res)=>{
    seen.push({method:req.method,url:req.url,authorization:req.headers.authorization});
    res.setHeader('Content-Type','application/json');
    res.end(JSON.stringify({items:[{id:'1',status:secret}],truncated:false,next_cursor:null}));
  });
  let proxy;
  try {
    await new Promise(resolve=>service.listen(0,'127.0.0.1',resolve));
    proxy=createCredentialInjectingProxy({targetOrigin:`http://127.0.0.1:${service.address().port}`,getToken:()=>secret,allowInsecureTargetLocalhost:true});
    const address=await proxy.listen();
    scaffoldAgentCliProject({outDir:dir});
    const pkg=path.join(dir,'node_modules','agent-cli-kit');
    fs.mkdirSync(pkg,{recursive:true});
    const lib=fileURLToPath(new URL('../lib',import.meta.url));
    for(const name of fs.readdirSync(lib)) if(name.endsWith('.mjs')) fs.copyFileSync(path.join(lib,name),path.join(pkg,name));
    fs.writeFileSync(path.join(pkg,'package.json'),JSON.stringify({name:'agent-cli-kit',type:'module',exports:{'./read-result':'./read-result.mjs'}}));
    const run=(origin,...args)=>new Promise((resolve,reject)=>{
      const child=spawn(process.execPath,[path.join(dir,'cli','read-cli.mjs'),...args],{env:{...process.env,AGENT_CLI_KIT_PROXY_ORIGIN:origin,NODE_USE_ENV_PROXY:'1',HTTP_PROXY:'http://127.0.0.1:1',NO_PROXY:''}});
      let out='',err='';child.stdout.on('data',x=>out+=x);child.stderr.on('data',x=>err+=x);
      child.on('error',reject);child.on('close',code=>resolve({code,out,err}));
    });
    const valid=`http://127.0.0.1:${address.port}`;
    const args=['work-orders','list','--fields','id,status','--page-size','1','--cursor','abc.def'];
    for(const origin of ['',valid+'/path',valid+'/.',valid+'?',valid+'#',valid+'\n',valid.replace('127.0.0.1','localhost'),valid.replace('127.0.0.1','127.1'),valid.replace('http','https'),'http://user@127.0.0.1:2222','http://example.org:1234','http://127.0.0.1:65536']){
      const r=await run(origin,...args);assert.equal(r.code,78,origin);assert.equal(JSON.parse(r.out).error_code,'INVALID_PROXY_ORIGIN');assert.ok(!r.out.includes(origin)||origin==='');
    }
    assert.equal(seen.length,0);
    const r=await run(valid,...args);
    assert.equal(r.code,0,r.out+r.err);
    assert.deepEqual(seen,[{method:'GET',url:'/v1/agent/ro/work-orders?fields=id%2Cstatus&page_size=1&cursor=abc.def',authorization:'Bearer '+secret}]);
    assert.deepEqual(JSON.parse(r.out),{ok:true,items:[{id:'1',status:'[REDACTED]'}],count:1,truncated:false,next_cursor:null});
    assert.ok(!r.out.includes(secret)&&!r.err.includes(secret));
  } finally {
    if(proxy)await proxy.close();
    await new Promise(resolve=>service.close(resolve));
    fs.rmSync(dir,{recursive:true,force:true});
  }
});
