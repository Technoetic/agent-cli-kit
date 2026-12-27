// Bounded read-only CLI output contract. No automatic pagination or local cursor fabrication.
import http from 'node:http';
import { Readable } from 'node:stream';
import { assertNoForbiddenCliFlags, buildSafeFetchOptions, validateEndpointUrl, validateResourceId } from './transport.mjs';
import { CliError, EXIT_CODES, createProblemDetails, httpStatusToExitCode } from './errors.mjs';

export const READ_RESULT_LIMITS = Object.freeze({ pageSize: 100, defaultPageSize: 25, responseBytes: 1024 * 1024, timeoutMs: 15000, cursorBytes: 2048 });
export const READ_FIELDS = Object.freeze(['id', 'site_code', 'part_no', 'status', 'good_qty', 'updated_at_utc']);
const fail = (errorCode, title, exitCode = EXIT_CODES.DATAERR, status = 400) => {
  throw new CliError(createProblemDetails({ status, errorCode, title, exitCode }));
};
const bad = () => fail('USAGE_ERROR', 'Invalid command or option; see --help', EXIT_CODES.USAGE);
const object = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);

function parse(argv, resources) {
  assertNoForbiddenCliFlags(argv);
  if (argv.length === 1 && ['--help', 'schema'].includes(argv[0])) return { describe: argv[0] };
  const [resource, action, ...rest] = argv;
  if (!resources.includes(resource) || !['list','get','summary'].includes(action)) bad();
  const options = { resource, action, format: 'json', fields: READ_FIELDS, pageSize: READ_RESULT_LIMITS.defaultPageSize };
  if (action === 'get') options.id = validateResourceId(rest.shift());
  const seen = new Set();
  while (rest.length) {
    const flag = rest.shift(), value = rest.shift();
    if (!value || seen.has(flag)) bad();
    seen.add(flag);
    switch (flag) {
      case '--format':
        if (!['json','ndjson'].includes(value)) bad();
        options.format = value; break;
      case '--fields': {
        if (action === 'summary') bad();
        const fields = value.split(',');
        if (!fields.length || new Set(fields).size !== fields.length || fields.some(f => !READ_FIELDS.includes(f))) bad();
        options.fields = fields; break;
      }
      case '--page-size':
        if (action !== 'list' || !/^[1-9][0-9]*$/.test(value) ||
            Number(value) > READ_RESULT_LIMITS.pageSize) bad();
        options.pageSize = Number(value); break;
      case '--cursor':
        if (action !== 'list' || !/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(value) ||
            Buffer.byteLength(value) > READ_RESULT_LIMITS.cursorBytes) bad();
        options.cursor = value; break;
      default: bad();
    }
  }
  return options;
}

async function readJson(res) {
  const declared = res.headers.get('content-length');
  if (declared && Number(declared) > READ_RESULT_LIMITS.responseBytes) { await res.body?.cancel().catch(()=>{}); fail('RESULT_TOO_LARGE','Response exceeds byte limit'); }
  if (!/^application\/(?:json|[a-z0-9.+-]+\+json)(?:\s*;|$)/i.test(res.headers.get('content-type') || '')) { await res.body?.cancel().catch(()=>{}); fail('INVALID_RESPONSE','Expected JSON response'); }
  const reader = res.body?.getReader();
  if (!reader) fail('INVALID_RESPONSE','Expected response body');
  const buffers = [];
  let count = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      count += value.byteLength;
      if (count > READ_RESULT_LIMITS.responseBytes) fail('RESULT_TOO_LARGE','Response exceeds byte limit');
      buffers.push(Buffer.from(value));
    }
  } finally { await reader.cancel().catch(() => {}); }
  try { return JSON.parse(new TextDecoder('utf-8', {fatal:true}).decode(Buffer.concat(buffers))); }
  catch { fail('INVALID_RESPONSE','Invalid JSON response'); }
}

function stable(value, depth=0) {
  if(depth>32) fail('INVALID_RESPONSE','Result nesting exceeds limit');
  if(typeof value==='number' && (!Number.isFinite(value) || (Number.isInteger(value) && !Number.isSafeInteger(value)))) fail('INVALID_RESPONSE','Unsafe JSON number');
  if(Array.isArray(value)) return value.map(v=>stable(v,depth+1));
  if(object(value)) return Object.fromEntries(Object.keys(value).sort().map(k=>[k,stable(value[k],depth+1)]));
  return value;
}

function project(row, fields) {
  if (!object(row) || fields.some(f => !Object.hasOwn(row, f))) fail('INVALID_RESPONSE','Missing requested result fields');
  if (fields.some(f => row[f] !== null && !['string','number','boolean'].includes(typeof row[f]))) fail('INVALID_RESPONSE','Expected scalar field values');
  return Object.fromEntries(fields.map(f => [f,stable(row[f])]));
}

function serialize(payload, options) {
  if (!object(payload)) fail('INVALID_RESPONSE','Expected object result');
  let meta, data;
  if (options.action === 'list') {
    if (!Array.isArray(payload.items) || payload.items.length > options.pageSize ||
        typeof payload.truncated !== 'boolean' ||
        !Object.hasOwn(payload,'next_cursor') ||
        (payload.next_cursor !== null && (typeof payload.next_cursor !== 'string' ||
         !/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(payload.next_cursor) ||
         Buffer.byteLength(payload.next_cursor) > READ_RESULT_LIMITS.cursorBytes ||
         payload.next_cursor === options.cursor)) ||
        payload.truncated !== (payload.next_cursor !== null) ||
        (payload.truncated && !payload.items.length)) fail('INVALID_RESPONSE','Invalid page or continuation metadata');
    data = payload.items.map(row => project(row, options.fields));
    meta = { count: data.length, truncated: payload.truncated, next_cursor: payload.next_cursor };
  } else {
    if (!object(payload.data)) fail('INVALID_RESPONSE','Expected data object');
    data = [options.action === 'get' ? project(payload.data,options.fields) : stable(payload.data)];
    meta = {count:1,truncated:false,next_cursor:null};
  }
  const lines = options.format === 'ndjson'
    ? [...data.map(item => JSON.stringify({type:'item',data:item})), JSON.stringify({type:'meta',ok:true,...meta})]
    : [JSON.stringify({ok:true, ...(options.action === 'list' ? {items:data} : {data:data[0]}), ...meta})];
  const output = lines.join('\n') + '\n';
  if (Buffer.byteLength(output) > READ_RESULT_LIMITS.responseBytes) fail('RESULT_TOO_LARGE','Output exceeds byte limit');
  return output;
}

export function describeReadCli(resources) {
  return {ok:true, contract:'agent-cli-kit/read-result/v1', resources, commands:['list','get <id>','summary','schema','--help'],
    options:{'--format':['json','ndjson'],'--fields':READ_FIELDS,'--page-size':{min:1,max:READ_RESULT_LIMITS.pageSize,default:READ_RESULT_LIMITS.defaultPageSize},'--cursor':'opaque list continuation'},
    limits:READ_RESULT_LIMITS,
    response:{list:'{items:[objects], truncated:boolean, next_cursor:string|null}', get:'{data:object}',summary:'{data:object}',ndjson:'item lines then one terminal meta line; errors are a single problem JSON line'},
    credential:'No credential command-line options. Set trusted deployment AGENT_CLI_KIT_PROXY_ORIGIN to a literal loopback HTTP origin with explicit port; otherwise direct HTTPS without credential injection.'};
}

// Explicit loopback connection avoids global fetch proxy settings/dispatchers.
function localRead(url, signal) {
  return new Promise((resolve,reject)=>{
    const agent = new http.Agent({keepAlive:false});
    const req = http.request(url,{method:'GET',headers:{Accept:'application/json'},agent,signal},res=>{
      // Only adapt the interface consumed by readJson; do not redirect or decompress.
      const headers = new Headers();
      for (const [key,value] of Object.entries(res.headers)) if(value!==undefined) headers.set(key,Array.isArray(value)?value.join(', '):value);
      resolve({ok:res.statusCode>=200&&res.statusCode<300,status:res.statusCode,headers,body:Readable.toWeb(res)});
    });
    req.on('error',reject);
    req.on('close',()=>agent.destroy());
    req.end();
  });
}

// fetchImpl injection is for callers/tests; generated entry point uses guarded default fetch.
export async function runReadCli({argv, endpoint, resources, proxyOrigin, fetchImpl = fetch}) {
  try {
    const options = parse(argv,resources);
    if (options.describe) return {exitCode:0,stdout:JSON.stringify(describeReadCli(resources))+'\n'};
    const base = validateEndpointUrl(endpoint);
    const suffix = options.action === 'get' ? '/'+encodeURIComponent(options.id) : options.action === 'summary' ? '/summary' : '';
    const url = validateEndpointUrl(base.href.replace(/\/$/,'')+'/'+options.resource+suffix,{allowedHosts:[base.hostname]});
    if (options.action !== 'summary') url.searchParams.set('fields',options.fields.join(','));
    if (options.action === 'list') {
      url.searchParams.set('page_size',String(options.pageSize));
      if (options.cursor) url.searchParams.set('cursor',options.cursor);
    }
    let target = url;
    if (proxyOrigin !== undefined) {
      // Exact textual origin, no URL normalization of paths, numeric aliases or userinfo.
      const match = typeof proxyOrigin === 'string' && /^http:\/\/(127\.0\.0\.1|\[::1\]):([1-9][0-9]{0,4})\/?$/.exec(proxyOrigin);
      if (!match || match[0] !== proxyOrigin || Number(match[2]) > 65535) fail('INVALID_PROXY_ORIGIN','Expected literal loopback HTTP origin with explicit port', EXIT_CODES.CONFIG);
      const local = new URL(proxyOrigin);
      target = validateEndpointUrl(local.origin + url.pathname + url.search,
        { allowedHosts: [local.hostname], allowInsecureLocalhost: true });
    }
    const signal = AbortSignal.timeout(READ_RESULT_LIMITS.timeoutMs);
    const res = proxyOrigin === undefined ? await fetchImpl(target,buildSafeFetchOptions({method:'GET',signal})) : await localRead(target,signal);
    if (!res.ok) {
      await res.body?.cancel().catch(()=>{});
      // Never forward arbitrary upstream text/headers, which may contain secrets.
      const status = res.status, exitCode = httpStatusToExitCode(status);
      const retryAfter = res.headers.get('retry-after');
      const problem = createProblemDetails({status,errorCode:'HTTP_'+status,title:'Upstream HTTP error',exitCode,
        retryable:exitCode === EXIT_CODES.TEMPFAIL,
        retryAfterSec:retryAfter && /^\d{1,6}$/.test(retryAfter) ? Number(retryAfter) : null});
      return {exitCode,stdout:JSON.stringify(problem)+'\n'};
    }
    return {exitCode:0,stdout:serialize(await readJson(res),options)};
  } catch (err) {
    const problem = err instanceof CliError ? err.problem : createProblemDetails({
      status:err.name === 'TimeoutError' || err.name === 'AbortError' ? 504 : 503,
      errorCode:err.name === 'TimeoutError' || err.name === 'AbortError' ? 'REQUEST_TIMEOUT':'REQUEST_FAILED',
      title:'Remote read failed',retryable:true,exitCode:err.name === 'TimeoutError' || err.name === 'AbortError' ? EXIT_CODES.TEMPFAIL : EXIT_CODES.UNAVAILABLE});
    return {exitCode:problem.exit_code,stdout:JSON.stringify(problem)+'\n'};
  }
}
