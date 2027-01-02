// Tier-1 Local Credential-Injecting Proxy for Sandboxed AI Agents.
// Runs OUTSIDE the agent sandbox (loopback, Unix Domain Socket, or Windows Named Pipe):
// 1) Pins upstream origin (scheme + host + port) and blocks raw/encoded path traversals
// 2) Enforces GET/HEAD only + allowed path prefixes and forwards a closed header allowlist
// 3) Strips client-supplied Authorization/Cookie headers and injects host-held Bearer token
// 4) Blocks 3xx upstream redirects (redirect: 'manual' -> 502) so credentials never follow redirects;
//    HTTP 304 Not Modified is an RFC 9110 conditional response, not a redirect, and passes through
// 5) Forces identity encoding, enforces streaming maxResponseBytes, and scrubs secrets across all responses
// 6) Opt-in pinned User-Agent for upstream calls (WAF/CDN filtering of library default UAs)
// 7) Safe conditional-cache headers only (request: If-None-Match, If-Modified-Since;
//    response: ETag, Last-Modified, restrictive Cache-Control, Vary, Date)

import http from 'node:http';
import https from 'node:https';
import { isIP } from 'node:net';
import { Readable } from 'node:stream';
import { createHash, createPrivateKey, randomUUID, timingSafeEqual } from 'node:crypto';
import {
  GENESIS_HASH,
  IN_TOTO_STATEMENT_TYPE,
  computeEntryHash,
  signCompletenessReceipt,
  signDsseEnvelope,
} from './audit-chain.mjs';
import { canonicalizeJson } from './cursor.mjs';
import { createProblemDetails, PROBLEM_CONTENT_TYPE } from './errors.mjs';
import { encodeSecretVariants, redactSecrets, scrubUntrustedText } from './scrubber.mjs';
import { validateTaskPassport, verifyAgentDelegationHeader } from './task-auth.mjs';
import {
  guardHostResolution,
  listenHardenedUnixSocket,
  parseEtagHeader,
  validateEndpointUrl,
  validateUserAgent,
} from './transport.mjs';

const ALLOWED_METHODS = new Set(['GET', 'HEAD']);
// Do not forward arbitrary caller headers: routing, method overrides and custom auth
// names vary by framework. Only content negotiation and safe conditional-cache
// validators are delegated.
const ALLOWED_REQ_HEADERS = new Set([
  'accept', 'accept-language', 'if-none-match', 'if-modified-since',
]);
const ALLOWED_RES_HEADERS = new Set([
  'content-type', 'content-language', 'retry-after', 'ratelimit', 'ratelimit-policy',
  'etag', 'last-modified', 'cache-control', 'vary', 'date',
]);
// Explicitly excluded from ALLOWED_RES_HEADERS: Content-Disposition (blocks upstream-declared
// filename write hijacks per Step-Zero arXiv:2611.01953) and Set-Cookie/Location.
const SINGLETON_REQ_HEADERS = new Set([
  'host', 'authorization', 'content-length', 'transfer-encoding',
]);
function hasDuplicateSingletonHeader(rawHeaders) {
  if (!Array.isArray(rawHeaders)) return false;
  const seen = new Set();
  for (let i = 0; i < rawHeaders.length; i += 2) {
    const name = String(rawHeaders[i] || '').toLowerCase();
    if (!SINGLETON_REQ_HEADERS.has(name)) continue;
    if (seen.has(name)) return true;
    seen.add(name);
  }
  return false;
}
// Narrow draft-12 subset, limited to a single named policy and bounded numeric
// fields. Partition identifiers (including base64 bytes) are never passed on.
const RATE_LIMIT_RE = /^"[A-Za-z0-9._:/-]{1,64}";a=[0-9]{1,15};w=[0-9]{1,15}(?:;c=[1-9][0-9]{0,14})?$/;
const RATE_POLICY_RE = /^"[A-Za-z0-9._:/-]{1,64}";q=[1-9][0-9]{0,14};w=[1-9][0-9]{0,14}$/;
const RETRY_AFTER_RE = /^(?:[0-9]{1,15}|(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun), [0-9]{2} (?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) [0-9]{4} [0-9]{2}:[0-9]{2}:[0-9]{2} GMT)$/;
const HTTP_DATE_RE = /^(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun), [0-9]{2} (?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) [0-9]{4} [0-9]{2}:[0-9]{2}:[0-9]{2} GMT$/;
// RFC 9110 If-None-Match: `*` or a comma-separated list of entity-tags.
const IF_NONE_MATCH_RE = /^(?:\*|(?:W\/)?"[\x21\x23-\x7e]*"(?:\s*,\s*(?:W\/)?"[\x21\x23-\x7e]*")*)$/;
// Comma-separated header field names (bounded list).
const VARY_RE = /^(?:\*|[A-Za-z][A-Za-z0-9-]{0,31})(?:\s*,\s*(?:\*|[A-Za-z][A-Za-z0-9-]{0,31})){0,7}$/;
// Only restrictive directives the proxy can echo without weakening its enforced
// `no-store`. Upstream `public, max-age=86400` or any unknown directive is ignored
// and the proxy keeps its own `cache-control: no-store`.
const SAFE_CACHE_CONTROL_RE = /^(?:no-store|no-cache|private|max-age=0|must-revalidate|no-transform)(?:\s*,\s*(?:no-store|no-cache|private|max-age=0|must-revalidate|no-transform))*$/i;
function isSafeCacheControl(value) {
  return value.length <= 256 && SAFE_CACHE_CONTROL_RE.test(value) &&
    value.split(',').some((d) => d.trim().toLowerCase() === 'no-store');
}
function safeRequestHeader(name, value) {
  if (Buffer.byteLength(value) > 512 || /[\u0000-\u001f\u007f]/.test(value)) return false;
  if (name === 'if-none-match') return IF_NONE_MATCH_RE.test(value.trim());
  if (name === 'if-modified-since') return HTTP_DATE_RE.test(value.trim());
  return true;
}
function safeResponseHeader(name, value, secretToken, { redactEncoded = false } = {}) {
  if (value.length > 512 || redactSecrets(value, { extraSecrets: [secretToken], redactEncoded }).text !== value) {
    return false;
  }
  if (name === 'ratelimit') return RATE_LIMIT_RE.test(value);
  if (name === 'ratelimit-policy') return RATE_POLICY_RE.test(value);
  if (name === 'retry-after') return RETRY_AFTER_RE.test(value);
  if (name === 'etag') return parseEtagHeader({ get: (n) => (n.toLowerCase() === 'etag' ? value : null) }) !== null;
  if (name === 'last-modified' || name === 'date') return HTTP_DATE_RE.test(value);
  if (name === 'vary') return VARY_RE.test(value);
  if (name === 'cache-control') return isSafeCacheControl(value);
  return true;
}
const LOOPBACK_HOSTS = new Set(['127.0.0.1', '::1', 'localhost']);
const LOCAL_ADDRESS = /^(?:127\.0\.0\.1|::1|::ffff:127\.0\.0\.1)$/;
const LOCAL_HOST_HEADER = /^(?:127\.0\.0\.1|localhost|\[::1\])(?::[1-9][0-9]{0,4})?$/i;
const TOKEN_RE = /^[A-Za-z0-9._~+/-]{8,4096}={0,2}$/;
const CLIENT_TOKEN_RE = /^[A-Za-z0-9._~+/-]{32,512}={0,2}$/;
const CORRELATION_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;
const MAX_RESPONSE_BYTES = 64 * 1024 * 1024;
const MAX_TIMEOUT_MS = 120_000;

const FORBIDDEN_RAW_PATH_RE = /(?:\.\.|\\|[\u0000-\u001F\u007F]|%(?:2f|5c|00|25|2e)|%(?![0-9a-fA-F]{2}))/i;

function scrubBufferLiterals(buf, needles) {
  let current = buf;
  let totalHits = 0;
  const repl = Buffer.from('[REDACTED]', 'utf8');
  for (const text of needles) {
    const needle = Buffer.from(text, 'utf8');
    if (needle.length === 0 || current.indexOf(needle) === -1) continue;
    const parts = [];
    let start = 0;
    while (start < current.length) {
      const idx = current.indexOf(needle, start);
      if (idx === -1) {
        parts.push(current.subarray(start));
        break;
      }
      if (idx > start) parts.push(current.subarray(start, idx));
      parts.push(repl);
      totalHits++;
      start = idx + needle.length;
    }
    current = Buffer.concat(parts);
  }
  return { buffer: current, hits: totalHits };
}

// Single-step dial-pinned HTTP/HTTPS request: connects directly to the validated
// IP address returned by guardHostResolution() without re-resolving DNS, while
// preserving Host header and TLS SNI / certificate hostname verification.
// Eliminates DNS-rebinding TOCTOU (Stripe Smokescreen / Tracekit Box pattern).
function dialPinnedUpstream({ reqUrl, pinnedIp, method, headers, signal }) {
  return new Promise((resolve, reject) => {
    const isHttps = reqUrl.protocol === 'https:';
    const family = isIP(pinnedIp);
    if (family !== 4 && family !== 6) {
      reject(new RangeError('pinnedIp must be a valid IPv4 or IPv6 address'));
      return;
    }
    const transport = isHttps ? https : http;
    const agent = new transport.Agent({ keepAlive: false });
    const hostname = reqUrl.hostname.replace(/^\[|\]$/g, '');
    const port = reqUrl.port ? Number(reqUrl.port) : (isHttps ? 443 : 80);
    const reqOpts = {
      protocol: reqUrl.protocol,
      host: pinnedIp,
      family,
      port,
      method,
      path: `${reqUrl.pathname}${reqUrl.search}`,
      headers: { ...headers, host: reqUrl.host },
      agent,
      signal,
      lookup: (_host, opts, cb) => {
        const callback = typeof opts === 'function' ? opts : cb;
        const all = typeof opts === 'object' && opts !== null && opts.all;
        if (all) callback(null, [{ address: pinnedIp, family }]);
        else callback(null, pinnedIp, family);
      },
      ...(isHttps && !isIP(hostname) ? { servername: hostname } : {}),
    };
    const outReq = transport.request(reqOpts, (upstreamRes) => {
      const webHeaders = new Headers();
      for (const [k, v] of Object.entries(upstreamRes.headers)) {
        if (v === undefined) continue;
        webHeaders.set(k, Array.isArray(v) ? v.join(', ') : String(v));
      }
      const hasBody = method !== 'HEAD' && upstreamRes.statusCode !== 304 && upstreamRes.statusCode !== 204;
      if (!hasBody) {
        upstreamRes.on('error', () => {});
        upstreamRes.resume();
      }
      upstreamRes.once('close', () => agent.destroy());
      resolve({
        status: upstreamRes.statusCode ?? 502,
        headers: webHeaders,
        body: hasBody ? Readable.toWeb(upstreamRes) : null,
      });
    });
    outReq.on('error', (err) => {
      agent.destroy();
      reject(err);
    });
    outReq.on('close', () => agent.destroy());
    outReq.end();
  });
}

async function readBoundedBody(bodyStream, maxBytes, abortController) {
  if (!bodyStream) return { ok: true, buffer: Buffer.alloc(0) };
  const reader = bodyStream.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      const buf = Buffer.isBuffer(value) ? value : Buffer.from(value);
      total += buf.length;
      if (total > maxBytes) {
        abortController.abort();
        void reader.cancel().catch(() => {});
        return { ok: false, oversized: true, total };
      }
      chunks.push(buf);
    }
    return { ok: true, buffer: Buffer.concat(chunks, total) };
  } finally {
    reader.releaseLock();
  }
}

export function createCredentialInjectingProxy({
  targetOrigin,
  getToken,
  allowedPathPrefixes = ['/v1/agent/ro/'],
  allowInsecureTargetLocalhost = false,
  maxResponseBytes = 2 * 1024 * 1024,
  timeoutMs = 15_000,
  // Opt-in additions; all default off so v0.3.0 behavior is unchanged.
  clientToken = null,
  onAudit = null,
  scrubUntrustedResponses = false,
  redactEncodedSecrets = false,
  correlationIds = false,
  ssrfGuard = false,
  resolveHost = undefined,
  // Opt-in pinned upstream User-Agent (validated with transport.validateUserAgent).
  // Default null keeps v0.3.0 behavior (no explicit UA forwarded upstream).
  userAgent = null,
  // v0.14.0 A1 opt-in runtime mediation & mediator-signed action receipts
  // (CapFlow, AGENTGUARD, draft-hamr-oauth-agent-delegation-05, pipelab-org/pipelock).
  taskPassportPolicy = null,
  delegationPolicy = null,
  capabilitySession = null,
  capabilityContext = null,
  actionReceiptSigner = null,
  // v0.15.0 opt-in ProtoGuard FSM gate & gateway completeness receipt tracking
  // (ProtoGuard arXiv:2612.48936; Blame Laundering arXiv:2612.32947).
  protocolGate = null,
  trackCompleteness = false,
}) {
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > MAX_TIMEOUT_MS) {
    throw new RangeError('timeoutMs must be 1..120000');
  }
  if (!Number.isSafeInteger(maxResponseBytes) || maxResponseBytes < 1 || maxResponseBytes > MAX_RESPONSE_BYTES) {
    throw new RangeError('maxResponseBytes must be 1..67108864');
  }
  const pinnedTarget = validateEndpointUrl(targetOrigin, {
    allowInsecureLocalhost: allowInsecureTargetLocalhost,
  });
  if (typeof getToken !== 'function') {
    throw new TypeError('getToken must be a function returning the credential string');
  }
  if (clientToken !== null && (typeof clientToken !== 'string' || !CLIENT_TOKEN_RE.test(clientToken))) {
    throw new RangeError('clientToken must be null or a 32..512 character sentinel token');
  }
  if (onAudit !== null && typeof onAudit !== 'function') {
    throw new TypeError('onAudit must be a function or null');
  }
  if (typeof scrubUntrustedResponses !== 'boolean' || typeof redactEncodedSecrets !== 'boolean' ||
      typeof correlationIds !== 'boolean' || typeof ssrfGuard !== 'boolean') {
    throw new TypeError('scrubUntrustedResponses, redactEncodedSecrets, correlationIds and ssrfGuard must be booleans');
  }
  if (resolveHost !== undefined && typeof resolveHost !== 'function') {
    throw new TypeError('resolveHost must be a lookup function when supplied');
  }
  if (userAgent !== null && userAgent !== undefined && typeof userAgent !== 'string') {
    throw new TypeError('userAgent must be null or a string');
  }
  const pinnedUserAgent = userAgent === null || userAgent === undefined ? null : validateUserAgent(userAgent);
  if (taskPassportPolicy !== null && (typeof taskPassportPolicy !== 'object' || Array.isArray(taskPassportPolicy) || !taskPassportPolicy.publicKey)) {
    throw new TypeError('taskPassportPolicy must be null or an object with publicKey');
  }
  if (delegationPolicy !== null && (typeof delegationPolicy !== 'object' || Array.isArray(delegationPolicy) || !delegationPolicy.trustedKeys)) {
    throw new TypeError('delegationPolicy must be null or an object with trustedKeys');
  }
  if (capabilitySession !== null && (typeof capabilitySession !== 'object' || typeof capabilitySession.evaluate !== 'function')) {
    throw new TypeError('capabilitySession must be null or a session returned by createCapabilitySession()');
  }
  if (capabilityContext !== null && typeof capabilityContext !== 'function') {
    throw new TypeError('capabilityContext must be null or a host-side function returning { inputIntegrity?, dataConfidentiality?, args? }');
  }
  if (protocolGate !== null && (typeof protocolGate !== 'object' || typeof protocolGate.evaluate !== 'function')) {
    throw new TypeError('protocolGate must be null or created by createProtocolGate()');
  }
  if (typeof trackCompleteness !== 'boolean') {
    throw new TypeError('trackCompleteness must be a boolean');
  }
  let validatedReceiptKey = null;
  if (actionReceiptSigner !== null) {
    if (typeof actionReceiptSigner !== 'object' || !actionReceiptSigner.privateKey || typeof actionReceiptSigner.onReceipt !== 'function') {
      throw new TypeError('actionReceiptSigner must be null or { privateKey, onReceipt, keyId? }');
    }
    try {
      validatedReceiptKey = typeof actionReceiptSigner.privateKey === 'string' || Buffer.isBuffer(actionReceiptSigner.privateKey)
        ? createPrivateKey(actionReceiptSigner.privateKey)
        : actionReceiptSigner.privateKey;
    } catch {
      throw new TypeError('actionReceiptSigner.privateKey must be a valid Ed25519 private key');
    }
    if (!validatedReceiptKey || validatedReceiptKey.type !== 'private' || validatedReceiptKey.asymmetricKeyType !== 'ed25519') {
      throw new TypeError('actionReceiptSigner.privateKey must be an Ed25519 private key');
    }
  }
  if (!Array.isArray(allowedPathPrefixes) || allowedPathPrefixes.length === 0) {
    throw new RangeError('allowedPathPrefixes must be a non-empty array');
  }
  for (const prefix of allowedPathPrefixes) {
    if (typeof prefix !== 'string' || !prefix.startsWith('/') ||
        prefix.startsWith('//') || /[?#%]/.test(prefix) ||
        FORBIDDEN_RAW_PATH_RE.test(prefix) || prefix.split('/').includes('.')) {
      throw new RangeError('Invalid allowed path prefix');
    }
  }
  const pathPrefixes = [...allowedPathPrefixes];
  const completenessActive = trackCompleteness || actionReceiptSigner !== null;
  let mediatedSeq = 0;
  let mediatedHeadHash = GENESIS_HASH;

  function sendProblem(res, problem, extraHeaders = {}) {
    if (res.headersSent || res.destroyed) return;
    const body = JSON.stringify(problem);
    res.writeHead(problem.status, {
      'Content-Type': `${PROBLEM_CONTENT_TYPE}; charset=utf-8`,
      'Cache-Control': 'no-store',
      'Content-Length': String(Buffer.byteLength(body, 'utf8')),
      ...extraHeaders,
    });
    res.end(body);
  }

  async function handleRequest(req, res) {
    const startedAt = Date.now();
    const method = (req.method || 'GET').toUpperCase();
    const rawReqUrl = typeof req.url === 'string' ? req.url : '';
    const qMark = rawReqUrl.indexOf('?');
    const rawRoutePath = (qMark === -1 ? rawReqUrl : rawReqUrl.slice(0, qMark)) || '/';
    let routePath = redactSecrets(rawRoutePath, {
      extraSecrets: clientToken ? encodeSecretVariants(clientToken) : [],
      redactEncoded: redactEncodedSecrets,
    }).text.slice(0, 512);
    const requestId = correlationIds && typeof req.headers['x-request-id'] === 'string' &&
      CORRELATION_ID_RE.test(req.headers['x-request-id']) ? req.headers['x-request-id'] : randomUUID();
    let auditWritten = false;
    function emitAudit({ status, errorCode, bytesReturned = 0, secretRedactions = 0, outcome }) {
      if (auditWritten) return;
      if (!onAudit && !actionReceiptSigner && !completenessActive) return;
      auditWritten = true;
      const event = {
        timestamp_utc: new Date(startedAt).toISOString(),
        request_id: requestId,
        method,
        route_path: routePath,
        http_status: status,
        error_code: errorCode ?? null,
        bytes_returned: bytesReturned,
        duration_ms: Date.now() - startedAt,
        remote_is_local: !req.socket.remoteAddress || LOCAL_ADDRESS.test(req.socket.remoteAddress),
        secret_redactions: secretRedactions,
        outcome,
      };
      if (completenessActive) {
        try {
          const seq = mediatedSeq + 1;
          mediatedHeadHash = computeEntryHash({ seq, prevHash: mediatedHeadHash, event });
          mediatedSeq = seq;
        } catch { /* completeness tracking must never break the proxy response */ }
      }
      if (onAudit) {
        try {
          const maybe = onAudit(event);
          if (maybe && typeof maybe.catch === 'function') maybe.catch(() => {});
        } catch { /* auditing must never break the proxy response */ }
      }
      if (actionReceiptSigner) {
        try {
          const eventDigest = createHash('sha256').update(canonicalizeJson(event), 'utf8').digest('hex');
          const statement = {
            _type: IN_TOTO_STATEMENT_TYPE,
            subject: [{ name: `proxy-action:${requestId}`, digest: { sha256: eventDigest } }],
            predicateType: 'https://agent-cli-kit.dev/ActionReceipt/v1',
            predicate: {
              schema: 'agent-cli-kit/action-receipt/v1',
              target_origin: pinnedTarget.origin,
              event,
            },
          };
          const envelope = signDsseEnvelope(statement, {
            privateKey: validatedReceiptKey,
            keyId: actionReceiptSigner.keyId ?? 'proxy-mediator',
          });
          const maybeReceipt = actionReceiptSigner.onReceipt(envelope, event);
          if (maybeReceipt && typeof maybeReceipt.catch === 'function') maybeReceipt.catch(() => {});
        } catch { /* receipt emission must never break the proxy response */ }
      }
    }
    function ap(problem, extraHeaders = {}) {
      const code = problem?.error_code;
      const outcome = problem?.status === 407 || code === 'CREDENTIAL_UNAVAILABLE' ? 'denied' : 'blocked';
      sendProblem(res, problem, extraHeaders);
      emitAudit({ status: problem?.status ?? 500, errorCode: code, outcome });
    }
    // Reject duplicate Host/Authorization/Content-Length/Transfer-Encoding headers
    // (sandbox-conformance request smuggling / ambiguity defense).
    if (hasDuplicateSingletonHeader(req.rawHeaders)) {
      return ap(createProblemDetails({
        status: 400,
        errorCode: 'REQUEST_SMUGGLING_BLOCKED',
        title: 'Duplicate singleton request header blocked',
        detail: 'Proxy rejects duplicate Host, Authorization, Content-Length, or Transfer-Encoding headers.',
      }), { Connection: 'close' });
    }
    // A named socket has no remoteAddress. TCP must be loopback; reject
    // browser-origin requests and non-local Host (including DNS rebinding).
    const hostHeader = typeof req.headers.host === 'string' ? req.headers.host : '';
    let hostHeaderValid = true;
    if (hostHeader) {
      if (!LOCAL_HOST_HEADER.test(hostHeader)) {
        hostHeaderValid = false;
      } else {
        const colonIdx = hostHeader.lastIndexOf(':');
        if (colonIdx !== -1 && (!hostHeader.startsWith('[') || colonIdx > hostHeader.indexOf(']'))) {
          const portNum = Number(hostHeader.slice(colonIdx + 1));
          if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) hostHeaderValid = false;
        }
      }
    }
    if ((req.socket.remoteAddress && !LOCAL_ADDRESS.test(req.socket.remoteAddress)) ||
        !hostHeaderValid ||
        req.headers.origin !== undefined ||
        req.headers['sec-fetch-site'] !== undefined) {
      return ap(createProblemDetails({
        status: 403, errorCode: 'LOCAL_REQUEST_REQUIRED', title: 'Local client required',
      }));
    }
    if (clientToken !== null) {
      // Zylos Research §4.3: block placeholder token if leaked into URL path/query or non-Authorization header
      // in raw, uppercase/lowercase percent-encoded, or partially percent-encoded form.
      const encodedUpper = encodeURIComponent(clientToken);
      const encodedLower = encodedUpper.replace(/%[0-9A-F]{2}/g, (m) => m.toLowerCase());
      const safeDecode = (str) => {
        try { return decodeURIComponent(str); } catch { return null; }
      };
      const hasSentinel = (raw) => {
        if (typeof raw !== 'string' || raw.length === 0) return false;
        if (raw.includes(clientToken)) return true;
        if (encodedUpper !== clientToken && raw.includes(encodedUpper)) return true;
        if (encodedLower !== clientToken && encodedLower !== encodedUpper && raw.includes(encodedLower)) return true;
        const decoded = safeDecode(raw);
        if (decoded !== null && decoded.includes(clientToken)) return true;
        if (raw.includes('+')) {
          const plusDecoded = safeDecode(raw.replace(/\+/g, '%20'));
          if (plusDecoded !== null && plusDecoded.includes(clientToken)) return true;
        }
        return false;
      };
      let sentinelInUrl = hasSentinel(rawReqUrl) || rawRoutePath.split('/').some(hasSentinel);
      if (!sentinelInUrl && qMark !== -1) {
        const rawQuery = rawReqUrl.slice(qMark + 1);
        for (const [qk, qv] of new URLSearchParams(rawQuery)) {
          if (hasSentinel(qk) || hasSentinel(qv)) {
            sentinelInUrl = true;
            break;
          }
        }
      }
      let sentinelInOtherHeader = false;
      for (const [hk, hv] of Object.entries(req.headers)) {
        if (hk.toLowerCase() === 'authorization' || hv === undefined) continue;
        const items = Array.isArray(hv) ? hv : [hv];
        const joined = items.join(', ');
        if (hasSentinel(joined) || items.some((item) => hasSentinel(String(item)))) {
          sentinelInOtherHeader = true;
          break;
        }
      }
      if (sentinelInUrl || sentinelInOtherHeader) {
        if (sentinelInUrl && (hasSentinel(rawRoutePath) || rawRoutePath.split('/').some(hasSentinel))) {
          const scrubbedPath = rawRoutePath.split('/').map((seg) => (hasSentinel(seg) ? '[REDACTED]' : seg)).join('/');
          routePath = hasSentinel(scrubbedPath) ? '/[REDACTED]' : scrubbedPath.slice(0, 512);
        }
        return ap(createProblemDetails({
          status: 403,
          errorCode: 'PLACEHOLDER_LOCATION_DENIED',
          title: 'Proxy client sentinel presented in disallowed location',
          detail: 'Client sentinel is permitted only in the Authorization: Bearer header, never in URLs or other headers.',
        }));
      }
      const presented = typeof req.headers.authorization === 'string' ? req.headers.authorization : '';
      const expected = `Bearer ${clientToken}`;
      const a = Buffer.from(presented, 'utf8');
      const b = Buffer.from(expected, 'utf8');
      if (a.length !== b.length || !timingSafeEqual(a, b)) {
        return ap(createProblemDetails({
          status: 407, errorCode: 'PROXY_AUTH_REQUIRED', title: 'Proxy client token required',
          detail: 'Present the host-issued client sentinel as Authorization: Bearer <sentinel>.',
        }), { 'Proxy-Authenticate': 'Bearer realm="agent-cli-kit-proxy"' });
      }
    }
    if (req.headers['transfer-encoding'] !== undefined ||
        (req.headers['content-length'] !== undefined && req.headers['content-length'] !== '0')) {
      return ap(createProblemDetails({
        status: 400, errorCode: 'REQUEST_BODY_FORBIDDEN', title: 'Request body forbidden',
      }), { Connection: 'close' });
    }
    if (!ALLOWED_METHODS.has(method)) {
      return ap(createProblemDetails({
          status: 405,
          errorCode: 'METHOD_NOT_ALLOWED',
          title: 'Only GET and HEAD are allowed',
          detail: 'Proxy blocked non-read-only method.',
        }),
        { Allow: 'GET, HEAD' },
      );
    }

    if (!rawReqUrl.startsWith('/') || rawReqUrl.startsWith('//') || rawReqUrl.includes('#') || /[\u0000-\u001F\u007F\\]/.test(rawReqUrl)) {
      return ap(createProblemDetails({
        status: 403,
        errorCode: 'UPSTREAM_PATH_DENIED',
        title: 'Request path rejected',
        detail: 'Proxy requires an origin-form path starting with a single "/".',
      }));
    }

    const qIdx = rawReqUrl.indexOf('?');
    const rawPath = qIdx === -1 ? rawReqUrl : rawReqUrl.slice(0, qIdx);
    if (FORBIDDEN_RAW_PATH_RE.test(rawPath) || rawPath.split('/').includes('.')) {
      return ap(createProblemDetails({
        status: 403,
        errorCode: 'UPSTREAM_PATH_DENIED',
        title: 'Encoded traversal or unsafe path characters rejected',
        detail: 'Proxy blocks "..", backslashes, control chars, and encoded %2f/%5c/%2e/%25/%00 sequences.',
      }));
    }

    let decodedPath;
    try {
      decodedPath = decodeURIComponent(rawPath);
    } catch {
      return ap(createProblemDetails({
        status: 400,
        errorCode: 'INVALID_REQUEST_PATH',
        title: 'Invalid percent-encoding in request path',
        detail: 'Request path could not be percent-decoded.',
      }));
    }
    if (decodedPath.includes('..') || decodedPath.includes('\\') || /[\u0000-\u001F\u007F]/.test(decodedPath)) {
      return ap(createProblemDetails({
        status: 403,
        errorCode: 'UPSTREAM_PATH_DENIED',
        title: 'Decoded path traversal blocked',
        detail: 'Decoded request path contains forbidden traversal or control characters.',
      }));
    }

    let reqUrl;
    try {
      reqUrl = new URL(rawReqUrl, pinnedTarget);
    } catch {
      return ap(createProblemDetails({
        status: 400,
        errorCode: 'INVALID_REQUEST_PATH',
        title: 'Invalid request path',
        detail: 'Request URL could not be normalized.',
      }));
    }

    if (reqUrl.origin !== pinnedTarget.origin || reqUrl.pathname.includes('..')) {
      return ap(createProblemDetails({
        status: 403,
        errorCode: 'UPSTREAM_PATH_DENIED',
        title: 'Request escaped pinned upstream origin',
        detail: 'Proxy refuses origin-escaping or traversal paths.',
      }));
    }

    const matchesPrefix = (path, prefix) => prefix.endsWith('/')
      ? path.startsWith(prefix) : path === prefix || path.startsWith(prefix + '/');
    const pathAllowed = pathPrefixes.some(
      (prefix) => [rawPath, decodedPath, reqUrl.pathname].every((path) => matchesPrefix(path, prefix)),
    );
    if (!pathAllowed) {
      return ap(createProblemDetails({
        status: 403,
        errorCode: 'PATH_PREFIX_DENIED',
        title: 'Path outside read-only prefix allowlist',
        detail: 'Request path is not permitted by proxy allowlist.',
      }));
    }

    for (const [k] of reqUrl.searchParams) {
      if (/^(api_key|apikey|token|access_token|secret|key|auth|bearer)$/i.test(k)) {
        return ap(createProblemDetails({
          status: 400,
          errorCode: 'QUERY_TOKEN_FORBIDDEN',
          title: 'Credential query parameter forbidden',
          detail: `Proxy blocked forbidden query parameter "${k}".`,
        }));
      }
    }

    // v0.14.0 A1 opt-in runtime mediation gates: execute BEFORE host credential acquisition.
    const toolHeaderName = (taskPassportPolicy?.toolHeader || 'x-agent-tool').toLowerCase();
    const declaredTool = typeof req.headers[toolHeaderName] === 'string' && req.headers[toolHeaderName].trim().length > 0
      ? req.headers[toolHeaderName].trim().slice(0, 128)
      : null;

    if (taskPassportPolicy !== null) {
      const passportHeaderName = (taskPassportPolicy.passportHeader || 'x-agent-passport').toLowerCase();
      const rawPassportHeader = typeof req.headers[passportHeaderName] === 'string' ? req.headers[passportHeaderName].trim() : '';
      if (!rawPassportHeader || rawPassportHeader.length > 16384) {
        return ap(createProblemDetails({
          status: 403,
          errorCode: 'TASK_PASSPORT_REQUIRED',
          title: 'Signed task passport required',
          detail: `Present a valid signed task passport in the "${passportHeaderName}" header.`,
        }));
      }
      let parsedPassport;
      try {
        const decoded = rawPassportHeader.startsWith('{')
          ? rawPassportHeader
          : Buffer.from(rawPassportHeader, 'base64url').toString('utf8');
        parsedPassport = JSON.parse(decoded);
      } catch {
        return ap(createProblemDetails({
          status: 400,
          errorCode: 'PASSPORT_MALFORMED',
          title: 'Task passport header could not be parsed',
          detail: 'Task passport header must contain base64url-encoded or raw JSON.',
        }));
      }
      if (taskPassportPolicy.requireToolHeader && !declaredTool) {
        return ap(createProblemDetails({
          status: 403,
          errorCode: 'TASK_TOOL_HEADER_REQUIRED',
          title: 'Explicit x-agent-tool header required',
          detail: 'Present the declared tool name in the "x-agent-tool" header when requireToolHeader is enabled.',
        }));
      }
      const nowFn = typeof taskPassportPolicy.now === 'function' ? taskPassportPolicy.now : () => Date.now();
      const resourceToCheck = taskPassportPolicy.resource ?? `${pinnedTarget.origin}${reqUrl.pathname}`;
      const passportResult = validateTaskPassport(parsedPassport, {
        tool: declaredTool,
        resource: resourceToCheck,
        issuer: taskPassportPolicy.issuer ?? null,
        publicKey: taskPassportPolicy.publicKey,
        now: nowFn(),
        forbidWildcard: taskPassportPolicy.forbidWildcard !== false,
        action: method,
      });
      if (!passportResult.ok) {
        return ap(passportResult.problem);
      }
    }

    if (delegationPolicy !== null) {
      const delHeaderName = (delegationPolicy.headerName || 'agent-delegation').toLowerCase();
      const rawDel = typeof req.headers[delHeaderName] === 'string' ? req.headers[delHeaderName].trim() : '';
      if (!rawDel) {
        return ap(createProblemDetails({
          status: 403,
          errorCode: 'DELEGATION_HEADER_REQUIRED',
          title: 'Agent-Delegation header required',
          detail: `Present an attenuated delegation chain in the "${delHeaderName}" header.`,
        }));
      }
      const nowFn = typeof delegationPolicy.now === 'function' ? delegationPolicy.now : () => Date.now();
      const delResult = verifyAgentDelegationHeader(rawDel, {
        trustedKeys: delegationPolicy.trustedKeys,
        maxDepth: delegationPolicy.maxDepth ?? 4,
        now: nowFn(),
        requiredScope: delegationPolicy.requiredScope ?? null,
        requiredAudience: delegationPolicy.requiredAudience ?? pinnedTarget.origin,
        forbidWildcard: delegationPolicy.forbidWildcard !== false,
      });
      if (!delResult.ok) {
        return ap(delResult.problem);
      }
    }

    if (capabilitySession !== null) {
      // Never trust client-asserted integrity/confidentiality headers from the sandboxed
      // agent. Derive labels only from host-side capabilityContext; without one, fail
      // closed to the strictest taint floor (untrusted / restricted) so any capability
      // requiring elevated integrity or bounded confidentiality denies by default.
      let hostIntegrity = 'untrusted';
      let hostConfidentiality = 'restricted';
      let hostArgs = null;
      if (capabilityContext !== null) {
        let ctx;
        try {
          ctx = await capabilityContext({
            req,
            method,
            path: reqUrl.pathname,
            host: pinnedTarget.host,
            tool: declaredTool,
          });
        } catch {
          return ap(createProblemDetails({
            status: 403,
            errorCode: 'CAPABILITY_CONTEXT_ERROR',
            title: 'Host capability context failed closed',
            detail: 'Host-side capabilityContext callback threw; failing closed.',
          }));
        }
        if (ctx !== null && ctx !== undefined) {
          if (typeof ctx !== 'object' || Array.isArray(ctx)) {
            return ap(createProblemDetails({
              status: 403,
              errorCode: 'CAPABILITY_CONTEXT_ERROR',
              title: 'Host capability context invalid',
              detail: 'Host-side capabilityContext must return an object.',
            }));
          }
          if (ctx.inputIntegrity !== undefined) hostIntegrity = ctx.inputIntegrity;
          if (ctx.dataConfidentiality !== undefined) hostConfidentiality = ctx.dataConfidentiality;
          if (ctx.args !== undefined) hostArgs = ctx.args;
        }
      }
      let capResult;
      try {
        capResult = capabilitySession.evaluate({
          tool: declaredTool,
          method,
          path: reqUrl.pathname,
          host: pinnedTarget.host,
          args: hostArgs,
          inputIntegrity: hostIntegrity,
          dataConfidentiality: hostConfidentiality,
        });
      } catch {
        return ap(createProblemDetails({
          status: 403,
          errorCode: 'CAPABILITY_CONTEXT_ERROR',
          title: 'Invalid capability lattice labels',
          detail: 'Host-side capabilityContext returned an invalid integrity or confidentiality label.',
        }));
      }
      if (!capResult.ok) {
        return ap(capResult.problem);
      }
    }

    if (protocolGate !== null) {
      const actionKey = declaredTool ?? `${method} ${reqUrl.pathname}`;
      let gateResult;
      try {
        gateResult = protocolGate.evaluate(actionKey, {
          tool: declaredTool,
          method,
          path: reqUrl.pathname,
          host: pinnedTarget.host,
        });
      } catch {
        return ap(createProblemDetails({
          status: 403,
          errorCode: 'PROTOCOL_GATE_ERROR',
          title: 'Protocol gate failed closed',
          detail: 'Protocol gate evaluation threw; failing closed.',
        }));
      }
      if (!gateResult.ok) {
        return ap(gateResult.problem);
      }
    }

    let pinnedIp = null;
    if (ssrfGuard) {
      const guard = await guardHostResolution(pinnedTarget.hostname, {
        ...(resolveHost ? { lookupFn: resolveHost } : {}),
        allowLoopback: allowInsecureTargetLocalhost,
      });
      if (!guard.ok) {
        return ap(createProblemDetails({
          status: 403, errorCode: 'UPSTREAM_ADDRESS_BLOCKED', title: 'Upstream address blocked by SSRF guard',
          detail: guard.error
            ? 'Upstream host could not be resolved; failing closed.'
            : `Upstream resolves to a private, loopback, link-local, or metadata address (${guard.blocked.map((b) => b.reason).join(', ')}).`,
        }));
      }
      pinnedIp = guard.addresses[0] ?? null;
      if (!pinnedIp || !isIP(pinnedIp)) {
        return ap(createProblemDetails({
          status: 403, errorCode: 'UPSTREAM_ADDRESS_BLOCKED', title: 'Upstream address blocked by SSRF guard',
          detail: 'Upstream host resolved to no dialable IP address; failing closed.',
        }));
      }
    }

    // Deadline starts BEFORE credential acquisition. AbortSignal is also
    // supplied to brokers that support cancellation; non-cooperative work is
    // not awaited after the deadline, and cannot trigger an upstream request.
    const ac = new AbortController();
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      ac.abort();
    }, timeoutMs);
    const abortOnDisconnect = () => ac.abort();
    res.once('close', abortOnDisconnect);
    try {
      let secretToken;
      try {
        const aborted = new Promise((_, reject) => {
          ac.signal.addEventListener('abort', () => reject(new Error('aborted')), { once: true });
        });
        secretToken = await Promise.race([
          Promise.resolve().then(() => getToken({ signal: ac.signal })),
          aborted,
        ]);
        if (typeof secretToken !== 'string' || !TOKEN_RE.test(secretToken)) throw new Error('invalid credential');
      } catch {
        if (ac.signal.aborted) throw new Error('aborted');
        return ap(createProblemDetails({
          status: 503, errorCode: 'CREDENTIAL_UNAVAILABLE',
          title: 'Host credential broker unavailable',
          detail: 'Proxy failed closed because no valid credential could be sourced.',
          retryable: false,
        }));
      }
      const forwardHeaders = {
        accept: 'application/json',
        'accept-encoding': 'identity',
      };
      const connectionTokens = new Set(String(req.headers.connection || '').toLowerCase()
        .split(',').map((s) => s.trim()));
      for (const [k, v] of Object.entries(req.headers)) {
        const lower = k.toLowerCase();
        if (!ALLOWED_REQ_HEADERS.has(lower) || connectionTokens.has(lower) || v === undefined) continue;
        const rawValue = Array.isArray(v) ? v.join(', ') : v;
        if (!safeRequestHeader(lower, rawValue)) continue;
        forwardHeaders[lower] = (lower === 'if-none-match' || lower === 'if-modified-since')
          ? rawValue.trim() : rawValue;
      }
      if (pinnedUserAgent !== null) forwardHeaders['user-agent'] = pinnedUserAgent;
      if (correlationIds) forwardHeaders['x-request-id'] = requestId;
      forwardHeaders.authorization = `Bearer ${secretToken}`;
      const upstreamRes = ssrfGuard
        ? await dialPinnedUpstream({ reqUrl, pinnedIp, method, headers: forwardHeaders, signal: ac.signal })
        : await fetch(reqUrl.toString(), {
          method,
          headers: forwardHeaders,
          redirect: 'manual', // Never auto-follow 3xx redirects with injected credentials
          signal: ac.signal,
        });

      // RFC 9110: 304 Not Modified is a conditional response, not a redirect. Both 204
      // No Content and 304 Not Modified have no body and must not carry Content-Length.
      const isNotModified = upstreamRes.status === 304;
      const isNoBodyStatus = isNotModified || upstreamRes.status === 204;
      if (upstreamRes.status >= 300 && upstreamRes.status < 400 && !isNotModified) {
        if (upstreamRes.body) void upstreamRes.body.cancel().catch(() => {});
        return ap(createProblemDetails({
          status: 502,
          errorCode: 'UPSTREAM_REDIRECT_BLOCKED',
          title: 'Upstream redirect blocked by credential proxy',
          detail: `Proxy refused upstream ${upstreamRes.status} redirect to prevent credential leakage.`,
          retryable: false,
        }));
      }

      const declaredLenHeader = upstreamRes.headers.get('content-length');
      const declaredLen = declaredLenHeader && /^\d+$/.test(declaredLenHeader.trim())
        ? Number(declaredLenHeader.trim())
        : null;
      if (method !== 'HEAD' && !isNoBodyStatus && declaredLen !== null && declaredLen > maxResponseBytes) {
        if (upstreamRes.body) void upstreamRes.body.cancel().catch(() => {});
        return ap(createProblemDetails({
          status: 413,
          errorCode: 'RESULT_TOO_LARGE',
          title: 'Upstream response exceeded proxy byte cap',
          detail: `Declared response size ${declaredLen} bytes exceeded limit ${maxResponseBytes} bytes.`,
        }));
      }

      let rawBuf = Buffer.alloc(0);
      if (method !== 'HEAD' && !isNoBodyStatus) {
        const readRes = await readBoundedBody(upstreamRes.body, maxResponseBytes, ac);
        if (!readRes.ok && readRes.oversized) {
          return ap(createProblemDetails({
            status: 413,
            errorCode: 'RESULT_TOO_LARGE',
            title: 'Upstream response exceeded proxy byte cap',
            detail: `Streamed response exceeded limit ${maxResponseBytes} bytes.`,
          }));
        }
        rawBuf = readRes.buffer;
      } else if (upstreamRes.body) {
        void upstreamRes.body.cancel().catch(() => {});
      }

      const contentType = upstreamRes.headers.get('content-type') || '';
      let outBuf = rawBuf;
      let secretRedactions = 0;
      let strippedInvisible = 0;
      if (method !== 'HEAD' && rawBuf.length > 0) {
        if (/json|text|xml|javascript|yaml|x-www-form-urlencoded/i.test(contentType)) {
          const textValue = rawBuf.toString('utf8');
          const scrubbed = redactSecrets(textValue, {
            extraSecrets: [secretToken],
            redactEncoded: redactEncodedSecrets,
          });
          let outText = scrubbed.text;
          if (scrubUntrustedResponses) {
            const cleaned = scrubUntrustedText(outText);
            outText = cleaned.cleaned;
            strippedInvisible = cleaned.strippedCount;
          }
          secretRedactions = scrubbed.redactions;
          outBuf = Buffer.from(outText, 'utf8');
        } else {
          // Non-text or missing Content-Type: still scrub raw (and optional encoded) reflected token bytes
          const needles = redactEncodedSecrets ? encodeSecretVariants(secretToken) : [secretToken];
          const scrubbedBuf = scrubBufferLiterals(rawBuf, needles);
          outBuf = scrubbedBuf.buffer;
          secretRedactions = scrubbedBuf.hits;
        }
      }

      // Redaction can grow the response. Do not bypass the emitted cap.
      if (outBuf.length > maxResponseBytes) {
        return ap(createProblemDetails({
          status: 413, errorCode: 'RESULT_TOO_LARGE',
          title: 'Redacted response exceeded proxy byte cap',
        }));
      }
      const outHeaders = { 'cache-control': 'no-store', 'x-content-type-options': 'nosniff',
        'content-security-policy': "default-src 'none'; sandbox" };
      const responseConnectionTokens = new Set(String(upstreamRes.headers.get('connection') || '')
        .toLowerCase().split(',').map((s) => s.trim()));
      for (const [k, v] of upstreamRes.headers.entries()) {
        const lower = k.toLowerCase();
        const correlationHeader = correlationIds && lower === 'x-request-id' && CORRELATION_ID_RE.test(v);
        if ((!ALLOWED_RES_HEADERS.has(lower) && !correlationHeader) || responseConnectionTokens.has(lower) ||
            !safeResponseHeader(lower, v, secretToken, { redactEncoded: redactEncodedSecrets })) continue;
        outHeaders[lower] = v;
      }
      if (correlationIds && outHeaders['x-request-id'] === undefined) outHeaders['x-request-id'] = requestId;
      if (isNoBodyStatus) {
        // 204/304 are headers-only; no message body and no Content-Length (RFC 9110 §8.6).
      } else if (method === 'HEAD') {
        if (Number.isSafeInteger(declaredLen)) outHeaders['content-length'] = String(declaredLen);
      } else {
        outHeaders['content-length'] = String(outBuf.length);
      }

      res.writeHead(upstreamRes.status, outHeaders);
      res.end(method === 'HEAD' || isNoBodyStatus ? undefined : outBuf);
      emitAudit({
        status: upstreamRes.status, errorCode: null,
        bytesReturned: method === 'HEAD' || isNoBodyStatus ? 0 : outBuf.length,
        secretRedactions: secretRedactions + strippedInvisible, outcome: 'allowed',
      });
    } catch (err) {
      const isTimeout = timedOut || (err && err.name === 'TimeoutError');
      return ap(createProblemDetails({
        status: isTimeout ? 504 : 502,
        errorCode: isTimeout ? 'UPSTREAM_TIMEOUT' : 'UPSTREAM_UNREACHABLE',
        title: isTimeout ? 'Upstream request timed out' : 'Upstream request failed',
        detail: isTimeout
          ? 'Upstream did not complete response before proxy timeout.'
          : 'Proxy could not complete request to pinned upstream.',
        retryable: true,
      }));
    } finally {
      clearTimeout(timer);
      res.off('close', abortOnDisconnect);
    }
  }

  const server = http.createServer({ requestTimeout: timeoutMs, headersTimeout: timeoutMs,
    maxHeaderSize: 8192, connectionsCheckingInterval: 1000 }, (req, res) => {
    handleRequest(req, res).catch(() => {
      sendProblem(res, createProblemDetails({
        status: 500,
        errorCode: 'PROXY_INTERNAL_ERROR',
        title: 'Proxy internal error',
        detail: 'Unexpected proxy failure.',
      }));
    });
  });

  server.on('checkContinue', (req, res) => sendProblem(res, createProblemDetails({
    status: 400, errorCode: 'REQUEST_BODY_FORBIDDEN', title: 'Request body forbidden',
  }), { Connection: 'close' }));
  server.on('connect', (_req, socket) => socket.destroy());
  server.on('upgrade', (_req, socket) => socket.destroy());

  return {
    server,
    listen(listenTarget = { host: '127.0.0.1', port: 0 }, listenOptions = {}) {
      return new Promise((resolve, reject) => {
        if (typeof listenTarget === 'string' &&
            !(listenTarget.startsWith('/') || listenTarget.startsWith('\\\\.\\pipe\\'))) {
          return reject(new RangeError('Local socket path required'));
        }
        if (typeof listenTarget !== 'string') {
          const host = listenTarget?.host ?? '127.0.0.1';
          const port = listenTarget?.port ?? 0;
          if (typeof host !== 'string' || !LOOPBACK_HOSTS.has(host.toLowerCase()) ||
              !Number.isInteger(port) || port < 0 || port > 65535) {
            return reject(new RangeError('Loopback listen address and valid port required'));
          }
        }
        // B1 opt-in UDS permission hardening: only when socketMode is supplied.
        // Existing callers (no option) keep the previous Node.js listen behavior.
        const socketMode = listenOptions?.socketMode ?? null;
        if (typeof listenTarget === 'string' && socketMode !== null) {
          if (!Number.isInteger(socketMode) || socketMode < 0o400 || socketMode > 0o770 || (socketMode & 0o007) !== 0) {
            return reject(new RangeError('socketMode must grant no world access (e.g. 0o600 or 0o660)'));
          }
          listenHardenedUnixSocket(server, listenTarget, { mode: socketMode }).then(resolve, reject);
          return;
        }
        server.once('error', reject);
        if (typeof listenTarget === 'string') {
          server.listen(listenTarget, () => {
            server.off('error', reject);
            resolve({ path: listenTarget });
          });
        } else {
          const host = (listenTarget.host ?? '127.0.0.1').toLowerCase();
          const port = listenTarget.port ?? 0;
          server.listen(port, host === 'localhost' ? '127.0.0.1' : host, () => {
            server.off('error', reject);
            resolve(server.address());
          });
        }
      });
    },
    mediatedAuditStats() {
      return {
        tracking: completenessActive,
        count: mediatedSeq,
        head_seq: mediatedSeq > 0 ? mediatedSeq : null,
        head_hash: mediatedHeadHash,
      };
    },
    sealCompletenessReceipt({ sessionId = 'proxy', privateKey = null, keyId = null, now = Date.now() } = {}) {
      if (!completenessActive) {
        throw new RangeError('Completeness tracking is disabled; pass trackCompleteness: true or actionReceiptSigner.');
      }
      const key = privateKey ?? validatedReceiptKey;
      if (!key) {
        throw new TypeError('privateKey is required (or configure actionReceiptSigner.privateKey).');
      }
      return signCompletenessReceipt({
        sessionId,
        totalEntries: mediatedSeq,
        headSeq: mediatedSeq > 0 ? mediatedSeq : null,
        headHash: mediatedHeadHash,
        privateKey: key,
        keyId: keyId ?? actionReceiptSigner?.keyId ?? 'proxy-mediator',
        now,
      });
    },
    close() {
      return new Promise((resolve, reject) => {
        if (typeof server.closeIdleConnections === 'function') {
          server.closeIdleConnections();
        }
        server.close((err) => (err ? reject(err) : resolve()));
      });
    },
  };
}
