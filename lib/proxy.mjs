// Tier-1 Local Credential-Injecting Proxy for Sandboxed AI Agents.
// Runs OUTSIDE the agent sandbox (loopback, Unix Domain Socket, or Windows Named Pipe):
// 1) Pins upstream origin (scheme + host + port) and blocks raw/encoded path traversals
// 2) Enforces GET/HEAD only + allowed path prefixes and forwards a closed header allowlist
// 3) Strips client-supplied Authorization/Cookie headers and injects host-held Bearer token
// 4) Blocks 3xx upstream redirects (redirect: 'manual' -> 502) so credentials never follow redirects
// 5) Forces identity encoding, enforces streaming maxResponseBytes, and scrubs secrets across all responses

import http from 'node:http';
import { createProblemDetails, PROBLEM_CONTENT_TYPE } from './errors.mjs';
import { redactSecrets } from './scrubber.mjs';
import { validateEndpointUrl } from './transport.mjs';

const ALLOWED_METHODS = new Set(['GET', 'HEAD']);
// Do not forward arbitrary caller headers: routing, method overrides and custom auth
// names vary by framework. Only content negotiation is delegated.
const ALLOWED_REQ_HEADERS = new Set(['accept', 'accept-language']);
const ALLOWED_RES_HEADERS = new Set([
  'content-type', 'content-language', 'retry-after', 'ratelimit', 'ratelimit-policy',
]);
// Narrow draft-12 subset, limited to a single named policy and bounded numeric
// fields. Partition identifiers (including base64 bytes) are never passed on.
const RATE_LIMIT_RE = /^"[A-Za-z0-9._:/-]{1,64}";a=[0-9]{1,15};w=[0-9]{1,15}(?:;c=[1-9][0-9]{0,14})?$/;
const RATE_POLICY_RE = /^"[A-Za-z0-9._:/-]{1,64}";q=[1-9][0-9]{0,14};w=[1-9][0-9]{0,14}$/;
const RETRY_AFTER_RE = /^(?:[0-9]{1,15}|(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun), [0-9]{2} (?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) [0-9]{4} [0-9]{2}:[0-9]{2}:[0-9]{2} GMT)$/;
function safeResponseHeader(name, value, secretToken) {
  if (value.length > 512 || redactSecrets(value, { extraSecrets: [secretToken] }).text !== value) {
    return false;
  }
  if (name === 'ratelimit') return RATE_LIMIT_RE.test(value);
  if (name === 'ratelimit-policy') return RATE_POLICY_RE.test(value);
  if (name === 'retry-after') return RETRY_AFTER_RE.test(value);
  return true;
}
const LOOPBACK_HOSTS = new Set(['127.0.0.1', '::1', 'localhost']);
const LOCAL_ADDRESS = /^(?:127\.0\.0\.1|::1|::ffff:127\.0\.0\.1)$/;
const LOCAL_HOST_HEADER = /^(?:127\.0\.0\.1|localhost|\[::1\])(?::[0-9]{1,5})?$/i;
const TOKEN_RE = /^[A-Za-z0-9._~+/-]{8,4096}={0,2}$/;
const MAX_RESPONSE_BYTES = 64 * 1024 * 1024;
const MAX_TIMEOUT_MS = 120_000;

const FORBIDDEN_RAW_PATH_RE = /(?:\.\.|\\|[\u0000-\u001F\u007F]|%(?:2f|5c|00|25|2e)|%(?![0-9a-fA-F]{2}))/i;

function scrubBufferLiteral(buf, secretToken) {
  const needle = Buffer.from(secretToken, 'utf8');
  if (needle.length === 0 || buf.indexOf(needle) === -1) return buf;
  const repl = Buffer.from('[REDACTED]', 'utf8');
  const parts = [];
  let start = 0;
  while (start < buf.length) {
    const idx = buf.indexOf(needle, start);
    if (idx === -1) {
      parts.push(buf.subarray(start));
      break;
    }
    if (idx > start) parts.push(buf.subarray(start, idx));
    parts.push(repl);
    start = idx + needle.length;
  }
  return Buffer.concat(parts);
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
    // A named socket has no remoteAddress. TCP must be loopback; reject
    // browser-origin requests and non-local Host (including DNS rebinding).
    if ((req.socket.remoteAddress && !LOCAL_ADDRESS.test(req.socket.remoteAddress)) ||
        (req.headers.host && !LOCAL_HOST_HEADER.test(req.headers.host)) ||
        req.headers.origin !== undefined ||
        req.headers['sec-fetch-site'] !== undefined) {
      return sendProblem(res, createProblemDetails({
        status: 403, errorCode: 'LOCAL_REQUEST_REQUIRED', title: 'Local client required',
      }));
    }
    if (req.headers['transfer-encoding'] !== undefined ||
        (req.headers['content-length'] !== undefined && req.headers['content-length'] !== '0')) {
      return sendProblem(res, createProblemDetails({
        status: 400, errorCode: 'REQUEST_BODY_FORBIDDEN', title: 'Request body forbidden',
      }), { Connection: 'close' });
    }
    const method = (req.method || 'GET').toUpperCase();
    if (!ALLOWED_METHODS.has(method)) {
      return sendProblem(
        res,
        createProblemDetails({
          status: 405,
          errorCode: 'METHOD_NOT_ALLOWED',
          title: 'Only GET and HEAD are allowed',
          detail: 'Proxy blocked non-read-only method.',
        }),
        { Allow: 'GET, HEAD' },
      );
    }

    const rawReqUrl = typeof req.url === 'string' ? req.url : '';
    if (!rawReqUrl.startsWith('/') || rawReqUrl.startsWith('//') || rawReqUrl.includes('#') || /[\u0000-\u001F\u007F\\]/.test(rawReqUrl)) {
      return sendProblem(res, createProblemDetails({
        status: 403,
        errorCode: 'UPSTREAM_PATH_DENIED',
        title: 'Request path rejected',
        detail: 'Proxy requires an origin-form path starting with a single "/".',
      }));
    }

    const qIdx = rawReqUrl.indexOf('?');
    const rawPath = qIdx === -1 ? rawReqUrl : rawReqUrl.slice(0, qIdx);
    if (FORBIDDEN_RAW_PATH_RE.test(rawPath) || rawPath.split('/').includes('.')) {
      return sendProblem(res, createProblemDetails({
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
      return sendProblem(res, createProblemDetails({
        status: 400,
        errorCode: 'INVALID_REQUEST_PATH',
        title: 'Invalid percent-encoding in request path',
        detail: 'Request path could not be percent-decoded.',
      }));
    }
    if (decodedPath.includes('..') || decodedPath.includes('\\') || /[\u0000-\u001F\u007F]/.test(decodedPath)) {
      return sendProblem(res, createProblemDetails({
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
      return sendProblem(res, createProblemDetails({
        status: 400,
        errorCode: 'INVALID_REQUEST_PATH',
        title: 'Invalid request path',
        detail: 'Request URL could not be normalized.',
      }));
    }

    if (reqUrl.origin !== pinnedTarget.origin || reqUrl.pathname.includes('..')) {
      return sendProblem(res, createProblemDetails({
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
      return sendProblem(res, createProblemDetails({
        status: 403,
        errorCode: 'PATH_PREFIX_DENIED',
        title: 'Path outside read-only prefix allowlist',
        detail: 'Request path is not permitted by proxy allowlist.',
      }));
    }

    for (const [k] of reqUrl.searchParams) {
      if (/^(api_key|apikey|token|access_token|secret|key|auth|bearer)$/i.test(k)) {
        return sendProblem(res, createProblemDetails({
          status: 400,
          errorCode: 'QUERY_TOKEN_FORBIDDEN',
          title: 'Credential query parameter forbidden',
          detail: `Proxy blocked forbidden query parameter "${k}".`,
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
        return sendProblem(res, createProblemDetails({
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
        forwardHeaders[lower] = Array.isArray(v) ? v.join(', ') : v;
      }
      forwardHeaders.authorization = `Bearer ${secretToken}`;
      const upstreamRes = await fetch(reqUrl.toString(), {
        method,
        headers: forwardHeaders,
        redirect: 'manual', // Never auto-follow 3xx redirects with injected credentials
        signal: ac.signal,
      });

      if (upstreamRes.status >= 300 && upstreamRes.status < 400) {
        if (upstreamRes.body) void upstreamRes.body.cancel().catch(() => {});
        return sendProblem(res, createProblemDetails({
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
      if (method !== 'HEAD' && declaredLen !== null && declaredLen > maxResponseBytes) {
        if (upstreamRes.body) void upstreamRes.body.cancel().catch(() => {});
        return sendProblem(res, createProblemDetails({
          status: 413,
          errorCode: 'RESULT_TOO_LARGE',
          title: 'Upstream response exceeded proxy byte cap',
          detail: `Declared response size ${declaredLen} bytes exceeded limit ${maxResponseBytes} bytes.`,
        }));
      }

      let rawBuf = Buffer.alloc(0);
      if (method !== 'HEAD') {
        const readRes = await readBoundedBody(upstreamRes.body, maxResponseBytes, ac);
        if (!readRes.ok && readRes.oversized) {
          return sendProblem(res, createProblemDetails({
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
      if (method !== 'HEAD' && rawBuf.length > 0) {
        if (/json|text|xml|javascript|yaml|x-www-form-urlencoded/i.test(contentType)) {
          const scrubbed = redactSecrets(rawBuf.toString('utf8').replaceAll(secretToken, '[REDACTED]'));
          outBuf = Buffer.from(scrubbed.text, 'utf8');
        } else {
          // Non-text or missing Content-Type: still scrub any raw reflected token bytes
          outBuf = scrubBufferLiteral(rawBuf, secretToken);
        }
      }

      // Redaction can grow the response. Do not bypass the emitted cap.
      if (outBuf.length > maxResponseBytes) {
        return sendProblem(res, createProblemDetails({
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
        if (!ALLOWED_RES_HEADERS.has(lower) || responseConnectionTokens.has(lower) ||
            !safeResponseHeader(lower, v, secretToken)) continue;
        outHeaders[lower] = v;
      }
      if (method === 'HEAD') {
        if (Number.isSafeInteger(declaredLen)) outHeaders['content-length'] = String(declaredLen);
      } else {
        outHeaders['content-length'] = String(outBuf.length);
      }

      res.writeHead(upstreamRes.status, outHeaders);
      res.end(method === 'HEAD' ? undefined : outBuf);
    } catch (err) {
      const isTimeout = timedOut || (err && err.name === 'TimeoutError');
      return sendProblem(res, createProblemDetails({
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
    listen(listenTarget = { host: '127.0.0.1', port: 0 }) {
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
