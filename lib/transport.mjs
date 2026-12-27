// RFC 10095 (BCP 249) & RFC 9700 (BCP 240) transport, URL, CLI flag, and identifier guards.
// Plus opt-in SSRF address helpers, RFC 9728 WWW-Authenticate parsing and RFC 8707 resource indicators.

import { lookup as dnsLookup } from 'node:dns/promises';
import { isIP } from 'node:net';
import { CliError, EXIT_CODES, createProblemDetails } from './errors.mjs';

const FORBIDDEN_QUERY_PARAMS = new Set([
  'api_key',
  'apikey',
  'token',
  'access_token',
  'auth',
  'key',
  'secret',
  'bearer',
]);

const FORBIDDEN_CLI_FLAGS = new Set([
  '--api-key',
  '--apikey',
  '--token',
  '--access-token',
  '--bearer',
  '--secret',
  '--password',
]);

const LOCALHOST_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]', '::1']);
const SAFE_METHODS = new Set(['GET', 'HEAD']);

export function validateEndpointUrl(
  rawUrl,
  { allowedHosts = null, allowInsecureLocalhost = false } = {},
) {
  let url;
  try {
    url = new URL(String(rawUrl));
  } catch {
    throw new CliError(createProblemDetails({
      status: 400,
      errorCode: 'INVALID_ENDPOINT_URL',
      title: 'Invalid endpoint URL',
      detail: `Endpoint URL could not be parsed: ${String(rawUrl)}`,
      exitCode: EXIT_CODES.CONFIG,
    }));
  }

  if (url.username || url.password) {
    throw new CliError(createProblemDetails({
      status: 400,
      errorCode: 'URL_USERINFO_FORBIDDEN',
      title: 'Credentials in URL are forbidden',
      detail: 'URLs containing username/password userinfo violate RFC 9700 / RFC 10095.',
      exitCode: EXIT_CODES.CONFIG,
    }));
  }

  const hostLower = url.hostname.toLowerCase();
  if (url.protocol !== 'https:') {
    const isAllowedLocalHttp =
      allowInsecureLocalhost &&
      url.protocol === 'http:' &&
      LOCALHOST_HOSTS.has(hostLower);
    if (!isAllowedLocalHttp) {
      throw new CliError(createProblemDetails({
        status: 400,
        errorCode: 'INSECURE_HTTP_BLOCKED',
        title: 'Plaintext or non-HTTPS scheme blocked',
        detail: `Scheme "${url.protocol}" is blocked by RFC 10095 policy. Use https:// (or pass --allow-insecure-localhost for local development only).`,
        exitCode: EXIT_CODES.CONFIG,
      }));
    }
  }

  for (const [k] of url.searchParams) {
    if (FORBIDDEN_QUERY_PARAMS.has(k.toLowerCase())) {
      throw new CliError(createProblemDetails({
        status: 400,
        errorCode: 'QUERY_TOKEN_FORBIDDEN',
        title: 'Credential query parameter forbidden',
        detail: `Query parameter "${k}" is forbidden by RFC 9700 MUST NOT rules. Pass credentials via Authorization header or Tier-1 proxy.`,
        exitCode: EXIT_CODES.USAGE,
      }));
    }
  }

  if (Array.isArray(allowedHosts) && allowedHosts.length > 0) {
    const normalizedAllowed = new Set(allowedHosts.map((h) => String(h).toLowerCase()));
    if (!normalizedAllowed.has(hostLower)) {
      throw new CliError(createProblemDetails({
        status: 403,
        errorCode: 'ENDPOINT_HOST_NOT_ALLOWED',
        title: 'Endpoint host not in allowlist',
        detail: `Host "${hostLower}" is not in allowedHosts.`,
        exitCode: EXIT_CODES.CONFIG,
      }));
    }
  }

  return url;
}

export function validateResourceId(id, { maxLength = 128, field = 'id' } = {}) {
  if (typeof id !== 'string' || id.length === 0 || id.length > maxLength) {
    throw new CliError(createProblemDetails({
      status: 400,
      errorCode: 'INVALID_ID_CHARS',
      title: `Invalid ${field}`,
      detail: `${field} must be a non-empty string of at most ${maxLength} characters.`,
      exitCode: EXIT_CODES.USAGE,
    }));
  }
  // Reject control chars (<0x20, 0x7F), whitespace, path traversal ('.', '..'), and URL meta chars
  if (/[\u0000-\u0020\u007F/?#%@\\]/.test(id) || id === '.' || id.includes('..')) {
    throw new CliError(createProblemDetails({
      status: 400,
      errorCode: 'INVALID_ID_CHARS',
      title: `Unsafe characters in ${field}`,
      detail: `${field} contains forbidden control, traversal, whitespace, or URL meta characters.`,
      exitCode: EXIT_CODES.USAGE,
    }));
  }
  return id;
}

export function assertNoForbiddenCliFlags(argv) {
  for (const raw of argv) {
    const token = String(raw);
    const flag = token.includes('=') ? token.slice(0, token.indexOf('=')) : token;
    if (FORBIDDEN_CLI_FLAGS.has(flag.toLowerCase())) {
      throw new CliError(createProblemDetails({
        status: 400,
        errorCode: 'FORBIDDEN_API_KEY_FLAG',
        title: 'Passing secrets on CLI command line is forbidden',
        detail: `Flag "${flag}" exposes credentials via OS process tables (/proc, WMI, ps) and shell history. Use a Tier-1 credential-injecting proxy, OS keyring/DPAPI broker, or stdin/fd handoff.`,
        exitCode: EXIT_CODES.USAGE,
      }));
    }
  }
}

function parseIpv4(address) {
  if (isIP(address) !== 4) return null;
  const octets = address.split('.').map(Number);
  return octets.length === 4 && octets.every((n) => Number.isInteger(n) && n >= 0 && n <= 255) ? octets : null;
}

function expandIpv6(address) {
  let text = address.toLowerCase().replace(/^\[|\]$/g, '');
  const zone = text.indexOf('%');
  if (zone !== -1) text = text.slice(0, zone);
  if (isIP(text) !== 6) return null;
  const tail = /(\d+\.\d+\.\d+\.\d+)$/.exec(text);
  let embedded = null;
  if (tail) {
    embedded = parseIpv4(tail[1]);
    if (!embedded) return null;
    text = text.slice(0, tail.index) + `${((embedded[0] << 8) | embedded[1]).toString(16)}:${((embedded[2] << 8) | embedded[3]).toString(16)}`;
  }
  const halves = text.split('::');
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(':').map((h) => parseInt(h, 16)) : [];
  const rest = halves.length === 2 && halves[1] ? halves[1].split(':').map((h) => parseInt(h, 16)) : [];
  if (halves.length === 2) {
    const missing = 8 - (head.length + rest.length);
    if (missing < 1) return null;
    return [...head, ...Array(missing).fill(0), ...rest];
  }
  return head.length === 8 ? head : null;
}

function classifyBlockedIpv4([a, b, c]) {
  if (a === 127) return 'loopback';
  if (a === 0) return 'unspecified';
  if (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)) return 'private';
  if (a === 169 && b === 254) return 'link_local_or_metadata';
  if (a === 100 && b >= 64 && b <= 127) return 'carrier_grade_nat';
  if ((a === 192 && b === 0 && c === 0) || (a === 192 && b === 0 && c === 2) ||
      (a === 198 && (b === 18 || b === 19)) || (a === 198 && b === 51 && c === 100) ||
      (a === 203 && b === 0 && c === 113)) return 'reserved_documentation';
  if (a >= 224) return 'multicast_or_reserved';
  return null;
}

// Returns a reason when the address must not be reached by an opt-in SSRF guard,
// or null for a public unicast address. Loopback is reported separately so a
// caller can explicitly allow local development targets.
export function classifyBlockedIp(address) {
  if (typeof address !== 'string') return 'invalid_address';
  const v4 = parseIpv4(address.trim());
  if (v4) return classifyBlockedIpv4(v4);
  const h = expandIpv6(address.trim());
  if (!h) return 'invalid_address';
  if (h.every((x) => x === 0)) return 'unspecified';
  if (h.slice(0, 7).every((x) => x === 0) && h[7] === 1) return 'loopback';
  if (h.slice(0, 5).every((x) => x === 0) && (h[5] === 0xffff || h[5] === 0)) {
    return classifyBlockedIpv4([h[6] >> 8, h[6] & 0xff, h[7] >> 8, h[7] & 0xff]);
  }
  if ((h[0] & 0xfe00) === 0xfc00) return 'private';
  if ((h[0] & 0xffc0) === 0xfe80) return 'link_local_or_metadata';
  if ((h[0] & 0xff00) === 0xff00) return 'multicast_or_reserved';
  if (h[0] === 0x2001 && h[1] === 0x0db8) return 'reserved_documentation';
  if (h[0] === 0x0100 && h[1] === 0 && h[2] === 0 && h[3] === 0) return 'reserved_documentation';
  if (h[0] === 0x0064 && h[1] === 0xff9b && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0) {
    return classifyBlockedIpv4([h[6] >> 8, h[6] & 0xff, h[7] >> 8, h[7] & 0xff]) ?? 'reserved_documentation';
  }
  if (h[0] === 0x2002) return classifyBlockedIpv4([h[1] >> 8, h[1] & 0xff, h[2] >> 8, h[2] & 0xff]) ?? 'reserved_documentation';
  if (h[0] === 0x2001 && h[1] === 0x0000) return 'reserved_documentation';
  return null;
}

export function isPrivateOrReservedIp(address) {
  return classifyBlockedIp(address) !== null;
}

// Resolves a hostname and checks every returned address. DNS rebinding after
// this check is still possible on a fetch path that re-resolves; callers that
// need connection-level pinning should dial the checked address directly.
export async function guardHostResolution(
  hostname,
  { lookupFn = dnsLookup, allowLoopback = false } = {},
) {
  const host = String(hostname).replace(/^\[|\]$/g, '').toLowerCase();
  if (isIP(host)) {
    const reason = classifyBlockedIp(host);
    if (reason && !(allowLoopback && reason === 'loopback')) return { ok: false, addresses: [], blocked: [{ address: host, reason }] };
    return { ok: true, addresses: [host], blocked: [] };
  }
  let rows;
  try {
    rows = await lookupFn(host, { all: true, verbatim: true });
  } catch {
    return { ok: false, addresses: [], blocked: [], error: 'RESOLUTION_FAILED' };
  }
  const list = Array.isArray(rows) ? rows : [rows];
  const addresses = [];
  const blocked = [];
  for (const row of list) {
    const address = typeof row === 'string' ? row : row?.address;
    if (typeof address !== 'string') continue;
    addresses.push(address);
    const reason = classifyBlockedIp(address);
    if (reason && !(allowLoopback && reason === 'loopback')) blocked.push({ address, reason });
  }
  if (addresses.length === 0) return { ok: false, addresses: [], blocked: [], error: 'RESOLUTION_FAILED' };
  return blocked.length ? { ok: false, addresses, blocked } : { ok: true, addresses, blocked: [] };
}

// RFC 9110 challenge list -> first Bearer challenge (RFC 6750) with RFC 9728
// `resource_metadata`. The metadata URL is adopted only when HTTPS and, when
// allowedHosts is supplied, inside that host allowlist.
export function parseWwwAuthenticate(header, { allowedHosts = null } = {}) {
  if (typeof header !== 'string' || !header.trim()) return null;
  const challenges = [];
  let current = '';
  let inQuote = false;
  for (let i = 0; i < header.length; i++) {
    const ch = header[i];
    if (inQuote) {
      current += ch;
      if (ch === '\\' && i + 1 < header.length) { current += header[++i]; continue; }
      if (ch === '"') inQuote = false;
      continue;
    }
    if (ch === '"') { inQuote = true; current += ch; continue; }
    if (ch === ',') {
      // After a comma, `token=` is another auth-param of the same challenge;
      // a bare token (no `=`) starts the next challenge scheme.
      const rest = header.slice(i + 1).trimStart();
      const next = /^([A-Za-z][A-Za-z0-9!#$%&'*+.^_`|~-]*)\s*(=)?/.exec(rest);
      if (next && !next[2]) {
        challenges.push(current.trim());
        current = '';
        continue;
      }
    }
    current += ch;
  }
  if (current.trim()) challenges.push(current.trim());
  for (const challenge of challenges) {
    const m = /^Bearer(?:\s+(.*))?$/i.exec(challenge);
    if (!m) continue;
    const params = {};
    const paramRe = /([A-Za-z][A-Za-z0-9_-]*)\s*=\s*(?:"((?:[^"\\]|\\.)*)"|([^\s,]+))/g;
    for (const pm of (m[1] || '').matchAll(paramRe)) {
      params[pm[1].toLowerCase()] = (pm[2] ?? pm[3]).replace(/\\(.)/g, '$1');
    }
    const raw = params.resource_metadata;
    if (raw === undefined) return { scheme: 'Bearer', resource_metadata: null, reason: 'RESOURCE_METADATA_ABSENT' };
    let url;
    try { url = new URL(raw); } catch { return { scheme: 'Bearer', resource_metadata: null, reason: 'RESOURCE_METADATA_INVALID' }; }
    if (url.protocol !== 'https:') return { scheme: 'Bearer', resource_metadata: null, reason: 'RESOURCE_METADATA_INSECURE' };
    if (url.username || url.password) return { scheme: 'Bearer', resource_metadata: null, reason: 'RESOURCE_METADATA_USERINFO' };
    if (Array.isArray(allowedHosts) && allowedHosts.length > 0 &&
        !new Set(allowedHosts.map((h) => String(h).toLowerCase())).has(url.hostname.toLowerCase())) {
      return { scheme: 'Bearer', resource_metadata: null, reason: 'RESOURCE_METADATA_HOST_NOT_ALLOWED' };
    }
    return { scheme: 'Bearer', resource_metadata: url.href, reason: null };
  }
  return null;
}

// RFC 8707 resource indicator: absolute HTTPS URI without query or fragment.
export function buildResourceIndicator(audience) {
  let url;
  try { url = new URL(String(audience)); } catch {
    throw new CliError(createProblemDetails({
      status: 400, errorCode: 'INVALID_RESOURCE_INDICATOR', title: 'Invalid resource indicator',
      detail: 'Resource indicator must be an absolute HTTPS URI.', exitCode: EXIT_CODES.USAGE,
    }));
  }
  if (url.protocol !== 'https:' || url.username || url.password) {
    throw new CliError(createProblemDetails({
      status: 400, errorCode: 'INVALID_RESOURCE_INDICATOR', title: 'Invalid resource indicator',
      detail: 'Resource indicator requires HTTPS and must not contain userinfo.', exitCode: EXIT_CODES.USAGE,
    }));
  }
  return `${url.protocol}//${url.host}${url.pathname}`;
}

// Explicit User-Agent default so deployments behind WAF/CDN rules that reject
// a library's default client UA (403/1010) can identify the read CLI. Opt-in:
// buildSafeFetchOptions only adds it when `userAgent` is supplied.
export const DEFAULT_USER_AGENT = 'agent-cli-kit-read-cli/1.0 (+https://github.com/Technoetic/agent-cli-kit)';

export function validateUserAgent(value) {
  if (typeof value !== 'string') throw new TypeError('userAgent must be a string');
  const trimmed = value.trim();
  if (trimmed.length === 0 || Buffer.byteLength(trimmed) > 256 || /[\u0000-\u001f\u007f]/.test(trimmed)) {
    throw new CliError(createProblemDetails({
      status: 400,
      errorCode: 'INVALID_USER_AGENT',
      title: 'Invalid User-Agent header value',
      detail: 'User-Agent must be 1..256 bytes without control characters.',
      exitCode: EXIT_CODES.USAGE,
    }));
  }
  return trimmed;
}

function headerValue(headers, name) {
  if (!headers) return null;
  if (typeof headers.get === 'function') return headers.get(name);
  const lower = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === lower && v !== undefined) return Array.isArray(v) ? v.join(', ') : String(v);
  }
  return null;
}

// RFC 9110 entity-tag: `"opaque"` or `W/"opaque"`, <= 256 bytes, no controls.
export function parseEtagHeader(headers) {
  const raw = headerValue(headers, 'etag');
  if (typeof raw !== 'string') return null;
  const value = raw.trim();
  if (value.length === 0 || Buffer.byteLength(value) > 256 || /[\u0000-\u001f\u007f]/.test(value)) return null;
  if (!/^(?:W\/)?"[\x21\x23-\x7e]*"$/.test(value)) return null;
  return value;
}

// Build opt-in conditional request headers (RFC 9110 If-None-Match /
// If-Modified-Since). Invalid values fail loudly instead of being dropped.
export function buildConditionalHeaders({ etag = null, lastModified = null } = {}) {
  const out = {};
  if (etag !== null && etag !== undefined) {
    const valid = parseEtagHeader({ get: (name) => (name.toLowerCase() === 'etag' ? etag : null) });
    if (!valid || valid !== String(etag).trim()) throw new RangeError('invalid ETag value');
    out['If-None-Match'] = valid;
  }
  if (lastModified !== null && lastModified !== undefined) {
    if (typeof lastModified !== 'string' || lastModified.trim().length === 0 || Buffer.byteLength(lastModified) > 64 || /[\u0000-\u001f\u007f]/.test(lastModified)) {
      throw new RangeError('invalid Last-Modified value');
    }
    out['If-Modified-Since'] = lastModified.trim();
  }
  return out;
}

// Bounded in-memory ETag cache (oldest entry evicted first). One-shot CLIs can
// persist the same entries in a file via read-result `--cache-file`.
export function createEtagCache({ maxEntries = 64 } = {}) {
  if (!Number.isInteger(maxEntries) || maxEntries < 1 || maxEntries > 1024) throw new RangeError('maxEntries must be 1..1024');
  const entries = new Map();
  const validKey = (key) => typeof key === 'string' && key.length > 0 && key.length <= 2048;
  return {
    get(key) {
      if (!validKey(key) || !entries.has(key)) return null;
      const entry = entries.get(key);
      entries.delete(key);
      entries.set(key, entry);
      return { ...entry };
    },
    set(key, entry) {
      if (!validKey(key)) throw new TypeError('cache key must be a 1..2048 character string');
      if (!entry || typeof entry !== 'object' || Array.isArray(entry)) throw new TypeError('cache entry must be an object');
      const etag = entry.etag === undefined || entry.etag === null ? null : parseEtagHeader({ get: (name) => (name.toLowerCase() === 'etag' ? entry.etag : null) });
      const lastModified = typeof entry.lastModified === 'string' && entry.lastModified.length <= 64 && !/[\u0000-\u001f\u007f]/.test(entry.lastModified) ? entry.lastModified : null;
      if (etag === null && lastModified === null) throw new TypeError('cache entry needs a valid etag or lastModified');
      if (entries.has(key)) entries.delete(key);
      entries.set(key, { ...entry, etag, lastModified });
      while (entries.size > maxEntries) entries.delete(entries.keys().next().value);
      return { ...entries.get(key) };
    },
    delete(key) { return entries.delete(key); },
    clear() { entries.clear(); },
    size() { return entries.size; },
    headersFor(key) {
      const entry = this.get(key);
      if (!entry) return {};
      return buildConditionalHeaders({ etag: entry.etag, lastModified: entry.lastModified });
    },
  };
}

export function buildSafeFetchOptions({ method = 'GET', headers = {}, signal = undefined, userAgent = null } = {}) {
  const upper = String(method).toUpperCase();
  if (!SAFE_METHODS.has(upper)) {
    throw new CliError(createProblemDetails({
      status: 405,
      errorCode: 'METHOD_NOT_ALLOWED',
      title: 'Mutating HTTP method blocked',
      detail: `Read-only agent client allows only GET and HEAD; rejected "${upper}".`,
      exitCode: EXIT_CODES.NOPERM,
    }));
  }
  const finalHeaders = {
    Accept: 'application/json',
    ...headers,
  };
  if (userAgent !== null && userAgent !== undefined) {
    const ua = validateUserAgent(userAgent);
    const alreadySet = Object.keys(finalHeaders).some((k) => k.toLowerCase() === 'user-agent');
    if (!alreadySet) finalHeaders['User-Agent'] = ua;
  }
  return {
    method: upper,
    redirect: 'error', // RFC 10095 / RFC 9700: never follow 3xx redirects with credentials
    headers: finalHeaders,
    ...(signal ? { signal } : {}),
  };
}
