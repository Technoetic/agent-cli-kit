// RFC 10095 (BCP 249) & RFC 9700 (BCP 240) transport, URL, CLI flag, and identifier guards.
// Plus opt-in SSRF address helpers, RFC 9728 WWW-Authenticate parsing and RFC 8707 resource indicators.

import fs from 'node:fs';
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

// Detect non-canonical IPv4 spellings (octal 0177.0.0.1, hex 0x7f000001, decimal integer
// 2130706433, shortened 127.1) that bypass naive string allowlists (sandbox-conformance).
function isNonCanonicalIpv4Host(rawHost) {
  if (typeof rawHost !== 'string' || rawHost.length === 0) return false;
  const cleaned = rawHost.trim().replace(/\.$/, '');
  if (!cleaned || cleaned.startsWith('[') || cleaned.includes(':')) return false;
  const parts = cleaned.split('.');
  if (parts.length < 1 || parts.length > 4) return false;
  let hasNumericPrefix = false;
  for (const part of parts) {
    if (!part) return false;
    if (/^0x[0-9a-f]+$/i.test(part) || /^0[0-7]+$/.test(part) || /^\d+$/.test(part)) {
      hasNumericPrefix = true;
    } else {
      return false;
    }
  }
  if (!hasNumericPrefix) return false;
  // Canonical dotted-quad IPv4 has 4 decimal segments without leading zeros (e.g. "0" or "127").
  const isCanonical = parts.length === 4 && parts.every((p) => /^(?:0|[1-9]\d{0,2})$/.test(p) && Number(p) <= 255);
  return !isCanonical;
}

function extractRawUrlHost(rawUrl) {
  const m = /^[A-Za-z][A-Za-z0-9+.-]*:\/\/([^/?#\\]*)/.exec(String(rawUrl).trim());
  if (!m) return null;
  let authority = m[1];
  const at = authority.lastIndexOf('@');
  if (at !== -1) authority = authority.slice(at + 1);
  if (authority.startsWith('[')) {
    const end = authority.indexOf(']');
    return end === -1 ? authority : authority.slice(0, end + 1);
  }
  const colon = authority.indexOf(':');
  return colon === -1 ? authority : authority.slice(0, colon);
}

export function validateEndpointUrl(
  rawUrl,
  { allowedHosts = null, allowInsecureLocalhost = false } = {},
) {
  const rawStr = String(rawUrl).trim();
  let url;
  try {
    url = new URL(rawStr);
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

  const rawHost = extractRawUrlHost(rawStr);
  const rawIpv4Mismatch = isIP(url.hostname) === 4 && (!rawHost || rawHost.replace(/\.$/, '') !== url.hostname);
  if ((rawHost && isNonCanonicalIpv4Host(rawHost)) || rawIpv4Mismatch) {
    throw new CliError(createProblemDetails({
      status: 400,
      errorCode: 'NON_CANONICAL_IP_HOST',
      title: 'Non-canonical IP host spelling blocked',
      detail: `Endpoint host "${rawHost ?? url.hostname}" uses an obfuscated/non-canonical IPv4 spelling (octal, hex, integer, or shortened form).`,
      exitCode: EXIT_CODES.CONFIG,
    }));
  }

  if ((url.protocol === 'http:' || url.protocol === 'https:') &&
      (/[\u0000-\u001f\u007f\\]/.test(rawStr) || !/^[A-Za-z][A-Za-z0-9+.-]*:\/\//.test(rawStr))) {
    throw new CliError(createProblemDetails({
      status: 400,
      errorCode: 'INVALID_ENDPOINT_URL',
      title: 'Invalid endpoint URL',
      detail: 'HTTP(S) endpoint URL must use canonical scheme://authority syntax without backslashes or control characters.',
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
  const trimmed = address.trim();
  if (isNonCanonicalIpv4Host(trimmed)) return 'non_canonical_ip';
  const v4 = parseIpv4(trimmed);
  if (v4) return classifyBlockedIpv4(v4);
  const h = expandIpv6(trimmed);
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
  if (h[0] === 0x3fff && (h[1] & 0xf000) === 0) return 'reserved_documentation';
  if (h[0] === 0x0100 && h[1] === 0 && h[2] === 0 && h[3] === 0) return 'reserved_documentation';
  if (h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0xffff && h[5] === 0) {
    return classifyBlockedIpv4([h[6] >> 8, h[6] & 0xff, h[7] >> 8, h[7] & 0xff]) ?? 'reserved_documentation';
  }
  if (h[0] === 0x0064 && h[1] === 0xff9b && h[2] === 0x0001) return 'private';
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
  if (isNonCanonicalIpv4Host(host)) {
    return { ok: false, addresses: [], blocked: [{ address: host, reason: 'non_canonical_ip' }] };
  }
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

// A8 / C45 shared lexical path normalization rule: detect a bare `..` segment,
// percent-encoded `%2e%2e`, mixed separators (`..\\`), NUL bytes, or a drive
// prefix BEFORE any allowlist/prefix check (CVE-2026-25871: cli-mcp-server
// ALLOWED_DIR bypass because a bare `..` operand was never classified as a path).
export function analyzeLexicalPath(rawPath) {
  const reasons = [];
  if (typeof rawPath !== 'string') return { traversal: false, reasons: ['not_a_string'], decoded: null, value: null };
  if (rawPath.includes('\0') || /[\u0000-\u001f\u007f]/.test(rawPath)) reasons.push('control_character');
  let value = rawPath;
  try {
    for (let i = 0; i < 3; i++) {
      const next = decodeURIComponent(value);
      if (next === value) break;
      value = next;
    }
  } catch {
    reasons.push('invalid_percent_encoding');
  }
  if (/%2e|%2f|%5c/i.test(rawPath)) reasons.push('percent_encoded_separator_or_dot');
  if (/\\\\|\\/.test(rawPath) && /\//.test(rawPath)) reasons.push('mixed_separators');
  if (/(?:^|[\\/])\.\.(?:[\\/]|$)/.test(rawPath)) reasons.push('parent_dir_segment');
  const normalized = value.replace(/\\/g, '/');
  if (/(?:^|\/)\.\.(?:\/|$)/.test(normalized)) reasons.push('encoded_parent_dir_segment');
  if (/^[A-Za-z]:/.test(rawPath) || /^[A-Za-z]:/.test(normalized)) reasons.push('drive_prefix');
  if (normalized.startsWith('//')) reasons.push('unc_or_double_slash_prefix');
  const traversal = reasons.some((r) => r === 'parent_dir_segment' || r === 'encoded_parent_dir_segment' || r === 'percent_encoded_separator_or_dot' || r === 'mixed_separators' || r === 'drive_prefix' || r === 'control_character' || r === 'invalid_percent_encoding' || r === 'unc_or_double_slash_prefix');
  return { traversal, reasons, decoded: value, value: normalized };
}

export function hasLexicalTraversal(rawPath) {
  return analyzeLexicalPath(rawPath).traversal;
}

// A8: guard the socket, not the URL (SSRF Beyond HTTP, Zenodo 10.5281/zenodo.22075469).
// Resolve the hostname ONCE, validate every address with classifyBlockedIp(), and
// return a `lookup` function that always hands the same pinned IP to the socket
// (net.connect/http.request `lookup` option) without ever re-resolving DNS, so a
// validate-then-connect DNS-rebinding TOCTOU cannot swap in a private address.
export async function createPinnedLookup(
  hostname,
  { family = 0, now = Date.now, lookupFn = dnsLookup, allowLoopback = false, ssrfGuard = true } = {},
) {
  if (typeof hostname !== 'string' || hostname.trim().length === 0 || hostname.length > 253) {
    throw new TypeError('hostname must be a non-empty string (<= 253)');
  }
  if (family !== 0 && family !== 4 && family !== 6) throw new RangeError('family must be 0, 4 or 6');
  if (typeof now !== 'function') throw new TypeError('now must be a function returning epoch milliseconds');
  const host = hostname.trim().replace(/^\[|\]$/g, '').toLowerCase();
  const pinnedAt = new Date(now()).toISOString();
  const fail = (code, extra = {}) => ({ ok: false, code, address: null, family: null, lookup: null, pinned_at: pinnedAt, ...extra });
  if (isNonCanonicalIpv4Host(host)) return fail('SSRF_BLOCKED_IP', { blocked: [{ address: host, reason: 'non_canonical_ip' }] });
  let addresses = [];
  if (isIP(host)) {
    addresses = [host];
  } else {
    let rows;
    try {
      rows = await lookupFn(host, { all: true, verbatim: true, family });
    } catch {
      return fail('RESOLUTION_FAILED');
    }
    const list = Array.isArray(rows) ? rows : [rows];
    for (const row of list) {
      const address = typeof row === 'string' ? row : row?.address;
      if (typeof address === 'string' && isIP(address)) addresses.push(address);
    }
    if (addresses.length === 0) return fail('RESOLUTION_FAILED');
  }
  if (family === 4) addresses = addresses.filter((a) => isIP(a) === 4);
  if (family === 6) addresses = addresses.filter((a) => isIP(a) === 6);
  if (addresses.length === 0) return fail('RESOLUTION_FAILED');
  const blocked = [];
  if (ssrfGuard) {
    for (const address of addresses) {
      const reason = classifyBlockedIp(address);
      if (reason && !(allowLoopback && reason === 'loopback')) blocked.push({ address, reason });
    }
  }
  if (blocked.length > 0) return fail('SSRF_BLOCKED_IP', { blocked, addresses });
  const address = addresses[0];
  const addrFamily = isIP(address);
  const pinned = (requestedHost, options, callback) => {
    if (typeof options === 'function') { callback = options; options = {}; }
    if (typeof callback !== 'function') throw new TypeError('lookup callback must be a function');
    const wanted = String(requestedHost ?? '').trim().replace(/^\[|\]$/g, '').toLowerCase();
    if (wanted && wanted !== host) {
      const err = new Error('pinned lookup host mismatch: ' + wanted);
      err.code = 'PINNED_HOST_MISMATCH';
      callback(err);
      return;
    }
    if (options && options.all) callback(null, [{ address, family: addrFamily }]);
    else callback(null, address, addrFamily);
  };
  return {
    ok: true, code: null, hostname: host, address, addresses, family: addrFamily,
    blocked: [], lookup: pinned, pinned_at: pinnedAt, resolved_once: true,
  };
}

// B1 / C47: hardened Unix domain socket listen (SBX arXiv:2612.20339, Zylos
// 2026-12-12). The socket is created under a restrictive umask and verified
// with lstat immediately after listen: owned by this uid, exact mode, and not
// a symbolic link. Pre-existing paths are refused so an attacker-planted
// socket/file is never overwritten. Opt-in; callers passing no socketMode keep
// the previous Node.js listen behavior.
// Note on peer credentials: SO_PEERCRED is a snapshot at connect time and pid
// reuse races remain; Linux 6.5+ SO_PEERPIDFD narrows the race. Same-uid peers
// have no OS boundary, so file permissions alone do not isolate processes of
// the same user. This helper does not add SO_PEERCRED checks.
export function listenHardenedUnixSocket(server, socketPath, { mode = 0o600 } = {}) {
  return new Promise((resolve, reject) => {
    if (typeof socketPath !== 'string' || socketPath.length === 0) {
      reject(new RangeError('socket path must be a non-empty string'));
      return;
    }
    if (process.platform === 'win32') {
      if (socketPath.startsWith('\\\\.\\pipe\\')) {
        server.once('error', reject);
        server.listen(socketPath, () => {
          server.off('error', reject);
          resolve({ path: socketPath, hardened: false, platform: 'win32_named_pipe' });
        });
        return;
      }
      reject(new RangeError('Unix domain sockets are not available on Windows; use a named pipe path'));
      return;
    }
    if (!socketPath.startsWith('/') || /[\u0000-\u001f\u007f]/.test(socketPath) || socketPath.length > 108) {
      reject(new RangeError('Unix socket path must be an absolute path (<= 108 bytes) without control characters'));
      return;
    }
    if (!Number.isInteger(mode) || mode < 0o400 || mode > 0o770 || (mode & 0o007) !== 0) {
      reject(new RangeError('socket mode must grant no world access (e.g. 0o600 or 0o660)'));
      return;
    }
    let existing = null;
    try { existing = fs.lstatSync(socketPath); } catch { existing = null; }
    if (existing !== null) {
      reject(new RangeError(existing.isSymbolicLink()
        ? 'socket path must not be a symbolic link'
        : 'socket path already exists; refusing to overwrite an existing file or socket'));
      return;
    }
    const previousUmask = process.umask(0o777 & ~mode);
    let settled = false;
    const failClosed = (err, raw) => {
      if (settled) return;
      settled = true;
      try { if (raw) fs.unlinkSync(socketPath); } catch { /* ignore */ }
      try { server.close(); } catch { /* ignore */ }
      reject(err);
    };
    const onError = (err) => {
      process.umask(previousUmask);
      failClosed(err, false);
    };
    server.once('error', onError);
    server.listen(socketPath, () => {
      server.removeListener('error', onError);
      process.umask(previousUmask);
      if (settled) return;
      let st;
      try {
        st = fs.lstatSync(socketPath);
      } catch {
        failClosed(new RangeError('listened socket could not be lstat-verified'), true);
        return;
      }
      const uidOk = typeof process.getuid !== 'function' || st.uid === process.getuid();
      const modeOk = (st.mode & 0o777) === mode;
      if (st.isSymbolicLink() || !st.isSocket()) {
        failClosed(new RangeError('listened path is not a regular Unix socket (symlink or file)'), true);
        return;
      }
      if (!uidOk) {
        failClosed(new RangeError('listened socket is not owned by the current uid'), true);
        return;
      }
      if (!modeOk) {
        failClosed(new RangeError(`listened socket mode 0o${(st.mode & 0o777).toString(8)} does not match requested 0o${mode.toString(8)}`), true);
        return;
      }
      settled = true;
      resolve({
        path: socketPath,
        hardened: true,
        platform: 'unix_socket',
        mode: '0o' + (st.mode & 0o777).toString(8),
        uid: st.uid,
        dev: st.dev,
        ino: st.ino,
      });
    });
  });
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
export const DEFAULT_USER_AGENT = 'agent-cli-kit-read-cli/1.0 (+https://github.com/Technoetic/cli-kit)';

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

// --- MCP 2026-07-28 Offline OAuth 2.1 / RFC 9728 / CIMD / RFC 9207 Validators ---

function isLocalhostHost(host) {
  const norm = String(host || '').replace(/\.$/, '').toLowerCase();
  return norm === 'localhost' || norm.endsWith('.localhost');
}

function checkSafeHttpsMetadataUrl(rawUrl, { allowLoopback = false, requirePath = false, rejectQuery = true } = {}) {
  const issues = [];
  if (typeof rawUrl !== 'string' || rawUrl.length === 0 || rawUrl.length > 2048 || /[\u0000-\u001f\u007f\\]/.test(rawUrl)) {
    return { ok: false, url: null, issues: ['URL must be a non-empty printable string (<= 2048 chars) without backslashes'] };
  }
  const trimmed = rawUrl.trim();
  if (trimmed !== rawUrl) {
    issues.push('URL must not have leading or trailing whitespace');
  }
  if (!/^[A-Za-z][A-Za-z0-9+.-]*:\/\//.test(trimmed)) {
    issues.push('URL must use canonical scheme://authority syntax');
  }
  const rawHost = extractRawUrlHost(trimmed);
  if (rawHost && isNonCanonicalIpv4Host(rawHost)) {
    issues.push('non-canonical IPv4 host spelling is forbidden');
  }
  let url;
  try {
    url = new URL(trimmed);
  } catch {
    return { ok: false, url: null, issues: ['URL could not be parsed'] };
  }
  if (url.protocol !== 'https:') issues.push('URL must use https://');
  if (url.username || url.password) issues.push('URL must not contain userinfo');
  if (url.hash) issues.push('URL must not contain a fragment');
  if (rejectQuery && url.search) issues.push('URL must not contain a query string');
  const host = url.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (isIP(host) === 4 && (!rawHost || rawHost.replace(/\.$/, '') !== host)) {
    issues.push('non-canonical IPv4 host spelling is forbidden');
  }
  if (isIP(host)) {
    const reason = classifyBlockedIp(host);
    if (reason && !(allowLoopback && reason === 'loopback')) {
      issues.push(`URL host IP is blocked (${reason})`);
    }
  } else if (isLocalhostHost(host) && !allowLoopback) {
    issues.push('URL host localhost is forbidden unless allowLoopback is set');
  }
  if (requirePath) {
    const schemeEnd = trimmed.indexOf('://');
    const rawPathPart = schemeEnd === -1 ? '' : trimmed.slice(schemeEnd + 3);
    const slashIdx = rawPathPart.indexOf('/');
    const rawPath = slashIdx === -1 ? '' : rawPathPart.slice(slashIdx).split(/[?#]/)[0];
    if (!rawPath || rawPath === '/' || url.pathname === '/') {
      issues.push('URL must contain a non-empty path component');
    } else if (/(?:^|\/)\.{1,2}(?:\/|$)/i.test(rawPath) || /%2e/i.test(rawPath) || url.pathname !== rawPath) {
      issues.push('URL path must not contain dot-segments');
    }
  }
  const canonicalUrl = url.pathname === '/' && !trimmed.endsWith('/') ? url.origin : url.href;
  return { ok: issues.length === 0, url: issues.length === 0 ? canonicalUrl : null, issues };
}

// RFC 9728 Protected Resource Metadata document validation (offline).
export function validateProtectedResourceMetadata(
  doc,
  { expectedResource = null, allowLoopback = false } = {},
) {
  const issues = [];
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) {
    return { ok: false, resource: null, authorization_servers: [], scopes_supported: null, issues: ['metadata document must be a JSON object'] };
  }
  const resCheck = checkSafeHttpsMetadataUrl(doc.resource, { allowLoopback, requirePath: false, rejectQuery: true });
  if (!resCheck.ok) {
    issues.push(...resCheck.issues.map((m) => `resource: ${m}`));
  }
  let normalizedResource = null;
  if (resCheck.ok) {
    const u = new URL(resCheck.url);
    normalizedResource = `${u.protocol}//${u.host}${u.pathname}`;
    if (expectedResource !== null && expectedResource !== undefined) {
      let expectedNorm = null;
      try { expectedNorm = buildResourceIndicator(expectedResource); } catch { issues.push('expectedResource is not a valid HTTPS resource indicator'); }
      if (expectedNorm !== null && normalizedResource !== expectedNorm) {
        issues.push(`resource mismatch: expected "${expectedNorm}", got "${normalizedResource}"`);
      }
    }
  }
  const authServers = [];
  if (!Array.isArray(doc.authorization_servers) || doc.authorization_servers.length === 0 || doc.authorization_servers.length > 16) {
    issues.push('authorization_servers must be a non-empty array of 1..16 HTTPS issuer URLs');
  } else {
    const seen = new Set();
    for (const rawAs of doc.authorization_servers) {
      const asCheck = checkSafeHttpsMetadataUrl(rawAs, { allowLoopback, requirePath: false, rejectQuery: true });
      if (!asCheck.ok) {
        issues.push(...asCheck.issues.map((m) => `authorization_servers: ${m}`));
      } else if (seen.has(asCheck.url)) {
        issues.push(`authorization_servers contains duplicate entry "${asCheck.url}"`);
      } else {
        seen.add(asCheck.url);
        authServers.push(asCheck.url);
      }
    }
  }
  let scopesSupported = null;
  if (doc.scopes_supported !== undefined) {
    if (!Array.isArray(doc.scopes_supported) || doc.scopes_supported.length > 128 ||
        doc.scopes_supported.some((s) => typeof s !== 'string' || s.length === 0 || s.length > 128 || /[\s\u0000-\u001f\u007f]/.test(s))) {
      issues.push('scopes_supported must be an array of valid scope tokens');
    } else {
      scopesSupported = [...doc.scopes_supported];
    }
  }
  if (doc.bearer_methods_supported !== undefined) {
    if (!Array.isArray(doc.bearer_methods_supported)) {
      issues.push('bearer_methods_supported must be an array when present');
    } else if (doc.bearer_methods_supported.some((m) => String(m).toLowerCase() === 'query')) {
      issues.push('bearer_methods_supported must not advertise "query" (RFC 9700 MUST NOT)');
    }
  }
  return {
    ok: issues.length === 0,
    resource: normalizedResource,
    authorization_servers: authServers,
    scopes_supported: scopesSupported,
    issues,
  };
}

// draft-ietf-oauth-client-id-metadata-document-03 (CIMD) client_id URL validation.
export function validateClientIdMetadataUrl(rawUrl, { allowLoopback = false } = {}) {
  return checkSafeHttpsMetadataUrl(rawUrl, { allowLoopback, requirePath: true, rejectQuery: true });
}

const FORBIDDEN_CIMD_AUTH_METHODS = new Set([
  'client_secret_post', 'client_secret_basic', 'client_secret_jwt',
]);

// draft-ietf-oauth-client-id-metadata-document-03 (CIMD) metadata document validation.
export function validateClientIdMetadataDocument(
  doc,
  { expectedClientId, allowLoopbackRedirects = true, allowLoopbackClientId = false } = {},
) {
  const issues = [];
  const idCheck = validateClientIdMetadataUrl(expectedClientId, { allowLoopback: allowLoopbackClientId });
  if (!idCheck.ok) {
    issues.push(...idCheck.issues.map((m) => `expectedClientId: ${m}`));
  }
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) {
    return { ok: false, client_id: null, redirect_uris: [], token_endpoint_auth_method: null, issues: [...issues, 'CIMD document must be a JSON object'] };
  }
  if (typeof doc.client_id !== 'string' || doc.client_id !== expectedClientId) {
    issues.push('doc.client_id must exactly match expectedClientId');
  }
  let authMethod = 'none';
  if (doc.token_endpoint_auth_method !== undefined) {
    if (typeof doc.token_endpoint_auth_method !== 'string' ||
        doc.token_endpoint_auth_method.trim().length === 0 ||
        doc.token_endpoint_auth_method !== doc.token_endpoint_auth_method.trim()) {
      issues.push('token_endpoint_auth_method must be a non-empty trimmed string');
      authMethod = null;
    } else {
      authMethod = doc.token_endpoint_auth_method;
      if (FORBIDDEN_CIMD_AUTH_METHODS.has(authMethod.toLowerCase())) {
        issues.push(`token_endpoint_auth_method "${authMethod}" is forbidden in CIMD documents`);
      }
    }
  }
  const redirectUris = [];
  if (!Array.isArray(doc.redirect_uris) || doc.redirect_uris.length === 0 || doc.redirect_uris.length > 16) {
    issues.push('redirect_uris must be a non-empty array of 1..16 exact URIs');
  } else {
    for (const rawUri of doc.redirect_uris) {
      if (typeof rawUri !== 'string' || rawUri.length === 0 || rawUri.length > 2048 ||
          rawUri.includes('*') || /[\u0000-\u001f\u007f\\]/.test(rawUri) || rawUri !== rawUri.trim() ||
          !/^[A-Za-z][A-Za-z0-9+.-]*:\/\//.test(rawUri)) {
        issues.push('redirect_uris contains invalid or wildcard URI');
        continue;
      }
      let u;
      try { u = new URL(rawUri); } catch { issues.push('redirect_uris contains unparseable URI'); continue; }
      if (u.hash || u.username || u.password) {
        issues.push('redirect_uri must not contain fragment or userinfo');
        continue;
      }
      const host = u.hostname.replace(/^\[|\]$/g, '').toLowerCase();
      const rawHost = extractRawUrlHost(rawUri);
      if ((rawHost && isNonCanonicalIpv4Host(rawHost)) ||
          (isIP(host) === 4 && (!rawHost || rawHost.replace(/\.$/, '') !== host))) {
        issues.push('redirect_uri uses non-canonical IPv4 host');
        continue;
      }
      if (u.protocol === 'https:') {
        if (isIP(host)) {
          const reason = classifyBlockedIp(host);
          if (reason && !(allowLoopbackRedirects && reason === 'loopback')) {
            issues.push(`redirect_uri IP is blocked (${reason})`);
            continue;
          }
        } else if (isLocalhostHost(host) && !allowLoopbackRedirects) {
          issues.push('redirect_uri localhost is forbidden when allowLoopbackRedirects is false');
          continue;
        }
        redirectUris.push(u.href);
      } else if (allowLoopbackRedirects && u.protocol === 'http:' && (host === '127.0.0.1' || host === '::1')) {
        redirectUris.push(u.href);
      } else {
        issues.push(`redirect_uri "${u.protocol}//${u.host}" must be HTTPS or allowed loopback literal`);
      }
    }
  }
  return {
    ok: issues.length === 0,
    client_id: typeof doc.client_id === 'string' ? doc.client_id : null,
    redirect_uris: redirectUris,
    token_endpoint_auth_method: authMethod,
    issues,
  };
}

// Offline RFC 8707 `aud` + RFC 9207 `iss` + scope + exp/nbf token claims verifier.
export function verifyTokenAudienceAndIssuer({
  claims,
  expectedResource,
  expectedIssuer = null,
  requiredScopes = [],
  requireExp = true,
  nowSec = Math.floor(Date.now() / 1000),
  clockSkewSec = 60,
} = {}) {
  if (typeof nowSec !== 'number' || !Number.isFinite(nowSec) || nowSec <= 0) {
    throw new RangeError('nowSec must be a positive finite number');
  }
  if (typeof clockSkewSec !== 'number' || !Number.isFinite(clockSkewSec) || clockSkewSec < 0 || clockSkewSec > 300) {
    throw new RangeError('clockSkewSec must be a finite number in 0..300');
  }
  const issues = [];
  if (!claims || typeof claims !== 'object' || Array.isArray(claims)) {
    return { ok: false, aud_matched: false, iss_matched: false, missing_scopes: [...requiredScopes], issues: ['claims must be a JSON object'] };
  }
  let targetResource = null;
  try {
    if (typeof expectedResource === 'string' && !/[?#]/.test(expectedResource)) {
      targetResource = buildResourceIndicator(expectedResource);
    } else {
      issues.push('expectedResource must be a valid HTTPS resource indicator without query or fragment');
    }
  } catch {
    issues.push('expectedResource must be a valid HTTPS resource indicator');
  }
  const audList = typeof claims.aud === 'string'
    ? [claims.aud]
    : Array.isArray(claims.aud)
      ? claims.aud.filter((a) => typeof a === 'string')
      : [];
  const audMatched = targetResource !== null && audList.some((a) => {
    if (/[?#\\]/.test(a)) return false;
    try { return buildResourceIndicator(a) === targetResource; } catch { return false; }
  });
  if (!audMatched) issues.push('token aud does not match expectedResource (RFC 8707)');

  let issMatched = true;
  if (expectedIssuer !== null && expectedIssuer !== undefined) {
    if (typeof expectedIssuer !== 'string' || expectedIssuer.trim().length === 0 || expectedIssuer !== expectedIssuer.trim()) {
      issMatched = false;
      issues.push('expectedIssuer must be a non-empty trimmed string (RFC 9207)');
    } else {
      issMatched = typeof claims.iss === 'string' && claims.iss === expectedIssuer;
      if (!issMatched) issues.push('token iss does not match expectedIssuer (RFC 9207)');
    }
  }

  if (claims.exp === undefined) {
    if (requireExp) issues.push('token is missing required exp claim');
  } else if (typeof claims.exp !== 'number' || !Number.isFinite(claims.exp) || nowSec > claims.exp + clockSkewSec) {
    issues.push('token is expired (exp)');
  }
  if (claims.nbf !== undefined) {
    if (typeof claims.nbf !== 'number' || !Number.isFinite(claims.nbf) || nowSec + clockSkewSec < claims.nbf) {
      issues.push('token is not yet valid (nbf)');
    }
  }

  const granted = new Set();
  if (typeof claims.scope === 'string') {
    for (const s of claims.scope.split(/\s+/).filter(Boolean)) granted.add(s);
  }
  if (Array.isArray(claims.scp)) {
    for (const s of claims.scp) if (typeof s === 'string' && s) granted.add(s);
  }
  const missingScopes = [];
  for (const req of requiredScopes) {
    if (!granted.has(req)) missingScopes.push(req);
  }
  if (missingScopes.length) issues.push(`missing required scopes: ${missingScopes.join(', ')}`);

  return {
    ok: issues.length === 0,
    aud_matched: audMatched,
    iss_matched: issMatched,
    missing_scopes: missingScopes,
    issues,
  };
}

// v0.15.0: AstroQ _Redirect/_same_origin pattern — strips credential headers
// whenever a redirect changes scheme, host, or effective port (including https->http).
const REDIRECT_SENSITIVE_HEADERS = new Set(['authorization', 'proxy-authorization', 'cookie']);

function canonicalOriginKey(rawUrl) {
  const u = rawUrl instanceof URL ? rawUrl : new URL(String(rawUrl));
  if (u.protocol !== 'https:' && u.protocol !== 'http:') return null;
  const port = u.port || (u.protocol === 'https:' ? '443' : '80');
  return `${u.protocol}//${u.hostname.toLowerCase()}:${port}`;
}

export function stripCrossOriginAuthOnRedirect(fromUrl, toUrl, headers = {}) {
  if (!headers || typeof headers !== 'object' || Array.isArray(headers)) {
    throw new TypeError('headers must be a plain object');
  }
  let fromKey = null;
  let toKey = null;
  try {
    fromKey = canonicalOriginKey(fromUrl);
    toKey = canonicalOriginKey(toUrl);
  } catch {
    fromKey = null;
    toKey = null;
  }
  const sameOrigin = fromKey !== null && toKey !== null && fromKey === toKey;
  const out = {};
  const stripped = [];
  for (const [k, v] of Object.entries(headers)) {
    if (!sameOrigin && REDIRECT_SENSITIVE_HEADERS.has(k.toLowerCase())) {
      stripped.push(k);
      continue;
    }
    out[k] = v;
  }
  return { same_origin: sameOrigin, headers: out, stripped };
}

// v0.15.0: NextRxiv publicRemote() pattern — converts SSH or credential-bearing
// git remote URLs into public, credential-free HTTPS URLs before recording provenance.
export function sanitizePublicRemoteUrl(rawUrl) {
  if (typeof rawUrl !== 'string' || rawUrl.trim().length === 0 || rawUrl.length > 1024) {
    return null;
  }
  const trimmed = rawUrl.trim();
  const sshMatch = /^(?:ssh:\/\/)?(?:[^@\s/]+@)?([A-Za-z0-9.-]+):([^/\s][^?\s#]*?)(?:\.git)?$/.exec(trimmed);
  if (sshMatch && !/^https?:\/\//i.test(trimmed)) {
    return `https://${sshMatch[1].toLowerCase()}/${sshMatch[2].replace(/^\/+/, '')}`;
  }
  try {
    const u = new URL(trimmed);
    if (u.protocol !== 'https:' && u.protocol !== 'http:' && u.protocol !== 'ssh:') return null;
    if (!u.hostname) return null;
    const cleanPath = u.pathname.replace(/\.git$/i, '');
    return `https://${u.hostname.toLowerCase()}${u.port ? `:${u.port}` : ''}${cleanPath}`;
  } catch {
    return null;
  }
}

// v0.15.0: AstroQ local-mirror-only contract (stored=1) — enforces zero external
// archive fanout so missing local rows answer 409 not_stored + not_asked[] rather
// than silently querying external networks.
export function buildLocalOnlyParams(params = {}) {
  if (!params || typeof params !== 'object' || Array.isArray(params)) {
    throw new TypeError('params must be a plain object');
  }
  return { ...params, stored: '1' };
}


