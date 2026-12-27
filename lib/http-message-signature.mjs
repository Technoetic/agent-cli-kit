// Opt-in, offline RFC 9421 HTTP Message Signatures (Ed25519) + RFC 9530
// Content-Digest with a bounded replay cache. Zero runtime dependencies.
// The default Bearer request paths are unchanged; callers opt in explicitly.
import crypto from 'node:crypto';

const LABEL_RE = /^[a-z][a-z0-9_-]{0,31}$/;
const DEFAULT_LABEL = 'agent-cli-kit';
const MAX_TTL_SEC = 300;
export const SUPPORTED_SIGNATURE_ALGS = Object.freeze(['ed25519', 'ml-dsa-65', 'ml-dsa-87']);

let cachedAlgSupport = null;

// Runtime feature detection for FIPS 204 ML-DSA (Node 24.7+/OpenSSL 3.5+).
// Cached per process; never assumes ML-DSA exists on Node 22.x.
export function detectSignatureAlgorithms() {
  if (cachedAlgSupport) return { ...cachedAlgSupport };
  const probe = (name) => {
    try {
      crypto.generateKeyPairSync(name);
      return true;
    } catch {
      return false;
    }
  };
  cachedAlgSupport = Object.freeze({
    ed25519: true,
    'ml-dsa-65': probe('ml-dsa-65'),
    'ml-dsa-87': probe('ml-dsa-87'),
    runtime: process.versions.node,
    openssl: process.versions.openssl ?? null,
  });
  return { ...cachedAlgSupport };
}

function unsupportedAlgorithmError(alg) {
  const err = new RangeError(`signature algorithm not supported by this runtime: ${alg}`);
  err.code = 'UNSUPPORTED_ALGORITHM';
  return err;
}

function headerLookup(headers) {
  const map = new Map();
  for (const [k, v] of Object.entries(headers || {})) {
    if (v === undefined) continue;
    map.set(k.toLowerCase(), Array.isArray(v) ? v.join(', ') : String(v));
  }
  return (name) => map.get(name.toLowerCase()) ?? null;
}

function componentValue(id, { method, targetUri, headers }) {
  // Returns the RFC 9421 §2.5 canonical value for supported component IDs.
  const get = headerLookup(headers);
  if (id === '@method') return String(method || 'GET').toUpperCase();
  if (id === '@target-uri') return String(targetUri);
  if (id === '@authority') return new URL(String(targetUri)).host;
  if (id === '@path') return new URL(String(targetUri)).pathname;
  if (id === '@query') return new URL(String(targetUri)).search || '?';
  if (id === '@scheme') return new URL(String(targetUri)).protocol.replace(/:$/, '');
  if (/^[a-z0-9-]+$/.test(id)) {
    const value = get(id);
    return value === null ? null : value.trim().replace(/\r?\n[ \t]+/g, ' ').replace(/\s+/g, ' ');
  }
  throw new RangeError(`unsupported signature component: ${id}`);
}

function buildSignatureBase({ components, paramsValue, method, targetUri, headers }) {
  const lines = [];
  for (const id of components) {
    const value = componentValue(id, { method, targetUri, headers });
    if (value === null) throw new RangeError(`signature component header missing: ${id}`);
    lines.push(`"${id}": ${value}`);
  }
  lines.push(`"@signature-params": ${paramsValue}`);
  return lines.join('\n');
}

function digestFor(body, algorithm = 'sha-256') {
  const nodeAlgo = algorithm === 'sha-512' ? 'sha512' : algorithm === 'sha-256' ? 'sha256' : null;
  if (!nodeAlgo) throw new RangeError(`unsupported digest algorithm: ${algorithm}`);
  const input = typeof body === 'string' ? Buffer.from(body, 'utf8') : Buffer.isBuffer(body) ? body : Buffer.from(body);
  return `${algorithm}=:${crypto.createHash(nodeAlgo).update(input).digest('base64')}:`;
}

// RFC 9530 Content-Digest field value (`sha-256=:base64:`).
export function contentDigest(body, { algorithm = 'sha-256' } = {}) {
  return digestFor(body, algorithm);
}

function parseSignatureInput(value) {
  const parsed = {};
  for (const entry of String(value).split(',')) {
    const m = /^\s*([a-z][a-z0-9_-]{0,31})=\(([^)]*)\)\s*(.*)$/.exec(entry);
    if (!m) continue;
    const components = [...m[2].matchAll(/"([a-z0-9@-]+)"/g)].map((x) => x[1]);
    const params = {};
    for (const part of m[3].split(';')) {
      const p = part.trim();
      if (!p) continue;
      const eq = p.indexOf('=');
      if (eq <= 0) continue;
      const key = p.slice(0, eq).trim();
      let val = p.slice(eq + 1).trim();
      if (val.startsWith('"') && val.endsWith('"')) val = val.slice(1, -1).replace(/\\(.)/g, '$1');
      else if (/^\d+$/.test(val)) val = Number(val);
      params[key] = val;
    }
    parsed[m[1]] = { components, params, paramsValue: `(${m[2]})${m[3].trim()}` };
  }
  return parsed;
}

// Sign an outbound request. Returns headers to merge (`Content-Digest` when a
// body is supplied, `Signature-Input`, `Signature`) plus the exact signature base.
// Supports Ed25519 (default, unchanged wire format) and opt-in FIPS 204 ML-DSA-65 / ML-DSA-87
// when the host Node.js/OpenSSL runtime exposes ML-DSA (fails closed with UNSUPPORTED_ALGORITHM otherwise).
export function signRequest(
  { method = 'GET', targetUri, headers = {}, body = null },
  { privateKey, keyId, created = Math.floor(Date.now() / 1000), expires = null, nonce = null, components = null, label = DEFAULT_LABEL, alg = null } = {},
) {
  if (!LABEL_RE.test(label)) throw new RangeError('signature label must match /^[a-z][a-z0-9_-]{0,31}$/');
  if (typeof keyId !== 'string' || keyId.length === 0 || keyId.length > 128) throw new RangeError('keyId is required');
  if (!Number.isSafeInteger(created) || created <= 0) throw new RangeError('created must be a positive integer');
  if (expires !== null && (!Number.isSafeInteger(expires) || expires <= created)) throw new RangeError('expires must be after created');
  if (nonce !== null && (typeof nonce !== 'string' || nonce.length === 0 || nonce.length > 128)) throw new RangeError('nonce must be 1..128 characters');
  if (alg !== null) {
    if (typeof alg !== 'string' || !SUPPORTED_SIGNATURE_ALGS.includes(alg)) throw unsupportedAlgorithmError(alg);
    const support = detectSignatureAlgorithms();
    if (!support[alg]) throw unsupportedAlgorithmError(alg);
  }
  const key = typeof privateKey === 'string' || Buffer.isBuffer(privateKey) ? crypto.createPrivateKey(privateKey) : privateKey;
  const keyType = key?.asymmetricKeyType ?? null;
  if (!SUPPORTED_SIGNATURE_ALGS.includes(keyType)) throw unsupportedAlgorithmError(String(keyType));
  if (alg !== null && keyType !== alg) throw new RangeError(`privateKey type (${keyType}) does not match alg (${alg})`);
  const emitAlgParam = alg !== null ? alg : (keyType !== 'ed25519' ? keyType : null);

  const list = components ? [...components] : (body !== null && body !== undefined)
    ? ['@method', '@target-uri', 'content-digest']
    : ['@method', '@target-uri'];
  for (const id of list) if (typeof id !== 'string' || id !== id.toLowerCase()) throw new RangeError('components must be lowercase strings');
  const outHeaders = { ...headers };
  if (body !== null && body !== undefined) outHeaders['Content-Digest'] = contentDigest(body);
  let paramsValue = `(${list.map((c) => `"${c}"`).join(' ')})`;
  paramsValue += `;created=${created}`;
  if (expires !== null) paramsValue += `;expires=${expires}`;
  paramsValue += `;keyid="${keyId.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
  if (emitAlgParam !== null) paramsValue += `;alg="${emitAlgParam}"`;
  if (nonce !== null) paramsValue += `;nonce="${nonce.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
  const base = buildSignatureBase({ components: list, paramsValue, method, targetUri, headers: outHeaders });
  const signature = crypto.sign(null, Buffer.from(base, 'utf8'), key).toString('base64');
  outHeaders['Signature-Input'] = `${label}=${paramsValue}`;
  outHeaders['Signature'] = `${label}=:${signature}:`;
  return {
    headers: outHeaders,
    base,
    signature,
    signature_input: outHeaders['Signature-Input'],
    content_digest: outHeaders['Content-Digest'] ?? null,
    ...(emitAlgParam !== null ? { alg: emitAlgParam } : {}),
  };
}

// Bounded replay cache: fixed max entries, TTL <= 300s, wall-clock rollback resets.
export function createSignatureReplayCache({ ttlMs = MAX_TTL_SEC * 1000, maxEntries = 1024, nowFn = () => Date.now() } = {}) {
  if (!Number.isSafeInteger(ttlMs) || ttlMs < 1 || ttlMs > MAX_TTL_SEC * 1000) throw new RangeError('ttlMs must be 1..300000');
  if (!Number.isSafeInteger(maxEntries) || maxEntries < 1 || maxEntries > 100_000) throw new RangeError('maxEntries must be 1..100000');
  const entries = new Map();
  let lastNow = -Infinity;
  function sweep(now) {
    for (const [key, expiresAt] of entries) if (now >= expiresAt) entries.delete(key);
  }
  return {
    // Records the key if fresh; returns false when it is a replay.
    checkAndRecord(key, nowMs = nowFn()) {
      const now = Number.isFinite(nowMs) ? nowMs : nowFn();
      if (now < lastNow) entries.clear();
      lastNow = now;
      sweep(now);
      if (entries.has(key)) return false;
      if (entries.size >= maxEntries) {
        const oldest = entries.keys().next().value;
        entries.delete(oldest);
      }
      entries.set(key, now + ttlMs);
      return true;
    },
    size(nowMs = nowFn()) {
      if (Number.isFinite(nowMs)) sweep(nowMs);
      return entries.size;
    },
    clear() { entries.clear(); },
  };
}

export function verifyRequest(
  { method = 'GET', targetUri, headers = {}, body = null },
  { publicKey, keyId = null, now = Math.floor(Date.now() / 1000), maxAgeSec = MAX_TTL_SEC, replayCache = null, label = DEFAULT_LABEL, allowedAlgorithms = null } = {},
) {
  if (!LABEL_RE.test(label)) throw new RangeError('signature label must match /^[a-z][a-z0-9_-]{0,31}$/');
  if (!Number.isSafeInteger(now) || now <= 0) throw new RangeError('now must be a positive integer');
  if (!Number.isSafeInteger(maxAgeSec) || maxAgeSec < 1 || maxAgeSec > MAX_TTL_SEC) throw new RangeError('maxAgeSec must be 1..300');
  if (allowedAlgorithms !== null) {
    if (!Array.isArray(allowedAlgorithms) || allowedAlgorithms.length === 0 || !allowedAlgorithms.every((a) => SUPPORTED_SIGNATURE_ALGS.includes(a))) {
      throw new RangeError('allowedAlgorithms must be a non-empty subset of SUPPORTED_SIGNATURE_ALGS');
    }
  }
  const get = headerLookup(headers);
  const sigInputRaw = get('signature-input');
  const sigRaw = get('signature');
  if (!sigInputRaw || !sigRaw) return { ok: false, code: 'SIGNATURE_MISSING' };
  const inputs = parseSignatureInput(sigInputRaw);
  const input = inputs[label];
  if (!input) return { ok: false, code: 'SIGNATURE_MALFORMED' };
  const sigMatch = new RegExp(`(?:^|,)\\s*${label}=:([A-Za-z0-9+/=]+):`).exec(sigRaw);
  if (!sigMatch) return { ok: false, code: 'SIGNATURE_MALFORMED' };
  const sigBuf = Buffer.from(sigMatch[1], 'base64');
  const canonicalSig = sigBuf.toString('base64');
  if (sigBuf.length === 0 || canonicalSig !== sigMatch[1]) return { ok: false, code: 'SIGNATURE_MALFORMED' };
  const { params, components, paramsValue } = input;
  if (keyId !== null && params.keyid !== keyId) return { ok: false, code: 'SIGNATURE_KEY_ID_MISMATCH' };
  if (!Number.isSafeInteger(params.created) || params.created <= 0) return { ok: false, code: 'SIGNATURE_MALFORMED' };
  if (params.created - now > 60) return { ok: false, code: 'SIGNATURE_FUTURE' };
  if (now - params.created > maxAgeSec) return { ok: false, code: 'SIGNATURE_EXPIRED' };
  if (params.expires !== undefined && (!Number.isSafeInteger(params.expires) || now >= params.expires)) {
    return { ok: false, code: 'SIGNATURE_EXPIRED' };
  }
  const declaredAlg = params.alg === undefined ? null : params.alg;
  if (declaredAlg !== null) {
    if (typeof declaredAlg !== 'string' || !SUPPORTED_SIGNATURE_ALGS.includes(declaredAlg)) {
      return { ok: false, code: 'UNSUPPORTED_ALGORITHM' };
    }
    if (allowedAlgorithms !== null && !allowedAlgorithms.includes(declaredAlg)) {
      return { ok: false, code: 'ALGORITHM_NOT_ALLOWED' };
    }
    const support = detectSignatureAlgorithms();
    if (!support[declaredAlg]) return { ok: false, code: 'UNSUPPORTED_ALGORITHM' };
  }
  if (components.includes('content-digest')) {
    if (body === null || body === undefined) return { ok: false, code: 'CONTENT_DIGEST_MISMATCH' };
    const presented = get('content-digest');
    const expectedDigest = contentDigest(body);
    if (!presented || presented.trim() !== expectedDigest) return { ok: false, code: 'CONTENT_DIGEST_MISMATCH' };
  }
  let base;
  try {
    base = buildSignatureBase({ components, paramsValue, method, targetUri, headers });
  } catch {
    return { ok: false, code: 'SIGNATURE_MALFORMED' };
  }
  let key;
  try {
    key = typeof publicKey === 'string' || Buffer.isBuffer(publicKey) ? crypto.createPublicKey(publicKey) : publicKey;
  } catch {
    return { ok: false, code: declaredAlg ? 'UNSUPPORTED_ALGORITHM' : 'SIGNATURE_INVALID' };
  }
  const keyType = key?.asymmetricKeyType ?? null;
  if (!SUPPORTED_SIGNATURE_ALGS.includes(keyType)) {
    return { ok: false, code: 'UNSUPPORTED_ALGORITHM' };
  }
  if (declaredAlg !== null && keyType !== declaredAlg) {
    return { ok: false, code: 'ALGORITHM_MISMATCH' };
  }
  if (allowedAlgorithms !== null && !allowedAlgorithms.includes(keyType)) {
    return { ok: false, code: 'ALGORITHM_NOT_ALLOWED' };
  }
  let valid = false;
  try {
    valid = crypto.verify(null, Buffer.from(base, 'utf8'), key, sigBuf);
  } catch {
    valid = false;
  }
  if (!valid) return { ok: false, code: 'SIGNATURE_INVALID' };
  const replayKey = `${params.keyid || ''}:${params.nonce ?? canonicalSig}`;
  if (replayCache) {
    const recorded = replayCache.checkAndRecord(replayKey, now * 1000);
    if (!recorded) return { ok: false, code: 'SIGNATURE_REPLAY' };
  }
  return {
    ok: true,
    key_id: params.keyid ?? null,
    created: params.created,
    expires: params.expires ?? null,
    nonce: params.nonce ?? null,
    components,
    ...(declaredAlg !== null ? { alg: declaredAlg } : {}),
  };
}
