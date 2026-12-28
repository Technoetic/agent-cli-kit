// Zero-dependency RFC 9449 OAuth 2.0 Demonstrating Proof of Possession (DPoP)
// proof generation & verification + RFC 7638 JWK thumbprints + bounded replay cache.
// Opt-in sender-constrained token binding (ES256 / EdDSA / RFC 9864 Ed25519 /
// runtime-probed RFC 9964 ML-DSA-65); never alters default Bearer flows.
import crypto from 'node:crypto';

export const DPOP_HEADER_TYPE = 'dpop+jwt';
export const DPOP_SUPPORTED_ALGS = Object.freeze(['ES256', 'EdDSA', 'Ed25519', 'ML-DSA-65']);

const MAX_PROOF_BYTES = 16384;
const MAX_TTL_SEC = 300;
const B64URL_RE = /^[A-Za-z0-9_-]+$/;
const PRIVATE_JWK_PARAMS = new Set(['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k', 'priv']);
const ALLOWED_METHODS = new Set(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']);

let cachedMlDsa65Support = null;

function probeMlDsa65Dpop() {
  if (cachedMlDsa65Support !== null) return cachedMlDsa65Support;
  try {
    const pair = crypto.generateKeyPairSync('ml-dsa-65');
    const jwk = pair.publicKey.export({ format: 'jwk' });
    if (!jwk || jwk.kty !== 'AKP' || typeof jwk.pub !== 'string') {
      cachedMlDsa65Support = false;
      return false;
    }
    const pubOnly = { kty: 'AKP', alg: 'ML-DSA-65', pub: jwk.pub };
    const imported = crypto.createPublicKey({ key: pubOnly, format: 'jwk' });
    const msg = Buffer.from('dpop-probe', 'ascii');
    const sig = crypto.sign(null, msg, pair.privateKey);
    cachedMlDsa65Support = Boolean(crypto.verify(null, msg, imported, sig));
  } catch {
    cachedMlDsa65Support = false;
  }
  return cachedMlDsa65Support;
}

// Runtime capability probe for DPoP JOSE algorithms: ES256, EdDSA, and RFC 9864
// Ed25519 work on all Node >= 22.16; RFC 9964 ML-DSA-65 activates automatically
// on Node 24.7+ / OpenSSL 3.5+ with AKP JWK support.
export function detectDpopAlgorithms() {
  const mlDsa65 = probeMlDsa65Dpop();
  const supported = ['ES256', 'EdDSA', 'Ed25519'];
  if (mlDsa65) supported.push('ML-DSA-65');
  return Object.freeze({
    supported: Object.freeze(supported),
    optional_pq: Object.freeze({ 'ML-DSA-65': mlDsa65 }),
    node_version: process.version,
  });
}

function unsupportedAlgError(alg) {
  const err = new Error(`DPoP algorithm "${alg}" is not supported by this Node.js / OpenSSL runtime`);
  err.code = 'UNSUPPORTED_ALGORITHM';
  return err;
}

function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

function encodeB64UrlJson(obj) {
  return Buffer.from(JSON.stringify(obj), 'utf8').toString('base64url');
}

function decodeB64UrlJson(segment) {
  if (typeof segment !== 'string' || segment.length === 0 || !B64URL_RE.test(segment)) return null;
  try {
    const parsed = JSON.parse(Buffer.from(segment, 'base64url').toString('utf8'));
    return isPlainObject(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function constantTimeEqualsString(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function hasPrivateJwkParams(jwk) {
  for (const key of Object.keys(jwk)) {
    if (PRIVATE_JWK_PARAMS.has(key)) return true;
  }
  return false;
}

// RFC 7638 canonical SHA-256 JWK thumbprint (base64url) for EC (P-256), OKP (Ed25519),
// and RFC 9964 AKP (ML-DSA-65).
export function jwkThumbprint(jwk) {
  if (!isPlainObject(jwk)) throw new TypeError('jwk must be a plain object');
  let canonical;
  if (jwk.kty === 'EC') {
    if (typeof jwk.crv !== 'string' || typeof jwk.x !== 'string' || typeof jwk.y !== 'string') {
      throw new RangeError('EC JWK requires string crv, x, and y');
    }
    canonical = JSON.stringify({ crv: jwk.crv, kty: 'EC', x: jwk.x, y: jwk.y });
  } else if (jwk.kty === 'OKP') {
    if (typeof jwk.crv !== 'string' || typeof jwk.x !== 'string') {
      throw new RangeError('OKP JWK requires string crv and x');
    }
    canonical = JSON.stringify({ crv: jwk.crv, kty: 'OKP', x: jwk.x });
  } else if (jwk.kty === 'AKP') {
    if (typeof jwk.alg !== 'string' || typeof jwk.pub !== 'string') {
      throw new RangeError('AKP JWK requires string alg and pub');
    }
    canonical = JSON.stringify({ alg: jwk.alg, kty: 'AKP', pub: jwk.pub });
  } else {
    throw new RangeError(`unsupported JWK kty: ${String(jwk.kty)}`);
  }
  return crypto.createHash('sha256').update(canonical, 'utf8').digest('base64url');
}

// RFC 9449 §4.2 htu: HTTP URI without query and fragment parts.
export function canonicalizeHtu(uri) {
  if (typeof uri !== 'string' || uri.length === 0 || uri.length > 2048) {
    throw new RangeError('htu must be a non-empty URL string');
  }
  let parsed;
  try {
    parsed = new URL(uri);
  } catch {
    throw new RangeError('htu must be a valid absolute URL');
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new RangeError('htu must use http: or https: scheme');
  }
  if (parsed.username || parsed.password) {
    throw new RangeError('htu must not contain userinfo');
  }
  return `${parsed.origin}${parsed.pathname}`;
}

// RFC 9449 §4.2 ath: base64url(SHA-256(ASCII(accessToken))).
export function computeAccessTokenHash(accessToken) {
  if (typeof accessToken !== 'string' || accessToken.length === 0 || /[^\x20-\x7e]/.test(accessToken)) {
    throw new RangeError('accessToken must be a non-empty printable ASCII string');
  }
  return crypto.createHash('sha256').update(accessToken, 'ascii').digest('base64url');
}

// Convenience helper for generating an ES256 (P-256), EdDSA/Ed25519 (RFC 9864),
// or ML-DSA-65 (RFC 9964, Node 24.7+) DPoP keypair.
export function generateDpopKeyPair(alg = 'ES256') {
  if (!DPOP_SUPPORTED_ALGS.includes(alg)) {
    throw new RangeError(`unsupported DPoP alg: ${alg}`);
  }
  if (alg === 'ML-DSA-65') {
    if (!probeMlDsa65Dpop()) throw unsupportedAlgError('ML-DSA-65');
    const pair = crypto.generateKeyPairSync('ml-dsa-65');
    const rawJwk = pair.publicKey.export({ format: 'jwk' });
    const publicJwk = { kty: 'AKP', alg: 'ML-DSA-65', pub: rawJwk.pub };
    return {
      alg: 'ML-DSA-65',
      privateKey: pair.privateKey,
      publicKey: pair.publicKey,
      publicJwk,
      thumbprint: jwkThumbprint(publicJwk),
    };
  }
  const pair = alg === 'ES256'
    ? crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' })
    : crypto.generateKeyPairSync('ed25519');
  const publicJwk = pair.publicKey.export({ format: 'jwk' });
  return {
    alg,
    privateKey: pair.privateKey,
    publicKey: pair.publicKey,
    publicJwk,
    thumbprint: jwkThumbprint(publicJwk),
  };
}

function inferAlgFromKey(keyObject) {
  const keyType = keyObject.asymmetricKeyType;
  if (keyType === 'ed25519') return 'EdDSA';
  if (keyType === 'ml-dsa-65') return 'ML-DSA-65';
  if (keyType === 'ec') {
    const namedCurve = keyObject.asymmetricKeyDetails?.namedCurve;
    if (namedCurve === 'prime256v1' || namedCurve === 'P-256') return 'ES256';
  }
  throw new RangeError(`unsupported DPoP key type: ${String(keyType)}`);
}

// Create an RFC 9449 DPoP proof JWT bound to HTTP method, canonical URI, and optional access token / server nonce.
export function createDpopProof({
  method,
  url,
  privateKey,
  alg = null,
  accessToken = null,
  nonce = null,
  jti = crypto.randomUUID(),
  iat = Math.floor(Date.now() / 1000),
} = {}) {
  const upperMethod = String(method || '').toUpperCase();
  if (!ALLOWED_METHODS.has(upperMethod)) throw new RangeError(`unsupported HTTP method: ${method}`);
  const htu = canonicalizeHtu(url);
  if (typeof jti !== 'string' || jti.length === 0 || jti.length > 128 || /[\u0000-\u001f\u007f]/.test(jti)) {
    throw new RangeError('jti must be 1..128 printable characters');
  }
  if (!Number.isSafeInteger(iat) || iat <= 0) throw new RangeError('iat must be a positive integer');
  if (nonce !== null && (typeof nonce !== 'string' || nonce.length === 0 || nonce.length > 256 || /[\u0000-\u001f\u007f]/.test(nonce))) {
    throw new RangeError('nonce must be 1..256 printable characters');
  }
  if (alg === 'ML-DSA-65' && !probeMlDsa65Dpop()) {
    throw unsupportedAlgError('ML-DSA-65');
  }
  const key = typeof privateKey === 'string' || Buffer.isBuffer(privateKey)
    ? crypto.createPrivateKey(privateKey)
    : privateKey;
  if (!key || key.type !== 'private') throw new TypeError('privateKey must be a private KeyObject or PEM');
  const inferred = inferAlgFromKey(key);
  const effectiveAlg = alg ?? inferred;
  const algMatchesKey = effectiveAlg === inferred || (inferred === 'EdDSA' && effectiveAlg === 'Ed25519');
  if (!DPOP_SUPPORTED_ALGS.includes(effectiveAlg) || !algMatchesKey) {
    throw new RangeError(`DPoP alg ${effectiveAlg} does not match private key (${inferred})`);
  }
  if (effectiveAlg === 'ML-DSA-65' && !probeMlDsa65Dpop()) {
    throw unsupportedAlgError('ML-DSA-65');
  }
  const rawPublicJwk = crypto.createPublicKey(key).export({ format: 'jwk' });
  let publicJwk;
  if (effectiveAlg === 'ES256') {
    publicJwk = { kty: 'EC', crv: rawPublicJwk.crv, x: rawPublicJwk.x, y: rawPublicJwk.y };
  } else if (effectiveAlg === 'ML-DSA-65') {
    publicJwk = { kty: 'AKP', alg: 'ML-DSA-65', pub: rawPublicJwk.pub };
  } else {
    publicJwk = { kty: 'OKP', crv: rawPublicJwk.crv, x: rawPublicJwk.x };
  }

  const header = { typ: DPOP_HEADER_TYPE, alg: effectiveAlg, jwk: publicJwk };
  const payload = { jti, htm: upperMethod, htu, iat };
  if (accessToken !== null) payload.ath = computeAccessTokenHash(accessToken);
  if (nonce !== null) payload.nonce = nonce;

  const signingInput = `${encodeB64UrlJson(header)}.${encodeB64UrlJson(payload)}`;
  const sigBytes = effectiveAlg === 'ES256'
    ? crypto.sign('sha256', Buffer.from(signingInput, 'ascii'), { key, dsaEncoding: 'ieee-p1363' })
    : crypto.sign(null, Buffer.from(signingInput, 'ascii'), key);
  const proof = `${signingInput}.${sigBytes.toString('base64url')}`;
  return { proof, header, payload, thumbprint: jwkThumbprint(publicJwk) };
}

// Bounded jti replay cache: fixed max entries, TTL <= 300s, wall-clock rollback resets.
export function createDpopReplayCache({ ttlMs = MAX_TTL_SEC * 1000, maxEntries = 4096, nowFn = () => Date.now() } = {}) {
  if (!Number.isSafeInteger(ttlMs) || ttlMs < 1 || ttlMs > MAX_TTL_SEC * 1000) {
    throw new RangeError('ttlMs must be 1..300000');
  }
  if (!Number.isSafeInteger(maxEntries) || maxEntries < 1 || maxEntries > 100_000) {
    throw new RangeError('maxEntries must be 1..100000');
  }
  const entries = new Map();
  let lastNow = -Infinity;
  function sweep(now) {
    for (const [k, exp] of entries) if (now >= exp) entries.delete(k);
  }
  return {
    checkAndRecord(key, nowMs = nowFn()) {
      const now = Number.isFinite(nowMs) ? nowMs : nowFn();
      if (now < lastNow) entries.clear();
      lastNow = now;
      sweep(now);
      if (entries.has(key)) return false;
      if (entries.size >= maxEntries) {
        entries.delete(entries.keys().next().value);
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

// Verify an RFC 9449 DPoP proof JWT against method, URI, optional expected cnf.jkt,
// accessToken, nonce, allowedAlgorithms, and replayCache.
export function verifyDpopProof(
  proof,
  {
    method,
    url,
    expectedThumbprint = null,
    accessToken = null,
    expectedNonce = null,
    allowedAlgorithms = null,
    now = Math.floor(Date.now() / 1000),
    maxAgeSec = 60,
    maxFutureSkewSec = 60,
    replayCache = null,
  } = {},
) {
  if (!Number.isSafeInteger(now) || now <= 0) {
    throw new RangeError('now must be a positive integer');
  }
  if (!Number.isSafeInteger(maxAgeSec) || maxAgeSec < 1 || maxAgeSec > MAX_TTL_SEC) {
    throw new RangeError('maxAgeSec must be 1..300');
  }
  if (!Number.isSafeInteger(maxFutureSkewSec) || maxFutureSkewSec < 0 || maxFutureSkewSec > MAX_TTL_SEC) {
    throw new RangeError('maxFutureSkewSec must be 0..300');
  }
  if (allowedAlgorithms !== null && (
    !Array.isArray(allowedAlgorithms) ||
    allowedAlgorithms.length === 0 ||
    !allowedAlgorithms.every((a) => typeof a === 'string' && DPOP_SUPPORTED_ALGS.includes(a))
  )) {
    throw new RangeError('allowedAlgorithms must be null or a non-empty array of supported DPoP algorithms');
  }
  if (typeof proof !== 'string' || proof.length === 0 || Buffer.byteLength(proof, 'utf8') > MAX_PROOF_BYTES) {
    return { ok: false, code: 'DPOP_MALFORMED' };
  }
  const parts = proof.split('.');
  if (parts.length !== 3 || !parts.every((p) => p.length > 0 && B64URL_RE.test(p))) {
    return { ok: false, code: 'DPOP_MALFORMED' };
  }
  const [headerSeg, payloadSeg, sigSeg] = parts;
  const header = decodeB64UrlJson(headerSeg);
  const payload = decodeB64UrlJson(payloadSeg);
  if (!header || !payload) return { ok: false, code: 'DPOP_MALFORMED' };

  if (header.typ !== DPOP_HEADER_TYPE) return { ok: false, code: 'DPOP_INVALID_TYP' };
  if (typeof header.alg !== 'string' || !DPOP_SUPPORTED_ALGS.includes(header.alg)) {
    return { ok: false, code: 'DPOP_UNSUPPORTED_ALG' };
  }
  if (allowedAlgorithms !== null && !allowedAlgorithms.includes(header.alg)) {
    return { ok: false, code: 'DPOP_ALG_NOT_ALLOWED' };
  }
  if (header.alg === 'ML-DSA-65' && !probeMlDsa65Dpop()) {
    return { ok: false, code: 'UNSUPPORTED_ALGORITHM' };
  }
  if (!isPlainObject(header.jwk)) return { ok: false, code: 'DPOP_JWK_INVALID' };
  if (hasPrivateJwkParams(header.jwk)) return { ok: false, code: 'DPOP_PRIVATE_JWK_FORBIDDEN' };

  if (header.alg === 'ES256' && (header.jwk.kty !== 'EC' || header.jwk.crv !== 'P-256')) {
    return { ok: false, code: 'DPOP_JWK_ALG_MISMATCH' };
  }
  if ((header.alg === 'EdDSA' || header.alg === 'Ed25519') && (header.jwk.kty !== 'OKP' || header.jwk.crv !== 'Ed25519')) {
    return { ok: false, code: 'DPOP_JWK_ALG_MISMATCH' };
  }
  if (header.alg === 'ML-DSA-65' && (header.jwk.kty !== 'AKP' || header.jwk.alg !== 'ML-DSA-65' || typeof header.jwk.pub !== 'string')) {
    return { ok: false, code: 'DPOP_JWK_ALG_MISMATCH' };
  }

  let publicKey;
  let thumbprint;
  try {
    publicKey = crypto.createPublicKey({ key: header.jwk, format: 'jwk' });
    thumbprint = jwkThumbprint(header.jwk);
  } catch {
    return { ok: false, code: 'DPOP_JWK_INVALID' };
  }

  const signingInput = Buffer.from(`${headerSeg}.${payloadSeg}`, 'ascii');
  const sigBytes = Buffer.from(sigSeg, 'base64url');
  let valid = false;
  try {
    valid = header.alg === 'ES256'
      ? crypto.verify('sha256', signingInput, { key: publicKey, dsaEncoding: 'ieee-p1363' }, sigBytes)
      : crypto.verify(null, signingInput, publicKey, sigBytes);
  } catch {
    valid = false;
  }
  if (!valid) return { ok: false, code: 'DPOP_SIGNATURE_INVALID' };

  if (expectedThumbprint !== null && !constantTimeEqualsString(thumbprint, expectedThumbprint)) {
    return { ok: false, code: 'DPOP_THUMBPRINT_MISMATCH' };
  }

  const expectedHtm = String(method || '').toUpperCase();
  if (!ALLOWED_METHODS.has(expectedHtm) || payload.htm !== expectedHtm) {
    return { ok: false, code: 'DPOP_HTM_MISMATCH' };
  }

  let expectedHtu;
  try {
    expectedHtu = canonicalizeHtu(url);
  } catch {
    return { ok: false, code: 'DPOP_HTU_MISMATCH' };
  }
  if (payload.htu !== expectedHtu) {
    return { ok: false, code: 'DPOP_HTU_MISMATCH' };
  }

  if (typeof payload.jti !== 'string' || payload.jti.length === 0 || payload.jti.length > 128 || /[\u0000-\u001f\u007f]/.test(payload.jti)) {
    return { ok: false, code: 'DPOP_JTI_INVALID' };
  }
  if (!Number.isSafeInteger(payload.iat) || payload.iat <= 0) return { ok: false, code: 'DPOP_IAT_INVALID' };
  if (payload.iat - now > maxFutureSkewSec) return { ok: false, code: 'DPOP_FUTURE' };
  if (now - payload.iat > maxAgeSec) return { ok: false, code: 'DPOP_EXPIRED' };

  if (accessToken !== null) {
    let expectedAth;
    try {
      expectedAth = computeAccessTokenHash(accessToken);
    } catch {
      return { ok: false, code: 'DPOP_ATH_MISMATCH' };
    }
    if (typeof payload.ath !== 'string' || !constantTimeEqualsString(payload.ath, expectedAth)) {
      return { ok: false, code: 'DPOP_ATH_MISMATCH' };
    }
  }

  if (expectedNonce !== null) {
    if (typeof payload.nonce !== 'string' || !constantTimeEqualsString(payload.nonce, expectedNonce)) {
      return { ok: false, code: 'DPOP_NONCE_MISMATCH' };
    }
  }

  if (replayCache) {
    const fresh = replayCache.checkAndRecord(`${thumbprint}:${payload.jti}`, now * 1000);
    if (!fresh) return { ok: false, code: 'DPOP_REPLAY' };
  }

  return {
    ok: true,
    alg: header.alg,
    thumbprint,
    jti: payload.jti,
    htm: payload.htm,
    htu: payload.htu,
    iat: payload.iat,
    ath: typeof payload.ath === 'string' ? payload.ath : null,
    nonce: typeof payload.nonce === 'string' ? payload.nonce : null,
  };
}
