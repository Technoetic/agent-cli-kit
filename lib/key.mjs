// Fixed-width AI Agent CLI Key format, offline CRC32 gate, O(1) peppered HMAC-SHA256 verification,
// Shannon entropy estimator, and Gitleaks TOML rule generator.
// Default 3-char vendor ('agk') produces exactly 70 ASCII bytes:
//   <3B-vendor>_ro_(live|test)_<8B-Crockford-Base32-keyId>_<43B-Base62-secret><6B-Base62-CRC32>
//   12B prefix + 8B keyId + 1B '_' + 43B secret + 6B CRC32 = 70B.

import crypto from 'node:crypto';

export const BASE62_ALPHABET = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';
export const CROCKFORD_BASE32_ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ'; // excludes I, L, O, U
export const DEFAULT_VENDOR = 'agk';
export const SECRET_BYTES = 32;        // 256 bits OS CSPRNG
export const SECRET_BASE62_LEN = 43;   // 43 * log2(62) = 256.03 bits >= 256 bits
export const KEY_ID_LEN = 8;           // 32^8 = 2^40 unique IDs
export const CHECKSUM_BASE62_LEN = 6;  // 62^6 = 56,800,235,584 > 2^32 (35.73 bits)

const VENDOR_RE = /^[a-z][a-z0-9]{1,7}$/;
const ENV_SET = new Set(['live', 'test']);
const HEX_SHA256_RE = /^[0-9a-f]{64}$/i;

const CRC_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i++) {
  let c = i;
  for (let k = 0; k < 8; k++) {
    c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
  }
  CRC_TABLE[i] = c >>> 0;
}

export function crc32(asciiString) {
  let crc = 0xFFFFFFFF;
  for (let i = 0; i < asciiString.length; i++) {
    const code = asciiString.charCodeAt(i);
    if (code > 0x7F) {
      throw new RangeError('crc32 expects ASCII input');
    }
    crc = CRC_TABLE[(crc ^ code) & 0xFF] ^ (crc >>> 8);
  }
  return (crc ^ 0xFFFFFFFF) >>> 0;
}

export function encodeBase62Fixed(buf, fixedLen) {
  if (!Buffer.isBuffer(buf)) {
    throw new TypeError('encodeBase62Fixed expects a Buffer');
  }
  let num = buf.length === 0 ? 0n : BigInt(`0x${buf.toString('hex')}`);
  const chars = [];
  while (num > 0n) {
    chars.push(BASE62_ALPHABET[Number(num % 62n)]);
    num /= 62n;
  }
  while (chars.length < fixedLen) chars.push('0');
  if (chars.length > fixedLen) {
    throw new RangeError(`Base62 length overflow: ${chars.length} > ${fixedLen}`);
  }
  return chars.reverse().join('');
}

export function crc32Base62(asciiBody) {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(crc32(asciiBody), 0);
  return encodeBase62Fixed(b, CHECKSUM_BASE62_LEN);
}

export function validateVendor(vendor) {
  if (typeof vendor !== 'string' || !VENDOR_RE.test(vendor)) {
    throw new RangeError('vendor must match /^[a-z][a-z0-9]{1,7}$/ (e.g. "agk" for 70-byte keys)');
  }
  return vendor;
}

export function expectedKeyLength(vendor = DEFAULT_VENDOR) {
  validateVendor(vendor);
  return vendor.length + 67;
}

export function mintKeyId() {
  const bytes = crypto.randomBytes(5); // 40 bits
  let n = BigInt(`0x${bytes.toString('hex')}`);
  let out = '';
  for (let i = 0; i < KEY_ID_LEN; i++) {
    out = CROCKFORD_BASE32_ALPHABET[Number(n & 31n)] + out;
    n >>= 5n;
  }
  return out;
}

export function mintKey({ vendor = DEFAULT_VENDOR, env = 'live' } = {}) {
  validateVendor(vendor);
  if (!ENV_SET.has(env)) {
    throw new RangeError('env must be "live" or "test"');
  }
  const keyId = mintKeyId();
  const secret = encodeBase62Fixed(crypto.randomBytes(SECRET_BYTES), SECRET_BASE62_LEN);
  const body = `${vendor}_ro_${env}_${keyId}_${secret}`;
  const checksum = crc32Base62(body);
  const token = `${body}${checksum}`;
  return { vendor, env, keyId, secret, checksum, token, length: token.length };
}

const GENERIC_KEY_RE = /^([a-z][a-z0-9]{1,7})_ro_(live|test)_([0-9A-HJKMNP-TV-Z]{8})_([0-9A-Za-z]{43})([0-9A-Za-z]{6})$/;

export function parseAndVerifyKey(token, { vendor = null, expectedEnv = null } = {}) {
  if (typeof token !== 'string') {
    return { ok: false, reason: 'TYPE' };
  }
  if (vendor !== null) {
    validateVendor(vendor);
    if (token.length !== expectedKeyLength(vendor)) {
      return { ok: false, reason: 'LENGTH' };
    }
  } else if (token.length < 69 || token.length > 75) {
    return { ok: false, reason: 'LENGTH' };
  }

  const m = GENERIC_KEY_RE.exec(token);
  if (!m) {
    return { ok: false, reason: 'FORMAT' };
  }
  const [, parsedVendor, env, keyId, secret, checksum] = m;
  if (vendor !== null && parsedVendor !== vendor) {
    return { ok: false, reason: 'VENDOR_MISMATCH' };
  }
  if (expectedEnv !== null && env !== expectedEnv) {
    return { ok: false, reason: 'ENV_MISMATCH' };
  }
  const body = `${parsedVendor}_ro_${env}_${keyId}_${secret}`;
  const expectedChecksum = crc32Base62(body);
  if (expectedChecksum !== checksum) {
    return { ok: false, reason: 'CHECKSUM' };
  }
  return { ok: true, vendor: parsedVendor, env, keyId, secret, checksum, length: token.length };
}

function assertPepper(pepper) {
  if (typeof pepper !== 'string' && !Buffer.isBuffer(pepper)) {
    throw new TypeError('pepper must be a Buffer or string');
  }
  const buf = Buffer.isBuffer(pepper) ? pepper : Buffer.from(pepper, 'utf8');
  if (buf.length < 32) {
    throw new RangeError('pepper must be at least 32 bytes (256 bits)');
  }
  return buf;
}

function parseTimestampMs(val) {
  if (val instanceof Date) return val.getTime();
  if (typeof val === 'number') return Number.isFinite(val) ? val : NaN;
  if (typeof val === 'string') return Date.parse(val);
  return NaN;
}

function lookupPepper(peppersByVersion, version) {
  if (!Number.isInteger(version) || version < 0) return null;
  if (peppersByVersion instanceof Map) {
    return peppersByVersion.get(version) ?? null;
  }
  if (peppersByVersion && typeof peppersByVersion === 'object') {
    const key = String(version);
    if (Object.hasOwn(peppersByVersion, key)) {
      return peppersByVersion[key];
    }
  }
  return null;
}

function computeMaxPepperVersion(peppersByVersion) {
  if (peppersByVersion instanceof Map) {
    const nums = [...peppersByVersion.keys()].filter((k) => Number.isInteger(k));
    return nums.length ? Math.max(...nums) : 0;
  }
  if (peppersByVersion && typeof peppersByVersion === 'object') {
    const nums = Object.keys(peppersByVersion)
      .filter((k) => /^\d+$/.test(k))
      .map(Number);
    return nums.length ? Math.max(...nums) : 0;
  }
  return 0;
}

export function computeKeyDigest(rawToken, pepper) {
  if (typeof rawToken !== 'string' || rawToken.length === 0) {
    throw new TypeError('rawToken must be a non-empty string');
  }
  return crypto.createHmac('sha256', assertPepper(pepper)).update(rawToken, 'utf8').digest();
}

export async function verifyKeyAgainstRecord(
  rawToken,
  lookupByKeyId,
  peppersByVersion,
  { vendor = null, expectedEnv = null, currentPepperVersion = null, now = Date.now() } = {},
) {
  const parsed = parseAndVerifyKey(rawToken, { vendor, expectedEnv });
  if (!parsed.ok) {
    return { ok: false, reason: parsed.reason, dbQueries: 0, needsLazyRehash: false };
  }

  const row = await lookupByKeyId(parsed.keyId);
  if (!row || typeof row !== 'object') {
    return { ok: false, reason: 'NOT_FOUND', keyId: parsed.keyId, dbQueries: 1, needsLazyRehash: false };
  }

  const pepper = lookupPepper(peppersByVersion, row.pepper_version);
  if (pepper === null || pepper === undefined) {
    return { ok: false, reason: 'PEPPER_MISSING', keyId: parsed.keyId, dbQueries: 1, needsLazyRehash: false };
  }

  let expectedDigest;
  if (Buffer.isBuffer(row.key_digest) && row.key_digest.length === 32) {
    expectedDigest = row.key_digest;
  } else if (typeof row.key_digest === 'string' && HEX_SHA256_RE.test(row.key_digest)) {
    expectedDigest = Buffer.from(row.key_digest, 'hex');
  } else {
    return { ok: false, reason: 'INVALID_DIGEST', keyId: parsed.keyId, dbQueries: 1, needsLazyRehash: false };
  }

  const actualDigest = computeKeyDigest(rawToken, pepper);
  if (actualDigest.length !== expectedDigest.length || !crypto.timingSafeEqual(actualDigest, expectedDigest)) {
    return { ok: false, reason: 'DIGEST_MISMATCH', keyId: parsed.keyId, dbQueries: 1, needsLazyRehash: false };
  }

  // Fail closed on any non-null revoked_at that cannot be parsed or is <= now
  if (row.revoked_at !== null && row.revoked_at !== undefined) {
    const revokedMs = parseTimestampMs(row.revoked_at);
    if (Number.isNaN(revokedMs) || now >= revokedMs) {
      return { ok: false, reason: 'REVOKED', keyId: parsed.keyId, dbQueries: 1, needsLazyRehash: false };
    }
  }

  if (row.expires_at === null || row.expires_at === undefined) {
    return { ok: false, reason: 'MISSING_EXPIRY', keyId: parsed.keyId, dbQueries: 1, needsLazyRehash: false };
  }
  const expiresMs = parseTimestampMs(row.expires_at);
  if (Number.isNaN(expiresMs) || now >= expiresMs) {
    return { ok: false, reason: 'EXPIRED', keyId: parsed.keyId, dbQueries: 1, needsLazyRehash: false };
  }

  const maxPepperVersion = currentPepperVersion ?? computeMaxPepperVersion(peppersByVersion);

  return {
    ok: true,
    keyId: parsed.keyId,
    env: parsed.env,
    vendor: parsed.vendor,
    policy: row.policy ?? null,
    dbQueries: 1,
    needsLazyRehash: row.pepper_version < maxPepperVersion,
  };
}

export function shannonEntropy(str) {
  if (typeof str !== 'string' || str.length === 0) return 0;
  const counts = new Map();
  for (const ch of str) {
    counts.set(ch, (counts.get(ch) || 0) + 1);
  }
  let h = 0;
  for (const c of counts.values()) {
    const p = c / str.length;
    h -= p * Math.log2(p);
  }
  return h;
}

function escapeTomlString(str) {
  if (/[\r\n\u0000-\u001F\u007F]/.test(String(str))) {
    throw new RangeError('TOML string fields must not contain newlines or control characters');
  }
  return String(str).replace(/\\/g, '\\\\').replace(/"/g, '\\"');
}

export function generateGitleaksRule({
  vendor = DEFAULT_VENDOR,
  id = `${vendor}-agent-ro-key`,
  description = `Read-only AI Agent CLI Key (${vendor})`,
  entropy = 4.2,
} = {}) {
  validateVendor(vendor);
  if (typeof entropy !== 'number' || !Number.isFinite(entropy) || entropy < 0) {
    throw new RangeError('entropy must be a non-negative finite number');
  }
  return [
    '[[rules]]',
    `id = "${escapeTomlString(id)}"`,
    `description = "${escapeTomlString(description)}"`,
    `regex = '''\\b${vendor}_ro_(?:live|test)_[0-9A-HJKMNP-TV-Z]{8}_[0-9A-Za-z]{49}\\b'''`,
    `keywords = ["${vendor}_ro_live_", "${vendor}_ro_test_"]`,
    `entropy = ${entropy}`,
  ].join('\n') + '\n';
}
