// HMAC-SHA256 authenticated Keyset pagination cursor bound to key_id, route,
// canonical filter_hash, snapshot_cutoff_utc, and expiration timestamp.

import crypto from 'node:crypto';

export const DEFAULT_CURSOR_TTL_MS = 10 * 60 * 1000; // 10 minutes
export const MAX_CURSOR_BYTES = 2048;

function assertCursorKey(cursorKey) {
  const buf = Buffer.isBuffer(cursorKey) ? cursorKey : Buffer.from(String(cursorKey ?? ''), 'utf8');
  if (buf.length < 32) {
    throw new RangeError('cursorKey must be at least 32 bytes (256 bits)');
  }
  return buf;
}

export function canonicalizeJson(value) {
  if (value !== null && typeof value === 'object' && typeof value.toJSON === 'function') {
    value = value.toJSON();
  }
  if (value === null || typeof value !== 'object') {
    if (typeof value === 'undefined' || typeof value === 'function' || typeof value === 'symbol') {
      return 'null';
    }
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalizeJson(item)).join(',')}]`;
  }
  const keys = Object.keys(value)
    .filter((k) => {
      const t = typeof value[k];
      return t !== 'undefined' && t !== 'function' && t !== 'symbol';
    })
    .sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJson(value[k])}`).join(',')}}`;
}

export function hashFilterParams(params = {}) {
  const canonical = canonicalizeJson(params);
  const digest = crypto.createHash('sha256').update(canonical, 'utf8').digest('hex');
  return `sha256:${digest}`;
}

export function signCursor(payload, cursorKey, { ttlMs = DEFAULT_CURSOR_TTL_MS, now = Date.now() } = {}) {
  const key = assertCursorKey(cursorKey);
  if (!payload || typeof payload !== 'object') {
    throw new TypeError('payload must be an object');
  }
  for (const field of ['key_id', 'route', 'filter_hash', 'last_sort_key', 'snapshot_cutoff_utc']) {
    if (payload[field] === undefined || payload[field] === null || payload[field] === '') {
      throw new RangeError(`cursor payload missing required field: ${field}`);
    }
  }
  const exp = Number.isSafeInteger(payload.exp) ? payload.exp : now + ttlMs;
  const envelope = {
    v: 1,
    key_id: String(payload.key_id),
    route: String(payload.route),
    filter_hash: String(payload.filter_hash),
    last_sort_key: payload.last_sort_key,
    snapshot_cutoff_utc: String(payload.snapshot_cutoff_utc),
    exp,
  };
  const body = Buffer.from(JSON.stringify(envelope), 'utf8').toString('base64url');
  const mac = crypto.createHmac('sha256', key).update(body, 'utf8').digest('base64url');
  const token = `${body}.${mac}`;
  if (Buffer.byteLength(token, 'utf8') > MAX_CURSOR_BYTES) {
    throw new RangeError(`signed cursor exceeds ${MAX_CURSOR_BYTES} bytes`);
  }
  return token;
}

export function verifyCursor(
  cursor,
  expected,
  cursorKey,
  { now = Date.now(), maxBytes = MAX_CURSOR_BYTES } = {},
) {
  const key = assertCursorKey(cursorKey);
  if (typeof cursor !== 'string' || cursor.length === 0 || Buffer.byteLength(cursor, 'utf8') > maxBytes) {
    return { ok: false, code: 'CURSOR_INVALID' };
  }
  const parts = cursor.split('.');
  if (parts.length !== 2 || !parts[0] || !parts[1]) {
    return { ok: false, code: 'CURSOR_INVALID' };
  }
  const [body, mac] = parts;
  if (!/^[A-Za-z0-9_-]+$/.test(body) || !/^[A-Za-z0-9_-]+$/.test(mac)) {
    return { ok: false, code: 'CURSOR_INVALID' };
  }
  const expectedMac = crypto.createHmac('sha256', key).update(body, 'utf8').digest('base64url');
  const a = Buffer.from(mac, 'utf8');
  const b = Buffer.from(expectedMac, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return { ok: false, code: 'CURSOR_TAMPERED' };
  }

  let parsed;
  try {
    parsed = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
  } catch {
    return { ok: false, code: 'CURSOR_INVALID' };
  }

  if (!parsed || typeof parsed !== 'object' || parsed.v !== 1) {
    return { ok: false, code: 'CURSOR_INVALID' };
  }
  if (!Number.isSafeInteger(parsed.exp) || now >= parsed.exp) {
    return { ok: false, code: 'CURSOR_EXPIRED' };
  }
  if (
    !expected ||
    parsed.key_id !== expected.key_id ||
    parsed.route !== expected.route ||
    parsed.filter_hash !== expected.filter_hash
  ) {
    return { ok: false, code: 'CURSOR_BINDING_MISMATCH' };
  }
  return { ok: true, payload: parsed };
}
