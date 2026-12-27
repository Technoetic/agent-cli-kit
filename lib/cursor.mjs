// HMAC-SHA256 keyset cursor v2. Restart pagination rather than accepting v1's ambiguous filters.
import crypto from 'node:crypto';

export const DEFAULT_CURSOR_TTL_MS = 10 * 60 * 1000;
export const MAX_CURSOR_TTL_MS = DEFAULT_CURSOR_TTL_MS;
export const MAX_CURSOR_BYTES = 2048;
const MAX_FILTER_BYTES = 64 * 1024;
const plain = (v) => v !== null && typeof v === 'object' &&
  [null, Object.prototype].includes(Object.getPrototypeOf(v));
const validTime = (v) => Number.isSafeInteger(v) && v >= 0;
const validText = (v) => typeof v === 'string' && v.length > 0 && v.length <= 512 && !/[\x00-\x1f\x7f]/.test(v);
const validHash = (v) => typeof v === 'string' && /^sha256:[a-f0-9]{64}$/.test(v);
const validGeneration = (v) => typeof v === 'string' && v.length > 0 && v.length <= 64 && !/[\x00-\x1f\x7f]/.test(v);
const validUtc = (v) => typeof v === 'string' && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?Z$/.test(v) &&
  Number.isFinite(Date.parse(v)) && new Date(v).toISOString().slice(0,19) === v.slice(0,19);

function assertCursorKey(cursorKey) {
  if (!Buffer.isBuffer(cursorKey) && typeof cursorKey !== 'string') throw new TypeError('cursorKey must be bytes or a string');
  const buf = Buffer.isBuffer(cursorKey) ? cursorKey : Buffer.from(cursorKey, 'utf8');
  if (buf.length < 32) throw new RangeError('cursorKey must be at least 32 bytes (256 bits)');
  return buf;
}

// Only JSON data, no coercion, Date/toJSON, getters, undefined, holes, non-finite numbers.
export function canonicalizeJson(value) {
  const active = new Set();
  let budget = MAX_FILTER_BYTES;
  const spend = (s) => {
    budget -= Buffer.byteLength(s);
    if (budget < 0) throw new RangeError('canonical JSON exceeds byte limit');
    return s;
  };
  const visit = (v, depth) => {
    if (depth > 32) throw new RangeError('canonical JSON nesting exceeds limit');
    if (v === null || typeof v === 'string' || typeof v === 'boolean') return spend(JSON.stringify(v));
    if (typeof v === 'number' && Number.isFinite(v) && !Object.is(v, -0) &&
        (!Number.isInteger(v) || Number.isSafeInteger(v))) return spend(JSON.stringify(v));
    if (!plain(v) && !Array.isArray(v)) throw new TypeError('expected strict JSON data');
    if (active.has(v)) throw new TypeError('cyclic JSON data');
    active.add(v);
    const descriptors = Object.getOwnPropertyDescriptors(v);
    const keys = Reflect.ownKeys(descriptors);
    const array = Array.isArray(v);
    if (keys.some(k => typeof k !== 'string')) throw new TypeError('symbol key outside JSON');
    const ordered = array ? Array.from({length: Math.min(v.length, MAX_FILTER_BYTES)}, (_, i) => String(i)) : keys.sort();
    if (array && (v.length > MAX_FILTER_BYTES || keys.length !== v.length + 1)) throw new TypeError('expected dense JSON array');
    const items = [];
    // Sort by code units, as v1 did for ordinary JSON objects.
    for (const k of ordered) {
      if (typeof k !== 'string' || !descriptors[k] || !descriptors[k].enumerable || !('value' in descriptors[k])) throw new TypeError('expected enumerable JSON data properties');
      const val = visit(descriptors[k].value, depth + 1);
      items.push(array ? val : spend(JSON.stringify(k) + ':') + val);
    }
    active.delete(v);
    spend('[]' + ','.repeat(Math.max(0, items.length - 1)));
    return array ? '[' + items.join(',') + ']' : '{' + items.join(',') + '}';
  };
  return visit(value, 0);
}

export function hashFilterParams(params = {}) {
  if (!plain(params)) throw new TypeError('filter params must be a JSON object');
  return 'sha256:' + crypto.createHash('sha256').update(canonicalizeJson(params), 'utf8').digest('hex');
}

function validPayload(p) {
  if (!plain(p) || !validText(p.key_id) || !validText(p.route) || !validHash(p.filter_hash) ||
      !validUtc(p.snapshot_cutoff_utc) || p.last_sort_key === null ||
      p.last_sort_key === undefined || p.last_sort_key === '') return false;
  if (p.generation !== undefined && !validGeneration(p.generation)) return false;
  try { canonicalizeJson(p.last_sort_key); return true; } catch { return false; }
}

export function signCursor(payload, cursorKey, { ttlMs = DEFAULT_CURSOR_TTL_MS, now = Date.now() } = {}) {
  const key = assertCursorKey(cursorKey);
  if (!validPayload(payload)) throw new TypeError('invalid cursor payload');
  if (!validTime(now) || !Number.isSafeInteger(ttlMs) || ttlMs <= 0 || ttlMs > MAX_CURSOR_TTL_MS || !validTime(now + ttlMs)) throw new RangeError('invalid cursor time or TTL');
  const exp = payload.exp === undefined ? now + ttlMs : payload.exp;
  if (!validTime(exp) || exp <= now || exp > now + ttlMs) throw new RangeError('invalid cursor expiration');
  const envelope = { v: 2, key_id: payload.key_id, route: payload.route, filter_hash: payload.filter_hash,
    last_sort_key: payload.last_sort_key, snapshot_cutoff_utc: payload.snapshot_cutoff_utc, exp };
  // Optional generation (v0.4.0): absent on older v2 cursors, which still verify.
  if (payload.generation !== undefined) envelope.generation = payload.generation;
  const body = Buffer.from(canonicalizeJson(envelope), 'utf8').toString('base64url');
  const mac = crypto.createHmac('sha256', key).update(body, 'utf8').digest('base64url');
  const token = body + '.' + mac;
  if (Buffer.byteLength(token) > MAX_CURSOR_BYTES) throw new RangeError('signed cursor exceeds byte limit');
  return token;
}

export function verifyCursor(cursor, expected, cursorKey, { now = Date.now(), maxBytes = MAX_CURSOR_BYTES } = {}) {
  const key = assertCursorKey(cursorKey);
  if (!validTime(now) || !Number.isSafeInteger(maxBytes) || maxBytes <= 0 || maxBytes > MAX_CURSOR_BYTES ||
      typeof cursor !== 'string' || !cursor.length || Buffer.byteLength(cursor) > maxBytes) return { ok: false, code: 'CURSOR_INVALID' };
  const parts = cursor.split('.');
  if (parts.length !== 2 || !parts.every(p => /^[A-Za-z0-9_-]+$/.test(p))) return { ok: false, code: 'CURSOR_INVALID' };
  const [body, mac] = parts;
  const expectedMac = crypto.createHmac('sha256', key).update(body, 'utf8').digest('base64url');
  const a = Buffer.from(mac), b = Buffer.from(expectedMac);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return { ok: false, code: 'CURSOR_TAMPERED' };
  let parsed;
  try {
    const bytes = Buffer.from(body, 'base64url');
    if (bytes.toString('base64url') !== body) throw new Error();
    parsed = JSON.parse(bytes.toString('utf8'));
  } catch { return { ok: false, code: 'CURSOR_INVALID' }; }
  if (parsed?.v === 1) return { ok: false, code: 'CURSOR_VERSION_UNSUPPORTED' };
  if (parsed?.v !== 2 || !validPayload(parsed) || !validTime(parsed.exp) || parsed.exp - now > MAX_CURSOR_TTL_MS) return { ok: false, code: 'CURSOR_INVALID' };
  if (now >= parsed.exp) return { ok: false, code: 'CURSOR_EXPIRED' };
  if (!plain(expected) || parsed.key_id !== expected.key_id || parsed.route !== expected.route || parsed.filter_hash !== expected.filter_hash) return { ok: false, code: 'CURSOR_BINDING_MISMATCH' };
  return { ok: true, payload: parsed };
}
