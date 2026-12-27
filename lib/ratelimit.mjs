// IETF draft-ietf-httpapi-ratelimit-headers-12 (2026-11-20) formatter & parser
// paired with RFC 9110 Retry-After baseline for HTTP 429 interoperability.
// In draft-12, RateLimit uses `a` (available quota), `w` (window seconds), `c` (cost),
// and optional `RateLimit-Partition` (replacing earlier draft `r`/`t`).

const SAFE_POLICY_NAME_RE = /^[A-Za-z0-9._:/-]+$/;

function assertNonNegativeInt(val, name) {
  if (!Number.isInteger(val) || val < 0) {
    throw new RangeError(`${name} must be a non-negative integer`);
  }
}

function assertPositiveInt(val, name) {
  if (!Number.isInteger(val) || val <= 0) {
    throw new RangeError(`${name} must be a positive integer`);
  }
}

function encodeByteSeq(str) {
  return `:${Buffer.from(String(str), 'utf8').toString('base64')}:`;
}

export function formatRateLimitPolicy({ name, quota, windowSec, partitionKey = null }) {
  if (typeof name !== 'string' || !SAFE_POLICY_NAME_RE.test(name)) {
    throw new RangeError('policy name must match /^[A-Za-z0-9._:/-]+$/');
  }
  assertPositiveInt(quota, 'quota');
  assertPositiveInt(windowSec, 'windowSec');
  let out = `"${name}";q=${quota};w=${windowSec}`;
  if (partitionKey !== null && partitionKey !== undefined && String(partitionKey).length > 0) {
    out += `;pk=${encodeByteSeq(partitionKey)}`;
  }
  return out;
}

export function formatRateLimit({ name, available, windowSec, cost = null, partitionKey = null }) {
  if (typeof name !== 'string' || !SAFE_POLICY_NAME_RE.test(name)) {
    throw new RangeError('policy name must match /^[A-Za-z0-9._:/-]+$/');
  }
  assertNonNegativeInt(available, 'available');
  assertNonNegativeInt(windowSec, 'windowSec');
  let out = `"${name}";a=${available};w=${windowSec}`;
  if (cost !== null && cost !== undefined) {
    assertPositiveInt(cost, 'cost');
    out += `;c=${cost}`;
  }
  if (partitionKey !== null && partitionKey !== undefined && String(partitionKey).length > 0) {
    out += `;pk=${encodeByteSeq(partitionKey)}`;
  }
  return out;
}

export function buildRateLimitHeaders({
  policyName = 'agent-ro-default',
  quota,
  remaining,
  windowSec,
  resetSec = windowSec,
  cost = null,
  partitionKey = null,
  retryAfterSec = null,
}) {
  const headers = {
    'RateLimit-Policy': formatRateLimitPolicy({
      name: policyName,
      quota,
      windowSec,
      partitionKey,
    }),
    RateLimit: formatRateLimit({
      name: policyName,
      available: remaining,
      windowSec: resetSec,
      cost,
      partitionKey,
    }),
  };
  if (partitionKey !== null && partitionKey !== undefined && String(partitionKey).length > 0) {
    headers['RateLimit-Partition'] = encodeByteSeq(partitionKey);
  }
  if (retryAfterSec !== null && retryAfterSec !== undefined) {
    assertNonNegativeInt(retryAfterSec, 'retryAfterSec');
    headers['Retry-After'] = String(retryAfterSec);
  } else if (remaining === 0) {
    headers['Retry-After'] = String(Math.max(1, resetSec));
  }
  return headers;
}

export function parseRateLimitHeader(headerValue) {
  if (typeof headerValue !== 'string' || headerValue.trim().length === 0) {
    return { ok: false, reason: 'EMPTY' };
  }
  const trimmed = headerValue.trim();
  const nameMatch = /^"([^"]+)"(.*)$/.exec(trimmed);
  if (!nameMatch) {
    return { ok: false, reason: 'SYNTAX' };
  }
  const [, name, rest] = nameMatch;
  const params = {};
  const legacyParams = [];
  for (const part of rest.split(';')) {
    const p = part.trim();
    if (!p) continue;
    const eq = p.indexOf('=');
    if (eq <= 0) return { ok: false, reason: 'PARAM_SYNTAX' };
    const k = p.slice(0, eq).trim();
    const v = p.slice(eq + 1).trim();
    if (k === 'r' || k === 't') {
      legacyParams.push(k);
    }
    if (/^\d+$/.test(v)) {
      params[k] = Number(v);
    } else if (/^:[A-Za-z0-9+/=]+:$/.test(v)) {
      params[k] = Buffer.from(v.slice(1, -1), 'base64').toString('utf8');
    } else {
      params[k] = v;
    }
  }
  return {
    ok: true,
    name,
    available: params.a ?? null,
    windowSec: params.w ?? null,
    cost: params.c ?? null,
    partitionKey: params.pk ?? null,
    legacyDraftParams: legacyParams,
  };
}
