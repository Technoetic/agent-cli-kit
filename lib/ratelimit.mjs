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

// RFC 9110 Retry-After: delay-seconds or HTTP-date -> whole seconds (>= 0).
export function parseRetryAfter(value, now = Date.now()) {
  if (typeof value !== 'string' && typeof value !== 'number') return null;
  const text = String(value).trim();
  if (/^\d{1,9}$/.test(text)) return Number(text);
  const date = Date.parse(text);
  if (!Number.isFinite(date)) return null;
  return Math.max(0, Math.ceil((date - now) / 1000));
}

function headerReader(headers) {
  if (!headers) return () => null;
  if (typeof headers.get === 'function') return (name) => headers.get(name);
  const map = new Map();
  for (const [k, v] of Object.entries(headers)) {
    if (v === undefined) continue;
    map.set(k.toLowerCase(), Array.isArray(v) ? v.join(', ') : String(v));
  }
  return (name) => map.get(name.toLowerCase()) ?? null;
}

function boundedHeaderString(value, max = 128) {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  return trimmed.length > 0 && trimmed.length <= max && !/[\u0000-\u001f\u007f]/.test(trimmed) ? trimmed : null;
}

// Vendor-neutral quota/correlation header parser for BioQ (`X-RateLimit-*`),
// AstroQ (`X-Astroq-Quota-*`, `X-Astroq-Cache-*`) and IETF `RateLimit`.
// Missing or malformed values are returned as null; nothing is inferred.
export function parseQuotaHeaders(headers, { now = Date.now() } = {}) {
  const get = headerReader(headers);
  const nonNegInt = (name) => {
    const raw = boundedHeaderString(get(name), 32);
    return raw && /^\d{1,15}$/.test(raw) ? Number(raw) : null;
  };
  const rateLimitRaw = get('ratelimit');
  const parsedRateLimit = typeof rateLimitRaw === 'string' ? parseRateLimitHeader(rateLimitRaw) : { ok: false, reason: 'EMPTY' };
  const retryAfterRaw = get('retry-after');
  const result = {
    ratelimit: parsedRateLimit.ok ? {
      name: parsedRateLimit.name, available: parsedRateLimit.available,
      window_sec: parsedRateLimit.windowSec, cost: parsedRateLimit.cost,
    } : null,
    retry_after_sec: retryAfterRaw === null || retryAfterRaw === undefined ? null : parseRetryAfter(retryAfterRaw, now),
    request_id: boundedHeaderString(get('x-request-id'), 128),
    x_ratelimit: null,
    astroq: null,
  };
  const xl = nonNegInt('x-ratelimit-limit');
  const xr = nonNegInt('x-ratelimit-remaining');
  const xreset = boundedHeaderString(get('x-ratelimit-reset'), 64);
  const xperiod = boundedHeaderString(get('x-ratelimit-period'), 16);
  const xkind = boundedHeaderString(get('x-ratelimit-kind'), 32);
  if (xl !== null || xr !== null || xreset !== null || xperiod !== null || xkind !== null) {
    result.x_ratelimit = {
      limit: xl,
      remaining: xr,
      reset: xreset,
      period: xperiod,
      ...(xkind !== null ? { kind: xkind } : {}),
    };
  }
  const aql = nonNegInt('x-astroq-quota-limit');
  const aqr = nonNegInt('x-astroq-quota-remaining');
  const aqf = nonNegInt('x-astroq-quota-refunded');
  const cacheState = boundedHeaderString(get('x-astroq-cache'), 16);
  const staleAge = nonNegInt('x-astroq-stale-age');
  const stored = boundedHeaderString(get('x-astroq-stored'), 64);
  const staleReason = boundedHeaderString(get('x-astroq-stale-reason'), 64);
  const via = boundedHeaderString(get('x-astroq-via'), 32);
  const bioqCache = boundedHeaderString(get('x-bioq-cache'), 16);
  if (aql !== null || aqr !== null || aqf !== null) {
    result.astroq = { quota_limit: aql, quota_remaining: aqr, quota_refunded: aqf };
  }
  const cache = (cacheState !== null || staleAge !== null || stored !== null || via !== null || bioqCache !== null)
    ? {
        state: cacheState ?? bioqCache,
        stale_age_s: staleAge,
        stored_at: stored,
        stale_reason: staleReason,
        via,
        ...(bioqCache !== null && cacheState === null ? { provider: 'bioq' } : {}),
      }
    : null;
  return { ...result, cache };
}

// Classifies HTTP 429 rate-limit / quota responses from BioQ (quota_exceeded,
// free_capacity, slow_down + X-RateLimit-Kind/Period/Reset), AstroQ
// (X-Astroq-Quota-*, bucket, signin), and IETF draft-12 RateLimit headers into one structured view.
export function classifyRateLimitError({ status, httpStatus, body = null, headers = null, now = Date.now() } = {}) {
  const effectiveStatus = status ?? httpStatus ?? 429;
  const quota = parseQuotaHeaders(headers, { now });
  const b = body && typeof body === 'object' && !Array.isArray(body) ? body : {};
  const rawErr = typeof b.error === 'string' ? b.error.trim().toLowerCase() : '';
  let category = 'rate_limited';
  if (effectiveStatus === 529) category = 'overloaded';
  else if (rawErr === 'free_capacity') category = 'free_capacity';
  else if (rawErr === 'rate_limited_heavy' || rawErr === 'rate_limited_fanout' || rawErr === 'busy') category = rawErr;
  else if (rawErr === 'slow_down' || rawErr === 'burst_limit') category = 'slow_down';
  else if (rawErr === 'quota_exceeded' || quota.x_ratelimit?.remaining === 0 || quota.astroq?.quota_remaining === 0) {
    category = 'quota_exceeded';
  }
  const kind = boundedHeaderString(typeof b.kind === 'string' ? b.kind : null, 32) ?? quota.x_ratelimit?.kind ?? null;
  const period = boundedHeaderString(typeof b.period === 'string' ? b.period : null, 16) ?? quota.x_ratelimit?.period ?? null;
  const bucket = boundedHeaderString(typeof b.bucket === 'string' ? b.bucket : null, 64) ?? kind;
  const plan = boundedHeaderString(typeof b.plan === 'string' ? b.plan : null, 32);
  const resetsAt = boundedHeaderString(typeof b.resets_at === 'string' ? b.resets_at : null, 64) ?? quota.x_ratelimit?.reset ?? null;
  const limit = Number.isSafeInteger(b.limit) && b.limit >= 0
    ? b.limit
    : quota.x_ratelimit?.limit ?? quota.astroq?.quota_limit ?? null;
  const remaining = Number.isSafeInteger(b.remaining) && b.remaining >= 0
    ? b.remaining
    : quota.x_ratelimit?.remaining ?? quota.astroq?.quota_remaining ?? quota.ratelimit?.available ?? null;
  let signinUrl = null;
  if (typeof b.signin === 'string' && b.signin.length <= 512 && !/[\s\x00-\x1f\x7f\p{Cf}]/u.test(b.signin)) {
    try {
      const parsed = new URL(b.signin);
      if (parsed.protocol === 'https:' && parsed.hostname.length > 0 && !parsed.username && !parsed.password) {
        signinUrl = parsed.href;
      }
    } catch { /* ignore malformed signin URL */ }
  }
  return {
    status: effectiveStatus,
    category,
    retryable: category === 'slow_down' || category === 'overloaded' || category === 'busy' ||
      category === 'rate_limited_heavy' || category === 'rate_limited_fanout' || quota.retry_after_sec !== null,
    kind,
    bucket,
    period,
    plan,
    limit,
    remaining,
    resets_at: resetsAt,
    retry_after_sec: quota.retry_after_sec,
    request_id: quota.request_id,
    ...(signinUrl !== null ? { signin_url: signinUrl } : {}),
  };
}

// AstroQ v1.26.0 per-host upstream circuit breaker: a 429, 503, or 529 closes
// that specific upstream host for its Retry-After (else exponential backoff
// baseCooldownSec doubling up to maxCooldownSec), failing fast without retrying
// a throttling upstream.
export function createUpstreamCircuitBreaker({
  baseCooldownSec = 60,
  maxCooldownSec = 900,
  maxHosts = 256,
  nowFn = Date.now,
} = {}) {
  assertPositiveInt(baseCooldownSec, 'baseCooldownSec');
  assertPositiveInt(maxCooldownSec, 'maxCooldownSec');
  if (maxCooldownSec < baseCooldownSec) {
    throw new RangeError('maxCooldownSec must be >= baseCooldownSec');
  }
  if (!Number.isInteger(maxHosts) || maxHosts < 1 || maxHosts > 4096) {
    throw new RangeError('maxHosts must be an integer in 1..4096');
  }
  if (typeof nowFn !== 'function') throw new TypeError('nowFn must be a function');

  const hosts = new Map();

  function normalizeHost(host) {
    if (typeof host !== 'string' || host.trim().length === 0 || host.length > 255) {
      throw new TypeError('host must be a non-empty string (<= 255)');
    }
    return host.trim().toLowerCase();
  }

  function pruneIfFull() {
    const now = nowFn();
    for (const [h, st] of hosts) {
      if (now > st.openUntilMs + maxCooldownSec * 1000) hosts.delete(h);
    }
    while (hosts.size >= maxHosts) {
      const oldest = hosts.keys().next().value;
      hosts.delete(oldest);
    }
  }

  function check(host) {
    const key = normalizeHost(host);
    const now = nowFn();
    const st = hosts.get(key);
    if (!st) {
      return {
        open: false,
        host: key,
        remaining_sec: 0,
        open_until_iso: null,
        consecutive_failures: 0,
      };
    }
    if (st.openUntilMs <= now) {
      // Keep recent failure history through the half-open probe window so consecutive
      // failed probes still double the cooldown (60s -> 120s -> ... -> maxCooldownSec);
      // clear only once the decay window has elapsed or recordSuccess() is called.
      if (now > st.openUntilMs + maxCooldownSec * 1000) {
        hosts.delete(key);
        return {
          open: false,
          host: key,
          remaining_sec: 0,
          open_until_iso: null,
          consecutive_failures: 0,
        };
      }
      return {
        open: false,
        host: key,
        remaining_sec: 0,
        open_until_iso: null,
        consecutive_failures: st.failures,
      };
    }
    const remainingSec = Math.max(1, Math.ceil((st.openUntilMs - now) / 1000));
    return {
      open: true,
      host: key,
      remaining_sec: remainingSec,
      open_until_iso: new Date(st.openUntilMs).toISOString(),
      consecutive_failures: st.failures,
      last_status: st.lastStatus,
    };
  }

  function recordFailure(host, { status = 429, retryAfterHeader = null } = {}) {
    const key = normalizeHost(host);
    const now = nowFn();
    const prev = hosts.get(key);
    const failures = prev && prev.openUntilMs > now - maxCooldownSec * 1000 ? prev.failures + 1 : 1;
    const parsedRetry = retryAfterHeader !== null && retryAfterHeader !== undefined
      ? parseRetryAfter(retryAfterHeader, now)
      : null;
    const backoffSec = Math.min(maxCooldownSec, baseCooldownSec * (2 ** Math.min(failures - 1, 10)));
    const cooldownSec = parsedRetry !== null && parsedRetry > 0
      ? Math.min(maxCooldownSec, parsedRetry)
      : backoffSec;
    if (!prev) pruneIfFull();
    const openUntilMs = now + cooldownSec * 1000;
    hosts.set(key, { openUntilMs, failures, lastStatus: status });
    return check(key);
  }

  function recordSuccess(host) {
    const key = normalizeHost(host);
    hosts.delete(key);
    return { open: false, host: key, remaining_sec: 0, open_until_iso: null, consecutive_failures: 0 };
  }

  function snapshot() {
    const out = [];
    for (const key of [...hosts.keys()]) {
      const state = check(key);
      if (state.open) out.push(state);
    }
    return out;
  }

  return Object.freeze({ check, recordFailure, recordSuccess, snapshot });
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
