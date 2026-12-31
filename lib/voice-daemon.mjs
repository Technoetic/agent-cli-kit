// Resident loopback voice daemon (zero dependencies, opt-in).
//
// Keeps read results in a bounded RAM LRU cache so a voice turn can fetch a
// <=512-byte `formatVoiceBrief()` JSON over local loopback IPC without paying
// Node process startup (~35-50 ms) on the query path: warm hits target
// p95 <= 5 ms. Stale hits answer immediately and schedule one singleflight
// background refresh (stale-while-revalidate); cache misses are bounded by a
// hard AbortController deadline (default 250 ms).
//
// HONEST LIMIT: this module bounds and accelerates only the CLI-controlled
// stages. External network RTT / remote DB, LLM inference, and TTS synthesis
// are outside CLI control, so end-to-end 1 second latency is NOT guaranteed.
// `allocateTurnBudget()` reports an honest slaMet / exceededStage breakdown.

import http from 'node:http';
import fs from 'node:fs';
import crypto from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { projectVoiceAnswer, validateAnswerSpec, withheldAnswer } from './voice-answer.mjs';
import { listenHardenedUnixSocket } from './transport.mjs';
import {
  formatVoiceBrief,
  runWithBudget,
  RECOMMENDED_VOICE_BUDGET_MS,
  VOICE_BRIEF_CONTRACT,
  VOICE_LIMITS,
} from './voice.mjs';

export const VOICE_DAEMON_CONTRACT = 'agent-cli-kit/voice/daemon/v1';
export const PREWARM_CONTRACT = 'agent-cli-kit/voice/prewarm/v1';
export const TURN_BUDGET_CONTRACT = 'agent-cli-kit/voice/turn-budget/v1';
export const DEFAULT_TURN_BUDGET_MS = 1000;
export const DEFAULT_DAEMON_DEADLINE_MS = RECOMMENDED_VOICE_BUDGET_MS; // 250
export const DEFAULT_PREWARM_INTERVAL_MS = 45_000;

export const VOICE_DAEMON_LIMITS = Object.freeze({
  host: '127.0.0.1',
  port: Object.freeze({ min: 0, max: 65535, default: 0 }),
  deadlineMs: Object.freeze({ min: 1, max: 60000, default: DEFAULT_DAEMON_DEADLINE_MS }),
  refreshDeadlineMs: Object.freeze({ min: 1, max: 60000, default: 5000 }),
  freshSec: Object.freeze({ min: 0, max: 604800, default: VOICE_LIMITS.snapshotFreshSec }),
  maxStaleSec: Object.freeze({ min: 0, max: 604800, default: VOICE_LIMITS.snapshotMaxStaleSec }),
  maxEntries: Object.freeze({ min: 1, max: 10000, default: 256 }),
  maxBytes: Object.freeze({ min: 1024, max: 64 * 1024 * 1024, default: 4 * 1024 * 1024 }),
  maxEntryBytes: VOICE_LIMITS.snapshotBytes,
  maxKeyLength: 256,
  maxBodyBytes: 16 * 1024,
  maxResponseBytes: 64 * 1024,
  briefBytes: VOICE_LIMITS.briefBytes,
  idleTimeoutMs: Object.freeze({ min: 0, max: 86400000, default: 300000 }),
  requestTimeoutMs: 10000,
  prewarmIntervalMs: Object.freeze({ min: 1000, max: 3600000, default: DEFAULT_PREWARM_INTERVAL_MS }),
  prewarmConcurrency: Object.freeze({ min: 1, max: 8, default: 1 }),
  prewarmKeys: 500,
  turnBudgetMs: Object.freeze({ min: 1, max: 60000, default: DEFAULT_TURN_BUDGET_MS }),
});

const object = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const round2 = (n) => Math.round(n * 100) / 100;
const sha256 = (value) => crypto.createHash('sha256').update(value, 'utf8').digest();
// Stable across field insertion order and explicit vs. default locale.
const scopeBinding = spec => sha256(JSON.stringify([
  spec.site, spec.command, spec.screen, spec.id, spec.unit, spec.asOf, spec.locale ?? 'en',
  spec.fields.id, spec.fields.value, spec.fields.unit,
])).toString('hex');
// Keep budget ownership private. A prewarmer and daemon may use the same
// rolling counter. Only the dispatcher should spend that counter.
const daemonBudgets = new WeakMap();

function checkReserve(count, budget) {
  if (!Number.isSafeInteger(count) || count < 0 ||
      (count > 0 && typeof budget?.status !== 'function')) {
    throw new RangeError('reserveCalls requires a budget with status()');
  }
}

function chargeBackground(budget, reserve) {
  if (reserve > 0) {
    const remaining = budget.status().remaining;
    if (!Number.isSafeInteger(remaining) || remaining <= reserve) return { ok: false };
  }
  return budget.charge();
}

function intInRange(value, name, spec) {
  if (!Number.isInteger(value) || value < spec.min || value > spec.max) {
    throw new RangeError(`${name} must be an integer within ${spec.min}..${spec.max}`);
  }
  return value;
}

function numberInRange(value, name, spec) {
  if (!Number.isFinite(value) || value < spec.min || value > spec.max) {
    throw new RangeError(`${name} must be a finite number within ${spec.min}..${spec.max}`);
  }
  return value;
}

function validKey(key) {
  return typeof key === 'string' && key.length >= 1 && key.length <= VOICE_DAEMON_LIMITS.maxKeyLength &&
    !/[\u0000-\u001f\u007f]/.test(key);
}

function assertKey(key) {
  if (!validKey(key)) {
    throw new RangeError(`key must be a 1..${VOICE_DAEMON_LIMITS.maxKeyLength} char string without control characters`);
  }
  return key;
}

function validateBudget(budget, name = 'callBudget') {
  if (budget === null || budget === undefined) return null;
  if (!object(budget) || typeof budget.charge !== 'function') {
    throw new TypeError(`${name} must expose charge() and status() (see createCallBudget in agent-cli-kit/overview)`);
  }
  return budget;
}

function validateNowMs(nowMs) {
  if (typeof nowMs !== 'function') throw new TypeError('nowMs must be a function');
  return nowMs;
}

// --- 1,000 ms turn budget allocator -----------------------------------------

// Splits a whole voice-turn budget across the CLI stage and the external stages
// (network RTT, LLM first token, TTS first audio). Pure function: the caller
// supplies its measured/estimated stage durations. Reports honestly whether the
// estimate fits and which stage crossed the line; when the external stages alone
// meet or exceed totalMs, `cliCanFix` is false because the CLI layer cannot fix
// an external overrun.
export function allocateTurnBudget(options = {}) {
  if (!object(options)) throw new TypeError('options must be an object');
  const {
    totalMs = DEFAULT_TURN_BUDGET_MS,
    cliMs = 0,
    rttMs = 0,
    llmMs = 0,
    ttsMs = 0,
  } = options;
  numberInRange(totalMs, 'totalMs', VOICE_DAEMON_LIMITS.turnBudgetMs);
  for (const [name, value] of [['cliMs', cliMs], ['rttMs', rttMs], ['llmMs', llmMs], ['ttsMs', ttsMs]]) {
    if (!Number.isFinite(value) || value < 0) throw new RangeError(`${name} must be a finite number >= 0`);
  }
  const total = round2(totalMs);
  const cli = round2(cliMs);
  const rtt = round2(rttMs);
  const llm = round2(llmMs);
  const tts = round2(ttsMs);
  const stageSpecs = [
    { stage: 'cli', ms: cli, controlled: 'cli' },
    { stage: 'rtt', ms: rtt, controlled: 'none' },
    { stage: 'llm', ms: llm, controlled: 'none' },
    { stage: 'tts', ms: tts, controlled: 'none' },
  ];
  let cumulative = 0;
  let exceededStage = null;
  const exceededStages = [];
  const stages = stageSpecs.map((s) => {
    cumulative = round2(cumulative + s.ms);
    const crossed = cumulative > total + 1e-9;
    if (crossed) {
      exceededStages.push(s.stage);
      if (exceededStage === null) exceededStage = s.stage;
    }
    return {
      stage: s.stage,
      controlled: s.controlled,
      ms: s.ms,
      cumulativeMs: cumulative,
      sharePct: total > 0 ? round2((s.ms / total) * 100) : 0,
    };
  });
  const externalMs = round2(rtt + llm + tts);
  const sumMs = round2(cli + externalMs);
  const remainingMs = round2(total - sumMs);
  const slaMet = sumMs <= total + 1e-9;
  const externalExhausts = externalMs >= total - 1e-9;
  const cliCanFix = !slaMet && !externalExhausts;
  const overBudgetByMs = Math.max(0, round2(sumMs - total));
  const recommendedCliBudgetMs = round2(Math.max(0, Math.min(total, total - externalMs)));
  let statement;
  if (slaMet) {
    statement = `Estimated turn total ${sumMs} ms fits within the ${total} ms budget (remaining ${remainingMs} ms). External stages (rtt, llm, tts) are caller-supplied estimates and are not controlled by the CLI.`;
  } else if (externalExhausts) {
    statement = `Estimated turn total ${sumMs} ms exceeds the ${total} ms budget by ${overBudgetByMs} ms (first exceeded at stage "${exceededStage}"). External stages alone need ${externalMs} ms (>= ${total} ms), so the CLI layer cannot fix this: end-to-end 1 s is not physically guaranteed.`;
  } else {
    statement = `Estimated turn total ${sumMs} ms exceeds the ${total} ms budget by ${overBudgetByMs} ms (first exceeded at stage "${exceededStage}"). External stages fit in ${total} ms; reduce the CLI stage to <= ${recommendedCliBudgetMs} ms (cliCanFix: true).`;
  }
  return {
    ok: true,
    contract: TURN_BUDGET_CONTRACT,
    totalMs: total,
    total_ms: total,
    cliMs: cli,
    cli_ms: cli,
    rttMs: rtt,
    rtt_ms: rtt,
    llmMs: llm,
    llm_ms: llm,
    ttsMs: tts,
    tts_ms: tts,
    externalMs,
    external_ms: externalMs,
    sumMs,
    sum_ms: sumMs,
    remainingMs,
    remaining_ms: remainingMs,
    slaMet,
    sla_met: slaMet,
    exceededStage,
    exceeded_stage: exceededStage,
    exceededStages,
    exceeded_stages: exceededStages,
    overBudgetByMs,
    over_budget_by_ms: overBudgetByMs,
    cliCanFix,
    cli_can_fix: cliCanFix,
    recommendedCliBudgetMs,
    recommended_cli_budget_ms: recommendedCliBudgetMs,
    stages,
    external_stages_controlled: false,
    statement,
  };
}

// --- loopback client helpers ------------------------------------------------

function validateClientOptions({ port, host, token, timeoutMs, socketPath = null }) {
  if (socketPath !== null) {
    if (typeof socketPath !== 'string' || !socketPath.startsWith('/') || socketPath.length > 108 || /[\u0000-\u001f\u007f]/.test(socketPath)) {
      throw new RangeError('socketPath must be an absolute Unix socket path (<= 108 bytes)');
    }
  } else {
    intInRange(port, 'port', { min: 1, max: 65535 });
    if (host !== '127.0.0.1') {
      throw new RangeError('daemon client connects to loopback 127.0.0.1 only');
    }
  }
  if (typeof token !== 'string' || token.length < 1 || token.length > 512 || /[\u0000-\u0020\u007f]/.test(token)) {
    throw new RangeError('token must be a 1..512 char string without whitespace or control characters');
  }
  intInRange(timeoutMs, 'timeoutMs', { min: 1, max: 60000 });
}

// Low-level one-shot HTTP request to a local voice daemon. Resolves with
// `{ httpStatus, data, bytes, elapsedMs }` or `{ httpStatus: 0, data: null,
// errorCode, elapsedMs }` for transport failures. The token is sent only in the
// X-Daemon-Token header and never appears in the returned object or errors.
export function voiceDaemonRequest({
  port,
  host = '127.0.0.1',
  socketPath = null,
  token,
  method = 'GET',
  path = '/health',
  body = null,
  timeoutMs = 1000,
  signal = null,
  budgetMs = null,
  expectedScope = null,
  turnId = null,
} = {}) {
  validateClientOptions({ port, host, token, timeoutMs, socketPath });
  if (signal !== null && !(signal instanceof AbortSignal)) throw new TypeError('Invalid signal');
  if (budgetMs !== null) intInRange(budgetMs, 'budgetMs', VOICE_DAEMON_LIMITS.deadlineMs);
  if (!['GET', 'POST'].includes(method)) throw new RangeError('method must be GET or POST');
  if (typeof path !== 'string' || path.length < 1 || path.length > 1024 || !path.startsWith('/') || /[\u0000-\u001f\u007f]/.test(path)) {
    throw new RangeError('path must be a 1..1024 char absolute path without control characters');
  }
  const startedAt = performance.now();
  const payload = body === null || body === undefined ? null : Buffer.from(JSON.stringify(body), 'utf8');
  const headers = { accept: 'application/json', 'x-daemon-token': token };
  if (expectedScope !== null) {
    if (typeof expectedScope !== 'string' || !/^[a-f0-9]{64}$/.test(expectedScope)) throw new TypeError('Invalid scope');
    headers['x-voice-scope'] = expectedScope;
  }
  if (turnId !== null) {
    if (!expectedScope || typeof turnId !== 'string' || !/^[a-zA-Z0-9-]{1,64}$/.test(turnId)) {
      throw new TypeError('Expected an opaque turn ID with an answer scope');
    }
    headers['x-voice-turn'] = turnId;
  }
  if (budgetMs !== null) headers['x-voice-budget-ms'] = String(budgetMs);
  if (payload !== null) {
    headers['content-type'] = 'application/json';
    headers['content-length'] = String(payload.length);
  }
  return new Promise((resolve) => {
    let settled = false;
    let timer = null;
    const finish = (value) => {
      if (settled) return;
      settled = true;
      if (timer !== null) clearTimeout(timer);
      resolve({ ...value, elapsedMs: round2(performance.now() - startedAt) });
    };
    const req = http.request(socketPath !== null ? { socketPath, path, method, headers, signal: signal ?? undefined } : { host, port, path, method, headers, signal: signal ?? undefined }, (res) => {
      const chunks = [];
      let size = 0;
      let tooLarge = false;
      res.on('data', (chunk) => {
        size += chunk.length;
        if (size > VOICE_DAEMON_LIMITS.maxResponseBytes) { tooLarge = true; return; }
        chunks.push(chunk);
      });
      res.on('end', () => {
        if (tooLarge) return finish({ httpStatus: res.statusCode, data: null, bytes: size, errorCode: 'RESPONSE_TOO_LARGE' });
        const raw = Buffer.concat(chunks).toString('utf8');
        let data = null;
        try { data = raw.length ? JSON.parse(raw) : null; } catch { data = null; }
        finish({
          httpStatus: res.statusCode,
          data,
          bytes: size,
          errorCode: data === null ? 'INVALID_JSON' : null,
          headers: res.headers,
        });
      });
      res.on('error', () => finish({ httpStatus: 0, data: null, bytes: size, errorCode: 'DAEMON_UNREACHABLE' }));
    });
    timer = setTimeout(() => {
      req.destroy();
      finish({ httpStatus: 0, data: null, bytes: 0, errorCode: 'CLIENT_TIMEOUT' });
    }, timeoutMs);
    req.on('error', (err) => finish({ httpStatus: 0, data: null, bytes: 0, errorCode: signal?.aborted ? 'CANCELLED' : 'DAEMON_UNREACHABLE', reason: err?.code ?? null }));
    if (payload !== null) req.write(payload);
    req.end();
  });
}

// Convenience client: fetch the voice brief for `key` from a running daemon.
// Returns the parsed brief JSON augmented with daemon metadata read from
// response headers (`httpStatus`, `clientElapsedMs`, `daemonCache`,
// `daemonState`, `daemonRefresh`, `daemonStored`). On transport failure it
// returns `{ ok:false, contract: VOICE_BRIEF_CONTRACT, errorCode, reason,
// status:'error', httpStatus:0, clientElapsedMs }`.
export async function queryVoiceDaemon({
  port,
  host = '127.0.0.1',
  socketPath = null,
  token,
  key,
  timeoutMs = 1000,
  signal = null,
  budgetMs = null,
  expected = null,
  turnId = null,
} = {}) {
  assertKey(key);
  const binding = expected === null ? null : scopeBinding(validateAnswerSpec(expected));
  const res = await voiceDaemonRequest({
    port,
    host,
    socketPath,
    token,
    method: 'GET',
    path: `/v1/brief?key=${encodeURIComponent(key)}`,
    timeoutMs: budgetMs === null ? timeoutMs : Math.min(timeoutMs, budgetMs),
    signal,
    budgetMs,
    expectedScope: binding,
    turnId,
  });
  const meta = {
    httpStatus: res.httpStatus,
    clientElapsedMs: res.elapsedMs,
    daemonCache: res.headers?.['x-daemon-cache'] ?? null,
    daemonState: res.headers?.['x-daemon-state'] ?? null,
    daemonRefresh: res.headers?.['x-daemon-refresh'] ?? null,
    daemonStored: res.headers?.['x-daemon-stored'] ?? null,
  };
  if (binding !== null && res.httpStatus === 200 && res.headers?.['x-voice-scope'] !== binding) {
    return { ...withheldAnswer('wrong_scope'), ...meta, httpStatus: 403 };
  }
  if (res.data !== null && object(res.data)) return { ...res.data, ...meta };
  const errorCode = res.errorCode ?? 'DAEMON_UNREACHABLE';
  return {
    ok: false,
    contract: VOICE_BRIEF_CONTRACT,
    errorCode,
    reason: errorCode.toLowerCase(),
    status: 'error',
    stale: false,
    ageSec: 0,
    truncated: false,
    ...meta,
  };
}

// --- resident daemon --------------------------------------------------------

// Starts a loopback-only resident daemon that serves voice briefs from a RAM
// LRU cache. `upstream(key, { signal, deadlineAt })` is called on a cache miss
// (bounded by deadlineMs) and by the background singleflight stale refresh
// (bounded by refreshDeadlineMs). Resolves once the server is listening.
export async function startVoiceDaemon(options = {}) {
  if (!object(options)) throw new TypeError('options must be an object');
  const {
    upstream,
    host = VOICE_DAEMON_LIMITS.host,
    port = VOICE_DAEMON_LIMITS.port.default,
    token = null,
    deadlineMs = VOICE_DAEMON_LIMITS.deadlineMs.default,
    refreshDeadlineMs = VOICE_DAEMON_LIMITS.refreshDeadlineMs.default,
    freshSec = VOICE_DAEMON_LIMITS.freshSec.default,
    maxStaleSec = VOICE_DAEMON_LIMITS.maxStaleSec.default,
    maxEntries = VOICE_DAEMON_LIMITS.maxEntries.default,
    maxBytes = VOICE_DAEMON_LIMITS.maxBytes.default,
    maxEntryBytes = VOICE_DAEMON_LIMITS.maxEntryBytes,
    briefMaxBytes = VOICE_DAEMON_LIMITS.briefBytes.default,
    callBudget = null,
    reserveCalls = 0,
    answerSpec = null,
    idleTimeoutMs = VOICE_DAEMON_LIMITS.idleTimeoutMs.default,
    nowMs = Date.now,
    describeKey = null,
    socketPath = null,
    socketMode = 0o600,
  } = options;
  if (typeof upstream !== 'function') throw new TypeError('upstream must be a function (key, { signal, deadlineAt }) => Promise<object>');
  if (host !== VOICE_DAEMON_LIMITS.host) throw new RangeError('daemon binds loopback 127.0.0.1 only');
  if (socketPath !== null) {
    if (typeof socketPath !== 'string' || !socketPath.startsWith('/') || socketPath.length > 108 || /[\u0000-\u001f\u007f]/.test(socketPath)) {
      throw new RangeError('socketPath must be an absolute Unix socket path (<= 108 bytes)');
    }
    if (process.platform === 'win32') {
      throw new RangeError('socketPath Unix domain sockets are not available on Windows');
    }
  }
  intInRange(port, 'port', VOICE_DAEMON_LIMITS.port);
  intInRange(deadlineMs, 'deadlineMs', VOICE_DAEMON_LIMITS.deadlineMs);
  intInRange(refreshDeadlineMs, 'refreshDeadlineMs', VOICE_DAEMON_LIMITS.refreshDeadlineMs);
  intInRange(freshSec, 'freshSec', VOICE_DAEMON_LIMITS.freshSec);
  intInRange(maxStaleSec, 'maxStaleSec', VOICE_DAEMON_LIMITS.maxStaleSec);
  intInRange(maxEntries, 'maxEntries', VOICE_DAEMON_LIMITS.maxEntries);
  intInRange(maxBytes, 'maxBytes', VOICE_DAEMON_LIMITS.maxBytes);
  intInRange(maxEntryBytes, 'maxEntryBytes', { min: 1, max: VOICE_DAEMON_LIMITS.maxBytes.max });
  intInRange(briefMaxBytes, 'briefMaxBytes', VOICE_LIMITS.briefBytes);
  intInRange(idleTimeoutMs, 'idleTimeoutMs', VOICE_DAEMON_LIMITS.idleTimeoutMs);
  validateNowMs(nowMs);
  validateBudget(callBudget);
  checkReserve(reserveCalls, callBudget);
  if (answerSpec !== null && typeof answerSpec !== 'function') throw new TypeError('Expected an answerSpec resolver');
  if (describeKey !== null && typeof describeKey !== 'function') throw new TypeError('describeKey must be a function');

  let sessionToken;
  if (token === null || token === undefined) {
    sessionToken = crypto.randomBytes(32).toString('base64url');
  } else {
    if (typeof token !== 'string' || token.length < 16 || token.length > 512 || /[\u0000-\u0020\u007f]/.test(token)) {
      throw new RangeError('token must be a 16..512 char string without whitespace or control characters');
    }
    sessionToken = token;
  }
  const tokenDigest = sha256(sessionToken);
  const tokenMatches = (provided) => {
    if (typeof provided !== 'string' || provided.length === 0 || provided.length > 512) return false;
    try { return crypto.timingSafeEqual(sha256(provided), tokenDigest); } catch { return false; }
  };

  // --- RAM LRU cache --------------------------------------------------------
  const cache = new Map();
  let cachedBytes = 0;
  let boundPort = 0;
  let closed = false;
  let closePromise = null;
  let idleTimer = null;
  const lifecycleAbort = new AbortController();
  const refreshInFlight = new Map();
  const misses = new Map();
  const refreshControllers = new Map();
  const startedAtMs = nowMs();
  const startedWallMs = performance.now();
  const stats = {
    requests: 0,
    health: 0,
    briefs: 0,
    freshHits: 0,
    staleHits: 0,
    misses: 0,
    missJoined: 0,
    deadlineExceeded: 0,
    upstreamErrors: 0,
    budgetSkipped: 0,
    refreshes: 0,
    refreshFailures: 0,
    refreshJoined: 0,
    evictions: 0,
    unauthorized: 0,
    invalidHost: 0,
    notFound: 0,
    methodNotAllowed: 0,
    badRequests: 0,
    shutdowns: 0,
    serverErrors: 0,
  };

  const cacheDelete = (key) => {
    const entry = cache.get(key);
    if (!entry) return false;
    cache.delete(key);
    cachedBytes -= entry.bytes;
    return true;
  };

  const cacheSet = (key, payload, storedAtMs, binding) => {
    let bytes;
    try { bytes = Buffer.byteLength(JSON.stringify(payload), 'utf8'); } catch { return null; }
    if (bytes > maxEntryBytes || bytes > maxBytes) return null;
    if (cache.has(key)) cacheDelete(key);
    cache.set(key, { key, payload, bytes, storedAtMs, binding });
    cachedBytes += bytes;
    while (cache.size > maxEntries || cachedBytes > maxBytes) {
      const oldest = cache.keys().next().value;
      if (oldest === undefined) break;
      cacheDelete(oldest);
      stats.evictions += 1;
    }
    if (!cache.has(key)) return null; // the just-inserted entry could not fit
    return { bytes, storedAtMs };
  };

  const cacheGet = (key, now, binding) => {
    const entry = cache.get(key);
    if (!entry) return null;
    const ageMs = Math.max(0, now - entry.storedAtMs);
    if (entry.binding !== binding || ageMs > maxStaleSec * 1000 ||
        (answerSpec && (!Number.isFinite(ageMs) || now < entry.storedAtMs || ageMs > freshSec * 1000))) {
      cacheDelete(key);
      return null;
    }
    // LRU touch: move to the most-recently-used end.
    cache.delete(key);
    cache.set(key, entry);
    return { entry, ageMs };
  };

  const briefLabel = (key) => {
    if (describeKey) {
      const desc = describeKey(key);
      if (object(desc)) {
        const out = {};
        if (desc.resource !== undefined && desc.resource !== null) out.resource = String(desc.resource);
        if (desc.action !== undefined && desc.action !== null) out.action = String(desc.action);
        if (desc.id !== undefined && desc.id !== null) out.id = String(desc.id);
        return out;
      }
    }
    return { resource: key };
  };

  const makeBrief = (key, payload, opts) => formatVoiceBrief(payload, {
    ...briefLabel(key),
    maxBytes: briefMaxBytes,
    ...opts,
  });

  // Resolve the expected identity on every access. In strict mode only the
  // projected answer enters RAM. No raw row, arbitrary label or stale fallback.
  const policyFor = key => {
    if (!answerSpec) return { binding: '', spec: null };
    try {
      const spec = validateAnswerSpec(answerSpec(key));
      return { binding: scopeBinding(spec), spec };
    } catch {
      return null;
    }
  };
  const prepare = (value, policy) => {
    if (!policy.spec) return value;
    const answer = projectVoiceAnswer(value, policy.spec);
    return Buffer.byteLength(JSON.stringify(answer)) <= briefMaxBytes ? answer : withheldAnswer('too_large');
  };

  const labelFor = (key) => {
    const l = briefLabel(key);
    return [l.resource, l.action, l.id].filter(Boolean).join(' ') || 'request';
  };

  const failureBody = (key, { errorCode, status, title, extras = {} }) => {
    if (answerSpec) return { ...withheldAnswer(status), errorCode, ...extras };
    const brief = formatVoiceBrief(null, {
      ...briefLabel(key),
      ok: false,
      status,
      reason: errorCode,
      headline: `${labelFor(key)}: ${title}`,
      maxBytes: briefMaxBytes,
    });
    return { ...brief, errorCode, ...extras };
  };

  const protocolError = (errorCode, reason = null) => ({
    ok: false,
    contract: VOICE_DAEMON_CONTRACT,
    errorCode,
    ...(reason ? { reason } : {}),
  });

  const combinedSignal = (deadlineSignal, extraSignal) => {
    const signals = [deadlineSignal, lifecycleAbort.signal];
    if (extraSignal) signals.push(extraSignal);
    return AbortSignal.any(signals);
  };

  const scheduleRefresh = (key, { signal: extraSignal = null, reserve = 0 } = {}) => {
    if (closed) return { state: 'closed', promise: null };
    if (extraSignal?.aborted) return { state: 'cancelled', promise: null };
    const policy = policyFor(key);
    if (!policy) {
      invalidate(key);
      return { state: 'unavailable', promise: null };
    }
    const existing = refreshInFlight.get(key);
    if (existing) {
      stats.refreshJoined += 1;
      return { state: 'in-flight', promise: existing };
    }
    if (misses.has(key)) return { state: 'busy', promise: null };
    if (callBudget) {
      const charged = chargeBackground(callBudget, Math.max(reserve, reserveCalls));
      if (!charged.ok) {
        stats.budgetSkipped += 1;
        return { state: 'budget-skipped', promise: null, retryAfterSec: charged.retryAfterSec ?? null };
      }
    }
    const owner = new AbortController();
    refreshControllers.set(key, owner);
    const promise = (async () => {
      let confirmed = false;
      try {
        const outcome = await runWithBudget(
          ({ signal, deadlineAt }) => upstream(key, { signal, deadlineAt }),
          { budgetMs: refreshDeadlineMs, nowMs, signal: combinedSignal(owner.signal, extraSignal) },
        );
        if (outcome.ok && !owner.signal.aborted && policyFor(key)?.binding === policy.binding) {
          if (!object(outcome.value)) {
            stats.refreshFailures += 1;
            return { ok: false, refreshed: false, reason: 'invalid_payload', errorCode: 'UPSTREAM_ERROR', elapsedMs: outcome.elapsedMs };
          }
          const payload = prepare(outcome.value, policy);
          if (answerSpec && !payload.speakable) {
            cacheDelete(key);
            stats.refreshFailures += 1;
            return { ok: false, refreshed: false, reason: payload.status, errorCode: 'ANSWER_WITHHELD' };
          }
          const stored = cacheSet(key, payload, nowMs(), policy.binding);
          confirmed = stored !== null;
          stats.refreshes += 1;
          return { ok: true, refreshed: true, cached: stored !== null, elapsedMs: outcome.elapsedMs };
        }
        stats.refreshFailures += 1;
        if (outcome.reason === 'deadline_exceeded') {
          return { ok: false, refreshed: false, reason: 'deadline_exceeded', errorCode: 'DEADLINE_EXCEEDED', elapsedMs: outcome.elapsedMs };
        }
        return { ok: false, refreshed: false, reason: 'error', errorCode: 'UPSTREAM_ERROR', elapsedMs: outcome.elapsedMs };
      } catch {
        stats.refreshFailures += 1;
        return { ok: false, refreshed: false, reason: 'error', errorCode: 'UPSTREAM_ERROR', elapsedMs: 0 };
      } finally {
        if (refreshControllers.get(key) === owner) {
          if (answerSpec && !confirmed) cacheDelete(key);
          refreshInFlight.delete(key);
          refreshControllers.delete(key);
        }
      }
    })();
    refreshInFlight.set(key, promise);
    promise.catch(() => {}); // background refresh failures are never unhandled
    return { state: 'scheduled', promise };
  };

  const sendJson = (res, status, body, headers = {}) => {
    if (res.writableEnded || res.destroyed) return;
    const payload = JSON.stringify(body);
    res.writeHead(status, {
      'content-type': 'application/json; charset=utf-8',
      'content-length': Buffer.byteLength(payload, 'utf8'),
      'cache-control': 'no-store',
      'x-content-type-options': 'nosniff',
      'x-daemon-contract': VOICE_DAEMON_CONTRACT,
      ...headers,
    });
    res.end(payload);
  };

  const healthBody = () => ({
    ok: true,
    contract: VOICE_DAEMON_CONTRACT,
    status: closed ? 'closed' : 'ok',
    uptimeMs: Math.max(0, Math.round(performance.now() - startedWallMs)),
    entries: cache.size,
    bytes: cachedBytes,
    refreshInFlight: refreshInFlight.size,
    limits: {
      maxEntries,
      maxBytes,
      maxEntryBytes,
      deadlineMs,
      refreshDeadlineMs,
      freshSec,
      maxStaleSec,
      briefMaxBytes,
      idleTimeoutMs,
    },
    stats: { ...stats },
  });

  const invalidate = key => {
    assertKey(key);
    const flight = misses.get(key);
    const owner = refreshControllers.get(key);
    misses.delete(key);
    refreshInFlight.delete(key);
    refreshControllers.delete(key);
    const deleted = cacheDelete(key);
    flight?.controller.abort();
    owner?.abort();
    return deleted;
  };

  const handleBrief = async (res, key, budgetMs, requestedScope, turnId) => {
    stats.briefs += 1;
    const started = performance.now();
    const now = nowMs();
    const policy = policyFor(key);
    if (!policy) {
      invalidate(key);
      return sendJson(res, 403, withheldAnswer('wrong_scope'));
    }
    if (requestedScope !== undefined) {
      if (!policy.spec || requestedScope !== policy.binding) return sendJson(res, 403, withheldAnswer('wrong_scope'));
      res.setHeader('x-voice-scope', policy.binding);
    }
    const got = cacheGet(key, now, policy.binding);
    if (got) {
      const { entry, ageMs } = got;
      const ageSec = Math.floor(ageMs / 1000);
      if (ageMs <= freshSec * 1000) {
        stats.freshHits += 1;
        const brief = answerSpec ? entry.payload : makeBrief(key, entry.payload, { stale: false, ageSec, ok: true });
        sendJson(res, 200, brief, { 'x-daemon-cache': 'hit', 'x-daemon-state': 'fresh', 'x-daemon-refresh': 'none' });
        return;
      }
      stats.staleHits += 1;
      const scheduled = scheduleRefresh(key);
      const brief = makeBrief(key, entry.payload, {
        stale: true, ageSec, ok: true, reason: 'stale_cache', refreshRecommended: true,
      });
      sendJson(res, 200, brief, {
        'x-daemon-cache': 'hit',
        'x-daemon-state': 'stale',
        'x-daemon-refresh': scheduled.state,
      });
      return;
    }
    stats.misses += 1;
    const headers = { 'x-daemon-cache': 'miss', 'x-daemon-state': 'miss' };
    const fail = (code, errorCode, status, title, extras) =>
      sendJson(res, code, failureBody(key, { errorCode, status, title, extras }), headers);
    let flight = misses.get(key);
    // A correction may arrive before the previous HTTP disconnect. A daemon
    // receiving turn IDs is dedicated to one authenticated conversation.
    if (flight && (flight.binding !== policy.binding || flight.turnId !== turnId)) {
      invalidate(key);
      flight = null;
    }
    if (flight) {
      stats.missJoined += 1;
    } else {
      if (callBudget) {
        const charged = callBudget.charge();
        if (!charged.ok) {
          stats.budgetSkipped += 1;
          headers['retry-after'] = String(charged.retryAfterSec ?? 1);
          return fail(429, 'CALL_BUDGET_EXCEEDED', 'error', 'Call budget exceeded',
            { retryAfterSec: charged.retryAfterSec ?? null, limit: charged.limit ?? null });
        }
      }
      // A slow background refresh must not overwrite a newer foreground answer.
      if (refreshControllers.has(key)) invalidate(key);
      const controller = new AbortController();
      flight = { controller, binding: policy.binding, turnId, waiters: 0 };
      misses.set(key, flight);
      flight.promise = runWithBudget(async ctx => {
        const value = await upstream(key, ctx);
        if (!object(value)) throw new TypeError('Invalid response');
        return prepare(value, policy);
      }, { budgetMs, nowMs, signal: combinedSignal(controller.signal, null) })
        .then(outcome => {
          if (outcome.reason === 'deadline_exceeded') stats.deadlineExceeded += 1;
          else if (outcome.reason === 'error') stats.upstreamErrors += 1;
          if (outcome.ok && !controller.signal.aborted && !closed && policyFor(key)?.binding === flight.binding &&
              (!answerSpec || outcome.value.speakable)) {
            flight.stored = !!cacheSet(key, outcome.value, nowMs(), policy.binding);
          }
          return outcome;
        }).finally(() => {
          if (misses.get(key) === flight) misses.delete(key);
        });
    }

    // Each waiter may leave independently. Reclaim upstream work on the last disconnect.
    flight.waiters++;
    const leave = () => {
      if (--flight.waiters === 0 && misses.get(key) === flight) {
        misses.delete(key);
        flight.controller.abort();
      }
    };
    res.once('close', leave);
    const outcome = await flight.promise;
    if (res.destroyed) return;
    if (flight.controller.signal.aborted || closed || policyFor(key)?.binding !== policy.binding) {
      return fail(409, 'SUPERSEDED', 'cancelled', 'Request superseded');
    }
    const elapsed = Math.max(nowMs() - now, performance.now() - started);
    if (outcome.reason === 'deadline_exceeded' || elapsed >= budgetMs) {
      return fail(504, 'DEADLINE_EXCEEDED', 'timeout', 'Deadline exceeded',
        { budgetMs, elapsedMs: Math.round(elapsed) });
    }
    if (!outcome.ok) return fail(502, 'UPSTREAM_ERROR', 'error', 'Upstream error');
    if (answerSpec && !outcome.value.speakable) return sendJson(res, 422, outcome.value, headers);
    const brief = answerSpec ? outcome.value : makeBrief(key, outcome.value, { stale: false, ageSec: 0, ok: true });
    sendJson(res, 200, brief, {
      ...headers, 'x-daemon-state': 'fresh', 'x-daemon-refresh': 'none',
      'x-daemon-stored': flight.stored ? 'true' : 'false',
    });
  };

  const readBoundedBody = (req, res, onEnd) => {
    const declared = Number(req.headers['content-length'] ?? 0);
    if (Number.isFinite(declared) && declared > VOICE_DAEMON_LIMITS.maxBodyBytes) {
      stats.badRequests += 1;
      req.resume();
      sendJson(res, 413, protocolError('PAYLOAD_TOO_LARGE'), { connection: 'close' });
      return;
    }
    let size = 0;
    let rejected = false;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > VOICE_DAEMON_LIMITS.maxBodyBytes && !rejected) {
        rejected = true;
        stats.badRequests += 1;
        sendJson(res, 413, protocolError('PAYLOAD_TOO_LARGE'), { connection: 'close' });
        req.resume();
      }
    });
    req.on('end', () => {
      if (!rejected) onEnd();
    });
    req.on('error', () => {});
  };

  const server = http.createServer((req, res) => {
    armIdle();
    stats.requests += 1;
    let url;
    try {
      url = new URL(req.url ?? '/', 'http://127.0.0.1');
    } catch {
      stats.badRequests += 1;
      sendJson(res, 400, protocolError('INVALID_REQUEST'));
      return;
    }
    const hostHeader = String(req.headers.host ?? '').toLowerCase();
    const hostOk = socketPath !== null
      ? (hostHeader === 'localhost' || hostHeader === '127.0.0.1' || hostHeader === '[::1]')
      : (hostHeader === `127.0.0.1:${boundPort}` || hostHeader === `localhost:${boundPort}`);
    if (!hostOk) {
      stats.invalidHost += 1;
      sendJson(res, 403, protocolError('INVALID_HOST'));
      return;
    }
    if (!tokenMatches(req.headers['x-daemon-token'])) {
      stats.unauthorized += 1;
      sendJson(res, 401, protocolError('UNAUTHORIZED'));
      return;
    }
    if (url.pathname === '/health') {
      if (req.method !== 'GET') {
        stats.methodNotAllowed += 1;
        sendJson(res, 405, protocolError('METHOD_NOT_ALLOWED'), { allow: 'GET' });
        return;
      }
      stats.health += 1;
      sendJson(res, 200, healthBody());
      return;
    }
    if (url.pathname === '/v1/brief') {
      if (req.method !== 'GET') {
        stats.methodNotAllowed += 1;
        sendJson(res, 405, protocolError('METHOD_NOT_ALLOWED'), { allow: 'GET' });
        return;
      }
      const keys = url.searchParams.getAll('key');
      if (keys.length !== 1 || !validKey(keys[0])) {
        stats.badRequests += 1;
        sendJson(res, 400, protocolError('INVALID_KEY'));
        return;
      }
      const requested = req.headers['x-voice-budget-ms'];
      if (requested !== undefined && (!/^[1-9][0-9]{0,4}$/.test(requested) || Number(requested) > 60000)) {
        stats.badRequests += 1;
        return sendJson(res, 400, protocolError('INVALID_BUDGET'));
      }
      const scope = req.headers['x-voice-scope'];
      const turnId = req.headers['x-voice-turn'];
      if (turnId !== undefined && (!scope || !/^[a-zA-Z0-9-]{1,64}$/.test(turnId))) {
        stats.badRequests += 1;
        return sendJson(res, 400, protocolError('INVALID_TURN'));
      }
      handleBrief(res, keys[0], Math.min(deadlineMs, Number(requested ?? deadlineMs)), scope, turnId).catch(() => {
        stats.serverErrors += 1;
        sendJson(res, 500, protocolError('INTERNAL_ERROR'));
      });
      return;
    }
    if (url.pathname === '/shutdown') {
      if (req.method !== 'POST') {
        stats.methodNotAllowed += 1;
        sendJson(res, 405, protocolError('METHOD_NOT_ALLOWED'), { allow: 'POST' });
        return;
      }
      readBoundedBody(req, res, () => {
        stats.shutdowns += 1;
        const payload = JSON.stringify({ ok: true, contract: VOICE_DAEMON_CONTRACT, status: 'shutting_down' });
        res.writeHead(200, {
          'content-type': 'application/json; charset=utf-8',
          'content-length': Buffer.byteLength(payload, 'utf8'),
          'cache-control': 'no-store',
          'x-content-type-options': 'nosniff',
          'x-daemon-contract': VOICE_DAEMON_CONTRACT,
          connection: 'close',
        });
        res.end(payload, () => { setImmediate(() => { close().catch(() => {}); }); });
      });
      return;
    }
    stats.notFound += 1;
    sendJson(res, 404, protocolError('NOT_FOUND'));
  });

  let forceTimer = null;
  function close() {
    if (closePromise) return closePromise;
    closed = true;
    clearIdle();
    lifecycleAbort.abort();
    cache.clear();
    cachedBytes = 0;
    closePromise = new Promise((resolve) => {
      let done = false;
      const finish = () => {
        if (done) return;
        done = true;
        clearTimeout(forceTimer);
        if (socketPath !== null) {
          try { fs.unlinkSync(socketPath); } catch { /* socket already removed */ }
        }
        resolve({
          ok: true,
          contract: VOICE_DAEMON_CONTRACT,
          status: 'closed',
          uptimeMs: Math.max(0, Math.round(performance.now() - startedWallMs)),
          stats: { ...stats },
        });
      };
      try { server.close(() => finish()); } catch { finish(); }
      if (typeof server.closeIdleConnections === 'function') server.closeIdleConnections();
      forceTimer = setTimeout(() => {
        if (typeof server.closeAllConnections === 'function') server.closeAllConnections();
        finish();
      }, 250);
      if (typeof forceTimer.unref === 'function') forceTimer.unref();
    });
    return closePromise;
  }

  function clearIdle() {
    if (idleTimer !== null) {
      clearTimeout(idleTimer);
      idleTimer = null;
    }
  }

  function armIdle() {
    clearIdle();
    if (closed || idleTimeoutMs <= 0) return;
    idleTimer = setTimeout(() => { close().catch(() => {}); }, idleTimeoutMs);
    if (typeof idleTimer.unref === 'function') idleTimer.unref();
  }

  server.keepAliveTimeout = 5000;
  server.headersTimeout = 5000;
  server.requestTimeout = VOICE_DAEMON_LIMITS.requestTimeoutMs;
  server.on('clientError', (_err, socket) => {
    if (socket.writable && !socket.destroyed) socket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
    else if (!socket.destroyed) socket.destroy();
  });
  server.on('error', () => { stats.serverErrors += 1; });

  let listenInfo = null;
  if (socketPath !== null) {
    // B1 opt-in hardened UDS listen: umask + lstat owner/mode/non-symlink verification.
    listenInfo = await listenHardenedUnixSocket(server, socketPath, { mode: socketMode });
    boundPort = 0;
  } else {
    await new Promise((resolve, reject) => {
      const onError = (err) => reject(err);
      server.once('error', onError);
      server.listen({ host: '127.0.0.1', port, exclusive: true }, () => {
        server.removeListener('error', onError);
        resolve();
      });
    });
    boundPort = server.address().port;
  }
  armIdle();

  const daemon = {
    contract: VOICE_DAEMON_CONTRACT,
    transport: socketPath !== null ? 'uds' : 'tcp',
    host: '127.0.0.1',
    port: boundPort,
    token: sessionToken,
    baseUrl: socketPath !== null ? null : `http://127.0.0.1:${boundPort}`,
    ...(socketPath !== null ? { socketPath, socketMode: listenInfo?.mode ?? null, socketHardened: Boolean(listenInfo?.hardened) } : {}),
    startedAt: new Date(startedAtMs).toISOString(),
    close,
    isClosed: () => closed,
    health: () => healthBody(),
    stats: () => ({ ...stats, entries: cache.size, bytes: cachedBytes, refreshInFlight: refreshInFlight.size }),
    invalidate,
    refresh: async (key, ctx = {}) => {
      assertKey(key);
      if (ctx !== null && !object(ctx)) throw new TypeError('refresh context must be an object');
      const reserve = ctx?.reserveCalls ?? 0;
      checkReserve(reserve, callBudget);
      const scheduled = scheduleRefresh(key, { signal: ctx?.signal ?? null, reserve });
      if (!scheduled.promise) {
        return {
          ok: false,
          refreshed: false,
          state: scheduled.state,
          errorCode: scheduled.state === 'budget-skipped' ? 'CALL_BUDGET_EXCEEDED' : scheduled.state.toUpperCase(),
          ...(scheduled.retryAfterSec !== null && scheduled.retryAfterSec !== undefined ? { retryAfterSec: scheduled.retryAfterSec } : {}),
        };
      }
      const result = await scheduled.promise;
      return { ...result, state: scheduled.state };
    },
    waitForRefresh: (key) => refreshInFlight.get(key) ?? null,
  };
  daemonBudgets.set(daemon, callBudget);
  return daemon;
}

// --- background prewarm controller ------------------------------------------

// Refreshes a registered list of read keys on a fixed interval, outside the
// voice turn. Concurrency is capped (default 1), an optional callBudget is
// charged once per refresh (denied calls are skipped), duplicate keys never
// overlap (in-flight singleflight), and an overlapping pass is skipped. The
// interval timer is unref()ed and is always cleared by stop(): zero timer leak.
export function createPrewarmController(options = {}) {
  if (!object(options)) throw new TypeError('options must be an object');
  const {
    daemon = null,
    keys = [],
    refresh = null,
    intervalMs = VOICE_DAEMON_LIMITS.prewarmIntervalMs.default,
    concurrency = VOICE_DAEMON_LIMITS.prewarmConcurrency.default,
    callBudget = null,
    reserveCalls = 0,
    immediate = true,
  } = options;
  if (!Array.isArray(keys) || keys.length > VOICE_DAEMON_LIMITS.prewarmKeys) {
    throw new RangeError(`keys must be an array of at most ${VOICE_DAEMON_LIMITS.prewarmKeys} strings`);
  }
  for (const key of keys) assertKey(key);
  const uniqueKeys = [...new Set(keys)];
  intInRange(intervalMs, 'intervalMs', VOICE_DAEMON_LIMITS.prewarmIntervalMs);
  intInRange(concurrency, 'concurrency', VOICE_DAEMON_LIMITS.prewarmConcurrency);
  validateNowMs(Date.now);
  validateBudget(callBudget);
  const ownerBudget = daemonBudgets.get(daemon);
  const delegated = !!ownerBudget && (!callBudget || ownerBudget === callBudget);
  checkReserve(reserveCalls, delegated ? ownerBudget : callBudget);
  if (typeof refresh !== 'function' && (daemon === null || typeof daemon?.refresh !== 'function')) {
    throw new TypeError('refresh function or daemon with refresh() is required');
  }
  if (daemon !== null && typeof refresh === 'function') {
    throw new RangeError('pass either refresh or daemon, not both');
  }
  const refreshFn = typeof refresh === 'function'
    ? refresh
    : (key, ctx) => daemon.refresh(key, ctx);

  let running = false;
  let timer = null;
  let passPromise = null;
  let activePassAbort = null;
  const inFlight = new Set();
  const stats = {
    passes: 0,
    started: 0,
    refreshed: 0,
    failed: 0,
    budgetSkipped: 0,
    busySkipped: 0,
    skippedPasses: 0,
    lastPassAt: null,
    lastPassRefreshed: 0,
    lastPassFailed: 0,
  };

  const status = () => ({
    ok: true,
    contract: PREWARM_CONTRACT,
    running,
    keys: [...uniqueKeys],
    intervalMs,
    concurrency,
    inFlight: inFlight.size,
    passInProgress: passPromise !== null,
    stats: { ...stats },
  });

  const runPass = () => {
    if (passPromise) {
      stats.skippedPasses += 1;
      return Promise.resolve({ ok: true, skipped: true, reason: 'pass_in_progress', ...status() });
    }
    const passAbort = new AbortController();
    activePassAbort = passAbort;
    const queue = [...uniqueKeys];
    const passStats = { started: 0, refreshed: 0, failed: 0, budgetSkipped: 0, busySkipped: 0 };
    const worker = async () => {
      while (queue.length > 0) {
        if (passAbort.signal.aborted) break;
        const key = queue.shift();
        if (inFlight.has(key)) {
          passStats.busySkipped += 1;
          stats.busySkipped += 1;
          continue;
        }
        if (callBudget && !delegated) {
          const charged = chargeBackground(callBudget, reserveCalls);
          if (!charged.ok) {
            passStats.budgetSkipped += 1;
            stats.budgetSkipped += 1;
            continue;
          }
        }
        inFlight.add(key);
        passStats.started += 1;
        stats.started += 1;
        try {
          const out = await refreshFn(key, { signal: passAbort.signal, deadlineAt: Date.now() + intervalMs,
            ...(delegated ? { reserveCalls } : {}) });
          if (out?.state === 'budget-skipped' || out?.state === 'busy') {
            passStats.started -= 1;
            stats.started -= 1;
            const field = out.state === 'busy' ? 'busySkipped' : 'budgetSkipped';
            passStats[field] += 1;
            stats[field] += 1;
            continue;
          }
          const ok = out === undefined ? true : (object(out) ? out.ok !== false : out !== false);
          if (ok) { passStats.refreshed += 1; stats.refreshed += 1; }
          else { passStats.failed += 1; stats.failed += 1; }
        } catch {
          passStats.failed += 1;
          stats.failed += 1;
        } finally {
          inFlight.delete(key);
        }
      }
    };
    stats.passes += 1;
    stats.lastPassAt = new Date().toISOString();
    const workers = Array.from(
      { length: Math.min(concurrency, Math.max(1, uniqueKeys.length)) },
      () => worker(),
    );
    passPromise = Promise.all(workers)
      .then(() => {
        stats.lastPassRefreshed = passStats.refreshed;
        stats.lastPassFailed = passStats.failed;
        return { ok: true, skipped: false, aborted: passAbort.signal.aborted, ...passStats, status: status() };
      })
      .finally(() => {
        passPromise = null;
        if (activePassAbort === passAbort) activePassAbort = null;
      });
    return passPromise;
  };

  const start = () => {
    if (running) return status();
    running = true;
    timer = setInterval(() => {
      if (!running) return;
      runPass().catch(() => {});
    }, intervalMs);
    if (typeof timer.unref === 'function') timer.unref();
    if (immediate) {
      const kick = setImmediate(() => { if (running) runPass().catch(() => {}); });
      if (typeof kick.unref === 'function') kick.unref();
    }
    return status();
  };

  const stop = () => {
    const wasRunning = running;
    running = false;
    if (timer !== null) {
      clearInterval(timer);
      timer = null;
    }
    if (activePassAbort) {
      activePassAbort.abort();
      activePassAbort = null;
    }
    return { ok: true, wasRunning, ...status() };
  };

  return {
    start,
    stop,
    runPass,
    status,
    isRunning: () => running,
  };
}
