import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import {
  DEFAULT_DAEMON_DEADLINE_MS,
  DEFAULT_PREWARM_INTERVAL_MS,
  DEFAULT_TURN_BUDGET_MS,
  PREWARM_CONTRACT,
  TURN_BUDGET_CONTRACT,
  VOICE_DAEMON_CONTRACT,
  VOICE_DAEMON_LIMITS,
  allocateTurnBudget,
  createPrewarmController,
  queryVoiceDaemon,
  startVoiceDaemon,
  voiceDaemonRequest,
} from '../lib/voice-daemon.mjs';
import { describeVoiceProfile, VOICE_BRIEF_CONTRACT } from '../lib/voice.mjs';
import { createCallBudget } from '../lib/overview.mjs';

const T0 = 1_800_000_000_000;
const KEY = 'work-orders list';
const PAGE = { items: [{ id: 'WO-0001', status: 'ready', good_qty: 10 }], truncated: false, next_cursor: null };

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitFor(predicate, timeoutMs = 1500, stepMs = 5) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await predicate()) return true;
    await sleep(stepMs);
  }
  return false;
}

// Raw loopback request so tests can forge the Host header or omit the token.
function rawRequest(port, { method = 'GET', path = '/health', headers = {}, body = null } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, method, path, headers }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const raw = Buffer.concat(chunks).toString('utf8');
        let json = null;
        try { json = JSON.parse(raw); } catch { /* empty */ }
        resolve({ status: res.statusCode, headers: res.headers, json, bytes: Buffer.byteLength(raw) });
      });
    });
    req.on('error', reject);
    if (body !== null) req.write(body);
    req.end();
  });
}

async function startDaemon(overrides = {}) {
  return startVoiceDaemon({
    upstream: async () => PAGE,
    idleTimeoutMs: 0,
    ...overrides,
  });
}

// --- token auth, Host validation, protocol errors ---------------------------

test('daemon rejects missing/wrong token on every endpoint and accepts the session token', async () => {
  const daemon = await startDaemon();
  try {
    assert.equal(typeof daemon.token, 'string');
    assert.ok(daemon.token.length >= 32, 'default token is a CSPRNG-sized session token');
    assert.equal(daemon.contract, VOICE_DAEMON_CONTRACT);

    const noToken = await rawRequest(daemon.port, { path: '/health' });
    assert.equal(noToken.status, 401);
    assert.equal(noToken.json.errorCode, 'UNAUTHORIZED');
    const wrongToken = await rawRequest(daemon.port, { path: '/health', headers: { 'x-daemon-token': 'x'.repeat(daemon.token.length) } });
    assert.equal(wrongToken.status, 401);
    const shortToken = await rawRequest(daemon.port, { path: '/health', headers: { 'x-daemon-token': 'abc' } });
    assert.equal(shortToken.status, 401);
    const briefNoToken = await rawRequest(daemon.port, { path: `/v1/brief?key=${encodeURIComponent(KEY)}` });
    assert.equal(briefNoToken.status, 401);
    const shutdownNoToken = await rawRequest(daemon.port, { method: 'POST', path: '/shutdown' });
    assert.equal(shutdownNoToken.status, 401);
    assert.equal(daemon.isClosed(), false, 'unauthorized shutdown must not close the daemon');

    const ok = await voiceDaemonRequest({ port: daemon.port, token: daemon.token, path: '/health' });
    assert.equal(ok.httpStatus, 200);
    assert.equal(ok.data.ok, true);
    assert.equal(ok.data.contract, VOICE_DAEMON_CONTRACT);
    // The token is never echoed in a response body.
    assert.equal(JSON.stringify(ok.data).includes(daemon.token), false);
  } finally {
    await daemon.close();
  }
});

test('daemon rejects a non-loopback Host header even with a valid token', async () => {
  const daemon = await startDaemon();
  try {
    const res = await rawRequest(daemon.port, { path: '/health', headers: { 'x-daemon-token': daemon.token, host: 'evil.example' } });
    assert.equal(res.status, 403);
    assert.equal(res.json.errorCode, 'INVALID_HOST');
    const wrongPort = await rawRequest(daemon.port, { path: '/health', headers: { 'x-daemon-token': daemon.token, host: `127.0.0.1:${daemon.port + 1}` } });
    assert.equal(wrongPort.status, 403);
    const localhostOk = await rawRequest(daemon.port, { path: '/health', headers: { 'x-daemon-token': daemon.token, host: `localhost:${daemon.port}` } });
    assert.equal(localhostOk.status, 200);
    assert.equal(daemon.stats().invalidHost, 2);
  } finally {
    await daemon.close();
  }
});

test('daemon returns structured 400/404/405/413 errors for malformed requests', async () => {
  const daemon = await startDaemon();
  const auth = { 'x-daemon-token': daemon.token };
  try {
    const missingKey = await rawRequest(daemon.port, { path: '/v1/brief', headers: auth });
    assert.equal(missingKey.status, 400);
    assert.equal(missingKey.json.errorCode, 'INVALID_KEY');
    const dupKey = await rawRequest(daemon.port, { path: `/v1/brief?key=${encodeURIComponent(KEY)}&key=other`, headers: auth });
    assert.equal(dupKey.status, 400);
    const longKey = await rawRequest(daemon.port, { path: `/v1/brief?key=${'k'.repeat(257)}`, headers: auth });
    assert.equal(longKey.status, 400);
    const wrongMethod = await rawRequest(daemon.port, { method: 'POST', path: '/health', headers: auth });
    assert.equal(wrongMethod.status, 405);
    assert.equal(wrongMethod.headers.allow, 'GET');
    const wrongBriefMethod = await rawRequest(daemon.port, { method: 'POST', path: `/v1/brief?key=x`, headers: auth });
    assert.equal(wrongBriefMethod.status, 405);
    const getShutdown = await rawRequest(daemon.port, { method: 'GET', path: '/shutdown', headers: auth });
    assert.equal(getShutdown.status, 405);
    assert.equal(getShutdown.headers.allow, 'POST');
    const notFound = await rawRequest(daemon.port, { path: '/nope', headers: auth });
    assert.equal(notFound.status, 404);
    assert.equal(notFound.json.errorCode, 'NOT_FOUND');
    const tooLarge = await rawRequest(daemon.port, {
      method: 'POST', path: '/shutdown', headers: { ...auth, 'content-length': String(VOICE_DAEMON_LIMITS.maxBodyBytes + 1) },
    });
    assert.equal(tooLarge.status, 413);
    assert.equal(tooLarge.json.errorCode, 'PAYLOAD_TOO_LARGE');
    assert.equal(daemon.isClosed(), false, '413 shutdown must not close the daemon');
  } finally {
    await daemon.close();
  }
});

test('startVoiceDaemon validates options and refuses non-loopback binding', async () => {
  await assert.rejects(() => startVoiceDaemon({}), /upstream must be a function/);
  await assert.rejects(() => startVoiceDaemon({ upstream: async () => ({}), host: '0.0.0.0' }), /loopback 127\.0\.0\.1 only/);
  await assert.rejects(() => startVoiceDaemon({ upstream: async () => ({}), token: 'short' }), /token must be a 16\.\.512/);
  await assert.rejects(() => startVoiceDaemon({ upstream: async () => ({}), port: 70000 }), /port must be an integer/);
  await assert.rejects(() => startVoiceDaemon({ upstream: async () => ({}), deadlineMs: 0 }), /deadlineMs must be an integer/);
  await assert.rejects(() => startVoiceDaemon({ upstream: async () => ({}), briefMaxBytes: 10 }), /briefMaxBytes must be an integer/);
  await assert.rejects(() => startVoiceDaemon({ upstream: async () => ({}), callBudget: {} }), /callBudget must expose charge/);
  await assert.rejects(() => startVoiceDaemon({ upstream: async () => ({}), describeKey: 'x' }), /describeKey must be a function/);
});

// --- RAM cache: fresh hit, stale hit + singleflight refresh, expiry, caps ---

test('RAM fresh hit returns formatVoiceBrief JSON immediately with 0 upstream calls', async () => {
  let calls = 0;
  const daemon = await startDaemon({
    upstream: async (key) => {
      calls += 1;
      assert.equal(key, KEY);
      return PAGE;
    },
  });
  try {
    const first = await queryVoiceDaemon({ port: daemon.port, token: daemon.token, key: KEY });
    assert.equal(first.httpStatus, 200);
    assert.equal(first.ok, true);
    assert.equal(first.contract, VOICE_BRIEF_CONTRACT);
    assert.equal(first.status, 'ok');
    assert.equal(first.stale, false);
    assert.equal(first.daemonCache, 'miss');
    assert.equal(first.daemonState, 'fresh');
    assert.equal(first.daemonStored, 'true');
    assert.equal(calls, 1);
    assert.ok(Buffer.byteLength(JSON.stringify(first)) <= 512 + 200, 'brief stays bounded');

    const started = performance.now();
    const second = await queryVoiceDaemon({ port: daemon.port, token: daemon.token, key: KEY });
    const elapsedMs = performance.now() - started;
    assert.equal(second.httpStatus, 200);
    assert.equal(second.ok, true);
    assert.equal(second.stale, false);
    assert.equal(second.ageSec, 0);
    assert.equal(second.daemonCache, 'hit');
    assert.equal(second.daemonState, 'fresh');
    assert.equal(second.contract, VOICE_BRIEF_CONTRACT);
    assert.equal(second.reason, undefined);
    assert.equal(second.refreshRecommended, undefined);
    assert.equal(calls, 1, 'fresh hit makes 0 upstream calls');
    assert.ok(elapsedMs < 250, `loopback hit should be fast (was ${elapsedMs.toFixed(1)} ms)`);
    assert.ok(Buffer.byteLength(JSON.stringify(second)) <= 512, 'default brief fits in 512 bytes');
    assert.equal(JSON.stringify(second).includes(daemon.token), false, 'token never appears in a brief');
    assert.equal(second.daemonRefresh, 'none');

    const stats = daemon.stats();
    assert.equal(stats.freshHits, 1);
    assert.equal(stats.misses, 1);
    assert.equal(stats.entries, 1);
    assert.ok(stats.bytes > 0);
  } finally {
    await daemon.close();
  }
});

test('stale hit answers immediately and schedules exactly one singleflight background refresh', async () => {
  let now = T0;
  let calls = 0;
  let releaseRefresh;
  const refreshGate = new Promise((resolve) => { releaseRefresh = resolve; });
  let refreshStarted = false;
  const updated = { items: [{ id: 'WO-0001', status: 'ready' }, { id: 'WO-0002', status: 'done' }], truncated: false, next_cursor: null };
  const daemon = await startDaemon({
    nowMs: () => now,
    freshSec: 60,
    maxStaleSec: 3600,
    refreshDeadlineMs: 1000,
    upstream: async (key, { signal }) => {
      calls += 1;
      if (calls === 1) return PAGE;
      refreshStarted = true;
      await Promise.race([
        refreshGate,
        new Promise((_, reject) => signal.addEventListener('abort', () => reject(new Error('aborted')), { once: true })),
      ]);
      return updated;
    },
  });
  try {
    const warm = await queryVoiceDaemon({ port: daemon.port, token: daemon.token, key: KEY });
    assert.equal(warm.daemonCache, 'miss');
    assert.equal(calls, 1);

    now = T0 + 120_000; // stale: 120 s > freshSec 60 s, within maxStaleSec 3600 s
    const started = performance.now();
    const hits = await Promise.all(Array.from({ length: 6 }, () => queryVoiceDaemon({ port: daemon.port, token: daemon.token, key: KEY })));
    const elapsedMs = performance.now() - started;
    for (const hit of hits) {
      assert.equal(hit.httpStatus, 200);
      assert.equal(hit.ok, true);
      assert.equal(hit.stale, true);
      assert.equal(hit.ageSec, 120);
      assert.equal(hit.reason, 'stale_cache');
      assert.equal(hit.refreshRecommended, true);
      assert.equal(hit.status, 'stale');
      assert.equal(hit.daemonCache, 'hit');
      assert.equal(hit.daemonState, 'stale');
    }
    assert.ok(hits[0].daemonRefresh === 'scheduled' || hits[0].daemonRefresh === 'in-flight');
    assert.equal(calls, 2, 'singleflight: 6 concurrent stale hits trigger one background refresh');
    assert.ok(refreshStarted);
    assert.ok(elapsedMs < 400, `stale hits must not wait on the upstream (took ${elapsedMs.toFixed(1)} ms while refresh was blocked)`);
    assert.equal(daemon.stats().staleHits, 6);
    assert.equal(daemon.stats().refreshJoined >= 4, true);

    releaseRefresh();
    const refreshed = await waitFor(() => daemon.stats().refreshes === 1);
    assert.equal(refreshed, true);
    assert.equal(daemon.stats().refreshInFlight, 0);

    const after = await queryVoiceDaemon({ port: daemon.port, token: daemon.token, key: KEY });
    assert.equal(after.stale, false, 'refresh replaced the stale entry with fresh data');
    assert.equal(after.daemonState, 'fresh');
    assert.match(after.headline, /2 items/);
    assert.equal(calls, 2);
  } finally {
    releaseRefresh();
    await daemon.close();
  }
});

test('a failed background refresh is non-fatal and keeps the stale entry', async () => {
  let now = T0;
  let calls = 0;
  const daemon = await startDaemon({
    nowMs: () => now,
    freshSec: 30,
    maxStaleSec: 600,
    refreshDeadlineMs: 40,
    upstream: async () => {
      calls += 1;
      if (calls === 1) return PAGE;
      return new Promise(() => {}); // hangs; refresh must hit its own deadline
    },
  });
  try {
    await queryVoiceDaemon({ port: daemon.port, token: daemon.token, key: KEY });
    now = T0 + 60_000;
    const stale = await queryVoiceDaemon({ port: daemon.port, token: daemon.token, key: KEY });
    assert.equal(stale.stale, true);
    assert.equal(stale.reason, 'stale_cache');
    const failed = await waitFor(() => daemon.stats().refreshFailures === 1);
    assert.equal(failed, true);
    assert.equal(daemon.stats().refreshes, 0);
    const stillStale = await queryVoiceDaemon({ port: daemon.port, token: daemon.token, key: KEY });
    assert.equal(stillStale.httpStatus, 200);
    assert.equal(stillStale.stale, true);
    assert.equal(stillStale.daemonState, 'stale');
  } finally {
    await daemon.close();
  }
});

test('cache miss hard deadline returns 504 DEADLINE_EXCEEDED even when the upstream ignores abort', async () => {
  let aborted = false;
  const daemon = await startDaemon({
    deadlineMs: 60,
    upstream: async (_key, { signal }) => {
      signal.addEventListener('abort', () => { aborted = true; }, { once: true });
      return new Promise(() => {}); // ignores the abort signal forever
    },
  });
  try {
    const started = performance.now();
    const res = await queryVoiceDaemon({ port: daemon.port, token: daemon.token, key: KEY, timeoutMs: 2000 });
    const elapsedMs = performance.now() - started;
    assert.equal(res.httpStatus, 504);
    assert.equal(res.ok, false);
    assert.equal(res.status, 'timeout');
    assert.equal(res.errorCode, 'DEADLINE_EXCEEDED');
    assert.equal(res.reason, 'DEADLINE_EXCEEDED');
    assert.equal(res.budgetMs, 60);
    assert.equal(res.stale, false);
    assert.equal(res.daemonCache, 'miss');
    assert.equal(aborted, true, 'deadline aborts the upstream signal');
    assert.ok(elapsedMs < 1000, `504 returns at the deadline, not when the upstream settles (${elapsedMs.toFixed(1)} ms)`);
    assert.equal(daemon.stats().deadlineExceeded, 1);
    assert.equal(daemon.stats().entries, 0, 'a timed-out miss is not cached');
  } finally {
    await daemon.close();
  }
});

test('upstream error and non-object payload map to 502 UPSTREAM_ERROR and are not cached', async () => {
  let calls = 0;
  const daemon = await startDaemon({
    upstream: async () => {
      calls += 1;
      if (calls === 1) throw new Error('boom');
      if (calls === 2) return ['not', 'an', 'object'];
      return PAGE;
    },
  });
  try {
    const err = await queryVoiceDaemon({ port: daemon.port, token: daemon.token, key: KEY });
    assert.equal(err.httpStatus, 502);
    assert.equal(err.errorCode, 'UPSTREAM_ERROR');
    assert.equal(err.status, 'error');
    const badPayload = await queryVoiceDaemon({ port: daemon.port, token: daemon.token, key: KEY });
    assert.equal(badPayload.httpStatus, 502);
    assert.equal(badPayload.errorCode, 'UPSTREAM_ERROR');
    const ok = await queryVoiceDaemon({ port: daemon.port, token: daemon.token, key: KEY });
    assert.equal(ok.httpStatus, 200);
    assert.equal(calls, 3);
    assert.equal(daemon.stats().upstreamErrors, 2);
  } finally {
    await daemon.close();
  }
});

test('cache TTL expiry, maxStaleSec < freshSec expiry-first rule, and expiry delete behave honestly', async () => {
  let now = T0;
  let calls = 0;
  const daemon = await startDaemon({
    nowMs: () => now,
    freshSec: 60,
    maxStaleSec: 100,
    upstream: async () => {
      calls += 1;
      return PAGE;
    },
  });
  try {
    await queryVoiceDaemon({ port: daemon.port, token: daemon.token, key: KEY });
    assert.equal(calls, 1);
    now = T0 + 60_000; // exactly freshSec -> still fresh
    const boundary = await queryVoiceDaemon({ port: daemon.port, token: daemon.token, key: KEY });
    assert.equal(boundary.daemonState, 'fresh');
    assert.equal(calls, 1);
    now = T0 + 60_001;
    const stale = await queryVoiceDaemon({ port: daemon.port, token: daemon.token, key: KEY });
    assert.equal(stale.daemonState, 'stale'); // schedules a refresh, which will replace the entry
    await waitFor(() => daemon.stats().refreshes === 1);
    assert.equal(calls, 2);
    now = T0 + 60_001 + 100_001; // beyond maxStaleSec -> expired, treated as a miss
    const expired = await queryVoiceDaemon({ port: daemon.port, token: daemon.token, key: KEY });
    assert.equal(expired.daemonCache, 'miss');
    assert.equal(expired.stale, false);
    assert.equal(calls, 3);
  } finally {
    await daemon.close();
  }

  let now2 = T0;
  let calls2 = 0;
  const expiryFirst = await startDaemon({
    nowMs: () => now2,
    freshSec: 60,
    maxStaleSec: 10,
    upstream: async () => {
      calls2 += 1;
      return PAGE;
    },
  });
  try {
    const first = await queryVoiceDaemon({ port: expiryFirst.port, token: expiryFirst.token, key: KEY });
    assert.equal(first.daemonCache, 'miss');
    now2 = T0 + 20_000; // > freshSec? no (20 < 60) but > maxStaleSec (10) -> expiry wins
    const after = await queryVoiceDaemon({ port: expiryFirst.port, token: expiryFirst.token, key: KEY });
    assert.equal(after.daemonCache, 'miss', 'expiry wins over freshness when maxStaleSec < freshSec');
    assert.equal(calls2, 2);
  } finally {
    await expiryFirst.close();
  }
});

test('LRU entry cap evicts the least recently used key and byte caps refuse oversized entries', async () => {
  let calls = 0;
  const daemon = await startDaemon({
    maxEntries: 2,
    upstream: async (key) => {
      calls += 1;
      return { items: [{ id: key, status: 'ready' }], truncated: false, next_cursor: null };
    },
  });
  try {
    await queryVoiceDaemon({ port: daemon.port, token: daemon.token, key: 'a' });
    await queryVoiceDaemon({ port: daemon.port, token: daemon.token, key: 'b' });
    // Touch "a" so "b" becomes the least recently used entry.
    const touch = await queryVoiceDaemon({ port: daemon.port, token: daemon.token, key: 'a' });
    assert.equal(touch.daemonCache, 'hit');
    await queryVoiceDaemon({ port: daemon.port, token: daemon.token, key: 'c' });
    assert.equal(daemon.stats().entries, 2);
    assert.ok(daemon.stats().evictions >= 1);
    const b = await queryVoiceDaemon({ port: daemon.port, token: daemon.token, key: 'b' });
    assert.equal(b.daemonCache, 'miss', 'least recently used key was evicted');
    // Storing the missed `b` evicts `a` (the next least recently used); `c` survives.
    const c = await queryVoiceDaemon({ port: daemon.port, token: daemon.token, key: 'c' });
    assert.equal(c.daemonCache, 'hit');
    const a = await queryVoiceDaemon({ port: daemon.port, token: daemon.token, key: 'a' });
    assert.equal(a.daemonCache, 'miss');
    assert.equal(calls, 5);
  } finally {
    await daemon.close();
  }

  let bigCalls = 0;
  const bigPayload = { items: Array.from({ length: 200 }, (_, i) => ({ id: `WO-${i}`, note: 'x'.repeat(200) })), truncated: false, next_cursor: null };
  const capped = await startDaemon({
    maxEntryBytes: 2048,
    maxBytes: 8192,
    upstream: async () => {
      bigCalls += 1;
      return bigPayload;
    },
  });
  try {
    const first = await queryVoiceDaemon({ port: capped.port, token: capped.token, key: 'big' });
    assert.equal(first.httpStatus, 200);
    assert.equal(first.daemonStored, 'false', 'entry above maxEntryBytes is answered but not cached');
    assert.equal(capped.stats().entries, 0);
    const second = await queryVoiceDaemon({ port: capped.port, token: capped.token, key: 'big' });
    assert.equal(second.daemonCache, 'miss');
    assert.equal(bigCalls, 2);
  } finally {
    await capped.close();
  }
});

test('daemon callBudget: cache misses charge once, denied misses return 429, cache hits stay free', async () => {
  let calls = 0;
  const budget = createCallBudget({ limit: 1, windowSec: 60 });
  const daemon = await startDaemon({
    callBudget: budget,
    upstream: async () => {
      calls += 1;
      return PAGE;
    },
  });
  try {
    const first = await queryVoiceDaemon({ port: daemon.port, token: daemon.token, key: 'k1' });
    assert.equal(first.httpStatus, 200);
    assert.equal(calls, 1);
    const hit = await queryVoiceDaemon({ port: daemon.port, token: daemon.token, key: 'k1' });
    assert.equal(hit.httpStatus, 200);
    assert.equal(hit.daemonCache, 'hit', 'cache hit does not charge the call budget');
    const denied = await rawRequest(daemon.port, {
      path: `/v1/brief?key=k2`,
      headers: { 'x-daemon-token': daemon.token },
    });
    assert.equal(denied.status, 429);
    assert.equal(denied.json.errorCode, 'CALL_BUDGET_EXCEEDED');
    assert.equal(denied.json.ok, false);
    assert.ok(Number(denied.headers['retry-after']) >= 1);
    assert.equal(calls, 1, 'a budget-denied miss makes 0 upstream calls');
    assert.equal(daemon.stats().budgetSkipped, 1);
  } finally {
    await daemon.close();
  }
});

test('stale refresh respects the call budget and skips instead of charging', async () => {
  let now = T0;
  let calls = 0;
  const budget = createCallBudget({ limit: 1, windowSec: 60, nowFn: () => now });
  const daemon = await startDaemon({
    nowMs: () => now,
    callBudget: budget,
    freshSec: 10,
    maxStaleSec: 600,
    upstream: async () => {
      calls += 1;
      return PAGE;
    },
  });
  try {
    await queryVoiceDaemon({ port: daemon.port, token: daemon.token, key: KEY }); // charges 1/1
    now = T0 + 30_000;
    const stale = await queryVoiceDaemon({ port: daemon.port, token: daemon.token, key: KEY });
    assert.equal(stale.stale, true);
    assert.equal(stale.daemonRefresh, 'budget-skipped');
    assert.equal(calls, 1);
    assert.equal(daemon.stats().budgetSkipped, 1);
    assert.equal(daemon.stats().refreshes, 0);
  } finally {
    await daemon.close();
  }
});

test('health reports bounded counters and never leaks the token or cached payloads', async () => {
  const secretPayload = { items: [{ id: 'WO-1', status: 'ready', secret: 's3cr3t-value' }], truncated: false, next_cursor: null };
  const daemon = await startDaemon({ upstream: async () => secretPayload });
  try {
    await queryVoiceDaemon({ port: daemon.port, token: daemon.token, key: KEY });
    const health = await voiceDaemonRequest({ port: daemon.port, token: daemon.token, path: '/health' });
    assert.equal(health.httpStatus, 200);
    assert.equal(health.data.contract, VOICE_DAEMON_CONTRACT);
    assert.equal(health.data.entries, 1);
    assert.equal(health.data.limits.deadlineMs, DEFAULT_DAEMON_DEADLINE_MS);
    assert.equal(health.data.limits.maxEntries, VOICE_DAEMON_LIMITS.maxEntries.default);
    assert.equal(health.data.stats.briefs, 1);
    const raw = JSON.stringify(health.data);
    assert.equal(raw.includes(daemon.token), false);
    assert.equal(raw.includes('s3cr3t-value'), false);
    assert.equal(raw.includes('WO-1'), false);
  } finally {
    await daemon.close();
  }
});

// --- shutdown + idle auto close ---------------------------------------------

test('POST /shutdown with the session token closes the daemon', async () => {
  const daemon = await startDaemon();
  const res = await voiceDaemonRequest({ port: daemon.port, token: daemon.token, method: 'POST', path: '/shutdown' });
  assert.equal(res.httpStatus, 200);
  assert.equal(res.data.ok, true);
  assert.equal(res.data.status, 'shutting_down');
  const closed = await waitFor(() => daemon.isClosed(), 1500);
  assert.equal(closed, true);
  await daemon.close(); // idempotent
  const after = await queryVoiceDaemon({ port: daemon.port, token: daemon.token, key: KEY, timeoutMs: 300 });
  assert.equal(after.ok, false);
  assert.equal(after.httpStatus, 0);
  assert.equal(after.errorCode, 'DAEMON_UNREACHABLE');
});

test('idle timeout closes the daemon automatically when no requests arrive', async () => {
  let calls = 0;
  const daemon = await startDaemon({
    idleTimeoutMs: 80,
    upstream: async () => { calls += 1; return PAGE; },
  });
  assert.equal(daemon.isClosed(), false);
  const closed = await waitFor(() => daemon.isClosed(), 1500);
  assert.equal(closed, true, 'daemon closed itself after the idle timeout');
  const res = await queryVoiceDaemon({ port: daemon.port, token: daemon.token, key: KEY, timeoutMs: 300 });
  assert.equal(res.ok, false);
  assert.equal(calls, 0);
  await daemon.close();
});

// --- quantity-client helpers ------------------------------------------------

test('queryVoiceDaemon and voiceDaemonRequest validate arguments and report client timeouts', async () => {
  const daemon = await startDaemon({ deadlineMs: 5000 });
  try {
    await assert.rejects(() => queryVoiceDaemon({ port: daemon.port, token: daemon.token, key: '' }), /key must be a 1\.\.256/);
    await assert.rejects(() => queryVoiceDaemon({ port: 0, token: daemon.token, key: KEY }), /port must be an integer/);
    await assert.rejects(() => queryVoiceDaemon({ port: daemon.port, token: '', key: KEY }), /token must be a 1\.\.512/);
    assert.throws(() => voiceDaemonRequest({ port: daemon.port, token: daemon.token, path: 'health' }), /absolute path/);
    assert.throws(() => voiceDaemonRequest({ port: daemon.port, token: daemon.token, host: 'example.com' }), /loopback/);
    assert.throws(() => voiceDaemonRequest({ port: daemon.port, token: daemon.token, method: 'DELETE' }), /method must be GET or POST/);
    const ok = await queryVoiceDaemon({ port: daemon.port, token: daemon.token, key: KEY });
    assert.equal(ok.httpStatus, 200);
    assert.equal(ok.ok, true);
  } finally {
    await daemon.close();
  }
});

// --- prewarm controller -----------------------------------------------------

test('createPrewarmController validates options', () => {
  assert.throws(() => createPrewarmController(), TypeError);
  assert.throws(() => createPrewarmController({ keys: ['a'] }), /refresh function or daemon/);
  assert.throws(() => createPrewarmController({ keys: ['a'], refresh: async () => {}, intervalMs: 999 }), /intervalMs must be an integer/);
  assert.throws(() => createPrewarmController({ keys: ['a'], refresh: async () => {}, intervalMs: 3_600_001 }), /intervalMs must be an integer/);
  assert.throws(() => createPrewarmController({ keys: ['a'], refresh: async () => {}, concurrency: 9 }), /concurrency must be an integer/);
  assert.throws(() => createPrewarmController({ keys: ['a', 'b'], refresh: async () => {}, concurrency: 0 }), /concurrency must be an integer/);
  assert.throws(() => createPrewarmController({ keys: [''], refresh: async () => {} }), /key must be a 1\.\.256/);
  assert.throws(() => createPrewarmController({ keys: ['bad\nkey'], refresh: async () => {} }), /key must be a 1\.\.256/);
  assert.throws(() => createPrewarmController({ keys: ['a'], refresh: async () => {}, callBudget: {} }), /callBudget must expose charge/);
  assert.throws(() => createPrewarmController({ keys: ['a'], refresh: async () => {}, daemon: {} }), /pass either refresh or daemon/);
  assert.equal(VOICE_DAEMON_LIMITS.prewarmIntervalMs.default, 45_000);
  assert.equal(DEFAULT_PREWARM_INTERVAL_MS, 45_000);
});

test('prewarm runPass refreshes every registered key with a bounded concurrency and dedupes keys', async () => {
  const seen = [];
  let active = 0;
  let maxActive = 0;
  const controller = createPrewarmController({
    keys: ['k1', 'k2', 'k2', 'k3', 'k4', 'k5'],
    intervalMs: 1000,
    concurrency: 2,
    immediate: false,
    refresh: async (key, { signal, deadlineAt }) => {
      assert.equal(signal.aborted, false);
      assert.ok(deadlineAt > Date.now());
      active += 1;
      maxActive = Math.max(maxActive, active);
      seen.push(key);
      await sleep(15);
      active -= 1;
      return { ok: true };
    },
  });
  assert.equal(controller.isRunning(), false);
  const result = await controller.runPass();
  assert.equal(result.ok, true);
  assert.equal(result.skipped, false);
  assert.equal(result.started, 5);
  assert.equal(result.refreshed, 5);
  assert.equal(result.failed, 0);
  assert.deepEqual([...seen].sort(), ['k1', 'k2', 'k3', 'k4', 'k5']);
  assert.ok(maxActive <= 2, `concurrency cap respected (max active ${maxActive})`);
  const status = controller.status();
  assert.equal(status.contract, PREWARM_CONTRACT);
  assert.equal(status.intervalMs, 1000);
  assert.equal(status.concurrency, 2);
  assert.equal(status.stats.passes, 1);
  assert.equal(status.passInProgress, false);

  // An overlapping pass is skipped while one is in progress.
  const slow = createPrewarmController({
    keys: ['a'],
    intervalMs: 1000,
    immediate: false,
    refresh: async () => { await sleep(40); return { ok: true }; },
  });
  const first = slow.runPass();
  const second = await slow.runPass();
  assert.equal(second.skipped, true);
  assert.equal(second.reason, 'pass_in_progress');
  assert.equal((await first).refreshed, 1);
  assert.equal(slow.status().stats.skippedPasses, 1);
  slow.stop();
});

test('prewarm respects callBudget, counts failures without crashing, and aborts in-flight work on stop', async () => {
  let calls = 0;
  const budget = createCallBudget({ limit: 2, windowSec: 60 });
  const controller = createPrewarmController({
    keys: ['a', 'b', 'c', 'd'],
    intervalMs: 1000,
    immediate: false,
    callBudget: budget,
    refresh: async (key) => {
      calls += 1;
      if (key === 'b') throw new Error('transient');
      return { ok: true };
    },
  });
  const pass = await controller.runPass();
  assert.equal(pass.started, 2);
  assert.equal(pass.refreshed, 1);
  assert.equal(pass.failed, 1);
  assert.equal(pass.budgetSkipped, 2);
  assert.equal(calls, 2);
  assert.equal(controller.status().stats.budgetSkipped, 2);

  let aborted = false;
  let started = false;
  const aborting = createPrewarmController({
    keys: ['x'],
    intervalMs: 1000,
    immediate: false,
    refresh: (_key, { signal }) => new Promise((resolve) => {
      started = true;
      signal.addEventListener('abort', () => { aborted = true; resolve({ ok: false }); }, { once: true });
    }),
  });
  const pending = aborting.runPass();
  await waitFor(() => started);
  aborting.stop();
  const out = await pending;
  assert.equal(aborted, true, 'stop() aborts the in-flight refresh signal');
  assert.equal(out.aborted, true);
  assert.equal(aborting.isRunning(), false);
});

test('prewarm start() runs an immediate pass, clears its timer on stop(), and leaks no intervals', async () => {
  let calls = 0;
  const controller = createPrewarmController({
    keys: ['k1'],
    intervalMs: 1000,
    immediate: true,
    refresh: async () => { calls += 1; return { ok: true }; },
  });
  const started = controller.start();
  assert.equal(started.running, true);
  controller.start(); // idempotent
  const didRun = await waitFor(() => calls === 1);
  assert.equal(didRun, true, 'immediate pass ran after start()');
  controller.stop();
  assert.equal(controller.isRunning(), false);
  await sleep(1200); // longer than the 1000 ms interval: a leaked timer would fire
  assert.equal(calls, 1, 'stop() cleared the interval timer (no refresh after stop)');
  const restarted = controller.start();
  assert.equal(restarted.running, true);
  controller.stop();
});

test('prewarm controller can warm a daemon cache so the first voice query is a fresh RAM hit', async () => {
  let calls = 0;
  const daemon = await startDaemon({
    upstream: async () => {
      calls += 1;
      return PAGE;
    },
  });
  const prewarm = createPrewarmController({ daemon, keys: [KEY], intervalMs: 1000, immediate: false });
  try {
    const pass = await prewarm.runPass();
    assert.equal(pass.refreshed, 1);
    assert.equal(calls, 1);
    const res = await queryVoiceDaemon({ port: daemon.port, token: daemon.token, key: KEY });
    assert.equal(res.daemonCache, 'hit');
    assert.equal(res.daemonState, 'fresh');
    assert.equal(res.stale, false);
    assert.equal(calls, 1, 'the daemon refresh warmed the cache without a query-path upstream call');
  } finally {
    prewarm.stop();
    await daemon.close();
  }
});

// --- allocateTurnBudget -----------------------------------------------------

test('allocateTurnBudget sums stages and reports remainingMs/slaMet/exceededStage honestly', () => {
  const fits = allocateTurnBudget({ totalMs: 1000, cliMs: 5, rttMs: 40, llmMs: 350, ttsMs: 180 });
  assert.equal(fits.contract, TURN_BUDGET_CONTRACT);
  assert.equal(fits.ok, true);
  assert.equal(fits.sumMs, 575);
  assert.equal(fits.remainingMs, 425);
  assert.equal(fits.slaMet, true);
  assert.equal(fits.sla_met, true);
  assert.equal(fits.exceededStage, null);
  assert.equal(fits.exceeded_stage, null);
  assert.deepEqual(fits.exceededStages, []);
  assert.equal(fits.overBudgetByMs, 0);
  assert.equal(fits.externalMs, 570);
  assert.equal(fits.recommendedCliBudgetMs, 430);
  assert.equal(fits.recommended_cli_budget_ms, 430);
  assert.equal(fits.cliCanFix, false);
  assert.deepEqual(fits.stages.map((s) => s.stage), ['cli', 'rtt', 'llm', 'tts']);
  assert.deepEqual(fits.stages.map((s) => s.cumulativeMs), [5, 45, 395, 575]);
  assert.match(fits.statement, /fits within the 1000 ms budget/);

  // External stages alone exhaust the 1,000 ms turn: the CLI layer cannot fix it.
  const external = allocateTurnBudget({ totalMs: 1000, cliMs: 10, rttMs: 40, llmMs: 700, ttsMs: 300 });
  assert.equal(external.sumMs, 1050);
  assert.equal(external.remainingMs, -50);
  assert.equal(external.slaMet, false);
  assert.equal(external.sla_met, false);
  assert.equal(external.exceededStage, 'tts');
  assert.equal(external.exceeded_stage, 'tts');
  assert.deepEqual(external.exceededStages, ['tts']);
  assert.equal(external.overBudgetByMs, 50);
  assert.equal(external.externalMs, 1040);
  assert.equal(external.cliCanFix, false, 'external stages >= totalMs: cliCanFix must be false');
  assert.equal(external.cli_can_fix, false);
  assert.equal(external.recommendedCliBudgetMs, 0);
  assert.match(external.statement, /not physically guaranteed/);

  // External stages fit; the CLI stage pushes the turn over.
  const cliHeavy = allocateTurnBudget({ totalMs: 1000, cliMs: 500, rttMs: 40, llmMs: 350, ttsMs: 180 });
  assert.equal(cliHeavy.sumMs, 1070);
  assert.equal(cliHeavy.remainingMs, -70);
  assert.equal(cliHeavy.slaMet, false);
  assert.equal(cliHeavy.exceededStage, 'tts');
  assert.deepEqual(cliHeavy.exceededStages, ['tts']);
  assert.equal(cliHeavy.cliCanFix, true);
  assert.equal(cliHeavy.recommendedCliBudgetMs, 430);
  assert.equal(cliHeavy.overBudgetByMs, 70);

  // Exact boundary: sum === totalMs is met with 0 remaining.
  const exact = allocateTurnBudget({ totalMs: 1000, cliMs: 430, rttMs: 40, llmMs: 350, ttsMs: 180 });
  assert.equal(exact.sumMs, 1000);
  assert.equal(exact.remainingMs, 0);
  assert.equal(exact.slaMet, true);
  assert.equal(exact.exceededStage, null);
  assert.equal(exact.cliCanFix, false);

  // Defaults: totalMs 1000; omitted stages are 0.
  const defaults = allocateTurnBudget({ llmMs: 1200 });
  assert.equal(DEFAULT_TURN_BUDGET_MS, 1000);
  assert.equal(defaults.totalMs, 1000);
  assert.equal(defaults.slaMet, false);
  assert.equal(defaults.exceededStage, 'llm');
  assert.equal(defaults.cliCanFix, false);
  assert.equal(defaults.sumMs, 1200);
  assert.equal(defaults.remainingMs, -200);

  // Multi-stage overrun lists every stage after the first crossing.
  const multi = allocateTurnBudget({ cliMs: 300, rttMs: 800, llmMs: 400, ttsMs: 100 });
  assert.equal(multi.exceededStage, 'rtt');
  assert.deepEqual(multi.exceededStages, ['rtt', 'llm', 'tts']);
  assert.equal(multi.cliCanFix, false);

  assert.throws(() => allocateTurnBudget({ totalMs: 0 }), /totalMs must be a finite number/);
  assert.throws(() => allocateTurnBudget({ totalMs: 60001 }), /totalMs must be a finite number/);
  assert.throws(() => allocateTurnBudget({ cliMs: -1 }), /cliMs must be a finite number >= 0/);
  assert.throws(() => allocateTurnBudget({ rttMs: Number.NaN }), /rttMs must be a finite number >= 0/);
  assert.throws(() => allocateTurnBudget(null), /options must be an object/);
});

// --- describeVoiceProfile additive contract --------------------------------

test('describeVoiceProfile adds the v0.8.0 daemon, prewarm, and turn-budget contract sections', () => {
  const profile = describeVoiceProfile();
  assert.equal(profile.end_to_end_1s_guaranteed, false);
  assert.equal(profile.daemon.contract, 'agent-cli-kit/voice/daemon/v1');
  assert.equal(profile.daemon.module, 'agent-cli-kit/voice-daemon');
  assert.equal(profile.daemon.cache.mode, 'ram-lru');
  assert.equal(profile.daemon.cache.max_entries, VOICE_DAEMON_LIMITS.maxEntries.default);
  assert.equal(profile.daemon.cache.max_bytes, VOICE_DAEMON_LIMITS.maxBytes.default);
  assert.equal(profile.daemon.cache.fresh_sec, VOICE_DAEMON_LIMITS.freshSec.default);
  assert.equal(profile.daemon.cache.max_stale_sec, VOICE_DAEMON_LIMITS.maxStaleSec.default);
  assert.equal(profile.daemon.local_targets_ms.warm_hit_p95, 5);
  assert.equal(profile.daemon.stale_refresh.singleflight, true);
  assert.equal(profile.daemon.stale_refresh.refresh_deadline_ms, VOICE_DAEMON_LIMITS.refreshDeadlineMs.default);
  assert.equal(profile.prewarm.contract, PREWARM_CONTRACT);
  assert.equal(profile.prewarm.default_interval_ms, DEFAULT_PREWARM_INTERVAL_MS);
  assert.equal(profile.prewarm.max_concurrency, VOICE_DAEMON_LIMITS.prewarmConcurrency.max);
  assert.equal(profile.turn_budget.contract, TURN_BUDGET_CONTRACT);
  assert.equal(profile.turn_budget.default_total_ms, DEFAULT_TURN_BUDGET_MS);
  assert.deepEqual(profile.turn_budget.stages, ['cli', 'rtt', 'llm', 'tts']);
  assert.match(profile.turn_budget.note, /cliCanFix is false/);
  assert.equal(JSON.parse(JSON.stringify(profile)).daemon.contract, VOICE_DAEMON_CONTRACT);
});
