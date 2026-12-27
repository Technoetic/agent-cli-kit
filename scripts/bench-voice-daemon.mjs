#!/usr/bin/env node
// Offline synthetic benchmark for v0.8.0 resident loopback voice daemon.
// No external network: the "slow upstream" is a local loopback HTTP server with
// a synthetic 2,500 ms response delay. All latencies are real local
// measurements over a real loopback TCP connection (N=50 per scenario).
// Output is a JSON report; exit code 0 only when every acceptance criterion passes:
//   - warm daemon fresh-hit p95 <= 5 ms
//   - warm daemon stale-hit (+ singleflight refresh) p95 <= 5 ms
//   - 0 upstream-blocked hits ("upstream blocking 0")
//   - 0 token leaks across every response/health artifact
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { performance } from 'node:perf_hooks';
import {
  allocateTurnBudget,
  queryVoiceDaemon,
  startVoiceDaemon,
  voiceDaemonRequest,
} from '../lib/voice-daemon.mjs';
import { runReadCli } from '../lib/read-result.mjs';

const N = 50;
const WARMUP = 5;
const SYNTHETIC_UPSTREAM_DELAY_MS = 2500;
const DAEMON_DEADLINE_MS = 250;
const FRESH_KEY = 'work-orders list';
const STALE_KEY = 'work-orders list?stale=1';
const BASE = { endpoint: 'https://api.example.com/v1/agent/ro', resources: ['work-orders'] };
const SNAPSHOT_ARGV = ['work-orders', 'list', '--fields', 'id,status', '--page-size', '25'];

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function round(n, digits = 3) {
  return Number(n.toFixed(digits));
}

function quantile(sorted, q) {
  if (sorted.length === 0) return 0;
  const pos = (sorted.length - 1) * q;
  const lower = Math.floor(pos);
  const upper = Math.ceil(pos);
  if (lower === upper) return sorted[lower];
  return sorted[lower] + (sorted[upper] - sorted[lower]) * (pos - lower);
}

function summarize(samples) {
  const sorted = [...samples].sort((a, b) => a - b);
  const sum = sorted.reduce((a, b) => a + b, 0);
  return {
    n: sorted.length,
    min_ms: round(sorted[0], 3),
    p50_ms: round(quantile(sorted, 0.5), 3),
    p95_ms: round(quantile(sorted, 0.95), 3),
    p99_ms: round(quantile(sorted, 0.99), 3),
    max_ms: round(sorted[sorted.length - 1], 3),
    mean_ms: round(sum / sorted.length, 3),
  };
}

function makePayload(count = 25) {
  const items = Array.from({ length: count }, (_, i) => ({
    id: `WO-DEMO-${String(i + 1).padStart(2, '0')}`,
    site_code: 'S-DEMO',
    part_no: `PART-${String((i % 5) + 1).padStart(2, '0')}`,
    status: i % 4 === 0 ? '' : 'ready',
    good_qty: String(10 * (i + 1)),
    updated_at_utc: '2026-12-26T00:00:00Z',
    instructions: { steps: ['inspect', 'confirm', 'record'], note: 'synthetic detail payload' },
    details: { rows: Array.from({ length: 8 }, (_, k) => ({ k, text: 'synthetic nested detail' })) },
  }));
  return { items, truncated: false, next_cursor: null };
}

const SYNTHETIC_PAGE = makePayload(25);
const PAGE_BYTES = Buffer.byteLength(JSON.stringify(SYNTHETIC_PAGE), 'utf8');

// --- slow mock upstream (loopback HTTP, 2,500 ms synthetic delay) -----------

async function startMockUpstream() {
  let hits = 0;
  const timers = new Set();
  let mode = 'slow';
  const server = http.createServer((req, res) => {
    hits += 1;
    const delay = mode === 'slow' ? SYNTHETIC_UPSTREAM_DELAY_MS : 0;
    if (delay === 0) {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify(SYNTHETIC_PAGE));
      return;
    }
    const timer = setTimeout(() => {
      timers.delete(timer);
      if (!res.writableEnded && !res.destroyed) {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify(SYNTHETIC_PAGE));
      }
    }, delay);
    timers.add(timer);
    req.on('close', () => { clearTimeout(timer); timers.delete(timer); });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;
  return {
    url: `http://127.0.0.1:${port}/work-orders?fields=id,status&page_size=25`,
    hits: () => hits,
    resetHits: () => { hits = 0; },
    setMode: (m) => { mode = m; },
    close: async () => {
      for (const t of timers) clearTimeout(t);
      await new Promise((resolve) => server.close(resolve));
    },
  };
}

// The daemon's upstream callback performs one real loopback fetch. The abort
// signal from runWithBudget cancels the fetch at the hard deadline.
async function fetchUpstream(key, { signal }) {
  const res = await fetch(`${MOCK.url}&key=${encodeURIComponent(key)}`, { signal, redirect: 'error' });
  if (!res.ok) throw new Error(`upstream status ${res.status}`);
  return res.json();
}

let MOCK = null;

// --- v0.7.0 baseline: subprocess --prefer-snapshot (wall-clock incl. Node startup)

function writeMockReadCli(dir) {
  const script = path.join(dir, 'mock-read-cli.mjs');
  const readResultUrl = pathToFileURL(path.join(root, 'lib/read-result.mjs')).href;
  const source = [
    `import { runReadCli } from ${JSON.stringify(readResultUrl)};`,
    `const base = ${JSON.stringify(BASE)};`,
    'const fetchImpl = async () => { throw new Error("prefer-snapshot must not call upstream"); };',
    'const res = await runReadCli({ argv: process.argv.slice(2), ...base, fetchImpl });',
    'process.stdout.write(res.stdout);',
    'process.exitCode = res.exitCode;',
    '',
  ].join('\n');
  fs.writeFileSync(script, source, 'utf8');
  return script;
}

function runChild(script, argv) {
  return new Promise((resolve, reject) => {
    const started = performance.now();
    const child = spawn(process.execPath, [script, ...argv], { stdio: ['ignore', 'pipe', 'ignore'] });
    let stdout = '';
    child.stdout.on('data', (chunk) => { stdout += chunk.toString('utf8'); });
    child.on('error', reject);
    child.on('close', (code) => {
      resolve({ elapsedMs: performance.now() - started, exitCode: code, stdout });
    });
  });
}

async function benchSubprocessPreferSnapshot(dir) {
  const script = writeMockReadCli(dir);
  const snapshotFile = path.join(dir, 'snapshot.json');
  // Warm the snapshot once with the normal (non-voice) read CLI path, in-process.
  const fastFetch = async () => new Response(JSON.stringify(SYNTHETIC_PAGE), { status: 200, headers: { 'content-type': 'application/json' } });
  const warm = await runReadCli({
    argv: [...SNAPSHOT_ARGV, '--snapshot-file', snapshotFile],
    ...BASE,
    fetchImpl: fastFetch,
  });
  if (warm.exitCode !== 0) throw new Error(`snapshot warm failed: ${warm.stdout}`);
  const argv = [...SNAPSHOT_ARGV, '--voice', '--prefer-snapshot', '--snapshot-file', snapshotFile];
  // One throwaway spawn before measuring.
  const pre = await runChild(script, argv);
  if (pre.exitCode !== 0) throw new Error(`prefer-snapshot warm run failed: exit ${pre.exitCode}`);
  const samples = [];
  let exitOk = 0;
  for (let i = 0; i < N; i++) {
    const res = await runChild(script, argv);
    samples.push(res.elapsedMs);
    if (res.exitCode === 0) exitOk += 1;
  }
  const parsed = JSON.parse(pre.stdout);
  return {
    scenario: 'v0.7.0 subprocess --prefer-snapshot (fresh snapshot, wall-clock incl. Node startup)',
    note: 'Real child Node process spawn-to-close; fetchImpl throws to prove 0 upstream calls.',
    n: N,
    exit_0: exitOk,
    snapshot_used: parsed.snapshotUsed === true,
    stale: parsed.stale === true,
    brief_bytes: Buffer.byteLength(pre.stdout, 'utf8'),
    latency_ms: summarize(samples),
    raw_samples_ms: samples.map((v) => round(v, 3)),
  };
}

const median = (arr) => quantile([...arr].sort((a, b) => a - b), 0.5);

// --- main -------------------------------------------------------------------

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agk-bench-daemon-'));
const tokenLeakChecks = [];
let token = null;
const recordLeakCheck = (label, text) => {
  const leaked = token !== null && String(text).includes(token);
  tokenLeakChecks.push({ label, leaked });
  return leaked;
};

let daemon = null;
let upstreamHits = { fresh: 0, stale: 0, miss: 0 };
MOCK = await startMockUpstream();
const report = {
  benchmark: 'agent-cli-kit v0.8.0 resident loopback voice daemon (offline synthetic)',
  node: process.versions.node,
  platform: `${process.platform}-${process.arch}`,
  generated_at: new Date().toISOString(),
  settings: {
    n: N,
    warmup: WARMUP,
    upstream_delay_ms_synthetic: SYNTHETIC_UPSTREAM_DELAY_MS,
    daemon_deadline_ms: DAEMON_DEADLINE_MS,
    fresh_sec: 60,
    max_stale_sec: 3600,
    refresh_deadline_ms: 5000,
    ipc: 'loopback TCP 127.0.0.1 (ephemeral port) + X-Daemon-Token',
  },
  scenarios: {},
};

try {
  // --- v0.8.0 daemon: warm fresh / stale / miss -----------------------------
  let clock = Date.now();
  daemon = await startVoiceDaemon({
    upstream: fetchUpstream,
    deadlineMs: DAEMON_DEADLINE_MS,
    refreshDeadlineMs: 5000,
    freshSec: 60,
    maxStaleSec: 3600,
    nowMs: () => clock,
    idleTimeoutMs: 0,
  });
  token = daemon.token;

  // Warm both keys against the slow 2,500 ms upstream using daemon.refresh()
  // (refreshDeadlineMs 5,000 ms > 2,500 ms), in parallel so the warm-up costs
  // one 2,500 ms delay. No voice query has been made yet.
  MOCK.setMode('slow');
  const warmResults = await Promise.all([daemon.refresh(FRESH_KEY), daemon.refresh(STALE_KEY)]);
  if (!warmResults.every((r) => r.ok)) throw new Error(`warm refresh failed: ${JSON.stringify(warmResults)}`);

  // Cold first query: the first loopback TCP connection to the daemon (includes
  // connection setup), served from the warm RAM cache.
  const coldStarted = performance.now();
  const coldRes = await queryVoiceDaemon({ port: daemon.port, token, key: FRESH_KEY, timeoutMs: 5000 });
  const coldMs = performance.now() - coldStarted;
  recordLeakCheck('cold-query', JSON.stringify(coldRes));
  if (coldRes.httpStatus !== 200 || coldRes.daemonState !== 'fresh') throw new Error(`cold hit failed: ${JSON.stringify(coldRes)}`);

  // (1) warm fresh hit ------------------------------------------------------
  for (let i = 0; i < WARMUP; i++) {
    const r = await queryVoiceDaemon({ port: daemon.port, token, key: FRESH_KEY });
    if (r.daemonCache !== 'hit' || r.daemonState !== 'fresh') throw new Error(`fresh warmup failed: ${JSON.stringify(r)}`);
  }
  MOCK.resetHits();
  const hitsBeforeFresh = MOCK.hits();
  const freshSamples = [];
  let freshBlocked = 0;
  let freshOk = 0;
  for (let i = 0; i < N; i++) {
    const started = performance.now();
    const r = await queryVoiceDaemon({ port: daemon.port, token, key: FRESH_KEY });
    freshSamples.push(performance.now() - started);
    if (r.httpStatus === 200 && r.ok === true && r.stale === false && r.daemonCache === 'hit' && r.daemonState === 'fresh' && r.contract === 'agent-cli-kit/voice/brief/v1') freshOk += 1;
    if (r.httpStatus !== 200 || r.stale === true) freshBlocked += 1;
    recordLeakCheck('fresh-hit', JSON.stringify(r));
  }
  const freshUpstreamHits = MOCK.hits() - hitsBeforeFresh;
  report.scenarios.warm_fresh_hit = {
    scenario: 'v0.8.0 warm daemon fresh hit (RAM cache, loopback IPC)',
    cold_first_hit_ms: round(coldMs, 3),
    n: N,
    ok_200_fresh_hit: freshOk,
    upstream_hits: freshUpstreamHits,
    blocked_on_upstream: freshBlocked,
    latency_ms: summarize(freshSamples),
    raw_samples_ms: freshSamples.map((v) => round(v, 3)),
  };

  // (2) warm stale hit + singleflight background refresh ---------------------
  MOCK.resetHits();
  // Advance the injected clock 120 s: both keys are now stale (freshSec 60 s).
  clock += 120_000;
  const refreshesBeforeStale = daemon.stats().refreshes;
  const hitsBeforeStale = MOCK.hits();
  const staleSamples = [];
  let staleOk = 0;
  let staleBlocked = 0;
  let refreshJoinedHeader = 0;
  for (let i = 0; i < N; i++) {
    const started = performance.now();
    const r = await queryVoiceDaemon({ port: daemon.port, token, key: STALE_KEY });
    staleSamples.push(performance.now() - started);
    if (r.httpStatus === 200 && r.ok === true && r.stale === true && r.daemonCache === 'hit' && r.daemonState === 'stale' && r.reason === 'stale_cache' && r.refreshRecommended === true) staleOk += 1;
    if (r.daemonRefresh === 'in-flight') refreshJoinedHeader += 1;
    if (r.httpStatus !== 200 || r.stale !== true) staleBlocked += 1;
    recordLeakCheck('stale-hit', JSON.stringify(r));
  }
  const staleHitsDuringWindow = MOCK.hits() - hitsBeforeStale;
  const staleMaxMs = Math.max(...staleSamples);
  // The 2,500 ms background refresh is still in flight when the 50 hits finish.
  const refreshStillInFlight = daemon.stats().refreshInFlight;
  const refreshFinished = staleMaxMs < SYNTHETIC_UPSTREAM_DELAY_MS
    ? await (async () => {
      const deadline = Date.now() + 5000;
      while (Date.now() < deadline) {
        if (daemon.stats().refreshes >= refreshesBeforeStale + 1) return true;
        await new Promise((r) => setTimeout(r, 20));
      }
      return false;
    })()
    : true;
  const afterStale = await queryVoiceDaemon({ port: daemon.port, token, key: STALE_KEY });
  recordLeakCheck('post-stale-refresh', JSON.stringify(afterStale));
  report.scenarios.warm_stale_hit = {
    scenario: 'v0.8.0 warm daemon stale hit + singleflight background refresh (2,500 ms slow upstream)',
    n: N,
    ok_200_stale_hit: staleOk,
    refresh_recommended: staleOk === N,
    upstream_hits_during_hits: staleHitsDuringWindow,
    singleflight_prevented_duplicate_refreshes: staleHitsDuringWindow === 1,
    hits_joined_in_flight_refresh: refreshJoinedHeader,
    refresh_still_in_flight_after_50_hits: refreshStillInFlight,
    refresh_completed: refreshFinished,
    post_refresh_state: afterStale.daemonState,
    blocked_on_upstream: staleBlocked,
    latency_ms: summarize(staleSamples),
    raw_samples_ms: staleSamples.map((v) => round(v, 3)),
  };

  // (3) cache miss + 250 ms hard deadline -----------------------------------
  MOCK.resetHits();
  const missSamples = [];
  let miss504 = 0;
  let missDeadlineCode = 0;
  for (let i = 0; i < N; i++) {
    const started = performance.now();
    const r = await queryVoiceDaemon({ port: daemon.port, token, key: `miss-${i}`, timeoutMs: 3000 });
    missSamples.push(performance.now() - started);
    if (r.httpStatus === 504) miss504 += 1;
    if (r.errorCode === 'DEADLINE_EXCEEDED' && r.status === 'timeout' && r.ok === false) missDeadlineCode += 1;
    recordLeakCheck('miss', JSON.stringify(r));
  }
  const missUpstreamHits = MOCK.hits();
  report.scenarios.cache_miss_deadline_250 = {
    scenario: `v0.8.0 cache miss + --budget ${DAEMON_DEADLINE_MS} ms hard deadline (slow 2,500 ms upstream, aborted)`,
    n: N,
    http_504: miss504,
    deadline_exceeded_structured: missDeadlineCode,
    upstream_hits_aborted_at_deadline: missUpstreamHits,
    latency_ms: summarize(missSamples),
    raw_samples_ms: missSamples.map((v) => round(v, 3)),
  };

  // Health check (token never echoed, payload never echoed).
  const health = await voiceDaemonRequest({ port: daemon.port, token, path: '/health' });
  recordLeakCheck('health', JSON.stringify(health.data));
  report.daemon_health = {
    http_status: health.httpStatus,
    entries: health.data.entries,
    bytes: health.data.bytes,
    stats: health.data.stats,
  };

  // --- v0.7.0 subprocess baseline (after daemon scenarios so it does not share caches)
  report.scenarios.subprocess_prefer_snapshot_baseline = await benchSubprocessPreferSnapshot(dir);

  await daemon.close();
  daemon = null;
} finally {
  if (daemon) await daemon.close().catch(() => {});
  if (MOCK) await MOCK.close().catch(() => {});
}

// --- turn budget examples ---------------------------------------------------
report.turn_budget_examples = {
  daemon_hit_plus_external_fast_profile: allocateTurnBudget({ totalMs: 1000, cliMs: 2, rttMs: 40, llmMs: 350, ttsMs: 180 }),
  external_only_over_1s: allocateTurnBudget({ totalMs: 1000, cliMs: 2, rttMs: 40, llmMs: 700, ttsMs: 300 }),
};
for (const [name, budget] of Object.entries(report.turn_budget_examples)) {
  report.turn_budget_examples[name] = {
    sum_ms: budget.sumMs,
    remaining_ms: budget.remainingMs,
    sla_met: budget.slaMet,
    exceeded_stage: budget.exceededStage,
    recommended_cli_budget_ms: budget.recommendedCliBudgetMs,
    cli_can_fix: budget.cliCanFix,
  };
}

// --- comparison + acceptance ------------------------------------------------
const fresh = report.scenarios.warm_fresh_hit;
const stale = report.scenarios.warm_stale_hit;
const miss = report.scenarios.cache_miss_deadline_250;
const base = report.scenarios.subprocess_prefer_snapshot_baseline;
const baselineP95 = base.latency_ms.p95_ms;

report.comparison = {
  'v0.6_0_budget_wait_documented_p95_ms': 501.8,
  'v0.7_0_subprocess_prefer_snapshot_p95_ms': baselineP95,
  'v0.8_0_daemon_fresh_hit_p95_ms': fresh.latency_ms.p95_ms,
  'v0.8_0_daemon_stale_hit_p95_ms': stale.latency_ms.p95_ms,
  'v0.8_0_daemon_miss_budget_250_p95_ms': miss.latency_ms.p95_ms,
  fresh_vs_v0_7_0_p95_reduction_ms: round(baselineP95 - fresh.latency_ms.p95_ms, 3),
  fresh_vs_v0_7_0_p95_reduction_pct: round((1 - fresh.latency_ms.p95_ms / baselineP95) * 100, 1),
  stale_vs_v0_7_0_p95_reduction_ms: round(baselineP95 - stale.latency_ms.p95_ms, 3),
  stale_vs_v0_7_0_p95_reduction_pct: round((1 - stale.latency_ms.p95_ms / baselineP95) * 100, 1),
  fresh_vs_v0_6_0_p95_reduction_pct: round((1 - fresh.latency_ms.p95_ms / 501.8) * 100, 1),
  brief_bytes: 512,
  synthetic_page_bytes: PAGE_BYTES,
};

const tokenLeakCount = tokenLeakChecks.filter((c) => c.leaked).length;
const upstreamBlocking = fresh.blocked_on_upstream + stale.blocked_on_upstream;
report.acceptance = {
  n: N,
  fresh_hit_p95_le_5ms: fresh.latency_ms.p95_ms <= 5,
  stale_hit_p95_le_5ms: stale.latency_ms.p95_ms <= 5,
  fresh_hit_ok_50_50: fresh.ok_200_fresh_hit === N,
  stale_hit_ok_50_50: stale.ok_200_stale_hit === N,
  singleflight_one_refresh: stale.singleflight_prevented_duplicate_refreshes === true,
  upstream_blocking_zero: upstreamBlocking === 0,
  miss_504_all: miss.http_504 === N,
  token_leak_occurrences: tokenLeakCount,
  token_leaks_zero: tokenLeakCount === 0,
  baseline_subprocess_ok: base.exit_0 === N && base.snapshot_used === true,
};
report.acceptance.all_passed = Object.entries(report.acceptance)
  .filter(([k]) => !['n', 'token_leak_occurrences'].includes(k))
  .every(([, v]) => v === true);

fs.rmSync(dir, { recursive: true, force: true });
process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
if (!report.acceptance.all_passed) process.exitCode = 1;
