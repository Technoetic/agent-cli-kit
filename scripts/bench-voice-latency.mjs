#!/usr/bin/env node
// Offline synthetic benchmark for v0.6.0 voice-agent latency helpers.
// No external network calls: the "slow upstream" is a local loopback HTTP server
// with a synthetic 2,500 ms response delay, and the payload is fixed synthetic data.
// Measured numbers (ms, bytes) are real local measurements; any assumed per-call
// latency used for the trial-and-error comparison is clearly marked SYNTHETIC.
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { executeCli } from '../bin/agent-cli-kit.mjs';
import { runReadCli, buildReadCommandIndex } from '../lib/read-result.mjs';
import {
  buildCommandIndex,
  formatVoiceBrief,
  readFreshSnapshot,
  resolveCommandAlias,
  validateCommandArgs,
} from '../lib/voice.mjs';

const SYNTHETIC_UPSTREAM_DELAY_MS = 2500;
const SYNTHETIC_TRIAL_CALL_MS = 120; // assumed per-round-trip latency for the discovery baseline
const BUDGET_MS = 500;
const FIELDS = ['id', 'site_code', 'part_no', 'status', 'good_qty', 'updated_at_utc'];
const BASE = { endpoint: 'https://api.example.com/v1/agent/ro', resources: ['work-orders'] };

const median = (arr) => {
  const sorted = [...arr].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
};
const round = (n, digits = 3) => Number(n.toFixed(digits));
const us = (ms) => round(ms * 1000, 1);

function makeRow(i) {
  return {
    id: `WO-DEMO-${String(i + 1).padStart(2, '0')}`,
    site_code: 'S-DEMO',
    part_no: `PART-${String((i % 5) + 1).padStart(2, '0')}`,
    status: i % 4 === 0 ? '' : 'ready',
    good_qty: String(10 * (i + 1)),
    updated_at_utc: '2026-12-26T00:00:00Z',
    instructions: { steps: ['inspect', 'confirm', 'record'], note: 'synthetic detail payload' },
    details: { rows: Array.from({ length: 8 }, (_, k) => ({ k, text: 'synthetic nested detail' })) },
  };
}
const SYNTHETIC_ROWS = Array.from({ length: 25 }, (_, i) => makeRow(i));
const SYNTHETIC_PAGE = { items: SYNTHETIC_ROWS, truncated: false, next_cursor: null };

async function cliOutput(argv) {
  let out = '';
  const code = await executeCli(argv, { writeStdout: (c) => { out += c; } });
  if (code !== 0) throw new Error(`CLI ${argv.join(' ')} exited ${code}`);
  return out;
}

function timeSync(fn, iterations = 500) {
  for (let i = 0; i < 30; i++) fn(); // warm-up
  const samples = [];
  for (let i = 0; i < iterations; i++) {
    const t = performance.now();
    fn();
    samples.push(performance.now() - t);
  }
  return median(samples);
}

function timeParse(text, iterations = 500) {
  for (let i = 0; i < 30; i++) JSON.parse(text); // warm-up
  const samples = [];
  for (let i = 0; i < iterations; i++) {
    const t = performance.now();
    JSON.parse(text);
    samples.push(performance.now() - t);
  }
  return median(samples);
}

// --- 1. Discovery: local index vs trial-and-error ----------------------------

async function benchDiscovery() {
  const compactKitIndex = await cliOutput(['schema', '--compact']);
  const prettyKitSchema = await cliOutput(['schema']);
  const kitIndex = JSON.parse(compactKitIndex);
  const readIndex = buildReadCommandIndex(['work-orders']);
  const readIndexBytes = Buffer.byteLength(JSON.stringify(readIndex), 'utf8');
  const buildMs = timeSync(() => buildReadCommandIndex(['work-orders']), 200);

  const queries = [
    ['audit', 'audit'], ['key mint', 'key mint'], ['key mnt', 'key mint'], ['key verfy', 'key verify'],
    ['pg sql', 'pg-sql'], ['pg-sql', 'pg-sql'], ['mcp pin sign', 'mcp-pin sign'], ['scaffold', 'scaffold'],
    ['schem', 'schema'], ['proxy', 'proxy'], ['cursor sign', 'cursor sign'], ['scrub', 'scrub'],
    ['ratelimit build', 'ratelimit build'], ['doctor', 'doctor'], ['key gitleaks', 'key gitleaks'],
    ['mcp-pin capabilities', 'mcp-pin capabilities'], ['key mint --vendor agk', 'key mint'], ['audit --project .', 'audit'],
    ['pg_sql', 'pg-sql'], ['scafold', 'scaffold'],
  ];
  // Harder near-miss queries: kit CLI index has no read resources, so use kit commands only.
  const readIndexQueries = [['orders', 'work-orders list'], ['orders list', 'work-orders list'], ['summary orders', 'work-orders summary']];
  const suggestionQueries = [
    ['audit project', 'audit'], ['key verification', 'key verify'], ['cursor', 'cursor sign'],
    ['scafold directory', 'scaffold'], ['completely unknown', null],
  ];
  const suggestionHits = suggestionQueries.filter(([q, expected]) => {
    const r = resolveCommandAlias(kitIndex, q);
    return (expected === null && r.suggestion === null) || (expected !== null && r.matched === false && r.suggestion === expected);
  }).length + (resolveCommandAlias(readIndex, 'orders export').suggestion === 'work-orders list' ? 1 : 0)
    + (resolveCommandAlias(readIndex, 'get order').suggestion === 'work-orders get' ? 1 : 0);
  const suggestionTotal = suggestionQueries.length + 2;
  const exactBaselineHits = queries.filter(([q, expected]) => q === expected).length;
  const resolveHits = queries.filter(([q, expected]) => {
    const r = resolveCommandAlias(kitIndex, q);
    return r.matched && r.command === expected;
  }).length;
  const querySamples = [];
  for (let i = 0; i < 500; i++) {
    const t = performance.now();
    for (const [q] of queries) resolveCommandAlias(kitIndex, q);
    querySamples.push((performance.now() - t) / queries.length);
  }
  const resolvePerQueryMs = median(querySamples);

  const validArgs = ['--fields', 'id,status', '--size', '50', '--voice'];
  const validateMs = timeSync(() => {
    const v = validateCommandArgs(readIndex, 'work-orders list', validArgs);
    if (!v.ok) throw new Error('synthetic validation failed');
  }, 500);
  const badValidateMs = timeSync(() => validateCommandArgs(readIndex, 'work-orders list', ['--filds', 'id']), 500);

  return {
    note: 'Measured locally (no network). Trial-and-error baseline assumes 2 round trips x 120 ms synthetic per-call latency.',
    kit_cli_index: {
      compact_bytes: Buffer.byteLength(compactKitIndex, 'utf8'),
      pretty_schema_bytes: Buffer.byteLength(prettyKitSchema, 'utf8'),
      reduction_pct: round((1 - Buffer.byteLength(compactKitIndex) / Buffer.byteLength(prettyKitSchema)) * 100, 1),
      commands: kitIndex.commands.length,
    },
    read_cli_index: { bytes: readIndexBytes, commands: readIndex.commands.length, build_ms: round(buildMs, 3) },
    resolve: {
      queries: queries.length,
      exact_match_baseline_hits: exactBaselineHits,
      resolver_hits: resolveHits,
      accuracy_pct: round((resolveHits / queries.length) * 100, 1),
      read_index_hits: readIndexQueries.filter(([q, expected]) => { const r = resolveCommandAlias(readIndex, q); return r.matched && r.command === expected; }).length,
      read_index_queries: readIndexQueries.length,
      per_query_us: us(resolvePerQueryMs),
      local_rtt: 0,
    },
    validation: {
      valid_per_call_us: us(validateMs),
      invalid_per_call_us: us(badValidateMs),
      network_calls: 0,
      quota_charged: 0,
    },
    near_miss_suggestions: {
      queries: suggestionTotal,
      hits: suggestionHits,
      accuracy_pct: round((suggestionHits / suggestionTotal) * 100, 1),
    },
    trial_and_error_baseline: {
      round_trips: 2,
      synthetic_ms: SYNTHETIC_TRIAL_CALL_MS * 2,
      voice_fast_path: { round_trips: 0, local_ms: round(resolvePerQueryMs + validateMs, 3) },
    },
  };
}

// --- 2. Latency: slow loopback upstream vs --budget-ms + stale snapshot ------;

async function benchLatency() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agk-bench-voice-'));
  const snap = path.join(dir, 'snapshot.json');
  let mode = 'fast';
  let pending = null;
  const server = http.createServer((req, res) => {
    if (mode === 'slow') {
      const timer = setTimeout(() => {
        if (!res.writableEnded) {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify(SYNTHETIC_PAGE));
        }
      }, SYNTHETIC_UPSTREAM_DELAY_MS);
      pending = timer;
      req.on('close', () => clearTimeout(timer));
    } else {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify(SYNTHETIC_PAGE));
    }
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;
  const proxyOrigin = `http://127.0.0.1:${port}`;
  const run = async (argv) => {
    const started = performance.now();
    const res = await runReadCli({ argv, ...BASE, proxyOrigin });
    return { elapsedMs: performance.now() - started, exitCode: res.exitCode, json: JSON.parse(res.stdout) };
  };
  try {
    // Warm snapshot from a fast local response.
    mode = 'fast';
    const warm = await runReadCli({ argv: ['work-orders', 'list', '--snapshot-file', snap, '--voice'], ...BASE, proxyOrigin });
    if (warm.exitCode !== 0) throw new Error(`warm call failed: ${warm.stdout}`);

    // Baseline: no deadline, slow synthetic upstream answers after 2,500 ms.
    mode = 'slow';
    const baseline = await run(['work-orders', 'list', '--page-size', '25']);
    if (baseline.exitCode !== 0) throw new Error(`baseline failed: exit ${baseline.exitCode}`);

    // Hard deadline without a snapshot: aborted at 500 ms, exit 75.
    const noSnap = await run(['work-orders', 'list', '--page-size', '25', '--budget-ms', String(BUDGET_MS)]);
    if (noSnap.exitCode !== 75) throw new Error(`expected exit 75, got ${noSnap.exitCode}`);

    // Hard deadline with stale snapshot fallback: answers at ~500 ms with stale metadata.
    const staleVoice = await run(['work-orders', 'list', '--page-size', '25', '--voice', '--budget-ms', String(BUDGET_MS), '--snapshot-file', snap]);
    if (staleVoice.exitCode !== 0 || staleVoice.json.stale !== true) throw new Error(`stale fallback failed: ${JSON.stringify(staleVoice.json)}`);
    const staleJson = await run(['work-orders', 'list', '--page-size', '25', '--budget-ms', String(BUDGET_MS), '--snapshot-file', snap]);
    if (staleJson.exitCode !== 0 || staleJson.json.stale !== true) throw new Error(`stale JSON fallback failed: ${JSON.stringify(staleJson.json)}`);

    // Local snapshot read and brief format time (median).
    const snapshotReadMs = timeSync(() => readFreshSnapshot(snap, { nowMs: Date.now }), 300);
    const briefFormatMs = timeSync(() => formatVoiceBrief(SYNTHETIC_PAGE, { resource: 'work-orders', action: 'list' }), 500);

    return {
      note: 'Loopback HTTP server with a synthetic 2,500 ms response delay; no external network. Times are real local measurements.',
      upstream_delay_ms_synthetic: SYNTHETIC_UPSTREAM_DELAY_MS,
      budget_ms: BUDGET_MS,
      baseline_no_budget_ms: round(baseline.elapsedMs, 1),
      budget_no_snapshot_ms: round(noSnap.elapsedMs, 1),
      budget_no_snapshot_exit: noSnap.exitCode,
      budget_no_snapshot_reason: noSnap.json.reason,
      budget_stale_voice_ms: round(staleVoice.elapsedMs, 1),
      budget_stale_voice_status: staleVoice.json.status,
      budget_stale_voice_flags: { stale: staleVoice.json.stale, ageSec: staleVoice.json.ageSec, refreshRecommended: staleVoice.json.refreshRecommended },
      budget_stale_json_ms: round(staleJson.elapsedMs, 1),
      savings_vs_baseline_ms: round(baseline.elapsedMs - staleVoice.elapsedMs, 1),
      savings_vs_baseline_pct: round((1 - staleVoice.elapsedMs / baseline.elapsedMs) * 100, 1),
      local_snapshot_read_ms: round(snapshotReadMs, 3),
      local_brief_format_ms: round(briefFormatMs, 4),
      local_target_ms: 5,
      local_target_met: snapshotReadMs < 5 && briefFormatMs < 5,
    };
  } finally {
    if (pending) clearTimeout(pending);
    await new Promise((resolve) => server.close(resolve));
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

// --- 3. Payload: full JSON vs voice brief ------------------------------------

async function benchPayload() {
  const fastFetch = async () => new Response(JSON.stringify(SYNTHETIC_PAGE), { status: 200, headers: { 'content-type': 'application/json' } });
  const run = async (argv) => {
    const res = await runReadCli({ argv, ...BASE, fetchImpl: fastFetch });
    if (res.exitCode !== 0) throw new Error(`call failed: ${res.stdout}`);
    return res.stdout;
  };
  const v1 = await run(['work-orders', 'list', '--page-size', '25']);
  const v1Summary = await run(['work-orders', 'list', '--page-size', '25', '--summary', '--no-detail']);
  const voice = await run(['work-orders', 'list', '--page-size', '25', '--voice']);
  const voiceCapped = await run(['work-orders', 'list', '--page-size', '25', '--voice', '--voice-max-bytes', '256']);
  const parseV1 = timeParse(v1);
  const parseVoice = timeParse(voice);
  const voiceBytes = Buffer.byteLength(voice, 'utf8');
  const v1Bytes = Buffer.byteLength(v1, 'utf8');
  return {
    note: 'Measured locally on a synthetic 25-row page (fast in-process fetch, no network).',
    rows: SYNTHETIC_ROWS.length,
    v1_full_json: { bytes: v1Bytes, parse_ms: round(parseV1, 4) },
    v05_summary_no_detail: { bytes: Buffer.byteLength(v1Summary, 'utf8'), reduction_pct_vs_v1: round((1 - Buffer.byteLength(v1Summary) / v1Bytes) * 100, 1) },
    v06_voice_brief: {
      bytes: voiceBytes,
      parse_ms: round(parseVoice, 4),
      reduction_pct_vs_v1: round((1 - voiceBytes / v1Bytes) * 100, 1),
      cap_512_met: voiceBytes <= 512,
      fields: Object.keys(JSON.parse(voice)),
    },
    v06_voice_256_cap: { bytes: Buffer.byteLength(voiceCapped, 'utf8'), cap_met: Buffer.byteLength(voiceCapped, 'utf8') <= 256 },
  };
}

const result = {
  benchmark: 'agent-cli-kit v0.6.0 voice-agent latency (offline synthetic)',
  node: process.versions.node,
  platform: `${process.platform}-${process.arch}`,
  generated_at: new Date().toISOString(),
  discovery: await benchDiscovery(),
  latency: await benchLatency(),
  payload: await benchPayload(),
};
process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
