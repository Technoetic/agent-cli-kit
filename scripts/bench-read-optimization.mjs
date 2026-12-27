#!/usr/bin/env node
// Offline synthetic before/after benchmark for v0.5.0 read-optimization helpers.
// No network calls: runReadCli uses a synthetic fetch handler and fixed data.
// Numbers are synthetic illustrations, not production measurements.
import { performance } from 'node:perf_hooks';
import { runReadCli } from '../lib/read-result.mjs';
import { buildOverviewResult } from '../lib/overview.mjs';
import { compactResult } from '../lib/compact.mjs';

const SYNTHETIC_CALL_MS = 120; // assumed per-call latency for the comparison
const GROUPS = ['DEMO-001', 'DEMO-002', 'DEMO-003', 'DEMO-004'];
const FIELDS = ['id', 'site_code', 'part_no', 'status', 'good_qty', 'updated_at_utc'];

function makeRow(group, index) {
  return {
    id: `${group}-${String(index + 1).padStart(2, '0')}`,
    site_code: 'S-DEMO',
    part_no: group,
    status: index % 3 === 0 ? '' : 'ready',
    good_qty: index % 4 === 0 ? '-' : String((index + 1) * 10),
    updated_at_utc: '2026-12-26T00:00:00Z',
    instructions: { steps: ['inspect', 'confirm', 'record'] },
    details: { notes: 'synthetic detail payload' },
  };
}

const rowsByGroup = Object.fromEntries(GROUPS.map((g) => [g, Array.from({ length: 19 }, (_, i) => makeRow(g, i))]));

async function callCounted(argv, handler) {
  let calls = 0;
  const res = await runReadCli({
    argv,
    endpoint: 'https://api.example.com/v1/agent/ro',
    resources: ['work-orders'],
    nowFn: () => 1_800_000_000_000,
    fetchImpl: async (url) => { calls += 1; return handler(String(url)); },
  });
  if (res.exitCode !== 0) throw new Error(`CLI failed: ${res.stdout}`);
  return { calls, bytes: Buffer.byteLength(res.stdout), stdout: res.stdout };
}

// Baseline: 4 groups x 2 pages (page_size 10) with v1 output (no summary).
let baselineCalls = 0;
let baselineBytes = 0;
for (const group of GROUPS) {
  for (let page = 0; page < 2; page++) {
    const slice = rowsByGroup[group].slice(page * 10, page * 10 + 10);
    const r = await callCounted(
      ['work-orders', 'list', '--fields', FIELDS.join(','), '--page-size', '10'],
      () => new Response(JSON.stringify({
        items: slice, truncated: page === 0, next_cursor: page === 0 ? 'cHJldi5wYWdl.MTIz' : null,
      }), { status: 200, headers: { 'content-type': 'application/json' } }),
    );
    baselineCalls += r.calls;
    baselineBytes += r.bytes;
  }
}

// Optimized: one overview response (server already aggregated totals), top 10, compacted.
const startedOverview = performance.now();
const overviewInput = {
  groups: GROUPS.map((group, i) => ({
    group, totals: { count: 19, remaining: 7 + i }, flags: i === 0 ? ['low_stock'] : [],
  })),
  topItems: GROUPS.flatMap((group, i) => rowsByGroup[group].slice(0, 4).map((row, j) => ({
    entity: group, part_no: row.part_no, item: row.id, remaining: 10 + j + i,
  }))).slice(0, 12),
  alerts: [
    { code: 'LOW_STOCK', entity: 'DEMO-001', value: 7 },
    { code: 'NEGATIVE_STOCK', entity: 'DEMO-002', value: -3 },
    { code: 'STALE_BASE_DATE', date: '2026-12-26' },
  ],
  totals: { groups: GROUPS.length, count: 76, remaining: 34 },
  asOf: '2026-12-26',
  loadedAt: '2026-12-26T21:25:05Z',
  requestedRange: { from: '2026-09-28', to: '2026-12-26' },
  top: 10,
  latencyMs: SYNTHETIC_CALL_MS,
  rowsScanned: 76,
};
const overview = compactResult(buildOverviewResult(overviewInput), { noDetail: true });
const overviewBytes = Buffer.byteLength(`${JSON.stringify(overview)}\n`);
const overviewComputeMs = performance.now() - startedOverview;

// Single group: 2 baseline pages vs one v3 --size 50 --summary page.
let singleBaselineCalls = 0;
let singleBaselineBytes = 0;
for (let page = 0; page < 2; page++) {
  const slice = rowsByGroup[GROUPS[0]].slice(page * 10, page * 10 + 10);
  const r = await callCounted(
    ['work-orders', 'list', '--fields', FIELDS.join(','), '--page-size', '10'],
    () => new Response(JSON.stringify({
      items: slice, truncated: page === 0, next_cursor: page === 0 ? 'cHJldi5wYWdl.MTIz' : null,
    }), { status: 200, headers: { 'content-type': 'application/json' } }),
  );
  singleBaselineCalls += r.calls;
  singleBaselineBytes += r.bytes;
}
const singleOptimized = await callCounted(
  ['work-orders', 'list', '--fields', FIELDS.join(','), '--size', '50', '--summary', '--telemetry'],
  () => new Response(JSON.stringify({
    items: rowsByGroup[GROUPS[0]], truncated: false, next_cursor: null,
  }), { status: 200, headers: { 'content-type': 'application/json' } }),
);

// Summary action: verbose nested detail vs --no-detail --summary.
const summaryPayload = {
  data: {
    group: GROUPS[0],
    status: '',
    note: '-',
    totals: { count: 19, remaining: 7 },
    instructions: { steps: Array.from({ length: 40 }, (_, i) => `step-${i + 1}: synthetic instruction text for DEMO-001`) },
    details: Array.from({ length: 30 }, (_, i) => ({ row: i + 1, note: 'synthetic detail row', flag: '-' })),
  },
};
const summaryBaseline = await callCounted(['work-orders', 'summary'], () => new Response(JSON.stringify(summaryPayload), {
  status: 200, headers: { 'content-type': 'application/json' },
}));
const summaryOptimized = await callCounted(['work-orders', 'summary', '--no-detail', '--summary'], () => new Response(JSON.stringify(summaryPayload), {
  status: 200, headers: { 'content-type': 'application/json' },
}));

const report = {
  synthetic_call_ms: SYNTHETIC_CALL_MS,
  scenarios: {
    overview_4_groups: {
      baseline: { calls: baselineCalls, response_bytes: baselineBytes, synthetic_total_ms: baselineCalls * SYNTHETIC_CALL_MS },
      optimized: { calls: 1, response_bytes: overviewBytes, synthetic_total_ms: SYNTHETIC_CALL_MS, local_compute_ms: Number(overviewComputeMs.toFixed(4)) },
      calls_reduction: `${baselineCalls} -> 1`,
      bytes_reduction_pct: Number(((1 - overviewBytes / baselineBytes) * 100).toFixed(1)),
    },
    single_group_19_rows: {
      baseline: { calls: singleBaselineCalls, response_bytes: singleBaselineBytes, synthetic_total_ms: singleBaselineCalls * SYNTHETIC_CALL_MS },
      optimized: { calls: singleOptimized.calls, response_bytes: singleOptimized.bytes, synthetic_total_ms: singleOptimized.calls * SYNTHETIC_CALL_MS },
      calls_reduction: `${singleBaselineCalls} -> 1`,
      bytes_reduction_pct: Number(((1 - singleOptimized.bytes / singleBaselineBytes) * 100).toFixed(1)),
    },
    summary_action_no_detail: {
      baseline: { calls: summaryBaseline.calls, response_bytes: summaryBaseline.bytes, synthetic_total_ms: summaryBaseline.calls * SYNTHETIC_CALL_MS },
      optimized: { calls: summaryOptimized.calls, response_bytes: summaryOptimized.bytes, synthetic_total_ms: summaryOptimized.calls * SYNTHETIC_CALL_MS },
      bytes_reduction_pct: Number(((1 - summaryOptimized.bytes / summaryBaseline.bytes) * 100).toFixed(1)),
    },
  },
};

console.log(JSON.stringify(report, null, 2));
