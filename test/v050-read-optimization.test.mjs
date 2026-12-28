import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  COMPACT_LIMITS,
  DEFAULT_DETAIL_KEYS,
  TOTALS_RULE,
  clampPageSize,
  compactResult,
  compactRow,
  isPlaceholder,
} from '../lib/compact.mjs';
import {
  OVERVIEW_CONTRACT,
  OVERVIEW_LIMITS,
  buildOverviewResult,
  buildServerQueryParams,
  clampTop,
  createCallBudget,
  verifyTotalsConsistency,
} from '../lib/overview.mjs';
import {
  DEFAULT_USER_AGENT,
  buildConditionalHeaders,
  buildSafeFetchOptions,
  createEtagCache,
  parseEtagHeader,
} from '../lib/transport.mjs';
import {
  classifyEmptyReason,
  describeReadCli,
  resolveFreshBasis,
  runReadCli,
} from '../lib/read-result.mjs';
import { CliError, EXIT_CODES } from '../lib/errors.mjs';
import { AUDIT_CONTROLS, auditProject } from '../lib/audit.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const RESOURCES = ['work-orders'];
const BASE = { endpoint: 'https://api.example.com/v1/agent/ro', resources: RESOURCES };

function jsonResponse(status, body, headers = {}) {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json', ...headers } });
}

async function runWith(args, handler, extra = {}) {
  const calls = [];
  const result = await runReadCli({
    ...BASE,
    ...extra,
    argv: args,
    fetchImpl: async (url, opts) => {
      calls.push({ url: String(url), opts });
      return handler(String(url), opts, calls.length);
    },
  });
  return { ...result, json: JSON.parse(result.stdout), calls };
}

const page = (extra = {}) => ({
  items: [{ id: '1', status: 'ready' }], truncated: false, next_cursor: null, ...extra,
});

test('compact: drop empty/whitespace/placeholder fields, keep order and never mutate input', () => {
  assert.deepEqual([...DEFAULT_DETAIL_KEYS], ['instructions', 'details', 'detail', 'rows', 'raw']);
  assert.equal(COMPACT_LIMITS.defaultPageSize, 50);
  assert.match(TOTALS_RULE, /never sum page-level totals/);

  assert.equal(isPlaceholder(''), true);
  assert.equal(isPlaceholder('   '), true);
  assert.equal(isPlaceholder('-'), true);
  assert.equal(isPlaceholder('—'), true);
  assert.equal(isPlaceholder(' N/A '), true);
  assert.equal(isPlaceholder('0'), false);
  assert.equal(isPlaceholder(0), false);
  assert.equal(isPlaceholder(false), false);
  assert.equal(isPlaceholder(null), false);
  assert.equal(isPlaceholder(null, { dropNull: true }), true);
  assert.equal(isPlaceholder('TBD', { placeholders: ['TBD'] }), true);
  assert.equal(isPlaceholder('-', { placeholders: ['TBD'] }), false);

  const row = { id: 'DEMO-001', status: '', note: '   ', qty: '-', other: 'N/A', keep: 0, flag: false, nil: null, details: { big: true } };
  const compacted = compactRow(row);
  assert.deepEqual(compacted, { id: 'DEMO-001', keep: 0, flag: false, nil: null, details: { big: true } });
  assert.equal(row.status, '', 'input row must not be mutated');
  assert.deepEqual(compactRow(row, { dropNull: true, omitKeys: ['details'] }), { id: 'DEMO-001', keep: 0, flag: false });
  assert.deepEqual(Object.keys(compactRow(row, { fields: ['keep', 'id'] })), ['keep', 'id']);
  assert.deepEqual(compactRow(row, { fields: ['id', 'missing'] }), { id: 'DEMO-001' });
  assert.throws(() => compactRow(null), TypeError);
  assert.throws(() => compactRow({}, { fields: 'id' }), TypeError);
});

test('compact: compactResult handles items, groups, data and noDetail without touching meta', () => {
  const result = {
    ok: true,
    items: [{ id: '1', instructions: 'do x', details: ['a'], empty: '-' }],
    groups: [{ group: 'DEMO-001', totals: { count: 3 }, dash: '—' }],
    data: { id: '9', details: { nested: 1 }, status: ' ' },
    count: 1, truncated: false, next_cursor: null, totals: { count: 3 },
  };
  const compacted = compactResult(result, { noDetail: true });
  assert.deepEqual(compacted.items, [{ id: '1' }]);
  assert.deepEqual(compacted.groups, [{ group: 'DEMO-001', totals: { count: 3 } }]);
  assert.deepEqual(compacted.data, { id: '9' });
  assert.deepEqual({ ...compacted, items: undefined, groups: undefined, data: undefined },
    { ...result, items: undefined, groups: undefined, data: undefined });
  assert.ok(Object.hasOwn(result.items[0], 'instructions'), 'original result must not be mutated');

  const keepDetail = compactResult(result, { noDetail: true, dropPlaceholders: false });
  assert.deepEqual(keepDetail.items, [{ id: '1', empty: '-' }]);
  const selected = compactResult(result, { fields: ['id', 'status'], dropPlaceholders: false });
  assert.deepEqual(Object.keys(selected.data), ['id', 'status']);
  assert.equal(selected.data.status, ' ', 'without --summary placeholders are kept');
});

test('clampPageSize: default 50, clamp to [1, 100], reject invalid bounds', () => {
  assert.equal(clampPageSize(undefined), 50);
  assert.equal(clampPageSize(Number.NaN), 50);
  assert.equal(clampPageSize(12.5), 50);
  assert.equal(clampPageSize('20'), 50);
  assert.equal(clampPageSize(500), 100);
  assert.equal(clampPageSize(0), 1);
  assert.equal(clampPageSize(-7), 1);
  assert.equal(clampPageSize(37), 37);
  assert.equal(clampPageSize(100), 100);
  assert.equal(clampPageSize(80, { defaultSize: 50, maxSize: 60 }), 60);
  assert.throws(() => clampPageSize(10, { defaultSize: 10, maxSize: 5 }), RangeError);
  assert.throws(() => clampPageSize(10, { defaultSize: 0 }), RangeError);
});

test('overview: bounded groups/topItems/alerts, totals passed through (never page-summed)', () => {
  assert.equal(OVERVIEW_CONTRACT, 'agent-cli-kit/overview/v1');
  assert.equal(clampTop(undefined), 10);
  assert.equal(clampTop(500), OVERVIEW_LIMITS.maxTop);
  assert.equal(clampTop(0), 1);

  const groups = Array.from({ length: 101 }, (_, i) => ({ group: `G-${i}`, totals: { count: i, remaining: i * 2 } }));
  const topItems = Array.from({ length: 12 }, (_, i) => ({ entity: 'DEMO-001', rank: i }));
  const alerts = Array.from({ length: 201 }, (_, i) => ({ code: 'LOW_STOCK', entity: `DEMO-${i}` }));
  const built = buildOverviewResult({
    groups, topItems, alerts, totals: { count: 5050, remaining: 10100 },
    asOf: '2026-12-26', loadedAt: '2026-12-26T21:25:05Z', requestedRange: { from: '2026-12-20', to: '2026-12-26' },
    latencyMs: 12, rowsScanned: 19,
  });
  assert.equal(built.contract, OVERVIEW_CONTRACT);
  assert.equal(built.ok, true);
  assert.equal(built.groups.length, OVERVIEW_LIMITS.maxGroups);
  assert.equal(built.topItems.length, OVERVIEW_LIMITS.defaultTop);
  assert.equal(built.alerts.length, OVERVIEW_LIMITS.maxAlerts);
  assert.equal(built.truncated, true);
  assert.deepEqual(built.totals, { count: 5050, remaining: 10100 });
  assert.equal(built.callCount, 1);
  assert.equal(built.latencyMs, 12);
  assert.equal(built.rowsScanned, 19);
  assert.equal(built.asOf, '2026-12-26');
  assert.deepEqual(built.requestedRange, { from: '2026-12-20', to: '2026-12-26' });

  const top3 = buildOverviewResult({ topItems, top: 3 });
  assert.equal(top3.topItems.length, 3);
  assert.equal(top3.truncated, true);
  assert.equal(top3.totals, null, 'totals must not be derived from groups or items');
  assert.equal(buildOverviewResult({ groups: [{ group: 'DEMO-001', totals: { count: 19 } }] }).totals, null);

  const small = buildOverviewResult({ groups: [{ group: 'DEMO-001', totals: { count: 19 } }], topItems: topItems.slice(0, 5), top: 10 });
  assert.equal(small.truncated, false);
  assert.equal(small.callCount, 1);
  assert.equal(Object.hasOwn(small, 'latencyMs'), false);

  assert.throws(() => buildOverviewResult({ totals: { count: '19' } }), TypeError);
  assert.throws(() => buildOverviewResult({ groups: [{}] }), TypeError);
  assert.throws(() => buildOverviewResult({ topItems: {}, }), TypeError);
});

test('verifyTotalsConsistency: individual query totals must match; page-summed totals fail', () => {
  const overview = buildOverviewResult({ groups: [
    { group: 'DEMO-001', totals: { count: 19, remaining: 7 } },
    { group: 'DEMO-002', totals: { count: 4, remaining: 0 } },
  ] });
  const individual = [
    { group: 'DEMO-001', totals: { count: 19, remaining: 7 } },
    { group: 'DEMO-002', totals: { count: 4, remaining: 0 } },
  ];
  const ok = verifyTotalsConsistency({ overview, individual });
  assert.equal(ok.ok, true);
  assert.equal(ok.checked, 2);
  assert.deepEqual(ok.mismatches, []);

  // Overview built by summing only the first page (10 + 4) instead of full totals (19 + 4).
  const pageSummed = buildOverviewResult({ groups: [
    { group: 'DEMO-001', totals: { count: 10, remaining: 7 } },
    { group: 'DEMO-002', totals: { count: 4, remaining: 0 } },
  ] });
  const bad = verifyTotalsConsistency({ overview: pageSummed, individual });
  assert.equal(bad.ok, false);
  assert.deepEqual(bad.mismatches, [{ group: 'DEMO-001', key: 'count', individual: 19, overview: 10 }]);

  const missing = verifyTotalsConsistency({ overview, individual: [individual[0]] });
  assert.equal(missing.ok, false);
  assert.ok(missing.mismatches.some((m) => m.key === '__missing_individual__' && m.group === 'DEMO-002'));
  const extra = verifyTotalsConsistency({ overview, individual: [...individual, { group: 'DEMO-003', totals: { count: 1 } }] });
  assert.ok(extra.mismatches.some((m) => m.key === '__unexpected_individual__' && m.group === 'DEMO-003'));
  const missingKey = verifyTotalsConsistency({
    overview: buildOverviewResult({ groups: [{ group: 'DEMO-001', totals: { count: 19 } }] }),
    individual: [{ group: 'DEMO-001', totals: { count: 19, remaining: 7 } }],
  });
  assert.deepEqual(missingKey.mismatches, [{ group: 'DEMO-001', key: 'remaining', individual: 7, overview: null }]);
});

test('server query tokens and call budget charge one call regardless of pages or rows', () => {
  assert.deepEqual(buildServerQueryParams({ view: 'pending', sort: '-start_date', scope: 'negative' }),
    { view: 'pending', sort: '-start_date', scope: 'negative' });
  assert.deepEqual(buildServerQueryParams({ sort: 'startDate', all: true }), { sort: 'startDate', scope: 'all' });
  assert.throws(() => buildServerQueryParams({ view: 'Bad View' }), RangeError);
  assert.throws(() => buildServerQueryParams({ sort: 'id;DROP' }), RangeError);
  assert.throws(() => buildServerQueryParams({ all: true, scope: 'negative' }), RangeError);
  assert.throws(() => buildServerQueryParams({ all: 'yes' }), TypeError);

  let now = 1_800_000_000_000;
  const budget = createCallBudget({ limit: 10, windowSec: 60, nowFn: () => now });
  for (let i = 0; i < 10; i++) {
    const res = budget.charge(1); // overview call = 1 even when it summarizes 4 groups
    assert.equal(res.ok, true);
    assert.equal(res.used, i + 1);
  }
  assert.equal(budget.status().remaining, 0);
  const denied = budget.charge(1);
  assert.deepEqual(denied, { ok: false, used: 10, remaining: 0, limit: 10, retryAfterSec: 60 });
  now += 30_000;
  assert.equal(budget.charge(1).ok, false);
  assert.equal(budget.charge(1).retryAfterSec, 30);
  now += 30_000;
  assert.equal(budget.charge(1).ok, true, 'window slides after 60s');
  assert.equal(budget.charge(10).ok, false, 'multi-call charge must fit remaining budget (1 used, 10 requested)');
  assert.equal(budget.charge(9).ok, true, 'exactly the remaining budget fits');
  assert.throws(() => createCallBudget({ limit: 0 }), RangeError);
  assert.throws(() => budget.charge(0), RangeError);
});

test('transport: opt-in User-Agent, ETag parsing, conditional headers and bounded ETag cache', () => {
  assert.equal(DEFAULT_USER_AGENT, 'agent-cli-kit-read-cli/1.0 (+https://github.com/Technoetic/cli-kit)');
  const base = buildSafeFetchOptions({ method: 'GET' });
  assert.deepEqual(base.headers, { Accept: 'application/json' });
  assert.equal(base.redirect, 'error');

  const withUa = buildSafeFetchOptions({ method: 'GET', userAgent: 'demo-read-cli/1.0' });
  assert.deepEqual(withUa.headers, { Accept: 'application/json', 'User-Agent': 'demo-read-cli/1.0' });
  const existing = buildSafeFetchOptions({ method: 'GET', headers: { 'user-agent': 'custom/1' }, userAgent: 'demo/1.0' });
  assert.deepEqual(existing.headers, { Accept: 'application/json', 'user-agent': 'custom/1' });
  assert.throws(() => buildSafeFetchOptions({ method: 'GET', userAgent: 'bad\r\nInjected: 1' }), (err) => err instanceof CliError && err.problem.error_code === 'INVALID_USER_AGENT');
  assert.throws(() => buildSafeFetchOptions({ method: 'GET', userAgent: 'x'.repeat(300) }), CliError);

  assert.equal(parseEtagHeader(new Headers({ ETag: '"abc123"' })), '"abc123"');
  assert.equal(parseEtagHeader({ etag: 'W/"weak-1"' }), 'W/"weak-1"');
  assert.equal(parseEtagHeader({ etag: 'unquoted' }), null);
  assert.equal(parseEtagHeader({ etag: '"bad\u0000tag"' }), null);
  assert.equal(parseEtagHeader({}), null);

  assert.deepEqual(buildConditionalHeaders({ etag: '"abc123"' }), { 'If-None-Match': '"abc123"' });
  assert.deepEqual(buildConditionalHeaders({ lastModified: 'Sun, 27 Dec 2026 00:00:00 GMT' }), { 'If-Modified-Since': 'Sun, 27 Dec 2026 00:00:00 GMT' });
  assert.throws(() => buildConditionalHeaders({ etag: 'not-an-etag' }), RangeError);

  const cache = createEtagCache({ maxEntries: 2 });
  cache.set('u1', { etag: '"1"' });
  cache.set('u2', { etag: '"2"' });
  assert.deepEqual(cache.get('u1'), { etag: '"1"', lastModified: null });
  cache.set('u3', { etag: '"3"' }); // u2 is oldest after u1 refresh
  assert.equal(cache.size(), 2);
  assert.equal(cache.get('u2'), null);
  assert.deepEqual(cache.headersFor('u3'), { 'If-None-Match': '"3"' });
  assert.equal(cache.delete('u1'), true);
  cache.clear();
  assert.equal(cache.size(), 0);
  assert.throws(() => cache.set('bad', {}), TypeError);
});

test('read-result v3: --summary/--no-detail compact output, v1 remains byte-identical', async () => {
  const described = describeReadCli(RESOURCES);
  assert.equal(described.v3.contract, 'agent-cli-kit/read-result/v3');
  assert.ok(described.v3.opt_in_options['--summary']);
  assert.ok(described.v3.opt_in_options['--cache-file <path>']);
  assert.deepEqual(described.v3.empty_reasons, ['not_loaded_yet', 'no_match', 'load_status_unknown']);

  const v1 = await runWith(['work-orders', 'list', '--fields', 'id'], () => jsonResponse(200, page()));
  assert.equal(v1.stdout, JSON.stringify({ ok: true, items: [{ id: '1' }], count: 1, truncated: false, next_cursor: null }) + '\n');

  const rows = { items: [
    { id: '1', status: '', good_qty: '-' },
    { id: '2', status: 'N/A', good_qty: '5' },
    { id: '3', status: 'ready', good_qty: 0 },
  ], truncated: false, next_cursor: null };
  const summary = await runWith(['work-orders', 'list', '--fields', 'id,status,good_qty', '--summary'], () => jsonResponse(200, rows));
  assert.equal(summary.exitCode, 0);
  assert.equal(summary.json.contract, 'agent-cli-kit/read-result/v3');
  assert.deepEqual(summary.json.items, [{ id: '1' }, { id: '2', good_qty: '5' }, { id: '3', status: 'ready', good_qty: 0 }]);
  assert.equal(summary.json.count, 3);
  assert.equal(summary.calls[0].url, 'https://api.example.com/v1/agent/ro/work-orders?fields=id%2Cstatus%2Cgood_qty&page_size=25');

  const detail = await runWith(['work-orders', 'summary', '--no-detail'], () =>
    jsonResponse(200, { data: { group: 'DEMO-001', instructions: { steps: [1, 2] }, details: ['big'], keep: 1 } }));
  assert.equal(detail.exitCode, 0);
  assert.equal(detail.json.contract, 'agent-cli-kit/read-result/v3');
  assert.deepEqual(detail.json.data, { group: 'DEMO-001', keep: 1 });
});

test('read-result v3: --size clamps, server filter/sort/scope/range tokens validated and forwarded', async () => {
  const clamped = await runWith(['work-orders', 'list', '--fields', 'id', '--size', '500'], () => jsonResponse(200, page()));
  assert.equal(clamped.exitCode, 0);
  assert.ok(clamped.calls[0].url.includes('page_size=100'));
  assert.equal(clamped.json.contract, 'agent-cli-kit/read-result/v3');

  const size50 = await runWith(['work-orders', 'list', '--fields', 'id', '--size', '50'], () => jsonResponse(200, page()));
  assert.ok(size50.calls[0].url.includes('page_size=50'));

  const filtered = await runWith(
    ['work-orders', 'list', '--fields', 'id', '--view', 'pending', '--sort', '-startDate', '--scope', 'all', '--from', '2026-12-20', '--to', '2026-12-26'],
    () => jsonResponse(200, page({ truncated: true, next_cursor: 'abc.def' })),
  );
  assert.equal(filtered.exitCode, 0);
  const q = new URL(filtered.calls[0].url).searchParams;
  assert.equal(q.get('view'), 'pending');
  assert.equal(q.get('sort'), '-startDate');
  assert.equal(q.get('scope'), 'all');
  assert.equal(q.get('from'), '2026-12-20');
  assert.equal(q.get('to'), '2026-12-26');
  assert.equal(filtered.json.truncated, true);

  for (const args of [
    ['work-orders', 'list', '--size', '10', '--page-size', '10'],
    ['work-orders', 'list', '--view', 'Bad View'],
    ['work-orders', 'list', '--sort', 'x;drop'],
    ['work-orders', 'list', '--scope', 'ALL'],
    ['work-orders', 'list', '--from', '2026-13-40'],
    ['work-orders', 'list', '--from', '2026-12-27', '--to', '2026-12-20'],
    ['work-orders', 'get', '1', '--size', '50'],
    ['work-orders', 'list', '--job', 'job-1', '--view', 'pending'],
    ['work-orders', 'list', '--cache-file', ''],
  ]) {
    const bad = await runWith(args, () => jsonResponse(200, page()));
    assert.equal(bad.exitCode, EXIT_CODES.USAGE, args.join(' '));
    assert.equal(bad.calls.length, 0, args.join(' '));
  }
});

test('read-result v3: empty reason distinguishes not_loaded_yet from no_match', async () => {
  assert.equal(classifyEmptyReason({ requestedRange: { from: '2026-12-27', to: '2026-12-27' }, latestLoadedDate: '2026-12-26' }), 'not_loaded_yet');
  assert.equal(classifyEmptyReason({ requestedRange: { from: '2026-12-20', to: '2026-12-25' }, latestLoadedDate: '2026-12-26' }), 'no_match');
  assert.equal(classifyEmptyReason({ requestedRange: { from: '2026-12-27', to: '2026-12-27' }, latestLoadedDate: null }), 'load_status_unknown');
  assert.equal(classifyEmptyReason({}), 'no_match');

  const emptyBody = {
    items: [], truncated: false, next_cursor: null,
    requestedRange: { from: '2026-12-27', to: '2026-12-27' },
    latestLoadedDate: '2026-12-26', latestLoadedAt: '2026-12-26T21:25:05Z',
  };
  const notLoaded = await runWith(['work-orders', 'list', '--fields', 'id', '--empty-reason'], () => jsonResponse(200, emptyBody));
  assert.equal(notLoaded.exitCode, 0);
  assert.equal(notLoaded.json.contract, 'agent-cli-kit/read-result/v3');
  assert.equal(notLoaded.json.reason, 'not_loaded_yet');
  assert.equal(notLoaded.json.latestLoadedDate, '2026-12-26');
  assert.equal(notLoaded.json.latestLoadedAt, '2026-12-26T21:25:05Z');
  assert.deepEqual(notLoaded.json.requestedRange, { from: '2026-12-27', to: '2026-12-27' });

  const noMatch = await runWith(
    ['work-orders', 'list', '--fields', 'id', '--empty-reason', '--from', '2026-12-20', '--to', '2026-12-25'],
    () => jsonResponse(200, { items: [], truncated: false, next_cursor: null, latestLoadedAt: '2026-12-26T21:25:05Z' }),
  );
  assert.equal(noMatch.json.reason, 'no_match');
  assert.equal(noMatch.json.latestLoadedDate, '2026-12-26');
  assert.deepEqual(noMatch.json.requestedRange, { from: '2026-12-20', to: '2026-12-25' });

  // Non-empty results do not carry empty-reason metadata.
  const filled = await runWith(['work-orders', 'list', '--fields', 'id', '--empty-reason'], () => jsonResponse(200, page()));
  assert.equal(Object.hasOwn(filled.json, 'reason'), false);
});

test('read-result v3: --fresh substitutes latest loaded date once and always exposes asOf', async () => {
  const basis = resolveFreshBasis({ requestedRange: { from: '2026-12-27', to: '2026-12-27' }, latestLoadedDate: '2026-12-26', latestLoadedAt: '2026-12-26T21:25:05Z' });
  assert.deepEqual(basis, {
    requestedRange: { from: '2026-12-27', to: '2026-12-27' },
    effectiveRange: { from: '2026-12-26', to: '2026-12-26' },
    substituted: true, asOf: '2026-12-26', latestLoadedDate: '2026-12-26', latestLoadedAt: '2026-12-26T21:25:05Z',
  });
  const loadedBasis = resolveFreshBasis({ requestedRange: { from: '2026-12-20', to: '2026-12-26' }, latestLoadedDate: '2026-12-26' });
  assert.equal(loadedBasis.substituted, false);
  assert.equal(loadedBasis.asOf, '2026-12-26');
  assert.equal(resolveFreshBasis({}).asOf, null);

  let tick = 1000;
  const fresh = await runWith(
    ['work-orders', 'list', '--fields', 'id', '--from', '2026-12-27', '--to', '2026-12-27', '--fresh', '--empty-reason', '--telemetry'],
    (url) => {
      if (url.includes('to=2026-12-27')) {
        return jsonResponse(200, { items: [], truncated: false, next_cursor: null, latestLoadedDate: '2026-12-26', latestLoadedAt: '2026-12-26T21:25:05Z' });
      }
      return jsonResponse(200, { items: [{ id: 'DEMO-001' }, { id: 'DEMO-002' }], truncated: false, next_cursor: null });
    },
    { nowFn: () => { tick += 25; return tick; } },
  );
  assert.equal(fresh.exitCode, 0);
  assert.equal(fresh.calls.length, 2, 'at most one fallback re-request');
  const first = new URL(fresh.calls[0].url).searchParams;
  assert.equal(first.get('from'), '2026-12-27');
  assert.equal(first.get('to'), '2026-12-27');
  const second = new URL(fresh.calls[1].url).searchParams;
  assert.equal(second.get('from'), '2026-12-26');
  assert.equal(second.get('to'), '2026-12-26');
  assert.equal(fresh.json.contract, 'agent-cli-kit/read-result/v3');
  assert.equal(fresh.json.asOf, '2026-12-26');
  assert.equal(fresh.json.substituted, true);
  assert.deepEqual(fresh.json.requestedRange, { from: '2026-12-27', to: '2026-12-27' });
  assert.deepEqual(fresh.json.effectiveRange, { from: '2026-12-26', to: '2026-12-26' });
  assert.equal(fresh.json.latestLoadedAt, '2026-12-26T21:25:05Z');
  assert.equal(fresh.json.count, 2);
  assert.equal(fresh.json.calls, 2);
  assert.equal(fresh.json.rowsScanned, 2);
  assert.ok(fresh.json.latencyMs >= 0);

  // Requested range is already loaded: one call, asOf exposed, no substitution.
  const loaded = await runWith(
    ['work-orders', 'list', '--fields', 'id', '--from', '2026-12-20', '--to', '2026-12-26', '--fresh'],
    () => jsonResponse(200, page({ latestLoadedDate: '2026-12-26', latestLoadedAt: '2026-12-26T21:25:05Z' })),
  );
  assert.equal(loaded.calls.length, 1);
  assert.equal(loaded.json.asOf, '2026-12-26');
  assert.equal(loaded.json.substituted, false);
  assert.deepEqual(loaded.json.effectiveRange, { from: '2026-12-20', to: '2026-12-26' });
});

test('read-result v3: --telemetry reports latencyMs, rowsScanned and calls; userAgent option is applied', async () => {
  let t = 5000;
  const r = await runWith(
    ['work-orders', 'list', '--fields', 'id', '--telemetry'],
    () => { t += 40; return jsonResponse(200, { items: [{ id: '1' }, { id: '2' }, { id: '3' }], truncated: false, next_cursor: null }); },
    { nowFn: () => t, userAgent: 'demo-read-cli/1.0' },
  );
  assert.equal(r.exitCode, 0);
  assert.equal(r.json.latencyMs, 40);
  assert.equal(r.json.rowsScanned, 3);
  assert.equal(r.json.calls, 1);
  assert.equal(r.calls[0].opts.headers['User-Agent'], 'demo-read-cli/1.0');
  assert.equal(r.calls[0].opts.redirect, 'error');

  const upstreamRows = await runWith(
    ['work-orders', 'list', '--fields', 'id', '--telemetry'],
    () => jsonResponse(200, { items: [{ id: '1' }], truncated: false, next_cursor: null, rowsScanned: 19 }),
  );
  assert.equal(upstreamRows.json.rowsScanned, 19);
});

test('read-result v3: --cache-file uses ETag/If-None-Match, serves cached payload on 304, fails closed on bad cache', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agk-etag-'));
  const cacheFile = path.join(dir, 'etag-cache.json');
  try {
    const args = ['work-orders', 'list', '--fields', 'id', '--cache-file', cacheFile];
    const first = await runWith(args, () => jsonResponse(200, { items: [{ id: '1' }], truncated: false, next_cursor: null }, { ETag: '"v1"' }));
    assert.equal(first.exitCode, 0);
    assert.equal(first.calls[0].opts.headers['If-None-Match'], undefined);
    assert.equal(first.json.etag, '"v1"');
    assert.equal(first.json.notModified, undefined);
    const saved = JSON.parse(fs.readFileSync(cacheFile, 'utf8'));
    const key = 'https://api.example.com/v1/agent/ro/work-orders?fields=id&page_size=25';
    assert.equal(saved.entries[key].etag, '"v1"');
    assert.deepEqual(saved.entries[key].payload.items, [{ id: '1' }]);
    if (process.platform !== 'win32') {
      assert.equal(fs.statSync(cacheFile).mode & 0o077, 0, 'cache file must not be group/world readable on POSIX');
    }

    const second = await runWith(args, () => new Response(null, { status: 304 }));
    assert.equal(second.exitCode, 0);
    assert.equal(second.calls[0].opts.headers['If-None-Match'], '"v1"');
    assert.deepEqual(second.json.items, [{ id: '1' }]);
    assert.equal(second.json.notModified, true);
    assert.equal(second.json.etag, '"v1"');
    assert.equal(second.json.count, 1);

    // 304 without a cached payload must not produce an empty success.
    const noPayloadFile = path.join(dir, 'no-payload.json');
    fs.writeFileSync(noPayloadFile, JSON.stringify({ contract: 'agent-cli-kit/etag-cache/v1', entries: { [key]: { etag: '"v9"', payload: null } } }), 'utf8');
    const missing = await runWith(['work-orders', 'list', '--fields', 'id', '--cache-file', noPayloadFile], () => new Response(null, { status: 304 }));
    assert.equal(missing.exitCode, EXIT_CODES.DATAERR);
    assert.equal(missing.json.error_code, 'CACHE_ENTRY_MISSING');

    // Broken cache file fails closed as a configuration error (exit 78).
    const broken = path.join(dir, 'broken.json');
    fs.writeFileSync(broken, '{not json', 'utf8');
    const bad = await runWith(['work-orders', 'list', '--fields', 'id', '--cache-file', broken], () => jsonResponse(200, page()));
    assert.equal(bad.exitCode, EXIT_CODES.CONFIG);
    assert.equal(bad.json.error_code, 'CACHE_FILE_INVALID');
    assert.equal(bad.calls.length, 0);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('C34/C35 flag undersized fixed page sizes and unbounded cursor loops; fixtures stay parity-clean', () => {
  const controls = AUDIT_CONTROLS.map((c) => c.id);
  assert.ok(controls.includes('C34') && controls.includes('C35'));
  assert.equal(AUDIT_CONTROLS.length, 42);

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agk-v050-audit-'));
  try {
    const write = (name, content) => fs.writeFileSync(path.join(dir, name), content, 'utf8');
    write('good.mjs', `const maxPages = 5;\nlet next_cursor = null;\nfor (let page = 0; page < maxPages; page++) { fetchPage(next_cursor); }\nconst pageSize = 50;\n`);
    const good = auditProject(dir);
    assert.equal(good.by_control.C34 || 0, 0);
    assert.equal(good.by_control.C35 || 0, 0);
    assert.equal(good.control_evidence.find((c) => c.control_id === 'C34').status, 'no_observed_violation');
    assert.equal(good.control_evidence.find((c) => c.control_id === 'C35').status, 'no_observed_violation');

    write('bad.mjs', `export function a() { const pageSize = 10; return pageSize; }\nexport const b = { 'page_size': 24 };\nexport function c() { const pageSize = 25; return pageSize; }\nexport async function loop(fetchPage) {\n  let next_cursor = null;\n  while (true) { const r = await fetchPage(next_cursor); next_cursor = r.next_cursor; if (!next_cursor) break; }\n}\n`);
    const bad = auditProject(dir);
    assert.equal(bad.by_control.C34, 2);
    assert.equal(bad.by_control.C35, 1);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }

  const good = auditProject(path.join(root, 'examples/good-service'));
  assert.equal(good.findings_count, 0, JSON.stringify(good.findings));
  assert.equal(good.controls_total, 42);
  assert.equal(good.control_evidence.find((c) => c.control_id === 'C34').status, 'no_observed_violation');
  assert.equal(good.control_evidence.find((c) => c.control_id === 'C35').status, 'no_observed_violation');
  const bad = auditProject(path.join(root, 'examples/bad-service'));
  const missing = AUDIT_CONTROLS.map((c) => c.id).filter((id) => (bad.by_control[id] || 0) < 1);
  assert.deepEqual(missing, []);
  assert.ok((bad.by_control.C34 || 0) >= 1);
  assert.ok((bad.by_control.C35 || 0) >= 1);
});
