import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  classifyServiceGate,
  classifyUpstreamFailure,
  derivePartialState,
  describeReadCli,
  normalizeFreshnessSnapshot,
  runReadCli,
} from '../lib/read-result.mjs';
import { parseQuotaHeaders, parseRetryAfter } from '../lib/ratelimit.mjs';
import { hashFilterParams, signCursor, verifyCursor } from '../lib/cursor.mjs';
import { EXIT_CODES } from '../lib/errors.mjs';

const RESOURCES = ['work-orders'];
const BASE = { endpoint: 'https://api.example.com/v1/agent/ro', resources: RESOURCES };

function jsonResponse(status, body, headers = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', ...headers },
  });
}

async function runWith(args, handler, extra = {}) {
  const calls = [];
  const result = await runReadCli({
    ...BASE,
    ...extra,
    argv: args,
    fetchImpl: async (url, opts) => {
      calls.push(String(url));
      return handler(String(url), opts);
    },
  });
  return { ...result, json: JSON.parse(result.stdout), calls };
}

const page = (extra = {}) => ({ items: [{ id: '1' }], truncated: false, next_cursor: null, ...extra });

test('default read-result v1 output is byte-identical and v2 options are listed', async () => {
  const r = await runWith(['work-orders', 'list', '--fields', 'id'], () => jsonResponse(200, page()));
  assert.equal(r.exitCode, 0);
  assert.equal(r.stdout, JSON.stringify({ ok: true, items: [{ id: '1' }], count: 1, truncated: false, next_cursor: null }) + '\n');
  assert.equal(r.calls[0], 'https://api.example.com/v1/agent/ro/work-orders?fields=id&page_size=25');

  const described = describeReadCli(RESOURCES);
  assert.equal(described.contract, 'agent-cli-kit/read-result/v1');
  assert.equal(described.v2.contract, 'agent-cli-kit/read-result/v2');
  assert.ok(described.v2.opt_in_options['--freshness']);

  // v1 still rejects v2 flags that need a value, and POST remains impossible.
  const bad = await runWith(['work-orders', 'list', '--allow-partial'], () => jsonResponse(200, page()));
  assert.equal(bad.exitCode, EXIT_CODES.USAGE);
});

test('v2 --freshness attaches layered metadata and --max-age-hours fails closed', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agk-fresh-'));
  try {
    const astroq = path.join(dir, 'astroq-freshness.json');
    fs.writeFileSync(astroq, JSON.stringify({
      layers: {
        spectral: { release: 'dr7', retrieved_at: '2026-12-27T06:00:00Z', age_hours: 2.5, served: true },
        flat: { release: 'dr5', published_at: '2026-12-01T00:00:00Z', age_hours: 400, served: true },
        offline: { retrieved_at: null, age_hours: 999, served: false },
      },
      runner: { schedule: 'daily' },
    }), 'utf8');

    const exceeded = await runWith(
      ['work-orders', 'list', '--fields', 'id', '--freshness', astroq, '--max-age-hours', '24'],
      () => jsonResponse(200, page()),
    );
    assert.equal(exceeded.exitCode, EXIT_CODES.TEMPFAIL);
    assert.equal(exceeded.json.error_code, 'FRESHNESS_EXCEEDED');
    assert.equal(exceeded.json.exit_code, 75);
    assert.deepEqual(exceeded.json.exceeded, [{ name: 'flat', age_hours: 400 }]);
    assert.equal(exceeded.json.freshness.layers.length, 3);
    assert.equal(exceeded.calls.length, 0, 'freshness gate fails before emitting data');

    const ok = await runWith(
      ['work-orders', 'list', '--fields', 'id', '--freshness', astroq, '--max-age-hours', '500'],
      () => jsonResponse(200, page()),
    );
    assert.equal(ok.exitCode, 0);
    assert.equal(ok.json.contract, 'agent-cli-kit/read-result/v2');
    assert.equal(ok.json.freshness.layers[0].name, 'spectral');
    assert.equal(ok.json.freshness.layers[0].ready, true);
    assert.equal(ok.json.freshness.layers[0].age_hours, 2.5);
    assert.equal(ok.json.freshness.layers[1].retrieved_at, '2026-12-01T00:00:00Z');
    assert.equal(ok.json.freshness.layers[2].ready, false);
    assert.match(ok.json.freshness.as_of, /^\d{4}-\d{2}-\d{2}T/);

    // BioQ /status shape: layers as booleans + checked_at.
    const bioq = normalizeFreshnessSnapshot({ status: 'ok', checked_at: '2026-12-27T15:00:00Z', layers: { spectral: true, gene: false } });
    assert.equal(bioq.checked_at, '2026-12-27T15:00:00Z');
    assert.deepEqual(bioq.layers, [
      { name: 'spectral', ready: true, release: null, retrieved_at: null, age_hours: null },
      { name: 'gene', ready: false, release: null, retrieved_at: null, age_hours: null },
    ]);

    const missing = await runWith(['work-orders', 'list', '--freshness', path.join(dir, 'nope.json')], () => jsonResponse(200, page()));
    assert.equal(missing.exitCode, EXIT_CODES.CONFIG);
    assert.equal(missing.json.error_code, 'FRESHNESS_SNAPSHOT_UNREADABLE');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('v2 --partial-status keeps partial/failed states honest (never 200 [] on failure)', async () => {
  const partialBody = page({
    status: 'partial',
    upstreams: {
      simbad: { status: 'answered', n: 2, hits: [{}, {}] },
      ztf: { status: 'failed', reason: 'turn did not come in time', n: 0 },
    },
  });
  const strict = await runWith(['work-orders', 'list', '--fields', 'id', '--partial-status'], () => jsonResponse(200, partialBody));
  assert.equal(strict.exitCode, EXIT_CODES.UNAVAILABLE);
  assert.equal(strict.json.error_code, 'PARTIAL_UPSTREAM_FAILURE');
  assert.equal(strict.json.partial_status, 'partial');
  assert.deepEqual(strict.json.sources, [
    { name: 'simbad', status: 'ok', reason: null, count: 2 },
    { name: 'ztf', status: 'unavailable', reason: 'turn did not come in time', count: 0 },
  ]);

  const allowed = await runWith(['work-orders', 'list', '--fields', 'id', '--partial-status', '--allow-partial'], () => jsonResponse(200, partialBody));
  assert.equal(allowed.exitCode, 0);
  assert.equal(allowed.json.status, 'partial');
  assert.equal(allowed.json.sources.length, 2);
  assert.equal(allowed.json.items.length, 1);

  const failed = await runWith(
    ['work-orders', 'list', '--fields', 'id', '--partial-status', '--allow-partial'],
    () => jsonResponse(200, page({ status: 'failed', upstreams: { a: { status: 'failed', reason: 'down' } } })),
  );
  assert.equal(failed.exitCode, EXIT_CODES.UNAVAILABLE);
  assert.equal(failed.json.error_code, 'ALL_SOURCES_FAILED');
  assert.equal(failed.stdout.includes('"items"'), false);

  const searched = derivePartialState({
    items: [], truncated: false, next_cursor: null,
    searched: [
      { source: 'SIMBAD (local copy)', status: 'answered', result: 'absent' },
      { source: 'CDS Sesame', status: 'unavailable', reason: 'network: timeout' },
    ],
  });
  assert.equal(searched.status, 'partial');
  assert.deepEqual(searched.sources.map((s) => [s.name, s.status]), [['SIMBAD (local copy)', 'absent'], ['CDS Sesame', 'unavailable']]);

  const complete = await runWith(['work-orders', 'list', '--fields', 'id', '--partial-status'], () => jsonResponse(200, page({ status: 'complete' })));
  assert.equal(complete.exitCode, 0);
  assert.equal(complete.json.status, 'complete');
  assert.deepEqual(complete.json.sources, []);
});

test('v2 --provenance, cache headers, --generation and 202 job handles / --job lookup', async () => {
  const body = page({
    provenance: {
      dataset: 'astroq', release: 'dr7', source: 'local', retrieved_at: '2026-12-27T05:00:00Z',
      license: 'CC-BY-4.0', citation: 'Example 2026', object_key: 'obj/1', unknown_extra: 'drop-me',
    },
  });
  const prov = await runWith(['work-orders', 'list', '--fields', 'id', '--provenance', '--generation', 'gen-2026-12-27'], () =>
    jsonResponse(200, body, {
      'X-Astroq-Cache': 'stale', 'X-Astroq-Stale-Age': '1052', 'X-Astroq-Stored': '2026-12-27T06:10:25.396Z',
      'X-Astroq-Via': 'stale', 'X-Astroq-Stale-Reason': 'featured',
    }));
  assert.equal(prov.exitCode, 0);
  assert.equal(prov.json.generation, 'gen-2026-12-27');
  assert.deepEqual(prov.json.provenance, {
    dataset: 'astroq', release: 'dr7', source: 'local', retrieved_at: '2026-12-27T05:00:00Z',
    license: 'CC-BY-4.0', object_key: 'obj/1', citation: 'Example 2026',
  });
  assert.deepEqual(prov.json.cache, { state: 'stale', stale_age_s: 1052, stored_at: '2026-12-27T06:10:25.396Z', stale_reason: 'featured', via: 'stale' });

  const accepted = await runWith(['work-orders', 'list', '--fields', 'id', '--provenance'], () =>
    jsonResponse(202, { status: 'queued', job_id: 'job-1', poll: '/search/result?id=job-1', poll_after_seconds: 5 }));
  assert.equal(accepted.exitCode, 0);
  assert.deepEqual(accepted.json, { ok: true, job: { id: 'job-1', status: 'queued', poll_after_seconds: 5 } });

  const lookup = await runWith(['work-orders', 'list', '--job', 'job-1'], () => jsonResponse(200, { status: 'running', job_id: 'job-1', poll_after_seconds: 3 }));
  assert.equal(lookup.exitCode, 0);
  assert.equal(lookup.calls[0], 'https://api.example.com/v1/agent/ro/work-orders/jobs/job-1');
  assert.deepEqual(lookup.json, { ok: true, job: { id: 'job-1', status: 'running', poll_after_seconds: 3 } });

  const completed = await runWith(['work-orders', 'list', '--fields', 'id', '--job', 'job-1'], () => jsonResponse(200, page()));
  assert.equal(completed.exitCode, 0);
  assert.deepEqual(completed.json.items, [{ id: '1' }]);

  const badJob = await runWith(['work-orders', 'list', '--job', '../escape'], () => jsonResponse(200, page()));
  assert.equal(badJob.exitCode, EXIT_CODES.USAGE);
});

test('v2 failures preserve five-class evidence, quota headers, Retry-After HTTP-date and RFC 9728 auth', async () => {
  const retryDate = new Date(Date.now() + 30_000).toUTCString();
  const quota = await runWith(['work-orders', 'list', '--fields', 'id', '--provenance'], () => jsonResponse(429, {
    error: 'quota_exceeded', kind: 'query', limit: 1000, period: 'month', plan: 'free', resets_at: '2027-01-01T00:00:00Z',
  }, {
    'Retry-After': retryDate, 'X-RateLimit-Limit': '1000', 'X-RateLimit-Remaining': '0',
    'X-RateLimit-Reset': '2027-01-01T00:00:00.000Z', 'X-RateLimit-Period': 'month', 'X-Request-Id': 'req-quota-1',
  }));
  assert.equal(quota.exitCode, EXIT_CODES.TEMPFAIL);
  assert.equal(quota.json.error_code, 'HTTP_429');
  assert.equal(quota.json.failure_class, 'quota_exceeded');
  assert.equal(quota.json.bucket, undefined);
  assert.equal(quota.json.kind, 'query');
  assert.equal(quota.json.period, 'month');
  assert.equal(quota.json.resets_at, '2027-01-01T00:00:00Z');
  assert.equal(quota.json.remaining, 0);
  assert.equal(quota.json.quota_limit, 1000);
  assert.equal(quota.json.request_id, 'req-quota-1');
  assert.ok(quota.json.retry_after_sec >= 25 && quota.json.retry_after_sec <= 35, String(quota.json.retry_after_sec));

  const unavailable = await runWith(['work-orders', 'list', '--fields', 'id', '--provenance'], () => jsonResponse(503, {
    error: 'unavailable', status: 'unavailable', reason: 'layer could not answer', upstream: 'sesame',
    searched: [{ source: 'SIMBAD (local copy)', status: 'answered', result: 'absent' }, { source: 'CDS Sesame', status: 'unavailable', reason: 'timed out' }],
  }));
  assert.equal(unavailable.exitCode, EXIT_CODES.TEMPFAIL);
  assert.equal(unavailable.json.failure_class, 'unavailable');
  assert.equal(unavailable.json.upstream, 'sesame');
  assert.equal(unavailable.json.reason, 'layer could not answer');
  assert.equal(unavailable.json.searched.length, 2);

  const busy = await runWith(['work-orders', 'list', '--fields', 'id', '--provenance'], () =>
    jsonResponse(503, { error: 'busy', reason: 'try later' }, { 'Retry-After': '7' }));
  assert.equal(busy.json.failure_class, 'busy');
  assert.equal(busy.json.retry_after_sec, 7);

  const absent = await runWith(['work-orders', 'list', '--fields', 'id', '--provenance'], () => jsonResponse(404, {
    error: 'absent', searched: [{ source: 'SIMBAD', status: 'answered', result: 'absent' }], means: 'no record in these releases',
  }));
  assert.equal(absent.exitCode, EXIT_CODES.DATAERR);
  assert.equal(absent.json.failure_class, 'absent');
  assert.equal(absent.json.means, 'no record in these releases');
  assert.deepEqual(absent.json.searched, [{ source: 'SIMBAD', status: 'answered', result: 'absent', reason: null }]);

  const badParam = await runWith(['work-orders', 'list', '--fields', 'id', '--provenance'], () =>
    jsonResponse(400, { error: 'bad_parameter', parameter: 'id', got: 'NOT A VALID ID' }));
  assert.equal(badParam.exitCode, EXIT_CODES.DATAERR);
  assert.equal(badParam.json.failure_class, 'bad_parameter');
  assert.equal(badParam.json.parameter, 'id');
  assert.equal(badParam.json.got, 'NOT A VALID ID');

  const auth = await runWith(['work-orders', 'list', '--fields', 'id', '--provenance'], () => jsonResponse(401, { error: 'sign_in_required' }, {
    'WWW-Authenticate': 'Bearer resource_metadata="https://api.example.com/.well-known/oauth-protected-resource"',
  }));
  assert.equal(auth.exitCode, EXIT_CODES.NOPERM);
  assert.equal(auth.json.failure_class, 'unauthorized');
  assert.deepEqual(auth.json.auth, {
    scheme: 'Bearer', resource_metadata: 'https://api.example.com/.well-known/oauth-protected-resource',
  });

  const authDisallowed = await runWith(['work-orders', 'list', '--fields', 'id', '--provenance'], () => jsonResponse(403, { error: 'forbidden' }, {
    'WWW-Authenticate': 'Bearer resource_metadata="https://evil.example/meta"',
  }));
  assert.equal(authDisallowed.json.failure_class, 'forbidden');
  assert.equal(authDisallowed.json.auth.resource_metadata, null);
  assert.equal(authDisallowed.json.auth.reason, 'RESOURCE_METADATA_HOST_NOT_ALLOWED');
});

test('classifyServiceGate treats always-200 health gates as real failures; quota/Retry-After parsers', () => {
  assert.deepEqual(classifyServiceGate({ httpStatus: 200, body: { ok: true, gate: { state: 'passed' } } }),
    { state: 'passed', ok: true, exitCode: 0, retryable: false, retry_after_sec: null });
  assert.equal(classifyServiceGate({ httpStatus: 200, body: { ok: true, gate: { state: 'failed' } } }).exitCode, EXIT_CODES.UNAVAILABLE);
  assert.equal(classifyServiceGate({ httpStatus: 200, body: { ok: true, gate: { state: 'pending' } } }).exitCode, EXIT_CODES.TEMPFAIL);
  assert.equal(classifyServiceGate({ httpStatus: 200, body: { ok: true, gate: { state: 'degraded' } } }).retryable, true);
  assert.equal(classifyServiceGate({ httpStatus: 200, body: { ok: false, engine: 'x' } }).exitCode, EXIT_CODES.UNAVAILABLE);
  assert.equal(classifyServiceGate({ httpStatus: 200, body: { status: 'ok', layers: {} } }).exitCode, 0);
  assert.equal(classifyServiceGate({ httpStatus: 200, body: { status: 'degraded' } }).exitCode, EXIT_CODES.TEMPFAIL);
  assert.equal(classifyServiceGate({ httpStatus: 503, body: {} }).exitCode, EXIT_CODES.TEMPFAIL);

  const now = Date.parse('2026-12-27T15:00:00Z');
  assert.equal(parseRetryAfter('12'), 12);
  assert.equal(parseRetryAfter('Sun, 27 Dec 2026 15:00:30 GMT', now), 30);
  assert.equal(parseRetryAfter('Sun, 27 Dec 2026 14:59:00 GMT', now), 0);
  assert.equal(parseRetryAfter('garbage'), null);

  const parsed = parseQuotaHeaders(new Headers({
    RateLimit: '"ro";a=9;w=60;c=1', 'Retry-After': '5', 'X-Request-Id': 'req-1',
    'X-RateLimit-Limit': '100', 'X-RateLimit-Remaining': '99', 'X-RateLimit-Reset': '2026-12-28T00:00:00Z', 'X-RateLimit-Period': 'day',
    'X-Astroq-Quota-Limit': '10000', 'X-Astroq-Quota-Remaining': '9999', 'X-Astroq-Quota-Refunded': '2',
    'X-Astroq-Cache': 'miss', 'X-Astroq-Via': 'engine',
  }));
  assert.deepEqual(parsed.ratelimit, { name: 'ro', available: 9, window_sec: 60, cost: 1 });
  assert.equal(parsed.retry_after_sec, 5);
  assert.equal(parsed.request_id, 'req-1');
  assert.deepEqual(parsed.x_ratelimit, { limit: 100, remaining: 99, reset: '2026-12-28T00:00:00Z', period: 'day' });
  assert.deepEqual(parsed.astroq, { quota_limit: 10000, quota_remaining: 9999, quota_refunded: 2 });
  assert.equal(parsed.cache.state, 'miss');
  assert.equal(parsed.cache.via, 'engine');

  const refundEvidence = classifyUpstreamFailure({
    httpStatus: 503,
    headers: { 'X-Astroq-Quota-Remaining': '12', 'X-Astroq-Quota-Refunded': '1', 'X-Request-Id': 'req-2' },
  });
  assert.equal(refundEvidence.extensions.remaining, 12);
  assert.equal(refundEvidence.extensions.refunded, 1);
  assert.equal(refundEvidence.quota.request_id, 'req-2');
});

test('cursor v2 optional generation field keeps old cursors compatible', () => {
  const key = crypto.randomBytes(32);
  const now = 1_800_000_000_000;
  const base = {
    key_id: 'KEY12345', route: '/v1/agent/ro/work-orders', filter_hash: hashFilterParams({ site: 'S1' }),
    last_sort_key: ['2026-12-27T00:00:00Z', '1'], snapshot_cutoff_utc: '2026-12-27T01:00:00Z',
  };
  const withGen = signCursor({ ...base, generation: 'gen-2026-12-27' }, key, { now });
  const verified = verifyCursor(withGen, base, key, { now: now + 1000 });
  assert.equal(verified.ok, true);
  assert.equal(verified.payload.generation, 'gen-2026-12-27');

  const legacy = signCursor(base, key, { now });
  const legacyVerified = verifyCursor(legacy, base, key, { now: now + 1000 });
  assert.equal(legacyVerified.ok, true);
  assert.equal(legacyVerified.payload.generation, undefined);

  assert.throws(() => signCursor({ ...base, generation: 'x'.repeat(65) }, key, { now }));
  assert.throws(() => signCursor({ ...base, generation: 'bad\u0000' }, key, { now }));
});
