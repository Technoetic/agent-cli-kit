import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { createCredentialInjectingProxy } from '../lib/proxy.mjs';
import {
  DEFAULT_VOICE_BUDGET_MS,
  PROCESS_STARTUP_OVERHEAD_MS,
  RECOMMENDED_VOICE_BUDGET_MS,
  VOICE_BRIEF_CONTRACT,
  describeVoiceProfile,
  writeSnapshot,
} from '../lib/voice.mjs';
import { buildReadCommandIndex, describeReadCli, runReadCli } from '../lib/read-result.mjs';
import { executeCli } from '../bin/agent-cli-kit.mjs';
import { CliError, EXIT_CODES } from '../lib/errors.mjs';

const RESOURCES = ['work-orders'];
const BASE = { endpoint: 'https://api.example.com/v1/agent/ro', resources: RESOURCES };
const T0 = 1_800_000_000_000;
const UA = 'mock-read-cli/1.0';
const REQUEST_KEY = 'https://api.example.com/v1/agent/ro/work-orders?fields=id%2Cstatus&page_size=5';
const TOKEN = 'agk_ro_live_AAAAAAAA_secret-token-for-tests-1234567890abc';

function tempDir(prefix = 'agk-v061-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function jsonResponse(status, body, headers = {}) {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json', ...headers } });
}

function sampleRow(i = 1) {
  return { id: `WO-DEMO-${String(i).padStart(2, '0')}`, site_code: 'S-DEMO', part_no: 'PART-DEMO', status: 'ready', good_qty: 10 * i, updated_at_utc: '2026-12-26T00:00:00Z' };
}

function listPayload(items) {
  return { items, truncated: false, next_cursor: null };
}

async function runRead(args, fetchImpl, extra = {}) {
  const res = await runReadCli({
    argv: args,
    ...BASE,
    fetchImpl,
    nowFn: extra.nowFn ?? (() => T0),
    ...extra,
  });
  let json = null;
  try { json = JSON.parse(res.stdout); } catch { /* problem text */ }
  return { exitCode: res.exitCode, stdout: res.stdout, json, bytes: Buffer.byteLength(res.stdout, 'utf8') };
}

// --- upstream helper --------------------------------------------------------

async function startUpstream(handler) {
  const server = http.createServer(handler);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return {
    server,
    origin: `http://127.0.0.1:${server.address().port}`,
    close: () => new Promise((resolve) => { server.closeAllConnections?.(); server.close(resolve); }),
  };
}

// --- proxy F1: pinned User-Agent -------------------------------------------

test('proxy F1: pinned userAgent option forwards an explicit UA upstream; default stays unchanged', async () => {
  const seenUas = [];
  const upstream = await startUpstream((req, res) => {
    const ua = req.headers['user-agent'] ?? null;
    seenUas.push({ url: req.url, ua, auth: req.headers.authorization ?? null });
    // WAF-style rule: missing or library default UA is rejected.
    if (ua === null || ua === 'node' || ua === 'undici') {
      res.writeHead(403, { 'Content-Type': 'application/problem+json' });
      res.end(JSON.stringify({ status: 403, error_code: 'WAF_BLOCKED_USER_AGENT' }));
      return;
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true }));
  });
  const config = {
    targetOrigin: upstream.origin,
    getToken: () => TOKEN,
    allowedPathPrefixes: ['/v1/agent/ro/'],
    allowInsecureTargetLocalhost: true,
  };
  const plain = createCredentialInjectingProxy(config);
  const pinned = createCredentialInjectingProxy({ ...config, userAgent: UA });
  const plainAddr = await plain.listen({ host: '127.0.0.1', port: 0 });
  const pinnedAddr = await pinned.listen({ host: '127.0.0.1', port: 0 });
  try {
    // Default (no userAgent): behavior unchanged — upstream sees the fetch library UA ("node") → WAF 403.
    const rDefault = await fetch(`http://127.0.0.1:${plainAddr.port}/v1/agent/ro/work-orders`, {
      headers: { 'User-Agent': 'client-forged/9' },
    });
    assert.equal(rDefault.status, 403);
    assert.equal(seenUas[0].ua, 'node', 'default proxy must not forward a client-supplied UA');

    // Pinned userAgent: explicit UA reaches upstream even if the client sends a different one.
    const rPinned = await fetch(`http://127.0.0.1:${pinnedAddr.port}/v1/agent/ro/work-orders`, {
      headers: { 'User-Agent': 'client-forged/9' },
    });
    assert.equal(rPinned.status, 200);
    assert.equal(seenUas[1].ua, UA, 'pinned UA must override any client-supplied User-Agent');
    assert.equal(seenUas[1].auth, `Bearer ${TOKEN}`, 'host token is still injected');

    // Validation: invalid UA values fail loudly (reuses transport.validateUserAgent).
    assert.throws(
      () => createCredentialInjectingProxy({ ...config, userAgent: 'bad\r\nInjected: 1' }),
      (err) => err instanceof CliError && err.problem.error_code === 'INVALID_USER_AGENT',
    );
    assert.throws(() => createCredentialInjectingProxy({ ...config, userAgent: 'x'.repeat(300) }), CliError);
    assert.throws(() => createCredentialInjectingProxy({ ...config, userAgent: 42 }), TypeError);

    // CLI schema exposes the --user-agent flag on the proxy subcommand.
    let out = '';
    const code = await executeCli(['schema'], { writeStdout: (c) => { out += c; } });
    assert.equal(code, EXIT_CODES.OK);
    const schema = JSON.parse(out);
    assert.ok(schema.schemas.proxy.flags.includes('--user-agent'));
  } finally {
    await plain.close();
    await pinned.close();
    await upstream.close();
  }
});

// --- proxy F2: safe conditional cache headers ------------------------------

test('proxy F2: ETag/Last-Modified/safe Cache-Control/Vary/Date pass through; unsafe headers stay blocked', async () => {
  const seen = [];
  const upstream = await startUpstream((req, res) => {
    seen.push({
      url: req.url,
      ifNoneMatch: req.headers['if-none-match'] ?? null,
      ifModifiedSince: req.headers['if-modified-since'] ?? null,
      auth: req.headers.authorization ?? null,
      cookie: req.headers.cookie ?? null,
    });
    if (req.url === '/v1/agent/ro/unsafe-cache') {
      res.writeHead(200, {
        'Content-Type': 'application/json',
        'Cache-Control': 'public, max-age=86400',
        'ETag': 'not a valid etag',
        'Vary': 'Accept, <script>',
        'Set-Cookie': 'bad=1',
      });
      res.end(JSON.stringify({ ok: true }));
      return;
    }
    res.writeHead(200, {
      'Content-Type': 'application/json',
      'ETag': '"v1-abc"',
      'Last-Modified': 'Sat, 26 Dec 2026 00:00:00 GMT',
      'Date': 'Sat, 26 Dec 2026 00:00:00 GMT',
      'Cache-Control': 'no-store',
      'Vary': 'Accept, Accept-Language',
      'Set-Cookie': 'bad=1',
      'X-Arbitrary': 'unexpected',
    });
    res.end(JSON.stringify({ ok: true }));
  });
  const proxy = createCredentialInjectingProxy({
    targetOrigin: upstream.origin,
    getToken: () => TOKEN,
    allowedPathPrefixes: ['/v1/agent/ro/'],
    allowInsecureTargetLocalhost: true,
  });
  const addr = await proxy.listen({ host: '127.0.0.1', port: 0 });
  const base = `http://127.0.0.1:${addr.port}`;
  try {
    const r1 = await fetch(`${base}/v1/agent/ro/work-orders`, {
      headers: {
        'If-None-Match': '"v1-abc"',
        'If-Modified-Since': 'Fri, 25 Dec 2026 00:00:00 GMT',
        'Authorization': 'Bearer FORGED',
        'Cookie': 'session=forged',
      },
    });
    assert.equal(r1.status, 200);
    assert.equal(r1.headers.get('etag'), '"v1-abc"');
    assert.equal(r1.headers.get('last-modified'), 'Sat, 26 Dec 2026 00:00:00 GMT');
    assert.equal(r1.headers.get('date'), 'Sat, 26 Dec 2026 00:00:00 GMT');
    assert.equal(r1.headers.get('cache-control'), 'no-store');
    assert.equal(r1.headers.get('vary'), 'Accept, Accept-Language');
    assert.equal(r1.headers.get('set-cookie'), null);
    assert.equal(r1.headers.get('x-arbitrary'), null);
    const s1 = seen[0];
    assert.equal(s1.ifNoneMatch, '"v1-abc"');
    assert.equal(s1.ifModifiedSince, 'Fri, 25 Dec 2026 00:00:00 GMT');
    assert.equal(s1.auth, `Bearer ${TOKEN}`);
    assert.equal(s1.cookie, null);

    // Invalid conditional headers are dropped instead of forwarded.
    await fetch(`${base}/v1/agent/ro/work-orders`, {
      headers: { 'If-None-Match': 'not-an-etag', 'If-Modified-Since': 'yesterday' },
    });
    assert.equal(seen[1].ifNoneMatch, null);
    assert.equal(seen[1].ifModifiedSince, null);

    // Unsafe upstream cache headers never weaken the proxy's enforced no-store.
    const r2 = await fetch(`${base}/v1/agent/ro/unsafe-cache`);
    assert.equal(r2.status, 200);
    assert.equal(r2.headers.get('cache-control'), 'no-store');
    assert.equal(r2.headers.get('etag'), null);
    assert.equal(r2.headers.get('vary'), null);
    assert.equal(r2.headers.get('set-cookie'), null);
  } finally {
    await proxy.close();
    await upstream.close();
  }
});

// --- proxy F3: 304 Not Modified passthrough --------------------------------

test('proxy F3: upstream 304 is a conditional response (empty body + headers), other 3xx stay blocked', async () => {
  const upstream = await startUpstream((req, res) => {
    if (req.url === '/v1/agent/ro/not-modified') {
      res.writeHead(304, {
        'ETag': '"v1-abc"',
        'Last-Modified': 'Sat, 26 Dec 2026 00:00:00 GMT',
        'Cache-Control': 'no-store',
        'Vary': 'Accept',
      });
      res.end();
      return;
    }
    res.writeHead(302, { Location: 'https://evil.example.net/steal' });
    res.end();
  });
  const proxy = createCredentialInjectingProxy({
    targetOrigin: upstream.origin,
    getToken: () => TOKEN,
    allowedPathPrefixes: ['/v1/agent/ro/'],
    allowInsecureTargetLocalhost: true,
  });
  const addr = await proxy.listen({ host: '127.0.0.1', port: 0 });
  const base = `http://127.0.0.1:${addr.port}`;
  try {
    const r304 = await new Promise((resolve, reject) => {
      const req = http.request(`${base}/v1/agent/ro/not-modified`, { headers: { Accept: 'application/json', 'If-None-Match': '"v1-abc"' } }, (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString('utf8') }));
      });
      req.on('error', reject);
      req.end();
    });
    assert.equal(r304.status, 304);
    assert.equal(r304.body, '', '304 must carry no body');
    assert.equal(r304.headers.etag, '"v1-abc"');
    assert.equal(r304.headers['last-modified'], 'Sat, 26 Dec 2026 00:00:00 GMT');
    assert.equal(r304.headers['cache-control'], 'no-store');
    assert.equal(r304.headers.vary, 'Accept');
    assert.equal(r304.headers['content-length'], undefined, '304 must not rewrite Content-Length');

    // Real redirects remain blocked with 502 UPSTREAM_REDIRECT_BLOCKED.
    const r302 = await fetch(`${base}/v1/agent/ro/redirect`);
    assert.equal(r302.status, 502);
    const problem = await r302.json();
    assert.equal(problem.error_code, 'UPSTREAM_REDIRECT_BLOCKED');
  } finally {
    await proxy.close();
    await upstream.close();
  }
});

// --- proxy F2/F3 end-to-end with read-result --cache-file -------------------

test('proxy F2+F3 end-to-end: read-result --cache-file stores ETag and reuses the cached payload on proxy 304', async () => {
  const body = JSON.stringify(listPayload([sampleRow(1), sampleRow(2)]));
  const etag = '"wo-v1"';
  const upstreamRequests = [];
  const upstream = await startUpstream((req, res) => {
    upstreamRequests.push({ url: req.url, ifNoneMatch: req.headers['if-none-match'] ?? null, ua: req.headers['user-agent'] ?? null });
    if (req.headers['if-none-match'] === etag) {
      res.writeHead(304, { 'ETag': etag, 'Last-Modified': 'Sat, 26 Dec 2026 00:00:00 GMT' });
      res.end();
      return;
    }
    res.writeHead(200, {
      'Content-Type': 'application/json; charset=utf-8',
      'Content-Length': String(Buffer.byteLength(body)),
      'ETag': etag,
      'Last-Modified': 'Sat, 26 Dec 2026 00:00:00 GMT',
      'Cache-Control': 'no-store',
    });
    res.end(body);
  });
  const proxy = createCredentialInjectingProxy({
    targetOrigin: upstream.origin,
    getToken: () => TOKEN,
    allowedPathPrefixes: ['/v1/agent/ro/'],
    allowInsecureTargetLocalhost: true,
    userAgent: UA,
  });
  const addr = await proxy.listen({ host: '127.0.0.1', port: 0 });
  const proxyOrigin = `http://127.0.0.1:${addr.port}`;
  const dir = tempDir();
  const cacheFile = path.join(dir, 'etag-cache.json');
  try {
    const args = ['work-orders', 'list', '--fields', 'id,status', '--page-size', '5', '--cache-file', cacheFile, '--telemetry'];
    const first = await runRead(args, fetch, { proxyOrigin });
    assert.equal(first.exitCode, 0, first.stdout);
    assert.equal(first.json.etag, etag);
    assert.equal(first.json.items.length, 2);
    assert.equal(first.json.calls, 1);
    assert.equal(fs.existsSync(cacheFile), true, 'cache file must be written after the 200 carries ETag');
    if (process.platform !== 'win32') assert.equal(fs.statSync(cacheFile).mode & 0o777, 0o600);

    const second = await runRead(args, fetch, { proxyOrigin });
    assert.equal(second.exitCode, 0, second.stdout);
    assert.equal(second.json.notModified, true, 'proxy must pass upstream 304 through to the CLI');
    assert.equal(second.json.items.length, 2, 'cached payload is reused');
    assert.equal(second.json.calls, 1);
    assert.equal(upstreamRequests.length, 2);
    assert.equal(upstreamRequests[1].ifNoneMatch, etag, 'proxy must forward If-None-Match upstream');
    assert.equal(upstreamRequests[1].ua, UA, 'pinned UA reaches upstream');
  } finally {
    await proxy.close();
    await upstream.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// --- --prefer-snapshot: instant reply --------------------------------------

test('--prefer-snapshot returns a fresh or stale snapshot immediately with 0 upstream calls (JSON + voice)', async () => {
  const dir = tempDir();
  const snap = path.join(dir, 'snap.json');
  const payload = listPayload([sampleRow(1)]);
  writeSnapshot(snap, payload, { nowMs: () => T0, request: REQUEST_KEY });
  if (process.platform !== 'win32') assert.equal(fs.statSync(snap).mode & 0o777, 0o600);
  let fetchCalls = 0;
  const spy = async () => { fetchCalls += 1; throw new Error('upstream must not be called'); };
  const baseArgs = ['work-orders', 'list', '--fields', 'id,status', '--page-size', '5', '--snapshot-file', snap, '--prefer-snapshot'];
  try {
    // Fresh snapshot (age 5 s < freshSec 60 s): stale:false, no refreshRecommended.
    const fresh = await runRead([...baseArgs, '--telemetry'], spy, { nowFn: () => T0 + 5_000 });
    assert.equal(fresh.exitCode, 0, fresh.stdout);
    assert.equal(fetchCalls, 0, 'upstream must not be called for a usable snapshot');
    assert.equal(fresh.json.snapshotUsed, true);
    assert.equal(fresh.json.stale, false);
    assert.equal(fresh.json.ageSec, 5);
    assert.equal(fresh.json.refreshRecommended, undefined);
    assert.equal(fresh.json.reason, 'snapshot_preferred');
    assert.equal(fresh.json.calls, 0);
    assert.equal(fresh.json.items.length, 1);
    assert.match(fresh.json.contract, /read-result\/v3$/);

    // Stale snapshot (120 s > freshSec, <= maxStaleSec 3600): stale:true + refreshRecommended.
    const stale = await runRead([...baseArgs, '--telemetry'], spy, { nowFn: () => T0 + 120_000 });
    assert.equal(stale.exitCode, 0, stale.stdout);
    assert.equal(stale.json.snapshotUsed, true);
    assert.equal(stale.json.stale, true);
    assert.equal(stale.json.ageSec, 120);
    assert.equal(stale.json.refreshRecommended, true);
    assert.equal(stale.json.calls, 0);
    assert.equal(stale.json.snapshotState, 'stale');

    // Voice brief: instant reply carries the same honesty fields and stays <= 512 bytes.
    const freshBrief = await runRead([...baseArgs, '--voice'], spy, { nowFn: () => T0 + 5_000 });
    assert.equal(freshBrief.exitCode, 0);
    assert.equal(freshBrief.json.contract, VOICE_BRIEF_CONTRACT);
    assert.equal(freshBrief.json.ok, true);
    assert.equal(freshBrief.json.stale, false);
    assert.equal(freshBrief.json.ageSec, 5);
    assert.equal(freshBrief.json.snapshotUsed, true);
    assert.equal(freshBrief.json.status, 'ok');
    assert.ok(freshBrief.bytes <= 512);

    const staleBrief = await runRead([...baseArgs, '--voice'], spy, { nowFn: () => T0 + 120_000 });
    assert.equal(staleBrief.exitCode, 0);
    assert.equal(staleBrief.json.stale, true);
    assert.equal(staleBrief.json.ageSec, 120);
    assert.equal(staleBrief.json.refreshRecommended, true);
    assert.equal(staleBrief.json.snapshotUsed, true);
    assert.equal(staleBrief.json.status, 'stale');
    assert.match(staleBrief.json.text, /cached, 120 sec old/);
    assert.ok(staleBrief.bytes <= 512);
    assert.equal(fetchCalls, 0, 'no upstream call in any snapshot-served mode');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('--prefer-snapshot falls through to the budgeted upstream call only for missing, expired, or mismatched snapshots', async () => {
  const dir = tempDir();
  const snapMissing = path.join(dir, 'missing.json');
  const snapExpired = path.join(dir, 'expired.json');
  const snapMismatch = path.join(dir, 'mismatch.json');
  const snapInvalid = path.join(dir, 'invalid-payload.json');
  const payload = listPayload([sampleRow(1)]);
  writeSnapshot(snapExpired, payload, { nowMs: () => T0, request: REQUEST_KEY });
  writeSnapshot(snapMismatch, payload, { nowMs: () => T0, request: 'https://api.example.com/v1/agent/ro/work-orders?fields=id%2Cstatus&page_size=25' });
  writeSnapshot(snapInvalid, {}, { nowMs: () => T0, request: REQUEST_KEY });
  const argsFor = (snap) => ['work-orders', 'list', '--fields', 'id,status', '--page-size', '5', '--snapshot-file', snap, '--prefer-snapshot', '--budget-ms', '200'];
  const baseFetch = () => {
    let calls = 0;
    const fn = async () => { calls += 1; return jsonResponse(200, listPayload([sampleRow(1), sampleRow(2)])); };
    fn.calls = () => calls;
    return fn;
  };
  try {
    // Missing snapshot → upstream fetch, and the successful response rewrites the snapshot.
    const fMissing = baseFetch();
    const missing = await runRead(argsFor(snapMissing), fMissing, { nowFn: () => T0 + 5_000 });
    assert.equal(missing.exitCode, 0, missing.stdout);
    assert.equal(fMissing.calls(), 1);
    assert.equal(missing.json.snapshotUsed, undefined);
    assert.equal(missing.json.items.length, 2);
    assert.equal(fs.existsSync(snapMissing), true, 'successful upstream response warms the snapshot');

    // Expired snapshot (age > maxStaleSec 3600 s) → upstream fetch.
    const fExpired = baseFetch();
    const expired = await runRead(argsFor(snapExpired), fExpired, { nowFn: () => T0 + 3_601_000 });
    assert.equal(expired.exitCode, 0, expired.stdout);
    assert.equal(fExpired.calls(), 1);
    assert.equal(expired.json.snapshotUsed, undefined);
    assert.equal(expired.json.items.length, 2);

    // Snapshot for another request URL → never substituted; upstream fetch runs.
    const fMismatch = baseFetch();
    const mismatch = await runRead(argsFor(snapMismatch), fMismatch, { nowFn: () => T0 + 5_000 });
    assert.equal(mismatch.exitCode, 0, mismatch.stdout);
    assert.equal(fMismatch.calls(), 1);
    assert.equal(mismatch.json.snapshotUsed, undefined);

    // Snapshot payload incompatible with the current options → falls through instead of failing.
    const fInvalid = baseFetch();
    const invalid = await runRead(argsFor(snapInvalid), fInvalid, { nowFn: () => T0 + 5_000 });
    assert.equal(invalid.exitCode, 0, invalid.stdout);
    assert.equal(fInvalid.calls(), 1);
    assert.equal(invalid.json.items.length, 2);

    // Expired snapshot + slow upstream → hard deadline (exit 75), snapshot state reported honestly.
    // (Re-write the snapshot: the successful fetch above refreshed it for this request URL.)
    writeSnapshot(snapExpired, payload, { nowMs: () => T0, request: REQUEST_KEY });
    const slow = () => new Promise(() => {});
    const deadline = await runRead(argsFor(snapExpired), slow, { nowFn: () => T0 + 3_601_000 });
    assert.equal(deadline.exitCode, EXIT_CODES.TEMPFAIL);
    assert.equal(deadline.json.error_code, 'DEADLINE_EXCEEDED');
    assert.equal(deadline.json.snapshot_state, 'expired');

    // Mismatched snapshot + slow upstream → request_mismatch, never substituted.
    writeSnapshot(snapMismatch, payload, { nowMs: () => T0, request: 'https://api.example.com/v1/agent/ro/work-orders?fields=id%2Cstatus&page_size=25' });
    const deadlineMismatch = await runRead(argsFor(snapMismatch), slow, { nowFn: () => T0 + 5_000 });
    assert.equal(deadlineMismatch.exitCode, EXIT_CODES.TEMPFAIL);
    assert.equal(deadlineMismatch.json.snapshot_state, 'missing');
    assert.equal(deadlineMismatch.json.snapshot_reason, 'request_mismatch');

    // --prefer-snapshot without --snapshot-file is a usage error with 0 network calls.
    const never = baseFetch();
    const usage = await runRead(['work-orders', 'list', '--prefer-snapshot'], never);
    assert.equal(usage.exitCode, EXIT_CODES.USAGE);
    assert.equal(usage.json.error_code, 'USAGE_ERROR');
    const usageVoice = await runRead(['work-orders', 'list', '--prefer-snapshot', '--voice'], never);
    assert.equal(usageVoice.exitCode, EXIT_CODES.USAGE);
    assert.equal(usageVoice.json.contract, VOICE_BRIEF_CONTRACT);
    assert.equal(usageVoice.json.reason, 'USAGE_ERROR');
    assert.equal(never.calls(), 0);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// --- voice profile + CLI introspection -------------------------------------

test('voice profile documents recommended --budget-ms 250, ~50 ms process startup, and --prefer-snapshot', async () => {
  assert.equal(DEFAULT_VOICE_BUDGET_MS, 500, 'default budget stays 500 for backward compatibility');
  assert.equal(RECOMMENDED_VOICE_BUDGET_MS, 250);
  assert.equal(PROCESS_STARTUP_OVERHEAD_MS, 50);
  const profile = describeVoiceProfile();
  assert.equal(profile.budget_ms.default, 500);
  assert.equal(profile.budget_ms.recommended, 250);
  assert.equal(profile.recommended_budget_ms, 250);
  assert.equal(profile.process_startup_ms.typical, 50);
  assert.match(profile.process_startup_ms.note, /~50 ms/);
  assert.match(profile.statement, /recommended --budget-ms 250/);
  assert.equal(profile.instant_reply.flag, '--prefer-snapshot');
  assert.equal(profile.instant_reply.requires, '--snapshot-file');
  assert.ok(profile.instant_reply.fields.includes('snapshotUsed'));
  assert.ok(profile.fallback.fields.includes('snapshotUsed'));
  assert.ok(profile.stages.some((s) => s.stage === 'process_startup' && s.target_ms === 50 && s.controlled === 'none'));

  const described = describeReadCli(RESOURCES);
  assert.ok(described.v3.opt_in_options['--prefer-snapshot']);
  const index = described.voice.index;
  assert.deepEqual(index.commands.find((c) => c.command === 'work-orders list').switches.includes('--prefer-snapshot'), true);
  assert.deepEqual(index.commands.find((c) => c.command === 'work-orders get').switches.includes('--prefer-snapshot'), true);
  assert.deepEqual(buildReadCommandIndex(RESOURCES), index);

  let out = '';
  const dir = tempDir();
  try {
    const pre = await runReadCli({
      argv: ['work-orders', 'list', '--snapshot-file', path.join(dir, 's.json'), '--prefer-snapshot', '--preflight-only'],
      ...BASE,
      fetchImpl: async () => { throw new Error('no network in preflight'); },
      nowFn: () => T0,
    });
    out = pre.stdout;
    assert.equal(pre.exitCode, 0);
    const preJson = JSON.parse(out);
    assert.equal(preJson.preflight, true);
    assert.equal(preJson.options.preferSnapshot, true);
    assert.equal(preJson.network_calls, 0);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
