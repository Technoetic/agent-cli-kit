import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { runReadCli } from '../lib/read-result.mjs';
import { writeSnapshot, readFreshSnapshot } from '../lib/voice.mjs';

const NOW = 1800000000000;
const request = ['work-orders', 'list', '--fields', 'id', '--from', '2026-12-27', '--to', '2026-12-27'];
const opts = { endpoint: 'https://api.example.com/v1/agent/ro', resources: ['work-orders'], nowFn: () => NOW };
const requested = { from: '2026-12-27', to: '2026-12-27' };
const effective = { from: '2026-12-26', to: '2026-12-26' };
const row = { id: 'WO-DEC26' };
function page(items, extra = {}) { return { items, truncated: false, next_cursor: null, ...extra }; }
function resp(body) { return new Response(JSON.stringify(body), { headers: { 'content-type': 'application/json' } }); }
async function run(argv, fetchImpl, extra = {}) {
  const r = await runReadCli({ ...opts, argv, fetchImpl, ...extra });
  return { code: r.exitCode, body: JSON.parse(r.stdout), bytes: Buffer.byteLength(r.stdout) };
}
function fixture(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ack-date-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return path.join(dir, 'snapshot.json');
}
function substitute(url) {
  return resp(String(url).includes('to=2026-12-27')
    ? page([], { latestLoadedDate: '2026-12-26' })
    : page([row])); // retry response deliberately has no date fields
}
function sameBasis(x) {
  assert.deepEqual(x.requestedRange, requested);
  assert.deepEqual(x.effectiveRange, effective);
  assert.equal(x.substituted, true);
  assert.equal(x.dateCoverage, 'reported_loaded');
}
const never = async () => new Promise(() => {});

test('earlier-date substitution retains date basis across network, preferred cache, and deadline fallback', async t => {
  const file = fixture(t);
  const args = [...request, '--fresh', '--snapshot-file', file];
  const net = await run(args, substitute);
  assert.equal(net.code, 0); sameBasis(net.body); assert.equal(net.body.asOf, '2026-12-26');
  const snap = readFreshSnapshot(file, {nowMs: () => NOW});
  sameBasis(snap.readBasis);
  let calls = 0;
  const cached = await run([...args, '--prefer-snapshot'], async () => { calls++; return resp(page([])); });
  assert.equal(calls, 0); assert.equal(cached.code, 0); sameBasis(cached.body);
  assert.equal(cached.body.snapshotUsed, true); assert.equal(cached.body.stale, false);
  assert.equal(cached.body.asOf, '2026-12-26');
  const late = await run([...args, '--budget-ms', '30'], never);
  assert.equal(late.code, 0); sameBasis(late.body); assert.equal(late.body.stale, true);
  assert.equal(late.body.asOf, '2026-12-26');
});

test('dated voice includes actual earlier date and cached provenance; small brief fails rather than losing basis', async t => {
  const file = fixture(t);
  const args = [...request, '--fresh', '--snapshot-file', file, '--voice'];
  const net = await run(args, substitute);
  assert.equal(net.code, 0); sameBasis(net.body.dateBasis);
  assert.equal(net.body.asOf, '2026-12-26'); assert.match(net.body.text, /Earlier data 2026-12-26/);
  assert.ok(net.bytes <= 512);
  const cached = await run([...args, '--prefer-snapshot'], never);
  assert.equal(cached.code, 0); sameBasis(cached.body.dateBasis);
  assert.match(cached.body.text, /^Cached: Earlier data 2026-12-26/);
  const late = await run([...args, '--budget-ms', '30'], never);
  assert.equal(late.code, 0); sameBasis(late.body.dateBasis);
  assert.match(late.body.text, /^Cached: Earlier data 2026-12-26/); assert.equal(late.body.stale, true);
  const tiny = await run([...args, '--prefer-snapshot','--voice-max-bytes','256'], never);
  assert.notEqual(tiny.code, 0); assert.equal(tiny.body.ok, false);
  assert.ok(tiny.bytes <= 256); assert.deepEqual(tiny.body.metrics, []);
});

test('legacy dated snapshot and mismatched non-fresh request cannot replay substituted rows', async t => {
  const file = fixture(t);
  const key = 'https://api.example.com/v1/agent/ro/work-orders?fields=id&page_size=25&from=2026-12-27&to=2026-12-27';
  writeSnapshot(file, page([row]), { request: key, nowMs: () => NOW });
  const legacy = await run([...request,'--fresh','--snapshot-file',file,'--prefer-snapshot','--budget-ms','30'], never);
  assert.notEqual(legacy.code, 0);
  assert.equal(legacy.body.snapshot_reason, 'snapshot_date_basis_missing_or_mismatched');
  await run([...request,'--fresh','--snapshot-file',file], substitute);
  const nonFresh = await run([...request,'--snapshot-file',file,'--prefer-snapshot','--budget-ms','30'], never);
  assert.notEqual(nonFresh.code, 0); assert.equal(nonFresh.body.snapshot_reason, 'snapshot_date_basis_missing_or_mismatched');
});

test('full date coverage, not loaded and unknown are distinct; missing evidence never says no work orders', async () => {
  const args=[...request,'--empty-reason'];
  const loaded = await run([...args,'--voice'], async()=>resp(page([], {latestLoadedDate:'2026-12-27'})));
  assert.equal(loaded.body.status,'empty'); assert.equal(loaded.body.dateBasis.dateCoverage,'reported_loaded');
  const missing = await run([...args,'--voice'], async()=>resp(page([], {latestLoadedDate:'2026-12-26'})));
  assert.equal(missing.body.status,'not_loaded_yet'); assert.deepEqual(missing.body.metrics,[]);
  const unknown = await run([...args,'--voice'],async()=>resp(page([row])));
  assert.equal(unknown.body.status,'unconfirmed'); assert.equal(unknown.body.asOf,null);
  assert.deepEqual(unknown.body.metrics,[]);
  const json = await run([...args,'--fresh'], async()=>resp(page([])));
  assert.equal(json.body.asOf,null); assert.equal(json.body.reason,'load_status_unknown');
  assert.equal(json.body.dateCoverage,'unknown');
});

test('malformed stored date basis is rejected rather than trusting payload date metadata', async t => {
  const file = fixture(t);
  const args=[...request,'--fresh','--snapshot-file',file];
  await run(args,substitute);
  const corrupt = JSON.parse(fs.readFileSync(file, 'utf8'));
  corrupt.readBasis.effectiveRange.to='2027-01-01';
  fs.writeFileSync(file,JSON.stringify(corrupt));
  const bad=await run([...args,'--prefer-snapshot','--budget-ms','30'],never);
  assert.notEqual(bad.code,0); assert.equal(bad.body.snapshot_reason,'snapshot_date_basis_missing_or_mismatched');
});

test('dated NDJSON ends with basis and cache provenance; future-dated cache is invalid', async t => {
  const file = fixture(t);
  const args=[...request,'--fresh','--snapshot-file',file];
  await run(args,substitute);
  const r = await runReadCli({...opts,argv:[...args,'--prefer-snapshot','--format','ndjson'],fetchImpl:never});
  assert.equal(r.exitCode,0);
  const lines=r.stdout.trimEnd().split('\n').map(JSON.parse);
  assert.equal(lines.length,2);assert.equal(lines[0].type,'item');
  assert.equal(lines[1].type,'meta');sameBasis(lines[1]);assert.equal(lines[1].snapshotUsed,true);
  const raw=JSON.parse(fs.readFileSync(file,'utf8'));
  raw.storedAtMs=NOW+1000;raw.storedAt=new Date(NOW+1000).toISOString();
  fs.writeFileSync(file,JSON.stringify(raw));
  const invalid=await run([...args,'--prefer-snapshot','--budget-ms','30'],never);
  assert.notEqual(invalid.code,0);assert.equal(invalid.body.snapshot_reason,'snapshot_future_timestamp');
});

test('retry response with a conflicting earlier loaded date remains unconfirmed, even after replay', async t => {
  const file=fixture(t);
  const args=[...request,'--fresh','--snapshot-file',file,'--voice'];
  const r=await run(args, async url=>resp(String(url).includes('to=2026-12-27')
    ? page([], {latestLoadedDate:'2026-12-26'})
    : page([row], {latestLoadedDate:'2026-12-25'})));
  assert.equal(r.code,0);assert.equal(r.body.asOf,'2026-12-25');
  assert.equal(r.body.dateBasis.dateCoverage,'not_loaded_yet');
  assert.deepEqual(r.body.dateBasis.effectiveRange,effective);
  assert.deepEqual(r.body.metrics,[]);
  const replay=await run([...args,'--prefer-snapshot'],never);
  assert.equal(replay.code,0);assert.equal(replay.body.asOf,'2026-12-25');
  assert.equal(replay.body.status,'not_loaded_yet');assert.deepEqual(replay.body.metrics,[]);
});
