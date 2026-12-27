import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { hashFilterParams, signCursor, verifyCursor } from '../lib/cursor.mjs';

test('strict canonical JSON filter hashing rejects lossy values and retains order independence', () => {
  assert.equal(hashFilterParams({site:'S1', nested:{b:2,a:1}}),hashFilterParams({nested:{a:1,b:2},site:'S1'}));
  assert.notEqual(hashFilterParams({list:[1,null]}),hashFilterParams({list:[1]}));
  for (const value of [NaN, Infinity, -0, 2**54, undefined, ()=>1, new Date(), [1,,2], Symbol(), 1n]) {
    assert.throws(()=>hashFilterParams({value}));
  }
  assert.throws(()=>hashFilterParams({get value(){throw new Error('should never execute');}}),/JSON data/);
  assert.throws(()=>hashFilterParams([]));
  const cyclic={};cyclic.self=cyclic;assert.throws(()=>hashFilterParams(cyclic));
});

test('HMAC-signed Keyset cursor enforces binding, tamper resistance, and expiry', () => {
  const cursorKey = crypto.randomBytes(32);
  const filterHash = hashFilterParams({ from: '2026-12-01', to: '2026-12-27' });
  const now = 1_800_000_000_000;

  const cursor = signCursor(
    {
      key_id: '7K4M2Q9P',
      route: '/v1/agent/ro/work-orders',
      filter_hash: filterHash,
      last_sort_key: ['2026-12-27T03:18:44.918204Z', 'WO-001042'],
      snapshot_cutoff_utc: '2026-12-27T03:20:00.000000Z',
    },
    cursorKey,
    { ttlMs: 60_000, now },
  );

  const expected = {
    key_id: '7K4M2Q9P',
    route: '/v1/agent/ro/work-orders',
    filter_hash: filterHash,
  };

  // Valid cursor passes
  const ok = verifyCursor(cursor, expected, cursorKey, { now: now + 1000 });
  assert.equal(ok.ok, true);
  assert.deepEqual(ok.payload.last_sort_key, ['2026-12-27T03:18:44.918204Z', 'WO-001042']);

  // Replay under another key_id fails
  assert.equal(
    verifyCursor(cursor, { ...expected, key_id: 'OTHERKEY' }, cursorKey, { now: now + 1000 }).code,
    'CURSOR_BINDING_MISMATCH',
  );

  // Replay under another filter_hash fails
  assert.equal(
    verifyCursor(cursor, { ...expected, filter_hash: hashFilterParams({ from: '2026-01-01' }) }, cursorKey, { now: now + 1000 }).code,
    'CURSOR_BINDING_MISMATCH',
  );

  // 1-character tamper fails with CURSOR_TAMPERED
  const tampered = cursor.slice(0, -1) + (cursor.endsWith('a') ? 'b' : 'a');
  assert.equal(verifyCursor(tampered, expected, cursorKey, { now: now + 1000 }).code, 'CURSOR_TAMPERED');

  // Expired cursor fails with CURSOR_EXPIRED (including exact boundary now === exp)
  assert.equal(verifyCursor(cursor, expected, cursorKey, { now: now + 60_000 }).code, 'CURSOR_EXPIRED');
  assert.equal(verifyCursor(cursor, expected, cursorKey, { now: now + 61_000 }).code, 'CURSOR_EXPIRED');

  // Oversize or malformed cursor rejected
  assert.equal(verifyCursor('a'.repeat(3000), expected, cursorKey).code, 'CURSOR_INVALID');
  assert.equal(verifyCursor('not-two-parts', expected, cursorKey).code, 'CURSOR_INVALID');
});


test('cursor v2 rejects legacy signed ambiguity, invalid expiration and bindings', () => {
  const key=crypto.randomBytes(32), now=1800000000000;
  const payload={key_id:'KEY',route:'/orders',filter_hash:hashFilterParams({x:null}),
    last_sort_key:['2026-12-27T03:18:44.918204Z','id'],snapshot_cutoff_utc:'2026-12-27T03:20:00.000000Z'};
  const old=Buffer.from(JSON.stringify({...payload,v:1,exp:now+1000})).toString('base64url');
  const legacy=old+'.'+crypto.createHmac('sha256',key).update(old).digest('base64url');
  assert.equal(verifyCursor(legacy,payload,key,{now}).code,'CURSOR_VERSION_UNSUPPORTED');
  for(const change of [{exp:null},{exp:now},{exp:now+600001},{key_id:7},{last_sort_key:NaN},{snapshot_cutoff_utc:'2026-02-31T03:20:00Z'},{filter_hash:'x'}])
    assert.throws(()=>signCursor({...payload,...change},key,{now}));
  for(const ttlMs of [0,-1,NaN,600001,0.5]) assert.throws(()=>signCursor(payload,key,{now,ttlMs}));
  const cursor=signCursor(payload,key,{now});
  assert.equal(verifyCursor(cursor,payload,key,{now:NaN}).code,'CURSOR_INVALID');
  assert.equal(verifyCursor(cursor,payload,key,{now,maxBytes:Infinity}).code,'CURSOR_INVALID');
});
