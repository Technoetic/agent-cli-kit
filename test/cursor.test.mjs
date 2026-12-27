import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { hashFilterParams, signCursor, verifyCursor } from '../lib/cursor.mjs';

test('canonical filter hashing is order-independent, distinguishes Dates, and handles undefined/functions cleanly', () => {
  const h1 = hashFilterParams({ site: 'S1', status: 'OPEN', unused: undefined, fn: () => 1, nested: { b: 2, a: 1 } });
  const h2 = hashFilterParams({ nested: { a: 1, b: 2 }, status: 'OPEN', site: 'S1' });
  const h3 = hashFilterParams({ site: 'S2', status: 'OPEN' });
  assert.equal(h1, h2);
  assert.notEqual(h1, h3);
  assert.ok(h1.startsWith('sha256:'));

  // Distinct Date filters MUST produce distinct hashes (not "{}")
  const hd1 = hashFilterParams({ from: new Date('2026-01-01T00:00:00.000Z') });
  const hd2 = hashFilterParams({ from: new Date('2026-12-31T00:00:00.000Z') });
  assert.notEqual(hd1, hd2);

  // Arrays with undefined serialize as JSON null (never invalid "[1,,2]")
  const ha1 = hashFilterParams({ list: [1, undefined, 2] });
  const ha2 = hashFilterParams({ list: [1, null, 2] });
  assert.equal(ha1, ha2);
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
