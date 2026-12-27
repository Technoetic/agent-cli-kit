import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  computeKeyDigest,
  crc32Base62,
  expectedKeyLength,
  generateGitleaksRule,
  mintKey,
  parseAndVerifyKey,
  shannonEntropy,
  verifyKeyAgainstRecord,
} from '../lib/key.mjs';

test('70-byte key layout, Base62 bit math, and README example key CRC32', () => {
  assert.equal(expectedKeyLength('agk'), 70);
  const docKey = 'agk_ro_live_7K4M2Q9P_iaoGin5eh273FhlUeDSgoNmNEenBBoYUzHJMxwgsgJS19n66C';
  assert.equal(docKey.length, 70);
  const parsed = parseAndVerifyKey(docKey, { vendor: 'agk', expectedEnv: 'live' });
  assert.equal(parsed.ok, true);
  assert.equal(parsed.keyId, '7K4M2Q9P');
  assert.equal(parsed.checksum, '19n66C');

  // Verify wrong checksum rejected with 0 I/O
  const bad = `${docKey.slice(0, -1)}${docKey.endsWith('A') ? 'B' : 'A'}`;
  assert.equal(parseAndVerifyKey(bad, { vendor: 'agk' }).reason, 'CHECKSUM');
});

test('100% single-char mutation and adjacent-transposition offline CRC32 rejection', () => {
  let caught = 0;
  let total = 0;
  const entropies = [];

  for (let i = 0; i < 40; i++) {
    const minted = mintKey({ vendor: 'agk', env: i % 2 === 0 ? 'live' : 'test' });
    assert.equal(minted.length, 70);
    assert.equal(parseAndVerifyKey(minted.token, { vendor: 'agk' }).ok, true);
    entropies.push(shannonEntropy(minted.token));

    // Single-char flip across all 70 positions
    for (let pos = 0; pos < minted.token.length; pos++) {
      const orig = minted.token[pos];
      const alt = orig === 'A' ? 'B' : 'A';
      const mutated = minted.token.slice(0, pos) + alt + minted.token.slice(pos + 1);
      total++;
      if (!parseAndVerifyKey(mutated, { vendor: 'agk' }).ok) caught++;
    }
    // Adjacent transposition across secret+checksum tail (pos 21..68)
    for (let pos = 21; pos < 69; pos++) {
      if (minted.token[pos] === minted.token[pos + 1]) continue;
      const mutated =
        minted.token.slice(0, pos) +
        minted.token[pos + 1] +
        minted.token[pos] +
        minted.token.slice(pos + 2);
      total++;
      if (!parseAndVerifyKey(mutated, { vendor: 'agk' }).ok) caught++;
    }
  }

  assert.equal(caught, total);
  assert.ok(total > 4500);
  const avgEntropy = entropies.reduce((a, b) => a + b, 0) / entropies.length;
  assert.ok(avgEntropy > 4.8, `expected average Shannon entropy > 4.8, got ${avgEntropy}`);
});

test('O(1) peppered HMAC-SHA256 verification, pepper rotation, revocation, and expiry', async () => {
  const peppers = new Map([
    [1, crypto.randomBytes(32)],
    [2, crypto.randomBytes(32)],
  ]);
  const minted = mintKey({ vendor: 'agk', env: 'live' });
  const digestV1 = computeKeyDigest(minted.token, peppers.get(1));

  const store = new Map([
    [minted.keyId, {
      pepper_version: 1,
      key_digest: digestV1,
      policy: { scopes: ['orders:read'] },
      revoked_at: null,
      expires_at: Date.now() + 60_000,
    }],
  ]);

  let lookupCalls = 0;
  const lookup = async (id) => {
    lookupCalls++;
    return store.get(id) ?? null;
  };

  // Typo key rejected with 0 DB lookups
  const typoRes = await verifyKeyAgainstRecord('agk_ro_live_' + 'X'.repeat(58), lookup, peppers, { vendor: 'agk' });
  assert.equal(typoRes.ok, false);
  assert.equal(typoRes.dbQueries, 0);
  assert.equal(lookupCalls, 0);

  // Valid key on older pepper v1 passes in 1 DB lookup and flags lazy rehash
  const okRes = await verifyKeyAgainstRecord(minted.token, lookup, peppers, { vendor: 'agk', expectedEnv: 'live' });
  assert.equal(okRes.ok, true);
  assert.equal(okRes.dbQueries, 1);
  assert.equal(okRes.needsLazyRehash, true);
  assert.deepEqual(okRes.policy, { scopes: ['orders:read'] });

  // Revoked key rejected
  store.get(minted.keyId).revoked_at = Date.now() - 1;
  const revRes = await verifyKeyAgainstRecord(minted.token, lookup, peppers, { vendor: 'agk' });
  assert.equal(revRes.ok, false);
  assert.equal(revRes.reason, 'REVOKED');

  // Expired key rejected
  store.get(minted.keyId).revoked_at = null;
  store.get(minted.keyId).expires_at = Date.now() - 1000;
  const expRes = await verifyKeyAgainstRecord(minted.token, lookup, peppers, { vendor: 'agk' });
  assert.equal(expRes.ok, false);
  assert.equal(expRes.reason, 'EXPIRED');

  // Short pepper throws RangeError
  assert.throws(() => computeKeyDigest(minted.token, 'short'), RangeError);
});

test('key verification fails closed on unparseable revoked_at, Date ms precision, invalid digest, and prototype pepper lookup', async () => {
  const pepper1 = crypto.randomBytes(32);
  const minted = mintKey({ vendor: 'agk', env: 'live' });
  const digestHex = computeKeyDigest(minted.token, pepper1).toString('hex');
  const baseSec = 1_800_000_000_000;

  // 1. Unparseable revoked_at ('-infinity' / malformed) MUST fail closed (REVOKED)
  const rRev = await verifyKeyAgainstRecord(
    minted.token,
    async () => ({ pepper_version: 1, key_digest: digestHex, revoked_at: '-infinity', expires_at: baseSec + 60_000 }),
    { 1: pepper1 },
    { vendor: 'agk', now: baseSec },
  );
  assert.equal(rRev.ok, false);
  assert.equal(rRev.reason, 'REVOKED');

  // 2. Date object millisecond precision preserved (baseSec + 900 at now = baseSec + 500 is NOT expired)
  const rDate = await verifyKeyAgainstRecord(
    minted.token,
    async () => ({ pepper_version: 1, key_digest: digestHex, revoked_at: null, expires_at: new Date(baseSec + 900) }),
    { 1: pepper1 },
    { vendor: 'agk', now: baseSec + 500 },
  );
  assert.equal(rDate.ok, true);

  // 3. null or non-64-hex key_digest returns INVALID_DIGEST without uncaught throw
  const rNullDigest = await verifyKeyAgainstRecord(
    minted.token,
    async () => ({ pepper_version: 1, key_digest: null, revoked_at: null, expires_at: baseSec + 60_000 }),
    { 1: pepper1 },
    { vendor: 'agk', now: baseSec },
  );
  assert.equal(rNullDigest.ok, false);
  assert.equal(rNullDigest.reason, 'INVALID_DIGEST');

  // 4. Prototype property lookup ('toString') blocked on plain-object peppersByVersion
  const rProto = await verifyKeyAgainstRecord(
    minted.token,
    async () => ({ pepper_version: 'toString', key_digest: digestHex, revoked_at: null, expires_at: baseSec + 60_000 }),
    { 1: pepper1 },
    { vendor: 'agk', now: baseSec },
  );
  assert.equal(rProto.ok, false);
  assert.equal(rProto.reason, 'PEPPER_MISSING');

  // 5. Gitleaks rule rejects newline injection in custom id/description
  assert.throws(() => generateGitleaksRule({ vendor: 'agk', description: 'bad\nline' }), RangeError);
});

test('Gitleaks rule matches minted keys and rejects malformed strings', () => {
  const toml = generateGitleaksRule({ vendor: 'ops' });
  const regexMatch = /regex = '''(.+?)'''/.exec(toml);
  assert.ok(regexMatch);
  const re = new RegExp(regexMatch[1]);
  const liveKey = mintKey({ vendor: 'ops', env: 'live' }).token;
  const testKey = mintKey({ vendor: 'ops', env: 'test' }).token;
  assert.equal(re.test(`Authorization: Bearer ${liveKey}`), true);
  assert.equal(re.test(testKey), true);
  assert.equal(re.test('ops_ro_live_SHORT_key'), false);
  assert.equal(crc32Base62('test').length, 6);
});
