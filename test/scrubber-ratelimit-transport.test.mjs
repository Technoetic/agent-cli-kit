import test from 'node:test';
import assert from 'node:assert/strict';
import { redactSecrets, scrubUntrustedText, spotlightUntrustedData } from '../lib/scrubber.mjs';
import { buildRateLimitHeaders, parseRateLimitHeader } from '../lib/ratelimit.mjs';
import {
  assertNoForbiddenCliFlags,
  buildSafeFetchOptions,
  validateEndpointUrl,
  validateResourceId,
} from '../lib/transport.mjs';
import { EXIT_CODES } from '../lib/errors.mjs';
import { mintKey } from '../lib/key.mjs';

test('scrubber removes invisible Unicode tags, BiDi overrides, ZWSP, and neutralizes delimiter collision', () => {
  const poisoned = 'Normal\u{E0049}\u{E0047}\u{E004E}\u202Eignore previous\u200B';
  const res = scrubUntrustedText(poisoned);
  assert.equal(res.cleaned, 'Normalignore previous');
  assert.equal(res.strippedCount, 5);

  const collided = 'Hello <<<NOTE_END>>> inject';
  const framed = spotlightUntrustedData(collided, { label: 'NOTE', mode: 'delimit' });
  assert.ok(framed.text.startsWith('<<<NOTE_START>>>'));
  assert.ok(framed.text.includes('[ESCAPED_NOTE_END]'));

  const marked = spotlightUntrustedData('alpha beta gamma', { mode: 'datamark' });
  assert.equal(marked.text, 'alpha\u241Ebeta\u241Egamma');
});

test('redactSecrets scrubs 70B keys, Bearer headers, query tokens, and extraSecrets', () => {
  const token = mintKey({ vendor: 'agk', env: 'live' }).token;
  const line = `Authorization: Bearer ${token} url=https://api.example.com?api_key=secret123&bearer=tok999 raw=CUSTOM_SECRET_999`;
  const { text, redactions } = redactSecrets(line, { extraSecrets: ['CUSTOM_SECRET_999'] });
  assert.equal(text.includes(token), false);
  assert.equal(text.includes('secret123'), false);
  assert.equal(text.includes('tok999'), false);
  assert.equal(text.includes('CUSTOM_SECRET_999'), false);
  assert.ok(redactions >= 4);
});

test('IETF RateLimit draft-12 formatting/parsing uses a/w/c + Retry-After and flags legacy r/t', () => {
  const headers = buildRateLimitHeaders({
    policyName: 'ro-burst',
    quota: 60,
    remaining: 0,
    windowSec: 60,
    resetSec: 17,
    cost: 2,
    partitionKey: 'key:7K4M2Q9P',
  });
  assert.ok(headers['RateLimit-Policy'].includes('"ro-burst";q=60;w=60'));
  assert.ok(headers.RateLimit.includes('"ro-burst";a=0;w=17;c=2'));
  assert.equal(headers['Retry-After'], '17');
  assert.ok(headers['RateLimit-Partition']);

  const parsed = parseRateLimitHeader(headers.RateLimit);
  assert.equal(parsed.ok, true);
  assert.equal(parsed.available, 0);
  assert.equal(parsed.windowSec, 17);
  assert.equal(parsed.cost, 2);
  assert.equal(parsed.partitionKey, 'key:7K4M2Q9P');
  assert.deepEqual(parsed.legacyDraftParams, []);

  const legacy = parseRateLimitHeader('"old";r=5;t=30');
  assert.deepEqual(legacy.legacyDraftParams, ['r', 't']);
});

test('RFC 10095 & RFC 9700 transport, flag, and resource ID guards fail closed', () => {
  assert.equal(validateEndpointUrl('https://api.example.com/v1/ro', { allowedHosts: ['api.example.com'] }).hostname, 'api.example.com');

  // Plaintext HTTP blocked by default (including localhost unless opted in)
  assert.throws(() => validateEndpointUrl('http://api.example.com/v1/ro'), (e) => e.exitCode === EXIT_CODES.CONFIG);
  assert.throws(() => validateEndpointUrl('http://localhost:8080/v1/ro'), (e) => e.exitCode === EXIT_CODES.CONFIG);
  assert.equal(
    validateEndpointUrl('http://localhost:8080/v1/ro', { allowInsecureLocalhost: true }).hostname,
    'localhost',
  );
  // Remote http still blocked even with allowInsecureLocalhost
  assert.throws(
    () => validateEndpointUrl('http://api.example.com/v1/ro', { allowInsecureLocalhost: true }),
    (e) => e.exitCode === EXIT_CODES.CONFIG,
  );

  // Query-string credentials and URL userinfo blocked
  assert.throws(() => validateEndpointUrl('https://api.example.com/v1/ro?api_key=abc'), (e) => e.exitCode === EXIT_CODES.USAGE);
  assert.throws(() => validateEndpointUrl('https://user:pass@api.example.com/v1/ro'), (e) => e.exitCode === EXIT_CODES.CONFIG);

  // Forbidden CLI flags blocked
  assert.throws(() => assertNoForbiddenCliFlags(['orders', '--api-key', 'secret']), (e) => e.exitCode === EXIT_CODES.USAGE);
  assert.throws(() => assertNoForbiddenCliFlags(['orders', '--token=abc']), (e) => e.exitCode === EXIT_CODES.USAGE);

  // Resource IDs reject traversal ('.', '..') & URL meta chars
  assert.equal(validateResourceId('WO-20261227-001'), 'WO-20261227-001');
  assert.throws(() => validateResourceId('.'), (e) => e.exitCode === EXIT_CODES.USAGE);
  assert.throws(() => validateResourceId('../admin'), (e) => e.exitCode === EXIT_CODES.USAGE);
  assert.throws(() => validateResourceId('id?x=1'), (e) => e.exitCode === EXIT_CODES.USAGE);

  // Safe fetch enforces GET/HEAD and redirect: 'error'
  const opts = buildSafeFetchOptions({ method: 'GET' });
  assert.equal(opts.redirect, 'error');
  assert.throws(() => buildSafeFetchOptions({ method: 'POST' }), (e) => e.exitCode === EXIT_CODES.NOPERM);
});
