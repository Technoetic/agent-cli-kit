import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { createCredentialInjectingProxy } from '../lib/proxy.mjs';
import {
  buildResourceIndicator,
  classifyBlockedIp,
  guardHostResolution,
  isPrivateOrReservedIp,
  parseWwwAuthenticate,
} from '../lib/transport.mjs';
import { mintKey } from '../lib/key.mjs';

function rawHttpGet(port, rawPath, headers = {}, method = 'GET') {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, path: rawPath, method, headers }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks) }));
    });
    req.on('error', reject);
    req.end();
  });
}

test('proxy opt-ins: clientToken sentinel (407), audit events, untrusted Unicode scrubbing, correlation ids', async () => {
  const realSecret = mintKey({ vendor: 'agk', env: 'live' }).token;
  const sentinel = 'sentinel-'.repeat(5); // 45 chars
  const seen = [];
  const upstream = http.createServer((req, res) => {
    seen.push({ url: req.url, auth: req.headers.authorization || '', requestId: req.headers['x-request-id'] || null });
    if (req.url.startsWith('/v1/agent/ro/plain')) {
      res.setHeader('Content-Type', 'text/plain');
      res.end('X\u0007Y\u{E0049}Z');
      return;
    }
    res.setHeader('Content-Type', 'application/json');
    if (req.url.startsWith('/v1/agent/ro/echo')) res.setHeader('X-Request-Id', 'upstream-id-9');
    res.end(JSON.stringify({ ok: true, note: 'A\u{E0049}B\u202EC\u200BD', token: realSecret }));
  });
  await new Promise((resolve) => upstream.listen(0, '127.0.0.1', resolve));
  const port = upstream.address().port;
  const events = [];
  const proxy = createCredentialInjectingProxy({
    targetOrigin: `http://127.0.0.1:${port}`,
    getToken: () => realSecret,
    allowInsecureTargetLocalhost: true,
    allowedPathPrefixes: ['/v1/agent/ro/'],
    clientToken: sentinel,
    onAudit: (event) => events.push(event),
    scrubUntrustedResponses: true,
    correlationIds: true,
  });
  const addr = await proxy.listen();
  try {
    const missing = await rawHttpGet(addr.port, '/v1/agent/ro/echo');
    assert.equal(missing.status, 407);
    assert.equal(JSON.parse(missing.body).error_code, 'PROXY_AUTH_REQUIRED');
    assert.match(missing.headers['proxy-authenticate'] || '', /^Bearer /);

    const wrong = await rawHttpGet(addr.port, '/v1/agent/ro/echo', { Authorization: `Bearer ${'x'.repeat(sentinel.length)}` });
    assert.equal(wrong.status, 407);
    assert.equal(seen.length, 0);

    const ok = await rawHttpGet(addr.port, '/v1/agent/ro/echo?note=query-marker', {
      Authorization: `Bearer ${sentinel}`, 'X-Request-Id': 'client-req-1',
    });
    assert.equal(ok.status, 200);
    assert.equal(seen[0].auth, `Bearer ${realSecret}`);
    assert.equal(seen[0].requestId, 'client-req-1');
    assert.equal(ok.headers['x-request-id'], 'upstream-id-9');
    const body = JSON.parse(ok.body.toString());
    assert.equal(body.note, 'ABCD');
    assert.equal(body.token, '[REDACTED]');

    // Upstream without x-request-id: proxy echoes the validated/generated request id.
    const plain = await rawHttpGet(addr.port, '/v1/agent/ro/other', {
      Authorization: `Bearer ${sentinel}`, 'X-Request-Id': 'client-req-2',
    });
    assert.equal(plain.status, 200);
    assert.equal(seen[1].requestId, 'client-req-2');
    assert.equal(plain.headers['x-request-id'], 'client-req-2');

    // Invalid client correlation id is replaced with a generated UUID.
    const badId = await rawHttpGet(addr.port, '/v1/agent/ro/other', { Authorization: `Bearer ${sentinel}`, 'X-Request-Id': 'bad id with spaces' });
    assert.equal(badId.status, 200);
    assert.match(badId.headers['x-request-id'], /^[0-9a-f-]{36}$/);

    // C0 control characters are stripped on text responses too.
    const plainRes = await rawHttpGet(addr.port, '/v1/agent/ro/plain', { Authorization: `Bearer ${sentinel}` });
    assert.equal(plainRes.status, 200);
    assert.equal(plainRes.body.toString(), 'XYZ');

    // Audit events are closed-enum, exclude query strings/headers/bodies/secrets.
    assert.equal(events.length, 6);
    const keys = ['timestamp_utc', 'request_id', 'method', 'route_path', 'http_status', 'error_code',
      'bytes_returned', 'duration_ms', 'remote_is_local', 'secret_redactions', 'outcome'];
    for (const event of events) assert.deepEqual(Object.keys(event), keys);
    assert.equal(events[0].outcome, 'denied');
    assert.equal(events[0].http_status, 407);
    assert.equal(events[0].error_code, 'PROXY_AUTH_REQUIRED');
    assert.equal(events[2].outcome, 'allowed');
    assert.equal(events[2].http_status, 200);
    assert.equal(events[2].route_path, '/v1/agent/ro/echo');
    assert.ok(events[2].secret_redactions >= 1);
    assert.equal(events[2].remote_is_local, true);
    const serialized = JSON.stringify(events);
    for (const forbidden of ['query-marker', 'Bearer', sentinel, realSecret, '"note"']) {
      assert.equal(serialized.includes(forbidden), false, `audit event leaked ${forbidden}`);
    }
  } finally {
    await proxy.close();
    upstream.closeIdleConnections();
    await new Promise((resolve) => upstream.close(resolve));
  }
});

test('proxy defaults unchanged (no scrub, no correlation header) and opt-in validation', async () => {
  const token = 'fixture-only-token-123456789';
  const seen = [];
  const upstream = http.createServer((req, res) => {
    seen.push({ requestId: req.headers['x-request-id'] || null, auth: req.headers.authorization });
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify({ ok: true, note: 'A\u{E0049}B' }));
  });
  await new Promise((resolve) => upstream.listen(0, '127.0.0.1', resolve));
  const proxy = createCredentialInjectingProxy({
    targetOrigin: `http://127.0.0.1:${upstream.address().port}`,
    getToken: () => token, allowInsecureTargetLocalhost: true,
  });
  const addr = await proxy.listen();
  try {
    const r = await rawHttpGet(addr.port, '/v1/agent/ro/default', { 'X-Request-Id': 'client-req-1' });
    assert.equal(r.status, 200);
    assert.equal(seen[0].requestId, null);
    assert.equal(r.headers['x-request-id'], undefined);
    assert.equal(JSON.parse(r.body.toString()).note, 'A\u{E0049}B');
  } finally {
    await proxy.close();
    upstream.closeIdleConnections();
    await new Promise((resolve) => upstream.close(resolve));
  }
  const config = { targetOrigin: 'https://api.example.com', getToken: () => token };
  assert.throws(() => createCredentialInjectingProxy({ ...config, clientToken: 'too-short' }), RangeError);
  assert.throws(() => createCredentialInjectingProxy({ ...config, onAudit: 'nope' }), TypeError);
  assert.throws(() => createCredentialInjectingProxy({ ...config, scrubUntrustedResponses: 'yes' }), TypeError);
  assert.throws(() => createCredentialInjectingProxy({ ...config, ssrfGuard: 'yes' }), TypeError);
  assert.throws(() => createCredentialInjectingProxy({ ...config, resolveHost: 'nope' }), TypeError);
});

test('proxy ssrfGuard blocks private/metadata resolutions before any credential or upstream call', async () => {
  let tokenCalls = 0;
  const proxy = createCredentialInjectingProxy({
    targetOrigin: 'https://internal.example',
    getToken: () => { tokenCalls++; return 'fixture-only-token-123456789'; },
    allowedPathPrefixes: ['/v1/agent/ro/'],
    ssrfGuard: true,
    resolveHost: async () => [
      { address: '93.184.216.34', family: 4 },
      { address: '169.254.169.254', family: 4 },
    ],
  });
  const addr = await proxy.listen();
  try {
    const blocked = await rawHttpGet(addr.port, '/v1/agent/ro/orders');
    assert.equal(blocked.status, 403);
    const problem = JSON.parse(blocked.body);
    assert.equal(problem.error_code, 'UPSTREAM_ADDRESS_BLOCKED');
    assert.match(problem.detail, /link_local_or_metadata/);
    assert.equal(tokenCalls, 0);
  } finally {
    await proxy.close();
  }
  const mapped = createCredentialInjectingProxy({
    targetOrigin: 'https://metadata.example', getToken: () => 'fixture-only-token-123456789',
    ssrfGuard: true, resolveHost: async () => [{ address: '::ffff:169.254.169.254', family: 6 }],
  });
  const mappedAddr = await mapped.listen();
  try {
    const blocked = await rawHttpGet(mappedAddr.port, '/v1/agent/ro/orders');
    assert.equal(blocked.status, 403);
    assert.equal(JSON.parse(blocked.body).error_code, 'UPSTREAM_ADDRESS_BLOCKED');
  } finally { await mapped.close(); }
});

test('SSRF address classification covers private, loopback, metadata, IPv6 and public ranges', () => {
  for (const ip of ['127.0.0.1', '10.0.0.1', '172.16.0.1', '192.168.1.1', '169.254.169.254', '100.64.0.1',
    '0.0.0.0', '224.0.0.1', '255.255.255.255', '::', '::1', '::ffff:127.0.0.1', '::ffff:10.0.0.1',
    'fc00::1', 'fd12:3456::1', 'fe80::1', 'ff02::1', '2001:db8::1', '64:ff9b::a9fe:a9fe']) {
    assert.equal(isPrivateOrReservedIp(ip), true, ip);
  }
  for (const ip of ['8.8.8.8', '93.184.216.34', '2606:4700:4700::1111', '2001:4860:4860::8888']) {
    assert.equal(isPrivateOrReservedIp(ip), false, ip);
  }
  assert.equal(classifyBlockedIp('127.0.0.1'), 'loopback');
  assert.equal(classifyBlockedIp('not-an-ip'), 'invalid_address');
});

test('guardHostResolution checks literal and every resolved address, allowing loopback only by opt-in', async () => {
  const literal = await guardHostResolution('169.254.169.254');
  assert.equal(literal.ok, false);
  assert.equal(literal.blocked[0].reason, 'link_local_or_metadata');
  assert.equal((await guardHostResolution('127.0.0.1')).ok, false);
  assert.equal((await guardHostResolution('127.0.0.1', { allowLoopback: true })).ok, true);
  assert.equal((await guardHostResolution('8.8.8.8')).ok, true);
  const lookup = async (host) => host === 'mix.example'
    ? [{ address: '93.184.216.34', family: 4 }, { address: '10.0.0.2', family: 4 }]
    : [{ address: '2606:4700:4700::1111', family: 6 }];
  const mixed = await guardHostResolution('mix.example', { lookupFn: lookup });
  assert.equal(mixed.ok, false);
  assert.equal(mixed.blocked[0].address, '10.0.0.2');
  assert.equal((await guardHostResolution('public.example', { lookupFn: lookup })).ok, true);
  const failed = await guardHostResolution('x.example', { lookupFn: async () => { throw new Error('ENOTFOUND'); } });
  assert.equal(failed.ok, false);
  assert.equal(failed.error, 'RESOLUTION_FAILED');
});

test('RFC 9728 WWW-Authenticate parsing and RFC 8707 resource indicator guards', () => {
  const allowed = ['api.example.com'];
  assert.deepEqual(
    parseWwwAuthenticate('Bearer resource_metadata="https://api.example.com/.well-known/oauth-protected-resource"', { allowedHosts: allowed }),
    { scheme: 'Bearer', resource_metadata: 'https://api.example.com/.well-known/oauth-protected-resource', reason: null },
  );
  const errorFirst = parseWwwAuthenticate('Bearer error="invalid_token", resource_metadata="https://api.example.com/meta"', { allowedHosts: allowed });
  assert.equal(errorFirst.resource_metadata, 'https://api.example.com/meta');
  const afterBasic = parseWwwAuthenticate('Basic realm="x", Bearer resource_metadata="https://api.example.com/meta"', { allowedHosts: allowed });
  assert.equal(afterBasic.resource_metadata, 'https://api.example.com/meta');
  assert.equal(parseWwwAuthenticate('Bearer resource_metadata="https://evil.example/meta"', { allowedHosts: allowed }).reason, 'RESOURCE_METADATA_HOST_NOT_ALLOWED');
  assert.equal(parseWwwAuthenticate('Bearer resource_metadata="https://evil.example/meta"', { allowedHosts: allowed }).resource_metadata, null);
  assert.equal(parseWwwAuthenticate('Bearer resource_metadata="http://api.example.com/meta"', { allowedHosts: allowed }).reason, 'RESOURCE_METADATA_INSECURE');
  assert.equal(parseWwwAuthenticate('Bearer resource_metadata="https://user:pw@api.example.com/meta"', { allowedHosts: allowed }).reason, 'RESOURCE_METADATA_USERINFO');
  assert.equal(parseWwwAuthenticate('Basic realm="x"'), null);
  assert.equal(parseWwwAuthenticate('Bearer error="invalid_token"').reason, 'RESOURCE_METADATA_ABSENT');

  assert.equal(buildResourceIndicator('https://api.example.com/v1/orders?x=1#frag'), 'https://api.example.com/v1/orders');
  assert.throws(() => buildResourceIndicator('http://api.example.com/v1'), /HTTPS/);
  assert.throws(() => buildResourceIndicator('https://user:pw@api.example.com/v1'), /HTTPS/);
  assert.throws(() => buildResourceIndicator('not a url'), /HTTPS/);
});
