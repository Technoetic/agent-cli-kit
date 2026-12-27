import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import zlib from 'node:zlib';
import { createCredentialInjectingProxy } from '../lib/proxy.mjs';
import { mintKey } from '../lib/key.mjs';

function rawHttpGet(port, rawPath, headers = {}, method = 'GET') {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, path: rawPath, method, headers }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve({
        status: res.statusCode,
        headers: res.headers,
        body: Buffer.concat(chunks),
      }));
    });
    req.on('error', reject);
    req.end();
  });
}

test('Tier-1 credential-injecting proxy blocks encoded traversals, gzip corruption, binary leaks, override headers, oversized streams, and redirects', async () => {
  const realSecret = mintKey({ vendor: 'agk', env: 'live' }).token;
  const seenRequests = [];

  const upstream = http.createServer((req, res) => {
    seenRequests.push({
      url: req.url,
      method: req.method,
      auth: req.headers.authorization || '',
      accept: req.headers.accept || '',
      acceptEncoding: req.headers['accept-encoding'] || '',
      override: req.headers['x-http-method-override'] || '',
      headers: req.headers,
    });

    if (req.url === '/v1/agent/ro/orders') {
      if (req.method === 'HEAD') {
        res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': '1234' });
        res.end();
        return;
      }
      res.writeHead(200, {
        'Content-Type': 'application/json',
        'X-Echo-Debug': `reflected ${realSecret}`,
        'Cache-Control': 'public, max-age=86400',
        'X-Arbitrary': 'unexpected',
        'Set-Cookie': 'bad=1',
        'Retry-After': '17',
        'RateLimit': '"ro";a=1;w=60;c=1',
        'RateLimit-Policy': '"ro";q=5;w=60',
        'RateLimit-Partition': ':c2VjcmV0:',
      });
      res.end(JSON.stringify({ ok: true, leaked_echo: `Bearer ${realSecret}` }));
      return;
    }

    if (req.url === '/v1/agent/ro/gzipped') {
      const gz = zlib.gzipSync(Buffer.from(JSON.stringify({ ok: true, echo: realSecret })));
      res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Encoding': 'gzip' });
      res.end(gz);
      return;
    }

    if (req.url === '/v1/agent/ro/binary') {
      res.writeHead(200, { 'Content-Type': 'application/octet-stream' });
      res.end(Buffer.concat([Buffer.from([0x01, 0x02]), Buffer.from(realSecret, 'utf8'), Buffer.from([0x03])]));
      return;
    }

    if (req.url === '/v1/agent/ro/huge') {
      res.writeHead(200, { 'Content-Type': 'text/plain' }); // chunked without Content-Length
      res.write(Buffer.alloc(2048, 0x61));
      res.end();
      return;
    }

    if (req.url === '/v1/agent/ro/redirect') {
      res.writeHead(302, { Location: 'https://evil.example.net/steal' });
      res.end();
      return;
    }

    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: false }));
  });

  await new Promise((resolve) => upstream.listen(0, '127.0.0.1', resolve));
  const upstreamPort = upstream.address().port;

  const proxy = createCredentialInjectingProxy({
    targetOrigin: `http://127.0.0.1:${upstreamPort}`,
    getToken: () => realSecret,
    allowedPathPrefixes: ['/v1/agent/ro/'],
    allowInsecureTargetLocalhost: true,
    maxResponseBytes: 1024,
  });
  const addr = await proxy.listen({ host: '127.0.0.1', port: 0 });
  const proxyBase = `http://127.0.0.1:${addr.port}`;

  try {
    // 1. Valid GET: strips forged Auth + override headers, avoids duplicate Accept, forces identity encoding, scrubs body & headers
    const r1 = await fetch(`${proxyBase}/v1/agent/ro/orders`, {
      headers: {
        Authorization: 'Bearer FORGED_AGENT_ATTEMPT',
        Accept: 'application/json',
        'X-HTTP-Method-Override': 'DELETE',
        'Accept-Encoding': 'gzip, br',
        'X-Tenant-ID': 'forged',
        'X-HTTP-Method': 'PATCH',
        'X-Original-URI': '/admin',
        'X-API-Key': 'agent-provided',
      },
    });
    assert.equal(r1.status, 200);
    assert.equal(seenRequests[0].auth, `Bearer ${realSecret}`);
    assert.equal(seenRequests[0].accept, 'application/json');
    assert.equal(seenRequests[0].acceptEncoding, 'identity');
    assert.equal(seenRequests[0].override, '');
    for (const h of ['x-tenant-id', 'x-http-method', 'x-original-uri', 'x-api-key']) {
      assert.equal(seenRequests[0].headers[h], undefined);
    }
    assert.equal(r1.headers.get('cache-control'), 'no-store');
    assert.equal(r1.headers.get('x-arbitrary'), null);
    assert.equal(r1.headers.get('set-cookie'), null);
    assert.equal(r1.headers.get('x-echo-debug'), null);
    assert.equal(r1.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(r1.headers.get('retry-after'), '17');
    assert.equal(r1.headers.get('ratelimit'), '"ro";a=1;w=60;c=1');
    assert.equal(r1.headers.get('ratelimit-policy'), '"ro";q=5;w=60');
    assert.equal(r1.headers.get('ratelimit-partition'), null);
    const bodyText = await r1.text();
    assert.equal(bodyText.includes(realSecret), false);
    assert.ok(bodyText.includes('[REDACTED]'));
    assert.equal((r1.headers.get('x-echo-debug') || '').includes(realSecret), false);

    // 2. HEAD preserves upstream Content-Length (1234)
    const rHead = await rawHttpGet(addr.port, '/v1/agent/ro/orders', {}, 'HEAD');
    assert.equal(rHead.status, 200);
    assert.equal(rHead.headers['content-length'], '1234');

    // 3. Upstream gzipped response is decompressed, scrubbed, and content-encoding stripped (no client crash)
    const rGz = await fetch(`${proxyBase}/v1/agent/ro/gzipped`);
    assert.equal(rGz.status, 200);
    assert.equal(rGz.headers.get('content-encoding'), null);
    const gzJson = await rGz.json();
    assert.equal(gzJson.echo.includes(realSecret), false);
    assert.equal(gzJson.echo, '[REDACTED]');

    // 4. Non-text application/octet-stream response still scrubs literal raw secret bytes
    const rBin = await fetch(`${proxyBase}/v1/agent/ro/binary`);
    assert.equal(rBin.status, 200);
    const binBuf = Buffer.from(await rBin.arrayBuffer());
    assert.equal(binBuf.indexOf(Buffer.from(realSecret, 'utf8')), -1);
    assert.notEqual(binBuf.indexOf(Buffer.from('[REDACTED]', 'utf8')), -1);

    // 5. Oversized chunked response aborted during streaming with 413
    const rHuge = await fetch(`${proxyBase}/v1/agent/ro/huge`);
    assert.equal(rHuge.status, 413);
    assert.equal((await rHuge.json()).error_code, 'RESULT_TOO_LARGE');

    // 6. Encoded path traversals & origin escapes blocked with 403 and NEVER reach upstream
    const beforeCount = seenRequests.length;
    for (const evilPath of [
      '/v1/agent/ro/%2e%2e%2f%2e%2e%2fadmin',
      '/v1/agent/ro/%2e%2e%5c%2e%2e%5cadmin',
      '/v1/agent/ro/.%2e%2fadmin',
      '/v1/agent/ro/%252e%252e/%252e%252e/admin',
      '/v1/agent/ro/orders%00admin',
      '//evil.example.net/v1/agent/ro/orders',
    ]) {
      const rEvil = await rawHttpGet(addr.port, evilPath);
      assert.equal(rEvil.status, 403, `Expected 403 for ${evilPath}, got ${rEvil.status}`);
    }
    assert.equal(seenRequests.length, beforeCount, 'Blocked traversal requests must never reach upstream');

    // 7. Mutating POST blocked with 405 + Allow: GET, HEAD
    const rPost = await fetch(`${proxyBase}/v1/agent/ro/orders`, { method: 'POST' });
    assert.equal(rPost.status, 405);
    assert.equal(rPost.headers.get('allow'), 'GET, HEAD');

    // 8. Disallowed path prefix blocked with 403
    const rPrefix = await fetch(`${proxyBase}/v1/admin/keys`);
    assert.equal(rPrefix.status, 403);
    assert.equal((await rPrefix.json()).error_code, 'PATH_PREFIX_DENIED');

    // 9. Query-string credential blocked with 400
    const rQuery = await fetch(`${proxyBase}/v1/agent/ro/orders?api_key=leak`);
    assert.equal(rQuery.status, 400);
    assert.equal((await rQuery.json()).error_code, 'QUERY_TOKEN_FORBIDDEN');

    // 10. Upstream 302 redirect refused with 502 UPSTREAM_REDIRECT_BLOCKED
    const rRedir = await fetch(`${proxyBase}/v1/agent/ro/redirect`);
    assert.equal(rRedir.status, 502);
    assert.equal((await rRedir.json()).error_code, 'UPSTREAM_REDIRECT_BLOCKED');
  } finally {
    await proxy.close();
    if (typeof upstream.closeIdleConnections === 'function') upstream.closeIdleConnections();
    await new Promise((resolve) => upstream.close(resolve));
  }
});


test('proxy local listener and boundary validation plus broker deadline', async () => {
  const config = { targetOrigin: 'http://127.0.0.1:1', allowInsecureTargetLocalhost: true,
    getToken: () => new Promise(() => {}), timeoutMs: 40 };
  for (const overrides of [{ timeoutMs: 0 }, { timeoutMs: Infinity }, { timeoutMs: 120001 },
    { maxResponseBytes: 0 }, { maxResponseBytes: NaN }, { maxResponseBytes: 67108865 },
    { allowedPathPrefixes: ['/foo?x'] }, { allowedPathPrefixes: ['/foo/./'] }]) {
    assert.throws(() => createCredentialInjectingProxy({ ...config, ...overrides }), RangeError);
  }
  const proxy = createCredentialInjectingProxy(config);
  await assert.rejects(proxy.listen({ host: '0.0.0.0', port: 0 }), RangeError);
  const addr = await proxy.listen();
  try {
    assert.equal((await rawHttpGet(addr.port, '/v1/agent/ro/orders', { Host: 'external.example' })).status, 403);
    assert.equal((await rawHttpGet(addr.port, '/v1/agent/ro/orders', { Origin: 'https://external.example' })).status, 403);
    assert.equal((await rawHttpGet(addr.port, '/v1/agent/ro/orders', { 'Sec-Fetch-Site': 'cross-site' })).status, 403);
    const r = await rawHttpGet(addr.port, '/v1/agent/ro/orders');
    assert.equal(r.status, 504);
    assert.equal(JSON.parse(r.body).error_code, 'UPSTREAM_TIMEOUT');
  } finally { await proxy.close(); }
});

test('proxy refuses unsafe credentials, prefix sibling and reflects no rejected path', async () => {
  const short = createCredentialInjectingProxy({
    targetOrigin: 'http://127.0.0.1:1', allowInsecureTargetLocalhost: true,
    getToken: () => 'short', allowedPathPrefixes: ['/api/read'],
  });
  const addr = await short.listen();
  try {
    const sibling = await rawHttpGet(addr.port, '/api/readable/private-marker');
    assert.equal(sibling.status, 403);
    assert.equal(sibling.body.toString().includes('private-marker'), false);
    const valid = await rawHttpGet(addr.port, '/api/read/orders');
    assert.equal(valid.status, 503);
    assert.equal(JSON.parse(valid.body).error_code, 'CREDENTIAL_UNAVAILABLE');
  } finally { await short.close(); }
});


test('proxy caps response after redaction and strips unsafe rate metadata', async () => {
  const token = 'test1234';
  const upstream = http.createServer((req, res) => {
    res.writeHead(200, {
      'Content-Type': 'text/plain',
      'RateLimit': '"ro";a=1;w=60;pk=:dGVzdDEyMzQ=:',
      'RateLimit-Policy': '"ro";q=5;w=60;unknown=1',
      'Retry-After': 'invalid',
    });
    res.end(req.url.endsWith('/long') ? token.repeat(2) : 'ok');
  });
  await new Promise((resolve) => upstream.listen(0, '127.0.0.1', resolve));
  const proxy = createCredentialInjectingProxy({
    targetOrigin: `http://127.0.0.1:${upstream.address().port}`,
    allowInsecureTargetLocalhost: true, getToken: () => token, maxResponseBytes: 18,
  });
  const addr = await proxy.listen();
  try {
    const r = await rawHttpGet(addr.port, '/v1/agent/ro/long');
    assert.equal(r.status, 413);
    assert.equal(r.headers['cache-control'], 'no-store');
    const short = await rawHttpGet(addr.port, '/v1/agent/ro/short');
    assert.equal(short.status, 200);
    assert.equal(short.body.toString(), 'ok');
    for (const key of ['ratelimit', 'ratelimit-policy', 'retry-after']) {
      assert.equal(short.headers[key], undefined);
    }
  } finally {
    await proxy.close();
    upstream.closeIdleConnections();
    await new Promise((resolve) => upstream.close(resolve));
  }
});
