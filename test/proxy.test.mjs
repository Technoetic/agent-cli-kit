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
      },
    });
    assert.equal(r1.status, 200);
    assert.equal(seenRequests[0].auth, `Bearer ${realSecret}`);
    assert.equal(seenRequests[0].accept, 'application/json');
    assert.equal(seenRequests[0].acceptEncoding, 'identity');
    assert.equal(seenRequests[0].override, '');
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
