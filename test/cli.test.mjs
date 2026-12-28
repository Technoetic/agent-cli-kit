import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { executeCli } from '../bin/agent-cli-kit.mjs';
import { EXIT_CODES } from '../lib/errors.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const cliPath = path.join(root, 'bin/agent-cli-kit.mjs');

function runSubprocess(args, stdinText = undefined, env = process.env) {
  const res = spawnSync(process.execPath, [cliPath, ...args], {
    cwd: root,
    input: stdinText,
    env,
    encoding: 'utf8',
  });
  assert.equal(res.stdout.startsWith('\uFEFF'), false, 'stdout must not start with UTF-8 BOM');
  return { status: res.status, json: JSON.parse(res.stdout), stderr: res.stderr };
}

async function runInProcess(args, { stdinText = '', env = process.env } = {}) {
  let out = '';
  const status = await executeCli(args, {
    writeStdout: (chunk) => { out += chunk; },
    readStdin: () => stdinText,
    env,
  });
  assert.equal(out.startsWith('\uFEFF'), false, 'stdout must not start with UTF-8 BOM');
  return { status, json: JSON.parse(out) };
}

test('CLI real subprocess end-to-end: doctor, forbidden --api-key, --params-file (UTF-8 BOM), and audit exit codes', () => {
  const d = runSubprocess(['doctor']);
  assert.equal(d.status, EXIT_CODES.OK);
  assert.equal(d.json.zero_external_runtime_deps, true);
  assert.equal(d.json.controls_count, 42);

  const f = runSubprocess(['key', 'verify', '--api-key', 'agk_ro_live_secret']);
  assert.equal(f.status, EXIT_CODES.USAGE);
  assert.equal(f.json.error_code, 'FORBIDDEN_API_KEY_FLAG');

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agk-cli-e2e-'));
  try {
    const minted = runSubprocess(['key', 'mint', '--vendor', 'agk', '--env', 'live']);
    assert.equal(minted.status, EXIT_CODES.OK);
    assert.equal(minted.json.length, 70);

    // Real subprocess reading a Windows PowerShell 5.1 UTF-8 BOM --params-file
    const bomFile = path.join(tmpDir, 'params-bom.json');
    fs.writeFileSync(bomFile, `\uFEFF${JSON.stringify({ token: minted.json.token })}`, 'utf8');
    const bomVerify = runSubprocess(['key', 'verify', '--vendor', 'agk', '--params-file', bomFile]);
    assert.equal(bomVerify.status, EXIT_CODES.OK);
    assert.equal(bomVerify.json.db_queries, 0);
    assert.equal(bomVerify.json.key_id, minted.json.key_id);

    const good = runSubprocess(['audit', '--project', 'examples/good-service', '--fail-on-finding']);
    assert.equal(good.status, EXIT_CODES.OK);
    assert.equal(good.json.findings_count, 0);

    const bad = runSubprocess(['audit', '--project', 'examples/bad-service', '--fail-on-finding']);
    assert.equal(bad.status, EXIT_CODES.DATAERR);
    assert.ok(bad.json.findings_count >= 42);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('CLI command surface: schema, key, cursor, scrub, ratelimit, pg-sql, scaffold', async () => {
  const s = await runInProcess(['schema']);
  assert.equal(s.status, EXIT_CODES.OK);
  assert.ok(s.json.schemas['key mint']);
  assert.ok(s.json.schemas['pg-sql'].usage.includes('--tenant-column'));

  const minted = await runInProcess(['key', 'mint', '--vendor', 'agk', '--env', 'live']);
  assert.equal(minted.status, EXIT_CODES.OK);

  const verified = await runInProcess(['key', 'verify', '--vendor', 'agk', '--params-stdin'], {
    stdinText: JSON.stringify({ token: minted.json.token }),
  });
  assert.equal(verified.status, EXIT_CODES.OK);

  const badVerify = await runInProcess(['key', 'verify', '--vendor', 'agk', '--params-stdin'], {
    stdinText: JSON.stringify({
      token: `${minted.json.token.slice(0, -1)}${minted.json.token.endsWith('A') ? 'B' : 'A'}`,
    }),
  });
  assert.equal(badVerify.status, EXIT_CODES.DATAERR);
  assert.equal(badVerify.json.error_code, 'KEY_CHECKSUM');

  const gl = await runInProcess(['key', 'gitleaks', '--vendor', 'agk']);
  assert.equal(gl.status, EXIT_CODES.OK);
  assert.ok(gl.json.toml.includes('[[rules]]'));

  const keyHex = crypto.randomBytes(32).toString('hex');
  const signed = await runInProcess(['cursor', 'sign', '--params-stdin'], {
    stdinText: JSON.stringify({
      cursor_key_hex: keyHex,
      filters: { site: 'S1' },
      payload: {
        key_id: minted.json.key_id,
        route: '/v1/agent/ro/orders',
        last_sort_key: ['2026-12-27T00:00:00Z', '1'],
        snapshot_cutoff_utc: '2026-12-27T01:00:00Z',
      },
    }),
  });
  assert.equal(signed.status, EXIT_CODES.OK);

  const cVerify = await runInProcess(['cursor', 'verify', '--params-stdin'], {
    stdinText: JSON.stringify({
      cursor_key_hex: keyHex,
      cursor: signed.json.cursor,
      expected: {
        key_id: minted.json.key_id,
        route: '/v1/agent/ro/orders',
        filters: { site: 'S1' },
      },
    }),
  });
  assert.equal(cVerify.status, EXIT_CODES.OK);

  const sc = await runInProcess(['scrub', '--params-stdin'], {
    stdinText: JSON.stringify({ text: 'OK\u{E0049}\u202E\u200B' }),
  });
  assert.equal(sc.status, EXIT_CODES.OK);
  assert.equal(sc.json.stripped_invisible_chars, 3);

  const rl = await runInProcess(['ratelimit', 'build', '--quota', '60', '--remaining', '0', '--window', '60', '--cost', '1']);
  assert.equal(rl.status, EXIT_CODES.OK);
  assert.equal(rl.json.headers['Retry-After'], '60');
  assert.ok(rl.json.headers.RateLimit.includes(';a=0;w=60;c=1'));

  const pgA = await runInProcess(['pg-sql', '--track', 'a']);
  assert.equal(pgA.status, EXIT_CODES.OK);
  assert.equal(pgA.json.pool_startup_options.includes('temp_file_limit'), false);

  const pgB = await runInProcess(['pg-sql', '--track', 'b']);
  assert.equal(pgB.status, EXIT_CODES.OK);
  assert.ok(pgB.json.sql.includes('FORCE ROW LEVEL SECURITY'));

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agk-cli-scaf-'));
  try {
    const scaf = await runInProcess(['scaffold', '--out', tmpDir, '--vendor', 'agk', '--host', 'api.example.com']);
    assert.equal(scaf.status, EXIT_CODES.OK);
    const reaudit = await runInProcess(['audit', '--project', tmpDir, '--fail-on-finding']);
    assert.equal(reaudit.status, EXIT_CODES.OK);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('CLI strict error guards: unknown/short flags, trailing help args, cursor subcommand order, redaction on bad JSON, proxy loopback', async () => {
  const u = await runInProcess(['doctor', '--unknown-flag']);
  assert.equal(u.status, EXIT_CODES.USAGE);
  assert.equal(u.json.error_code, 'UNKNOWN_FLAG');

  const shortFlag = await runInProcess(['schema', '-x']);
  assert.equal(shortFlag.status, EXIT_CODES.USAGE);
  assert.equal(shortFlag.json.error_code, 'UNKNOWN_FLAG');

  const extraHelp = await runInProcess(['--help', 'extra']);
  assert.equal(extraHelp.status, EXIT_CODES.USAGE);
  assert.equal(extraHelp.json.error_code, 'EXTRA_ARG');

  const extraVer = await runInProcess(['--version', 'extra']);
  assert.equal(extraVer.status, EXIT_CODES.USAGE);
  assert.equal(extraVer.json.error_code, 'EXTRA_ARG');

  const bogusCursor = await runInProcess(['cursor', 'bogus']);
  assert.equal(bogusCursor.status, EXIT_CODES.USAGE);
  assert.equal(bogusCursor.json.error_code, 'UNKNOWN_SUBCOMMAND');

  const proxyEnv = { ...process.env, AGENT_CLI_KIT_PROXY_TOKEN: 'dummy-token' };
  const badBind = await runInProcess(
    ['proxy', '--target', 'https://api.example.com', '--allow-prefix', '/v1/ro/', '--listen', '0.0.0.0:8787'],
    { env: proxyEnv },
  );
  assert.equal(badBind.status, EXIT_CODES.USAGE);
  assert.equal(badBind.json.error_code, 'NON_LOOPBACK_LISTEN_FORBIDDEN');

  const emptyPort = await runInProcess(
    ['proxy', '--target', 'https://api.example.com', '--allow-prefix', '/v1/ro/', '--listen', '127.0.0.1:'],
    { env: proxyEnv },
  );
  assert.equal(emptyPort.status, EXIT_CODES.USAGE);
  assert.equal(emptyPort.json.error_code, 'INVALID_LISTEN_PORT');

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agk-cli-err-'));
  try {
    // Bad JSON in --params-file must NOT echo raw sensitive snippet
    const badJsonFile = path.join(tmpDir, 'bad.json');
    fs.writeFileSync(badJsonFile, '{"token":"SUPER_SECRET_NEVER_ECHO"', 'utf8');
    const badJsonRes = await runInProcess(['key', 'verify', '--params-file', badJsonFile]);
    assert.equal(badJsonRes.status, EXIT_CODES.DATAERR);
    assert.equal(badJsonRes.json.error_code, 'PARAMS_JSON_INVALID');
    assert.equal(badJsonRes.json.detail.includes('SUPER_SECRET_NEVER_ECHO'), false);

    // Passing both --params-file and --params-stdin fails with exit 64
    const bothSources = await runInProcess(['key', 'verify', '--params-file', badJsonFile, '--params-stdin'], { stdinText: '{}' });
    assert.equal(bothSources.status, EXIT_CODES.USAGE);
    assert.equal(bothSources.json.error_code, 'PARAMS_SOURCE_REQUIRED');

    // Missing file fails cleanly with exit 65
    const missing = await runInProcess(['key', 'verify', '--params-file', path.join(tmpDir, 'nope.json')]);
    assert.equal(missing.status, EXIT_CODES.DATAERR);
    assert.equal(missing.json.error_code, 'PARAMS_READ_FAILED');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
