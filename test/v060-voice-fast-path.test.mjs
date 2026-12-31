import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';
import {
  COMMAND_INDEX_CONTRACT,
  DEFAULT_VOICE_BUDGET_MS,
  VOICE_BRIEF_CONTRACT,
  VOICE_CONTRACT,
  VOICE_LIMITS,
  VOICE_SNAPSHOT_CONTRACT,
  buildCommandIndex,
  describeVoiceProfile,
  formatVoiceBrief,
  readFreshSnapshot,
  resolveCommandAlias,
  runWithBudget,
  validateCommandArgs,
  writeSnapshot,
} from '../lib/voice.mjs';
import { buildReadCommandIndex, describeReadCli, runReadCli } from '../lib/read-result.mjs';
import { executeCli } from '../bin/agent-cli-kit.mjs';
import { AUDIT_CONTROLS, auditProject } from '../lib/audit.mjs';
import { scaffoldAgentCliProject } from '../lib/scaffold.mjs';
import { EXIT_CODES } from '../lib/errors.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const RESOURCES = ['work-orders'];
const BASE = { endpoint: 'https://api.example.com/v1/agent/ro', resources: RESOURCES };
const T0 = 1_800_000_000_000;

function tempDir(prefix = 'agk-v060-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function jsonResponse(status, body, headers = {}) {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json', ...headers } });
}

function listPayload(items, { truncated = false, next_cursor = null } = {}) {
  return { items, truncated, next_cursor };
}

function sampleRow(i = 1) {
  return { id: `WO-DEMO-${String(i).padStart(2, '0')}`, site_code: 'S-DEMO', part_no: 'PART-DEMO', status: 'ready', good_qty: 10 * i, updated_at_utc: '2026-12-26T00:00:00Z' };
}

async function runRead(args, fetchImpl, extra = {}) {
  const res = await runReadCli({
    argv: args,
    ...BASE,
    fetchImpl,
    nowFn: extra.nowFn ?? (() => T0),
    ...extra,
  });
  return { exitCode: res.exitCode, stdout: res.stdout, json: JSON.parse(res.stdout), bytes: Buffer.byteLength(res.stdout, 'utf8') };
}

const SCHEMAS = {
  'key mint': { usage: 'agent-cli-kit key mint [--vendor agk] [--env live|test]', flags: ['--vendor', '--env'] },
  'key verify': { usage: 'agent-cli-kit key verify (--params-file <path> | --params-stdin) [--vendor agk] [--env live|test]', flags: ['--params-file', '--params-stdin', '--vendor', '--env'] },
  audit: { usage: 'agent-cli-kit audit --project <dir> [--format json|sarif] [--baseline <sarif-file>] [--fail-on-finding]', flags: ['--project', '--format', '--baseline', '--fail-on-finding'] },
  'pg-sql': { usage: 'agent-cli-kit pg-sql --track <a|b> [--schema app] [--columns c1,c2]', flags: ['--track', '--schema', '--columns'] },
  schema: { usage: 'agent-cli-kit schema [command] [--compact]', flags: ['--compact'] },
};

// --- command index & alias resolution --------------------------------------

test('buildCommandIndex produces a deterministic compact index with inferred flags', () => {
  const index = buildCommandIndex(SCHEMAS);
  assert.equal(index.contract, COMMAND_INDEX_CONTRACT);
  assert.deepEqual(index.commands.map((c) => c.command), ['audit', 'key mint', 'key verify', 'pg-sql', 'schema']);
  const bytes = Buffer.byteLength(JSON.stringify(index), 'utf8');
  assert.ok(bytes < 2048, `index should stay compact, got ${bytes} bytes`);
  assert.equal(JSON.stringify(buildCommandIndex(SCHEMAS)), JSON.stringify(index), 'build must be deterministic');
  const byName = Object.fromEntries(index.commands.map((c) => [c.command, c]));
  assert.deepEqual(byName.audit.required, ['--project']);
  assert.deepEqual(byName.audit.switches, ['--fail-on-finding']);
  assert.deepEqual(index.flag_specs['--format'], { type: 'enum', values: ['json', 'sarif'] });
  assert.deepEqual(index.flag_specs['--track'], { type: 'enum', values: ['a', 'b'] });
  assert.deepEqual(index.flag_specs['--columns'], { type: 'list' });
  assert.equal(byName.audit.flags, undefined, 'identical flag specs are hoisted out of each command');
  assert.deepEqual(buildCommandIndex(index), index, 'index rebuild round-trips');
  assert.deepEqual(byName['key verify'].one_of, [['--params-file', '--params-stdin']]);
  assert.deepEqual(byName.schema.positionals, { min: 0, max: 1 });
  assert.deepEqual(byName.schema.switches, ['--compact']);
  assert.equal(byName.audit.example, 'audit --project <dir>');
});

test('buildCommandIndex accepts an explicit command array with aliases and validates limits', () => {
  const index = buildCommandIndex([
    {
      command: 'work-orders list',
      aliases: ['orders', 'orders ls'],
      optional: ['--fields', '--size'],
      switches: ['--summary'],
      flags: { '--size': { type: 'int', min: 1, max: 100 }, '--fields': { type: 'list', allowed: ['id', 'status'] } },
      example: 'work-orders list --fields id,status --size 50',
    },
  ]);
  assert.deepEqual(index.aliases, { orders: 'work-orders list', 'orders ls': 'work-orders list' });
  assert.ok(index.commands[0].optional.includes('--fields'));
  assert.deepEqual(index.flag_specs['--size'], { type: 'int', min: 1, max: 100 });
  // Conflicting specs for the same flag stay per-command instead of being hoisted.
  const conflicting = buildCommandIndex([
    { command: 'a list', optional: ['--size'], flags: { '--size': { type: 'int', min: 1, max: 10 } } },
    { command: 'b list', optional: ['--size'], flags: { '--size': { type: 'int', min: 1, max: 100 } } },
  ]);
  assert.equal(conflicting.flag_specs, undefined);
  assert.deepEqual(conflicting.commands.find((c) => c.command === 'b list').flags['--size'], { type: 'int', min: 1, max: 100 });
  assert.equal(validateCommandArgs(conflicting, 'a list', ['--size', '50']).errorCode, 'INVALID_FLAG_VALUE');
  assert.equal(validateCommandArgs(conflicting, 'b list', ['--size', '50']).ok, true);
  assert.throws(() => buildCommandIndex([{ command: '' }]), RangeError);
  assert.throws(() => buildCommandIndex(42), TypeError);
});

test('resolveCommandAlias matches exact, alias, normalized, tokens, and typos with 0 RTT', () => {
  const index = buildCommandIndex([
    { command: 'work-orders list', aliases: ['orders', 'orders ls'], example: 'work-orders list --fields id,status --size 50' },
    { command: 'work-orders get', positionals: { min: 1, max: 1 } },
    { command: 'key mint' },
    { command: 'key verify' },
    { command: 'pg-sql', optional: ['--track'] },
    { command: 'schema' },
  ]);
  const exact = resolveCommandAlias(index, 'key mint');
  assert.equal(exact.matched, true);
  assert.equal(exact.command, 'key mint');
  assert.equal(exact.match, 'exact');
  const alias = resolveCommandAlias(index, 'orders');
  assert.equal(alias.command, 'work-orders list');
  assert.equal(alias.match, 'alias');
  const normalized = resolveCommandAlias(index, 'pg sql');
  assert.equal(normalized.command, 'pg-sql');
  assert.equal(normalized.match, 'normalized');
  const tokens = resolveCommandAlias(index, 'orders list');
  assert.equal(tokens.command, 'work-orders list');
  assert.equal(tokens.match, 'tokens');
  const permuted = resolveCommandAlias(index, 'list work orders');
  assert.equal(permuted.command, 'work-orders list');
  assert.equal(permuted.match, 'tokens');
  const typo = resolveCommandAlias(index, 'key mnt');
  assert.equal(typo.command, 'key mint');
  assert.equal(typo.match, 'typo');
  const transposed = resolveCommandAlias(index, 'shema');
  assert.equal(transposed.command, 'schema');
  assert.equal(transposed.match, 'typo');
  // Trailing flags are ignored during command resolution.
  const withFlags = resolveCommandAlias(index, 'work-orders list --fields id,status --size 50');
  assert.equal(withFlags.command, 'work-orders list');
  const ambiguous = resolveCommandAlias(index, 'key');
  assert.equal(ambiguous.matched, false);
  assert.equal(ambiguous.reason, 'ambiguous');
  assert.ok(ambiguous.candidates.length >= 2);
  assert.ok(ambiguous.suggestion);
  const miss = resolveCommandAlias(index, 'completely unknown');
  assert.equal(miss.matched, false);
  assert.equal(miss.reason, 'no_match');
  assert.equal(miss.suggestion, null);
  // Near misses still get a low-confidence suggestion from shared/prefix tokens.
  const near = resolveCommandAlias(index, 'key mint verify extra');
  assert.equal(near.matched, false);
  assert.ok(near.suggestion === 'key mint' || near.suggestion === 'key verify');
  const partial = resolveCommandAlias(index, 'orders export');
  assert.equal(partial.matched, false);
  assert.equal(partial.suggestion, 'work-orders list');
  const kitIndex = buildCommandIndex(SCHEMAS);
  const keyVerifyNear = resolveCommandAlias(kitIndex, 'key verification');
  assert.equal(keyVerifyNear.matched, false);
  assert.equal(keyVerifyNear.suggestion, 'key verify');
  const empty = resolveCommandAlias(index, '   ');
  assert.equal(empty.matched, false);
  assert.equal(empty.reason, 'empty_query');
  // Extra unknown tokens never match a shorter command.
  const extra = resolveCommandAlias(index, 'schema extra words');
  assert.equal(extra.matched, false);
});

// --- local preflight validation ---------------------------------------------

test('validateCommandArgs accepts valid argv locally and returns structured fix hints on errors', () => {
  const index = buildReadCommandIndex(RESOURCES);
  const ok = validateCommandArgs(index, 'work-orders list', ['--fields', 'id,status', '--size', '50', '--summary']);
  assert.equal(ok.ok, true);
  assert.equal(ok.command, 'work-orders list');
  assert.equal(ok.network_calls, 0);
  assert.equal(ok.local, true);
  assert.deepEqual(ok.flags, { '--fields': 'id,status', '--size': '50', '--summary': true });
  const aliasOk = validateCommandArgs(index, 'work-orders', ['--fields', 'id,status']);
  assert.equal(aliasOk.ok, true);
  assert.equal(aliasOk.matched_as, 'work-orders');
  assert.equal(aliasOk.match, 'alias');

  const unknownCommand = validateCommandArgs(index, 'bogus command', []);
  assert.equal(unknownCommand.ok, false);
  assert.equal(unknownCommand.errorCode, 'UNKNOWN_COMMAND');
  assert.ok(unknownCommand.expectedCommands.includes('work-orders list'));

  const unknownFlag = validateCommandArgs(index, 'work-orders list', ['--filds', 'id']);
  assert.equal(unknownFlag.ok, false);
  assert.equal(unknownFlag.errorCode, 'UNKNOWN_FLAG');
  assert.equal(unknownFlag.suggestion.flag, '--fields');
  assert.ok(unknownFlag.expectedFlags.includes('--fields'));
  assert.deepEqual(unknownFlag.unknownFlags, ['--filds']);

  const missingRequired = validateCommandArgs(buildCommandIndex(SCHEMAS), 'audit', ['--format', 'json']);
  assert.equal(missingRequired.ok, false);
  assert.equal(missingRequired.errorCode, 'MISSING_REQUIRED_FLAG');
  assert.deepEqual(missingRequired.missingFlags, ['--project']);
  assert.ok(missingRequired.expectedFlags.includes('--project'));
  assert.equal(missingRequired.suggestion.example, 'audit --project <dir>');

  const missingOneOf = validateCommandArgs(buildCommandIndex(SCHEMAS), 'key verify', ['--vendor', 'agk']);
  assert.equal(missingOneOf.errorCode, 'MISSING_REQUIRED_FLAG');
  assert.deepEqual(missingOneOf.expectedOneOf, [['--params-file', '--params-stdin']]);

  const badEnum = validateCommandArgs(index, 'work-orders list', ['--format', 'xml']);
  assert.equal(badEnum.errorCode, 'INVALID_FLAG_VALUE');
  assert.deepEqual(badEnum.suggestion.expected.values, ['json', 'ndjson']);
  assert.equal(badEnum.suggestion.flag, '--format');

  for (const [flag, value] of [['--size', '0'], ['--size', 'abc'], ['--page-size', '101'], ['--from', '2026-13-40'], ['--fields', 'id,bogus'], ['--voice-max-bytes', '10']]) {
    const res = validateCommandArgs(index, 'work-orders list', [flag, value]);
    assert.equal(res.ok, false, `${flag} ${value}`);
    assert.equal(res.errorCode, 'INVALID_FLAG_VALUE', `${flag} ${value}`);
  }
  const switchValue = validateCommandArgs(index, 'work-orders list', ['--summary=1']);
  assert.equal(switchValue.errorCode, 'INVALID_FLAG_VALUE');
  const missingValue = validateCommandArgs(index, 'work-orders list', ['--fields']);
  assert.equal(missingValue.errorCode, 'INVALID_FLAG_VALUE');
  assert.match(missingValue.message, /missing value/);

  const dup = validateCommandArgs(index, 'work-orders list', ['--size', '10', '--size', '20']);
  assert.equal(dup.errorCode, 'DUPLICATE_FLAG');

  const noPositional = validateCommandArgs(index, 'work-orders get', []);
  assert.equal(noPositional.errorCode, 'MISSING_POSITIONAL_ARG');
  const getOk = validateCommandArgs(index, 'work-orders get', ['WO-DEMO-01', '--fields', 'id,status']);
  assert.equal(getOk.ok, true);
  assert.deepEqual(getOk.positionals, ['WO-DEMO-01']);
  const tooMany = validateCommandArgs(index, 'work-orders get', ['A', 'B']);
  assert.equal(tooMany.errorCode, 'UNEXPECTED_ARG');
  const inline = validateCommandArgs(index, 'work-orders list', ['--size=25']);
  assert.equal(inline.ok, true);
  assert.equal(inline.flags['--size'], '25');
});

// --- voice brief ------------------------------------------------------------

test('formatVoiceBrief emits tiny single-line briefs for list, overview, single and error shapes', () => {
  const list = formatVoiceBrief(listPayload([sampleRow(1)], { truncated: true, next_cursor: 'a.b' }), { resource: 'work-orders', action: 'list' });
  assert.equal(list.contract, VOICE_BRIEF_CONTRACT);
  assert.equal(list.ok, true);
  assert.equal(list.status, 'ok');
  assert.equal(list.stale, false);
  assert.equal(list.ageSec, 0);
  assert.equal(list.truncated, true);
  assert.match(list.headline, /work-orders list: 1 item, more available/);
  assert.ok(list.metrics.some((m) => m.name === 'count' && m.value === 1));
  assert.ok(list.metrics.length <= VOICE_LIMITS.maxMetrics);
  assert.ok(Buffer.byteLength(JSON.stringify(list), 'utf8') <= 512);

  const empty = formatVoiceBrief(listPayload([]), { resource: 'work-orders', action: 'list' });
  assert.equal(empty.status, 'empty');
  assert.equal(empty.truncated, false);
  assert.match(empty.headline, /no items/);

  const overview = formatVoiceBrief({
    groups: [{ group: 'DEMO-001' }, { group: 'DEMO-002' }],
    totals: { count: 19, remaining: 7, negative: -2, stale_base: true, extra_one: 1, extra_two: 2 },
    alerts: [{ code: 'LOW' }],
    asOf: '2026-12-26',
    truncated: false,
  }, { resource: 'work-orders', action: 'overview' });
  assert.equal(overview.status, 'ok');
  assert.match(overview.headline, /2 groups/);
  assert.equal(overview.asOf, '2026-12-26');
  assert.ok(overview.metrics.length <= VOICE_LIMITS.maxMetrics);

  const single = formatVoiceBrief({ data: sampleRow(2) }, { resource: 'work-orders', action: 'get', id: 'WO-DEMO-02' });
  assert.equal(single.status, 'ok');
  assert.match(single.headline, /work-orders get WO-DEMO-02:/);
  assert.ok(single.metrics.some((m) => m.name === 'status' && m.value === 'ready'));

  const stale = formatVoiceBrief(listPayload([sampleRow(1)]), {
    resource: 'work-orders', action: 'list', stale: true, ageSec: 42, reason: 'deadline_exceeded', refreshRecommended: true,
  });
  assert.equal(stale.stale, true);
  assert.equal(stale.status, 'stale');
  assert.equal(stale.ageSec, 42);
  assert.equal(stale.reason, 'deadline_exceeded');
  assert.equal(stale.refreshRecommended, true);
  assert.match(stale.text, /cached, 42 sec old/);
  assert.ok(Buffer.byteLength(JSON.stringify(stale), 'utf8') <= 512);

  const timeout = formatVoiceBrief(null, { resource: 'work-orders', action: 'list', ok: false, status: 'timeout', reason: 'DEADLINE_EXCEEDED', headline: 'work-orders list: Deadline exceeded' });
  assert.equal(timeout.ok, false);
  assert.equal(timeout.status, 'timeout');
  assert.equal(timeout.reason, 'DEADLINE_EXCEEDED');
  assert.equal(timeout.headline, 'work-orders list: Deadline exceeded');
});

test('formatVoiceBrief respects byte caps honestly and scrubs untrusted strings', () => {
  const many = Object.fromEntries(Array.from({ length: 20 }, (_, i) => [`field_${i}`, 'x'.repeat(60)]));
  const capped = formatVoiceBrief({ items: [{ ...many }], truncated: false, next_cursor: null }, { resource: 'work-orders', action: 'list', maxBytes: 256 });
  const cappedBytes = Buffer.byteLength(JSON.stringify(capped), 'utf8');
  assert.ok(cappedBytes <= 256, `expected <=256, got ${cappedBytes}`);
  assert.equal(capped.truncated, true);
  assert.ok(capped.headline.length > 0);

  const longHeadline = formatVoiceBrief(listPayload([]), { resource: 'work-orders', action: 'summary', maxBytes: 256, headline: 'A'.repeat(400) });
  assert.ok(Buffer.byteLength(JSON.stringify(longHeadline), 'utf8') <= 256);
  assert.equal(longHeadline.truncated, true);
  assert.match(longHeadline.headline, /…$/);

  const untouched = formatVoiceBrief(listPayload([sampleRow(1)]), { resource: 'work-orders', action: 'list', maxBytes: 512 });
  assert.equal(untouched.truncated, false);

  // Invisible bidi controls are stripped and bearer/query secrets redacted before speech.
  const hostile = formatVoiceBrief({
    items: [{ id: 'WO\u202e-1', note: 'Bearer abcdefghijklmnopqrstuvwxyz', link: 'https://x.invalid/?token=supersecretvalue' }],
    truncated: false,
    next_cursor: null,
  }, { resource: 'work-orders', action: 'list' });
  const serialized = JSON.stringify(hostile);
  assert.equal(serialized.includes('\u202e'), false);
  assert.equal(serialized.includes('abcdefghijklmnopqrstuvwxyz'), false);
  assert.equal(serialized.includes('supersecretvalue'), false);
  assert.match(serialized, /\[REDACTED\]/);
  // Cheap numeric bounds are clamped into the supported range.
  assert.ok(Buffer.byteLength(JSON.stringify(formatVoiceBrief(listPayload([]), { maxBytes: 1 })), 'utf8') <= VOICE_LIMITS.briefBytes.min);
});

// --- hard-deadline budget ---------------------------------------------------

test('runWithBudget returns fast results, aborts on deadline, and falls back to a usable snapshot', async () => {
  const fast = await runWithBudget(async ({ signal, deadlineAt }) => {
    assert.ok(signal instanceof AbortSignal);
    assert.equal(typeof deadlineAt, 'number');
    return 'value';
  }, { budgetMs: 500 });
  assert.deepEqual({ ok: fast.ok, reason: fast.reason, value: fast.value, stale: fast.stale }, { ok: true, reason: 'ok', value: 'value', stale: false });

  // Task that ignores the abort signal must still return at the hard deadline.
  const started = performance.now();
  const ignored = await runWithBudget(() => new Promise(() => {}), { budgetMs: 40 });
  const elapsed = performance.now() - started;
  assert.equal(ignored.ok, false);
  assert.equal(ignored.reason, 'deadline_exceeded');
  assert.equal(ignored.errorCode, 'DEADLINE_EXCEEDED');
  assert.equal(ignored.snapshotState, 'missing');
  assert.ok(elapsed >= 30 && elapsed < 800, `expected ~40ms deadline, took ${elapsed}`);

  // Task that honors the signal observes the abort.
  let aborted = false;
  const cooperates = await runWithBudget(({ signal }) => new Promise((_, reject) => {
    signal.addEventListener('abort', () => { aborted = true; reject(Object.assign(new Error('aborted'), { name: 'AbortError' })); }, { once: true });
  }), { budgetMs: 30 });
  assert.equal(cooperates.ok, false);
  assert.equal(cooperates.reason, 'deadline_exceeded');
  assert.equal(aborted, true);

  const payload = listPayload([sampleRow(1)]);
  const fallback = await runWithBudget(() => new Promise(() => {}), {
    budgetMs: 25, snapshot: { state: 'stale', ageSec: 120, payload },
  });
  assert.equal(fallback.ok, true);
  assert.equal(fallback.reason, 'deadline_exceeded');
  assert.equal(fallback.stale, true);
  assert.equal(fallback.ageSec, 120);
  assert.equal(fallback.refreshRecommended, true);
  assert.equal(fallback.snapshotState, 'stale');
  assert.deepEqual(fallback.value, payload);

  const freshSnapshotFn = await runWithBudget(() => new Promise(() => {}), {
    budgetMs: 20, snapshot: () => ({ state: 'fresh', ageSec: 0, payload }),
  });
  assert.equal(freshSnapshotFn.ok, true);
  assert.equal(freshSnapshotFn.stale, true);
  assert.equal(freshSnapshotFn.snapshotState, 'fresh');

  const tooOld = await runWithBudget(() => new Promise(() => {}), {
    budgetMs: 20, maxStaleSec: 60, snapshot: { state: 'stale', ageSec: 120, payload },
  });
  assert.equal(tooOld.ok, false);
  assert.equal(tooOld.reason, 'deadline_exceeded');
  const expired = await runWithBudget(() => new Promise(() => {}), {
    budgetMs: 20, snapshot: { state: 'expired', ageSec: 4000, payload },
  });
  assert.equal(expired.ok, false);
  assert.equal(expired.snapshotState, 'expired');

  const failed = await runWithBudget(async () => { throw new Error('boom'); }, { budgetMs: 200 });
  assert.equal(failed.ok, false);
  assert.equal(failed.reason, 'error');
  assert.equal(failed.error.message, 'boom');

  await assert.rejects(() => runWithBudget(async () => {}, { budgetMs: 0 }), RangeError);
  await assert.rejects(() => runWithBudget(async () => {}, { budgetMs: 60001 }), RangeError);
  await assert.rejects(() => runWithBudget(async () => {}, { budgetMs: 1.5 }), RangeError);
  await assert.rejects(() => runWithBudget('nope', { budgetMs: 100 }), TypeError);
});

// --- bounded snapshot cache --------------------------------------------------

test('writeSnapshot/readFreshSnapshot are bounded, atomic, 0600 on POSIX and report honest states', () => {
  const dir = tempDir();
  try {
    const file = path.join(dir, 'voice-snapshot.json');
    const payload = listPayload([sampleRow(1)]);
    const written = writeSnapshot(file, payload, { nowMs: () => T0, request: 'https://api.example.com/v1/agent/ro/work-orders?page_size=25' });
    assert.equal(written.ok, true);
    assert.equal(written.bytes, fs.statSync(file).size);
    assert.deepEqual(fs.readdirSync(dir), ['voice-snapshot.json'], 'no temp file may remain');
    if (process.platform !== 'win32') assert.equal(fs.statSync(file).mode & 0o777, 0o600);
    const stored = JSON.parse(fs.readFileSync(file, 'utf8'));
    assert.equal(stored.contract, VOICE_SNAPSHOT_CONTRACT);
    assert.equal(stored.storedAtMs, T0);

    const fresh = readFreshSnapshot(file, { nowMs: () => T0 + 5_000 });
    assert.equal(fresh.state, 'fresh');
    assert.equal(fresh.ageSec, 5);
    assert.equal(fresh.request, 'https://api.example.com/v1/agent/ro/work-orders?page_size=25');
    assert.deepEqual(fresh.payload, payload);
    assert.equal(readFreshSnapshot(file, { nowMs: () => T0 + 60_000 }).state, 'fresh');
    const stale = readFreshSnapshot(file, { nowMs: () => T0 + 61_000 });
    assert.equal(stale.state, 'stale');
    assert.equal(stale.ageSec, 61);
    const expired = readFreshSnapshot(file, { nowMs: () => T0 + 3_601_000 });
    assert.equal(expired.state, 'expired');
    assert.equal(readFreshSnapshot(file, { nowMs: () => T0 + 10_000, maxStaleSec: 5 }).state, 'expired');
    // Clock skew backwards must not produce a negative age.
    assert.equal(readFreshSnapshot(file, { nowMs: () => T0 - 5_000 }).ageSec, 0);

    // Atomic replace: second write wins and leaves a single file.
    writeSnapshot(file, { items: [], truncated: false, next_cursor: null }, { nowMs: () => T0 + 1_000 });
    assert.deepEqual(readFreshSnapshot(file, { nowMs: () => T0 + 1_000 }).payload, { items: [], truncated: false, next_cursor: null });
    assert.deepEqual(fs.readdirSync(dir), ['voice-snapshot.json']);

    assert.equal(readFreshSnapshot(path.join(dir, 'missing.json'), { nowMs: () => T0 }).state, 'missing');
    assert.equal(readFreshSnapshot(path.join(dir, 'missing.json'), { nowMs: () => T0 }).reason, 'not_found');

    const broken = path.join(dir, 'broken.json');
    fs.writeFileSync(broken, '{not json', 'utf8');
    assert.equal(readFreshSnapshot(broken, { nowMs: () => T0 }).state, 'missing');
    assert.equal(readFreshSnapshot(broken, { nowMs: () => T0 }).reason, 'invalid_json');

    const wrongShape = path.join(dir, 'wrong.json');
    fs.writeFileSync(wrongShape, JSON.stringify({ contract: 'other', payload: {} }), 'utf8');
    assert.equal(readFreshSnapshot(wrongShape, { nowMs: () => T0 }).reason, 'invalid_shape');

    const big = path.join(dir, 'big.json');
    fs.writeFileSync(big, 'x'.repeat(4096), 'utf8');
    const tooLarge = readFreshSnapshot(big, { nowMs: () => T0, maxBytes: 1024 });
    assert.equal(tooLarge.state, 'missing');
    assert.equal(tooLarge.reason, 'too_large');

    assert.throws(() => writeSnapshot(file, payload, { nowMs: () => T0, maxBytes: 10 }), RangeError);
    assert.throws(() => writeSnapshot('', payload), RangeError);
    assert.throws(() => readFreshSnapshot(file, { nowMs: () => T0, freshSec: -1 }), RangeError);
    assert.throws(() => readFreshSnapshot(file, { nowMs: () => T0, maxBytes: 0 }), RangeError);
    assert.throws(() => writeSnapshot(file, null), TypeError);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// --- contract profile -------------------------------------------------------

test('describeVoiceProfile states the end-to-end 1s limit honestly and declares CLI budgets', () => {
  const profile = describeVoiceProfile();
  assert.equal(profile.contract, VOICE_CONTRACT);
  assert.equal(profile.end_to_end_1s_guaranteed, false);
  assert.match(profile.statement, /NOT guaranteed/);
  assert.equal(profile.budget_ms.default, DEFAULT_VOICE_BUDGET_MS);
  assert.equal(profile.budget_ms.default, 500);
  assert.equal(profile.local_targets_ms.preflight_validation, 5);
  assert.equal(profile.local_targets_ms.cli_io, 5);
  const external = profile.stages.filter((s) => s.layer === 'external').map((s) => s.stage);
  assert.deepEqual(external, ['upstream_network_db', 'llm', 'tts']);
  for (const stage of profile.stages.filter((s) => s.layer === 'external')) assert.equal(stage.controlled, 'none');
  assert.deepEqual(profile.snapshot.states, ['fresh', 'stale', 'missing', 'expired']);
  assert.ok(profile.brief.fields.includes('ageSec') && profile.brief.fields.includes('stale') && profile.brief.fields.includes('truncated'));
  assert.equal(JSON.parse(JSON.stringify(profile)).contract, VOICE_CONTRACT);
});

// --- read-result integration (all opt-in) -----------------------------------

test('read-result --voice emits a <=512 byte brief and default output stays byte-compatible', async () => {
  const fetchImpl = async () => jsonResponse(200, listPayload([sampleRow(1), sampleRow(2)], { truncated: true, next_cursor: 'aaa.bbb' }));
  const plain = await runRead(['work-orders', 'list'], fetchImpl);
  assert.equal(plain.exitCode, 0);
  assert.deepEqual(Object.keys(plain.json).sort(), ['count', 'items', 'next_cursor', 'ok', 'truncated']);
  assert.equal(plain.json.contract, undefined);

  const voice = await runRead(['work-orders', 'list', '--voice'], fetchImpl);
  assert.equal(voice.exitCode, 0);
  assert.equal(voice.stdout.trimEnd().includes('\n'), false, 'voice output is one line');
  assert.ok(voice.bytes <= 512, `voice brief must be <=512 bytes, got ${voice.bytes}`);
  assert.equal(voice.json.contract, VOICE_BRIEF_CONTRACT);
  assert.equal(voice.json.ok, true);
  assert.equal(voice.json.status, 'ok');
  assert.equal(voice.json.stale, false);
  assert.equal(voice.json.ageSec, 0);
  assert.equal(voice.json.truncated, true);
  assert.equal(voice.json.items, undefined);
  assert.match(voice.json.headline, /work-orders list: 2 items, more available/);
  assert.ok(voice.json.metrics.some((m) => m.name === 'count' && m.value === 2));

  const emptyVoice = await runRead(['work-orders', 'list', '--voice'], async () => jsonResponse(200, listPayload([])));
  assert.equal(emptyVoice.exitCode, 0);
  assert.equal(emptyVoice.json.status, 'empty');
  assert.match(emptyVoice.json.headline, /no items/);

  const getVoice = await runRead(['work-orders', 'get', 'WO-DEMO-01', '--voice'], async () => jsonResponse(200, { data: sampleRow(1) }));
  assert.equal(getVoice.exitCode, 0);
  assert.match(getVoice.json.headline, /work-orders get WO-DEMO-01:/);
  assert.ok(getVoice.bytes <= 512);

  const summaryVoice = await runRead(['work-orders', 'summary', '--voice'], async () => jsonResponse(200, { data: { total: 19, ready: 12, pending: 7 } }));
  assert.equal(summaryVoice.exitCode, 0);
  assert.equal(summaryVoice.json.status, 'ok');
  assert.ok(summaryVoice.json.metrics.some((m) => m.name === 'total' && m.value === 19));

  // Upstream failure keeps the sysexits code and returns a brief instead of a long problem body.
  const failed = await runRead(['work-orders', 'list', '--voice'], async () => jsonResponse(404, { title: 'Not found' }));
  assert.equal(failed.exitCode, EXIT_CODES.DATAERR);
  assert.equal(failed.json.ok, false);
  assert.equal(failed.json.status, 'error');
  assert.equal(failed.json.reason, 'HTTP_404');
  assert.ok(failed.bytes <= 512);

  // Requested small caps are honored.
  const capped = await runRead(
    ['work-orders', 'list', '--voice', '--voice-max-bytes', '256'],
    async () => jsonResponse(200, listPayload([{ ...sampleRow(1), status: 'x'.repeat(120), part_no: 'y'.repeat(120) }])),
  );
  assert.equal(capped.exitCode, 0);
  assert.ok(capped.bytes <= 256, `expected <=256 bytes, got ${capped.bytes}`);
});

test('read-result --budget-ms enforces a hard deadline and exits 75 DEADLINE_EXCEEDED without a snapshot', async () => {
  const hanging = (url, opts) => new Promise((_, reject) => {
    opts?.signal?.addEventListener('abort', () => reject(Object.assign(new Error('aborted'), { name: 'AbortError' })), { once: true });
  });
  const started = performance.now();
  const timedOut = await runRead(['work-orders', 'list', '--budget-ms', '60'], hanging);
  const elapsed = performance.now() - started;
  assert.equal(timedOut.exitCode, EXIT_CODES.TEMPFAIL);
  assert.equal(timedOut.json.error_code, 'DEADLINE_EXCEEDED');
  assert.equal(timedOut.json.reason, 'deadline_exceeded');
  assert.equal(timedOut.json.budget_ms, 60);
  assert.equal(timedOut.json.snapshot_state, 'missing');
  assert.equal(timedOut.json.retryable, true);
  assert.ok(elapsed < 800, `deadline must hold, took ${elapsed}`);

  const ignoredSignal = await runRead(['work-orders', 'list', '--budget-ms', '40'], () => new Promise(() => {}));
  assert.equal(ignoredSignal.exitCode, EXIT_CODES.TEMPFAIL);
  assert.equal(ignoredSignal.json.reason, 'deadline_exceeded');

  const voiceTimeout = await runRead(['work-orders', 'list', '--voice', '--budget-ms', '50'], () => new Promise(() => {}));
  assert.equal(voiceTimeout.exitCode, EXIT_CODES.TEMPFAIL);
  assert.equal(voiceTimeout.json.ok, false);
  assert.equal(voiceTimeout.json.status, 'timeout');
  assert.equal(voiceTimeout.json.reason, 'DEADLINE_EXCEEDED');
  assert.ok(voiceTimeout.bytes <= 512);

  // --voice without --budget-ms applies the 500 ms default budget.
  const defaultBudget = await runRead(['work-orders', 'list', '--voice'], () => new Promise(() => {}));
  assert.equal(defaultBudget.exitCode, EXIT_CODES.TEMPFAIL);
  assert.equal(defaultBudget.json.reason, 'DEADLINE_EXCEEDED');
  const defaultProblem = await runRead(['work-orders', 'list', '--budget-ms', '5'], () => new Promise(() => {}));
  assert.equal(defaultProblem.json.budget_ms, 5);
});

test('stale-while-revalidate: snapshot written on success, returned with stale/ageSec on deadline', async () => {
  const dir = tempDir();
  try {
    const snap = path.join(dir, 'snap.json');
    const fetchOk = async () => jsonResponse(200, listPayload([sampleRow(1)], { truncated: true, next_cursor: 'aaa.bbb' }));

    // 1) First call succeeds and warms the snapshot.
    const warm = await runRead(['work-orders', 'list', '--voice', '--snapshot-file', snap, '--budget-ms', '500'], fetchOk, { nowFn: () => T0 });
    assert.equal(warm.exitCode, 0);
    assert.equal(warm.json.stale, false);
    assert.equal(fs.existsSync(snap), true);
    if (process.platform !== 'win32') assert.equal(fs.statSync(snap).mode & 0o777, 0o600);

    // Non-voice JSON mode reports snapshotWritten.
    const warmJson = await runRead(['work-orders', 'list', '--snapshot-file', snap], fetchOk, { nowFn: () => T0 });
    assert.equal(warmJson.exitCode, 0);
    assert.equal(warmJson.json.snapshotWritten, true);
    assert.equal(warmJson.json.contract, 'agent-cli-kit/read-result/v3');

    // 2) Slow upstream at T0+42s: voice brief is served from the snapshot immediately.
    const hanging = () => new Promise(() => {});
    const started = performance.now();
    const staleVoice = await runRead(
      ['work-orders', 'list', '--voice', '--snapshot-file', snap, '--budget-ms', '60'],
      hanging,
      { nowFn: () => T0 + 42_000 },
    );
    const elapsed = performance.now() - started;
    assert.equal(staleVoice.exitCode, 0);
    assert.ok(elapsed < 800, `stale fallback must return at the deadline, took ${elapsed}`);
    assert.equal(staleVoice.json.ok, true);
    assert.equal(staleVoice.json.stale, true);
    assert.equal(staleVoice.json.status, 'stale');
    assert.equal(staleVoice.json.ageSec, 42);
    assert.equal(staleVoice.json.refreshRecommended, true);
    assert.equal(staleVoice.json.reason, 'deadline_exceeded');
    assert.match(staleVoice.json.headline, /work-orders list: 1 item, more available/);
    assert.match(staleVoice.json.text, /cached, 42 sec old/);
    assert.ok(staleVoice.bytes <= 512);

    // 3) JSON mode stale fallback carries stale metadata on the v3 contract.
    const staleJson = await runRead(
      ['work-orders', 'list', '--snapshot-file', snap, '--budget-ms', '60', '--telemetry'],
      hanging,
      { nowFn: () => T0 + 42_000 },
    );
    assert.equal(staleJson.exitCode, 0);
    assert.equal(staleJson.json.contract, 'agent-cli-kit/read-result/v3');
    assert.equal(staleJson.json.stale, true);
    assert.equal(staleJson.json.ageSec, 42);
    assert.equal(staleJson.json.refreshRecommended, true);
    assert.equal(staleJson.json.reason, 'deadline_exceeded');
    // The snapshot itself is still within freshSec (60s) at +42s, while `stale: true` marks fallback use.
    assert.equal(staleJson.json.snapshotState, 'fresh');
    assert.equal(staleJson.json.items.length, 1);
    assert.equal(staleJson.json.calls, 1);
    assert.ok(staleJson.json.latencyMs >= 0);

    // 4) Expired snapshot (--max-stale-sec 5 at +42s) is never used.
    const expired = await runRead(
      ['work-orders', 'list', '--voice', '--snapshot-file', snap, '--budget-ms', '50', '--max-stale-sec', '5'],
      hanging,
      { nowFn: () => T0 + 42_000 },
    );
    assert.equal(expired.exitCode, EXIT_CODES.TEMPFAIL);
    assert.equal(expired.json.reason, 'DEADLINE_EXCEEDED');
    assert.equal(expired.json.status, 'timeout');
    const expiredJson = await runRead(
      ['work-orders', 'list', '--snapshot-file', snap, '--budget-ms', '50', '--max-stale-sec', '5'],
      hanging,
      { nowFn: () => T0 + 42_000 },
    );
    assert.equal(expiredJson.exitCode, EXIT_CODES.TEMPFAIL);
    assert.equal(expiredJson.json.snapshot_state, 'expired');

    // 5) A snapshot for a different request is never substituted.
    const mismatch = await runRead(
      ['work-orders', 'list', '--snapshot-file', snap, '--budget-ms', '50', '--fields', 'id,status'],
      hanging,
      { nowFn: () => T0 + 10_000 },
    );
    assert.equal(mismatch.exitCode, EXIT_CODES.TEMPFAIL);
    assert.equal(mismatch.json.error_code, 'DEADLINE_EXCEEDED');
    assert.equal(mismatch.json.snapshot_reason, 'request_mismatch');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('read-result --preflight-only validates locally with zero network calls and rejects bad flag combinations', async () => {
  let called = 0;
  const spy = async () => { called += 1; return jsonResponse(200, listPayload([])); };
  const pre = await runRead(['work-orders', 'list', '--fields', 'id,status', '--size', '10', '--preflight-only'], spy);
  assert.equal(pre.exitCode, 0);
  assert.equal(pre.json.ok, true);
  assert.equal(pre.json.preflight, true);
  assert.equal(pre.json.network_calls, 0);
  assert.equal(pre.json.command, 'work-orders list');
  assert.equal(pre.json.options.pageSize, 10);
  assert.deepEqual(pre.json.options.fields, ['id', 'status']);
  assert.equal(called, 0);

  const preVoice = await runRead(['work-orders', 'get', 'WO-1', '--voice', '--preflight-only'], spy);
  assert.equal(preVoice.exitCode, 0);
  assert.equal(preVoice.json.preflight, true);
  assert.equal(preVoice.json.options.budgetMs, 500);
  assert.equal(preVoice.json.options.voice, true);
  assert.equal(called, 0);

  const badFlag = await runRead(['work-orders', 'list', '--bogus', '--preflight-only'], spy);
  assert.equal(badFlag.exitCode, EXIT_CODES.USAGE);
  assert.equal(badFlag.json.error_code, 'USAGE_ERROR');
  assert.equal(called, 0);

  for (const args of [
    ['work-orders', 'list', '--max-stale-sec', '60'],
    ['work-orders', 'list', '--voice-max-bytes', '256'],
    ['work-orders', 'list', '--voice', '--format', 'ndjson'],
    ['work-orders', 'list', '--budget-ms', '0'],
    ['work-orders', 'list', '--budget-ms', '60001'],
    ['work-orders', 'list', '--budget-ms', 'abc'],
    ['work-orders', 'list', '--voice-max-bytes', '100', '--voice'],
    ['work-orders', 'list', '--voice-max-bytes', '5000', '--voice'],
    ['work-orders', 'list', '--max-stale-sec', '604801', '--snapshot-file', 'x.json'],
    ['work-orders', 'list', '--snapshot-file', ''],
  ]) {
    const res = await runRead(args, spy);
    assert.equal(res.exitCode, EXIT_CODES.USAGE, `${args.join(' ')}: ${res.stdout}`);
    assert.equal(res.json.error_code ?? res.json.reason, 'USAGE_ERROR', args.join(' '));
  }
  assert.equal(called, 0, 'usage errors and preflight must never call the network');

  // Usage error with --voice still returns a compact brief with the same exit code.
  const voiceUsage = await runRead(['work-orders', 'list', '--voice', '--max-stale-sec', '5'], spy);
  assert.equal(voiceUsage.exitCode, EXIT_CODES.USAGE);
  assert.equal(voiceUsage.json.contract, VOICE_BRIEF_CONTRACT);
  assert.equal(voiceUsage.json.ok, false);
  assert.equal(voiceUsage.json.reason, 'USAGE_ERROR');
  assert.ok(voiceUsage.bytes <= 512);
});

test('describeReadCli documents the voice profile + compact read command index', () => {
  const described = describeReadCli(RESOURCES);
  assert.equal(described.voice.profile.contract, VOICE_CONTRACT);
  assert.equal(described.voice.profile.end_to_end_1s_guaranteed, false);
  const index = described.voice.index;
  assert.equal(index.contract, COMMAND_INDEX_CONTRACT);
  const names = index.commands.map((c) => c.command);
  assert.deepEqual(names, ['schema', 'work-orders get', 'work-orders list', 'work-orders summary']);
  assert.equal(resolveCommandAlias(index, 'work-orders').command, 'work-orders list');
  assert.equal(resolveCommandAlias(index, 'orders').command, 'work-orders list');
  assert.equal(resolveCommandAlias(index, 'work-orders').matched, true);
  assert.equal(resolveCommandAlias(index, 'get copy', index).matched, false);
  assert.equal(validateCommandArgs(index, 'work-orders list', ['--fields', 'id,status', '--size', '25']).ok, true);
  assert.equal(validateCommandArgs(index, 'work-orders get', []).errorCode, 'MISSING_POSITIONAL_ARG');
  assert.equal(validateCommandArgs(index, 'work-orders list', ['--format', 'xml']).errorCode, 'INVALID_FLAG_VALUE');
  const optIn = described.v3.opt_in_options;
  for (const flag of ['--voice', '--budget-ms <n>', '--snapshot-file <path>', '--max-stale-sec <n>', '--voice-max-bytes <n>', '--preflight-only']) {
    assert.ok(optIn[flag], `missing describe option ${flag}`);
  }
});

// --- CLI schema --compact -----------------------------------------------------

test('agent-cli-kit schema --compact emits the compact voice command index in one line', async () => {
  let out = '';
  const code = await executeCli(['schema', '--compact'], { writeStdout: (c) => { out += c; } });
  assert.equal(code, EXIT_CODES.OK);
  assert.equal(out.endsWith('\n'), true);
  assert.equal(out.trimEnd().includes('\n'), false, 'compact index is a single line');
  const index = JSON.parse(out);
  assert.equal(index.contract, COMMAND_INDEX_CONTRACT);
  assert.equal(index.commands.length, 23);
  for (const command of ['voice answer', 'voice plan', 'voice score']) {
    assert.equal(resolveCommandAlias(index, command).command, command);
    assert.equal(validateCommandArgs(index, command, ['--params-stdin']).ok, true);
  }
  assert.ok(Buffer.byteLength(out, 'utf8') < 4096, `compact CLI index should be a few KiB, got ${Buffer.byteLength(out)}`);
  const resolved = resolveCommandAlias(index, 'audit');
  assert.equal(resolved.command, 'audit');
  assert.equal(validateCommandArgs(index, 'audit', ['--format', 'json']).errorCode, 'MISSING_REQUIRED_FLAG');
  assert.equal(validateCommandArgs(index, 'audit', ['--project', '.', '--format', 'json']).ok, true);
  assert.equal(validateCommandArgs(index, 'schema', ['--compact']).ok, true);

  let one = '';
  const oneCode = await executeCli(['schema', 'key mint', '--compact'], { writeStdout: (c) => { one += c; } });
  assert.equal(oneCode, EXIT_CODES.OK);
  assert.equal(one.trimEnd().includes('\n'), false);
  assert.equal(JSON.parse(one).command, 'key mint');

  let pretty = '';
  const prettyCode = await executeCli(['schema'], { writeStdout: (c) => { pretty += c; } });
  assert.equal(prettyCode, EXIT_CODES.OK);
  const prettyJson = JSON.parse(pretty);
  assert.ok(prettyJson.schemas['schema'].flags.includes('--compact'));
  assert.ok(prettyJson.schemas.audit.description.includes('C01-C42'));

  // schema --compact accepts only its documented flag.
  let bad = '';
  const badCode = await executeCli(['schema', '--nope'], { writeStdout: (c) => { bad += c; } });
  assert.equal(badCode, EXIT_CODES.USAGE);
  assert.equal(JSON.parse(bad).error_code, 'UNKNOWN_FLAG');
});

// --- C36 audit control + fixtures ---------------------------------------------

test('C36 flags fetch() without an AbortSignal timeout bound; fixtures stay parity-clean', () => {
  const controls = AUDIT_CONTROLS.map((c) => c.id);
  assert.ok(controls.includes('C36'));
  assert.equal(AUDIT_CONTROLS.length, 48);

  const dir = tempDir('agk-v060-audit-');
  try {
    const write = (name, content) => fs.writeFileSync(path.join(dir, name), content, 'utf8');
    write('good.mjs', "export async function f(url) { return fetch(url, { signal: AbortSignal.timeout(1000) }); }\n");
    const good = auditProject(dir);
    assert.equal(good.by_control.C36 || 0, 0);
    assert.equal(good.control_evidence.find((c) => c.control_id === 'C36').status, 'no_observed_violation');

    write('bad.mjs', 'export async function f(url) { return fetch(url); }\n// fetch(url, { signal: AbortSignal.timeout(1) })\n');
    const bad = auditProject(dir);
    assert.equal(bad.by_control.C36, 1, 'one code fetch() call; comment-only signal must not exempt');
    assert.equal(bad.findings.find((f) => f.control_id === 'C36').line, 1);

    const commentOnly = tempDir('agk-v060-comment-');
    try {
      fs.writeFileSync(path.join(commentOnly, 'a.mjs'), '// fetch(url)\n', 'utf8');
      assert.equal(auditProject(commentOnly).by_control.C36 || 0, 0);
    } finally {
      fs.rmSync(commentOnly, { recursive: true, force: true });
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }

  const fixtureGood = auditProject(path.join(root, 'examples/good-service'));
  assert.equal(fixtureGood.findings_count, 0, JSON.stringify(fixtureGood.findings));
  assert.equal(fixtureGood.controls_total, 48);
  assert.equal(fixtureGood.control_evidence.find((c) => c.control_id === 'C36').status, 'no_observed_violation');
  const fixtureBad = auditProject(path.join(root, 'examples/bad-service'));
  assert.ok((fixtureBad.by_control.C36 || 0) >= 1);
  const missing = AUDIT_CONTROLS.map((c) => c.id).filter((id) => (fixtureBad.by_control[id] || 0) < 1);
  assert.deepEqual(missing, []);
});

// --- scaffold snippet ---------------------------------------------------------

test('scaffold documents the opt-in voice fast path in the generated CLI and skill', () => {
  const dir = tempDir('agk-v060-scaffold-');
  try {
    const res = scaffoldAgentCliProject({ outDir: dir, pluginManifests: true, resources: ['work-orders'] });
    assert.equal(res.ok, true);
    const cli = fs.readFileSync(path.join(dir, 'cli/read-cli.mjs'), 'utf8');
    for (const token of ['--voice', '--budget-ms', '--snapshot-file', '--max-stale-sec', '--voice-max-bytes', '--preflight-only']) {
      assert.ok(cli.includes(token), `generated CLI comment missing ${token}`);
    }
    const skill = fs.readFileSync(path.join(dir, 'skills', `${res.vendor}-read-cli`, 'SKILL.md'), 'utf8');
    assert.ok(skill.includes('--preflight-only') && skill.includes('--budget-ms 500') && skill.includes('--voice'));
    const audit = auditProject(dir);
    assert.equal(audit.findings_count, 0, JSON.stringify(audit.findings));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('iter2: deadline covers local prep, job-accepted/empty-reason/write-failure surface in voice mode', async () => {
  // Local prep time (injected clock advances 200 ms before the upstream call) is subtracted from the budget.
  let tick = 0;
  const nowFn = () => (tick++ === 0 ? T0 : T0 + 200);
  const started = performance.now();
  const prep = await runRead(['work-orders', 'list', '--budget-ms', '500'], () => new Promise(() => {}), { nowFn });
  const elapsed = performance.now() - started;
  assert.equal(prep.exitCode, EXIT_CODES.TEMPFAIL);
  assert.equal(prep.json.budget_ms, 500, 'reported budget stays the requested value');
  assert.equal(prep.json.reason, 'deadline_exceeded');
  assert.ok(elapsed >= 230 && elapsed < 1200, `expected ~300ms remaining budget, took ${elapsed}`);

  // 202 job-accepted responses become a compact brief in voice mode instead of a JSON job handle.
  const job = await runRead(
    ['work-orders', 'list', '--voice'],
    async () => jsonResponse(202, { job_id: 'job-demo-1', status: 'queued', poll_after_seconds: 5 }),
  );
  assert.equal(job.exitCode, 0);
  assert.equal(job.json.contract, VOICE_BRIEF_CONTRACT);
  assert.equal(job.json.status, 'accepted');
  assert.match(job.json.headline, /job job-demo-1 queued/);
  assert.ok(job.json.metrics.some((m) => m.name === 'poll_after_seconds' && m.value === 5));
  assert.ok(job.bytes <= 512);

  // --empty-reason is preserved as the brief reason.
  const emptyReason = await runRead(
    ['work-orders', 'list', '--from', '2026-12-01', '--to', '2026-12-31', '--empty-reason', '--voice'],
    async () => jsonResponse(200, { ...listPayload([]), latestLoadedDate: '2026-12-20', latestLoadedAt: '2026-12-20T00:00:00Z' }),
  );
  assert.equal(emptyReason.exitCode, 0);
  assert.equal(emptyReason.json.status, 'not_loaded_yet');
  assert.equal(emptyReason.json.reason, 'not_loaded_yet');
  assert.match(emptyReason.json.headline, /not loaded yet/);
  assert.deepEqual(emptyReason.json.metrics, []);

  // An unwritable snapshot path is non-fatal and visible in the brief.
  const dir = tempDir();
  try {
    const badSnap = path.join(dir, 'no-such-dir', 'snap.json');
    const writeFailed = await runRead(
      ['work-orders', 'list', '--voice', '--snapshot-file', badSnap],
      async () => jsonResponse(200, listPayload([sampleRow(1)])),
    );
    assert.equal(writeFailed.exitCode, 0);
    assert.equal(writeFailed.json.stale, false);
    assert.equal(writeFailed.json.snapshotWritten, false);
    assert.ok(writeFailed.bytes <= 512);
    const okSnap = path.join(dir, 'snap.json');
    const writeOk = await runRead(
      ['work-orders', 'list', '--voice', '--snapshot-file', okSnap],
      async () => jsonResponse(200, listPayload([sampleRow(1)])),
    );
    assert.equal(writeOk.exitCode, 0);
    assert.equal(Object.hasOwn(writeOk.json, 'snapshotWritten'), false, 'successful briefs stay lean');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('iter2: read command index stays under 2 KiB after shared flag_specs hoisting', () => {
  const index = buildReadCommandIndex(RESOURCES);
  const bytes = Buffer.byteLength(JSON.stringify(index), 'utf8');
  assert.ok(bytes < 2048, `read index should be < 2 KiB, got ${bytes} bytes`);
  assert.ok(index.flag_specs && index.flag_specs['--voice-max-bytes'].type === 'int');
  assert.ok(index.commands.every((c) => c.flags === undefined), 'no per-command spec duplication');
  assert.equal(validateCommandArgs(index, 'work-orders list', ['--voice-max-bytes', '100', '--voice']).errorCode, 'INVALID_FLAG_VALUE');
  assert.equal(validateCommandArgs(index, 'work-orders list', ['--voice-max-bytes', '300', '--voice']).ok, true);
});

test('iter3: one_of switches, concurrent-safe snapshot write cleanup, and deadline over --fresh retry', async () => {
  const kitIndex = buildCommandIndex(SCHEMAS);
  assert.equal(validateCommandArgs(kitIndex, 'key verify', ['--params-stdin']).ok, true);
  assert.equal(validateCommandArgs(kitIndex, 'key verify', ['--params-file', '/tmp/x']).ok, true);
  assert.equal(validateCommandArgs(kitIndex, 'key verify', ['--vendor', 'agk']).errorCode, 'MISSING_REQUIRED_FLAG');
  assert.equal(validateCommandArgs(kitIndex, 'audit', ['--project', '.', '--format', 'xml']).errorCode, 'INVALID_FLAG_VALUE');

  // A failed atomic replace cleans up its temp file and leaves the destination intact.
  const dir = tempDir();
  try {
    const targetDir = path.join(dir, 'target-is-dir');
    fs.mkdirSync(targetDir);
    assert.throws(() => writeSnapshot(targetDir, { items: [], truncated: false, next_cursor: null }, { nowMs: () => T0 }));
    assert.deepEqual(fs.readdirSync(dir), ['target-is-dir'], 'failed write must clean up its temp file');
    // Existing snapshot stays readable when a later write fails.
    const file = path.join(dir, 'snap.json');
    writeSnapshot(file, { items: [], truncated: false, next_cursor: null }, { nowMs: () => T0 });
    const before = fs.readFileSync(file, 'utf8');
    assert.throws(() => writeSnapshot(file, { items: [], truncated: false, next_cursor: null }, { nowMs: () => T0, maxBytes: 4 }), RangeError);
    assert.equal(fs.readFileSync(file, 'utf8'), before);
    assert.equal(fs.readdirSync(dir).filter((f) => f.includes('.tmp-')).length, 0);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }

  // The hard deadline spans the whole command, including a --fresh substitution retry.
  let calls = 0;
  const fetchImpl = async (url) => {
    calls += 1;
    if (calls === 1) return jsonResponse(200, { ...listPayload([]), latestLoadedDate: '2026-12-20' });
    return new Promise(() => {});
  };
  const started = performance.now();
  const res = await runRead(
    ['work-orders', 'list', '--from', '2026-12-01', '--to', '2026-12-31', '--fresh', '--budget-ms', '60'],
    fetchImpl,
  );
  const elapsed = performance.now() - started;
  assert.equal(res.exitCode, EXIT_CODES.TEMPFAIL);
  assert.equal(res.json.reason, 'deadline_exceeded');
  assert.equal(calls, 2, 'first call answered; the --fresh retry hung until the deadline');
  assert.ok(elapsed < 800, `deadline must include the retry, took ${elapsed}`);

  // Same retry path with a warm snapshot answers stale instead of timing out.
  const dir2 = tempDir();
  try {
    const snap = path.join(dir2, 'snap.json');
    const warm = await runRead(
      ['work-orders', 'list', '--from', '2026-12-01', '--to', '2026-12-31', '--voice', '--snapshot-file', snap],
      async () => jsonResponse(200, listPayload([sampleRow(1)])),
    );
    assert.equal(warm.exitCode, 0);
    let hangCalls = 0;
    const stale = await runRead(
      ['work-orders', 'list', '--from', '2026-12-01', '--to', '2026-12-31', '--voice', '--snapshot-file', snap, '--budget-ms', '50'],
      () => { hangCalls += 1; return new Promise(() => {}); },
    );
    assert.equal(stale.exitCode, 0);
    assert.equal(stale.json.stale, true);
    assert.equal(stale.json.refreshRecommended, true);
    assert.equal(hangCalls, 1);
  } finally {
    fs.rmSync(dir2, { recursive: true, force: true });
  }
});
