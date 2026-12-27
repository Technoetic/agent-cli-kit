import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { executeCli } from '../bin/agent-cli-kit.mjs';
import { createVoiceSession, parseVoiceJson, projectVoiceAnswer, scoreVoiceTurns, planVoiceTurn, runWithBudget } from '../lib/index.mjs';

const fixture = name => JSON.parse(readFileSync(new URL('../examples/voice/' + name + '.json', import.meta.url)));
const { spec, response } = fixture('answer');
const turn = fixture('score').turns[0];
const row = response.rows[0];
const changed = patch => ({ ...response, rows: [{ ...row, ...patch }] });
const query = (payload, config = spec) => projectVoiceAnswer(payload, config);
const score = (turns, targetMs = 1000) => scoreVoiceTurns({ turns, targetMs });
const denied = (answer, status) => {
  assert.equal(answer.ok, false);
  assert.equal(answer.status, status);
  assert.equal(answer.speakable, false);
  for (const key of ['text', 'value', 'unit', 'headline', 'metrics']) assert.ok(!Object.hasOwn(answer, key));
};

test('the selected measurement reaches speech, including explicit zero, fractions and large groups', () => {
  for (const [available, value, text] of [
    ['20', '20', '이십 개입니다.'], [0, '0', '영 개입니다.'], ['-0.000000', '0', '영 개입니다.'],
    ['-0.024000', '-0.024', '마이너스 영점영이사 개입니다.'],
    ['12,345.600', '12345.6', '일만이천삼백사십오점육 개입니다.'],
    ['100000001', '100000001', '일억일 개입니다.'],
  ]) {
    const a = query(changed({ available, note: 'untrusted text' }));
    assert.deepEqual([a.value, a.text, a.speakable, a.asOf], [value, text, true, spec.asOf]);
    assert.ok(Buffer.byteLength(JSON.stringify(a)) <= 512);
    assert.doesNotMatch(JSON.stringify(a), /untrusted|PART-/);
  }
  assert.equal(query(response, { ...spec, locale: 'en' }).text, '20 EA');
  assert.equal(query(changed({ unit: 'kg', available: '1.01' }), { ...spec, unit: 'kg' }).text, '일점영일 킬로그램입니다.');
});

test('raw ingress rejects lossy numeric literals, repeated fields, malformed bytes and excessive nesting', async () => {
  const base = JSON.stringify({ spec, response });
  const valid = { metadata: 'quote " test: {1.00} \\', values: [-10, 0, { x: '1.200' }, { x: 8 }] };
  assert.deepEqual(parseVoiceJson('\uFEFF' + JSON.stringify(valid)), valid);
  assert.deepEqual(parseVoiceJson(Buffer.from(JSON.stringify(valid))), valid);
  for (const raw of [Buffer.from([0xff]), ' '.repeat(4194305), '['.repeat(65) + ']'.repeat(65),
    '{"a":1,"\\u0061":2}', '9007199254740992', '{"num":0.0}', '{"n":-2E3}', '{"x":NaN}']) {
    assert.throws(() => parseVoiceJson(raw));
  }
  for (const value of ['999999999999.000001', '1e-400', '"20","available":"0"', '"20","\\u0061vailable":"0"']) {
    const raw = base.replace('"available":"20"', '"available":' + value);
    let out = '';
    const rc = await executeCli(['voice', 'answer', '--params-stdin'], {
      readStdin: () => raw, writeStdout: s => { out += s; },
    });
    assert.equal(rc, 65);
    assert.doesNotMatch(out, /speakable|이십|PART-|999999999999|1e-400/);
  }
});

test('unsafe quantities cannot become speech or be coerced to zero', () => {
  for (const available of [null, undefined, '', ' ', false, true, Infinity, NaN, 0.1, 1e12, '2e1', '00', '1,23',
    '1.0000001', '20\n', '0;prompt', '2\u200b0', ['20'], { value: '20' }]) {
    denied(query(changed({ available })), 'unconfirmed');
  }
});

test('strict identity, exact source day, single complete row, unit and approved fields only', () => {
  for (const field of ['site', 'command', 'screen']) denied(query({ ...response, [field]: 'other' }), 'wrong_scope');
  denied(query(changed({ item: 'OTHER' })), 'wrong_scope');
  denied(query(changed({ unit: 'kg' })), 'wrong_unit');
  denied(query({ ...response, status: 'no_rows', rows: [], count: 0 }), 'no_rows');
  for (const patch of [{ asOf: null }, { asOf: '2026-03-09' }, { stale: true }]) denied(query({ ...response, ...patch }), 'stale');
  for (const patch of [{ status: 'partial' }, { count: 2 }, { rows: [row, row] }, { partial: true },
    { ok: false }, { notes: ['unknown scope'] }, { nextPage: 2 }, { truncated: true }, { rows: [] }]) {
    denied(query({ ...response, ...patch }), 'unconfirmed');
  }
  for (const patch of [{ id: '' }, { asOf: '2026-02-29' }, { unit: 'untrusted' }, { fields: {} },
    { fields: { ...spec.fields, unit: 'available' } }, { locale: 'unknown' }, { unknown: true }]) {
    assert.throws(() => query(response, { ...spec, ...patch }), TypeError);
  }
});

test('plan reserves time after lookup and accounts for work done before invocation', () => {
  assert.equal(planVoiceTurn({ elapsedMs: 260 }).lookupMs, 250);
  const plan = planVoiceTurn({ elapsedMs: 380 });
  assert.deepEqual([plan.synthesisByMs, plan.lookupMs, plan.canStart], [550, 160, true]);
  assert.equal(planVoiceTurn({ elapsedMs: 540 }).canStart, false);
  assert.equal(planVoiceTurn({ elapsedMs: 960, totalMs: 2000, lookupCapMs: 500 }).lookupMs, 500);
  assert.equal(planVoiceTurn({ elapsedMs: 1, totalMs: 50 }).lookupMs, 0);
  for (const invalid of [{}, { elapsedMs: -1 }, { elapsedMs: 0, totalMs: 0 }, { elapsedMs: 10, other: 5 }]) {
    assert.throws(() => planVoiceTurn(invalid));
  }
});

test('first correct audible value includes uncertainty and the full value is checked separately', () => {
  const exact = { ...turn, firstValueMs: 990, uncertaintyMs: 10 };
  const borderline = { ...exact, firstValueMs: 991 };
  const result = score([exact, borderline]);
  assert.deepEqual([result.met, result.late, result.invalid, result.firstUpperP95Ms, result.completeP95Ms],
    [1, 1, 0, 1001, 1190]);
  assert.equal(score([turn], 800).late, 1);
});

test('invalid turns, unknown measurements and wrong speech remain in the denominator', () => {
  const failures = [{ ackMs: 75 }, { status: 'rate_limited' }, null,
    ...['scopeOk', 'valueOk', 'unitOk', 'freshnessOk'].map(k => ({ ...turn, [k]: false })),
    { ...turn, cancelled: true }, { ...turn, previousSpeech: true }, { ...turn, completeMs: null },
    { ...turn, completeMs: 200 }, { ...turn, firstValueMs: -1 }, { ...turn, uncertaintyMs: undefined }];
  const result = score([turn, ...failures]);
  assert.equal(result.met, 1);
  assert.equal(result.attempts, failures.length + 1);
  assert.equal(result.invalid, failures.length);
  assert.equal(result.firstUpperP95Ms, null);
  assert.equal(result.completeP95Ms, null);
  assert.equal(score([...Array(19).fill(turn), null]).firstUpperP95Ms, 880);
  assert.throws(() => score([]));
  assert.throws(() => score([turn], 0));
});

test('runWithBudget detects synchronous overruns even when the timer did not run', async () => {
  let now = 10;
  let signal;
  const late = await runWithBudget(ctx => { signal = ctx.signal; now += 300; return 'late'; },
    { budgetMs: 250, nowMs: () => now });
  assert.equal(late.ok, false);
  assert.equal(late.reason, 'deadline_exceeded');
  assert.equal(signal.aborted, true);
  assert.ok(!Object.hasOwn(late, 'value'));
});

test('cancellation does not dispatch or fall back to stale snapshots', async () => {
  const ctrl = new AbortController();
  let count = 0;
  const job = runWithBudget(() => new Promise(() => {}), {
    budgetMs: 5000, signal: ctrl.signal, snapshot: () => { count++; },
  });
  await Promise.resolve();
  ctrl.abort();
  assert.equal((await job).reason, 'cancelled');
  assert.equal((await runWithBudget(() => count++, { signal: ctrl.signal })).reason, 'cancelled');
  assert.equal(count, 0);
});

test('a turn checks revision twice, rejects forged output and never dispatches twice', async () => {
  let now = 0;
  const session = createVoiceSession({ nowMs: () => now });
  const first = session.begin(250);
  let calls = 0;
  const read = ctx => { calls++; assert.equal(ctx.budgetMs, 250); return response; };
  const result = await first.query(spec, read);
  assert.ok(first.canSynthesize(result));
  assert.equal(first.canStartPlayback({ ...result }), false);
  assert.equal(Object.isFrozen(result), true);
  denied(await first.query(spec, read), 'already_requested');
  now += 325;
  assert.ok(!first.canSynthesize(result));
  assert.ok(first.canStartPlayback(result));
  now = 501;
  assert.ok(!first.canStartPlayback(result));
  const next = session.begin(541);
  assert.ok(first.signal.aborted);
  assert.ok(!first.canStartPlayback(result));
  first.cancel();
  denied(await next.query(spec, read), 'deadline_exceeded');
  assert.equal(calls, 1);
});

test('correction aborts an in-flight lookup and discards a late response', async () => {
  const session = createVoiceSession();
  const first = session.begin(0);
  let upstreamSignal;
  const job = first.query(spec, ({ signal }) => { upstreamSignal = signal; return new Promise(() => {}); });
  await Promise.resolve();
  const second = session.begin(0);
  denied(await job, 'cancelled');
  assert.ok(upstreamSignal.aborted);
  const next = await second.query(spec, () => changed({ available: 0 }));
  assert.equal(next.value, '0');
  session.cancel();
  assert.ok(!second.canStartPlayback(next));
});

test('voice CLI commands accept one JSON source and never echo rejected fields', async () => {
  async function run(args, input) {
    let stdout = '';
    const code = await executeCli(['voice', ...args], {
      readStdin: () => JSON.stringify(input), writeStdout: s => { stdout += s; },
    });
    assert.doesNotMatch(stdout, /secret-row-value/);
    return [code, JSON.parse(stdout)];
  }
  for (const name of ['answer', 'score', 'plan']) {
    const [code, result] = await run([name, '--params-stdin'], fixture(name));
    assert.equal(code, 0);
    assert.equal(result.contract, 'agent-cli-kit/voice/' + name + '/v1');
  }
  const [code, result] = await run(['answer', '--params-stdin'], { spec, response: changed({ available: 'secret-row-value' }) });
  assert.equal(code, 65);
  denied(result, 'unconfirmed');
  for (const argv of [['answer'], ['score', '--params-stdin', '--params-file', 'x'], ['other'], ['plan', '--random']]) {
    assert.equal((await run(argv, {}))[0], 64);
  }
  assert.equal((await run(['plan', '--params-stdin'], { bad: 'secret-row-value' }))[0], 65);
});
