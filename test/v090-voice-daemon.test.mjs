import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { createCallBudget, createPrewarmController, createVoiceSession, queryVoiceDaemon, startVoiceDaemon } from '../lib/index.mjs';

const { spec, response } = JSON.parse(readFileSync(new URL('../examples/voice/answer.json', import.meta.url)));
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
const until = async condition => {
  const end = performance.now() + 1500;
  while (!condition() && performance.now() < end) await sleep(5);
  assert.ok(condition());
};
async function setup(t, options) {
  const daemon = await startVoiceDaemon({ idleTimeoutMs: 0, deadlineMs: 2000, ...options });
  t.after(() => daemon.close());
  const query = (key = 'question', opts = {}) => queryVoiceDaemon({
    port: daemon.port, token: daemon.token, timeoutMs: 3000, key, ...opts,
  });
  return { daemon, query };
}

test('a burst of cold requests for one key shares one call and one charge', async t => {
  const budget = createCallBudget({ limit: 1 });
  const gate = Promise.withResolvers();
  let calls = 0;
  const { daemon, query } = await setup(t, { callBudget: budget, upstream: async () => {
    calls++;
    await gate.promise;
    return { data: { n: 15 } };
  } });
  const results = Promise.all([query(), query(), query()]);
  await until(() => daemon.stats().missJoined === 2);
  gate.resolve();
  const replies = await results;
  assert.ok(replies.every(a => a.httpStatus === 200 && a.metrics[0].value === 15));
  assert.equal(calls, 1);
  assert.equal(budget.status().used, 1);
  assert.equal((await query()).daemonCache, 'hit');
  assert.equal((await query('other')).httpStatus, 429);
});

test('a bound turn can read a strict daemon with no cross-item or cross-column reuse', async t => {
  const session = createVoiceSession({ totalMs: 3000, lookupCapMs: 2000 });
  let calls = 0;
  const { daemon } = await setup(t, { answerSpec: () => spec, upstream: async () => { calls++; return response; } });
  const target = { key: 'demo', port: daemon.port, token: daemon.token };
  const read = expected => session.begin(0).queryDaemon(expected, target);
  const first = await read({ ...spec, fields: { value: 'available', id: 'item', unit: 'unit' } });
  assert.equal(first.text, '이십 개입니다.');
  for (const other of [{ site: 'other' }, { id: 'other' }, { asOf: '2026-03-11' },
    { fields: { ...spec.fields, value: 'other' } }, { locale: 'en' }]) {
    const answer = await read({ ...spec, ...other });
    assert.equal(answer.status, 'wrong_scope');
    assert.equal(answer.text, undefined);
  }
  const turn = session.begin(0);
  const hit = await turn.queryDaemon(spec, target);
  assert.ok(turn.canSynthesize(hit));
  session.cancel();
  assert.ok(!turn.canStartPlayback(hit));
  assert.equal(calls, 1);
});

test('a new turn cannot join an earlier lookup even if the socket is still open', async t => {
  let calls = 0;
  let oldSignal;
  const { query, daemon } = await setup(t, { answerSpec: () => spec, upstream: async (_, { signal }) => {
    if (++calls === 1) {
      oldSignal = signal;
      return new Promise(() => {});
    }
    return response;
  } });
  const old = query('demo', { expected: spec, turnId: 'first' });
  await until(() => !!oldSignal);
  const next = await query('demo', { expected: spec, turnId: 'corrected' });
  assert.equal(next.text, '이십 개입니다.');
  assert.equal((await old).status, 'cancelled');
  assert.equal(oldSignal.aborted, true);
  assert.equal(daemon.stats().missJoined, 0);
  assert.equal(calls, 2);
});

test('a failed strict refresh invalidates a prior positive answer', async t => {
  let success = true;
  const { daemon, query } = await setup(t, { answerSpec: () => spec, upstream: async () => {
    if (success) return response;
    throw new Error('unavailable');
  } });
  assert.equal((await query()).speakable, true);
  success = false;
  assert.equal((await daemon.refresh('question')).ok, false);
  assert.equal(daemon.stats().entries, 0);
  assert.equal((await query()).speakable, false);
});

test('a rejected cold lookup is shared once and never poisons later work', async t => {
  const gate = Promise.withResolvers();
  let calls = 0;
  const { daemon, query } = await setup(t, { upstream: async () => {
    if (++calls === 1) {
      await gate.promise;
      throw new Error('private failure');
    }
    return { data: { n: 10 } };
  } });
  const results = Promise.all([query(), query()]);
  await until(() => daemon.stats().missJoined === 1);
  gate.resolve();
  for (const r of await results) {
    assert.equal(r.httpStatus, 502);
    assert.doesNotMatch(JSON.stringify(r), /private failure/);
  }
  assert.equal((await query()).httpStatus, 200);
  assert.equal(calls, 2);
});

test('a single cancelled waiter leaves other listeners intact', async t => {
  const gate = Promise.withResolvers();
  const ctrl = new AbortController();
  let signal;
  const { daemon, query } = await setup(t, { upstream: async (_, ctx) => {
    signal = ctx.signal;
    await gate.promise;
    return { data: { n: 1 } };
  } });
  const one = query('question', { signal: ctrl.signal });
  const two = query();
  await until(() => daemon.stats().missJoined === 1);
  ctrl.abort();
  assert.equal((await one).errorCode, 'CANCELLED');
  assert.equal(signal.aborted, false);
  gate.resolve();
  assert.equal((await two).httpStatus, 200);
});

test('the last departing waiter aborts the upstream and prevents late cache insertion', async t => {
  const gate = Promise.withResolvers();
  const ctrl = new AbortController();
  let signal;
  const { daemon, query } = await setup(t, { upstream: async (_, ctx) => {
    signal = ctx.signal;
    await gate.promise;
    return { data: { n: 10 } };
  } });
  const request = query('question', { signal: ctrl.signal });
  await until(() => Boolean(signal));
  ctrl.abort();
  assert.equal((await request).errorCode, 'CANCELLED');
  await until(() => signal.aborted);
  gate.resolve();
  await sleep(5);
  assert.equal(daemon.stats().entries, 0);
});

test('invalidation cancels pending foreground and background work without deleting a new answer', async t => {
  const gate = Promise.withResolvers();
  let calls = 0;
  const { daemon, query } = await setup(t, { upstream: async () => {
    const n = ++calls;
    if (n < 3) await gate.promise;
    return { data: { n } };
  } });
  const before = query();
  await until(() => calls === 1);
  daemon.invalidate('question');
  assert.equal((await before).httpStatus, 409);
  const bg = daemon.refresh('question');
  await until(() => calls === 2);
  daemon.invalidate('question');
  assert.equal((await bg).refreshed, false);
  const after = await query();
  assert.equal(after.metrics[0].value, 3);
  gate.resolve();
  assert.equal((await query()).metrics[0].value, 3);
});

test('strict daemon rejects stale source days even for brand new cache writes', async t => {
  let now = 1800000000000;
  let expected = spec;
  let raw = response;
  let calls = 0;
  const { daemon, query } = await setup(t, { answerSpec: key => key === 'question' ? expected : null,
    nowMs: () => now, upstream: async () => { calls++; return raw; } });
  const missing = await query('unknown');
  assert.equal(missing.httpStatus, 403);
  assert.equal(calls, 0);
  const fresh = await query();
  assert.equal(fresh.text, '이십 개입니다.');
  assert.equal(fresh.speakable, true);
  assert.equal((await query()).daemonCache, 'hit');
  assert.doesNotMatch(JSON.stringify(fresh), /PART-|available/);
  expected = { ...spec, asOf: '2026-03-11' };
  const rollover = await query();
  assert.equal(rollover.status, 'stale');
  assert.equal(rollover.httpStatus, 422);
  assert.equal(rollover.text, undefined);
  assert.equal(daemon.stats().entries, 0);
  raw = { ...response, asOf: expected.asOf };
  assert.equal((await query()).speakable, true);
  now += 61000;
  raw = { ...raw, status: 'partial' };
  const expired = await query();
  assert.equal(expired.speakable, false);
  assert.equal(expired.text, undefined);
  assert.equal(daemon.stats().entries, 0);
  assert.equal((await daemon.refresh('unknown')).ok, false);
  assert.equal(calls, 4);
});

test('the daemon checks policy changes on completion, with no leaked data', async t => {
  let expected = spec;
  const { query, daemon } = await setup(t, { answerSpec: () => expected,
    upstream: async () => { expected = null; return response; } });
  const value = await query();
  assert.equal(value.httpStatus, 409);
  assert.equal(value.speakable, false);
  assert.equal(daemon.stats().entries, 0);
  assert.doesNotMatch(JSON.stringify(value), /PART-|이십/);
});

test('the prewarmer and daemon charge a shared budget only once and reserve interactive capacity', async t => {
  let now = 1800000000000;
  const budget = createCallBudget({ limit: 10, windowSec: 60, nowFn: () => now });
  let calls = 0;
  const { daemon, query } = await setup(t, {
    callBudget: budget, nowMs: () => now, upstream: async () => ({ data: { n: ++calls } }),
  });
  const keys = Array.from({ length: 9 }, (_, i) => 'sample' + i);
  const ctl = createPrewarmController({ keys, daemon, callBudget: budget, reserveCalls: 2 });
  const first = await ctl.runPass();
  assert.equal(first.started, 8);
  assert.equal(first.refreshed, 8);
  assert.equal(first.budgetSkipped, 1);
  assert.equal(budget.status().used, 8);
  assert.equal(calls, 8);
  now += 45000;
  assert.equal((await ctl.runPass()).budgetSkipped, 9);
  assert.equal((await query('live1')).httpStatus, 200);
  assert.equal((await query('live2')).httpStatus, 200);
  assert.equal((await query('live3')).httpStatus, 429);
  now += 15000;
  assert.equal((await query('live3')).httpStatus, 200);
  assert.equal(calls, 11);
});

test('a prewarmer with a callback and a daemon stale refresh both honor foreground reserves', async t => {
  let now = 1800000000000;
  const budget = createCallBudget({ limit: 3, windowSec: 60, nowFn: () => now });
  const ctl = createPrewarmController({ keys: ['a','b','c'], refresh: async () => true,
    callBudget: budget, reserveCalls: 2 });
  assert.equal((await ctl.runPass()).refreshed, 1);
  const { query } = await setup(t, { callBudget: budget, nowMs: () => now, freshSec: 1,
    reserveCalls: 1, upstream: async () => ({ data: { n: 5 } }) });
  await query('a');
  now += 2000;
  assert.equal((await query('a')).daemonRefresh, 'budget-skipped');
  assert.equal((await query('b')).httpStatus, 200);
  assert.throws(() => createPrewarmController({ keys: [], reserveCalls: 1, refresh: async () => true }));
});

test('client may reduce the server budget, never extend it', async t => {
  let now = 1800000000000;
  const deadlines = [];
  const { query } = await setup(t, { deadlineMs: 700, nowMs: () => now,
    upstream: async (_, { deadlineAt }) => { deadlines.push(deadlineAt - now); return { data: { n: 1 } }; } });
  assert.equal((await query('one', { budgetMs: 500 })).ok, true);
  assert.equal((await query('two', { budgetMs: 1200 })).ok, true);
  assert.deepEqual(deadlines, [500,700]);
  await assert.rejects(query('three', { budgetMs: -1 }));
});
