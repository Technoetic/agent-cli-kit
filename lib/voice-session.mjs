import { randomUUID } from 'node:crypto';
import { runWithBudget } from './voice.mjs';
import { checkBoundQuantity, planVoiceTurn, projectVoiceAnswer, validateAnswerSpec, withheldAnswer } from './voice-answer.mjs';
import { queryVoiceDaemon } from './voice-daemon.mjs';

// One instance per authenticated conversation. Begin a new turn on correction,
// even when its arguments have not yet been resolved. No transcript is executed.
export function createVoiceSession({ nowMs = () => performance.now(), ...options } = {}) {
  if (typeof nowMs !== 'function') throw new TypeError('Invalid clock');
  planVoiceTurn({ ...options, elapsedMs: 0 });
  let active;
  let revision = 0;

  function cancel() {
    const previous = active;
    active = undefined;
    previous?.abort();
  }

  function begin(elapsedMs) {
    const plan = planVoiceTurn({ ...options, elapsedMs });
    const started = nowMs();
    if (!Number.isFinite(started)) throw new RangeError('Invalid clock reading');
    const previous = active;
    const ctrl = new AbortController();
    const id = ++revision;
    active = ctrl;
    previous?.abort();
    const current = () => active === ctrl && !ctrl.signal.aborted;
    const elapsed = () => {
      const delta = nowMs() - started;
      return Number.isFinite(delta) && delta >= 0 ? elapsedMs + Math.ceil(delta) : plan.totalMs + 1;
    };
    const remaining = () => planVoiceTurn({ ...options, elapsedMs: elapsed() });
    let issued = false;
    let accepted;
    const approved = answer => current() && !!accepted && answer === accepted;

    // A turn only dispatches once. A caller must explicitly begin a correction.
    async function dispatch(spec, fetchRow, project) {
      if (!current()) return withheldAnswer('cancelled');
      if (issued) return withheldAnswer('already_requested');
      const expected = validateAnswerSpec(spec);
      const { lookupMs } = remaining();
      if (!lookupMs) return withheldAnswer('deadline_exceeded');
      issued = true;
      const res = await runWithBudget(
        ctx => fetchRow({ ...ctx, revision: id, budgetMs: lookupMs }, expected),
        { signal: ctrl.signal, budgetMs: lookupMs, nowMs },
      );
      if (!current()) return withheldAnswer('cancelled');
      if (!res.ok) return withheldAnswer(res.reason);
      const answer = project(res.value, expected);
      if (!current()) return withheldAnswer('cancelled');
      if (elapsed() > plan.synthesisByMs) return withheldAnswer('deadline_exceeded');
      if (answer.speakable) accepted = Object.freeze(answer);
      return answer;
    }

    return Object.freeze({
      revision: id, signal: ctrl.signal, remaining,
      query(spec, fetchRow) {
        if (typeof fetchRow !== 'function') throw new TypeError('Expected a read callback');
        return dispatch(spec, ctx => fetchRow(ctx), projectVoiceAnswer);
      },
      queryDaemon(spec, { port, token, key }) {
        const turnId = randomUUID();
        return dispatch(spec, ({ signal, budgetMs }, expected) =>
          queryVoiceDaemon({ port, token, key, signal, budgetMs, expected, turnId }), checkBoundQuantity);
      },
      canSynthesize: answer => approved(answer) && elapsed() <= plan.synthesisByMs,
      canStartPlayback: answer => approved(answer) && elapsed() <= plan.playbackByMs,
      cancel: () => { if (current()) cancel(); },
    });
  }

  return Object.freeze({ begin, cancel });
}
