import { randomUUID } from 'node:crypto';
import { runWithBudget } from './voice.mjs';
import {
  VOICE_BARGE_IN_CONTRACT,
  answerSpecKey,
  checkBoundQuantity,
  planVoiceTurn,
  projectVoiceAnswer,
  validateAnswerSpec,
  withheldAnswer,
} from './voice-answer.mjs';
import { queryVoiceDaemon } from './voice-daemon.mjs';

// One instance per authenticated conversation. Begin a new turn on correction,
// even when its arguments have not yet been resolved. No transcript is executed.
export function createVoiceSession({ nowMs = () => performance.now(), ...options } = {}) {
  if (typeof nowMs !== 'function') throw new TypeError('Invalid clock');
  planVoiceTurn({ ...options, elapsedMs: 0 });
  let active;
  let revision = 0;
  let pendingSpec = null;
  const counters = {
    speculations: 0,
    speculativeHits: 0,
    speculativeMisses: 0,
    speculativeCancelled: 0,
    bargeIns: 0,
  };

  function cancelPendingSpec({ countCancel = true } = {}) {
    if (!pendingSpec) return;
    const prev = pendingSpec;
    pendingSpec = null;
    if (!prev.consumed && countCancel) counters.speculativeCancelled += 1;
    prev.ctrl.abort();
  }

  function cancelActiveTurn() {
    const previous = active;
    active = undefined;
    previous?.abort();
  }

  function cancel() {
    cancelActiveTurn();
    cancelPendingSpec({ countCancel: true });
  }

  // Lossless speculative read-only prefetch (arXiv:2601.15690):
  // Never synthesizes or plays audio; result is only accepted by turn.commitOrQuery()
  // when the finalized AnswerSpec matches bit-for-bit within maxAgeMs and turn budget.
  function speculate(candidateSpec, fetchRow, { maxAgeMs = 2000 } = {}) {
    if (typeof fetchRow !== 'function') throw new TypeError('Expected a read callback');
    if (!Number.isSafeInteger(maxAgeMs) || maxAgeMs < 1 || maxAgeMs > 60000) {
      throw new RangeError('maxAgeMs must be an integer in 1..60000');
    }
    const expected = validateAnswerSpec(candidateSpec);
    const key = answerSpecKey(expected);
    const started = nowMs();
    if (!Number.isFinite(started)) throw new RangeError('Invalid clock reading');
    cancelPendingSpec({ countCancel: true });
    counters.speculations += 1;
    const specCtrl = new AbortController();
    const entry = {
      key,
      started,
      maxAgeMs,
      ctrl: specCtrl,
      consumed: false,
      promise: null,
    };
    entry.promise = runWithBudget(
      (ctx) => fetchRow({ ...ctx, speculative: true, budgetMs: maxAgeMs }, expected),
      { signal: specCtrl.signal, budgetMs: maxAgeMs, nowMs },
    ).catch((error) => ({ ok: false, reason: 'error', error }));
    pendingSpec = entry;
    return Object.freeze({
      key,
      cancel() {
        if (pendingSpec === entry) {
          cancelPendingSpec({ countCancel: true });
        } else if (!entry.consumed && !entry.ctrl.signal.aborted) {
          counters.speculativeCancelled += 1;
          entry.ctrl.abort();
        }
      },
    });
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

    async function commitOrQuery(finalSpec, fetchRow) {
      if (typeof fetchRow !== 'function') throw new TypeError('Expected a read callback');
      if (!current()) return withheldAnswer('cancelled');
      if (issued) return withheldAnswer('already_requested');
      const expected = validateAnswerSpec(finalSpec);
      const { lookupMs } = remaining();
      if (!lookupMs) {
        cancelPendingSpec({ countCancel: true });
        return withheldAnswer('deadline_exceeded');
      }
      const spec = pendingSpec;
      pendingSpec = null;
      if (spec) {
        spec.consumed = true;
        const key = answerSpecKey(expected);
        const ageMs = nowMs() - spec.started;
        const matched = !spec.ctrl.signal.aborted && spec.key === key && Number.isFinite(ageMs) && ageMs >= 0 && ageMs <= spec.maxAgeMs;
        if (matched) {
          issued = true;
          const waitRes = await runWithBudget(
            () => spec.promise,
            { signal: ctrl.signal, budgetMs: lookupMs, nowMs },
          );
          if (!current()) {
            spec.ctrl.abort();
            counters.speculativeCancelled += 1;
            return withheldAnswer('cancelled');
          }
          if (!waitRes.ok) {
            spec.ctrl.abort();
            counters.speculativeMisses += 1;
            return withheldAnswer(waitRes.reason);
          }
          const outcome = waitRes.value;
          if (!outcome || !outcome.ok) {
            counters.speculativeMisses += 1;
            return withheldAnswer(outcome?.reason ?? 'error');
          }
          const finalAge = nowMs() - spec.started;
          if (!Number.isFinite(finalAge) || finalAge < 0 || finalAge > spec.maxAgeMs) {
            counters.speculativeMisses += 1;
            return withheldAnswer('stale');
          }
          const answer = projectVoiceAnswer(outcome.value, expected);
          if (!current()) return withheldAnswer('cancelled');
          if (elapsed() > plan.synthesisByMs) return withheldAnswer('deadline_exceeded');
          counters.speculativeHits += 1;
          if (answer.speakable) accepted = Object.freeze(answer);
          return answer;
        }
        // Speculation did not match finalized intent: abort it and fall back cleanly.
        spec.ctrl.abort();
        counters.speculativeMisses += 1;
      }
      return dispatch(expected, ctx => fetchRow(ctx), projectVoiceAnswer);
    }

    function recordBargeIn({ spokenChars, interruptedAtMs = null } = {}) {
      if (!Number.isSafeInteger(spokenChars) || spokenChars < 0 || spokenChars > 100000) {
        throw new RangeError('spokenChars must be an integer in 0..100000');
      }
      if (interruptedAtMs !== null && (!Number.isSafeInteger(interruptedAtMs) || interruptedAtMs < 0 || interruptedAtMs > 600000)) {
        throw new RangeError('interruptedAtMs must be null or an integer in 0..600000');
      }
      const hadAcceptedAnswer = Boolean(accepted);
      const codePoints = accepted ? [...accepted.text] : [];
      const totalChars = codePoints.length;
      const clamped = Math.min(spokenChars, totalChars);
      const spokenPrefix = codePoints.slice(0, clamped).join('');
      if (current()) cancelActiveTurn();
      counters.bargeIns += 1;
      return Object.freeze({
        contract: VOICE_BARGE_IN_CONTRACT,
        revision: id,
        cancelled: true,
        hadAcceptedAnswer,
        spokenChars: clamped,
        totalChars,
        spokenPrefix,
        truncated: clamped < totalChars,
        interruptedAtMs,
      });
    }

    return Object.freeze({
      revision: id, signal: ctrl.signal, remaining,
      query(spec, fetchRow) {
        if (typeof fetchRow !== 'function') throw new TypeError('Expected a read callback');
        return dispatch(spec, ctx => fetchRow(ctx), projectVoiceAnswer);
      },
      commitOrQuery,
      queryDaemon(spec, { port, token, key }) {
        const turnId = randomUUID();
        return dispatch(spec, ({ signal, budgetMs }, expected) =>
          queryVoiceDaemon({ port, token, key, signal, budgetMs, expected, turnId }), checkBoundQuantity);
      },
      recordBargeIn,
      canSynthesize: answer => approved(answer) && elapsed() <= plan.synthesisByMs,
      canStartPlayback: answer => approved(answer) && elapsed() <= plan.playbackByMs,
      cancel: () => { if (current()) cancelActiveTurn(); },
    });
  }

  return Object.freeze({
    begin,
    cancel,
    speculate,
    stats: () => Object.freeze({ ...counters }),
  });
}
