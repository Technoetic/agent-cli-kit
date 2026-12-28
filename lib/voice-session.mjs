import { randomUUID } from 'node:crypto';
import { runWithBudget } from './voice.mjs';
import {
  VOICE_BACKCHANNEL_CONTRACT,
  VOICE_BARGE_IN_CONTRACT,
  VOICE_RENDERED_CONTRACT,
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
export function createVoiceSession({
  nowMs = () => performance.now(),
  maxSpeculativeSlots = 1,
  ...options
} = {}) {
  if (typeof nowMs !== 'function') throw new TypeError('Invalid clock');
  if (!Number.isSafeInteger(maxSpeculativeSlots) || maxSpeculativeSlots < 1 || maxSpeculativeSlots > 8) {
    throw new RangeError('maxSpeculativeSlots must be an integer in 1..8');
  }
  planVoiceTurn({ ...options, elapsedMs: 0 });
  let active;
  let revision = 0;
  // Heartbeat multi-slot speculative pool (arXiv:2610.26233): default 1 keeps
  // v0.11.0 single-slot behavior; 2..8 retains concurrent read-only prefetches
  // with singleflight coalescing and LRU eviction.
  const specPool = new Map();
  const counters = {
    speculations: 0,
    speculativeHits: 0,
    speculativeMisses: 0,
    speculativeCancelled: 0,
    speculativeCoalesced: 0,
    bargeIns: 0,
    backchannels: 0,
    renderedCommits: 0,
  };

  function abortSpecEntry(entry, { countCancel = true } = {}) {
    if (!entry) return;
    if (specPool.get(entry.key) === entry) specPool.delete(entry.key);
    if (!entry.consumed && !entry.ctrl.signal.aborted && countCancel) {
      counters.speculativeCancelled += 1;
    }
    entry.ctrl.abort();
  }

  function pruneExpiredSpecs(now) {
    for (const [k, entry] of specPool) {
      const age = now - entry.started;
      if (entry.ctrl.signal.aborted || !Number.isFinite(age) || age < 0 || age > entry.maxAgeMs) {
        specPool.delete(k);
        if (!entry.ctrl.signal.aborted) entry.ctrl.abort();
      }
    }
  }

  function cancelAllSpecs({ countCancel = true } = {}) {
    for (const entry of [...specPool.values()]) {
      abortSpecEntry(entry, { countCancel });
    }
    specPool.clear();
  }

  function cancelActiveTurn() {
    const previous = active;
    active = undefined;
    previous?.abort();
  }

  function cancel() {
    cancelActiveTurn();
    cancelAllSpecs({ countCancel: true });
  }

  // Lossless speculative read-only prefetch (arXiv:2601.15690 + arXiv:2610.26233):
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
    pruneExpiredSpecs(started);

    const existing = specPool.get(key);
    if (existing && !existing.consumed && !existing.ctrl.signal.aborted && (started - existing.started) <= existing.maxAgeMs) {
      // Singleflight dedupe: reuse the in-flight/warm slot without redundant upstream work.
      specPool.delete(key);
      specPool.set(key, existing);
      counters.speculativeCoalesced += 1;
      return Object.freeze({
        key,
        coalesced: true,
        cancel() {
          abortSpecEntry(existing, { countCancel: true });
        },
      });
    }

    while (specPool.size >= maxSpeculativeSlots) {
      const oldest = specPool.values().next().value;
      abortSpecEntry(oldest, { countCancel: true });
    }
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
    specPool.set(key, entry);
    entry.promise = runWithBudget(
      (ctx) => fetchRow({ ...ctx, speculative: true, budgetMs: maxAgeMs }, expected),
      { signal: specCtrl.signal, budgetMs: maxAgeMs, nowMs },
    ).catch((error) => ({ ok: false, reason: 'error', error }));
    if (specCtrl.signal.aborted && specPool.get(key) === entry) {
      specPool.delete(key);
    }
    return Object.freeze({
      key,
      coalesced: false,
      cancel() {
        abortSpecEntry(entry, { countCancel: true });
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
        if (maxSpeculativeSlots === 1) cancelAllSpecs({ countCancel: true });
        return withheldAnswer('deadline_exceeded');
      }
      const key = answerSpecKey(expected);
      const now = nowMs();
      const spec = specPool.get(key) ?? null;
      if (spec) {
        specPool.delete(key);
        spec.consumed = true;
        const ageMs = now - spec.started;
        const matched = !spec.ctrl.signal.aborted && Number.isFinite(ageMs) && ageMs >= 0 && ageMs <= spec.maxAgeMs;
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
        spec.ctrl.abort();
        counters.speculativeMisses += 1;
      } else if (specPool.size > 0) {
        if (maxSpeculativeSlots === 1) {
          for (const prev of [...specPool.values()]) {
            specPool.delete(prev.key);
            prev.consumed = true;
            prev.ctrl.abort();
          }
        }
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

    // Full-duplex listener backchannel (arXiv:2609.20995 Voice-Light):
    // acknowledges brief cues ("uh-huh", "네") WITHOUT cancelling the active turn.
    function recordBackchannel({ text = '', atMs = null } = {}) {
      if (typeof text !== 'string' || [...text].length > 64 || /[\u0000-\u001f\u007f]/.test(text)) {
        throw new RangeError('backchannel text must be a printable string of at most 64 characters');
      }
      if (atMs !== null && (!Number.isSafeInteger(atMs) || atMs < 0 || atMs > 600000)) {
        throw new RangeError('atMs must be null or an integer in 0..600000');
      }
      counters.backchannels += 1;
      return Object.freeze({
        contract: VOICE_BACKCHANNEL_CONTRACT,
        revision: id,
        cancelled: false,
        turnActive: current(),
        text: text.trim(),
        atMs,
      });
    }

    // Rendered-audio acknowledgment (arXiv:2609.20995 / arXiv:2610.07641):
    // commits only the client-confirmed played prefix into durable conversation history
    // without cancelling the active turn.
    function commitRenderedPrefix({ spokenChars, atMs = null } = {}) {
      if (!Number.isSafeInteger(spokenChars) || spokenChars < 0 || spokenChars > 100000) {
        throw new RangeError('spokenChars must be an integer in 0..100000');
      }
      if (atMs !== null && (!Number.isSafeInteger(atMs) || atMs < 0 || atMs > 600000)) {
        throw new RangeError('atMs must be null or an integer in 0..600000');
      }
      const hadAcceptedAnswer = Boolean(accepted);
      const codePoints = accepted ? [...accepted.text] : [];
      const totalChars = codePoints.length;
      const clamped = Math.min(spokenChars, totalChars);
      const durableText = codePoints.slice(0, clamped).join('');
      counters.renderedCommits += 1;
      return Object.freeze({
        contract: VOICE_RENDERED_CONTRACT,
        revision: id,
        hadAcceptedAnswer,
        spokenChars: clamped,
        totalChars,
        durableText,
        complete: hadAcceptedAnswer && clamped === totalChars,
        truncated: clamped < totalChars,
        atMs,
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
      recordBackchannel,
      commitRenderedPrefix,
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
