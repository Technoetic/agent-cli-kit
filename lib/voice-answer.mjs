// Closed, quantity-only projection. All field names and expectations come from
// the trusted application, never the row, the transcript or a tool description.
export const VOICE_ANSWER_CONTRACT = 'agent-cli-kit/voice/answer/v1';
export const VOICE_PLAN_CONTRACT = 'agent-cli-kit/voice/plan/v1';
export const VOICE_SCORE_CONTRACT = 'agent-cli-kit/voice/score/v1';
export const VOICE_BARGE_IN_CONTRACT = 'agent-cli-kit/voice/barge-in/v1';
export const VOICE_BACKCHANNEL_CONTRACT = 'agent-cli-kit/voice/backchannel/v1';
export const VOICE_RENDERED_CONTRACT = 'agent-cli-kit/voice/rendered/v1';
export const VOICE_INPUT_BYTES = 4 * 1024 * 1024;

// A parsed object cannot reveal that 1e-400 became zero or that a later
// quantity replaced an earlier one. Validate the original tokens on ingress.
export function parseVoiceJson(raw) {
  const reject = () => { throw new TypeError('Invalid voice JSON'); };
  if (typeof raw !== 'string' && !(raw instanceof Uint8Array)) reject();
  if (Buffer.byteLength(raw) > VOICE_INPUT_BYTES) reject();
  const source = typeof raw === 'string' ? raw.replace(/^\uFEFF/, '')
    : new TextDecoder('utf-8', { fatal: true }).decode(raw);
  let obj;
  try { obj = JSON.parse(source); } catch { reject(); }
  // The native parser has checked grammar. Scan strings and numeric tokens
  // linearly, comparing decoded names so escaped duplicates are caught too.
  const stack = [];
  for (let i = 0; i < source.length; i++) {
    const c = source[i];
    if (c === '{' || c === '[') {
      if (stack.length >= 64) reject();
      stack.push(c === '{' ? new Set() : null);
    } else if (c === '}' || c === ']') {
      stack.pop();
    } else if (c === '"') {
      const start = i;
      while (source[++i] !== '"') if (source[i] === '\\') i++;
      let next = i + 1;
      while (next < source.length && /\s/.test(source[next])) next++;
      if (source[next] === ':') {
        const keys = stack.at(-1);
        const name = JSON.parse(source.slice(start, i + 1));
        if (keys.has(name)) reject();
        keys.add(name);
      }
    } else if (c === '-' || (c >= '0' && c <= '9')) {
      const start = i;
      while (source[i + 1] >= '0' && source[i + 1] <= '9') i++;
      if (/[.eE]/.test(source[i + 1] ?? '') || !Number.isSafeInteger(Number(source.slice(start, i + 1)))) reject();
    }
  }
  return obj;
}

const units = new Map([['EA', '개'], ['kg', '킬로그램'], ['g', '그램'], ['m', '미터'],
  ['mm', '밀리미터'], ['L', '리터'], ['BOX', '상자'], ['SET', '세트']]);
const record = v => v !== null && typeof v === 'object' && !Array.isArray(v);
const allowed = (obj, keys) => record(obj) && Object.keys(obj).every(k => keys.includes(k));
const short = v => typeof v === 'string' && v.length > 0 && v.length <= 128
  && v.trim() === v && !/[\p{C}]/u.test(v);
const validDate = v => typeof v === 'string' && /^[1-9][0-9]{3}-[0-9]{2}-[0-9]{2}$/.test(v)
  && Number.isFinite(Date.parse(v)) && new Date(v).toISOString().slice(0, 10) === v;

function decimal(value) {
  if (Number.isSafeInteger(value)) value = String(value);
  // Fractions arrive as strings. Never round stock through floating point.
  if (typeof value !== 'string' || value.length > 26 || value.trim() !== value ||
      !/^-?(?:0|[1-9][0-9]{0,11}|[1-9][0-9]{0,2}(?:,[0-9]{3}){1,3})(?:\.[0-9]{1,6})?$/.test(value)) return null;
  const [whole, fraction = ''] = value.replaceAll(',', '').split('.');
  const digits = fraction.replace(/0+$/, '');
  return digits ? whole + '.' + digits : whole === '-0' ? '0' : whole;
}

function korean(value) {
  const [whole, fraction] = value.replace(/^-/, '').split('.');
  const digits = '영일이삼사오육칠팔구';
  let words = '';
  for (let end = whole.length, group = 0; end > 0; end -= 4, group++) {
    const chunk = whole.slice(Math.max(0, end - 4), end);
    let part = '';
    for (const [i, c] of [...chunk].entries()) {
      const rank = chunk.length - i - 1;
      if (c !== '0') part += (c === '1' && rank > 0 ? '' : digits[c]) + ['', '십', '백', '천'][rank];
    }
    if (part) words = part + ['', '만', '억'][group] + words;
  }
  return (value.startsWith('-') ? '마이너스 ' : '') + (words || '영')
    + (fraction ? '점' + [...fraction].map(c => digits[c]).join('') : '');
}

export function withheldAnswer(status) {
  return { contract: VOICE_ANSWER_CONTRACT, ok: false, speakable: false, status };
}

export function validateAnswerSpec(spec) {
  if (!allowed(spec, ['site', 'command', 'screen', 'id', 'unit', 'asOf', 'fields', 'locale']) ||
      !['site', 'command', 'screen', 'id'].every(k => Object.hasOwn(spec, k) && short(spec[k])) ||
      !units.has(spec.unit) || !validDate(spec.asOf) ||
      (spec.locale !== undefined && !['ko', 'en'].includes(spec.locale))) {
    throw new TypeError('Invalid answer scope, date, locale or unit');
  }
  const fields = spec.fields === undefined ? { id: 'id', value: 'value', unit: 'unit' } : spec.fields;
  const names = ['id', 'value', 'unit'];
  if (!allowed(fields, names) || !names.every(k => Object.hasOwn(fields, k) && short(fields[k]))
      || new Set(Object.values(fields)).size !== 3) throw new TypeError('Expected three distinct column names');
  return { ...spec, fields: { ...fields } };
}

// Canonical deterministic key for lossless speculative prefetch matching.
export function answerSpecKey(spec) {
  const s = validateAnswerSpec(spec);
  return JSON.stringify([s.site, s.command, s.screen, s.id, s.unit, s.asOf, s.locale ?? 'en', s.fields.id, s.fields.value, s.fields.unit]);
}

export function projectVoiceAnswer(payload, expected) {
  const spec = validateAnswerSpec(expected);
  const block = withheldAnswer;
  if (!record(payload) || ['site', 'command', 'screen'].some(k => !Object.hasOwn(payload, k) || payload[k] !== spec[k])) {
    return block('wrong_scope');
  }
  if (payload.status === 'no_rows') return block('no_rows');
  if (payload.status !== 'ok' || payload.count !== 1 || !Array.isArray(payload.rows) || payload.rows.length !== 1
      || (payload.notes !== undefined && (!Array.isArray(payload.notes) || payload.notes.length))
      || payload.nextPage != null || ['truncated', 'partial'].some(k => Object.hasOwn(payload, k) && payload[k] !== false)
      || (Object.hasOwn(payload, 'ok') && payload.ok !== true)) return block('unconfirmed');
  if (payload.asOf !== spec.asOf || (Object.hasOwn(payload, 'stale') && payload.stale !== false)) return block('stale');
  const row = payload.rows[0];
  const { id, unit, value: column } = spec.fields;
  if (!record(row) || !Object.hasOwn(row, id) || row[id] !== spec.id) return block('wrong_scope');
  if (!Object.hasOwn(row, unit) || row[unit] !== spec.unit) return block('wrong_unit');
  const value = Object.hasOwn(row, column) ? decimal(row[column]) : null;
  if (value === null) return block('unconfirmed');
  return speak(value, spec);
}

function speak(value, spec) {
  const text = spec.locale === 'ko' ? korean(value) + ' ' + units.get(spec.unit) + '입니다.' : value + ' ' + spec.unit;
  return { contract: VOICE_ANSWER_CONTRACT, ok: true, speakable: true, status: 'ok',
    value, unit: spec.unit, asOf: spec.asOf, text };
}

// Use only after the local daemon has verified the expected scope binding.
// Construct speech locally so the daemon can supply no arbitrary utterance.
export function checkBoundQuantity(reply, spec) {
  if (reply.httpStatus === 429) return withheldAnswer('rate_limited');
  if (reply.httpStatus === 403) return withheldAnswer('wrong_scope');
  if (reply.httpStatus === 504 || reply.errorCode === 'CLIENT_TIMEOUT') return withheldAnswer('deadline_exceeded');
  if (reply.httpStatus !== 200 || reply.daemonState !== 'fresh' || reply.contract !== VOICE_ANSWER_CONTRACT ||
      reply.ok !== true || reply.speakable !== true || reply.status !== 'ok' || reply.asOf !== spec.asOf ||
      reply.unit !== spec.unit || typeof reply.value !== 'string' || decimal(reply.value) !== reply.value) {
    return withheldAnswer('unconfirmed');
  }
  return speak(reply.value, spec);
}

const DEFAULTS = { totalMs: 1000, ttsMs: 200, playoutMs: 100, reserveMs: 150, validationMs: 10, lookupCapMs: 250 };
const duration = n => Number.isSafeInteger(n) && n >= 0;

// elapsedMs already includes inbound audio, endpointing, interpretation and queue time.
export function planVoiceTurn(options) {
  if (!allowed(options, ['elapsedMs', ...Object.keys(DEFAULTS)]) || !duration(options.elapsedMs)) {
    throw new TypeError('Provide elapsedMs and known time budgets in whole milliseconds');
  }
  const plan = { ...DEFAULTS, ...options };
  if (Object.keys(DEFAULTS).some(k => !duration(plan[k]) || plan[k] > 60000) || !plan.totalMs) {
    throw new RangeError('Invalid turn budget');
  }
  const { totalMs, elapsedMs, ttsMs, playoutMs, reserveMs, validationMs, lookupCapMs } = plan;
  const synthesisByMs = Math.max(0, totalMs - reserveMs - ttsMs - playoutMs);
  const lookupMs = Math.max(0, Math.min(lookupCapMs, synthesisByMs - elapsedMs - validationMs));
  const playbackByMs = Math.max(0, totalMs - reserveMs - playoutMs);
  return { contract: VOICE_PLAN_CONTRACT, totalMs, elapsedMs, synthesisByMs, playbackByMs, lookupMs, canStart: lookupMs > 0 };
}

// Times are caller-side offsets from speech end. Invalid and missing turns
// remain in the denominator. Late but correct observations retain their time.
export function scoreVoiceTurns(input) {
  if (!allowed(input, ['turns', 'targetMs']) || !Array.isArray(input.turns) ||
      input.turns.length < 1 || input.turns.length > 10000) throw new TypeError('Expected 1..10000 turns');
  const { turns, targetMs = 1000 } = input;
  if (!duration(targetMs) || !targetMs || targetMs > 60000) throw new RangeError('Invalid targetMs');
  const first = [], complete = [];
  let met = 0;
  let hasSpeculative = false, specHits = 0, specMisses = 0, specNone = 0;
  let hasBargeIn = false, bargeInCount = 0;
  for (const t of turns) {
    if (record(t)) {
      if (t.speculative === 'hit' || t.speculative === 'miss' || t.speculative === 'none') {
        hasSpeculative = true;
        if (t.speculative === 'hit') specHits++;
        else if (t.speculative === 'miss') specMisses++;
        else specNone++;
      }
      if (typeof t.bargeIn === 'boolean') {
        hasBargeIn = true;
        if (t.bargeIn) bargeInCount++;
      }
    }
    if (!record(t) || t.status !== 'ok' || t.cancelled !== false || t.previousSpeech !== false ||
        !['valueOk', 'unitOk', 'scopeOk', 'freshnessOk'].every(k => t[k] === true) ||
        ![t.firstValueMs, t.completeMs, t.uncertaintyMs].every(duration) || t.completeMs < t.firstValueMs ||
        !duration(t.firstValueMs + t.uncertaintyMs)) continue;
    const upper = t.firstValueMs + t.uncertaintyMs;
    if (upper <= targetMs) met++;
    first.push(upper);
    complete.push(t.completeMs);
  }
  // Unavailable values occupy the tail rather than improving the percentile.
  const p95 = values => values.sort((a, b) => a - b)[Math.ceil(turns.length * 0.95) - 1] ?? null;
  const result = { contract: VOICE_SCORE_CONTRACT, targetMs, attempts: turns.length, met,
    late: first.length - met, invalid: turns.length - first.length,
    firstUpperP95Ms: p95(first), completeP95Ms: p95(complete) };
  if (hasSpeculative) {
    const specTotal = specHits + specMisses;
    result.speculative = {
      hits: specHits,
      misses: specMisses,
      none: specNone,
      hitRateBps: specTotal > 0 ? Math.trunc((specHits * 10000) / specTotal) : null,
    };
  }
  if (hasBargeIn) result.bargeInCount = bargeInCount;
  return result;
}
