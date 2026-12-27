// Low-latency voice-agent helpers (zero dependencies, opt-in).
// Real-time conversational agents need a fast, predictable tool path: resolve a
// command locally (0 RTT), validate arguments before any network call or quota
// charge, emit a tiny speakable brief, and discard late results.
// End-to-end 1 s response time is NOT guaranteed by this module: upstream
// network/DB, LLM inference, and TTS synthesis are outside CLI control. This
// module bounds and measures only the CLI-controlled stages.

import fs from 'node:fs';
import { isPlaceholder } from './compact.mjs';
import { redactSecrets, scrubUntrustedText } from './scrubber.mjs';

export const VOICE_CONTRACT = 'agent-cli-kit/voice/v1';
export const COMMAND_INDEX_CONTRACT = 'agent-cli-kit/voice/command-index/v1';
export const VOICE_BRIEF_CONTRACT = 'agent-cli-kit/voice/brief/v1';
export const VOICE_SNAPSHOT_CONTRACT = 'agent-cli-kit/voice/snapshot/v1';

export const DEFAULT_VOICE_BUDGET_MS = 500;
// Recommended --budget-ms for a voice turn: Node process startup (~50 ms) happens
// before runReadCli() starts its deadline timer, so a smaller budget keeps the
// wall-clock CLI leg within a 1 s turn (250 ms + ~50 ms startup ≈ 300–310 ms p95).
export const RECOMMENDED_VOICE_BUDGET_MS = 250;
export const PROCESS_STARTUP_OVERHEAD_MS = 50;
export const VOICE_LIMITS = Object.freeze({
  budgetMs: Object.freeze({ min: 1, max: 60000, default: DEFAULT_VOICE_BUDGET_MS, recommended: RECOMMENDED_VOICE_BUDGET_MS }),
  briefBytes: Object.freeze({ min: 256, max: 4096, default: 512 }),
  snapshotBytes: 256 * 1024,
  snapshotFreshSec: 60,
  snapshotMaxStaleSec: 3600,
  maxStaleSec: Object.freeze({ min: 0, max: 604800 }),
  maxCommands: 200,
  maxAliasesPerCommand: 8,
  maxMetrics: 4,
  maxHeadlineChars: 160,
});

const object = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const round2 = (n) => Math.round(n * 100) / 100;

// --- text + matching helpers ------------------------------------------------

function cleanOneLine(value, max = 200) {
  const scrubbed = scrubUntrustedText(String(value ?? ''), { stripWhitespaceControls: true }).cleaned;
  const redacted = redactSecrets(scrubbed).text;
  return redacted.replace(/[\r\n\t]+/g, ' ').replace(/\s+/g, ' ').trim().slice(0, max);
}

// Canonical key: lowercase, runs of hyphen/underscore/slash/space become one space.
const canonicalKey = (s) => String(s ?? '').toLowerCase().replace(/[-_/\s]+/g, ' ').trim();
const subTokens = (s) => canonicalKey(s).split(' ').filter(Boolean);

function editDistance(a, b) {
  if (a === b) return 0;
  const m = a.length;
  const n = b.length;
  if (m === 0) return n;
  if (n === 0) return m;
  let prev = Array.from({ length: n + 1 }, (_, i) => i);
  for (let i = 1; i <= m; i++) {
    const cur = new Array(n + 1);
    cur[0] = i;
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost);
    }
    prev = cur;
  }
  return prev[n];
}

function commonPrefixLen(a, b) {
  const n = Math.min(a.length, b.length);
  let i = 0;
  while (i < n && a[i] === b[i]) i += 1;
  return i;
}

// --- command index ----------------------------------------------------------

const FLAG_NAME_RE = /^--[a-z0-9][a-z0-9-]*$/i;

function normalizeFlagList(list, { lowercase = false } = {}) {
  if (!Array.isArray(list)) return [];
  const out = [];
  for (const raw of list) {
    if (typeof raw !== 'string') continue;
    const flag = (lowercase ? raw.toLowerCase() : raw).trim();
    if (!FLAG_NAME_RE.test(flag) || out.includes(flag)) continue;
    out.push(flag);
  }
  return out;
}

function normalizeFlagSpec(spec) {
  if (!object(spec)) return null;
  const type = typeof spec.type === 'string' ? spec.type.toLowerCase() : null;
  const out = {};
  if (['int', 'number', 'enum', 'date', 'list', 'string'].includes(type)) out.type = type;
  if (type === 'enum' && Array.isArray(spec.values)) {
    const values = spec.values.filter((v) => typeof v === 'string' && v.length > 0 && v.length <= 64).slice(0, 50);
    if (values.length) out.values = values;
  }
  if (type === 'list' && Array.isArray(spec.allowed)) {
    const allowed = spec.allowed.filter((v) => typeof v === 'string' && v.length > 0 && v.length <= 64).slice(0, 100);
    if (allowed.length) out.allowed = allowed;
  }
  if (type === 'int' || type === 'number') {
    if (Number.isFinite(spec.min)) out.min = spec.min;
    if (Number.isFinite(spec.max)) out.max = spec.max;
  }
  if (type === 'string' && Number.isInteger(spec.maxLength) && spec.maxLength > 0 && spec.maxLength <= 4096) {
    out.maxLength = spec.maxLength;
  }
  return Object.keys(out).length ? out : null;
}

// Infers a flag spec from a usage placeholder token (e.g. `<n>`, `json|sarif`, `<YYYY-MM-DD>`).
function inferSpecFromPlaceholder(token) {
  if (typeof token !== 'string' || token.length === 0) return { spec: null, kind: 'switch' };
  const bare = token.replace(/^<|>$/g, '');
  if (token.includes('|')) {
    const values = bare.split('|').map((s) => s.trim().replace(/^<|>$/g, '')).filter(Boolean);
    if (values.length >= 2) return { spec: { type: 'enum', values }, kind: 'value' };
  }
  if (token.includes(',')) return { spec: { type: 'list' }, kind: 'value' };
  if (/^<(?:n|sec|ms|count|int)>$/i.test(token)) return { spec: { type: 'int' }, kind: 'value' };
  if (/^<.*(?:date|yyyy).*>$/i.test(token)) return { spec: { type: 'date' }, kind: 'value' };
  if (/^</.test(token)) return { spec: null, kind: 'value' };
  return { spec: null, kind: 'value' };
}

// Parses a schema usage string (e.g. `agent-cli-kit audit --project <dir> [--format json|sarif]`)
// into required/optional/switches/one_of/positionals/flag specs and a concise example.
function parseUsage(usage, commandName) {
  const required = [];
  const optional = [];
  const switches = [];
  const oneOf = [];
  const flags = {};
  const placeholders = new Map();
  let posMin = 0;
  let posMax = 0;
  const tokens = String(usage ?? '').trim().replace(/[\[\]()]/g, ' $& ').split(/\s+/).filter(Boolean);
  // Skip the program name and the command name tokens that precede the flags.
  const nameTokens = commandName.toLowerCase().split(/\s+/);
  let i = 0;
  if (tokens[0] && !tokens[0].startsWith('-') && tokens[0].toLowerCase() === 'agent-cli-kit') i = 1;
  while (i < tokens.length && nameTokens.length > 0 && tokens[i].toLowerCase() === nameTokens[0]) {
    nameTokens.shift();
    i += 1;
  }
  const stack = [];
  let currentGroup = null;
  const inOptional = () => stack.some((g) => g.type === 'optional' || g.type === 'group');
  while (i < tokens.length) {
    const tok = tokens[i];
    if (tok === '[') { stack.push({ type: 'optional' }); i += 1; continue; }
    if (tok === '(') {
      const group = { type: 'group', flags: [] };
      stack.push(group);
      currentGroup = group;
      i += 1;
      continue;
    }
    if (tok === ']' || tok === ')') {
      const closed = stack.pop();
      if (closed && closed.type === 'group') {
        if (closed.flags.length >= 2) oneOf.push([...new Set(closed.flags)]);
        currentGroup = null;
      }
      i += 1;
      continue;
    }
    if (tok === '|') { i += 1; continue; }
    if (FLAG_NAME_RE.test(tok)) {
      const flag = tok;
      let valueToken = null;
      if (tokens[i + 1] && tokens[i + 1] !== '|' && !['[', ']', '(', ')'].includes(tokens[i + 1]) && !tokens[i + 1].startsWith('--')) {
        valueToken = tokens[i + 1];
        i += 2;
      } else {
        i += 1;
      }
      const isGroup = stack.some((g) => g.type === 'group');
      if (valueToken === null) {
        if (!switches.includes(flag)) switches.push(flag);
      } else {
        const { spec } = inferSpecFromPlaceholder(valueToken);
        if (spec) flags[flag] = spec;
        placeholders.set(flag, valueToken);
        if (isGroup) {
          // alternatives inside ( ... | ... ) are recorded in one_of below
        } else if (inOptional()) {
          if (!optional.includes(flag)) optional.push(flag);
        } else if (!required.includes(flag)) {
          required.push(flag);
        }
      }
      if (currentGroup && currentGroup.type === 'group') {
        if (!currentGroup.flags.includes(flag)) currentGroup.flags.push(flag);
      }
      continue;
    }
    // Free positional placeholder (e.g. `[command]`, `list|get <id>|summary`).
    if (tok === 'list' || tok === 'get' || tok === 'summary') { i += 1; continue; }
    posMax += 1;
    if (!inOptional()) posMin += 1;
    i += 1;
  }
  for (const group of oneOf) {
    for (const flag of group) {
      const idx = required.indexOf(flag);
      if (idx !== -1) required.splice(idx, 1);
    }
  }
  const exampleParts = [commandName];
  for (const flag of required) {
    const ph = placeholders.get(flag);
    exampleParts.push(ph ? `${flag} ${ph}` : flag);
  }
  const example = cleanOneLine(exampleParts.join(' '), 120);
  return { required, optional, switches, one_of: oneOf, flags, positionals: posMax > 0 ? { min: posMin, max: posMax } : null, example };
}

function normalizeCommandDef(def) {
  if (!object(def)) throw new TypeError('command definition must be an object');
  const command = typeof def.command === 'string' ? def.command.trim().replace(/\s+/g, ' ') : '';
  if (!command || command.length > 64) throw new RangeError('command must be a non-empty string (<=64 chars)');
  const aliases = Array.isArray(def.aliases)
    ? [...new Set(def.aliases.filter((a) => typeof a === 'string').map((a) => a.trim().toLowerCase().replace(/\s+/g, ' ')).filter((a) => a && a.length <= 64 && a !== command.toLowerCase()))].slice(0, VOICE_LIMITS.maxAliasesPerCommand)
    : [];
  const required = normalizeFlagList(def.required);
  const optional = normalizeFlagList(def.optional).filter((f) => !required.includes(f));
  const switches = normalizeFlagList(def.switches).filter((f) => !required.includes(f) && !optional.includes(f));
  const oneOf = Array.isArray(def.one_of)
    ? def.one_of.map((g) => normalizeFlagList(g)).filter((g) => g.length >= 2)
    : [];
  const hasExplicitLists = required.length > 0 || optional.length > 0 || switches.length > 0 || oneOf.length > 0;
  const flags = {};
  if (object(def.flags)) {
    for (const [flag, rawSpec] of Object.entries(def.flags)) {
      if (!FLAG_NAME_RE.test(flag)) continue;
      const spec = normalizeFlagSpec(rawSpec);
      if (spec) flags[flag] = spec;
      if (!required.includes(flag) && !optional.includes(flag) && !switches.includes(flag) && !oneOf.flat().includes(flag)) {
        // Auto-classify spec-only flags only when the definition lists no flags at all.
        if (!hasExplicitLists) {
          if (spec) optional.push(flag);
          else switches.push(flag);
        }
      }
    }
  }
  let positionals = null;
  if (object(def.positionals)) {
    const min = Number.isInteger(def.positionals.min) && def.positionals.min > 0 ? def.positionals.min : 0;
    const max = Number.isInteger(def.positionals.max) && def.positionals.max > 0 ? def.positionals.max : 0;
    if (max > 0 && min <= max && max <= 16) positionals = { min, max };
  }
  const out = { command };
  if (aliases.length) out.aliases = aliases;
  if (required.length) out.required = required;
  if (optional.length) out.optional = optional;
  if (switches.length) out.switches = switches;
  if (oneOf.length) out.one_of = oneOf;
  if (positionals) out.positionals = positionals;
  if (Object.keys(flags).length) out.flags = flags;
  const example = typeof def.example === 'string' && def.example.trim().length > 0
    ? cleanOneLine(def.example, 120)
    : `${command}${required.map((f) => ` ${f}`).join('')}`;
  out.example = example;
  return out;
}

// Builds a compact, deterministic JSON command index an agent can load in one
// local read. Accepts:
//  - an array of { command, aliases?, required?, optional?, switches?, one_of?, positionals?, flags?, example? }
//  - a COMMAND_SCHEMAS-style map { "key mint": { usage, flags } }
//  - an existing command index { commands: [...] } (rebuilt in canonical form)
// options.aliases maps command -> alias[] to add.
export function buildCommandIndex(input, options = {}) {
  if (!object(options)) throw new TypeError('options must be an object');
  let defs = [];
  if (Array.isArray(input)) {
    defs = input;
  } else if (object(input) && Array.isArray(input.commands)) {
    defs = input.commands;
  } else if (object(input)) {
    for (const [command, schema] of Object.entries(input)) {
      if (!object(schema)) continue;
      const parsed = parseUsage(schema.usage ?? command, command);
      const listed = normalizeFlagList(schema.flags ?? []);
      for (const flag of listed) {
        if (!parsed.required.includes(flag) && !parsed.optional.includes(flag) &&
            !parsed.switches.includes(flag) && !parsed.one_of.flat().includes(flag)) {
          parsed.optional.push(flag);
        }
      }
      defs.push({ command, ...parsed });
    }
  } else {
    throw new TypeError('buildCommandIndex expects an array, a schema map, or an index object');
  }
  if (defs.length > VOICE_LIMITS.maxCommands) throw new RangeError(`command index exceeds ${VOICE_LIMITS.maxCommands} commands`);
  const aliasMap = object(options.aliases) ? options.aliases : {};
  const defsResolved = [];
  const seen = new Set();
  for (const raw of defs) {
    if (!object(raw)) throw new TypeError('command definition must be an object');
    const def = normalizeCommandDef({
      ...raw,
      aliases: [
        ...(Array.isArray(raw.aliases) ? raw.aliases : []),
        ...(Array.isArray(aliasMap[raw.command]) ? aliasMap[raw.command] : []),
      ],
    });
    const key = def.command.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    defsResolved.push(def);
  }
  const commands = defsResolved.sort((a, b) => a.command.localeCompare(b.command));
  // Hoist identical flag specs into one shared map instead of repeating them per command.
  const carriedSpecs = (object(input) && !Array.isArray(input) && Array.isArray(input.commands) && object(input.flag_specs)) ? input.flag_specs : {};
  const flagSpecs = hoistFlagSpecs(commands, carriedSpecs);
  const aliases = {};
  for (const def of commands) {
    for (const alias of def.aliases ?? []) {
      const key = canonicalKey(alias);
      if (key && !Object.hasOwn(aliases, key)) aliases[key] = def.command;
    }
  }
  const out = { contract: COMMAND_INDEX_CONTRACT, commands };
  if (flagSpecs) out.flag_specs = flagSpecs;
  if (Object.keys(aliases).length) out.aliases = aliases;
  return out;
}

function hoistFlagSpecs(commands, baseSpecs = {}) {
  const perFlag = new Map();
  const consider = (flag, spec) => {
    const json = JSON.stringify(spec);
    const cur = perFlag.get(flag);
    if (!cur) perFlag.set(flag, { json, spec, conflict: false });
    else if (cur.json !== json) cur.conflict = true;
  };
  for (const [flag, rawSpec] of Object.entries(baseSpecs)) {
    if (!FLAG_NAME_RE.test(flag)) continue;
    const spec = normalizeFlagSpec(rawSpec);
    if (spec) consider(flag, spec);
  }
  for (const def of commands) {
    for (const [flag, spec] of Object.entries(def.flags ?? {})) consider(flag, spec);
  }
  const shared = {};
  for (const flag of [...perFlag.keys()].sort()) {
    const entry = perFlag.get(flag);
    if (!entry.conflict) shared[flag] = entry.spec;
  }
  for (const def of commands) {
    if (!def.flags) continue;
    for (const flag of Object.keys(shared)) delete def.flags[flag];
    if (Object.keys(def.flags).length === 0) delete def.flags;
  }
  return Object.keys(shared).length ? shared : null;
}

// Resolves a spoken/abbreviated command query against the local index (0 RTT).
// Match kinds: exact > alias > normalized (hyphen/underscore/space) > tokens
// (order-independent subset) > typo (edit distance 1-2). Ambiguous ties and
// misses return ranked candidates plus a suggestion instead of guessing.
export function resolveCommandAlias(index, query) {
  if (!object(index) || !Array.isArray(index.commands)) throw new TypeError('index must come from buildCommandIndex');
  const rawQuery = String(query ?? '').trim();
  const rawTokens = rawQuery.split(/\s+/).filter(Boolean);
  const tokens = [];
  for (let i = 0; i < rawTokens.length; i++) {
    const t = rawTokens[i];
    if (t.startsWith('-')) {
      // Skip a flag and its likely value token (e.g. `--fields id,status`).
      if (!t.includes('=') && rawTokens[i + 1] && !rawTokens[i + 1].startsWith('-')) i += 1;
      continue;
    }
    if (t.toLowerCase() === 'agent-cli-kit') continue;
    tokens.push(t);
  }
  const q = tokens.join(' ').toLowerCase();
  const qKey = canonicalKey(q);
  if (!qKey) return { matched: false, query: rawQuery, reason: 'empty_query', candidates: [], suggestion: null };
  const qTokens = subTokens(q);
  const scored = new Map(); // command -> best {command, matchedAs, match, score}
  const consider = (command, entry, match, score, matchedAs) => {
    const prev = scored.get(command);
    if (!prev || score > prev.score) scored.set(command, { command, matchedAs, match, score: round2(score), entry });
  };
  for (const def of index.commands) {
    const entries = [
      { value: def.command, isAlias: false },
      ...(def.aliases ?? []).map((a) => ({ value: a, isAlias: true })),
    ];
    for (const entry of entries) {
      const entryLower = entry.value.toLowerCase();
      const entryKey = canonicalKey(entryLower);
      if (!entryKey) continue;
      if (q === entryLower) {
        consider(def.command, entry.value, entry.isAlias ? 'alias' : 'exact', entry.isAlias ? 0.98 : 1, entry.value);
        continue;
      }
      if (qKey === entryKey) {
        consider(def.command, entry.value, 'normalized', 0.95, entry.value);
        continue;
      }
      // Token subset (either direction): every query token appears in the entry tokens, or the
      // query is a permutation of the entry tokens. Extra unknown tokens never match.
      const entryTokens = subTokens(entryLower);
      if (qTokens.length > 0 && qTokens.every((t) => entryTokens.includes(t))) {
        const score = 0.5 + 0.4 * (qTokens.length / entryTokens.length);
        consider(def.command, entry.value, 'tokens', score, entry.value);
      } else if (qTokens.length === entryTokens.length && entryTokens.length > 0 && entryTokens.every((t) => qTokens.includes(t))) {
        consider(def.command, entry.value, 'tokens', 0.65, entry.value);
      }
      // Typo tolerance on the whole normalized phrase.
      const dist = editDistance(qKey, entryKey);
      const len = Math.max(qKey.length, entryKey.length);
      if (qKey[0] === entryKey[0] && ((len >= 4 && dist === 1) || (len >= 5 && dist === 2 && len <= 24))) {
        consider(def.command, entry.value, 'typo', 0.75 - 0.05 * dist, entry.value);
      } else if (qTokens.length === entryTokens.length && qTokens.length > 0) {
        // Typo in a single token: "key mnt" -> "key mint".
        let diff = 0;
        let single = true;
        for (let k = 0; k < qTokens.length; k++) {
          if (qTokens[k] === entryTokens[k]) continue;
          const d = editDistance(qTokens[k], entryTokens[k]);
          const tlen = Math.max(qTokens[k].length, entryTokens[k].length);
          if (d === 1 && tlen >= 3) diff += 1;
          else { single = false; break; }
        }
        if (single && diff === 1) consider(def.command, entry.value, 'typo', 0.7, entry.value);
      }
    }
  }
  const ranked = [...scored.values()].sort((a, b) => b.score - a.score || a.command.localeCompare(b.command));
  const candidates = ranked.slice(0, 3).map((c) => ({ command: c.command, score: c.score, match: c.match }));
  if (ranked.length === 0) {
    // Low-confidence candidates: shared/prefix tokens, so a near-miss still gets a suggestion.
    const fallback = [];
    for (const def of index.commands) {
      let best = 0;
      for (const entry of [def.command, ...(def.aliases ?? [])]) {
        const et = subTokens(entry.toLowerCase());
        let shared = 0;
        for (const qt of qTokens) {
          if (et.some((t) => t === qt || (t.length >= 3 && qt.length >= 3 && (t.startsWith(qt) || qt.startsWith(t))) ||
              (t.length >= 4 && qt.length >= 4 && (editDistance(t, qt) <= 1 || commonPrefixLen(t, qt) >= 4)))) shared += 1;
        }
        const union = new Set([...qTokens, ...et]).size;
        const score = union > 0 ? shared / union : 0;
        if (score > best) best = score;
      }
      if (best > 0) fallback.push({ command: def.command, score: round2(best * 0.6), match: 'candidate' });
    }
    fallback.sort((a, b) => b.score - a.score || a.command.localeCompare(b.command));
    const nearMisses = fallback.slice(0, 3);
    return { matched: false, query: rawQuery, reason: 'no_match', candidates: nearMisses, suggestion: nearMisses[0]?.command ?? null };
  }
  if (ranked.length > 1 && ranked[0].score === ranked[1].score && ranked[0].score < 0.95) {
    return { matched: false, query: rawQuery, reason: 'ambiguous', candidates, suggestion: candidates[0].command };
  }
  const best = ranked[0];
  return {
    matched: true,
    command: best.command,
    matched_as: best.matchedAs,
    match: best.match,
    score: best.score,
  };
}

// --- local preflight validation ---------------------------------------------

function validateFlagValue(value, spec) {
  if (!spec) return null;
  if (typeof value !== 'string' || value.length === 0) return 'value is required';
  if (spec.type === 'int') {
    if (!/^-?\d+$/.test(value)) return 'expected an integer';
    const n = Number(value);
    if (!Number.isSafeInteger(n)) return 'expected a safe integer';
    if (spec.min !== undefined && n < spec.min) return `must be >= ${spec.min}`;
    if (spec.max !== undefined && n > spec.max) return `must be <= ${spec.max}`;
    return null;
  }
  if (spec.type === 'number') {
    if (!/^(?:0|[1-9]\d*)(?:\.\d{1,3})?$/.test(value)) return 'expected a non-negative number with up to 3 decimals';
    const n = Number(value);
    if (!Number.isFinite(n)) return 'expected a finite number';
    if (spec.min !== undefined && n < spec.min) return `must be >= ${spec.min}`;
    if (spec.max !== undefined && n > spec.max) return `must be <= ${spec.max}`;
    return null;
  }
  if (spec.type === 'enum') {
    const values = Array.isArray(spec.values) ? spec.values : [];
    if (!values.includes(value)) return `expected one of: ${values.join(', ')}`;
    return null;
  }
  if (spec.type === 'date') {
    if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) return 'expected YYYY-MM-DD';
    const d = new Date(`${value}T00:00:00Z`);
    if (Number.isNaN(d.getTime()) || d.toISOString().slice(0, 10) !== value) return 'expected a valid calendar date (YYYY-MM-DD)';
    return null;
  }
  if (spec.type === 'list') {
    const parts = value.split(',').map((s) => s.trim());
    if (parts.some((p) => p.length === 0)) return 'expected a comma-separated list of non-empty values';
    if (Array.isArray(spec.allowed)) {
      const bad = parts.find((p) => !spec.allowed.includes(p));
      if (bad !== undefined) return `unsupported value "${cleanOneLine(bad, 32)}"; allowed: ${spec.allowed.join(', ')}`;
    }
    return null;
  }
  if (spec.type === 'string') {
    const max = spec.maxLength ?? 1024;
    if (value.length > max) return `must be at most ${max} characters`;
    if (/[\u0000-\u001f\u007f]/.test(value)) return 'must not contain control characters';
    return null;
  }
  return null;
}

// Validates a command + argv locally (0 I/O) before any network call or quota
// charge. Returns structured fix hints (suggestion / expectedFlags / expectedValues).
export function validateCommandArgs(index, commandQuery, argv = []) {
  const resolved = resolveCommandAlias(index, commandQuery);
  if (!resolved.matched) {
    return {
      ok: false,
      errorCode: 'UNKNOWN_COMMAND',
      message: `Unknown command "${cleanOneLine(resolved.query ?? commandQuery, 64)}"`,
      suggestion: resolved.suggestion ? { command: resolved.suggestion } : null,
      candidates: resolved.candidates,
      expectedCommands: index.commands.map((c) => c.command).slice(0, 25),
    };
  }
  const def = index.commands.find((c) => c.command === resolved.command);
  const required = def.required ?? [];
  const optional = def.optional ?? [];
  const switches = def.switches ?? [];
  const oneOf = def.one_of ?? [];
  const specs = { ...(object(index.flag_specs) ? index.flag_specs : {}), ...(def.flags ?? {}) };
  const allFlags = [...new Set([...required, ...optional, ...switches, ...oneOf.flat()])];
  const expectedFlags = allFlags;
  const example = def.example ?? def.command;
  if (!Array.isArray(argv)) {
    return { ok: false, errorCode: 'INVALID_ARGV', message: 'argv must be an array of string tokens', suggestion: { example }, expectedFlags };
  }
  const tokens = argv.map((t) => String(t));
  const parsed = {};
  const positionals = [];
  const unknownFlags = [];
  const duplicateFlags = [];
  const invalidFlags = [];
  const flagInfo = (flag) => {
    const isSwitch = switches.includes(flag);
    const isKnown = allFlags.includes(flag);
    return { isSwitch, isKnown };
  };
  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i];
    if (tok.startsWith('--')) {
      const eq = tok.indexOf('=');
      const flag = eq === -1 ? tok : tok.slice(0, eq);
      const inlineValue = eq === -1 ? undefined : tok.slice(eq + 1);
      const { isSwitch, isKnown } = flagInfo(flag);
      if (!isKnown) {
        let best = null;
        let bestD = Infinity;
        for (const candidate of allFlags) {
          const d = editDistance(flag.toLowerCase(), candidate.toLowerCase());
          if (d < bestD) { bestD = d; best = candidate; }
        }
        unknownFlags.push(flag);
        if (best && bestD <= 2) invalidFlags.push({ flag, message: `unknown flag; did you mean ${best}?` });
        // Consume the likely value token so it is not misreported as a positional arg.
        if (inlineValue === undefined && tokens[i + 1] !== undefined && !tokens[i + 1].startsWith('--')) i += 1;
        continue;
      }
      if (Object.hasOwn(parsed, flag)) duplicateFlags.push(flag);
      if (isSwitch) {
        if (inlineValue !== undefined) {
          invalidFlags.push({ flag, message: 'switch flag takes no value' });
        }
        parsed[flag] = true;
        continue;
      }
      let value = inlineValue;
      if (value === undefined) {
        const next = tokens[i + 1];
        if (next === undefined || next.startsWith('--')) {
          invalidFlags.push({ flag, message: 'missing value' });
          parsed[flag] = null;
          continue;
        }
        value = next;
        i += 1;
      }
      parsed[flag] = value;
      const err = validateFlagValue(value, specs[flag]);
      if (err) invalidFlags.push({ flag, message: err, got: value, expected: specs[flag] ?? null });
    } else {
      positionals.push(tok);
    }
  }
  const posSpec = def.positionals ?? null;
  const posMin = posSpec?.min ?? 0;
  const posMax = posSpec?.max ?? 0;
  if (unknownFlags.length > 0) {
    const first = invalidFlags.find((x) => unknownFlags.includes(x.flag));
    return {
      ok: false, errorCode: 'UNKNOWN_FLAG',
      message: `Unknown flag ${cleanOneLine(unknownFlags[0], 64)} for "${def.command}"`,
      suggestion: first ? { flag: first.message.replace(/^unknown flag; did you mean /, '').replace(/\?$/, ''), example } : { example },
      unknownFlags,
      expectedFlags,
    };
  }
  if (duplicateFlags.length > 0) {
    return {
      ok: false, errorCode: 'DUPLICATE_FLAG',
      message: `Duplicate flag ${cleanOneLine(duplicateFlags[0], 64)}`,
      suggestion: { example }, duplicateFlags, expectedFlags,
    };
  }
  if (positionals.length < posMin) {
    return {
      ok: false, errorCode: 'MISSING_POSITIONAL_ARG',
      message: `Command "${def.command}" requires ${posMin} positional argument(s)`,
      suggestion: { example }, expectedFlags, positionals: { min: posMin, max: posMax, got: positionals.length },
    };
  }
  if (positionals.length > posMax) {
    return {
      ok: false, errorCode: 'UNEXPECTED_ARG',
      message: `Command "${def.command}" accepts at most ${posMax} positional argument(s)`,
      suggestion: { example }, expectedFlags, positionals: { min: posMin, max: posMax, got: positionals.length },
    };
  }
  const missingFlags = required.filter((f) => !Object.hasOwn(parsed, f));
  const missingOneOf = oneOf.filter((group) => !group.some((f) => Object.hasOwn(parsed, f)));
  if (missingFlags.length > 0 || missingOneOf.length > 0) {
    return {
      ok: false, errorCode: 'MISSING_REQUIRED_FLAG',
      message: `Missing required flag(s) for "${def.command}": ${[...missingFlags, ...missingOneOf.map((g) => g.join(' | '))].join(', ')}`,
      suggestion: { example }, missingFlags, expectedOneOf: missingOneOf, expectedFlags,
    };
  }
  if (invalidFlags.length > 0) {
    return {
      ok: false, errorCode: 'INVALID_FLAG_VALUE',
      message: `Invalid value for ${cleanOneLine(invalidFlags[0].flag, 64)}: ${cleanOneLine(invalidFlags[0].message, 120)}`,
      suggestion: { flag: invalidFlags[0].flag, expected: invalidFlags[0].expected ?? null, example },
      invalidFlags, expectedFlags,
    };
  }
  return {
    ok: true,
    command: def.command,
    matched_as: resolved.matched_as,
    match: resolved.match,
    flags: parsed,
    positionals,
    local: true,
    network_calls: 0,
  };
}

// --- voice brief ------------------------------------------------------------

const METRIC_SKIP_KEYS = new Set(['next_cursor', 'nextCursor', 'truncated', 'instructions', 'details', 'detail', 'rows', 'raw']);
const METRIC_SKIP_NAME = /(?:token|secret|password|authorization|bearer)/i;

function sanitizeScalar(value, max = 40) {
  if (typeof value === 'number') return Number.isFinite(value) ? value : null;
  if (typeof value === 'boolean') return value;
  if (typeof value === 'string') {
    if (isPlaceholder(value)) return null;
    const clean = cleanOneLine(value, max);
    return clean.length ? clean : null;
  }
  return null;
}

function collectMetrics(source, limit) {
  if (!object(source)) return [];
  const entries = Object.keys(source)
    .filter((key) => !METRIC_SKIP_KEYS.has(key) && !METRIC_SKIP_NAME.test(key))
    .map((key) => {
      const value = sanitizeScalar(source[key]);
      const name = cleanOneLine(key, 24);
      if (value === null || !name) return null;
      // Voice priority: status-like fields first, then numbers/booleans, then text.
      const priority = /^(?:status|state|level|alert)$/i.test(key) ? 0
        : typeof value !== 'string' ? 1
          : 2;
      return { name, value, priority, key };
    })
    .filter(Boolean)
    .sort((a, b) => a.priority - b.priority || a.key.localeCompare(b.key));
  return entries.slice(0, limit).map(({ name, value }) => ({ name, value }));
}

function briefLabel(options) {
  const resource = options.resource ? cleanOneLine(options.resource, 32) : 'result';
  const action = options.action ? cleanOneLine(options.action, 16) : '';
  const id = options.id ? cleanOneLine(options.id, 32) : '';
  return { label: [resource, action].filter(Boolean).join(' '), id };
}

function describeBriefStatus(options, count) {
  if (options.status) return options.status;
  if (options.ok === false) return 'error';
  if (options.stale) return 'stale';
  if (count === 0) return 'empty';
  if (options.partial === 'partial') return 'partial';
  return 'ok';
}

function buildHeadline({ label, id, shape, count, metrics, status, stale, ageSec, partial, truncated, headlineOverride }) {
  if (headlineOverride) return cleanOneLine(headlineOverride, VOICE_LIMITS.maxHeadlineChars);
  if (status === 'empty') return `${label}: no items`;
  if (shape === 'overview') {
    const top = metrics.slice(0, 2).map((m) => `${m.name} ${m.value}`).join(', ');
    return cleanOneLine(`${label}: ${count} groups${top ? ` (${top})` : ''}${partial ? ' partial' : ''}`, VOICE_LIMITS.maxHeadlineChars);
  }
  if (shape === 'single') {
    const top = metrics.slice(0, 2).map((m) => `${m.name} ${m.value}`).join(', ');
    return cleanOneLine(`${label}${id ? ` ${id}` : ''}: ${top || '1 record'}${partial ? ' partial' : ''}`, VOICE_LIMITS.maxHeadlineChars);
  }
  const unit = count === 1 ? 'item' : 'items';
  return cleanOneLine(`${label}: ${count} ${unit}${truncated ? ', more available' : ''}${partial ? ' partial' : ''}`, VOICE_LIMITS.maxHeadlineChars);
}

// Formats a read-result/overview payload into a tiny speakable brief. The
// serialized JSON is always <= maxBytes (default 512): metrics are dropped
// from the end first, then the headline is shortened, and `truncated: true`
// is set whenever data had to be cut. Untrusted strings are scrubbed and
// secret-redacted before they reach a voice channel.
export function formatVoiceBrief(payload, options = {}) {
  if (!object(options)) throw new TypeError('options must be an object');
  const cap = Number.isInteger(options.maxBytes)
    ? Math.min(VOICE_LIMITS.briefBytes.max, Math.max(VOICE_LIMITS.briefBytes.min, options.maxBytes))
    : VOICE_LIMITS.briefBytes.default;
  const { label, id } = briefLabel(options);
  const body = object(payload) ? payload : {};
  const hasItems = Array.isArray(body.items);
  const hasGroups = Array.isArray(body.groups);
  const hasData = object(body.data);
  let shape = 'list';
  let count = 0;
  let metricSource = null;
  let resultTruncated = false;
  if (hasItems) {
    shape = 'list';
    count = body.items.length;
    resultTruncated = body.truncated === true || (body.next_cursor !== null && body.next_cursor !== undefined);
    const merged = {};
    if (object(body.items[0])) Object.assign(merged, body.items[0]);
    if (object(body.totals)) Object.assign(merged, body.totals);
    if (!Object.hasOwn(merged, 'count')) merged.count = count;
    metricSource = merged;
  } else if (hasGroups) {
    shape = 'overview';
    count = body.groups.length;
    resultTruncated = body.truncated === true;
    metricSource = object(body.totals) ? body.totals : null;
    const totalsCopy = object(metricSource) ? { ...metricSource } : {};
    if (!Object.hasOwn(totalsCopy, 'count') && !Object.hasOwn(totalsCopy, 'groups')) totalsCopy.groups = count;
    metricSource = totalsCopy;
  } else if (hasData) {
    shape = 'single';
    count = 1;
    metricSource = body.data;
  } else {
    shape = 'single';
    count = Object.keys(body).length > 0 ? 1 : 0;
    metricSource = body;
    resultTruncated = body.truncated === true;
  }
  const metrics = collectMetrics(metricSource, VOICE_LIMITS.maxMetrics);
  const status = describeBriefStatus(options, hasItems || hasGroups ? count : 1);
  const stale = Boolean(options.stale);
  const ageSec = Number.isFinite(options.ageSec) && options.ageSec >= 0 ? Math.floor(options.ageSec) : 0;
  const partial = status === 'partial' || options.partial === 'partial';
  const asOfRaw = options.asOf ?? body.asOf ?? body.as_of ?? null;
  const asOf = typeof asOfRaw === 'string' && asOfRaw.length > 0 && asOfRaw.length <= 40 && !/[\u0000-\u001f\u007f]/.test(asOfRaw)
    ? cleanOneLine(asOfRaw, 32)
    : null;
  const headline = buildHeadline({ label, id, shape, count, metrics, status, stale, ageSec, partial, truncated: resultTruncated, headlineOverride: options.headline });
  const stalePhrase = stale ? ` (cached, ${ageSec} sec old)` : '';
  const text = cleanOneLine(`${headline}${stalePhrase}`, VOICE_LIMITS.maxHeadlineChars + 48);
  const brief = {
    ok: options.ok !== false,
    contract: VOICE_BRIEF_CONTRACT,
    headline,
    text,
    metrics,
    status,
    asOf,
    stale,
    ageSec,
    truncated: resultTruncated,
  };
  if (typeof options.reason === 'string' && options.reason.length > 0) brief.reason = cleanOneLine(options.reason, 48);
  if (options.refreshRecommended === true) brief.refreshRecommended = true;
  if (options.snapshotWritten === false) brief.snapshotWritten = false;
  if (options.snapshotUsed === true) brief.snapshotUsed = true;
  // Fit into the byte cap honestly.
  let briefTruncated = false;
  const size = () => Buffer.byteLength(JSON.stringify(brief), 'utf8');
  while (size() > cap) {
    if (brief.metrics.length > 0) {
      brief.metrics.pop();
      briefTruncated = true;
      continue;
    }
    if (brief.text !== brief.headline) {
      brief.text = brief.headline;
      briefTruncated = true;
      continue;
    }
    if (brief.headline.length > 12) {
      brief.headline = `${brief.headline.slice(0, Math.max(8, brief.headline.length - 8)).trimEnd()}…`;
      brief.text = brief.headline;
      briefTruncated = true;
      continue;
    }
    if (brief.asOf !== null) {
      brief.asOf = null;
      briefTruncated = true;
      continue;
    }
    if (Object.hasOwn(brief, 'reason')) {
      delete brief.reason;
      briefTruncated = true;
      continue;
    }
    if (Object.hasOwn(brief, 'refreshRecommended')) {
      delete brief.refreshRecommended;
      briefTruncated = true;
      continue;
    }
    if (Object.hasOwn(brief, 'snapshotWritten')) {
      delete brief.snapshotWritten;
      briefTruncated = true;
      continue;
    }
    if (Object.hasOwn(brief, 'snapshotUsed')) {
      delete brief.snapshotUsed;
      briefTruncated = true;
      continue;
    }
    break;
  }
  if (briefTruncated) brief.truncated = true;
  return brief;
}

// --- hard-deadline budget ---------------------------------------------------

// A timer cannot interrupt synchronous code. Check elapsed time again at
// completion. Only the explicit legacy fallback may supply stale data.
export async function runWithBudget(task, {
  budgetMs = DEFAULT_VOICE_BUDGET_MS,
  nowMs = Date.now,
  snapshot = null,
  maxStaleSec = VOICE_LIMITS.snapshotMaxStaleSec,
  signal: parent = null,
} = {}) {
  if (typeof task !== 'function') throw new TypeError('task must be a function');
  if (!Number.isInteger(budgetMs) || budgetMs < VOICE_LIMITS.budgetMs.min || budgetMs > VOICE_LIMITS.budgetMs.max) {
    throw new RangeError(`budgetMs must be an integer within ${VOICE_LIMITS.budgetMs.min}..${VOICE_LIMITS.budgetMs.max}`);
  }
  if (typeof nowMs !== 'function') throw new TypeError('nowMs must be a function');
  if (parent !== null && !(parent instanceof AbortSignal)) throw new TypeError('Invalid signal');
  const cancelled = elapsedMs => ({ ok: false, reason: 'cancelled', errorCode: 'CANCELLED', elapsedMs });
  if (parent?.aborted) return cancelled(0);
  const monotonicStart = performance.now();
  const startedAt = nowMs();
  const controller = new AbortController();
  let timer = null;
  let onCancel;
  const timeoutPromise = new Promise((resolve) => {
    onCancel = () => {
      resolve({ kind: 'cancelled' });
      controller.abort();
    };
    parent?.addEventListener('abort', onCancel, { once: true });
    timer = setTimeout(() => {
      resolve({ kind: 'timeout' });
      controller.abort();
    }, budgetMs);
    // The timer stays ref'd while the task is pending: if the task hangs with no
    // open handles (e.g. an injected fake fetch), the process must still wake at
    // the deadline instead of exiting with an unsettled promise. It is always
    // cleared in the finally block once the race settles.
  });
  let taskPromise;
  try {
    taskPromise = Promise.resolve().then(() => {
      if (controller.signal.aborted) return;
      return task({ signal: controller.signal, deadlineAt: startedAt + budgetMs });
    });
  } catch (err) {
    taskPromise = Promise.reject(err);
  }
  // Prevent an unhandled rejection if the timeout wins and the task rejects later.
  taskPromise.catch(() => {});
  const wrapped = taskPromise.then(
    (value) => ({ kind: 'resolved', value }),
    (error) => ({ kind: 'rejected', error }),
  );
  let race;
  try {
    race = await Promise.race([wrapped, timeoutPromise]);
  } finally {
    if (timer !== null) clearTimeout(timer);
    parent?.removeEventListener('abort', onCancel);
  }
  const elapsedMs = Math.max(0, nowMs() - startedAt, Math.floor(performance.now() - monotonicStart));
  if (parent?.aborted || race.kind === 'cancelled') return cancelled(elapsedMs);
  if (elapsedMs >= budgetMs || !Number.isFinite(elapsedMs)) {
    controller.abort();
    race = { kind: 'timeout' };
  }
  if (race.kind === 'resolved') {
    return { ok: true, reason: 'ok', value: race.value, elapsedMs, stale: false };
  }
  if (race.kind === 'rejected') {
    return { ok: false, reason: 'error', error: race.error, elapsedMs };
  }
  // Deadline exceeded: attempt a local snapshot fallback.
  let snap = snapshot;
  if (typeof snap === 'function') {
    try { snap = await snap(); } catch { snap = null; }
  }
  if (parent?.aborted) return cancelled(elapsedMs);
  const ageSec = object(snap) && Number.isFinite(snap.ageSec) ? Math.max(0, Math.floor(snap.ageSec)) : null;
  const usable = object(snap) && (snap.state === 'fresh' || snap.state === 'stale') &&
    object(snap.payload) && ageSec !== null && ageSec <= maxStaleSec;
  if (usable) {
    return {
      ok: true,
      reason: 'deadline_exceeded',
      value: snap.payload,
      stale: true,
      ageSec,
      snapshotState: snap.state,
      ...(object(snap.readBasis) ? { readBasis: snap.readBasis } : {}),
      refreshRecommended: true,
      elapsedMs,
      budgetMs,
    };
  }
  return {
    ok: false,
    reason: 'deadline_exceeded',
    errorCode: 'DEADLINE_EXCEEDED',
    snapshotState: object(snap) ? (snap.state ?? 'missing') : 'missing',
    snapshotReason: object(snap) && typeof snap.reason === 'string' ? snap.reason : null,
    elapsedMs,
    budgetMs,
  };
}

// --- bounded local snapshot cache ------------------------------------------

function validateSnapshotPath(filePath) {
  if (typeof filePath !== 'string') throw new TypeError('snapshot path must be a string');
  if (filePath.length === 0 || filePath.length > 1024 || /[\u0000-\u001f\u007f]/.test(filePath)) {
    throw new RangeError('snapshot path must be 1..1024 chars without control characters');
  }
}

// Reads the single-file snapshot and reports fresh/stale/missing/expired
// honestly. Unreadable, oversized, or malformed snapshots report `missing`
// with a reason instead of throwing.
export function readFreshSnapshot(filePath, {
  nowMs = Date.now,
  freshSec = VOICE_LIMITS.snapshotFreshSec,
  maxStaleSec = VOICE_LIMITS.snapshotMaxStaleSec,
  maxBytes = VOICE_LIMITS.snapshotBytes,
} = {}) {
  validateSnapshotPath(filePath);
  if (typeof nowMs !== 'function') throw new TypeError('nowMs must be a function');
  if (!Number.isFinite(freshSec) || freshSec < 0) throw new RangeError('freshSec must be >= 0');
  if (!Number.isFinite(maxStaleSec) || maxStaleSec < 0) throw new RangeError('maxStaleSec must be >= 0');
  if (!Number.isSafeInteger(maxBytes) || maxBytes <= 0) throw new RangeError('maxBytes must be a positive integer');
  const missing = (reason) => ({ state: 'missing', reason, ageSec: null, ageMs: null, storedAt: null, storedAtMs: null, request: null, payload: null, bytes: 0 });
  let stat;
  try { stat = fs.statSync(filePath); }
  catch (err) {
    if (err && err.code === 'ENOENT') return missing('not_found');
    return missing('unreadable');
  }
  if (!stat.isFile()) return missing('not_a_file');
  if (stat.size > maxBytes) return { ...missing('too_large'), bytes: stat.size };
  let raw;
  try { raw = fs.readFileSync(filePath, 'utf8').replace(/^\uFEFF/, ''); }
  catch { return missing('unreadable'); }
  const bytes = Buffer.byteLength(raw, 'utf8');
  if (bytes > maxBytes) return { ...missing('too_large'), bytes };
  let parsed;
  try { parsed = JSON.parse(raw); } catch { return missing('invalid_json'); }
  if (!object(parsed) || parsed.contract !== VOICE_SNAPSHOT_CONTRACT || !object(parsed.payload)) {
    return { ...missing('invalid_shape'), bytes };
  }
  const storedAtMs = Number.isFinite(parsed.storedAtMs)
    ? parsed.storedAtMs
    : typeof parsed.storedAt === 'string' && !Number.isNaN(Date.parse(parsed.storedAt))
      ? Date.parse(parsed.storedAt)
      : null;
  if (storedAtMs === null) return { ...missing('invalid_shape'), bytes };
  const ageMs = Math.max(0, nowMs() - storedAtMs);
  const ageSec = Math.floor(ageMs / 1000);
  // Expiry wins over freshness when the caller sets maxStaleSec below freshSec.
  const state = ageMs > maxStaleSec * 1000 ? 'expired' : ageMs <= freshSec * 1000 ? 'fresh' : 'stale';
  return {
    state,
    reason: null,
    ageSec,
    ageMs,
    storedAt: new Date(storedAtMs).toISOString(),
    storedAtMs,
    request: typeof parsed.request === 'string' && parsed.request.length <= 2048 ? parsed.request : null,
    payload: parsed.payload,
    ...(object(parsed.readBasis) ? { readBasis: parsed.readBasis } : {}),
    bytes,
  };
}

// Atomically writes a bounded snapshot ({storedAt, request, payload}). Temp file
// is created with POSIX mode 0600 (best-effort on Windows) and renamed over the
// destination; a failed write cleans up its temp file.
export function writeSnapshot(filePath, payload, {
  nowMs = Date.now,
  request = null,
  readBasis = null,
  maxBytes = VOICE_LIMITS.snapshotBytes,
} = {}) {
  validateSnapshotPath(filePath);
  if (!object(payload)) throw new TypeError('snapshot payload must be a plain object');
  if (typeof nowMs !== 'function') throw new TypeError('nowMs must be a function');
  if (!Number.isSafeInteger(maxBytes) || maxBytes <= 0) throw new RangeError('maxBytes must be a positive integer');
  if (request !== null && (typeof request !== 'string' || request.length === 0 || request.length > 2048 || /[\u0000-\u001f\u007f]/.test(request))) {
    throw new RangeError('request must be null or a 1..2048 char string without control characters');
  }
  if (readBasis !== null && !object(readBasis)) throw new TypeError('readBasis must be null or an object');
  const now = nowMs();
  const body = JSON.stringify({
    contract: VOICE_SNAPSHOT_CONTRACT,
    storedAt: new Date(now).toISOString(),
    storedAtMs: now,
    request,
    payload,
    ...(readBasis !== null ? { readBasis } : {}),
  });
  const bytes = Buffer.byteLength(body, 'utf8');
  if (bytes > maxBytes) throw new RangeError(`snapshot exceeds maxBytes (${bytes} > ${maxBytes})`);
  const tmp = `${filePath}.tmp-${process.pid}-${Date.now().toString(36)}-${Math.random().toString(16).slice(2, 8)}`;
  try {
    fs.writeFileSync(tmp, body, { encoding: 'utf8', mode: 0o600, flag: 'wx' });
    if (process.platform !== 'win32') fs.chmodSync(tmp, 0o600);
    fs.renameSync(tmp, filePath);
  } catch (err) {
    try { fs.unlinkSync(tmp); } catch { /* best-effort cleanup */ }
    throw err;
  }
  return { ok: true, path: filePath, bytes, storedAt: new Date(now).toISOString() };
}

// --- voice budget contract --------------------------------------------------

// Declares what the CLI can and cannot bound. End-to-end 1 s is not guaranteed.
export function describeVoiceProfile() {
  return {
    contract: VOICE_CONTRACT,
    end_to_end_1s_guaranteed: false,
    verified_answer: {
      module: 'agent-cli-kit/voice-answer',
      commands: ['voice answer', 'voice plan', 'voice score'],
      deadline: 'Elapsed time since speech end includes input and queueing. Skip lookup when the budget is exhausted.',
      measurement: 'Caller-side first correct value, with unit and complete value verified. Missing and erroneous turns count as failures.',
    },
    statement: 'The CLI bounds its own work locally (0-RTT command index, preflight validation, a hard --budget-ms deadline with abort, --prefer-snapshot instant reply from a local snapshot, and a stale snapshot fallback). End-to-end 1 second is NOT guaranteed: upstream network/DB latency, LLM inference, and TTS synthesis are outside CLI control. Node process startup (~50 ms) also happens before the CLI deadline timer starts, so subtract it from any wall-clock budget (recommended --budget-ms 250).',
    budget_ms: { ...VOICE_LIMITS.budgetMs },
    recommended_budget_ms: RECOMMENDED_VOICE_BUDGET_MS,
    process_startup_ms: {
      typical: PROCESS_STARTUP_OVERHEAD_MS,
      note: 'Node process startup (~50 ms) runs before runReadCli(); wall-clock ≈ startup + --budget-ms. Use --budget-ms 250 or --prefer-snapshot for voice turns.',
    },
    local_targets_ms: { discovery: 1, preflight_validation: 5, cli_io: 5 },
    stages: [
      { stage: 'process_startup', layer: 'runtime', controlled: 'none', target_ms: PROCESS_STARTUP_OVERHEAD_MS, note: 'Node process startup (~50 ms) precedes the CLI deadline timer' },
      { stage: 'discovery', layer: 'agent', controlled: 'local_index', target_ms: 1, rtt: 0 },
      { stage: 'preflight_validation', layer: 'cli', controlled: 'local', target_ms: 5, note: 'validates flags before any network call or quota charge' },
      { stage: 'cli_io', layer: 'cli', controlled: 'local', target_ms: 5, note: 'snapshot read + voice brief format' },
      { stage: 'upstream_network_db', layer: 'external', controlled: 'none', note: 'skipped by --prefer-snapshot when a snapshot is usable; otherwise bounded by --budget-ms, then aborted; stale snapshot may answer instead' },
      { stage: 'llm', layer: 'external', controlled: 'none' },
      { stage: 'tts', layer: 'external', controlled: 'none' },
    ],
    fallback: {
      mode: 'stale-while-revalidate',
      fresh_sec_default: VOICE_LIMITS.snapshotFreshSec,
      max_stale_sec_default: VOICE_LIMITS.snapshotMaxStaleSec,
      fields: ['stale', 'ageSec', 'refreshRecommended', 'snapshotUsed'],
    },
    instant_reply: {
      flag: '--prefer-snapshot',
      mode: 'return a usable local snapshot immediately (fresh, or stale within --max-stale-sec) with 0 upstream calls',
      requires: '--snapshot-file',
      fields: ['stale', 'ageSec', 'refreshRecommended', 'snapshotUsed'],
      note: 'CLI-layer only: measured ~50 ms wall-clock p95 including Node startup. Network, LLM, and TTS stages remain outside CLI control.',
    },
    brief: {
      contract: VOICE_BRIEF_CONTRACT,
      max_bytes: { ...VOICE_LIMITS.briefBytes },
      fields: ['headline', 'metrics', 'status', 'asOf', 'stale', 'ageSec', 'truncated'],
    },
    snapshot: {
      contract: VOICE_SNAPSHOT_CONTRACT,
      max_bytes: VOICE_LIMITS.snapshotBytes,
      states: ['fresh', 'stale', 'missing', 'expired'],
      mode: '0600 (POSIX; best-effort on Windows)',
      atomic: true,
    },
    daemon: {
      contract: 'agent-cli-kit/voice/daemon/v1',
      module: 'agent-cli-kit/voice-daemon',
      bind: '127.0.0.1:0 (loopback only)',
      auth: 'X-Daemon-Token (CSPRNG 32-byte session token, SHA-256 digest + crypto.timingSafeEqual)',
      endpoints: ['GET /v1/brief?key=<key>', 'GET /health', 'POST /shutdown'],
      local_targets_ms: { warm_hit_p95: 5 },
      cache: {
        mode: 'ram-lru',
        max_entries: 256,
        max_bytes: 4 * 1024 * 1024,
        max_entry_bytes: VOICE_LIMITS.snapshotBytes,
        fresh_sec: VOICE_LIMITS.snapshotFreshSec,
        max_stale_sec: VOICE_LIMITS.snapshotMaxStaleSec,
      },
      stale_refresh: {
        mode: 'stale-while-revalidate',
        singleflight: true,
        refresh_deadline_ms: 5000,
        respects_call_budget: true,
        fields: ['stale', 'ageSec', 'reason', 'refreshRecommended'],
      },
      note: 'A resident daemon removes the ~50 ms Node process startup from the query path (warm RAM hit p95 <= 5 ms target). It does NOT bound external network/DB, LLM, or TTS stages; end-to-end 1 s is not guaranteed.',
    },
    prewarm: {
      contract: 'agent-cli-kit/voice/prewarm/v1',
      default_interval_ms: 45000,
      min_interval_ms: 1000,
      max_interval_ms: 3600000,
      default_concurrency: 1,
      max_concurrency: 8,
      timers: 'interval timer is unref()ed and cleared by stop(); zero timer leak',
    },
    turn_budget: {
      contract: 'agent-cli-kit/voice/turn-budget/v1',
      default_total_ms: 1000,
      stages: ['cli', 'rtt', 'llm', 'tts'],
      external_stages: ['rtt', 'llm', 'tts'],
      fields: ['remainingMs', 'slaMet', 'exceededStage', 'recommendedCliBudgetMs', 'cliCanFix', 'externalMs', 'overBudgetByMs'],
      note: 'The caller supplies stage estimates. If rtt + llm + tts >= totalMs then slaMet is false and cliCanFix is false: the CLI layer cannot guarantee end-to-end 1 s.',
    },
  };
}
