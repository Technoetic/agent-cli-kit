// Bounded read-only CLI output contract. No automatic pagination or local cursor fabrication.
// v0.4.0 adds opt-in `agent-cli-kit/read-result/v2` metadata (freshness, partial-source status,
// provenance/cache, generation, 202 job handles, classified RFC 9457 failures).
// v0.5.0 adds opt-in `agent-cli-kit/read-result/v3` read-optimization metadata (--summary,
// --no-detail, --size, --view/--sort/--scope, --from/--to, --empty-reason, --fresh,
// --telemetry, --cache-file ETag/304). Any invocation without the new flags emits
// byte-identical v1 output, and v2-only flags keep byte-identical v2 output.
// v0.6.0 adds opt-in voice-agent flags on the same v3 contract: --voice (tiny brief),
// --budget-ms (hard deadline), --snapshot-file/--max-stale-sec (stale-while-revalidate
// fallback), --voice-max-bytes, and --preflight-only (local validation, 0 network calls).
// v0.7.0 adds opt-in --prefer-snapshot: return a usable snapshot (fresh or stale within
// --max-stale-sec) immediately with 0 upstream calls (stale/ageSec/refreshRecommended/
// snapshotUsed), falling back to the budgeted upstream call only when no usable snapshot exists.
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import { Readable } from 'node:stream';
import {
  assertNoForbiddenCliFlags,
  buildSafeFetchOptions,
  buildConditionalHeaders,
  parseEtagHeader,
  validateEndpointUrl,
  validateResourceId,
  validateUserAgent,
  parseWwwAuthenticate,
} from './transport.mjs';
import { CliError, EXIT_CODES, createProblemDetails, httpStatusToExitCode } from './errors.mjs';
import { parseQuotaHeaders } from './ratelimit.mjs';
import { redactSecrets, scrubUntrustedText } from './scrubber.mjs';
import { clampPageSize, compactRow, DEFAULT_DETAIL_KEYS, rankFirstChunk } from './compact.mjs';
import {
  DEFAULT_VOICE_BUDGET_MS,
  VOICE_LIMITS,
  buildCommandIndex,
  describeVoiceProfile,
  formatVoiceBrief,
  readFreshSnapshot,
  runWithBudget,
  writeSnapshot,
} from './voice.mjs';

export const READ_RESULT_LIMITS = Object.freeze({ pageSize: 100, defaultPageSize: 25, responseBytes: 1024 * 1024, timeoutMs: 15000, cursorBytes: 2048 });
export const READ_FIELDS = Object.freeze(['id', 'site_code', 'part_no', 'status', 'good_qty', 'updated_at_utc']);
export const READ_RESULT_V3_LIMITS = Object.freeze({ maxCacheEntries: 16, maxCachePayloadBytes: 512 * 1024, maxCacheFileBytes: 1024 * 1024 });
const READ_RESULT_V2 = 'agent-cli-kit/read-result/v2';
const READ_RESULT_V3 = 'agent-cli-kit/read-result/v3';
const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const VIEW_SCOPE_RE = /^[a-z][a-z0-9_-]{0,31}$/;
const SORT_RE = /^-?[A-Za-z][A-Za-z0-9_]{0,31}$/;
const fail = (errorCode, title, exitCode = EXIT_CODES.DATAERR, status = 400) => {
  throw new CliError(createProblemDetails({ status, errorCode, title, exitCode }));
};
const bad = () => fail('USAGE_ERROR', 'Invalid command or option; see --help', EXIT_CODES.USAGE);
const object = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const isIsoDate = (v) => typeof v === 'string' && ISO_DATE_RE.test(v) && !Number.isNaN(Date.parse(`${v}T00:00:00Z`)) && new Date(`${v}T00:00:00Z`).toISOString().slice(0, 10) === v;
const BOOL_FLAGS = new Set(['--partial-status', '--allow-partial', '--provenance', '--summary', '--no-detail', '--empty-reason', '--fresh', '--telemetry', '--voice', '--preflight-only', '--prefer-snapshot', '--rank-first-chunk']);

function parse(argv, resources) {
  assertNoForbiddenCliFlags(argv);
  if (argv.length === 1 && ['--help', 'schema'].includes(argv[0])) return { describe: argv[0] };
  const [resource, action, ...rest] = argv;
  if (!resources.includes(resource) || !['list','get','summary'].includes(action)) bad();
  const options = { resource, action, format: 'json', fields: READ_FIELDS, pageSize: READ_RESULT_LIMITS.defaultPageSize,
    freshness: null, maxAgeHours: null, partialStatus: false, allowPartial: false, provenance: false, generation: null, job: null,
    summary: false, noDetail: false, emptyReason: false, fresh: false, telemetry: false,
    voice: false, voiceMaxBytes: null, budgetMs: null, maxStaleSec: null, snapshotFile: null, preflightOnly: false, preferSnapshot: false,
    size: null, pageSizeExplicit: false, view: null, sort: null, scope: null, from: null, to: null, cacheFile: null, requestedRange: null };
  if (action === 'get') options.id = validateResourceId(rest.shift());
  const seen = new Set();
  while (rest.length) {
    const flag = rest.shift();
    if (!flag || !flag.startsWith('--') || seen.has(flag)) bad();
    seen.add(flag);
    if (BOOL_FLAGS.has(flag)) {
      if (flag === '--partial-status') options.partialStatus = true;
      else if (flag === '--allow-partial') options.allowPartial = true;
      else if (flag === '--provenance') options.provenance = true;
      else if (flag === '--summary') options.summary = true;
      else if (flag === '--no-detail') options.noDetail = true;
      else if (flag === '--empty-reason') options.emptyReason = true;
      else if (flag === '--fresh') options.fresh = true;
      else if (flag === '--telemetry') options.telemetry = true;
      else if (flag === '--voice') options.voice = true;
      else if (flag === '--prefer-snapshot') options.preferSnapshot = true;
      else if (flag === '--rank-first-chunk') options.rankFirstChunk = true;
      else options.preflightOnly = true;
      continue;
    }
    const value = rest.shift();
    if (!value) bad();
    switch (flag) {
      case '--format':
        if (!['json','ndjson'].includes(value)) bad();
        options.format = value; break;
      case '--fields': {
        if (action === 'summary') bad();
        const fields = value.split(',');
        if (!fields.length || new Set(fields).size !== fields.length || fields.some(f => !READ_FIELDS.includes(f))) bad();
        options.fields = fields; break;
      }
      case '--page-size':
        if (action !== 'list' || !/^[1-9][0-9]*$/.test(value) ||
            Number(value) > READ_RESULT_LIMITS.pageSize) bad();
        options.pageSize = Number(value); options.pageSizeExplicit = true; break;
      case '--size':
        if (action !== 'list' || !/^[1-9][0-9]*$/.test(value)) bad();
        options.size = Number(value);
        options.pageSize = clampPageSize(Number(value), { defaultSize: 50, maxSize: READ_RESULT_LIMITS.pageSize, minSize: 1 });
        break;
      case '--view':
        if (action !== 'list' || !VIEW_SCOPE_RE.test(value)) bad();
        options.view = value; break;
      case '--sort':
        if (action !== 'list' || !SORT_RE.test(value)) bad();
        options.sort = value; break;
      case '--scope':
        if (action !== 'list' || !VIEW_SCOPE_RE.test(value)) bad();
        options.scope = value; break;
      case '--from':
        if (action !== 'list' || !isIsoDate(value)) bad();
        options.from = value; break;
      case '--to':
        if (action !== 'list' || !isIsoDate(value)) bad();
        options.to = value; break;
      case '--cache-file':
        if (value.length === 0 || value.length > 1024 || /[\u0000-\u001f\u007f]/.test(value)) bad();
        options.cacheFile = value; break;
      case '--snapshot-file':
        if (value.length === 0 || value.length > 1024 || /[\u0000-\u001f\u007f]/.test(value)) bad();
        options.snapshotFile = value; break;
      case '--budget-ms':
        if (!/^[1-9][0-9]*$/.test(value) || Number(value) < VOICE_LIMITS.budgetMs.min || Number(value) > VOICE_LIMITS.budgetMs.max) bad();
        options.budgetMs = Number(value); break;
      case '--max-stale-sec':
        if (!/^(?:0|[1-9][0-9]*)$/.test(value) || Number(value) > VOICE_LIMITS.maxStaleSec.max) bad();
        options.maxStaleSec = Number(value); break;
      case '--voice-max-bytes':
        if (!/^[1-9][0-9]*$/.test(value) || Number(value) < VOICE_LIMITS.briefBytes.min || Number(value) > VOICE_LIMITS.briefBytes.max) bad();
        options.voiceMaxBytes = Number(value); break;
      case '--cursor':
        if (action !== 'list' || !/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(value) ||
            Buffer.byteLength(value) > READ_RESULT_LIMITS.cursorBytes) bad();
        options.cursor = value; break;
      case '--freshness':
        if (value.length === 0 || value.length > 1024 || /[\u0000-\u001f\u007f]/.test(value)) bad();
        options.freshness = value; break;
      case '--max-age-hours':
        if (!/^(?:0|[1-9][0-9]*)(?:\.[0-9]{1,3})?$/.test(value) || Number(value) <= 0) bad();
        options.maxAgeHours = Number(value); break;
      case '--generation':
        if (value.length === 0 || value.length > 64 || /[\u0000-\u001f\u007f]/.test(value)) bad();
        options.generation = value; break;
      case '--job':
        if (action !== 'list') bad();
        options.job = validateResourceId(value, { field: 'job' }); break;
      default: bad();
    }
  }
  if (options.allowPartial && !options.partialStatus) bad();
  if (options.maxAgeHours !== null && options.freshness === null) bad();
  if (options.job !== null && options.cursor !== undefined) bad();
  if (options.size !== null && options.pageSizeExplicit) bad();
  if (options.from !== null && options.to !== null && options.from > options.to) bad();
  if (options.maxStaleSec !== null && options.snapshotFile === null) bad();
  if (options.preferSnapshot && options.snapshotFile === null) bad();
  if (options.voiceMaxBytes !== null && !options.voice) bad();
  if (options.voice && options.format === 'ndjson') bad();
  if (options.rankFirstChunk && options.action !== 'list') bad();
  if (options.from !== null || options.to !== null) options.requestedRange = { from: options.from, to: options.to };
  const queryFlags = options.size !== null || options.view !== null || options.sort !== null || options.scope !== null ||
    options.from !== null || options.to !== null || options.emptyReason || options.fresh;
  if (options.action !== 'list' && queryFlags) bad();
  if (options.job !== null && (queryFlags || options.cacheFile !== null)) bad();
  return options;
}

const isV2Options = (options) => options.freshness !== null || options.maxAgeHours !== null ||
  options.partialStatus || options.provenance || options.generation !== null || options.job !== null;
const isV3Options = (options) => options.summary || options.noDetail || options.size !== null ||
  options.view !== null || options.sort !== null || options.scope !== null ||
  options.from !== null || options.to !== null || options.emptyReason || options.fresh ||
  options.telemetry || options.cacheFile !== null || options.voice || options.preflightOnly ||
  options.budgetMs !== null || options.voiceMaxBytes !== null || options.snapshotFile !== null ||
  options.maxStaleSec !== null || options.preferSnapshot || options.rankFirstChunk;

async function readJson(res) {
  const declared = res.headers.get('content-length');
  if (declared && Number(declared) > READ_RESULT_LIMITS.responseBytes) { await res.body?.cancel().catch(()=>{}); fail('RESULT_TOO_LARGE','Response exceeds byte limit'); }
  if (!/^application\/(?:json|[a-z0-9.+-]+\+json)(?:\s*;|$)/i.test(res.headers.get('content-type') || '')) { await res.body?.cancel().catch(()=>{}); fail('INVALID_RESPONSE','Expected JSON response'); }
  const reader = res.body?.getReader();
  if (!reader) fail('INVALID_RESPONSE','Expected response body');
  const buffers = [];
  let count = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      count += value.byteLength;
      if (count > READ_RESULT_LIMITS.responseBytes) fail('RESULT_TOO_LARGE','Response exceeds byte limit');
      buffers.push(Buffer.from(value));
    }
  } finally { await reader.cancel().catch(() => {}); }
  try { return JSON.parse(new TextDecoder('utf-8', {fatal:true}).decode(Buffer.concat(buffers))); }
  catch { fail('INVALID_RESPONSE','Invalid JSON response'); }
}

function stable(value, depth=0) {
  if(depth>32) fail('INVALID_RESPONSE','Result nesting exceeds limit');
  if(typeof value==='number' && (!Number.isFinite(value) || (Number.isInteger(value) && !Number.isSafeInteger(value)))) fail('INVALID_RESPONSE','Unsafe JSON number');
  if(Array.isArray(value)) return value.map(v=>stable(v,depth+1));
  if(object(value)) return Object.fromEntries(Object.keys(value).sort().map(k=>[k,stable(value[k],depth+1)]));
  return value;
}

function project(row, fields) {
  if (!object(row) || fields.some(f => !Object.hasOwn(row, f))) fail('INVALID_RESPONSE','Missing requested result fields');
  if (fields.some(f => row[f] !== null && !['string','number','boolean'].includes(typeof row[f]))) fail('INVALID_RESPONSE','Expected scalar field values');
  return Object.fromEntries(fields.map(f => [f,stable(row[f])]));
}

function serialize(payload, options, extras = {}) {
  if (!object(payload)) fail('INVALID_RESPONSE','Expected object result');
  let meta, data;
  if (options.action === 'list' && (!options.job || Array.isArray(payload.items))) {
    if (!Array.isArray(payload.items) || payload.items.length > options.pageSize ||
        typeof payload.truncated !== 'boolean' ||
        !Object.hasOwn(payload,'next_cursor') ||
        (payload.next_cursor !== null && (typeof payload.next_cursor !== 'string' ||
         !/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(payload.next_cursor) ||
         Buffer.byteLength(payload.next_cursor) > READ_RESULT_LIMITS.cursorBytes ||
         payload.next_cursor === options.cursor)) ||
        payload.truncated !== (payload.next_cursor !== null) ||
        (payload.truncated && !payload.items.length)) fail('INVALID_RESPONSE','Invalid page or continuation metadata');
    data = payload.items.map(row => project(row, options.fields));
    if (options.summary || options.noDetail) {
      const omitKeys = options.noDetail ? DEFAULT_DETAIL_KEYS : [];
      data = data.map((row) => compactRow(row, { omitKeys, dropPlaceholders: Boolean(options.summary) }));
    }
    meta = { count: data.length, truncated: payload.truncated, next_cursor: payload.next_cursor, ...extras };
  } else {
    if (!object(payload.data)) fail('INVALID_RESPONSE','Expected data object');
    data = [options.action === 'get' ? project(payload.data,options.fields) : stable(payload.data)];
    if (options.summary || options.noDetail) {
      const omitKeys = options.noDetail ? DEFAULT_DETAIL_KEYS : [];
      data = data.map((row) => (object(row) ? compactRow(row, { omitKeys, dropPlaceholders: Boolean(options.summary) }) : row));
    }
    meta = {count:1,truncated:false,next_cursor:null, ...extras};
  }
  const lines = options.format === 'ndjson'
    ? [...data.map(item => JSON.stringify({type:'item',data:item})), JSON.stringify({type:'meta',ok:true,...meta})]
    : [JSON.stringify({ok:true, ...(options.action === 'list' ? {items:data} : {data:data[0]}), ...meta})];
  const output = lines.join('\n') + '\n';
  if (Buffer.byteLength(output) > READ_RESULT_LIMITS.responseBytes) fail('RESULT_TOO_LARGE','Output exceeds byte limit');
  return output;
}

// --- v2 helpers (opt-in) --------------------------------------------------

function safeText(value, max = 512) {
  if (typeof value !== 'string') return null;
  const cleaned = scrubUntrustedText(value.slice(0, max * 2)).cleaned.slice(0, max);
  return redactSecrets(cleaned).text;
}

function isoOrNull(value) {
  return typeof value === 'string' && !Number.isNaN(Date.parse(value)) ? value : null;
}

// BioQ /status (`layers: {name: bool}`, `checked_at`), AstroQ /freshness
// (`layers: {name: {retrieved_at, published_at, age_hours, release, served}}`)
// or a generic `{as_of, layers: [{name, ready, ...}]}` snapshot.
export function normalizeFreshnessSnapshot(data, nowMs = Date.now()) {
  const observed = new Date(nowMs).toISOString();
  const layers = [];
  const source = object(data) ? data : {};
  if (Array.isArray(source.layers)) {
    for (const row of source.layers) {
      if (!object(row) || typeof row.name !== 'string') continue;
      layers.push({
        name: safeText(row.name, 128) ?? 'layer',
        ready: row.ready !== false,
        release: typeof row.release === 'string' ? safeText(row.release, 128) : null,
        retrieved_at: isoOrNull(row.retrieved_at) ?? isoOrNull(row.published_at),
        age_hours: typeof row.age_hours === 'number' && Number.isFinite(row.age_hours) ? row.age_hours : null,
      });
    }
  } else if (object(source.layers)) {
    for (const [name, val] of Object.entries(source.layers)) {
      if (typeof val === 'boolean') {
        layers.push({ name: safeText(name, 128) ?? 'layer', ready: val, release: null, retrieved_at: null, age_hours: null });
      } else if (object(val)) {
        const age = typeof val.age_hours === 'number' && Number.isFinite(val.age_hours) ? val.age_hours : null;
        layers.push({
          name: safeText(name, 128) ?? 'layer',
          ready: val.ready !== undefined ? Boolean(val.ready) : val.served !== false,
          release: typeof val.release === 'string' ? safeText(val.release, 128) : null,
          retrieved_at: isoOrNull(val.retrieved_at) ?? isoOrNull(val.published_at),
          age_hours: age,
        });
      }
    }
  }
  const out = {
    as_of: observed,
    checked_at: isoOrNull(source.checked_at) ?? isoOrNull(source.as_of),
    layers,
  };
  if (Array.isArray(source.mirrors_tripped)) {
    out.mirrors_tripped = source.mirrors_tripped
      .filter((m) => typeof m === 'string' && m.trim().length > 0)
      .slice(0, 64)
      .map((m) => safeText(m, 128));
  }
  if (object(source.upstreams)) {
    const upstreams = Object.create(null);
    for (const [name, row] of Object.entries(source.upstreams).slice(0, 64)) {
      const cleanName = safeText(name, 128);
      if (!cleanName) continue;
      if (object(row)) {
        upstreams[cleanName] = {
          status: safeText(typeof row.status === 'string' ? row.status : 'unknown', 32),
          ...(typeof row.reason === 'string' ? { reason: safeText(row.reason, 256) } : {}),
          ...(typeof row.tripped === 'boolean' ? { tripped: row.tripped } : {}),
        };
      } else if (typeof row === 'string') {
        upstreams[cleanName] = { status: safeText(row, 32) };
      }
    }
    out.upstreams = upstreams;
  }
  if (source.last_bucket_sync !== undefined) {
    out.last_bucket_sync = isoOrNull(source.last_bucket_sync);
  }
  return out;
}

function loadFreshnessSnapshot(filePath, nowMs = Date.now()) {
  let raw;
  try {
    raw = fs.readFileSync(filePath, 'utf8').replace(/^\uFEFF/, '');
  } catch {
    fail('FRESHNESS_SNAPSHOT_UNREADABLE', 'Could not read freshness snapshot', EXIT_CODES.CONFIG, 400);
  }
  let data;
  try { data = JSON.parse(raw); } catch { fail('FRESHNESS_SNAPSHOT_INVALID', 'Freshness snapshot is not valid JSON'); }
  return normalizeFreshnessSnapshot(data, nowMs);
}

const SOURCE_STATUS_MAP = new Map([
  ['answered', 'ok'], ['hit', 'ok'], ['ok', 'ok'], ['passed', 'ok'], ['complete', 'ok'],
  ['absent', 'absent'], ['miss', 'absent'], ['not_found', 'absent'], ['not_found_in_what_answered', 'absent'],
  ['unavailable', 'unavailable'], ['failed', 'unavailable'], ['unreachable', 'unavailable'],
  ['timeout', 'timeout'], ['error', 'error'],
  ['not_applicable', 'not_applicable'], ['not_asked', 'not_applicable'],
]);
function normSourceStatus(value) {
  const key = String(value ?? '').toLowerCase();
  return SOURCE_STATUS_MAP.get(key) ?? 'error';
}

// Derives per-upstream status evidence from AstroQ (`status`/`upstreams`/`searched`/`sections`),
// BioQ `/whereis` (`verdict`/`answers`/`layers`), or a generic `sources[]` payload.
// Also computes a 3-value `epistemic_verdict` (`confirmed_present` | `confirmed_absent` |
// `undetermined` | `failed`) so partial failure with 0 hits never reads as confirmed absence.
export function derivePartialState(payload) {
  const body = object(payload) ? payload : {};
  let sources = [];
  if (object(body.upstreams)) {
    sources = Object.entries(body.upstreams).map(([name, row]) => {
      const count = Number.isSafeInteger(row?.n) ? row.n : Array.isArray(row?.hits) ? row.hits.length : null;
      return { name: safeText(name, 128) ?? 'upstream', status: normSourceStatus(row?.status), reason: safeText(row?.reason, 256), count };
    });
  } else if (object(body.sections)) {
    sources = Object.entries(body.sections).map(([name, row]) => ({
      name: safeText(name, 128) ?? 'section',
      status: normSourceStatus(row?.status),
      reason: safeText(row?.reason, 256),
      count: Number.isSafeInteger(row?.count) ? row.count : null,
    }));
  } else if (object(body.answers)) {
    sources = Object.entries(body.answers)
      .filter(([, row]) => object(row) && typeof row.status === 'string')
      .map(([name, row]) => ({
        name: safeText(name, 128) ?? 'layer',
        status: normSourceStatus(row.status),
        reason: safeText(row.reason ?? row.why, 256),
        count: Number.isSafeInteger(row.count) ? row.count : null,
        ...(typeof row.claim === 'string' ? { claim: safeText(row.claim, 32) } : {}),
      }));
  } else if (Array.isArray(body.searched)) {
    sources = body.searched.map((row) => {
      let status = normSourceStatus(row?.status);
      if (status === 'ok' && row?.result === 'absent') status = 'absent';
      return { name: safeText(row?.source, 128) ?? 'source', status, reason: safeText(row?.reason, 256), count: null };
    });
  } else if (object(body.layers)) {
    sources = Object.entries(body.layers)
      .filter(([, row]) => object(row) && typeof row.status === 'string')
      .map(([name, row]) => ({
        name: safeText(name, 128) ?? 'layer', status: normSourceStatus(row.status),
        reason: safeText(row.reason, 256), count: Number.isSafeInteger(row.count) ? row.count : null,
      }));
  } else if (Array.isArray(body.sources)) {
    sources = body.sources.filter(object).map((row) => ({
      name: safeText(row.name, 128) ?? 'source', status: normSourceStatus(row.status),
      reason: safeText(row.reason, 256), count: Number.isSafeInteger(row.count) ? row.count : null,
    }));
  }
  const declared = typeof body.status === 'string' ? body.status.toLowerCase() : null;
  let status;
  if (declared === 'failed' || declared === 'unavailable' || declared === 'error') status = 'failed';
  else if (declared === 'partial' || declared === 'degraded') status = 'partial';
  else if (declared === 'complete' || declared === 'ok') {
    status = sources.some((s) => !['ok', 'absent', 'not_applicable'].includes(s.status)) ? 'partial' : 'complete';
  } else if (sources.length) {
    const bad = sources.filter((s) => ['unavailable', 'timeout', 'error'].includes(s.status));
    const good = sources.filter((s) => s.status === 'ok' || s.status === 'absent');
    status = bad.length && good.length ? 'partial' : bad.length ? 'failed' : 'complete';
  } else {
    status = 'complete';
  }

  let epistemicVerdict = null;
  const hasKnownFlag = Object.hasOwn(body, 'known');
  const hasBioqSummary = object(body.summary) && Object.hasOwn(body.summary, 'absent_everywhere_is_proven');
  if (hasKnownFlag || hasBioqSummary || object(body.answers) || object(body.sections)) {
    const hasPositiveHit = sources.some((s) => s.status === 'ok' && (s.count === null || s.count > 0));
    const hasConfirmedAbsence = sources.some((s) => s.status === 'absent' || (s.status === 'ok' && s.count === 0));
    const allAbsentOrZeroOrNa = sources.length > 0 && hasConfirmedAbsence
      && sources.every((s) => s.status === 'absent' || s.status === 'not_applicable' || (s.status === 'ok' && s.count === 0));
    if (status === 'failed') {
      epistemicVerdict = 'failed';
    } else if (body.known === true) {
      epistemicVerdict = 'confirmed_present';
    } else if (body.known === null || (status === 'partial' && !hasPositiveHit)) {
      epistemicVerdict = 'undetermined';
    } else if (body.known === false || (hasBioqSummary && body.summary.absent_everywhere_is_proven === true)) {
      epistemicVerdict = 'confirmed_absent';
    } else if (hasBioqSummary && body.summary.absent_everywhere_is_proven === false) {
      epistemicVerdict = hasPositiveHit ? 'confirmed_present' : 'undetermined';
    } else if (hasPositiveHit) {
      epistemicVerdict = 'confirmed_present';
    } else if (allAbsentOrZeroOrNa) {
      epistemicVerdict = 'confirmed_absent';
    } else {
      epistemicVerdict = 'undetermined';
    }
  }
  return epistemicVerdict === null ? { status, sources } : { status, sources, epistemic_verdict: epistemicVerdict };
}

// Keeps the upstream Provenance schema fields verbatim when present, dropping
// anything unknown so untrusted nested structures never reach the output.
// v0.15.0: additively captures AstroQ `mode_used`, BioQ `key_version`/`key_rules`,
// and NextRxiv `actor_kind` (human|agent) & JSON-embedded `data_trust_notice`.
export function extractProvenance(payload) {
  const top = object(payload) ? payload : null;
  const src = top && object(top.provenance) ? top.provenance : null;
  const out = {};
  if (src) {
    for (const key of ['dataset', 'release', 'source', 'retrieved_at', 'license', 'object_key', 'citation', 'corpus_scope', 'mode_used', 'key_version']) {
      if (typeof src[key] === 'string') out[key] = safeText(src[key], 512);
    }
    if (Array.isArray(src.scope_excludes)) {
      const excludes = src.scope_excludes
        .filter((v) => typeof v === 'string' && v.trim().length > 0)
        .slice(0, 32)
        .map((v) => safeText(v, 128));
      if (excludes.length) out.scope_excludes = excludes;
    }
    if (object(src.rules)) {
      const rules = {};
      for (const [k, v] of Object.entries(src.rules).slice(0, 16)) {
        if (typeof v === 'string' && v.trim()) rules[safeText(k, 64)] = safeText(v, 256);
      }
      if (Object.keys(rules).length) out.key_rules = rules;
    }
    if (typeof src.cached === 'boolean') out.cached = src.cached;
  }
  if (top) {
    if (!out.mode_used && typeof top.mode_used === 'string' && top.mode_used.trim()) {
      out.mode_used = safeText(top.mode_used, 128);
    }
    if (!out.key_version && typeof top.key_version === 'string' && top.key_version.trim()) {
      out.key_version = safeText(top.key_version, 128);
    }
    const rawActor = src?.actor_kind ?? top.actor_kind;
    if (typeof rawActor === 'string') {
      const actor = rawActor.trim().toLowerCase();
      if (actor === 'human' || actor === 'agent' || actor === 'mixed') out.actor_kind = actor;
    }
    const notice = src?.data_trust_notice ?? top.data_trust_notice;
    if (typeof notice === 'string' && notice.trim()) {
      out.data_trust_notice = safeText(notice, 512);
    }
  }
  return Object.keys(out).length ? out : null;
}

// BioQ cache/corpus honesty extractor: separates original compute cost from cache
// lookup latency (`computed_in_seconds` vs `served_in_seconds`), surfaces corpus
// rebuild drift (`corpus_current: false` + `corpus_warning`), distinguishes
// `hits: null` (uncomputed/queued/failed) from `hits: []` (real empty result),
// and additively captures `corpus_detail.fingerprint`, `cache_detail`, `cost_model`,
// plus optional HTTP `X-BioQ-Cache` / `X-Astroq-Via` response headers (v0.15.0).
export function extractCacheHonesty(payload, { headers = null } = {}) {
  const b = object(payload) ? payload : {};
  const quota = headers ? parseQuotaHeaders(headers) : null;
  const headerCacheState = quota?.cache?.state ?? null;
  const headerVia = quota?.cache?.via ?? null;
  const computedSec = typeof b.computed_in_seconds === 'number' && Number.isFinite(b.computed_in_seconds) ? b.computed_in_seconds : null;
  const servedSec = typeof b.served_in_seconds === 'number' && Number.isFinite(b.served_in_seconds) ? b.served_in_seconds : null;
  const corpusCurrent = typeof b.corpus_current === 'boolean' ? b.corpus_current : null;
  const corpusWarning = typeof b.corpus_warning === 'string' ? safeText(b.corpus_warning, 512) : null;
  const cached = typeof b.cached === 'boolean'
    ? b.cached
    : headerCacheState === 'hit'
      ? true
      : headerCacheState === 'miss'
        ? false
        : null;
  const hitsIsNull = Object.hasOwn(b, 'hits') && b.hits === null;
  const corpusFingerprint = object(b.corpus_detail) && typeof b.corpus_detail.fingerprint === 'string'
    ? safeText(b.corpus_detail.fingerprint, 128) : null;
  const cacheAgeSec = object(b.cache_detail) && typeof b.cache_detail.age_seconds === 'number' && Number.isFinite(b.cache_detail.age_seconds)
    ? b.cache_detail.age_seconds : null;
  const cacheExplain = object(b.cache_detail) && typeof b.cache_detail.explain === 'string'
    ? safeText(b.cache_detail.explain, 256) : null;
  let costModel = null;
  if (typeof b.cost_model === 'string') {
    costModel = safeText(b.cost_model, 128);
  } else if (object(b.cost_model)) {
    const cm = {};
    if (typeof b.cost_model.unit === 'string') cm.unit = safeText(b.cost_model.unit, 64);
    if (typeof b.cost_model.tier === 'string') cm.tier = safeText(b.cost_model.tier, 64);
    if (typeof b.cost_model.charged === 'boolean') cm.charged = b.cost_model.charged;
    if (typeof b.cost_model.estimated_cost === 'number' && Number.isFinite(b.cost_model.estimated_cost)) cm.estimated_cost = b.cost_model.estimated_cost;
    if (Object.keys(cm).length) costModel = cm;
  }
  if (computedSec === null && servedSec === null && corpusCurrent === null && corpusWarning === null &&
      cached === null && !hitsIsNull && corpusFingerprint === null && cacheAgeSec === null &&
      cacheExplain === null && costModel === null && headerCacheState === null && headerVia === null) {
    return null;
  }
  return {
    cached,
    computed_ms: computedSec === null ? null : Math.round(computedSec * 1000),
    served_ms: servedSec === null ? null : Math.round(servedSec * 1000),
    corpus_current: corpusCurrent,
    corpus_warning: corpusWarning,
    uncomputed_null_hits: hitsIsNull,
    ...(corpusFingerprint !== null ? { corpus_fingerprint: corpusFingerprint } : {}),
    ...(cacheAgeSec !== null ? { cache_age_sec: cacheAgeSec } : {}),
    ...(cacheExplain !== null ? { cache_explain: cacheExplain } : {}),
    ...(costModel !== null ? { cost_model: costModel } : {}),
    ...(headerCacheState !== null ? { header_cache_state: headerCacheState } : {}),
    ...(headerVia !== null ? { via: headerVia } : {}),
  };
}

const CLAIM_VERDICTS = new Set(['testable', 'weak', 'no_claim', 'absent', 'unknown']);
const CLAIM_EVIDENCE_KINDS = new Set(['measured', 'predicted', 'hypothesis', 'mixed', 'unknown']);
const RELIABILITY_VERDICTS = new Set(['reliable', 'partial', 'unreliable', 'unmeasured']);
const APPLICABILITY_DOMAINS = new Set(['familiar', 'related', 'novel']);

// BioQ /gene discovery_readiness + /abag_reliability + /design_analogs extractor:
// fail-closed epistemic gate before an agent makes a claim from sparse, unmeasured,
// hypothesis-only, unreliable, or non-comparable (`comparable_with`) data.
export function extractClaimReadiness(payload) {
  const b = object(payload) ? payload : {};
  const src = object(b.discovery_readiness)
    ? b.discovery_readiness
    : object(b.claim_readiness)
      ? b.claim_readiness
      : (typeof b.verdict === 'string' && Object.hasOwn(b, 'claim_allowed') ? b : null);
  if (!src) return null;
  const rawVerdict = typeof src.verdict === 'string' ? src.verdict.trim().toLowerCase() : 'unknown';
  const verdict = CLAIM_VERDICTS.has(rawVerdict) ? rawVerdict : 'unknown';
  const evRaw = typeof src.evidence_kind === 'string' ? src.evidence_kind.trim().toLowerCase() : 'unknown';
  const evidenceKind = CLAIM_EVIDENCE_KINDS.has(evRaw) ? evRaw : 'unknown';
  const relRaw = typeof (src.reliability_verdict ?? b.reliability_verdict) === 'string'
    ? String(src.reliability_verdict ?? b.reliability_verdict).trim().toLowerCase()
    : null;
  const reliabilityVerdict = relRaw && RELIABILITY_VERDICTS.has(relRaw) ? relRaw : null;
  const appRaw = typeof (src.applicability_domain ?? b.applicability_domain ?? src.familiarity ?? b.familiarity) === 'string'
    ? String(src.applicability_domain ?? b.applicability_domain ?? src.familiarity ?? b.familiarity).trim().toLowerCase()
    : null;
  const applicabilityDomain = appRaw && APPLICABILITY_DOMAINS.has(appRaw) ? appRaw : null;
  const comparableWith = typeof (src.comparable_with ?? b.comparable_with) === 'string'
    ? safeText(src.comparable_with ?? b.comparable_with, 256)
    : null;
  // Fail-closed: hypothesis-only evidence or explicitly unreliable model verdicts cannot assert claims.
  const claimAllowed = verdict === 'testable' &&
    src.claim_allowed === true &&
    evidenceKind !== 'hypothesis' &&
    reliabilityVerdict !== 'unreliable';
  const nRecords = Number.isSafeInteger(src.n_records) && src.n_records >= 0 ? src.n_records : null;
  const nDistinct = Number.isSafeInteger(src.n_distinct_values) && src.n_distinct_values >= 0 ? src.n_distinct_values : null;
  const minRequired = Number.isSafeInteger(src.min_records_required) && src.min_records_required >= 0 ? src.min_records_required : null;
  const nMeasured = Number.isSafeInteger(src.n_measured) && src.n_measured >= 0 ? src.n_measured : null;
  const nUnmeasured = Number.isSafeInteger(src.n_unmeasured) && src.n_unmeasured >= 0 ? src.n_unmeasured : null;
  const why = typeof src.why === 'string' ? safeText(src.why, 512) : null;
  const canDo = Array.isArray(src.can_do)
    ? src.can_do.filter((x) => typeof x === 'string' && x.trim().length > 0).slice(0, 16).map((x) => safeText(x, 256))
    : [];
  const truncationWarning = typeof b.truncation_warning === 'string'
    ? safeText(b.truncation_warning, 512)
    : typeof src.truncation_warning === 'string'
      ? safeText(src.truncation_warning, 512)
      : null;
  return {
    verdict,
    claim_allowed: claimAllowed,
    n_records: nRecords,
    n_distinct_values: nDistinct,
    min_records_required: minRequired,
    ...(nMeasured !== null || nUnmeasured !== null ? { n_measured: nMeasured, n_unmeasured: nUnmeasured } : {}),
    evidence_kind: evidenceKind,
    ...(reliabilityVerdict !== null ? { reliability_verdict: reliabilityVerdict } : {}),
    ...(applicabilityDomain !== null ? { applicability_domain: applicabilityDomain } : {}),
    ...(comparableWith !== null ? { comparable_with: comparableWith } : {}),
    why,
    can_do: canDo,
    ...(truncationWarning !== null ? { truncation_warning: truncationWarning } : {}),
  };
}

// BioQ /variant strict enum filter guard: fails with HTTP 400 / exit 64 listing
// allowed values so unknown filter strings never silently produce an empty 200 [].
export function validateFilterEnum(name, value, allowedValues) {
  if (typeof name !== 'string' || name.trim().length === 0 || name.length > 64) {
    throw new TypeError('filter name must be a non-empty string (<=64)');
  }
  if (!Array.isArray(allowedValues) || allowedValues.length === 0 || allowedValues.some((v) => typeof v !== 'string' || v.length === 0)) {
    throw new TypeError('allowedValues must be a non-empty array of strings');
  }
  if (typeof value !== 'string' || !allowedValues.includes(value)) {
    const allowed = [...new Set(allowedValues)];
    const rawGot = (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean')
      ? String(value)
      : value === null || value === undefined
        ? ''
        : typeof value;
    throw new CliError(createProblemDetails({
      status: 400,
      errorCode: 'INVALID_FILTER_VALUE',
      title: `Invalid value for filter "${name}"`,
      detail: `Received "${safeText(rawGot, 64) ?? ''}"; allowed values are: ${allowed.join(', ')}.`,
      exitCode: EXIT_CODES.USAGE,
      extensions: {
        parameter: name,
        got: safeText(rawGot, 128),
        allowed,
      },
    }));
  }
  return value;
}

// AstroQ /chat server-side number grounding check + v0.15.0 deterministic provenance gate
// ("Physics Checks Expose, but Forced Repair Fabricates", arXiv:2612.29853;
// "Manufactured Confidence", arXiv:2612.48129): extracts numeric values from generated
// summary/voice text and verifies every number against sourcePayloads. Under opt-in
// `forbidForcedRepair: true`, flags ungrounded numbers for abstention rather than LLM
// forced repair, and optionally checks deterministic sign/unit normalization (×100, ÷100,
// ×1000, ÷1000, sign flip) before escalating to abstention.
const NUMBER_TOKEN_RE = /(?<![A-Za-z0-9_.])[-+]?(?:(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?|\.\d+)(?:[eE][-+]?\d+)?%?(?![0-9_]|[xX][0-9a-fA-F])/g;

function normalizeNumericText(str) {
  return str.normalize('NFKC').replace(/\u2212/g, '-');
}

function extractNumbersFromString(str) {
  const out = [];
  const normalized = normalizeNumericText(str);
  for (const m of normalized.matchAll(NUMBER_TOKEN_RE)) {
    const raw = m[0];
    const isPercent = raw.endsWith('%');
    const numericStr = (isPercent ? raw.slice(0, -1) : raw).replace(/,/g, '');
    const value = Number(numericStr);
    const nonFinite = !Number.isFinite(value);
    out.push({ raw, value, isPercent, nonFinite });
  }
  return out;
}

function collectGroundedNumbers(value, set, depth = 0) {
  if (depth > 16 || value === null || value === undefined) return;
  if (typeof value === 'number' && Number.isFinite(value)) {
    set.add(value);
    return;
  }
  if (typeof value === 'string') {
    for (const tok of extractNumbersFromString(value)) {
      if (tok.nonFinite) continue;
      set.add(tok.value);
      if (tok.isPercent) set.add(tok.value / 100);
    }
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) collectGroundedNumbers(item, set, depth + 1);
    return;
  }
  if (typeof value === 'object') {
    for (const nested of Object.values(value)) collectGroundedNumbers(nested, set, depth + 1);
  }
}

const UNIT_SIGN_SCALES = [
  ['sign_flip', (v) => -v],
  ['scale_100x', (v) => v * 100],
  ['scale_div_100', (v) => v / 100],
  ['scale_1000x', (v) => v * 1000],
  ['scale_div_1000', (v) => v / 1000],
];

export function verifyGroundedNumbers(text, sourcePayloads, {
  tolerance = 0,
  allowUnitSignNormalize = false,
  forbidForcedRepair = false,
} = {}) {
  if (typeof text !== 'string') throw new TypeError('text must be a string');
  if (typeof tolerance !== 'number' || !Number.isFinite(tolerance) || tolerance < 0) {
    throw new RangeError('tolerance must be a non-negative finite number');
  }
  const sourceSet = new Set();
  collectGroundedNumbers(sourcePayloads, sourceSet, 0);
  const sourceList = [...sourceSet];
  const tokens = extractNumbersFromString(text);
  const ungrounded = [];
  const normalizedMatches = [];
  let grounded = 0;

  const matchesValue = (val) => {
    if (sourceSet.has(val)) return true;
    const eps = Math.max(tolerance, 1e-12 * Math.max(1, Math.abs(val)));
    for (const s of sourceList) {
      if (Math.abs(s - val) <= eps) return true;
    }
    return false;
  };

  const isGrounded = (tok) => {
    if (tok.nonFinite) return false;
    if (sourceSet.has(tok.value)) return true;
    if (tok.isPercent) {
      const ratio = tok.value / 100;
      if (sourceSet.has(ratio)) return true;
      const pctEps = Math.max(tolerance, 1e-12 * Math.max(1, Math.abs(ratio)));
      for (const s of sourceList) {
        if (Math.abs(s - ratio) <= pctEps) return true;
      }
    }
    if (tolerance > 0) {
      for (const s of sourceList) {
        if (Math.abs(s - tok.value) <= tolerance) return true;
      }
    }
    return false;
  };

  for (const tok of tokens) {
    if (isGrounded(tok)) {
      grounded += 1;
    } else if (allowUnitSignNormalize && !tok.nonFinite && tok.value !== 0) {
      let matchedTransform = null;
      for (const [kind, fn] of UNIT_SIGN_SCALES) {
        const candidate = fn(tok.value);
        if (matchesValue(candidate)) {
          matchedTransform = { raw: tok.raw, value: tok.value, transform: kind, source_value: candidate };
          break;
        }
      }
      if (matchedTransform) {
        normalizedMatches.push(matchedTransform);
      } else {
        ungrounded.push({ raw: tok.raw, value: tok.value });
      }
    } else {
      ungrounded.push({ raw: tok.raw, value: tok.nonFinite ? null : tok.value });
    }
  }
  const ok = ungrounded.length === 0 && normalizedMatches.length === 0;
  const base = {
    ok,
    checked: tokens.length,
    grounded,
    ungrounded,
  };
  if (allowUnitSignNormalize || forbidForcedRepair) {
    const recommendedAction = ungrounded.length > 0
      ? 'abstain'
      : normalizedMatches.length > 0
        ? 'unit_sign_normalize'
        : 'accept';
    return {
      ...base,
      ...(allowUnitSignNormalize ? { normalized_matches: normalizedMatches } : {}),
      recommended_action: recommendedAction,
      back_calculation_forbidden: Boolean(forbidForcedRepair),
      ungrounded_contamination: ungrounded.length > 0,
    };
  }
  return base;
}

// AstroQ /catalog runtime self-discovery normalizer: avoids hardcoding upstream
// dataset release names and exposes behind_upstream drift + verification proof
// (flip_ok, chunk_counts_match, allsky_count_matches).
export function normalizeCatalogSnapshot(payload) {
  const b = object(payload) ? payload : {};
  const rawLayers = Array.isArray(b.local_layers) ? b.local_layers : Array.isArray(b.layers) ? b.layers : [];
  const layers = rawLayers.slice(0, 200).filter(object).map((row) => {
    const v = object(row.verification) ? row.verification : null;
    const verification = {};
    if (v) {
      if (typeof v.chunk_counts_match === 'boolean') verification.chunk_counts_match = v.chunk_counts_match;
      if (typeof v.allsky_count_matches === 'boolean') verification.allsky_count_matches = v.allsky_count_matches;
      if (typeof v.flip_ok === 'boolean') verification.flip_ok = v.flip_ok;
    }
    return {
      layer: safeText(row.layer ?? row.name, 128) ?? 'layer',
      release: safeText(row.release, 128),
      dataset: safeText(row.dataset, 256),
      rows: Number.isSafeInteger(row.rows) && row.rows >= 0 ? row.rows : null,
      license: safeText(row.license, 256),
      retrieved_at: isoOrNull(row.retrieved_at),
      behind_upstream: typeof row.behind_upstream === 'boolean' ? row.behind_upstream : null,
      flip_ok: v && typeof v.flip_ok === 'boolean' ? v.flip_ok : null,
      ...(Object.keys(verification).length > 0 && (verification.chunk_counts_match !== undefined || verification.allsky_count_matches !== undefined)
        ? { verification }
        : {}),
    };
  });
  return {
    engine: safeText(b.engine, 128),
    layer_count: layers.length,
    layers,
  };
}

// AstroQ /chat equivalence pattern: emits identical read-only curl, CLI, and
// MCP tools/call replay snippets using $API_KEY env placeholder (never raw secrets).
export function buildReplaySnippets({
  endpoint,
  resource,
  action = 'list',
  id = null,
  params = {},
  cliName = 'read-cli',
  mcpTool = null,
} = {}) {
  if (typeof cliName !== 'string' || !/^[A-Za-z0-9._-]{1,64}$/.test(cliName)) {
    fail('INVALID_ARGUMENT', 'cliName must match /^[A-Za-z0-9._-]{1,64}$/', EXIT_CODES.USAGE);
  }
  const base = validateEndpointUrl(endpoint);
  const resSlug = validateResourceId(resource, { field: 'resource' });
  const suffix = `/${resSlug}${action === 'get' && id ? `/${encodeURIComponent(validateResourceId(id))}` : action === 'summary' ? '/summary' : ''}`;
  const url = validateEndpointUrl(base.href.replace(/\/$/, '') + suffix, { allowedHosts: [base.hostname] });
  const safeParams = {};
  if (object(params)) {
    for (const [k, v] of Object.entries(params)) {
      if (v === undefined || v === null) continue;
      if (!/^[A-Za-z0-9_-]{1,64}$/.test(k)) {
        fail('INVALID_ARGUMENT', `Invalid replay parameter name "${k}"`, EXIT_CODES.USAGE);
      }
      if (/^(?:api_?key|key|token|access_?token|secret|password|bearer|auth)$/i.test(k)) {
        fail('QUERY_TOKEN_FORBIDDEN', `Refusing to embed credential parameter "${k}" in replay snippet`, EXIT_CODES.USAGE);
      }
      const str = String(v);
      url.searchParams.set(k, str);
      safeParams[k] = str;
    }
  }
  const safeUrl = url.href.replace(/'/g, "'\\''");
  const quoteCliArg = (arg) => (/^[A-Za-z0-9._:/=,-]+$/.test(arg) ? arg : `'${arg.replace(/'/g, "'\\''")}'`);
  const cliArgs = [cliName, resSlug, action];
  if (action === 'get' && id) cliArgs.push(id);
  for (const [k, v] of Object.entries(safeParams)) cliArgs.push(`--${k.replace(/_/g, '-')}`, v);
  return {
    curl: `curl -H "Authorization: Bearer $API_KEY" '${safeUrl}'`,
    cli: cliArgs.map(quoteCliArg).join(' '),
    mcp: {
      method: 'tools/call',
      params: {
        name: mcpTool ?? `${resSlug}_${action}`,
        arguments: { ...(action === 'get' && id ? { id } : {}), ...safeParams },
      },
    },
  };
}

export const SSE_LIMITS = Object.freeze({
  defaultMaxEvents: 50,
  maxEvents: 500,
  defaultMaxDurationMs: 15_000,
  maxDurationMs: 180_000,
  defaultMaxBytes: 1024 * 1024,
});

// Bounded Server-Sent Events (text/event-stream) reader modeled after AstroQ
// /sky/stream (`event: bye` clean termination, `Last-Event-ID`, `retry:` backoff,
// strict event/byte/duration caps, Unicode scrubbing & secret redaction).
export async function readBoundedSse(response, {
  maxEvents = SSE_LIMITS.defaultMaxEvents,
  maxDurationMs = SSE_LIMITS.defaultMaxDurationMs,
  maxBytes = SSE_LIMITS.defaultMaxBytes,
  stopOnBye = true,
  scrub = true,
  signal = null,
  nowFn = Date.now,
} = {}) {
  if (!Number.isSafeInteger(maxEvents) || maxEvents < 1 || maxEvents > SSE_LIMITS.maxEvents) {
    throw new RangeError(`maxEvents must be 1..${SSE_LIMITS.maxEvents}`);
  }
  if (!Number.isSafeInteger(maxDurationMs) || maxDurationMs < 1 || maxDurationMs > SSE_LIMITS.maxDurationMs) {
    throw new RangeError(`maxDurationMs must be 1..${SSE_LIMITS.maxDurationMs}`);
  }
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 64 || maxBytes > READ_RESULT_LIMITS.responseBytes) {
    throw new RangeError(`maxBytes must be 64..${READ_RESULT_LIMITS.responseBytes}`);
  }
  const ct = response?.headers?.get?.('content-type') || '';
  if (!/^text\/event-stream(?:\s*;|$)/i.test(ct)) {
    await response?.body?.cancel?.().catch(() => {});
    fail('INVALID_RESPONSE', 'Expected text/event-stream response');
  }
  const reader = response.body?.getReader?.();
  if (!reader) fail('INVALID_RESPONSE', 'Expected SSE response stream');

  const events = [];
  let lastEventId = null;
  let retryMs = null;
  let closedBy = 'eof';
  let totalBytes = 0;
  let buf = '';
  let evType = '';
  let evData = [];
  const started = nowFn();
  const decoder = new TextDecoder('utf-8', { fatal: false });

  const flushEvent = () => {
    if (!evType && evData.length === 0) return false;
    const rawType = evType || 'message';
    const type = scrub
      ? (safeText(redactSecrets(scrubUntrustedText(rawType).cleaned).text, 64) || 'message')
      : rawType.slice(0, 64);
    let data = evData.join('\n');
    if (scrub) data = redactSecrets(scrubUntrustedText(data).cleaned).text;
    evType = '';
    evData = [];
    if (stopOnBye && type === 'bye') {
      closedBy = 'bye';
      return true;
    }
    events.push({ event: type, id: lastEventId, data });
    if (events.length >= maxEvents) {
      closedBy = 'max_events';
      return true;
    }
    return false;
  };

  const processLine = (rawLine) => {
    const line = rawLine.endsWith('\r') ? rawLine.slice(0, -1) : rawLine;
    if (line === '') return flushEvent();
    if (line.startsWith(':')) return false;
    const colon = line.indexOf(':');
    const field = colon === -1 ? line : line.slice(0, colon);
    let value = colon === -1 ? '' : line.slice(colon + 1);
    if (value.startsWith(' ')) value = value.slice(1);
    if (field === 'event') evType = value.trim();
    else if (field === 'data') evData.push(value);
    else if (field === 'id' && !value.includes('\u0000')) lastEventId = safeText(value, 128);
    else if (field === 'retry' && /^\d{1,7}$/.test(value)) retryMs = Number(value);
    return false;
  };

  let deadlineHit = false;
  let abortHit = Boolean(signal?.aborted);
  let wakeRace = null;
  const racePromise = new Promise((resolve) => { wakeRace = resolve; });
  const onAbort = () => {
    abortHit = true;
    wakeRace({ raceStopped: 'aborted' });
  };
  if (signal && !abortHit) {
    signal.addEventListener('abort', onAbort, { once: true });
  }
  const deadlineTimer = setTimeout(() => {
    deadlineHit = true;
    wakeRace({ raceStopped: 'max_duration' });
  }, maxDurationMs);

  try {
    let stop = false;
    while (!stop) {
      if (abortHit || signal?.aborted) { closedBy = 'aborted'; break; }
      if (deadlineHit || nowFn() - started >= maxDurationMs) { closedBy = 'max_duration'; break; }
      const readPromise = reader.read();
      readPromise.catch(() => {});
      const step = await Promise.race([readPromise, racePromise]);
      if (step && step.raceStopped) {
        closedBy = step.raceStopped;
        break;
      }
      const { done, value } = step;
      if (done) {
        buf += decoder.decode();
        let nl;
        while ((nl = buf.indexOf('\n')) !== -1) {
          const line = buf.slice(0, nl);
          buf = buf.slice(nl + 1);
          if (processLine(line)) { stop = true; break; }
        }
        if (!stop && (buf.trim().length > 0 || evType || evData.length > 0)) {
          const onlyComment = !evType && evData.length === 0 && buf.startsWith(':');
          if (!onlyComment) {
            closedBy = 'incomplete_eof';
          }
        }
        break;
      }
      totalBytes += value.byteLength;
      if (totalBytes > maxBytes) {
        closedBy = 'max_bytes';
        break;
      }
      buf += decoder.decode(value, { stream: true });
      let nl;
      while ((nl = buf.indexOf('\n')) !== -1) {
        const line = buf.slice(0, nl);
        buf = buf.slice(nl + 1);
        if (processLine(line)) { stop = true; break; }
      }
    }
  } finally {
    clearTimeout(deadlineTimer);
    if (signal) signal.removeEventListener('abort', onAbort);
    await reader.cancel().catch(() => {});
    reader.releaseLock();
  }

  const truncated = closedBy === 'max_events'
    || closedBy === 'max_duration'
    || closedBy === 'max_bytes'
    || closedBy === 'incomplete_eof';
  return {
    ok: true,
    contract: 'agent-cli-kit/sse-read/v1',
    events,
    count: events.length,
    last_event_id: lastEventId,
    retry_ms: retryMs,
    closed_by: closedBy,
    truncated,
    epistemic_status: closedBy === 'bye' || closedBy === 'eof' ? 'complete' : closedBy === 'aborted' ? 'cancelled' : 'truncated',
  };
}

export function serializeJobAccepted(payload, { fallbackId = null } = {}) {
  const body = object(payload) ? payload : {};
  const rawId = [body.job_id, body.id, body.job, fallbackId].find((v) => typeof v === 'string' && v.length > 0 && v.length <= 128);
  if (!rawId) fail('INVALID_RESPONSE', 'Accepted job response lacks a job id');
  const pollRaw = body.poll_after_seconds ?? body.poll ?? null;
  const poll = typeof pollRaw === 'number' && Number.isFinite(pollRaw) && pollRaw >= 0 ? pollRaw : null;
  return {
    ok: true,
    job: { id: safeText(rawId, 128), status: safeText(typeof body.status === 'string' ? body.status : 'queued', 32), poll_after_seconds: poll },
  };
}

// BioQ /health and AstroQ /health always answer HTTP 200 even when the gate or
// engine is not ready; classify the body's gate state, optional AstroQ warnings[]
// codes (r2_key_expiring, layer_deferred, memory_low, decode_refused, ...), and
// optional /ready payload instead of trusting 2xx.
const WARNING_CODE_RE = /^[a-z0-9_.-]{1,64}$/i;
export function classifyServiceGate({ httpStatus = 200, body = null, readyBody = null } = {}) {
  if (httpStatus >= 400) {
    const exitCode = httpStatusToExitCode(httpStatus);
    return { state: 'http_error', ok: false, exitCode, retryable: exitCode === EXIT_CODES.TEMPFAIL, retry_after_sec: null };
  }
  const b = object(body) ? body : {};
  const gate = object(b.gate) ? b.gate : {};
  const state = typeof gate.state === 'string' ? gate.state.toLowerCase() : null;
  const retry = typeof gate.retry_after_seconds === 'number' && Number.isFinite(gate.retry_after_seconds) ? gate.retry_after_seconds : null;
  const hasWarningsField = Array.isArray(b.warnings);
  const warnings = hasWarningsField
    ? b.warnings.filter((w) => typeof w === 'string' && WARNING_CODE_RE.test(w)).slice(0, 32)
    : null;
  const hasReady = object(readyBody) && typeof readyBody.ready === 'boolean';
  const hasCanary = typeof b.canary_ok === 'boolean';
  const extra = {};
  if (hasWarningsField) {
    extra.warnings = warnings;
    extra.degraded_by_warnings = warnings.length > 0;
  }
  if (hasReady) extra.ready = readyBody.ready;
  if (hasCanary) extra.canary_ok = b.canary_ok;
  if (typeof b.model_id === 'string' && b.model_id.trim()) extra.model_id = safeText(b.model_id, 128);
  if (typeof b.weights_sha256_prefix === 'string' && b.weights_sha256_prefix.trim()) {
    extra.weights_sha256_prefix = safeText(b.weights_sha256_prefix, 64);
  }
  if (typeof b.build_sha256 === 'string' && b.build_sha256.trim()) {
    extra.build_sha256 = safeText(b.build_sha256, 64);
  }

  if (state === 'failed' || b.ok === false || (hasCanary && b.canary_ok === false)) {
    return { state: 'failed', ok: false, exitCode: EXIT_CODES.UNAVAILABLE, retryable: false, retry_after_sec: null, ...extra };
  }
  if (hasReady && readyBody.ready === false) return { state: 'not_ready', ok: false, exitCode: EXIT_CODES.TEMPFAIL, retryable: true, retry_after_sec: retry, ...extra };
  if (state === 'pending' || state === 'degraded') return { state, ok: false, exitCode: EXIT_CODES.TEMPFAIL, retryable: true, retry_after_sec: retry, ...extra };
  if (state === 'passed' || state === 'ok') return { state: 'passed', ok: true, exitCode: EXIT_CODES.OK, retryable: false, retry_after_sec: null, ...extra };
  if (typeof b.status === 'string') {
    const s = b.status.toLowerCase();
    if (s === 'ok' || s === 'healthy') return { state: 'passed', ok: true, exitCode: EXIT_CODES.OK, retryable: false, retry_after_sec: null, ...extra };
    if (s === 'degraded' || s === 'starting' || s === 'pending') return { state: 'degraded', ok: false, exitCode: EXIT_CODES.TEMPFAIL, retryable: true, retry_after_sec: null, ...extra };
    if (s === 'failed' || s === 'error' || s === 'unavailable') return { state: 'failed', ok: false, exitCode: EXIT_CODES.UNAVAILABLE, retryable: false, retry_after_sec: null, ...extra };
  }
  return { state: 'passed', ok: true, exitCode: EXIT_CODES.OK, retryable: false, retry_after_sec: null, ...extra };
}

// Classifies a non-2xx upstream failure into the closed classes used by
// BioQ/AstroQ/NextRxiv (`absent`, `not_stored`, `stale_build`, `payload_too_large`,
// `range_not_satisfiable`, `validation_error`, `locked`, `unavailable`, `busy`,
// `restarting`, `upstream_quota`, `quota_exceeded`, `bad_parameter`, `challenge_required`,
// plus auth/entitlement classes), preserving evidence fields and quota/correlation headers.
export function classifyUpstreamFailure({ httpStatus, body = null, headers = null, allowedHosts = null, now = Date.now() } = {}) {
  const quota = parseQuotaHeaders(headers, { now });
  const b = object(body) ? body : {};
  const rawErrLower = typeof b.error === 'string' ? b.error.trim().toLowerCase() : '';
  const BIOQ_ENTITLEMENT_ERRORS = new Set([
    'subscription_required', 'payment_required', 'suspended', 'contract_expired', 'contract_not_started',
  ]);
  let failureClass = 'unknown';
  if (httpStatus === 404) failureClass = 'absent';
  else if (httpStatus === 410) failureClass = rawErrLower === 'stale_build' || b.stale_build === true ? 'stale_build' : 'gone';
  else if (httpStatus === 413) failureClass = 'payload_too_large';
  else if (httpStatus === 416) failureClass = 'range_not_satisfiable';
  else if (httpStatus === 409 && (rawErrLower === 'not_stored' || b.stored_only === true)) failureClass = 'not_stored';
  else if (httpStatus === 409 && (rawErrLower === 'version_conflict' || rawErrLower === 'zenodo_changed')) failureClass = rawErrLower;
  else if (httpStatus === 400) failureClass = 'bad_parameter';
  else if (httpStatus === 422 && Array.isArray(b.missing)) failureClass = 'missing_fields';
  else if (httpStatus === 422) failureClass = 'validation_error';
  else if (httpStatus === 429) failureClass = 'quota_exceeded';
  else if (httpStatus === 529) failureClass = 'overloaded';
  else if (httpStatus === 503) {
    if (rawErrLower === 'quota' || b.upstream_quota === true) failureClass = 'upstream_quota';
    else if (rawErrLower === 'restarting' || b.restarting === true) failureClass = 'restarting';
    else failureClass = quota.retry_after_sec !== null || typeof b.retry_after_seconds === 'number' ? 'busy' : 'unavailable';
  }
  else if (httpStatus === 401) failureClass = 'unauthorized';
  else if (httpStatus === 403) {
    if (rawErrLower === 'challenge_required' || b.challenge_required === true) failureClass = 'challenge_required';
    else if (rawErrLower === 'locked' || b.locked === true) failureClass = 'locked';
    else if (BIOQ_ENTITLEMENT_ERRORS.has(rawErrLower)) failureClass = rawErrLower;
    else failureClass = 'forbidden';
  }
  const ext = { failure_class: failureClass };
  if (failureClass === 'absent') {
    if (Array.isArray(b.searched)) {
      ext.searched = b.searched.slice(0, 50).filter(object).map((s) => ({
        source: safeText(s.source, 128), status: safeText(s.status, 32), result: safeText(s.result, 32), reason: safeText(s.reason, 256),
      }));
    }
    if (typeof b.means === 'string') ext.means = safeText(b.means, 512);
    if (typeof b.not_found_is_proof_of_absence === 'boolean') ext.not_found_is_proof_of_absence = b.not_found_is_proof_of_absence;
  } else if (failureClass === 'stale_build' || failureClass === 'gone') {
    // BioQ /metabo/family & /metabo/samples 410 stale_build: index rebuilt since handle was issued; uncharged.
    ext.uncharged = b.uncharged !== false;
    ext.rescan_required = failureClass === 'stale_build';
    if (typeof b.build === 'string') ext.build = safeText(b.build, 128);
    if (typeof b.reason === 'string' || typeof b.why === 'string') ext.reason = safeText(b.reason ?? b.why, 512);
  } else if (failureClass === 'payload_too_large') {
    if (Number.isSafeInteger(b.max_bytes) && b.max_bytes > 0) ext.max_bytes = b.max_bytes;
    if (Number.isSafeInteger(b.limit) && b.limit > 0) ext.limit = b.limit;
    if (typeof b.reason === 'string' || typeof b.why === 'string') ext.reason = safeText(b.reason ?? b.why, 512);
  } else if (failureClass === 'range_not_satisfiable') {
    if (typeof b.reason === 'string' || typeof b.why === 'string') ext.reason = safeText(b.reason ?? b.why, 512);
  } else if (failureClass === 'not_stored') {
    ext.stored_only = true;
    ext.not_found_is_proof_of_absence = false;
    if (Array.isArray(b.not_asked)) {
      ext.not_asked = b.not_asked.filter((s) => typeof s === 'string' && s.trim()).slice(0, 50).map((s) => safeText(s, 128));
    }
    if (typeof b.means === 'string') ext.means = safeText(b.means, 512);
    if (typeof b.reason === 'string') ext.reason = safeText(b.reason, 512);
  } else if (failureClass === 'version_conflict' || failureClass === 'zenodo_changed') {
    if (typeof b.reason === 'string') ext.reason = safeText(b.reason, 512);
    if (Array.isArray(b.fields)) {
      ext.changed_fields = b.fields.filter((f) => typeof f === 'string' && f.trim()).slice(0, 64).map((f) => safeText(f, 64));
    }
    if (Number.isSafeInteger(b.current_version)) ext.current_version = b.current_version;
  } else if (failureClass === 'missing_fields') {
    ext.missing = b.missing.filter((f) => typeof f === 'string' && f.trim()).slice(0, 64).map((f) => safeText(f, 64));
    if (typeof b.reason === 'string') ext.reason = safeText(b.reason, 512);
  } else if (failureClass === 'validation_error') {
    if (typeof b.error === 'string' && b.error.trim()) ext.error = safeText(b.error, 64);
    if (typeof b.code === 'string' && b.code.trim()) ext.code = safeText(b.code, 64);
    if (typeof b.why === 'string' || typeof b.detail === 'string' || typeof b.reason === 'string') {
      ext.reason = safeText(b.why ?? b.detail ?? b.reason, 512);
    }
  } else if (failureClass === 'unavailable' || failureClass === 'busy' || failureClass === 'restarting' || failureClass === 'upstream_quota' || failureClass === 'overloaded') {
    if (typeof b.layer === 'string') ext.layer = safeText(b.layer, 128);
    if (typeof b.upstream === 'string') ext.upstream = safeText(b.upstream, 128);
    if (typeof b.reason === 'string') ext.reason = safeText(b.reason, 512);
    if (typeof b.retry_after_seconds === 'number' && Number.isFinite(b.retry_after_seconds)) ext.retry_after_seconds = b.retry_after_seconds;
    if (failureClass === 'restarting') ext.restarting = true;
    if (failureClass === 'upstream_quota') ext.uncharged = b.uncharged !== false;
    if (failureClass === 'overloaded' && quota.retry_after_sec !== null) ext.retry_after_seconds = quota.retry_after_sec;
    if (Array.isArray(b.searched)) {
      ext.searched = b.searched.slice(0, 50).filter(object).map((s) => ({
        source: safeText(s.source, 128), status: safeText(s.status, 32), result: safeText(s.result, 32), reason: safeText(s.reason, 256),
      }));
    }
  } else if (failureClass === 'quota_exceeded') {
    if (typeof b.bucket === 'string') ext.bucket = safeText(b.bucket, 64);
    const kind = safeText(b.kind, 32) ?? quota.x_ratelimit?.kind ?? null;
    if (kind) ext.kind = kind;
    if (['free_capacity', 'slow_down', 'rate_limited_heavy', 'rate_limited_fanout', 'busy'].includes(rawErrLower)) {
      ext.rate_limit_category = rawErrLower;
    }
    const resets = safeText(b.resets_at, 64) ?? quota.x_ratelimit?.reset ?? null;
    if (resets) ext.resets_at = resets;
    const period = safeText(b.period, 16) ?? quota.x_ratelimit?.period ?? null;
    if (period) ext.period = period;
  } else if (failureClass === 'bad_parameter') {
    if (typeof b.parameter === 'string') ext.parameter = safeText(b.parameter, 64);
    if (typeof b.got === 'string' || typeof b.got === 'number') ext.got = safeText(String(b.got), 128);
    if (Array.isArray(b.allowed)) {
      ext.allowed = b.allowed.filter((v) => typeof v === 'string' && v.length > 0).slice(0, 64).map((v) => safeText(v, 64));
    }
  } else if (failureClass === 'challenge_required') {
    ext.challenge_required = true;
    if (typeof b.reason === 'string') ext.reason = safeText(b.reason, 512);
  } else if (failureClass === 'locked') {
    // AstroQ embargoed/non-public dataset refusal (distinct from billing 403).
    ext.locked = true;
    ext.uncharged = b.uncharged !== false;
    if (typeof b.reason === 'string' || typeof b.why === 'string') ext.reason = safeText(b.reason ?? b.why, 512);
  } else if (BIOQ_ENTITLEMENT_ERRORS.has(failureClass)) {
    // BioQ v1.0.0 contract: 403 entitlement refusals are never counted against quota.
    ext.uncharged = true;
    if (typeof b.reason === 'string') ext.reason = safeText(b.reason, 512);
    const nextUrl = typeof b.upgrade === 'string' ? b.upgrade : (typeof b.next_action_url === 'string' ? b.next_action_url : null);
    if (nextUrl && nextUrl.length <= 512 && !/[\s\x00-\x1f\x7f\p{Cf}]/u.test(nextUrl)) {
      try {
        const parsedNext = new URL(nextUrl);
        if (parsedNext.protocol === 'https:' && parsedNext.hostname.length > 0 && !parsedNext.username && !parsedNext.password) {
          ext.next_action_url = parsedNext.href;
        }
      } catch { /* ignore malformed next_action_url */ }
    }
  }
  if (headers && (httpStatus === 401 || httpStatus === 403)) {
    const www = typeof headers.get === 'function' ? headers.get('www-authenticate') : headers['www-authenticate'];
    if (typeof www === 'string') {
      const parsed = parseWwwAuthenticate(www, allowedHosts ? { allowedHosts } : {});
      if (parsed) {
        ext.auth = { scheme: parsed.scheme, resource_metadata: parsed.resource_metadata };
        if (parsed.reason) ext.auth.reason = parsed.reason;
      }
    }
  }
  // Quota / refund / correlation evidence (BioQ/AstroQ/NextRxiv) for 429/503/529 responses.
  if (httpStatus === 429 || httpStatus === 503 || httpStatus === 529) {
    const remaining = quota.x_ratelimit?.remaining ?? quota.astroq?.quota_remaining ?? quota.ratelimit?.available ?? null;
    if (remaining !== null) ext.remaining = remaining;
    const limit = quota.x_ratelimit?.limit ?? quota.astroq?.quota_limit ?? null;
    if (limit !== null) ext.quota_limit = limit;
    if (quota.astroq?.quota_refunded !== null && quota.astroq?.quota_refunded !== undefined) ext.refunded = quota.astroq.quota_refunded;
    if (quota.x_ratelimit?.reset && !ext.resets_at) ext.resets_at = quota.x_ratelimit.reset;
    if (quota.cache) ext.cache = quota.cache;
  }
  return { failure_class: failureClass, extensions: ext, quota };
}

export function describeReadCli(resources) {
  return {ok:true, contract:'agent-cli-kit/read-result/v1', resources, commands:['list','get <id>','summary','schema','--help'],
    options:{'--format':['json','ndjson'],'--fields':READ_FIELDS,'--page-size':{min:1,max:READ_RESULT_LIMITS.pageSize,default:READ_RESULT_LIMITS.defaultPageSize},'--cursor':'opaque list continuation'},
    limits:READ_RESULT_LIMITS,
    response:{list:'{items:[objects], truncated:boolean, next_cursor:string|null}', get:'{data:object}',summary:'{data:object}',ndjson:'item lines then one terminal meta line; errors are a single problem JSON line'},
    v2:{contract:READ_RESULT_V2, opt_in_options:{
      '--freshness':'path to an offline status/freshness JSON snapshot (BioQ /status, AstroQ /freshness, or {as_of,layers[]}); adds meta.freshness',
      '--max-age-hours':'requires --freshness; fail closed (exit 75 FRESHNESS_EXCEEDED) when any ready layer is older',
      '--partial-status':'adds meta.status (complete|partial) and meta.sources[]; partial fails closed (exit 69) unless --allow-partial',
      '--allow-partial':'with --partial-status, allow exit 0 while keeping status/sources metadata',
      '--provenance':'adds meta.provenance (dataset/release/source/retrieved_at/license) and meta.cache from headers',
      '--generation':'echo a reproducible snapshot/generation id in meta.generation',
      '--job <id>':'one-shot explicit job lookup for list; never polls or retries automatically',
    }, '202_response':'{ok:true, job:{id, status, poll_after_seconds}}'},
    v3:{contract:READ_RESULT_V3, opt_in_options:{
      '--summary':'remove empty, whitespace-only and placeholder (default: -, —, –, N/A, n/a, NA) fields from rows/data',
      '--no-detail':'omit large nested detail keys (instructions, details, detail, rows, raw)',
      '--size <n>':'list page size clamped to 1..100 (--page-size keeps strict 1..100 validation; both together are a usage error)',
      '--view <name>':'forward a validated server-side view filter token',
      '--sort <field>':'forward a validated server-side sort token (-field for descending)',
      '--scope <token>':'forward a validated server-side scope token; scope=all still requires truncated:true for caps',
      '--from <YYYY-MM-DD> / --to <YYYY-MM-DD>':'forward an inclusive date range',
      '--empty-reason':'on empty list results add reason (not_loaded_yet|no_match), latestLoadedDate, latestLoadedAt, requestedRange',
      '--fresh':'when a requested range is not loaded yet, re-request once at the latest loaded date and always emit actual asOf',
      '--telemetry':'add latencyMs, rowsScanned, calls (one call counts once toward a call budget, not per page)',
      '--cache-file <path>':'ETag/If-None-Match conditional cache file (0600); a 304 reuses the cached payload with notModified:true',
      '--voice':'emit one agent-cli-kit/voice/brief/v1 line (default max 512 bytes: headline, text, metrics, status, asOf, stale, ageSec, truncated) instead of read-result JSON; implies --budget-ms 500',
      '--budget-ms <n>':'hard deadline 1..60000 ms (default 500 with --voice): aborts the upstream and falls back to a --snapshot-file payload (stale:true, ageSec, refreshRecommended:true, reason:deadline_exceeded) or exits 75 DEADLINE_EXCEEDED',
      '--snapshot-file <path>':'bounded 0600 atomic snapshot of the last successful payload, keyed to the exact request URL; stale-while-revalidate fallback source (non-fatal write)',
      '--max-stale-sec <n>':'requires --snapshot-file; snapshots older than n seconds are expired and never used as fallback (default 3600, max 604800)',
      '--voice-max-bytes <n>':'requires --voice; brief byte cap 256..4096 (default 512)',
      '--preflight-only':'validate locally and return {ok:true, preflight:true, network_calls:0, command, options} without any network call',
      '--prefer-snapshot':'requires --snapshot-file; when a fresh or non-expired stale snapshot for the exact request URL exists, return it immediately with 0 upstream calls (stale, ageSec, refreshRecommended when stale, snapshotUsed:true); otherwise proceed to the budgeted upstream call (stale-while-revalidate instant reply)',
      '--rank-first-chunk':'list only; rank items by relevance/recency/rarity and put the most valuable ones first (agents rarely request a second page; arXiv:2608.26130). Pagination fields are unchanged',
    }, empty_reasons:['not_loaded_yet','no_match','load_status_unknown'], totals_rule:'totals aggregates all matching rows on the server; never sum page-level totals'},
    voice:{profile:describeVoiceProfile(), index:buildReadCommandIndex(resources)},
    credential:'No credential command-line options. Set trusted deployment AGENT_CLI_KIT_PROXY_ORIGIN to a literal loopback HTTP origin with explicit port; otherwise direct HTTPS without credential injection.'};
}

// Compact local command index for the generated read CLI: lets a voice agent
// pick the right resource/action/flags on the first attempt with 0 RTT.
export function buildReadCommandIndex(resources, { fields = READ_FIELDS } = {}) {
  const listOnly = ['--page-size', '--size', '--cursor', '--view', '--sort', '--scope', '--from', '--to', '--job'];
  const listSwitches = ['--empty-reason', '--fresh', '--rank-first-chunk'];
  const switches = ['--summary', '--no-detail', '--empty-reason', '--fresh', '--telemetry', '--partial-status', '--allow-partial', '--provenance', '--voice', '--preflight-only', '--prefer-snapshot', '--rank-first-chunk'];
  const valueFlags = ['--format', '--fields', '--page-size', '--size', '--cursor', '--view', '--sort', '--scope', '--from', '--to',
    '--freshness', '--max-age-hours', '--generation', '--job', '--cache-file', '--snapshot-file', '--budget-ms', '--max-stale-sec', '--voice-max-bytes'];
  const valueOptional = valueFlags.filter((f) => !switches.includes(f));
  const flagSpecs = {
    '--format': { type: 'enum', values: ['json', 'ndjson'] },
    '--fields': { type: 'list', allowed: [...fields] },
    '--page-size': { type: 'int', min: 1, max: READ_RESULT_LIMITS.pageSize },
    '--size': { type: 'int', min: 1, max: READ_RESULT_LIMITS.pageSize },
    '--from': { type: 'date' },
    '--to': { type: 'date' },
    '--max-age-hours': { type: 'number', min: 0 },
    '--budget-ms': { type: 'int', min: VOICE_LIMITS.budgetMs.min, max: VOICE_LIMITS.budgetMs.max },
    '--max-stale-sec': { type: 'int', min: 0, max: VOICE_LIMITS.maxStaleSec.max },
    '--voice-max-bytes': { type: 'int', min: VOICE_LIMITS.briefBytes.min, max: VOICE_LIMITS.briefBytes.max },
  };
  const defs = [];
  for (const resource of resources) {
    defs.push({
      command: `${resource} list`,
      aliases: [resource],
      optional: valueOptional,
      switches,
      flags: flagSpecs,
      example: `${resource} list --fields ${fields.slice(0, 2).join(',')} --size 50 --voice`,
    });
    defs.push({
      command: `${resource} get`,
      positionals: { min: 1, max: 1 },
      optional: valueOptional.filter((f) => !listOnly.includes(f)),
      switches: switches.filter((f) => !listSwitches.includes(f)),
      flags: flagSpecs,
      example: `${resource} get <id>`,
    });
    defs.push({
      command: `${resource} summary`,
      optional: valueOptional.filter((f) => !listOnly.includes(f) && f !== '--fields'),
      switches: switches.filter((f) => !listSwitches.includes(f)),
      flags: flagSpecs,
      example: `${resource} summary`,
    });
  }
  defs.push({ command: 'schema', example: 'schema' });
  return buildCommandIndex(defs);
}

function readVoiceMaxBytesFromArgv(argv) {
  if (!Array.isArray(argv)) return VOICE_LIMITS.briefBytes.default;
  const idx = argv.indexOf('--voice-max-bytes');
  if (idx === -1 || idx + 1 >= argv.length) return VOICE_LIMITS.briefBytes.default;
  const n = Number(argv[idx + 1]);
  return Number.isInteger(n) && n >= VOICE_LIMITS.briefBytes.min && n <= VOICE_LIMITS.briefBytes.max ? n : VOICE_LIMITS.briefBytes.default;
}

function voiceFailureBrief(problem, { maxBytes = VOICE_LIMITS.briefBytes.default, resource = null, action = null } = {}) {
  const errorCode = String(problem?.error_code ?? 'ERROR');
  const isTimeout = errorCode === 'DEADLINE_EXCEEDED' || errorCode === 'REQUEST_TIMEOUT' || problem?.status === 504 || problem?.status === 408;
  const title = typeof problem?.title === 'string' ? problem.title : errorCode;
  const label = resource ? `${resource}${action ? ` ${action}` : ''}` : 'request';
  return formatVoiceBrief(null, {
    resource,
    action,
    ok: false,
    status: isTimeout ? 'timeout' : 'error',
    reason: errorCode,
    headline: `${label}: ${title}`,
    maxBytes,
  });
}

function preflightResult(options) {
  const summary = {
    ok: true,
    preflight: true,
    contract: 'agent-cli-kit/voice/preflight/v1',
    network_calls: 0,
    command: `${options.resource} ${options.action}`,
    resource: options.resource,
    action: options.action,
    id: options.id ?? null,
    options: {
      format: options.format, fields: options.fields, pageSize: options.pageSize,
      cursor: options.cursor ?? null, view: options.view, sort: options.sort, scope: options.scope,
      from: options.from, to: options.to, summary: options.summary, noDetail: options.noDetail, size: options.size,
      emptyReason: options.emptyReason, fresh: options.fresh, telemetry: options.telemetry,
      voice: options.voice, budgetMs: options.budgetMs ?? (options.voice ? DEFAULT_VOICE_BUDGET_MS : null),
      maxStaleSec: options.maxStaleSec, snapshotFile: options.snapshotFile, voiceMaxBytes: options.voiceMaxBytes,
      preferSnapshot: options.preferSnapshot,
      cacheFile: options.cacheFile, freshness: options.freshness, maxAgeHours: options.maxAgeHours,
      partialStatus: options.partialStatus, allowPartial: options.allowPartial, provenance: options.provenance,
      generation: options.generation, job: options.job,
    },
  };
  return { exitCode: 0, stdout: JSON.stringify(summary) + '\n' };
}

// Explicit loopback connection avoids global fetch proxy settings/dispatchers.
function localRead(url, signal, extraHeaders = {}) {
  return new Promise((resolve,reject)=>{
    const agent = new http.Agent({keepAlive:false});
    const req = http.request(url,{method:'GET',headers:{Accept:'application/json', ...extraHeaders},agent,signal},res=>{
      // Only adapt the interface consumed by readJson; do not redirect or decompress.
      const headers = new Headers();
      for (const [key,value] of Object.entries(res.headers)) if(value!==undefined) headers.set(key,Array.isArray(value)?value.join(', '):value);
      resolve({ok:res.statusCode>=200&&res.statusCode<300,status:res.statusCode,headers,body:Readable.toWeb(res)});
    });
    req.on('error',reject);
    req.on('close',()=>agent.destroy());
    req.end();
  });
}

const problemResult = (problem) => ({
  exitCode: problem.exit_code ?? httpStatusToExitCode(problem.status),
  stdout: JSON.stringify(problem) + '\n',
});

// --- v3 fresh-basis / empty-reason / ETag cache helpers (opt-in) -----------

const boundedMetaString = (value, max = 64) =>
  typeof value === 'string' && value.length > 0 && value.length <= max && !/[\u0000-\u001f\u007f]/.test(value) ? value : null;

function normalizeRange(range) {
  if (!object(range)) return null;
  const from = isIsoDate(range.from) ? range.from : null;
  const to = isIsoDate(range.to) ? range.to : null;
  return from === null && to === null ? null : { from, to };
}

// When a requested range extends past the latest loaded date, substitute the
// latest loaded date as the effective upper bound and always report the actual
// asOf. Pure helper; the caller performs at most one conditional re-request.
export function resolveFreshBasis({ requestedRange = null, latestLoadedDate = null, latestLoadedAt = null } = {}) {
  const range = normalizeRange(requestedRange);
  const latest = isIsoDate(latestLoadedDate) ? latestLoadedDate : null;
  const loadedAt = boundedMetaString(latestLoadedAt, 64);
  if (range && range.to && latest && range.to > latest) {
    const from = range.from ? (range.from <= latest ? range.from : latest) : null;
    return { requestedRange: range, effectiveRange: { from, to: latest }, substituted: true, asOf: latest, latestLoadedDate: latest, latestLoadedAt: loadedAt };
  }
  return {
    requestedRange: range, effectiveRange: range, substituted: false,
    asOf: latest, latestLoadedDate: latest, latestLoadedAt: loadedAt,
  };
}

// Distinguish "the requested period is not loaded yet" from "no matching rows".
export function classifyEmptyReason({ requestedRange = null, latestLoadedDate = null } = {}) {
  const range = normalizeRange(requestedRange);
  const latest = isIsoDate(latestLoadedDate) ? latestLoadedDate : null;
  if (range?.to && !latest) return 'load_status_unknown';
  return range?.to && range.to > latest ? 'not_loaded_yet' : 'no_match';
}

function extractLoadedMeta(payload) {
  const b = object(payload) ? payload : {};
  const rawRange = object(b.requestedRange) ? b.requestedRange : object(b.requested_range) ? b.requested_range : null;
  const requestedRange = normalizeRange(rawRange);
  const latestLoadedAt = boundedMetaString(b.latestLoadedAt, 64) ?? boundedMetaString(b.loadedAt, 64);
  const payloadAsOf = boundedMetaString(b.asOf, 64);
  const candidates = [b.latestLoadedDate, latestLoadedAt, payloadAsOf];
  let latestLoadedDate = null;
  for (const candidate of candidates) {
    if (typeof candidate !== 'string' || candidate.length < 10) continue;
    const date = candidate.slice(0, 10);
    if (isIsoDate(date)) { latestLoadedDate = date; break; }
  }
  return { requestedRange, latestLoadedDate, latestLoadedAt, payloadAsOf };
}

// A dated request has two independent clocks: snapshot age and the upstream
// data coverage. The basis is generated by the CLI, never by an arbitrary
// payload field. A legacy snapshot lacks this witness and must not answer a
// dated request. The scope owner must still validate the upstream semantics.
function makeReadBasis(options, requestedRange, effectiveRange, substituted, loaded) {
  const requested = normalizeRange(requestedRange);
  const effective = normalizeRange(effectiveRange);
  const latest = isIsoDate(loaded.latestLoadedDate) ? loaded.latestLoadedDate : null;
  const coverage = effective?.to && latest
    ? (effective.to > latest ? 'not_loaded_yet' : 'reported_loaded')
    : 'unknown';
  return {
    version: 1, freshRequested: options.fresh,
    requestedRange: requested, effectiveRange: effective,
    substituted, asOf: latest,
    latestLoadedDate: latest,
    latestLoadedAt: boundedMetaString(loaded.latestLoadedAt, 64),
    dateCoverage: coverage,
  };
}

function equalRange(a, b) {
  return a === null && b === null || object(a) && object(b) && a.from === b.from && a.to === b.to;
}

function validRange(range) {
  return range === null || object(range) && Object.keys(range).length === 2 &&
    Object.hasOwn(range, 'from') && Object.hasOwn(range, 'to') &&
    (range.from === null || isIsoDate(range.from)) && (range.to === null || isIsoDate(range.to)) &&
    Boolean(range.from || range.to) && (!range.from || !range.to || range.from <= range.to);
}

function checkedReadBasis(value, options) {
  if (!object(value) || value.version !== 1 || value.freshRequested !== options.fresh ||
      typeof value.substituted !== 'boolean' || !validRange(value.requestedRange) ||
      !validRange(value.effectiveRange) || (value.latestLoadedDate !== null && !isIsoDate(value.latestLoadedDate)) ||
      value.asOf !== value.latestLoadedDate || (value.latestLoadedAt !== null &&
      boundedMetaString(value.latestLoadedAt, 64) !== value.latestLoadedAt)) return null;
  if (options.requestedRange && !equalRange(value.requestedRange, options.requestedRange)) return null;
  if (value.substituted) {
    // The effective date records the actual retry query, not a later
    // upstream report which may disagree with the first loaded-date claim.
    if (!options.fresh || !value.requestedRange?.to || !value.effectiveRange?.to ||
        value.requestedRange.to <= value.effectiveRange.to ||
        !equalRange(value.effectiveRange, resolveFreshBasis({
          requestedRange: value.requestedRange, latestLoadedDate: value.effectiveRange.to,
        }).effectiveRange)) return null;
  } else if (!equalRange(value.requestedRange, value.effectiveRange)) return null;
  const result = makeReadBasis(options, value.requestedRange, value.effectiveRange, value.substituted, value);
  return result.dateCoverage === value.dateCoverage ? result : null;
}

function basisExtras(basis) {
  if (!basis) return {};
  const { requestedRange, effectiveRange, substituted, asOf, latestLoadedDate, latestLoadedAt, dateCoverage } = basis;
  return { requestedRange, effectiveRange, substituted, asOf, latestLoadedDate, latestLoadedAt, dateCoverage };
}

function datedVoiceResult(payload, voiceOptions, basis) {
  const brief = formatVoiceBrief(payload, voiceOptions);
  if (!basis) return { exitCode: 0, stdout: JSON.stringify(brief) + '\n' };
  const cap = voiceOptions.maxBytes;
  // Date evidence is required, not expendable formatting. Nothing numeric is
  // spoken when source coverage is unknown or the period is not loaded.
  const withheld = basis.dateCoverage !== 'reported_loaded';
  const date = basis.effectiveRange?.to;
  const cached = voiceOptions.snapshotUsed || voiceOptions.stale;
  const cacheLabel = cached ? 'Cached: ' : '';
  const prompt = withheld ? (basis.dateCoverage === 'not_loaded_yet'
    ? 'Requested period not loaded yet.' : 'Requested date coverage unknown.')
    : basis.substituted ? `Earlier data ${date}: `
      : `Requested data ${date}: `;
  if (withheld) {
    brief.headline = cacheLabel + prompt;
    brief.text = cacheLabel + prompt;
    brief.metrics = [];
    brief.status = basis.dateCoverage === 'not_loaded_yet' ? 'not_loaded_yet' : 'unconfirmed';
  } else {
    brief.headline = cacheLabel + prompt + brief.headline;
    brief.text = cacheLabel + prompt + brief.text;
  }
  brief.asOf = basis.asOf;
  brief.dateBasis = {
    requestedRange: basis.requestedRange, effectiveRange: basis.effectiveRange,
    substituted: basis.substituted, dateCoverage: basis.dateCoverage,
  };
  const size = () => Buffer.byteLength(JSON.stringify(brief) + '\n', 'utf8');
  while (size() > cap && brief.metrics.length) { brief.metrics.pop(); brief.truncated = true; }
  if (size() > cap && !withheld) {
    brief.headline = cacheLabel + (basis.substituted ? `Earlier data ${date}; summary omitted.`
      : `Data ${date}; summary omitted.`);
    brief.text = brief.headline;
    brief.metrics = [];
    brief.truncated = true;
  }
  if (size() > cap) {
    return problemResult(createProblemDetails({status: 400, errorCode: 'VOICE_DATE_BASIS_TOO_LARGE',
      title: 'Date evidence exceeds voice byte limit', exitCode: EXIT_CODES.DATAERR}));
  }
  return { exitCode: 0, stdout: JSON.stringify(brief) + '\n' };
}

function loadEtagCacheFile(filePath) {
  let raw;
  try { raw = fs.readFileSync(filePath, 'utf8'); }
  catch (err) {
    if (err && err.code === 'ENOENT') return { contract: 'agent-cli-kit/etag-cache/v1', entries: {} };
    fail('CACHE_FILE_UNREADABLE', 'Could not read ETag cache file', EXIT_CODES.CONFIG);
  }
  if (Buffer.byteLength(raw) > READ_RESULT_V3_LIMITS.maxCacheFileBytes) {
    fail('CACHE_FILE_INVALID', 'ETag cache file exceeds size limit', EXIT_CODES.CONFIG);
  }
  let parsed;
  try { parsed = JSON.parse(raw.replace(/^\uFEFF/, '')); }
  catch { fail('CACHE_FILE_INVALID', 'ETag cache file is not valid JSON', EXIT_CODES.CONFIG); }
  if (!object(parsed) || !object(parsed.entries)) fail('CACHE_FILE_INVALID', 'ETag cache file has invalid shape', EXIT_CODES.CONFIG);
  const entries = {};
  for (const [key, entry] of Object.entries(parsed.entries)) {
    if (typeof key !== 'string' || key.length === 0 || key.length > 2048 || !object(entry)) continue;
    entries[key] = entry;
  }
  return { contract: 'agent-cli-kit/etag-cache/v1', entries };
}

function saveEtagCacheFile(filePath, cache) {
  const ordered = Object.entries(cache.entries)
    .sort((a, b) => String(b[1]?.storedAt ?? '').localeCompare(String(a[1]?.storedAt ?? '')))
    .slice(0, READ_RESULT_V3_LIMITS.maxCacheEntries);
  const body = JSON.stringify({ contract: 'agent-cli-kit/etag-cache/v1', entries: Object.fromEntries(ordered) });
  if (Buffer.byteLength(body) > READ_RESULT_V3_LIMITS.maxCacheFileBytes) {
    fail('CACHE_FILE_TOO_LARGE', 'ETag cache file exceeds size limit', EXIT_CODES.CONFIG);
  }
  const tmp = `${filePath}.tmp-${process.pid}-${Math.random().toString(16).slice(2)}`;
  try {
    fs.writeFileSync(tmp, body, { encoding: 'utf8', mode: 0o600 });
    fs.renameSync(tmp, filePath);
  } catch {
    try { fs.unlinkSync(tmp); } catch { /* best-effort cleanup */ }
    fail('CACHE_FILE_UNWRITABLE', 'Could not write ETag cache file', EXIT_CODES.CONFIG);
  }
}

// fetchImpl injection is for callers/tests; generated entry point uses guarded default fetch.
export async function runReadCli({argv, endpoint, resources, proxyOrigin, fetchImpl = fetch, jobPath = null, nowFn = Date.now, userAgent = null}) {
  try {
    const cliStartedAt = nowFn();
    const options = parse(argv,resources);
    if (options.describe) return {exitCode:0,stdout:JSON.stringify(describeReadCli(resources))+'\n'};
    if (options.preflightOnly) return preflightResult(options);
    const isV3 = isV3Options(options);
    const isV2 = isV3 || isV2Options(options);
    const ua = userAgent === null || userAgent === undefined ? null : validateUserAgent(userAgent);
    const base = validateEndpointUrl(endpoint);
    let suffix;
    if (options.job) {
      suffix = typeof jobPath === 'function' ? jobPath(options.resource, options.job) : '/' + options.resource + '/jobs/' + encodeURIComponent(options.job);
    } else {
      suffix = '/' + options.resource + (options.action === 'get' ? '/'+encodeURIComponent(options.id) : options.action === 'summary' ? '/summary' : '');
    }
    const url = validateEndpointUrl(base.href.replace(/\/$/,'')+suffix,{allowedHosts:[base.hostname]});
    if (!options.job && options.action !== 'summary') url.searchParams.set('fields',options.fields.join(','));
    if (options.action === 'list' && !options.job) {
      url.searchParams.set('page_size',String(options.pageSize));
      if (options.cursor) url.searchParams.set('cursor',options.cursor);
      if (options.view !== null) url.searchParams.set('view', options.view);
      if (options.sort !== null) url.searchParams.set('sort', options.sort);
      if (options.scope !== null) url.searchParams.set('scope', options.scope);
      if (options.from !== null) url.searchParams.set('from', options.from);
      if (options.to !== null) url.searchParams.set('to', options.to);
    }
    const voice = Boolean(options.voice);
    const voiceMaxBytes = options.voiceMaxBytes ?? VOICE_LIMITS.briefBytes.default;
    const budgetMs = options.budgetMs !== null ? options.budgetMs : (voice ? DEFAULT_VOICE_BUDGET_MS : null);
    const maxStaleSec = options.maxStaleSec ?? VOICE_LIMITS.snapshotMaxStaleSec;
    const requestKey = url.href;
    const voiceLabel = { resource: options.resource, action: options.action, ...(options.id ? { id: options.id } : {}) };
    const toVoice = (result) => {
      if (!voice || result.exitCode === 0) return result;
      let problem = null;
      try { problem = JSON.parse(result.stdout); } catch { problem = null; }
      const brief = voiceFailureBrief(problem ?? { error_code: 'ERROR', title: 'Request failed', status: 0 }, {
        maxBytes: voiceMaxBytes, resource: options.resource, action: options.action,
      });
      return { exitCode: result.exitCode, stdout: JSON.stringify(brief) + '\n' };
    };
    // Freshness gate runs before any upstream data is requested or emitted.
    let freshness = null;
    if (options.freshness !== null) {
      freshness = loadFreshnessSnapshot(options.freshness, nowFn());
      if (options.maxAgeHours !== null) {
        const exceeded = freshness.layers.filter((l) => l.ready && l.age_hours !== null && l.age_hours > options.maxAgeHours);
        if (exceeded.length) {
          return toVoice(problemResult(createProblemDetails({
            status: 503, errorCode: 'FRESHNESS_EXCEEDED', title: 'Freshness threshold exceeded',
            detail: `Ready layer(s) older than ${options.maxAgeHours} hours: ${exceeded.map((l) => l.name).join(', ')}.`,
            exitCode: EXIT_CODES.TEMPFAIL, retryable: true,
            extensions: { max_age_hours: options.maxAgeHours, exceeded: exceeded.map((l) => ({ name: l.name, age_hours: l.age_hours })), freshness },
          })));
        }
      }
    }
    let cacheData = null;
    let cacheEntry = null;
    let conditionalHeaders = {};
    if (options.cacheFile !== null) {
      cacheData = loadEtagCacheFile(options.cacheFile);
      const rawEntry = cacheData.entries[url.href];
      if (object(rawEntry)) {
        const etag = rawEntry.etag === undefined || rawEntry.etag === null ? null : parseEtagHeader({ get: (name) => (name.toLowerCase() === 'etag' ? rawEntry.etag : null) });
        const lastModified = boundedMetaString(rawEntry.lastModified, 64);
        if (etag || lastModified) {
          cacheEntry = { ...rawEntry, etag, lastModified };
          conditionalHeaders = buildConditionalHeaders({ etag, lastModified });
        }
      }
    }
    const routeTarget = (requestUrl) => {
      if (proxyOrigin === undefined) return requestUrl;
      // Exact textual origin, no URL normalization of paths, numeric aliases or userinfo.
      const match = typeof proxyOrigin === 'string' && /^http:\/\/(127\.0\.0\.1|\[::1\]):([1-9][0-9]{0,4})\/?$/.exec(proxyOrigin);
      if (!match || match[0] !== proxyOrigin || Number(match[2]) > 65535) fail('INVALID_PROXY_ORIGIN','Expected literal loopback HTTP origin with explicit port', EXIT_CODES.CONFIG);
      const local = new URL(proxyOrigin);
      return validateEndpointUrl(local.origin + requestUrl.pathname + requestUrl.search,
        { allowedHosts: [local.hostname], allowInsecureLocalhost: true });
    };
    let calls = 0;
    let externalSignal = null;
    const callUpstream = async (requestUrl, headers) => {
      calls += 1;
      const timeoutSignal = AbortSignal.timeout(READ_RESULT_LIMITS.timeoutMs);
      const signal = externalSignal ? AbortSignal.any([externalSignal, timeoutSignal]) : timeoutSignal;
      const target = routeTarget(requestUrl);
      return proxyOrigin === undefined
        ? fetchImpl(target, buildSafeFetchOptions({ method: 'GET', signal, headers, userAgent: ua }))
        : localRead(target, signal, { ...headers, ...(ua ? { 'User-Agent': ua } : {}) });
    };
    const problemFromError = (err) => {
      const aborted = err?.name === 'TimeoutError' || err?.name === 'AbortError';
      const problem = err instanceof CliError ? err.problem : createProblemDetails({
        status: aborted ? 504 : 503,
        errorCode: aborted ? 'REQUEST_TIMEOUT' : 'REQUEST_FAILED',
        title: 'Remote read failed', retryable: true,
        exitCode: aborted ? EXIT_CODES.TEMPFAIL : EXIT_CODES.UNAVAILABLE,
      });
      return { exitCode: problem.exit_code, stdout: JSON.stringify(problem) + '\n' };
    };
    const startedAt = nowFn();
    const jobAcceptedResult = (accepted) => {
      if (!voice) return { exitCode: 0, stdout: JSON.stringify(accepted) + '\n' };
      const job = object(accepted?.job) ? accepted.job : {};
      const brief = formatVoiceBrief(
        { data: { status: job.status ?? 'accepted', poll_after_seconds: job.poll_after_seconds ?? null } },
        {
          ...voiceLabel,
          status: 'accepted',
          headline: `${voiceLabel.resource}${voiceLabel.action ? ` ${voiceLabel.action}` : ''}: job ${job.id ?? 'unknown'} ${job.status ?? 'accepted'}`,
          maxBytes: voiceMaxBytes,
        },
      );
      return { exitCode: 0, stdout: JSON.stringify(brief) + '\n' };
    };
    const exchange = async () => {
      const errorResult = async (res) => {
        if (!isV2) {
          await res.body?.cancel().catch(()=>{});
          // Never forward arbitrary upstream text/headers, which may contain secrets.
          const status = res.status, exitCode = httpStatusToExitCode(status);
          const retryAfter = res.headers.get('retry-after');
          const problem = createProblemDetails({status,errorCode:'HTTP_'+status,title:'Upstream HTTP error',exitCode,
            retryable:exitCode === EXIT_CODES.TEMPFAIL,
            retryAfterSec:retryAfter && /^\d{1,6}$/.test(retryAfter) ? Number(retryAfter) : null});
          return {exitCode,stdout:JSON.stringify(problem)+'\n'};
        }
        let errBody = null;
        try {
          if (/^application\/(?:json|[a-z0-9.+-]+\+json)/i.test(res.headers.get('content-type') || '')) {
            errBody = await readJson(res);
          } else {
            await res.body?.cancel().catch(()=>{});
          }
        } catch { await res.body?.cancel().catch(()=>{}); errBody = null; }
        const status = res.status;
        const exitCode = httpStatusToExitCode(status);
        const classified = classifyUpstreamFailure({ httpStatus: status, body: errBody, headers: res.headers, allowedHosts: [base.hostname], now: nowFn() });
        const retrySec = classified.quota.retry_after_sec ?? (typeof classified.extensions.retry_after_seconds === 'number' ? classified.extensions.retry_after_seconds : null);
        delete classified.extensions.retry_after_seconds;
        const problem = createProblemDetails({
          status, errorCode: 'HTTP_' + status, title: 'Upstream HTTP error', exitCode,
          retryable: exitCode === EXIT_CODES.TEMPFAIL,
          retryAfterSec: retrySec,
          requestId: classified.quota.request_id,
          extensions: classified.extensions,
        });
        return { exitCode, stdout: JSON.stringify(problem) + '\n' };
      };
      let res = await callUpstream(url, conditionalHeaders);
      let lastRes = res;
      let notModified = false;
      let generationWarning = null;
      let responseEtag = null;
      let currentUrl = url;
      let payload;
      if (res.status === 304) {
        await res.body?.cancel().catch(() => {});
        if (!cacheEntry || !object(cacheEntry.payload)) {
          fail('CACHE_ENTRY_MISSING', 'Upstream returned 304 without a cached representation', EXIT_CODES.DATAERR);
        }
        notModified = true;
        responseEtag = cacheEntry.etag ?? null;
        payload = cacheEntry.payload;
        if (options.generation !== null && typeof cacheEntry.generation === 'string' && cacheEntry.generation !== options.generation) {
          generationWarning = {
            code: 'CACHE_GENERATION_MISMATCH',
            cached_generation: cacheEntry.generation,
            requested_generation: options.generation,
          };
        }
      } else if (!res.ok) {
        return await errorResult(res);
      } else {
        payload = await readJson(res);
        responseEtag = parseEtagHeader(res.headers);
      }
      if (!notModified && isV2 && res.status === 202) {
        return jobAcceptedResult(serializeJobAccepted(payload, { fallbackId: options.job }));
      }
      if (!notModified && isV2 && options.job && !Array.isArray(payload?.items) && (payload?.job_id !== undefined || payload?.job !== undefined || payload?.poll_after_seconds !== undefined || ['queued', 'running', 'pending'].includes(String(payload?.status || '').toLowerCase()))) {
        return jobAcceptedResult(serializeJobAccepted(payload, { fallbackId: options.job }));
      }
      let loaded = extractLoadedMeta(payload);
      const requestedRange = options.requestedRange ?? loaded.requestedRange;
      let freshMeta = null;
      let substituted = false;
      let effectiveRange = requestedRange;
      if (options.fresh) {
        const candidate = resolveFreshBasis({ requestedRange, latestLoadedDate: loaded.latestLoadedDate, latestLoadedAt: loaded.latestLoadedAt });
        const firstEmpty = options.action === 'list' && !options.job && options.requestedRange?.to &&
          Array.isArray(payload?.items) && payload.items.length === 0;
        if (firstEmpty && candidate.substituted) {
          const retryUrl = new URL(url.href);
          retryUrl.searchParams.set('to', candidate.effectiveRange.to);
          if (candidate.effectiveRange.from) retryUrl.searchParams.set('from', candidate.effectiveRange.from);
          else retryUrl.searchParams.delete('from');
          const validatedRetry = validateEndpointUrl(retryUrl.href, { allowedHosts: [base.hostname] });
          const retryRes = await callUpstream(validatedRetry, {});
          if (!retryRes.ok) return await errorResult(retryRes);
          payload = await readJson(retryRes);
          lastRes = retryRes;
          currentUrl = validatedRetry;
          responseEtag = parseEtagHeader(retryRes.headers);
          notModified = false;
          substituted = true;
          effectiveRange = candidate.effectiveRange;
          loaded = extractLoadedMeta(payload);
          const reportedDate = loaded.latestLoadedDate ?? candidate.latestLoadedDate;
          freshMeta = {
            asOf: reportedDate, requestedRange, effectiveRange, substituted: true,
            latestLoadedDate: reportedDate,
            latestLoadedAt: loaded.latestLoadedAt ?? (reportedDate === candidate.latestLoadedDate ? candidate.latestLoadedAt : null),
          };
        } else {
          freshMeta = {
            asOf: loaded.latestLoadedDate ?? null,
            requestedRange, effectiveRange: requestedRange, substituted: false,
            latestLoadedDate: loaded.latestLoadedDate, latestLoadedAt: loaded.latestLoadedAt,
          };
        }
      }
      const readBasis = options.fresh || options.requestedRange
        ? makeReadBasis(options, requestedRange, effectiveRange, substituted,
                         freshMeta ?? loaded) : null;
      if (options.cacheFile !== null && cacheData !== null && !notModified && responseEtag && object(payload)) {
        const payloadBytes = Buffer.byteLength(JSON.stringify(payload));
        if (payloadBytes <= READ_RESULT_V3_LIMITS.maxCachePayloadBytes) {
          const lastModified = boundedMetaString(lastRes.headers?.get?.('last-modified') ?? null, 64);
          cacheData.entries[currentUrl.href] = {
            etag: responseEtag,
            lastModified,
            payload,
            storedAt: new Date(nowFn()).toISOString(),
            ...(options.generation !== null ? { generation: options.generation } : {}),
          };
          saveEtagCacheFile(options.cacheFile, cacheData);
        }
      }
      const extras = {};
      if (isV2) extras.contract = isV3 ? READ_RESULT_V3 : READ_RESULT_V2;
      if (freshness !== null) extras.freshness = freshness;
      if (options.partialStatus) {
        const partial = derivePartialState(payload);
        if (partial.status === 'failed') {
          return problemResult(createProblemDetails({
            status: 503, errorCode: 'ALL_SOURCES_FAILED', title: 'All upstream sources failed',
            detail: 'No upstream source answered; refusing to emit an empty success result.',
            exitCode: EXIT_CODES.UNAVAILABLE, retryable: false,
            extensions: {
              partial_status: 'failed',
              sources: partial.sources,
              ...(partial.epistemic_verdict ? { epistemic_verdict: partial.epistemic_verdict } : {}),
            },
          }));
        }
        if (partial.status === 'partial' && !options.allowPartial) {
          return problemResult(createProblemDetails({
            status: 503, errorCode: 'PARTIAL_UPSTREAM_FAILURE', title: 'Partial upstream failure',
            detail: 'Some upstream sources failed; re-run with --allow-partial to accept partial data explicitly.',
            exitCode: EXIT_CODES.UNAVAILABLE, retryable: false,
            extensions: {
              partial_status: 'partial',
              sources: partial.sources,
              ...(partial.epistemic_verdict ? { epistemic_verdict: partial.epistemic_verdict } : {}),
            },
          }));
        }
        extras.status = partial.status;
        extras.sources = partial.sources;
        if (partial.epistemic_verdict) extras.epistemic_verdict = partial.epistemic_verdict;
      }
      Object.assign(extras, basisExtras(readBasis));
      if (options.emptyReason && options.action === 'list' && Array.isArray(payload?.items) && payload.items.length === 0) {
        const compareRange = substituted ? effectiveRange : requestedRange;
        const latest = readBasis ?? loaded;
        extras.reason = classifyEmptyReason({ requestedRange: compareRange, latestLoadedDate: latest.latestLoadedDate });
        extras.latestLoadedDate = latest.latestLoadedDate;
        extras.latestLoadedAt = latest.latestLoadedAt;
        extras.requestedRange = requestedRange;
      }
      if (notModified) {
        extras.notModified = true;
        if (responseEtag) extras.etag = responseEtag;
        if (generationWarning) extras.generation_warning = generationWarning;
      } else if (options.cacheFile !== null && responseEtag) {
        extras.etag = responseEtag;
      }
      if (options.telemetry) {
        extras.latencyMs = Math.max(0, nowFn() - startedAt);
        extras.rowsScanned = Number.isInteger(payload?.rowsScanned) && payload.rowsScanned >= 0
          ? payload.rowsScanned
          : options.action === 'list' ? (Array.isArray(payload?.items) ? payload.items.length : 0) : 1;
        extras.calls = calls;
      }
      if (options.provenance) {
        const quota = parseQuotaHeaders(lastRes.headers, { now: nowFn() });
        const prov = extractProvenance(payload);
        if (prov) extras.provenance = prov;
        if (quota.cache) extras.cache = quota.cache;
      }
      if (options.telemetry || options.provenance) {
        const cacheHonesty = extractCacheHonesty(payload);
        if (cacheHonesty) extras.cache_honesty = cacheHonesty;
      }
      if (options.generation !== null) extras.generation = options.generation;
      if (options.rankFirstChunk && options.action === 'list' && !options.job && Array.isArray(payload?.items) && object(payload)) {
        const query = [options.view, options.sort, options.scope].filter((v) => typeof v === 'string').join(' ');
        const ranked = rankFirstChunk(payload.items, { query });
        payload = { ...payload, items: ranked.rows };
        extras.rankFirstChunk = { applied: true, query: query || null, order: ranked.indices };
      }
      if (voice) {
        // Reuse the full result contract validation before emitting a brief.
        serialize(payload, options, extras);
        let snapshotWritten = null;
        if (options.snapshotFile !== null && object(payload)) {
          try { writeSnapshot(options.snapshotFile, payload, { nowMs: nowFn, request: requestKey, readBasis }); snapshotWritten = true; }
          catch { snapshotWritten = false; }
        }
        return datedVoiceResult(payload, {
          ...voiceLabel,
          asOf: extras.asOf ?? (object(payload) ? (payload.asOf ?? payload.as_of ?? null) : null),
          stale: false,
          ageSec: 0,
          partial: extras.status ?? null,
          ok: true,
          ...(extras.reason ? { reason: extras.reason } : {}),
          ...(snapshotWritten === false ? { snapshotWritten: false } : {}),
          maxBytes: voiceMaxBytes,
        }, readBasis);
      }
      let stdout = serialize(payload, options, extras);
      if (options.snapshotFile !== null && object(payload)) {
        try {
          writeSnapshot(options.snapshotFile, payload, { nowMs: nowFn, request: requestKey, readBasis });
          extras.snapshotWritten = true;
        } catch {
          extras.snapshotWritten = false;
        }
        stdout = serialize(payload, options, extras);
      }
      return { exitCode: 0, stdout };
    };
    const snapshotFallback = () => {
      if (options.snapshotFile === null) return null;
      const snap = readFreshSnapshot(options.snapshotFile, { nowMs: nowFn, maxStaleSec });
      if (snap.state === 'missing') return snap;
      // A snapshot answers only the exact same request; never substitute another query's data.
      if (snap.request !== requestKey) return { ...snap, state: 'missing', reason: 'request_mismatch', payload: null };
      if (options.requestedRange || options.fresh || snap.readBasis) {
        if (snap.storedAtMs > nowFn()) return { ...snap, state: 'missing', reason: 'snapshot_future_timestamp', payload: null };
        const basis = checkedReadBasis(snap.readBasis, options);
        if (!basis) return { ...snap, state: 'missing', reason: 'snapshot_date_basis_missing_or_mismatched', payload: null };
        if (options.partialStatus) {
          const partial = derivePartialState(snap.payload);
          if (partial.status === 'failed' || (partial.status === 'partial' && !options.allowPartial))
            return { ...snap, state: 'missing', reason: 'snapshot_partial_disallowed', payload: null };
        }
        return { ...snap, readBasis: basis };
      }
      return snap;
    };
    const deadlineProblem = (outcome, snapshotReason = null) => {
      const reason = snapshotReason ?? outcome.snapshotReason ?? null;
      const problem = createProblemDetails({
        status: 504, errorCode: 'DEADLINE_EXCEEDED', title: 'Deadline exceeded',
        detail: `Upstream did not complete within the ${budgetMs} ms budget.`,
        retryable: true, exitCode: EXIT_CODES.TEMPFAIL,
        extensions: {
          reason: 'deadline_exceeded', budget_ms: budgetMs,
          elapsed_ms: Math.max(outcome.elapsedMs, Math.max(0, nowFn() - cliStartedAt)),
          snapshot_state: outcome.snapshotState ?? 'missing',
          ...(reason ? { snapshot_reason: reason } : {}),
        },
      });
      return { exitCode: problem.exit_code, stdout: JSON.stringify(problem) + '\n' };
    };
    const staleResult = (outcome) => {
      const payload = outcome.value;
      try {
        if (voice) {
          return datedVoiceResult(payload, {
            ...voiceLabel,
            asOf: outcome.readBasis?.asOf ?? (object(payload) ? (payload.asOf ?? payload.as_of ?? null) : null),
            stale: true, ageSec: outcome.ageSec, reason: 'deadline_exceeded', ok: true,
            partial: outcome.readBasis && options.partialStatus ? derivePartialState(payload).status : null,
            refreshRecommended: true, maxBytes: voiceMaxBytes,
          }, outcome.readBasis ?? null);
        }
        const extras = {
          ...basisExtras(outcome.readBasis),
          ...(outcome.readBasis && options.emptyReason && Array.isArray(payload.items) && !payload.items.length
            ? { emptyReason: classifyEmptyReason({ requestedRange: outcome.readBasis.effectiveRange, latestLoadedDate: outcome.readBasis.latestLoadedDate }) } : {}),
          ...(outcome.readBasis && options.partialStatus ? derivePartialState(payload) : {}),
          contract: READ_RESULT_V3, stale: true, ageSec: outcome.ageSec,
          refreshRecommended: true, reason: 'deadline_exceeded',
          snapshotState: outcome.snapshotState, budgetMs,
        };
        if (options.telemetry) {
          extras.latencyMs = Math.max(0, nowFn() - startedAt);
          extras.rowsScanned = Number.isInteger(payload?.rowsScanned) && payload.rowsScanned >= 0
            ? payload.rowsScanned
            : options.action === 'list' ? (Array.isArray(payload?.items) ? payload.items.length : 0) : 1;
          extras.calls = calls;
        }
        if (options.generation !== null) extras.generation = options.generation;
        return { exitCode: 0, stdout: serialize(payload, options, extras) };
      } catch {
        return deadlineProblem(outcome, 'unserializable_snapshot');
      }
    };
    let result;
    if (options.preferSnapshot) {
      // Instant reply: answer from a usable local snapshot (fresh, or stale within
      // --max-stale-sec) for the exact request URL without waiting on the network.
      const snap = snapshotFallback();
      const usable = (snap.state === 'fresh' || snap.state === 'stale') && snap.request === requestKey && object(snap.payload);
      if (usable) {
        const stale = snap.state === 'stale';
        try {
          if (voice) {
            result = datedVoiceResult(snap.payload, {
              ...voiceLabel,
              asOf: snap.readBasis?.asOf ?? snap.payload.asOf ?? snap.payload.as_of ?? null,
              stale, ageSec: snap.ageSec, ok: true, reason: 'snapshot_preferred',
              partial: snap.readBasis && options.partialStatus ? derivePartialState(snap.payload).status : null,
              snapshotUsed: true,
              ...(stale ? { refreshRecommended: true } : {}),
              maxBytes: voiceMaxBytes,
            }, snap.readBasis ?? null);
          } else {
            const extras = {
              ...basisExtras(snap.readBasis),
              ...(snap.readBasis && options.emptyReason && Array.isArray(snap.payload.items) && !snap.payload.items.length
                ? { emptyReason: classifyEmptyReason({ requestedRange: snap.readBasis.effectiveRange, latestLoadedDate: snap.readBasis.latestLoadedDate }) } : {}),
              ...(snap.readBasis && options.partialStatus ? derivePartialState(snap.payload) : {}),
              contract: READ_RESULT_V3, stale, ageSec: snap.ageSec, snapshotUsed: true,
              snapshotState: snap.state, reason: 'snapshot_preferred',
              ...(stale ? { refreshRecommended: true } : {}),
            };
            if (options.telemetry) {
              extras.latencyMs = Math.max(0, nowFn() - startedAt);
              extras.rowsScanned = Number.isInteger(snap.payload.rowsScanned) && snap.payload.rowsScanned >= 0
                ? snap.payload.rowsScanned
                : options.action === 'list' ? (Array.isArray(snap.payload.items) ? snap.payload.items.length : 0) : 1;
              extras.calls = 0;
            }
            if (options.generation !== null) extras.generation = options.generation;
            result = { exitCode: 0, stdout: serialize(snap.payload, options, extras) };
          }
        } catch {
          result = null; // unusable snapshot for current options → proceed upstream
        }
      } else {
        result = null;
      }
    } else {
      result = null;
    }
    if (result === null && budgetMs !== null) {
      // The hard deadline covers the whole CLI invocation, so local prep time is subtracted.
      const prepElapsedMs = Math.max(0, Math.min(budgetMs, Math.round(nowFn() - cliStartedAt)));
      const remainingBudgetMs = Math.max(1, budgetMs - prepElapsedMs);
      const outcome = await runWithBudget(async ({ signal }) => {
        externalSignal = signal;
        try { return await exchange(); } finally { externalSignal = null; }
      }, { budgetMs: remainingBudgetMs, nowMs: nowFn, snapshot: snapshotFallback, maxStaleSec });
      if (outcome.reason === 'ok') result = outcome.value;
      else if (outcome.reason === 'deadline_exceeded' && outcome.ok === true) result = staleResult(outcome);
      else if (outcome.reason === 'deadline_exceeded') result = deadlineProblem(outcome);
      else result = problemFromError(outcome.error);
    } else if (result === null) {
      result = await exchange();
    }
    return toVoice(result);
  } catch (err) {
    const problem = err instanceof CliError ? err.problem : createProblemDetails({
      status:err.name === 'TimeoutError' || err.name === 'AbortError' ? 504 : 503,
      errorCode:err.name === 'TimeoutError' || err.name === 'AbortError' ? 'REQUEST_TIMEOUT':'REQUEST_FAILED',
      title:'Remote read failed',retryable:true,exitCode:err.name === 'TimeoutError' || err.name === 'AbortError' ? EXIT_CODES.TEMPFAIL : EXIT_CODES.UNAVAILABLE});
    if (Array.isArray(argv) && argv.includes('--voice') && problem && problem.error_code) {
      const brief = voiceFailureBrief(problem, { maxBytes: readVoiceMaxBytesFromArgv(argv) });
      return { exitCode: problem.exit_code, stdout: JSON.stringify(brief) + '\n' };
    }
    return {exitCode:problem.exit_code,stdout:JSON.stringify(problem)+'\n'};
  }
}

// --- v0.14.0 B1: NextRxiv oldest-first lossless update cursor vs newest-first snapshot feed ---
export function describeCursorFeedMode({ order = 'oldest_first', cursor = null, hasMore = false } = {}) {
  if (order !== 'oldest_first' && order !== 'newest_first') {
    throw new RangeError('order must be "oldest_first" or "newest_first"');
  }
  const lossless = order === 'oldest_first';
  return {
    order,
    lossless_sync: lossless,
    cursor: typeof cursor === 'string' && cursor.length > 0 ? safeText(cursor, 512) : null,
    has_more: Boolean(hasMore),
    next_action: hasMore ? 'fetch_next_immediately' : 'wait_and_poll_with_cursor',
    note: lossless
      ? 'Oldest-first append-order cursor feed preserves every newly inserted item across polls.'
      : 'Newest-first feed can skip or duplicate items inserted during traversal; do not use for lossless sync.',
  };
}

// --- v0.14.0 B3: Interrogate, Then Read (ITR, arXiv:2612.38798) ---
// Handle-first selective observation access: expose a compact handle and run
// bounded deterministic typed probes over a large payload before deciding
// whether full-text ingestion into the LLM context window is justified.
export const OBSERVATION_HANDLE_SCHEMA = 'agent-cli-kit/observation-handle/v1';
const FORBIDDEN_PATH_SEGS = new Set(['__proto__', 'constructor', 'prototype']);

function resolveSafeDotPath(root, dotPath) {
  if (dotPath === undefined || dotPath === null || dotPath === '' || dotPath === '$') {
    return { found: true, value: root };
  }
  if (typeof dotPath !== 'string' || dotPath.length > 256) {
    return { found: false, value: undefined, invalid: true };
  }
  const parts = dotPath.replace(/^\$\.?/, '').split('.').filter(Boolean);
  if (parts.length === 0 || parts.length > 16) {
    return { found: false, value: undefined, invalid: true };
  }
  let cur = root;
  for (const seg of parts) {
    if (FORBIDDEN_PATH_SEGS.has(seg)) return { found: false, value: undefined, invalid: true };
    if (cur === null || cur === undefined || typeof cur !== 'object') return { found: false, value: undefined };
    if (Array.isArray(cur)) {
      if (!/^\d+$/.test(seg)) return { found: false, value: undefined };
      const idx = Number(seg);
      if (idx < 0 || idx >= cur.length) return { found: false, value: undefined };
      cur = cur[idx];
    } else if (Object.hasOwn(cur, seg)) {
      cur = cur[seg];
    } else {
      return { found: false, value: undefined };
    }
  }
  return { found: true, value: cur };
}

export function createObservationHandle(payload, {
  id = null,
  previewBytes = 256,
  maxKeys = 64,
  fullReadByteThreshold = 4096,
  buildId = null,
} = {}) {
  if (!Number.isSafeInteger(previewBytes) || previewBytes < 32 || previewBytes > 4096) {
    throw new RangeError('previewBytes must be an integer in 32..4096');
  }
  if (!Number.isSafeInteger(maxKeys) || maxKeys < 1 || maxKeys > 256) {
    throw new RangeError('maxKeys must be an integer in 1..256');
  }
  const serialized = typeof payload === 'string' ? payload : JSON.stringify(payload ?? null);
  const bytes = Buffer.byteLength(serialized, 'utf8');
  const sha256 = crypto.createHash('sha256').update(serialized, 'utf8').digest('hex');
  const valueType = payload === null ? 'null' : Array.isArray(payload) ? 'array' : typeof payload;
  const topLevelKeys = valueType === 'object' ? Object.keys(payload).slice(0, maxKeys) : [];
  const arrayLength = valueType === 'array' ? payload.length : null;
  const cleanedPreview = redactSecrets(scrubUntrustedText(serialized.slice(0, previewBytes)).cleaned).text;
  const normBuildId = typeof buildId === 'string' && buildId.trim().length > 0 ? safeText(buildId.trim(), 128) : null;
  return {
    schema: OBSERVATION_HANDLE_SCHEMA,
    handle_id: typeof id === 'string' && id.trim().length > 0 ? safeText(id.trim(), 128) : `obs_${sha256.slice(0, 16)}`,
    sha256,
    byte_length: bytes,
    value_type: valueType,
    top_level_keys: topLevelKeys,
    ...(arrayLength !== null ? { array_length: arrayLength } : {}),
    ...(normBuildId !== null ? { build_id: normBuildId } : {}),
    preview: cleanedPreview,
    truncated_preview: bytes > Buffer.byteLength(cleanedPreview, 'utf8'),
    full_read_recommended: bytes <= fullReadByteThreshold,
  };
}

// v0.15.0: BioQ build-bound handle invalidation helper (410 stale_build contract).
export function isObservationHandleStale(handle, currentBuildId) {
  if (!object(handle) || handle.schema !== OBSERVATION_HANDLE_SCHEMA) {
    throw new TypeError('handle must be an object created by createObservationHandle()');
  }
  const current = typeof currentBuildId === 'string' && currentBuildId.trim().length > 0
    ? safeText(currentBuildId.trim(), 128)
    : null;
  const handleBuild = typeof handle.build_id === 'string' && handle.build_id.trim().length > 0
    ? safeText(handle.build_id.trim(), 128)
    : null;
  if (!current || !handleBuild) {
    return {
      stale: false,
      reason: handleBuild ? 'no_current_build_id' : 'no_handle_build_id',
      handle_build_id: handleBuild,
      current_build_id: current,
      action: 'keep',
    };
  }
  const stale = handleBuild !== current;
  return {
    stale,
    reason: stale ? 'build_id_mismatch' : 'current',
    handle_build_id: handleBuild,
    current_build_id: current,
    action: stale ? 'refetch_handle' : 'keep',
  };
}

const VALID_ITR_OPS = new Set(['exists', 'type', 'count', 'equals', 'contains', 'keys', 'range']);

export function interrogateObservation(payload, questions, {
  maxQuestions = 16,
  fullReadByteThreshold = 4096,
} = {}) {
  if (!Array.isArray(questions) || questions.length === 0 || questions.length > maxQuestions) {
    throw new RangeError(`questions must be a non-empty array of at most ${maxQuestions} typed probes`);
  }
  const handle = createObservationHandle(payload, { fullReadByteThreshold });
  const answers = [];
  let unresolvedCount = 0;

  for (let i = 0; i < questions.length; i++) {
    const q = questions[i];
    if (!object(q) || typeof q.op !== 'string' || !VALID_ITR_OPS.has(q.op)) {
      throw new TypeError(`questions[${i}].op must be one of: ${[...VALID_ITR_OPS].join(', ')}`);
    }
    const qid = typeof q.id === 'string' && q.id.trim() ? safeText(q.id.trim(), 64) : `q${i + 1}`;
    const targetPath = typeof q.path === 'string' ? q.path : '$';
    const resolved = resolveSafeDotPath(payload, targetPath);
    if (resolved.invalid) {
      unresolvedCount += 1;
      answers.push({ id: qid, op: q.op, path: targetPath, resolved: false, answer: null, reason: 'invalid_path' });
      continue;
    }
    const val = resolved.value;
    if (q.op === 'exists') {
      answers.push({ id: qid, op: q.op, path: targetPath, resolved: true, answer: resolved.found });
    } else if (!resolved.found) {
      unresolvedCount += 1;
      answers.push({ id: qid, op: q.op, path: targetPath, resolved: false, answer: null, reason: 'path_not_found' });
    } else if (q.op === 'type') {
      const t = val === null ? 'null' : Array.isArray(val) ? 'array' : typeof val;
      answers.push({ id: qid, op: q.op, path: targetPath, resolved: true, answer: t });
    } else if (q.op === 'count') {
      const n = Array.isArray(val) ? val.length : typeof val === 'string' ? val.length : object(val) ? Object.keys(val).length : null;
      if (n === null) unresolvedCount += 1;
      answers.push({ id: qid, op: q.op, path: targetPath, resolved: n !== null, answer: n });
    } else if (q.op === 'keys') {
      const ks = object(val) ? Object.keys(val).slice(0, 64) : null;
      if (ks === null) unresolvedCount += 1;
      answers.push({ id: qid, op: q.op, path: targetPath, resolved: ks !== null, answer: ks });
    } else if (q.op === 'equals') {
      answers.push({ id: qid, op: q.op, path: targetPath, resolved: true, answer: val === q.value });
    } else if (q.op === 'contains') {
      let hit = false;
      if (typeof val === 'string' && typeof q.value === 'string') hit = val.includes(q.value);
      else if (Array.isArray(val)) hit = val.includes(q.value);
      answers.push({ id: qid, op: q.op, path: targetPath, resolved: true, answer: hit });
    } else if (q.op === 'range') {
      const num = typeof val === 'number' && Number.isFinite(val) ? val : null;
      if (num === null) {
        unresolvedCount += 1;
        answers.push({ id: qid, op: q.op, path: targetPath, resolved: false, answer: null, reason: 'not_numeric' });
      } else {
        const minOk = typeof q.min === 'number' ? num >= q.min : true;
        const maxOk = typeof q.max === 'number' ? num <= q.max : true;
        answers.push({ id: qid, op: q.op, path: targetPath, resolved: true, answer: minOk && maxOk });
      }
    }
  }

  return {
    ok: true,
    schema: OBSERVATION_HANDLE_SCHEMA,
    handle,
    answers,
    unresolved_count: unresolvedCount,
    recommend_full_read: handle.byte_length <= fullReadByteThreshold || unresolvedCount > 0,
  };
}

function firstString(...vals) {
  for (const v of vals) {
    if (typeof v === 'string' && v.trim().length > 0) return v.trim();
  }
  return null;
}

// --- v0.15.0: BioQ empty-result recovery hints (near_keys + retired-ID hops) ---
export function extractEmptyHints(payload) {
  if (!object(payload)) {
    return { has_hints: false, near_keys: [], retired_redirect: null, suggestions: [], hint: null };
  }
  const src = object(payload.empty_hints) ? payload.empty_hints
    : object(payload.hints) ? payload.hints
      : payload;

  const rawNear = Array.isArray(src.near_keys) ? src.near_keys
    : Array.isArray(payload.near_keys) ? payload.near_keys
      : [];
  const nearKeys = [];
  for (const item of rawNear.slice(0, 16)) {
    if (typeof item === 'string' && item.trim()) {
      nearKeys.push({ key: safeText(item.trim(), 128) });
    } else if (object(item)) {
      const k = firstString(item.key, item.id, item.name, item.term);
      if (!k) continue;
      const entry = { key: safeText(k, 128) };
      if (typeof item.label === 'string' && item.label.trim()) entry.label = safeText(item.label.trim(), 160);
      if (typeof item.distance === 'number' && Number.isFinite(item.distance)) entry.distance = item.distance;
      if (typeof item.count === 'number' && Number.isSafeInteger(item.count) && item.count >= 0) entry.count = item.count;
      nearKeys.push(entry);
    }
  }

  const finalId = firstString(src.final_id, payload.final_id, src.replacement_id, payload.replacement_id);
  const finalCid = firstString(src.final_cid, payload.final_cid);
  const fromId = firstString(src.requested_id, src.retired_id, payload.requested_id, payload.retired_id);
  const rawHops = Array.isArray(src.hops) ? src.hops
    : Array.isArray(payload.hops) ? payload.hops
      : Array.isArray(src.redirect_hops) ? src.redirect_hops
        : null;
  const hops = rawHops ? rawHops.slice(0, 16).map((h) => safeText(String(h), 128)) : [];
  const hopCount = typeof src.hops === 'number' && Number.isSafeInteger(src.hops) && src.hops >= 0
    ? src.hops
    : typeof payload.hops === 'number' && Number.isSafeInteger(payload.hops) && payload.hops >= 0
      ? payload.hops
      : hops.length;
  const retiredRedirect = (finalId || finalCid || hops.length > 0)
    ? {
        redirected: true,
        from_id: fromId ? safeText(fromId, 128) : null,
        final_id: finalId ? safeText(finalId, 128) : null,
        final_cid: finalCid ? safeText(finalCid, 128) : null,
        hop_count: hopCount,
        hops,
      }
    : null;

  const rawSuggestions = Array.isArray(src.suggestions) ? src.suggestions
    : Array.isArray(payload.suggestions) ? payload.suggestions
      : Array.isArray(payload.did_you_mean) ? payload.did_you_mean
        : [];
  const suggestions = rawSuggestions
    .filter((s) => typeof s === 'string' && s.trim())
    .slice(0, 16)
    .map((s) => safeText(s.trim(), 160));

  const rawHint = firstString(src.hint, payload.hint, src.suggestion, payload.suggestion);
  const hint = rawHint ? safeText(rawHint, 256) : null;
  const hasHints = nearKeys.length > 0 || retiredRedirect !== null || suggestions.length > 0 || hint !== null;

  return {
    has_hints: hasHints,
    near_keys: nearKeys,
    retired_redirect: retiredRedirect,
    suggestions,
    hint,
  };
}

// --- v0.15.0: BioQ zero-param self-describing census contract ---
export const DESCRIBE_CENSUS_SCHEMA = 'agent-cli-kit/describe-census/v1';

export function buildDescribeCensus({
  service,
  buildId = null,
  tables = [],
  searchableKeys = [],
  commands = [],
  updatedAt = null,
} = {}) {
  if (typeof service !== 'string' || service.trim().length === 0) {
    throw new TypeError('service must be a non-empty string');
  }
  if (!Array.isArray(tables)) throw new TypeError('tables must be an array');
  const normTables = tables.slice(0, 128).map((t, idx) => {
    if (!object(t) || typeof t.name !== 'string' || !t.name.trim()) {
      throw new TypeError(`tables[${idx}] must be an object with a non-empty name`);
    }
    const count = typeof t.count === 'number' && Number.isSafeInteger(t.count) && t.count >= 0 ? t.count : null;
    const keys = Array.isArray(t.keys)
      ? t.keys.filter((k) => typeof k === 'string' && k.trim()).slice(0, 64).map((k) => safeText(k.trim(), 64))
      : [];
    return {
      name: safeText(t.name.trim(), 64),
      ...(count !== null ? { count } : {}),
      ...(keys.length > 0 ? { keys } : {}),
      ...(typeof t.description === 'string' && t.description.trim() ? { description: safeText(t.description.trim(), 160) } : {}),
    };
  });
  const totalRecords = normTables.reduce((sum, t) => sum + (t.count ?? 0), 0);
  return {
    schema: DESCRIBE_CENSUS_SCHEMA,
    service: safeText(service.trim(), 64),
    build_id: typeof buildId === 'string' && buildId.trim() ? safeText(buildId.trim(), 128) : null,
    updated_at: typeof updatedAt === 'string' && updatedAt.trim() ? safeText(updatedAt.trim(), 64) : null,
    table_count: normTables.length,
    total_records: totalRecords,
    tables: normTables,
    searchable_keys: Array.isArray(searchableKeys)
      ? searchableKeys.filter((k) => typeof k === 'string' && k.trim()).slice(0, 64).map((k) => safeText(k.trim(), 64))
      : [],
    commands: Array.isArray(commands)
      ? commands.filter((c) => typeof c === 'string' && c.trim()).slice(0, 64).map((c) => safeText(c.trim(), 64))
      : [],
  };
}

export function normalizeDescribeCensus(payload) {
  if (!object(payload)) {
    throw new TypeError('payload must be an object');
  }
  const service = firstString(payload.service, payload.name, payload.api, 'service');
  const buildId = firstString(payload.build_id, payload.build, payload.snapshot_id, payload.release);
  const updatedAt = firstString(payload.updated_at, payload.built_at, payload.generated_at);
  let tables = [];
  if (Array.isArray(payload.tables)) {
    tables = payload.tables.filter(object).map((t) => ({
      name: firstString(t.name, t.table, t.id, 'unnamed'),
      count: typeof t.count === 'number' ? t.count : typeof t.rows === 'number' ? t.rows : undefined,
      keys: Array.isArray(t.keys) ? t.keys : Array.isArray(t.searchable_keys) ? t.searchable_keys : [],
      description: firstString(t.description, t.summary),
    }));
  } else if (object(payload.counts)) {
    tables = Object.entries(payload.counts).map(([name, count]) => ({
      name,
      count: typeof count === 'number' && Number.isSafeInteger(count) && count >= 0 ? count : undefined,
    }));
  }
  const searchableKeys = Array.isArray(payload.searchable_keys) ? payload.searchable_keys
    : Array.isArray(payload.keys) ? payload.keys
      : [];
  const commands = Array.isArray(payload.commands) ? payload.commands : [];
  return buildDescribeCensus({ service, buildId, tables, searchableKeys, commands, updatedAt });
}

// --- v0.15.0: Batch-LRU + budget-aware admission observation cache ---
// Reference: "Never Used Again: Empirical Analysis of Tool Observation Lifetime
// and Caching in LLM Agent Sessions" (doi:10.20944/preprints202612.2747.v1).
// Avoids 1-by-1 KV-cache prefix thrashing by evicting in batches down to
// compactToRatio (default 50%) when crossing highWaterRatio (default 85%), and
// stores only a handle stub when a single payload exceeds maxSingleAdmitChars.
export const OBSERVATION_CACHE_SCHEMA = 'agent-cli-kit/observation-cache/v1';

export function createObservationCache({
  maxChars = 65536,
  highWaterRatio = 0.85,
  compactToRatio = 0.5,
  maxSingleAdmitChars = null,
  previewBytes = 256,
} = {}) {
  if (!Number.isSafeInteger(maxChars) || maxChars < 512 || maxChars > 16 * 1024 * 1024) {
    throw new RangeError('maxChars must be an integer in 512..16777216');
  }
  if (typeof highWaterRatio !== 'number' || !Number.isFinite(highWaterRatio) || highWaterRatio <= 0.1 || highWaterRatio > 1) {
    throw new RangeError('highWaterRatio must be in (0.1, 1.0]');
  }
  if (typeof compactToRatio !== 'number' || !Number.isFinite(compactToRatio) || compactToRatio <= 0 || compactToRatio >= highWaterRatio) {
    throw new RangeError('compactToRatio must be in (0, highWaterRatio)');
  }
  const singleCap = maxSingleAdmitChars ?? Math.max(256, Math.floor(maxChars * 0.25));
  if (!Number.isSafeInteger(singleCap) || singleCap < 128 || singleCap > maxChars) {
    throw new RangeError('maxSingleAdmitChars must be an integer in 128..maxChars');
  }

  const highWaterChars = Math.floor(maxChars * highWaterRatio);
  const compactTargetChars = Math.floor(maxChars * compactToRatio);
  const entries = new Map(); // insertion/access order: oldest first
  let usedChars = 0;
  let compactions = 0;
  let evictedCount = 0;
  let stubAdmissions = 0;

  function compact(targetChars = compactTargetChars) {
    const evictedKeys = [];
    while (usedChars > targetChars && entries.size > 0) {
      const oldestKey = entries.keys().next().value;
      const oldest = entries.get(oldestKey);
      entries.delete(oldestKey);
      usedChars -= oldest.chars;
      evictedCount += 1;
      evictedKeys.push(oldestKey);
    }
    if (evictedKeys.length > 0) compactions += 1;
    return { compacted: evictedKeys.length > 0, evicted_keys: evictedKeys, used_chars: usedChars };
  }

  function put(key, payload, { buildId = null } = {}) {
    if (typeof key !== 'string' || key.length === 0 || key.length > 256) {
      throw new TypeError('key must be a non-empty string (<= 256)');
    }
    if (entries.has(key)) {
      usedChars -= entries.get(key).chars;
      entries.delete(key);
    }
    const serialized = typeof payload === 'string' ? payload : JSON.stringify(payload ?? null);
    const handle = createObservationHandle(payload, { id: key, previewBytes, buildId });
    let admittedAs = 'full';
    let storedValue = payload;
    let entryChars = serialized.length;

    if (entryChars > singleCap) {
      admittedAs = 'handle_stub';
      storedValue = handle;
      entryChars = JSON.stringify(handle).length;
      stubAdmissions += 1;
    }

    let evictedKeys = [];
    if (usedChars + entryChars > highWaterChars && entries.size > 0) {
      const target = Math.max(0, Math.min(compactTargetChars, maxChars - entryChars));
      evictedKeys = compact(target).evicted_keys;
    }

    entries.set(key, {
      key,
      admitted_as: admittedAs,
      value: storedValue,
      handle,
      chars: entryChars,
      build_id: handle.build_id ?? null,
    });
    usedChars += entryChars;
    return {
      schema: OBSERVATION_CACHE_SCHEMA,
      key,
      admitted_as: admittedAs,
      chars: entryChars,
      used_chars: usedChars,
      evicted_keys: evictedKeys,
      handle,
    };
  }

  function get(key, { currentBuildId = null } = {}) {
    if (!entries.has(key)) return { hit: false, stale: false, admitted_as: null, value: null, handle: null };
    const entry = entries.get(key);
    // Refresh recency (LRU)
    entries.delete(key);
    entries.set(key, entry);
    const staleness = currentBuildId ? isObservationHandleStale(entry.handle, currentBuildId) : { stale: false };
    return {
      hit: true,
      stale: staleness.stale,
      admitted_as: entry.admitted_as,
      value: entry.value,
      handle: entry.handle,
    };
  }

  function invalidateBuild(currentBuildId) {
    if (typeof currentBuildId !== 'string' || !currentBuildId.trim()) return { invalidated: 0, keys: [] };
    const removed = [];
    for (const [k, entry] of [...entries.entries()]) {
      if (entry.build_id && entry.build_id !== currentBuildId.trim()) {
        entries.delete(k);
        usedChars -= entry.chars;
        removed.push(k);
      }
    }
    return { invalidated: removed.length, keys: removed };
  }

  function del(key) {
    if (!entries.has(key)) return false;
    usedChars -= entries.get(key).chars;
    return entries.delete(key);
  }

  function stats() {
    return {
      schema: OBSERVATION_CACHE_SCHEMA,
      entry_count: entries.size,
      used_chars: usedChars,
      max_chars: maxChars,
      high_water_chars: highWaterChars,
      compact_target_chars: compactTargetChars,
      max_single_admit_chars: singleCap,
      compactions,
      evicted_count: evictedCount,
      stub_admissions: stubAdmissions,
    };
  }

  return Object.freeze({
    put,
    get,
    has: (k) => entries.has(k),
    delete: del,
    invalidateBuild,
    compact,
    stats,
  });
}

