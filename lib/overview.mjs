// Opt-in grouped overview contract, totals-consistency verification, validated
// server-side filter tokens, and a client call budget (one charge per call,
// never per page). Zero dependencies and no network calls.

export const OVERVIEW_CONTRACT = 'agent-cli-kit/overview/v1';
export const OVERVIEW_LIMITS = Object.freeze({ maxGroups: 100, defaultTop: 10, maxTop: 100, maxAlerts: 200, windowSec: 60 });
export const TOTALS_CONSISTENCY_RULE = 'overview group totals must equal each individual query totals; page-level sums are invalid';

const object = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const finiteNumber = (v) => typeof v === 'number' && Number.isFinite(v);
const VIEW_SCOPE_RE = /^[a-z][a-z0-9_-]{0,31}$/;
const SORT_RE = /^-?[A-Za-z][A-Za-z0-9_]{0,31}$/;

function validateTotals(totals, label = 'totals') {
  if (totals === null || totals === undefined) return null;
  if (!object(totals)) throw new TypeError(`${label} must be a plain object or null`);
  const out = {};
  for (const [key, value] of Object.entries(totals)) {
    if (typeof value !== 'number' || !Number.isFinite(value)) throw new TypeError(`${label}.${key} must be a finite number`);
    out[key] = value;
  }
  return out;
}

function validateRange(range) {
  if (range === null || range === undefined) return null;
  if (!object(range)) throw new TypeError('requestedRange must be a plain object or null');
  const out = {};
  for (const key of ['from', 'to']) {
    if (range[key] === undefined || range[key] === null) { out[key] = null; continue; }
    if (typeof range[key] !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(range[key]) || Number.isNaN(Date.parse(`${range[key]}T00:00:00Z`))) {
      throw new TypeError(`requestedRange.${key} must be YYYY-MM-DD`);
    }
    out[key] = range[key];
  }
  return out;
}

export function clampTop(top, { defaultTop = OVERVIEW_LIMITS.defaultTop, maxTop = OVERVIEW_LIMITS.maxTop } = {}) {
  if (!Number.isInteger(defaultTop) || defaultTop < 1 || !Number.isInteger(maxTop) || maxTop < defaultTop) {
    throw new RangeError('invalid top bounds');
  }
  if (typeof top !== 'number' || !Number.isFinite(top) || !Number.isInteger(top)) return defaultTop;
  return Math.min(maxTop, Math.max(1, top));
}

// Build a bounded overview response from data the server already aggregated.
// `totals` is passed through (validated as finite numbers); it is never derived
// from `groups` or page-level sums. Oversized inputs are cut and flagged with
// `truncated: true`.
export function buildOverviewResult({
  groups = [],
  topItems = [],
  alerts = [],
  truncated = false,
  totals = null,
  top = OVERVIEW_LIMITS.defaultTop,
  asOf = null,
  loadedAt = null,
  requestedRange = null,
  groupKey = 'group',
  latencyMs = undefined,
  rowsScanned = undefined,
  callCount = 1,
} = {}) {
  if (typeof groupKey !== 'string' || groupKey.length === 0) throw new TypeError('groupKey must be a non-empty string');
  if (!Array.isArray(groups) || !Array.isArray(topItems) || !Array.isArray(alerts)) throw new TypeError('groups, topItems and alerts must be arrays');
  if (typeof truncated !== 'boolean') throw new TypeError('truncated must be a boolean');
  if (!Number.isInteger(callCount) || callCount < 1) throw new TypeError('callCount must be a positive integer');
  if (latencyMs !== undefined && (typeof latencyMs !== 'number' || !Number.isFinite(latencyMs) || latencyMs < 0)) throw new TypeError('latencyMs must be a non-negative finite number');
  if (rowsScanned !== undefined && (!Number.isInteger(rowsScanned) || rowsScanned < 0)) throw new TypeError('rowsScanned must be a non-negative integer');

  let isTruncated = truncated;
  let boundedGroups = groups;
  if (groups.length > OVERVIEW_LIMITS.maxGroups) {
    boundedGroups = groups.slice(0, OVERVIEW_LIMITS.maxGroups);
    isTruncated = true;
  }
  const normalizedGroups = boundedGroups.map((group) => {
    if (!object(group)) throw new TypeError('each group must be a plain object');
    const id = group[groupKey];
    if ((typeof id !== 'string' || id.length === 0 || id.length > 128) && !finiteNumber(id)) {
      throw new TypeError(`each group must have a string or finite number ${groupKey}`);
    }
    if (group.totals !== undefined) {
      return { ...group, totals: validateTotals(group.totals, `group ${String(id)} totals`) };
    }
    return { ...group };
  });

  const topLimit = clampTop(top);
  let boundedTop = topItems;
  if (topItems.length > topLimit) {
    boundedTop = topItems.slice(0, topLimit);
    isTruncated = true;
  }
  let boundedAlerts = alerts;
  if (alerts.length > OVERVIEW_LIMITS.maxAlerts) {
    boundedAlerts = alerts.slice(0, OVERVIEW_LIMITS.maxAlerts);
    isTruncated = true;
  }

  if (asOf !== null && (typeof asOf !== 'string' || asOf.length === 0 || asOf.length > 64)) throw new TypeError('asOf must be a string or null');
  if (loadedAt !== null && (typeof loadedAt !== 'string' || loadedAt.length === 0 || loadedAt.length > 64)) throw new TypeError('loadedAt must be a string or null');

  const result = {
    contract: OVERVIEW_CONTRACT,
    ok: true,
    asOf,
    loadedAt,
    requestedRange: validateRange(requestedRange),
    groups: normalizedGroups,
    topItems: boundedTop,
    alerts: boundedAlerts,
    truncated: isTruncated,
    totals: validateTotals(totals),
    callCount,
  };
  if (latencyMs !== undefined) result.latencyMs = latencyMs;
  if (rowsScanned !== undefined) result.rowsScanned = rowsScanned;
  return result;
}

// Compare an overview's per-group totals with the totals returned by each
// individual query. Missing or extra groups and any differing metric are
// reported; page-summed overview totals therefore fail the check.
export function verifyTotalsConsistency({ overview, individual, groupKey = 'group' } = {}) {
  if (!object(overview) || !Array.isArray(overview.groups)) throw new TypeError('overview.groups must be an array');
  if (!Array.isArray(individual)) throw new TypeError('individual must be an array');
  if (typeof groupKey !== 'string' || groupKey.length === 0) throw new TypeError('groupKey must be a non-empty string');

  const individualByKey = new Map();
  const mismatches = [];
  for (const row of individual) {
    if (!object(row)) throw new TypeError('each individual row must be a plain object');
    const id = row[groupKey];
    if (id === undefined || id === null) throw new TypeError(`individual row missing ${groupKey}`);
    const key = String(id);
    if (individualByKey.has(key)) {
      mismatches.push({ group: id, key: '__duplicate_individual__', individual: null, overview: null });
      continue;
    }
    individualByKey.set(key, row);
  }

  const overviewKeys = new Set();
  let checked = 0;
  for (const group of overview.groups) {
    if (!object(group)) throw new TypeError('each overview group must be a plain object');
    const id = group[groupKey];
    if (id === undefined || id === null) throw new TypeError(`overview group missing ${groupKey}`);
    overviewKeys.add(String(id));
    checked += 1;
    const match = individualByKey.get(String(id));
    if (!match) {
      mismatches.push({ group: id, key: '__missing_individual__', individual: null, overview: object(group.totals) ? group.totals : null });
      continue;
    }
    const a = object(group.totals) ? group.totals : {};
    const b = object(match.totals) ? match.totals : {};
    const keys = new Set([...Object.keys(a), ...Object.keys(b)]);
    for (const key of keys) {
      const overviewValue = Object.hasOwn(a, key) ? a[key] : null;
      const individualValue = Object.hasOwn(b, key) ? b[key] : null;
      if (!Object.is(overviewValue, individualValue)) {
        mismatches.push({ group: id, key, individual: individualValue, overview: overviewValue });
      }
    }
  }
  for (const [key, row] of individualByKey.entries()) {
    if (!overviewKeys.has(key)) {
      mismatches.push({ group: row[groupKey], key: '__unexpected_individual__', individual: object(row.totals) ? row.totals : null, overview: null });
    }
  }
  return { ok: mismatches.length === 0, checked, rule: TOTALS_CONSISTENCY_RULE, mismatches };
}

// Validate server-side filter/sort tokens before forwarding them as query
// parameters. `all: true` maps to `scope: 'all'`; the server response must
// still report `truncated: true` when a cap cuts the result.
export function buildServerQueryParams({ view = null, sort = null, scope = null, all = false } = {}) {
  if (typeof all !== 'boolean') throw new TypeError('all must be a boolean');
  const out = {};
  if (view !== null && view !== undefined) {
    if (typeof view !== 'string' || !VIEW_SCOPE_RE.test(view)) throw new RangeError('view must match /^[a-z][a-z0-9_-]{0,31}$/');
    out.view = view;
  }
  if (sort !== null && sort !== undefined) {
    if (typeof sort !== 'string' || !SORT_RE.test(sort)) throw new RangeError('sort must match /^-?[a-z][a-z0-9_]{0,31}$/');
    out.sort = sort;
  }
  let effectiveScope = scope;
  if (effectiveScope !== null && effectiveScope !== undefined) {
    if (typeof effectiveScope !== 'string' || !VIEW_SCOPE_RE.test(effectiveScope)) throw new RangeError('scope must match /^[a-z][a-z0-9_-]{0,31}$/');
  } else {
    effectiveScope = null;
  }
  if (all) {
    if (effectiveScope !== null && effectiveScope !== 'all') throw new RangeError('all=true conflicts with a different scope');
    effectiveScope = 'all';
  }
  if (effectiveScope !== null) out.scope = effectiveScope;
  return out;
}

// Sliding-window client call budget. Every call costs 1 regardless of pages or
// rows (an overview call is 1). Never sleeps or retries; returns retryAfterSec.
export function createCallBudget({ limit, windowSec = OVERVIEW_LIMITS.windowSec, nowFn = Date.now } = {}) {
  if (!Number.isInteger(limit) || limit < 1) throw new RangeError('limit must be a positive integer');
  if (!Number.isInteger(windowSec) || windowSec < 1) throw new RangeError('windowSec must be a positive integer');
  if (typeof nowFn !== 'function') throw new TypeError('nowFn must be a function');
  const windowMs = windowSec * 1000;
  let stamps = [];

  const prune = (now) => {
    const cutoff = now - windowMs;
    while (stamps.length && stamps[0] <= cutoff) stamps.shift();
  };

  return {
    charge(calls = 1) {
      if (!Number.isInteger(calls) || calls < 1) throw new RangeError('calls must be a positive integer');
      const now = nowFn();
      prune(now);
      const used = stamps.length;
      if (used + calls > limit) {
        const retryAfterSec = stamps.length ? Math.max(1, Math.ceil((stamps[0] + windowMs - now) / 1000)) : windowSec;
        return { ok: false, used, remaining: Math.max(0, limit - used), limit, retryAfterSec };
      }
      for (let i = 0; i < calls; i++) stamps.push(now);
      return { ok: true, used: used + calls, remaining: limit - (used + calls), limit, retryAfterSec: 0 };
    },
    status() {
      const now = nowFn();
      prune(now);
      return { used: stamps.length, remaining: Math.max(0, limit - stamps.length), limit, windowSec };
    },
    reset() { stamps = []; },
  };
}

export const MULTI_PANEL_CONTRACT = 'agent-cli-kit/multi-panel/v1';
export const PANEL_STATUSES = Object.freeze(['ok', 'empty', 'unavailable', 'error', 'skipped']);
const PANEL_STATUS_SET = new Set(PANEL_STATUSES);
const EVIDENCE_KINDS = new Set(['measured', 'predicted', 'mixed', 'unknown']);

// Multi-panel summary contract (BioQ /overlay pattern): normalizes heterogeneous
// panels with explicit ok/empty/unavailable/error/skipped status, measured vs
// unmeasured counts (so NaN/null is never conflated with 0), evidence kind
// (measured vs predicted), coverage tallies, and bounded caveats. Partial panel
// failure never fails the call.
export function buildMultiPanelSummary({
  subject = null,
  panels = [],
  caveats = [],
  maxPanels = 32,
  maxCaveats = 32,
  asOf = null,
} = {}) {
  if (!Array.isArray(panels)) throw new TypeError('panels must be an array');
  if (!Array.isArray(caveats)) throw new TypeError('caveats must be an array');
  if (!Number.isInteger(maxPanels) || maxPanels < 1 || maxPanels > 128) throw new RangeError('maxPanels must be 1..128');
  if (!Number.isInteger(maxCaveats) || maxCaveats < 1 || maxCaveats > 128) throw new RangeError('maxCaveats must be 1..128');
  if (subject !== null && (typeof subject !== 'string' || subject.length === 0 || subject.length > 256)) {
    throw new TypeError('subject must be a non-empty string (<=256) or null');
  }
  if (asOf !== null && (typeof asOf !== 'string' || asOf.length === 0 || asOf.length > 64)) {
    throw new TypeError('asOf must be a string or null');
  }

  let truncated = false;
  const boundedPanels = panels.length > maxPanels ? (truncated = true, panels.slice(0, maxPanels)) : panels;
  const normalizedPanels = [];
  const counts = { ok: 0, empty: 0, unavailable: 0, error: 0, skipped: 0 };

  for (const raw of boundedPanels) {
    if (!object(raw)) throw new TypeError('each panel must be a plain object');
    const id = typeof raw.id === 'string' && raw.id.trim().length > 0 ? raw.id.trim().slice(0, 64) : null;
    if (!id) throw new TypeError('each panel must have a non-empty string id');
    const statusRaw = typeof raw.status === 'string' ? raw.status.trim().toLowerCase() : 'error';
    const status = PANEL_STATUS_SET.has(statusRaw) ? statusRaw : 'error';
    counts[status] += 1;
    const axis = typeof raw.axis === 'string' && raw.axis.trim() ? raw.axis.trim().slice(0, 64) : id;
    const n = Number.isSafeInteger(raw.n) && raw.n >= 0 ? raw.n : null;
    const nMeasured = Number.isSafeInteger(raw.n_measured) && raw.n_measured >= 0 ? raw.n_measured : null;
    const nUnmeasured = Number.isSafeInteger(raw.n_unmeasured) && raw.n_unmeasured >= 0 ? raw.n_unmeasured : null;
    const evKindRaw = typeof raw.evidence_kind === 'string' ? raw.evidence_kind.trim().toLowerCase() : '';
    const evidenceKind = EVIDENCE_KINDS.has(evKindRaw) ? evKindRaw : 'unknown';
    const headline = typeof raw.headline === 'string' ? raw.headline.trim().slice(0, 256) : null;
    const reason = typeof raw.reason === 'string' ? raw.reason.trim().slice(0, 256) : null;
    const facts = object(raw.facts) ? { ...raw.facts } : null;
    normalizedPanels.push({
      id,
      axis,
      status,
      n,
      ...(nMeasured !== null || nUnmeasured !== null ? { n_measured: nMeasured, n_unmeasured: nUnmeasured } : {}),
      evidence_kind: evidenceKind,
      ...(headline !== null ? { headline } : {}),
      ...(facts !== null ? { facts } : {}),
      ...(reason !== null ? { reason } : {}),
    });
  }

  const normalizedCaveats = [];
  for (const c of caveats) {
    if (typeof c !== 'string' || !c.trim()) continue;
    if (normalizedCaveats.length >= maxCaveats) { truncated = true; break; }
    normalizedCaveats.push(c.trim().slice(0, 256));
  }

  const partial = counts.unavailable > 0 || counts.error > 0;
  return {
    contract: MULTI_PANEL_CONTRACT,
    ok: true,
    subject,
    asOf,
    partial,
    truncated,
    coverage: {
      total: normalizedPanels.length,
      ...counts,
      complete: !partial,
    },
    panels: normalizedPanels,
    caveats: normalizedCaveats,
  };
}

