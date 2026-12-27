// Opt-in response compaction and page-size clamping helpers (zero dependencies).
// Default read CLIs stay unchanged; callers opt in when an agent needs smaller,
// cheaper pages. Rule of thumb: `totals` aggregates every matching row on the
// server side; never rebuild it by summing page-level totals.

export const COMPACT_LIMITS = Object.freeze({ minPageSize: 1, defaultPageSize: 50, maxPageSize: 100, maxFields: 100, maxNesting: 32 });
export const DEFAULT_PLACEHOLDERS = Object.freeze(['-', '—', '–', 'N/A', 'n/a', 'NA']);
export const DEFAULT_DETAIL_KEYS = Object.freeze(['instructions', 'details', 'detail', 'rows', 'raw']);
export const TOTALS_RULE = 'totals aggregates all matching rows from the server; never sum page-level totals';

const object = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);

function placeholderSet(placeholders) {
  if (!Array.isArray(placeholders)) throw new TypeError('placeholders must be an array of strings');
  const set = new Set();
  for (const p of placeholders) {
    if (typeof p !== 'string') throw new TypeError('placeholders must contain only strings');
    set.add(p.trim().toLowerCase());
  }
  return set;
}

// Clamp an untrusted page-size request into [minSize, maxSize]. Missing,
// non-finite, or non-integer values fall back to defaultSize (50 by default).
export function clampPageSize(requested, {
  defaultSize = COMPACT_LIMITS.defaultPageSize,
  maxSize = COMPACT_LIMITS.maxPageSize,
  minSize = COMPACT_LIMITS.minPageSize,
} = {}) {
  for (const [name, value] of [['defaultSize', defaultSize], ['maxSize', maxSize], ['minSize', minSize]]) {
    if (!Number.isInteger(value) || value < 1) throw new RangeError(`${name} must be a positive integer`);
  }
  if (minSize > maxSize) throw new RangeError('minSize must not exceed maxSize');
  if (defaultSize < minSize || defaultSize > maxSize) throw new RangeError('defaultSize must be within [minSize, maxSize]');
  if (typeof requested !== 'number' || !Number.isFinite(requested) || !Number.isInteger(requested)) return defaultSize;
  return Math.min(maxSize, Math.max(minSize, requested));
}

// True for empty strings, whitespace-only strings, configured dash/placeholder
// strings, and (opt-in) null/undefined values.
export function isPlaceholder(value, { placeholders = DEFAULT_PLACEHOLDERS, dropNull = false } = {}) {
  if (value === null || value === undefined) return dropNull;
  if (typeof value !== 'string') return false;
  const trimmed = value.trim();
  if (trimmed === '') return true;
  return placeholderSet(placeholders).has(trimmed.toLowerCase());
}

function normalizeOmitKeys(omitKeys) {
  if (!Array.isArray(omitKeys)) throw new TypeError('omitKeys must be an array of strings');
  const set = new Set();
  for (const key of omitKeys) {
    if (typeof key !== 'string' || key.length === 0) throw new TypeError('omitKeys must contain non-empty strings');
    set.add(key);
  }
  return set;
}

// Return a new object keeping only `fields` (in order when supplied), dropping
// omitted keys and placeholder values. The input row is never mutated.
export function compactRow(row, {
  fields = null,
  placeholders = DEFAULT_PLACEHOLDERS,
  dropNull = false,
  omitKeys = [],
  dropPlaceholders = true,
} = {}) {
  if (!object(row)) throw new TypeError('compactRow expects a plain object');
  let keys;
  if (fields !== null) {
    if (!Array.isArray(fields)) throw new TypeError('fields must be an array of strings or null');
    if (fields.length > COMPACT_LIMITS.maxFields) throw new RangeError('fields exceeds maxFields');
    for (const f of fields) if (typeof f !== 'string' || f.length === 0) throw new TypeError('fields must contain non-empty strings');
    keys = fields;
  } else {
    keys = Object.keys(row);
  }
  const omit = normalizeOmitKeys(omitKeys);
  const placeholdersSet = dropPlaceholders ? placeholderSet(placeholders) : null;
  const out = {};
  for (const key of keys) {
    if (!Object.hasOwn(row, key) || omit.has(key)) continue;
    const value = row[key];
    if (dropPlaceholders) {
      if (value === null || value === undefined) { if (dropNull) continue; }
      else if (typeof value === 'string') {
        const trimmed = value.trim();
        if (trimmed === '' || placeholdersSet.has(trimmed.toLowerCase())) continue;
      }
    }
    out[key] = value;
  }
  return out;
}

// Compact list items, data, or overview groups while preserving result meta
// (count, truncated, next_cursor, totals, asOf, ...). Non-mutating.
export function compactResult(result, {
  fields = null,
  placeholders = DEFAULT_PLACEHOLDERS,
  dropNull = false,
  noDetail = false,
  detailKeys = DEFAULT_DETAIL_KEYS,
  omitKeys = [],
  dropPlaceholders = true,
} = {}) {
  if (!object(result)) throw new TypeError('compactResult expects a plain object');
  const omit = [...normalizeOmitKeys(omitKeys), ...(noDetail ? normalizeOmitKeys(detailKeys) : [])];
  const rowOptions = { fields, placeholders, dropNull, omitKeys: omit, dropPlaceholders };
  const out = { ...result };
  if (Array.isArray(result.items)) {
    out.items = result.items.map((row) => (object(row) ? compactRow(row, rowOptions) : row));
  }
  if (Array.isArray(result.groups)) {
    out.groups = result.groups.map((group) => (object(group) ? compactRow(group, rowOptions) : group));
  }
  if (object(result.data)) out.data = compactRow(result.data, rowOptions);
  return out;
}
