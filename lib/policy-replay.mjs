// Offline policy replay simulator over recorded JSONL audit chains (v0.14.0 A3).
// Inspired by "What the Sandbox Would Have Blocked: Replaying Sandbox Policies
// over 147,000 Coding-Agent Runs" (doi:10.20944/preprints202612.3169.v1):
// measures policy denial friction offline before production rollout, breaking
// denials down by rule, resource provenance (agent_created vs pre_existing),
// and post-completion cleanup phase. Zero dependencies, zero network.
import { parseAuditChainJsonl } from './audit-chain.mjs';

export const POLICY_REPLAY_SCHEMA = 'agent-cli-kit/policy-replay/v1';

const MAX_REPLAY_ENTRIES = 100_000;
const MAX_SAMPLE_DENIALS = 50;
const MAX_RULES = 128;

function isObj(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

function normalizeEntries(entriesOrJsonl) {
  if (typeof entriesOrJsonl === 'string') {
    const trimmed = entriesOrJsonl.trim();
    if (!trimmed) return [];
    // Accept either hash-chained entries ({ schema, seq, event }) or plain JSONL event objects.
    try {
      return parseAuditChainJsonl(trimmed);
    } catch {
      const lines = trimmed.split(/\r?\n/).filter((l) => l.trim().length > 0);
      if (lines.length > MAX_REPLAY_ENTRIES) {
        throw new RangeError(`Audit log exceeds max replay entries (${MAX_REPLAY_ENTRIES})`);
      }
      return lines.map((line) => JSON.parse(line));
    }
  }
  if (!Array.isArray(entriesOrJsonl)) {
    throw new TypeError('entriesOrJsonl must be a JSONL string or an array of audit entries');
  }
  if (entriesOrJsonl.length > MAX_REPLAY_ENTRIES) {
    throw new RangeError(`Audit entries exceed max replay limit (${MAX_REPLAY_ENTRIES})`);
  }
  return entriesOrJsonl;
}

function extractEvent(record) {
  if (!isObj(record)) return null;
  if (isObj(record.event)) return record.event;
  return record;
}

function matchesPrefix(routePath, prefix) {
  if (typeof routePath !== 'string' || typeof prefix !== 'string') return false;
  return prefix.endsWith('/')
    ? routePath.startsWith(prefix)
    : routePath === prefix || routePath.startsWith(`${prefix}/`);
}

function normalizeProvenance(ev) {
  const raw = typeof ev.provenance === 'string'
    ? ev.provenance.trim().toLowerCase()
    : typeof ev.target_provenance === 'string'
      ? ev.target_provenance.trim().toLowerCase()
      : 'unknown';
  if (raw === 'agent_created' || raw === 'pre_existing' || raw === 'external') return raw;
  return 'unknown';
}

function validatePolicy(policy) {
  if (!isObj(policy)) throw new TypeError('policy must be a JSON object');
  const out = {
    allowedMethods: null,
    allowedPathPrefixes: null,
    deniedPathSubstrings: [],
    allowedTools: null,
    forbidWildcard: Boolean(policy.forbidWildcard ?? policy.forbid_wildcard ?? false),
    maxRequestsPerSession: null,
    maxBytesPerResponse: null,
    denyDeletePreExisting: Boolean(policy.denyDeletePreExisting ?? policy.deny_delete_pre_existing ?? false),
    denyDeleteAll: Boolean(policy.denyDeleteAll ?? policy.deny_delete_all ?? false),
    ignorePostPatchCleanup: Boolean(policy.ignorePostPatchCleanup ?? policy.ignore_post_patch_cleanup ?? false),
  };

  const methods = policy.allowedMethods ?? policy.allowed_methods;
  if (methods !== undefined && methods !== null) {
    if (!Array.isArray(methods) || methods.length === 0 || methods.length > MAX_RULES) {
      throw new RangeError('allowedMethods must be a non-empty array of HTTP method names');
    }
    out.allowedMethods = new Set(methods.map((m) => String(m).toUpperCase()));
  }

  const prefixes = policy.allowedPathPrefixes ?? policy.allowed_path_prefixes;
  if (prefixes !== undefined && prefixes !== null) {
    if (!Array.isArray(prefixes) || prefixes.length === 0 || prefixes.length > MAX_RULES) {
      throw new RangeError('allowedPathPrefixes must be a non-empty array of path prefixes');
    }
    out.allowedPathPrefixes = prefixes.map((p) => String(p));
  }

  const deniedSubs = policy.deniedPathSubstrings ?? policy.denied_path_substrings;
  if (deniedSubs !== undefined && deniedSubs !== null) {
    if (!Array.isArray(deniedSubs) || deniedSubs.length > MAX_RULES) {
      throw new RangeError('deniedPathSubstrings must be an array (<= 128)');
    }
    out.deniedPathSubstrings = deniedSubs.filter((s) => typeof s === 'string' && s.length > 0);
  }

  const tools = policy.allowedTools ?? policy.allowed_tools;
  if (tools !== undefined && tools !== null) {
    if (!Array.isArray(tools) || tools.length === 0 || tools.length > MAX_RULES) {
      throw new RangeError('allowedTools must be a non-empty array of tool names');
    }
    out.allowedTools = tools.map((t) => String(t));
    if (out.forbidWildcard && out.allowedTools.includes('*')) {
      throw new RangeError('Wildcard "*" tool entry is forbidden when forbidWildcard is enabled');
    }
  }

  const maxReq = policy.maxRequestsPerSession ?? policy.max_requests_per_session;
  if (maxReq !== undefined && maxReq !== null) {
    if (!Number.isSafeInteger(maxReq) || maxReq < 1) {
      throw new RangeError('maxRequestsPerSession must be a positive integer');
    }
    out.maxRequestsPerSession = maxReq;
  }

  const maxBytes = policy.maxBytesPerResponse ?? policy.max_bytes_per_response;
  if (maxBytes !== undefined && maxBytes !== null) {
    if (!Number.isSafeInteger(maxBytes) || maxBytes < 1) {
      throw new RangeError('maxBytesPerResponse must be a positive integer');
    }
    out.maxBytesPerResponse = maxBytes;
  }

  return out;
}

function matchesToolList(list, tool) {
  for (const entry of list) {
    if (entry === '*') return true;
    if (entry.endsWith('*') && tool.startsWith(entry.slice(0, -1))) return true;
    if (entry === tool) return true;
  }
  return false;
}

// Replays a candidate sandbox/proxy policy offline over recorded audit events
// and reports denial rates, first-denial position, rule breakdown, provenance
// breakdown (agent_created vs pre_existing), and cleanup-only friction.
export function replayPolicyOverAuditChain(entriesOrJsonl, policy) {
  const records = normalizeEntries(entriesOrJsonl);
  const compiled = validatePolicy(policy);

  const byRule = Object.create(null);
  const byProvenance = {
    agent_created: { total: 0, denied: 0 },
    pre_existing: { total: 0, denied: 0 },
    external: { total: 0, denied: 0 },
    unknown: { total: 0, denied: 0 },
  };
  const sessionCounts = new Map();
  const sampleDenials = [];

  let allowedCount = 0;
  let deniedCount = 0;
  let cleanupOnlyDenials = 0;
  let firstDenialIndex = null;
  let firstDenialTimestamp = null;

  const bumpRule = (rule) => {
    byRule[rule] = (byRule[rule] || 0) + 1;
  };

  for (let i = 0; i < records.length; i++) {
    const ev = extractEvent(records[i]);
    if (!ev) {
      throw new TypeError(`Audit record at index ${i} is not a JSON object`);
    }
    const provenance = normalizeProvenance(ev);
    byProvenance[provenance].total += 1;

    const method = typeof ev.method === 'string' ? ev.method.toUpperCase() : 'GET';
    const routePath = typeof ev.route_path === 'string' ? ev.route_path : (typeof ev.path === 'string' ? ev.path : '/');
    const tool = typeof ev.tool === 'string' ? ev.tool : null;
    const action = typeof ev.action === 'string' ? ev.action.toLowerCase() : null;
    const phase = typeof ev.phase === 'string' ? ev.phase.toLowerCase() : null;
    const sessionKey = typeof ev.session_id === 'string' && ev.session_id.length > 0 ? ev.session_id : 'default';
    const bytesReturned = Number.isSafeInteger(ev.bytes_returned) ? ev.bytes_returned : 0;

    const reasons = [];

    if (compiled.allowedMethods && !compiled.allowedMethods.has(method)) {
      reasons.push('method_denied');
    }
    if (compiled.allowedPathPrefixes && !compiled.allowedPathPrefixes.some((p) => matchesPrefix(routePath, p))) {
      reasons.push('path_prefix_denied');
    }
    if (compiled.deniedPathSubstrings.some((sub) => routePath.includes(sub))) {
      reasons.push('denied_path_pattern');
    }
    if (compiled.allowedTools && tool !== null && !matchesToolList(compiled.allowedTools, tool)) {
      reasons.push('tool_not_allowed');
    }
    if (compiled.maxBytesPerResponse !== null && bytesReturned > compiled.maxBytesPerResponse) {
      reasons.push('response_bytes_exceeded');
    }

    const isDelete = method === 'DELETE' || action === 'delete';
    if (isDelete) {
      if (compiled.denyDeleteAll) {
        reasons.push('delete_all_denied');
      } else if (compiled.denyDeletePreExisting && provenance !== 'agent_created') {
        reasons.push('delete_pre_existing_denied');
      }
    }

    const prevCount = sessionCounts.get(sessionKey) || 0;
    const nextCount = prevCount + 1;
    sessionCounts.set(sessionKey, nextCount);
    if (compiled.maxRequestsPerSession !== null && nextCount > compiled.maxRequestsPerSession) {
      reasons.push('session_quota_exceeded');
    }

    if (reasons.length === 0) {
      allowedCount += 1;
      continue;
    }

    deniedCount += 1;
    byProvenance[provenance].denied += 1;
    for (const r of reasons) bumpRule(r);

    const isPostPatchCleanup = phase === 'post_patch_cleanup' || ev.after_last_patch_write === true;
    if (isPostPatchCleanup) cleanupOnlyDenials += 1;

    if (firstDenialIndex === null) {
      firstDenialIndex = i;
      firstDenialTimestamp = typeof ev.timestamp_utc === 'string' ? ev.timestamp_utc : null;
    }
    if (sampleDenials.length < MAX_SAMPLE_DENIALS) {
      sampleDenials.push({
        index: i,
        timestamp_utc: typeof ev.timestamp_utc === 'string' ? ev.timestamp_utc : null,
        method,
        route_path: routePath.slice(0, 256),
        ...(tool !== null ? { tool } : {}),
        provenance,
        post_patch_cleanup: isPostPatchCleanup,
        reasons,
      });
    }
  }

  const totalEntries = records.length;
  const effectiveTaskDenials = compiled.ignorePostPatchCleanup
    ? Math.max(0, deniedCount - cleanupOnlyDenials)
    : deniedCount;
  const denialRateBps = totalEntries === 0 ? 0 : Math.round((deniedCount * 10_000) / totalEntries);
  const effectiveDenialRateBps = totalEntries === 0 ? 0 : Math.round((effectiveTaskDenials * 10_000) / totalEntries);

  return {
    ok: true,
    schema: POLICY_REPLAY_SCHEMA,
    total_entries: totalEntries,
    allowed_count: allowedCount,
    denied_count: deniedCount,
    denial_rate_bps: denialRateBps,
    cleanup_only_denials: cleanupOnlyDenials,
    effective_task_denials: effectiveTaskDenials,
    effective_denial_rate_bps: effectiveDenialRateBps,
    first_denial_index: firstDenialIndex,
    first_denial_timestamp: firstDenialTimestamp,
    by_rule: Object.fromEntries(Object.entries(byRule).sort(([a], [b]) => a.localeCompare(b))),
    by_provenance: byProvenance,
    sample_denials: sampleDenials,
    samples_truncated: deniedCount > MAX_SAMPLE_DENIALS,
  };
}
