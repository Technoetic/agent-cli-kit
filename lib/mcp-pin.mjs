// Offline MCP tool-definition pinning (rug-pull detection) and capability
// classification for over-privileged tool findings. Opt-in and zero network:
// operates only on captured tools/list JSON snapshots (file or stdin).
import crypto from 'node:crypto';
import { canonicalizeJson } from './cursor.mjs';

export const TOOL_PIN_SCHEMA = 'agent-cli-kit/mcp-tool-pin/v1';
export const TOOL_CAPABILITIES = Object.freeze([
  'fs_read', 'fs_write', 'network', 'shell_exec', 'db_write', 'credential_access', 'unknown',
]);
const PINNED_TOOL_FIELDS = ['title', 'description', 'inputSchema', 'outputSchema', 'annotations'];

function normalizeTool(tool) {
  if (!tool || typeof tool !== 'object' || Array.isArray(tool)) {
    throw new TypeError('tool must be a JSON object');
  }
  if (typeof tool.name !== 'string' || tool.name.length === 0 || tool.name.length > 128) {
    throw new TypeError('tool.name must be a non-empty string of at most 128 characters');
  }
  const out = { name: tool.name };
  for (const field of PINNED_TOOL_FIELDS) {
    if (tool[field] !== undefined) out[field] = tool[field];
  }
  return out;
}

export function parseToolsSnapshot(input) {
  const list = Array.isArray(input)
    ? input
    : Array.isArray(input?.tools)
      ? input.tools
      : Array.isArray(input?.result?.tools)
        ? input.result.tools
        : null;
  if (!list) throw new TypeError('tools snapshot must be an array, {tools:[...]}, or JSON-RPC {result:{tools:[...]}}');
  const names = new Set();
  for (const tool of list) {
    const name = normalizeTool(tool).name;
    if (names.has(name)) throw new TypeError(`duplicate tool name: ${name}`);
    names.add(name);
  }
  return list;
}

// JCS canonical JSON over name/title/description/inputSchema/outputSchema/annotations.
// Key order does not affect the digest; any semantic field change does.
export function toolFingerprint(tool) {
  const normalized = normalizeTool(tool);
  const canonical = canonicalizeJson(normalized);
  return {
    name: normalized.name,
    sha256: crypto.createHash('sha256').update(canonical, 'utf8').digest('hex'),
    canonical_bytes: Buffer.byteLength(canonical, 'utf8'),
  };
}

export function signToolSnapshot(tools, { server = 'unknown', now = Date.now() } = {}) {
  if (typeof server !== 'string' || server.length === 0 || server.length > 128) {
    throw new RangeError('server must be a non-empty string of at most 128 characters');
  }
  const list = parseToolsSnapshot(tools).map(normalizeTool)
    .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  const pinnedAt = new Date(now).toISOString();
  const entries = {};
  for (const tool of list) entries[tool.name] = { sha256: toolFingerprint(tool).sha256, pinned_at: pinnedAt };
  return { schema: TOOL_PIN_SCHEMA, server, tools: entries };
}

export function validateToolPin(pin) {
  if (!pin || typeof pin !== 'object' || Array.isArray(pin)) throw new TypeError('pin must be a JSON object');
  if (pin.schema !== TOOL_PIN_SCHEMA) throw new TypeError(`pin.schema must be ${TOOL_PIN_SCHEMA}`);
  if (typeof pin.server !== 'string' || pin.server.length === 0 || pin.server.length > 128) {
    throw new TypeError('pin.server must be a non-empty string of at most 128 characters');
  }
  if (!pin.tools || typeof pin.tools !== 'object' || Array.isArray(pin.tools)) {
    throw new TypeError('pin.tools must be an object keyed by tool name');
  }
  for (const [name, entry] of Object.entries(pin.tools)) {
    if (typeof name !== 'string' || name.length === 0 || name.length > 128) throw new TypeError('pin tool name invalid');
    if (!entry || typeof entry !== 'object' || !/^[a-f0-9]{64}$/.test(entry.sha256 || '')) {
      throw new TypeError(`pin.tools.${name}.sha256 must be a lowercase sha256 hex digest`);
    }
  }
  return pin;
}

// added = unpinned live tool (TOOL_UNPINNED), changed = fingerprint drift
// (TOOL_CHANGED), removed = pinned tool missing from the live snapshot.
export function verifyToolSnapshot(pin, liveTools) {
  validateToolPin(pin);
  const live = new Map();
  for (const tool of parseToolsSnapshot(liveTools)) {
    const normalized = normalizeTool(tool);
    live.set(normalized.name, toolFingerprint(normalized).sha256);
  }
  const added = [];
  const changed = [];
  const removed = [];
  const unchanged = [];
  for (const [name, sha256] of live) {
    if (!Object.hasOwn(pin.tools, name)) {
      added.push({ name, code: 'TOOL_UNPINNED', sha256 });
    } else if (pin.tools[name].sha256 !== sha256) {
      changed.push({ name, code: 'TOOL_CHANGED', expected_sha256: pin.tools[name].sha256, actual_sha256: sha256 });
    } else {
      unchanged.push(name);
    }
  }
  for (const name of Object.keys(pin.tools)) {
    if (!live.has(name)) removed.push({ name, code: 'TOOL_REMOVED' });
  }
  const byName = (a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0);
  added.sort(byName);
  changed.sort(byName);
  removed.sort(byName);
  unchanged.sort();
  return { ok: added.length === 0 && changed.length === 0 && removed.length === 0, added, removed, changed, unchanged };
}

const CAPABILITY_RULES = [
  ['credential_access', /\b(?:api[\s_-]?key|credential|secret|password|passwd|oauth|keychain|vault|token)\b/i],
  ['shell_exec', /\b(?:shell|exec(?:ute)?|command|terminal|bash|powershell|zsh|subprocess|run\s+script)\b/i],
  ['fs_write', /\b(?:write|save|append|delete|remove|rename|mkdir|create|upload|move|chmod)\b/i],
  ['fs_read', /\b(?:read|open|list|find|search|glob|stat|cat|inspect|load|file)\b/i],
  ['db_write', /\b(?:insert|update|delete|drop|alter|truncate|migrate)\b/i],
  ['network', /\b(?:http|https|fetch|url|request|web|browser|download|api|endpoint|socket)\b/i],
];

// Closed-enum capability classification from tool name/description/inputSchema
// and MCP annotations. Heuristic candidate classification, not proof of behavior.
export function classifyToolCapabilities(tools, { allow = [] } = {}) {
  const allowed = new Set();
  for (const cap of allow) {
    if (!TOOL_CAPABILITIES.includes(cap)) throw new RangeError(`unknown capability: ${cap}`);
    allowed.add(cap);
  }
  const rows = [];
  const overPrivileged = [];
  for (const tool of parseToolsSnapshot(tools)) {
    const normalized = normalizeTool(tool);
    const ann = normalized.annotations && typeof normalized.annotations === 'object' ? normalized.annotations : {};
    const text = [
      normalized.name.replace(/[_./-]+/g, ' '),
      typeof normalized.description === 'string' ? normalized.description : '',
      normalized.inputSchema ? JSON.stringify(normalized.inputSchema) : '',
    ].join(' ');
    const caps = new Set();
    for (const [cap, re] of CAPABILITY_RULES) {
      if (re.test(text)) caps.add(cap);
    }
    if (normalized.name.startsWith('db_') || /\b(?:sql|database)\b/i.test(text)) {
      if (/\b(?:insert|update|delete|drop|alter|write|execute|query)\b/i.test(text)) caps.add('db_write');
    }
    if (ann.destructiveHint === true) caps.add('fs_write');
    if (ann.openWorldHint === true) caps.add('network');
    if (ann.readOnlyHint === true) caps.delete('fs_write');
    if (caps.size === 0) caps.add('unknown');
    const capabilities = TOOL_CAPABILITIES.filter((cap) => caps.has(cap));
    rows.push({ name: normalized.name, capabilities });
    const outside = capabilities.filter((cap) => !allowed.has(cap));
    if (outside.length) overPrivileged.push({ name: normalized.name, capabilities: outside });
  }
  return { ok: overPrivileged.length === 0, tools: rows, over_privileged: overPrivileged };
}
