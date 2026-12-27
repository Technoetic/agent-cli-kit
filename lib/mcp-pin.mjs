// Offline MCP tool-definition pinning (rug-pull detection), artifact lifecycle
// pinning (Tool Update Gap / ETUDE, arXiv:2611.01976), tool-name/description
// collision detection (ToolTweak, arXiv:2510.02554), and capability
// classification for over-privileged tool findings. Opt-in and zero network:
// operates only on captured tools/list JSON snapshots and declared local files.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { canonicalizeJson } from './cursor.mjs';

export const TOOL_PIN_SCHEMA = 'agent-cli-kit/mcp-tool-pin/v1';
export const TOOL_CAPABILITIES = Object.freeze([
  'fs_read', 'fs_write', 'network', 'shell_exec', 'db_write', 'credential_access', 'unknown',
]);
const PINNED_TOOL_FIELDS = ['title', 'description', 'inputSchema', 'outputSchema', 'annotations'];
const MAX_ARTIFACT_BYTES = 4 * 1024 * 1024;
const MAX_ARTIFACTS = 64;
const SHA256_HEX_RE = /^[a-f0-9]{64}$/;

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

function extractToolsList(input) {
  const list = Array.isArray(input)
    ? input
    : Array.isArray(input?.tools)
      ? input.tools
      : Array.isArray(input?.result?.tools)
        ? input.result.tools
        : null;
  if (!list) throw new TypeError('tools snapshot must be an array, {tools:[...]}, or JSON-RPC {result:{tools:[...]}}');
  return list.map(normalizeTool);
}

export function parseToolsSnapshot(input) {
  const list = extractToolsList(input);
  const names = new Set();
  for (const tool of list) {
    if (names.has(tool.name)) throw new TypeError(`duplicate tool name: ${tool.name}`);
    names.add(tool.name);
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

function isEscapingRelative(rel) {
  return !rel || rel === '..' || rel.startsWith(`..${path.sep}`) || path.isAbsolute(rel);
}

function isSafeArtifactKey(relPath) {
  if (typeof relPath !== 'string' || relPath.length === 0 || relPath.length > 512 || /[\u0000-\u001f\u007f]/.test(relPath)) {
    return false;
  }
  const rawPosix = relPath.replace(/\\/g, '/');
  if (rawPosix.startsWith('/') || /^[A-Za-z]:/.test(rawPosix) || rawPosix.split('/').includes('..')) {
    return false;
  }
  return true;
}

function resolveSafeArtifactPath(relPath, baseDir) {
  if (typeof relPath !== 'string' || relPath.length === 0 || relPath.length > 512 || /[\u0000-\u001f\u007f]/.test(relPath)) {
    throw new RangeError('artifact path must be a non-empty relative path');
  }
  const rawPosix = relPath.replace(/\\/g, '/');
  if (rawPosix.startsWith('/') || /^[A-Za-z]:/.test(rawPosix) || rawPosix.split('/').includes('..')) {
    throw new RangeError(`artifact path escapes baseDir: ${relPath}`);
  }
  const absBase = fs.realpathSync(path.resolve(baseDir));
  const absTarget = path.resolve(absBase, rawPosix);
  const relCheck = path.relative(absBase, absTarget);
  if (isEscapingRelative(relCheck)) {
    throw new RangeError(`artifact path escapes baseDir: ${relPath}`);
  }
  const normRel = relCheck.replace(/\\/g, '/');
  return { normRel, absTarget, absBase };
}

function hashLocalArtifact(absTarget, absBase) {
  let fd;
  try {
    const lstat = fs.lstatSync(absTarget);
    if (!lstat.isFile() || lstat.isSymbolicLink()) {
      return { ok: false, code: 'ARTIFACT_UNREADABLE', reason: 'not a regular non-symlink file' };
    }
    const real = fs.realpathSync(absTarget);
    const relReal = path.relative(absBase, real);
    if (isEscapingRelative(relReal)) {
      return { ok: false, code: 'ARTIFACT_UNREADABLE', reason: 'symlinked parent escapes baseDir' };
    }
    fd = fs.openSync(absTarget, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0));
    const st = fs.fstatSync(fd);
    if (!st.isFile() || st.size > MAX_ARTIFACT_BYTES) {
      return { ok: false, code: 'ARTIFACT_UNREADABLE', reason: 'non-regular file or exceeds 4 MiB cap' };
    }
    const hash = crypto.createHash('sha256');
    let bytes = 0;
    const chunk = Buffer.allocUnsafe(65536);
    while (true) {
      const n = fs.readSync(fd, chunk, 0, chunk.length, null);
      if (!n) break;
      bytes += n;
      if (bytes > MAX_ARTIFACT_BYTES) {
        return { ok: false, code: 'ARTIFACT_UNREADABLE', reason: 'file grew past 4 MiB cap during read' };
      }
      hash.update(chunk.subarray(0, n));
    }
    return { ok: true, sha256: hash.digest('hex'), bytes };
  } catch {
    return { ok: false, code: 'ARTIFACT_UNREADABLE', reason: 'file missing or unreadable' };
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
  }
}

// Hash implementation artifacts (entrypoints, scripts, SKILL.md, lockfiles) to close
// the Tool Update Gap (arXiv:2611.01976 ETUDE) where tool metadata stays unchanged
// while executable code is silently mutated.
export function pinToolArtifacts(filePaths, { baseDir = process.cwd(), now = Date.now() } = {}) {
  if (!Array.isArray(filePaths) || filePaths.length === 0 || filePaths.length > MAX_ARTIFACTS) {
    throw new RangeError(`filePaths must contain 1..${MAX_ARTIFACTS} relative paths`);
  }
  const pinnedAt = new Date(now).toISOString();
  const entries = {};
  const sorted = [...filePaths].map((p) => resolveSafeArtifactPath(p, baseDir))
    .sort((a, b) => (a.normRel < b.normRel ? -1 : a.normRel > b.normRel ? 1 : 0));
  for (const { normRel, absTarget, absBase } of sorted) {
    if (Object.hasOwn(entries, normRel)) continue;
    const hashed = hashLocalArtifact(absTarget, absBase);
    if (!hashed.ok) throw new RangeError(`cannot pin artifact "${normRel}": ${hashed.reason}`);
    entries[normRel] = { sha256: hashed.sha256, bytes: hashed.bytes, pinned_at: pinnedAt };
  }
  return entries;
}

export function verifyToolArtifacts(pinnedArtifacts, { baseDir = process.cwd(), livePaths = null } = {}) {
  if (!pinnedArtifacts || typeof pinnedArtifacts !== 'object' || Array.isArray(pinnedArtifacts)) {
    throw new TypeError('pinnedArtifacts must be an object keyed by relative path');
  }
  const changed = [];
  const removed = [];
  const added = [];
  const unchanged = [];
  const pinnedNormKeys = new Set();
  const pinnedKeys = Object.keys(pinnedArtifacts).sort();
  for (const rel of pinnedKeys) {
    const expected = pinnedArtifacts[rel];
    if (!expected || typeof expected !== 'object' || !SHA256_HEX_RE.test(expected.sha256 || '')) {
      throw new TypeError(`pinned artifact "${rel}" has invalid sha256`);
    }
    let resolved;
    try {
      resolved = resolveSafeArtifactPath(rel, baseDir);
    } catch {
      removed.push({ path: rel, code: 'ARTIFACT_UNREADABLE' });
      continue;
    }
    pinnedNormKeys.add(resolved.normRel);
    const hashed = hashLocalArtifact(resolved.absTarget, resolved.absBase);
    if (!hashed.ok) {
      removed.push({ path: rel, code: 'ARTIFACT_REMOVED', reason: hashed.reason });
    } else if (hashed.sha256 !== expected.sha256) {
      changed.push({ path: rel, code: 'ARTIFACT_CHANGED', expected_sha256: expected.sha256, actual_sha256: hashed.sha256 });
    } else {
      unchanged.push(rel);
    }
  }
  if (Array.isArray(livePaths)) {
    for (const p of livePaths) {
      const { normRel, absTarget, absBase } = resolveSafeArtifactPath(p, baseDir);
      if (!pinnedNormKeys.has(normRel)) {
        const hashed = hashLocalArtifact(absTarget, absBase);
        added.push({ path: normRel, code: 'ARTIFACT_UNPINNED', sha256: hashed.ok ? hashed.sha256 : null });
      }
    }
  }
  return {
    ok: changed.length === 0 && removed.length === 0 && added.length === 0,
    added,
    changed,
    removed,
    unchanged,
  };
}

export function signToolSnapshot(tools, { server = 'unknown', now = Date.now(), artifacts = null, baseDir = process.cwd() } = {}) {
  if (typeof server !== 'string' || server.length === 0 || server.length > 128) {
    throw new RangeError('server must be a non-empty string of at most 128 characters');
  }
  const list = parseToolsSnapshot(tools)
    .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  const pinnedAt = new Date(now).toISOString();
  const entries = {};
  for (const tool of list) entries[tool.name] = { sha256: toolFingerprint(tool).sha256, pinned_at: pinnedAt };
  const pin = { schema: TOOL_PIN_SCHEMA, server, tools: entries };
  if (Array.isArray(artifacts) && artifacts.length > 0) {
    pin.artifacts = pinToolArtifacts(artifacts, { baseDir, now });
  }
  return pin;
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
    if (!entry || typeof entry !== 'object' || !SHA256_HEX_RE.test(entry.sha256 || '')) {
      throw new TypeError(`pin.tools.${name}.sha256 must be a lowercase sha256 hex digest`);
    }
  }
  if (pin.artifacts !== undefined) {
    if (!pin.artifacts || typeof pin.artifacts !== 'object' || Array.isArray(pin.artifacts)) {
      throw new TypeError('pin.artifacts must be an object keyed by relative path');
    }
    for (const [rel, entry] of Object.entries(pin.artifacts)) {
      if (!isSafeArtifactKey(rel)) {
        throw new TypeError(`pin.artifacts.${rel} must be a safe relative path without traversal`);
      }
      if (!entry || typeof entry !== 'object' || !SHA256_HEX_RE.test(entry.sha256 || '')) {
        throw new TypeError(`pin.artifacts.${rel}.sha256 must be a lowercase sha256 hex digest`);
      }
    }
  }
  return pin;
}

// added = unpinned live tool (TOOL_UNPINNED), changed = fingerprint drift
// (TOOL_CHANGED), removed = pinned tool missing from the live snapshot.
export function verifyToolSnapshot(pin, liveTools, { baseDir = process.cwd(), liveArtifacts = null } = {}) {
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
  const toolsOk = added.length === 0 && changed.length === 0 && removed.length === 0;
  if (pin.artifacts !== undefined) {
    const artifactResult = verifyToolArtifacts(pin.artifacts, { baseDir, livePaths: liveArtifacts });
    return { ok: toolsOk && artifactResult.ok, added, removed, changed, unchanged, artifacts: artifactResult };
  }
  return { ok: toolsOk, added, removed, changed, unchanged };
}

function normalizeToolKey(name) {
  return String(name).toLowerCase().replace(/[^a-z0-9]/g, '');
}

function editDistance(a, b, maxDist = 2) {
  if (Math.abs(a.length - b.length) > maxDist) return maxDist + 1;
  const n = b.length;
  let prev = Array.from({ length: n + 1 }, (_, i) => i);
  let curr = new Array(n + 1);
  for (let i = 1; i <= a.length; i++) {
    curr[0] = i;
    let rowMin = i;
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      curr[j] = Math.min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost);
      if (curr[j] < rowMin) rowMin = curr[j];
    }
    if (rowMin > maxDist) return maxDist + 1;
    [prev, curr] = [curr, prev];
  }
  return prev[n];
}

function descTokens(text) {
  if (typeof text !== 'string' || !text.trim()) return new Set();
  return new Set(
    text.toLowerCase().replace(/[^a-z0-9\s]/g, ' ').split(/\s+/).filter((t) => t.length >= 3),
  );
}

// Detect tool shadowing, normalized-name collisions, typosquatting, and
// description mimicry across an MCP tool set (ToolTweak arXiv:2510.02554,
// arXiv:2504.19793, arXiv:2612.06553).
export function detectToolCollisions(tools, { maxEditDistance = 2, descriptionJaccardThreshold = 0.75 } = {}) {
  if (!Number.isInteger(maxEditDistance) || maxEditDistance < 0 || maxEditDistance > 4) {
    throw new RangeError('maxEditDistance must be 0..4');
  }
  if (typeof descriptionJaccardThreshold !== 'number' || !Number.isFinite(descriptionJaccardThreshold) || descriptionJaccardThreshold <= 0 || descriptionJaccardThreshold > 1) {
    throw new RangeError('descriptionJaccardThreshold must be in (0, 1]');
  }
  const list = extractToolsList(tools)
    .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  const collisions = [];
  const meta = list.map((t) => ({
    name: t.name,
    norm: normalizeToolKey(t.name),
    tokens: descTokens(t.description),
  }));
  for (let i = 0; i < meta.length; i++) {
    for (let j = i + 1; j < meta.length; j++) {
      const a = meta[i];
      const b = meta[j];
      if (a.name === b.name) {
        collisions.push({
          code: 'TOOL_NAME_EXACT_COLLISION',
          tools: [a.name, b.name],
        });
        continue;
      }
      if (a.norm.length > 0 && a.norm === b.norm) {
        collisions.push({
          code: 'TOOL_NAME_NORMALIZED_COLLISION',
          tools: [a.name, b.name],
          normalized_name: a.norm,
        });
        continue;
      }
      if (maxEditDistance > 0 && a.norm.length >= 4 && b.norm.length >= 4) {
        const dist = editDistance(a.norm, b.norm, maxEditDistance);
        if (dist > 0 && dist <= maxEditDistance) {
          collisions.push({
            code: 'TOOL_NAME_TYPOSQUAT',
            tools: [a.name, b.name],
            edit_distance: dist,
          });
        }
      }
      if (a.tokens.size >= 4 && b.tokens.size >= 4) {
        let inter = 0;
        for (const tok of a.tokens) if (b.tokens.has(tok)) inter++;
        const union = a.tokens.size + b.tokens.size - inter;
        const jaccard = union > 0 ? inter / union : 0;
        if (jaccard >= descriptionJaccardThreshold) {
          collisions.push({
            code: 'TOOL_DESCRIPTION_MIMICRY',
            tools: [a.name, b.name],
            jaccard: Number(jaccard.toFixed(3)),
          });
        }
      }
    }
  }
  return { ok: collisions.length === 0, tool_count: list.length, collisions };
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
