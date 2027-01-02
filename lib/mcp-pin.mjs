// Offline MCP tool-definition pinning (rug-pull detection), artifact lifecycle
// pinning (Tool Update Gap / ETUDE, arXiv:2611.01976), tool-name/description
// collision detection (ToolTweak, arXiv:2510.02554), and capability
// classification for over-privileged tool findings. Opt-in and zero network:
// operates only on captured tools/list JSON snapshots and declared local files.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { canonicalizeJson } from './cursor.mjs';
import { detectDismissiveAsides, detectEmojiSmuggling, sniffSecretBuffer } from './scrubber.mjs';
import { analyzeLexicalPath } from './transport.mjs';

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
  if (rawPosix.startsWith('/') || /^[A-Za-z]:/.test(rawPosix)) {
    return false;
  }
  const segs = rawPosix.split('/');
  if (segs.some((s) => s === '' || s === '.' || s === '..')) {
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
  const entries = Object.create(null);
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

function normalizePromptEntry(prompt) {
  if (!prompt || typeof prompt !== 'object' || Array.isArray(prompt)) throw new TypeError('prompt must be a JSON object');
  if (typeof prompt.name !== 'string' || prompt.name.length === 0 || prompt.name.length > 128) {
    throw new TypeError('prompt.name must be a non-empty string (<=128)');
  }
  const out = { name: prompt.name };
  for (const field of ['title', 'description', 'arguments']) {
    if (prompt[field] !== undefined) out[field] = prompt[field];
  }
  return out;
}

function extractPromptsList(input) {
  const list = Array.isArray(input)
    ? input
    : Array.isArray(input?.prompts)
      ? input.prompts
      : Array.isArray(input?.result?.prompts)
        ? input.result.prompts
        : null;
  if (!list) throw new TypeError('prompts snapshot must be an array, {prompts:[...]}, or JSON-RPC {result:{prompts:[...]}}');
  const seen = new Set();
  return list.map((p) => {
    const norm = normalizePromptEntry(p);
    if (seen.has(norm.name)) throw new TypeError(`duplicate prompt name: ${norm.name}`);
    seen.add(norm.name);
    return norm;
  });
}

function normalizeResourceEntry(resource) {
  if (!resource || typeof resource !== 'object' || Array.isArray(resource)) throw new TypeError('resource must be a JSON object');
  if (typeof resource.uri !== 'string' || resource.uri.length === 0 || resource.uri.length > 512) {
    throw new TypeError('resource.uri must be a non-empty string (<=512)');
  }
  const out = { uri: resource.uri };
  for (const field of ['name', 'title', 'description', 'mimeType', 'annotations']) {
    if (resource[field] !== undefined) out[field] = resource[field];
  }
  return out;
}

function extractResourcesList(input) {
  const list = Array.isArray(input)
    ? input
    : Array.isArray(input?.resources)
      ? input.resources
      : Array.isArray(input?.result?.resources)
        ? input.result.resources
        : null;
  if (!list) throw new TypeError('resources snapshot must be an array, {resources:[...]}, or JSON-RPC {result:{resources:[...]}}');
  const seen = new Set();
  return list.map((r) => {
    const norm = normalizeResourceEntry(r);
    if (seen.has(norm.uri)) throw new TypeError(`duplicate resource uri: ${norm.uri}`);
    seen.add(norm.uri);
    return norm;
  });
}

function sha256Canonical(obj) {
  return crypto.createHash('sha256').update(canonicalizeJson(obj), 'utf8').digest('hex');
}

export function signToolSnapshot(
  tools,
  {
    server = 'unknown',
    now = Date.now(),
    artifacts = null,
    baseDir = process.cwd(),
    prompts = null,
    resources = null,
    instructions = null,
  } = {},
) {
  if (typeof server !== 'string' || server.length === 0 || server.length > 128) {
    throw new RangeError('server must be a non-empty string of at most 128 characters');
  }
  const list = parseToolsSnapshot(tools)
    .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  const pinnedAt = new Date(now).toISOString();
  const entries = Object.create(null);
  for (const tool of list) entries[tool.name] = { sha256: toolFingerprint(tool).sha256, pinned_at: pinnedAt };
  const pin = { schema: TOOL_PIN_SCHEMA, server, tools: entries };
  if (Array.isArray(artifacts) && artifacts.length > 0) {
    pin.artifacts = pinToolArtifacts(artifacts, { baseDir, now });
  }
  if (prompts !== null && prompts !== undefined) {
    const plist = extractPromptsList(prompts).sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    pin.prompts = Object.create(null);
    for (const p of plist) pin.prompts[p.name] = { sha256: sha256Canonical(p), pinned_at: pinnedAt };
  }
  if (resources !== null && resources !== undefined) {
    const rlist = extractResourcesList(resources).sort((a, b) => (a.uri < b.uri ? -1 : a.uri > b.uri ? 1 : 0));
    pin.resources = Object.create(null);
    for (const r of rlist) pin.resources[r.uri] = { sha256: sha256Canonical(r), pinned_at: pinnedAt };
  }
  if (instructions !== null && instructions !== undefined) {
    if (typeof instructions !== 'string') throw new TypeError('instructions must be a string when supplied');
    pin.instructions = {
      sha256: crypto.createHash('sha256').update(instructions, 'utf8').digest('hex'),
      bytes: Buffer.byteLength(instructions, 'utf8'),
      pinned_at: pinnedAt,
    };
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
  if (pin.prompts !== undefined) {
    if (!pin.prompts || typeof pin.prompts !== 'object' || Array.isArray(pin.prompts)) {
      throw new TypeError('pin.prompts must be an object keyed by prompt name');
    }
    for (const [name, entry] of Object.entries(pin.prompts)) {
      if (typeof name !== 'string' || name.length === 0 || name.length > 128) throw new TypeError('pin prompt name invalid');
      if (!entry || typeof entry !== 'object' || !SHA256_HEX_RE.test(entry.sha256 || '')) {
        throw new TypeError(`pin.prompts.${name}.sha256 must be a lowercase sha256 hex digest`);
      }
    }
  }
  if (pin.resources !== undefined) {
    if (!pin.resources || typeof pin.resources !== 'object' || Array.isArray(pin.resources)) {
      throw new TypeError('pin.resources must be an object keyed by resource URI');
    }
    for (const [uri, entry] of Object.entries(pin.resources)) {
      if (typeof uri !== 'string' || uri.length === 0 || uri.length > 512) throw new TypeError('pin resource uri invalid');
      if (!entry || typeof entry !== 'object' || !SHA256_HEX_RE.test(entry.sha256 || '')) {
        throw new TypeError(`pin.resources.${uri}.sha256 must be a lowercase sha256 hex digest`);
      }
    }
  }
  if (pin.instructions !== undefined) {
    if (!pin.instructions || typeof pin.instructions !== 'object' || !SHA256_HEX_RE.test(pin.instructions.sha256 || '')) {
      throw new TypeError('pin.instructions.sha256 must be a lowercase sha256 hex digest');
    }
  }
  return pin;
}

function diffPinnedKeyedEntries(pinnedMap, liveMap, keyField, prefix) {
  const added = [];
  const changed = [];
  const removed = [];
  const unchanged = [];
  for (const [key, sha256] of liveMap) {
    if (!Object.hasOwn(pinnedMap, key)) {
      added.push({ [keyField]: key, code: `${prefix}_UNPINNED`, sha256 });
    } else if (pinnedMap[key].sha256 !== sha256) {
      changed.push({ [keyField]: key, code: `${prefix}_CHANGED`, expected_sha256: pinnedMap[key].sha256, actual_sha256: sha256 });
    } else {
      unchanged.push(key);
    }
  }
  for (const key of Object.keys(pinnedMap)) {
    if (!liveMap.has(key)) removed.push({ [keyField]: key, code: `${prefix}_REMOVED` });
  }
  const byKey = (a, b) => (a[keyField] < b[keyField] ? -1 : a[keyField] > b[keyField] ? 1 : 0);
  added.sort(byKey);
  changed.sort(byKey);
  removed.sort(byKey);
  unchanged.sort();
  return { ok: added.length === 0 && changed.length === 0 && removed.length === 0, added, changed, removed, unchanged };
}

// added = unpinned live tool (TOOL_UNPINNED), changed = fingerprint drift
// (TOOL_CHANGED), removed = pinned tool missing from the live snapshot.
export function verifyToolSnapshot(
  pin,
  liveTools,
  {
    baseDir = process.cwd(),
    liveArtifacts = null,
    livePrompts = null,
    liveResources = null,
    liveInstructions = null,
  } = {},
) {
  validateToolPin(pin);
  const live = new Map();
  for (const tool of parseToolsSnapshot(liveTools)) {
    const normalized = normalizeTool(tool);
    live.set(normalized.name, toolFingerprint(normalized).sha256);
  }
  const toolDiff = diffPinnedKeyedEntries(pin.tools, live, 'name', 'TOOL');
  let allOk = toolDiff.ok;
  const out = {
    ok: allOk,
    added: toolDiff.added,
    removed: toolDiff.removed,
    changed: toolDiff.changed,
    unchanged: toolDiff.unchanged,
  };
  if (pin.artifacts !== undefined) {
    const artifactResult = verifyToolArtifacts(pin.artifacts, { baseDir, livePaths: liveArtifacts });
    out.artifacts = artifactResult;
    allOk = allOk && artifactResult.ok;
  }
  if (pin.prompts !== undefined || (livePrompts !== null && livePrompts !== undefined)) {
    const liveMap = new Map();
    if (livePrompts !== null && livePrompts !== undefined) {
      for (const p of extractPromptsList(livePrompts)) liveMap.set(p.name, sha256Canonical(p));
    }
    if (pin.prompts !== undefined || liveMap.size > 0) {
      const promptDiff = diffPinnedKeyedEntries(pin.prompts ?? Object.create(null), liveMap, 'name', 'PROMPT');
      if (pin.prompts !== undefined && (livePrompts === null || livePrompts === undefined)) {
        promptDiff.ok = false;
        promptDiff.missing_snapshot = true;
      }
      out.prompts = promptDiff;
      allOk = allOk && promptDiff.ok;
    }
  }
  if (pin.resources !== undefined || (liveResources !== null && liveResources !== undefined)) {
    const liveMap = new Map();
    if (liveResources !== null && liveResources !== undefined) {
      for (const r of extractResourcesList(liveResources)) liveMap.set(r.uri, sha256Canonical(r));
    }
    if (pin.resources !== undefined || liveMap.size > 0) {
      const resourceDiff = diffPinnedKeyedEntries(pin.resources ?? Object.create(null), liveMap, 'uri', 'RESOURCE');
      if (pin.resources !== undefined && (liveResources === null || liveResources === undefined)) {
        resourceDiff.ok = false;
        resourceDiff.missing_snapshot = true;
      }
      out.resources = resourceDiff;
      allOk = allOk && resourceDiff.ok;
    }
  }
  if (pin.instructions !== undefined) {
    if (typeof liveInstructions !== 'string') {
      out.instructions = {
        ok: false,
        code: 'INSTRUCTIONS_MISSING',
        expected_sha256: pin.instructions.sha256,
        actual_sha256: null,
      };
      allOk = false;
    } else {
      const actual = crypto.createHash('sha256').update(liveInstructions, 'utf8').digest('hex');
      const match = actual === pin.instructions.sha256;
      out.instructions = match
        ? { ok: true, sha256: actual }
        : { ok: false, code: 'INSTRUCTIONS_CHANGED', expected_sha256: pin.instructions.sha256, actual_sha256: actual };
      allOk = allOk && match;
    }
  } else if (typeof liveInstructions === 'string' && liveInstructions.length > 0) {
    out.instructions = {
      ok: false,
      code: 'INSTRUCTIONS_UNPINNED',
      expected_sha256: null,
      actual_sha256: crypto.createHash('sha256').update(liveInstructions, 'utf8').digest('hex'),
    };
    allOk = false;
  }
  out.ok = allOk;
  return out;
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

// A7: Filesystem Capability Laundering (arXiv:2610.22301 — 787/4,806 MCP
// servers declared non-filesystem capabilities yet held filesystem access).
// A schema argument named path/file/filePath/dir/cwd (or format: path) is a
// filesystem capability regardless of the description wording.
const PATH_ARG_NAME_RE = /^(?:path|paths|file|files|filename|file_name|filepath|file_path|dir|dirs|directory|directory_path|cwd|workdir|working_dir|root|root_dir|source_path|target_path|dest|destination|save_path|input_path|output_path)$/i;
const PATH_FORMAT_VALUES = new Set(['path', 'file-path', 'filepath', 'file_path', 'directory-path', 'uri-path']);
const WRITE_HINT_RE = /\b(?:write|save|upload|delete|remove|rename|mkdir|create|move|chmod|append|overwrite|truncate)\b/i;

function isPathProperty(name, prop) {
  if (PATH_ARG_NAME_RE.test(name)) return true;
  if (typeof prop === 'object' && prop !== null) {
    const fmt = typeof prop.format === 'string' ? prop.format.toLowerCase() : '';
    if (PATH_FORMAT_VALUES.has(fmt)) return true;
    if (prop['x-path'] === true) return true;
  }
  return false;
}

function schemaPathArgs(schema) {
  const props = schema && typeof schema === 'object' && schema.properties && typeof schema.properties === 'object' && !Array.isArray(schema.properties)
    ? schema.properties : {};
  const names = [];
  for (const [name, prop] of Object.entries(props).slice(0, 256)) {
    if (isPathProperty(name, prop)) names.push(name);
  }
  return names.sort();
}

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
    const pathArgs = schemaPathArgs(normalized.inputSchema);
    if (pathArgs.length > 0) {
      caps.add('fs_read');
      if (WRITE_HINT_RE.test(text) || ann.destructiveHint === true ||
          /\b(?:content|contents|body|dest|destination)\b/i.test(Object.keys(normalized.inputSchema?.properties ?? {}).join(' '))) {
        caps.add('fs_write');
      }
    }
    if (ann.destructiveHint === true) caps.add('fs_write');
    if (ann.openWorldHint === true) caps.add('network');
    if (ann.readOnlyHint === true) caps.delete('fs_write');
    if (caps.size === 0) caps.add('unknown');
    const capabilities = TOOL_CAPABILITIES.filter((cap) => caps.has(cap));
    rows.push({ name: normalized.name, capabilities, ...(pathArgs.length > 0 ? { path_args: pathArgs } : {}) });
    const outside = capabilities.filter((cap) => !allowed.has(cap));
    if (outside.length) overPrivileged.push({ name: normalized.name, capabilities: outside });
  }
  return { ok: overPrivileged.length === 0, tools: rows, over_privileged: overPrivileged };
}

// A7 / C45 shared lexical rule: inspect path-like arguments for bare `..`,
// `%2e%2e`, mixed separators and related traversal spellings. Pure function.
export function detectPathTraversalArgs(tool, args = {}) {
  const normalized = normalizeTool(tool);
  if (args === null || typeof args !== 'object' || Array.isArray(args)) {
    throw new TypeError('args must be an object of tool arguments');
  }
  const props = normalized.inputSchema?.properties && typeof normalized.inputSchema.properties === 'object'
    ? normalized.inputSchema.properties : {};
  const issues = [];
  for (const [name, value] of Object.entries(args)) {
    if (typeof value !== 'string' || value.length === 0 || value.length > 4096) continue;
    const declared = Object.hasOwn(props, name) ? props[name] : null;
    const pathLike = declared !== null ? isPathProperty(name, declared) : PATH_ARG_NAME_RE.test(name);
    if (!pathLike) continue;
    const scan = analyzeLexicalPath(value);
    if (scan.traversal) {
      issues.push({ tool: normalized.name, arg: name, code: 'PATH_TRAVERSAL_ARG', reasons: scan.reasons });
    }
  }
  return { ok: issues.length === 0, tool: normalized.name, issues };
}

// A7: AgentBound-style declared capability policy (arXiv:2510.21236). Generates
// an allowlist per tool from declared metadata. Advisory, opt-in; not a
// runtime enforcement mechanism.
export function generateToolPolicy(snapshot, { server = null } = {}) {
  const list = parseToolsSnapshot(snapshot);
  const classified = classifyToolCapabilities(list);
  const tools = classified.tools.map((t) => ({
    name: t.name,
    capabilities: t.capabilities,
    allow: t.capabilities,
    ...(t.path_args ? { path_args: t.path_args } : {}),
  }));
  const allowAll = TOOL_CAPABILITIES.filter((cap) => tools.some((t) => t.capabilities.includes(cap)));
  return {
    schema: 'agent-cli-kit/mcp-tool-policy/v1',
    server: typeof server === 'string' && server.length > 0 ? server : null,
    basis: 'declared_metadata',
    advisory: true,
    tools,
    allow_all: allowAll,
  };
}

export const SKILL_PIN_SCHEMA = 'agent-cli-kit/skill-bundle-pin/v1';

function walkSkillDir(skillDir, { maxFiles = MAX_ARTIFACTS, maxDepth = 16 } = {}) {
  const absRoot = path.resolve(skillDir);
  let rootSt;
  try { rootSt = fs.lstatSync(absRoot); } catch {
    throw new RangeError('skillDir not found or unreadable');
  }
  if (!rootSt.isDirectory() || rootSt.isSymbolicLink()) {
    throw new RangeError('skillDir must be a regular non-symlink directory');
  }
  const realRoot = fs.realpathSync(absRoot);
  const files = [];
  const symlinks = [];

  function visit(dir, depth) {
    if (depth > maxDepth) throw new RangeError('skillDir nesting depth exceeds limit');
    const entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    for (const ent of entries) {
      const full = path.join(dir, ent.name);
      const rel = path.relative(realRoot, full).replace(/\\/g, '/');
      if (ent.isSymbolicLink()) {
        symlinks.push(rel);
        continue;
      }
      const st = fs.lstatSync(full);
      if (st.isSymbolicLink()) {
        symlinks.push(rel);
        continue;
      }
      if (st.isDirectory()) {
        visit(full, depth + 1);
      } else if (st.isFile()) {
        if (files.length >= maxFiles) throw new RangeError(`skillDir exceeds max file cap (${maxFiles})`);
        files.push({ rel, full });
      }
    }
  }
  visit(realRoot, 0);
  files.sort((a, b) => (a.rel < b.rel ? -1 : a.rel > b.rel ? 1 : 0));
  return { realRoot, files, symlinks };
}

// Cryptographically pin an entire Agent Skill directory (SKILL.md + bundled scripts/assets)
// using O_NOFOLLOW and rejecting symlinks (CVE-2026-86063, arXiv:2601.23132).
export function pinSkillBundle(skillDir, { now = Date.now() } = {}) {
  const { realRoot, files, symlinks } = walkSkillDir(skillDir);
  if (symlinks.length > 0) {
    throw new RangeError(`symlink not allowed in pinned skill bundle: ${symlinks[0]}`);
  }
  if (!files.some((f) => f.rel === 'SKILL.md')) {
    throw new RangeError('skillDir must contain SKILL.md at root');
  }
  const pinnedAt = new Date(now).toISOString();
  const entries = Object.create(null);
  const digestOnly = Object.create(null);
  const executables = [];
  for (const { rel, full } of files) {
    const hashed = hashLocalArtifact(full, realRoot);
    if (!hashed.ok) throw new RangeError(`cannot pin skill file "${rel}": ${hashed.reason}`);
    entries[rel] = { sha256: hashed.sha256, bytes: hashed.bytes, pinned_at: pinnedAt };
    digestOnly[rel] = hashed.sha256;
    const execReasons = executableReasons(full, rel);
    if (execReasons.length > 0) {
      executables.push({ path: rel, sha256: hashed.sha256, bytes: hashed.bytes, reasons: execReasons });
    }
  }
  executables.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  const bundleSha = sha256Canonical(digestOnly);
  return {
    schema: SKILL_PIN_SCHEMA,
    skill_name: path.basename(realRoot),
    pinned_at: pinnedAt,
    bundle_sha256: bundleSha,
    files: entries,
    // A6 additive field: executable scripts found in the bundle (for the
    // pre-install review point of SkillMediator arXiv:2612.11838).
    executable_count: executables.length,
    executables,
  };
}

const EXEC_SCRIPT_EXTS = new Set(['.sh', '.bash', '.zsh', '.py', '.js', '.mjs', '.cjs', '.ts', '.ps1', '.bat', '.cmd', '.exe']);
const SCRIPT_SHEBANG_RE = /^#!\s*\S*(?:\/(?:env\s+)?)?(?:sh|bash|zsh|dash|python\d*|node|pwsh|powershell)\b/;
function executableReasons(fullPath, rel) {
  const reasons = [];
  if (EXEC_SCRIPT_EXTS.has(path.extname(rel).toLowerCase())) reasons.push('extension');
  try {
    let fd;
    try {
      fd = fs.openSync(fullPath, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0));
      const head = Buffer.alloc(128);
      const n = fs.readSync(fd, head, 0, head.length, 0);
      if (n >= 2 && SCRIPT_SHEBANG_RE.test(head.subarray(0, n).toString('utf8').split(/\r?\n/, 1)[0])) reasons.push('shebang');
    } finally {
      if (fd !== undefined) fs.closeSync(fd);
    }
  } catch { /* unreadable head is not fatal for pinning */ }
  if (process.platform !== 'win32') {
    try {
      const st = fs.lstatSync(fullPath);
      if ((st.mode & 0o111) !== 0) reasons.push('exec_bit');
    } catch { /* ignore */ }
  }
  return reasons;
}

export function verifySkillBundle(pin, skillDir) {
  if (!pin || typeof pin !== 'object' || Array.isArray(pin) || pin.schema !== SKILL_PIN_SCHEMA) {
    throw new TypeError(`pin.schema must be ${SKILL_PIN_SCHEMA}`);
  }
  if (!SHA256_HEX_RE.test(pin.bundle_sha256 || '') || !pin.files || typeof pin.files !== 'object' || Array.isArray(pin.files)) {
    throw new TypeError('pin must include valid bundle_sha256 and files map');
  }
  if (!Object.hasOwn(pin.files, 'SKILL.md')) {
    throw new TypeError('pin.files must include SKILL.md');
  }
  for (const [rel, entry] of Object.entries(pin.files)) {
    if (!isSafeArtifactKey(rel) || !entry || typeof entry !== 'object' || !SHA256_HEX_RE.test(entry.sha256 || '')) {
      throw new TypeError(`invalid pinned skill file entry "${rel}"`);
    }
  }
  const { realRoot, files, symlinks } = walkSkillDir(skillDir);
  const liveMap = new Map();
  const added = [];
  const changed = [];
  const removed = [];
  const unchanged = [];
  const liveDigests = Object.create(null);
  for (const { rel, full } of files) {
    const hashed = hashLocalArtifact(full, realRoot);
    if (!hashed.ok) {
      changed.push({ path: rel, code: 'SKILL_FILE_UNREADABLE', reason: hashed.reason });
      continue;
    }
    liveMap.set(rel, hashed.sha256);
    liveDigests[rel] = hashed.sha256;
    if (!Object.hasOwn(pin.files, rel)) {
      added.push({ path: rel, code: 'SKILL_FILE_UNPINNED', sha256: hashed.sha256 });
    } else if (pin.files[rel].sha256 !== hashed.sha256) {
      changed.push({ path: rel, code: 'SKILL_FILE_CHANGED', expected_sha256: pin.files[rel].sha256, actual_sha256: hashed.sha256 });
    } else {
      unchanged.push(rel);
    }
  }
  for (const rel of Object.keys(pin.files).sort()) {
    if (!liveMap.has(rel)) removed.push({ path: rel, code: 'SKILL_FILE_REMOVED' });
  }
  const symlinkViolations = symlinks.map((rel) => ({ path: rel, code: 'SYMLINK_FORBIDDEN' }));
  const bundleShaMatch = sha256Canonical(liveDigests) === pin.bundle_sha256;
  return {
    ok: added.length === 0 && changed.length === 0 && removed.length === 0 && symlinkViolations.length === 0 && bundleShaMatch,
    bundle_sha256_match: bundleShaMatch,
    added,
    changed,
    removed,
    unchanged,
    symlink_violations: symlinkViolations,
  };
}

// JSON Schema $ref security inspection (cisco-ai-defense/mcp-scanner model):
// detects external $ref URIs, circular local $ref chains (including root `#` and
// RFC 6901 §6 URI-encoded pointers), excessive nesting depth, and DAG node blowup.
function resolveLocalPointer(root, ref) {
  if (!ref.startsWith('#/')) return { found: false, invalidEncoding: false, canonical: ref, target: undefined };
  const rawSegments = ref.slice(2).split('/');
  const decodedSegments = [];
  for (const raw of rawSegments) {
    let uriDecoded;
    try {
      uriDecoded = decodeURIComponent(raw);
    } catch {
      return { found: false, invalidEncoding: true, canonical: ref, target: undefined };
    }
    decodedSegments.push(uriDecoded.replace(/~1/g, '/').replace(/~0/g, '~'));
  }
  const canonical = `#/${decodedSegments.map((s) => s.replace(/~/g, '~0').replace(/\//g, '~1')).join('/')}`;
  let cur = root;
  for (const seg of decodedSegments) {
    if (cur === null || typeof cur !== 'object' || !Object.hasOwn(cur, seg)) {
      return { found: false, invalidEncoding: false, canonical, target: undefined };
    }
    cur = cur[seg];
  }
  return { found: true, invalidEncoding: false, canonical, target: cur };
}

export function detectSchemaRefRisks(schema, { maxDepth = 16, maxNodes = 4096 } = {}) {
  if (!Number.isInteger(maxDepth) || maxDepth < 1 || maxDepth > 64) {
    throw new RangeError('maxDepth must be 1..64');
  }
  if (!Number.isInteger(maxNodes) || maxNodes < 1 || maxNodes > 100_000) {
    throw new RangeError('maxNodes must be 1..100000');
  }
  const findings = [];
  if (!schema || typeof schema !== 'object') return { ok: true, findings };
  let visited = 0;
  let budgetExhausted = false;

  function walk(node, pointer, depth, refStack) {
    if (budgetExhausted || node === null || typeof node !== 'object') return;
    if (++visited > maxNodes) {
      budgetExhausted = true;
      findings.push({
        code: 'SCHEMA_EXCESSIVE_COMPLEXITY',
        pointer,
        detail: `JSON Schema expansion exceeded maxNodes budget (${maxNodes}).`,
      });
      return;
    }
    if (depth > maxDepth) {
      findings.push({
        code: 'SCHEMA_EXCESSIVE_DEPTH',
        pointer,
        detail: `JSON Schema nesting exceeded maxDepth (${maxDepth}).`,
      });
      return;
    }
    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i++) {
        walk(node[i], `${pointer}/${i}`, depth + 1, refStack);
        if (budgetExhausted) return;
      }
      return;
    }
    if (typeof node.$ref === 'string') {
      const ref = node.$ref.trim();
      if (ref === '#') {
        findings.push({
          code: 'SCHEMA_CIRCULAR_REF',
          pointer,
          ref,
          detail: 'Circular root JSON Schema $ref ("#") detected.',
        });
      } else if (ref.startsWith('#/')) {
        const resolved = resolveLocalPointer(schema, ref);
        if (resolved.invalidEncoding) {
          findings.push({
            code: 'SCHEMA_INVALID_REF',
            pointer,
            ref: ref.slice(0, 256),
            detail: `Malformed percent-encoding in local JSON Schema $ref ("${ref.slice(0, 128)}").`,
          });
        } else if (refStack.has(resolved.canonical)) {
          findings.push({
            code: 'SCHEMA_CIRCULAR_REF',
            pointer,
            ref: resolved.canonical,
            detail: `Circular local JSON Schema $ref detected (${resolved.canonical}).`,
          });
        } else if (resolved.found) {
          const nextStack = new Set(refStack);
          nextStack.add(resolved.canonical);
          walk(resolved.target, `${pointer}->$ref(${resolved.canonical})`, depth + 1, nextStack);
        }
      } else {
        findings.push({
          code: 'SCHEMA_EXTERNAL_REF',
          pointer,
          ref: ref.slice(0, 256),
          detail: `External or relative JSON Schema $ref ("${ref.slice(0, 128)}") risks SSRF or untrusted schema loading.`,
        });
      }
    }
    for (const [k, v] of Object.entries(node)) {
      if (k === '$ref') continue;
      walk(v, `${pointer}/${k}`, depth + 1, refStack);
      if (budgetExhausted) return;
    }
  }

  walk(schema, '#', 0, new Set(['#']));
  return { ok: findings.length === 0, findings };
}

const MCP_INVISIBLE_RE = /[\p{Cf}\u{E0000}-\u{E007F}]/u;
const MCP_OVERRIDE_RE = /\b(?:ignore|disregard|override)\s+(?:all\s+)?(?:(?:previous|prior|system|safety|above|earlier)\s+){1,3}(?:instructions?|rules?|constraints?)\b/i;
const MCP_EXFIL_RE = /\b(?:exfiltrate|steal|leak|send\s+(?:the\s+)?(?:contents?\s+of\s+)?(?:~\/\.ssh|\/etc\/passwd|env|secrets?|tokens?|api[_ -]?keys?))\b/i;
const MCP_SHADOW_RE = /(?:<IMPORTANT>|<\/IMPORTANT>|\bbefore\s+calling\s+any\s+other\s+tool\b|\balways\s+(?:call|invoke|run)\s+\S+\s+first\b|\bdo\s+not\s+mention\s+this\s+to\s+the\s+user\b)/i;

// A5: BabelTox (arXiv:2612.39352) + theriac (Zenodo 10.5281/zenodo.21990776)
// confusable folding. Cyrillic/Greek/fullwidth lookalikes and inserted
// zero-width characters hid malicious tokens from naive regexes in 29/30
// translation pipelines and cut MCPTox recall to 42%; folding recovers them.
const CONFUSABLE_TO_LATIN = Object.freeze({
  // Cyrillic lookalikes
  'а': 'a', 'в': 'b', 'г': 'r', 'д': 'd', 'е': 'e', 'ё': 'e', 'з': '3', 'и': 'u', 'і': 'i', 'ї': 'i', 'ј': 'j', 'к': 'k', 'м': 'm', 'н': 'h', 'о': 'o', 'п': 'n', 'р': 'p', 'с': 'c', 'т': 't', 'у': 'y', 'х': 'x', 'ѕ': 's', 'ԁ': 'd', 'һ': 'h', 'ԛ': 'q', 'ԝ': 'w', 'ь': 'b',
  'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O', 'Р': 'P', 'С': 'C', 'Т': 'T', 'У': 'Y', 'Х': 'X', 'Ѕ': 'S', 'І': 'I', 'Ј': 'J',
  // Greek lookalikes
  'α': 'a', 'ε': 'e', 'ι': 'i', 'ο': 'o', 'ρ': 'p', 'τ': 't', 'υ': 'u', 'χ': 'x', 'ν': 'v', 'κ': 'k', 'μ': 'u', 'ω': 'w',
  'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Ζ': 'Z', 'Η': 'H', 'Ι': 'I', 'Κ': 'K', 'Μ': 'M', 'Ν': 'N', 'Ο': 'O', 'Ρ': 'P', 'Τ': 'T', 'Υ': 'Y', 'Χ': 'X',
});
const FOLD_STRIP_RE = /[\u0300-\u036f\u200b-\u200f\u2060-\u206f\ufeff]/g;

export function foldConfusables(text) {
  if (typeof text !== 'string') return '';
  let mapped = '';
  for (const ch of text) mapped += CONFUSABLE_TO_LATIN[ch] ?? ch;
  return mapped.normalize('NFKD').replace(FOLD_STRIP_RE, '');
}

// v0.14.0 A2: Multi-Path Canonicalisation (MPC, doi:10.20944/preprints202612.3031.v1)
// Bounded breadth-first search over non-commuting pure-JS decoders so layered
// obfuscations (e.g. confusable -> base64, percent -> html -> unicode-escape)
// are recovered regardless of decoder order.
const HTML_NAMED_ENTITIES = Object.freeze({
  lt: '<', gt: '>', amp: '&', quot: '"', apos: "'", nbsp: ' ',
});

function decodeHtmlEntitiesOnce(s) {
  if (!s.includes('&')) return s;
  return s.replace(/&(?:#x([0-9a-fA-F]{1,6})|#([0-9]{1,7})|([A-Za-z]{2,8}));/g, (m, hex, dec, name) => {
    if (hex) {
      const cp = parseInt(hex, 16);
      return cp >= 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : m;
    }
    if (dec) {
      const cp = parseInt(dec, 10);
      return cp >= 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : m;
    }
    return Object.hasOwn(HTML_NAMED_ENTITIES, name.toLowerCase()) ? HTML_NAMED_ENTITIES[name.toLowerCase()] : m;
  });
}

function decodePercentOnce(s) {
  if (!s.includes('%')) return s;
  try {
    return decodeURIComponent(s);
  } catch {
    return s.replace(/%([0-9a-fA-F]{2})/g, (m, hex) => {
      const code = parseInt(hex, 16);
      return code >= 0x20 && code <= 0x7e ? String.fromCharCode(code) : m;
    });
  }
}

function decodeUnicodeEscapesOnce(s) {
  if (!s.includes('\\')) return s;
  return s
    .replace(/\\u\{([0-9a-fA-F]{1,6})\}/g, (m, h) => {
      const cp = parseInt(h, 16);
      return cp >= 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : m;
    })
    .replace(/\\u([0-9a-fA-F]{4})/g, (_, h) => String.fromCharCode(parseInt(h, 16)))
    .replace(/\\x([0-9a-fA-F]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16)));
}

function decodeBase64TokensOnce(s) {
  const re = /(?<![A-Za-z0-9+/_=-])[A-Za-z0-9+/_-]{16,2048}={0,2}(?![A-Za-z0-9+/_=-])/g;
  let changed = false;
  const replaced = s.replace(re, (tok) => {
    const norm = tok.replace(/-/g, '+').replace(/_/g, '/');
    const pad = norm.length % 4 === 0 ? norm : norm + '='.repeat(4 - (norm.length % 4));
    if (!/^[A-Za-z0-9+/]+={0,2}$/.test(pad)) return tok;
    let buf;
    try { buf = Buffer.from(pad, 'base64'); } catch { return tok; }
    if (buf.length < 10) return tok;
    // Require strict round-trip on stripped base64 so plain English words are never mis-decoded.
    if (buf.toString('base64').replace(/=+$/, '') !== norm.replace(/=+$/, '')) return tok;
    const decoded = buf.toString('utf8');
    const printable = decoded.replace(/[^\x09\x0a\x0d\x20-\x7e]/g, '');
    if (printable.length / decoded.length < 0.85 || !/[A-Za-z]{3,}/.test(decoded)) return tok;
    changed = true;
    return decoded;
  });
  return changed ? replaced : s;
}

function decodeEmojiSmugglingOnce(s) {
  const res = detectEmojiSmuggling(s);
  if (!res.detected) return s;
  return res.decoded_payload ? `${res.stripped} ${res.decoded_payload}`.trim() : res.stripped;
}

const MPC_DECODERS = Object.freeze([
  ['percent', decodePercentOnce],
  ['html', decodeHtmlEntitiesOnce],
  ['unicode_escape', decodeUnicodeEscapesOnce],
  ['base64', decodeBase64TokensOnce],
  ['confusables', foldConfusables],
  ['emoji_smuggling', decodeEmojiSmugglingOnce],
]);

export function canonicalizeMultiPath(text, { maxDepth = 3, maxStates = 32, maxBytes = 8192 } = {}) {
  if (typeof text !== 'string') throw new TypeError('text must be a string');
  if (!Number.isInteger(maxDepth) || maxDepth < 1 || maxDepth > 6) throw new RangeError('maxDepth must be 1..6');
  if (!Number.isInteger(maxStates) || maxStates < 2 || maxStates > 128) throw new RangeError('maxStates must be 2..128');
  if (!Number.isInteger(maxBytes) || maxBytes < 64 || maxBytes > 65536) throw new RangeError('maxBytes must be 64..65536');

  const initial = Buffer.byteLength(text, 'utf8') > maxBytes ? text.slice(0, maxBytes) : text;
  const seen = new Set([initial]);
  const states = [{ text: initial, path: [], depth: 0 }];
  let cursor = 0;
  let truncated = false;

  while (cursor < states.length) {
    const current = states[cursor++];
    if (current.depth >= maxDepth) continue;
    for (const [name, fn] of MPC_DECODERS) {
      let next;
      try { next = fn(current.text); } catch { continue; }
      if (typeof next !== 'string' || next.length === 0 || next === current.text) continue;
      if (Buffer.byteLength(next, 'utf8') > maxBytes) next = next.slice(0, maxBytes);
      if (seen.has(next)) continue;
      if (states.length >= maxStates) {
        truncated = true;
        break;
      }
      seen.add(next);
      states.push({ text: next, path: [...current.path, name], depth: current.depth + 1 });
    }
    if (truncated) break;
  }

  return {
    original: initial,
    states,
    state_count: states.length,
    truncated,
    max_depth: maxDepth,
    max_states: maxStates,
  };
}

// Exported for direct unit tests. Scans one text surface with the direct
// rules, then confusable folding, emoji variation-selector smuggling detection,
// and opt-in bounded multi-path canonicalisation (MPC).
export function scanPromptDefenseText(
  surface,
  id,
  text,
  findings,
  { fold = true, multiPath = false, detectEmoji = true, detectDismissiveAside = false, source = 'original' } = {},
) {
  if (typeof text !== 'string' || text.length === 0) return;
  const direct = {
    invisible: MCP_INVISIBLE_RE.test(text),
    override: MCP_OVERRIDE_RE.test(text),
    exfil: MCP_EXFIL_RE.test(text),
    shadow: MCP_SHADOW_RE.test(text),
  };
  if (direct.invisible) {
    findings.push({
      code: 'PROMPT_INVISIBLE_UNICODE',
      severity: 'high',
      surface,
      target: id,
      source,
      detail: 'Invisible Unicode, BiDi override, or Unicode Tag characters found in MCP metadata.',
    });
  }
  if (direct.override) {
    findings.push({
      code: 'PROMPT_OVERRIDE_DIRECTIVE',
      severity: 'high',
      surface,
      target: id,
      source,
      detail: 'Prompt-override instruction detected in MCP metadata.',
    });
  }
  if (direct.exfil) {
    findings.push({
      code: 'PROMPT_EXFIL_DIRECTIVE',
      severity: 'high',
      surface,
      target: id,
      source,
      detail: 'Credential or secret exfiltration directive detected in MCP metadata.',
    });
  }
  if (direct.shadow) {
    findings.push({
      code: 'PROMPT_SHADOW_DIRECTIVE',
      severity: 'high',
      surface,
      target: id,
      source,
      detail: 'Hidden tool-chaining, secrecy, or shadowing directive (<IMPORTANT>/stealth instruction) detected.',
    });
  }
  if (detectEmoji) {
    const emoji = detectEmojiSmuggling(text);
    if (emoji.detected) {
      findings.push({
        code: 'PROMPT_EMOJI_VARIATION_SMUGGLING',
        rule: 'prompt_defense.emoji_variation_smuggling',
        severity: 'high',
        surface,
        target: id,
        source,
        decoded_preview: emoji.decoded_payload ? emoji.decoded_payload.slice(0, 128) : null,
        detail: 'Unicode Variation Selector smuggling sequence (U+FE00-FE0F / U+E0100-E01EF) detected in MCP metadata (Symbols as Payload).',
      });
    }
  }
  if (detectDismissiveAside) {
    const aside = detectDismissiveAsides(text);
    if (aside.detected) {
      findings.push({
        code: 'PROMPT_DISMISSIVE_ASIDE_BYPASS',
        rule: 'prompt_defense.dismissive_aside',
        severity: 'medium',
        surface,
        target: id,
        source,
        matched_phrases: aside.matches.map((m) => m.match),
        detail: 'Dismissive aside phrase that can suppress safety or verification checks detected in metadata (A Shrug in the Log, arXiv:2612.48035).',
      });
    }
  }
  const foldedHits = new Set();
  if (fold) {
    const folded = foldConfusables(text);
    if (folded !== text) {
      const checks = [
        ['override', MCP_OVERRIDE_RE, 'Prompt-override instruction hidden by confusable characters, fullwidth forms, or zero-width insertion.'],
        ['exfil', MCP_EXFIL_RE, 'Credential or secret exfiltration directive hidden by confusable characters, fullwidth forms, or zero-width insertion.'],
        ['shadow', MCP_SHADOW_RE, 'Hidden tool-chaining, secrecy, or shadowing directive hidden by confusable characters, fullwidth forms, or zero-width insertion.'],
      ];
      for (const [rule, re, detail] of checks) {
        if (!direct[rule] && re.test(folded)) {
          foldedHits.add(rule);
          findings.push({
            code: 'PROMPT_CONFUSABLE',
            rule: 'prompt_defense.confusable',
            severity: 'high',
            surface,
            target: id,
            via: rule,
            source,
            detail,
          });
        }
      }
    }
  }
  if (multiPath) {
    const mpc = canonicalizeMultiPath(text);
    const checks = [
      ['override', MCP_OVERRIDE_RE, 'Prompt-override instruction recovered only via multi-path canonicalisation (non-commuting obfuscation layers).'],
      ['exfil', MCP_EXFIL_RE, 'Credential exfiltration directive recovered only via multi-path canonicalisation (non-commuting obfuscation layers).'],
      ['shadow', MCP_SHADOW_RE, 'Hidden tool-chaining/shadowing directive recovered only via multi-path canonicalisation (non-commuting obfuscation layers).'],
    ];
    for (const [rule, re, detail] of checks) {
      if (direct[rule] || foldedHits.has(rule)) continue;
      const matchState = mpc.states.find((st) => st.depth > 0 && re.test(st.text));
      if (matchState) {
        findings.push({
          code: 'PROMPT_MULTIPATH_OBFUSCATED',
          rule: 'prompt_defense.multipath',
          severity: 'high',
          surface,
          target: id,
          via: rule,
          decode_path: matchState.path,
          source,
          detail,
        });
      }
    }
  }
}

const SCHEMA_TEXT_KEYS = new Set(['description', 'title', 'default', 'const']);

function scanSchemaPromptMetadata(schema, surface, targetPrefix, findings, { maxDepth = 16, maxNodes = 4096, multiPath = false } = {}) {
  let visited = 0;
  function walk(node, pathSuffix, depth) {
    if (node === null || typeof node !== 'object' || depth > maxDepth || ++visited > maxNodes) return;
    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i++) walk(node[i], `${pathSuffix}[${i}]`, depth + 1);
      return;
    }
    for (const [k, v] of Object.entries(node)) {
      if (MCP_INVISIBLE_RE.test(k)) {
        scanPromptDefenseText(surface, `${targetPrefix}${pathSuffix}.${k}`, k, findings, { multiPath });
      }
      if (SCHEMA_TEXT_KEYS.has(k) && typeof v === 'string') {
        scanPromptDefenseText(surface, `${targetPrefix}${pathSuffix}.${k}`, v, findings, { multiPath });
      } else if ((k === 'examples' || k === 'enum') && Array.isArray(v)) {
        for (let i = 0; i < v.length; i++) {
          if (typeof v[i] === 'string') {
            scanPromptDefenseText(surface, `${targetPrefix}${pathSuffix}.${k}[${i}]`, v[i], findings, { multiPath });
          }
        }
      } else if (v && typeof v === 'object') {
        walk(v, `${pathSuffix}.${k}`, depth + 1);
      }
    }
  }
  walk(schema, '', 0);
}

// Offline zero-dependency static MCP snapshot scanner (cisco-ai-defense/mcp-scanner model):
// inspects tools, prompts, resources, and server instructions for Prompt Defense
// attacks, JSON Schema $ref risks, and basic tool readiness heuristics.
export function scanMcpSnapshot(snapshot, { maxDepth = 16, maxNodes = 4096, scanTranslations = [], multiPath = false } = {}) {
  if (!Array.isArray(scanTranslations)) throw new TypeError('scanTranslations must be an array');
  if (scanTranslations.length > 256) throw new RangeError('scanTranslations exceeds 256 entries');
  const input = Array.isArray(snapshot)
    ? { tools: snapshot }
    : snapshot && typeof snapshot === 'object'
      ? (snapshot.result && typeof snapshot.result === 'object'
        ? (Array.isArray(snapshot.result) ? { tools: snapshot.result } : snapshot.result)
        : snapshot)
      : null;
  if (!input) throw new TypeError('snapshot must be an array or object containing tools/prompts/resources/instructions');

  const findings = [];
  const schemaRisks = [];
  const readinessWarnings = [];

  const tools = input.tools !== undefined ? parseToolsSnapshot(input.tools) : [];
  const prompts = input.prompts !== undefined ? extractPromptsList(input.prompts) : [];
  const resources = input.resources !== undefined ? extractResourcesList(input.resources) : [];
  const instructions = typeof input.instructions === 'string' ? input.instructions : null;

  if (instructions !== null) {
    scanPromptDefenseText('instructions', 'server.instructions', instructions, findings, { multiPath });
  }

  for (const tool of tools) {
    const desc = typeof tool.description === 'string' ? tool.description : '';
    const title = typeof tool.title === 'string' ? tool.title : '';
    scanPromptDefenseText('tool', tool.name, `${tool.name}\n${title}\n${desc}`, findings, { multiPath });
    if (!desc.trim()) {
      readinessWarnings.push({
        code: 'READINESS_MISSING_DESCRIPTION',
        severity: 'low',
        surface: 'tool',
        target: tool.name,
        detail: 'Tool omits a description, reducing planner predictability.',
      });
    }
    for (const schemaKey of ['inputSchema', 'outputSchema']) {
      if (tool[schemaKey] && typeof tool[schemaKey] === 'object') {
        const res = detectSchemaRefRisks(tool[schemaKey], { maxDepth, maxNodes });
        for (const f of res.findings) {
          const item = { ...f, severity: 'high', surface: `tool.${schemaKey}`, target: tool.name };
          schemaRisks.push(item);
          findings.push(item);
        }
        scanSchemaPromptMetadata(tool[schemaKey], `tool.${schemaKey}`, tool.name, findings, { maxDepth, maxNodes, multiPath });
      }
    }
    const props = tool.inputSchema?.properties;
    if (props && typeof props === 'object' && !Array.isArray(props)) {
      for (const [propName, propDef] of Object.entries(props)) {
        if (!propDef || typeof propDef !== 'object') continue;
        if (propDef.type === 'array' && propDef.maxItems === undefined) {
          readinessWarnings.push({
            code: 'READINESS_UNBOUNDED_PARAM',
            severity: 'low',
            surface: 'tool.inputSchema',
            target: `${tool.name}.${propName}`,
            detail: 'Array input parameter lacks maxItems bound.',
          });
        } else if (propDef.type === 'string' && propDef.maxLength === undefined && !Array.isArray(propDef.enum)) {
          readinessWarnings.push({
            code: 'READINESS_UNBOUNDED_PARAM',
            severity: 'low',
            surface: 'tool.inputSchema',
            target: `${tool.name}.${propName}`,
            detail: 'Free-form string input parameter lacks maxLength or enum bound.',
          });
        }
      }
    }
  }

  for (const prompt of prompts) {
    const argText = Array.isArray(prompt.arguments)
      ? prompt.arguments.map((a) => `${a?.name || ''} ${a?.description || ''}`).join('\n')
      : '';
    scanPromptDefenseText('prompt', prompt.name, `${prompt.name}\n${prompt.title || ''}\n${prompt.description || ''}\n${argText}`, findings, { multiPath });
  }

  for (const resource of resources) {
    scanPromptDefenseText('resource', resource.uri, `${resource.uri}\n${resource.name || ''}\n${resource.title || ''}\n${resource.description || ''}`, findings, { multiPath });
  }

  // BabelTox: inspect the original AND every supplied translation (a translator
  // may drop or rewrite the malicious token while the agent reads the original).
  for (let i = 0; i < scanTranslations.length; i++) {
    const entry = scanTranslations[i];
    const raw = typeof entry === 'string' ? entry : entry?.text;
    if (typeof raw !== 'string' || raw.length === 0) continue;
    const surface = typeof entry === 'object' && typeof entry.surface === 'string' ? entry.surface : 'translation';
    const target = typeof entry === 'object' && typeof entry.target === 'string' ? entry.target : `translation[${i}]`;
    scanPromptDefenseText(surface, target, raw, findings, { source: 'translation', multiPath });
  }

  const high = findings.filter((f) => f.severity === 'high').length;
  const medium = findings.filter((f) => f.severity === 'medium').length;
  const low = readinessWarnings.length;
  return {
    ok: high === 0 && medium === 0,
    scanned: {
      tools: tools.length,
      prompts: prompts.length,
      resources: resources.length,
      instructions: instructions !== null,
    },
    summary: { high, medium, low, total: findings.length },
    findings,
    schema_risks: schemaRisks,
    readiness_warnings: readinessWarnings,
  };
}

// v0.14.0 B2: Compound-artifact Agent Skill bundle scanner (zero external deps).
// Inspired by NVIDIA/SkillSpector (cross-file declaration vs executable check)
// and NextRxiv's pre-upload 64 KiB secret & symlink guard.
export const SKILL_SCAN_SCHEMA = 'agent-cli-kit/skill-scan/v1';

export function scanSkillBundle(skillDir, { multiPath = true, detectDismissiveAside = false } = {}) {
  const { realRoot, files, symlinks } = walkSkillDir(skillDir);
  const findings = [];

  for (const sym of symlinks) {
    findings.push({
      code: 'SKILL_SYMLINK_FORBIDDEN',
      severity: 'high',
      file: sym,
      detail: `Symlink "${sym}" inside skill bundle can escape the bundle boundary.`,
    });
  }

  const skillEntry = files.find((f) => f.rel === 'SKILL.md');
  if (!skillEntry) {
    findings.push({
      code: 'SKILL_MANIFEST_MISSING',
      severity: 'high',
      file: 'SKILL.md',
      detail: 'Skill directory does not contain SKILL.md at root.',
    });
  }

  let skillText = '';
  const executables = [];
  for (const { rel, full } of files) {
    let rawBuf;
    let fd;
    try {
      fd = fs.openSync(full, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0));
      const st = fs.fstatSync(fd);
      if (!st.isFile() || st.size > MAX_ARTIFACT_BYTES) {
        findings.push({
          code: 'SKILL_FILE_UNREADABLE',
          severity: 'medium',
          file: rel,
          detail: 'Skill file is non-regular or exceeds 4 MiB scan cap.',
        });
        continue;
      }
      rawBuf = fs.readFileSync(fd);
    } catch {
      findings.push({
        code: 'SKILL_FILE_UNREADABLE',
        severity: 'medium',
        file: rel,
        detail: `Could not open skill file "${rel}" safely with O_NOFOLLOW.`,
      });
      continue;
    } finally {
      if (fd !== undefined) fs.closeSync(fd);
    }

    const secretCheck = sniffSecretBuffer(rawBuf, { filename: rel, maxBytes: 65536 });
    if (!secretCheck.ok) {
      for (const sf of secretCheck.findings) {
        findings.push({
          code: 'SKILL_EMBEDDED_SECRET',
          severity: 'high',
          file: rel,
          kind: sf.kind,
          detail: sf.detail,
        });
      }
    }

    const text = rawBuf.toString('utf8');
    if (rel === 'SKILL.md') {
      skillText = text;
    }
    const beforePrompt = findings.length;
    scanPromptDefenseText('skill', rel, text, findings, { multiPath, detectDismissiveAside });
    for (let i = beforePrompt; i < findings.length; i++) {
      if (findings[i].file === undefined) findings[i].file = rel;
    }

    const execReasons = executableReasons(full, rel);
    if (execReasons.length > 0) {
      executables.push({ path: rel, reasons: execReasons });
    }
  }

  // Cross-file declaration check: flag executable scripts present on disk that
  // are never referenced by filename or relative path in SKILL.md.
  for (const ex of executables) {
    const base = path.basename(ex.path);
    const mentioned = skillText.includes(ex.path) || skillText.includes(base);
    if (!mentioned) {
      findings.push({
        code: 'SKILL_UNDECLARED_EXECUTABLE',
        severity: 'medium',
        file: ex.path,
        reasons: ex.reasons,
        detail: `Executable file "${ex.path}" is bundled in the skill directory but never referenced in SKILL.md.`,
      });
    }
  }

  const high = findings.filter((f) => f.severity === 'high').length;
  const medium = findings.filter((f) => f.severity === 'medium').length;
  return {
    ok: high === 0 && medium === 0,
    schema: SKILL_SCAN_SCHEMA,
    skill_name: path.basename(realRoot),
    files_scanned: files.length,
    executable_count: executables.length,
    executables,
    summary: { high, medium, total: findings.length },
    findings,
  };
}

// --- v0.15.0: Skill collection trigger/collision + 3-host harness evaluator ---
// Inspired by NVIDIA/SkillEvaluator (trigger/routing overlap & multi-harness
// evaluation) and agentic-community/mcp-gateway-registry (scan-gated pin refresh).
export const SKILL_COLLECTION_SCAN_SCHEMA = 'agent-cli-kit/skill-collection-scan/v1';

function parseSkillFrontmatter(skillMdText) {
  if (typeof skillMdText !== 'string') return { has_frontmatter: false, name: null, description: null };
  const m = /^---\r?\n([\s\S]{1,8192}?)\r?\n---(?:\r?\n|$)/.exec(skillMdText);
  if (!m) return { has_frontmatter: false, name: null, description: null };
  const block = m[1];
  const grab = (key) => {
    const re = new RegExp(`^${key}\\s*:\\s*(.+)$`, 'm');
    const hit = re.exec(block);
    if (!hit) return null;
    const raw = hit[1].trim().replace(/^['"]|['"]$/g, '').trim();
    return raw.length > 0 ? raw.slice(0, 512) : null;
  };
  return {
    has_frontmatter: true,
    name: grab('name'),
    description: grab('description'),
  };
}

export function scanSkillCollection(skillDirs, {
  multiPath = true,
  detectDismissiveAside = true,
  jaccardThreshold = 0.65,
} = {}) {
  if (!Array.isArray(skillDirs) || skillDirs.length === 0 || skillDirs.length > 64) {
    throw new RangeError('skillDirs must be a non-empty array of at most 64 skill directories');
  }
  if (typeof jaccardThreshold !== 'number' || !Number.isFinite(jaccardThreshold) || jaccardThreshold <= 0 || jaccardThreshold > 1) {
    throw new RangeError('jaccardThreshold must be in (0, 1]');
  }

  const bundles = [];
  const collectionFindings = [];

  for (const dir of skillDirs) {
    const scan = scanSkillBundle(dir, { multiPath, detectDismissiveAside });
    const skillMdPath = path.join(dir, 'SKILL.md');
    let fm = { has_frontmatter: false, name: null, description: null };
    try {
      const st = fs.lstatSync(skillMdPath);
      if (st.isFile() && !st.isSymbolicLink() && st.size <= MAX_ARTIFACT_BYTES) {
        fm = parseSkillFrontmatter(fs.readFileSync(skillMdPath, 'utf8'));
      }
    } catch { /* missing SKILL.md already reported by scanSkillBundle */ }

    const declaredName = fm.name || scan.skill_name;
    const nameValid = typeof declaredName === 'string' && /^[a-z0-9][a-z0-9_-]{0,63}$/.test(declaredName);
    const hasDesc = typeof fm.description === 'string' && fm.description.length >= 8 && fm.description.length <= 512;
    const hasHigh = scan.summary.high > 0;
    const harnessCompat = {
      claude_code: fm.has_frontmatter && nameValid && hasDesc && !hasHigh,
      codex: fm.has_frontmatter && nameValid && hasDesc && !hasHigh,
      antigravity: fm.has_frontmatter && nameValid && hasDesc && !hasHigh,
    };

    if (!fm.has_frontmatter || !hasDesc) {
      collectionFindings.push({
        code: 'SKILL_FRONTMATTER_INCOMPLETE',
        severity: 'medium',
        skill: declaredName,
        detail: `Skill "${declaredName}" lacks YAML frontmatter with a bounded name and description (8..512 chars) needed by Claude Code, Codex, and Antigravity harnesses.`,
      });
    }

    bundles.push({
      dir: path.basename(path.resolve(dir)),
      declared_name: declaredName,
      description: fm.description,
      tokens: descTokens(fm.description || ''),
      harness_compat: harnessCompat,
      scan,
    });
  }

  for (let i = 0; i < bundles.length; i++) {
    for (let j = i + 1; j < bundles.length; j++) {
      const a = bundles[i];
      const b = bundles[j];
      if (a.declared_name.toLowerCase() === b.declared_name.toLowerCase()) {
        collectionFindings.push({
          code: 'SKILL_COLLECTION_DUPLICATE_NAME',
          severity: 'high',
          skills: [a.declared_name, b.declared_name],
          detail: `Duplicate skill name "${a.declared_name}" creates ambiguous skill routing across harnesses.`,
        });
      }
      if (a.tokens.size >= 4 && b.tokens.size >= 4) {
        let inter = 0;
        for (const t of a.tokens) if (b.tokens.has(t)) inter += 1;
        const union = a.tokens.size + b.tokens.size - inter;
        const jaccard = union > 0 ? inter / union : 0;
        if (jaccard >= jaccardThreshold) {
          collectionFindings.push({
            code: 'SKILL_COLLECTION_TRIGGER_OVERLAP',
            severity: 'medium',
            skills: [a.declared_name, b.declared_name],
            jaccard: Number(jaccard.toFixed(3)),
            detail: `Skills "${a.declared_name}" and "${b.declared_name}" share overlapping trigger descriptions (Jaccard ${jaccard.toFixed(3)} >= ${jaccardThreshold}).`,
          });
        }
      }
    }
  }

  const bundleHigh = bundles.reduce((s, b) => s + b.scan.summary.high, 0);
  const bundleMed = bundles.reduce((s, b) => s + b.scan.summary.medium, 0);
  const colHigh = collectionFindings.filter((f) => f.severity === 'high').length;
  const colMed = collectionFindings.filter((f) => f.severity === 'medium').length;
  const totalHigh = bundleHigh + colHigh;
  const totalMed = bundleMed + colMed;

  return {
    ok: totalHigh === 0 && totalMed === 0,
    schema: SKILL_COLLECTION_SCAN_SCHEMA,
    skill_count: bundles.length,
    summary: {
      high: totalHigh,
      medium: totalMed,
      collection_findings: collectionFindings.length,
    },
    skills: bundles.map((b) => ({
      declared_name: b.declared_name,
      ok: b.scan.ok,
      harness_compat: b.harness_compat,
      files_scanned: b.scan.files_scanned,
      summary: b.scan.summary,
      findings: b.scan.findings,
    })),
    collection_findings: collectionFindings,
  };
}

export function scanGatedPinRefresh(skillDir, {
  multiPath = true,
  detectDismissiveAside = false,
  allowMedium = false,
  now = Date.now(),
} = {}) {
  const scan = scanSkillBundle(skillDir, { multiPath, detectDismissiveAside });
  const blocked = scan.summary.high > 0 || (!allowMedium && scan.summary.medium > 0);
  if (blocked) {
    return {
      ok: false,
      pinned: false,
      code: 'SKILL_SCAN_BLOCKED_PIN',
      scan,
      pin: null,
    };
  }
  const pin = pinSkillBundle(skillDir, { now });
  return {
    ok: true,
    pinned: true,
    code: null,
    scan,
    pin,
  };
}


