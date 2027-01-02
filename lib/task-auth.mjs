// Offline task-scoped authorization validators (B3):
// - SemFW-style signed task passport: per-task signed allowlist of tools and
//   resources with issuer, expiry and Ed25519 signature (arXiv:2612.03586).
// - RFC 10092 / RFC 8693 style `act` token-exchange chain validation: trusted
//   issuers, bounded depth, and scope/audience/expiry narrowing across hops.
// - Tool-scope claim helper for remote MCP authorization (arXiv:2605.22333).
// Zero dependencies, zero network: everything is verified from supplied keys.
import crypto from 'node:crypto';
import { canonicalizeJson } from './cursor.mjs';
import { createProblemDetails, EXIT_CODES } from './errors.mjs';
import { buildResourceIndicator } from './transport.mjs';

export const TASK_PASSPORT_SCHEMA = 'agent-cli-kit/task-passport/v1';
export const RAR_ATTENUATION_SCHEMA = 'agent-cli-kit/rar-attenuation/v1';
export const AGENT_DELEGATION_SCHEMA = 'agent-cli-kit/agent-delegation/v1';
export const CAPABILITY_SESSION_SCHEMA = 'agent-cli-kit/capability-session/v1';
const MAX_LIST = 256;

function isObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

function toEpochSeconds(value) {
  if (typeof value === 'number' && Number.isFinite(value)) {
    return value > 1e12 ? Math.floor(value / 1000) : Math.floor(value);
  }
  if (typeof value === 'string' && value.length > 0 && value.length <= 64) {
    const ms = Date.parse(value);
    if (Number.isFinite(ms)) return Math.floor(ms / 1000);
  }
  return null;
}

function nowToEpochSeconds(now) {
  if (now instanceof Date) return Math.floor(now.getTime() / 1000);
  if (typeof now === 'number' && Number.isFinite(now)) return now > 1e12 ? Math.floor(now / 1000) : Math.floor(now);
  return Math.floor(Date.now() / 1000);
}

function loadKey(key, kind) {
  if (key === null || key === undefined) return null;
  if (typeof key === 'object' && typeof key.asymmetricKeyType === 'string') return key;
  if (typeof key === 'string' || Buffer.isBuffer(key)) {
    return kind === 'private' ? crypto.createPrivateKey(key) : crypto.createPublicKey(key);
  }
  throw new TypeError('key must be a PEM string, Buffer, KeyObject or null');
}

function passportPayload(passport) {
  const { signature: _signature, ...unsigned } = passport;
  return Buffer.from(canonicalizeJson(unsigned), 'utf8');
}

function problem(errorCode, title, detail, status = 403, extensions = null) {
  return createProblemDetails({
    status, errorCode, title, detail, exitCode: EXIT_CODES.NOPERM,
    retryable: false, ...(extensions ? { extensions } : {}),
  });
}

// Issuer-side helper: sign the JCS canonical form of the passport (without the
// `signature` field) with Ed25519 and attach algorithm/key id metadata.
export function signTaskPassport(passport, { privateKey, keyId = null } = {}) {
  if (!isObject(passport)) throw new TypeError('passport must be a JSON object');
  const key = loadKey(privateKey, 'private');
  if (!key) throw new TypeError('privateKey is required');
  if (key.asymmetricKeyType !== 'ed25519') throw new TypeError('privateKey must be an Ed25519 private key');
  const { signature: _omit, ...unsigned } = passport;
  const base = { ...unsigned, alg: 'Ed25519', ...(keyId ? { key_id: keyId } : {}) };
  delete base.signature;
  const sig = crypto.sign(null, Buffer.from(canonicalizeJson(base), 'utf8'), key).toString('base64');
  return { ...base, signature: sig };
}

function normalizeResourceKey(value) {
  if (typeof value !== 'string' || value.length === 0 || value.length > 2048) return null;
  const trimmed = value.trim();
  if (trimmed.startsWith('https://')) {
    try { return buildResourceIndicator(trimmed); } catch { return null; }
  }
  return trimmed;
}

function matchesAllowlist(allowlist, value, normalize) {
  if (!Array.isArray(allowlist) || allowlist.length === 0 || allowlist.length > MAX_LIST) return false;
  const target = normalize(value);
  if (target === null) return false;
  for (const entry of allowlist) {
    if (typeof entry !== 'string' || entry.length === 0 || entry.length > 256) continue;
    if (entry === '*') return true;
    if (entry.endsWith('*')) {
      const prefix = entry.slice(0, -1);
      if (target.startsWith(prefix)) return true;
    }
    const candidate = normalize(entry);
    if (candidate !== null && candidate === target) return true;
  }
  return false;
}

// Offline SemFW-style task passport verification: issuer, signature, validity
// window, and per-task allowed tools/resources. Failures return structured RFC
// 9457 problems instead of throwing, so a gate can emit them directly.
export function validateTaskPassport(passport, {
  tool = null,
  resource = null,
  issuer = null,
  now = Date.now(),
  publicKey = null,
  clockSkewSec = 60,
  forbidWildcard = false,
  action = null,
  args = null,
} = {}) {
  const issues = [];
  const add = (code, title, detail, status = 403) => issues.push({ code, problem: problem(code, title, detail, status) });
  if (!isObject(passport)) {
    add('PASSPORT_MALFORMED', 'Task passport malformed', 'passport must be a JSON object', 400);
    return { ok: false, code: 'PASSPORT_MALFORMED', issues, problems: issues.map((i) => i.problem), problem: issues[0].problem };
  }
  if (typeof passport.iss !== 'string' || passport.iss.trim().length === 0 || passport.iss.length > 512) {
    add('PASSPORT_MALFORMED', 'Task passport malformed', 'passport.iss must be a non-empty string', 400);
  }
  if (!Array.isArray(passport.allowed_tools) || passport.allowed_tools.length === 0 || passport.allowed_tools.length > MAX_LIST) {
    add('PASSPORT_MALFORMED', 'Task passport malformed', 'passport.allowed_tools must be a non-empty array', 400);
  }
  if (!Array.isArray(passport.allowed_resources) || passport.allowed_resources.length === 0 || passport.allowed_resources.length > MAX_LIST) {
    add('PASSPORT_MALFORMED', 'Task passport malformed', 'passport.allowed_resources must be a non-empty array', 400);
  }
  if (issues.length === 0) {
    if (issuer !== null && passport.iss !== issuer) {
      add('PASSPORT_ISSUER_UNTRUSTED', 'Task passport issuer not trusted', `passport issuer "${passport.iss}" does not match expected issuer`);
    }
    const nowSec = nowToEpochSeconds(now);
    const exp = toEpochSeconds(passport.exp);
    const iat = toEpochSeconds(passport.iat);
    if (exp === null) {
      add('PASSPORT_MALFORMED', 'Task passport malformed', 'passport.exp is required (epoch seconds or ISO 8601)', 400);
    } else if (nowSec > exp + clockSkewSec) {
      add('PASSPORT_EXPIRED', 'Task passport expired', `passport expired at ${new Date(exp * 1000).toISOString()}`);
    }
    if (iat !== null && nowSec + clockSkewSec < iat) {
      add('PASSPORT_NOT_YET_VALID', 'Task passport not yet valid', `passport iat ${new Date(iat * 1000).toISOString()} is in the future`);
    }
    if (forbidWildcard) {
      const hasWildcardTool = passport.allowed_tools.some((e) => e === '*' || e === '/*');
      const hasWildcardRes = passport.allowed_resources.some((e) => e === '*' || e === '/*');
      if (hasWildcardTool || hasWildcardRes) {
        add('PASSPORT_WILDCARD_FORBIDDEN', 'Wildcard delegation forbidden in strict task passport mode',
          'Explicitly enumerate allowed_tools and allowed_resources instead of using "*" (arXiv:2612.26127).');
      }
    }
    if (tool !== null && !matchesAllowlist(passport.allowed_tools, tool, (v) => (typeof v === 'string' && v.length > 0 && v.length <= 256 ? v : null))) {
      add('PASSPORT_TOOL_NOT_ALLOWED', 'Tool not allowed by task passport', `tool "${String(tool).slice(0, 128)}" is outside the task passport allowlist`);
    }
    if (resource !== null && !matchesAllowlist(passport.allowed_resources, resource, normalizeResourceKey)) {
      add('PASSPORT_RESOURCE_NOT_ALLOWED', 'Resource not allowed by task passport', `resource "${String(resource).slice(0, 256)}" is outside the task passport allowlist`);
    }
    if (Array.isArray(passport.authorization_details) && (tool !== null || resource !== null || action !== null || args !== null)) {
      const rar = validateAuthorizationDetails(passport.authorization_details, {
        tool,
        location: resource,
        action,
        args,
      });
      if (!rar.ok) {
        add('PASSPORT_RAR_DENIED', 'Task passport authorization_details denied request', rar.problem?.detail || 'Request outside RFC 9396 authorization_details constraints.');
      }
    }
    let key = null;
    try { key = loadKey(publicKey, 'public'); } catch { key = null; }
    if (!key) {
      add('PASSPORT_SIGNATURE_REQUIRED', 'Task passport signature cannot be verified', 'publicKey is required to verify the issuer signature');
    } else if (typeof passport.signature !== 'string' || passport.signature.length === 0 || passport.signature.length > 1024) {
      add('PASSPORT_SIGNATURE_MISSING', 'Task passport signature missing', 'passport.signature must be a base64 Ed25519 signature');
    } else {
      let valid = false;
      try {
        valid = crypto.verify(null, passportPayload(passport), key, Buffer.from(passport.signature, 'base64'));
      } catch { valid = false; }
      if (!valid) add('PASSPORT_SIGNATURE_INVALID', 'Task passport signature invalid', 'Ed25519 signature over the canonical passport does not verify');
    }
  }
  const ok = issues.length === 0;
  return {
    ok,
    code: ok ? null : issues[0].code,
    issues,
    problems: issues.map((i) => i.problem),
    problem: ok ? null : issues[0].problem,
    passport_id: typeof passport.jti === 'string' ? passport.jti : (typeof passport.passport_id === 'string' ? passport.passport_id : null),
    tool,
    resource,
    checked_at: new Date(nowToEpochSeconds(now) * 1000).toISOString(),
  };
}

function scopeSet(claims) {
  const set = new Set();
  if (typeof claims?.scope === 'string') {
    for (const s of claims.scope.split(/\s+/)) if (s) set.add(s);
  }
  if (Array.isArray(claims?.scp)) {
    for (const s of claims.scp) if (typeof s === 'string' && s) set.add(s);
  }
  return set;
}

function audList(claims) {
  if (typeof claims?.aud === 'string') return [claims.aud];
  if (Array.isArray(claims?.aud)) return claims.aud.filter((a) => typeof a === 'string');
  return [];
}

// Offline RFC 10092 / RFC 8693 `act` token-exchange chain validation. The outer
// token is the most delegated one; `act` points at the actor that exchanged
// for it. Each hop must come from a trusted issuer, stay within maxDepth, and
// narrow (never widen) scope, audience and expiry compared with its actor.
export function validateTokenExchangeChain(payload, {
  trustedIssuers = [],
  maxDepth = 4,
  now = null,
  clockSkewSec = 60,
} = {}) {
  if (!Array.isArray(trustedIssuers) || trustedIssuers.length === 0) {
    throw new TypeError('trustedIssuers must be a non-empty array of issuer identifiers');
  }
  if (!Number.isInteger(maxDepth) || maxDepth < 1 || maxDepth > 16) throw new RangeError('maxDepth must be 1..16');
  const trusted = new Set(trustedIssuers.filter((v) => typeof v === 'string' && v.length > 0));
  if (trusted.size === 0) throw new TypeError('trustedIssuers must contain non-empty strings');
  const issues = [];
  const add = (code, title, detail, status = 403) => issues.push({ code, problem: problem(code, title, detail, status) });
  if (!isObject(payload)) {
    add('TOKEN_CHAIN_MALFORMED', 'Token exchange chain malformed', 'payload must be a JSON object', 400);
    return { ok: false, code: 'TOKEN_CHAIN_MALFORMED', depth: 0, chain: [], issues, problems: issues.map((i) => i.problem), problem: issues[0].problem };
  }
  const chain = [];
  let cursor = payload;
  let level = 0;
  while (cursor !== undefined && cursor !== null) {
    if (!isObject(cursor)) {
      add('TOKEN_CHAIN_MALFORMED', 'Token exchange chain malformed', `act at level ${level} is not a JSON object`, 400);
      break;
    }
    chain.push(cursor);
    level += 1;
    if (cursor.act === undefined) break;
    if (level > maxDepth) {
      add('TOKEN_CHAIN_DEPTH_EXCEEDED', 'Token exchange chain too deep', `act nesting exceeds maxDepth ${maxDepth}`);
      break;
    }
    cursor = cursor.act;
  }
  const depth = chain.length - 1;
  if (issues.length === 0) {
    for (let i = 0; i < chain.length; i++) {
      const claims = chain[i];
      if (typeof claims.iss !== 'string' || claims.iss.length === 0 || claims.iss.length > 512) {
        add('TOKEN_CHAIN_MALFORMED', 'Token exchange chain malformed', `level ${i} is missing iss`, 400);
        break;
      }
      if (!trusted.has(claims.iss)) {
        add('TOKEN_CHAIN_ISSUER_UNTRUSTED', 'Token exchange issuer not trusted', `level ${i} issuer "${claims.iss}" is not in trustedIssuers`);
      }
      const exp = claims.exp === undefined ? null : toEpochSeconds(claims.exp);
      if (claims.exp !== undefined && exp === null) {
        add('TOKEN_CHAIN_MALFORMED', 'Token exchange chain malformed', `level ${i} exp is not a valid time`, 400);
      }
      if (exp !== null && now !== null && nowToEpochSeconds(now) > exp + clockSkewSec) {
        add('TOKEN_CHAIN_EXPIRED', 'Token in exchange chain expired', `level ${i} expired at ${new Date(exp * 1000).toISOString()}`);
      }
    }
    for (let i = 0; i < chain.length - 1; i++) {
      const outer = chain[i];
      const inner = chain[i + 1];
      const outerScopes = scopeSet(outer);
      const innerScopes = scopeSet(inner);
      if (innerScopes.size > 0) {
        for (const s of outerScopes) {
          if (!innerScopes.has(s)) {
            add('TOKEN_CHAIN_SCOPE_BROADENED', 'Token exchange scope broadened', `level ${i} scope "${s}" is not held by the acting party at level ${i + 1}`);
          }
        }
      }
      const innerAud = audList(inner);
      if (innerAud.length > 0) {
        const outerAud = audList(outer);
        const innerSet = new Set(innerAud);
        for (const a of outerAud) {
          if (!innerSet.has(a)) {
            add('TOKEN_CHAIN_AUDIENCE_BROADENED', 'Token exchange audience broadened', `level ${i} audience "${a}" is not listed on the acting token at level ${i + 1}`);
          }
        }
      }
      const innerExp = inner.exp === undefined ? null : toEpochSeconds(inner.exp);
      const outerExp = outer.exp === undefined ? null : toEpochSeconds(outer.exp);
      if (innerExp !== null && outerExp !== null && outerExp > innerExp) {
        add('TOKEN_CHAIN_EXPIRY_BROADENED', 'Token exchange expiry broadened', `level ${i} expiry outlives the acting token at level ${i + 1}`);
      }
    }
  }
  const ok = issues.length === 0;
  return {
    ok,
    code: ok ? null : issues[0].code,
    depth,
    max_depth: maxDepth,
    chain: chain.map((c, i) => ({
      level: i,
      iss: typeof c.iss === 'string' ? c.iss : null,
      aud: audList(c),
      scopes: [...scopeSet(c)],
    })),
    issues,
    problems: issues.map((i) => i.problem),
    problem: ok ? null : issues[0].problem,
  };
}

// Tool-scope claim helper for remote MCP authorization (arXiv:2605.22333:
// 40.55% of 7,973 remote MCP servers exposed without auth). Checks that the
// token's tool-scope claim permits the requested tool and that the token is
// authorized for a resource (aud) at all.
export function validateToolScopeClaims(claims, { tool, allowedToolsClaim = 'tools', resource = null, forbidWildcard = false } = {}) {
  const issues = [];
  const add = (code, title, detail, status = 403) => issues.push({ code, problem: problem(code, title, detail, status) });
  if (!isObject(claims)) {
    add('TOOL_SCOPE_CLAIMS_MALFORMED', 'Token claims malformed', 'claims must be a JSON object', 400);
  } else {
    const raw = claims[allowedToolsClaim];
    let allowed = [];
    if (Array.isArray(raw)) allowed = raw.filter((v) => typeof v === 'string');
    else if (typeof raw === 'string') allowed = raw.split(/\s+/).filter(Boolean);
    if (allowed.length === 0) {
      add('TOOL_SCOPE_CLAIM_MISSING', 'Tool scope claim missing', `claim "${allowedToolsClaim}" must list allowed tools`);
    } else if (forbidWildcard && allowed.some((e) => e === '*' || e === '/*')) {
      add('TOOL_SCOPE_WILDCARD_FORBIDDEN', 'Wildcard tool scope forbidden', `claim "${allowedToolsClaim}" must not contain "*" when forbidWildcard is enabled`);
    } else if (typeof tool !== 'string' || !matchesAllowlist(allowed, tool, (v) => (typeof v === 'string' && v.length > 0 ? v : null))) {
      add('TOOL_NOT_IN_SCOPE', 'Tool outside token scope', `tool "${String(tool).slice(0, 128)}" is not in the token tool scope`);
    }
    if (resource !== null) {
      const aud = audList(claims);
      const wanted = normalizeResourceKey(resource);
      if (aud.length === 0 || (wanted !== null && !aud.some((a) => normalizeResourceKey(a) === wanted))) {
        add('RESOURCE_NOT_IN_AUDIENCE', 'Resource not in token audience', `resource "${String(resource).slice(0, 256)}" is not the token audience`);
      }
    }
  }
  const ok = issues.length === 0;
  return { ok, code: ok ? null : issues[0].code, issues, problems: issues.map((i) => i.problem), problem: ok ? null : issues[0].problem };
}

// --- v0.14.0 A1: RFC 9396 Rich Authorization Requests + Attenuating Delegation Chains ---
// References: RFC 9396, draft-niyikiza-oauth-attenuating-agent-tokens-02,
// draft-davliatshin-oauth-attenuation-chains-report-00,
// draft-das-agent-network-api-action-authorization-00.
function stringArray(v) {
  return Array.isArray(v) ? v.filter((x) => typeof x === 'string' && x.length > 0 && x.length <= 512) : [];
}

function matchesArgConstraints(constraints, args) {
  if (!isObject(constraints)) return true;
  const supplied = isObject(args) ? args : {};
  for (const [key, rule] of Object.entries(constraints)) {
    const val = Object.hasOwn(supplied, key) ? supplied[key] : undefined;
    if (isObject(rule)) {
      if (rule.required === true && (val === undefined || val === null)) return false;
      if (val === undefined || val === null) continue;
      if (Array.isArray(rule.enum) && !rule.enum.includes(val)) return false;
      if (typeof rule.prefix === 'string' && (typeof val !== 'string' || !val.startsWith(rule.prefix))) return false;
      if (typeof rule.max === 'number' && (!Number.isFinite(rule.max) || typeof val !== 'number' || !Number.isFinite(val) || val > rule.max)) return false;
      if (typeof rule.min === 'number' && (!Number.isFinite(rule.min) || typeof val !== 'number' || !Number.isFinite(val) || val < rule.min)) return false;
      if (typeof rule.maxLength === 'number' && (!Number.isFinite(rule.maxLength) || typeof val !== 'string' || val.length > rule.maxLength)) return false;
    } else if (val !== rule) {
      return false;
    }
  }
  return true;
}

export function validateAuthorizationDetails(details, {
  type = null,
  action = null,
  location = null,
  tool = null,
  datatype = null,
  args = null,
  actor = null,
} = {}) {
  const issues = [];
  const add = (code, title, detail, status = 403) => issues.push({ code, problem: problem(code, title, detail, status) });
  if (!Array.isArray(details) || details.length === 0 || details.length > MAX_LIST) {
    add('RAR_MALFORMED', 'authorization_details malformed', 'authorization_details must be a non-empty array (<= 256)', 400);
    return { ok: false, code: 'RAR_MALFORMED', matched_detail: null, issues, problems: issues.map((i) => i.problem), problem: issues[0].problem };
  }
  for (let i = 0; i < details.length; i++) {
    const item = details[i];
    if (!isObject(item) || typeof item.type !== 'string' || item.type.trim().length === 0 || item.type.length > 128) {
      add('RAR_MALFORMED', 'authorization_details entry malformed', `authorization_details[${i}].type must be a non-empty string`, 400);
      return { ok: false, code: 'RAR_MALFORMED', matched_detail: null, issues, problems: issues.map((x) => x.problem), problem: issues[0].problem };
    }
  }
  const matched = details.find((d) => {
    if (type !== null && d.type !== type) return false;
    if (d.actions !== undefined) {
      const actions = stringArray(d.actions);
      if (!Array.isArray(d.actions) || actions.length === 0) return false;
      if (action !== null && !actions.includes(action)) return false;
    }
    if (d.locations !== undefined) {
      const locs = stringArray(d.locations);
      if (!Array.isArray(d.locations) || locs.length === 0) return false;
      if (location !== null && !matchesAllowlist(locs, location, normalizeResourceKey)) return false;
    }
    if (d.tools !== undefined) {
      const tools = stringArray(d.tools);
      if (!Array.isArray(d.tools) || tools.length === 0) return false;
      if (tool !== null && !matchesAllowlist(tools, tool, (v) => (typeof v === 'string' && v.length > 0 ? v : null))) return false;
    }
    if (d.datatypes !== undefined) {
      const datatypes = stringArray(d.datatypes);
      if (!Array.isArray(d.datatypes) || datatypes.length === 0) return false;
      if (datatype !== null && !datatypes.includes(datatype)) return false;
    }
    // draft-ni-oauth-batch-authorization-delegation-01: RAR `may_act` designated actor check.
    if (d.may_act !== undefined) {
      const allowedActors = isObject(d.may_act) && typeof d.may_act.sub === 'string'
        ? [d.may_act.sub]
        : typeof d.may_act === 'string'
          ? [d.may_act]
          : Array.isArray(d.may_act)
            ? d.may_act.map((a) => (typeof a === 'string' ? a : (isObject(a) && typeof a.sub === 'string' ? a.sub : null))).filter(Boolean)
            : [];
      if (allowedActors.length === 0) return false;
      if (actor === null || !allowedActors.includes(actor)) return false;
    }
    if (!matchesArgConstraints(d.constraints, args)) return false;
    return true;
  }) || null;

  if (!matched) {
    add('RAR_ACTION_DENIED', 'Request denied by RFC 9396 authorization_details',
      'No authorization_details object permits the requested type/action/location/tool/actor/constraints.');
  }
  const ok = issues.length === 0;
  return {
    ok,
    code: ok ? null : issues[0].code,
    matched_detail: matched,
    issues,
    problems: issues.map((i) => i.problem),
    problem: ok ? null : issues[0].problem,
  };
}

function rarDetailAttenuates(child, parent) {
  if (!isObject(child) || !isObject(parent)) return false;
  if (child.type !== parent.type) return false;
  for (const field of ['actions', 'datatypes']) {
    const pArr = stringArray(parent[field]);
    const cArr = stringArray(child[field]);
    if (pArr.length > 0) {
      if (cArr.length === 0 || cArr.some((v) => !pArr.includes(v))) return false;
    }
  }
  const pTools = stringArray(parent.tools);
  const cTools = stringArray(child.tools);
  if (pTools.length > 0) {
    if (cTools.length === 0 || cTools.some((t) => !matchesAllowlist(pTools, t, (v) => v))) return false;
  }
  const pLocs = stringArray(parent.locations);
  const cLocs = stringArray(child.locations);
  if (pLocs.length > 0) {
    if (cLocs.length === 0 || cLocs.some((l) => !matchesAllowlist(pLocs, l, normalizeResourceKey))) return false;
  }
  if (isObject(parent.constraints)) {
    if (!isObject(child.constraints)) return false;
    for (const [k, pRule] of Object.entries(parent.constraints)) {
      if (!Object.hasOwn(child.constraints, k)) return false;
      const cRule = child.constraints[k];
      if (cRule === undefined) return false;
      if (isObject(pRule)) {
        if (!isObject(cRule)) return false;
        if (pRule.required === true && cRule.required !== true) return false;
        if (typeof pRule.max === 'number' && (!Number.isFinite(pRule.max) || typeof cRule.max !== 'number' || !Number.isFinite(cRule.max) || cRule.max > pRule.max)) return false;
        if (typeof pRule.min === 'number' && (!Number.isFinite(pRule.min) || typeof cRule.min !== 'number' || !Number.isFinite(cRule.min) || cRule.min < pRule.min)) return false;
        if (typeof pRule.maxLength === 'number' && (!Number.isFinite(pRule.maxLength) || typeof cRule.maxLength !== 'number' || !Number.isFinite(cRule.maxLength) || cRule.maxLength > pRule.maxLength)) return false;
        if (typeof pRule.prefix === 'string' && (typeof cRule.prefix !== 'string' || !cRule.prefix.startsWith(pRule.prefix))) return false;
        if (Array.isArray(pRule.enum) && (!Array.isArray(cRule.enum) || cRule.enum.some((v) => !pRule.enum.includes(v)))) return false;
      } else if (cRule !== pRule) {
        return false;
      }
    }
  }
  return true;
}

// Offline verification of an ordered (root -> leaf) attenuating RFC 9396 RAR delegation chain.
// v0.15.0: optional `forbidBatchTokenAtRs` (draft-ni-oauth-batch-authorization-delegation-01)
// rejects presenting an AS-targeted Batch Token directly at a Resource Server.
export function validateAttenuatedRarChain(chain, {
  trustedIssuers = [],
  maxDepth = 4,
  now = null,
  clockSkewSec = 60,
  forbidWildcard = true,
  forbidBatchTokenAtRs = false,
} = {}) {
  if (!Array.isArray(trustedIssuers) || trustedIssuers.length === 0) {
    throw new TypeError('trustedIssuers must be a non-empty array of issuer identifiers');
  }
  if (!Number.isInteger(maxDepth) || maxDepth < 1 || maxDepth > 16) throw new RangeError('maxDepth must be 1..16');
  const trusted = new Set(trustedIssuers.filter((v) => typeof v === 'string' && v.length > 0));
  const issues = [];
  const add = (code, title, detail, status = 403) => issues.push({ code, problem: problem(code, title, detail, status) });
  if (!Array.isArray(chain) || chain.length === 0) {
    add('RAR_CHAIN_MALFORMED', 'RAR delegation chain malformed', 'chain must be a non-empty array of tokens (root -> leaf)', 400);
    return { ok: false, schema: RAR_ATTENUATION_SCHEMA, code: 'RAR_CHAIN_MALFORMED', depth: 0, issues, problems: issues.map((i) => i.problem), problem: issues[0].problem };
  }
  const depth = chain.length - 1;
  if (depth > maxDepth) {
    add('RAR_CHAIN_DEPTH_EXCEEDED', 'RAR delegation chain too deep', `delegation depth ${depth} exceeds maxDepth ${maxDepth}`);
  }
  for (let i = 0; i < chain.length; i++) {
    const hop = chain[i];
    if (!isObject(hop) || typeof hop.iss !== 'string' || !Array.isArray(hop.authorization_details) || hop.authorization_details.length === 0 || hop.authorization_details.length > MAX_LIST) {
      add('RAR_CHAIN_MALFORMED', 'RAR delegation hop malformed', `hop ${i} must have iss and non-empty authorization_details`, 400);
      break;
    }
    const invalidDetailIdx = hop.authorization_details.findIndex(
      (d) => !isObject(d) || typeof d.type !== 'string' || d.type.trim().length === 0 || d.type.length > 128,
    );
    if (invalidDetailIdx !== -1) {
      add('RAR_CHAIN_MALFORMED', 'RAR delegation detail malformed', `hop ${i} authorization_details[${invalidDetailIdx}] must be an object with non-empty string type`, 400);
      break;
    }
    if (!trusted.has(hop.iss)) {
      add('RAR_CHAIN_ISSUER_UNTRUSTED', 'RAR delegation issuer untrusted', `hop ${i} issuer "${hop.iss}" is not trusted`);
    }
    const exp = hop.exp === undefined ? null : toEpochSeconds(hop.exp);
    if (hop.exp !== undefined && exp === null) {
      add('RAR_CHAIN_MALFORMED', 'RAR delegation exp malformed', `hop ${i} exp is invalid`, 400);
    }
    if (exp !== null && now !== null && nowToEpochSeconds(now) > exp + clockSkewSec) {
      add('RAR_CHAIN_EXPIRED', 'RAR delegation hop expired', `hop ${i} expired at ${new Date(exp * 1000).toISOString()}`);
    }
    if (forbidWildcard) {
      const hasWild = hop.authorization_details.some((d) =>
        stringArray(d.tools).some((t) => t === '*' || t === '/*') ||
        stringArray(d.locations).some((l) => l === '*' || l === '/*') ||
        stringArray(d.actions).some((a) => a === '*'),
      );
      if (hasWild) {
        add('RAR_WILDCARD_FORBIDDEN', 'Wildcard RAR grant forbidden', `hop ${i} contains wildcard "*" grant`);
      }
    }
    if (i > 0) {
      const parent = chain[i - 1];
      const pExp = parent.exp === undefined ? null : toEpochSeconds(parent.exp);
      if (pExp !== null && (exp === null || exp > pExp)) {
        add('RAR_CHAIN_EXPIRY_BROADENED', 'RAR delegation expiry broadened',
          exp === null
            ? `hop ${i} omits exp required by parent hop ${i - 1}`
            : `hop ${i} exp exceeds parent hop ${i - 1}`);
      }
      for (const childDetail of hop.authorization_details) {
        const covered = parent.authorization_details.some((parentDetail) => rarDetailAttenuates(childDetail, parentDetail));
        if (!covered) {
          add('RAR_CHAIN_PRIVILEGE_BROADENED', 'RAR delegation privilege broadened',
            `hop ${i} authorization_details type "${childDetail.type}" is not monotonically attenuated from hop ${i - 1}`);
        }
      }
    }
  }
  if (forbidBatchTokenAtRs && chain.length > 0) {
    const leaf = chain[chain.length - 1];
    if (isObject(leaf)) {
      const isBatch = leaf.token_use === 'batch' || (typeof leaf.aud === 'string' && leaf.aud === leaf.iss);
      if (isBatch) {
        add('RAR_BATCH_TOKEN_DIRECT_USE_FORBIDDEN', 'Batch token cannot be redeemed directly at Resource Server',
          'Exchange the Batch Token at the Authorization Server (RFC 8693) for a downscoped token before calling a Resource Server (draft-ni-oauth-batch-authorization-delegation-01).');
      }
    }
  }
  const ok = issues.length === 0;
  return {
    ok,
    schema: RAR_ATTENUATION_SCHEMA,
    code: ok ? null : issues[0].code,
    depth,
    max_depth: maxDepth,
    issues,
    problems: issues.map((i) => i.problem),
    problem: ok ? null : issues[0].problem,
  };
}

// --- v0.14.0 A1: draft-hamr-oauth-agent-delegation-05 + RFC 9421 Agent-Delegation chains ---
function linkDigest(signedLink) {
  return crypto.createHash('sha256').update(canonicalizeJson(signedLink), 'utf8').digest('hex');
}

export function signAgentDelegationLink(link, { privateKey, keyId, prevLink = null } = {}) {
  if (!isObject(link)) throw new TypeError('link must be a JSON object');
  const key = loadKey(privateKey, 'private');
  if (!key || key.asymmetricKeyType !== 'ed25519') {
    throw new TypeError('privateKey must be an Ed25519 private key');
  }
  if (typeof keyId !== 'string' || keyId.trim().length === 0 || keyId.length > 128) {
    throw new TypeError('keyId must be a non-empty string (<= 128)');
  }
  const { signature: _omit, ...unsigned } = link;
  const base = {
    schema: AGENT_DELEGATION_SCHEMA,
    ...unsigned,
    alg: 'Ed25519',
    key_id: keyId.trim(),
    ...(prevLink ? { prev_digest: linkDigest(prevLink) } : {}),
  };
  const sig = crypto.sign(null, Buffer.from(canonicalizeJson(base), 'utf8'), key).toString('base64');
  return { ...base, signature: sig };
}

export function serializeAgentDelegationHeader(links) {
  if (!Array.isArray(links) || links.length === 0 || links.length > 16) {
    throw new RangeError('links must be a non-empty array (1..16)');
  }
  return links
    .map((l) => `:${Buffer.from(canonicalizeJson(l), 'utf8').toString('base64')}:`)
    .join(', ');
}

function parseAgentDelegationHeader(headerOrLinks) {
  if (Array.isArray(headerOrLinks)) {
    if (headerOrLinks.length === 0 || headerOrLinks.length > 16) return null;
    if (!headerOrLinks.every((item) => isObject(item))) return null;
    return headerOrLinks;
  }
  if (typeof headerOrLinks !== 'string' || headerOrLinks.trim().length === 0 || headerOrLinks.length > 65536) {
    return null;
  }
  const parts = headerOrLinks.split(',').map((s) => s.trim()).filter(Boolean);
  if (parts.length === 0 || parts.length > 16) return null;
  const links = [];
  for (const part of parts) {
    if (!/^:[A-Za-z0-9+/=]+:$/.test(part)) return null;
    try {
      const parsed = JSON.parse(Buffer.from(part.slice(1, -1), 'base64').toString('utf8'));
      if (!isObject(parsed)) return null;
      links.push(parsed);
    } catch {
      return null;
    }
  }
  return links;
}

export function verifyAgentDelegationHeader(headerOrLinks, {
  trustedKeys = null,
  maxDepth = 4,
  now = Date.now(),
  clockSkewSec = 60,
  requiredScope = null,
  requiredAudience = null,
  forbidWildcard = true,
} = {}) {
  const issues = [];
  const add = (code, title, detail, status = 403) => issues.push({ code, problem: problem(code, title, detail, status) });
  if (!isObject(trustedKeys) || Object.keys(trustedKeys).length === 0) {
    throw new TypeError('trustedKeys must be a non-empty map of key_id -> Ed25519 public key');
  }
  if (!Number.isInteger(maxDepth) || maxDepth < 1 || maxDepth > 16) throw new RangeError('maxDepth must be 1..16');

  const links = parseAgentDelegationHeader(headerOrLinks);
  if (!links) {
    add('DELEGATION_HEADER_MALFORMED', 'Agent-Delegation header malformed', 'Header must be an RFC 9651 byte-sequence list of signed links.', 400);
    return { ok: false, schema: AGENT_DELEGATION_SCHEMA, code: 'DELEGATION_HEADER_MALFORMED', depth: 0, issues, problems: issues.map((i) => i.problem), problem: issues[0].problem };
  }
  const depth = links.length - 1;
  if (depth > maxDepth) {
    add('DELEGATION_DEPTH_EXCEEDED', 'Agent-Delegation chain too deep', `depth ${depth} exceeds maxDepth ${maxDepth}`);
  }
  const nowSec = nowToEpochSeconds(now);
  const seenSubs = new Set();
  for (let i = 0; i < links.length; i++) {
    const link = links[i];
    if (!isObject(link) || link.schema !== AGENT_DELEGATION_SCHEMA || typeof link.key_id !== 'string' || typeof link.signature !== 'string') {
      add('DELEGATION_LINK_MALFORMED', 'Agent-Delegation link malformed', `link ${i} missing schema/key_id/signature`, 400);
      break;
    }
    if (i === 0 && link.prev_digest !== undefined && link.prev_digest !== null) {
      add('DELEGATION_ROOT_TRUNCATED', 'Agent-Delegation root link is truncated', 'link 0 carries prev_digest; a non-root child link cannot stand as the root of a chain');
    }
    if (typeof link.sub === 'string' && link.sub.trim().length > 0) {
      const subKey = link.sub.trim();
      if (seenSubs.has(subKey)) {
        add('DELEGATION_LOOP_DETECTED', 'Agent-Delegation subject loop detected', `link ${i} repeats subject "${subKey}"`);
      } else {
        seenSubs.add(subKey);
      }
    }
    const pubRaw = Object.hasOwn(trustedKeys, link.key_id) ? trustedKeys[link.key_id] : null;
    let pub = null;
    try { pub = pubRaw ? loadKey(pubRaw, 'public') : null; } catch { pub = null; }
    if (!pub) {
      add('DELEGATION_KEY_UNTRUSTED', 'Agent-Delegation signing key untrusted', `link ${i} key_id "${link.key_id}" is not in trustedKeys`);
    } else {
      const { signature, ...unsigned } = link;
      let valid = false;
      try {
        valid = crypto.verify(null, Buffer.from(canonicalizeJson(unsigned), 'utf8'), pub, Buffer.from(signature, 'base64'));
      } catch { valid = false; }
      if (!valid) {
        add('DELEGATION_SIGNATURE_INVALID', 'Agent-Delegation link signature invalid', `link ${i} Ed25519 signature failed verification`);
      }
    }
    const exp = toEpochSeconds(link.exp);
    if (exp === null) {
      add('DELEGATION_LINK_MALFORMED', 'Agent-Delegation link missing exp', `link ${i} requires exp`, 400);
    } else if (nowSec > exp + clockSkewSec) {
      add('DELEGATION_EXPIRED', 'Agent-Delegation link expired', `link ${i} expired at ${new Date(exp * 1000).toISOString()}`);
    }
    for (const timeField of ['iat', 'nbf']) {
      if (link[timeField] !== undefined) {
        const ts = toEpochSeconds(link[timeField]);
        if (ts === null) {
          add('DELEGATION_LINK_MALFORMED', `Agent-Delegation link invalid ${timeField}`, `link ${i} ${timeField} is invalid`, 400);
        } else if (ts > nowSec + clockSkewSec) {
          add('DELEGATION_NOT_YET_VALID', `Agent-Delegation link ${timeField} is in the future`, `link ${i} ${timeField} exceeds current time`);
        }
      }
    }
    if (link.max_uses !== undefined && (!Number.isSafeInteger(link.max_uses) || link.max_uses < 1)) {
      add('DELEGATION_LINK_MALFORMED', 'Agent-Delegation link invalid max_uses', `link ${i} max_uses must be a positive integer`, 400);
    }
    const scopes = scopeSet(link);
    if (forbidWildcard && (scopes.has('*') || audList(link).includes('*'))) {
      add('DELEGATION_WILDCARD_FORBIDDEN', 'Wildcard scope/audience forbidden in Agent-Delegation', `link ${i} uses wildcard "*"`);
    }
    if (i > 0) {
      const prev = links[i - 1];
      if (link.prev_digest !== linkDigest(prev)) {
        add('DELEGATION_CHAIN_BROKEN', 'Agent-Delegation cryptographic chain broken', `link ${i} prev_digest does not match link ${i - 1}`);
      }
      const prevScopes = scopeSet(prev);
      for (const s of scopes) {
        if (!prevScopes.has(s)) {
          add('DELEGATION_SCOPE_BROADENED', 'Agent-Delegation scope broadened', `link ${i} scope "${s}" not granted by link ${i - 1}`);
        }
      }
      const prevAudNorm = new Set(audList(prev).map((a) => normalizeResourceKey(a) ?? a));
      for (const a of audList(link)) {
        const normA = normalizeResourceKey(a) ?? a;
        if (!prevAudNorm.has(normA)) {
          add('DELEGATION_AUDIENCE_BROADENED', 'Agent-Delegation audience broadened', `link ${i} audience "${a}" not granted by link ${i - 1}`);
        }
      }
      const prevExp = toEpochSeconds(prev.exp);
      if (prevExp !== null && exp !== null && exp > prevExp) {
        add('DELEGATION_EXPIRY_BROADENED', 'Agent-Delegation expiry broadened', `link ${i} exp outlives link ${i - 1}`);
      }
      if (prev.max_uses !== undefined) {
        if (!Number.isSafeInteger(link.max_uses) || link.max_uses > prev.max_uses) {
          add('DELEGATION_QUOTA_BROADENED', 'Agent-Delegation max_uses broadened', `link ${i} max_uses omits or exceeds link ${i - 1}`);
        }
      }
    }
  }
  const leaf = links[links.length - 1];
  if (issues.length === 0 && leaf) {
    if (requiredScope !== null && !scopeSet(leaf).has(requiredScope)) {
      add('DELEGATION_SCOPE_MISSING', 'Required scope missing from leaf Agent-Delegation link', `leaf link lacks scope "${requiredScope}"`);
    }
    if (requiredAudience !== null) {
      const wanted = normalizeResourceKey(requiredAudience);
      if (!audList(leaf).some((a) => normalizeResourceKey(a) === wanted)) {
        add('DELEGATION_AUDIENCE_MISSING', 'Required audience missing from leaf Agent-Delegation link', `leaf link lacks audience "${requiredAudience}"`);
      }
    }
  }
  const ok = issues.length === 0;
  return {
    ok,
    schema: AGENT_DELEGATION_SCHEMA,
    code: ok ? null : issues[0].code,
    depth,
    leaf_scopes: leaf ? [...scopeSet(leaf)] : [],
    leaf_aud: leaf ? audList(leaf) : [],
    issues,
    problems: issues.map((i) => i.problem),
    problem: ok ? null : issues[0].problem,
  };
}

// --- v0.14.0 A1: CapFlow deterministic capability mediation & Integrity x Confidentiality lattice ---
// Reference: CapFlow (doi:10.21203/rs.3.rs-12218826/v1) & AGENTGUARD (arXiv:2612.36688).
const INTEGRITY_RANK = Object.freeze({ untrusted: 0, validated: 1, trusted: 2 });
const CONFIDENTIALITY_RANK = Object.freeze({ public: 0, internal: 1, confidential: 2, restricted: 3 });

const INTEGRITY_NAMES = Object.freeze(['untrusted', 'validated', 'trusted']);
const CONFIDENTIALITY_NAMES = Object.freeze(['public', 'internal', 'confidential', 'restricted']);

export function createCapabilitySession({
  sessionId = 'default',
  capabilities = [],
  maxInvocations = 64,
  expiresAt = null,
  now = () => Date.now(),
  forbidWildcard = true,
  initialIntegrity = 'trusted',
  initialConfidentiality = 'public',
  // v0.15.0 opt-in revocation closure & FSM protocol gate hooks
  authorityEpoch = null,
  authorityEpochRegistry = null,
  protocolGate = null,
} = {}) {
  if (!Array.isArray(capabilities) || capabilities.length === 0 || capabilities.length > MAX_LIST) {
    throw new RangeError('capabilities must be a non-empty array (<= 256)');
  }
  if (!Number.isSafeInteger(maxInvocations) || maxInvocations < 1 || maxInvocations > 100_000) {
    throw new RangeError('maxInvocations must be 1..100000');
  }
  if (typeof now !== 'function') throw new TypeError('now must be a function');
  if (!Object.hasOwn(INTEGRITY_RANK, initialIntegrity)) throw new RangeError(`invalid initialIntegrity: ${initialIntegrity}`);
  if (!Object.hasOwn(CONFIDENTIALITY_RANK, initialConfidentiality)) throw new RangeError(`invalid initialConfidentiality: ${initialConfidentiality}`);
  if (authorityEpoch !== null && (typeof authorityEpoch !== 'string' || authorityEpoch.trim().length === 0 || authorityEpoch.length > 128)) {
    throw new TypeError('authorityEpoch must be null or a non-empty string (<= 128)');
  }
  if (authorityEpochRegistry !== null && (typeof authorityEpochRegistry !== 'object' || typeof authorityEpochRegistry.isEpochActive !== 'function')) {
    throw new TypeError('authorityEpochRegistry must be null or created by createAuthorityEpochRegistry()');
  }
  if (protocolGate !== null && (typeof protocolGate !== 'object' || typeof protocolGate.evaluate !== 'function')) {
    throw new TypeError('protocolGate must be null or created by createProtocolGate()');
  }
  const expSec = expiresAt === null ? null : toEpochSeconds(expiresAt);
  if (expiresAt !== null && expSec === null) throw new TypeError('expiresAt must be epoch seconds/ms or ISO-8601');

  const compiled = capabilities.map((cap, idx) => {
    if (!isObject(cap)) throw new TypeError(`capability[${idx}] must be an object`);
    const tools = stringArray(cap.tools ?? (cap.tool ? [cap.tool] : []));
    const methods = stringArray(cap.methods ?? (cap.method ? [cap.method] : ['GET', 'HEAD'])).map((m) => m.toUpperCase());
    const pathPrefixes = stringArray(cap.pathPrefixes ?? cap.path_prefixes ?? []);
    const allowedHosts = stringArray(cap.allowedHosts ?? cap.allowed_hosts ?? []).map((h) => h.toLowerCase());
    if (forbidWildcard && (tools.includes('*') || pathPrefixes.includes('*') || allowedHosts.includes('*'))) {
      throw new RangeError(`capability[${idx}] contains forbidden wildcard "*"`);
    }
    const minIntegrity = cap.minIntegrity ?? cap.min_integrity ?? 'untrusted';
    const maxConfidentiality = cap.maxConfidentiality ?? cap.max_confidentiality ?? 'restricted';
    if (!Object.hasOwn(INTEGRITY_RANK, minIntegrity)) throw new RangeError(`invalid minIntegrity: ${minIntegrity}`);
    if (!Object.hasOwn(CONFIDENTIALITY_RANK, maxConfidentiality)) throw new RangeError(`invalid maxConfidentiality: ${maxConfidentiality}`);
    const maxCalls = cap.maxCalls ?? cap.max_calls ?? maxInvocations;
    if (!Number.isSafeInteger(maxCalls) || maxCalls < 1) throw new RangeError(`invalid maxCalls on capability[${idx}]`);
    return {
      id: typeof cap.id === 'string' && cap.id ? cap.id : `cap-${idx}`,
      tools,
      methods: new Set(methods),
      pathPrefixes,
      allowedHosts: new Set(allowedHosts),
      constraints: isObject(cap.constraints) ? cap.constraints : null,
      minIntegrity,
      maxConfidentiality,
      maxCalls,
      used: 0,
    };
  });

  let totalUsed = 0;
  let sessionIntegrityRank = INTEGRITY_RANK[initialIntegrity];
  let sessionConfidentialityRank = CONFIDENTIALITY_RANK[initialConfidentiality];
  let killed = false;
  let killReason = null;
  let killedAt = null;

  // v0.15.0: Instant local kill switch (microsoft/agent-governance-toolkit pattern).
  function kill(reason = 'session_killed') {
    if (!killed) {
      killed = true;
      killReason = typeof reason === 'string' && reason.trim() ? reason.trim().slice(0, 256) : 'session_killed';
      killedAt = new Date(nowToEpochSeconds(now()) * 1000).toISOString();
    }
    return { killed: true, reason: killReason, killed_at: killedAt };
  }

  function isKilled() {
    return killed;
  }

  // Host-side monotonic taint latching: once lower-integrity or higher-confidentiality
  // data enters the session, subsequent calls cannot claim cleaner labels.
  function recordTaint({ inputIntegrity = null, dataConfidentiality = null } = {}) {
    if (inputIntegrity !== null && inputIntegrity !== undefined) {
      if (!Object.hasOwn(INTEGRITY_RANK, inputIntegrity)) {
        throw new RangeError(`unknown inputIntegrity: ${inputIntegrity}`);
      }
      sessionIntegrityRank = Math.min(sessionIntegrityRank, INTEGRITY_RANK[inputIntegrity]);
    }
    if (dataConfidentiality !== null && dataConfidentiality !== undefined) {
      if (!Object.hasOwn(CONFIDENTIALITY_RANK, dataConfidentiality)) {
        throw new RangeError(`unknown dataConfidentiality: ${dataConfidentiality}`);
      }
      sessionConfidentialityRank = Math.max(sessionConfidentialityRank, CONFIDENTIALITY_RANK[dataConfidentiality]);
    }
    return {
      current_integrity: INTEGRITY_NAMES[sessionIntegrityRank],
      current_confidentiality: CONFIDENTIALITY_NAMES[sessionConfidentialityRank],
    };
  }

  function evaluate({
    tool = null,
    method = 'GET',
    path: reqPath = '/',
    host = null,
    args = null,
    inputIntegrity = null,
    dataConfidentiality = null,
    at = null,
  } = {}) {
    if (inputIntegrity !== null && inputIntegrity !== undefined && !Object.hasOwn(INTEGRITY_RANK, inputIntegrity)) {
      throw new RangeError(`unknown inputIntegrity: ${inputIntegrity}`);
    }
    if (dataConfidentiality !== null && dataConfidentiality !== undefined && !Object.hasOwn(CONFIDENTIALITY_RANK, dataConfidentiality)) {
      throw new RangeError(`unknown dataConfidentiality: ${dataConfidentiality}`);
    }
    if (killed) {
      const p = problem('CAPABILITY_SESSION_KILLED', 'Capability session killed',
        `Session "${sessionId}" was terminated (${killReason}).`, 403);
      return { ok: false, schema: CAPABILITY_SESSION_SCHEMA, code: p.error_code, remaining_calls: 0, capability_id: null, problem: p };
    }
    const nowSec = nowToEpochSeconds(at ?? now());
    if (authorityEpoch !== null && authorityEpochRegistry !== null) {
      const epochCheck = authorityEpochRegistry.isEpochActive(authorityEpoch, { at: nowSec });
      if (!epochCheck.active) {
        const p = problem('CAPABILITY_EPOCH_REVOKED', 'Authority epoch inactive or revoked',
          `Authority epoch "${authorityEpoch}" is not active (${epochCheck.reason}).`, 403);
        return { ok: false, schema: CAPABILITY_SESSION_SCHEMA, code: p.error_code, remaining_calls: 0, capability_id: null, problem: p };
      }
    }
    const effIntegrityRank = inputIntegrity !== null && inputIntegrity !== undefined
      ? Math.min(sessionIntegrityRank, INTEGRITY_RANK[inputIntegrity])
      : sessionIntegrityRank;
    const effConfidentialityRank = dataConfidentiality !== null && dataConfidentiality !== undefined
      ? Math.max(sessionConfidentialityRank, CONFIDENTIALITY_RANK[dataConfidentiality])
      : sessionConfidentialityRank;
    const effIntegrity = INTEGRITY_NAMES[effIntegrityRank];
    const effConfidentiality = CONFIDENTIALITY_NAMES[effConfidentialityRank];

    if (expSec !== null && nowSec > expSec) {
      const p = problem('CAPABILITY_SESSION_EXPIRED', 'Capability session expired',
        `Session "${sessionId}" expired at ${new Date(expSec * 1000).toISOString()}.`, 403);
      return { ok: false, schema: CAPABILITY_SESSION_SCHEMA, code: p.error_code, remaining_calls: 0, capability_id: null, problem: p };
    }
    if (totalUsed >= maxInvocations) {
      const p = createProblemDetails({
        status: 429,
        errorCode: 'CAPABILITY_QUOTA_EXCEEDED',
        title: 'Capability session invocation quota exhausted',
        detail: `Session "${sessionId}" reached maxInvocations (${maxInvocations}).`,
        exitCode: EXIT_CODES.TEMPFAIL,
        retryable: false,
      });
      return { ok: false, schema: CAPABILITY_SESSION_SCHEMA, code: p.error_code, remaining_calls: 0, capability_id: null, problem: p };
    }
    const upperMethod = String(method).toUpperCase();
    const normHost = typeof host === 'string' ? host.toLowerCase() : null;
    const matchPath = (p, prefix) => (prefix.endsWith('/') ? p.startsWith(prefix) : p === prefix || p.startsWith(`${prefix}/`));

    const candidate = compiled.find((cap) => {
      if (cap.methods.size > 0 && !cap.methods.has(upperMethod)) return false;
      if (cap.tools.length > 0 && (tool === null || !matchesAllowlist(cap.tools, tool, (v) => v))) return false;
      if (cap.pathPrefixes.length > 0 && !cap.pathPrefixes.some((pf) => matchPath(reqPath, pf))) return false;
      if (cap.allowedHosts.size > 0 && (normHost === null || !cap.allowedHosts.has(normHost))) return false;
      if (!matchesArgConstraints(cap.constraints, args)) return false;
      return true;
    });

    if (!candidate) {
      const p = problem('CAPABILITY_DENIED', 'Request denied by out-of-band capability session',
        `No session capability permits ${upperMethod} ${String(reqPath).slice(0, 128)}${tool ? ` (tool=${tool})` : ''}.`, 403);
      return { ok: false, schema: CAPABILITY_SESSION_SCHEMA, code: p.error_code, remaining_calls: maxInvocations - totalUsed, capability_id: null, problem: p };
    }
    if (candidate.used >= candidate.maxCalls) {
      const p = createProblemDetails({
        status: 429,
        errorCode: 'CAPABILITY_RULE_QUOTA_EXCEEDED',
        title: 'Capability rule quota exhausted',
        detail: `Capability "${candidate.id}" reached maxCalls (${candidate.maxCalls}).`,
        exitCode: EXIT_CODES.TEMPFAIL,
        retryable: false,
      });
      return { ok: false, schema: CAPABILITY_SESSION_SCHEMA, code: p.error_code, remaining_calls: 0, capability_id: candidate.id, problem: p };
    }
    if (effIntegrityRank < INTEGRITY_RANK[candidate.minIntegrity]) {
      const p = problem('CAPABILITY_INTEGRITY_VIOLATION', 'Integrity lattice violation',
        `Input integrity "${effIntegrity}" is below sink requirement "${candidate.minIntegrity}" for capability "${candidate.id}".`, 403);
      return { ok: false, schema: CAPABILITY_SESSION_SCHEMA, code: p.error_code, remaining_calls: candidate.maxCalls - candidate.used, capability_id: candidate.id, problem: p };
    }
    if (effConfidentialityRank > CONFIDENTIALITY_RANK[candidate.maxConfidentiality]) {
      const p = problem('CAPABILITY_CONFIDENTIALITY_VIOLATION', 'Confidentiality lattice violation',
        `Data confidentiality "${effConfidentiality}" exceeds sink ceiling "${candidate.maxConfidentiality}" for capability "${candidate.id}".`, 403);
      return { ok: false, schema: CAPABILITY_SESSION_SCHEMA, code: p.error_code, remaining_calls: candidate.maxCalls - candidate.used, capability_id: candidate.id, problem: p };
    }
    if (protocolGate !== null) {
      const actionKey = tool ?? `${upperMethod} ${reqPath}`;
      const gateRes = protocolGate.evaluate(actionKey, {
        tool,
        method: upperMethod,
        path: reqPath,
        host: normHost,
        args,
        capabilityId: candidate.id,
      });
      if (!gateRes.ok) {
        return {
          ok: false,
          schema: CAPABILITY_SESSION_SCHEMA,
          code: gateRes.code,
          remaining_calls: Math.min(maxInvocations - totalUsed, candidate.maxCalls - candidate.used),
          capability_id: candidate.id,
          problem: gateRes.problem,
        };
      }
    }

    candidate.used += 1;
    totalUsed += 1;
    return {
      ok: true,
      schema: CAPABILITY_SESSION_SCHEMA,
      code: null,
      capability_id: candidate.id,
      remaining_calls: Math.min(maxInvocations - totalUsed, candidate.maxCalls - candidate.used),
      problem: null,
    };
  }

  function stats() {
    return {
      schema: CAPABILITY_SESSION_SCHEMA,
      session_id: sessionId,
      total_used: totalUsed,
      max_invocations: maxInvocations,
      remaining_total: maxInvocations - totalUsed,
      current_integrity: INTEGRITY_NAMES[sessionIntegrityRank],
      current_confidentiality: CONFIDENTIALITY_NAMES[sessionConfidentialityRank],
      killed,
      ...(killReason !== null ? { kill_reason: killReason, killed_at: killedAt } : {}),
      ...(authorityEpoch !== null ? { authority_epoch: authorityEpoch } : {}),
      ...(protocolGate !== null && typeof protocolGate.state === 'function' ? { protocol_state: protocolGate.state() } : {}),
      capabilities: compiled.map((c) => ({ id: c.id, used: c.used, max_calls: c.maxCalls })),
    };
  }

  return Object.freeze({ evaluate, recordTaint, kill, isKilled, stats });
}

// --- v0.15.0: Authority-Epoch Revocation Closure Registry ---
// Reference: draft-watts-oauth-agent-revocation-closure-04.
// Models authority epochs + descendant cascades and reports an honest 3-value
// closure state (CLOSED | PARTIAL | UNKNOWN) with optional Ed25519 receipt signing.
export const REVOCATION_CLOSURE_SCHEMA = 'agent-cli-kit/revocation-closure/v1';

export function createAuthorityEpochRegistry({
  now = () => Date.now(),
  privateKey = null,
  keyId = null,
} = {}) {
  if (typeof now !== 'function') throw new TypeError('now must be a function');
  const signingKey = privateKey ? loadKey(privateKey, 'private') : null;
  if (signingKey && signingKey.asymmetricKeyType !== 'ed25519') {
    throw new TypeError('privateKey must be an Ed25519 private key');
  }
  const epochs = new Map();
  const receipts = new Map();

  function registerEpoch({
    epochId,
    subject = 'agent',
    parentEpochId = null,
    resourceServers = [],
    ttlSec = 3600,
  } = {}) {
    if (typeof epochId !== 'string' || epochId.trim().length === 0 || epochId.length > 128) {
      throw new TypeError('epochId must be a non-empty string (<= 128)');
    }
    const id = epochId.trim();
    if (epochs.has(id)) throw new RangeError(`authority epoch "${id}" already exists`);
    if (parentEpochId !== null && !epochs.has(parentEpochId)) {
      throw new RangeError(`parentEpochId "${parentEpochId}" is not registered`);
    }
    if (!Number.isSafeInteger(ttlSec) || ttlSec < 1 || ttlSec > 30 * 86400) {
      throw new RangeError('ttlSec must be an integer in 1..2592000');
    }
    if (!Array.isArray(resourceServers) || resourceServers.length > 64) {
      throw new TypeError('resourceServers must be an array (<= 64)');
    }
    const servers = resourceServers.map((rs, idx) => {
      if (typeof rs === 'string' && rs.trim()) return { id: rs.trim().slice(0, 128) };
      if (isObject(rs) && typeof rs.id === 'string' && rs.id.trim()) {
        return { id: rs.id.trim().slice(0, 128) };
      }
      throw new TypeError(`resourceServers[${idx}] must be a non-empty string or { id }`);
    });
    const createdSec = nowToEpochSeconds(now());
    const rec = {
      epoch_id: id,
      subject: typeof subject === 'string' && subject.trim() ? subject.trim().slice(0, 128) : 'agent',
      parent_epoch_id: parentEpochId,
      children: new Set(),
      resource_servers: servers,
      created_at_sec: createdSec,
      expires_at_sec: createdSec + ttlSec,
      revoked: false,
      revoked_reason: null,
      revoked_at: null,
    };
    epochs.set(id, rec);
    if (parentEpochId !== null) epochs.get(parentEpochId).children.add(id);
    return {
      epoch_id: rec.epoch_id,
      parent_epoch_id: rec.parent_epoch_id,
      expires_at: new Date(rec.expires_at_sec * 1000).toISOString(),
      resource_servers: servers.map((s) => s.id),
    };
  }

  function collectDescendants(rootId) {
    const visited = [];
    const stack = [rootId];
    const seen = new Set();
    while (stack.length > 0) {
      const cur = stack.pop();
      if (seen.has(cur) || !epochs.has(cur)) continue;
      seen.add(cur);
      visited.push(cur);
      for (const child of epochs.get(cur).children) stack.push(child);
    }
    return visited;
  }

  function revokeEpoch(epochId, {
    reason = 'revoked',
    serverAcknowledgements = null,
    cascade = true,
  } = {}) {
    if (typeof epochId !== 'string' || !epochs.has(epochId)) {
      throw new RangeError(`unknown authority epoch: ${epochId}`);
    }
    const revokedIds = cascade ? collectDescendants(epochId) : [epochId];
    const revokedAtIso = new Date(nowToEpochSeconds(now()) * 1000).toISOString();
    const normReason = typeof reason === 'string' && reason.trim() ? reason.trim().slice(0, 256) : 'revoked';

    const serverMap = new Map();
    for (const id of revokedIds) {
      const rec = epochs.get(id);
      rec.revoked = true;
      rec.revoked_reason = normReason;
      rec.revoked_at = revokedAtIso;
      for (const rs of rec.resource_servers) serverMap.set(rs.id, rs);
    }

    const ackMap = new Map();
    if (Array.isArray(serverAcknowledgements)) {
      for (const ack of serverAcknowledgements) {
        if (!isObject(ack) || typeof ack.id !== 'string') continue;
        ackMap.set(ack.id, ack);
      }
    } else if (isObject(serverAcknowledgements)) {
      for (const [k, v] of Object.entries(serverAcknowledgements)) {
        ackMap.set(k, isObject(v) ? { id: k, ...v } : { id: k, acked: Boolean(v) });
      }
    }

    const serverStatuses = [];
    let ackedCount = 0;
    let failedCount = 0;
    let unknownCount = 0;
    for (const rsId of serverMap.keys()) {
      const ack = ackMap.get(rsId);
      let state = 'unknown';
      if (ack) {
        if (ack.acked === true || ack.status === 'closed' || ack.status === 'acked') {
          state = 'closed';
          ackedCount += 1;
        } else if (ack.acked === false || ack.status === 'failed' || ack.status === 'rejected') {
          state = 'failed';
          failedCount += 1;
        } else {
          unknownCount += 1;
        }
      } else {
        unknownCount += 1;
      }
      serverStatuses.push({ id: rsId, status: state });
    }

    let status;
    let scope;
    let remoteRsVerified;
    if (serverStatuses.length === 0) {
      status = 'CLOSED';
      scope = 'local_registry_only';
      remoteRsVerified = false;
    } else if (ackedCount === serverStatuses.length) {
      status = 'CLOSED';
      scope = 'all_declared_resource_servers';
      remoteRsVerified = true;
    } else if (ackedCount > 0 || failedCount > 0) {
      status = 'PARTIAL';
      scope = 'partial_resource_servers';
      remoteRsVerified = false;
    } else {
      status = 'UNKNOWN';
      scope = 'unacknowledged_resource_servers';
      remoteRsVerified = false;
    }

    let receipt = {
      schema: REVOCATION_CLOSURE_SCHEMA,
      epoch_id: epochId,
      revoked_epochs: revokedIds,
      status,
      reason: normReason,
      revoked_at: revokedAtIso,
      scope,
      remote_rs_verified: remoteRsVerified,
      servers: serverStatuses,
    };
    if (signingKey) {
      const unsigned = { ...receipt, alg: 'Ed25519', ...(keyId ? { key_id: keyId } : {}) };
      const sig = crypto.sign(null, Buffer.from(canonicalizeJson(unsigned), 'utf8'), signingKey).toString('base64');
      receipt = { ...unsigned, signature: sig };
    }
    receipts.set(epochId, receipt);
    return receipt;
  }

  function isEpochActive(epochId, { at = null } = {}) {
    if (typeof epochId !== 'string' || !epochs.has(epochId)) {
      return { active: false, reason: 'unknown_epoch', epoch_id: epochId ?? null };
    }
    const nowSec = nowToEpochSeconds(at ?? now());
    let cur = epochs.get(epochId);
    const seen = new Set();
    while (cur && !seen.has(cur.epoch_id)) {
      seen.add(cur.epoch_id);
      if (cur.revoked) {
        return { active: false, reason: cur.epoch_id === epochId ? 'revoked' : 'ancestor_revoked', epoch_id: epochId, revoked_epoch_id: cur.epoch_id };
      }
      if (nowSec > cur.expires_at_sec) {
        return { active: false, reason: cur.epoch_id === epochId ? 'expired' : 'ancestor_expired', epoch_id: epochId };
      }
      cur = cur.parent_epoch_id ? epochs.get(cur.parent_epoch_id) : null;
    }
    return { active: true, reason: 'active', epoch_id: epochId };
  }

  function getReceipt(epochId) {
    return receipts.get(epochId) ?? null;
  }

  function stats() {
    let activeCount = 0;
    let revokedCount = 0;
    for (const id of epochs.keys()) {
      if (epochs.get(id).revoked) revokedCount += 1;
      else if (isEpochActive(id).active) activeCount += 1;
    }
    return {
      schema: REVOCATION_CLOSURE_SCHEMA,
      total_epochs: epochs.size,
      active_epochs: activeCount,
      revoked_epochs: revokedCount,
      receipts_issued: receipts.size,
    };
  }

  return Object.freeze({ registerEpoch, revokeEpoch, isEpochActive, getReceipt, stats });
}

export function verifyRevocationClosureReceipt(receipt, publicKey) {
  if (!isObject(receipt) || receipt.schema !== REVOCATION_CLOSURE_SCHEMA) {
    return { ok: false, code: 'REVOCATION_RECEIPT_SCHEMA_INVALID' };
  }
  if (!['CLOSED', 'PARTIAL', 'UNKNOWN'].includes(receipt.status)) {
    return { ok: false, code: 'REVOCATION_RECEIPT_STATUS_INVALID' };
  }
  if (typeof receipt.signature !== 'string' || receipt.signature.length === 0) {
    return { ok: false, code: 'REVOCATION_RECEIPT_UNSIGNED' };
  }
  const key = loadKey(publicKey, 'public');
  if (!key || key.asymmetricKeyType !== 'ed25519') {
    return { ok: false, code: 'REVOCATION_RECEIPT_KEY_INVALID' };
  }
  const { signature, ...unsigned } = receipt;
  let valid = false;
  try {
    valid = crypto.verify(
      null,
      Buffer.from(canonicalizeJson(unsigned), 'utf8'),
      key,
      Buffer.from(signature, 'base64'),
    );
  } catch {
    valid = false;
  }
  return {
    ok: valid,
    code: valid ? null : 'REVOCATION_RECEIPT_SIGNATURE_INVALID',
    status: receipt.status,
    epoch_id: receipt.epoch_id,
    revoked_epochs: Array.isArray(receipt.revoked_epochs) ? receipt.revoked_epochs : [],
  };
}

// --- v0.15.0: ProtoGuard deterministic FSM protocol gate ---
// Reference: "ProtoGuard: Deterministic Protocol Enforcement for Agentic
// Systems" (arXiv:2612.48936). Enforces pre-delivery state transitions cleanly
// in pure JS; any out-of-order or terminal-state action fails closed.
export const PROTOCOL_GATE_SCHEMA = 'agent-cli-kit/protocol-gate/v1';

export function createProtocolGate({
  id = 'default',
  states,
  initial,
  transitions,
  terminal = [],
  maxHistory = 256,
} = {}) {
  if (!Array.isArray(states) || states.length === 0 || states.length > 256) {
    throw new RangeError('states must be a non-empty array (<= 256)');
  }
  const stateSet = new Set();
  for (const s of states) {
    if (typeof s !== 'string' || s.trim().length === 0) throw new TypeError('each state must be a non-empty string');
    stateSet.add(s);
  }
  if (typeof initial !== 'string' || !stateSet.has(initial)) {
    throw new RangeError('initial state must be a member of states');
  }
  const terminalSet = new Set();
  for (const t of terminal) {
    if (!stateSet.has(t)) throw new RangeError(`terminal state "${t}" must be a member of states`);
    terminalSet.add(t);
  }
  if (!Array.isArray(transitions) || transitions.length === 0 || transitions.length > 1024) {
    throw new RangeError('transitions must be a non-empty array (<= 1024)');
  }
  const compiled = transitions.map((tr, idx) => {
    if (!isObject(tr)) throw new TypeError(`transitions[${idx}] must be an object`);
    const fromList = Array.isArray(tr.from) ? tr.from : [tr.from];
    for (const f of fromList) {
      if (typeof f !== 'string' || !stateSet.has(f)) throw new RangeError(`transitions[${idx}].from "${f}" is not in states`);
    }
    if (typeof tr.to !== 'string' || !stateSet.has(tr.to)) {
      throw new RangeError(`transitions[${idx}].to "${tr.to}" is not in states`);
    }
    if (typeof tr.action !== 'string' || tr.action.trim().length === 0) {
      throw new TypeError(`transitions[${idx}].action must be a non-empty string`);
    }
    if (tr.when !== undefined && tr.when !== null && typeof tr.when !== 'function') {
      throw new TypeError(`transitions[${idx}].when must be a function when provided`);
    }
    return { from: new Set(fromList), action: tr.action, to: tr.to, when: tr.when ?? null };
  });

  let current = initial;
  const log = [];

  function findTransition(action, context) {
    let matchedRule = null;
    let guardFailed = false;
    for (const rule of compiled) {
      if (!rule.from.has(current) || rule.action !== action) continue;
      if (rule.when) {
        let ok = false;
        try { ok = Boolean(rule.when(context)); } catch { ok = false; }
        if (!ok) {
          guardFailed = true;
          continue;
        }
      }
      matchedRule = rule;
      break;
    }
    return { matchedRule, guardFailed };
  }

  function evaluate(action, context = {}, { commit = true } = {}) {
    if (typeof action !== 'string' || action.trim().length === 0) {
      const p = problem('PROTOCOL_ACTION_INVALID', 'Invalid protocol action',
        'Action name must be a non-empty string.', 400);
      return { ok: false, schema: PROTOCOL_GATE_SCHEMA, code: p.error_code, from_state: current, to_state: null, action: null, terminal: terminalSet.has(current), problem: p };
    }
    if (terminalSet.has(current)) {
      const p = problem('PROTOCOL_TERMINAL_STATE', 'Protocol gate is in terminal state',
        `Gate "${id}" reached terminal state "${current}"; action "${action}" is forbidden.`, 403);
      return { ok: false, schema: PROTOCOL_GATE_SCHEMA, code: p.error_code, from_state: current, to_state: null, action, terminal: true, problem: p };
    }
    const { matchedRule, guardFailed } = findTransition(action, context);
    if (!matchedRule) {
      const code = guardFailed ? 'PROTOCOL_GUARD_FAILED' : 'PROTOCOL_TRANSITION_DENIED';
      const detail = guardFailed
        ? `Guard predicate rejected action "${action}" from state "${current}" in gate "${id}".`
        : `No transition permits action "${action}" from state "${current}" in gate "${id}".`;
      const p = problem(code, 'Protocol state transition denied', detail, 403);
      return { ok: false, schema: PROTOCOL_GATE_SCHEMA, code, from_state: current, to_state: null, action, terminal: false, problem: p };
    }
    const fromState = current;
    const toState = matchedRule.to;
    if (commit) {
      current = toState;
      if (log.length >= maxHistory) log.shift();
      log.push({ seq: log.length + 1, from: fromState, action, to: toState });
    }
    return {
      ok: true,
      schema: PROTOCOL_GATE_SCHEMA,
      code: null,
      from_state: fromState,
      to_state: toState,
      action,
      terminal: terminalSet.has(toState),
      problem: null,
    };
  }

  return Object.freeze({
    id: String(id).slice(0, 64),
    state: () => current,
    isTerminal: () => terminalSet.has(current),
    canTransition: (action, context = {}) => evaluate(action, context, { commit: false }).ok,
    evaluate,
    history: () => log.map((e) => ({ ...e })),
    reset() {
      current = initial;
      log.length = 0;
    },
  });
}

const AUTHORITY_FIELD_NAMES = new Set([
  'passport', 'task_passport', 'x_agent_passport', 'delegation', 'agent_delegation',
  'x_agent_delegation', 'authorization', 'proxy_authorization', 'authorization_details',
  'capabilities', 'capability_token', 'tool_calls', 'exec', 'bearer', 'token',
  'x_agent_integrity', 'x_agent_confidentiality',
]);
const PROTO_POLLUTION_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

// CapFlow mechanism 3: inter-agent message quarantining strips execution authority
// fields across agent boundaries and stamps the message integrity as "untrusted".
export function quarantineAgentMessage(message, { sourceAgent = 'external-agent' } = {}) {
  const strippedFields = [];
  let maxDepthTruncated = false;
  function strip(val, prefix = '', depth = 0) {
    if (val === null || typeof val !== 'object') return val;
    if (depth > 16) {
      maxDepthTruncated = true;
      strippedFields.push(`${prefix || '$'}.<max_depth>`);
      return '[QUARANTINED_MAX_DEPTH]';
    }
    if (Array.isArray(val)) return val.map((item, i) => strip(item, `${prefix}[${i}]`, depth + 1));
    const out = {};
    for (const [k, v] of Object.entries(val)) {
      const pathKey = prefix ? `${prefix}.${k}` : k;
      const normKey = k.toLowerCase().replace(/-/g, '_');
      if (PROTO_POLLUTION_KEYS.has(k) || AUTHORITY_FIELD_NAMES.has(normKey)) {
        strippedFields.push(pathKey);
        continue;
      }
      Object.defineProperty(out, k, {
        value: strip(v, pathKey, depth + 1),
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
    return out;
  }
  const payload = strip(message);
  return {
    quarantined: true,
    source_agent: String(sourceAgent).slice(0, 128),
    integrity: 'untrusted',
    authority_stripped: strippedFields.length > 0,
    max_depth_truncated: maxDepthTruncated,
    stripped_fields: strippedFields,
    payload,
  };
}
