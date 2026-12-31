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
    if (tool !== null && !matchesAllowlist(passport.allowed_tools, tool, (v) => (typeof v === 'string' && v.length > 0 && v.length <= 256 ? v : null))) {
      add('PASSPORT_TOOL_NOT_ALLOWED', 'Tool not allowed by task passport', `tool "${String(tool).slice(0, 128)}" is outside the task passport allowlist`);
    }
    if (resource !== null && !matchesAllowlist(passport.allowed_resources, resource, normalizeResourceKey)) {
      add('PASSPORT_RESOURCE_NOT_ALLOWED', 'Resource not allowed by task passport', `resource "${String(resource).slice(0, 256)}" is outside the task passport allowlist`);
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
export function validateToolScopeClaims(claims, { tool, allowedToolsClaim = 'tools', resource = null } = {}) {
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
