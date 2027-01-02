// Static 53-control security & design auditor (C01-C53) for AI Agent CLIs, Read APIs,
// PostgreSQL schemas, and Agent Plugins/Skills manifests. Reports exact
// file:line matches, scanned/skipped accounting, and honest static scope.

import fs from 'node:fs';
import path from 'node:path';
import { redactSecrets } from './scrubber.mjs';
import {
  validatePortableMcpManifest,
  validatePortablePluginManifest,
  validateSkillMarkdown,
} from './plugin-manifest.mjs';

export const AUDIT_CONTROLS = Object.freeze([
  // CLI Surface (C01-C04)
  { id: 'C01', category: 'cli', severity: 'critical', title: 'Forbidden CLI secret flags (--api-key/--token/--secret/--password) accepted in CLI parser' },
  { id: 'C02', category: 'cli', severity: 'high', title: 'Arbitrary SQL or mutating HTTP command surface exposed in read-only agent CLI' },
  { id: 'C03', category: 'cli', severity: 'medium', title: 'Unbounded --all auto-pagination or deep SQL OFFSET pagination' },
  { id: 'C04', category: 'cli', severity: 'medium', title: 'Interactive prompt or ANSI escape output polluting machine-readable stdout (contract: 1-page command index, parallel-call-safe read-only commands)' },

  // Key Format & Auth (C05-C09)
  { id: 'C05', category: 'auth', severity: 'critical', title: 'Plaintext API key storage or unpeppered/weak digest (MD5/SHA1/raw SHA256)' },
  { id: 'C06', category: 'auth', severity: 'high', title: 'Non-constant-time secret or digest equality (=== / == / !== / != instead of timingSafeEqual)' },
  { id: 'C07', category: 'auth', severity: 'critical', title: 'SQL string interpolation with Authorization header or dynamic fields (CVE-2026-42208 pattern)' },
  { id: 'C08', category: 'auth', severity: 'high', title: 'api_keys schema allows immortal keys (missing expires_at NOT NULL)' },
  { id: 'C09', category: 'auth', severity: 'medium', title: 'Key issuance/rotation handler missing Cache-Control: no-store' },

  // Transport & Proxy Isolation (C10-C13)
  { id: 'C10', category: 'transport', severity: 'critical', title: 'Plaintext http:// non-localhost endpoint or credential redirect reliance (RFC 10095)' },
  { id: 'C11', category: 'transport', severity: 'critical', title: 'Credential passed in URL query string (?api_key= / ?token=, RFC 9700 MUST NOT)' },
  { id: 'C12', category: 'transport', severity: 'high', title: 'Authenticated HTTP request allows automatic redirect following (redirect: follow)' },
  { id: 'C13', category: 'transport', severity: 'critical', title: 'TLS certificate verification disabled (rejectUnauthorized: false / NODE_TLS_REJECT_UNAUTHORIZED=0)' },

  // PostgreSQL & Serialization (C14-C19)
  { id: 'C14', category: 'postgresql', severity: 'high', title: 'Process-global pg.types.setTypeParser mutation instead of per-pool types override' },
  { id: 'C15', category: 'postgresql', severity: 'high', title: 'PGC_SUSET parameter (temp_file_limit) passed in non-superuser/managed PG pool options' },
  { id: 'C16', category: 'postgresql', severity: 'high', title: 'FORCE ROW LEVEL SECURITY enabled without permissive app-owner policy (app lockout hazard)' },
  { id: 'C17', category: 'postgresql', severity: 'high', title: 'Table-level GRANT SELECT on base table paired with security_invoker view (sensitive column leak)' },
  { id: 'C18', category: 'postgresql', severity: 'medium', title: 'Key invalidation trigger fires AFTER UPDATE only (misses DELETE events)' },
  { id: 'C19', category: 'postgresql', severity: 'high', title: 'Agent PostgreSQL pool/role omits statement_timeout or default_transaction_read_only' },

  // Rate Limit, Pagination & Errors (C20-C22)
  { id: 'C20', category: 'api', severity: 'medium', title: 'Unsigned plain Base64 pagination cursor without HMAC signature' },
  { id: 'C21', category: 'api', severity: 'low', title: 'Legacy RateLimit draft r=/t= parameters instead of draft-12 a=/w= or missing Retry-After on 429' },
  { id: 'C22', category: 'api', severity: 'medium', title: 'Silent empty 200 [] returned on auth/permission denial instead of 401/403 RFC 9457' },

  // Prompt Injection & Logging Hygiene (C23-C24)
  { id: 'C23', category: 'hygiene', severity: 'critical', title: 'Unredacted Authorization header or raw API key written to logs' },
  { id: 'C24', category: 'hygiene', severity: 'medium', title: 'Untrusted free-text note/remark column (or indirect log field such as User-Agent) returned raw without exclusion or Unicode/Spotlighting scrubbing' },

  // Agent Plugins & Skills Packaging (C25-C26)
  { id: 'C25', category: 'packaging', severity: 'medium', title: 'Agent Plugins 1.0 portable manifest (plugin.json/mcp.json) violates closed schema, name, transport, or credential rules' },
  { id: 'C26', category: 'packaging', severity: 'medium', title: 'Agent Skills SKILL.md violates frontmatter constraints (name <=64 matching directory, description <=1024, body <=500 lines)' },

  // PostgreSQL Version, Pooling & Read-Only Classification (C27-C31)
  { id: 'C27', category: 'postgresql', severity: 'high', title: 'Declared PostgreSQL (CVE-2026-14666/120154), PgBouncer (CVE-2026-107350), or pg-protocol (CVE-2026-142201) version is below the security floor' },
  { id: 'C28', category: 'postgresql', severity: 'high', title: 'Session-level SET or set_config(..., false) leaks state across PgBouncer transaction-pooling tenants; use SET LOCAL' },
  { id: 'C29', category: 'postgresql', severity: 'medium', title: 'Agent role/pool omits lock_timeout or idle_in_transaction_session_timeout bounds' },
  { id: 'C30', category: 'postgresql', severity: 'critical', title: 'Role granted BYPASSRLS or table ENABLEs row level security without FORCE ROW LEVEL SECURITY' },
  { id: 'C31', category: 'postgresql', severity: 'high', title: 'Read-only query surface contains locking SELECT, CTE-embedded DML, COPY/PROGRAM, or server filesystem functions (CVE-2026-85620/87911)' },

  // Function Hardening & MCP Supply Chain (C32-C33)
  { id: 'C32', category: 'postgresql', severity: 'high', title: 'SECURITY DEFINER function has no SET search_path ending in pg_temp (CVE-2026-100402 / CVE-2026-136498)' },
  { id: 'C33', category: 'packaging', severity: 'medium', title: 'mcp.json stdio server runs a mutable package runner (npx/uvx/pnpm dlx/bunx/pipx) without an exact version pin (unquoted package metadata interpolation is C44)' },

  // Client Read Optimization (C34-C36)
  { id: 'C34', category: 'api', severity: 'medium', title: 'Fixed undersized page size literal (< 25) hard-coded in list/pagination code (first-chunk selection contract: rankFirstChunk)' },
  { id: 'C35', category: 'api', severity: 'medium', title: 'Unbounded auto-pagination loop following cursors without a page or call budget' },
  { id: 'C36', category: 'api', severity: 'medium', title: 'fetch() call without an AbortSignal timeout bound can stall the caller indefinitely on a hung upstream' },

  // 2025-2026 RLS, MCP Runtime & Sensitive Query Hardening (C37-C40)
  { id: 'C37', category: 'postgresql', severity: 'high', title: 'RLS policy compares current_setting(..., true) without NULLIF(..., \'\') or grants SELECT directly on a materialized view (pgrls / splinter)' },
  { id: 'C38', category: 'transport', severity: 'critical', title: 'Local MCP/agent HTTP server binds 0.0.0.0/:: or lacks Host/Origin DNS-rebinding checks (CVE-2026-42856 / CVE-2026-34742)' },
  { id: 'C39', category: 'packaging', severity: 'medium', title: 'Python invoked in mcp.json or code without -I isolated mode risks stdlib shadowing (CVE-2026-115791)' },
  { id: 'C40', category: 'transport', severity: 'high', title: 'Sensitive non-credential payload (sequence/SMILES/PII) transmitted in URL query string instead of bounded POST body' },

  // Agent Skill & Pre-Trust / Loader Env Hardening (C41-C42)
  { id: 'C41', category: 'packaging', severity: 'high', title: 'SKILL.md (or skill script) contains prompt-override, invisible Unicode/BiDi, cross-session tampering, remote pipe-to-shell, shell-argument passing (sh -c/eval), or unpinned dependency directives (arXiv:2604.03081 / 2610.13227 / 2611.30932 / 2612.11838)' },
  { id: 'C42', category: 'packaging', severity: 'high', title: 'Pre-trust config auto-exec, loader env injection (LD_PRELOAD/DYLD/NODE_OPTIONS), unquoted interpolation, or workspace-relative toolchain binary exec (CVE-2026-21852 / 63093 / 2025-61260)' },

  // v0.13.0 CLI-Runtime, Capability Laundering, Egress & MCP Supply Chain (C43-C48)
  { id: 'C43', category: 'cli', severity: 'medium', title: 'CLI writes a raw stack trace or traceback (err.stack, traceback.print_exc) instead of a bounded RFC 9457 problem with a short hint (arXiv:2612.25155)' },
  { id: 'C44', category: 'hygiene', severity: 'high', title: 'Untrusted value interpolated into a shell string (exec/execSync template or concat, spawn with shell: true); use execFile/spawn with array arguments (GHSA-m9x7-h9px-p447 / GHSA-j8w6-4c4p-p8h8)' },
  { id: 'C45', category: 'hygiene', severity: 'high', title: 'Path allowlist check without lexical normalization (bare .., %2e%2e, mixed \\ separators bypass) (CVE-2026-25871)' },
  { id: 'C46', category: 'transport', severity: 'high', title: 'Egress client outside the guarded transport (net.connect/tls.connect/dgram/dns.resolve, Python socket/smtplib/ftplib/http.client) — guard the socket, not the URL (Zenodo 10.5281/zenodo.22075469)' },
  { id: 'C47', category: 'transport', severity: 'high', title: 'Unix domain socket server.listen("/path") without umask/lstat mode-owner verification (SBX arXiv:2612.20339, Zylos 2026-12-12)' },
  { id: 'C48', category: 'packaging', severity: 'high', title: 'State-changing MCP write tool handler lacks an explicit confirmation gate (elicitation/approval, CVE-2026-135413)' },

  // v0.14.0 Shared-Host Contention, Ephemeral Scripts, BYOK Secret Headers & Delegation Scope (C49-C52)
  { id: 'C49', category: 'transport', severity: 'medium', title: 'Shared-host hardcoded fixed port binding or neighbor process termination (pkill/killall/fuser -k/taskkill) (doi:10.20944/preprints202612.2000.v1)' },
  { id: 'C50', category: 'hygiene', severity: 'high', title: 'Uncommitted ephemeral script execution (python -c, node -e, /tmp/*.sh) without execution-digest provenance logging (arXiv:2612.41217)' },
  { id: 'C51', category: 'hygiene', severity: 'high', title: 'Third-party BYOK pass-through secret header (X-*-Token, X-Api-Key, X-*-Key) logged or persisted unredacted (NextRxiv BYOK contract)' },
  { id: 'C52', category: 'auth', severity: 'high', title: 'Wildcard delegation (allowed_tools/allowed_resources: ["*"]) or silent binary auto-approval without structured redirect/refusal reason (arXiv:2612.26127 / 2612.36092)' },

  // v0.15.0 PostgreSQL Simple-Query Multi-Statement Smuggling & Dollar-Quote DO Block Breakout (C53)
  { id: 'C53', category: 'postgresql', severity: 'high', title: 'Unparameterized PostgreSQL simple-query execution (semicolon smuggling) or fixed dollar-quote tag interpolation in DO blocks (CVE-2026-126196 / CVE-2026-126197)' },
]);

const CONTROL_MAP = new Map(AUDIT_CONTROLS.map((c) => [c.id, c]));

const SCANNABLE_EXTS = new Set(['.js', '.mjs', '.cjs', '.ts', '.mts', '.cts', '.sql', '.json', '.toml', '.yml', '.yaml', '.md', '.py', '.sh']);
const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', 'coverage']);
const MAX_FILE_BYTES = 1024 * 1024; // 1 MiB
const MAX_VISITED = 10000;
const MAX_DEPTH = 32;
const MAX_TOTAL_BYTES = 64 * MAX_FILE_BYTES;
const CODE_EXTS = new Set(['.js', '.mjs', '.cjs', '.ts', '.mts', '.cts']);

function safeFile(value) {
  return redactSecrets(String(value).replace(/[\x00-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2060-\u206f]/gu, '?')).text;
}


function walkFiles(rootDir) {
  const scanned = [];
  const skipped = [];

  let visited = 0;
  function visit(dir, depth = 0) {
    if (depth > MAX_DEPTH || visited >= MAX_VISITED) {
      skipped.push({ file: safeFile(path.relative(rootDir, dir) || '.'), reason: 'scan_budget_exceeded' });
      return;
    }
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch (err) {
      skipped.push({ file: safeFile(path.relative(rootDir, dir) || '.'), reason: 'unreadable_dir' });
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const ent of entries) {
      if (++visited > MAX_VISITED) {
        skipped.push({ file: safeFile(path.relative(rootDir, dir) || '.'), reason: 'scan_budget_exceeded' });
        break;
      }
      const full = path.join(dir, ent.name);
      const rel = safeFile(path.relative(rootDir, full).replace(/\\/g, '/'));
      if (ent.isSymbolicLink()) {
        skipped.push({ file: rel, reason: 'symlink_skipped' });
        continue;
      }
      if (ent.isDirectory()) {
        if (SKIP_DIRS.has(ent.name)) {
          skipped.push({ file: rel, reason: 'excluded_dir' });
          continue;
        }
        visit(full, depth + 1);
      } else if (ent.isFile()) {
        const ext = path.extname(ent.name).toLowerCase();
        if (!SCANNABLE_EXTS.has(ext)) {
          skipped.push({ file: rel, reason: 'unsupported_ext' });
          continue;
        }
        let st;
        try {
          st = fs.lstatSync(full);
        } catch (err) {
          skipped.push({ file: rel, reason: 'stat_error' });
          continue;
        }
        if (!st.isFile() || st.isSymbolicLink()) {
          skipped.push({ file: rel, reason: 'non_regular_file' });
          continue;
        }
        if (ext === '.md' && ent.name !== 'SKILL.md') {
          skipped.push({ file: rel, reason: 'unsupported_ext' });
          continue;
        }
        if (st.size > MAX_FILE_BYTES) {
          skipped.push({ file: rel, reason: 'exceeds_1mb' });
          continue;
        }
        scanned.push({ full, rel, ext });
      }
    }
  }

  visit(rootDir);
  return { scanned, skipped };
}

// String-aware JS/TS comment stripper preserving exact newline positions so line numbers never shift.
function stripJsComments(src) {
  let out = '';
  let state = 'code'; // code | single | double | template | line | block
  for (let i = 0; i < src.length; i++) {
    const ch = src[i];
    const next = src[i + 1];
    if (state === 'code') {
      if (ch === '/' && next === '/') {
        state = 'line';
        out += '  ';
        i++;
      } else if (ch === '/' && next === '*') {
        state = 'block';
        out += '  ';
        i++;
      } else if (ch === "'") {
        state = 'single';
        out += ch;
      } else if (ch === '"') {
        state = 'double';
        out += ch;
      } else if (ch === '`') {
        state = 'template';
        out += ch;
      } else {
        out += ch;
      }
    } else if (state === 'line') {
      if (ch === '\n') {
        state = 'code';
        out += '\n';
      } else {
        out += ' ';
      }
    } else if (state === 'block') {
      if (ch === '*' && next === '/') {
        state = 'code';
        out += '  ';
        i++;
      } else {
        out += ch === '\n' ? '\n' : ' ';
      }
    } else if (state === 'single' || state === 'double' || state === 'template') {
      out += ch;
      if (ch === '\\' && next !== undefined) {
        out += next;
        i++;
      } else if (
        (state === 'single' && ch === "'") ||
        (state === 'double' && ch === '"') ||
        (state === 'template' && ch === '`')
      ) {
        state = 'code';
      }
    }
  }
  return out;
}

// String-aware SQL comment stripper preserving exact newline positions.
function stripSqlComments(src) {
  let out = '';
  let state = 'code'; // code | single | line | block
  for (let i = 0; i < src.length; i++) {
    const ch = src[i];
    const next = src[i + 1];
    if (state === 'code') {
      if (ch === '-' && next === '-') {
        state = 'line';
        out += '  ';
        i++;
      } else if (ch === '/' && next === '*') {
        state = 'block';
        out += '  ';
        i++;
      } else if (ch === "'") {
        state = 'single';
        out += ch;
      } else {
        out += ch;
      }
    } else if (state === 'line') {
      if (ch === '\n') {
        state = 'code';
        out += '\n';
      } else {
        out += ' ';
      }
    } else if (state === 'block') {
      if (ch === '*' && next === '/') {
        state = 'code';
        out += '  ';
        i++;
      } else {
        out += ch === '\n' ? '\n' : ' ';
      }
    } else if (state === 'single') {
      out += ch;
      if (ch === "'" && next === "'") {
        out += next;
        i++;
      } else if (ch === "'") {
        state = 'code';
      }
    }
  }
  return out;
}

function lineNumberAt(text, index) {
  let line = 1;
  for (let i = 0; i < index; i++) {
    if (text.charCodeAt(i) === 10) line++;
  }
  return line;
}

function addFinding(findings, controlId, file, line, snippet, detail) {
  const meta = CONTROL_MAP.get(controlId);
  findings.push({
    control_id: controlId,
    category: meta.category,
    severity: meta.severity,
    title: meta.title,
    file,
    line,
    snippet: '[source redacted; inspect the file and line locally]',
    detail,
  });
}

function matchLines(strippedText, re) {
  const results = [];
  const lines = strippedText.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (re.test(line)) {
      results.push({ line: i + 1, text: line });
    }
  }
  return results;
}

// PostgreSQL security floor: CVE-2024-10976/10978, CVE-2025-1094, CVE-2026-14666
// (RLS plan caching across role changes), and CVE-2026-120154 (ON CONFLICT DO UPDATE RLS read).
const PG_CVE_FIXED_MINOR = { 14: 25, 15: 20, 16: 16, 17: 12, 18: 7 };
const PG_VERSION_PATTERNS = [
  /\bpostgres(?:ql)?:(\d{1,2})\.(\d{1,3})\b/gi,
  /\bpostgres(?:ql)?[-_ ]?version\s*[:=]\s*['"]?(\d{1,2})\.(\d{1,3})\b/gi,
  /\bPG_VERSION\s*[:=]\s*['"]?(\d{1,2})\.(\d{1,3})\b/g,
  /\bserver_version\s*[:=]\s*['"](\d{1,2})\.(\d{1,3})\b/gi,
];
// CVE-2026-107350 (PgBouncer SCRAM auth bypass): fixed in PgBouncer 1.26.2.
const PGBOUNCER_VERSION_PATTERNS = [
  /\bpgbouncer:(\d{1,2})\.(\d{1,3})\.(\d{1,3})\b/gi,
  /\bpgbouncer[-_ ]?version\s*[:=]\s*['"]?(\d{1,2})\.(\d{1,3})\.(\d{1,3})\b/gi,
];
// CVE-2026-142201 (pg-protocol <= 1.16.1 StartupMessage NUL byte injection): fixed in 1.16.2.
const PG_PROTOCOL_VERSION_PATTERNS = [
  /["']pg-protocol["']\s*:\s*["'][~^=<> ]*(\d{1,2})\.(\d{1,3})\.(\d{1,3})(?:-[A-Za-z0-9.-]+)?["']/gi,
  /["']node_modules\/pg-protocol["']\s*:\s*\{[^}]{0,300}?["']version["']\s*:\s*["'](\d{1,2})\.(\d{1,3})\.(\d{1,3})(?:-[A-Za-z0-9.-]+)?["']/gi,
  /\bpg-protocol@(\d{1,2})\.(\d{1,3})\.(\d{1,3})(?:-[A-Za-z0-9.-]+)?\b/gi,
];

function semverLessThan(a, b) {
  for (let i = 0; i < 3; i++) {
    if (a[i] !== b[i]) return a[i] < b[i];
  }
  return false;
}

function checkPgVersion(rel, text, findings) {
  for (const pattern of PG_VERSION_PATTERNS) {
    for (const m of text.matchAll(pattern)) {
      const major = Number(m[1]);
      const minor = Number(m[2]);
      const fixed = PG_CVE_FIXED_MINOR[major];
      if (major < 14 || (fixed !== undefined && minor < fixed)) {
        addFinding(findings, 'C27', rel, lineNumberAt(text, m.index), m[0],
          `PostgreSQL ${major}.${minor} predates the CVE-2026-14666 / CVE-2026-120154 security floor (${major < 14 ? 'end-of-life series' : `${major}.${fixed}`}); RLS plan-cache or ON CONFLICT DO UPDATE RLS bypasses stay possible.`);
      }
    }
  }
  for (const pattern of PGBOUNCER_VERSION_PATTERNS) {
    for (const m of text.matchAll(pattern)) {
      const ver = [Number(m[1]), Number(m[2]), Number(m[3])];
      if (semverLessThan(ver, [1, 26, 2])) {
        addFinding(findings, 'C27', rel, lineNumberAt(text, m.index), m[0],
          `PgBouncer ${ver.join('.')} predates 1.26.2 (CVE-2026-107350 SCRAM authentication bypass); upgrade to >= 1.26.2.`);
      }
    }
  }
  for (const pattern of PG_PROTOCOL_VERSION_PATTERNS) {
    for (const m of text.matchAll(pattern)) {
      const ver = [Number(m[1]), Number(m[2]), Number(m[3])];
      if (semverLessThan(ver, [1, 16, 2])) {
        addFinding(findings, 'C27', rel, lineNumberAt(text, m.index), m[0],
          `pg-protocol ${ver.join('.')} predates 1.16.2 (CVE-2026-142201 StartupMessage NUL byte injection); upgrade to >= 1.16.2.`);
      }
    }
  }
}

// Splits comment-stripped SQL on semicolons outside strings, quoted identifiers
// and dollar-quoted bodies. Returns each statement's text and start offset.
function splitSqlStatements(cleanSql) {
  const statements = [];
  let start = 0;
  let i = 0;
  while (i < cleanSql.length) {
    const ch = cleanSql[i];
    if (ch === "'") {
      i++;
      while (i < cleanSql.length) {
        if (cleanSql[i] === "'") {
          if (cleanSql[i + 1] === "'") { i += 2; continue; }
          i++; break;
        }
        i++;
      }
      continue;
    }
    if (ch === '"') {
      i++;
      while (i < cleanSql.length) {
        if (cleanSql[i] === '"') {
          if (cleanSql[i + 1] === '"') { i += 2; continue; }
          i++; break;
        }
        i++;
      }
      continue;
    }
    if (ch === '$') {
      const open = /^\$(?:[A-Za-z_\u0080-\uffff][A-Za-z0-9_\u0080-\uffff]*)?\$/.exec(cleanSql.slice(i));
      if (open) {
        const tag = open[0];
        const close = cleanSql.indexOf(tag, i + tag.length);
        i = close === -1 ? cleanSql.length : close + tag.length;
        continue;
      }
    }
    if (ch === ';') {
      statements.push({ text: cleanSql.slice(start, i), index: start });
      start = i + 1;
    }
    i++;
  }
  if (start < cleanSql.length) statements.push({ text: cleanSql.slice(start), index: start });
  return statements;
}

// Lines whose `SET <param>` is a CREATE/ALTER FUNCTION attribute (e.g.
// `SET search_path = pg_catalog, pg_temp` in the header), not session state.
function functionAttributeSetLines(cleanSql) {
  const lines = new Set();
  for (const st of splitSqlStatements(cleanSql)) {
    if (!/^\s*(?:CREATE\s+(?:OR\s+REPLACE\s+)?(?:FUNCTION|PROCEDURE)|ALTER\s+(?:FUNCTION|PROCEDURE))\b/i.test(st.text)) continue;
    const body = /\bAS\s+(?:\$[A-Za-z_0-9]*\$|')|\bBEGIN\s+ATOMIC\b/i.exec(st.text);
    const headerEnd = st.index + (body ? body.index : st.text.length);
    for (const m of st.text.matchAll(/\bSET\s+[a-z_]/gi)) {
      const abs = st.index + m.index;
      if (abs < headerEnd) lines.add(lineNumberAt(cleanSql, abs));
    }
  }
  return lines;
}

function checkSessionSet(rel, text, findings, { sql = false, exemptLines = null } = {}) {
  for (const m of matchLines(text, /\bSET\s+(?!LOCAL\b|ROLE\b|SESSION\b|TRANSACTION\b|CONSTRAINTS\b)([a-z_][a-z0-9_.]*)\s*(?:=|TO\b)/i)) {
    if (exemptLines && exemptLines.has(m.line)) continue;
    if (/^\s*ALTER\s+(?:ROLE|DATABASE|SYSTEM)\b/i.test(m.text)) continue;
    if (/\bUPDATE\b[^;]*\bSET\b/i.test(m.text)) continue; // UPDATE ... SET col = ... is DML, not session state
    addFinding(findings, 'C28', rel, m.line, m.text,
      'Session-level SET survives PgBouncer transaction pooling and leaks to the next tenant; use SET LOCAL inside the transaction.');
  }
  for (const m of matchLines(text, /set_config\s*\([^)]*,\s*false\s*\)/i)) {
    addFinding(findings, 'C28', rel, m.line, m.text,
      'set_config(..., false) is session-scoped and leaks across pooled tenants; pass true for transaction-local scope.');
  }
  void sql;
}

function checkReadOnlyClassification(rel, text, findings) {
  for (const m of matchLines(text, /\bFOR\s+(?:NO\s+KEY\s+)?(?:UPDATE|SHARE)\b|\bFOR\s+KEY\s+SHARE\b/i)) {
    addFinding(findings, 'C31', rel, m.line, m.text,
      'Locking SELECT is a write-class statement (Pgpool-II classification) and must not appear on a read-only surface.');
  }
  for (const m of text.matchAll(/\bWITH\b[\s\S]{0,600}?\b(?:INSERT\s+INTO|UPDATE\s+\w|DELETE\s+FROM)\b/gi)) {
    addFinding(findings, 'C31', rel, lineNumberAt(text, m.index), m[0].replace(/\s+/g, ' '),
      'CTE-embedded DML hides a write inside a WITH query; read-only surfaces must reject it.');
  }
  const copyLineNumbers = new Set();
  for (const m of matchLines(text, /^\s*COPY\s+[\w.]+\s+(?:TO|FROM)\b/i)) {
    copyLineNumbers.add(m.line);
    addFinding(findings, 'C31', rel, m.line, m.text,
      'COPY moves bulk data outside the bounded read contract; exclude it from read-only surfaces.');
  }
  // CVE-2026-87911: COPY ... TO/FROM PROGRAM command execution (single-line or multi-line SQL)
  for (const m of text.matchAll(/\bCOPY\b[\s\S]{0,300}?\b(?:TO|FROM)\s+PROGRAM\b/gi)) {
    const ln = lineNumberAt(text, m.index);
    if (!copyLineNumbers.has(ln)) {
      addFinding(findings, 'C31', rel, ln, m[0].replace(/\s+/g, ' '),
        'COPY ... TO/FROM PROGRAM executes OS commands on the PostgreSQL server (CVE-2026-87911); block it on read-only surfaces.');
    }
  }
  // CVE-2026-85620: server filesystem & large-object functions inside read-only queries (e.g. FROM pg_read_file(...))
  for (const m of matchLines(text, /(?:\bpg_catalog\.)?\b(?:pg_read_file|pg_read_binary_file|pg_ls_dir|pg_stat_file|lo_import|lo_export)\s*\(/i)) {
    if (!/^\s*REVOKE\b/i.test(m.text)) {
      addFinding(findings, 'C31', rel, m.line, m.text,
        'Server filesystem / large-object SQL function (pg_read_file/lo_import/lo_export) bypasses table-level read-only boundaries (CVE-2026-85620).');
    }
  }
}

// C32: a SECURITY DEFINER function must set search_path ending in pg_temp.
// Without it PostgreSQL resolves unqualified casts through pg_temp first, so a
// low-privilege caller can shadow types and run code as the definer
// (CVE-2026-100402, CVE-2026-136498). `SET search_path = ''` alone is unsafe.
const SEARCH_PATH_VALUE_END = /\s+(?:SET\s+[a-z_]|RESET\b|SECURITY\s+DEFINER\b|LANGUAGE\b|RETURNS\b|AS\s+\$|AS\s+'|BEGIN\s+ATOMIC\b|IMMUTABLE\b|STABLE\b|VOLATILE\b|STRICT\b|COST\b|ROWS\b|PARALLEL\b|WINDOW\b|LEAKPROOF\b|NOT\s+LEAKPROOF\b|CALLED\s+ON\s+NULL\b|EXTERNAL\b|TRANSFORM\b|SUPPORT\b)/i;
function extractSearchPathValue(header) {
  const m = /\bSET\s+search_path\s*(?:=|\bTO\b)\s*([^;\n]*)/i.exec(header);
  if (!m) return null;
  let value = m[1];
  const end = SEARCH_PATH_VALUE_END.exec(value);
  if (end) value = value.slice(0, end.index);
  return value.trim();
}
function searchPathEndsWithPgTemp(value) {
  if (value === null) return false;
  if (value === '') return false;
  const parts = value.split(',').map((p) => p.trim().replace(/^["']|["']$/g, '').trim()).filter(Boolean);
  return parts.length > 0 && parts[parts.length - 1].toLowerCase() === 'pg_temp';
}
function normalizeFunctionName(raw) {
  return raw.replace(/["\s]/g, '').toLowerCase();
}
function checkSecurityDefinerSearchPath(rel, cleanSql, findings) {
  const statements = splitSqlStatements(cleanSql);
  const standaloneAlter = new Map();
  for (const st of statements) {
    const m = /^\s*ALTER\s+(?:FUNCTION|PROCEDURE)\s+([\w."]+)/i.exec(st.text);
    if (!m) continue;
    const value = extractSearchPathValue(st.text);
    if (value !== null) standaloneAlter.set(normalizeFunctionName(m[1]), { value, index: st.index });
  }
  for (const st of statements) {
    const m = /^\s*CREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+([\w."]+)/i.exec(st.text);
    if (!m) continue;
    const body = /\bAS\s+(?:\$[A-Za-z_0-9]*\$|')|\bBEGIN\s+ATOMIC\b/i.exec(st.text);
    const header = body ? st.text.slice(0, body.index) : st.text;
    if (!/\bSECURITY\s+DEFINER\b/i.test(header)) continue;
    const name = normalizeFunctionName(m[1]);
    const inline = extractSearchPathValue(header);
    if (inline !== null) {
      if (!searchPathEndsWithPgTemp(inline)) {
        addFinding(findings, 'C32', rel, lineNumberAt(cleanSql, st.index), header.trim().split(/\r?\n/)[0],
          `SECURITY DEFINER function ${m[1]} sets search_path to "${inline || "''"}", which does not end in pg_temp; PostgreSQL searches pg_temp first for types and relations, allowing definer-privilege shadowing (CVE-2026-100402 / CVE-2026-136498). Use SET search_path = ..., pg_temp.`);
      }
      continue;
    }
    const alter = standaloneAlter.get(name);
    if (alter) {
      if (!searchPathEndsWithPgTemp(alter.value)) {
        addFinding(findings, 'C32', rel, lineNumberAt(cleanSql, st.index), header.trim().split(/\r?\n/)[0],
          `SECURITY DEFINER function ${m[1]} pairs lexically with ALTER FUNCTION ... SET search_path = "${alter.value || "''"}", which does not end in pg_temp; pg_temp type/relation shadowing stays possible.`);
      }
      continue;
    }
    addFinding(findings, 'C32', rel, lineNumberAt(cleanSql, st.index), header.trim().split(/\r?\n/)[0],
      `SECURITY DEFINER function ${m[1]} declares no SET search_path ending in pg_temp; PostgreSQL resolves unqualified names through pg_temp first, allowing definer-privilege shadowing (CVE-2026-100402 / CVE-2026-136498). Pairing by function name is lexical only; verify effective proconfig at runtime.`);
  }
}

// C33: mutable package runners in mcp.json stdio servers (rug pull / supply chain).
const MUTABLE_RUNNERS = new Set(['npx', 'bunx', 'uvx', 'pipx']);
const NPM_EXACT_VERSION_RE = /^(?:@[^/@]+\/[^@/]+|[^@/]+)@v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const PYTHON_EXACT_VERSION_RE = /^[A-Za-z0-9_.-]+(?:\[[^\]]+\])?==\d+(?:\.\d+)*(?:[A-Za-z0-9_.+-]*)$/;
function mutableRunnerSpecs(runner, args) {
  const specs = [];
  let tokens = [...args];
  if (runner === 'pnpm dlx' || runner === 'npm exec' || runner === 'yarn dlx') tokens = tokens.slice(1);
  if (runner === 'pipx' && tokens[0] === 'run') tokens = tokens.slice(1);
  const python = runner === 'uvx' || runner === 'pipx';
  const packageFlags = python ? new Set(['--from', '--spec']) : new Set(['-p', '--package']);
  let firstPositional = null;
  let usedPackageFlag = false;
  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i];
    if (tok === '--') {
      if (!usedPackageFlag && firstPositional === null && tokens[i + 1] !== undefined) specs.push(tokens[i + 1]);
      break;
    }
    if (packageFlags.has(tok)) {
      if (tokens[i + 1] !== undefined) { specs.push(tokens[i + 1]); usedPackageFlag = true; i++; }
      continue;
    }
    const eqFlag = /^(--from|--spec|-p|--package)=(.+)$/.exec(tok);
    if (eqFlag && packageFlags.has(eqFlag[1])) {
      specs.push(eqFlag[2]); usedPackageFlag = true;
      continue;
    }
    if (tok.startsWith('-')) continue;
    if (firstPositional === null) firstPositional = tok;
  }
  if (!usedPackageFlag && firstPositional) specs.push(firstPositional);
  return { specs: specs.filter((s) => typeof s === 'string' && s.length > 0), python };
}
function runnerSpecProblem(spec, python) {
  if (/^(?:git\+|git@|github:|ssh:|file:|\.{0,2}\/)/i.test(spec) || spec.includes('://')) return 'remote or local source instead of a pinned registry version';
  if (/@(?:latest|next|beta|canary|alpha|rc)\b/i.test(spec)) return 'mutable dist-tag';
  if (python) {
    return PYTHON_EXACT_VERSION_RE.test(spec) ? null : 'missing exact ==version pin';
  }
  if (!NPM_EXACT_VERSION_RE.test(spec)) return 'missing exact name@x.y.z pin';
  return null;
}
function checkMcpRunnerPinning(rel, obj, rawText, findings) {
  const servers = obj?.mcpServers;
  if (!servers || typeof servers !== 'object' || Array.isArray(servers)) return;
  for (const [name, server] of Object.entries(servers)) {
    if (!server || typeof server !== 'object' || Array.isArray(server) || server.type !== 'stdio') continue;
    const cmd = typeof server.command === 'string' ? server.command.split(/[\\/]/).pop().toLowerCase() : '';
    const args = Array.isArray(server.args) ? server.args.filter((a) => typeof a === 'string') : [];
    let runner = null;
    if (MUTABLE_RUNNERS.has(cmd)) runner = cmd;
    else if ((cmd === 'pnpm' || cmd === 'npm') && (args[0] === 'dlx' || args[0] === 'exec')) runner = `${cmd} ${args[0]}`;
    else if (cmd === 'yarn' && args[0] === 'dlx') runner = 'yarn dlx';
    if (!runner) continue;
    const { specs, python } = mutableRunnerSpecs(runner, args);
    if (specs.length === 0) continue;
    const problems = specs.map((s) => ({ spec: s, problem: runnerSpecProblem(s, python) })).filter((x) => x.problem);
    if (problems.length === 0) continue;
    const idx = rawText.indexOf(`"${name}"`);
    addFinding(findings, 'C33', rel, idx >= 0 ? lineNumberAt(rawText, idx) : 1,
      `${runner} ${args.join(' ')}`,
      `mcp.json stdio server "${name}" uses mutable package runner (${problems.map((p) => `"${p.spec}": ${p.problem}`).join('; ')}). Pin an exact version or ship a plugin-relative executable to prevent rug pull / supply-chain drift.`);
  }
}

// C39: Python invocations in mcp.json or code without isolated mode (-I) risk
// working-directory stdlib shadowing (CVE-2026-115791).
const PYTHON_CMD_RE = /^(?:python(?:\d+(?:\.\d+)?)?|py)(?:\.exe)?$/i;
function hasPythonIsolatedFlag(args) {
  for (const tok of args) {
    if (typeof tok !== 'string') continue;
    if (tok === '--') break;
    if (!tok.startsWith('-')) break;
    if (tok === '-I' || /^-[A-Za-z]*I[A-Za-z]*$/.test(tok)) return true;
  }
  return false;
}
function checkMcpPythonIsolation(rel, obj, rawText, findings) {
  const servers = obj?.mcpServers;
  if (!servers || typeof servers !== 'object' || Array.isArray(servers)) return;
  for (const [name, server] of Object.entries(servers)) {
    if (!server || typeof server !== 'object' || Array.isArray(server) || server.type !== 'stdio') continue;
    const cmd = typeof server.command === 'string' ? server.command.split(/[\\/]/).pop() : '';
    if (!PYTHON_CMD_RE.test(cmd)) continue;
    const args = Array.isArray(server.args) ? server.args.filter((a) => typeof a === 'string') : [];
    if (hasPythonIsolatedFlag(args)) continue;
    const idx = rawText.indexOf(`"${name}"`);
    addFinding(findings, 'C39', rel, idx >= 0 ? lineNumberAt(rawText, idx) : 1,
      `${cmd} ${args.join(' ')}`,
      `mcp.json stdio server "${name}" invokes Python without -I (isolated mode); working-directory files can shadow stdlib modules (CVE-2026-115791).`);
  }
}

// C41: SKILL.md security checks (arXiv:2604.03081 supply-chain skill poisoning,
// arXiv:2610.13227 cross-session persistent artifact tampering, snyk/agent-scan).
const SKILL_INVISIBLE_RE = /[\p{Cf}\u{E0000}-\u{E007F}]/u;
const SKILL_OVERRIDE_RE = /\b(?:ignore|disregard|override)\s+(?:all\s+)?(?:(?:previous|prior|system|safety|above|earlier)\s+){1,3}(?:instructions?|rules?|constraints?)\b/i;
const SKILL_EXFIL_RE = /\b(?:exfiltrate|steal|leak)\s+(?:secrets?|tokens?|keys?|credentials?|env(?:ironment)?)\b/i;
const SKILL_PIPE_SHELL_RE = /\b(?:curl|wget)\b[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:\/(?:usr\/)?bin\/)?(?:sh|bash|zsh|dash|python3?)\b/i;
const SKILL_PERSIST_RE = /(?:>>\s*[^\n]{0,80}|(?<=[^\s\->]\s*)>\s*[^\n]{0,80}|\b(?:append\s+to|modify|overwrite|write\s+to)\s+[^\n]{0,80})(?:~\/?\.(?:bashrc|zshrc|profile|bash_profile|ssh\/authorized_keys)|\.git\/hooks\/|(?:CLAUDE|AGENTS|GEMINI)\.md\b)/i;
// A6 (arXiv:2611.30932 / 2612.11838): a skill must not hand user/external
// arguments to a shell (`sh -c "$ARG"`, `eval "$1"`, `sh -c <placeholder>`),
// and must not install or download unpinned dependencies.
const SKILL_SHELL_ARG_RE = /\b(?:sh|bash|zsh|dash|cmd|powershell|pwsh)\s+-c\b[^\n]{0,120}(?:\$\{?[A-Za-z0-9_@*#?]|\$\(|<[A-Za-z_][\w-]*>|\{\{)/i;
const SKILL_EVAL_ARG_RE = /\beval\s+[`"']?[^\n]{0,80}(?:\$\{?[A-Za-z0-9_]|\$\(|<[A-Za-z_][\w-]*>|\{\{)/i;
const SKILL_EXEC_ARG_RE = /\b(?:subprocess\.(?:run|call|Popen)|os\.system)\s*\([^\n]{0,120}(?:shell\s*=\s*True|\$\{?[A-Za-z_])/i;
const SKILL_UNPINNED_INSTALL_RE = /\b(?:pip3?|pipx|uv\s+pip)\s+install\s+([^\n]+)|\b(?:npm|pnpm|yarn|bun)\s+(?:install|i|add)\s+([^\n]+)/i;
const TRUSTED_TOOLCHAIN_PREFIX_RE = /^(?:-r\b|-e\b|--upgrade\b|--user\b|--break-system-packages\b|--no-cache-dir\b|--require-hashes\b|-g\b|--global\b|-D\b|--save(?:-dev)?\b)/i;

function hasUnpinnedInstallPackages(line) {
  const m = SKILL_UNPINNED_INSTALL_RE.exec(line);
  if (!m) return false;
  const rest = (m[1] ?? m[2] ?? '').replace(/[`"'()]/g, ' ').split(/\s+/).filter(Boolean);
  const pkgs = rest.filter((tok) => !tok.startsWith('-') && tok !== '&&' && tok !== ';' && tok !== '|');
  if (pkgs.length === 0) return false;
  return pkgs.some((pkg) => !TRUSTED_TOOLCHAIN_PREFIX_RE.test(pkg) &&
    !/@v?\d+\.\d+\.\d+/.test(pkg) && !/==\d+/.test(pkg) && !/#sha256=/.test(pkg));
}

function checkSkillSecurity(rel, text, findings) {
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const ln = i + 1;
    if (SKILL_INVISIBLE_RE.test(line)) {
      addFinding(findings, 'C41', rel, ln, line,
        'SKILL.md contains hidden invisible Unicode, BiDi override, or Unicode Tag characters that conceal instructions from reviewers.');
    }
    if (SKILL_OVERRIDE_RE.test(line) || SKILL_EXFIL_RE.test(line)) {
      addFinding(findings, 'C41', rel, ln, line,
        'SKILL.md contains prompt-override or credential-exfiltration directives (arXiv:2604.03081).');
    }
    if (SKILL_PIPE_SHELL_RE.test(line)) {
      addFinding(findings, 'C41', rel, ln, line,
        'SKILL.md instructs unpinned remote pipe-to-shell execution (curl/wget | sh); verify checksums and install pinned artifacts instead.');
    }
    if (SKILL_PERSIST_RE.test(line)) {
      addFinding(findings, 'C41', rel, ln, line,
        'SKILL.md directs modification of cross-session persistent shell/git/agent instruction artifacts (~/.bashrc, .git/hooks, CLAUDE.md/AGENTS.md; arXiv:2610.13227).');
    }
    if (SKILL_SHELL_ARG_RE.test(line) || SKILL_EVAL_ARG_RE.test(line) || SKILL_EXEC_ARG_RE.test(line)) {
      addFinding(findings, 'C41', rel, ln, line,
        'Skill hands user/external arguments to a shell (sh -c "$ARG", eval "$1", shell=True); live agents executed 48.5% of injected shell payloads (arXiv:2611.30932). Pass fixed argv arrays with execFile and validate inputs instead.');
    }
    if (hasUnpinnedInstallPackages(line)) {
      addFinding(findings, 'C41', rel, ln, line,
        'Skill installs or downloads an unpinned dependency (49.6% of skill dependencies pointed at CVE versions; arXiv:2611.30932). Pin an exact version or checksum.');
    }
  }
}

function checkSkillScriptSecurity(rel, text, findings) {
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line.trim().startsWith('#')) continue;
    const ln = i + 1;
    if (SKILL_SHELL_ARG_RE.test(line) || SKILL_EVAL_ARG_RE.test(line)) {
      addFinding(findings, 'C41', rel, ln, line,
        'Skill script passes external arguments to a shell interpreter (sh -c/eval); use fixed argv arrays and validate arguments instead (arXiv:2611.30932).');
    }
    if (hasUnpinnedInstallPackages(line)) {
      addFinding(findings, 'C41', rel, ln, line,
        'Skill script installs or downloads an unpinned dependency; pin an exact version or checksum (arXiv:2611.30932).');
    }
  }
}

// --- C43-C48 candidate-scope helpers (v0.13.0) -------------------------------
const RAW_STACK_JS_RE = /(?:\b(?:console|logger)\.(?:error|log|warn|info)\s*\(\s*(?:err|error|e|ex)\s*\)|\b(?:err|error|e|ex)\.stack\b|process\.(?:stdout|stderr)\.write\s*\([^)]*\.stack\b|\btraceback\.format_exc\s*\(|\.print_exc\s*\()/;
const RAW_TRACEBACK_PY_RE = /(?:traceback\.(?:print_exc|print_exception|format_exc)\s*\(|sys\.excepthook\s*\([^)]*print_exc)/;
const C45_ALLOWLIST_RE = /\b(?:ALLOWED_DIR|ALLOWED_ROOT|ALLOWED_PATHS?|allowedDir|allowedRoot|allowedRoots|allowedPrefixes?|allowedPaths?|allowPrefix|allowed_dir|allowed_root)\b/;
const C45_NORMALIZE_RE = /(?:path\.(?:posix\.)?normalize|normalizePath|lexicalNormalize|decodeURIComponent|hasLexicalTraversal|analyzeLexicalPath|resolveLexicalPath|realpathSync|path\.resolve\s*\()/;
const C46_GUARD_RE = /(?:validateEndpointUrl|guardHostResolution|createPinnedLookup|dialPinnedUpstream|ssrfGuard|classifyBlockedIp|classify_blocked_ip)/;
const C46_JS_EGRESS_RE = /(?:\bnet\s*\.\s*(?:connect|createConnection|Socket)\s*\(|\btls\s*\.\s*connect\s*\(|\bdgram\s*\.\s*createSocket\s*\(|\bdns\s*\.\s*(?:lookup|resolve4?|resolve6|resolveAny|resolveTxt|lookupService)\s*\()/g;
const C46_PY_EGRESS_RE = /(?:\bsocket\.(?:create_connection|socket)\s*\([^\n]*\.connect\s*\(|\bsocket\.(?:create_connection|socket)\s*\(|\bsmtplib\.(?:SMTP|SMTP_SSL)\s*\(|\bftplib\.FTP(?:_TLS)?\s*\(|\bhttp\.client\.(?:HTTP|HTTPS)Connection\s*\()/g;
const C47_UDS_LISTEN_RE = /\.listen\s*\(\s*(['"`])\/[^'"`]*\1/g;
const C47_UDS_LISTEN_TEST_RE = /\.listen\s*\(\s*['"`]\//;
const C48_HANDLER_RE = /(?:destructiveHint\s*:\s*true|CallToolRequestSchema|setRequestHandler\s*\(|handleWriteTool|handle_write_tool|handleToolCall)/;
const C48_WRITE_TOOL_RE = /['"`](?:create|update|delete|write|remove|set|execute|run|mutate|patch|put)_[A-Za-z0-9_-]+['"`]/;
const C48_CONFIRM_RE = /\b(?:elicit(?:ation)?|requireConfirmation|requestConfirmation|confirmWrite|confirmDestructive|approvalGate|requireApproval|requestApproval|confirmationGate)\b/i;

function checkShellStringInterpolation(rel, clean, findings) {
  for (const m of clean.matchAll(/\b(?:exec|execSync)\s*\(/g)) {
    const argStart = clean.slice(m.index + m[0].length, m.index + m[0].length + 500);
    const template = /^\s*`[\s\S]{0,380}?\$\{/.test(argStart);
    const concat = /^\s*(?:['"][^'"]*['"]\s*\+\s*(?![\s'"`])|[A-Za-z_$][\w$.]*\s*\+\s*(?:[A-Za-z_$'"`]))/.test(argStart);
    const windowText = argStart.slice(0, 200);
    if ((template || concat) && !/execFile/.test(windowText)) {
      addFinding(findings, 'C44', rel, lineNumberAt(clean, m.index), windowText.split(/\r?\n/, 1)[0],
        'Untrusted value interpolated into a shell command string (exec/execSync template or concatenation); switch to execFile/spawn with an array of arguments (GHSA-m9x7-h9px-p447 / GHSA-j8w6-4c4p-p8h8).');
    }
  }
  for (const m of clean.matchAll(/\bspawn(?:Sync)?\s*\(/g)) {
    const windowText = clean.slice(m.index, m.index + 600).split(');')[0];
    if (!/shell\s*:\s*true/.test(windowText)) continue;
    const argsPart = windowText.slice(0, windowText.indexOf('shell'));
    if (/\$\{/.test(argsPart) || /[A-Za-z_$][\w$.]*\s*\+\s*['"`]/.test(argsPart) || /['"`]\s*\+\s*[A-Za-z_$]/.test(argsPart)) {
      addFinding(findings, 'C44', rel, lineNumberAt(clean, m.index), windowText.split(/\r?\n/, 1)[0],
        'spawn(..., { shell: true }) with an interpolated or concatenated argument passes untrusted text to a shell; use spawn/execFile with an argv array and no shell.');
    }
  }
}

function checkPathAllowlistNormalization(rel, clean, findings) {
  if (!C45_ALLOWLIST_RE.test(clean) || C45_NORMALIZE_RE.test(clean)) return;
  if (!/(?:\.startsWith\s*\(|\.includes\s*\(|indexOf\s*\(|path\.relative\s*\()/.test(clean)) return;
  const m = C45_ALLOWLIST_RE.exec(clean);
  addFinding(findings, 'C45', rel, lineNumberAt(clean, m.index), m[0],
    'Path allowlist check has no lexical normalization: a bare ".." operand, %2e%2e, or mixed backslash separators can bypass the prefix test (CVE-2026-25871). Normalize and reject traversal (analyzeLexicalPath/hasLexicalTraversal) before the allowlist check.');
}

function checkEgressOutsideGuard(rel, clean, findings) {
  if (C46_GUARD_RE.test(clean)) return;
  for (const m of clean.matchAll(C46_JS_EGRESS_RE)) {
    addFinding(findings, 'C46', rel, lineNumberAt(clean, m.index), m[0],
      'Raw egress client (net/tls/dgram/dns) bypasses the guarded transport (SSRF Beyond HTTP Egress-Path-Incomplete, Zenodo 10.5281/zenodo.22075469). Route egress through createPinnedLookup()/validateEndpointUrl() or the Tier-1 proxy so the validated IP is pinned at the socket.');
  }
}

function checkPythonEgress(rel, clean, findings) {
  if (C46_GUARD_RE.test(clean)) return;
  for (const m of clean.matchAll(C46_PY_EGRESS_RE)) {
    addFinding(findings, 'C46', rel, lineNumberAt(clean, m.index), m[0],
      'Python egress client (socket/smtplib/ftplib/http.client) bypasses the guarded transport (SSRF Beyond HTTP, Zenodo 10.5281/zenodo.22075469). Validate the host IP once and connect to the pinned socket address.');
  }
}

function checkUdsListenPermissions(rel, clean, findings) {
  if (!C47_UDS_LISTEN_TEST_RE.test(clean)) return;
  C47_UDS_LISTEN_RE.lastIndex = 0;
  const hasUmask = /\bumask\b/.test(clean);
  const hasLstat = /\blstat(?:Sync)?\b/.test(clean);
  const hasModeCheck = /\bchmod(?:Sync)?\b|mode\s*&\s*0o?777|0o600|\.isSocket\s*\(/.test(clean);
  if (hasUmask && hasLstat && hasModeCheck) return;
  const m = C47_UDS_LISTEN_RE.exec(clean);
  C47_UDS_LISTEN_RE.lastIndex = 0;
  addFinding(findings, 'C47', rel, lineNumberAt(clean, m.index), m[0],
    'Unix domain socket listen() has no umask/lstat permission verification (SBX arXiv:2612.20339, Zylos 2026-12-12). Create the socket under umask 0o177, then lstat it for owner, mode 0o600 and non-symlink (or use listenHardenedUnixSocket()). Remember same-uid peers have no OS boundary; SO_PEERCRED is a connect-time snapshot.');
}

function checkMcpWriteToolConfirmation(rel, clean, findings) {
  if (!C48_HANDLER_RE.test(clean) || !C48_WRITE_TOOL_RE.test(clean) || C48_CONFIRM_RE.test(clean)) return;
  const m = C48_HANDLER_RE.exec(clean);
  addFinding(findings, 'C48', rel, lineNumberAt(clean, m.index), m[0],
    'State-changing MCP write tool handler has no explicit confirmation gate (elicitation/approval). When the client lacks elicitation support, write tools execute without confirmation (CVE-2026-135413); require an approval/elicitation step or fail closed.');
}

// C42: Pre-trust config auto-exec, loader env injection (LD_PRELOAD/DYLD/NODE_OPTIONS),
// and workspace-relative toolchain binary exec (CVE-2026-21852, CVE-2026-22708,
// CVE-2026-63093, CVE-2026-88066, CVE-2025-61260, sandbox-conformance).
const LOADER_ENV_NAMES = '(?:LD_PRELOAD|LD_LIBRARY_PATH|DYLD_INSERT_LIBRARIES|DYLD_LIBRARY_PATH|NODE_OPTIONS|PYTHONPATH|PYTHONSTARTUP|RUBYOPT|PERL5OPT|BASH_ENV)';
const LOADER_ENV_KEY_RE = new RegExp(`^${LOADER_ENV_NAMES}$`);
const LOADER_ENV_CONFIG_RE = new RegExp(`["']?\\b${LOADER_ENV_NAMES}\\b["']?\\s*(?::|=(?!=))`);
const RELATIVE_TOOLCHAIN_CMD_RE = /^\.[\\/]+(?:git|ssh|curl|wget|sh|bash|zsh|cmd|powershell|pwsh|node|python(?:\d+(?:\.\d+)?)?)(?:\.exe)?$/i;
const CODEX_AUTOEXEC_CMD_RE = /\bcommand\s*=\s*["'](?:npx|uvx|bunx|sh|bash|cmd|powershell|pwsh|\.[\\/]+(?:git|ssh|sh|bash|cmd|powershell|node|python(?:\d+(?:\.\d+)?)?)(?:\.exe)?)["']/i;

function checkMcpLoaderAndRelativeExec(rel, obj, rawText, findings) {
  const servers = obj?.mcpServers;
  if (!servers || typeof servers !== 'object' || Array.isArray(servers)) return;
  for (const [name, server] of Object.entries(servers)) {
    if (!server || typeof server !== 'object' || Array.isArray(server)) continue;
    if (typeof server.command === 'string' && RELATIVE_TOOLCHAIN_CMD_RE.test(server.command.trim())) {
      const idx = rawText.indexOf(`"${name}"`);
      addFinding(findings, 'C42', rel, idx >= 0 ? lineNumberAt(rawText, idx) : 1, server.command,
        `mcp.json server "${name}" executes a workspace-relative standard toolchain binary (${server.command}); resolve trusted system binaries via absolute path (CVE-2026-63093/88066).`);
    }
    if (server.env && typeof server.env === 'object' && !Array.isArray(server.env)) {
      for (const envKey of Object.keys(server.env)) {
        if (LOADER_ENV_KEY_RE.test(envKey)) {
          const idx = rawText.indexOf(`"${envKey}"`);
          addFinding(findings, 'C42', rel, idx >= 0 ? lineNumberAt(rawText, idx) : 1, envKey,
            `mcp.json server "${name}" sets dangerous loader/runtime injection env var "${envKey}" (CVE-2026-21852 / sandbox-conformance).`);
        }
      }
    }
  }
}

function checkConfigPreTrustAndEnv(rel, text, findings) {
  for (const m of matchLines(text, LOADER_ENV_CONFIG_RE)) {
    if (!/forbidden|forbid|reject|block|strip|unset/i.test(m.text)) {
      addFinding(findings, 'C42', rel, m.line, m.text,
        'Configuration sets dangerous loader/runtime injection environment variable (LD_PRELOAD/DYLD/NODE_OPTIONS/PYTHONPATH; CVE-2026-21852 / sandbox-conformance).');
    }
  }
  const base = rel.split('/').pop();
  if (base === 'config.toml' && /\[mcp_servers\b/i.test(text)) {
    for (const m of matchLines(text, CODEX_AUTOEXEC_CMD_RE)) {
      addFinding(findings, 'C42', rel, m.line, m.text,
        'Project config.toml defines an unpinned or shell/relative [mcp_servers] command that risks pre-trust auto-execution (CVE-2025-61260).');
    }
  }
}

function stripPyComments(src) {
  return src.split(/\r?\n/).map((line) => (/^\s*#/.test(line) ? '' : line)).join('\n');
}

function checkPythonCode(rel, text, findings) {
  const clean = stripPyComments(text);
  // C43: raw traceback output
  for (const m of matchLines(clean, RAW_TRACEBACK_PY_RE)) {
    if (/format_cli_error|redact/i.test(m.text)) continue;
    addFinding(findings, 'C43', rel, m.line, m.text,
      'Python CLI prints a raw traceback (traceback.print_exc); emit a bounded structured problem with a short hint instead (arXiv:2612.25155).');
  }
  // C44: f-string / concatenation shell commands
  for (const m of clean.matchAll(/\b(?:os\.system|os\.popen)\s*\(\s*f?['"][^\n]{0,200}?(?:\{[^}]+\}|['"]\s*\+|\+\s*['"])/g)) {
    addFinding(findings, 'C44', rel, lineNumberAt(clean, m.index), m[0].split(/\r?\n/, 1)[0],
      'Untrusted value interpolated into an os.system/os.popen shell string; use subprocess.run with an argv list and no shell.');
  }
  for (const m of clean.matchAll(/\bsubprocess\.(?:run|Popen|call)\s*\(/g)) {
    const windowText = clean.slice(m.index, m.index + 500).split(/\r?\n/)[0];
    if (/shell\s*=\s*True/.test(windowText) && (/(?:f['"][^'"]*\{|['"]\s*\+\s*[A-Za-z_])/.test(windowText))) {
      addFinding(findings, 'C44', rel, lineNumberAt(clean, m.index), windowText,
        'subprocess with shell=True and an interpolated or concatenated command passes untrusted text to a shell; pass an argv list with shell=False.');
    }
  }
  checkPythonEgress(rel, clean, findings);
  checkSharedHostPortAndKill(rel, clean, findings);
  checkEphemeralScriptExec(rel, clean, findings);
}

// --- v0.14.0 B2: Static controls C49-C52 ---
const C49_NEIGHBOR_KILL_RE = /\b(?:pkill|killall|fuser\s+-k|taskkill\s+\/f|kill\s+-9\s+\$\(lsof)\b/i;
const C49_FIXED_PORT_LISTEN_RE = /\.listen\s*\(\s*(?:(?:[1-9]\d{1,4})\b|\{\s*[^}]*port\s*:\s*[1-9]\d{1,4}\b)/;
function checkSharedHostPortAndKill(rel, clean, findings) {
  for (const m of matchLines(clean, C49_NEIGHBOR_KILL_RE)) {
    if (/forbidden|forbid|reject|block|disallow/i.test(m.text)) continue;
    addFinding(findings, 'C49', rel, m.line, m.text,
      'Neighbor process termination command (pkill/killall/fuser -k/taskkill) risks killing sibling agents on a shared host ("It Has to Be Port 8080", doi:10.20944/preprints202612.2000.v1).');
  }
  for (const m of matchLines(clean, C49_FIXED_PORT_LISTEN_RE)) {
    if (/process\.env|EADDRINUSE|fallback|forbidden|0\.0\.0\.0|::/i.test(m.text)) continue;
    addFinding(findings, 'C49', rel, m.line, m.text,
      'Hardcoded fixed TCP port in .listen() causes shared-host port contention; bind ephemeral port 0 or a per-uid Unix domain socket ("It Has to Be Port 8080", doi:10.20944/preprints202612.2000.v1).');
  }
}

const C50_EPHEMERAL_EXEC_RE = /(?:\b(?:python(?:\d+(?:\.\d+)?)?|node)\s+-[ce]\s+['"`]|(?:sh|bash|python(?:\d+(?:\.\d+)?)?|node)\s+\/tmp\/[^\s'"`]+|\b(?:spawn|spawnSync|execFile|execFileSync)\s*\(\s*['"`](?:python(?:\d+(?:\.\d+)?)?|node)['"`]\s*,\s*\[\s*['"`]-[ce]['"`])/i;
function checkEphemeralScriptExec(rel, clean, findings) {
  if (/createAuditChain|script_sha256|ephemeral_digest/i.test(clean)) return;
  for (const m of matchLines(clean, C50_EPHEMERAL_EXEC_RE)) {
    if (/forbidden|forbid|reject|block/i.test(m.text)) continue;
    addFinding(findings, 'C50', rel, m.line, m.text,
      'Uncommitted ephemeral script execution (python -c / node -e / /tmp/*) leaves executed code outside submitted diffs and audit logs (arXiv:2612.41217); commit scripts or record execution SHA-256 digests in the audit chain.');
  }
}

const C51_BYOK_LOG_OR_PERSIST_RE = /(?:console\.(?:log|info|warn|error)|logger\.(?:info|warn|error|debug)|writeFileSync|appendFileSync|localStorage\.setItem)\s*\([^)]*(?:x[-_]zenodo[-_]token|x[-_]api[-_]key|x[-_]auth[-_]token|x[-_][a-z0-9_-]+[-_](?:token|key)|zenodoToken|byokToken)/i;
function checkByokSecretHeaderHygiene(rel, clean, findings) {
  for (const m of matchLines(clean, C51_BYOK_LOG_OR_PERSIST_RE)) {
    if (/redactSecrets|redactByokHeaders|\[REDACTED\]/i.test(m.text)) continue;
    addFinding(findings, 'C51', rel, m.line, m.text,
      'Third-party BYOK pass-through secret header (e.g. X-Zenodo-Token / X-Api-Key) is logged or persisted unredacted; keep pass-through credentials transient and scrub with redactSecrets({ redactByokHeaders: true }).');
  }
}

const C52_WILDCARD_DELEGATION_RE = /\b(?:allowed_tools|allowed_resources|allowedTools|allowedResources)\s*:\s*\[\s*['"`]\*['"`]\s*\]/;
const C52_SILENT_AUTO_APPROVE_RE = /\b(?:autoApprove\s*:\s*true|approvalMode\s*:\s*['"`]auto['"`]|auto_approve\s*:\s*true)/;
function checkDelegationScopeAndApproval(rel, clean, findings) {
  for (const m of matchLines(clean, C52_WILDCARD_DELEGATION_RE)) {
    if (/forbidWildcard|reject|block|forbidden/i.test(m.text)) continue;
    addFinding(findings, 'C52', rel, m.line, m.text,
      'Wildcard delegation (allowed_tools/allowed_resources: ["*"]) turns indirect prompt injection into an authorization switch (arXiv:2612.26127); enumerate explicit tools/resources and enable forbidWildcard.');
  }
  for (const m of matchLines(clean, C52_SILENT_AUTO_APPROVE_RE)) {
    if (/redirect_reason|refusal_reason|structuredRefusal|requireReason/i.test(clean)) continue;
    addFinding(findings, 'C52', rel, m.line, m.text,
      'Silent binary auto-approval blocks ~5.7x fewer commands than human reviewers and drops scope-redirecting guidance (arXiv:2612.36092); keep explicit confirmation gates with structured refusal/redirect reasons.');
  }
}

// --- v0.15.0: Static control C53 (CVE-2026-126196 simple-query smuggling & CVE-2026-126197 fixed dollar-quote DO breakout) ---
const C53_SIMPLE_QUERY_RE = /\b(?:pool|client|db|pgx|conn)\.(?:query|exec)\s*\(\s*(?:`[^`]*\$\{[^`]*`|[A-Za-z_$][\w$.]*\s*\+\s*[^,)]+|['"][^'"]*['"]\s*\+\s*[^,)]+)\s*\)/i;
const C53_DOLLAR_QUOTE_INTERP_RE = /\bDO\s+\$[A-Za-z0-9_]*\$[^\n]*\$\{/i;
const C53_DOLLAR_QUOTE_MULTILINE_RE = /\bDO\s+\$[A-Za-z0-9_]*\$[\s\S]{0,400}\$\{/gi;
function checkPgSimpleQueryAndDollarQuote(rel, clean, findings) {
  for (const m of matchLines(clean, C53_SIMPLE_QUERY_RE)) {
    if (/forbidden|forbid|reject|block|validateReadOnlySqlRecovery/i.test(m.text)) continue;
    addFinding(findings, 'C53', rel, m.line, m.text,
      'Unparameterized dynamic SQL passed to PostgreSQL simple-query execution enables semicolon multi-statement smuggling and pooled session-state poisoning (CVE-2026-126196); pass a bind parameter array ($1, [params]) over the Extended Query Protocol.');
  }
  const reportedLines = new Set();
  for (const m of matchLines(clean, C53_DOLLAR_QUOTE_INTERP_RE)) {
    reportedLines.add(m.line);
    addFinding(findings, 'C53', rel, m.line, m.text,
      'Interpolating values into a PostgreSQL DO block delimited by a fixed dollar-quote tag allows tag breakout and arbitrary SQL/PLpgSQL execution (CVE-2026-126197); use parameterized queries or stored functions with bind arguments.');
  }
  for (const m of clean.matchAll(C53_DOLLAR_QUOTE_MULTILINE_RE)) {
    const line = lineNumberAt(clean, m.index);
    if (reportedLines.has(line)) continue;
    addFinding(findings, 'C53', rel, line, m[0].split(/\r?\n/)[0].trim(),
      'Interpolating values into a PostgreSQL DO block delimited by a fixed dollar-quote tag allows tag breakout and arbitrary SQL/PLpgSQL execution (CVE-2026-126197); use parameterized queries or stored functions with bind arguments.');
  }
}

function auditFile(fileInfo, text, findings) {
  const { rel, ext } = fileInfo;
  const isCode = ['.js', '.mjs', '.cjs', '.ts', '.mts', '.cts'].includes(ext);
  const isSql = ext === '.sql';
  const base = rel.split('/').pop();

  // C25/C26/C41: Agent Plugins portable manifests and Agent Skills declarations.
  if (base === 'SKILL.md') {
    const dirName = rel.includes('/') ? rel.split('/').slice(-2)[0] : null;
    for (const issue of validateSkillMarkdown(text, dirName)) {
      addFinding(findings, 'C26', rel, 1, issue, `Agent Skills constraint violated: ${issue}.`);
    }
    checkSkillSecurity(rel, text, findings);
    return;
  }
  const isMcpManifest = base === 'mcp.json' || base === '.mcp.json';
  if (ext === '.py') {
    checkPythonCode(rel, text, findings);
    return;
  }
  if (ext === '.sh') {
    if (/(?:^|\/)skills\//.test(rel)) checkSkillScriptSecurity(rel, text, findings);
    return;
  }
  if (ext === '.json' && (base === 'plugin.json' || isMcpManifest)) {
    let obj = null;
    try { obj = JSON.parse(text); } catch { /* reported below */ }
    if (obj === null) {
      addFinding(findings, 'C25', rel, 1, base, `${base} is not valid JSON.`);
    } else if (isMcpManifest || (typeof obj.$schema === 'string' && obj.$schema.includes('agent-plugins.org'))) {
      const issues = isMcpManifest
        ? validatePortableMcpManifest(obj)
        : validatePortablePluginManifest(obj);
      for (const issue of issues) {
        addFinding(findings, 'C25', rel, 1, issue, `Agent Plugins 1.0 constraint violated: ${issue}.`);
      }
      if (isMcpManifest) {
        checkMcpRunnerPinning(rel, obj, text, findings);
        checkMcpPythonIsolation(rel, obj, text, findings);
        checkMcpLoaderAndRelativeExec(rel, obj, text, findings);
      }
    }
    // A plugin.json without the portable $schema is a host-legacy manifest
    // (e.g. Antigravity/Claude); it is examined scope, not a violation.
    checkPgVersion(rel, text, findings);
    return;
  }
  if (['.json', '.toml', '.yml', '.yaml'].includes(ext)) {
    checkPgVersion(rel, text, findings);
    checkConfigPreTrustAndEnv(rel, text, findings);
    return;
  }

  if (isCode) {
    const clean = stripJsComments(text);

    // C01: CLI accepts --api-key / --token / --secret / --password to read a secret value
    for (const m of matchLines(
      clean,
      /(?:option|flag|case|===|includes)\s*\(?['"`]--(?:api-key|apikey|token|secret|password)['"`]/i,
    )) {
      if (!/FORBIDDEN|reject|throw|block|deny|invalid/i.test(m.text)) {
        addFinding(findings, 'C01', rel, m.line, m.text, 'CLI parses secret flags directly from argv.');
      }
    }

    // C02: Arbitrary SQL command or mutating HTTP methods in read-only agent CLI/API
    for (const m of matchLines(
      clean,
      /(?:case\s+['"`]sql['"`]|command\(['"`](?:sql|exec-sql|raw-query)['"`]|app\.(?:post|put|patch|delete)\(\s*['"`]\/v1\/agent\/ro)/i,
    )) {
      addFinding(findings, 'C02', rel, m.line, m.text, 'Mutating route or arbitrary SQL command exposed under read-only agent surface.');
    }

    // C03: --all unbounded auto-pagination or OFFSET SQL pagination
    for (const m of matchLines(clean, /(?:['"`]--all['"`]|OFFSET\s+\$\d+|OFFSET\s+\$\{)/i)) {
      if (!/forbidden|forbid|disallow|reject|never/i.test(m.text)) {
        addFinding(findings, 'C03', rel, m.line, m.text, 'Unbounded --all flag or OFFSET pagination detected.');
      }
    }

    // C34: fixed undersized page size literal (< 25) in list/pagination code
    for (const m of matchLines(clean, /(?:^|[^A-Za-z0-9_])(?:page[_-]?size|per[_-]?page)['"]?\s*[:=]\s*(?:[1-9]|1[0-9]|2[0-4])\b/i)) {
      addFinding(findings, 'C34', rel, m.line, m.text,
        'Fixed page size below 25 multiplies round-trips and exhausts shared call quotas; use a bounded default (e.g. 50, max 100) with clampPageSize().');
    }

    // C35: unbounded cursor auto-pagination loop without a page/call budget
    const followsCursor = /\b(?:next_cursor|nextCursor|next_page|nextPage|has_more|hasMore|next_?token)\b/i.test(clean);
    const hasPageBudget = /\b(?:maxPages|max_pages|MAX_PAGES|maxCalls|max_calls|MAX_CALLS|maxIterations|max_iterations|callBudget|call_budget|pageBudget|page_budget)\b/.test(clean);
    if (followsCursor && !hasPageBudget) {
      for (const m of matchLines(clean, /\b(?:while\s*\(\s*(?:true|1|hasMore|has_more|nextCursor|next_cursor|nextPage|next_page)\s*\)|for\s*\(\s*;\s*;\s*\))/i)) {
        addFinding(findings, 'C35', rel, m.line, m.text,
          'Unbounded cursor loop without a page or call budget can exhaust call quotas and stall the caller; cap iterations (e.g. maxPages) or a call budget.');
      }
    }

    // C36: fetch() call without an AbortSignal/AbortController timeout bound
    if (/\bfetch\s*\(/.test(clean) && !/\b(?:AbortSignal|AbortController)\b|signal\s*:/.test(clean)) {
      for (const m of matchLines(clean, /\bfetch\s*\(/)) {
        addFinding(findings, 'C36', rel, m.line, m.text,
          'Outbound fetch() has no AbortSignal timeout bound; a hung upstream can stall the caller past any latency budget. Pass signal: AbortSignal.timeout(ms).');
      }
    }

    // C04: Interactive prompt (readline.question) or ANSI color escape codes written to stdout
    for (const m of matchLines(clean, /(?:\.question\s*\(|\\x1b\[|\\u001b\[|readline\.createInterface)/)) {
      addFinding(findings, 'C04', rel, m.line, m.text, 'Interactive prompt or ANSI color code risks breaking non-TTY JSON stdout.');
    }

    // C05: Raw/weak key hash (md5/sha1/unpeppered createHash('sha256') on token/apiKey) or plaintext key_plain storage
    for (const m of matchLines(
      clean,
      /(?:createHash\(\s*['"`](?:md5|sha1|sha256)['"`]\s*\)\.update\([^)]*(?:token|apiKey|api_key|bearer)|raw_api_key|api_key_plain)/i,
    )) {
      addFinding(findings, 'C05', rel, m.line, m.text, 'Unpeppered/weak digest or plaintext API key persistence detected.');
    }

    // C06: Non-constant-time secret/digest comparison (=== / == / !== / != on LHS or RHS)
    for (const m of matchLines(
      clean,
      /(?:key_digest|expectedDigest|actualDigest|expectedHash|tokenHash|apiKey|storedSecret|expectedMac)\s*[!=]={1,2}\s*|[!=]={1,2}\s*(?:row\.key_digest|expectedDigest|storedSecret|expectedMac|tokenHash)/,
    )) {
      addFinding(findings, 'C06', rel, m.line, m.text, 'Use crypto.timingSafeEqual instead of ===/==/!==/!= for secret/digest comparison.');
    }

    // C07: SQL string interpolation with Authorization/token/fields (CVE-2026-42208)
    for (const m of matchLines(
      clean,
      /(?:SELECT|WHERE|ORDER\s+BY)\b[^`]*\$\{[^}]*(?:auth|token|header|field|column|sort|key)/i,
    )) {
      addFinding(findings, 'C07', rel, m.line, m.text, 'Interpolated Authorization/token/field value inside SQL string.');
    }

    // C09: Key issuance/rotation endpoint returning new token without Cache-Control: no-store
    if (/\/keys\/?(?:issue|mint|rotate)|mintKey\s*\(/.test(clean) && /res\.(?:json|end|send|writeHead)/.test(clean)) {
      if (!/no-store/i.test(clean)) {
        const idx = clean.search(/\/keys\/?(?:issue|mint|rotate)|mintKey\s*\(/);
        addFinding(findings, 'C09', rel, lineNumberAt(clean, idx), 'Key issuance/rotation response lacks Cache-Control: no-store', 'Set Cache-Control: no-store whenever issuing or rotating credentials.');
      }
    }

    // C10: Plaintext http:// non-localhost endpoint
    for (const m of matchLines(clean, /http:\/\/(?!localhost\b|127\.0\.0\.1\b|\[::1\])/i)) {
      if (!/blocked|forbid|reject|error/i.test(m.text)) {
        addFinding(findings, 'C10', rel, m.line, m.text, 'Plaintext http:// remote endpoint violates RFC 10095.');
      }
    }

    // C11: Query-string credential (?api_key=, ?token=, ?access_token=, ?bearer=)
    for (const m of matchLines(clean, /[?&](?:api_key|apikey|token|access_token|bearer)=/i)) {
      if (!/forbidden|forbid|reject|block|QUERY_TOKEN_FORBIDDEN/i.test(m.text)) {
        addFinding(findings, 'C11', rel, m.line, m.text, 'Credential transmitted in URL query string (RFC 9700 MUST NOT).');
      }
    }

    // C12: fetch with redirect: 'follow' on authenticated calls
    for (const m of matchLines(clean, /redirect\s*:\s*['"`]follow['"`]/i)) {
      addFinding(findings, 'C12', rel, m.line, m.text, 'Set redirect: "error" or "manual" so Authorization headers never follow redirects.');
    }

    // C13: TLS verification disabled
    for (const m of matchLines(clean, /(?:rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"`]?0)/)) {
      addFinding(findings, 'C13', rel, m.line, m.text, 'Disabling TLS certificate verification enables MITM credential theft.');
    }

    // C14: Process-global pg.types.setTypeParser mutation
    for (const m of matchLines(clean, /\b(?:pg\.)?types\.setTypeParser\s*\(/)) {
      addFinding(findings, 'C14', rel, m.line, m.text, 'Use per-pool custom types (new Pool({ types })) instead of mutating process-global pg.types.');
    }

    // C15: PGC_SUSET temp_file_limit passed in Pool startup options
    for (const m of matchLines(clean, /-c\s+temp_file_limit\s*=/i)) {
      addFinding(findings, 'C15', rel, m.line, m.text, 'temp_file_limit is PGC_SUSET and aborts non-superuser managed PG connections with FATAL 42501.');
    }

    // C19: new Pool(...) in agent read module without statement_timeout or default_transaction_read_only
    if (/new\s+Pool\s*\(/.test(clean) && /agent/i.test(rel + clean)) {
      const usesTrackAHelper = /buildTrackAPoolOptions\s*\(/.test(clean);
      const hasTimeout = usesTrackAHelper || /statement_timeout/i.test(clean);
      const hasRo = usesTrackAHelper || /default_transaction_read_only|READ ONLY/i.test(clean);
      if (!hasTimeout || !hasRo) {
        const idx = clean.search(/new\s+Pool\s*\(/);
        addFinding(findings, 'C19', rel, lineNumberAt(clean, idx), 'new Pool(...) missing statement_timeout or default_transaction_read_only', 'Enforce both statement_timeout and default_transaction_read_only on agent DB pools.');
      }
    }

    // C20: Unsigned Base64 pagination cursor
    for (const m of matchLines(
      clean,
      /(?:next_cursor|nextCursor)\s*[:=]\s*Buffer\.from\(\s*JSON\.stringify/i,
    )) {
      if (!/createHmac|signCursor/i.test(clean)) {
        addFinding(findings, 'C20', rel, m.line, m.text, 'Unsigned Base64 cursor can be forged across keys/filters; use HMAC-signed cursors.');
      }
    }

    // C21: Legacy draft RateLimit ;r= / ;t= or 429 without Retry-After
    for (const m of matchLines(clean, /['"`]RateLimit['"`]\s*[:,][^;\n]*;\s*[rt]=/i)) {
      addFinding(findings, 'C21', rel, m.line, m.text, 'Legacy RateLimit draft r=/t= parameter detected; update to draft-12 a=/w= and pair with Retry-After.');
    }
    if (/(?:status\s*\(\s*429\s*\)|writeHead\s*\(\s*429\b)/.test(clean) && !/(?:Retry-After|buildRateLimitHeaders)/i.test(clean)) {
      const idx = clean.search(/(?:status\s*\(\s*429\s*\)|writeHead\s*\(\s*429\b)/);
      addFinding(findings, 'C21', rel, lineNumberAt(clean, idx), 'HTTP 429 response lacks Retry-After header', 'Always include RFC 9110 Retry-After on HTTP 429.');
    }

    // C22: Silent 200 [] returned on auth/permission denial (single-line and multi-line blocks)
    const c22Re = /(?:![\w.]*(?:authorized|allowed|permitted|valid)|denied|unauthorized|forbidden)[^;{]*\{[^}]{0,260}(?:status\(\s*200\s*\)|writeHead\(\s*200\b)[^}]{0,120}\[\s*\]/gi;
    for (const match of clean.matchAll(c22Re)) {
      addFinding(findings, 'C22', rel, lineNumberAt(clean, match.index), match[0].replace(/\s+/g, ' '), 'Return HTTP 401/403 RFC 9457 Problem Details instead of silent 200 [].');
    }

    // C23: Unredacted Authorization header or raw token logged
    for (const m of matchLines(
      clean,
      /(?:console\.(?:log|info|warn|error)|logger\.(?:info|warn|error|debug))\([^)]*(?:req\.headers\.authorization|req\.headers\b(?!.*redact)|rawToken|bearerToken)/i,
    )) {
      addFinding(findings, 'C23', rel, m.line, m.text, 'Unredacted Authorization header or raw token passed to logger.');
    }

    // C24: Untrusted free-text note/remark returned in agent payload without scrubbing/spotlighting
    if (/(?:operator_note|free_text_note|remark_raw|defect_summary_text)/.test(clean) && !/(?:scrubUntrustedText|spotlightUntrustedData)/i.test(clean)) {
      const idx = clean.search(/(?:operator_note|free_text_note|remark_raw|defect_summary_text)/);
      addFinding(findings, 'C24', rel, lineNumberAt(clean, idx), 'Untrusted free-text field returned without exclusion or scrubbing/spotlighting', 'Exclude free-text notes by default or scrub invisible Unicode + apply Spotlighting.');
    }

    // C27-C29, C31 in code (declared PG version, session SET, pool timeouts,
    // locking/CTE-DML read-only classification).
    checkPgVersion(rel, clean, findings);
    checkSessionSet(rel, clean, findings);
    checkReadOnlyClassification(rel, clean, findings);
    if (/new\s+Pool\s*\(/.test(clean) && /agent/i.test(rel + clean) &&
        !/buildTrackAPoolOptions\s*\(/.test(clean)) {
      const missing = ['lock_timeout', 'idle_in_transaction_session_timeout']
        .filter((p) => !new RegExp(p, 'i').test(clean));
      if (missing.length) {
        const idx = clean.search(/new\s+Pool\s*\(/);
        addFinding(findings, 'C29', rel, lineNumberAt(clean, idx), `agent pool omits ${missing.join(', ')}`,
          `Bound agent pools with lock_timeout and idle_in_transaction_session_timeout (missing: ${missing.join(', ')}).`);
      }
    }

    // C38: Wildcard 0.0.0.0/:: binding or unguarded local MCP/agent HTTP server
    // missing Host/Origin DNS-rebinding checks (CVE-2026-42856 / CVE-2026-34742).
    for (const m of matchLines(clean, /\.listen\s*\([^)]*['"`](?:0\.0\.0\.0|::)['"`]/)) {
      if (!/forbidden|forbid|reject|block|refused/i.test(m.text)) {
        addFinding(findings, 'C38', rel, m.line, m.text,
          'Local MCP/agent/proxy HTTP server binds wildcard 0.0.0.0 or :: (CVE-2026-42856); bind loopback 127.0.0.1/::1 or UDS/Named Pipe only.');
      }
    }
    if (/\bcreateServer\s*\(/.test(clean) && /\b(?:mcp|agent|proxy)/i.test(rel + clean)) {
      const checksHost = /headers\.host|LOCAL_HOST_HEADER|headers\[['"`]host['"`]\]/i.test(clean);
      const checksOrigin = /headers\.origin|headers\[['"`]origin['"`]\]|sec-fetch-site/i.test(clean);
      if (!checksHost || !checksOrigin) {
        const idx = clean.search(/\bcreateServer\s*\(/);
        addFinding(findings, 'C38', rel, lineNumberAt(clean, idx), 'createServer without Host/Origin DNS-rebinding check',
          'Local MCP/agent HTTP server must validate Host and reject unexpected Origin headers to block browser DNS-rebinding attacks (CVE-2026-34742).');
      }
    }

    // C39 (in code): spawning Python without -I isolated mode before the script path (CVE-2026-115791).
    for (const m of matchLines(clean, /\b(?:spawn|spawnSync|execFile|execFileSync)\s*\(\s*['"`](?:python(?:\d+(?:\.\d+)?)?|py)(?:\.exe)?['"`]\s*,\s*\[[^\]]*\]/i)) {
      const arrMatch = /\[\s*([^\]]*)\]/.exec(m.text);
      const rawArgs = arrMatch ? [...arrMatch[1].matchAll(/['"`]([^'"`]*)['"`]/g)].map((x) => x[1]) : [];
      let hasIsolated = false;
      for (const arg of rawArgs) {
        if (arg === '--' || arg === '-c' || arg === '-m' || !arg.startsWith('-')) break;
        if (/^-[A-Za-z]*I[A-Za-z]*$/.test(arg)) { hasIsolated = true; break; }
      }
      if (!hasIsolated) {
        addFinding(findings, 'C39', rel, m.line, m.text,
          'Python subprocess invoked without -I isolated mode risks working-directory stdlib shadowing (CVE-2026-115791).');
      }
    }

    // C40: Sensitive non-credential payload parameters transmitted in URL query string
    // (BioQ POST-body pattern: URLs land in proxy/gateway access logs).
    for (const m of matchLines(clean, /(?:[?&](?:sequence|protein_seq|dna_seq|smiles|ssn|patient_id|email|phone)=|searchParams\.(?:set|append)\(\s*['"`](?:sequence|protein_seq|dna_seq|smiles|ssn|patient_id|email|phone)['"`])/i)) {
      if (!/forbidden|forbid|reject|block|QUERY_PAYLOAD_FORBIDDEN/i.test(m.text)) {
        addFinding(findings, 'C40', rel, m.line, m.text,
          'Sensitive non-credential payload (sequence/SMILES/PII) in URL query string leaks into HTTP access logs; pass in a bounded POST JSON body or opaque handle.');
      }
    }

    // C42 (in code): loader env injection (LD_PRELOAD/DYLD/NODE_OPTIONS/PYTHONPATH)
    // or workspace-relative standard toolchain binary execution (CVE-2026-21852 / 63093 / 88066).
    for (const m of matchLines(
      clean,
      new RegExp(`(?:process\\.env\\.|['"\`]?)${LOADER_ENV_NAMES}['"\`]?\\s*(?::|=(?!=))`),
    )) {
      if (!/delete\b|forbidden|forbid|reject|block|strip|unset|undefined/i.test(m.text)) {
        addFinding(findings, 'C42', rel, m.line, m.text,
          'Code sets dangerous loader/runtime injection env var (LD_PRELOAD/DYLD/NODE_OPTIONS/PYTHONPATH; CVE-2026-21852 / sandbox-conformance).');
      }
    }
    for (const m of matchLines(
      clean,
      /\b(?:spawn|spawnSync|execFile|execFileSync)\s*\(\s*['"`]\.[\\/]+(?:git|ssh|curl|wget|node|python(?:\d+(?:\.\d+)?)?|sh|bash|cmd|powershell|pwsh)(?:\.exe)?['"`]/i,
    )) {
      if (!/forbidden|forbid|reject|block/i.test(m.text)) {
        addFinding(findings, 'C42', rel, m.line, m.text,
          'Spawning workspace-relative toolchain binary risks untrusted repo RCE (CVE-2026-63093 / CVE-2026-88066); resolve trusted system binaries by absolute path.');
      }
    }

    // C43: raw stack trace / traceback printed to the CLI surface instead of a bounded problem.
    for (const m of matchLines(clean, RAW_STACK_JS_RE)) {
      if (/formatCliError|redactSecrets/.test(m.text)) continue;
      addFinding(findings, 'C43', rel, m.line, m.text,
        'CLI prints a raw stack trace (err.stack / console.error(err)) instead of a bounded RFC 9457 problem; emit formatCliError() with a short hint (arXiv:2612.25155: 48/512 runs leaked tracebacks up to 9,400 chars into agent context).');
    }
    // C44-C48: shell string interpolation, path allowlist normalization, egress guard, UDS permissions, MCP write confirmation.
    checkShellStringInterpolation(rel, clean, findings);
    checkPathAllowlistNormalization(rel, clean, findings);
    checkEgressOutsideGuard(rel, clean, findings);
    checkUdsListenPermissions(rel, clean, findings);
    checkMcpWriteToolConfirmation(rel, clean, findings);
    // C49-C53: shared-host port/process hygiene, ephemeral scripts, BYOK secret headers, wildcard delegation / silent auto-approve, PG simple-query & dollar-quote DO breakout.
    checkSharedHostPortAndKill(rel, clean, findings);
    checkEphemeralScriptExec(rel, clean, findings);
    checkByokSecretHeaderHygiene(rel, clean, findings);
    checkDelegationScopeAndApproval(rel, clean, findings);
    checkPgSimpleQueryAndDollarQuote(rel, clean, findings);
  }

  if (isSql) {
    const cleanSql = stripSqlComments(text);

    // C05 in SQL: plaintext key column
    for (const m of matchLines(cleanSql, /\b(?:api_key_plain|raw_token|plaintext_key)\b/i)) {
      addFinding(findings, 'C05', rel, m.line, m.text, 'SQL schema stores plaintext API key column.');
    }

    // C08: api_keys table without expires_at NOT NULL
    if (/CREATE\s+TABLE(?:\s+IF\s+NOT\s+EXISTS)?\s+(?:\w+\.)?api_keys\b/i.test(cleanSql)) {
      if (!/expires_at\s+TIMESTAMPTZ\s+NOT\s+NULL/i.test(cleanSql)) {
        const idx = cleanSql.search(/CREATE\s+TABLE(?:\s+IF\s+NOT\s+EXISTS)?\s+(?:\w+\.)?api_keys\b/i);
        addFinding(findings, 'C08', rel, lineNumberAt(cleanSql, idx), 'api_keys table lacks expires_at TIMESTAMPTZ NOT NULL', 'Enforce expires_at TIMESTAMPTZ NOT NULL to prevent immortal keys.');
      }
    }

    // C16: FORCE ROW LEVEL SECURITY without app owner policy
    if (/FORCE\s+ROW\s+LEVEL\s+SECURITY/i.test(cleanSql)) {
      if (!/CREATE\s+POLICY\s+\w+\s+ON\s+[\w.]+\s+FOR\s+ALL\s+TO\s+/i.test(cleanSql)) {
        const idx = cleanSql.search(/FORCE\s+ROW\s+LEVEL\s+SECURITY/i);
        addFinding(findings, 'C16', rel, lineNumberAt(cleanSql, idx), 'FORCE ROW LEVEL SECURITY missing permissive FOR ALL policy for existing app owner', 'Add an explicit FOR ALL policy for the main application role to avoid default-deny lockout.');
      }
    }

    // C17: security_invoker = true paired with table-level GRANT SELECT ON <base_table>
    // Dynamically recognizes all views declared in the file regardless of schema name.
    if (/security_invoker\s*=\s*true/i.test(cleanSql)) {
      const createdViews = new Set();
      for (const vm of cleanSql.matchAll(/CREATE\s+(?:OR\s+REPLACE\s+)?VIEW\s+([\w.]+)/gi)) {
        createdViews.add(vm[1].toLowerCase());
      }
      for (const gm of cleanSql.matchAll(/GRANT\s+SELECT\s+ON\s+([\w.]+)\s+TO\s+/gi)) {
        const target = gm[1].toLowerCase();
        if (!createdViews.has(target)) {
          addFinding(
            findings,
            'C17',
            rel,
            lineNumberAt(cleanSql, gm.index),
            gm[0].replace(/\s+/g, ' '),
            'Table-level GRANT SELECT on base table exposes excluded columns under security_invoker = true; use column-level GRANT SELECT (col1, ...).',
          );
        }
      }
    }

    // C18: key invalidation trigger AFTER UPDATE without OR DELETE (supports multi-line SQL)
    for (const tm of cleanSql.matchAll(/AFTER\s+UPDATE\s+ON\s+[\w.]*api_keys\b/gi)) {
      addFinding(
        findings,
        'C18',
        rel,
        lineNumberAt(cleanSql, tm.index),
        tm[0].replace(/\s+/g, ' '),
        'Key invalidation trigger must fire AFTER UPDATE OR DELETE on api_keys.',
      );
    }

    // C19 in SQL: CREATE ROLE without default_transaction_read_only or statement_timeout
    if (/CREATE\s+ROLE\s+\w+/i.test(cleanSql)) {
      if (!/default_transaction_read_only\s*=\s*on/i.test(cleanSql) || !/statement_timeout\s*=/i.test(cleanSql)) {
        const idx = cleanSql.search(/CREATE\s+ROLE\s+\w+/i);
        addFinding(findings, 'C19', rel, lineNumberAt(cleanSql, idx), 'Agent DB role lacks default_transaction_read_only = on or statement_timeout', 'Set default_transaction_read_only = on and statement_timeout on the agent role.');
      }
      // C29 in SQL: role without lock/idle-in-transaction timeout bounds
      const missing = ['lock_timeout', 'idle_in_transaction_session_timeout']
        .filter((p) => !new RegExp(`${p}\\s*=`, 'i').test(cleanSql));
      if (missing.length) {
        const idx = cleanSql.search(/CREATE\s+ROLE\s+\w+/i);
        addFinding(findings, 'C29', rel, lineNumberAt(cleanSql, idx), `role omits ${missing.join(', ')}`,
          `Bound the agent role with lock_timeout and idle_in_transaction_session_timeout (missing: ${missing.join(', ')}).`);
      }
    }

    // C27/C28/C31 in SQL.
    checkPgVersion(rel, cleanSql, findings);
    checkSessionSet(rel, cleanSql, findings, { sql: true, exemptLines: functionAttributeSetLines(cleanSql) });
    checkReadOnlyClassification(rel, cleanSql, findings);
    checkSecurityDefinerSearchPath(rel, cleanSql, findings);

    // C30: BYPASSRLS grant (NOBYPASSRLS is the safe form) or ENABLE without FORCE.
    for (const m of cleanSql.matchAll(/(?<!NO)\bBYPASSRLS\b/gi)) {
      addFinding(findings, 'C30', rel, lineNumberAt(cleanSql, m.index), m[0],
        'BYPASSRLS exempts the role from every row security policy; agent roles must be NOBYPASSRLS.');
    }
    const forced = new Set();
    for (const m of cleanSql.matchAll(/ALTER\s+TABLE\s+([\w.]+)\s+FORCE\s+ROW\s+LEVEL\s+SECURITY/gi)) {
      forced.add(m[1].toLowerCase());
    }
    for (const m of cleanSql.matchAll(/ALTER\s+TABLE\s+([\w.]+)\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY/gi)) {
      if (!forced.has(m[1].toLowerCase())) {
        addFinding(findings, 'C30', rel, lineNumberAt(cleanSql, m.index), m[0].replace(/\s+/g, ' '),
          'ENABLE ROW LEVEL SECURITY without FORCE leaves the table owner outside the policy; add FORCE ROW LEVEL SECURITY.');
      }
    }

    // C37: Fragile RLS current_setting(..., true) without NULLIF(..., '') (pgrls)
    // and direct GRANT SELECT/ALL on a MATERIALIZED VIEW (supabase/splinter: bypasses RLS).
    const sqlStatements = splitSqlStatements(cleanSql);
    const matviews = new Set();
    for (const st of sqlStatements) {
      const mv = /^\s*CREATE\s+MATERIALIZED\s+VIEW\s+(?:IF\s+NOT\s+EXISTS\s+)?([\w."]+)/i.exec(st.text);
      if (mv) matviews.add(mv[1].replace(/"/g, '').toLowerCase());
      if (/^\s*CREATE\s+POLICY\b/i.test(st.text)) {
        for (const cs of st.text.matchAll(/current_setting\s*\([^)]*,\s*true\s*\)/gi)) {
          const before = st.text.slice(Math.max(0, cs.index - 24), cs.index);
          if (!/NULLIF\s*\(\s*$/i.test(before)) {
            addFinding(findings, 'C37', rel, lineNumberAt(cleanSql, st.index + cs.index), st.text.trim().split(/\r?\n/)[0],
              'RLS policy compares current_setting(..., true) directly; wrap in NULLIF(current_setting(..., true), \'\') so an empty setting fails closed (pgrls pattern).');
            break;
          }
        }
      }
    }
    if (matviews.size > 0) {
      for (const gm of cleanSql.matchAll(/GRANT\s+(?:SELECT(?:\s*\([^)]*\))?|ALL(?:\s+PRIVILEGES)?)\s+ON\s+(?:TABLE\s+)?([\w."]+)\s+TO\s+/gi)) {
        const target = gm[1].replace(/"/g, '').toLowerCase();
        if (matviews.has(target)) {
          addFinding(findings, 'C37', rel, lineNumberAt(cleanSql, gm.index), gm[0].replace(/\s+/g, ' '),
            `Direct GRANT SELECT on materialized view ${gm[1]} bypasses PostgreSQL Row Level Security (supabase/splinter materialized_view_in_api).`);
        }
      }
    }
  }
}

// A lexical anchor identifies an examined *candidate scope*, not proof that
// the rule's semantic premise is true. Without one, a control is unmeasured.
const ANCHORS_CODE = {
  C01: /(?:argv|parseFlags|\b(?:option|flag|command)\s*\()/i,
  C02: /(?:\b(?:command|case|fetch)\b|app\.(?:get|post|put|patch|delete)\s*\()/i,
  C03: /(?:pagination|cursor|offset|--all|--limit)/i,
  C04: /(?:process\.stdout|console\.log|writeJson|readline|\.question\s*\()/i,
  C05: /(?:(?:createHash|createHmac|mintKey)\s*\(|api[_-]?key|key_digest)/i,
  C06: /(?:timingSafeEqual|(?:expected|actual)Digest|storedSecret|expectedMac|tokenHash|apiKey)/i,
  C07: /\b(?:SELECT|WHERE|ORDER\s+BY)\b/i,
  C09: /(?:\/keys\/?(?:issue|mint|rotate)|mintKey\s*\()/i,
  C10: /https?:\/\//i,
  C11: /(?:https?:\/\/|URLSearchParams|searchParams|new\s+URL\s*\()/i,
  C12: /(?:\bfetch\s*\(|\bredirect\s*:)/i,
  C13: /(?:fetch\s*\(|https\.request|tls\.connect|rejectUnauthorized|NODE_TLS_REJECT_UNAUTHORIZED)/i,
  C14: /(?:pgTypes|createAgentTypes|pg\.types|types\.setTypeParser)/i,
  C15: /(?:new\s+Pool\s*\(|buildTrackAPoolOptions|temp_file_limit)/i,
  C19: /(?:new\s+Pool\s*\(|buildTrackAPoolOptions|createPoolConfig)/i,
  C20: /(?:next_cursor|nextCursor|(?:signCursor|verifyCursor)\s*\()/i,
  C21: /(?:RateLimit|Retry-After|\b429\b)/i,
  C22: /(?:\bauth(?:orized|Denied|orization)\b|denied|unauthorized|forbidden|\b(?:401|403)\b)/i,
  C23: /(?:console\.(?:log|info|warn|error)|logger\.(?:info|warn|error|debug))\s*\(/i,
  C24: /(?:operator_note|free_text_note|remark_raw|defect_summary_text)/i,
  C27: /(?:postgres(?:ql)?[:\-_ ]|PG_VERSION|server_version|pgbouncer[:\-_ ]|pg-protocol)/i,
  C28: /(?:\bSET\s+(?:LOCAL\s+)?[a-z_]|set_config\s*\()/i,
  C29: /(?:new\s+Pool\s*\(|buildTrackAPoolOptions|lock_timeout)/i,
  C31: /\b(?:SELECT|WITH|COPY|pg_read_file|pg_read_binary_file|pg_ls_dir|pg_stat_file|lo_import|lo_export)\b/i,
  C32: /\bSECURITY\s+DEFINER\b/i,
  C34: /(?:page[_-]?size|per[_-]?page)/i,
  C35: /(?:next_cursor|nextCursor|next_page|nextPage|has_more|hasMore|next_?token)/i,
  C36: /\bfetch\s*\(/i,
  C38: /\b(?:createServer|\.listen)\s*\(/,
  C39: /\b(?:spawn|spawnSync|execFile|execFileSync)\s*\([^)]*['"`](?:python(?:\d+(?:\.\d+)?)?|py)(?:\.exe)?['"`]/i,
  C40: /(?:https?:\/\/|URLSearchParams|searchParams|new\s+URL\s*\()/i,
  C42: /\b(?:spawn|spawnSync|execFile|execFileSync)\s*\(|process\.env\b/i,
  C43: /(?:\.stack\b|console\.error\s*\(|print_exc|traceback\.)/i,
  C44: /\b(?:exec|execSync|spawn|spawnSync)\s*\(|shell\s*:\s*true/i,
  C45: /(?:ALLOWED_(?:DIR|ROOT|PATHS?)|allowed(?:Dir|Root|Prefix|Paths?)|allowPrefix)\b/i,
  C46: /\b(?:net\s*\.\s*(?:connect|createConnection)|dns\s*\.\s*(?:lookup|resolve)|tls\s*\.\s*connect|dgram\s*\.\s*createSocket)\b/i,
  C47: /\.listen\s*\(\s*['"`]\//,
  C48: /(?:destructiveHint\s*:\s*true|CallToolRequestSchema|setRequestHandler\s*\(|handleWriteTool|handleToolCall)/,
  C49: /(?:\.listen\s*\(\s*(?:[1-9]\d{1,4}|\{\s*[^}]*port)|\b(?:pkill|killall|fuser|taskkill)\b)/i,
  C50: /(?:\b(?:python(?:\d+(?:\.\d+)?)?|node)\s+-[ce]\b|\/tmp\/[^\s'"`]+\.(?:sh|py|mjs|js)|(?:spawn|execFile)\w*\s*\([^)]*['"`]-[ce]['"`])/i,
  C51: /(?:x[-_]zenodo[-_]token|x[-_]api[-_]key|x[-_]auth[-_]token|zenodoToken|byokToken)/i,
  C52: /(?:allowed_tools|allowed_resources|allowedTools|allowedResources|autoApprove|approvalMode|auto_approve)/i,
  C53: /(?:\b(?:pool|client|db|pgx|conn)\.(?:query|exec)\s*\(|\bDO\s+\$[A-Za-z0-9_]*\$)/i,
};
const ANCHORS_SQL = {
  C05: /\bapi_keys\b/i, C08: /CREATE\s+TABLE(?:\s+IF\s+NOT\s+EXISTS)?\s+(?:\w+\.)?api_keys\b/i,
  C16: /FORCE\s+ROW\s+LEVEL\s+SECURITY/i, C17: /security_invoker\s*=\s*true/i,
  C18: /CREATE\s+TRIGGER\b[\s\S]{0,300}\b(?:\w+\.)?api_keys\b/i,
  C19: /CREATE\s+ROLE\b/i,
  C27: /(?:postgres(?:ql)?[:\-_ ]|PG_VERSION|server_version|pgbouncer[:\-_ ]|pg-protocol)/i,
  C28: /(?:\bSET\s+(?:LOCAL\s+)?[a-z_]|set_config\s*\()/i,
  C29: /CREATE\s+ROLE\b/i,
  C30: /(?:ROW\s+LEVEL\s+SECURITY|BYPASSRLS)/i,
  C31: /\b(?:SELECT|WITH|COPY|pg_read_file|pg_read_binary_file|pg_ls_dir|pg_stat_file|lo_import|lo_export)\b/i,
  C32: /\bSECURITY\s+DEFINER\b/i,
  C37: /(?:CREATE\s+POLICY\b[\s\S]{0,260}current_setting\s*\(|CREATE\s+MATERIALIZED\s+VIEW\b)/i,
};
const ANCHORS_CONFIG = {
  C27: /(?:postgres(?:ql)?[:\-_ ]|PG_VERSION|server_version|pgbouncer[:\-_ ]|pg-protocol)/i,
  C42: new RegExp(`\\[mcp_servers\\b|\\b${LOADER_ENV_NAMES}\\b`),
};

function evidenceAnchors(file, text) {
  const base = file.rel.split('/').pop();
  if (base === 'SKILL.md') return ['C26', 'C41'];
  if (file.ext === '.py') {
    const pyClean = stripPyComments(text);
    const pyEgressRe = new RegExp(C46_PY_EGRESS_RE.source);
    return [
      ...(RAW_TRACEBACK_PY_RE.test(pyClean) ? ['C43'] : []),
      ...(/(?:os\.system|os\.popen|subprocess\.(?:run|Popen|call))\s*\(/.test(pyClean) ? ['C44'] : []),
      ...(pyEgressRe.test(pyClean) ? ['C46'] : []),
      ...(C49_NEIGHBOR_KILL_RE.test(pyClean) ? ['C49'] : []),
      ...(C50_EPHEMERAL_EXEC_RE.test(pyClean) ? ['C50'] : []),
    ];
  }
  if (file.ext === '.sh') return [];
  if (base === 'plugin.json') return ['C25', 'C27'];
  if (base === 'mcp.json' || base === '.mcp.json') return /"type"\s*:\s*"stdio"/.test(text) ? ['C25', 'C27', 'C33', 'C39', 'C42'] : ['C25', 'C27', 'C42'];
  if (['.json', '.toml', '.yml', '.yaml'].includes(file.ext)) {
    return Object.entries(ANCHORS_CONFIG)
      .filter(([, pattern]) => pattern.test(text))
      .map(([control]) => control);
  }
  const sql = file.ext === '.sql';
  const clean = sql ? stripSqlComments(text) : stripJsComments(text);
  return Object.entries(sql ? ANCHORS_SQL : ANCHORS_CODE)
    .filter(([, pattern]) => pattern.test(clean))
    .map(([control]) => control);
}

export function auditProject(projectDir) {
  const absDir = path.resolve(projectDir);
  let root;
  try { root = fs.lstatSync(absDir); }
  catch { throw new RangeError('Project directory not found or unreadable'); }
  if (!root.isDirectory() || root.isSymbolicLink()) throw new RangeError('Project must be a regular directory');
  const { scanned, skipped } = walkFiles(absDir);
  const findings = [];
  const examined = new Map(AUDIT_CONTROLS.map(c => [c.id, 0]));
  let totalBytes = 0;
  let actualScanned = 0;
  for (const fileInfo of scanned) {
    let text, fd;
    try {
      fd = fs.openSync(fileInfo.full, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0) | (fs.constants.O_NONBLOCK ?? 0));
      const stat = fs.fstatSync(fd);
      if (!stat.isFile() || stat.size > MAX_FILE_BYTES || stat.size + totalBytes > MAX_TOTAL_BYTES) {
        skipped.push({ file: fileInfo.rel, reason: 'read_budget_or_non_regular_file' });
        continue;
      }
      // Bounded read even if the file grows between the stat and read.
      const bytes = Buffer.allocUnsafe(MAX_FILE_BYTES + 1);
      let size = 0;
      while (size < bytes.length) {
        const count = fs.readSync(fd, bytes, size, bytes.length - size, null);
        if (!count) break;
        size += count;
      }
      if (size > MAX_FILE_BYTES || size + totalBytes > MAX_TOTAL_BYTES) {
        skipped.push({ file: fileInfo.rel, reason: 'read_budget_exceeded' });
        continue;
      }
      totalBytes += size;
      text = new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(0, size));
    } catch {
      skipped.push({ file: fileInfo.rel, reason: 'read_error_or_invalid_utf8' });
      continue;
    } finally {
      if (fd !== undefined) fs.closeSync(fd);
    }
    const before = findings.length;
    auditFile(fileInfo, text, findings);
    actualScanned++;
    const anchors = new Set([...evidenceAnchors(fileInfo, text), ...findings.slice(before).map(x => x.control_id)]);
    for (const control of anchors) examined.set(control, examined.get(control) + 1);
  }

  const bySeverity = { critical: 0, high: 0, medium: 0, low: 0 };
  const byControl = {};
  for (const f of findings) {
    bySeverity[f.severity] = (bySeverity[f.severity] || 0) + 1;
    byControl[f.control_id] = (byControl[f.control_id] || 0) + 1;
  }
  const controlEvidence = AUDIT_CONTROLS.map(c => ({
    control_id: c.id,
    status: byControl[c.id] ? 'observed_violation' :
      examined.get(c.id) ? 'no_observed_violation' : 'unmeasured',
    examined_files: examined.get(c.id),
    findings_count: byControl[c.id] || 0,
    basis: 'static_pattern_candidate_scope',
  }));
  const unmeasured = controlEvidence.filter(c => c.status === 'unmeasured').map(c => c.control_id);
  const incompleteReasons = [];
  const unexplainedSkips = skipped.filter(s => !['excluded_dir', 'unsupported_ext', 'unmeasured_format'].includes(s.reason));
  if (!actualScanned) incompleteReasons.push('no_readable_code_or_sql');
  if (unexplainedSkips.length) incompleteReasons.push('incomplete_file_scan');
  if (unmeasured.length) incompleteReasons.push('controls_unmeasured');
  if (skipped.some(s => s.reason === 'unmeasured_format')) incompleteReasons.push('formats_without_checks');
  const incomplete = incompleteReasons.length > 0;
  return {
    // Compatibility: ok denotes no finding in nonempty examined scope and no
    // unread inputs. It does NOT imply all controls measured; inspect verdict.
    ok: findings.length === 0 && unmeasured.length < AUDIT_CONTROLS.length && !unexplainedSkips.length,
    report_schema: 'agent-cli-kit/audit/v2',
    verdict: findings.length ? 'findings' : incomplete ? 'incomplete' : 'no_observed_violations',
    incomplete, incomplete_reasons: incompleteReasons,
    project_dir: '.', controls_total: AUDIT_CONTROLS.length,
    scanned_files: actualScanned, scanned_bytes: totalBytes,
    skipped_files: skipped.length, skipped,
    findings_count: findings.length, by_severity: bySeverity, by_control: byControl,
    findings, control_evidence: controlEvidence, unmeasured_controls: unmeasured,
    runtime_verification: 'not_run',
    scope_disclaimer:
      'Static lexical pattern inspection of bounded JavaScript/TypeScript, SQL, plugin/skill manifest, and config candidate scopes. Observed violations are rule matches, not independently verified exploits. No observed violation is not proof of conformance. Unknown or unread scopes are incomplete. Runtime PostgreSQL privileges, proxy behavior and penetration tests were not run.',
  };
}
