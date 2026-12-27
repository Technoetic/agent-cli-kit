// Static 31-control security & design auditor (C01-C31) for AI Agent CLIs, Read APIs,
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
  { id: 'C04', category: 'cli', severity: 'medium', title: 'Interactive prompt or ANSI escape output polluting machine-readable stdout' },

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
  { id: 'C24', category: 'hygiene', severity: 'medium', title: 'Untrusted free-text note/remark column returned raw without exclusion or Unicode/Spotlighting scrubbing' },

  // Agent Plugins & Skills Packaging (C25-C26)
  { id: 'C25', category: 'packaging', severity: 'medium', title: 'Agent Plugins 1.0 portable manifest (plugin.json/mcp.json) violates closed schema, name, transport, or credential rules' },
  { id: 'C26', category: 'packaging', severity: 'medium', title: 'Agent Skills SKILL.md violates frontmatter constraints (name <=64 matching directory, description <=1024, body <=500 lines)' },

  // PostgreSQL Version, Pooling & Read-Only Classification (C27-C31)
  { id: 'C27', category: 'postgresql', severity: 'high', title: 'Declared PostgreSQL version is below the CVE-2024-10976/10978 fixed release for its major series' },
  { id: 'C28', category: 'postgresql', severity: 'high', title: 'Session-level SET or set_config(..., false) leaks state across PgBouncer transaction-pooling tenants; use SET LOCAL' },
  { id: 'C29', category: 'postgresql', severity: 'medium', title: 'Agent role/pool omits lock_timeout or idle_in_transaction_session_timeout bounds' },
  { id: 'C30', category: 'postgresql', severity: 'critical', title: 'Role granted BYPASSRLS or table ENABLEs row level security without FORCE ROW LEVEL SECURITY' },
  { id: 'C31', category: 'postgresql', severity: 'high', title: 'Read-only query surface contains locking SELECT (FOR UPDATE/SHARE), CTE-embedded DML, or COPY (Pgpool-II write classification)' },
]);

const CONTROL_MAP = new Map(AUDIT_CONTROLS.map((c) => [c.id, c]));

const SCANNABLE_EXTS = new Set(['.js', '.mjs', '.cjs', '.ts', '.mts', '.cts', '.sql', '.json', '.toml', '.yml', '.yaml', '.md']);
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

// CVE-2024-10976/10978 fixed minor per major series (PostgreSQL 2024-11-14).
const PG_CVE_FIXED_MINOR = { 12: 21, 13: 17, 14: 14, 15: 9, 16: 5, 17: 1 };
const PG_VERSION_PATTERNS = [
  /\bpostgres(?:ql)?:(\d{1,2})\.(\d{1,3})\b/gi,
  /\bpostgres(?:ql)?[-_ ]?version\s*[:=]\s*['"]?(\d{1,2})\.(\d{1,3})\b/gi,
  /\bPG_VERSION\s*[:=]\s*['"]?(\d{1,2})\.(\d{1,3})\b/g,
  /\bserver_version\s*[:=]\s*['"](\d{1,2})\.(\d{1,3})\b/gi,
];

function checkPgVersion(rel, text, findings) {
  for (const pattern of PG_VERSION_PATTERNS) {
    for (const m of text.matchAll(pattern)) {
      const major = Number(m[1]);
      const minor = Number(m[2]);
      const fixed = PG_CVE_FIXED_MINOR[major];
      if (major < 12 || (fixed !== undefined && minor < fixed)) {
        addFinding(findings, 'C27', rel, lineNumberAt(text, m.index), m[0],
          `PostgreSQL ${major}.${minor} predates the CVE-2024-10976/10978 fix (${major < 12 ? 'end-of-life series' : `${major}.${fixed}`}); RLS plan reuse / SET ROLE reset can apply another role's policy.`);
      }
    }
  }
}

function checkSessionSet(rel, text, findings, { sql = false } = {}) {
  for (const m of matchLines(text, /\bSET\s+(?!LOCAL\b|ROLE\b|SESSION\b|TRANSACTION\b|CONSTRAINTS\b)([a-z_][a-z0-9_.]*)\s*(?:=|TO\b)/i)) {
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
  for (const m of matchLines(text, /^\s*COPY\s+[\w.]+\s+(?:TO|FROM)\b/i)) {
    addFinding(findings, 'C31', rel, m.line, m.text,
      'COPY moves bulk data outside the bounded read contract; exclude it from read-only surfaces.');
  }
}

function auditFile(fileInfo, text, findings) {
  const { rel, ext } = fileInfo;
  const isCode = ['.js', '.mjs', '.cjs', '.ts', '.mts', '.cts'].includes(ext);
  const isSql = ext === '.sql';
  const base = rel.split('/').pop();

  // C25/C26: Agent Plugins portable manifests and Agent Skills declarations.
  if (base === 'SKILL.md') {
    const dirName = rel.includes('/') ? rel.split('/').slice(-2)[0] : null;
    for (const issue of validateSkillMarkdown(text, dirName)) {
      addFinding(findings, 'C26', rel, 1, issue, `Agent Skills constraint violated: ${issue}.`);
    }
    return;
  }
  if (ext === '.json' && (base === 'plugin.json' || base === 'mcp.json')) {
    let obj = null;
    try { obj = JSON.parse(text); } catch { /* reported below */ }
    if (obj === null) {
      addFinding(findings, 'C25', rel, 1, base, `${base} is not valid JSON.`);
    } else if (base === 'mcp.json' || (typeof obj.$schema === 'string' && obj.$schema.includes('agent-plugins.org'))) {
      const issues = base === 'mcp.json'
        ? validatePortableMcpManifest(obj)
        : validatePortablePluginManifest(obj);
      for (const issue of issues) {
        addFinding(findings, 'C25', rel, 1, issue, `Agent Plugins 1.0 constraint violated: ${issue}.`);
      }
    }
    // A plugin.json without the portable $schema is a host-legacy manifest
    // (e.g. Antigravity/Claude); it is examined scope, not a violation.
    checkPgVersion(rel, text, findings);
    return;
  }
  if (['.json', '.toml', '.yml', '.yaml'].includes(ext)) {
    checkPgVersion(rel, text, findings);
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
    checkSessionSet(rel, cleanSql, findings, { sql: true });
    checkReadOnlyClassification(rel, cleanSql, findings);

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
  C27: /(?:postgres(?:ql)?[:\-_ ]|PG_VERSION|server_version)/i,
  C28: /(?:\bSET\s+(?:LOCAL\s+)?[a-z_]|set_config\s*\()/i,
  C29: /(?:new\s+Pool\s*\(|buildTrackAPoolOptions|lock_timeout)/i,
  C31: /\b(?:SELECT|WITH|COPY)\b/i,
};
const ANCHORS_SQL = {
  C05: /\bapi_keys\b/i, C08: /CREATE\s+TABLE(?:\s+IF\s+NOT\s+EXISTS)?\s+(?:\w+\.)?api_keys\b/i,
  C16: /FORCE\s+ROW\s+LEVEL\s+SECURITY/i, C17: /security_invoker\s*=\s*true/i,
  C18: /CREATE\s+TRIGGER\b[\s\S]{0,300}\b(?:\w+\.)?api_keys\b/i,
  C19: /CREATE\s+ROLE\b/i,
  C27: /(?:postgres(?:ql)?[:\-_ ]|PG_VERSION|server_version)/i,
  C28: /(?:\bSET\s+(?:LOCAL\s+)?[a-z_]|set_config\s*\()/i,
  C29: /CREATE\s+ROLE\b/i,
  C30: /(?:ROW\s+LEVEL\s+SECURITY|BYPASSRLS)/i,
  C31: /\b(?:SELECT|WITH|COPY)\b/i,
};
const ANCHORS_CONFIG = {
  C27: /(?:postgres(?:ql)?[:\-_ ]|PG_VERSION|server_version)/i,
};

function evidenceAnchors(file, text) {
  const base = file.rel.split('/').pop();
  if (base === 'SKILL.md') return ['C26'];
  if (base === 'plugin.json' || base === 'mcp.json') return ['C25', 'C27'];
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
