// PostgreSQL serialization isolation, Track A (managed PG without CREATE ROLE / PGC_SUSET)
// vs Track B (dedicated PG full DDL), and 0-infra LISTEN/NOTIFY fail-closed revocation cache.

export const PG_OIDS = Object.freeze({
  INT8: 20,
  DATE: 1082,
  TIMESTAMP: 1114,
  TIMESTAMPTZ: 1184,
  NUMERIC: 1700,
});

// Parameters strictly safe for non-superuser managed PostgreSQL roles (PGC_USERSET)
export const TRACK_A_USERSET_DEFAULTS = Object.freeze({
  default_transaction_read_only: 'on',
  statement_timeout: '3000ms',
  lock_timeout: '500ms',
  idle_in_transaction_session_timeout: '5000ms',
  work_mem: '4MB',
  max_parallel_workers_per_gather: '0',
  timezone: 'UTC',
});

// Strict allowlist of non-superuser PGC_USERSET parameters permitted in Track A managed PG
const TRACK_A_PARAMS = new Set(Object.keys(TRACK_A_USERSET_DEFAULTS));
export const TRACK_A_ALLOWED_PARAMS = Object.freeze(new Set(TRACK_A_PARAMS));

// Explicit context notes for commonly misconfigured non-USERSET parameters
const NON_USERSET_CONTEXT_NOTES = Object.freeze({
  temp_file_limit: 'PGC_SUSET (superuser-only)',
  log_statement: 'PGC_SUSET (superuser-only)',
  session_replication_role: 'PGC_SUSET (superuser-only)',
  shared_buffers: 'PGC_POSTMASTER (server restart required)',
  max_connections: 'PGC_POSTMASTER (server restart required)',
});

// DBA preflight query for C32 (thebuild.com, 2026-11-25): lists SECURITY DEFINER
// functions whose proconfig search_path is absent or does not end in pg_temp.
// Constant export only; this toolkit never opens a database connection.
export const SEARCH_PATH_AUDIT_SQL = [
  'SELECT p.oid::regprocedure, p.proconfig',
  'FROM pg_proc p',
  'WHERE p.prosecdef',
  '  AND NOT EXISTS (SELECT 1 FROM unnest(p.proconfig) c',
  "                  WHERE c ~ '^search_path=(.*, )?pg_temp$');",
].join('\n');

// DBA preflight query for CVE-2024-4317: checks whether extended statistics
// views or materialized views expose sensitive columns to non-owner roles.
export const PG_STATS_EXT_AUDIT_SQL = [
  'SELECT schemaname, matviewname AS object_name, \'materialized_view\' AS kind',
  'FROM pg_matviews',
  "WHERE schemaname NOT IN ('pg_catalog', 'information_schema')",
  'UNION ALL',
  'SELECT stxnamespace::regnamespace::text, stxname, \'extended_stats\'',
  'FROM pg_statistic_ext;',
].join('\n');

// DBA preflight query for PostgreSQL 18+ PQC hybrid TLS (RFC 10024 / ssl_groups).
export const PG_TLS_PQC_AUDIT_SQL = [
  'SELECT name, setting, context',
  'FROM pg_settings',
  "WHERE name IN ('ssl', 'ssl_min_protocol_version', 'ssl_groups', 'password_encryption');",
].join('\n');

// DBA preflight query (pgrls / supabase/splinter): lists RLS tables without
// FORCE ROW LEVEL SECURITY or permissive USING (true) policies on non-owner roles.
export const RLS_POLICY_AUDIT_SQL = [
  'SELECT n.nspname AS schema_name, c.relname AS table_name,',
  '       c.relrowsecurity AS rls_enabled, c.relforcerowsecurity AS rls_forced',
  'FROM pg_class c',
  'JOIN pg_namespace n ON n.oid = c.relnamespace',
  "WHERE c.relkind IN ('r', 'p') AND c.relrowsecurity AND NOT c.relforcerowsecurity;",
].join('\n');

// DBA preflight query for CVE-2026-85620 / CVE-2026-87911 / CVE-2026-14666 / CVE-2026-116311:
// lists login roles holding superuser, BYPASSRLS, CREATEROLE, or server filesystem/program
// predefined roles (pg_read_server_files, pg_write_server_files, pg_execute_server_program)
// plus role memberships that require connection recycling / DISCARD PLANS after changes.
export const PG_PRIVILEGE_AUDIT_SQL = [
  'SELECT r.rolname, r.rolsuper, r.rolbypassrls, r.rolcreaterole,',
  '       ARRAY(SELECT m.rolname FROM pg_auth_members am',
  '             JOIN pg_roles m ON m.oid = am.roleid',
  '             WHERE am.member = r.oid) AS member_of',
  'FROM pg_roles r',
  'WHERE r.rolcanlogin',
  '  AND (r.rolsuper OR r.rolbypassrls OR r.rolcreaterole',
  "       OR pg_has_role(r.oid, 'pg_read_server_files', 'MEMBER')",
  "       OR pg_has_role(r.oid, 'pg_write_server_files', 'MEMBER')",
  "       OR pg_has_role(r.oid, 'pg_execute_server_program', 'MEMBER'));",
].join('\n');

// Guards PostgreSQL StartupMessage parameters against NUL byte injection (CVE-2026-142201,
// pg-protocol <= 1.16.1). Rejects embedded NUL bytes across strings, Buffers/TypedArrays,
// Arrays, Maps, Sets, own & inherited properties, and objects with custom toString/valueOf.
function checkPgNulBytesRec(value, label, depth, seen) {
  if (depth > 8) throw new RangeError(`${label} nesting exceeds safe limit`);
  if (typeof value === 'string') {
    if (value.includes('\u0000')) {
      throw new RangeError(`${label} contains forbidden NUL byte (CVE-2026-142201)`);
    }
    return;
  }
  if (value === null || value === undefined || typeof value !== 'object') return;
  if (ArrayBuffer.isView(value)) {
    const bytes = new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
    if (bytes.includes(0)) {
      throw new RangeError(`${label} contains forbidden NUL byte (CVE-2026-142201)`);
    }
    return;
  }
  if (value instanceof ArrayBuffer) {
    if (new Uint8Array(value).includes(0)) {
      throw new RangeError(`${label} contains forbidden NUL byte (CVE-2026-142201)`);
    }
    return;
  }
  if (seen.has(value)) return;
  seen.add(value);
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      checkPgNulBytesRec(value[i], `${label}[${i}]`, depth + 1, seen);
    }
    return;
  }
  if (value instanceof Map) {
    for (const [k, v] of value.entries()) {
      checkPgNulBytesRec(k, `${label}.<key>`, depth + 1, seen);
      checkPgNulBytesRec(v, `${label}[${String(k).slice(0, 32)}]`, depth + 1, seen);
    }
    return;
  }
  if (value instanceof Set) {
    let idx = 0;
    for (const item of value) {
      checkPgNulBytesRec(item, `${label}[${idx++}]`, depth + 1, seen);
    }
    return;
  }
  if (typeof value.toString === 'function' && value.toString !== Object.prototype.toString) {
    const coerced = value.toString();
    if (typeof coerced === 'string' && coerced.includes('\u0000')) {
      throw new RangeError(`${label} contains forbidden NUL byte (CVE-2026-142201)`);
    }
  }
  if (typeof value.valueOf === 'function' && value.valueOf !== Object.prototype.valueOf) {
    const prim = value.valueOf();
    if (typeof prim === 'string' && prim.includes('\u0000')) {
      throw new RangeError(`${label} contains forbidden NUL byte (CVE-2026-142201)`);
    }
  }
  for (const k in value) {
    if (k.includes('\u0000')) {
      throw new RangeError(`${label} key contains forbidden NUL byte (CVE-2026-142201)`);
    }
    checkPgNulBytesRec(value[k], `${label}.${k}`, depth + 1, seen);
  }
}

export function assertNoPgNulBytes(params, label = 'PostgreSQL parameter') {
  checkPgNulBytesRec(params, label, 0, new WeakSet());
  return params;
}

const PG_IDENT_RE = /^[a-z_][a-z0-9_]{0,62}$/;
const PG_SAFE_VAL_RE = /^[A-Za-z0-9_./:-]{1,32}$/;

function assertPgIdent(name, label) {
  if (typeof name !== 'string' || !PG_IDENT_RE.test(name)) {
    throw new RangeError(`${label} must be a lowercase PostgreSQL identifier (/^[a-z_][a-z0-9_]{0,62}$/)`);
  }
  return name;
}

export function normalizePgTimestamptz(val) {
  if (val === null || val === undefined) return val;
  const str = String(val);
  if (str === 'infinity' || str === '-infinity' || / BC$/.test(str)) {
    return str;
  }
  return str
    .replace(' ', 'T')
    .replace(/[+-]00(?::?00(?::00)?)?$/, 'Z')
    .replace(/([+-]\d{2})$/, '$1:00');
}

export function normalizePgTimestamp(val) {
  if (val === null || val === undefined) return val;
  const str = String(val);
  if (str === 'infinity' || str === '-infinity' || / BC$/.test(str)) {
    return str;
  }
  return str.replace(' ', 'T');
}

const AGENT_TEXT_PARSERS = new Map([
  [PG_OIDS.DATE, (val) => val],
  [PG_OIDS.TIMESTAMPTZ, normalizePgTimestamptz],
  [PG_OIDS.TIMESTAMP, normalizePgTimestamp],
  [PG_OIDS.INT8, (val) => val],
  [PG_OIDS.NUMERIC, (val) => val],
]);

// Pass into `new Pool({ ..., types: createAgentTypes(pg.types) })` to avoid mutating global pg.types.
export function createAgentTypes(basePgTypes = null) {
  return {
    getTypeParser(oid, format) {
      if ((format ?? 'text') === 'text' && AGENT_TEXT_PARSERS.has(oid)) {
        return AGENT_TEXT_PARSERS.get(oid);
      }
      if (basePgTypes && typeof basePgTypes.getTypeParser === 'function') {
        return basePgTypes.getTypeParser(oid, format);
      }
      return (val) => val;
    },
  };
}

function assertTrackAParam(k, v) {
  assertPgIdent(k, 'PostgreSQL parameter');
  if (!TRACK_A_PARAMS.has(k)) {
    const note = NON_USERSET_CONTEXT_NOTES[k] || 'not in Track A PGC_USERSET allowlist';
    throw new RangeError(
      `Parameter "${k}" is forbidden in Track A (${note}; may abort managed-PG connections with FATAL 42501). Defer to Track B.`,
    );
  }
  const strVal = String(v);
  if (!PG_SAFE_VAL_RE.test(strVal)) {
    throw new RangeError(`Unsafe value for PostgreSQL parameter "${k}"`);
  }
  if (k === 'default_transaction_read_only' && strVal !== 'on') {
    throw new RangeError('default_transaction_read_only must remain on');
  }
  if (['statement_timeout', 'lock_timeout', 'idle_in_transaction_session_timeout'].includes(k)) {
    assertBoundedTimeout(strVal, Number.parseInt(TRACK_A_USERSET_DEFAULTS[k], 10), k);
  }
  return strVal;
}

function assertBoundedTimeout(value, maxMs, label) {
  if (!/^[1-9][0-9]*(?:ms)?$/.test(value) ||
      !Number.isSafeInteger(Number.parseInt(value, 10)) ||
      Number.parseInt(value, 10) > maxMs) {
    throw new RangeError(`${label} must be a positive integer in ms no greater than ${maxMs}`);
  }
}

export function buildTrackAPoolOptions(overrides = {}) {
  assertNoPgNulBytes(overrides, 'Track A pool options');
  const merged = { ...TRACK_A_USERSET_DEFAULTS, ...overrides };
  const parts = [];
  for (const [k, v] of Object.entries(merged)) {
    const strVal = assertTrackAParam(k, v);
    parts.push(`-c ${k}=${strVal}`);
  }
  return parts.join(' ');
}

export function buildTrackASetLocalStatements(overrides = {}) {
  assertNoPgNulBytes(overrides, 'Track A SET LOCAL options');
  const merged = { ...TRACK_A_USERSET_DEFAULTS, ...overrides };
  const stmts = ['BEGIN TRANSACTION READ ONLY;'];
  for (const [k, v] of Object.entries(merged)) {
    const strVal = assertTrackAParam(k, v);
    stmts.push(`SET LOCAL ${k} = '${strVal}';`);
  }
  return stmts;
}

export function generateTrackASql({
  apiSchema = 'agent_api',
  sourceSchema = 'app',
  sourceTable = 'work_orders',
  viewName = 'v1_work_orders',
  allowedColumns = ['id', 'site_code', 'part_no', 'status', 'good_qty', 'updated_at_utc'],
  includeAuthAndAudit = true,
} = {}) {
  assertPgIdent(apiSchema, 'apiSchema');
  assertPgIdent(sourceSchema, 'sourceSchema');
  assertPgIdent(sourceTable, 'sourceTable');
  assertPgIdent(viewName, 'viewName');
  if (!Array.isArray(allowedColumns) || allowedColumns.length === 0) {
    throw new RangeError('allowedColumns must be a non-empty array');
  }
  const cols = allowedColumns.map((c) => assertPgIdent(c, 'column'));

  const chunks = [
    '-- =====================================================================',
    '-- Track A: Managed PostgreSQL (no CREATE ROLE / no PGC_SUSET privileges)',
    '-- Apply pool startup options via buildTrackAPoolOptions() (7 PGC_USERSET params)',
    '-- or SET LOCAL inside BEGIN TRANSACTION READ ONLY when behind PgBouncer.',
    '-- NOTE: Deploy agent_auth and agent_audit in a SEPARATE managed auth DB.',
    '-- =====================================================================',
    `CREATE SCHEMA IF NOT EXISTS ${apiSchema};`,
    `CREATE OR REPLACE VIEW ${apiSchema}.${viewName} WITH (security_barrier = true) AS`,
    `  SELECT ${cols.join(', ')}`,
    `  FROM ${sourceSchema}.${sourceTable};`,
  ];

  if (includeAuthAndAudit) {
    chunks.push('', generateAuthAndAuditSql());
  }
  return `${chunks.join('\n')}\n`;
}

export function generateAuthAndAuditSql() {
  return [
    '-- =====================================================================',
    '-- Shared Auth Ledger + 0-Infra LISTEN/NOTIFY Instant Revocation Trigger',
    '-- (Deploy on separate auth DB in Track A; separate role in Track B)',
    '-- =====================================================================',
    'CREATE SCHEMA IF NOT EXISTS agent_auth;',
    'REVOKE ALL ON SCHEMA agent_auth FROM PUBLIC;',
    '',
    'CREATE TABLE IF NOT EXISTS agent_auth.api_keys (',
    '  key_id            CHAR(8) PRIMARY KEY,',
    '  principal_id      TEXT NOT NULL,',
    '  agent_name        TEXT NOT NULL,',
    "  env               TEXT NOT NULL CHECK (env IN ('live', 'test')),",
    '  pepper_version    SMALLINT NOT NULL,',
    '  key_digest        BYTEA NOT NULL CHECK (octet_length(key_digest) = 32),',
    '  policy            JSONB NOT NULL,',
    '  rotation_family   UUID NOT NULL,',
    '  created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),',
    '  expires_at        TIMESTAMPTZ NOT NULL,',
    '  revoked_at        TIMESTAMPTZ,',
    '  last_used_at      TIMESTAMPTZ,',
    '  CHECK (expires_at > created_at)',
    ');',
    '',
    'CREATE OR REPLACE FUNCTION agent_auth.notify_key_revoked() RETURNS TRIGGER AS $$',
    'BEGIN',
    "  IF TG_OP = 'DELETE' THEN",
    "    PERFORM pg_notify('agent_key_invalidate', OLD.key_id);",
    '    RETURN OLD;',
    '  END IF;',
    '  IF (NEW.revoked_at IS DISTINCT FROM OLD.revoked_at)',
    '     OR (NEW.expires_at IS DISTINCT FROM OLD.expires_at)',
    '     OR (NEW.key_digest IS DISTINCT FROM OLD.key_digest)',
    '     OR (NEW.pepper_version IS DISTINCT FROM OLD.pepper_version)',
    '     OR (NEW.policy IS DISTINCT FROM OLD.policy)',
    '     OR (NEW.principal_id IS DISTINCT FROM OLD.principal_id)',
    '     OR (NEW.agent_name IS DISTINCT FROM OLD.agent_name)',
    '     OR (NEW.env IS DISTINCT FROM OLD.env)',
    '     OR (NEW.key_id IS DISTINCT FROM OLD.key_id)',
    '     OR (NEW.rotation_family IS DISTINCT FROM OLD.rotation_family) THEN',
    "    PERFORM pg_notify('agent_key_invalidate', OLD.key_id);",
    "    PERFORM pg_notify('agent_key_invalidate', NEW.key_id);",
    '  END IF;',
    '  RETURN NEW;',
    'END;',
    '$$ LANGUAGE plpgsql;',
    '',
    'DROP TRIGGER IF EXISTS trg_agent_key_invalidate ON agent_auth.api_keys;',
    'CREATE TRIGGER trg_agent_key_invalidate',
    '  AFTER UPDATE OR DELETE ON agent_auth.api_keys',
    '  FOR EACH ROW EXECUTE FUNCTION agent_auth.notify_key_revoked();',
    '',
    '-- =====================================================================',
    '-- Append-Only Hash-Chained Audit Log (32B genesis prev_hash = \\x00..00)',
    '-- =====================================================================',
    'CREATE SCHEMA IF NOT EXISTS agent_audit;',
    'REVOKE ALL ON SCHEMA agent_audit FROM PUBLIC;',
    '',
    'CREATE TABLE IF NOT EXISTS agent_audit.access_log (',
    '  seq                 BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,',
    '  timestamp_utc       TIMESTAMPTZ NOT NULL DEFAULT now(),',
    '  request_id          TEXT NOT NULL,',
    '  key_id              CHAR(8),',
    '  principal_id        TEXT,',
    '  agent_id            TEXT,',
    '  route               TEXT NOT NULL,',
    '  scope_tags          TEXT[],',
    "  redacted_params     JSONB NOT NULL DEFAULT '{}'::jsonb,",
    '  auth_decision       TEXT NOT NULL,',
    '  http_status         SMALLINT NOT NULL,',
    '  error_code          TEXT,',
    '  rows_returned       INTEGER NOT NULL DEFAULT 0,',
    '  bytes_returned      INTEGER NOT NULL DEFAULT 0,',
    '  truncated           BOOLEAN NOT NULL DEFAULT false,',
    '  db_duration_ms      INTEGER NOT NULL DEFAULT 0,',
    '  source_ip           INET,',
    '  prev_hash           BYTEA NOT NULL CHECK (octet_length(prev_hash) = 32),',
    '  entry_hash          BYTEA NOT NULL CHECK (octet_length(entry_hash) = 32)',
    ');',
  ].join('\n');
}

// Opt-in Track B migration for provenance recording (v0.4.0): adds optional
// snapshot/generation and provenance columns to agent_audit.access_log and
// enforces append-only access by revoking UPDATE/DELETE. Existing DDL is
// unchanged; apply this file only when the service records provenance.
export function generateAuditProvenanceMigrationSql({
  schema = 'agent_audit',
  table = 'access_log',
  roles = [],
} = {}) {
  assertPgIdent(schema, 'schema');
  assertPgIdent(table, 'table');
  const validRoles = roles.map((r) => assertPgIdent(r, 'role'));
  const revokeFrom = ['PUBLIC', ...new Set(validRoles)];
  return [
    '-- =====================================================================',
    '-- Opt-in Track B migration: provenance/generation snapshot on access_log',
    '-- (apply only when the service records provenance; idempotent)',
    '-- =====================================================================',
    `ALTER TABLE ${schema}.${table} ADD COLUMN IF NOT EXISTS snapshot_id TEXT;`,
    `ALTER TABLE ${schema}.${table} ADD COLUMN IF NOT EXISTS provenance JSONB;`,
    `REVOKE UPDATE, DELETE ON ${schema}.${table} FROM ${revokeFrom.join(', ')};`,
    `COMMENT ON COLUMN ${schema}.${table}.snapshot_id IS 'Reproducible report generation / snapshot identifier (read-result v2 --generation).';`,
    `COMMENT ON COLUMN ${schema}.${table}.provenance IS 'Upstream provenance object minus credentials (dataset, release, source, retrieved_at, license, citation).';`,
    '',
  ].join('\n');
}

export function generateTrackBSql({
  dbName = 'app_db',
  agentRole = 'agent_ro',
  appOwnerRole = 'app_owner',
  apiSchema = 'agent_api',
  sourceSchema = 'app',
  sourceTable = 'work_orders',
  viewName = 'v1_work_orders',
  tenantColumn = 'site_code',
  allowedColumns = ['id', 'site_code', 'part_no', 'status', 'good_qty', 'updated_at_utc'],
  connectionLimit = 5,
  workMem = '4MB',
  tempFileLimit = '32MB',
  statementTimeout = '3000ms',
} = {}) {
  assertPgIdent(dbName, 'dbName');
  assertPgIdent(agentRole, 'agentRole');
  assertPgIdent(appOwnerRole, 'appOwnerRole');
  assertPgIdent(apiSchema, 'apiSchema');
  assertPgIdent(sourceSchema, 'sourceSchema');
  assertPgIdent(sourceTable, 'sourceTable');
  assertPgIdent(viewName, 'viewName');
  assertPgIdent(tenantColumn, 'tenantColumn');
  if (agentRole === appOwnerRole || apiSchema === sourceSchema || viewName === 'agent_role_scopes') {
    throw new RangeError('Track B requires distinct login/owner roles and dedicated API schema');
  }
  assertBoundedTimeout(statementTimeout, 3000, 'statementTimeout');
  if (!Number.isInteger(connectionLimit) || connectionLimit < 1 || connectionLimit > 100) {
    throw new RangeError('connectionLimit must be an integer between 1 and 100');
  }
  if (!Array.isArray(allowedColumns) || allowedColumns.length === 0) {
    throw new RangeError('allowedColumns must be a non-empty array');
  }
  for (const [label, val] of [['workMem', workMem], ['tempFileLimit', tempFileLimit], ['statementTimeout', statementTimeout]]) {
    if (typeof val !== 'string' || !PG_SAFE_VAL_RE.test(val)) {
      throw new RangeError(`Unsafe PostgreSQL parameter value for ${label}`);
    }
  }
  const cols = allowedColumns.map((c) => assertPgIdent(c, 'column'));
  const grantCols = Array.from(new Set([...cols, tenantColumn]));

  return [
    '-- =====================================================================',
    '-- Track B: Dedicated / Role-Capable PostgreSQL 15-18 Full Defense DDL',
    '-- =====================================================================',
    `CREATE ROLE ${agentRole} LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS`,
    `  CONNECTION LIMIT ${connectionLimit}`,
    '  PASSWORD NULL;',
    '-- Configure login credentials securely before use; no default password.',
    '',
    `ALTER ROLE ${agentRole} SET default_transaction_read_only = on;`,
    `ALTER ROLE ${agentRole} SET statement_timeout = '${statementTimeout}';`,
    `ALTER ROLE ${agentRole} SET lock_timeout = '500ms';`,
    `ALTER ROLE ${agentRole} SET idle_in_transaction_session_timeout = '5000ms';`,
    `ALTER ROLE ${agentRole} SET work_mem = '${workMem}';`,
    `-- PGC_SUSET: requires superuser or PG 15+ GRANT SET ON PARAMETER temp_file_limit`,
    `ALTER ROLE ${agentRole} SET temp_file_limit = '${tempFileLimit}';`,
    `ALTER ROLE ${agentRole} SET max_parallel_workers_per_gather = 0;`,
    `ALTER ROLE ${agentRole} SET timezone = 'UTC';`,
    '',
    '-- DBA preflight (C32): run SEARCH_PATH_AUDIT_SQL to list SECURITY DEFINER',
    '-- functions whose search_path lacks a trailing pg_temp (CVE-2026-100402/136498).',
    '-- DBA preflight (v0.12.0): run PG_PRIVILEGE_AUDIT_SQL to confirm agent logins',
    '-- lack superuser/BYPASSRLS/pg_read_server_files/pg_execute_server_program',
    '-- (CVE-2026-85620/87911), and recycle pools or run DISCARD PLANS after role',
    '-- membership changes (CVE-2026-14666; upgrade to PG >= 18.7 / 17.12 / 16.16).',
    '-- DBA preflight: audit effective PUBLIC grants, TEMP/CREATE, schema access,',
    '-- role memberships and executable functions before provisioning this login.',
    '-- Do not unconditionally revoke PUBLIC privileges on existing application DBs.',
    '-- Apply dedicated-DB hardening separately, preserving explicit app grants.',
    `GRANT CONNECT ON DATABASE ${dbName} TO ${agentRole};`,
    '',
    '-- 2. Dedicated API schema + column-level least privilege + FORCE RLS',
    `CREATE SCHEMA IF NOT EXISTS ${apiSchema};`,
    `REVOKE ALL ON SCHEMA ${apiSchema} FROM PUBLIC;`,
    `GRANT USAGE ON SCHEMA ${apiSchema} TO ${agentRole};`,
    `GRANT USAGE ON SCHEMA ${sourceSchema} TO ${agentRole};`,
    '',
    '-- Trusted administrator-owned role-to-scope map; no scopes are granted by default.',
    '-- Populate using trusted administrator INSERTs; independent scopes require distinct LOGIN roles.',
    '-- session_user identifies the authenticated database login, not a mutable custom setting.',
    `CREATE TABLE IF NOT EXISTS ${apiSchema}.agent_role_scopes (`,
    '  login_role NAME NOT NULL,',
    '  scope_value TEXT NOT NULL,',
    '  PRIMARY KEY (login_role, scope_value)',
    ');',
    `REVOKE ALL ON ${apiSchema}.agent_role_scopes FROM PUBLIC, ${agentRole};`,
    `ALTER TABLE ${apiSchema}.agent_role_scopes ENABLE ROW LEVEL SECURITY;`,
    `ALTER TABLE ${apiSchema}.agent_role_scopes FORCE ROW LEVEL SECURITY;`,
    `DROP POLICY IF EXISTS agent_role_scopes_owner_all ON ${apiSchema}.agent_role_scopes;`,
    `CREATE POLICY agent_role_scopes_owner_all ON ${apiSchema}.agent_role_scopes`,
    `  FOR ALL TO ${appOwnerRole} USING (true) WITH CHECK (true);`,
    `DROP POLICY IF EXISTS agent_role_scopes_self ON ${apiSchema}.agent_role_scopes;`,
    `CREATE POLICY agent_role_scopes_self ON ${apiSchema}.agent_role_scopes`,
    `  FOR SELECT TO ${agentRole} USING (login_role = session_user);`,
    `GRANT SELECT (login_role, scope_value) ON ${apiSchema}.agent_role_scopes TO ${agentRole};`,
    '',
    '-- IMPORTANT: Always add permissive policy for existing app owner BEFORE/WITH FORCE RLS',
    '-- to prevent PostgreSQL default-deny RLS from locking out existing application traffic.',
    `ALTER TABLE ${sourceSchema}.${sourceTable} ENABLE ROW LEVEL SECURITY;`,
    `ALTER TABLE ${sourceSchema}.${sourceTable} FORCE ROW LEVEL SECURITY;`,
    `CREATE POLICY ${sourceTable}_app_owner_all ON ${sourceSchema}.${sourceTable}`,
    `  FOR ALL TO ${appOwnerRole} USING (true) WITH CHECK (true);`,
    `DROP POLICY IF EXISTS ${sourceTable}_agent_scope_select ON ${sourceSchema}.${sourceTable};`,
    `DROP POLICY IF EXISTS ${sourceTable}_agent_scope_guard ON ${sourceSchema}.${sourceTable};`,
    `CREATE POLICY ${sourceTable}_agent_scope_select ON ${sourceSchema}.${sourceTable}`,
    `  FOR SELECT TO ${agentRole} USING (true);`,
    // Restrictive policy also constrains any other permissive policies applying to the login.
    `CREATE POLICY ${sourceTable}_agent_scope_guard ON ${sourceSchema}.${sourceTable}`,
    `  AS RESTRICTIVE FOR SELECT TO ${agentRole}`,
    `  USING (EXISTS (SELECT 1 FROM ${apiSchema}.agent_role_scopes AS scope`,
    `    WHERE scope.login_role = session_user AND scope.scope_value = ${sourceTable}.${tenantColumn}::text));`,
    '',
    '-- Column-level SELECT only (NEVER table-level SELECT): blocks sensitive excluded columns',
    '-- even when security_invoker = true evaluates base table permissions as the caller.',
    `GRANT SELECT (${grantCols.join(', ')}) ON ${sourceSchema}.${sourceTable} TO ${agentRole};`,
    '',
    `CREATE OR REPLACE VIEW ${apiSchema}.${viewName}`,
    '  WITH (security_invoker = true, security_barrier = true) AS',
    `  SELECT ${cols.join(', ')}`,
    `  FROM ${sourceSchema}.${sourceTable};`,
    `GRANT SELECT ON ${apiSchema}.${viewName} TO ${agentRole};`,
    '',
    generateAuthAndAuditSql(),
    '',
  ].join('\n');
}

// Revocation cache: only after confirmed LISTEN, bounded TTL and authoritative
// expiry, immediate eviction on disconnect. Begin lookup before loading the DB
// record, then supply the returned ticket to prevent stale in-flight refill.
export function createListenRevocationCache({
  ttlMs = 15_000,
  disconnectFailClosedMs = 0,
  nowFn = () => Date.now(),
} = {}) {
  if (!Number.isSafeInteger(ttlMs) || ttlMs < 1 || ttlMs > 15_000 ||
      disconnectFailClosedMs !== 0 || typeof nowFn !== 'function') {
    throw new RangeError('Revocation cache requires bounded TTL and zero disconnect grace');
  }
  const keyIdPattern = /^[0123456789ABCDEFGHJKMNPQRSTVWXYZ]{8}$/;
  const entries = new Map();
  let listenerHealthy = false;
  let epoch = 0;
  let lastNow = -Infinity;
  const tickets = new WeakMap();
  function reset(healthy = false) {
    entries.clear();
    epoch++;
    listenerHealthy = healthy;
  }
  function clock() {
    const now = nowFn();
    if (!Number.isSafeInteger(now) || now < lastNow) {
      reset();
      return null;
    }
    lastNow = now;
    return now;
  }
  function sweep(now) {
    for (const [keyId, entry] of entries) if (now >= entry.expiresAt) entries.delete(keyId);
  }
  return {
    beginLookup(keyId) {
      if (!listenerHealthy || clock() === null || typeof keyId !== 'string' || !keyIdPattern.test(keyId)) return null;
      const ticket = {};
      tickets.set(ticket, { keyId, epoch, startedAt: lastNow });
      return ticket;
    },
    get(keyId) {
      const now = clock();
      if (!listenerHealthy || now === null) return null;
      sweep(now);
      const hit = entries.get(keyId);
      return hit ? structuredClone(hit.value) : null;
    },
    set(keyId, value, { expiresAt, ticket } = {}) {
      const started = tickets.get(ticket);
      tickets.delete(ticket);
      const now = clock();
      if (!listenerHealthy || now === null || !started || started.keyId !== keyId ||
          started.epoch !== epoch || !Number.isSafeInteger(expiresAt) ||
          expiresAt <= now || started.startedAt + ttlMs <= now ||
          value === null || value === undefined) return false;
      sweep(now);
      // Cache records are snapshots; callers must verify active credential and
      // supply absolute ledger expiry (epoch ms), not a client-provided TTL.
      entries.set(keyId, { value: structuredClone(value), expiresAt: Math.min(expiresAt, started.startedAt + ttlMs) });
      return true;
    },
    onNotify(keyId) {
      // All in-flight tickets become stale on notification; unrelated cached
      // records remain valid. Malformed notification clears every entry.
      epoch++;
      if (typeof keyId !== 'string' || !keyIdPattern.test(keyId.trim())) entries.clear();
      else entries.delete(keyId.trim());
    },
    onListenerDisconnect() { reset(); },
    onListenerReconnect() { reset(true); },
    clear() { reset(listenerHealthy); },
    size() {
      const now = clock();
      if (now !== null) sweep(now);
      return listenerHealthy ? entries.size : 0;
    },
  };
}

// v0.15.0: Pooled connection session-state hygiene SQL (CVE-2026-126196)
// and deterministic pre-execution SQL recovery contract (IntentGuard, arXiv:2612.38209).
export const PG_SESSION_RESET_SQL = [
  '-- Reset pooled session state before returning a connection and verify read-only guard (CVE-2026-126196).',
  'DISCARD ALL;',
  'SHOW default_transaction_read_only;',
].join('\n');

const SQL_FORBIDDEN_WRITE_RE = /\b(?:INSERT|UPDATE|DELETE|MERGE|DROP|ALTER|TRUNCATE|CREATE|GRANT|REVOKE|COPY|CALL|EXECUTE|PREPARE|DEALLOCATE|VACUUM|CLUSTER|REINDEX|LOCK|SET\s+(?:SESSION|TRANSACTION|ROLE|LOCAL\s+ROLE)|RESET\s+ROLE)\b/i;
const SQL_DO_BLOCK_RE = /\bDO\s+\$[A-Za-z0-9_]*\$/i;
const SQL_LOCKING_SELECT_RE = /\bFOR\s+(?:NO\s+KEY\s+)?(?:UPDATE|SHARE|KEY\s+SHARE)\b/i;
const SQL_SERVER_FUNC_RE = /\b(?:pg_read_file|pg_read_binary_file|pg_ls_dir|pg_stat_file|lo_import|lo_export)\s*\(/i;
const SQL_TIME_PREDICATE_RE = /\b(?:created_at|updated_at|event_time|occurred_at|timestamp|date|_at|_utc|_date)\b[\s\S]{0,40}(?:>=|<=|>|<|BETWEEN|INTERVAL|DATE_TRUNC)/i;

function stripSqlStringsAndComments(sql) {
  let out = '';
  let i = 0;
  while (i < sql.length) {
    if (sql[i] === '-' && sql[i + 1] === '-') {
      while (i < sql.length && sql[i] !== '\n') i++;
      continue;
    }
    if (sql[i] === '/' && sql[i + 1] === '*') {
      i += 2;
      while (i < sql.length && !(sql[i] === '*' && sql[i + 1] === '/')) i++;
      i += 2;
      out += ' ';
      continue;
    }
    if (sql[i] === '\'') {
      i++;
      while (i < sql.length) {
        if (sql[i] === '\'' && sql[i + 1] === '\'') { i += 2; continue; }
        if (sql[i] === '\'') { i++; break; }
        i++;
      }
      out += "''";
      continue;
    }
    out += sql[i++];
  }
  return out;
}

// IntentGuard-inspired (arXiv:2612.38209) deterministic pre-execution contract
// for read-only SQL recovery rewrites after statement_timeout: blocks multi-statement
// smuggling, DO blocks, DML/DDL, unbounded JOIN fanout, missing/oversized LIMIT,
// missing temporal bounds, and unlisted tables before executing against PostgreSQL.
export function validateReadOnlySqlRecovery(sql, {
  maxJoins = 4,
  requireLimit = true,
  maxLimit = 1000,
  requireTimeBound = false,
  allowedTables = null,
} = {}) {
  if (typeof sql !== 'string' || sql.trim().length === 0 || sql.length > 32768) {
    throw new TypeError('sql must be a non-empty string (<= 32768 chars)');
  }
  if (!Number.isSafeInteger(maxJoins) || maxJoins < 0 || maxJoins > 32) {
    throw new RangeError('maxJoins must be an integer in 0..32');
  }
  if (!Number.isSafeInteger(maxLimit) || maxLimit < 1 || maxLimit > 100_000) {
    throw new RangeError('maxLimit must be an integer in 1..100000');
  }
  if (allowedTables !== null && (!Array.isArray(allowedTables) || allowedTables.some((t) => typeof t !== 'string' || !t.trim()))) {
    throw new TypeError('allowedTables must be null or an array of non-empty table names');
  }

  const stripped = stripSqlStringsAndComments(sql).trim();
  const normalized = stripped.replace(/;\s*$/, '');
  const violations = [];

  if (normalized.includes(';')) {
    violations.push({ code: 'SQL_MULTI_STATEMENT_FORBIDDEN', detail: 'Multiple semicolon-separated SQL statements are forbidden (CVE-2026-126196 simple-query smuggling).' });
  }
  if (!/^(?:SELECT|WITH)\b/i.test(normalized)) {
    violations.push({ code: 'SQL_NON_READ_ROOT', detail: 'Read-only recovery query must begin with SELECT or WITH.' });
  }
  if (SQL_DO_BLOCK_RE.test(normalized)) {
    violations.push({ code: 'SQL_DO_BLOCK_FORBIDDEN', detail: 'Anonymous PostgreSQL DO $tag$ blocks are forbidden on read-only surfaces (CVE-2026-126197).' });
  }
  if (SQL_FORBIDDEN_WRITE_RE.test(normalized)) {
    violations.push({ code: 'SQL_MUTATION_FORBIDDEN', detail: 'Query contains forbidden write, DDL, COPY, or session-control keyword.' });
  }
  if (SQL_LOCKING_SELECT_RE.test(normalized)) {
    violations.push({ code: 'SQL_LOCKING_SELECT_FORBIDDEN', detail: 'Locking SELECT ... FOR UPDATE/SHARE is forbidden on read-only surfaces.' });
  }
  if (SQL_SERVER_FUNC_RE.test(normalized)) {
    violations.push({ code: 'SQL_SERVER_FS_FUNC_FORBIDDEN', detail: 'Server filesystem or large-object SQL functions are forbidden.' });
  }

  const joinMatches = [...normalized.matchAll(/\bJOIN\b/gi)];
  if (joinMatches.length > maxJoins) {
    violations.push({
      code: 'SQL_JOIN_FANOUT_EXCEEDED',
      detail: `Query contains ${joinMatches.length} JOIN clauses, exceeding maxJoins=${maxJoins}.`,
    });
  }

  const limitMatch = /\bLIMIT\s+(\d+)\b/i.exec(normalized);
  const limitParamMatch = /\bLIMIT\s+\$\d+\b/i.exec(normalized);
  let parsedLimit = null;
  if (limitMatch) {
    parsedLimit = Number(limitMatch[1]);
    if (parsedLimit > maxLimit) {
      violations.push({
        code: 'SQL_LIMIT_EXCEEDED',
        detail: `LIMIT ${parsedLimit} exceeds maxLimit=${maxLimit}.`,
      });
    }
  } else if (requireLimit && !limitParamMatch) {
    violations.push({
      code: 'SQL_LIMIT_REQUIRED',
      detail: `Read-only query must include an explicit LIMIT (<= ${maxLimit}) or parameterized LIMIT $n.`,
    });
  }

  if (requireTimeBound && !SQL_TIME_PREDICATE_RE.test(normalized)) {
    violations.push({
      code: 'SQL_TIME_BOUND_REQUIRED',
      detail: 'Recovery query omits a temporal boundary predicate required by the structural contract.',
    });
  }

  const referencedTables = [];
  for (const m of normalized.matchAll(/\b(?:FROM|JOIN)\s+([a-zA-Z_][a-zA-Z0-9_."]*)/gi)) {
    const tbl = m[1].replace(/"/g, '').toLowerCase();
    if (!referencedTables.includes(tbl)) referencedTables.push(tbl);
  }
  if (allowedTables !== null) {
    const allowedSet = new Set(allowedTables.map((t) => t.trim().toLowerCase()));
    const disallowed = referencedTables.filter((t) => !allowedSet.has(t));
    if (disallowed.length > 0) {
      violations.push({
        code: 'SQL_TABLE_NOT_ALLOWED',
        detail: `Query references unlisted table(s): ${disallowed.join(', ')}.`,
      });
    }
  }

  return {
    ok: violations.length === 0,
    join_count: joinMatches.length,
    limit: parsedLimit,
    referenced_tables: referencedTables,
    violations,
  };
}

