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
export const TRACK_A_ALLOWED_PARAMS = Object.freeze(new Set(Object.keys(TRACK_A_USERSET_DEFAULTS)));

// Explicit context notes for commonly misconfigured non-USERSET parameters
const NON_USERSET_CONTEXT_NOTES = Object.freeze({
  temp_file_limit: 'PGC_SUSET (superuser-only)',
  log_statement: 'PGC_SUSET (superuser-only)',
  session_replication_role: 'PGC_SUSET (superuser-only)',
  shared_buffers: 'PGC_POSTMASTER (server restart required)',
  max_connections: 'PGC_POSTMASTER (server restart required)',
});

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
  if (!TRACK_A_ALLOWED_PARAMS.has(k)) {
    const note = NON_USERSET_CONTEXT_NOTES[k] || 'not in Track A PGC_USERSET allowlist';
    throw new RangeError(
      `Parameter "${k}" is forbidden in Track A (${note}; may abort managed-PG connections with FATAL 42501). Defer to Track B.`,
    );
  }
  const strVal = String(v);
  if (!PG_SAFE_VAL_RE.test(strVal)) {
    throw new RangeError(`Unsafe value for PostgreSQL parameter "${k}"`);
  }
  return strVal;
}

export function buildTrackAPoolOptions(overrides = {}) {
  const merged = { ...TRACK_A_USERSET_DEFAULTS, ...overrides };
  const parts = [];
  for (const [k, v] of Object.entries(merged)) {
    const strVal = assertTrackAParam(k, v);
    parts.push(`-c ${k}=${strVal}`);
  }
  return parts.join(' ');
}

export function buildTrackASetLocalStatements(overrides = {}) {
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
    '     OR (NEW.policy IS DISTINCT FROM OLD.policy) THEN',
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
    "  PASSWORD '/* INJECT_VIA_SECRET_MANAGER_NEVER_COMMIT */';",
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
    `REVOKE ALL ON DATABASE ${dbName} FROM PUBLIC;`,
    'REVOKE ALL ON SCHEMA public FROM PUBLIC;',
    `GRANT CONNECT ON DATABASE ${dbName} TO ${agentRole};`,
    '',
    '-- 2. Dedicated API schema + column-level least privilege + FORCE RLS',
    `CREATE SCHEMA IF NOT EXISTS ${apiSchema};`,
    `REVOKE ALL ON SCHEMA ${apiSchema} FROM PUBLIC;`,
    `GRANT USAGE ON SCHEMA ${apiSchema} TO ${agentRole};`,
    `GRANT USAGE ON SCHEMA ${sourceSchema} TO ${agentRole};`,
    '',
    '-- IMPORTANT: Always add permissive policy for existing app owner BEFORE/WITH FORCE RLS',
    '-- to prevent PostgreSQL default-deny RLS from locking out existing application traffic.',
    `ALTER TABLE ${sourceSchema}.${sourceTable} ENABLE ROW LEVEL SECURITY;`,
    `ALTER TABLE ${sourceSchema}.${sourceTable} FORCE ROW LEVEL SECURITY;`,
    `CREATE POLICY ${sourceTable}_app_owner_all ON ${sourceSchema}.${sourceTable}`,
    `  FOR ALL TO ${appOwnerRole} USING (true) WITH CHECK (true);`,
    `CREATE POLICY ${sourceTable}_agent_scope_select ON ${sourceSchema}.${sourceTable}`,
    `  FOR SELECT TO ${agentRole}`,
    `  USING (${tenantColumn} = ANY(string_to_array(current_setting('app.allowed_scopes', true), ',')));`,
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

// 0-infra instant revocation cache: 15s local TTL + LISTEN instant delete + 5s disconnect fail-closed clear.
export function createListenRevocationCache({
  ttlMs = 15_000,
  disconnectFailClosedMs = 5_000,
  nowFn = () => Date.now(),
} = {}) {
  const entries = new Map();
  let listenerHealthy = true;
  let disconnectedSince = null;

  function enforceListenerState() {
    if (!listenerHealthy && disconnectedSince !== null) {
      if (nowFn() - disconnectedSince >= disconnectFailClosedMs) {
        entries.clear();
        return false;
      }
      return true; // Grace window (< disconnectFailClosedMs) before fail-closed clear
    }
    return true;
  }

  return {
    get(keyId) {
      if (!enforceListenerState()) return null;
      const hit = entries.get(keyId);
      if (!hit) return null;
      if (nowFn() >= hit.expiresAt) {
        entries.delete(keyId);
        return null;
      }
      return hit.value;
    },
    set(keyId, value) {
      if (!enforceListenerState()) return false;
      entries.set(keyId, { value, expiresAt: nowFn() + ttlMs });
      return true;
    },
    onNotify(keyId) {
      entries.delete(String(keyId));
    },
    onListenerDisconnect() {
      if (listenerHealthy) {
        listenerHealthy = false;
        disconnectedSince = nowFn();
      }
      enforceListenerState();
    },
    onListenerReconnect() {
      // PostgreSQL LISTEN/NOTIFY has no replay queue across disconnects: clear cache on reconnect
      // so revocations emitted during the disconnect window cannot persist until TTL expiry.
      entries.clear();
      listenerHealthy = true;
      disconnectedSince = null;
    },
    clear() {
      entries.clear();
    },
    size() {
      return entries.size;
    },
  };
}
