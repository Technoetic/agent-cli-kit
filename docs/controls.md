# Security & Design Controls (`C01`–`C24`)

`agent-cli-kit audit --project <dir>` statically inspects JavaScript, TypeScript, SQL, JSON, TOML, and YAML files against the 24 controls below. Each finding reports `control_id`, `category`, `severity`, `file`, `line`, a redacted `snippet`, and `detail`.

## CLI Surface (`C01`–`C04`)

| ID | Severity | Control | Standard / Reference |
|---|---|---|---|
| `C01` | `critical` | Reject `--api-key`, `--token`, `--secret`, `--password` CLI flags so credentials never appear in `/proc`, WMI, or shell history | RFC 9700, OWASP Secrets Management |
| `C02` | `high` | Do not expose arbitrary `--sql` commands or mutating HTTP methods (`POST`/`PUT`/`PATCH`/`DELETE`) under read-only agent routes | OWASP Agentic Top 10 `ASI02` |
| `C03` | `medium` | Avoid unbounded `--all` auto-pagination and deep SQL `OFFSET` pagination; use Keyset pagination + page caps | AWS CLI Pagination, Keyset Indexing |
| `C04` | `medium` | Keep `stdout` strictly non-interactive, BOM-free UTF-8 JSON without `readline` prompts or ANSI color escapes | `clig.dev` |

## Key Format & Authentication (`C05`–`C09`)

| ID | Severity | Control | Standard / Reference |
|---|---|---|---|
| `C05` | `critical` | Never store plaintext API keys or unpeppered/weak digests (`MD5`, `SHA-1`, raw `SHA-256`); use peppered `HMAC-SHA256` | NIST SP 800-63B-4, OWASP Secrets |
| `C06` | `high` | Compare digests and MACs with `crypto.timingSafeEqual` (after length check), never `===` / `==` | Node.js Crypto, NIST SP 800-63B-4 |
| `C07` | `critical` | Never interpolate `Authorization` headers, tokens, or dynamic column names into SQL strings | CVE-2026-42208, OWASP API Security |
| `C08` | `high` | Enforce `expires_at TIMESTAMPTZ NOT NULL` on `api_keys` (ban immortal keys) | RFC 9700, OWASP Agentic `ASI03` |
| `C09` | `medium` | Emit `Cache-Control: no-store` on key issuance and rotation responses | RFC 9110, RFC 6749 |

## Transport & Proxy Isolation (`C10`–`C13`)

| ID | Severity | Control | Standard / Reference |
|---|---|---|---|
| `C10` | `critical` | Block plaintext `http://` remote endpoints and never rely on `http:// → https://` redirects for authenticated APIs | RFC 10095 (BCP 249, Dec 2026) |
| `C11` | `critical` | Never transmit credentials in URL query strings (`?api_key=`, `?token=`, `?access_token=`) | RFC 9700 (BCP 240, MUST NOT) |
| `C12` | `high` | Never use `redirect: 'follow'` on authenticated HTTP requests; set `redirect: 'error'` or `'manual'` | RFC 10095, RFC 9700 |
| `C13` | `critical` | Never disable TLS certificate verification (`rejectUnauthorized: false` or `NODE_TLS_REJECT_UNAUTHORIZED=0`) | RFC 10095, OWASP Transport |

## PostgreSQL & Serialization (`C14`–`C19`)

| ID | Severity | Control | Standard / Reference |
|---|---|---|---|
| `C14` | `high` | Never mutate process-global `pg.types.setTypeParser` in a shared Node.js process; inject per-pool `types: createAgentTypes(pg.types)` | `node-postgres` Type Overrides |
| `C15` | `high` | Never pass superuser-only `PGC_SUSET` parameters (such as `temp_file_limit`) in non-superuser/managed PG pool startup `options` (causes `FATAL 42501`) | PostgreSQL 17/18 `pg_settings` |
| `C16` | `high` | When enabling `FORCE ROW LEVEL SECURITY` on a shared table, simultaneously create a permissive `FOR ALL` policy for the existing app-owner role | PostgreSQL Row Security Policies |
| `C17` | `high` | Never grant table-level `SELECT` on a base table behind a `security_invoker = true` view; use column-level `GRANT SELECT (col1, ...)` | PostgreSQL 15–18 Views |
| `C18` | `medium` | Define `api_keys` invalidation triggers as `AFTER UPDATE OR DELETE`, not `AFTER UPDATE` alone | PostgreSQL `LISTEN`/`NOTIFY` |
| `C19` | `high` | Enforce both `statement_timeout` and `default_transaction_read_only = on` on agent DB pools and roles | PostgreSQL Read-Only Transactions |

## Rate Limit, Pagination & Errors (`C20`–`C22`)

| ID | Severity | Control | Standard / Reference |
|---|---|---|---|
| `C20` | `medium` | Sign Keyset pagination cursors with `HMAC-SHA256` bound to `key_id`, `route`, `filter_hash`, `snapshot_cutoff_utc`, and `exp` (no raw Base64 cursors) | OWASP API1 BOLA |
| `C21` | `low` | Use IETF `draft-ietf-httpapi-ratelimit-headers-12` parameters (`a`/`w`/`c`, not legacy `r`/`t`) and always include RFC 9110 `Retry-After` on HTTP `429` | IETF RateLimit draft-12, RFC 9110 |
| `C22` | `medium` | Never return silent `200 []` on auth/permission denial; emit `401`/`403` RFC 9457 `application/problem+json` | RFC 9457, OWASP API1 |

## Prompt Injection & Logging Hygiene (`C23`–`C24`)

| ID | Severity | Control | Standard / Reference |
|---|---|---|---|
| `C23` | `critical` | Never log unredacted `Authorization` headers, raw API keys, or unredacted `req.headers` | OWASP Logging & Secrets |
| `C24` | `medium` | Exclude untrusted free-text note/remark columns by default, or scrub invisible Unicode/BiDi chars and apply Spotlighting framing | OWASP Agentic `ASI01`, Hines et al. (`arXiv:2403.14720`) |

## Scope Limits

Static analysis cannot verify live database role grants, PgBouncer startup-parameter allowlists, `EXPLAIN ANALYZE` index plans, or cloud ingress `Authorization: Bearer` header pass-through. A zero-finding result is not compliance. Audit v2 records `control_evidence` for all 24 controls (observed_violation, no_observed_violation for examined candidate scope, or unmeasured), `incomplete`, `incomplete_reasons` and `runtime_verification: not_run`. `--fail-on-finding` exits 65; `--fail-on-incomplete` exits 75 for incomplete scope (findings take priority when both flags are set). Runtime fixture tests are independent, not part of a static result.
