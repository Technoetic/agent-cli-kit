# Security & Design Controls (`C01`–`C42`)

`agent-cli-kit audit --project <dir>` statically inspects JavaScript, TypeScript, SQL, JSON, TOML, and YAML files against the 42 controls below. Each finding reports `control_id`, `category`, `severity`, `file`, `line`, a redacted `snippet`, and `detail`.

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
| `C22` | `medium` | Never return silent `200 []` on auth/permission denial, and never hide multi-upstream partial failure as a complete `200 []`; emit `401`/`403` (or partial-failure) RFC 9457 `application/problem+json` | RFC 9457, OWASP API1 |

## Prompt Injection & Logging Hygiene (`C23`–`C24`)

| ID | Severity | Control | Standard / Reference |
|---|---|---|---|
| `C23` | `critical` | Never log unredacted `Authorization` headers, raw API keys, or unredacted `req.headers` | OWASP Logging & Secrets |
| `C24` | `medium` | Exclude untrusted free-text note/remark columns by default, or scrub invisible Unicode/BiDi chars and apply Spotlighting framing | OWASP Agentic `ASI01`, Hines et al. (`arXiv:2403.14720`) |

## Agent Plugins & Skills Packaging (`C25`–`C26`)

| ID | Severity | Control | Standard / Reference |
|---|---|---|---|
| `C25` | `medium` | Agent Plugins 1.0 portable `plugin.json`/`mcp.json` must satisfy the closed schema: exact `$schema`, name 1–64 lowercase/digits/single `-`/`.`, no unknown top-level fields, stdio command as one token (plugin-relative `./` path), remote URLs HTTPS (HTTP loopback only) without credentials/fragment, no `PLUGIN_ROOT`/`PLUGIN_DATA` env redefinition. A `plugin.json` without the portable `$schema` is a host-legacy manifest and is examined, not flagged | Agent Plugins 1.0.0 (spec CC BY 4.0, schemas Apache-2.0) |
| `C26` | `medium` | Agent Skills `SKILL.md` frontmatter: `name` 1–64 lowercase/digits/single hyphens matching the parent directory, `description` 1–1024, `compatibility` ≤500, body ≤500 lines | Agent Skills specification (agentskills.io) |

## PostgreSQL Version, Pooling & Read-Only Classification (`C27`–`C31`)

| ID | Severity | Control | Standard / Reference |
|---|---|---|---|
| `C27` | `high` | Declared PostgreSQL version (`postgres:17.11`, `PG_VERSION=`, `server_version=`) must meet the CVE-2026-14666 / CVE-2026-120154 security floor (`18.7`, `17.12`, `16.16`, `15.20`, `14.25`; `<14` EOL flagged), declared PgBouncer versions must be `>= 1.26.2` (CVE-2026-107350), and declared `pg-protocol` versions must be `>= 1.16.2` (CVE-2026-142201 StartupMessage NUL byte injection). Major-only pins are unmeasured, not flagged | PostgreSQL 2026-08-13 & 2026-11-12 advisories; PgBouncer CVE-2026-107350; `pg-protocol` CVE-2026-142201 |
| `C28` | `high` | No session-level `SET <param>` or `set_config(..., false)` on pooled paths: PgBouncer transaction pooling leaks session state to the next tenant. Use `SET LOCAL` / `set_config(..., true)`. `ALTER ROLE/DATABASE ... SET` is role configuration, not a finding | PgBouncer transaction pooling |
| `C29` | `medium` | Agent roles and pools bound `lock_timeout` and `idle_in_transaction_session_timeout` in addition to C19 | PostgreSQL timeouts |
| `C30` | `critical` | Agent roles are `NOBYPASSRLS`; every `ENABLE ROW LEVEL SECURITY` table also has `FORCE ROW LEVEL SECURITY` so the owner is inside the policy | PostgreSQL Row Security Policies |
| `C31` | `high` | Read-only surfaces contain no locking `SELECT ... FOR UPDATE/SHARE`, CTE-embedded `INSERT/UPDATE/DELETE`, `COPY` / `COPY ... TO/FROM PROGRAM`, or server filesystem/large-object SQL functions (`pg_read_file`, `pg_read_binary_file`, `pg_ls_dir`, `pg_stat_file`, `lo_import`, `lo_export`) | Pgpool-II query classification; CVE-2026-85620, CVE-2026-87911 |

## Function Hardening & MCP Supply Chain (`C32`–`C33`)

| ID | Severity | Control | Standard / Reference |
|---|---|---|---|
| `C32` | `high` | Every `SECURITY DEFINER` function must declare `SET search_path` ending in `pg_temp` (e.g. `SET search_path = pg_catalog, pg_temp`). Missing `SET search_path`, `SET search_path = pg_catalog`, or `SET search_path = ''` are violations. A standalone `ALTER FUNCTION ... SET search_path` is paired lexically by function name only; verify effective `proconfig` at runtime | CVE-2026-100402, CVE-2026-136498, thebuild.com `search_path` audit query |
| `C33` | `medium` | `mcp.json` stdio servers must not run mutable package runners (`npx`, `uvx`, `pnpm dlx`/`npm exec`, `bunx`, `yarn dlx`, `pipx run`) without an exact version pin (`pkg@x.y.z`, `pkg==x.y.z`); `@latest` dist-tags, `git+`/`http(s)://` sources, and unpinned versions are violations | Beyond the Protocol (`arXiv:2506.02040`), MCPGuard (`arXiv:2510.23673`), Agent Plugins 1.0 `mcp.json` |

## Client Read Optimization (`C34`–`C36`)

| ID | Severity | Control | Standard / Reference |
|---|---|---|---|
| `C34` | `medium` | Do not hard-code an undersized page size literal below 25 (`pageSize`/`page_size`/`per_page`/`perPage` assigned an integer `1..24`). Use a bounded default such as `clampPageSize()` (default 50, max 100) | OWASP API4:2023 Unrestricted Resource Consumption; read-result v3 `--size` |
| `C35` | `medium` | Cursor auto-pagination loops must be bounded: a file that follows `next_cursor`/`nextCursor`/`nextPage`/`next_page`/`has_more`/`hasMore`/`nextToken`/`next_token` must not contain an unbounded loop (`while (true|1|hasMore|...|next_cursor)` or `for (;;)`) without a page/call budget token (`maxPages`, `max_pages`, `maxCalls`, `max_calls`, `callBudget`, `pageBudget`, `maxIterations`, ...). `C03` covers only the `--all` flag literal and SQL `OFFSET` | OWASP API4:2023; read-result v3 `--telemetry`/call budget |
| `C36` | `medium` | Outbound `fetch()` calls must carry a timeout bound: a code file containing `fetch(` with no `AbortSignal`, `AbortController`, or `signal:` bound is flagged. Without one, a hung upstream can stall a real-time caller past any latency budget. Pass `signal: AbortSignal.timeout(ms)` (or an AbortController timeout) | OWASP API4:2023; voice-agent `--budget-ms` hard deadline |

## RLS Hygiene, Local Server Hardening, Python Isolation & Query Payload Privacy (`C37`–`C40`)

| ID | Severity | Control | Standard / Reference |
|---|---|---|---|
| `C37` | `high` | In SQL RLS policies, wrap `current_setting(..., true)` in `NULLIF(current_setting(..., true), '')` so an empty GUC fails closed instead of matching an empty string; never issue direct `GRANT SELECT` on a `MATERIALIZED VIEW` (materialized views bypass PostgreSQL Row Level Security) | `pgrls`, `supabase/splinter` (`materialized_view_in_api`), CVE-2024-4317 |
| `C38` | `critical` | Local MCP, agent, or proxy HTTP servers must not bind wildcard `0.0.0.0` or `::` (`.listen(..., '0.0.0.0'|'::')`), and `createServer(...)` handlers in MCP/agent/proxy modules must validate `Host` and reject unexpected `Origin` headers to block browser DNS-rebinding attacks | CVE-2026-42856, CVE-2026-34742 |
| `C39` | `medium` | Python invocations in `mcp.json` stdio servers and JS/TS `spawn`/`execFile` calls must pass isolated mode `-I` (e.g. `python3 -I -B`) so working-directory files cannot shadow Python standard-library modules | CVE-2026-115791 |
| `C40` | `high` | Do not transmit sensitive non-credential lookup payloads (`sequence`, `protein_seq`, `dna_seq`, `smiles`, `ssn`, `patient_id`, `email`, `phone`) in URL query strings where they land in HTTP proxy/gateway access logs; pass them in a bounded POST JSON body or opaque handle | BioQ POST-body privacy contract, RFC 9700 / OWASP API3 |

## Agent Skill Security & Pre-Trust / Loader Env Hardening (`C41`–`C42`)

| ID | Severity | Control | Standard / Reference |
|---|---|---|---|
| `C41` | `high` | `SKILL.md` must not contain hidden invisible Unicode/BiDi/Tag characters, prompt-override or credential-exfiltration directives, unpinned remote pipe-to-shell commands (`curl/wget ... | sh|bash|python`), or directives modifying cross-session persistent artifacts (`~/.bashrc`, `.git/hooks`, `CLAUDE.md`/`AGENTS.md`) | `arXiv:2604.03081`, `arXiv:2610.13227`, `snyk/agent-scan` |
| `C42` | `high` | Configs (`mcp.json`, `config.toml`, JSON/YAML/TOML) and code must not inject dynamic loader/runtime env vars (`LD_PRELOAD`, `LD_LIBRARY_PATH`, `DYLD_INSERT_LIBRARIES`, `DYLD_LIBRARY_PATH`, `NODE_OPTIONS`, `PYTHONPATH`, `PYTHONSTARTUP`, `RUBYOPT`, `PERL5OPT`, `BASH_ENV`), execute workspace-relative toolchain binaries (`./git`, `.\git.exe`), or auto-exec unpinned/shell `[mcp_servers]` commands in `config.toml` | CVE-2026-21852, CVE-2026-22708, CVE-2026-63093, CVE-2026-88066, CVE-2025-61260, `sandbox-conformance` |

`C34`–`C42` are lexical candidate-scope checks: `examples/good-service` measures `C34`–`C42` clean with 0 observed findings across all 42 controls, while `examples/bad-service` triggers all 42/42 controls. A budget token anywhere in the same file clears `C35`, and any `AbortSignal`/`AbortController`/`signal:` token anywhere in the same file clears `C36`; these are heuristics, not proof of a runtime bound.

SARIF output (`audit --format sarif`) renders the same findings as SARIF 2.1.0
with sha256 `partialFingerprints` (rule + relative file + detail + occurrence,
never source text or line number). `--baseline <sarif>` marks results
`unchanged`/`new`/`absent`; `--suppressions <json>` accepts external
suppressions only with a justification and a future `expiresAt` — expired
suppressions stop suppressing and are reported. Default JSON output is
unchanged.

## Scope Limits

Static analysis cannot verify live database role grants, PgBouncer startup-parameter allowlists, `EXPLAIN ANALYZE` index plans, or cloud ingress `Authorization: Bearer` header pass-through. A zero-finding result is not compliance. Audit v2 records `control_evidence` for all 42 controls (`observed_violation`, `no_observed_violation` for examined candidate scope, or `unmeasured`), `incomplete`, `incomplete_reasons`, and `runtime_verification: not_run`. `C32`/`C37` do not connect to PostgreSQL (run `SEARCH_PATH_AUDIT_SQL`, `PG_STATS_EXT_AUDIT_SQL`, `PG_TLS_PQC_AUDIT_SQL`, `RLS_POLICY_AUDIT_SQL`, and `PG_PRIVILEGE_AUDIT_SQL` from `lib/pg.mjs` as a DBA), and `C33`/`C39`/`C41`/`C42` inspect only committed manifests/skills/code, not runtime downloads or environment variables. `C34`–`C36`, `C38`, and `C40`–`C42` are lexical heuristics over source/config text and cannot measure actual call volume, server-side page caps, live socket bindings, or runtime payloads. `--fail-on-finding` exits 65; `--fail-on-incomplete` exits 75 for incomplete scope (findings take priority when both flags are set). Runtime fixture tests are independent, not part of a static result.
