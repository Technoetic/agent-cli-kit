# Changelog

All notable changes to `agent-cli-kit` are documented in this file.

## [0.5.0] - 2026-12-27

Read-optimization helpers for read-only agent CLIs (compaction, page-size clamp, empty-result reasons, latest-loaded-date fallback, grouped overview contract, call budget, ETag/304 cache, opt-in User-Agent) and two new audit controls. Zero runtime dependencies; every new runtime behavior is opt-in and default `read-result` v1 output, v2-only output, default proxy behavior, and default audit JSON stay compatible with v0.4.0.

- **New modules (offline, zero dependencies):** `lib/compact.mjs` (`compactRow`, `compactResult`, `isPlaceholder`, `clampPageSize`, default placeholders `-`/`—`/`–`/`N/A`/`n/a`/`NA`, default page size 50 max 100, `TOTALS_RULE`); `lib/overview.mjs` (`buildOverviewResult` with `groups[]`/`topItems[]` `--top` cap/`alerts[]`/`truncated`/`totals`/`callCount`, `verifyTotalsConsistency` rejecting page-summed totals, `buildServerQueryParams`, `createCallBudget` charging once per call). Exported as `agent-cli-kit/compact` and `agent-cli-kit/overview`.
- **Read-result v3 (opt-in flags only):** `--summary` (placeholder removal), `--no-detail`, `--size <n>` (clamped 1..100; conflicts with `--page-size`), `--view`/`--sort`/`--scope`, `--from`/`--to`, `--empty-reason` (`reason: not_loaded_yet|no_match`, `latestLoadedDate`, `latestLoadedAt`, `requestedRange`), `--fresh` (one fallback re-request at the latest loaded date, always exposes actual `asOf`/`effectiveRange`/`substituted`), `--telemetry` (`latencyMs`, `rowsScanned`, `calls`), `--cache-file` (ETag/`If-None-Match`, cached payload on 304 with `notModified: true`, exit 78 on bad cache). Helpers `resolveFreshBasis`, `classifyEmptyReason` exported.
- **Transport:** `DEFAULT_USER_AGENT`, `validateUserAgent`, opt-in `buildSafeFetchOptions({ userAgent })` (adds `User-Agent` only when supplied), `parseEtagHeader`, `buildConditionalHeaders`, bounded `createEtagCache`; scaffolded CLI now passes an explicit vendor User-Agent.
- **Controls C34-C35 (static audit is now 35 controls):** `C34` flags fixed `pageSize`/`page_size`/`per_page` literals below 25; `C35` flags unbounded cursor loops (`while (true|1|hasMore|next_cursor|...)`, `for (;;)`) in files following `next_cursor`/`nextPage`/`has_more`/`nextToken` without a page/call budget token. `examples/good-service` 0 findings with both controls measured; `examples/bad-service` triggers 35/35; parity enforces 35.
- **Docs & benchmark:** new `docs/read-result.md`, updated `docs/controls.md`, `docs/exit-codes.md`, `docs/references.md`, README/llms/SECURITY/SKILL, host manifests 0.5.0; `scripts/bench-read-optimization.mjs` (offline synthetic: 4-group briefing 8→1 calls and 10,820→1,538 bytes; summary detail 3,767→165 bytes). See `docs/releases/v0.5.0.md`.

## [0.4.0] - 2026-12-27

Runtime boundary hardening, MCP tool pinning, PostgreSQL `search_path` control, and BioQ/AstroQ offline read-result contracts. Zero runtime dependencies; every new runtime behavior is opt-in and default `audit`/`read-result`/`proxy` output stays compatible with v0.3.0.

- **Controls C32-C33:** `C32` flags `SECURITY DEFINER` functions whose `SET search_path` is missing or does not end in `pg_temp` (CVE-2026-100402 / CVE-2026-136498), including separate `ALTER FUNCTION ... SET search_path` pairing; `C33` flags `mcp.json` stdio servers using mutable package runners (`npx`/`uvx`/`pnpm dlx`/`bunx`/`yarn dlx`/`pipx run`) without an exact version pin. Function-header `SET` attributes are no longer misclassified as session `SET` (C28). `examples/good-service` (0 findings) and `examples/bad-service` (33/33 controls) updated.
- **Proxy opt-ins:** `clientToken` sentinel (407 `PROXY_AUTH_REQUIRED`, timing-safe compare), `onAudit` / `proxy --audit-log <path>` (0600 JSONL without headers/bodies/query strings), `scrubUntrustedResponses` (invisible Unicode stripping after secret redaction), `correlationIds` (`x-request-id` pass-through), and `ssrfGuard` (pre-connect DNS/literal private, loopback, link-local and metadata address check; residual DNS-rebinding TOCTOU documented).
- **Transport:** `classifyBlockedIp`/`isPrivateOrReservedIp`/`guardHostResolution`, RFC 9728 `parseWwwAuthenticate` (HTTPS + allowlist), RFC 8707 `buildResourceIndicator`.
- **Read-result v2 (opt-in):** `--freshness`/`--max-age-hours` layered freshness gate (exit 75 `FRESHNESS_EXCEEDED`), `--partial-status`/`--allow-partial` per-upstream `status`/`sources` (fail-closed exit 69; `failed` never emits `200 []`), `--provenance` (dataset/release/source/retrieved_at/license + cache headers), `--generation`, 202 job handles and one-shot `--job <id>`, five-class failure evidence (`absent`/`unavailable`/`busy`/`quota_exceeded`/`bad_parameter`), HTTP-date `Retry-After`, and `classifyServiceGate` for always-200 health gates. Signed cursors gain optional `generation` (older v2 cursors still verify).
- **New modules (opt-in, offline):** `lib/mcp-pin.mjs` (`toolFingerprint`, `signToolSnapshot`, `verifyToolSnapshot`, `classifyToolCapabilities`; CLI `mcp-pin sign|verify|capabilities`), `lib/plugin-manifest.mjs` manifest digest pin helpers, `lib/http-message-signature.mjs` (RFC 9421 Ed25519 + RFC 9530 `Content-Digest` + bounded replay cache), `lib/idempotency.mjs` (Idempotency-Key grammar/fingerprint/400-422-409 problems only; write methods stay closed).
- **PostgreSQL Track B:** `SEARCH_PATH_AUDIT_SQL` DBA preflight constant, opt-in `generateAuditProvenanceMigrationSql()` (`snapshot_id`, `provenance`, append-only `REVOKE UPDATE, DELETE`), and `pg-sql` output now carries `search_path_audit_sql`.
- **Verification:** good fixture 0 findings, bad fixture 33/33 controls triggered, offline tests for C32/C33, proxy opt-ins, SSRF address classes, read-result v2, mcp-pin, signatures and idempotency. See `docs/releases/v0.4.0.md` for measured scope and limits.

## [0.3.0] - 2026-12-27

Agent Plugins packaging, SARIF audit output, and PostgreSQL pooling/version controls. Defaults unchanged; new behavior is opt-in or additive.

- **Packaging:** opt-in `scaffold --plugin-manifests` dual-emits Agent Plugins 1.0 portable manifests (`plugin.json` + `mcp.json` + `skills/`) and the Claude legacy manifest; `lib/plugin-manifest.mjs` validators encode closed-schema and Agent Skills constraints.
- **SARIF:** opt-in `audit --format sarif` (SARIF 2.1.0) with sha256 partialFingerprints, `--baseline` unchanged/new/absent states, and `--suppressions` requiring justification + future expiry.
- **Controls C25-C31:** manifest/SKILL.md constraints, PostgreSQL CVE-2024-10976/10978 version floor, session `SET` pooling leaks, lock/idle timeout bounds, `BYPASSRLS`/missing `FORCE RLS`, locking SELECT/CTE-DML/COPY classification. Track B `agent_role_scopes` gains `FORCE ROW LEVEL SECURITY` + app-owner policy.
- **Verification:** good fixture 0 findings, bad fixture 31/31 controls triggered, scaffold with plugin manifests audits clean. See `docs/releases/v0.3.0.md` for measured scope and limits.

## [0.2.0] - 2026-12-27

Security boundaries, bounded AI-agent CLI result contracts, and measured static-audit evidence. The 70-byte CLI key layout, zero runtime dependencies, and read-only intent are unchanged.

- **P0:** Strict credential-proxy request and response boundaries, local-only listener and deadline/size guards, forced no-store, Track A read-only/timeouts, Track B administrator-managed login-to-scope RLS, and revocation cache with authoritative expiry and in-flight invalidation.
- **P1:** Bounded JSON/NDJSON, explicit counts/continuation, scalar field projection, machine-readable schema, structured errors, strict signed cursor v2, and generated CLI integration with an explicitly configured literal loopback credential broker.
- **P2:** All 24 static control IDs retained; observed violations, examined scope, and unmeasured controls are distinguished. Empty or unscannable scope is not a clean audit. Optional incomplete gate; redacted findings.
- **Verification:** Cross-platform Node manifest/parity tests and actual generated DDL tests on disposable PostgreSQL 17 and 18 CI services. Repository-owned release workflow verifies the exact main commit, deterministic ZIP, SHA-256, and signed build provenance before publication.

Migration and limitations: old v1 pagination cursors must be restarted, old Track B session-scope assumptions must be migrated to administrator-approved mappings, and revocation cache callers must supply authoritative expiry and a pre-lookup ticket after confirmed LISTEN. See the README and [migration notes](https://github.com/Technoetic/agent-cli-kit/blob/v0.2.0/docs/migration-v0.2.0.md). No production MES, database, network, or full prompt-injection resistance is certified. Credential proxy placement, privileges, and server-side authorization remain deployment responsibilities.

## [0.1.0] - 2026-12-27

### Added
- **Zero-dependency Node.js (`>=22.16.0`) runtime library (`lib/`):**
  - `lib/errors.mjs`: `sysexits`-based 8-code CLI exit contract (`0, 64, 65, 69, 75, 77, 78, 1`) and RFC 9457 `application/problem+json` builder.
  - `lib/key.mjs`: Fixed-width 70-byte API key format (`<3B-vendor>_ro_(live|test)_<8B-Crockford-Base32-keyId>_<43B-Base62-secret><6B-Base62-CRC32>`), 0-I/O format/CRC32 validator, O(1) peppered `HMAC-SHA256` verification with `crypto.timingSafeEqual` and lazy rehash signaling, Shannon entropy estimator, and Gitleaks `.gitleaks.toml` rule generator.
  - `lib/cursor.mjs`: `HMAC-SHA256` signed Keyset pagination cursor bound to `key_id`, `route`, `filter_hash`, `snapshot_cutoff_utc`, and `exp`.
  - `lib/scrubber.mjs`: Invisible Unicode tag (`U+E0000`–`U+E007F`), BiDi/Format (`\p{Cf}`), and control-character scrubber, Spotlighting untrusted-text framing, and log/proxy secret redactor.
  - `lib/ratelimit.mjs`: IETF `draft-ietf-httpapi-ratelimit-headers-12` (`RateLimit-Policy`, `RateLimit` `a`/`w`/`c`, `RateLimit-Partition`) formatter/parser paired with RFC 9110 `Retry-After`.
  - `lib/pg.mjs`: Process-safe per-pool `createAgentTypes()` (zero global `pg.types` mutation, `(format ?? 'text') === 'text'`), hardened `normalizePgTimestamptz`, Track A managed-PG `PGC_USERSET` 7-parameter builder (rejecting `PGC_SUSET` parameters like `temp_file_limit`) + `SET LOCAL` transaction helper, and Track B dedicated-PG DDL generator (`CREATE ROLE`, column-level `GRANT SELECT`, `security_invoker` + `security_barrier` view, `FORCE ROW LEVEL SECURITY` with existing app-owner policy, `agent_auth.api_keys` + `AFTER UPDATE OR DELETE` `LISTEN/NOTIFY` trigger, append-only `agent_audit.access_log` with 32-byte `prev_hash`/`entry_hash`).
  - `lib/transport.mjs`: RFC 10095 (BCP 249) / RFC 9700 (BCP 240) URL, header, redirect (`redirect: 'error'`), CLI flag (`--api-key`/`--token` forbidden), and identifier safety validators.
  - `lib/proxy.mjs`: Tier-1 local credential-injecting HTTP proxy (loopback, Unix domain socket, or Windows Named Pipe) pinning upstream host, restricting to `GET`/`HEAD` + allowed path prefixes, blocking 3xx redirects, and scrubbing reflected keys from upstream responses.
  - `lib/audit.mjs`: 24-control (`C01`–`C24`) static codebase auditor with honest file-scan/skip accounting and `examples/good-service` (0 findings) + `examples/bad-service` (24/24 controls triggered) verification fixtures.
  - `lib/scaffold.mjs`: Starter project generator for read-only agent CLI, API middleware, PostgreSQL Track A/B DDL, and `.gitleaks.toml`.
- **Dogfooded CLI (`bin/agent-cli-kit.mjs`):** Strict argument validation (`exit 64` on unknown flags or forbidden `--api-key`/`--token`), BOM-free UTF-8 JSON stdout, stderr diagnostics, `--params-file`/`--params-stdin` for Windows PowerShell safety, plus `schema`, `doctor`, `key`, `cursor`, `scrub`, `ratelimit`, `pg-sql`, `audit`, `scaffold`, and `proxy` subcommands.
- **Cross-host plugin manifests & skill:** Antigravity (`plugin.json`), Claude Code (`.claude-plugin/`), Codex (`.codex-plugin/`, `.agents/plugins/`), shared `skills/agent-cli-kit/SKILL.md`, `assets/logo.svg`, `docs/architecture.svg`, `docs/controls.md`, `docs/exit-codes.md`, `docs/references.md`, and `llms.txt`.
- **Verification & CI:** Anti-silent-skip test runner (`scripts/check-manifest.mjs`), doc/code/privacy parity gate (`scripts/check-parity.mjs`), and cross-platform GitHub Actions workflow (Linux Node 22.16.0/24 + Windows Node 24).
