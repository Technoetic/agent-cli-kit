# Changelog

All notable changes to `agent-cli-kit` are documented in this file.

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
