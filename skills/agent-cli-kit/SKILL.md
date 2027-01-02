---
name: agent-cli-kit
description: Design, scaffold, verify, and audit read-only agent CLIs, 70-byte keys, credential proxies and PostgreSQL isolation. Use for voice queries, spoken quantity validation, caller-side latency measurements, agent CLI design and remote read gateways.
---

# CLI Kit

Use `agent-cli-kit` whenever a user asks to design, scaffold, harden, or audit a **read-only remote-query CLI**, **API key system**, **credential-injecting proxy**, or **PostgreSQL isolation layer** for AI agents.

## Voice queries

Read `docs/voice-answers.md` for the contract. Use the three offline fixtures before binding any live read. With Python 3.12, run `python -I -B python/agent_cli_voice.py answer --params-file examples/voice/answer.json`. With Node.js, run `node bin/agent-cli-kit.mjs voice answer --params-file examples/voice/answer.json`. Replace `answer` with `plan` or `score` in both places to test timing.

- Use a resident host worker and a session for each conversation. Bind a fixed operation and the exact subject, unit, date and columns in trusted code. Keep credentials and all connection settings outside the agent.
- Start the clock at speech end. Pass the time already spent into `begin`. Cancel on correction or interruption, stop queued audio and recheck the same accepted answer before synthesis and playback.
- Speak only the accepted `text`. Missing rows, stale data, incomplete responses and missed deadlines carry no quantity. A row count does not establish a quantity.
- Evaluate the first audible correct value and completion with units. Include failed turns in the denominator. Report end-to-end latency as unmeasured until there are actual caller-side observations.

## Core Principles

1. **Read-Only Surface & Strict Parsing:** Expose only explicit read verbs (`list`, `get`, `summary`, `schema`, `doctor`). Reject unknown flags, extra positional arguments, arbitrary SQL commands, and `--api-key`/`--token` flags locally with exit code `64` and RFC 9457 `application/problem+json`.
2. **Zero Secrets in Sandbox (Tier-1 Proxy First):** Prefer a host-side credential-injecting proxy (`lib/proxy.mjs`) over UDS, Windows Named Pipe (`\\.\pipe\...`), or loopback so the agent process, env, and files hold `0 B` of raw key material.
3. **70-Byte Fixed-Width Key Format:** Use `<3B-vendor>_ro_(live|test)_<8B-Crockford-Base32-keyId>_<43B-Base62-secret><6B-Base62-CRC32>` (`lib/key.mjs`). Reject typos/transpositions with `0` DB queries via CRC32, look up by `key_id` PK in O(1) (even across pepper rotation), verify peppered `HMAC-SHA256` with `crypto.timingSafeEqual`, enforce `expires_at NOT NULL`, and emit `Cache-Control: no-store`.
4. **RFC 10095 & RFC 9700 Transport Discipline:** Block plaintext `http://` (except explicit local dev opt-in), forbid query-string tokens (`?api_key=` / `?token=`), disable automatic redirects (`redirect: 'error'` / `'manual'`), and verify Ingress `Authorization: Bearer` pass-through before production deployment.
5. **Context-Window & Pagination Safety:** Default to concise six-field projections, enforce byte/row caps at complete JSON row boundaries (never silent truncation), use terminal NDJSON metadata and never treat a bounded page as complete, and sign v2 Keyset cursors with `HMAC-SHA256` bound to `key_id`, `route`, `filter_hash`, `snapshot_cutoff_utc`, and `exp` (`lib/cursor.mjs`).
6. **PostgreSQL Track A vs Track B & Per-Pool Types:**
   - **Never** call process-global `pg.types.setTypeParser(...)` in a shared Node.js process; pass `types: createAgentTypes(pg.types)` per `Pool` (`lib/pg.mjs`).
   - **Track A (Managed PG without `CREATE ROLE`):** Use ONLY the 7 `PGC_USERSET` startup parameters (never `temp_file_limit`, which is `PGC_SUSET` and triggers `FATAL 42501`), or `SET LOCAL` inside `BEGIN TRANSACTION READ ONLY` behind PgBouncer, and isolate `agent_auth`/`agent_audit` in a separate auth DB.
   - **Track B (Dedicated PG):** Apply `CREATE ROLE`, column-level `GRANT SELECT (...)`, `security_invoker = true, security_barrier = true` views, `FORCE ROW LEVEL SECURITY` **paired with a permissive `FOR ALL` policy for the existing app owner role and restrictive scope policy tied to authenticated session_user through an administrator-controlled mapping**, `AFTER UPDATE OR DELETE` `LISTEN/NOTIFY` key invalidation trigger, and 32-byte hash-chained `agent_audit.access_log`.
7. **Indirect Prompt-Injection Hygiene:** Exclude untrusted free-text notes by default; when explicitly opted in, strip invisible Unicode Tags (`U+E0000`–`U+E007F`), BiDi/Format (`\p{Cf}`), and control characters, then apply Spotlighting framing (`lib/scrubber.mjs`).

## Standard Workflow

1. **Discover CLI schema:**
   ```bash
   node bin/agent-cli-kit.mjs schema
   ```
2. **Audit an existing CLI/API/Python/SQL repo against all 53 controls (`C01`–`C53`):**
   ```bash
   node bin/agent-cli-kit.mjs audit --project <target-dir> --fail-on-finding
   ```
3. **Scaffold a bounded starter project (verify scoped controls; unmeasured is not pass):**
   ```bash
   node bin/agent-cli-kit.mjs scaffold --out <dir> --vendor agk --host api.example.com --resources work-orders,inventory --plugin-manifests --include-installer
   ```
4. **Generate PostgreSQL DDL (`a` = managed PG `PGC_USERSET`, `b` = dedicated PG full DDL + DBA preflight SQL):**
   ```bash
   node bin/agent-cli-kit.mjs pg-sql --track a --schema app --table work_orders --view v1_work_orders
   node bin/agent-cli-kit.mjs pg-sql --track b --schema app --table work_orders --view v1_work_orders --app-role app_owner --agent-role agent_ro
   ```
5. **Mint / verify keys & emit Gitleaks rule (always pass sensitive inputs via `--params-file` or `--params-stdin`, never CLI flags):**
   ```bash
   node bin/agent-cli-kit.mjs key mint --vendor agk --env live
   node bin/agent-cli-kit.mjs key gitleaks --vendor agk
   ```

## Windows PowerShell 5.1 Safety

- Always pass structured or sensitive JSON inputs via `--params-file <path>` or `--params-stdin` instead of inline quoted JSON strings.
- Never embed raw backticks or unescaped double quotes in PowerShell commands.
- `agent-cli-kit` always writes BOM-free UTF-8 JSON to `stdout`.

## Honest Scope Limits

- Static audit (`C01`–`C53`) checks source text only (including upgraded `C27` PG CVE-2026-14666/120154 + `pg-protocol` 1.16.2 + PgBouncer 1.26.2, `C31` `pg_read_file`/`COPY PROGRAM`, `C32`–`C40`, `C41`–`C48`, `C49`–`C52`, and v0.15.0 `C53` PG simple-query smuggling & fixed dollar-quote `DO $tag$` interpolation) and prints `scanned_files`, `skipped_files`, per-control evidence, and incomplete reasons. Use `--fail-on-incomplete` when the task requires measured scope. Always complement static checks with live PostgreSQL role tests (`PG_PRIVILEGE_AUDIT_SQL`, `PG_SESSION_RESET_SQL`), Ingress `Authorization` header pass-through checks, and `EXPLAIN ANALYZE` index verification.

## v0.15.0 Opt-In Extensions (PG CVE-2026-126196/126197, Revocation Closure, ProtoGuard FSM, Completeness Receipts & BioQ/AstroQ/NextRxiv Deltas)

- **PostgreSQL & SARIF (`lib/audit.mjs`, `lib/pg.mjs`, `lib/sarif.mjs`):** Static control `C53` (53 controls total), `PG_SESSION_RESET_SQL`, IntentGuard `validateReadOnlySqlRecovery()`, SARIF OWASP Agentic Top 10 tags + path normalization + pre-emission secret/BYOK redaction + `verifySarifManifest()`.
- **Revocation closure, FSM gates & completeness receipts (`lib/task-auth.mjs`, `lib/audit-chain.mjs`, `lib/proxy.mjs`):** `createAuthorityEpochRegistry()` / `verifyRevocationClosureReceipt()` (3-value `CLOSED | PARTIAL | UNKNOWN`), `validateAuthorizationDetails()` opt-in `may_act`/`forbidBatchTokenAtRs`, ProtoGuard `createProtocolGate()`, `createCapabilitySession().kill()`/`isKilled()` + epoch/protocol hooks, `signCompletenessReceipt()`/`verifyCompletenessReceipt()`, `verifyAuditReceiptSignature()` `pinned` vs `offered_unpinned` trust anchor, and `proxy.sealCompletenessReceipt()`/`mediatedAuditStats()`.
- **Forensics, caching, skills & service deltas (`lib/policy-replay.mjs`, `lib/read-result.mjs`, `lib/compact.mjs`, `lib/scrubber.mjs`, `lib/mcp-pin.mjs`, `lib/transport.mjs`, `lib/ratelimit.mjs`, `lib/idempotency.mjs`, `lib/scaffold.mjs`):** MEDISLICE `sliceCausalChain()`, Perron `rankGuardPlacement()`, Batch-LRU + admission-gated `createObservationCache()`, lossless `foldRepeatedRows()`/`unfoldRepeatedRows()`, `detectDismissiveAsides()` / `PROMPT_DISMISSIVE_ASIDE_BYPASS`, `createPayloadVault()`, `scanSkillCollection()`, `scanGatedPinRefresh()`, `buildDryRunConfirmContract()` `pre_execution_check`, BioQ (`X-BioQ-Cache`, `410`/`413`/`416`/`422`/`403 locked`, `isObservationHandleStale`, `extractEmptyHints`, `buildDescribeCensus`, `reliability_verdict`/`hypothesis` fail-closed, `verifyGroundedNumbers` unit/sign normalize & `forbidForcedRepair`), AstroQ (`stripCrossOriginAuthOnRedirect`, `buildLocalOnlyParams`, `signin_url`, `mode_used`, chunk counts, `canary_ok`/`model_id`/`weights_sha256_prefix`/`build_sha256`), and NextRxiv (`sanitizePublicRemoteUrl`, `key_version`/`key_rules`/`actor_kind`/`data_trust_notice`, `buildChildSafeEnv`, hardened `install-cli.sh`).

## v0.14.0 Opt-In Extensions (A: Runtime Mediation, Multi-Path Canonicalisation & Policy Replay; B: NextRxiv/BioQ/AstroQ API Diffs, C49–C52, Skill Scan & ITR Handles)

- **Runtime mediation, RAR/delegation & action receipts (A1, `lib/task-auth.mjs`, `lib/proxy.mjs`):** `validateTaskPassport()` adds `forbidWildcard` and RFC 9396 `authorization_details` checks; added `validateAuthorizationDetails()`, `validateAttenuatedRarChain()`, `signAgentDelegationLink()`/`serializeAgentDelegationHeader()`/`verifyAgentDelegationHeader()` (`draft-hamr-oauth-agent-delegation-05`), CapFlow `createCapabilitySession()` (TTL/quota/allowlist + Integrity × Confidentiality lattice) and `quarantineAgentMessage()`. `createCredentialInjectingProxy()` adds opt-in `taskPassportPolicy`, `delegationPolicy`, `capabilitySession`, and mediator-signed DSSE `actionReceiptSigner`.
- **Multi-path canonicalisation & emoji smuggling (A2, `lib/scrubber.mjs`, `lib/mcp-pin.mjs`):** Bounded BFS `canonicalizeMultiPath()` over non-commuting decoders (`percent`, `html`, `unicode_escape`, `base64`, `confusables`, `emoji_smuggling`), `detectEmojiSmuggling()`, `PROMPT_EMOJI_VARIATION_SMUGGLING`, opt-in `PROMPT_MULTIPATH_OBFUSCATED`, and CLI `mcp-pin scan --multipath`.
- **Offline policy replay (A3, `lib/policy-replay.mjs`, `bin/agent-cli-kit.mjs`):** `replayPolicyOverAuditChain()` (`agent-cli-kit/policy-replay/v1`) and CLI `audit-log replay --file <jsonl> --policy <json>` measure denial rates, first denial, provenance (`agent_created` vs `pre_existing`), and post-patch cleanup friction offline.
- **API contract diffs, `C49`–`C52`, compound skill scan & ITR handles (B1–B3, `lib/idempotency.mjs`, `lib/ratelimit.mjs`, `lib/read-result.mjs`, `lib/scrubber.mjs`, `lib/audit.mjs`, `lib/mcp-pin.mjs`):** NextRxiv `buildDryRunConfirmContract()`/`verifyConfirmDigest()`, `assertExplicitTimezone()`, `describeCursorFeedMode()`, `redactByokHeaders`, `sniffSecretBuffer()`, `409`/`422`/`529`; BioQ uncharged `403` entitlement codes (5 codes + `uncharged: true`); AstroQ `v1.26.0` `rate_limited_heavy`/`rate_limited_fanout`/`busy`, per-host `createUpstreamCircuitBreaker()`, `provenance.corpus_scope`/`scope_excludes`; controls `C49`–`C52`; compound `scanSkillBundle()` (`mcp-pin scan --skill-dir <dir>`); and deterministic ITR `createObservationHandle()`/`interrogateObservation()`.

## v0.13.0 Opt-In Extensions (A: Agent CLI Contract & C43–C48; B: Runtime Hardening & Evidence)

- **CLI contract (A1–A4, `lib/errors.mjs`, `lib/compact.mjs`, `lib/read-result.mjs`):** `formatCliError(err, { maxBytes = 1024 })` returns a bounded RFC 9457 problem with a one-line `hint` and never a stack trace (C43). `buildTwoStageIndex(entries, { summaryBytes = 140 })` is stage 1 (names + one-line summaries) of progressive disclosure; detail stays one `schema <command>`/`--help` call away (+15% latency trade-off documented). `rankFirstChunk(rows, { query, weights, maxBytes })` ranks by relevance/recency/rarity with deterministic ties; opt-in `read-result --rank-first-chunk` (list only; flag-off output byte-identical).
- **Prompt defense & skills (A5–A6, `lib/mcp-pin.mjs`):** `foldConfusables()` + second pass in exported `scanPromptDefenseText()` report `PROMPT_CONFUSABLE` (`prompt_defense.confusable`) for Cyrillic/Greek/fullwidth/zero-width evasion; `scanMcpSnapshot(..., { scanTranslations: [] })` checks original and translation. `pinSkillBundle()` adds `executables[]` + `executable_count`; `C41` now also flags shell-argument passing (`sh -c "$1"`, `eval`, `shell=True`) and unpinned dependency installs.
- **Filesystem capability laundering & egress (A7–A8, `lib/mcp-pin.mjs`, `lib/transport.mjs`):** path-like schema arguments (`path`, `file`, `filePath`, `dir`, `cwd`, `format: path`) promote `fs_read`/`fs_write` in `classifyToolCapabilities()`; `detectPathTraversalArgs(tool, args)` and advisory `generateToolPolicy(snapshot)`; `analyzeLexicalPath()`/`hasLexicalTraversal()`; `createPinnedLookup(hostname, { family, now })` resolves once and pins the validated IP for a `net`/`http` `lookup` option; `C46` flags raw `net`/`tls`/`dgram`/`dns` and Python `socket`/`smtplib`/`ftplib`/`http.client` egress.
- **UDS permissions (B1, `lib/transport.mjs`, `lib/proxy.mjs`, `lib/voice-daemon.mjs`):** `listenHardenedUnixSocket(server, path, { mode = 0o600 })` (umask `0o177`, `lstat` owner/mode/non-symlink, refuses pre-existing paths/symlinks); `proxy.listen(path, { socketMode: 0o600 })` or `proxy --socket-mode 600`; voice daemon `startVoiceDaemon({ socketPath, socketMode })` with client `socketPath`. `C47` flags unguarded `server.listen('/…')`. Same-uid peers have no OS boundary; `SO_PEERCRED` is a connect-time snapshot.
- **Retry safety & task authorization (B2–B3, `lib/idempotency.mjs`, `lib/task-auth.mjs`):** `buildRetrySafetyContract()`, `describeRetryPlan({ outcome })`, `idempotencyHeadersForAttempt()` reject keys attached only on retry; `validateTaskPassport(passport, { tool, resource, issuer, now, publicKey })` + `signTaskPassport()`, `validateTokenExchangeChain(payload, { trustedIssuers, maxDepth })` (RFC 10092 `act`), `validateToolScopeClaims()` — all offline.
- **Evidence export (B4, `lib/audit-chain.mjs`):** `buildInTotoStatement(entries, { subject, predicateType })`, `signDsseEnvelope(statement, { privateKey, keyId })`, `verifyDsseEnvelope(envelope, publicKey)`, `attachTimestampAnchor(envelope, token)`, `verifyTimestampAnchor(envelope, token, { trustedTsa })` (offline consistency check over a caller-provided RFC 3161 token; no TSA network call, no CMS signature verification). JSONL hash chain unchanged; export is additive.
- **New controls:** `C43` raw stack trace, `C44` shell string interpolation, `C45` path allowlist without lexical normalization, `C46` egress outside the guarded transport, `C47` UDS listen without permission verification, `C48` MCP write handler without elicitation/approval. `lib/audit.mjs` also scans `.py` and `skills/**/*.sh`.

## v0.12.0 Opt-In Extensions (PG 2026 CVEs, MCP 2026-07-28 Auth & Scanner, BioQ/AstroQ Contracts, Heartbeat Voice, DPoP RFC 9864/9964)

- **PostgreSQL & broker hardening (`lib/pg.mjs`, `lib/transport.mjs`, `lib/proxy.mjs`):** `PG_PRIVILEGE_AUDIT_SQL` (also in `pg-sql` output), `assertNoPgNulBytes()` (CVE-2026-142201), non-canonical IPv4/NAT64 SSRF blocking, duplicate singleton smuggling-header rejection (`400 REQUEST_SMUGGLING_BLOCKED`), `Host` port validation, and upstream `Content-Disposition` stripping.
- **MCP `2026-07-28` auth, Skill pinning & static scanner (`lib/transport.mjs`, `lib/mcp-pin.mjs`):** Offline `validateProtectedResourceMetadata()`, `validateClientIdMetadataUrl()`, `validateClientIdMetadataDocument()`, `verifyTokenAudienceAndIssuer()`; optional `prompts`/`resources`/`instructions` pinning in `signToolSnapshot()`/`verifyToolSnapshot()`; `pinSkillBundle()`/`verifySkillBundle()` (`mcp-pin sign|verify --skill-dir <dir>`); and static `detectSchemaRefRisks()`/`scanMcpSnapshot()` (`mcp-pin scan`).
- **BioQ / AstroQ contracts & Landlock template (`lib/read-result.mjs`, `lib/overview.mjs`, `lib/scaffold.mjs`):** `extractClaimReadiness()`, `validateFilterEnum()`, `verifyGroundedNumbers()`, `buildMultiPanelSummary()`, extended `extractCacheHonesty()`/`normalizeFreshnessSnapshot()`/`classifyUpstreamFailure()` (`409 not_stored`, `503 restarting`/`upstream_quota`, `403 challenge_required`), and `scripts/run-landlock.sh` (`scaffold --include-installer`).
- **Heartbeat speculative voice & DPoP agility (`lib/voice-session.mjs`, `python/agent_cli_voice.py`, `lib/dpop.mjs`):** Multi-slot speculative pool (`maxSpeculativeSlots` 1..8, singleflight coalescing), non-cancelling `recordBackchannel()`/`record_backchannel()`, `commitRenderedPrefix()`/`commit_rendered_prefix()`, RFC 9864 `Ed25519` and runtime-probed RFC 9964 `ML-DSA-65` DPoP (`detectDpopAlgorithms()` in `doctor`, `allowedAlgorithms` in `dpop verify`).

## v0.11.0 Opt-In Extensions (Security Hardening, Epistemic Contracts, DPoP/ML-DSA, Speculative Voice)

- **Proxy & audit chains (`lib/proxy.mjs`, `lib/audit-chain.mjs`, `lib/scrubber.mjs`):** `ssrfGuard: true` pins the dialed IP on a single DNS resolution (closing DNS-rebinding TOCTOU); opt-in `redactEncodedSecrets` / `--redact-encoded-secrets` masks Base64/Base64URL/hex/URL-encoded secret variants; `clientToken` sent outside `Authorization` is rejected with `403 PLACEHOLDER_LOCATION_DENIED`; `proxy --audit-chain` and `audit-log verify --file <jsonl> [--receipt <json>] [--public-key <pem>]` verify hash chains, RFC 6962 Merkle proofs, and Ed25519 receipts.
- **BioQ / AstroQ contracts & MCP supply chain (`lib/read-result.mjs`, `lib/ratelimit.mjs`, `lib/mcp-pin.mjs`, `lib/scaffold.mjs`):** 3-value `epistemic_verdict`, `classifyServiceGate` `warnings[]` + `/ready`, `extractCacheHonesty`, `normalizeCatalogSnapshot`, `buildReplaySnippets`, bounded SSE `readBoundedSse`, `X-RateLimit-Kind`, 304 cache `generation_warning`, ETUDE `mcp-pin sign|verify --artifacts <dir>`, ToolTweak `mcp-pin collisions`, and `scaffold --include-installer`.
- **DPoP, ML-DSA agility & speculative voice (`lib/dpop.mjs`, `lib/http-message-signature.mjs`, `lib/voice-session.mjs`, `python/agent_cli_voice.py`):** Offline RFC 9449 DPoP (`ES256`/`EdDSA`, CLI `dpop verify`), runtime-detected `ml-dsa-65`/`ml-dsa-87` (`detectSignatureAlgorithms`, reported by `doctor`), lossless read-only `session.speculate()` + `turn.commitOrQuery()`/`commit_or_query()`, `turn.recordBargeIn()`/`record_barge_in()`, and additive integer-only `speculative.hitRateBps`/`bargeInCount` scoring with Node/Python parity.

## v0.8.0 Opt-In Extensions (Resident Loopback Voice Daemon + Turn Budget)

- **Honest limit:** external network RTT/DB, LLM first token, and TTS synthesis are outside CLI control, so end-to-end 1 second is **not physically guaranteed**. The daemon removes Node process startup from the query path and bounds everything the CLI layer owns; `allocateTurnBudget()` reports `slaMet:false`, `cliCanFix:false` when `rttMs + llmMs + ttsMs >= totalMs`.
- **Module `lib/voice-daemon.mjs` (`agent-cli-kit/voice-daemon`, re-exported by `agent-cli-kit`):**
  - `startVoiceDaemon({ upstream, deadlineMs = 250, refreshDeadlineMs = 5000, freshSec = 60, maxStaleSec = 3600, maxEntries = 256, maxBytes = 4 MiB, briefMaxBytes = 512, callBudget, idleTimeoutMs = 300000 })` binds `127.0.0.1:0` only and requires an `X-Daemon-Token` CSPRNG session token (SHA-256 digest + `crypto.timingSafeEqual`) on every endpoint: `GET /v1/brief?key=<key>`, `GET /health`, `POST /shutdown`. Loopback `Host` is validated (`403 INVALID_HOST`), responses are `cache-control: no-store`, the token is never logged or echoed.
  - **RAM LRU cache** answers fresh or `maxStaleSec`-bounded stale hits with `formatVoiceBrief()` JSON (`agent-cli-kit/voice/brief/v1`, default ≤ 512 B) and **0 ms upstream wait** (measured p95 0.51 ms fresh / 0.34 ms stale over real loopback IPC, N=50). Headers `x-daemon-cache: hit|miss`, `x-daemon-state: fresh|stale|miss`, `x-daemon-refresh: none|scheduled|in-flight|budget-skipped`.
  - **Stale hit** returns immediately (`stale:true`, `ageSec`, `reason:"stale_cache"`, `refreshRecommended:true`) and schedules **one** singleflight background `runWithBudget` refresh (`refreshDeadlineMs`, optional `callBudget` charged once; failure non-fatal, stale entry kept).
  - **Cache miss** calls upstream once under `runWithBudget` with the hard `deadlineMs` (default 250 ms): timeout → `504 DEADLINE_EXCEEDED` structured JSON; upstream error → `502 UPSTREAM_ERROR`; denied call budget → `429 CALL_BUDGET_EXCEEDED` (+ `Retry-After`). Idle auto-close after `idleTimeoutMs` (0 disables) or explicit `close()`.
  - `queryVoiceDaemon({ port, token, key, timeoutMs })` / `voiceDaemonRequest(...)` are loopback clients returning parsed JSON plus `httpStatus`, `clientElapsedMs`, `daemonCache`, `daemonState`, `daemonRefresh`.
  - `createPrewarmController({ daemon | refresh, keys, intervalMs = 45_000, concurrency = 1, callBudget, immediate = true })` → `start()/stop()/runPass()/status()`. Interval 1,000..3,600,000 ms, concurrency 1..8, keys deduplicated (≤ 500), overlapping passes skipped, `stop()` clears the interval timer (unref'd) and aborts in-flight refresh — zero timer leak.
  - `allocateTurnBudget({ totalMs = 1000, cliMs, rttMs, llmMs, ttsMs })` → `sumMs`, `remainingMs`/`remaining_ms`, `slaMet`/`sla_met`, `exceededStage`/`exceeded_stage`, `exceededStages`, `overBudgetByMs`, `externalMs`, `recommendedCliBudgetMs`, `cliCanFix`, `stages[]`.
  - Benchmark: `node scripts/bench-voice-daemon.mjs` (N=50, real loopback TCP IPC + 2,500 ms slow mock upstream). Fresh 0.51 ms / stale 0.34 ms / miss+250 ms 252.6 ms p95 vs subprocess `--prefer-snapshot` 51.9 ms p95; 0 token leaks; 0 upstream-blocked hits.

## v0.7.0 Opt-In Extensions (Proxy Conditional Cache + Voice Instant Reply)

- **Tier-1 proxy (`lib/proxy.mjs`):** RFC 9110 HTTP `304 Not Modified` passes through as a headers-only conditional response (other 3xx redirects still return `502 UPSTREAM_REDIRECT_BLOCKED`). Safe conditional-cache headers: request `If-None-Match`/`If-Modified-Since` (format-validated), response `ETag`/`Last-Modified`/`Vary`/`Date` and restrictive `Cache-Control` (echoed only with `no-store`; the proxy's enforced `no-store` is never weakened). Opt-in pinned upstream UA: `createCredentialInjectingProxy({ userAgent })` or `agent-cli-kit proxy --user-agent <value>` (validated by `transport.validateUserAgent`; client-supplied UA is never forwarded; default `null` keeps previous behavior).
- **Voice instant reply:** read-result v3 `--prefer-snapshot` (requires `--snapshot-file`) returns a usable snapshot for the exact request URL (fresh, or stale within `--max-stale-sec`) immediately with **0 upstream calls**: `stale: true|false`, `ageSec`, `snapshotUsed: true`, plus `refreshRecommended: true` and `reason: "snapshot_preferred"` when stale (JSON metadata and voice brief; briefs stay ≤ 512 B). Missing/expired/mismatched snapshots fall through to the budgeted upstream call.
- **Budget honesty:** `DEFAULT_VOICE_BUDGET_MS = 500` stays; `RECOMMENDED_VOICE_BUDGET_MS = 250` and `PROCESS_STARTUP_OVERHEAD_MS = 50` are exported and documented in `describeVoiceProfile()` (Node startup ~50 ms precedes the deadline timer). `--prefer-snapshot` measured p95 `39.6 ms` (fresh) / `39.3 ms` (stale) with 0 upstream hits; `--budget-ms 250` p95 `292.6 ms`, `stale: true` 100% (N=15). External network/LLM/TTS stages remain outside CLI control; end-to-end 1 s is not guaranteed.

## v0.6.0 Opt-In Extensions (Voice-Agent Low Latency)

- **Honest limit:** End-to-end 1 second latency is NOT guaranteed (upstream network/DB, LLM, TTS are external). The CLI bounds only local stages, a hard `--budget-ms` deadline (default 500 ms), and a stale snapshot fallback.
- **Discovery (0 RTT):** `node bin/agent-cli-kit.mjs schema --compact` emits a one-line `agent-cli-kit/voice/command-index/v1` index (2,816 bytes for the full kit CLI). `buildCommandIndex()` builds the same index for a generated read CLI (`buildReadCommandIndex(resources)` in `describeReadCli().voice.index`); `resolveCommandAlias()` resolves exact/alias/normalized/token/typo queries and returns candidates/suggestions instead of guessing.
- **Preflight validation (0 network, 0 quota):** `validateCommandArgs(index, command, argv)` returns `{ok:true, flags, positionals, network_calls:0}` or `{ok:false, errorCode, suggestion, expectedFlags, expectedOneOf}`. CLI equivalent: `--preflight-only`.
- **Voice brief (≤ 512 B default):** read-result `--voice` emits one `agent-cli-kit/voice/brief/v1` line with `headline`, `text`, `metrics`, `status`, `asOf`, `stale`, `ageSec`, `truncated` (plus `reason`/`refreshRecommended` when relevant). `--voice-max-bytes 256..4096`.
- **Hard deadline + stale-while-revalidate:** `--budget-ms <n>` (1..60000, includes local prep and `--fresh` retry) aborts the upstream at the deadline. With `--snapshot-file <path>` (bounded 256 KiB, 0600, atomic, keyed to the exact request URL; `--max-stale-sec` default 3600) the CLI exits 0 with `stale:true`, `ageSec`, `refreshRecommended:true`, `reason:"deadline_exceeded"`; otherwise exit 75 `DEADLINE_EXCEEDED`. A snapshot for a different request is never used.
- **Helpers:** `lib/voice.mjs` (`formatVoiceBrief`, `runWithBudget`, `readFreshSnapshot`, `writeSnapshot`, `describeVoiceProfile` → `end_to_end_1s_guaranteed: false`).

## v0.5.0 Opt-In Extensions (Read Optimization)

- **Read-result v3:** `--summary` (drop empty/dash/`N/A` placeholders), `--no-detail`, `--size` (clamped 1..100), `--view`/`--sort`/`--scope`, `--from`/`--to`, `--empty-reason` (`reason: not_loaded_yet|no_match`, `latestLoadedDate`, `latestLoadedAt`, `requestedRange`), `--fresh` (latest loaded date fallback with actual `asOf`), `--telemetry` (`latencyMs`, `rowsScanned`, `calls`), `--cache-file` (ETag/`If-None-Match`, 304 reuse). Default v1 and v2 output stay byte-identical.
- **Helpers:** `lib/compact.mjs` (`compactRow`, `compactResult`, `clampPageSize`), `lib/overview.mjs` (`buildOverviewResult`, `verifyTotalsConsistency`, `buildServerQueryParams`, `createCallBudget`), `lib/transport.mjs` (`userAgent`, `parseEtagHeader`, `buildConditionalHeaders`, `createEtagCache`).
- **Rule:** `totals` aggregates all matching rows on the server; never sum page-level totals; one call counts once toward a call budget regardless of pages.

## v0.4.0 Opt-In Extensions

- **Proxy:** `clientToken` sentinel (407), `onAudit`/`--audit-log`, `scrubUntrustedResponses`, `correlationIds`, `ssrfGuard`; defaults unchanged.
- **Read-result v2:** `--freshness`/`--max-age-hours`, `--partial-status`/`--allow-partial`, `--provenance`, `--generation`, 202 job handles and `--job <id>`; default v1 output is byte-identical.
- **MCP supply chain:** `mcp-pin sign|verify|capabilities` offline over captured tools/list JSON snapshots (JCS + SHA-256 pins, closed-enum capabilities).
- **Offline helper modules:** `lib/http-message-signature.mjs` (RFC 9421/9530), `lib/idempotency.mjs` (helpers only; `GET`/`HEAD` only), `lib/plugin-manifest.mjs` manifest digest pins.
