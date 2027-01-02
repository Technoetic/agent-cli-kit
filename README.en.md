# CLI Kit

[한국어](README.md) · **English**

**Zero-dependency Node.js toolkit & cross-host plugin (Claude Code · Codex · Antigravity)** — design, scaffold, run, and statically audit read-only remote-query CLIs and 70-byte API keys for AI agents.

[![Verify CI](https://github.com/Technoetic/cli-kit/actions/workflows/verify.yml/badge.svg)](https://github.com/Technoetic/cli-kit/actions/workflows/verify.yml) ![Node.js >= 22.16.0](https://img.shields.io/badge/node-%3E%3D22.16.0-339933) ![Zero runtime dependencies](https://img.shields.io/badge/dependencies-0-0E7490) ![53 static controls](https://img.shields.io/badge/controls-53%20(C01--C53)-1D4ED8) ![MIT License](https://img.shields.io/badge/license-MIT-475569)

---

AI coding agents increasingly need to query remote operational systems (MES, ERP, ticketing, telemetry) without gaining write access, leaking API keys through process tables or prompt injection, or exhausting shared PostgreSQL hosts.

**CLI Kit** turns modern standards—**RFC 10095 (BCP 249)**, **RFC 9700 (BCP 240)**, **RFC 9457**, **RFC 9449 / 9864 / 9964 (DPoP)**, **RFC 9728 / 8707 / 9207 / CIMD**, **RFC 9421 / FIPS 204 ML-DSA**, **IETF `draft-ietf-httpapi-ratelimit-headers-12`**, **NIST SP 800-63B-4**, and **OWASP Agentic Top 10 (2026)**—into directly usable zero-dependency Node.js modules, a strict JSON CLI, a dial-pinned Tier-1 credential-injecting proxy, tamper-evident Merkle audit chains & completeness receipts, PostgreSQL Track A/B DDL generators, epistemic read-optimization helpers (compaction, columnar folding, overview, multi-panel summary, Batch-LRU observation cache, bounded SSE, call budget, ETag cache), a Heartbeat speculative voice-agent fast path and resident loopback IPC daemon, and a 53-control static auditor.

See the [4-layer read-only architecture diagram (SVG)](docs/architecture.svg).

**[v0.12.2](docs/releases/v0.12.2.md)** moves the repository to [Technoetic/cli-kit](https://github.com/Technoetic/cli-kit). The package name, plugin IDs and command remain `agent-cli-kit`. For a previous clone, run `git remote set-url origin https://github.com/Technoetic/cli-kit.git`.

**v0.15.0:** Adds static control **`C53`** (PostgreSQL simple-query smuggling `CVE-2026-126196` and fixed dollar-quote `DO $tag$` interpolation `CVE-2026-126197` — **53 controls, `C01`–`C53`**), `PG_SESSION_RESET_SQL`, and IntentGuard `validateReadOnlySqlRecovery()`; hardens SARIF with OWASP Agentic Top 10 tags, pre-emission secret/BYOK redaction, and `verifySarifManifest()` silent-drop verification; adds authority-epoch revocation closure (`createAuthorityEpochRegistry()`, 3-value `CLOSED | PARTIAL | UNKNOWN` + `may_act`/batch-token RS refusal), ProtoGuard FSM protocol gates (`createProtocolGate()`, wired into `createCapabilitySession` and `lib/proxy.mjs`), instant session kill switch (`session.kill()`), gateway completeness receipts (`signCompletenessReceipt`/`verifyCompletenessReceipt` + `proxy.sealCompletenessReceipt()`), MEDISLICE backward causal slicing (`sliceCausalChain`) & Perron-eigenvector guard placement (`rankGuardPlacement`), Batch-LRU + admission-gated `createObservationCache()` & lossless `foldRepeatedRows()`/`unfoldRepeatedRows()`, dismissive-aside detection (`detectDismissiveAsides`/`PROMPT_DISMISSIVE_ASIDE_BYPASS`), skill-collection trigger/harness evaluation (`scanSkillCollection`) & scan-gated pin refresh (`scanGatedPinRefresh`), plus BioQ/AstroQ/NextRxiv unabsorbed service deltas (`X-BioQ-Cache`, `410`/`413`/`416`/`422`/`403 locked`, `isObservationHandleStale`, `extractEmptyHints`, `buildDescribeCensus`, `createPayloadVault`, `stripCrossOriginAuthOnRedirect`, `sanitizePublicRemoteUrl`, `buildLocalOnlyParams`, `buildChildSafeEnv`, hardened `install-cli.sh`, and `pinned` vs `offered_unpinned` audit trust anchors). See [release notes](docs/releases/v0.15.0.md).
**v0.14.0:** Wires opt-in runtime capability & attenuating-delegation mediation into the Tier-1 proxy (`taskPassportPolicy` with `forbidWildcard` & RFC 9396 `authorization_details`, `draft-hamr-oauth-agent-delegation-05` `Agent-Delegation` chains, CapFlow `createCapabilitySession`/`quarantineAgentMessage`, and `pipelock`-style DSSE `actionReceiptSigner`), adds bounded BFS multi-path canonicalisation (`canonicalizeMultiPath`, `mcp-pin scan --multipath`) and Unicode Variation Selector emoji-smuggling detection (`detectEmojiSmuggling`), adds offline policy replay over JSONL audit chains (`lib/policy-replay.mjs`, `audit-log replay`), absorbs NextRxiv `v3.0.0` / BioQ `v1.0.0` (`403` uncharged entitlements) / AstroQ `v1.26.0` (`rate_limited_heavy`/`fanout`/`busy`, per-host circuit breaker, `corpus_scope`) contract diffs, adds compound skill bundle scanning (`scanSkillBundle`, `mcp-pin scan --skill-dir`), adds deterministic ITR observation handles (`createObservationHandle`/`interrogateObservation`), and expands the static auditor to **52 controls (`C01`–`C52`)**. See [release notes](docs/releases/v0.14.0.md).
**v0.13.0:** Adds measured CLI-First rules (one-page command index, two-stage progressive disclosure `buildTwoStageIndex`, parallel-safe read commands, bounded `formatCliError` instead of raw stack traces), first-chunk selection `rankFirstChunk` with opt-in `read-result --rank-first-chunk`, BabelTox/theriac confusable folding and translation scanning (`scanPromptDefenseText`/`scanTranslations`), skill supply-chain `C41` extensions + `pinSkillBundle().executables[]`, filesystem capability-laundering classification (path-argument promotion in `classifyToolCapabilities`, `detectPathTraversalArgs`, `generateToolPolicy`), non-HTTP egress `C46` + `createPinnedLookup`, UDS permissions `C47` + `listenHardenedUnixSocket`/`proxy --socket-mode`, retry-safety contract (`buildRetrySafetyContract`/`describeRetryPlan`), task passports and `act` token-exchange chains (`lib/task-auth.mjs`), and in-toto Statement v1 / DSSE envelope / timestamp anchors — expanding the static auditor to **48 controls (`C01`–`C48`)**. See [release notes](docs/releases/v0.13.0.md).
**v0.12.0:** Defends against 2026 PostgreSQL/MCP/Skill CVEs (`PG_PRIVILEGE_AUDIT_SQL`, NUL-byte guard, upgraded `C27`/`C31`, new `C41`–`C42` for 42 controls), hardens broker/SSRF conformance (non-canonical IPv4/NAT64, duplicate smuggling headers, `Content-Disposition`), adds offline MCP `2026-07-28` OAuth 2.1/CIMD validators, extended pinning + Skill bundle pinning + static `mcp-pin scan`, deepens BioQ/AstroQ epistemic/grounding contracts & `landrun` template, adds Heartbeat multi-slot speculative voice + backchannel/rendered-audio parity (Node & Python 3.12), and adds DPoP RFC 9864 `Ed25519` / RFC 9964 `ML-DSA-65` agility. See [release notes](docs/releases/v0.12.0.md).
**v0.11.0:** Hardens the Tier-1 proxy (single-resolution dial pinning, encoded secret redaction, wrong-location sentinel 403, 204 handling), adds tamper-evident Merkle audit chains, expands static auditing to 40 controls (`C01`–`C40`), deepens epistemic/SSE contracts, adds ETUDE/ToolTweak MCP pinning & collisions, ships RFC 9449 DPoP & ML-DSA-65/87 agility, and adds lossless speculative voice prefetch & barge-in across Node.js and Python 3.12. See [release notes](docs/releases/v0.11.0.md).

## Try a voice answer offline

A single matching row with a quantity of `20` and unit `EA` produces **이십 개입니다.** in Korean. A confirmed zero produces **영 개입니다.** Missing, stale or ambiguous data produces no speech text. The example uses synthetic data and requires no account or network connection.

```sh
python -I -B python/agent_cli_voice.py answer --params-file examples/voice/answer.json
```

The same fixtures work with the Node CLI.

```sh
node bin/agent-cli-kit.mjs voice answer --params-file examples/voice/answer.json
node bin/agent-cli-kit.mjs voice plan --params-file examples/voice/plan.json
node bin/agent-cli-kit.mjs voice score --params-file examples/voice/score.json
```

For calls, keep one Python 3.12 or Node.js worker warm. At 380 ms since speech end, the example allows 160 ms for lookup. The **1,000 ms target** covers the first correct quantity heard by the caller. Measuring it requires real audio timing. See the [voice integration guide](docs/voice-answers.md) for interruption handling, fresh data and testing.

## What Ships in `v0.15.0`

| Module / Command | What It Does | Key Standards & Guarantees |
|---|---|---|
| `voice answer` · `voice plan` · `voice score` | Project one checked quantity, budget remaining time, and score caller observations (plus optional integer-only `speculative.hitRateBps` and `bargeInCount`) | Offline JSON, byte-for-byte Node.js and Python 3.12 parity |
| `lib/voice-session.mjs` · `python/agent_cli_voice.py` | Heartbeat multi-slot speculative prefetch (`maxSpeculativeSlots` 1..8, singleflight coalescing & LRU eviction), non-cancelling backchannels (`recordBackchannel`/`record_backchannel`), rendered-audio prefix commit (`commitRenderedPrefix`/`commit_rendered_prefix`), barge-in accounting (`recordBargeIn`/`record_barge_in`), `stats()` | `arXiv:2610.26233`, `arXiv:2609.20995`; full Node/Python parity |
| `python/voice_reader.py` | Optional trusted-host reader over one persistent TLS connection | One configured quantity query, no automatic redirects or retries, shared call budget |
| `lib/key.mjs` · `key mint\|verify\|gitleaks` | Fixed-width **70-byte** key (`<3B>_ro_(live\|test)_<8B-Crockford-Base32>_<43B-Base62><6B-CRC32>`), 0-I/O typo/transposition filter, O(1) peppered `HMAC-SHA256` verification with `timingSafeEqual` & lazy rehash, Gitleaks TOML generator | NIST SP 800-63B-4 (`256.03 bits` entropy), 100% single-char & adjacent-transposition 0-I/O rejection |
| `lib/cursor.mjs` · `cursor sign\|verify` | `HMAC-SHA256` Keyset pagination cursors bound to `key_id`, `route`, canonical `filter_hash`, `snapshot_cutoff_utc`, and `exp` | Strict cursor v2 rejects ambiguous JSON and binds key/route/filter |
| `lib/proxy.mjs` · `proxy` | Tier-1 local credential-injecting HTTP proxy (loopback, UDS, or Windows Named Pipe; opt-in `--socket-mode` UDS permission hardening); duplicate singleton smuggling-header rejection (`400 REQUEST_SMUGGLING_BLOCKED`), `Host` port validation, `Content-Disposition` stripping, single-resolution dial pinning under `ssrfGuard`, `redactEncodedSecrets`, `--audit-chain`, `clientToken` sentinel, pinned `userAgent`, RFC 9110 `304`/`204`, opt-in runtime mediation (`taskPassportPolicy`, `delegationPolicy`, `capabilitySession`, `protocolGate`), DSSE `actionReceiptSigner`, and `sealCompletenessReceipt()` | `0 B` raw key inside agent sandbox, `sandbox-conformance`, Step-Zero, ProtoGuard & Blame Laundering defenses, `GET`/`HEAD` allowlists, enforced no-store |
| `lib/audit-chain.mjs` · `lib/policy-replay.mjs` · `audit-log verify\|replay` | Tamper-evident hash-chained JSONL audit logs, RFC 6962 (`0x00`/`0x01`) SHA-256 Merkle inclusion proofs, Ed25519 epoch receipts (`pinned` vs `offered_unpinned` trust anchor), external completeness receipts (`signCompletenessReceipt`/`verifyCompletenessReceipt`), in-toto Statement v1 + DSSE envelopes, RFC 3161 timestamp anchor fields, offline policy replay (`replayPolicyOverAuditChain`), MEDISLICE `sliceCausalChain()`, and Perron `rankGuardPlacement()` | Offline CLI verification (`exit 65` on tamper/omission) and post-hoc causal forensic slicing |
| `lib/dpop.mjs` · `dpop verify` | Offline RFC 9449 DPoP proof JWT creation/verification (`ES256`/`EdDSA`/RFC 9864 `Ed25519`/runtime-probed RFC 9964 `ML-DSA-65`), `detectDpopAlgorithms`, `allowedAlgorithms`, RFC 7638 EC/OKP/AKP `jwkThumbprint`, `ath`/`nonce`/`cnf.jkt` binding, bounded `jti` replay cache | Rejects private JWK parameters; fails closed (`UNSUPPORTED_ALGORITHM`) for `ML-DSA-65` on Node 22 |
| `lib/pg.mjs` · `pg-sql --track a\|b` | Per-pool `createAgentTypes()`, `normalizePgTimestamptz`, `assertNoPgNulBytes()` (CVE-2026-142201), `PG_SESSION_RESET_SQL` (CVE-2026-126196), IntentGuard `validateReadOnlySqlRecovery()`, Track A (`PGC_USERSET` 7 params + `SET LOCAL`) vs Track B (dedicated PG DDL + restrictive RLS + `LISTEN/NOTIFY`), plus 5 DBA audit SQL packs | Live PG 17/18 CI verification of Track B DDL and `PG_PRIVILEGE_AUDIT_SQL` |
| `lib/scrubber.mjs` · `scrub` | Strips invisible Unicode Tags (`U+E0000`–`U+E007F`), BiDi/Format (`\p{Cf}`), and control chars; `detectEmojiSmuggling()`, `detectDismissiveAsides()`, pre-LLM `createPayloadVault()`, Spotlighting framing (`delimit` / `datamark`), plain/encoded/BYOK secret redaction, and 64 KiB `sniffSecretBuffer()` | OWASP `ASI01`, Hines et al. (`arXiv:2403.14720`), `arXiv:2612.48035` |
| `lib/ratelimit.mjs` · `ratelimit build` | IETF `draft-ietf-httpapi-ratelimit-headers-12` (`a`/`w`/`c`/`RateLimit-Partition`) paired with RFC 9110 `Retry-After`, `X-BioQ-Cache`, `X-RateLimit-Kind`, `classifyRateLimitError()` (incl. AstroQ `signin_url`, `rate_limited_heavy`/`fanout`/`busy`/`529`), and per-host `createUpstreamCircuitBreaker()` | Interoperable `429`/`529` pacing and circuit breaking |
| `lib/transport.mjs` · `lib/errors.mjs` | RFC 10095/9700 URL, non-canonical IPv4/NAT64 SSRF, query-token, redirect, `stripCrossOriginAuthOnRedirect()`, `sanitizePublicRemoteUrl()`, `buildLocalOnlyParams()`, CLI secret flag, and ID guards; offline MCP `2026-07-28` OAuth 2.1 validators; `sysexits` 8-code contract (`410`/`416` → `DATAERR`) + RFC 9457, bounded `formatCliError()`; `createPinnedLookup()`, `analyzeLexicalPath()`, `listenHardenedUnixSocket()` | Rejects obfuscated IPs, cross-origin auth leaks, unsafe URLs, and mutating methods offline |
| `lib/compact.mjs` · `lib/overview.mjs` | Read optimization: `compactRow`/`compactResult`, lossless columnar `foldRepeatedRows()`/`unfoldRepeatedRows()`, `clampPageSize()`, two-stage progressive disclosure `buildTwoStageIndex()`, first-chunk selection `rankFirstChunk()`, `buildOverviewResult()`, `verifyTotalsConsistency()`, `createCallBudget()`, and `buildMultiPanelSummary()` | OWASP API4:2023; BioQ `/overlay` multi-panel tolerance & deterministic JSON folding |
| `lib/audit.mjs` · `lib/sarif.mjs` · `audit` | Static 53-control (`C01`–`C53`, incl. v0.15.0 `C53` PG simple-query smuggling & fixed `$tag$` `DO` interpolation) auditor with per-control evidence and SARIF 2.1.0 (OWASP Agentic tags, secret/BYOK redaction, `verifySarifManifest()`) | Good fixture: 0 findings; bad fixture: all 53/53 controls triggered |
| `lib/read-result.mjs` | Bounded generated CLI result contract (v1/v2/v3 + voice fast path), 3-value `epistemic_verdict`, `extractClaimReadiness()` (`reliability_verdict`/`applicability_domain`/`comparable_with`/`hypothesis` fail-closed), `verifyGroundedNumbers()` (unit/sign normalize + `forbidForcedRepair`), `extractProvenance()` (`mode_used`/`key_version`/`actor_kind`/`data_trust_notice`), `extractCacheHonesty()` (`X-BioQ-Cache`), `normalizeCatalogSnapshot()` (chunk counts check), `classifyServiceGate()` (`canary_ok`/`model_id`/`weights_sha256_prefix`/`build_sha256`), `classifyUpstreamFailure()` (`410`/`413`/`416`/`422`/`403 locked`), `extractEmptyHints()`, `buildDescribeCensus()`, `isObservationHandleStale()`, Batch-LRU `createObservationCache()`, `readBoundedSse()` | One page per invocation; 1 MiB UTF-8 cap; v1/v2 defaults stay backward-compatible |
| `lib/voice.mjs` · `lib/voice-daemon.mjs` · `schema --compact` | Compact 24-command voice index (< 4,096 B), local preflight, ≤ 512 B voice briefs, hard deadlines, stale snapshots, resident loopback IPC daemon (`startVoiceDaemon`, `createPrewarmController`, `allocateTurnBudget`), optional hardened UDS `socketPath` | End-to-end 1 s is **not** guaranteed (upstream/LLM/TTS are external); CLI stages are bounded and measured |
| `lib/mcp-pin.mjs` · `mcp-pin sign\|verify\|scan\|capabilities\|collisions` | Offline MCP tool/prompt/resource/instructions & ETUDE artifact pinning, `O_NOFOLLOW` Skill bundle pinning & compound `scanSkillBundle()`, collection trigger/harness evaluator `scanSkillCollection()`, scan-gated `scanGatedPinRefresh()`, static `scanMcpSnapshot()`, ToolTweak collisions, confusable folding + bounded BFS `canonicalizeMultiPath()` + `detectEmojiSmuggling()` + opt-in `PROMPT_DISMISSIVE_ASIDE_BYPASS`, capability classification & `generateToolPolicy` | Rug-pull, artifact/skill drift, scan findings, or collision exits 65; no network calls |
| `lib/http-message-signature.mjs` · `lib/idempotency.mjs` · `lib/task-auth.mjs` | Opt-in RFC 9421 Ed25519 + runtime-detected FIPS 204 `ml-dsa-65`/`ml-dsa-87` signing + RFC 9530 `Content-Digest`; `Idempotency-Key`, retry-safety, `buildDryRunConfirmContract()` (`pre_execution_check`); task passports + RFC 9396 RAR (`may_act`/`forbidBatchTokenAtRs`), `Agent-Delegation` chains, authority-epoch revocation closure (`createAuthorityEpochRegistry`, `CLOSED \| PARTIAL \| UNKNOWN`), ProtoGuard FSM (`createProtocolGate`), CapFlow `createCapabilitySession()` (with `kill()`/`isKilled()`), RFC 10092 `act` chains | Native ML-DSA on Node 24.7+/OpenSSL 3.5+; fails closed (`UNSUPPORTED_ALGORITHM`) on Node 22 |
| `lib/scaffold.mjs` · `scaffold` | Generates a starter read-only CLI, API middleware, Track A/B SQL, and `.gitleaks.toml`; opt-in `--plugin-manifests` and `--include-installer` (hardened `scripts/install-cli.sh` with syntax/64-hex SHA-256/atomic replace, `scripts/run-landlock.sh`, `cli/config-store.mjs` with `buildChildSafeEnv`) | Starter passes all 53 static controls with 0 findings |

## 70-Byte Unified Key Format

```text
agk_ro_live_7K4M2Q9P_iaoGin5eh273FhlUeDSgoNmNEenBBoYUzHJMxwgsgJS19n66C
|__________||______| |_________________________________________||____|
 12B prefix  8B keyId              43B Base62 secret            6B CRC32
  (0..11)    (12..19)  _(20)            (21..63)                (64..69)
```

- **Why include an 8-byte public `key_id`?** Primary-key `O(1)` lookup reads `pepper_version` directly from the row so **pepper rotation requires 0 extra DB queries**, and audit logs/SIEM alerts can trace compromised keys without ever logging secret bytes.
- **CRC32 is NOT a MAC:** It is strictly a `0`-I/O typo/transposition gate and secret-scanner false-positive filter. Server authentication always verifies `HMAC-SHA256(pepper, full_token)` with `crypto.timingSafeEqual`.

## Quick Start

Requires **Node.js `>=22.16.0`** (zero `npm install` dependencies).

```bash
git clone https://github.com/Technoetic/cli-kit.git
cd cli-kit

# 1. Run full test suite & doc/code parity gate
npm run verify

# 2. Inspect machine-readable CLI schema
node bin/agent-cli-kit.mjs schema

# 3. Mint a 70-byte key & emit its Gitleaks rule
node bin/agent-cli-kit.mjs key mint --vendor agk --env live
node bin/agent-cli-kit.mjs key gitleaks --vendor agk

# 4. Audit clean and defective reference fixtures
node bin/agent-cli-kit.mjs audit --project examples/good-service --fail-on-finding
node bin/agent-cli-kit.mjs audit --project examples/bad-service
node bin/agent-cli-kit.mjs audit --project examples/bad-service --format sarif

# 5. Generate PostgreSQL Track A (managed PG) or Track B (dedicated PG) DDL
node bin/agent-cli-kit.mjs pg-sql --track a --schema app --table work_orders --view v1_work_orders
node bin/agent-cli-kit.mjs pg-sql --track b --schema app --table work_orders --view v1_work_orders --app-role app_owner --agent-role agent_ro

# 6. Inspect the compact one-line voice command index
node bin/agent-cli-kit.mjs schema --compact

# 7. Run the offline synthetic read-optimization, voice-latency, and voice-daemon benchmarks
node scripts/bench-read-optimization.mjs
node scripts/bench-voice-latency.mjs
node scripts/bench-voice-daemon.mjs
```

### Voice-agent fast path (opt-in)

```bash
# Voice-mode read: one <=512 byte brief, hard deadline, stale snapshot fallback.
# Recommended voice budget is 250 ms (Node startup adds ~50 ms before the timer).
my-read-cli work-orders list --fields id,status --voice --budget-ms 250 --snapshot-file ~/.cache/wo.json
# {"ok":true,"contract":"agent-cli-kit/voice/brief/v1","headline":"work-orders list: 25 items","text":"work-orders list: 25 items","metrics":[...],"status":"ok","asOf":null,"stale":false,"ageSec":0,"truncated":false}

# Instant reply: return a fresh/stale snapshot immediately with 0 upstream calls
my-read-cli work-orders list --fields id,status --voice --prefer-snapshot --snapshot-file ~/.cache/wo.json

# Validate arguments locally before any call (zero network, zero quota)
my-read-cli work-orders list --fields id,status --preflight-only
```

### Resident voice daemon (opt-in, v0.8.0)

```js
import { startVoiceDaemon, queryVoiceDaemon, createPrewarmController, allocateTurnBudget } from 'agent-cli-kit/voice-daemon';

const daemon = await startVoiceDaemon({
  upstream: async (key, { signal }) => fetchReadPayload(key, { signal }), // 1 call on miss; hard 250 ms deadline
  deadlineMs: 250,       // RECOMMENDED_VOICE_BUDGET_MS
  freshSec: 60,          // RAM fresh TTL
  maxStaleSec: 3600,     // stale-while-revalidate window
});

const prewarm = createPrewarmController({ daemon, keys: ['work-orders list'], intervalMs: 45_000 });
prewarm.start(); // background refresh outside the voice turn; prewarm.stop() clears the timer

const brief = await queryVoiceDaemon({ port: daemon.port, token: daemon.token, key: 'work-orders list' });
// warm RAM hit: ~0.5 ms p95 over loopback IPC (0 upstream wait); stale hit answers immediately and refreshes in the background

const budget = allocateTurnBudget({ totalMs: 1000, cliMs: 1, rttMs: 40, llmMs: 350, ttsMs: 180 });
// { slaMet: true, remainingMs: 429, exceededStage: null, recommendedCliBudgetMs: 430, cliCanFix: false, ... }
```

The daemon binds `127.0.0.1:0` only, requires `X-Daemon-Token` on every endpoint (`GET /v1/brief?key=…`, `GET /health`, `POST /shutdown`), answers from a bounded RAM LRU cache (256 entries / 4 MiB / `freshSec` 60 s / `maxStaleSec` 3,600 s) in `formatVoiceBrief()` JSON, and returns structured `504 DEADLINE_EXCEEDED` on a cache miss that passes the hard deadline. Measured (N=50, real loopback TCP IPC, slow 2,500 ms mock upstream): fresh hit p95 **0.51 ms**, stale hit p95 **0.34 ms** with 1 singleflight background refresh for 50 hits and 0 upstream-blocked replies, vs **51.9 ms** p95 for the v0.7.0 subprocess `--prefer-snapshot` path on the same machine. End-to-end 1 second latency is still not guaranteed: `allocateTurnBudget()` reports `slaMet: false` and `cliCanFix: false` when `rttMs + llmMs + ttsMs >= totalMs`.

If the upstream answers within the budget the brief is fresh. If it does not, the CLI aborts the request and returns the last snapshot for the exact same request at ~50 ms + budget in wall-clock with `stale: true`, `ageSec`, and `refreshRecommended: true` (or exits `75` `DEADLINE_EXCEEDED` when there is no usable snapshot). `--prefer-snapshot` skips the upstream wait entirely when a usable snapshot exists: measured p95 `39.6 ms` (fresh) / `39.3 ms` (stale) wall-clock with 0 upstream hits (N=15). End-to-end 1 second latency is not guaranteed: upstream network/DB, LLM, and TTS stages remain outside CLI control.

> **Windows PowerShell 5.1 tip:** Pass structured or sensitive JSON inputs via `--params-file <path>` or `--params-stdin` instead of inline quoted strings (`--api-key` and `--token` CLI flags are intentionally blocked with exit code `64`). `agent-cli-kit` always outputs BOM-free UTF-8 JSON to `stdout`.

## Installing as an AI Coding Agent Plugin

This repository ships cross-host plugin manifests and a shared skill (`skills/agent-cli-kit/SKILL.md`):

- **Antigravity:** Copy or clone into `~/.gemini/config/plugins/agent-cli-kit` (`%USERPROFILE%\.gemini\config\plugins\agent-cli-kit` on Windows). Manifest: `plugin.json`.
- **Claude Code:** Install from the local marketplace at `.claude-plugin/marketplace.json` (`plugin`: `.claude-plugin/plugin.json`).
- **Codex:** Install via `.agents/plugins/marketplace.json` (`plugin`: `.codex-plugin/plugin.json`).

## Documentation

- [52 Security & Design Controls (`C01`–`C52`)](docs/controls.md)
- [Voice-Agent Low-Latency Contract (`agent-cli-kit/voice/v1`)](docs/voice-agent.md)
- [Voice Answers, Heartbeat Speculative Prefetch & Caller Timing (`v0.9.0`–`v0.12.0`)](docs/voice-answers.md)
- [Read-Result Contract (`v1`→`v3`) and Read Optimization Helpers](docs/read-result.md)
- [Exit Codes (`sysexits`) & RFC 9457 Error Contract](docs/exit-codes.md)
- [Primary Standards, Benchmarks & CVE References](docs/references.md)
- [Security Policy & Honest Scope Limits](SECURITY.md)
- [v0.2.0 migration and result contract](docs/migration-v0.2.0.md)
- [Release process](docs/releasing.md)
- [Changelog](CHANGELOG.md)

## Honest Scope Limits

1. **Static analysis vs runtime verification:** `agent-cli-kit audit` inspects source text for 52 explicit patterns and reports exact `scanned_files` / `skipped_files`. A zero-finding result is not a pass when evidence is incomplete. The auditor does **not** connect to live databases or reverse proxies; run `SEARCH_PATH_AUDIT_SQL`, `PG_STATS_EXT_AUDIT_SQL`, `PG_TLS_PQC_AUDIT_SQL`, `RLS_POLICY_AUDIT_SQL`, and `PG_PRIVILEGE_AUDIT_SQL` alongside live PostgreSQL role tests, `EXPLAIN ANALYZE` index checks, and Ingress `Authorization: Bearer` pass-through checks. `C34`–`C52` are lexical heuristics, not measurements of live call volume, real timeouts, live database state, live file permissions, or peer credentials. Under `ssrfGuard: true`, the proxy resolves DNS once and dials the validated IP directly while preserving `Host` and TLS SNI (closing DNS-rebinding TOCTOU), but cannot prevent second-order SSRF inside upstream services. `scrubUntrustedResponses` removes invisible characters only — it is not a complete prompt-injection defense.
2. **Read optimization scope:** `overview` endpoints, server-side `view`/`sort`/`scope` filters, and loaded-date fields are deployment responsibilities. The kit supplies bounded contracts, validation, consistency verification, and an opt-in single-file ETag/304 cache; it does not auto-paginate or replace a shared HTTP cache (`RFC 9111` remains roadmap).
3. **Track A managed PostgreSQL trade-off:** When a managed DB host disallows `CREATE ROLE` and `PGC_SUSET` parameters (`temp_file_limit`), Track A enforces the 7 safe `PGC_USERSET` parameters per connection/transaction (`work_mem=4MB`, `statement_timeout=3000ms`, `default_transaction_read_only=on`, etc.) and separates `agent_auth`/`agent_audit` into a dedicated auth database. Because session-level read-only flags depend on application integrity, promote to Track B whenever role-capable or dedicated PostgreSQL is available.
4. **Track B role scope:** The database administrator maps separate authenticated logins to scopes. Do not use a shared DB login for independent tenant isolation or treat a client-set custom session parameter as an authorization source. Verify effective grants, policies and deployment-specific functions.
5. **Key checksum vs authentication:** CRC32 filters typos and scanner false positives offline; authentication always requires server-side peppered `HMAC-SHA256` with `crypto.timingSafeEqual`.
6. **Voice-agent latency scope:** End-to-end 1 second response time is **not guaranteed**. `lib/voice.mjs` bounds and measures only CLI-controlled stages: local command resolution and validation (< 5 ms targets), a hard `--budget-ms` deadline (default 500 ms, recommended 250 ms because Node startup adds ~50 ms before the timer; the deadline aborts the upstream even if it ignores abort signals), a ≤ 512-byte voice brief, `--prefer-snapshot` instant reply from a usable snapshot with 0 upstream calls, and a request-keyed local snapshot fallback labelled `stale: true` with `ageSec`. `lib/voice-daemon.mjs` removes Node process startup from the query path (warm RAM hit p95 ≤ 5 ms target, measured 0.51 ms fresh / 0.34 ms stale over loopback IPC, N=50) and moves refresh cost off the voice turn with stale-while-revalidate singleflight prewarm, but it bounds only the CLI layer: upstream network/DB RTT, LLM inference, and TTS synthesis are external and caller-supplied to `allocateTurnBudget()`, which honestly reports `slaMet: false` / `cliCanFix: false` when those stages alone meet or exceed the 1,000 ms turn. The daemon is loopback-only (`127.0.0.1:0`) with a per-session CSPRNG token required on every endpoint; it is not a shared cache across hosts, and its RAM cache is bounded (256 entries / 4 MiB / TTL) and lost on process exit. `--snapshot-file` writes are non-fatal and single-file. `resolveCommandAlias`/`validateCommandArgs` are heuristics; the server-side parser stays authoritative.

## License

[MIT](LICENSE) — © 2026 Technoetic
