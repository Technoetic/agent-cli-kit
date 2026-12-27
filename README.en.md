# agent-cli-kit

[한국어](README.md) · **English**

**Zero-dependency Node.js toolkit & cross-host plugin (Claude Code · Codex · Antigravity)** — design, scaffold, run, and statically audit read-only remote-query CLIs and 70-byte API keys for AI agents.

[![Verify CI](https://github.com/Technoetic/agent-cli-kit/actions/workflows/verify.yml/badge.svg)](https://github.com/Technoetic/agent-cli-kit/actions/workflows/verify.yml) ![Node.js >= 22.16.0](https://img.shields.io/badge/node-%3E%3D22.16.0-339933) ![Zero runtime dependencies](https://img.shields.io/badge/dependencies-0-0E7490) ![36 static controls](https://img.shields.io/badge/controls-36%20(C01--C36)-1D4ED8) ![MIT License](https://img.shields.io/badge/license-MIT-475569)

---

AI coding agents increasingly need to query remote operational systems (MES, ERP, ticketing, telemetry) without gaining write access, leaking API keys through process tables or prompt injection, or exhausting shared PostgreSQL hosts.

**Agent CLI Kit** turns modern standards—**RFC 10095 (BCP 249)**, **RFC 9700 (BCP 240)**, **RFC 9457**, **IETF `draft-ietf-httpapi-ratelimit-headers-12`**, **NIST SP 800-63B-4**, and **OWASP Agentic Top 10 (2026)**—into directly usable zero-dependency Node.js modules, a strict JSON CLI, a Tier-1 credential-injecting proxy, PostgreSQL Track A/B DDL generators, read-optimization helpers (compaction, overview, call budget, ETag cache), a voice-agent low-latency fast path (local command index, preflight validation, hard `--budget-ms` deadline, stale snapshot fallback, ≤ 512-byte briefs), a resident loopback IPC voice daemon (RAM LRU cache, stale-while-revalidate singleflight refresh, 1,000 ms turn budget allocator), and a 36-control static auditor.

See the [4-layer read-only architecture diagram (SVG)](docs/architecture.svg).

**v0.10.0:** Dated queries preserve requested/effective range and substitution evidence through cached JSON, NDJSON and voice briefs. Missing date coverage withholds numeric voice summaries. See [release notes](docs/releases/v0.10.0.md).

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

## What Ships in `v0.10.0`

| Module / Command | What It Does | Key Standards & Guarantees |
|---|---|---|
| `voice answer` · `voice plan` · `voice score` | Project one checked quantity, budget the remaining time and score caller observations | Offline JSON, matched Node.js and Python fixtures |
| `lib/voice-session.mjs` · `python/agent_cli_voice.py` | Reject superseded responses before synthesis and playback | One dispatch per turn with a fresh scope check |
| `python/voice_reader.py` | Optional trusted-host reader over one persistent TLS connection | One configured quantity query, no automatic redirects or retries, shared call budget |
| `lib/key.mjs` · `key mint\|verify\|gitleaks` | Fixed-width **70-byte** key (`<3B>_ro_(live\|test)_<8B-Crockford-Base32>_<43B-Base62><6B-CRC32>`), 0-I/O typo/transposition filter, O(1) peppered `HMAC-SHA256` verification with `timingSafeEqual` & lazy rehash, Gitleaks TOML generator | NIST SP 800-63B-4 (`256.03 bits` entropy), 100% single-char & adjacent-transposition 0-I/O rejection |
| `lib/cursor.mjs` · `cursor sign\|verify` | `HMAC-SHA256` Keyset pagination cursors bound to `key_id`, `route`, canonical `filter_hash`, `snapshot_cutoff_utc`, and `exp` | Strict cursor v2 rejects ambiguous JSON and binds key/route/filter; restart old v1 cursors |
| `lib/proxy.mjs` · `proxy` | Tier-1 local credential-injecting HTTP proxy (loopback, Unix socket, or Windows Named Pipe `\\.\pipe\...`); opt-in `clientToken` sentinel (407), JSONL `onAudit`/`--audit-log`, `scrubUntrustedResponses`, `correlationIds`, `ssrfGuard`, pinned `userAgent`/`--user-agent`; RFC 9110 `304 Not Modified` passes through as a headers-only conditional response (other 3xx stay blocked); safe conditional-cache headers (`If-None-Match`/`If-Modified-Since` request, `ETag`/`Last-Modified`/restrictive `Cache-Control`/`Vary`/`Date` response) | `0 B` raw key inside agent sandbox, host-pinned, `GET`/`HEAD` + path and header allowlists; bounded deadlines and responses, enforced no-store, literal secret redaction |
| `lib/pg.mjs` · `pg-sql --track a\|b` | Per-pool `createAgentTypes()` (zero global `pg.types` mutation), hardened `normalizePgTimestamptz`, Track A (`PGC_USERSET` 7 params + `SET LOCAL` helper) vs Track B (dedicated PG `CREATE ROLE`, column-level `GRANT SELECT`, `FORCE RLS` + app-owner policy, `AFTER UPDATE OR DELETE` `LISTEN/NOTIFY` trigger, 32B hash-chained audit log) + immediate disconnect revocation cache | Track A bounded timeout defaults; Track B authenticated login-to-scope mapping and restrictive RLS; admin migration and role tests required |
| `lib/scrubber.mjs` · `scrub` | Strips invisible Unicode Tags (`U+E0000`–`U+E007F`), BiDi/Format (`\p{Cf}`), and control chars; applies Spotlighting framing (`delimit` / `datamark`) and secret redaction | OWASP `ASI01`, Hines et al. (`arXiv:2403.14720`) |
| `lib/ratelimit.mjs` · `ratelimit build` | Formats/parses IETF `draft-ietf-httpapi-ratelimit-headers-12` (`a`/`w`/`c`/`RateLimit-Partition`) paired with RFC 9110 `Retry-After` | Interoperable `429` pacing + flags stale `r`/`t` draft headers |
| `lib/transport.mjs` · `lib/errors.mjs` | RFC 10095/9700 URL, query-token, `redirect: 'error'`, CLI secret flag (`--api-key`/`--token`), and ID guards; `sysexits` 8-code contract (`0, 64, 65, 69, 75, 77, 78, 1`) + RFC 9457 Problem Details; opt-in `userAgent` / `DEFAULT_USER_AGENT`, `parseEtagHeader()`, `buildConditionalHeaders()`, `createEtagCache()` | Rejects unsupported flags, unsafe URLs and mutating methods before fetch; explicit UA avoids WAF default-UA 403/1010 |
| `lib/compact.mjs` · `lib/overview.mjs` | Read optimization: `compactRow`/`compactResult` (drop empty/dash/`N/A` placeholders, omit nested detail), `clampPageSize()` (default 50, max 100), `buildOverviewResult()` (`groups[]`, `topItems[]` `--top` cap, `alerts[]`, `truncated`, `totals`), `verifyTotalsConsistency()` (rejects page-summed totals), `buildServerQueryParams()` (`view`/`sort`/`scope`), `createCallBudget()` (1 charge per call) | OWASP API4:2023; totals aggregate all matching rows, never page sums; zero dependencies |
| `lib/audit.mjs` · `audit` | Static 36-control (`C01`–`C36`) codebase auditor with exact `file:line` findings and explicit `scanned_files` / `skipped_files` and per-control evidence; opt-in `--format sarif` (SARIF 2.1.0) with baseline/suppressions. `C32` `SECURITY DEFINER` `search_path`/`pg_temp`; `C33` mutable MCP package runners; `C34` fixed page size < 25; `C35` unbounded cursor loop without page/call budget; `C36` `fetch()` without an `AbortSignal` timeout bound | Good fixture: 0 findings, unmeasured controls remain; bad fixture: all 36 controls triggered |
| `lib/read-result.mjs` | Bounded generated CLI result contract, JSON/NDJSON, field projection, page size and explicit continuation; opt-in v2 `--freshness`/`--max-age-hours`, `--partial-status`/`--allow-partial`, `--provenance`, `--generation`, 202 job handles, five-class failure evidence; opt-in v3 `--summary`, `--no-detail`, `--size`, `--view`/`--sort`/`--scope`, `--from`/`--to`, `--empty-reason` (`not_loaded_yet`/`no_match`), `--fresh` (`asOf`), `--telemetry` (`latencyMs`/`rowsScanned`/`calls`), `--cache-file` (ETag/304); opt-in voice fast path `--voice`, `--budget-ms`, `--snapshot-file`, `--max-stale-sec`, `--voice-max-bytes`, `--preflight-only`, `--prefer-snapshot` (instant reply from a usable snapshot, 0 upstream calls) | One page per invocation; 1 MiB UTF-8 cap; v1/v2 output byte-identical unless v3 flags are passed; see [docs/read-result.md](docs/read-result.md) and [docs/voice-agent.md](docs/voice-agent.md) |
| `lib/voice.mjs` · `schema --compact` | Voice-agent low-latency helpers: `buildCommandIndex()`/`resolveCommandAlias()` (compact local command index, 0-RTT exact/alias/token/typo resolution), `validateCommandArgs()` (local preflight with fix hints), `formatVoiceBrief()` (≤ 512 B `headline`/`metrics`/`status`/`asOf`/`stale`/`ageSec`/`truncated` brief), `runWithBudget()` + `DEFAULT_VOICE_BUDGET_MS = 500` / `RECOMMENDED_VOICE_BUDGET_MS = 250` (hard AbortController deadline; ~50 ms Node startup precedes the timer), `readFreshSnapshot()`/`writeSnapshot()` (bounded 0600 atomic snapshot, `fresh`/`stale`/`missing`/`expired`), `describeVoiceProfile()` | End-to-end 1 s is **not** guaranteed (upstream/LLM/TTS are external); CLI stages are bounded and measured; opt-in only, zero dependencies; see [docs/voice-agent.md](docs/voice-agent.md) |
| `lib/voice-daemon.mjs` (`agent-cli-kit/voice-daemon`) | Resident loopback IPC voice daemon: `startVoiceDaemon()` (RAM LRU cache, `127.0.0.1:0` + `X-Daemon-Token` CSPRNG session token, fresh/stale brief hits with 0 ms upstream wait, stale-while-revalidate singleflight background refresh, hard deadline on cache miss, `GET /health`, `POST /shutdown`, idle auto-close), `queryVoiceDaemon()`/`voiceDaemonRequest()` loopback clients, `createPrewarmController()` (interval prewarm, default 45,000 ms, concurrency cap, call budget, zero timer leak), `allocateTurnBudget()` (1,000 ms turn split across CLI / RTT / LLM / TTS with honest `slaMet`, `exceededStage`, `cliCanFix`) | Warm RAM hit p95 measured `0.51 ms` (fresh) / `0.34 ms` (stale) over real loopback IPC (N=50) vs ~39–52 ms subprocess startup; stale refresh never blocks the reply; end-to-end 1 s is still **not** guaranteed (external RTT/LLM/TTS are outside CLI control) |
| `lib/mcp-pin.mjs` · `mcp-pin sign\|verify\|capabilities` | Offline MCP tool definition pinning (JCS + SHA-256 over name/title/description/schemas/annotations) and closed-enum capability classification | Rug-pull drift (`TOOL_UNPINNED`/`TOOL_CHANGED`/`TOOL_REMOVED`) exits 65; no network calls |
| `lib/http-message-signature.mjs` · `lib/idempotency.mjs` | Opt-in RFC 9421 Ed25519 request signing + RFC 9530 `Content-Digest` with bounded replay cache; `Idempotency-Key` grammar/fingerprint/400-422-409 helpers | Library helpers only; default Bearer path and read-only `GET`/`HEAD` surface unchanged |
| `lib/scaffold.mjs` · `scaffold` | Generates a starter read-only CLI, API middleware, Track A/B SQL, and `.gitleaks.toml`; opt-in `--plugin-manifests` dual-emits Agent Plugins 1.0 portable manifests (`plugin.json` + `mcp.json` + `skills/`) and the Claude legacy manifest | Starter for runtime testing, not blanket compliance |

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
git clone https://github.com/Technoetic/agent-cli-kit.git
cd agent-cli-kit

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

- [36 Security & Design Controls (`C01`–`C36`)](docs/controls.md)
- [Voice-Agent Low-Latency Contract (`agent-cli-kit/voice/v1`)](docs/voice-agent.md)
- [Voice Answers & Caller Timing (`v0.9.0`)](docs/voice-answers.md)
- [Read-Result Contract (`v1`→`v3`) and Read Optimization Helpers](docs/read-result.md)
- [Exit Codes (`sysexits`) & RFC 9457 Error Contract](docs/exit-codes.md)
- [Primary Standards, Benchmarks & CVE References](docs/references.md)
- [Security Policy & Honest Scope Limits](SECURITY.md)
- [v0.2.0 migration and result contract](docs/migration-v0.2.0.md)
- [Release process](docs/releasing.md)
- [Changelog](CHANGELOG.md)

## Honest Scope Limits

1. **Static analysis vs runtime verification:** `agent-cli-kit audit` inspects source text for 36 explicit patterns and reports exact `scanned_files` / `skipped_files`. A zero-finding result is not a pass when evidence is incomplete. The auditor does **not** connect to live databases or reverse proxies; run `SEARCH_PATH_AUDIT_SQL` for `SECURITY DEFINER` `proconfig`, and pair it with live PostgreSQL role tests, `EXPLAIN ANALYZE` index checks, and Ingress `Authorization: Bearer` pass-through checks. `C34`/`C35`/`C36` are lexical heuristics (page-size literal < 25; cursor loop without a budget token; `fetch()` without an `AbortSignal` bound), not measurements of live call volume or real timeouts. The proxy `ssrfGuard` is a pre-connect DNS check (no dial-address pinning on the fetch path), and `scrubUntrustedResponses` removes invisible characters only — it is not a complete prompt-injection defense.
2. **Read optimization scope:** `overview` endpoints, server-side `view`/`sort`/`scope` filters, and loaded-date fields are deployment responsibilities. The kit supplies bounded contracts, validation, consistency verification, and an opt-in single-file ETag/304 cache; it does not auto-paginate or replace a shared HTTP cache (`RFC 9111` remains roadmap).
3. **Track A managed PostgreSQL trade-off:** When a managed DB host disallows `CREATE ROLE` and `PGC_SUSET` parameters (`temp_file_limit`), Track A enforces the 7 safe `PGC_USERSET` parameters per connection/transaction (`work_mem=4MB`, `statement_timeout=3000ms`, `default_transaction_read_only=on`, etc.) and separates `agent_auth`/`agent_audit` into a dedicated auth database. Because session-level read-only flags depend on application integrity, promote to Track B whenever role-capable or dedicated PostgreSQL is available.
4. **Track B role scope:** The database administrator maps separate authenticated logins to scopes. Do not use a shared DB login for independent tenant isolation or treat a client-set custom session parameter as an authorization source. Verify effective grants, policies and deployment-specific functions.
5. **Key checksum vs authentication:** CRC32 filters typos and scanner false positives offline; authentication always requires server-side peppered `HMAC-SHA256` with `crypto.timingSafeEqual`.
6. **Voice-agent latency scope:** End-to-end 1 second response time is **not guaranteed**. `lib/voice.mjs` bounds and measures only CLI-controlled stages: local command resolution and validation (< 5 ms targets), a hard `--budget-ms` deadline (default 500 ms, recommended 250 ms because Node startup adds ~50 ms before the timer; the deadline aborts the upstream even if it ignores abort signals), a ≤ 512-byte voice brief, `--prefer-snapshot` instant reply from a usable snapshot with 0 upstream calls, and a request-keyed local snapshot fallback labelled `stale: true` with `ageSec`. `lib/voice-daemon.mjs` removes Node process startup from the query path (warm RAM hit p95 ≤ 5 ms target, measured 0.51 ms fresh / 0.34 ms stale over loopback IPC, N=50) and moves refresh cost off the voice turn with stale-while-revalidate singleflight prewarm, but it bounds only the CLI layer: upstream network/DB RTT, LLM inference, and TTS synthesis are external and caller-supplied to `allocateTurnBudget()`, which honestly reports `slaMet: false` / `cliCanFix: false` when those stages alone meet or exceed the 1,000 ms turn. The daemon is loopback-only (`127.0.0.1:0`) with a per-session CSPRNG token required on every endpoint; it is not a shared cache across hosts, and its RAM cache is bounded (256 entries / 4 MiB / TTL) and lost on process exit. `--snapshot-file` writes are non-fatal and single-file. `resolveCommandAlias`/`validateCommandArgs` are heuristics; the server-side parser stays authoritative.

## License

[MIT](LICENSE) — © 2026 Technoetic
