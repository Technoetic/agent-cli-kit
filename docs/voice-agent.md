# Voice-Agent Low-Latency Contract (`agent-cli-kit/voice/v1`)

For exact spoken quantities, start with [voice answers and caller timing](voice-answers.md).
The generic status briefs and snapshot examples below can include stale information.

Helpers for real-time conversational (voice) agents that call a read-only CLI
between speaking turns. The goal is a predictable, tiny, local-first tool path:
resolve a command with **0 round trips**, validate arguments **before** any
network call or quota charge, emit a **≤ 512-byte speakable brief**, and never
wait past a **hard `--budget-ms` deadline** (default 500 ms) — falling back to a
bounded local snapshot instead of returning empty-handed.

## Honest Limit: End-to-End 1 Second Is NOT Guaranteed

A "1 second answer" cannot be guaranteed by a CLI library. End-to-end latency is
the sum of stages the CLI does not control. `describeVoiceProfile()` and every
release note state this explicitly:

| Stage | Owner | Controlled by CLI? | Target |
|---|---|---|---|
| Process startup (Node) | runtime | **No** (fixed overhead, happens before the deadline timer) | `~50 ms` — subtract from wall-clock budgets |
| Discovery (pick command/flags) | agent + local index | **Yes** (local index, 0 RTT) | `< 1 ms` |
| Preflight validation (flags, types) | CLI library | **Yes** (local, before network) | `< 5 ms` |
| CLI local I/O (snapshot read, brief format) | CLI library | **Yes** | `< 5 ms` |
| Upstream network RTT + remote DB | external service | **No** (skipped by `--prefer-snapshot` when a snapshot is usable; otherwise bounded by `--budget-ms`, then aborted) | — |
| LLM inference | external model | **No** | — |
| TTS synthesis / playback | external TTS | **No** | — |

What the kit does guarantee: local stages stay within microseconds-to-milliseconds
(measured below), a deadline fires at the configured budget even if the upstream
ignores abort signals, and stale data is always labelled (`stale`, `ageSec`,
`refreshRecommended`, `reason`). `--prefer-snapshot` answers from a usable local
snapshot with **0 upstream calls** (CLI-layer instant reply), while external
network, LLM, and TTS stages remain outside CLI control.

### CLI layer vs external stages (v0.7.0)

- **CLI-layer instant reply (`--prefer-snapshot`):** measured p95 `39.6 ms`
  wall-clock including Node startup (fresh snapshot) and `39.3 ms` (stale) with
  `0` upstream hits (N=15, slow 2,500 ms upstream).
- **CLI-layer hard budget (`--budget-ms 250`):** measured p95 `292.6 ms`
  wall-clock including Node startup (N=15), `stale: true` 100%.
- **External (not controlled by the CLI):** network RTT, LLM first token, TTS
  first audio. The mock E2E adds a labelled synthetic fast profile of 570 ms
  (RTT 40 + LLM 350 + TTS 180) to get a turn total of `862.6 ms` p95 at
  `--budget-ms 250`, and `609.8 ms` with `--prefer-snapshot`. End-to-end 1 s is
  a budget design goal, not a library guarantee.

### v0.8.0: warm daemon IPC vs subprocess snapshot modes

| Mode | Mechanism | Wall-clock p95 (N, machine) | Upstream hits | What it removes | What it cannot remove |
|---|---|---|---|---|---|
| v0.6.0 `--voice --budget-ms 500` + stale snapshot | child Node process waits up to the budget, then answers stale | `501.8 ms` (N=15, documented in v0.6.0) | 1 (aborted at deadline) | network wait beyond the budget | Node startup (~50 ms), upstream RTT before abort |
| v0.7.0 `--voice --prefer-snapshot` | child Node process reads a local snapshot file | `39.6 ms` fresh / `39.3 ms` stale (N=15) · re-measured `51.9 ms` fresh (N=50, `scripts/bench-voice-daemon.mjs`) | **0** | network wait entirely | Node process startup (~35–50 ms) per call |
| **v0.8.0 warm daemon IPC** | resident loopback daemon answers from a RAM LRU cache over `127.0.0.1` TCP | **`0.51 ms` fresh / `0.34 ms` stale** (N=50, real loopback IPC) | **0** on fresh; 1 singleflight background refresh per stale burst | both network wait and Node process startup | external network/DB, LLM, TTS (outside CLI control) |
| v0.8.0 cache miss + 250 ms deadline | daemon calls upstream once under `runWithBudget` and aborts at the deadline | `252.6 ms` (N=50) | 50 (each aborted at deadline) | unbounded upstream wait | the 250 ms budget itself, and upstream RTT |

The v0.8.0 daemon is **opt-in** and additive: it does not change any v0.7.0 CLI
flag or default output. It moves the `--prefer-snapshot` idea from a snapshot
file read in a fresh child process to a resident process that keeps the
formatted-from-cache data in RAM, so the query-path latency is one loopback
round trip (p95 target ≤ 5 ms).

## Module: `lib/voice.mjs` (`agent-cli-kit/voice`)

Zero runtime dependencies; every feature is opt-in and offline-testable.

| Export | Purpose |
|---|---|
| `VOICE_CONTRACT`, `COMMAND_INDEX_CONTRACT`, `VOICE_BRIEF_CONTRACT`, `VOICE_SNAPSHOT_CONTRACT` | Contract strings (`agent-cli-kit/voice/v1`, `.../command-index/v1`, `.../brief/v1`, `.../snapshot/v1`) |
| `DEFAULT_VOICE_BUDGET_MS = 500`, `RECOMMENDED_VOICE_BUDGET_MS = 250`, `PROCESS_STARTUP_OVERHEAD_MS = 50`, `VOICE_LIMITS` | Budget `{1..60000, default 500, recommended 250}`, brief bytes `{256..4096, default 512}`, snapshot `256 KiB`, `freshSec 60`, `maxStaleSec 3600`. Default 500 is kept for backward compatibility; 250 is the recommended voice-turn budget because Node startup (~50 ms) precedes the deadline timer. |
| `buildCommandIndex(input, options)` | Compact deterministic JSON index from a command array, a `COMMAND_SCHEMAS`-style map (`usage` is parsed for required/optional/switches/`one_of`/positionals/enum/int/date/list), or an existing index. Identical flag specs are hoisted into one top-level `flag_specs` map. |
| `resolveCommandAlias(index, query)` | 0-RTT resolution: `exact` (1.0) > `alias` (0.98) > `normalized` (hyphen/underscore/space, 0.95) > `tokens` (order-independent subset/permutation, 0.63–0.90) > `typo` (edit distance 1–2 / single-token typo, 0.65–0.75). Ambiguous ties return `matched:false, reason:"ambiguous"` with ranked candidates. Misses return low-confidence `candidate` suggestions from shared/prefix/fuzzy tokens instead of guessing. Trailing flags and their values are ignored. |
| `validateCommandArgs(index, commandQuery, argv)` | Local preflight (0 I/O): resolves aliases, rejects unknown command/flag (with closest-flag suggestion), duplicate flag, switch with value, missing value, invalid int/number/enum/date/list/string, missing required flags/`one_of` groups, positional min/max. Returns `ok:true, flags, positionals, network_calls:0` or `{ok:false, errorCode, message, suggestion, expectedFlags, ...}`. |
| `formatVoiceBrief(payload, options)` | One-line brief (`ok, contract, headline, text, metrics, status, asOf, stale, ageSec, truncated`) from a list/overview/single payload. Metrics prefer status-like fields, then numbers/booleans, then text (max 4); placeholders and secret-looking keys are dropped; strings are Unicode-scrubbed and secret-redacted. `maxBytes` (default 512) is enforced by dropping metrics from the end, then shortening the headline/asOf — `truncated:true` on any cut. |
| `runWithBudget(task, { budgetMs, nowMs, snapshot, maxStaleSec })` | `AbortController` + timer + `Promise.race`: returns within `budgetMs` even if the task ignores `signal`. On timeout: abort, clear timer, and return a usable snapshot (`fresh`/`stale` within `maxStaleSec`) as `{ok:true, reason:"deadline_exceeded", value, stale:true, ageSec, refreshRecommended:true}` or `{ok:false, reason:"deadline_exceeded", errorCode:"DEADLINE_EXCEEDED", snapshotState, elapsedMs, budgetMs}`. |
| `readFreshSnapshot(file, { nowMs, freshSec, maxStaleSec, maxBytes })` | Reads a bounded single-file snapshot and reports `fresh` / `stale` / `missing` / `expired` honestly (`ageSec`, `ageMs`, `storedAt`, `request`, `payload`). Expiry wins over freshness when `maxStaleSec < freshSec`. Missing reasons: `not_found`, `unreadable`, `not_a_file`, `too_large`, `invalid_json`, `invalid_shape`. |
| `writeSnapshot(file, payload, { nowMs, request, maxBytes })` | Atomic single-file write: temp file with POSIX mode `0600` (best-effort on Windows) then `rename`; cleans up its temp file on failure; throws `RangeError` above `maxBytes` (256 KiB). |
| `describeVoiceProfile()` | Declares the budget contract: `end_to_end_1s_guaranteed: false`, stage table (including `process_startup` ~50 ms), budget `{min,max,default 500,recommended 250}`, `process_startup_ms` note, `instant_reply` (`--prefer-snapshot`, 0 upstream calls, fields `stale`/`ageSec`/`refreshRecommended`/`snapshotUsed`), fallback/brief/snapshot contracts. |

### Command index example (`agent-cli-kit schema --compact`)

```json
{"contract":"agent-cli-kit/voice/command-index/v1","commands":[{"command":"audit","required":["--project"],"optional":["--format","--baseline","--suppressions"],"switches":["--fail-on-finding","--fail-on-incomplete"],"example":"audit --project <dir>"}],"flag_specs":{"--format":{"type":"enum","values":["json","sarif"]}}}
```

The kit index includes 19 commands as of v0.13.0. Run `schema --compact` to
inspect it. A one-resource read CLI index
(`buildReadCommandIndex(['work-orders'])`) is 2,034 bytes and covers `list`,
`get` (1 positional), `summary`, and `schema` (including the v0.13.0
`--rank-first-chunk` list switch).

### Two-stage progressive disclosure (v0.13.0)

Stage 1 is a **names + one-line summaries only** index (`buildTwoStageIndex(entries, { summaryBytes = 140, maxBytes = 16384 })`, contract `agent-cli-kit/two-stage-index/v1`); stage 2 loads the full schema for just the chosen command through the existing `schema <command>` / `--help` path. This keeps large command or skill libraries inside a fixed prompt budget: eager loading failed every rollout at N=100, while progressive disclosure cut tokens by up to 81.7% and improved retrieval — at a measured **~15% latency cost (1.75 s → 2.01 s)**. Prefer the one-page `schema --compact` index for small CLIs and switch to the two-stage index when the catalog grows; never paste full schemas into the system prompt.

### Parallel-call safety (v0.13.0, `C04` contract)

Agents issue one command many times in parallel (up to 25 concurrent invocations in the cited report). Read-only commands must not share mutable local state (no shared lock/temp file named without a per-call suffix), must accept independent inputs, and must stay bounded per call so parallel runs cannot multiply cost or corrupt each other's output. Keep `--help` to one screen and emit bounded RFC 9457 errors with a short hint (`formatCliError(err, { maxBytes = 1024 })`) instead of raw stack traces (`C43`).

### Voice brief example

```json
{"ok":true,"contract":"agent-cli-kit/voice/brief/v1","headline":"work-orders list: 25 items","text":"work-orders list: 25 items","metrics":[{"name":"status","value":"ready"},{"name":"count","value":25},{"name":"good_qty","value":10},{"name":"part_no","value":"PART-01"}],"status":"ok","asOf":null,"stale":false,"ageSec":0,"truncated":false}
```

`status` is one of `ok`, `empty`, `partial`, `stale`, `timeout`, `error`,
`accepted` (202 job handle). Stale briefs add `reason:"deadline_exceeded"` and
`refreshRecommended:true`; the `text` field appends `(cached, N sec old)`.
Failure briefs keep the original `sysexits` exit code and carry `reason`
(e.g. `DEADLINE_EXCEEDED`, `HTTP_404`, `USAGE_ERROR`).

## Resident Daemon: `lib/voice-daemon.mjs` (`agent-cli-kit/voice-daemon`)

Zero runtime dependencies; opt-in; loopback-only. Declared contracts:
`agent-cli-kit/voice/daemon/v1`, `agent-cli-kit/voice/prewarm/v1`,
`agent-cli-kit/voice/turn-budget/v1`.

| Export | Purpose |
|---|---|
| `startVoiceDaemon(options)` | Binds `127.0.0.1:0` (ephemeral loopback TCP only; any other host throws `RangeError`). Requires `upstream(key, { signal, deadlineAt }) => Promise<object>`. Defaults: `deadlineMs 250` (`RECOMMENDED_VOICE_BUDGET_MS`), `refreshDeadlineMs 5000`, `freshSec 60`, `maxStaleSec 3600`, `maxEntries 256`, `maxBytes 4 MiB`, `maxEntryBytes 256 KiB`, `briefMaxBytes 512`, `idleTimeoutMs 300000` (0 disables). Resolves to a handle `{ contract, host, port, token, baseUrl, close(), isClosed(), health(), stats(), invalidate(key), refresh(key, ctx), waitForRefresh(key) }`. |
| `queryVoiceDaemon({ port, token, key, timeoutMs })` | One loopback request to `GET /v1/brief?key=…`; returns the parsed `formatVoiceBrief()` JSON plus `httpStatus`, `clientElapsedMs`, `daemonCache`, `daemonState`, `daemonRefresh`, `daemonStored` read from response headers. Transport failure returns structured `{ ok:false, errorCode: 'DAEMON_UNREACHABLE' \| 'CLIENT_TIMEOUT', httpStatus: 0 }` — never throws for runtime failures. |
| `voiceDaemonRequest({ port, token, method, path, body, timeoutMs })` | Low-level loopback client used for `/health`, `/shutdown`, or custom requests. Token goes only in `X-Daemon-Token` and never appears in the result. |
| `createPrewarmController(options)` | `{ daemon | refresh, keys, intervalMs = 45000, concurrency = 1, callBudget, immediate = true }` → `{ start(), stop(), runPass(), status(), isRunning() }`. Interval bounds `1000..3600000` ms, concurrency `1..8`, keys ≤ 500 (deduplicated), key grammar 1..256 chars. Each refresh charges an optional `callBudget` once (denied → skipped + `budgetSkipped`). Key-level in-flight singleflight; an overlapping pass is skipped (`pass_in_progress`). The interval timer is `unref()`ed and always cleared by `stop()`; `stop()` aborts in-flight refresh signals — zero timer leak. |
| `allocateTurnBudget({ totalMs = 1000, cliMs, rttMs, llmMs, ttsMs })` | Pure 1,000 ms turn splitter. Returns `sumMs`, `remainingMs`/`remaining_ms`, `slaMet`/`sla_met`, `exceededStage`/`exceeded_stage` (first cumulative stage crossing `totalMs` in `cli → rtt → llm → tts` order), `exceededStages`, `overBudgetByMs`, `externalMs`, `recommendedCliBudgetMs` (`max(0, totalMs − externalMs)`), `cliCanFix`, and per-stage `stages[]` (`ms`, `cumulativeMs`, `sharePct`). |
| `VOICE_DAEMON_LIMITS`, `VOICE_DAEMON_CONTRACT`, `PREWARM_CONTRACT`, `TURN_BUDGET_CONTRACT`, `DEFAULT_DAEMON_DEADLINE_MS = 250`, `DEFAULT_PREWARM_INTERVAL_MS = 45000`, `DEFAULT_TURN_BUDGET_MS = 1000` | Constants and contract strings. |

### Optional hardened Unix domain socket (v0.13.0, `B1`/`C47`)

`startVoiceDaemon({ socketPath: '/run/voice.sock', socketMode: 0o600 })` binds a Unix domain socket instead of loopback TCP (POSIX only; on Windows use loopback TCP). The socket is created under umask `0o177` and verified with `lstat` right after listen (owner uid, exact mode, regular socket, not a symlink), and a pre-existing path is refused rather than overwritten — the same `listenHardenedUnixSocket()` procedure the proxy uses. The handle then reports `transport: 'uds'`, `socketPath`, `socketHardened: true`, `baseUrl: null`, and removes the socket file on `close()`. Clients pass `socketPath` instead of `port` to `queryVoiceDaemon()` / `voiceDaemonRequest()`; `Host` must be `localhost`/`127.0.0.1`/`[::1]`. Peer credentials are a connect-time snapshot (`SO_PEERCRED`, pid reuse races; Linux 6.5+ `SO_PEERPIDFD` narrows them) and offer **no boundary between processes of the same uid** — keep the daemon token check in place.

### HTTP endpoints and security boundary

All endpoints require `X-Daemon-Token` (CSPRNG 32-byte base64url session token by
default; compared as SHA-256 digests with `crypto.timingSafeEqual`) and a loopback
`Host` header (`127.0.0.1:<port>` or `localhost:<port>`; anything else → `403
INVALID_HOST`). Responses are `application/json; charset=utf-8`,
`cache-control: no-store`, `x-content-type-options: nosniff`. The token is never
logged, echoed in a body, or exposed by `/health`.

| Route | Success | Errors |
|---|---|---|
| `GET /v1/brief?key=<key>` | `200` + `agent-cli-kit/voice/brief/v1` JSON (≤ `briefMaxBytes`, default 512 B). Headers: `x-daemon-cache: hit\|miss`, `x-daemon-state: fresh\|stale\|miss`, `x-daemon-refresh: none\|scheduled\|in-flight\|budget-skipped`, `x-daemon-stored: true\|false` (miss 200 only). | `400 INVALID_KEY` (missing/duplicate/over-256/control chars), `401 UNAUTHORIZED`, `403 INVALID_HOST`, `405 METHOD_NOT_ALLOWED`, `429 CALL_BUDGET_EXCEEDED` (+ `Retry-After`), `502 UPSTREAM_ERROR` (throw or non-object payload), `504 DEADLINE_EXCEEDED` (`ok:false`, `status:"timeout"`, `reason:"DEADLINE_EXCEEDED"`, `budgetMs`, `elapsedMs`). |
| `GET /health` | `200` `{ ok, contract, status, uptimeMs, entries, bytes, refreshInFlight, limits, stats }` — counters and limits only; no keys, payloads, or token. | `401`, `403`, `405` |
| `POST /shutdown` | `200` `{ ok:true, contract, status:"shutting_down" }`, then the server closes. Bounded body (`maxBodyBytes` 16 KiB → `413 PAYLOAD_TOO_LARGE`). | `401`, `403`, `405`, `413` |

### Cache and refresh semantics

- **RAM LRU cache:** `Map` insertion order is the recency order. Bounded by
  `maxEntries` (256), total `maxBytes` (4 MiB), and per-entry `maxEntryBytes`
  (256 KiB). An entry larger than a cap is answered but **not cached**
  (`x-daemon-stored: false`). Evictions are counted in `stats.evictions`.
- **Freshness:** an entry is `fresh` while `ageMs ≤ freshSec * 1000`, `stale`
  while `ageMs ≤ maxStaleSec * 1000`, and is deleted and treated as a **miss**
  once older than `maxStaleSec`. As with `readFreshSnapshot`, expiry wins when
  `maxStaleSec < freshSec` (configured at startup).
- **Fresh hit:** `formatVoiceBrief(payload, ...)` JSON with `stale:false`,
  `ageSec`, no upstream call, no wait.
- **Stale hit (stale-while-revalidate):** replies immediately with
  `stale:true`, `ageSec`, `reason:"stale_cache"`, `refreshRecommended:true`,
  `status:"stale"`, and schedules **one** background `runWithBudget` refresh for
  that key (`refreshDeadlineMs` 5000 ms default). Concurrent hits for the same
  key join the in-flight refresh (`refreshInFlight` / `refreshJoined`), so a
  burst of N stale hits makes at most 1 upstream call. Refresh failure or
  timeout is non-fatal: the stale entry stays, `stats.refreshFailures` grows.
  An optional `callBudget` (`createCallBudget` from `agent-cli-kit/overview`) is
  charged once per upstream call; a denied refresh is skipped
  (`x-daemon-refresh: budget-skipped`), never charged.
- **Cache miss:** one `runWithBudget` upstream call under `deadlineMs` (default
  250 ms). Success caches the payload (`x-daemon-stored: true`) and returns a
  fresh brief. Timeout aborts the upstream signal and returns `504
  DEADLINE_EXCEEDED` immediately even if the upstream ignores abort (the
  `runWithBudget` hard-deadline race). A timed-out or failed miss is never
  cached.
- **Idle auto-close:** with no requests for `idleTimeoutMs` (default 300,000 ms) the
  daemon closes itself; `close()` is idempotent and aborts in-flight upstream
  calls. `idleTimeoutMs: 0` disables auto-close (tests and long-lived agents).

### 1,000 ms turn budget decomposition (`allocateTurnBudget`)

`allocateTurnBudget()` is a pure function: the caller passes its measured or
estimated stage durations and gets an honest verdict. It does **not** claim the
CLI controls external stages (`external_stages_controlled: false`).

| Input (`totalMs: 1000`) | `sumMs` | `remainingMs` | `slaMet` | `exceededStage` | `cliCanFix` | `recommendedCliBudgetMs` |
|---|---|---|---|---|---|---|
| `cli 5, rtt 40, llm 350, tts 180` (warm hit + fast external profile) | 575 | 425 | `true` | `null` | `false` | 430 |
| `cli 500, rtt 40, llm 350, tts 180` (CLI slow) | 1070 | −70 | `false` | `tts` | `true` | 430 |
| `cli 10, rtt 40, llm 700, tts 300` (external alone ≥ 1 s) | 1050 | −50 | `false` | `tts` | **`false`** | 0 |
| `cli 300, rtt 800, llm 400, tts 100` (multi-stage overrun) | 1600 | −600 | `false` | `rtt` | `false` | 100 |

Rules: `exceededStage` is the first stage (in `cli → rtt → llm → tts` cumulative
order) whose running total exceeds `totalMs`; `exceededStages` lists every stage
from that crossing onward. `externalMs = rttMs + llmMs + ttsMs`;
`recommendedCliBudgetMs = max(0, totalMs − externalMs)` (clamped to `totalMs`).
`cliCanFix` is `true` only when the turn is over budget **and** the external
stages alone still fit inside `totalMs`. When `rttMs + llmMs + ttsMs >= totalMs`,
`slaMet` is `false` and `cliCanFix` is `false`: the CLI layer cannot make
end-to-end 1 s physically guaranteed.

### Measured benchmark (`scripts/bench-voice-daemon.mjs`, N=50)

Offline synthetic: a real loopback TCP connection to the daemon, a loopback HTTP
"slow upstream" with a synthetic 2,500 ms delay, injected clock for the stale
scenario, and real child Node processes for the v0.7.0 baseline. Quantiles use
linear interpolation. Environment: Node.js v24.24.0, Linux x86_64.

| Scenario | p50 | p95 | p99 | max | Checks |
|---|---|---|---|---|---|
| v0.8.0 warm fresh hit (RAM, loopback IPC) | 0.30 ms | **0.51 ms** | 0.61 ms | 0.68 ms | 50/50 fresh `200`, 0 upstream hits, 0 blocked |
| v0.8.0 warm stale hit + singleflight refresh | 0.24 ms | **0.34 ms** | 0.77 ms | 1.10 ms | 50/50 stale `200` (+`refreshRecommended`), **1** upstream hit for 50 hits (49 joined), refresh still in flight after 50 hits, 0 blocked |
| v0.8.0 cache miss + 250 ms deadline | 251.8 ms | 252.6 ms | 253.1 ms | 253.5 ms | 50/50 `504 DEADLINE_EXCEEDED`, 50 upstream calls aborted at the deadline |
| v0.7.0 subprocess `--prefer-snapshot` baseline | 48.5 ms | 51.9 ms | 52.1 ms | 52.1 ms | 50/50 exit 0, `snapshotUsed:true`, 0 upstream calls |

- Fresh hit: cold first connection `9.45 ms` (includes loopback TCP setup), then
  5 warm-up hits, then N=50 measured hits.
- Comparison: fresh p95 `0.51 ms` vs subprocess `51.9 ms` (−51.4 ms, −99.0%);
  stale p95 `0.34 ms` (−51.6 ms, −99.3%); vs documented v0.6.0 `501.8 ms` (−99.9%).
- Token leak occurrences across all 158 responses + health artifact: **0**.
- Acceptance criteria (`fresh/stale hit p95 ≤ 5 ms`, `upstream blocking 0`,
  `token leaks 0`, `singleflight = 1 refresh per stale burst`, `miss 504 all`):
  **all passed** (script exits non-zero if any criterion fails).

### Example (daemon + prewarm)

```js
import { startVoiceDaemon, queryVoiceDaemon, createPrewarmController, allocateTurnBudget } from 'agent-cli-kit/voice-daemon';

const daemon = await startVoiceDaemon({
  upstream: (key, { signal }) => fetchPayload(key, { signal }),
  deadlineMs: 250, freshSec: 60, maxStaleSec: 3600,
});
const prewarm = createPrewarmController({ daemon, keys: ['work-orders list'], intervalMs: 45_000 });
prewarm.start();

const brief = await queryVoiceDaemon({ port: daemon.port, token: daemon.token, key: 'work-orders list' });
// { ok:true, contract:'agent-cli-kit/voice/brief/v1', headline:'work-orders list: 25 items', stale:false, ageSec:0, ... }

allocateTurnBudget({ totalMs: 1000, cliMs: 1, rttMs: 40, llmMs: 350, ttsMs: 180 });
// { sumMs:571, remainingMs:429, slaMet:true, exceededStage:null, recommendedCliBudgetMs:430, cliCanFix:false, ... }

prewarm.stop();
await daemon.close();
```

`describeVoiceProfile()` exposes these contracts under `daemon`, `prewarm`, and
`turn_budget` (additive; existing fields are unchanged).

## Read-Result Integration (opt-in flags on `agent-cli-kit/read-result/v3`)

| Flag | Behavior |
|---|---|
| `--voice` | Emit one `agent-cli-kit/voice/brief/v1` JSON line instead of read-result JSON. Implies `--budget-ms 500`. Cannot be combined with `--format ndjson`. Still validates the full read-result payload contract first. 202 job handles become a brief with `status:"accepted"`. |
| `--budget-ms <n>` | Hard deadline `1..60000` ms for the whole invocation (local prep time is subtracted; `--fresh` retry is included). On expiry the upstream request is aborted: with a usable snapshot, exit `0` with `stale:true, ageSec, refreshRecommended:true, reason:"deadline_exceeded"`; otherwise exit `75` `DEADLINE_EXCEEDED` (`reason:"deadline_exceeded", budget_ms, elapsed_ms, snapshot_state, snapshot_reason?`). |
| `--snapshot-file <path>` | On success writes a bounded (`256 KiB`) 0600 atomic snapshot of the raw payload keyed to the exact request URL (`snapshotWritten:true|false` in JSON mode; `snapshotWritten:false` in a brief only when the write failed). On deadline expiry the snapshot is used only if its `request` exactly matches the current request URL — a snapshot for another query is never substituted (`snapshot_reason:"request_mismatch"`). |
| `--max-stale-sec <n>` | Requires `--snapshot-file`. Snapshots older than `n` seconds are `expired` (default `3600`, max `604800`) and are never returned as fallback. |
| `--voice-max-bytes <n>` | Requires `--voice`. Brief byte cap `256..4096` (default `512`). |
| `--preflight-only` | Validates the command/flags locally and prints `{ok:true, preflight:true, contract:"agent-cli-kit/voice/preflight/v1", network_calls:0, command, options}`. Zero network calls; invalid args still exit `64`. |
| `--prefer-snapshot` | **v0.7.0, opt-in; requires `--snapshot-file`.** When a usable snapshot exists for the exact request URL (`fresh`, or `stale` within `--max-stale-sec`), return it immediately with **0 upstream calls**: `stale: true|false`, `ageSec`, `snapshotUsed: true`, and when stale `refreshRecommended: true`, `reason: "snapshot_preferred"` (JSON metadata and brief; briefs add `snapshotUsed: true`). Missing, expired, mismatched, or option-incompatible snapshots fall through to the upstream call under `--budget-ms` (or the `--voice` default 500 ms). |

`describeReadCli(resources)` adds `voice.profile` (`describeVoiceProfile()`),
`voice.index` (`buildReadCommandIndex(resources)`), and the new option
descriptions. With none of these flags, output is byte-identical to v0.5.0.

### Usage sketch (voice agent)

```bash
# 1) Discover once locally (0 RTT) and cache the compact index in the agent.
node bin/agent-cli-kit.mjs schema --compact

# 2) Validate arguments locally before any call (0 network, 0 quota).
#    (use validateCommandArgs() from agent-cli-kit/voice)

# 3) Warm the snapshot from a normal turn, then use the fast path in voice turns.
#    Recommended voice budget is 250 ms (Node startup adds ~50 ms before the timer).
my-read-cli work-orders list --fields id,status --snapshot-file ~/.cache/wo.json
my-read-cli work-orders list --fields id,status --voice --budget-ms 250 --snapshot-file ~/.cache/wo.json

# 4) Instant reply: answer from the warm snapshot immediately with 0 upstream calls.
my-read-cli work-orders list --fields id,status --voice --prefer-snapshot --snapshot-file ~/.cache/wo.json
```

If the upstream answers within the budget the brief is fresh (`stale:false`). If it
does not, the CLI answers from the snapshot at the budget (~50 ms + budget in
wall-clock) with `stale:true`, `ageSec`, and `refreshRecommended:true`, and the
agent can say "cached, N seconds old" and refresh on a later turn. With
`--prefer-snapshot` a fresh or non-expired stale snapshot is returned immediately
with `snapshotUsed:true` and 0 upstream calls; `refreshRecommended:true` marks
stale data. Keep the snapshot warm (refresh every ≤ 45 s) and put the upstream
refresh on a later turn, not inside the voice reply.

## Audit control `C36` (medium, `api`)

A code file containing `fetch(` with no `AbortSignal` / `AbortController` /
`signal:` bound anywhere in the file is flagged: a hung upstream can stall a
real-time caller past any latency budget. `examples/good-service` passes
(`signal: AbortSignal.timeout(5000)`), `examples/bad-service` triggers `C36`, and
parity enforces 36 controls.

## Offline synthetic benchmark (`scripts/bench-voice-latency.mjs`)

No external network. The slow upstream is a **local loopback HTTP server with a
synthetic 2,500 ms response delay**; payloads are fixed synthetic 25-row pages.
Times are real local measurements unless marked synthetic.

| Scenario | Metric | Baseline | v0.6.0 opt-in | Change |
|---|---|---|---|---|
| Discovery (20 varied queries) | Exact-match resolver hits | 11/20 (55%) | 20/20 (100%, 21.9 µs/query) | +45 pp, 0 RTT |
| Near-miss queries (7) | Correct suggestion | n/a | 7/7 (100%) | — |
| Trial-and-error vs local | Round trips | 2 (synthetic 240 ms) | 0 (0.035 ms local) | 2 → 0 |
| Compact kit index | Bytes | 6,700 (pretty `schema`) | 2,816 (`schema --compact`) | −58.0% |
| Read CLI index (1 resource) | Bytes | 3,151 (iter-1 build) | 1,975 | −37.3% |
| Validation | Per call | network 400 + retry | 12.8 µs valid / 29.2 µs invalid | 0 quota |
| Slow upstream (2,500 ms synthetic) | Time to answer | 2,503.6 ms | 501.8 ms (`--budget-ms 500` + stale snapshot) | −80.0% |
| Hard deadline, no snapshot | Exit | — | 75 at 501.4 ms (`DEADLINE_EXCEEDED`) | bounded |
| 25-row page payload | Bytes | 3,401 (v1 JSON) | 344 (`--voice`) | −89.9% |
| Brief parse (local) | Median | 0.0075 ms (v1) | 0.0010 ms | −86.7% |
| Local targets (`< 5 ms`) | Snapshot read / brief format | — | 0.044 ms / 0.0102 ms | met |

### Iterative improvement log (measured)

| Round | Finding (measurement / defect) | Fix | Before → After |
|---|---|---|---|
| 1 | Initial implementation; read index for 1 resource was 3,151 B because 10 flag specs repeated per command | Hoisted identical specs into shared `flag_specs`; stopped auto-adding spec flags to commands with explicit lists; concise examples | 3,151 B → 1,975 B (−37.3%); kit index 2,930 B → 2,816 B |
| 1 | `timer.unref()` in `runWithBudget` let Node exit with an unsettled promise when the hung task held no handles | Keep the deadline timer ref'd; always `clearTimeout` in `finally` | hang now always returns at the budget |
| 1 | Snapshot with `maxStaleSec < freshSec` reported `fresh` instead of `expired`; unknown flag value misreported as positional | Expiry checked first; consume unknown-flag value; check unknown flags before positionals | honest `expired`, correct `UNKNOWN_FLAG` |
| 2 | Near-miss queries returned no suggestion; budget clock ignored local prep; job-accepted/`--empty-reason`/snapshot write failure invisible in voice mode | Candidate fallback from shared tokens; deadline subtracts prep time; briefs for `accepted`, propagate `reason`, expose `snapshotWritten:false` | suggestions 4/6 → 7/7 after round 3; deadline covers whole invocation |
| 3 | Typo/prefix near misses (`key verification`, `scafold directory`) still missed | Edit-distance-1 and 4-char common-prefix token similarity in fallback candidates | near-miss suggestions 66.7% → 100% (7/7) |

### v0.7.0 mock E2E measurements (N=15, slow 2,500 ms loopback upstream, wall-clock incl. Node startup)

| Mode | p50 | p95 | p99 | max | stale | upstream hits |
|---|---|---|---|---|---|---|
| `--prefer-snapshot` fresh snapshot | 37.7 ms | 39.6 ms | 40.1 ms | 40.3 ms | 0% (`stale:false`) | 0 |
| `--prefer-snapshot` stale snapshot (120 s) | 37.7 ms | 39.3 ms | 40.2 ms | 40.5 ms | 100% (`refreshRecommended`) | 0 |
| `--budget-ms 250` warm stale snapshot | 289.0 ms | 292.6 ms | 293.7 ms | 294.0 ms | 100% (`reason: deadline_exceeded`) | 15 (aborted) |
| `--budget-ms 250` budget sweep (3.2) | 289.3 ms | 294.1 ms | 296.4 ms | 297.0 ms | 100% | 15 (aborted) |
| `--budget-ms 500` budget sweep (3.2) | 540.5 ms | 543.5 ms | 543.7 ms | 543.8 ms | 100% | 15 (aborted) |

With the labelled synthetic fast-profile external stages (RTT 40 + LLM 350 + TTS
180 = 570 ms), `--budget-ms 250` totals 864.2 ms p95 (< 1000 ms) and
`--prefer-snapshot` totals 609.8 ms p95; `--budget-ms 500` totals 1,113.6 ms p95
(honest FAIL > 1000 ms). Empty cells are not applicable.

## Honest scope limits

- **End-to-end 1 s is not guaranteed (see the stage table).** The CLI bounds
  only its own work: local validation, the `--budget-ms` deadline, the snapshot
  fallback, the `--prefer-snapshot` instant reply, and the resident daemon's
  local RAM cache / loopback IPC. External network/DB RTT, LLM inference, and
  TTS synthesis are outside CLI control. Node process startup (~50 ms) happens
  before the CLI deadline timer, so wall-clock is `~50 ms + --budget-ms`; a very
  small `--budget-ms` can expire before a remote answer arrives even when the
  service is healthy. The daemon removes process startup from the *query* path
  (warm RAM hit p95 ≤ 5 ms target, measured 0.51 / 0.34 ms), but not from the
  upstream measurement or the external stages.
- **Daemon scope:** the daemon is loopback-only (`127.0.0.1:0`), not a shared
  cache across hosts or processes, and its RAM cache is bounded and lost on exit.
  The session token travels in `X-Daemon-Token` on loopback: protect the port and
  token from other local users as you would any local IPC credential (on
  multi-user hosts, OS-level loopback isolation is the deployment's
  responsibility; the daemon is an optional add-on, not a sandbox boundary).
  `POST /shutdown` and idle timeout end the daemon; it does not persist state.
  `createPrewarmController` defaults to a 45 s interval and skips overlapping
  passes; callers must stop it on shutdown (timers are `unref()`ed).
- **Turn budget inputs are caller estimates:** `allocateTurnBudget()` is arithmetic
  over the values the caller supplies; it does not measure LLM or TTS latency.
  It reports `slaMet:false` and `cliCanFix:false` when `rttMs + llmMs + ttsMs >=
  totalMs` instead of implying the CLI can fix an external overrun.
- `--prefer-snapshot` is a CLI-layer instant reply only: it returns a local
  snapshot with 0 upstream calls. External network/DB, LLM, and TTS stages are
  still outside the CLI's control. A snapshot older than `--max-stale-sec` is
  `expired` and ignored; a snapshot for another request URL is never used.
- With `--prefer-snapshot` and `--voice`, a brief that must stay ≤ 512 bytes may
  drop low-priority metrics or optional fields (`truncated: true` marks any
  cut).
- Snapshots are a single local file per `--snapshot-file` path (not a shared
  cache); they are keyed to the exact request URL, so changing any query
  parameter misses the fallback. Snapshot writes are non-fatal best-effort.
- The fallback payload is the last successful raw response for that request; it
  is re-serialized through the normal read-result contract (and rejected if it
  no longer fits, e.g. after option changes).
- `resolveCommandAlias` and `validateCommandArgs` are lexical heuristics. They
  shorten discovery, not a substitute for the server-side `parse()` gate, which
  remains authoritative.
- `C36` is a lexical heuristic over source text (any `AbortSignal` /
  `AbortController` / `signal:` token in the file clears it) and does not prove a
  runtime timeout exists.
- Voice briefs are English-labelled data fields; TTS wording and the spoken
  language remain the agent's responsibility.


## v0.10.0 dated briefs

For a read-result invocation with explicit date bounds or `--fresh`, the
[date-basis contract](read-result.md#date-basis-across-snapshot-and-voice-v0100)
keeps source date coverage and substitution distinct from snapshot age.
Earlier and cached results say so in the text. Unknown/not-loaded date coverage
withholds metrics; a small byte cap cannot erase mandatory date evidence.
This does not change the v0.9.0 strict quantity adapter or establish real-call
latency.
