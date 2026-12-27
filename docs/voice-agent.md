# Voice-Agent Low-Latency Contract (`agent-cli-kit/voice/v1`)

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

The full 16-command kit index is 2,816 bytes (58.0% smaller than the pretty
`schema` output, 6,700 bytes). A one-resource read CLI index
(`buildReadCommandIndex(['work-orders'])`) is 1,975 bytes and covers `list`,
`get` (1 positional), `summary`, and `schema`.

### Voice brief example

```json
{"ok":true,"contract":"agent-cli-kit/voice/brief/v1","headline":"work-orders list: 25 items","text":"work-orders list: 25 items","metrics":[{"name":"status","value":"ready"},{"name":"count","value":25},{"name":"good_qty","value":10},{"name":"part_no","value":"PART-01"}],"status":"ok","asOf":null,"stale":false,"ageSec":0,"truncated":false}
```

`status` is one of `ok`, `empty`, `partial`, `stale`, `timeout`, `error`,
`accepted` (202 job handle). Stale briefs add `reason:"deadline_exceeded"` and
`refreshRecommended:true`; the `text` field appends `(cached, N sec old)`.
Failure briefs keep the original `sysexits` exit code and carry `reason`
(e.g. `DEADLINE_EXCEEDED`, `HTTP_404`, `USAGE_ERROR`).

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

- End-to-end 1 s is not guaranteed (see the stage table). The CLI bounds only
  its own work: local validation, the `--budget-ms` deadline, the snapshot
  fallback, and the `--prefer-snapshot` instant reply. Node process startup
  (~50 ms) happens before the CLI deadline timer, so wall-clock is
  `~50 ms + --budget-ms`; a very small `--budget-ms` can expire before a remote
  answer arrives even when the service is healthy.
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
