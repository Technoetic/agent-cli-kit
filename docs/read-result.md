# Read-Result Contract (`v1` → `v3`) and Read Optimization Helpers

`lib/read-result.mjs` is the bounded, read-only result contract used by generated agent CLIs. A generated CLI sends only `GET` requests (`redirect: 'error'`), enforces a 1 MiB response/output cap, never follows redirects, and never fabricates a local cursor or auto-paginates.

- **v1 (default):** unchanged since v0.2.0. Invocations without any v2/v3 flag emit byte-identical v1 output.
- **v2 (v0.4.0, opt-in):** freshness gate, partial-source status, provenance/cache, generation, 202 job handles, classified RFC 9457 failures.
- **v3 (v0.5.0, opt-in):** read-optimization metadata — compaction, page-size clamp, server-side filter/sort tokens, empty-result reasons, latest-loaded-date fallback (`--fresh`), telemetry, and ETag/304 conditional cache.

`<resource> schema` / `--help` returns the machine-readable contract, including `v3.contract` and `v3.opt_in_options`.

## v1 options

| Option | Meaning |
|---|---|
| `--format json\|ndjson` | One JSON document or item lines + terminal meta line |
| `--fields a,b,...` | Project list rows / `get` data onto `READ_FIELDS` (`id`, `site_code`, `part_no`, `status`, `good_qty`, `updated_at_utc`) |
| `--page-size <1..100>` | Strict page size validation (default `25`); `101` is a usage error (exit 64) |
| `--cursor <opaque>` | Opaque list continuation returned by `next_cursor` |

## v2 options (v0.4.0)

| Option | Meaning |
|---|---|
| `--freshness <snapshot.json>` | Attach `meta.freshness` from an offline status/freshness snapshot |
| `--max-age-hours <n>` | With `--freshness`, fail closed (exit 75 `FRESHNESS_EXCEEDED`) before any upstream call |
| `--partial-status` / `--allow-partial` | `meta.status` (`complete\|partial`) and `meta.sources[]`; partial fails closed (exit 69) unless allowed |
| `--provenance` | Preserve allowlisted provenance fields and cache headers |
| `--generation <id>` | Echo a reproducible generation id in `meta.generation` |
| `--job <id>` | One-shot explicit job lookup; never polls or retries |

## v3 options (v0.5.0, all opt-in)

Any of these flags switches the response to `contract: "agent-cli-kit/read-result/v3"`. Meta fields are added **only** for the flags supplied, and default/v2 output stays unchanged.

| Option | Meta added | Behavior |
|---|---|---|
| `--summary` | — | Drop empty strings, whitespace-only strings, and placeholder strings (`-`, `—`, `–`, `N/A`, `n/a`, `NA` by default) from each row / `data` object |
| `--no-detail` | — | Omit nested detail keys `instructions`, `details`, `detail`, `rows`, `raw` from rows / `data` |
| `--size <n>` | — | List page size clamped to `1..100` (`500` → `100`). `--page-size` keeps strict validation; using both is a usage error (exit 64) |
| `--view <token>` | — | Forward validated `view` (`/^[a-z][a-z0-9_-]{0,31}$/`) |
| `--sort <field>` | — | Forward validated `sort` (`/^-?[A-Za-z][A-Za-z0-9_]{0,31}$/`, `-field` descending) |
| `--scope <token>` | — | Forward validated `scope`; `scope=all` relies on `truncated: true` when the server caps the result |
| `--from <YYYY-MM-DD>` / `--to <YYYY-MM-DD>` | — | Forward an inclusive date range (`from <= to`); list only |
| `--empty-reason` | `reason`, `latestLoadedDate`, `latestLoadedAt`, `requestedRange` | On empty list results classify the empty result |
| `--fresh` | `asOf`, `requestedRange`, `effectiveRange`, `substituted`, `latestLoadedDate`, `latestLoadedAt` | If a requested range is not loaded yet, re-request **once** at the latest loaded date and always expose the actual `asOf` |
| `--telemetry` | `latencyMs`, `rowsScanned`, `calls` | Request-start to response-ready latency (via `nowFn`), rows scanned (`payload.rowsScanned` or returned rows), actual upstream calls |
| `--cache-file <path>` | `etag`, optional `notModified: true` | ETag/`If-None-Match` conditional cache file (mode `0600`); `304` reuses the cached payload |
| `--rank-first-chunk` (v0.13.0) | `rankFirstChunk: { applied: true, query, order }` | **List only.** Rank items by relevance (query tokens from `--view`/`--sort`/`--scope`), recency (timestamp fields) and rarity, putting the most valuable rows first. Page size and pagination cursors are unchanged; default off, and output without the flag is byte-identical to v0.12.2 |

`--job` cannot be combined with v3 query/cache flags. `--size`, `--view`, `--sort`, `--scope`, `--from`, `--to`, `--empty-reason`, and `--fresh` are list-only. `--summary`, `--no-detail`, `--telemetry` work on `list`, `get`, and `summary`.

### Empty-result reasons (`--empty-reason`)

When a list response has `items: []`, the CLI compares `requestedRange.to` (CLI `--from`/`--to` or the payload's `requestedRange` / `requested_range`) with the latest loaded date extracted from `latestLoadedDate`, `latestLoadedAt`, `loadedAt`, or `asOf`:

| `reason` | Condition |
|---|---|
| `not_loaded_yet` | A latest loaded date exists and the requested upper bound is later than it |
| `no_match` | The requested upper bound is covered by the reported load date (or no upper bound was requested) and there are no rows |
| `load_status_unknown` | A requested upper bound exists but the service reports no valid load date |

`latestLoadedDate` is `YYYY-MM-DD`; `latestLoadedAt` is the bounded upstream timestamp (`null` when absent); `requestedRange` is `{from, to}` (`null` for each missing bound). Non-empty results do not carry `reason`.

### Latest-loaded-date fallback (`--fresh`)

`resolveFreshBasis({ requestedRange, latestLoadedDate, latestLoadedAt })` returns:

- `substituted: true` when `requestedRange.to > latestLoadedDate`, with `effectiveRange.to = latestLoadedDate` and `asOf = latestLoadedDate`. If `requestedRange.from > latestLoadedDate`, `effectiveRange.from` also becomes `latestLoadedDate` (single latest-loaded day).
- `substituted: false` otherwise, with `asOf = latestLoadedDate ?? null`.

With `--fresh` and CLI `--from`/`--to`:

1. First request uses the requested range.
2. If the result is empty list rows **and** `resolveFreshBasis` substitutes, the CLI sends **one** follow-up request with the effective range (`to`, and `from` when present). No further retries happen.
3. The successful output always contains `asOf`, `requestedRange` (original), `effectiveRange`, `substituted`, `latestLoadedDate`, `latestLoadedAt` and `dateCoverage`. If the retry supplies a different loaded date, that reported date wins while the effective query range stays unchanged.

Whether to follow a `next_cursor` remains the caller's decision; the CLI still returns one page per call. A `--fresh` fallback costs 2 calls total and is reflected in `--telemetry` `calls` and in client call budgets.

### Telemetry and call budget

- `latencyMs`: non-negative milliseconds from request start to response ready (`nowFn`-based; inject a fake clock in tests).
- `rowsScanned`: `payload.rowsScanned` when it is a non-negative integer; otherwise the returned row count (`1` for `get`/`summary`).
- `calls`: actual upstream requests made by this invocation (`1` normally; `2` when `--fresh` substituted).

Call quotas count **one per call**, not per page or per row. `createCallBudget()` in `lib/overview.mjs` models a client-side sliding window; an `overview` call is 1 even when it summarizes many groups.

### ETag conditional cache (`--cache-file`)

- Cache file JSON: `{ "contract": "agent-cli-kit/etag-cache/v1", "entries": { "<full URL>": { "etag", "lastModified", "payload", "storedAt" } } }`, written atomically with mode `0600` on POSIX (best-effort on Windows), at most 16 entries, file cap 1 MiB, cached payload cap 512 KiB.
- Before the request, a valid cached ETag (RFC 9110 `"opaque"` or `W/"opaque"`, ≤ 256 bytes) is sent as `If-None-Match` (and `lastModified` as `If-Modified-Since`).
- `304 Not Modified`: the cached payload is serialized through the normal path with `notModified: true` and `etag`, exit code `0`. A `304` with no cached payload fails with `CACHE_ENTRY_MISSING` (exit 65) — it never yields an empty success.
- `200` with a valid `ETag` and payload ≤ 512 KiB replaces the entry for that URL.
- Unreadable/invalid cache files fail closed with exit `78` (`CACHE_FILE_UNREADABLE`, `CACHE_FILE_INVALID`, `CACHE_FILE_TOO_LARGE`, `CACHE_FILE_UNWRITABLE`).

## Voice-agent options (v0.6.0–v0.7.0, all opt-in, same v3 contract)

`--voice`, `--budget-ms`, `--snapshot-file`, `--max-stale-sec`,
`--voice-max-bytes`, `--preflight-only`, and `--prefer-snapshot` add a
low-latency fast path for real-time conversational agents (see
[docs/voice-agent.md](voice-agent.md) for the honest 1-second budget breakdown
and benchmark).

- `--voice`: emit one `agent-cli-kit/voice/brief/v1` line (default ≤ 512 bytes:
  `headline`, `text`, `metrics`, `status`, `asOf`, `stale`, `ageSec`, `truncated`)
  instead of read-result JSON; implies `--budget-ms 500`; conflicts with
  `--format ndjson`. The full read-result payload contract is still validated
  before the brief is built.
- `--budget-ms <n>` (`1..60000`): hard deadline for the whole invocation (local
  prep and a `--fresh` retry are included). The upstream request is aborted at
  the deadline. With a usable snapshot the CLI exits `0` with `stale: true`,
  `ageSec`, `refreshRecommended: true`, `reason: "deadline_exceeded"`;
  otherwise it exits `75` `DEADLINE_EXCEEDED` with `reason: "deadline_exceeded"`.
- `--snapshot-file <path>`: bounded (256 KiB) 0600 atomic snapshot of the last
  successful raw payload, keyed to the exact request URL. `snapshotWritten` is
  reported in JSON mode; a snapshot for a different request is never used.
- `--max-stale-sec <n>` (requires `--snapshot-file`): snapshots older than `n`
  seconds are `expired` and never returned (default `3600`, max `604800`).
- `--voice-max-bytes <n>` (requires `--voice`): brief byte cap `256..4096`.
- `--preflight-only`: validate locally and print `{preflight:true,
  network_calls:0, command, options}` with zero network calls.
- `--prefer-snapshot` (v0.7.0, requires `--snapshot-file`): when a snapshot for
  the exact request URL is usable (`fresh`, or `stale` within `--max-stale-sec`),
  return it immediately with **0 upstream calls** instead of waiting on the
  network. JSON metadata and the voice brief carry `stale: true|false`,
  `ageSec`, `snapshotUsed: true`, and — when stale — `refreshRecommended: true`
  and `reason: "snapshot_preferred"` (JSON also carries `snapshotState`).
  Missing, expired, mismatched (`request` differs), or option-incompatible
  snapshots fall through to the upstream call under `--budget-ms` (or the
  `--voice` default 500 ms); the budgeted call then behaves exactly as in
  v0.6.0. `--telemetry` reports `calls: 0` when the snapshot answered.

`describeReadCli()` adds `voice.profile` and `voice.index` (a compact read
command index). Default v1/v2/v3 output stays byte-identical when none of these
flags are passed.

## Compaction helpers (`lib/compact.mjs`, `agent-cli-kit/compact`)

| Export | Purpose |
|---|---|
| `COMPACT_LIMITS` | `{ minPageSize: 1, defaultPageSize: 50, maxPageSize: 100, maxFields: 100, maxNesting: 32 }` |
| `DEFAULT_PLACEHOLDERS` / `DEFAULT_DETAIL_KEYS` | Default dash/`N/A` placeholders and detail keys |
| `clampPageSize(requested, { defaultSize = 50, maxSize = 100, minSize = 1 })` | Non-integer/missing → default; integers clamped to `[min, max]` |
| `isPlaceholder(value, { placeholders, dropNull })` | Empty/whitespace/placeholder detection (`dropNull` off by default) |
| `compactRow(row, { fields, placeholders, dropNull, omitKeys, dropPlaceholders })` | New object only (non-mutating), optional field selection in given order |
| `compactResult(result, { fields, placeholders, dropNull, noDetail, detailKeys, omitKeys, dropPlaceholders })` | Compacts `items[]`, `groups[]`, or `data` while preserving all meta keys |
| `TOTALS_RULE` | `"totals aggregates all matching rows from the server; never sum page-level totals"` |
| `buildTwoStageIndex(entries, { summaryBytes = 140, maxBytes = 16384 })` (v0.13.0) | **Stage 1** of the progressive-disclosure loading contract: `{ schema: "agent-cli-kit/two-stage-index/v1", stage: 1, count, total, truncated, summary_bytes, detail_via, entries: [{ name, summary }], bytes }`. Each summary is one line and at most `summaryBytes` UTF-8 bytes; entries stop once the serialized index would exceed `maxBytes`. **Stage 2** (full schema/`--help`) is loaded on demand through the existing `schema <command>` / `--help` paths — the index itself never carries full schemas |
| `rankFirstChunk(rows, { query, weights = { relevance: 0.5, recency: 0.3, rarity: 0.2 }, maxBytes })` (v0.13.0) | Pure, deterministic first-chunk selection: score = weighted relevance (query-token overlap), recency (normalized timestamp), rarity (inverse document frequency); ties keep input order; greedy 0/1-knapsack fill under `maxBytes` (oversized rows are omitted, others still selected). Returns `{ rows, indices, scores, bytes, total, omitted, truncated, max_bytes }`. Agents almost never request a second chunk, so the first page should carry the highest-value rows |

### Progressive disclosure trade-off (v0.13.0)

Loading every skill/command eagerly failed all rollouts in the cited report (N=100) due to prompt overflow; two-stage loading cut tokens by up to **81.7%** and improved retrieval, at the cost of **~15% higher response latency (1.75 s → 2.01 s)**. Use `buildTwoStageIndex()` when the library or read CLI has many resources/flags; the one-page index (`buildReadCommandIndex`, 2,034 bytes for one resource) stays the default for small CLIs, and detail is always one extra `schema`/`--help` call away.

## Overview contract and consistency (`lib/overview.mjs`, `agent-cli-kit/overview`)

`buildOverviewResult()` produces `contract: "agent-cli-kit/overview/v1"`:

```json
{
  "contract": "agent-cli-kit/overview/v1",
  "ok": true,
  "asOf": "2026-12-26",
  "loadedAt": "2026-12-26T21:25:05Z",
  "requestedRange": { "from": "2026-12-20", "to": "2026-12-26" },
  "groups": [{ "group": "DEMO-001", "totals": { "count": 19, "remaining": 7 }, "flags": ["low_stock"] }],
  "topItems": [{ "entity": "DEMO-001", "item": "DEMO-001-01", "remaining": 10 }],
  "alerts": [{ "code": "LOW_STOCK", "entity": "DEMO-001", "value": 7 }],
  "truncated": false,
  "totals": { "groups": 1, "count": 19, "remaining": 7 },
  "callCount": 1
}
```

- Limits: `groups` ≤ 100, `topItems` ≤ `clampTop(top)` (default 10, max 100), `alerts` ≤ 200; any cut sets `truncated: true`.
- `totals` is passed through and validated as finite numbers only. It is never derived from `groups`/`topItems` and never from page-level sums.
- `verifyTotalsConsistency({ overview, individual, groupKey = 'group' })` compares every group's `totals` with the corresponding individual query result and returns `{ ok, checked, rule, mismatches[] }`. Missing/extra groups and any differing metric are mismatches, so an overview built from page-level sums fails.
- `buildServerQueryParams({ view, sort, scope, all })` validates forwardable filter/sort tokens; `all: true` maps to `scope: 'all'` and conflicts with any other scope.
- `createCallBudget({ limit, windowSec = 60, nowFn })` returns `{ charge(calls = 1), status(), reset() }`. `charge` never sleeps or retries; when the window is full it returns `{ ok: false, retryAfterSec }`.

## Transport additions (`lib/transport.mjs`)

- `DEFAULT_USER_AGENT` (`agent-cli-kit-read-cli/1.0 (+https://github.com/Technoetic/cli-kit)`) and `validateUserAgent(value)`.
- `buildSafeFetchOptions({ method, headers, signal, userAgent })`: adds `User-Agent` only when `userAgent` is supplied and no case-insensitive `User-Agent` header is already present. This avoids WAF/CDN rules that reject a library's default UA (403/1010); no site-specific logic.
- `parseEtagHeader(headers)`, `buildConditionalHeaders({ etag, lastModified })`, `createEtagCache({ maxEntries = 64 })` for in-memory conditional requests.

## Exit codes

No new exit codes. v3 keeps the `sysexits` contract: `0` success (including 304 cache hits), `64` usage, `65` data/response errors (`CACHE_ENTRY_MISSING`, `RESULT_TOO_LARGE`, invalid page metadata), `69` unavailable, `75` transient/rate-limit/freshness, `77` auth, `78` configuration (`CACHE_FILE_*`, `INVALID_PROXY_ORIGIN`), `1` internal.

## Honest scope limits

- The CLI still returns at most one page per call and never auto-follows cursors; callers must respect `truncated`/`next_cursor` and call budgets.
- `overview` server endpoints and server-side `view`/`sort`/`scope` implementations are deployment responsibilities; the kit supplies the contract, validation, and consistency verification only.
- `--fresh` works only when the upstream returns a loaded-date field and the caller passes `--from`/`--to`; it re-requests at most once.
- `--cache-file` is a single-file local cache with bounded entries; it is not a shared HTTP cache (`RFC 9111` shared `stale-while-revalidate` remains roadmap). `--snapshot-file` adds a single-file local stale-while-revalidate fallback for `--budget-ms`; it is keyed to the exact request URL and is non-fatal on write failure.
- End-to-end 1 second latency is not guaranteed: `--budget-ms` bounds only the CLI's own wait and aborts the upstream at the deadline; upstream network/DB, LLM, and TTS remain outside CLI control. See [docs/voice-agent.md](voice-agent.md).
- `--summary`/`--no-detail` transform only the documented keys; they do not scrub untrusted text (use `lib/scrubber.mjs` / `scrub` for Spotlighting).


### Date basis across snapshot and voice (v0.10.0)

For explicit date bounds or `--fresh`, the CLI also reports
`dateCoverage: "reported_loaded" | "not_loaded_yet" | "unknown"`, based on the
service-reported latest loaded day and the effective query upper bound. This
is not proof of full dataset completeness or hour-level freshness.
`asOf` is the reported loaded day, never a date invented from the request.
The effective range is the actual query sent. A substituted query remains
explicitly substituted even when its snapshot age is zero.

Dated snapshots add a local `readBasis` witness separate from the raw payload.
Both deadline fallback and `--prefer-snapshot` restore the same date basis to
JSON and the terminal NDJSON meta row. A snapshot with missing/mismatched date
basis, inconsistent range, incompatible `--fresh` mode, or future timestamp
cannot satisfy the query. Refresh old dated snapshots by making an upstream
read. An empty result may report `emptyReason` separately from snapshot
transport `reason`. Non-dated legacy snapshots remain compatible. Local
snapshots are not cryptographically authenticated; use separate files per
authorized trust domain and validate authoritative scope and freshness.

Dated voice briefs include `dateBasis` (requested/effective ranges,
substitution and coverage) and `asOf`; their text identifies earlier and
cached data. Unknown or not-loaded coverage produces a nonnumeric
`unconfirmed` or `not_loaded_yet` status and no metrics. The byte cap may omit
a summary, not the date basis. If evidence cannot fit, exit 65
(`VOICE_DATE_BASIS_TOO_LARGE`); no numeric answer is emitted. The strict
v0.9.0 quantity projection is independent and remains the recommended way
to speak an exact quantity. A row count is not a quantity.
