# CLI Exit Code & RFC 9457 Error Contract

AI agents branch retry decisions deterministically on the shell exit code (`$?` on POSIX, `$LASTEXITCODE` in PowerShell) and inspect structured details in the RFC 9457 `application/problem+json` payload written to `stdout`.

## Exit Code Mapping (`sysexits`-Aligned, 0..125)

| Exit Code | Constant | Corresponding HTTP | `retryable` | Agent Behavior |
|---|---|---|---|---|
| `0` | `OK` | `200` | `false` | Parse UTF-8 JSON `stdout`; inspect `truncated` and `next_cursor` before aggregating |
| `64` | `USAGE` | Local validation | `false` | Unknown flag, extra positional arg, forbidden `--api-key`/`--token`, unsafe ID chars → inspect `schema` and correct command |
| `65` | `DATAERR` | `400` / `404` / `410` / `413` / `416` / `422` | `false` | Disallowed field, tampered/expired cursor, stale build/range, invalid key checksum, oversized response → narrow filters or apply `fix` |
| `69` | `UNAVAILABLE` | `503` (sustained) / TLS error | Conditional | Remote service unavailable or TLS verification failed → escalate |
| `75` | `TEMPFAIL` | `408` / `429` / `502` / `503` / `504` / `529` | `true` | Honor `retry_after_sec` / `Retry-After` and retry at most twice with jitter |
| `77` | `NOPERM` | `401` / `403` / `405` | `false` | Uniform auth failure, scope denial, or mutating method blocked → stop immediately, never retry |
| `78` | `CONFIG` | Local preflight | `false` | Missing credential, keyring/DPAPI unavailable, blocked plaintext `http://`, proxy unreachable → run `doctor` |
| `1` | `INTERNAL` | `500` / unclassified | `false` | Record `request_id` and report failure |

## RFC 9457 Envelope Shape

```json
{
  "ok": false,
  "type": "https://agent-cli-kit.dev/problems/forbidden-api-key-flag",
  "title": "Passing secrets on CLI command line is forbidden",
  "status": 400,
  "detail": "Flag \"--api-key\" exposes credentials via OS process tables (/proc, WMI, ps) and shell history.",
  "error_code": "FORBIDDEN_API_KEY_FLAG",
  "retryable": false,
  "exit_code": 64
}
```

## Read-result v2 failure classes (opt-in)

When a generated read CLI is invoked with a v2 flag (`--freshness`, `--partial-status`, `--provenance`, `--generation`, `--job`, `--max-age-hours`), problem details add `failure_class` and preserve upstream evidence without forwarding raw body text:

| `failure_class` | HTTP | Exit | Preserved fields |
|---|---|---|---|
| `absent` | `404` | `65` | `searched[]`, `means` |
| `unavailable` | `503` (no `Retry-After`) | `75` | `layer`, `upstream`, `reason`, `searched[]` |
| `busy` | `503` + `Retry-After` | `75` | `retry_after_sec`, `layer`, `upstream`, `reason` |
| `quota_exceeded` | `429` | `75` | `bucket`, `kind`, `period`, `resets_at`, `remaining`, `quota_limit`, `request_id` |
| `bad_parameter` | `400` | `65` | `parameter`, `got` |
| `unauthorized` / `forbidden` | `401` / `403` | `77` | `auth.scheme`, `auth.resource_metadata` (RFC 9728, HTTPS + host allowlist) |

`--freshness ... --max-age-hours` returns `FRESHNESS_EXCEEDED` (exit `75`) before any upstream data is emitted. `--partial-status` returns `PARTIAL_UPSTREAM_FAILURE` or `ALL_SOURCES_FAILED` (exit `69`) instead of `200 []`; `--allow-partial` accepts partial data with explicit `status`/`sources` metadata.

## Read-result v3 notes (opt-in)

v3 flags (`--summary`, `--no-detail`, `--size`, `--view`/`--sort`/`--scope`, `--from`/`--to`, `--empty-reason`, `--fresh`, `--telemetry`, `--cache-file`) keep the same exit codes. Successful `200` responses and `304 Not Modified` cache hits exit `0` with `contract: "agent-cli-kit/read-result/v3"` metadata. A `304` without a cached payload exits `65` (`CACHE_ENTRY_MISSING`); unreadable, invalid, oversized, or unwritable `--cache-file` paths exit `78` (`CACHE_FILE_*`). Bad flag values, `--size` with `--page-size`, `from > to`, or v3 query flags on `get`/`summary`/`--job` exit `64`. See [`docs/read-result.md`](read-result.md).

### Voice-agent flags (v0.6.0, opt-in, same v3 contract)

| Situation | Exit | Payload |
|---|---|---|
| `--budget-ms` deadline exceeded, usable `--snapshot-file` payload (fresh or stale within `--max-stale-sec`) | `0` | Normal v3 result (or `--voice` brief) with `stale: true`, `ageSec`, `refreshRecommended: true`, `reason: "deadline_exceeded"` |
| `--budget-ms` deadline exceeded, no usable/expired/mismatched snapshot | `75` | RFC 9457 `DEADLINE_EXCEEDED` (`reason: "deadline_exceeded"`, `budget_ms`, `elapsed_ms`, `snapshot_state`, `snapshot_reason?`) or a brief with `status: "timeout"` |
| `--voice` runtime/HTTP/usage failure | same as JSON mode (`64`/`65`/`69`/`75`/`77`/`78`) | Brief with `ok: false`, `status: "timeout"` or `"error"`, `reason: <error_code>` |
| `--preflight-only` valid command | `0` | `{ok:true, preflight:true, network_calls:0, command, options}` (no network call) |
| Bad `--budget-ms`/`--voice-max-bytes`/`--max-stale-sec` value, `--max-stale-sec` without `--snapshot-file`, `--voice-max-bytes` without `--voice`, `--voice --format ndjson` | `64` | `USAGE_ERROR` |

Snapshot write failures are non-fatal (`snapshotWritten: false`); snapshot read problems degrade to `missing` and never substitute another request's data. See [`docs/voice-agent.md`](voice-agent.md).

## Audit evidence gate

With `audit --fail-on-finding --fail-on-incomplete`, observed findings return 65; incomplete evidence returns 75; complete scope without findings returns 0. The static audit now covers 36 controls (`C01`–`C36`). Audit reports (rather than RFC 9457 problem details) remain available on stdout. The default report-only command never certifies runtime compliance.
