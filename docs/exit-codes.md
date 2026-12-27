# CLI Exit Code & RFC 9457 Error Contract

AI agents branch retry decisions deterministically on the shell exit code (`$?` on POSIX, `$LASTEXITCODE` in PowerShell) and inspect structured details in the RFC 9457 `application/problem+json` payload written to `stdout`.

## Exit Code Mapping (`sysexits`-Aligned, 0..125)

| Exit Code | Constant | Corresponding HTTP | `retryable` | Agent Behavior |
|---|---|---|---|---|
| `0` | `OK` | `200` | `false` | Parse UTF-8 JSON `stdout`; inspect `truncated` and `next_cursor` before aggregating |
| `64` | `USAGE` | Local validation | `false` | Unknown flag, extra positional arg, forbidden `--api-key`/`--token`, unsafe ID chars → inspect `schema` and correct command |
| `65` | `DATAERR` | `400` / `404` / `413` / `422` | `false` | Disallowed field, tampered/expired cursor, invalid key checksum, oversized response → narrow filters or apply `fix` |
| `69` | `UNAVAILABLE` | `503` (sustained) / TLS error | Conditional | Remote service unavailable or TLS verification failed → escalate |
| `75` | `TEMPFAIL` | `408` / `429` / `502` / `503` / `504` | `true` | Honor `retry_after_sec` / `Retry-After` and retry at most twice with jitter |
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

## Audit evidence gate

With `audit --fail-on-finding --fail-on-incomplete`, observed findings return 65; incomplete evidence returns 75; complete scope without findings returns 0. Audit reports (rather than RFC 9457 problem details) remain available on stdout. The default report-only command never certifies runtime compliance.
