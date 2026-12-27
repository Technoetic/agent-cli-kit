# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `0.7.x` | Yes |
| `0.6.x` | Yes |
| `0.5.x` | Yes |

## Reporting a Vulnerability

Please report security vulnerabilities privately via GitHub Security Advisories for `Technoetic/agent-cli-kit`:
https://github.com/Technoetic/agent-cli-kit/security/advisories/new

Do **not** open a public GitHub issue for suspected vulnerabilities in key generation, checksum verification, HMAC verification, cursor signing, credential-injecting proxy isolation, or static audit bypasses.

## Scope & Honest Security Boundaries

- **Key checksum (`CRC32`)** is an offline typo/transposition filter and secret-scanner false-positive guard, **never** a cryptographic MAC. Authentication always requires server-side peppered `HMAC-SHA256` with `crypto.timingSafeEqual`.
- **Static auditor (`agent-cli-kit audit`)** inspects JavaScript/TypeScript/SQL/config source text against 36 defined controls (`C01`–`C36`). Unmeasured controls and incomplete scan coverage are reported separately; absence of findings does not replace runtime penetration testing, live database privilege tests, or ingress header verification.
- **Managed PostgreSQL Track A (`PGC_USERSET` session options)** relies on application integrity when `CREATE ROLE` is unavailable on a managed DB plan; promote to Track B (`CREATE ROLE`, column-level `GRANT SELECT`, `FORCE ROW LEVEL SECURITY`) whenever dedicated or role-capable PostgreSQL is available.
- **No external runtime dependencies:** `agent-cli-kit` uses only Node.js built-in modules (`>=22.16.0`) and makes network requests only for the explicit remote-query/credential-proxy operations; audit itself is local. The proxy must run outside the agent sandbox with OS-enforced access boundaries. The credential is injected only at the authorized upstream; literal redaction is not a guarantee against arbitrary encoding or a malicious upstream. The opt-in `ssrfGuard` is a pre-connect DNS/literal check (no dial-address pinning on the fetch path, so DNS-rebinding TOCTOU remains), and `scrubUntrustedResponses` strips invisible Unicode only. `--cache-file` is a local bounded ETag cache (0600) and does not share data between hosts; `--fresh` re-requests at most once and never changes the read-only `GET` surface. `--snapshot-file` is a local bounded snapshot (256 KiB, 0600 where supported, atomic rename) used as a deadline fallback or returned directly by opt-in `--prefer-snapshot`, and only for the exact matching request URL within `--max-stale-sec`; it never widens the read surface, and end-to-end 1 second latency is not guaranteed because upstream, LLM, and TTS stages are outside CLI control. The proxy's opt-in pinned `userAgent`/`--user-agent` is the only User-Agent sent upstream; client-supplied User-Agent values are still never forwarded. Conditional-cache headers are validated (RFC 9110 entity-tag list / HTTP-date / restrictive `no-store` Cache-Control) and the proxy's enforced `cache-control: no-store` is never weakened by upstream directives.
