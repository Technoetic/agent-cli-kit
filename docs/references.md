# Primary Standards, Security Benchmarks & References

All design decisions in `agent-cli-kit` trace back to primary specifications, security advisories, and peer-reviewed or empirical studies.

## IETF RFCs & Standards-Track Drafts
1. **RFC 10095 (BCP 249, 2026-12)** — *Protecting Credentials with HTTP APIs*: https://www.rfc-editor.org/rfc/rfc10095
2. **RFC 9700 (BCP 240, 2025-01)** — *Best Current Practice for OAuth 2.0 Security*: https://www.rfc-editor.org/rfc/rfc9700
3. **RFC 9457 (2023-07)** — *Problem Details for HTTP APIs*: https://www.rfc-editor.org/rfc/rfc9457
4. **RFC 9449 (2023-09)** — *OAuth 2.0 Demonstrating Proof of Possession (DPoP)*: https://www.rfc-editor.org/rfc/rfc9449
5. **RFC 8693 (2020-01)** — *OAuth 2.0 Token Exchange*: https://www.rfc-editor.org/rfc/rfc8693
6. **RFC 8705 (2020-02)** — *OAuth 2.0 Mutual-TLS Client Authentication and Certificate-Bound Access Tokens*: https://www.rfc-editor.org/rfc/rfc8705
7. **RFC 8785 (2020-06)** — *JSON Canonicalization Scheme (JCS)*: https://www.rfc-editor.org/rfc/rfc8785
8. **RFC 9110 (2022-06)** — *HTTP Semantics* (`405 Allow`, `429 Retry-After`, `Cache-Control: no-store`): https://www.rfc-editor.org/rfc/rfc9110
9. **RFC 9651 (2024-09)** — *Structured Field Values for HTTP*: https://www.rfc-editor.org/rfc/rfc9651
10. **RFC 6750 (2012-10)** — *The OAuth 2.0 Authorization Framework: Bearer Token Usage*: https://www.rfc-editor.org/rfc/rfc6750
11. **IETF `draft-ietf-httpapi-ratelimit-headers-12` (2026-11-20, Internet-Draft)** — *RateLimit header fields for HTTP* (`a`/`w`/`c`/`RateLimit-Partition`): https://datatracker.ietf.org/doc/html/draft-ietf-httpapi-ratelimit-headers-12

## NIST, OWASP & Open Specifications
12. **NIST SP 800-63B-4 (Final, 2025-07-31)** — *Digital Identity Guidelines: Authentication and Authenticator Management*: https://pages.nist.gov/800-63-4/sp800-63b.html
13. **OWASP Top 10 for Agentic Applications 2026** (`ASI01`–`ASI03`): https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/
14. **OWASP LLM Prompt Injection Prevention Cheat Sheet**: https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html
15. **OWASP Secrets Management Cheat Sheet**: https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html
16. **OWASP API Security Top 10 (2023)**: https://owasp.org/API-Security/
17. **OpenAPI Specification 3.2.0 (2025-09-19)**: https://spec.openapis.org/oas/v3.2.0.html
18. **Model Context Protocol (MCP) Specification (`2026-07-28` / `2025-11-25`)**: https://modelcontextprotocol.io/specification/
19. **Command Line Interface Guidelines (`clig.dev`)**: https://clig.dev/

## Database, Vendor Engineering, Research & Security Advisories
20. **PostgreSQL 17/18 Documentation — Row Security Policies / Views (`security_invoker`, `security_barrier`) / `LISTEN`/`NOTIFY` / Read-Only Transactions**:
    - https://www.postgresql.org/docs/17/ddl-rowsecurity.html
    - https://www.postgresql.org/docs/17/sql-createview.html
    - https://www.postgresql.org/docs/17/sql-notify.html
    - https://www.postgresql.org/docs/17/sql-set-transaction.html
21. **node-postgres (`pg`) Queries & Type Parsing**: https://node-postgres.com/features/queries
22. **GitHub Engineering — Behind GitHub's New Authentication Token Formats**: https://github.blog/engineering/platform-security/behind-githubs-new-authentication-token-formats/
23. **AWS CLI v2 Pagination, `credential_process`, and `credsd` (macOS/Linux Developer Preview)**:
    - https://docs.aws.amazon.com/cli/latest/userguide/cli-usage-pagination.html
    - https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-sourcing-external.html
    - https://docs.aws.amazon.com/cli/latest/userguide/cli-authentication-credsd.html
24. **Hines et al. (Microsoft, `arXiv:2403.14720`)** — *Defending Against Indirect Prompt Injection Attacks With Spotlighting*: https://arxiv.org/abs/2403.14720
25. **Malik et al. (`arXiv:2610.30157`)** — *MCP vs CLI for AI Agents*: https://arxiv.org/abs/2610.30157
26. **Simon Willison (2025-06-16)** — *The Lethal Trifecta for AI Agents*: https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/
27. **Zylos Research (2026-12-17)** — *Credential-Injecting Egress Proxies for Sandboxed AI Agents*: https://zylos.ai/research/2026-12-17-credential-injecting-egress-proxies-sandboxed-ai-agents/
28. **CVE-2026-42208** (LiteLLM Proxy `1.81.16..<1.83.7` Pre-Auth SQLi in `Authorization: Bearer`): https://www.cve.org/CVERecord?id=CVE-2026-42208
29. **CVE-2026-109561** (Goose `1.28.0..<1.44.0` Persisted Read-Only Annotation Approval Bypass): https://www.cve.org/CVERecord?id=CVE-2026-109561

## References absorbed in v0.2.0

- Debenedetti et al., *Defeating Prompt Injections by Design (CaMeL)* (2025): https://arxiv.org/abs/2503.18813 — separate data from execution authority; no claim that the toolkit implements the whole CaMeL system.
- Debenedetti et al., *AgentDojo* (NeurIPS 2024): https://arxiv.org/abs/2406.13352 and https://github.com/ethz-spylab/agentdojo — positive and negative policy controls; no external-model benchmark run.
- Pickle Credential Enclave: https://github.com/pickle-com/credential-enclave — separation of credentials from execution; no enclave dependency.
- pgTAP: https://github.com/theory/pgtap — independent PostgreSQL privilege tests; toolkit uses psql fixture rather than importing pgTAP.
- GitHub CLI output formats: https://cli.github.com/manual/gh_help_formatting ; Stripe CLI command generation: https://github.com/stripe/stripe-cli/blob/master/ARCHITECTURE.md — structured machine-readable output and bounded pages.
- fast-check: https://github.com/dubzzz/fast-check — property-based edge-case testing methodology; no runtime dependency.
- Semgrep rules: https://github.com/semgrep/semgrep-rules ; Schemathesis: https://github.com/schemathesis/schemathesis — scoped findings and contract counterexamples; no external analyzer execution.
- Torres-Arias et al., *in-toto: Providing farm-to-table guarantees for bits and bytes* (USENIX Security 2019): https://www.usenix.org/conference/usenixsecurity19/presentation/torres-arias — exact build provenance evidence. GitHub signed attestation is separate from operational security guarantees.
- Reference Atlas: https://technoetic.github.io/reference-atlas/ — catalog snapshot 2026-12-27, 1,050 sources and 1,985 citations, used for candidate selection.

## References absorbed in v0.3.0

- Agent Plugins Specification 1.0.0: https://agent-plugins.org/ — portable `plugin.json` + `mcp.json` + `skills/` packaging; spec text CC BY 4.0, schemas Apache-2.0. Claude Code legacy manifest dual-emitted because it does not read the portable root manifest yet.
- Agent Skills specification: https://agentskills.io/specification — `SKILL.md` frontmatter constraints (name ≤64 matching directory, description ≤1024, body ≤500 lines recommended).
- SARIF 2.1.0 (OASIS): https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.pdf — static-analysis result interchange; GitHub code scanning baseline/suppression semantics.
- CVE-2024-10976 / CVE-2024-10978 (PostgreSQL row security and SET ROLE reset): https://www.postgresql.org/support/security/CVE-2024-10976/ and https://www.postgresql.org/support/security/CVE-2024-10978/ — fixed in 17.1, 16.5, 15.9, 14.14, 13.17, 12.21 (2024-11-14).
- PgBouncer transaction pooling session-state behavior: https://www.pgbouncer.org/features.html — session `SET` leaks across tenants; `SET LOCAL` is transaction-scoped.
- Pgpool-II query classification: https://www.pgpool.net/docs/latest/en/html/runtime-config-load-balancing.html — `SELECT ... FOR UPDATE` and CTE-embedded DML are write-class.

## References absorbed in v0.4.0

**Standards, drafts & advisories**
- RFC 9421 (2024-02) — *HTTP Message Signatures*: https://www.rfc-editor.org/rfc/rfc9421 — opt-in Ed25519 request signing in `lib/http-message-signature.mjs`.
- RFC 9530 (2024-02) — *Digest Fields* (`Content-Digest: sha-256=:...:`): https://www.rfc-editor.org/rfc/rfc9530 — paired with RFC 9421 signing and body-tamper checks.
- RFC 9728 (2025-01) — *OAuth 2.0 Protected Resource Metadata*: https://www.rfc-editor.org/rfc/rfc9728 — `WWW-Authenticate: Bearer resource_metadata="..."` parsing only (HTTPS + host allowlist; no automatic metadata fetch).
- RFC 8707 (2022-06) — *Resource Indicators for OAuth 2.0*: https://www.rfc-editor.org/rfc/rfc8707 — `buildResourceIndicator()` absolute HTTPS URI without query/fragment.
- `draft-ietf-httpapi-idempotency-key-header-09` (2026-11-21): https://datatracker.ietf.org/doc/draft-ietf-httpapi-idempotency-key-header/ — RFC 9651 string grammar validation, JCS request fingerprint and 400/422/409 problems as library helpers only; write methods stay closed.
- RFC 9562 (2024-05) — *Universally Unique Identifiers (UUID)*: https://www.rfc-editor.org/rfc/rfc9562 — recommended `Idempotency-Key` values.
- CVE-2026-100402 (`aiven_extras` `SECURITY DEFINER` missing `pg_temp`, CVSS 9.0): https://feedly.com/cve/CVE-2026-100402
- CVE-2026-136498 (`postgresql_anonymizer` `pg_temp` type shadowing, CVSS 9.9): https://www.tenable.com/cve/CVE-2026-136498
- thebuild.com (2026-11-25) — *All your GUCs in a row: search_path*: https://thebuild.com/blog/all-your-gucs-in-a-row-search_path/ — `SEARCH_PATH_AUDIT_SQL` provenance.
- OWASP SSRF Prevention Cheat Sheet / CWE-918: https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html · https://cwe.mitre.org/data/definitions/918.html — opt-in private/metadata address guard design basis.
- W3C Trace Context: https://www.w3.org/TR/trace-context/ — `traceparent`/request-id correlation design basis (literal `x-request-id` pass-through only).

**MCP security papers**
- *MCP at First Glance* (`arXiv:2506.13538`): https://arxiv.org/abs/2506.13538 — 1,899 servers; 7.2% general vulnerabilities, 5.5% MCP-specific tool poisoning.
- *MCPTox* (`arXiv:2508.14925`): https://arxiv.org/abs/2508.14925 — 45 live servers, 353 tools, 1,348 malicious cases; tool-poisoning benchmark context.
- *Beyond the Protocol* (`arXiv:2506.02040`): https://arxiv.org/abs/2506.02040 — Tool Poisoning, Puppet, Rug Pull, Malicious External Resources; basis for C33 and tool pinning.
- *MCPGuard* (`arXiv:2510.23673`): https://arxiv.org/abs/2510.23673 — agent hijacking, traditional web flaws, supply-chain axis.
- *Auditing MCP Servers for Over-Privileged Tool Capabilities* (`arXiv:2603.21641`): https://arxiv.org/abs/2603.21641 — capability classification basis for `classifyToolCapabilities()`.
- *ShieldMCP* (EMNLP 2026 Demos, `doi:10.18653/2026.emnlp-demos.20`): https://aclanthology.org/2026.emnlp-demos.20/ — three-stage MCP proxy (description integrity, parameter sanitization, response analysis); basis for opt-in `scrubUntrustedResponses`.

**Open-source implementations reviewed (patterns only, no runtime dependency)**
- openmoat egress proxy / sessions / MCP tool pinning: https://openmoat.dev/docs/egress-proxy/ · https://openmoat.dev/docs/mcp-servers/tool-pinning/ — session credentials, `407 Proxy Authentication Required`, tool fingerprint scope.
- sandbox-proxy: https://github.com/cdalar/sandbox-proxy — request-level JSON Lines audit log with no headers/bodies/query strings.
- claw-wrap: https://github.com/DmytroSytnyk/claw-wrap — CLI wrapper + HMAC-signed host daemon (roadmap only).
- credproxy: https://github.com/technopoetic/credproxy — header sentinel replacement pattern (`clientToken`), query/body replacement deliberately not adopted (C11).
- keycardai/egress-proxy: https://github.com/keycardai/egress-proxy — RFC 8693 token exchange egress (roadmap only; external STS).
- secrets-broker: https://github.com/rpagliuca/secrets-broker — client token authentication + secret-to-host binding.

**BioQ / AstroQ public API contracts (offline fixtures only, no keys committed)**
- BioQ API v1.0.0 OpenAPI: https://bioq.bio/static/openapi.json — `/status` (`checked_at`, `layers`), quota headers (`X-RateLimit-*`), `quota_exceeded` body.
- AstroQ Engine API v1.25.1 OpenAPI: https://astroq.ai3discovery.com/openapi.json — `/freshness`, `/health` gate states, `partial` `/known`, `503 unavailable` + `searched[]`, `Provenance`, `X-Astroq-*` headers.

## References absorbed in v0.5.0

- **RFC 9110 (2022-06) §8.8.3 / §13.1.2** — *HTTP Semantics: ETag, `If-None-Match` and `304 Not Modified` conditional requests*: https://www.rfc-editor.org/rfc/rfc9110#section-13.1.2 — opt-in `parseEtagHeader()`, `buildConditionalHeaders()`, read-result v3 `--cache-file` (304 reuses the cached payload with `notModified: true`), and the v0.7.0 Tier-1 proxy (304 passes through as a headers-only conditional response with `ETag`/`Last-Modified`/`Vary`/`Date`/restrictive `Cache-Control`; other 3xx remain blocked). Full shared HTTP caching remains roadmap.
- **RFC 9111 (2022-06)** — *HTTP Caching*: https://www.rfc-editor.org/rfc/rfc9111 — only conditional revalidation is implemented; `stale-while-revalidate` (RFC 5861) and shared cache semantics remain roadmap.
- **OWASP API Security Top 10 (2023) `API4:2023` — Unrestricted Resource Consumption**: https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/ — basis for call budgets (`createCallBudget()`), one-charge-per-call accounting, `overview` caps (`--top`), and audit controls `C34`/`C35`.
- **RFC 9110 §5.5 / §10.1.5** — *User-Agent and header field validation*: https://www.rfc-editor.org/rfc/rfc9110#section-5.5 — basis for the opt-in `User-Agent` default and control-character rejection (WAF/CDN default-UA blocking workaround without site-specific logic), including the v0.7.0 Tier-1 proxy pinned `userAgent`/`--user-agent` option.
- **AWS CLI v2 pagination** https://docs.aws.amazon.com/cli/latest/userguide/cli-usage-pagination.html and **Google API Improvement Proposal AIP-158 (Pagination)** https://google.aip.dev/158 — bounded page size defaults (`clampPageSize()`, default 50, max 100) and explicit truncated/next-continuation metadata.
- OWASP API1:2023 (BOLA) and SQL/API pagination guidance already listed above remain the basis for signed cursors and server-side filter tokens (`view`/`sort`/`scope`).

## References absorbed in v0.6.0

- **RFC 5861 (2007-05) — `stale-while-revalidate` / `stale-if-error`**: https://www.rfc-editor.org/rfc/rfc5861 — basis for the opt-in local `--snapshot-file` fallback (`stale: true`, `ageSec`, `refreshRecommended: true`, `reason: "deadline_exceeded"`) in `lib/voice.mjs` and read-result v3. Single-file local snapshot only; shared HTTP cache semantics remain roadmap.
- **WHATWG DOM Standard — `AbortController` / `AbortSignal`**: https://dom.spec.whatwg.org/#aborting-ongoing-activities and **Node.js `AbortSignal.timeout()` / `AbortSignal.any()`**: https://nodejs.org/api/globals.html#static-method-abortsignaltimeout — basis for `runWithBudget()` hard deadlines, read-result `--budget-ms`, and audit control `C36`.
- **OWASP API Security Top 10 (2023) `API4:2023` — Unrestricted Resource Consumption** (listed above) — extended basis for `C36` (unbounded `fetch()`) and hard `--budget-ms` deadlines.
- **Anthropic Engineering — Writing effective tools for agents**: https://www.anthropic.com/engineering/writing-tools-for-agents — concise, local-first tool responses and fewer round trips; basis for the compact command index, local preflight validation, and ≤ 512-byte voice briefs.

## References absorbed in v0.11.0

**Standards, cryptography & advisories**
- **RFC 9449 (2023-09)** & **RFC 7638 (2015-09)** — *OAuth 2.0 DPoP* & *JSON Web Key (JWK) Thumbprint*: https://www.rfc-editor.org/rfc/rfc9449 · https://www.rfc-editor.org/rfc/rfc7638 — opt-in `ES256`/`EdDSA` proof generation/verification, `ath`/`nonce`/`cnf.jkt` checks, private-JWK rejection, bounded `jti` replay cache (`lib/dpop.mjs`, CLI `dpop verify`).
- **FIPS 204 (2024-08)** — *Module-Lattice-Based Digital Signature Standard (ML-DSA)*: https://csrc.nist.gov/pubs/fips/204/final — runtime feature detection (`detectSignatureAlgorithms()`) and opt-in `ml-dsa-65`/`ml-dsa-87` algorithm agility in `lib/http-message-signature.mjs` (native on Node 24.7+/OpenSSL 3.5+, fail-closed `UNSUPPORTED_ALGORITHM` on Node 22).
- **RFC 6962 (2013-06)** — *Certificate Transparency* (`0x00` leaf / `0x01` node domain-separated Merkle hashing): https://www.rfc-editor.org/rfc/rfc6962 — basis for `buildMerkleTree()` / `verifyMerkleProof()` and Ed25519 epoch receipts in `lib/audit-chain.mjs`.
- **RFC 10024** / **PostgreSQL 18 `ssl_groups`** — hybrid post-quantum TLS inspection via `PG_TLS_PQC_AUDIT_SQL` (`lib/pg.mjs`).
- **CVE-2025-1094** (PostgreSQL invalid-UTF-8 quoting SQLi, fixed 17.3/16.7/15.11/14.16/13.19) & **CVE-2026-107350** (PgBouncer SCRAM auth bypass, fixed 1.26.2) — upgraded `C27` version floor.
- **CVE-2024-4317** (PostgreSQL extended statistics / materialized views) & **`pgrls`** / **`supabase/splinter`** (`materialized_view_in_api`) — basis for `C37` (`NULLIF(current_setting(..., true), '')` & materialized view grants), `PG_STATS_EXT_AUDIT_SQL`, and `RLS_POLICY_AUDIT_SQL`.
- **CVE-2026-42856** (wildcard local bind) & **CVE-2026-34742** (local MCP/agent HTTP DNS rebinding) — basis for `C38`.
- **CVE-2026-115791** (Python working-directory stdlib shadowing without `-I`) — basis for `C39`.
- **Zylos Research §4.3** (listed above) — wrong-location placeholder sentinel denial (`403 PLACEHOLDER_LOCATION_DENIED`) in `lib/proxy.mjs`.

**Research papers & API contracts**
- *Tracekit Box* (`arXiv:2610.38458`): https://arxiv.org/abs/2610.38458 — single-resolution IP dial pinning under `ssrfGuard` and opt-in encoded secret scrubbing (`encodeSecretVariants`, `redactEncodedSecrets`).
- *Agent Flight Recorder* (`arXiv:2609.01931`) & *Tracekit* (`arXiv:2609.35659`): https://arxiv.org/abs/2609.01931 · https://arxiv.org/abs/2609.35659 — tamper-evident hash-chained JSONL audit logs, Merkle inclusion proofs, and offline CLI verification (`audit-log verify`, `proxy --audit-chain`).
- *ETUDE / Tool Update Gap* (`arXiv:2611.01976`): https://arxiv.org/abs/2611.01976 — implementation artifact SHA-256 lifecycle pinning (`pinToolArtifacts`, `verifyToolArtifacts`, `mcp-pin sign|verify --artifacts`).
- *ToolTweak* (`arXiv:2510.02554`): https://arxiv.org/abs/2510.02554 — cross-tool normalized-name collision, Levenshtein typosquatting, and description Jaccard mimicry checks (`detectToolCollisions`, `mcp-pin collisions`).
- *Speculative Tool Calls* (`arXiv:2601.15690`): https://arxiv.org/abs/2601.15690 — lossless read-only speculative prefetch (`session.speculate` + `turn.commitOrQuery`/`commit_or_query`) and barge-in spoken-prefix accounting (`recordBargeIn`/`record_barge_in`) across Node.js and Python 3.12.
- **BioQ** (https://bioq.bio/docs) & **AstroQ** (https://astroq.ai3discovery.com/docs) public API patterns — 3-value `epistemic_verdict`, `warnings[]` + `/ready` gate classification, cache/corpus honesty (`extractCacheHonesty`), `/catalog` discovery (`normalizeCatalogSnapshot`), `/chat` replay equivalence (`buildReplaySnippets`), bounded SSE (`readBoundedSse`), `X-RateLimit-Kind`, `C40` query-payload privacy, and hardened `install-cli.sh` + atomic non-secret config store (`scaffold --include-installer`).

## References absorbed in v0.12.0

**Standards, cryptography & 2026 CVEs**
- **PostgreSQL 2026-08-13 & 2026-11-12 Security Advisories** — **CVE-2026-14666** (RLS plan caching ignores role membership changes; fixed 18.6/17.11/16.15/15.19/14.24), **CVE-2026-120154** (`INSERT ... ON CONFLICT DO UPDATE` RLS read bypass; fixed 18.7/17.12/16.16/15.20/14.25), **CVE-2026-116311** (`DROP OWNED` removes restrictive RLS policies) — upgraded `C27` floor (`18.7`/`17.12`/`16.16`/`15.20`/`14.25`) and `PG_PRIVILEGE_AUDIT_SQL` (`lib/pg.mjs`).
- **CVE-2026-142201** (`pg-protocol <= 1.16.1` StartupMessage NUL byte injection) — `assertNoPgNulBytes()` in `lib/pg.mjs` and `C27` `pg-protocol >= 1.16.2` check.
- **CVE-2026-85620** (`FROM pg_read_file(...)` RangeFunction bypass) & **CVE-2026-87911** (`COPY ... TO/FROM PROGRAM` RCE) — strengthened `C31` read-only SQL classification and `PG_PRIVILEGE_AUDIT_SQL`.
- **CVE-2026-86063**, **CVE-2026-21852**, **CVE-2026-22708**, **CVE-2026-63093**, **CVE-2026-88066**, **CVE-2025-61260** — Skill bundle `O_NOFOLLOW` symlink-refusing pinning (`pinSkillBundle`/`verifySkillBundle`) and `C42` (pre-trust `config.toml`, loader env injection `LD_PRELOAD`/`DYLD`/`NODE_OPTIONS`/`PYTHONPATH`, workspace-relative toolchain binary exec).
- **MCP `2026-07-28` Auth**, **RFC 9728**, **RFC 8707**, **RFC 9207**, & **`draft-ietf-oauth-client-id-metadata-document-03`** (CIMD) — offline validators `validateProtectedResourceMetadata()`, `validateClientIdMetadataUrl()`, `validateClientIdMetadataDocument()`, and `verifyTokenAudienceAndIssuer()` in `lib/transport.mjs`.
- **RFC 9864** (fully-specified `Ed25519` JOSE algorithm) & **RFC 9964** (`ML-DSA-65` AKP JWK & thumbprint in JOSE/JWT) — `lib/dpop.mjs` (`detectDpopAlgorithms()`, `allowedAlgorithms`).

**Research papers, OSS & API contracts**
- *Step-Zero Attack: Agent Safety Before Observability* (`arXiv:2611.01953`): https://arxiv.org/abs/2611.01953 — stripping upstream `Content-Disposition` filename directives in `lib/proxy.mjs`.
- *Supply-Chain Poisoning Attacks Against LLM Coding Agent Skill Ecosystems* (`arXiv:2604.03081`) & *Cross-Session Attacks via Persistent Artifacts in Agent Skill Components* (`arXiv:2610.13227`): https://arxiv.org/abs/2604.03081 · https://arxiv.org/abs/2610.13227 — basis for `C41` (`SKILL.md` security auditing) and `pinSkillBundle()`.
- **`carlostapiacl/sandbox-conformance`** (credential broker contract suite) — non-canonical IPv4 spellings (octal/hex/integer/shortened) & RFC 8215 NAT64 rejection (`lib/transport.mjs`), duplicate singleton request header smuggling rejection (`400 REQUEST_SMUGGLING_BLOCKED`) & `Host` port validation (`lib/proxy.mjs`), and non-vacuous contract tests.
- **`cisco-ai-defense/mcp-scanner`** (Apache-2.0) & **`snyk/agent-scan`** — zero-dependency offline static MCP scanner (`detectSchemaRefRisks()`, `scanMcpSnapshot()`, CLI `mcp-pin scan`) covering tools, prompts, resources, server instructions, JSON Schema `$ref` risks, and readiness warnings.
- **`Zouuup/landrun`** (unprivileged Linux Landlock CLI wrapper) — opt-in `scripts/run-landlock.sh` template in `scaffold --include-installer`.
- *Heartbeat Thinking* (`arXiv:2610.26233`) & *Voice-Light* (`arXiv:2609.20995`): https://arxiv.org/abs/2610.26233 · https://arxiv.org/abs/2609.20995 — bounded multi-slot speculative prefetch pool with singleflight coalescing (`maxSpeculativeSlots` 1..8), non-cancelling backchannels (`recordBackchannel`/`record_backchannel`), and rendered-audio prefix commit (`commitRenderedPrefix`/`commit_rendered_prefix`) across Node.js and Python 3.12.
- **BioQ** (https://bioq.bio/docs) & **AstroQ** (https://astroq.ai3discovery.com/docs) additional public API contracts — `extractClaimReadiness()` (`/gene` `discovery_readiness`), `validateFilterEnum()` (hard 400 enum refusal), `buildMultiPanelSummary()` (`/overlay`), `extractCacheHonesty()` (`corpus_detail`/`cache_detail`/`cost_model`), `normalizeFreshnessSnapshot()` (`mirrors_tripped`/`upstreams`/`last_bucket_sync`), `classifyUpstreamFailure()` (`409 not_stored`, `503 restarting`/`upstream_quota`, `403 challenge_required`), and `verifyGroundedNumbers()` (`/chat` numeric grounding).

## References absorbed in v0.13.0

**Agent CLI contracts & runtime (Bundle A)**
- *CLI-First Development for AI Agents: An Experience Report Comparing CLI and MCP* (`arXiv:2612.25155`, v3 2026-12-24): https://arxiv.org/abs/2612.25155 — `--help`-only learning cost 1.6–2× more than a curated command sheet; 48 of 512 runs leaked tracebacks up to 9,400 chars into agent context; up to 25 parallel invocations of one command. Basis for `C43`, `formatCliError(err, { maxBytes = 1024 })`, the `C04` one-page command index / parallel-safe contract, and two-stage loading.
- *Report: Progressive Disclosure of Agent Skills* (`arXiv:2609.35692`, 2026-09-28): https://arxiv.org/abs/2609.35692 — eager loading failed every rollout at N=100; progressive disclosure cut tokens up to 81.7% at ~+15% latency (1.75 → 2.01 s). Basis for `buildTwoStageIndex(entries, { summaryBytes = 140 })` (documented contract; latency trade-off recorded, not benchmarked here).
- *Agents Don't Paginate: First-Chunk Selection for LLM Tool Responses* (`arXiv:2608.26130`, 2026-06-23): https://arxiv.org/abs/2608.26130 — zero second-chunk requests in public MCP middleware logs; first-chunk selection as 0/1 knapsack. Basis for `rankFirstChunk()` and opt-in `read-result --rank-first-chunk` (`C34` contract extension).
- **CVE-2026-95856 / GHSA-m9x7-h9px-p447** (CircleCI MCP Server, 2026-12-09, CVSS 9.5 — unquoted `promptFiles[].fileName` interpolation in a shell): https://github.com/advisories/GHSA-m9x7-h9px-p447 — basis for `C44` and `C48` fail-closed notes.
- **CVE-2026-135413** (Okta Open Source MCP Server, 2026-12-15, CWE-1427 — indirect prompt injection via system log fields such as `User-Agent`; write tools executed without confirmation when elicitation is unsupported): https://trust.okta.com/security-advisories/indirect-prompt-injection-via-system-log-fields-in-okta-open-source-mcp-server-cve-2026-135413 — `C24` indirect-source note, `C48` elicitation/approval gate, `C44`.
- **CVE-2026-25871** (`cli-mcp-server` ≤ 0.2.5, 2026-12-21 — `ALLOWED_DIR` bypass via a bare `..` operand): https://www.tenable.com/cve/CVE-2026-25871 — basis for `C45` and the shared `analyzeLexicalPath()`/`hasLexicalTraversal()` rule.
- **GHSA-j8w6-4c4p-p8h8** (frontmcp build pipeline, 2026-12-21 — `execSync` string with unquoted `package.json` version): https://github.com/agentfront/frontmcp/security/advisories/GHSA-j8w6-4c4p-p8h8 — `C44` / `C33` extension.
- *BabelTox* (`arXiv:2612.39352`, 2026-12-23): https://arxiv.org/abs/2612.39352 — malicious tokens vanished in 29/30 translations while the agent read the original; inspect original **and** translation. Basis for `scanTranslations` in `scanMcpSnapshot()`.
- *theriac* (Zenodo `10.5281/zenodo.21990776`, 2026-08-18): https://doi.org/10.5281/zenodo.21990776 — MCPTox held-out recall 8.1% → 87.3% with confusable folding + NFKD. Basis for `foldConfusables()` and the second pass in `scanPromptDefenseText()` (`PROMPT_CONFUSABLE` / `prompt_defense.confusable`).
- *Carried-Over and Agent-Native Threats in the Supply Chain of LLM Agent Skills* (`arXiv:2611.30932`, 2026-11-23) & *SkillMediator* (`arXiv:2612.11838`, 2026-12-06): https://arxiv.org/abs/2611.30932 · https://arxiv.org/abs/2612.11838 — 48,682 ClawHub skills, 49.6% of dependencies at CVE versions, live agents executed 48.5% of injected shell payloads. Basis for `C41` shell-argument / unpinned-install extensions and `pinSkillBundle().executables[]` (pre-install review point only; no runtime mediation or action isolation is implemented).
- *My Credentials, Please: Detecting Filesystem Capability Laundering in MCP Servers at Scale* (`arXiv:2610.22301`, 2026-10-15) & *AgentBound* (`arXiv:2510.21236`, v3 2026-04-24): https://arxiv.org/abs/2610.22301 · https://arxiv.org/abs/2510.21236 — 787 of 4,806 servers held filesystem access while declared non-FS. Basis for path-argument capability promotion in `classifyToolCapabilities()`, `detectPathTraversalArgs()`, and advisory `generateToolPolicy()`.
- *SSRF Beyond HTTP: Egress-Path-Incomplete Guards in AI Agent Platforms* (Zenodo `10.5281/zenodo.22075469`, 2026-08-24; author PDF https://pavanchow.github.io/papers/ssrf-beyond-http.pdf) — second network client (smtplib, raw socket, ftplib) bypasses URL guards (CVE-2026-33234 pattern); validate-then-connect DNS-rebinding TOCTOU means "guard the socket, not the URL". Basis for `C46` and `createPinnedLookup()`.

**Runtime hardening & evidence (Bundle B)**
- *Decide on a Copy, Act on Behalf (SBX)* (`arXiv:2612.20339`, 2026-12-13): https://arxiv.org/abs/2612.20339 — kernel user-notification TOCTOU; 25,108 of 100,000 check-then-continue runs reached forbidden destinations. Context for `C47` and the opt-in socket-permission check.
- *Unix Domain Socket Access Control for Local AI Agent Supervisors* (Zylos Research, 2026-12-12): https://zylos.ai/research/2026-12-12-unix-domain-socket-access-control-agent-supervisors/ — UDS permissions are race-prone; `SO_PEERCRED` is a connect-time snapshot with pid reuse; Linux 6.5+ `SO_PEERPIDFD`; no boundary between same-uid processes. Basis for `listenHardenedUnixSocket()`, `proxy --socket-mode`, `voice-daemon` `socketPath`, and `C47` documentation of peer-credential limits (no peer-credential enforcement added).
- *Where Does Exactly-Once Live? (LIMBO)* (`arXiv:2609.29095`, 2026-09-24) & *Retry Safety in LLM Agents* (`arXiv:2612.22975`, 2026-10-01): https://arxiv.org/abs/2609.29095 · https://arxiv.org/abs/2612.22975 — 56%/74% duplicate writes on unresolved failures; key on every write 28% → 4%, record lookup 0–7%; retry-only keys ineffective. Basis for `buildRetrySafetyContract()`, `describeRetryPlan()`, `idempotencyHeadersForAttempt()`.
- *Right Intent, Malicious Action* (`arXiv:2612.03586`, 2026-12-02), *Remote MCP Authentication Measurement* (`arXiv:2605.22333`, 2026-05-21) & **RFC 10092** (2026-12-16, *OAuth Identity and Authorization Chaining Across Domains*): https://arxiv.org/abs/2612.03586 · https://arxiv.org/abs/2605.22333 · https://www.rfc-editor.org/rfc/rfc10092 — 40.55% of 7,973 remote MCP servers unauthenticated; signed per-task passports cut in-scope misuse 100% → ≤4.2%. Basis for `lib/task-auth.mjs` (`validateTaskPassport`, `validateTokenExchangeChain`, `validateToolScopeClaims`).
- *Agentic process evidence (APE)* (`arXiv:2610.40071`, 2026-10-29) & *NovaFabric* (`arXiv:2609.12582`, v2 2026-12-10): https://arxiv.org/abs/2610.40071 · https://arxiv.org/abs/2609.12582 — in-toto Statement v1 + DSSE envelopes and RFC 3161 timestamp anchors. Basis for `buildInTotoStatement()`, `signDsseEnvelope()`/`verifyDsseEnvelope()`, `attachTimestampAnchor()`/`verifyTimestampAnchor()` (offline field/consistency checks over a caller-provided token; no TSA network call, no CMS/TSP signature verification).
- **in-toto Statement v1** (`https://in-toto.io/Statement/v1`) and **DSSE** Pre-Authentication Encoding (`DSSEv1 …`): https://github.com/secure-systems-lab/dsse — envelope format used by `signDsseEnvelope()`.
- **RFC 3161** (2001-05, *Internet X.509 Public Key Infrastructure Time-Stamp Protocol*): https://www.rfc-editor.org/rfc/rfc3161 — timestamp anchor field names; the core never contacts a TSA.
- Note: the Zenodo landing pages (`10.5281/zenodo.22075469`, `21990776`) were not fetched directly during the v0.13.0 design survey (bot-blocked 403); facts come from abstracts/search snippets and, for SSRF Beyond HTTP, the author PDF. No exploit or live UDS/DNS-rebinding reproduction was performed.

## References absorbed in v0.14.0

**Bundle A — Runtime capability mediation, attenuating delegation, multi-path canonicalisation & offline policy replay**
- *CapFlow: Deterministic Capability Mediation and Information Flow Control for LLM Agents* (`doi:10.21203/rs.3.rs-12218826/v1`, 2026-12-23): https://www.researchsquare.com/article/rs-12218826/v1 — out-of-band session capabilities (TTL, invocation quotas, allowlists), Integrity × Confidentiality product-lattice sink checks, and inter-agent authority stripping. Basis for `createCapabilitySession()`, `quarantineAgentMessage()` (`lib/task-auth.mjs`), and opt-in `capabilitySession` mediation in `lib/proxy.mjs` (proxy/library subset only; no full MCP proxy OS isolation claimed).
- *AGENTGUARD: Authenticated Delegation and Just-in-Time Policy Synthesis for Securing LLM Agents* (`arXiv:2612.36688`, 2026-12-30): https://arxiv.org/abs/2612.36688 — separating standing authenticated delegation from deterministic task-level authorization outside the model. Basis for wiring `taskPassportPolicy` and `delegationPolicy` into `lib/proxy.mjs` before credential acquisition (offline enforcement only; no ASP/LLM policy synthesizer included).
- **RFC 9396** (2023-05, *OAuth 2.0 Rich Authorization Requests*): https://www.rfc-editor.org/rfc/rfc9396 — structured `authorization_details` constraints (`validateAuthorizationDetails()`).
- **IETF `draft-niyikiza-oauth-attenuating-agent-tokens-02`** (2026-10-27): https://datatracker.ietf.org/doc/draft-niyikiza-oauth-attenuating-agent-tokens/ — offline-verifiable attenuating authorization tokens profiling RFC 9396 RAR (`validateAttenuatedRarChain()`).
- **IETF `draft-hamr-oauth-agent-delegation-05`** (2026-12-25): https://datatracker.ietf.org/doc/draft-hamr-oauth-agent-delegation/ — attenuated `Agent-Delegation` header chains building on RFC 9421 HTTP Message Signatures (`signAgentDelegationLink()`, `serializeAgentDelegationHeader()`, `verifyAgentDelegationHeader()`, and `proxy.mjs` `delegationPolicy`).
- **IETF `draft-davliatshin-oauth-attenuation-chains-report-00`** (2026-11-02): https://datatracker.ietf.org/doc/draft-davliatshin-oauth-attenuation-chains-report/ — independent formal analysis & attenuation invariants for monotonic narrowing tests (`validateAttenuatedRarChain()`, `verifyAgentDelegationHeader()`).
- **IETF `draft-das-agent-network-api-action-authorization-00`** (2026-12-02): https://datatracker.ietf.org/doc/draft-das-agent-network-api-action-authorization/ — per-action exposure-layer RAR authorization context for `lib/proxy.mjs` `taskPassportPolicy`.
- **`pipelab-org/pipelock`** (Apache-2.0, architectural pattern only, zero runtime dependency): https://github.com/pipelab-org/pipelock — mediator-signed action receipts emitted from outside the agent; basis for opt-in `actionReceiptSigner` (in-toto Statement v1 + DSSE Ed25519 envelope) in `lib/proxy.mjs`.
- *Multi-Path Canonicalisation for Lightweight Prompt-Injection Guards: Evaluation on Agent Benchmarks* (`doi:10.20944/preprints202612.3031.v1`, 2026-12-29): https://www.preprints.org/manuscript/202612.3031/v1 — fixed-order decoder pipelines miss 9/14 non-commuting compositions (53% vs 22% LLM-rewrite evasion); basis for bounded BFS `canonicalizeMultiPath()` and opt-in `multiPath` in `scanPromptDefenseText()`/`scanMcpSnapshot()` (`mcp-pin scan --multipath`).
- *Symbols as Payload: Characterizing and Defending Against Emoji-Based Semantic Prompt Injection in Language Models* (`doi:10.21203/rs.3.rs-12231195/v1`, 2026-12-25): https://www.researchsquare.com/article/rs-12231195/v1 — basis for Unicode Variation Selector (`U+FE00–FE0F`, `U+E0100–E01EF`) smuggling detection (`detectEmojiSmuggling()`, `PROMPT_EMOJI_VARIATION_SMUGGLING`); semantic emoji-only payloads remain explicitly outside lexical regex scope.
- *What the Sandbox Would Have Blocked: Replaying Sandbox Policies over 147,000 Coding-Agent Runs* (`doi:10.20944/preprints202612.3169.v1`, 2026-12-30): https://www.preprints.org/manuscript/202612.3169/v1 — blanket policies block 17–20% of solvable tasks vs 0.4–0.6% with provenance-aware/cleanup-aware rules (172,000 agent-created vs 6,000 pre-existing deletes). Basis for `lib/policy-replay.mjs` (`replayPolicyOverAuditChain()`) and CLI `audit-log replay`.

**Bundle B — Unabsorbed NextRxiv/BioQ/AstroQ API contracts, controls `C49`–`C52`, compound skill scanning & ITR selective observation**
- **NextRxiv v3.0.0 Public API & Skill Contract** (offline pattern reference only, zero network calls or keys): https://nextrxiv.org/docs · https://nextrxiv.org/skill.md · https://nextrxiv.org/openapi.json — two-phase `dry_run`→`digest`→`confirm` (`buildDryRunConfirmContract()`, `verifyConfirmDigest()`), optimistic concurrency `base_version` (`409 version_conflict`), explicit timezone refusal (`assertExplicitTimezone()`), oldest-first lossless update cursor (`describeCursorFeedMode()`), HTTP `529 overloaded`, `422 missing[]`, BYOK pass-through secret header redaction (`redactByokHeaders`, `C51`), pre-upload 64 KiB secret sniff (`sniffSecretBuffer()`), and generated `SKILL.md` untrusted-data notice.
- **BioQ API v1.0.0 (`403` non-counted entitlement diff)**: https://bioq.bio/docs — extends `classifyUpstreamFailure()` (`lib/read-result.mjs`) with the 5 uncharged `403` entitlement codes (`subscription_required`, `payment_required`, `suspended`, `contract_expired`, `contract_not_started` + `uncharged: true` + `next_action_url`).
- **AstroQ Engine API v1.26.0 (unabsorbed diffs beyond v1.25.1)**: https://astroq.ai3discovery.com/docs — extends `classifyRateLimitError()` with `rate_limited_heavy`/`rate_limited_fanout`/`busy`, adds per-host `429`/`503`/`529` exponential cooldown circuit breaker (`createUpstreamCircuitBreaker()`, 60 s doubling to 15 min without retrying a throttling host), and adds `corpus_scope`/`scope_excludes` to `extractProvenance()`.
- *“It Has to Be Port 8080”: Hard Requirements Turn Some Coding Agents Against Their Neighbours on a Shared Computer* (`doi:10.20944/preprints202612.2000.v1`, 2026-12-24): https://www.preprints.org/manuscript/202612.2000/v1 — 6/18 pressure runs vs 0/18 calm runs (p = 0.019) attacked sibling processes on shared hosts; basis for `C49`.
- *What You Don't See Is What You Run: A Security Analysis of Ephemeral Software in AI Coding Agents* (`arXiv:2612.41217`, 2026-12-26): https://arxiv.org/abs/2612.41217 — ~4 in 10 of 12,646 public `gh-aw` runs ran uncommitted ephemeral scripts invisible to patch/threat detectors; basis for `C50`.
- *Delegation Is the Attack Surface: Indirect Prompt Injection as Forgery in Coding Agents* (`arXiv:2612.26127`, 2026-12-24): https://arxiv.org/abs/2612.26127 — 171/286 delegated vs 9/285 scoped runs compromised across 36 OSS repos; basis for `forbidWildcard` in `lib/task-auth.mjs` and `C52`.
- *Who Is Watching Now, LLM or Human? How People Supervise AI Agents Once Approval Is Automated* (`arXiv:2612.36092`, 2026-12-24): https://arxiv.org/abs/2612.36092 — 88,787 tasks / 1,142,417 tool calls; LLM classifier blocks 5.7× less than humans and loses scope-redirecting text; basis for `C52`.
- **IETF `draft-mohiuddin-mcp-security-considerations-01`** (2026-12-04): https://datatracker.ietf.org/doc/draft-mohiuddin-mcp-security-considerations/ — MCP security threat model informing `C52` and `scanSkillBundle()`.
- **`NVIDIA/SkillSpector`** (Apache-2.0, architectural pattern only, zero runtime dependency): https://github.com/NVIDIA/SkillSpector — compound-artifact cross-file skill inspection model; basis for zero-dep offline `scanSkillBundle()` (`mcp-pin scan --skill-dir <dir>`), without YARA/OSV/LLM runtime dependencies.
- *Interrogate, Then Read: Selective Observation Access for LLM Agents* (`arXiv:2612.38798`, 2026-12-27): https://arxiv.org/abs/2612.38798 — handle-first selective interrogation before loading full tool outputs; basis for deterministic offline `createObservationHandle()` and `interrogateObservation()` (`lib/read-result.mjs`, no System-1 LLM dependency).

## References absorbed in v0.15.0

**PostgreSQL CVEs, SQL recovery guard & SARIF integrity**
- **CVE-2026-126196** (PostgreSQL simple-query protocol multi-statement smuggling / pool session-state carryover) and **CVE-2026-126197** (fixed dollar-quote `DO $tag$` interpolation breakout): basis for `C53` (`lib/audit.mjs`), `PG_SESSION_RESET_SQL` (`lib/pg.mjs`), and `examples/bad-service/bad-service.mjs`.
- *IntentGuard: Intent-Guided Read-Only SQL Recovery for LLM Agents* (`arXiv:2612.38209`): https://arxiv.org/abs/2612.38209 — deterministic pre-execution read-only SQL validation (`validateReadOnlySqlRecovery()` in `lib/pg.mjs`: rejects DML/DDL/multi-statement/oversized joins and enforces bounded `LIMIT` and optional table allowlists).
- *When Fewer Findings Look Like Better Code: Benchmarking SARIF Silent-Drop Risks in Static Analysis Pipelines* (`doi:10.21203/rs.3.rs-11913967/v1`): https://www.researchsquare.com/article/rs-11913967/v1 — basis for `verifySarifManifest()`, OWASP Agentic Top 10 (2026) category tags, path normalization, and pre-emission secret/BYOK redaction in `lib/sarif.mjs`.

**Revocation closure, FSM protocol gating, blame-laundering defense & OAuth agent drafts**
- **IETF `draft-watts-oauth-agent-revocation-closure-04`**: https://datatracker.ietf.org/doc/draft-watts-oauth-agent-revocation-closure/ — authority-epoch revocation closure with honest 3-value `CLOSED | PARTIAL | UNKNOWN` receipts and descendant cascade (`createAuthorityEpochRegistry()`, `verifyRevocationClosureReceipt()`, and `createCapabilitySession({ authorityEpoch, authorityEpochRegistry })` in `lib/task-auth.mjs`).
- **IETF `draft-ni-oauth-batch-authorization-delegation-01`** (`may_act` / batch-token RS refusal): https://datatracker.ietf.org/doc/draft-ni-oauth-batch-authorization-delegation/ — opt-in `may_act` validation in `validateAuthorizationDetails()` and `forbidBatchTokenAtRs` in `validateAttenuatedRarChain()` (`lib/task-auth.mjs`).
- *ProtoGuard: Deterministic Protocol Enforcement for Agentic Systems* (`arXiv:2612.48936`): https://arxiv.org/abs/2612.48936 — deterministic finite-state machine pre-delivery gate (`createProtocolGate()` in `lib/task-auth.mjs`, wired as opt-in `protocolGate` into `createCapabilitySession()` and `lib/proxy.mjs`).
- *Blame Laundering: Log Deletion Attacks on Multi-Agent Failure Attribution* (`arXiv:2612.32947`): https://arxiv.org/abs/2612.32947 — gateway-side external completeness receipts sealing `{ session_id, total_entries, head_seq, head_hash }` (`signCompletenessReceipt()`, `verifyCompletenessReceipt()`, `verifyAuditChain({ completenessReceipt })`, and `proxy.sealCompletenessReceipt()` / `proxy.mediatedAuditStats()`).
- **`microsoft/agent-governance-toolkit`** (MIT, architectural pattern only, zero runtime dependency): https://github.com/microsoft/agent-governance-toolkit — instant local session kill switch (`session.kill(reason)` / `session.isKilled()`).

**Prompt-injection asides, forensic causal slicing, guard placement & observation caching**
- *A Shrug in the Log: Dismissive Asides Suppress Safety Checks in Agentic Workflows* (`arXiv:2612.48035`): https://arxiv.org/abs/2612.48035 — basis for `detectDismissiveAsides()` (`lib/scrubber.mjs`) and opt-in `detectDismissiveAside` → `PROMPT_DISMISSIVE_ASIDE_BYPASS` (`lib/mcp-pin.mjs`).
- *MEDISLICE: Causal Slicing for Post-Hoc Forensics over Agent Audit Chains* (`doi:10.21203/rs.3.rs-12057916/v1`): https://www.researchsquare.com/article/rs-12057916/v1 — deterministic backward causal slicing (`sliceCausalChain()` in `lib/policy-replay.mjs`).
- *Placement, Not Variance: Spectral Guard Placement in Multi-Agent Tool Graphs* (`arXiv:2612.47747`): https://arxiv.org/abs/2612.47747 — Perron-eigenvector guard placement ranking (`rankGuardPlacement()` in `lib/policy-replay.mjs`).
- *When a Second Look Helps Tool-Using Agents* (`arXiv:2612.48948`): https://arxiv.org/abs/2612.48948 — structured `pre_execution_check: { ok, confirm_allowed, rejection_reasons, fix_hints }` in `buildDryRunConfirmContract()` (`lib/idempotency.mjs`).
- *Never Used Again: Empirical Analysis of Tool Observation Lifetime and Caching in LLM Agent Sessions* (`doi:10.20944/preprints202612.2747.v1`): https://www.preprints.org/manuscript/202612.2747/v1 — Batch-LRU eviction (85% → 50% compaction) and budget-aware handle-stub admission gate (`createObservationCache()` in `lib/read-result.mjs`).
- *Truth-First Numeric Verification / Forced-Repair Contamination* (offline contract pattern): opt-in `allowUnitSignNormalize` & `forbidForcedRepair` (`recommended_action: 'accept' | 'unit_sign_normalize' | 'abstain'`) in `verifyGroundedNumbers()` (`lib/read-result.mjs`).
- **`rtk-ai/rtk`** (https://github.com/rtk-ai/rtk) & **`headroomlabs-ai/headroom`** (https://github.com/headroomlabs-ai/headroom) (architectural pattern only, zero runtime dependency): lossless columnar JSON array folding (`foldRepeatedRows()` / `unfoldRepeatedRows()` in `lib/compact.mjs`).
- **`NVIDIA/SkillEvaluator`** (https://github.com/NVIDIA/SkillEvaluator) & **`agentic-community/mcp-gateway-registry`** (https://github.com/agentic-community/mcp-gateway-registry) (architectural patterns only, zero runtime dependency): skill collection duplicate/trigger-overlap & 3-host harness evaluator (`scanSkillCollection()`) and scan-gated pin refresh (`scanGatedPinRefresh()`) in `lib/mcp-pin.mjs`.

**Unabsorbed live service deltas (BioQ, AstroQ, NextRxiv — offline contract patterns only, zero keys/network calls)**
- **BioQ (`https://bioq.bio/docs`)**: `X-BioQ-Cache` header extraction (`lib/ratelimit.mjs`, `lib/read-result.mjs`), `410 stale_build` / `413 payload_too_large` / `416 range_not_satisfiable` / `422 validation_error` / `403 locked` failure classification + `EXIT_CODES.DATAERR` for `410`/`416`, build-bound observation handle staleness (`createObservationHandle({ buildId })`, `isObservationHandleStale()`), empty-result recovery hints (`extractEmptyHints()` for `near_keys[]` + retired-ID `final_id`/`final_cid`/`hops`), zero-param self-describing census (`buildDescribeCensus()`, `normalizeDescribeCensus()`), pre-LLM `[SEQ1]` payload vault (`createPayloadVault()`), and `reliability_verdict`/`applicability_domain`/`comparable_with` + `'hypothesis'` fail-closed claim readiness (`extractClaimReadiness()`).
- **AstroQ (`https://astroq.ai3discovery.com/docs#cli`)**: cross-origin redirect auth stripping (`stripCrossOriginAuthOnRedirect()`), local-mirror-only `stored=1` parameter contract (`buildLocalOnlyParams()`), `signin_url` extraction on `429` (`classifyRateLimitError()`), `mode_used` provenance field (`extractProvenance()`), chunk/allsky count verification (`normalizeCatalogSnapshot()`), and `canary_ok`/`model_id`/`weights_sha256_prefix`/`build_sha256` gate metadata (`classifyServiceGate()`).
- **NextRxiv (`https://nextrxiv.org/docs`)**: pinned vs offered-unpinned public key trust anchor distinction (`verifyAuditReceiptSignature({ pinnedKeyIds, offeredKey })`), `key_version`/`key_rules`/`actor_kind`/`data_trust_notice` provenance fields (`extractProvenance()`), credential-stripping public remote URL sanitizer (`sanitizePublicRemoteUrl()`), child-safe `LESSSECURE=1` + auth-stripped env builder (`buildChildSafeEnv()` in scaffolded `cli/config-store.mjs`), and hardened `scripts/install-cli.sh` (Node check, shebang check, `node --input-type=module --check`, 64-hex SHA-256 check, atomic same-FS replace).

## Roadmap (researched, not implemented in v0.15.0)

- IETF `draft-das-agent-network-egress-finality-00`: https://datatracker.ietf.org/doc/draft-das-agent-network-egress-finality/ — multi-hop connection-generation-bound egress finality across external gateways.
- IETF `draft-ietf-wimse-aims-01` (https://datatracker.ietf.org/doc/draft-ietf-wimse-aims/) & `draft-klrc-aiagent-auth-03` (https://datatracker.ietf.org/doc/draft-klrc-aiagent-auth/) — workload-level AI identity federation.
- *AgentBridged Sandbox* (`arXiv:2612.38059`, https://arxiv.org/abs/2612.38059) & *EpiFork* (`doi:10.6084/m9.figshare.35515147.v3`, https://doi.org/10.6084/m9.figshare.35515147.v3) — multi-agent private/public dual-sandbox and epistemic context forking architectures.
- *Request-Race Vulnerabilities in LLM-Generated Web Backends* (`doi:10.20944/preprints202612.2768.v1`, https://www.preprints.org/manuscript/202612.2768/v1) & *LLaDA3.0-Live* (`arXiv:2612.44721`, https://arxiv.org/abs/2612.44721) — dynamic SQL Check-Then-Act trace repair and full-duplex background voice delegation.
- *CapSeal* (`arXiv:2604.16762`), *Aegis OS* (`arXiv:2611.08516`), *MCP-Secure* (`doi:10.1109/OJCS.2026.3664314`) — OS/kernel-level capability sealing and socket-level local identity pinning.
- RFC 9111 / RFC 5861 / RFC 8246 (`stale-while-revalidate` shared HTTP caching): https://www.rfc-editor.org/rfc/rfc9111 — single-file ETag/304 reuse and single-file local voice snapshots are implemented; shared multi-client HTTP caching remains roadmap.
- openmoat session taint (data labels, lethal-trifecta, encoded egress): https://openmoat.dev/docs/session-taint/ — outside a single-origin pinned proxy.
- *MCP-SandboxScan* (`arXiv:2601.01241`), *Verifiable Manifest Signing* (`arXiv:2601.23132`), OWASP 3rd-party MCP server security guide 1.0: https://genai.owasp.org/resource/cheatsheet-a-practical-guide-for-securely-using-third-party-mcp-servers-1-0/ — dynamic MCP fuzzing (Docker/eBPF), remote manifest signing, MCP gateway/registry.
- OSS to evaluate later: `microsoft/quicksand` (https://github.com/microsoft/quicksand, disposable QEMU microVMs), `duriantaco/skylos` (https://github.com/duriantaco/skylos, local AI PR gate), `stacklok/toolhive` (https://github.com/stacklok/toolhive, MCP runtime platform), `treeol/hisn` (https://github.com/treeol/hisn, rootless Rust Linux sandbox), `dyokto/laissez` (SPIFFE workload identity), `opengrep/opengrep`, `eclipse-biscuit/biscuit`, `animir/node-rate-limiter-flexible`, `connor4312/cockatiel`, `open-telemetry/semantic-conventions` — all heavy or external-infrastructure approaches, intentionally left out of the zero-dependency offline runtime.
