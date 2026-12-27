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
