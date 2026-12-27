# v0.2.0 migration and deployment boundaries

## Credentials and the proxy

The 70-byte API key format and peppered HMAC verification are unchanged. The proxy now forwards only allowlisted request headers and bounded response headers. Responses carry no-store; redirects remain refused. Place the proxy outside the agent sandbox; restrict access to the local listener or socket using OS/sandbox permissions and do not put credentials into the agent process environment. Do not treat loopback alone as proof of an isolated process identity. Literal redaction cannot stop arbitrary transformations of secrets by an untrusted upstream.

## PostgreSQL

Track A only accepts read-only on and positive timeout overrides no greater than defaults. These are application-level precautions; they are not a DB role boundary.

Track B generates a dedicated administrator-controlled `agent_api.agent_role_scopes` mapping (schema configurable). Empty mapping denies access. Provision credentials separately; the generator makes no known working login password. Give separately scoped consumers distinct authenticated DB logins, and have a trusted administrator populate only approved role/scope rows. The scope restriction uses authenticated `session_user` and restrictive RLS, not a mutable request/session GUC. Never directly apply a fresh-install DDL generator over an existing shared production schema. Inventory effective role membership, grants, functions, existing RLS policies and application access; migrate or replace old policies in a transaction on a disposable replica and verify independent login controls before rollout.

The revocation cache starts unhealthy. Call `onListenerReconnect()` only after LISTEN is confirmed; call `onListenerDisconnect()` immediately on any connection loss. Obtain a ticket via `beginLookup(keyId)` before reading the authoritative ledger. Validate the active credential, policy and absolute expiry against that record; then use `set(keyId, value, {expiresAt, ticket})` with expiry in epoch milliseconds. A notification invalidates cached snapshots and in-flight tickets; disconnected or expired records are not cached. Cache misses require authoritative revalidation; a cache is never an authentication authority. Do not use a shared cache across separate trust domains.

## Generated CLI and pagination

The list API returns `{items: [], truncated: boolean, next_cursor: string|null}`; get/summary return `{data: object}`. A server must validate the requested fields, page size, and signed cursor against its current principal and filters. One command consumes at most one page; no automatic unbounded pagination. Field projection accepts the six declared scalar fields, list defaults to 25 rows (max 100), and summaries are bounded server-defined objects. The UTF-8 response and serialized output caps are 1 MiB; timeout 15 seconds. An oversized or malformed response yields a nonzero exit plus one structured problem, not partial data.

For a literal local credential broker, the generated CLI accepts the trusted deployment setting `AGENT_CLI_KIT_PROXY_ORIGIN=http://127.0.0.1:<port>` (or bracketed IPv6 loopback). It uses direct local HTTP independent of ambient HTTP proxy settings, retains the validated route/query, and sends no credential itself. With no broker setting it uses the configured remote HTTPS endpoint without a raw key. Socket authentication and isolation remain deployment responsibilities.

For `--format ndjson`, each item has `type: item` and the final line has `type: meta`, count, truncated and next_cursor. Consumers require exit 0, terminal metadata and matching count; a valid partial line is not completion. `--fields`, `--page-size` and `--cursor` support progressive requests; `schema` and `--help` are offline. Restart pagination after upgrade: v1 cursors are rejected, v2 uses a strict bounded JSON filter and expires within 10 minutes. Valid ordinary JSON filter hashes retain their deterministic ordering, but ambiguous non-finite values, undefined, unsafe integers, Dates/custom objects, getters and sparse arrays are refused. Recompute filters from typed wire input, not JavaScript objects with implicit coercion.

## Audit

The v2 report preserves 24 control IDs and existing finding counters but adds per-control static scope evidence, explicit unmeasured states and incomplete reasons. `ok` is a legacy no-observed-findings indicator for nonempty eligible scope, not an all-controls pass. Source snippets are suppressed; relative file/line anchors support local investigation without echoing raw secrets. Skip accounting does not count unread files as examined. For gating use `--fail-on-finding --fail-on-incomplete`: observed findings exit 65, incomplete only exits 75. An empty project is incomplete. Actual PostgreSQL fixture checks are separate and do not certify a deployment.
