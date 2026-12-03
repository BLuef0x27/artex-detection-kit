# ARTEX indicators of compromise (source-verified)

Host- and network-side indicators for determining whether **ARTEX itself is running** on
or near your infrastructure (a rogue console, a compromised jump host, an insider
deployment). These are **not** payloads an attacker sends to your web apps during an
engagement — ARTEX's console cookie, JWT subject and database name never leave the ARTEX
host in an attack against a third party. Use these for attribution and DFIR triage of a
host you suspect is running ARTEX, alongside the behavioral web-attack rules in
`detections/`.

## Provenance

Every row below was **verified by reading the upstream ARTEX source** (`Autumn-27/ARTEX`,
module `v2026.11.x`; replace with the commit you checked). File and line references are to
that tree and will drift across versions and forks — confirm against the build you are
chasing. Fork notes record where the most-rebranded public variant (`cskwork/scopeweaver`)
still carries the indicator.

## Durable identity indicators (consistent across forks)

| Indicator | Value | Where (verified) | Notes |
|---|---|---|---|
| Console/API auth cookie | `artex_token` | `server/auth.go` (cookie read; also `?token=` query and `Authorization: Bearer`) | Kept by ScopeWeaver. Network rule: Suricata **9001006**. |
| JWT subject (HS256) | `ARTEX` | `server/auth.go` (`signJWT`, `Subject: "ARTEX"`) | Inside the signed token; a host/decoded-log indicator, not a clean wire match. |
| PostgreSQL database name | `artex` | `docker-compose.yml` (`POSTGRES_DB`, DSN) | Kept by ScopeWeaver. |
| PostgreSQL DSN env var | `ARTEX_PG_DSN` | `cmd/artex/main.go`, `docker-compose.yml`, `server/server.go` | Scrubbed from the environment after read (`scrubSecrets`). |
| DB table | `exploration_nodes` | `db/schema.sql`, `db/task_context.go`, `db/assets.go` | The per-task exploration graph. |
| Worker-chat marker | `<!-- ARTEX_WORKER_CHAT:` | `agent/worker.go` | Embedded in worker LLM transcripts/artifacts. |
| Worker session-id pattern | `exp<explorationID>-worker-i<intentID>` (fmt `exp%d-worker-i%d`) | `agent/worker.go`; side-question variant `task-%d-exp-%d-worker-i%d` in `sidequestion/capture.go` | Appears in logs and session handles. |
| MCP client name | `artex` | `mcphttp/client.go` | Sent when ARTEX drives an external MCP server. |

## User-Agent indicators — read the fine print

ARTEX's target-facing User-Agent is **operator-configurable and empty by default**
(`ARTEX_TARGET_USER_AGENT`, applied in `egress/egress.go`), so by default target requests
carry the underlying Go client UA (`Go-http-client/1.1`), not an ARTEX string.

| Indicator | Status | Notes |
|---|---|---|
| `norma/0.4` (WebFetch UA) | **Dependency-bound, plausible** | ARTEX pins `github.com/Autumn-27/norma v0.4.10` (`go.mod`, replaced by `BaaRai/Norma`). The `norma/0.x` UA is emitted by the norma library's WebFetch tool, not the ARTEX repo, and moves when that dependency bumps. AhnLab reports it in live traffic. |
| `artex-enrich/1.0` (enrichment-prober UA) | **NOT in current upstream** | Not present in `enrich/enrich.go` in the verified version; the prober sets no custom UA unless `ARTEX_TARGET_USER_AGENT` is configured. Treat as fork-specific or version-specific. |

## Enrichment-prober fingerprint (the strongest *inbound* signal)

The enrichment prober is the component that actually touches **your** servers during ARTEX
reconnaissance. Its HTTP client (`enrich/enrich.go`, `buildClient`) is a stable compound
fingerprint, verified in source and independent of any User-Agent string, so it survives
UA spoofing **and** the CloakBrowser fork (which only cloaks the browser, not this Go
client):

- `TLSClientConfig: InsecureSkipVerify: true` — accepts any/self-signed certificate
- `DisableKeepAlives: true` — one connection per request, `Connection: close`
- `CheckRedirect` returns `http.ErrUseLastResponse` — follows **no** redirects
- Sets **no `Accept` header** and no cookies — only a (default-empty) User-Agent
- Response body capped at ~1 MiB

To turn this into a production rule, **capture the JA3/JA4 hash and header order in your own
lab**: run ARTEX against a target behind a TLS-visible sensor (Suricata/Zeek with JA3/JA4
enabled, or a MITM proxy), record the enrichment prober's handshake and request, and add the
hash here. A JA3/JA4 match is far lower false-positive than header heuristics. Until then,
hunt for: `GET` requests with a User-Agent but **no `Accept` header**, `Connection: close`,
no cookies, no redirects followed — correlated with recon-style path breadth from one source
(see `splunk-web-ua-path-diversity.spl`).

## Case sensitivity

The `IcebergN2026/artex-ld` fork uses a lowercase `artex` guard marker where upstream uses
uppercase `ARTEX`. Keep detection patterns case-insensitive (Suricata `nocase`/`/i`,
ModSecurity `(?i)`); Sigma `|contains` is case-sensitive on some backends, so add both cases
where it matters.
