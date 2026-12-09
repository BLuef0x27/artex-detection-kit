# ARTEX indicators of compromise (source-verified)

Host- and network-side indicators for determining whether **ARTEX itself is running** on
or near your infrastructure (a rogue console, a compromised jump host, an insider
deployment). These are **not** payloads an attacker sends to your web apps during an
engagement — ARTEX's console cookie, JWT subject and database name never leave the ARTEX
host in an attack against a third party. Use these for attribution and DFIR triage of a
host you suspect is running ARTEX, alongside the behavioral web-attack rules in
`detections/`.

The **fork tables further down** go beyond this: they include indicators that *do* land on a
victim host or cross the wire to it (encrypted-webshell User-Agents, on-disk webshell and
`LD_PRELOAD` artifacts, egress API-impersonation headers). Each fork row marks its **side**
(network / host / egress) so you know where to look.

## Provenance

Every row below was **verified by reading the upstream ARTEX source** (`Autumn-27/ARTEX`,
module `v2026.11.x`; replace with the commit you checked). File and line references are to
that tree and will drift across versions and forks — confirm against the build you are
chasing. Fork notes record where the most-rebranded public variant (`cskwork/scopeweaver`)
still carries the indicator.

A second independent analysis (**vastzero, "Threat Analysis: ARTEX AI Penetration Testing
Framework," OSINT Team, Nov 2026**) corroborates these values against the `RuoJi6/ARTEX`
reference baseline [17] and read the fork sources directly; its findings populate the
fork-specific tables below. Where the two analyses checked **different trees** (`Autumn-27`
vs `RuoJi6`) and disagree, both are noted rather than one overwritten. Bracketed reference
numbers like [3] point to the References list at the end of this file.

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
| `artex-enrich/1.0` (enrichment-prober UA) | **Confirmed in live traffic (AhnLab); present in the RuoJi6 baseline** | Set at `enrich/enrich.go:229–239` in the `RuoJi6/ARTEX` reference baseline per the vastzero/OSINT-Team analysis [17], and **independently confirmed in live traffic by AhnLab ASEC [4]**. It was *not* present in `enrich/enrich.go` in the `Autumn-27` tree we originally checked — tree/version drift, so confirm against the build you are chasing. Already caught on the wire by Suricata **9001001** (the `artex` alternation). |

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

## Fork-specific network and host indicators

These were read from the fork source by the vastzero/OSINT-Team analysis [17–21] (file:line
references are to each fork's tree and drift across versions). They do **not** replace the
durable indicators above — a fork keeps those unless noted — they are additional strings a
specific fork emits. Hunt case-insensitively.

### panda0x123/artex-ymh (mirror: ChaNg1o1/artex-ymh) — intranet operations subsystem [18]

~6,500 lines of added offensive Go across 34 files: encrypted webshells, chisel/suo5
tunnels, honeypot detection, credential harvesting, and an `LD_PRELOAD` bypass.

| Indicator | Value | Where | Side | Notes |
|---|---|---|---|---|
| Encrypted-webshell client UA | `Mozilla/5.0 (ARTEX)` | `session/http_shell_enc.go:253–265` | network | AES-256-GCM POST with `Content-Type: text/plain`; 0–64 random padding bytes prepended per frame to defeat length analysis. Already caught by Suricata **9001001** (`artex`, nocase). |
| Console cookie variant | `artex_gate` | fork | network | A second console cookie alongside `artex_token`. Suricata **9001007**. |
| Webshell KDF domain-separation labels | `artex-enc-v1`, `artex-mac-v1` | `session/shelltpl/php_enc.php.tpl` | host (file content) | The obfuscator splits these literals, but partial matches on `artex-enc` / `artex-mac` in web-writable file content still locate deployed PHP webshells — a good YARA / `grep -r` seed. |
| Webshell filename pattern | `{cache\|sys\|img\|db\|conf\|util\|lib\|api}_{hex}.{php\|jsp}` | `session/shellgen.go` | host | e.g. `cache_9f3a1c7b.php`. Combine with the label match above. |
| Tunnel probe sentinels | `ARTEX_<tag>_OK`, `…_FAIL`, `…_FILTERED`, `…_REFUSED` | `probeCmd` | host/log | Deterministic markers in shell output from chisel/suo5 reachability probes. |
| `LD_PRELOAD` bypass object | magic bytes `ARTEXLDPATHv1` | embedded x86-64 `.so` | host (file content) | Precompiled shared object that bypasses PHP `disable_functions` when `mail()`/`putenv()` remain. Scan web/upload dirs for the magic string. |

**Honeypot / decoy evasion — this directly affects the kit's deception layer.** The fork's
`honeydetect/` module passively scores **11 signatures** to flag deception products —
**Cowrie** (SSH banner, confidence 0.99), **OpenCanary, Kippo, Glastopf, HFish, Dionaea** —
across four layers (L0 passive Shodan/Censys/Quake lookups and L1 static fingerprints are
implemented; L2 active probes and L3 post-login checks are specified only). A hashed egress
filter blocks outbound commands containing registered secrets, and a **tarpit breaker trips
after 40 fetches per host** by default (independent analysis: Huntback.io [7]). Implications
for `deception/`: a canary advertising a stock honeypot banner can be fingerprinted and
skipped, so harden decoy banners away from default Cowrie/OpenCanary strings; and treat a
burst of ~40 fetches from one source followed by silence as possible decoy-aware backoff.

### HuuDoe/artex-fork — API impersonation and anti-fingerprinting [19]

| Indicator | Value | Where | Side | Notes |
|---|---|---|---|---|
| `opencode` CLI impersonation UA | `opencode/latest/2.1.1/cli` | `norma/llm/anthropic.go:37–48` | egress (proxy log) | Impersonates the opencode CLI against the Anthropic Messages API. **FP risk:** genuine opencode users send this too, so the blunt UA rules deliberately do **not** block it — key on the header *set* below. |
| opencode impersonation headers | `x-opencode-client: cli`, `x-opencode-session`, `x-opencode-session-id`, `x-session-affinity`, `x-session-id`, `anthropic-beta: interleaved-thinking-2025-05-14`, synthetic `traceparent` | same | egress | Session id format `ses_` + 24 hex, generated once per process and reused across all requests. |
| Codeium/Windsurf spoof | header `windsurf-api-key`; TCP port **6080**; host `server.codeium.com`; Devin IDE version `3000.11.228` (static) | `norma/llm/windsurf/windsurf.go:254–271` | egress | The static `3000.11.228` version will not track real Devin client updates. |
| Anti-fingerprint browser | **CloakBrowser** — 87 C++ Chromium patches defeating JA3/JA4, canvas, WebGL, `navigator.webdriver`, WebRTC leak | fork | — | Only the *browser* is cloaked; the enrichment prober and WebFetch keep the Go HTTP stack, so the enrichment-prober fingerprint above and the behavioral rules still fire (S-RM [12]). |

### Other forks

| Fork | Net-new indicator / change | Notes |
|---|---|---|
| `cskwork/scopeweaver` [21] | Self-update UA `scopeweaver-selfupdate`; renamed binaries/guard markers; removed OPSEC block | Still carries `artex_token`, JWT subject `ARTEX`, PostgreSQL db `artex`. Suricata **9001001** / **9001006**. |
| `IcebergN2026/artex-ld` [20] | `trace_cleaner` anti-forensics agent (prompt-level); lowercase `artex` guard marker | See the anti-forensics note below. |
| `Xiao1an/ARTEX-God` [22] | Prompt-only IoT/MQTT/satellite skills; FOFA import | Zero compiled offensive code. |
| `jaykwok/ARTEX` | Removes `.gov` / `.edu` blacklists and safety guards | Raises risk to government/education targets. |

A community tracker of **47 ARTEX forks/mirrors** (stars, version, last push) is maintained at
`artex.sh` — useful for keeping this table current after the original repo was deleted.

## Anti-forensics: what "cleanup" does and does NOT remove

The `artex-ld` fork's `trace_cleaner` agent, and the upstream `[投放]`/`[清理]` (delivery /
cleanup) logging convention, **deliberately preserve footholds**. By its own configuration,
cleanup only removes *test-process files* and reverses *SQLi / stored-XSS test writes*. It
**keeps**:

- deployed **webshells** and other **footholds**,
- **forensic / evidence** material it created,
- **new accounts, configuration changes and cron / scheduled tasks** (these are listed for
  manual cleanup, not removed).

**IR implication:** the absence of scanner/tool droppings does **not** mean the host is clean.
Hunt for persistence — web-writable `.php`/`.jsp` dropped since first contact, new local
accounts, unexpected cron/scheduled tasks, config drift — even where artifact cleanup clearly
ran. On a captured console, worker logs that register artifacts begin with `[投放]` and
cleanup results with `[清理]`; both are useful log-hunt strings.

## Known operators and campaigns (reported — context only, not match strings)

Attribution reported by multiple vendors via the vastzero/OSINT-Team analysis; single-source
in places, so verify before relying on it. These are **not** detection strings.

| Cluster (reporter) | Notes |
|---|---|
| **STORM-0940** (Microsoft, via Wiz [8]) | PRC-nexus; 2,250 M365 tenants, 151,000 login attempts; Quad7 / CovertNetwork-1658 botnet. |
| **VAPOR PANDA** (CrowdStrike [2]) | Chinese state-sponsored; 200+ organizations; BLOODALCHEMY deployed alongside ARTEX. |
| **UNC7228** (Google GTIG [3]) | PRC-nexus; overlaps STORM-0940. |
| **TAG-217** (Recorded Future [16]) | Infrastructure prep from 2026-08-17; YiiMP crypto toolkit. |
| **Onyx Sleet / Pearl Sleet** (Microsoft, via Wiz [8]) | DPRK; ARTEX use from late Oct 2026. |
| **Crafty Falcon** (CERT-In, via Brandefense [13]) | ARTEX + CyberStrikeAI / PentAGI / Cairn vs Indian BFSI. |
| **REAPER** (AhnLab ASEC [5]) | Magento / Adobe Commerce via CVE-2026-75650; IRC C2 channel `#mg_master`. |

Named victims include Shinhan Bank, KB Kookmin Bank, Hana Bank [1], ~20 Japanese companies
[3], and 67,000+ individuals [16].

**Behavioral TTP worth a hunt:** Google GTIG observed ARTEX enumerating **110,000+ Active
Directory objects** and deploying **JSP webshells via MySQL general-log redirection** [3]
(`SET GLOBAL general_log_file='…/x.jsp'; SET GLOBAL general_log=ON;`). If you keep
MySQL/MariaDB audit or query logs, alert on `general_log_file` being pointed at a web-served
path together with `general_log` being toggled on — a high-fidelity, provider-agnostic
SQL→RCE signal that no UA spoofing or browser cloaking hides.

## References

**Primary sources** — the two analyses this enrichment draws on (open them to verify every
claim here):

- vastzero, "Threat Analysis: ARTEX AI Penetration Testing Framework," *OSINT Team*, Nov 2026
  — <https://vastzero.medium.com/threat-analysis-artex-ai-penetration-testing-framework-ad1bf84166e3>
  (mirror: <https://osintteam.blog/threat-analysis-artex-ai-penetration-testing-framework-ad1bf84166e3>).
  Source of the fork tables, the `RuoJi6` baseline file:line references, the attribution and
  the behavioral TTPs below. The author notes the analysis is time-constrained, that some
  claims are single-source, and that readers should independently verify before operational use.
- SOCFortress, "ARTEX Agentic AI Offensive Framework — Analysis & Defense Strategies,"
  *Medium*, Nov 2026 — <https://socfortress.medium.com/artex-agentic-ai-offensive-framework-analysis-defense-strategies-c3f2d01415b6>.
  Defensive guidance (exposure reduction, egress control, rate-limiting, deception) that
  corroborates this kit's layers; contains no new atomic IOCs.

**Vendor / threat-intel reporting** (bracket numbers as cited by the vastzero analysis;
publisher domains are those it listed — follow each to the publisher's own permalink):

- [1] CrowdStrike, "ARTEX Targets South Korean Finance" — crowdstrike.com
- [2] CrowdStrike, "VAPOR PANDA Uses ARTEX" — crowdstrike.com
- [3] Google GTIG, "ARTEX and Friends Enter Agentic Offensive Frameworks" — cloud.google.com
- [4] AhnLab ASEC, "Analysis of the Infrastructure of ARTEX" (confirms `artex-enrich/1.0` and `norma/0.4` in live traffic) — asec.ahnlab.com
- [5] AhnLab ASEC, "The Birth of Copy Cat" (REAPER) — asec.ahnlab.com
- [7] Huntback.io, "ARTEX Fork Learns to Spot Honeypots" — huntback.io
- [8] Wiz, "ARTEX in the Wild: STORM-0940 Expands Targeting" — wiz.io
- [12] S-RM, "Lessons from Responding to Agentic AI Attacks" (CloakBrowser / behavioral detection) — s-rminform.com
- [13] Brandefense, "ARTEX AI Pentest Framework Profile" (Crafty Falcon / Indian BFSI) — brandefense.io
- [16] Recorded Future, "TAG-217 and ARTEX: South Korean Banks" — recordedfuture.com

**Fork source trees** (verify `file:line` against the exact commit you are chasing):

- [17] `RuoJi6/ARTEX` — reference baseline — <https://github.com/RuoJi6/ARTEX>
- [18] `ChaNg1o1/artex-ymh` (panda0x123) — intranet operations subsystem — <https://github.com/ChaNg1o1/artex-ymh>
- [19] `HuuDoe/artex-fork` — API impersonation / CloakBrowser — <https://github.com/HuuDoe/artex-fork>
- [20] `IcebergN2026/artex-ld` — anti-forensics (`trace_cleaner`) — <https://github.com/IcebergN2026/artex-ld>
- [21] `cskwork/scopeweaver` — <https://github.com/cskwork/scopeweaver>
- [22] `Xiao1an/ARTEX-God` — <https://github.com/Xiao1an/ARTEX-God>
- `jaykwok/ARTEX` (removes `.gov`/`.edu` blacklists) — <https://github.com/jaykwok/ARTEX>
- Community fork tracker (47 forks/mirrors) — <https://www.artex.sh>

The original author's repo (`Autumn-27/ARTEX`), which this kit's upstream verification used,
was taken down; `RuoJi6/ARTEX` [17] is the de-facto public baseline. Where the two trees
differ (e.g. `artex-enrich/1.0`), both are noted above rather than one overwritten.
