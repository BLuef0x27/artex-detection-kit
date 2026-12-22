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

**`artex-*` operational User-Agents (newly reported, Corelight [24] citing Datadog AWS
telemetry).** A family of ARTEX operational UAs seen in cloud activity:
`artex-audit/1.0`, `artex-pentest/1.0`, `artex-readonly/1.0`, `artex-spawn/1`,
`artex-verify/1.0`, `ARTEX-worker/1.0`, plus `ARTeX-authorized-pentest`, `artex-selfupdate`
(the self-updater) and the canary string `artex-i21861-canary`. **Confidence: medium** — seen
in AWS telemetry with no vendor fidelity rating, and trivially changed: Microsoft [23] states
operators "can and do vary … user agent string" to evade static rules. Treat these as **hunt
leads, not blocks**. The durable move is a **case-insensitive substring hunt for `artex`** in
any User-Agent (Corelight's `/artex/i`; SentinelOne recommends alerting on `(?i)artex`) —
which Suricata **9001001** already does (`artex`, nocase).

**Do not mislabel adjacent frameworks as ARTEX.** Corelight [24] lists these alongside ARTEX,
but they are *other* agentic offensive tools — attribute them correctly: **HexStrike-AI**
(`Mozilla/5.0 (Compatible Exploit)`, `HexStrike-HTTP-Framework/1.0`,
`HexStrike-BrowserAgent/1.0`), **CyberStrikeAI** (`CyberStrikeAI/…`,
`CyberStrikeAI-WebShell/1.0`) and **PentAGI** (`PentAGI/1.0`).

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

### Captured TLS fingerprint (lab, 2026-12-22)

Captured first-hand from the live enrichment prober (`BaaRai/ARTEX`, built with **Go 1.26.10**)
probing a TLS listener in the lab. JA4 computed per the FoxIO spec and validated against its
worked example.

| | Value |
|---|---|
| **JA3** | `8a9d5d0f12f7d43ee3af1c51d2998d99` |
| **JA4** | `t13i181000_85036bcba153_d41ae481755e` |
| JA4 decoded | TLS 1.3 · no SNI (IP target) · 18 ciphers · 10 extensions · no ALPN |

The JA4 tail **`_85036bcba153_d41ae481755e`** (cipher-hash + extension/sig-alg-hash) is
independent of SNI and ALPN, so it holds whether the prober probes an IP or a hostname — a
hostname target only flips the `i`→`d` and the extension count (`t13d181100_…`, same tail).
Matching that tail (`ja4.hash; endswith`) catches both. Caught on the wire by **Suricata
9001008**.

> **Important — this fingerprints the Go stdlib TLS client, not ARTEX uniquely.** The prober
> sets no custom cipher suites, so JA3/JA4 is the **Go 1.26 `crypto/tls` default ClientHello**;
> other Go 1.26 tools using default TLS share it, and it **shifts across Go versions** (a Go
> 1.22 build gave a different JA3 in testing). Treat it as medium-confidence on its own and
> pair it with the prober's behavioral tell — a `GET` with a User-Agent but **no `Accept`
> header**, `Connection: close`, no cookies, no redirects followed, correlated with recon-style
> path breadth from one source (`splunk-web-ua-path-diversity.spl`). Re-capture against the Go
> version of the build you are chasing.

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

> **First-hand verification (2026-12-22).** The `panda0x123/artex-ymh` markers below were
> re-checked directly against that fork's live source (latest push 2026-09-19) — all still
> present — rather than only via the vastzero analysis, and a few extra source locations are
> folded into the rows. Note the **original `Autumn-27/ARTEX` upstream is now removed (GitHub
> 404)**, so references to “the Autumn-27 tree” can no longer be re-checked there; the live
> continuations are `BaaRai/ARTEX` (now the largest), `RuoJi6/ARTEX` and `jiwoochris/artex-global`.

### panda0x123/artex-ymh (mirror: ChaNg1o1/artex-ymh) — intranet operations subsystem [18]

~6,500 lines of added offensive Go across 34 files: encrypted webshells, chisel/suo5
tunnels, honeypot detection, credential harvesting, and an `LD_PRELOAD` bypass.

| Indicator | Value | Where | Side | Notes |
|---|---|---|---|---|
| Encrypted-webshell client UA | `Mozilla/5.0 (ARTEX)` | `session/http_shell_enc.go:259`, `session/http_shell.go:257` | network | AES-256-GCM POST with `Content-Type: text/plain`; 0–64 random padding bytes prepended per frame to defeat length analysis. Already caught by Suricata **9001001** (`artex`, nocase). |
| Console cookie variant | `artex_gate` | fork | network | A second console cookie alongside `artex_token`. Suricata **9001007**. |
| Webshell KDF domain-separation labels | `artex-enc-v1`, `artex-mac-v1` | `session/shelltpl/php_enc.php.tpl:40,42,56,58`, `session/shellgen.go:151`, `session/http_shell_enc.go:181,219` | host (file content) | `shellgen.go`'s `obfuscatePHP` splits these literals into concatenated single-quoted fragments (e.g. `'artex-'.'enc-v1'`) in the **deployed** shell — so a flat string match on disk can miss them. Match the fragment stems (`artex-enc`, `artex-mac`) or key on the network UA / protocol shape instead. Good YARA / `grep -r` seed. |
| Webshell filename pattern | `{cache\|sys\|img\|db\|conf\|util\|lib\|api}_{hex}.{php\|jsp}` | `session/shellgen.go` | host | e.g. `cache_9f3a1c7b.php`. Combine with the label match above. |
| Tunnel probe sentinels | `ARTEX_<tag>_OK`, `…_FAIL`, `…_FILTERED`, `…_REFUSED` | `probeCmd` | host/log | Deterministic markers in shell output from chisel/suo5 reachability probes. |
| `LD_PRELOAD` bypass object | magic bytes `ARTEXLDPATHv1\x00\x00\x00` (16 B) | emitted by `session/ldpreloadgen/main.go:52`; slot parsed in `session/bypass.go:41`; lands in an embedded x86-64 `.so` | host (file content) | Precompiled shared object that bypasses PHP `disable_functions` when `mail()`/`putenv()` remain. Scan web/upload dirs for the magic string. |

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
| `markmini1234/ARTEX-Ultra` [28] | Built on `jiwoochris/artex-global`; `go.mod` module path still `github.com/Autumn-27/artex`; container `ghcr.io/jiwoochris/artex-global` and the in-app self-update still resolve to the `jiwoochris` namespace (until Ultra cuts a release); adds env `ARTEX_SETUP_TOKEN` / `ARTEX_ADMIN_PASSWORD`, path `data/secrets/secret.key` (0600), `sec_*` DB tables, endpoint `POST /api/v1/security/taxii/discover` | Keeps `ARTEX_PG_DSN`, db `artex`, ports 8787/8788 and the `[auth] Setup token:` log line — **caught by existing rows**. README is **self-described defensive/research edition** (AGPL-3.0, Korean-law notices): track as a **provenance reference, not an attribution**. |

A community tracker of **47 ARTEX forks/mirrors** (stars, version, last push) is maintained at
`artex.sh` — useful for keeping this table current after the original repo was deleted.

## Newly confirmed host and behavioral indicators (Microsoft / Corelight / artex-global, Nov–Dec 2026)

A later pass verified the following against three primary sources: **Microsoft Threat
Intelligence [23]**, **Corelight Labs [24]** and the **`jiwoochris/artex-global` defender
repo [25]**. They supplement — not replace — the source-read rows above.

### Console / persistence (host — Corelight [24], rated high fidelity)

| Indicator | Value | Notes |
|---|---|---|
| Console-probe files | `artex-probe-*` (five-digit, roughly incrementing suffix; regex `^artex-probe-`) | High fidelity. |
| Persistence accounts | `ArtexProbe` accounts (often incrementing numbers, plaintext passwords) | Created for persistence. |
| Fixed console-login user | `ARTEX` (username in `POST /api/auth/login`) | The console's built-in login identity. |
| Self-update archive name | `^artex-\d+\.\d+\.\d+-(linux\|darwin\|windows)-(amd64\|arm64)\.zip$` | Fetched by the self-updater (UA `artex-selfupdate`). |

### Built-in recording MITM proxy (host — artex-global [25] + Corelight [24])

ARTEX records target traffic through a built-in MITM proxy, which leaves durable host tells:

- Default server listen port **`:8787`**; recording proxy **`127.0.0.1:8788`**.
- CA file **`mitmproxy-ca-cert.pem`**; a subprocess carrying **both** an injected `HTTP_PROXY`
  (or proxy-CA-path) env var **and** a mitmproxy CA-trust var is a specific tell.
- Corelight [24] independently flags TLS certificates **re-signed by ARTEX's recording proxy**.

### Additional PostgreSQL tables and audit marker (host — artex-global [25])

Alongside `exploration_nodes` (above), the schema carries `assets`, `companies`, `activity`
and an `agent_prompts` seed. The guard/audit log also stamps the marker
**`【ARTEX 平台管控·非目标防御】`** — a useful log-hunt string, in the same family as the
`<!-- ARTEX_WORKER_CHAT:` / `[投放]` / `[清理]` markers above.

### Behavioral (Microsoft Threat Intelligence [23], verbatim)

Microsoft states **"the most reliable and durable signal of ARTEX activity is behavioral."**
Confirmed observations (not fixed thresholds — Microsoft gives no single magic number):

- One **Storm-0940** campaign: **151,000+ failed sign-ins, peaking ~2,900 failures/minute**;
  ARTEX agents **added credentials to applications**, and an application **assigned itself the
  Global Administrator role**.
- ARTEX agents used **curl + netcat to download RATs**, and **curl with rotating `webhook.site`
  URLs** to deliver scripts and exfiltrate command output — a cheap, durable egress hunt.
- ARTEX sends **hundreds of requests** to learn allowed paths; traffic bursts at intervals
  indicate automation. Microsoft gives **no** fixed path/error count in the text verified here,
  so this kit does **not** assert one — tune path-breadth/error-rate rules to your own baseline.

The failed-sign-in burst above has a runnable Sentinel hunt:
[`sentinel-artex-entra-spray.kql`](siem-edr/sentinel-artex-entra-spray.kql) flags many distinct
target accounts failing (`ResultType` 50126 / 50053 / …) from few source IPs in a short window
(`T1110.003`) — the Sentinel counterpart to the kit's Splunk `cloud-identity-velocity` rule.
It is a behavioral shape, not a threshold Microsoft published.

**Service-principal sign-ins — the step after "added credentials to applications."** Microsoft's
narrative pairs a credential-add with the application then *acting* as that app; the sign-in that
bridges them lands only in the **service-principal** sign-in telemetry, not the user tables above.
Microsoft publishes a Defender XDR hunt over **`EntraIdSpnSignInEvents`** (requires Entra ID P2)
for this: service-principal sign-ins from one IP with `IsManagedIdentity == false`, a mix of
failures and at least one success, and/or an ARTEX/`norma` user agent. The failure codes it keys on
are the client-secret tells **`7000215`** (invalid client secret) and **`7000222`** (expired client
secret) — an agent trying secrets against an app. `EntraIdSpnSignInEvents.ErrorCode` is an **integer**
(`0` = success), unlike `SigninLogs.ResultType` which is a string. Runnable as
[`sentinel-artex-entra-spn-signin.kql`](siem-edr/sentinel-artex-entra-spn-signin.kql) (`T1078.004`/
`T1550`), with a Sentinel-native `AADServicePrincipalSignInLogs` fallback inline (that table has no
`UserAgent` column, so the UA clause is dropped there).

**Microsoft's named Entra audit operations and corroborating product alerts [23].** The self-grant
chain is driven by these `AuditLogs` `OperationName`s: `Add service principal credentials`,
`Add member to role`, and `Add app role assignment to service principal` — Microsoft's own hunt
correlates a **credential-add followed by a role/app-role assignment by the same identity within an
hour**, which is the cred-add→self-grant precursor to
[`sentinel-artex-entra-privrole-grant.kql`](siem-edr/sentinel-artex-entra-privrole-grant.kql). The
activity also lights up named vendor detections (useful as corroboration, not as hunt strings):
Defender XDR **"Application self-assigned Global Administrator role"**; Defender for Cloud Apps
**"Suspicious addition of application role assignments by service principal to itself"**; Defender
for Identity **"Suspicious service principal sign-in following credential addition"**; and Defender
Antivirus **`Behavior:Win64/ArtexAI`** on the host side.

### Cloud control-plane permission probing (SOC Prime [26] — secondary, low confidence)

> **Provenance caveat.** This is a **secondary** observation. SOC Prime lists it with **no
> upstream citation**, gives **no** cloud operation or log-table names, and does **not** tie it
> to ARTEX specifically (as opposed to agentic offensive frameworks in general) or to a named
> actor. Microsoft [23] does not state it. Treat it as a **behavioral hunt lead — not a match
> string, and not an ARTEX attribution.**

Agentic frameworks commonly test for write/permission access **without changing state**, which
leaves a "probe-then-revert / no-op" shape in cloud control-plane logs:

- **Azure:** a **write-then-delete of a throwaway blob** — a create of a short-lived object
  immediately followed by a delete of that same object, to confirm write permission. Hunt
  Storage diagnostic logs / `AzureActivity` for a create and delete of the **same blob within
  seconds**, from **one principal**, with no intervening read or use. (The source names no
  operation; map to your own `StorageBlobLogs` `OperationName` values, e.g. `PutBlob` →
  `DeleteBlob`.)
- **AWS (paired by the same source):** EC2 API calls with **`--dry-run`** that test IAM
  permissions without performing the action. These surface in CloudTrail as dry-run attempts
  (a successful permission check returns `errorCode` `Client.DryRunOperation`).
- **Entra (same no-op shape in identity):** a privilege or credential **added and then removed
  by the same actor within minutes** — add-then-remove a role member, an app role assignment,
  an owner, or service-principal credentials — confirms access without leaving a standing
  change. [`sentinel-artex-entra-audit-probe.kql`](siem-edr/sentinel-artex-entra-audit-probe.kql)
  pairs those `AuditLogs` operations per actor+target inside a short window and **trims the
  trailing-space operation-name quirk** flagged below before matching. Noisy against PIM / IaC —
  correlate, don't alert alone.

Both are **noisy on their own** — legitimate IaC and permission-check tooling do the same — so
they are only useful when **correlated with other ARTEX signals** above (the `artex-*` UA
family, rapid request bursts, the enrichment-prober fingerprint). Do not alert on them alone.

> **See also — community detections & a replay corpus (references, not sources; verify before
> use).** For concrete, independently-built queries covering the cloud control-plane behaviours
> Microsoft [23] attributes to ARTEX (Global Admin granted **outside PIM**, app secret/cert added,
> VM Run Command, storage SAS/key listing), **ShanHolo's "ARTEX Detection Engineering" series
> [29]** publishes KQL (Sentinel), ES|QL (Elastic) and Sigma triplets. That repo carries **no
> license**, so it is a reference only — **nothing has been copied** here; its rules are also
> *experimental* and tuned to one synthetic dataset, so re-baseline before deploying. (One
> practical trap it flags: Entra audit **operation names carried a trailing space** in that
> corpus — trim/normalize before matching.) The dataset, **"ARTEX vs Mizan Chain"
> (AIR-DS-2026-001, Renzon Cruz) [30]**, is a ~401 GB multi-source capture
> (Sentinel/Defender XDR/Entra/M365/ELK/Zeek+Suricata/PCAP/memory/disk/KAPE) of a single simulated
> ARTEX intrusion ending in a **Global-Administrator tenant takeover** — useful for **replay-testing**
> this kit's cloud and web rules. It is **CC BY-NC 4.0 (credit required, non-commercial)**, gated
> behind a Hugging Face login, and **v1.0.0 ships unlabelled** (attack timeline and fired-alert
> ground truth are slated for v1.2.0). Its disk/memory images contain **live attacker tooling and
> web shells — handle only in an isolated environment.**

**Replay-validate this kit's identity hunts against the Mizan Chain corpus [30].** That run is
the full agentic kill-chain this kit's three Entra hunts are built for, stage by stage: the
Entra sign-in attack → [`sentinel-artex-entra-spray.kql`](siem-edr/sentinel-artex-entra-spray.kql)
(`T1110.003`); control-plane permission testing → [`sentinel-artex-entra-audit-probe.kql`](siem-edr/sentinel-artex-entra-audit-probe.kql)
(`T1098`/`T1526`); and the end-state Global-Administrator takeover →
[`sentinel-artex-entra-privrole-grant.kql`](siem-edr/sentinel-artex-entra-privrole-grant.kql)
(`T1098.003`), which flags a privileged directory role (Global Administrator and four other
privileged roles, matched by verified role-template GUID) being granted — highest fidelity when
an **app / service principal** grants it, the behavior Microsoft [23] attributes to ARTEX.
Because v1.0.0 ships unlabelled, use these as hunt leads to *find* the activity in the corpus,
not as a scored benchmark.

What the corpus's Entra logs (`law-mizan-soc`) confirmed, and the rules now encode:

- **Probe-then-revert is real and tight.** The clearest instance was `Add delegated permission
  grant` → `Remove delegated permission grant` on **Microsoft Graph** by one actor, repeated
  ~8× **milliseconds apart** — now the lead pair in `sentinel-artex-entra-audit-probe.kql`.
- **The takeover was a permanent, out-of-PIM Global Admin grant.** `OperationName`
  `Add member to role outside of PIM (permanent)`, `Category == "RoleManagement"`, with
  `Role.TemplateId 62e90394-…` / `Role.DisplayName "Global Administrator"` in
  `TargetResources.modifiedProperties` — a compromised admin **user** adding a staged
  `helpdesk.temp` account (not an app self-grant). `sentinel-artex-entra-privrole-grant.kql`
  flags the `OutsidePIM` case first.
- **The trailing-space quirk is genuine** — seen on `Update application – Certificates and
  secrets management ` (note the trailing space); the probe hunt trims before matching.
- **`ResultType` is a string** in `SigninLogs` (failures dominated by `"50053"` / `"50126"`) —
  the spray rule matches quoted codes, not integers.
- **An `agentType` field** rides on `InitiatedBy.user` / `TargetResources` (all `notAgentic`
  in this run), noted in the privileged-grant rule as a forward-looking agentic-actor signal.

## Console favicon fingerprint (cross-fork console identification — ReversingLabs [27])

ReversingLabs (2026-11-18) found that **every ARTEX fork's web console serves the same
favicon** — a 15,086-byte BMP embedded via Go `embed` (Next.js asset `favicon.1uboyqwm7-s27`)
— so a favicon-hash pivot finds consoles regardless of fork rebranding, UA spoofing or TLS.
The pivot surfaced **~969 live consoles**.

| Indicator | Value | Use |
|---|---|---|
| Console favicon mmh3 (`http.favicon.hash`) | `-576220750` | Internet-exposure hunt: Shodan `http.favicon.hash:-576220750`, Censys equivalent. |
| Console favicon sha256 | `8b567c0244f2dbee787165aea9c4ddabaaafb0fdb3b29899ac898c60a589856b` | Match the served favicon on a host you are triaging. |
| **Exception — AntiFox** | mmh3 `-1356779733` / `-397770841` (its own raw-PNG icons) | AntiFox re-themes the icon; pivot on these for that fork. |

**Scope/caveat:** this identifies an exposed **ARTEX console** (operator side), not an inbound
attack on your app — pair it with the enrichment-prober fingerprint and behavioral signals for
the inbound view. Verify the live favicon before acting; a fork can re-theme the icon (AntiFox
already has).

**Shared build-level core (ReversingLabs [27]):** all analyzed forks import
`github.com/projectdiscovery/blackrock` (a masscan-style address-permutation cipher) plus the
common `github.com/Autumn-27/norma` agent core — both confirmed in ARTEX-Ultra's `go.mod` too.
These are **build/SBOM-level** tells for triaging a captured binary or repo, **not** network
match strings.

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
| **Salt Typhoon, Storm-3358, Crystal Typhoon** (Microsoft [23]) | Directly verified against Microsoft's post: its full verbatim list of actors "integrating ARTEX into their tooling" is Storm-0940, Storm-3358, Onyx Sleet, Pearl Sleet, Crystal Typhoon, Salt Typhoon. |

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

**Additional primary sources (Nov–Dec 2026 verification pass)** — the "newly confirmed" and
`artex-*` UA additions above were each read against these, not taken from secondary summaries:

- [23] Microsoft Threat Intelligence, "What defenders need to know about ARTEX, the agentic
  AI framework threat actors abuse," 2026-11-25 — <https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/>.
  Behavioral-signal emphasis, the verbatim threat-actor list, Storm-0940 sign-in figures, and
  the "operators vary IP/User-Agent" caveat.
- [24] Corelight Labs, "Detecting and Hunting ARTEX with Corelight," 2026-11-24 (updated
  2026-12-01) — <https://corelight.com/blog/detecting-and-hunting-artex-with-corelight>. The
  `artex-*` UA family (per Datadog), the `(?i)artex` catch-all, `artex-probe-*` / `ArtexProbe`
  (high fidelity), recording-proxy TLS re-signing, and the HexStrike / CyberStrikeAI / PentAGI
  disambiguation.
- [25] `jiwoochris/artex-global` — third-party defender detections (Sigma + Suricata +
  host-triage) — <https://github.com/jiwoochris/artex-global>. Recording-proxy ports/CA,
  additional schema tables, and the guard/audit marker.
- [26] SOC Prime, "ARTEX Detection: Hunting Agentic AI Attack Activity," 2026-11-17 —
  <https://socprime.com/blog/artex-detection-hunting-the-ai-pentest-framework-turned-attack-platform/>.
  **Secondary** (detection vendor). Source of the cloud control-plane permission-probing hunt
  lead only; the claim is **uncited upstream** and not ARTEX-specific — see the caveat on that
  section. Its ready-to-deploy Sigma/AI rules sit behind SOC Prime's platform and were not read.
- [27] ReversingLabs, "Threat Researcher's Notebook: Detection Strategies for ARTEX and Related
  Forks," 2026-11-18 — <https://www.reversinglabs.com/blog/threat-researchers-notebook-detection-strategies-for-artex-and-related-forks>.
  The cross-fork console-favicon fingerprint (mmh3 `-576220750` / sha256, with the AntiFox
  exception) and the shared `projectdiscovery/blackrock` + `Autumn-27/norma` build-level imports.
- [29] ShanHolo, "ARTEX Detection Engineering" — community KQL (Sentinel) / ES|QL (Elastic) / Sigma
  series, 4 of 8 parts published (web + Azure/Entra cloud) —
  <https://github.com/ShanHolo/artex-detection-engineering>. **See-also, not a source, and carries
  NO license** — nothing copied; rules are experimental and tuned to the Mizan Chain corpus [30],
  so re-baseline before use.
- [30] Renzon Cruz, "AIR-DS-2026-001: ARTEX vs Mizan Chain," *Agentic Incident Response*, 2026 —
  <https://huggingface.co/datasets/r3nzsec/air-ds-2026-001-artex-mizan-chain>. ~401 GB multi-source
  telemetry (Sentinel/Defender XDR/Entra/M365/ELK/Zeek+Suricata/PCAP/memory/disk/KAPE) of one
  simulated ARTEX intrusion ending in Global-Administrator takeover — a replay-testing corpus for
  the kit's rules. **CC BY-NC 4.0 (credit required, non-commercial; commercial use needs a separate
  licence)**; Hugging Face login-gated; v1.0.0 is unlabelled; images contain live attacker tooling
  — isolate.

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
- [28] `markmini1234/ARTEX-Ultra` — derivative of `jiwoochris/artex-global` (self-described
  defensive/research edition, AGPL-3.0) — <https://github.com/markmini1234/ARTEX-Ultra>. Read
  2026-12-14: keeps the core console indicators; provenance survives in the container image and
  self-update namespace.
- `jaykwok/ARTEX` (removes `.gov`/`.edu` blacklists) — <https://github.com/jaykwok/ARTEX>
- Community fork tracker (47 forks/mirrors) — <https://www.artex.sh>

The original author's repo (`Autumn-27/ARTEX`), which this kit's upstream verification used,
was taken down; `RuoJi6/ARTEX` [17] is the de-facto public baseline. Where the two trees
differ (e.g. `artex-enrich/1.0`), both are noted above rather than one overwritten.
