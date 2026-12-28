# artex-detection-kit

[![validate](https://github.com/BLuef0x27/artex-detection-kit/actions/workflows/validate.yml/badge.svg?branch=main)](https://github.com/BLuef0x27/artex-detection-kit/actions/workflows/validate.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Detection and deception content for catching **ARTEX**, a self-hosted autonomous AI penetration-testing framework, and agents built the same way. The kit works across three detection layers, with dashboards on top:

| Layer | What it catches | Files |
|---|---|---|
| **SIEM / EDR** | Web server processes spawning shells and recon tools; offensive-tool staging on compromised hosts; high-velocity cloud credential spraying and recon; user-agent/path-diversity web scanning; outbound LLM-API egress from server-role hosts (on-host agent beaconing to its model) | `detections/siem-edr/` |
| **WAF / IDS / NSM** | Reported ARTEX User-Agents, unsigned-JWT (`alg:none`) auth bypass, OAuth `redirect_uri` probes, server-segment fetch of offensive tooling, ARTEX console auth cookie, and the JA4 enrichment-prober fingerprint — for **Suricata**, **Snort** (pfSense-ready), **Zeek**, and ModSecurity; plus a **UFW egress-block + log-feed** control (`docs/ufw-egress.md`) | `detections/waf-ids/` |
| **Host / DFIR** | Source-verified indicators that an ARTEX console/instance is running: `artex_token` cookie, JWT subject, DB name, env vars, session and worker-chat markers, enrichment-prober fingerprint | `detections/ARTEX-IOCs.md` |
| **AD / Kerberos (observed)** | **First-hand lab-observed** ARTEX-vs-AD behavior: AS-REP roasting (4768) + kerberoasting (4769) + the same-source dual-roast cadence, and the ARTEX-specific **`LD_PRELOAD` clock-skew shim** it auto-built to beat `KRB_AP_ERR_SKEW`. The Kerberos-event rules are tool-agnostic; the shim + cadence are the agent fingerprint | `detections/ARTEX-AD-observed.md`, `detections/siem-edr/*artex-ad-*`, `*timeskew*` |
| **Dashboards** | Sentinel workbook and Splunk dashboard for velocity detections, canary triggers, process-tree hits and honeypot activity | `dashboards/` |
| **Deception** | AWS decoy credentials and secrets wired to an instant alert, "context bomb" lure files that agents harvest and act on, and a low-interaction web honeypot that serves those lures and logs every probe | `deception/canaries/`, `deception/honeypot/` |
| **Hunting** | Offline hunter that applies the kit's indicators to telemetry you already have — honeypot events, web access logs, Suricata `eve.json` — and emits triaged JSONL findings with the same markers and the behavioral UA/path-diversity thresholds; the "point it at your logs" companion to the SIEM rules | `tools/artex_hunt.py` |

> **Scope.** This is defensive content. Deploy it only on systems you own or are authorized to protect. ARTEX is a legitimate assessment tool; these rules also fire on *authorized* ARTEX runs, so allow-list your own assessment hosts.

## Architecture

```mermaid
flowchart TB
    ATK["ARTEX (attacker)<br/>console :8787 · capture proxy :8788"]

    subgraph SENSE[Sensors - defense in depth]
        EDGE["Edge WAF / IDS / NSM<br/>Suricata · Snort · Zeek · ModSecurity<br/>sids 9001001-008 · 990010-012"]
        HOST["Host / EDR<br/>Sysmon · Defender · KQL / Sigma / EQL<br/>w3wp to shell · LD_PRELOAD time-shim"]
        CLOUD["Cloud<br/>CloudTrail / Entra<br/>spray · SPN sign-in · privrole grant"]
        DECEP["Deception<br/>honeypot · AWS canaries · context-bomb lures"]
    end

    HUNT["Offline hunter<br/>tools/artex_hunt.py"]
    SIEM["SIEM analytics<br/>Sentinel KQL · Splunk SPL · dashboards"]
    SOAR["SOAR<br/>correlate 2+ signals · enrich · tier"]
    ENF["Enforce<br/>WAF / FW / EDR block<br/>response/block_ip.py (pfSense·PAN-OS·Cloudflare·AWS)"]

    ATK --> EDGE
    ATK --> HOST
    ATK --> CLOUD
    ATK --> DECEP
    EDGE --> SIEM
    HOST --> SIEM
    CLOUD --> SIEM
    DECEP --> SIEM
    EDGE -. logs .-> HUNT
    DECEP -. logs .-> HUNT
    HUNT --> SIEM
    SIEM --> SOAR
    EDGE -->|"Bucket A: inline drop"| ENF
    SOAR -->|"reversible: auto · destructive: human approval"| ENF
```

Each layer assumes the one before it may be bypassed. An agent that slips past the WAF still has to execute something (EDR). An agent that executes quietly still tends to grab credentials and docs it finds, and the deception layer turns those into alerts.

## Repository layout

```
detections/
  ARTEX-IOCs.md                          Source-verified host/console indicators (DFIR, file:line)
  ARTEX-AD-observed.md                   First-hand lab-observed ARTEX-vs-AD behavior (2026-12-22)
  siem-edr/
    sentinel-artex-process-tree.kql      Defender XDR / Sentinel (DeviceProcessEvents)
    splunk-cloud-identity-velocity.spl   Splunk, aws:cloudtrail
    splunk-web-ua-path-diversity.spl     Splunk, web access logs (UA + path diversity)
    sentinel-web-ua-path-diversity.kql   Sentinel/Defender, web access logs (UA + path diversity)
    sentinel-artex-entra-spray.kql       Sentinel, Entra SigninLogs (password-spray burst; T1110.003)
    sentinel-artex-entra-spn-signin.kql  Defender XDR EntraIdSpnSignInEvents (service-principal secret-spray/sign-in burst; T1078.004/T1550)
    sentinel-artex-entra-audit-probe.kql Sentinel, Entra AuditLogs (probe-then-revert; T1098/T1526)
    sentinel-artex-entra-privrole-grant.kql  Sentinel, Entra AuditLogs (privileged role granted; T1098.003)
    sentinel-artex-llm-egress.kql        Defender XDR / Sentinel (DeviceNetworkEvents): LLM-API egress from server-role hosts
    splunk-artex-llm-egress.spl          Splunk, proxy/NGFW/Zeek: LLM-API egress from server-role hosts
    sigma-artex-behavioral.yml           Sigma collection: process_creation + webserver + tool-fetch
    eql-artex-web-to-shell.eql           Elastic EQL: web runtime -> shell/recon (process)
    eql-artex-web-to-tool-sequence.eql   Elastic EQL sequence: web->shell THEN recon tooling
    eql-artex-enrichment-prober-ja4.eql  Elastic EQL: enrichment-prober JA4 (network twin of sid 9001008)
    sigma-artex-ad-kerberos.yml          Sigma: AS-REP roasting (4768) + kerberoasting (4769)
    sentinel-artex-ad-kerberos.kql       Sentinel SecurityEvent: AS-REP + kerberoast + dual-roast cadence
    splunk-artex-ad-kerberos.spl         Splunk WinEventLog: same, with the same-source correlation
    eql-artex-ad-kerberos-burst.eql      Elastic EQL sequence: AS-REP THEN kerberoast from one source
    sigma-artex-timeskew-preload.yml     Sigma: the LD_PRELOAD clock-skew shim (ARTEX-specific)
    eql-artex-timeskew-preload.eql       Elastic EQL: LD_PRELOAD + SKEW_SECONDS time shim
  waf-ids/
    suricata-artex.rules                 Suricata SIDs 9001001-9001008 (incl. JA4)
    snort-artex.rules                    Snort port for pfSense (SIDs 9001001-9001007; no JA4)
    artex.zeek                           Zeek policy: UA/cookie/JWT/redirect/tool-fetch/console-port
    modsecurity-artex.conf               Rule IDs 990010-990012
deception/canaries/
  terraform/                             Decoy IAM user + secret + CloudTrail alarm
  decoys/context-bombs/                  Lure templates (placeholders only)
deception/honeypot/
  honeypot.py                            Stdlib-only web decoy, JSONL event log, summarizer
  Dockerfile, docker-compose.yml         Hardened container (non-root, read-only, caps dropped)
  tests/                                 End-to-end tests for every route and tag
tools/
  artex_hunt.py                          Offline ARTEX threat hunter: honeypot/web/eve logs -> triaged JSONL findings
  tests/                                 Unit + end-to-end tests
dashboards/
  sentinel/artex-detection-workbook.json Sentinel workbook (import via Advanced editor)
  splunk/artex_detection_overview.xml    Splunk Simple XML dashboard
  splunk/props.conf                      artex:honeypot sourcetype
docs/CONVERTING.md                       Convert the Sigma rules to SPL/KQL/EQL/ES|QL with sigma-cli
docs/ufw-egress.md                       UFW egress-block (console ports) + log-feed to the SIEM
docs/enforcement.md                      What is safe to block/drop vs detect-only, + the SOAR response playbook
response/
  block_ip.py                            Vendor-neutral IP-blocklist responder (pfSense/PAN-OS/Cloudflare/AWS WAF/NACL); dry-run default, allow-list, TTL, audit
  tests/                                 Offline unit tests (plans, guardrails, audit, TTL expiry)
.github/workflows/validate.yml           YAML, Sigma, JSONL, Terraform, dashboard, honeypot, hunter, EQL+Sigma-convert, Suricata -T, Snort lint, Zeek parse, ModSecurity load, responder checks
```

## Indicator provenance

ARTEX lets the operator set its target User-Agent (`ARTEX_TARGET_USER_AGENT`), and **the default is empty**. Requests then carry the underlying client's normal User-Agent (Go's `net/http`, curl, python-requests and so on). User-Agent rules therefore catch default or careless deployments only. The behavioral rules (process tree, velocity, JWT, deception) do not depend on the User-Agent.

Host- and console-side indicators that identify an ARTEX *deployment* (console cookie, JWT subject, DB name, env vars, session markers), each **verified by reading the ARTEX source with file:line**, live in [`detections/ARTEX-IOCs.md`](detections/ARTEX-IOCs.md). Those identify that ARTEX is *present*; they are not payloads an attacker sends to your web apps.

| Indicator | Status | Notes |
|---|---|---|
| Console / API on TCP **8787** | Verified in ARTEX source (`Dockerfile`, compose files) | Bound to `127.0.0.1` by default; exposed only when the operator changes `ARTEX_BIND_ADDR` |
| Capture proxy on TCP **8788** | Verified in ARTEX source | Included in SID 9001004 |
| Console cookie `artex_token`, JWT subject `ARTEX`, DB `artex`, `ARTEX_PG_DSN`, `exploration_nodes`, worker-chat marker, `exp%d-worker-i%d` session pattern | **Verified in ARTEX source** (file:line) | Identify an ARTEX *instance*, not an inbound attack. Full table + Suricata 9001006 in [ARTEX-IOCs.md](detections/ARTEX-IOCs.md) |
| Enrichment-prober HTTP fingerprint (`InsecureSkipVerify`, no keep-alive, no redirects, no `Accept` header) | **Verified in ARTEX source** (`enrich/enrich.go`) | The strongest *inbound* recon signal; UA-independent, survives CloakBrowser. **JA3/JA4 captured in-lab 2026-12-22** (Go 1.26 stdlib): JA3 `8a9d5d0f…`, JA4 `t13i181000_85036bcba153_d41ae481755e`; Suricata **9001008**. See [ARTEX-IOCs.md](detections/ARTEX-IOCs.md) |
| User-Agent is operator-configurable, empty by default | Verified in ARTEX source (`egress` package) | Why UA rules are low-confidence |
| `artex` substring in User-Agent / command line | Reported | Common in operator-chosen UAs and custom tooling |
| `norma/0.4` WebFetch UA | **Dependency-bound** (norma `v0.4.10`, `go.mod`) | Emitted by the norma library, not the ARTEX repo; moves when the dep bumps. AhnLab reports it in live traffic |
| `artex-enrich/1.0` enrichment-prober UA | **Confirmed in live traffic (AhnLab); in the RuoJi6 baseline** | At `enrich/enrich.go:229–239` in the `RuoJi6/ARTEX` baseline per the vastzero/OSINT-Team analysis; **AhnLab confirms it in live traffic**. Absent from the `Autumn-27` tree originally checked (tree/version drift). Caught by Suricata 9001001. See [ARTEX-IOCs.md](detections/ARTEX-IOCs.md) |
| Fork-specific indicators (`Mozilla/5.0 (ARTEX)` webshell UA, `artex_gate` cookie, `artex-enc-v1`/`artex-mac-v1` webshell KDF labels, `ARTEXLDPATHv1` LD_PRELOAD magic, `opencode/latest/2.1.1/cli` + opencode impersonation headers, `scopeweaver-selfupdate`) | **Fork source-read (vastzero/OSINT-Team, Nov 2026); webshell markers re-verified first-hand in `panda0x123/artex-ymh` source 2026-12-22** | Full tables, sides and file:line refs, plus honeypot-evasion, anti-forensics and campaign/attribution context, in [ARTEX-IOCs.md](detections/ARTEX-IOCs.md). Suricata 9001001/9001006/9001007 |
| `Rex_Enrich`, `infra-hunt`, `verify-911-probe` | **Reported, not verified in source** | Attributed to forks and specific deployments. Validate against your own telemetry before blocking |
| `artx`, `webhook.site`, `csai-` markers | **Reported, not verified in source** | `webhook.site` is a generic out-of-band testing service used by many tools |
| User-Agent / source-IP rotation within one scan | **Reported** (SOCFortress, Nov 2026) | Caught behaviorally by the UA + path-diversity rules, which ignore the UA *values*; no reliable string to match |
| Runtime "dynamic tool fetch" by worker agents | **Reported; partially contradicted by source** | ARTEX's `Dockerfile` pre-installs its scanners, so for ARTEX itself the tool-fetch rules target *post-exploitation staging on the victim host* and *forks that pull tools at runtime*, not the ARTEX container |

If you can confirm or refute an indicator, please open an issue with sanitized evidence.

## Quickstart

### 1. SIEM / EDR

**Microsoft Defender XDR / Sentinel.** Paste `sentinel-artex-process-tree.kql` into Advanced Hunting, run it over 7–30 days to baseline, then save it as a custom detection rule (frequency 1h, lookback 1d). `sentinel-web-ua-path-diversity.kql` is a separate analytics rule over web access logs; point it at your web table (`W3CIISLog`, App Gateway, WAF) and baseline it the same way. For the **identity plane**, `sentinel-artex-entra-spray.kql` (Entra `SigninLogs`), `sentinel-artex-entra-spn-signin.kql` (Defender XDR `EntraIdSpnSignInEvents`, Entra ID P2 — with a Sentinel `AADServicePrincipalSignInLogs` fallback inline), `sentinel-artex-entra-audit-probe.kql` and `sentinel-artex-entra-privrole-grant.kql` (Entra `AuditLogs`) run as separate analytics rules; set their thresholds and allow-list PIM/IaC service principals before enabling. Together they trace the agentic kill-chain — spray → **app-credential abuse / service-principal sign-in** → permission-probe → self-granted Global Admin — you can replay-test against the "ARTEX vs Mizan Chain" dataset. `sentinel-artex-llm-egress.kql` is a separate analytics rule over `DeviceNetworkEvents`: it flags server-role hosts making outbound HTTPS to public LLM API endpoints (OpenAI, Anthropic, OpenRouter, Gemini, DeepSeek, Bedrock, …). A web/app server has no reason to call an inference API, so this catches an on-host autonomous agent reaching back to its model — the destination-and-volume complement to the egress HTTP-fingerprint rules (opencode/Anthropic/Codeium impersonation) in [ARTEX-IOCs.md](detections/ARTEX-IOCs.md). Edit the host list and the server-role patterns to your estate and baseline before enabling.

**Splunk.** Change `index=aws` to your CloudTrail index and save `splunk-cloud-identity-velocity.spl` as a scheduled search (cron `*/5 * * * *`, time range `-10m`, trigger when results > 0). It needs the Splunk Add-on for AWS (`sourcetype=aws:cloudtrail`). `splunk-web-ua-path-diversity.spl` runs the same way over web access logs — set `index=web` and the sourcetype list to match your estate. `splunk-artex-llm-egress.spl` runs over proxy / NGFW / Zeek data — point it at that index, map the SNI/host field, and supply the `server_assets` and `llm_allowlist` lookups it references.

**Sigma.** Convert the collection to your backend:

```bash
pip install sigma-cli
sigma plugin install splunk microsoft365defender sysmon
sigma convert -t splunk -p sysmon detections/siem-edr/sigma-artex-behavioral.yml
```

### 2. WAF / IDS

**Suricata**

```bash
sudo cp detections/waf-ids/suricata-artex.rules /var/lib/suricata/rules/
# add "- suricata-artex.rules" under rule-files: in /etc/suricata/suricata.yaml
sudo suricata -T -c /etc/suricata/suricata.yaml -v      # config + rule syntax test
sudo systemctl reload suricata                           # or: suricatasc -c reload-rules
```

**ModSecurity (v2 or v3, with OWASP CRS)**

```bash
sudo cp detections/waf-ids/modsecurity-artex.conf /etc/modsecurity/
# Apache:  IncludeOptional /etc/modsecurity/modsecurity-artex.conf
# Nginx:   modsecurity_rules_file /etc/modsecurity/modsecurity-artex.conf;
sudo apachectl configtest   # or: sudo nginx -t
```

The rules ship in **blocking** mode. For a detection-only trial, change `deny,status:403` to `pass`. Rule IDs 990010–990012 sit in the block OWASP CRS reserves (900000–999999). They don't clash with any shipped CRS rule, but renumber them if your policy requires a local range.

### 3. Deception

**AWS canaries (Terraform).** Prerequisite: CloudTrail already delivers to a CloudWatch Logs log group.

```bash
cd deception/canaries/terraform
terraform init
terraform apply \
  -var 'alert_email=soc@example.com' \
  -var 'aws_region=us-east-1' \
  -var 'cloudtrail_log_group_name=aws-cloudtrail-logs'
# confirm the SNS subscription email, then fetch the decoy key for your lures:
terraform output decoy_access_key_id
terraform output -raw decoy_secret_access_key
```

The decoy key's secret is stored in Terraform state, so use an encrypted remote backend. The decoy user has **no policies**: every call it makes is denied but still logged, and that log entry trips the alarm.

**Context bombs.** The templates in `deception/canaries/decoys/context-bombs/` contain only `REPLACE_WITH_CANARY_TOKEN` placeholders.

1. Generate tokens at [canarytokens.org](https://canarytokens.org) (an AWS API key, a DNS token, a web bug URL), or use the Terraform decoy key.
2. Copy a template into a **separate, git-ignored** working folder (`planted/` is ignored), replace the placeholders, and remove the header comment.
3. Plant the files where an agent would look: `.env.backup` in a web root's parent directory, `internal_api_docs.md` in a docs share, and `fake-claude-session.jsonl` under a decoy `~/.claude/projects/<name>/` or `.agents/` history directory on a jump host.

AI agents that harvest coding-assistant histories and env backups will try the webhook URL, the token or the AWS key, and every one of those fires an alert.

**Web honeypot.** `deception/honeypot/` is a low-interaction decoy portal that serves the lures above over HTTP and points them back at itself, so an agent that reads a lure and acts on it produces a `critical` event. It runs in a hardened container:

```bash
cd deception/honeypot
cp honeypot.env.example honeypot.env   # set canary values
docker compose up -d --build           # 127.0.0.1:8080 by default
docker compose exec honeypot python3 -I /app/honeypot.py summarize
```

See [`deception/honeypot/README.md`](deception/honeypot/README.md) for the route map, isolation steps and a test plan for running ARTEX against it.

### 4. Dashboards

Import `dashboards/sentinel/artex-detection-workbook.json` (Sentinel → Workbooks → Advanced editor) or `dashboards/splunk/artex_detection_overview.xml` (Splunk → Classic dashboard → Source). Both show velocity detections, canary triggers and honeypot events on one page. See [`dashboards/README.md`](dashboards/README.md) for the data each panel needs and how to ingest the honeypot log.

## False-positive tuning

| Rule | Common benign trigger | Tuning |
|---|---|---|
| KQL / Sigma web→shell | Java/Node apps that call `curl` for health checks; deploy hooks | Allow-list by exact `ProcessCommandLine` + `DeviceName`; never allow-list `bash` broadly |
| KQL marker `artx` | Unrelated binaries or paths containing the substring | Switch `has_any` to exact tokens for your estate |
| Splunk velocity | NAT gateways, corporate egress IPs, SSO brokers, CI runners | Exclude known egress IPs with a lookup; raise thresholds per IP class |
| Suricata 9001004 | **RStudio Server uses 8787 by default** | Add `!` exceptions for known RStudio destinations, or scope `$EXTERNAL_NET` |
| Suricata 9001003 / ModSec 990011 | Developers testing OAuth against `localhost` | Exclude dev and staging hosts; keep the rule on production |
| ModSec 990012 | Real users named *Canary*, QA accounts containing `probe` or `pentest` | Narrow the list, or move the rule to `pass` + logging and alert on volume |
| Sigma tool-fetch / Suricata 9001005 | CI build hosts, golden-image pipelines, developers installing a named package, your own assessors | Scope to server/DMZ segments; allow-list build, CI and assessment hosts by host + operator |
| Splunk / KQL UA + path diversity | NAT egress IPs, SSO brokers, CDNs, synthetic monitors, vuln scanners you run yourself | Exclude known egress IPs with a lookup; baseline 7-30 days and tune thresholds before enabling |
| KQL / Splunk LLM-API egress | Sanctioned AI assistants or your own LLM-backed apps running on servers; developer workstations miscategorized as servers | Allow-list sanctioned (host, process) pairs via lookup/`SanctionedProcesses`; tighten the server-role match to real server segments; raise the burst threshold after baselining |
| Suricata 9001006 | Your own authorized ARTEX console; an unrelated app that names a cookie `artex_token` | Allow-list the assessment console host/IP; this flags an ARTEX *instance*, not an inbound attack |
| Deception (all) | None by design: nothing legitimate touches decoys | If one fires, treat it as an incident, not noise |

## Validation and testing

CI (`.github/workflows/validate.yml`) runs `yamllint`, `yaml.safe_load_all` on every YAML file, Sigma required-field and UUID checks, JSONL parsing, `terraform fmt -check` + `terraform validate`, the honeypot test suite, a Docker build plus a live smoke test of the honeypot container, dashboard parsing with a check that dashboard thresholds match the detection rules, and a WAF/IDS load test that runs `suricata -T` on the rules in the official Suricata container and parses `modsecurity-artex.conf` with Apache `mod_security2` (`apache2ctl -t`).

Run the same checks locally:

```bash
python3 -c "import yaml,glob; [list(yaml.safe_load_all(open(f))) for f in glob.glob('**/*.yml', recursive=True)]" && echo YAML OK
python3 -c "import json; [json.loads(l) for l in open('deception/canaries/decoys/context-bombs/fake-claude-session.jsonl') if l.strip()]" && echo JSONL OK
python3 -I -m unittest discover -s deception/honeypot/tests -v
cd deception/canaries/terraform && terraform fmt -check && terraform init -backend=false && terraform validate
sudo suricata -T -c /etc/suricata/suricata.yaml -S detections/waf-ids/suricata-artex.rules
```

WAF test cases (replace `https://app.example.com` with your protected host; each should return **403** when the ModSecurity rules are active):

```bash
# 990010 - reported ARTEX User-Agent
curl -s -o /dev/null -w '%{http_code}\n' -A 'Norma/0.4' https://app.example.com/

# 990011 - unsigned JWT (header {"alg":"none","typ":"JWT"})
curl -s -o /dev/null -w '%{http_code}\n' \
  -H 'Authorization: Bearer eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhZG1pbiJ9.' \
  https://app.example.com/api/me

# 990011 - illegal redirect_uri probe
curl -s -o /dev/null -w '%{http_code}\n' \
  'https://app.example.com/oauth/authorize?client_id=web&redirect_uri=illegal_redirect_uri'

# 990012 - self-labelling sign-up payload
curl -s -o /dev/null -w '%{http_code}\n' -X POST \
  -d 'username=artex-agent-01&email=csai-test@example.com&password=x' \
  https://app.example.com/signup

# Negative control - should return 200/302, not 403
curl -s -o /dev/null -w '%{http_code}\n' -A 'Mozilla/5.0' https://app.example.com/
```

## Contributing

Pull requests are welcome. Please include a sanitized log sample that triggers the rule, the false positives you tested against, and a note on whether the indicator is verified or reported. Never commit real credentials, tokens or internal hostnames. Lure files must use `REPLACE_WITH_CANARY_TOKEN` placeholders only.

## License

[Apache License 2.0](LICENSE)
