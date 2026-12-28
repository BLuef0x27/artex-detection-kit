# Enforcement — what is safe to block, and how to do it with SOAR

This kit is primarily a **detection** kit. Several of its signals are high-fidelity
enough to **block/drop inline**; several others must **never** be blocked blindly,
because ARTEX traffic and legitimate traffic overlap at the single-event level and a
wrong drop is a self-inflicted outage. This document draws that line.

Two things to internalize before you change a single `alert` to `drop`:

1. **A block is a destructive action.** The bar is near-zero false positive, because
   the cost of a wrong block is a real user or service taken offline. "It detected
   ARTEX in the lab" is not the same as "it is safe to drop in production."
2. **Capturing more Splunk/SIEM events does not *enable* blocking.** The SIEM is the
   post-hoc analytics plane; it cannot drop a packet. Its role in enforcement is to
   **qualify** a block (measure the false-positive rate before you promote a rule) and
   to **correlate** signals so a SOAR playbook can act on a *verdict* instead of a
   single alert. See [§4](#4-soar-the-enforcement-path-for-behavioral-signals).

Every rule below is classified into one of three buckets.

| Bucket | Meaning | Default posture |
|---|---|---|
| **A — enforce now** | Deterministic, cloak-resistant, ~0 FP after a named allow-list | Block inline |
| **B — enforce with scope/allow-list** | Enforceable, but will hit legitimate assets unless scoped | Block on server/DMZ only, allow-list first |
| **C — detect-only** | Behavioral/ambiguous; blocking is self-DoS | Alert + SOAR correlation; never a blind drop |

---

## 1. Bucket A — enforce now

Deterministic signatures with near-zero false positive on a production app. These are
safe to run as an inline drop today. The kit already ships the WAF rules in blocking
mode and documents the IDS `alert`→`drop` switch.

| Signal | Rule(s) | Layer | Allow-list needed |
|---|---|---|---|
| **Unsigned JWT (`alg:none`)** auth-bypass probe | ModSec `990011`, Suricata `9001002` | WAF / IPS | none — an unsigned JWT to your app is never legitimate |
| **OAuth `redirect_uri` → OOB / collaborator / loopback** | Suricata `9001003` | WAF / IPS | none — `webhook.site` / `interact.sh` / `ngrok` / `localhost` as a redirect target is unambiguous abuse |
| **Egress to ARTEX console/proxy ports `8787`/`8788`** | Suricata `9001004`, [`docs/ufw-egress.md`](ufw-egress.md) | FW (egress) | RStudio Server (also default `8787`) + your own authorized ARTEX console |
| **`LD_PRELOAD` bypass object + encrypted webshell** (magic bytes `ARTEXLDPATHv1`, KDF stems `artex-enc`/`artex-mac`, webshell filename pattern) | [`ARTEX-IOCs.md`](../detections/ARTEX-IOCs.md), [`ARTEX-AD-observed.md`](../detections/ARTEX-AD-observed.md) | EDR (YARA quarantine) | none — the magic string is unique; also let Defender's native `Behavior:Win64/ArtexAI` auto-remediate |
| **MySQL `general_log` repointed to a web-served path** (GTIG SQL→RCE TTP) | [`ARTEX-IOCs.md`](../detections/ARTEX-IOCs.md) | DB audit / config | none — provider-agnostic; no UA spoof or browser cloak evades it |

The `alg:none` JWT rule is the single best inline block in the kit: high intent, near-
zero legitimate traffic, both a WAF and an IPS form.

---

## 2. Bucket B — enforce with scope and an allow-list

Enforceable, but each will block a legitimate asset unless you scope it to the right
network segment and allow-list the known-good sources **first**. Run these in
detect-only until you have a clean baseline, then promote.

| Signal | Rule(s) | Scope / allow-list before blocking |
|---|---|---|
| **Reported ARTEX / fork User-Agent** | ModSec `990010`, Suricata `9001001` | Trivially spoofed — Microsoft [23] notes operators "vary the User-Agent" — so this catches only default/careless deployments. Low FP inbound, but allow-list your own assessment UA. Treat the broader `artex-*` UA family as hunt leads, not blocks (see [`ARTEX-IOCs.md`](../detections/ARTEX-IOCs.md)). |
| **Server segment fetching offensive tooling** | Suricata `9001005` | Block **only** on server/DMZ VLANs; allow-list CI/build hosts. HTTPS hides the URI, so pair with egress filtering, not this rule alone. |
| **ARTEX / fork console cookies** `artex_token` / `artex_gate` | Suricata `9001006`, `9001007` | Allow-list your own authorized console. Only fires if a console's traffic transits your sensor — identifies an ARTEX **console**, not an inbound web attack. |
| **`w3wp` → `powershell`/shell child process** | `sentinel-artex-process-tree.kql`, `eql-artex-web-to-shell.eql` | EDR can block this as process-creation (or via Defender ASR "block webshell / web-server child process"), but it is **generic web-shell hardening**, not ARTEX-specific. Some deploy pipelines legitimately spawn shells from `w3wp` — **this is the rule where a short SIEM/EDR FP baseline genuinely pays off** before you flip to block. |

---

## 3. Bucket C — detect-only (never a blind drop)

These are behavioral or inherently ambiguous. Blocking any of them on a single hit is
a self-inflicted DoS. Keep them as alerts; enforce only through the SOAR correlation
in [§4](#4-soar-the-enforcement-path-for-behavioral-signals), and route anything
user-facing to human approval.

| Signal | Rule(s) | Why not a blind drop |
|---|---|---|
| **Enrichment-prober JA4** `t13i…_85036bcba153_d41ae481755e` | Suricata `9001008`, `eql-artex-enrichment-prober-ja4.eql` | The kit rates this **medium**: it is the Go 1.26 **stdlib** default ClientHello, shared by other Go clients and version-dependent. Blocking on JA4 alone drops legitimate Go traffic (exporters, health checks, any Go service). Only enforce when correlated with the behavioral tell — a `GET` with a UA but **no `Accept` header**, `Connection: close`, no cookies, no redirects. |
| **UA / path-diversity, request bursts** | `splunk-web-ua-path-diversity.spl`, `sentinel-web-ua-path-diversity.kql` | Microsoft [23] publishes **no fixed threshold**; the kit asserts none. A burst count that fits your app today will false-positive on a crawler, a load test, or a busy real user tomorrow. Rate-limit/friction, don't drop. |
| **Cloud-identity velocity / Entra spray / SPN sign-in / audit-probe / privrole-grant** | `splunk-cloud-identity-velocity.spl`, `sentinel-artex-entra-*.kql` | Auto-disabling identities on a velocity signal is the textbook self-DoS (a key rotation or a new-hire onboarding looks the same). The destructive action (disable user, revoke SPN credential) must be **human-approved**. |
| **Kerberos RC4 / no-preauth roasting** | `sigma-artex-ad-kerberos.yml`, `eql-artex-ad-kerberos-burst.eql`, `splunk-artex-ad-kerberos.spl` | Tool-agnostic — this is coverage ARTEX triggers, not an ARTEX fingerprint. "Enforcement" here is **configuration hardening** (disable RC4, require pre-authentication), not a drop. |
| **LLM-API egress from a server role** | `splunk-artex-llm-egress.spl`, `sentinel-artex-llm-egress.kql` | Blocking egress to inference endpoints can break legitimate AI features. Treat as a strong investigative signal; block egress only on segments with a documented no-LLM policy. |

---

## 4. SOAR — the enforcement path for behavioral signals

A WAF/IPS `drop` is a reflex: one rule, one packet, no context. **SOAR is the brain
that makes Bucket B and C enforceable safely** — it correlates multiple signals,
enriches, applies a **tiered, reversible, audited** action, and routes destructive
actions to a human. It is the orchestration layer the kit's SIEM searches were built
to feed (`dashboards/splunk/savedsearches.conf` ships the scheduled searches with
`alert_*` keys and `disabled=1` — enable and point them at your SOAR).

### 4.1 What SOAR adds that an inline drop cannot

1. **Correlation gate** — require **≥2 independent** ARTEX signals before any block.
   This is what defuses Bucket C: JA4 *alone* must never drop a Go client, but JA4 **+**
   the no-`Accept` tell **+** path-breadth from one source is high confidence.
2. **Enrichment** — allow-list check (own console/UA, RStudio on `8787`), asset role
   (server/DMZ vs analyst workstation), geo/ASN, is-the-destination-an-LLM-API.
3. **Tiering** — auto-fire the reversible actions; route the destructive ones to named
   human approval.
4. **Reversibility** — every block carries a timed auto-expiry / rollback playbook, so
   a wrong verdict self-heals.
5. **Append-only audit** — the case record is the action log: who/what/why, with the
   evidence that justified it, and **submitter ≠ approver** on destructive actions.

> These are governance controls, not conveniences. A SOAR that auto-executes a weak
> verdict is a faster way to take real users offline; a SOAR that auto-closes cases to
> improve its MTTR is gaming its own metric. Keep destructive actions human-gated and
> grade the automation against ground truth, not against its own close rate.

### 4.2 The ARTEX response playbook (platform-neutral)

```
trigger   : a kit savedsearch fires → Splunk notable / Sentinel incident / EDR alert
correlate : require >= 2 independent ARTEX signals from this kit
            (e.g. JA4 + no-Accept tell; UA + path-burst; Entra spray + SPN sign-in)
enrich    : allow-list check (own console/UA, RStudio:8787) · asset role · geo/ASN
decide    : tier the action by confidence x blast-radius
  |- friction / reversible   -> AUTO:  rate-limit, tag entity, open case,
  |                                     deploy a canary, isolate a *lab* host,
  |                                     block a canary-tripping source
  |- destructive             -> HUMAN APPROVAL: FW block a prod IP, disable a user,
  |                                     revoke an SPN credential, kill sessions
act       : push to FW (Palo/Forti/pfSense) · WAF rule · EDR isolate
            (Defender/CrowdStrike/SentinelOne) · Entra disable-user / revoke-cred
rollback  : timed reversal playbook on every block
audit     : append-only case record; submitter != approver on destructive actions
```

The **act + rollback + audit** steps for a dynamic IP block are implemented, vendor-
neutral, in [`../response/block_ip.py`](../response/block_ip.py): pfSense, Palo Alto
PAN-OS, Cloudflare and AWS (WAF IPSet / Network ACL), with dry-run default, an
allow-list, a TTL auto-expiry, idempotency, and an append-only audit log. It is the
shared responder for all four kits; call it from your SOAR playbook after the
correlation + tiering decision. Only a **reversible, TTL'd IP block** should be
auto-fired — destructive actions stay human-approved (see the tiers below).

### 4.3 Per-bucket SOAR treatment

| Bucket | SOAR role |
|---|---|
| **A** | Inline drop already handles it. SOAR just **logs and cases** the hit for the timeline. |
| **B** | SOAR **enriches + allow-lists**, then auto-blocks on server/DMZ, or opens a case instead of blocking when the source is a workstation. For `w3wp`→shell, SOAR **isolates the host** via EDR on correlation; the FP baseline sets the auto-vs-approve threshold. |
| **C** | SOAR is the **only** safe enforcer. Correlate ≥2 signals, auto-apply friction (rate-limit), and route **disable-user / revoke-SPN-credential** to human approval. The Entra chain maps to `Disable user`, `Revoke sessions`, and revoke-app-credential actions. |

### 4.4 Platform notes

The kit is vendor-neutral; the playbook above runs on any SOAR. Starting points:

- **Splunk SOAR (formerly Phantom)** — the natural fit given this kit's
  `savedsearches.conf`: a notable triggers a playbook (visual editor + Python), with
  apps for FW/EDR/identity containment and built-in approval prompts that map onto the
  tiering. **Start here if you are Splunk-centric.**
- **Microsoft Sentinel + Logic Apps playbooks** — best fit if you rely on the kit's
  **KQL** and the **Entra** chain: native `Disable user`, `Isolate device (Defender)`
  and `Revoke sessions` actions, driven by automation rules. The ARTEX Entra
  self-grant → disable+revoke playbook is high value here.
- **Palo Alto Cortex XSOAR (formerly Demisto)** — largest integration marketplace and
  war-room model; assemble the playbook from this kit's atomic signals.
- **Google SecOps SOAR (formerly Siemplify)** — if Chronicle UDM is your lake.
- **Tines / Torq** — API-first, no-code, generous free tiers; fast to prototype the
  correlation gate without a SIEM license.
- **Shuffle** — open-source and self-hostable (**$0**), so you can run the full
  trigger→correlate→act loop against an ARTEX lab before committing to a commercial
  license.

> Dedicated agentic-AI-threat content packs are still nascent across these platforms,
> so expect to build the ARTEX playbook from the atomic signals in this kit rather than
> installing a turnkey pack. The classification in [§1–§3](#1-bucket-a--enforce-now)
> is exactly the input a playbook needs: which actions are auto-safe and which must be
> gated.

---

## 5. Promoting a rule from detect to block — checklist

1. Run the rule in **detect-only** against production (or replay) telemetry for long
   enough to see a representative baseline (a week including a deploy and a busy day).
2. Review every hit. If any is legitimate, it is **not** Bucket A — add the allow-list
   and move it to Bucket B, or keep it detect-only.
3. Apply the allow-list (own console/UA, RStudio, CI/build hosts) **before** enabling
   the drop, not after.
4. For a destructive or user-facing action, enforce it **through SOAR with human
   approval**, never as an unattended inline drop.
5. Ship every block with a rollback, and alert on the block itself so a false positive
   is visible immediately.

See also: [`ARTEX-IOCs.md`](../detections/ARTEX-IOCs.md) for per-indicator confidence
and provenance, [`ufw-egress.md`](ufw-egress.md) for the egress prevent layer, and the
kit README's **False-positive tuning** section.
