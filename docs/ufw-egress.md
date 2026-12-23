# UFW egress control + log feed (prevent layer)

UFW is a host **packet filter** (L3/L4) — it cannot read User-Agents, JWTs, JA3/JA4 or Kerberos,
so it is **not** an ARTEX *detector*. But it is a cheap, high-value **prevent + coarse-telemetry**
layer that complements the Suricata/Snort/Zeek rules and the SIEM analytics in this kit. Two jobs:
block the ARTEX console/proxy ports outbound, and ship the deny log to your SIEM.

## 1. Block egress to the ARTEX console / capture proxy (the control form of Suricata sid 9001004)

An on-host ARTEX console/agent beacons to `8787` (console) / `8788` (capture proxy). On a
**server / DMZ** host that should never do that, deny it at the host edge:

```bash
# Deny outbound to the ARTEX console + capture-proxy ports (logged).
sudo ufw deny out 8787/tcp comment 'ARTEX console egress (kit)'
sudo ufw deny out 8788/tcp comment 'ARTEX capture-proxy egress (kit)'
sudo ufw logging on            # or: sudo ufw logging medium
sudo ufw reload
```

> FP note: `8787` is also RStudio Server's default. Scope these to server/DMZ hosts, not analyst
> workstations, and allow-list your own authorized ARTEX assessment host.

For a stricter posture on a pure server segment, default-deny egress and allow only what the role
needs — then any ARTEX beacon (even on a non-default port) is blocked and logged:

```bash
sudo ufw default deny outgoing
sudo ufw allow out 53,80,443/tcp   # adjust to the host's real needs
sudo ufw logging on
```

## 2. Feed `ufw.log` to the SIEM (coarse connection-level signal)

UFW logs blocked (and, at higher levels, allowed) packets via the kernel → rsyslog, typically
`/var/log/ufw.log`, lines tagged `[UFW BLOCK]` with `SRC= DST= SPT= DPT= PROTO=`. Forward that
file to your SIEM (Splunk UF, Elastic Filebeat `system`/`iptables` module, or syslog) and alert on:

- **Denied outbound to `DPT=8787` / `DPT=8788`** — the beacon attempt (pairs with sid 9001004).
- A single internal source opening a **burst of connections to one host on `88`/`389`/`445`/`1433`**
  — the connection-level shadow of the Kerberos/LDAP/SQL enumeration in
  [`ARTEX-AD-observed.md`](../detections/ARTEX-AD-observed.md). UFW can't read the Kerberos inside,
  but the *connection fan-out from one source* is still visible.

Example Splunk (adjust sourcetype to your UFW/iptables ingest):

```spl
index=* "UFW BLOCK" (DPT=8787 OR DPT=8788)
| stats count values(DST) as dst by SRC, DPT
| sort - count
```

Elastic / KQL (Filebeat iptables module → ECS):

```kql
logs-iptables-*
| where rule.name : "*ARTEX*" or (destination.port in (8787, 8788) and event.action == "block")
```

## What UFW does NOT give you

The content and behavior that actually name ARTEX — the UA, `alg:none` JWT, OAuth `redirect_uri`
probe, the JA3/JA4 enrichment-prober fingerprint, the Kerberos roast semantics, the `LD_PRELOAD`
time-skew shim — live at L7 / in TLS / in event logs / on the host. Put that detection on
**Suricata or Snort** (`detections/waf-ids/suricata-artex.rules`, `snort-artex.rules`), **Zeek**
(`artex.zeek`), the **SIEM** rules (`detections/siem-edr/`), and **EDR/auditd** (the process tree
and the time-skew IOC). UFW is the prevent + log-feed floor under all of that.
