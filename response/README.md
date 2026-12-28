# `response/` — dynamic IP-blocklist responder (the SOAR "act" step)

`block_ip.py` turns a detection verdict into a dynamic block on a firewall or WAF via
its API. It is the concrete **act + rollback + audit** step of the SOAR playbook in
[`../docs/enforcement.md`](../docs/enforcement.md) §4, with the governance guardrails
baked in so a wrong verdict cannot quietly become an outage.

This is a **vendor-neutral reference implementation**, intended to be called from a SOAR
playbook (Splunk SOAR, Sentinel/Logic Apps, XSOAR, Tines, Shuffle, …) *after* the
correlation + tiering decision, or run by hand for containment. It is the shared
responder for all four BLuef0x27 detection kits.

## Guardrails (why it is safe to wire into automation)

| Guardrail | Behaviour |
|---|---|
| **Dry-run by default** | Nothing is sent without `--commit`. The default prints the exact API call and audits it. This *is* the human gate. |
| **Allow-list enforced** | Refuses to block private/loopback/reserved IPs (unless `--allow-internal`) and anything in `--allowlist` (your own ranges, assessment host). |
| **Evidence required** | `--reason` and `--source` (the triggering signal) are mandatory — no evidence, no action. |
| **Reversible** | Every block carries a `--ttl` (default 3600s). `--unblock` reverses one; `--expire` sweeps the audit log and rolls back everything past its TTL. |
| **Append-only audit** | Every action (dry-run included) is a JSONL line: ts, actor, provider, ip, reason, source, ttl, outcome. |
| **Idempotent** | Re-blocking an IP already blocked on a provider is a no-op note. |

The `plan()` layer is pure (no network), so it is fully unit-tested offline
(`tests/test_block_ip.py`, 25 tests). `execute()` does the I/O only under `--commit`:
HTTP providers use `urllib` (stdlib, no dependencies); AWS uses `boto3` (imported lazily).

## Providers

| `--provider` | Mechanism | Notes |
|---|---|---|
| `cloudflare` | IP Access Rule (`mode=block`) on a zone | Simplest single-IP block; `CF_API_TOKEN` + `--cf-zone`. For scale, use WAF Lists. |
| `panos` | PAN-OS User-ID API registers the IP to a **tag**; a Dynamic Address Group on that tag is referenced by a deny rule | No commit needed — DAG membership is dynamic. `PANOS_API_KEY` + `--panos-host` + `--panos-tag`. |
| `pfsense` | Add the IP to a firewall **alias** that a block rule references, then apply | Needs the community *pfSense REST API* package and a pre-created alias+rule (or use pfBlockerNG). `PFSENSE_API_KEY` + `--pfsense-host`. |
| `aws_waf` | WAFv2 **IPSet** append (`/32`), read-modify-write under a LockToken | Attach the IPSet to a web ACL rule. `--aws-ipset-id/-name`, `--aws-scope`. |
| `aws_nacl` | VPC **Network ACL** deny entry | Stateless, rule-number ordered, limited entries. `--aws-nacl-id`, `--aws-rule-number`. |
| `aws_sg` | **Refused by design** | Security Groups are allow-only and cannot express a deny, so they cannot hold an IP denylist. The tool prints why and points you at `aws_nacl` / `aws_waf`. |

> On AWS, "block an IP" is a **Network ACL** or **WAF IPSet** job, not a Security Group
> one. Pretending otherwise is the kind of silent no-op that leaves you believing an
> attacker is blocked when they are not — so the tool refuses `aws_sg` loudly.

## Examples

```bash
# Dry-run (default): see exactly what WOULD be sent, and audit it, without acting.
python3 block_ip.py --provider cloudflare --ip 198.51.100.23 \
    --reason "ARTEX 9001002 alg:none JWT + 9001008 JA4" --source suricata --cf-zone "$CF_ZONE_ID"

# Commit a 1-hour auto-expiring block via Palo Alto.
PANOS_API_KEY=... python3 block_ip.py --provider panos --ip 198.51.100.23 \
    --reason "correlated ARTEX campaign" --source splunk-soar \
    --panos-host fw.example.net --panos-tag blocklist --ttl 3600 --commit

# Roll one back by hand.
python3 block_ip.py --provider panos --ip 198.51.100.23 --reason rollback --source analyst \
    --panos-host fw.example.net --panos-tag blocklist --unblock --commit

# Sweep the audit log and unblock everything whose TTL has expired (cron this, or run from SOAR).
python3 block_ip.py --expire --commit
```

## Where it fits the playbook

Only **reversible containment** (a scoped, TTL'd IP block) should be auto-fired by a
SOAR playbook. A *destructive* action (disable a user, revoke a credential, a permanent
perimeter block) stays human-approved per [`../docs/enforcement.md`](../docs/enforcement.md)
§4. This tool defaults to dry-run precisely so that "auto" always means "a human (or a
reviewed playbook) chose to pass `--commit`", never an unattended surprise.

Exit codes: `0` ok / dry-run, `1` execution error (audited), `2` refused by a guardrail.
