#!/usr/bin/env python3
"""block_ip.py - vendor-neutral IP-blocklist responder (the SOAR "act" step).

Turns a detection verdict into a dynamic block/drop on a firewall or WAF, with the
governance guardrails from docs/enforcement.md baked in so a wrong verdict cannot
quietly become an outage:

  * dry-run by DEFAULT   - nothing is sent without --commit (the human gate)
  * allow-list enforced  - refuses to block your own ranges / RFC1918 / an operator
  * reversible           - every block has a TTL and an unblock/expire path
  * append-only audit     - JSONL record of who/what/why for every action
  * evidence required    - --reason and --source (the triggering signal) are mandatory

PROVIDERS
  pfsense     pfSense via the community "pfSense REST API" package: add the IP to a
              firewall alias that a block rule references, then apply.
  panos       Palo Alto PAN-OS: register the IP to a tag via the User-ID XML API; a
              Dynamic Address Group matched on that tag is referenced by a deny rule
              (no commit needed - DAG membership is dynamic).
  cloudflare  Cloudflare IP Access Rule (mode=block) on a zone.
  aws_waf     AWS WAFv2 IPSet (append a /32); attach the IPSet to a web ACL rule.
  aws_nacl    AWS VPC Network ACL deny entry (stateless; rule-number ordered).
  aws_sg      REFUSED on purpose - Security Groups are allow-only and cannot express a
              deny, so they are the wrong primitive for an IP denylist. The tool prints
              why and points you at aws_nacl / aws_waf.

The plan() layer is pure (no network), so every provider and guardrail is unit-tested
offline. execute() does the I/O: HTTP providers use urllib (stdlib, no deps); AWS uses
boto3 (imported lazily, only in --commit mode).

Examples
  # dry-run (default) - see exactly what WOULD be sent, and audit it, without acting
  python3 block_ip.py --provider cloudflare --ip 203.0.113.42 \
      --reason "ARTEX 9001002 alg:none JWT + 9001008 JA4" --source suricata \
      --cf-zone $CF_ZONE_ID

  # commit a 1-hour block through Palo Alto (auto-expires)
  CF_API_TOKEN=... python3 block_ip.py --provider panos --ip 203.0.113.42 \
      --reason "..." --source soar --panos-host fw.example.net --panos-tag blocklist \
      --ttl 3600 --commit

  # roll back
  python3 block_ip.py --provider panos --ip 203.0.113.42 --reason rollback \
      --source analyst --panos-host fw.example.net --panos-tag blocklist --unblock --commit

  # sweep the audit log and unblock everything whose TTL has expired
  python3 block_ip.py --expire --commit
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import sys
import time
from typing import Any

PROVIDERS = ("pfsense", "panos", "cloudflare", "aws_waf", "aws_nacl", "aws_sg")
DEFAULT_AUDIT = os.environ.get("BLOCKIP_AUDIT", "response/blocklist-audit.jsonl")
DEFAULT_TTL = 3600  # seconds; 0 means no auto-expiry (discouraged)


# --------------------------------------------------------------------------- #
# Guardrails                                                                   #
# --------------------------------------------------------------------------- #
class GuardrailError(Exception):
    """A block was refused before any API call (the whole point of the tool)."""


def _load_allowlist(path: str | None) -> list[ipaddress._BaseNetwork]:
    nets: list[ipaddress._BaseNetwork] = []
    if not path:
        return nets
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.split("#", 1)[0].strip()
            if line:
                nets.append(ipaddress.ip_network(line, strict=False))
    return nets


def check_guardrails(ip: str, reason: str, source: str, allowlist_path: str | None,
                     allow_internal: bool = False) -> ipaddress._BaseAddress:
    """Validate the target and refuse the unsafe cases. Returns the parsed address."""
    if not reason or not reason.strip():
        raise GuardrailError("no --reason given: no evidence, no action")
    if not source or not source.strip():
        raise GuardrailError("no --source given: every block must cite its triggering signal")
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError as exc:
        raise GuardrailError(f"not a valid IP address: {ip!r} ({exc})") from exc
    if not allow_internal and (addr.is_private or addr.is_loopback or addr.is_link_local
                               or addr.is_multicast or addr.is_reserved or addr.is_unspecified):
        raise GuardrailError(
            f"refusing to block non-public address {ip} (private/loopback/reserved); "
            f"pass --allow-internal only if you really mean it")
    for net in _load_allowlist(allowlist_path):
        if addr in net:
            raise GuardrailError(f"{ip} is in the allow-list ({net}); refusing to block")
    return addr


# --------------------------------------------------------------------------- #
# Plan layer (pure - no network, fully testable)                               #
# --------------------------------------------------------------------------- #
def plan(provider: str, ip: str, *, unblock: bool = False, ttl: int = DEFAULT_TTL,
         reason: str = "", source: str = "", opts: dict[str, Any] | None = None,
         now: float | None = None) -> dict[str, Any]:
    """Build an action plan describing exactly what execute() will do. Pure."""
    opts = opts or {}
    now = time.time() if now is None else now
    verb = "unblock" if unblock else "block"
    cidr = f"{ip}/32" if ":" not in ip else f"{ip}/128"
    p: dict[str, Any] = {
        "action": verb,
        "provider": provider,
        "ip": ip,
        "cidr": cidr,
        "reason": reason,
        "source": source,
        "ttl": ttl,
        "expires_at": (now + ttl) if (ttl and not unblock) else None,
        "reverse_with": "block" if unblock else "unblock",
    }

    if provider == "aws_sg":
        raise GuardrailError(
            "AWS Security Groups are allow-only and cannot express a deny rule, so they "
            "cannot hold an IP denylist. Use --provider aws_nacl (a Network ACL deny "
            "entry) or aws_waf (a WAFv2 IPSet), or a VPC Network Firewall / prefix-list "
            "drop. Refusing rather than pretending a SG change blocks the IP.")

    if provider == "cloudflare":
        zone = opts.get("cf_zone") or _env("CF_ZONE_ID")
        base = f"https://api.cloudflare.com/client/v4/zones/{zone}/firewall/access_rules/rules"
        if unblock:
            p["http"] = {"method": "GET", "url": base,
                         "note": "find the rule id for this IP, then DELETE it",
                         "then": {"method": "DELETE", "url": base + "/{rule_id}"}}
        else:
            p["http"] = {"method": "POST", "url": base, "json": {
                "mode": "block",
                "configuration": {"target": "ip", "value": ip},
                "notes": f"blocklist: {reason} [{source}] ttl={ttl}s"}}
        p["auth"] = "Authorization: Bearer $CF_API_TOKEN"

    elif provider == "panos":
        host = opts.get("panos_host") or _env("PANOS_HOST")
        tag = opts.get("panos_tag") or "blocklist"
        reg = "unregister" if unblock else "register"
        xml = (f"<uid-message><version>1.0</version><type>update</type><payload>"
               f"<{reg}><entry ip=\"{ip}\"><tag><member>{tag}</member></tag></entry>"
               f"</{reg}></payload></uid-message>")
        p["http"] = {"method": "POST", "url": f"https://{host}/api/",
                     "params": {"type": "user-id", "key": "$PANOS_API_KEY"},
                     "form": {"cmd": xml}}
        p["note"] = (f"a Dynamic Address Group matched on tag '{tag}' must be referenced "
                     f"by a deny rule; DAG membership updates without a commit")

    elif provider == "pfsense":
        host = opts.get("pfsense_host") or _env("PFSENSE_HOST")
        alias = opts.get("pfsense_alias") or "blocklist"
        base = f"https://{host}/api/v2/firewall/alias/entry"
        if unblock:
            p["http"] = {"method": "DELETE", "url": base,
                         "json": {"parent_name": alias, "address": ip}}
        else:
            p["http"] = {"method": "POST", "url": base,
                         "json": {"parent_name": alias, "address": ip}}
        p["then"] = {"method": "POST", "url": f"https://{host}/api/v2/firewall/apply"}
        p["auth"] = "X-API-Key: $PFSENSE_API_KEY"
        p["note"] = ("needs the community 'pfSense REST API' package and a pre-created "
                     "alias + block rule that references it (or use pfBlockerNG)")

    elif provider == "aws_waf":
        p["boto3"] = {
            "service": "wafv2",
            "region": opts.get("aws_region") or _env("AWS_REGION", "us-east-1"),
            "scope": opts.get("aws_scope") or "REGIONAL",
            "ipset_id": opts.get("aws_ipset_id") or _env("AWS_IPSET_ID"),
            "ipset_name": opts.get("aws_ipset_name") or _env("AWS_IPSET_NAME"),
            "sequence": [
                "get_ip_set(Id, Name, Scope) -> LockToken + current Addresses",
                f"{'remove' if unblock else 'append'} {cidr}",
                "update_ip_set(Id, Name, Scope, Addresses, LockToken)"],
        }
        p["note"] = "WAFv2 IPSet update is read-modify-write under a LockToken; attach the IPSet to a web ACL rule"

    elif provider == "aws_nacl":
        p["boto3"] = {
            "service": "ec2",
            "region": opts.get("aws_region") or _env("AWS_REGION", "us-east-1"),
            "network_acl_id": opts.get("aws_nacl_id") or _env("AWS_NACL_ID"),
            "rule_number": int(opts.get("aws_rule_number") or _env("AWS_NACL_RULE_NUMBER", "100")),
            "call": ("delete_network_acl_entry" if unblock else "create_network_acl_entry"),
            "args": {"RuleAction": "deny", "CidrBlock": cidr, "Egress": False,
                     "Protocol": "-1"},
        }
        p["note"] = ("NACLs are stateless and rule-number ordered with a limited entry "
                     "count; pick a free rule number below your allow rules")
    else:
        raise GuardrailError(f"unknown provider {provider!r}; choose one of {PROVIDERS}")

    return p


def _env(name: str, default: str | None = None) -> str:
    return os.environ.get(name, default if default is not None else f"${name}")


# --------------------------------------------------------------------------- #
# Audit (append-only)                                                          #
# --------------------------------------------------------------------------- #
def audit(plan_obj: dict[str, Any], *, dry_run: bool, audit_path: str,
          actor: str, outcome: str, now: float | None = None) -> dict[str, Any]:
    rec = {
        "ts": now if now is not None else time.time(),
        "actor": actor,
        "action": plan_obj["action"],
        "provider": plan_obj["provider"],
        "ip": plan_obj["ip"],
        "reason": plan_obj["reason"],
        "source": plan_obj["source"],
        "ttl": plan_obj["ttl"],
        "expires_at": plan_obj["expires_at"],
        "dry_run": dry_run,
        "outcome": outcome,
    }
    os.makedirs(os.path.dirname(audit_path) or ".", exist_ok=True)
    with open(audit_path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec) + "\n")
    return rec


def already_blocked(ip: str, provider: str, audit_path: str) -> bool:
    """Idempotency: is there a committed block for this ip+provider not yet unblocked?"""
    if not os.path.exists(audit_path):
        return False
    state = False
    with open(audit_path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            r = json.loads(line)
            if r["ip"] != ip or r["provider"] != provider or r.get("dry_run"):
                continue
            if r["outcome"] != "committed":
                continue
            state = r["action"] == "block"
    return state


def expired_blocks(audit_path: str, now: float | None = None) -> list[dict[str, Any]]:
    """Committed blocks whose TTL has passed and that have not been unblocked since."""
    now = time.time() if now is None else now
    if not os.path.exists(audit_path):
        return []
    live: dict[tuple[str, str], dict[str, Any]] = {}
    with open(audit_path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            r = json.loads(line)
            if r.get("dry_run") or r["outcome"] != "committed":
                continue
            key = (r["ip"], r["provider"])
            if r["action"] == "block":
                live[key] = r
            elif r["action"] == "unblock":
                live.pop(key, None)
    return [r for r in live.values() if r.get("expires_at") and r["expires_at"] <= now]


# --------------------------------------------------------------------------- #
# Execute (I/O - only reached with --commit)                                   #
# --------------------------------------------------------------------------- #
def execute(plan_obj: dict[str, Any]) -> str:
    """Perform the planned action. Returns a short outcome string."""
    if "http" in plan_obj:
        return _execute_http(plan_obj)
    if "boto3" in plan_obj:
        return _execute_boto3(plan_obj)
    raise RuntimeError("plan has no executable backend")


def _execute_http(plan_obj: dict[str, Any]) -> str:  # pragma: no cover - network
    import urllib.request
    spec = plan_obj["http"]
    url = spec["url"]
    params = spec.get("params", {})
    if params:
        import urllib.parse
        url = url + "?" + urllib.parse.urlencode(params)
    data = None
    headers = {"Accept": "application/json"}
    if "json" in spec:
        data = json.dumps(spec["json"]).encode()
        headers["Content-Type"] = "application/json"
    elif "form" in spec:
        import urllib.parse
        data = urllib.parse.urlencode(spec["form"]).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    # The caller must inject real secrets into headers via env before this point.
    req = urllib.request.Request(url, data=data, headers=headers, method=spec["method"])
    with urllib.request.urlopen(req, timeout=20) as resp:  # noqa: S310 - operator-controlled URL
        return f"http {resp.status}"


def _execute_boto3(plan_obj: dict[str, Any]) -> str:  # pragma: no cover - network
    try:
        import boto3
    except ImportError as exc:
        raise RuntimeError("boto3 is required for AWS providers (pip install boto3)") from exc
    spec = plan_obj["boto3"]
    client = boto3.client(spec["service"], region_name=spec["region"])
    if spec["service"] == "ec2":
        getattr(client, spec["call"])(NetworkAclId=spec["network_acl_id"],
                                      RuleNumber=spec["rule_number"], **spec["args"])
        return f"ec2 {spec['call']} ok"
    # wafv2: read-modify-write under a lock token
    cur = client.get_ip_set(Id=spec["ipset_id"], Name=spec["ipset_name"], Scope=spec["scope"])
    addrs = set(cur["IPSet"]["Addresses"])
    if plan_obj["action"] == "unblock":
        addrs.discard(plan_obj["cidr"])
    else:
        addrs.add(plan_obj["cidr"])
    client.update_ip_set(Id=spec["ipset_id"], Name=spec["ipset_name"], Scope=spec["scope"],
                         Addresses=sorted(addrs), LockToken=cur["LockToken"])
    return "wafv2 update_ip_set ok"


# --------------------------------------------------------------------------- #
# CLI                                                                          #
# --------------------------------------------------------------------------- #
def _opts_from_args(a: argparse.Namespace) -> dict[str, Any]:
    return {k: getattr(a, k) for k in (
        "cf_zone", "panos_host", "panos_tag", "pfsense_host", "pfsense_alias",
        "aws_region", "aws_scope", "aws_ipset_id", "aws_ipset_name", "aws_nacl_id",
        "aws_rule_number") if getattr(a, k, None) is not None}


def run_expire(a: argparse.Namespace) -> int:
    due = expired_blocks(a.audit)
    if not due:
        print("no expired blocks to roll back")
        return 0
    rc = 0
    for r in due:
        try:
            p = plan(r["provider"], r["ip"], unblock=True, ttl=0,
                     reason=f"ttl-expired (was: {r['reason']})", source="expire-sweep",
                     opts=_opts_from_args(a))
            if a.commit:
                out = execute(p)
            else:
                out = "DRY RUN"
            audit(p, dry_run=not a.commit, audit_path=a.audit, actor=a.actor,
                  outcome="committed" if a.commit else "dry_run")
            print(f"[expire] unblock {r['ip']} via {r['provider']}: {out}")
        except Exception as exc:  # noqa: BLE001 - report and continue the sweep
            rc = 1
            print(f"[expire] FAILED {r['ip']} via {r['provider']}: {exc}", file=sys.stderr)
    return rc


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Vendor-neutral IP-blocklist responder (SOAR act step).")
    ap.add_argument("--provider", choices=PROVIDERS)
    ap.add_argument("--ip")
    ap.add_argument("--reason", default="")
    ap.add_argument("--source", default="", help="the triggering detection/signal (evidence)")
    ap.add_argument("--ttl", type=int, default=DEFAULT_TTL, help="seconds until auto-expiry (0=none)")
    ap.add_argument("--unblock", action="store_true", help="reverse a block")
    ap.add_argument("--expire", action="store_true", help="sweep the audit log; unblock TTL-expired entries")
    ap.add_argument("--commit", action="store_true", help="actually send the API call (default: dry-run)")
    ap.add_argument("--allow-internal", action="store_true", help="permit blocking private/reserved IPs")
    ap.add_argument("--allowlist", help="file of CIDRs that must never be blocked")
    ap.add_argument("--audit", default=DEFAULT_AUDIT)
    ap.add_argument("--actor", default=os.environ.get("USER", "unknown"))
    # provider-specific
    ap.add_argument("--cf-zone", dest="cf_zone")
    ap.add_argument("--panos-host", dest="panos_host")
    ap.add_argument("--panos-tag", dest="panos_tag")
    ap.add_argument("--pfsense-host", dest="pfsense_host")
    ap.add_argument("--pfsense-alias", dest="pfsense_alias")
    ap.add_argument("--aws-region", dest="aws_region")
    ap.add_argument("--aws-scope", dest="aws_scope")
    ap.add_argument("--aws-ipset-id", dest="aws_ipset_id")
    ap.add_argument("--aws-ipset-name", dest="aws_ipset_name")
    ap.add_argument("--aws-nacl-id", dest="aws_nacl_id")
    ap.add_argument("--aws-rule-number", dest="aws_rule_number")
    a = ap.parse_args(argv)

    if a.expire:
        return run_expire(a)

    if not a.provider or not a.ip:
        ap.error("--provider and --ip are required (unless --expire)")

    try:
        if not a.unblock:
            check_guardrails(a.ip, a.reason, a.source, a.allowlist, a.allow_internal)
        p = plan(a.provider, a.ip, unblock=a.unblock, ttl=a.ttl, reason=a.reason,
                 source=a.source, opts=_opts_from_args(a))
    except GuardrailError as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 2

    if not a.unblock and not a.commit and already_blocked(a.ip, a.provider, a.audit):
        print(f"note: {a.ip} already has a committed block on {a.provider} (idempotent no-op)")

    print(json.dumps(p, indent=2, default=str))
    if a.commit:
        try:
            out = execute(p)
            rec = audit(p, dry_run=False, audit_path=a.audit, actor=a.actor, outcome="committed")
            print(f"\nCOMMITTED: {out}  (audited -> {a.audit})")
        except Exception as exc:  # noqa: BLE001
            audit(p, dry_run=False, audit_path=a.audit, actor=a.actor, outcome=f"error:{exc}")
            print(f"\nERROR executing: {exc}", file=sys.stderr)
            return 1
    else:
        audit(p, dry_run=True, audit_path=a.audit, actor=a.actor, outcome="dry_run")
        print(f"\nDRY RUN - no API call sent. Re-run with --commit to act. (audited -> {a.audit})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
