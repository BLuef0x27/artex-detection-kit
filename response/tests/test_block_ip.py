"""Offline tests for the IP-blocklist responder: guardrails, per-provider plans,
reversibility, audit and TTL-expiry. No network, stdlib-only."""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import block_ip  # noqa: E402

PUB = "93.184.216.34"  # a routable public address (RFC 5737 doc ranges now count as private)


class Guardrails(unittest.TestCase):
    def test_public_ip_with_reason_and_source_passes(self):
        addr = block_ip.check_guardrails(PUB, "alg:none JWT", "suricata", None)
        self.assertEqual(str(addr), PUB)

    def test_private_ip_refused(self):
        for ip in ("10.0.0.5", "192.168.1.1", "127.0.0.1", "169.254.1.1"):
            with self.assertRaises(block_ip.GuardrailError):
                block_ip.check_guardrails(ip, "r", "s", None)

    def test_allow_internal_overrides(self):
        self.assertTrue(block_ip.check_guardrails("10.0.0.5", "r", "s", None, allow_internal=True))

    def test_missing_reason_or_source_refused(self):
        with self.assertRaises(block_ip.GuardrailError):
            block_ip.check_guardrails(PUB, "", "s", None)
        with self.assertRaises(block_ip.GuardrailError):
            block_ip.check_guardrails(PUB, "r", "  ", None)

    def test_invalid_ip_refused(self):
        with self.assertRaises(block_ip.GuardrailError):
            block_ip.check_guardrails("not-an-ip", "r", "s", None)

    def test_allowlist_hit_refused(self):
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as fh:
            fh.write("# our own ranges\n93.184.216.0/24\n")
            path = fh.name
        try:
            with self.assertRaises(block_ip.GuardrailError):
                block_ip.check_guardrails(PUB, "r", "s", path)
        finally:
            os.unlink(path)


class Plans(unittest.TestCase):
    def test_cloudflare_block_is_a_post_block_rule(self):
        p = block_ip.plan("cloudflare", PUB, reason="r", source="s", opts={"cf_zone": "ZID"})
        self.assertEqual(p["http"]["method"], "POST")
        self.assertIn("ZID", p["http"]["url"])
        self.assertEqual(p["http"]["json"]["mode"], "block")
        self.assertEqual(p["http"]["json"]["configuration"]["value"], PUB)

    def test_cloudflare_unblock_deletes(self):
        p = block_ip.plan("cloudflare", PUB, unblock=True, reason="r", source="s",
                          opts={"cf_zone": "ZID"})
        self.assertEqual(p["http"]["method"], "GET")
        self.assertEqual(p["http"]["then"]["method"], "DELETE")

    def test_panos_register_tag(self):
        p = block_ip.plan("panos", PUB, reason="r", source="s",
                          opts={"panos_host": "fw", "panos_tag": "blocklist"})
        self.assertIn("<register>", p["http"]["form"]["cmd"])
        self.assertIn("blocklist", p["http"]["form"]["cmd"])
        self.assertIn(PUB, p["http"]["form"]["cmd"])

    def test_panos_unregister_on_unblock(self):
        p = block_ip.plan("panos", PUB, unblock=True, reason="r", source="s",
                          opts={"panos_host": "fw"})
        self.assertIn("<unregister>", p["http"]["form"]["cmd"])

    def test_pfsense_alias_add_then_apply(self):
        p = block_ip.plan("pfsense", PUB, reason="r", source="s",
                          opts={"pfsense_host": "pf", "pfsense_alias": "blocklist"})
        self.assertEqual(p["http"]["method"], "POST")
        self.assertEqual(p["http"]["json"]["parent_name"], "blocklist")
        self.assertIn("apply", p["then"]["url"])

    def test_aws_waf_is_read_modify_write(self):
        p = block_ip.plan("aws_waf", PUB, reason="r", source="s",
                          opts={"aws_ipset_id": "id", "aws_ipset_name": "n"})
        self.assertEqual(p["boto3"]["service"], "wafv2")
        self.assertEqual(p["cidr"], PUB + "/32")
        self.assertTrue(any("update_ip_set" in step for step in p["boto3"]["sequence"]))

    def test_aws_nacl_deny_entry(self):
        p = block_ip.plan("aws_nacl", PUB, reason="r", source="s",
                          opts={"aws_nacl_id": "acl-1", "aws_rule_number": "123"})
        self.assertEqual(p["boto3"]["call"], "create_network_acl_entry")
        self.assertEqual(p["boto3"]["args"]["RuleAction"], "deny")
        self.assertEqual(p["boto3"]["rule_number"], 123)

    def test_aws_nacl_unblock_deletes_entry(self):
        p = block_ip.plan("aws_nacl", PUB, unblock=True, reason="r", source="s",
                          opts={"aws_nacl_id": "acl-1"})
        self.assertEqual(p["boto3"]["call"], "delete_network_acl_entry")

    def test_aws_sg_is_refused_with_guidance(self):
        with self.assertRaises(block_ip.GuardrailError) as cm:
            block_ip.plan("aws_sg", PUB, reason="r", source="s")
        self.assertIn("allow-only", str(cm.exception))
        self.assertIn("aws_nacl", str(cm.exception))

    def test_ttl_sets_expiry_on_block_not_unblock(self):
        b = block_ip.plan("cloudflare", PUB, ttl=3600, reason="r", source="s",
                          opts={"cf_zone": "z"}, now=1000.0)
        self.assertEqual(b["expires_at"], 4600.0)
        u = block_ip.plan("cloudflare", PUB, unblock=True, ttl=3600, reason="r", source="s",
                          opts={"cf_zone": "z"}, now=1000.0)
        self.assertIsNone(u["expires_at"])


class AuditAndExpiry(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.audit = os.path.join(self.dir, "audit.jsonl")

    def _block(self, ttl=3600, now=1000.0, dry=False, provider="cloudflare"):
        p = block_ip.plan(provider, PUB, ttl=ttl, reason="r", source="s",
                          opts={"cf_zone": "z"}, now=now)
        return block_ip.audit(p, dry_run=dry, audit_path=self.audit, actor="t",
                              outcome="dry_run" if dry else "committed", now=now)

    def test_audit_appends_jsonl(self):
        self._block()
        self._block(now=1001.0)
        with open(self.audit) as fh:
            lines = [ln for ln in fh.read().splitlines() if ln.strip()]
        self.assertEqual(len(lines), 2)

    def test_already_blocked_tracks_committed_state(self):
        self.assertFalse(block_ip.already_blocked(PUB, "cloudflare", self.audit))
        self._block()
        self.assertTrue(block_ip.already_blocked(PUB, "cloudflare", self.audit))

    def test_dry_run_does_not_count_as_blocked(self):
        self._block(dry=True)
        self.assertFalse(block_ip.already_blocked(PUB, "cloudflare", self.audit))

    def test_expired_blocks_are_found_after_ttl(self):
        self._block(ttl=3600, now=1000.0)  # expires at 4600
        self.assertEqual(block_ip.expired_blocks(self.audit, now=2000.0), [])
        due = block_ip.expired_blocks(self.audit, now=5000.0)
        self.assertEqual(len(due), 1)
        self.assertEqual(due[0]["ip"], PUB)

    def test_unblock_clears_expiry_tracking(self):
        self._block(ttl=3600, now=1000.0)
        p = block_ip.plan("cloudflare", PUB, unblock=True, ttl=0, reason="r", source="s",
                          opts={"cf_zone": "z"}, now=1100.0)
        block_ip.audit(p, dry_run=False, audit_path=self.audit, actor="t",
                       outcome="committed", now=1100.0)
        self.assertEqual(block_ip.expired_blocks(self.audit, now=5000.0), [])


class CLI(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.audit = os.path.join(self.dir, "audit.jsonl")

    def test_dry_run_default_returns_zero_and_audits(self):
        rc = block_ip.main(["--provider", "cloudflare", "--ip", PUB, "--reason", "r",
                            "--source", "suricata", "--cf-zone", "z", "--audit", self.audit])
        self.assertEqual(rc, 0)
        self.assertTrue(os.path.exists(self.audit))

    def test_private_ip_refused_exit_2(self):
        rc = block_ip.main(["--provider", "cloudflare", "--ip", "10.0.0.1", "--reason", "r",
                            "--source", "s", "--cf-zone", "z", "--audit", self.audit])
        self.assertEqual(rc, 2)

    def test_aws_sg_refused_exit_2(self):
        rc = block_ip.main(["--provider", "aws_sg", "--ip", PUB, "--reason", "r",
                            "--source", "s", "--audit", self.audit])
        self.assertEqual(rc, 2)

    def test_expire_with_nothing_due_is_zero(self):
        rc = block_ip.main(["--expire", "--audit", self.audit])
        self.assertEqual(rc, 0)


if __name__ == "__main__":
    unittest.main()
