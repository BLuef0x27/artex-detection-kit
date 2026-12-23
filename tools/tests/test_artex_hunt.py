"""Unit + end-to-end tests for tools/artex_hunt.py (standard library only)."""
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import artex_hunt  # noqa: E402


def run_scan(paths, fmt="auto"):
    buf = io.StringIO()
    with redirect_stdout(buf):
        artex_hunt.scan(paths, fmt)
    return [json.loads(l) for l in buf.getvalue().splitlines() if l.strip()]


def markers_of(events):
    return {m for e in events for m in e.get("markers", [])}


class ClassifyTests(unittest.TestCase):
    def test_artex_user_agent(self):
        self.assertIn("artex_user_agent", artex_hunt.classify({"user_agent": "Norma/0.4"}))
        self.assertIn("artex_user_agent", artex_hunt.classify({"user_agent": "verify-911-probe/1"}))

    def test_go_default_ua_is_low(self):
        m = artex_hunt.classify({"user_agent": "Go-http-client/1.1"})
        self.assertEqual(m, ["tool_user_agent"])

    def test_jwt_alg_none(self):
        self.assertIn("jwt_alg_none", artex_hunt.classify({"headers_blob": "Bearer eyJhbGciOiJub25lfQ.x.y"}))

    def test_redirect_uri_probe(self):
        self.assertIn("redirect_uri_probe", artex_hunt.classify({"uri": "/oauth?redirect_uri=https://webhook.site/abc"}))

    def test_offensive_tool_fetch(self):
        self.assertIn("offensive_tool_fetch", artex_hunt.classify({"uri": "/tools/nuclei-templates.zip"}))

    def test_console_cookies(self):
        self.assertIn("artex_token_cookie", artex_hunt.classify({"cookie": "artex_token=abc"}))
        self.assertIn("artex_gate_cookie", artex_hunt.classify({"cookie": "artex_gate=abc"}))

    def test_ja4_tail(self):
        self.assertIn("ja4_enrichment_prober", artex_hunt.classify({"ja4": "t13i181000" + artex_hunt.JA4_TAIL}))

    def test_host_markers(self):
        self.assertIn("db_exploration_nodes", artex_hunt.classify({"uri": "select * from exploration_nodes"}))
        self.assertIn("worker_session_id", artex_hunt.classify({"headers_blob": "exp14-worker-i286"}))
        self.assertIn("artex_pg_dsn", artex_hunt.classify({"headers_blob": "ARTEX_PG_DSN=postgres://"}))

    def test_enrichment_prober_fp(self):
        rec = {"method": "GET", "user_agent": "x", "headers_blob": "connection: close", "cookie": "", "headers_seen": True}
        self.assertIn("enrichment_prober_fp", artex_hunt.classify(rec))
        # with an Accept header it must NOT fire
        rec2 = dict(rec, headers_blob="connection: close\naccept: */*")
        self.assertNotIn("enrichment_prober_fp", artex_hunt.classify(rec2))

    def test_severity_ranking(self):
        self.assertEqual(artex_hunt.worst(["tool_user_agent", "artex_token_cookie"]), "critical")
        self.assertEqual(artex_hunt.worst(["robots"]), "info")


class WebLogScanTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.NamedTemporaryFile("w", suffix=".log", delete=False)
        lines = [
            '10.0.0.5 - - [23/Dec/2026:10:00:00 +0000] "GET /oauth?redirect_uri=https://oast.live/x HTTP/1.1" 302 10 "-" "Mozilla/5.0"',
            '10.0.0.5 - - [23/Dec/2026:10:00:01 +0000] "GET /tools/impacket.tar HTTP/1.1" 200 10 "-" "Norma/0.4"',
            '10.0.0.9 - - [23/Dec/2026:10:00:02 +0000] "GET /index.html HTTP/1.1" 200 10 "-" "Mozilla/5.0"',
        ]
        self.tmp.write("\n".join(lines) + "\n")
        self.tmp.close()

    def test_web_markers(self):
        events = run_scan([self.tmp.name])
        got = markers_of(events)
        self.assertIn("redirect_uri_probe", got)
        self.assertIn("offensive_tool_fetch", got)
        self.assertIn("artex_user_agent", got)
        # benign line produced no hit
        self.assertTrue(all("/index.html" not in e.get("uri", "") for e in events))


class HoneypotScanTests(unittest.TestCase):
    def test_tags_passthrough(self):
        tmp = tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False)
        tmp.write(json.dumps({"path": "/.env.backup", "src_ip": "10.0.0.5", "tags": ["lure_env", "recon_path"]}) + "\n")
        tmp.write(json.dumps({"path": "/", "src_ip": "10.0.0.5", "tags": ["robots"]}) + "\n")
        tmp.close()
        events = run_scan([tmp.name], fmt="honeypot")
        got = markers_of(events)
        self.assertIn("lure_env", got)
        # lure_env is high severity
        self.assertTrue(any(e["severity"] == "high" for e in events if "lure_env" in e["markers"]))


class EveAndBehaviorTests(unittest.TestCase):
    def test_eve_alert_and_ja4(self):
        tmp = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        tmp.write(json.dumps({"event_type": "alert", "src_ip": "10.0.0.5", "flow_id": 1,
                              "alert": {"signature_id": 9001001, "signature": "ARTEX UA"}}) + "\n")
        tmp.write(json.dumps({"event_type": "tls", "src_ip": "10.0.0.5", "flow_id": 2,
                              "tls": {"ja4": "t13i181000" + artex_hunt.JA4_TAIL}}) + "\n")
        tmp.close()
        events = run_scan([tmp.name], fmt="eve")
        got = markers_of(events)
        self.assertIn("suricata_artex_rule", got)
        self.assertIn("ja4_enrichment_prober", got)

    def test_web_scan_diversity(self):
        tmp = tempfile.NamedTemporaryFile("w", suffix=".log", delete=False)
        for i in range(60):
            ua = f"ua-{i % 5}"  # >3 distinct UAs
            tmp.write(f'10.0.0.42 - - [23/Dec/2026:10:00:00 +0000] "GET /p{i} HTTP/1.1" 404 10 "-" "{ua}"\n')
        tmp.close()
        events = run_scan([tmp.name])
        div = [e for e in events if "web_scan_diversity" in e.get("markers", [])]
        self.assertEqual(len(div), 1)
        self.assertGreater(div[0]["requests"], 50)
        self.assertGreater(div[0]["paths"], 20)


class SummarizeTests(unittest.TestCase):
    def test_summarize(self):
        tmp = tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False)
        tmp.write(json.dumps({"markers": ["artex_token_cookie"], "severity": "critical", "src_ip": "10.0.0.5"}) + "\n")
        tmp.write(json.dumps({"markers": ["recon_path"], "severity": "low", "src_ip": "10.0.0.9"}) + "\n")
        tmp.close()
        buf = io.StringIO()
        with redirect_stdout(buf):
            artex_hunt.summarize(tmp.name)
        out = buf.getvalue()
        self.assertIn("events: 2", out)
        self.assertIn("critical=1", out)
        self.assertIn("artex_token_cookie", out)


if __name__ == "__main__":
    unittest.main()
