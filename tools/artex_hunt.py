#!/usr/bin/env python3
"""
artex-detection-kit - offline ARTEX threat hunter.

Applies the kit's source-verified ARTEX indicators to telemetry you already have,
offline, and emits one JSON line per hit (markers + severity + evidence). It is the
"point it at your logs and get findings" companion to the kit's SIEM rules and
honeypot - the same split as the IIS kit's iis_log_scan.py.

Standard-library only; read-only; no network. Run it against YOUR OWN telemetry.

Sources (auto-detected per line, or force with --format):
  * honeypot  - the kit's honeypot events.jsonl (tags passed through + scored)
  * web       - web access logs: combined/common, nginx, or JSON-per-line
  * eve       - Suricata eve.json (alert signature_id in the kit's SID ranges,
                http UA / enrichment-prober heuristic, JA4 tail match)
  * text      - any text/host log, scanned for ARTEX instance markers (DFIR)

Usage:
  python3 -I artex_hunt.py scan events.jsonl                 > hits.jsonl
  python3 -I artex_hunt.py scan /var/log/nginx/access.log*   > hits.jsonl
  python3 -I artex_hunt.py scan --format eve /var/log/suricata/eve.json
  python3 -I artex_hunt.py scan -                            # stdin
  python3 -I artex_hunt.py summarize hits.jsonl

Markers and provenance: ../detections/ARTEX-IOCs.md, ../detections/waf-ids/suricata-artex.rules.
These rules also fire on AUTHORIZED ARTEX runs - allow-list your own assessment hosts.
"""
from __future__ import annotations

import argparse
import glob
import json
import re
import sys
from collections import Counter, defaultdict

# --------------------------------------------------------------------------- #
# Indicators (source-verified; see detections/ARTEX-IOCs.md)
# --------------------------------------------------------------------------- #
UA_ARTEX = re.compile(r"(?:artex|Norma/0\.4|\bnorma/0\.|Rex_Enrich|infra-hunt|verify-911-probe)", re.I)
UA_GO_DEFAULT = re.compile(r"Go-http-client/1\.\d", re.I)
JWT_ALG_NONE = re.compile(r"eyJhbGciOiJub25l|eyJhbGciOiAibm9uZS|eyJhbGciOiJOT05F|eyJ0eXAiOiJKV1QiLCJhbGciOiJub25l")
REDIRECT_URI_PROBE = re.compile(
    r"redirect_uri=[^&\s]*(?:webhook\.site|oast\.(?:pro|live|site|online|fun|me)|interact\.sh|"
    r"burpcollaborator|requestbin|pipedream\.net|ngrok|127\.0\.0\.1|localhost|illegal_redirect_uri)",
    re.I,
)
OFFENSIVE_TOOL = re.compile(
    r"(?:nuclei(?:-templates)?|httpx|ffuf|subfinder|katana|naabu|dnsx|masscan|sqlmap|bbot|"
    r"projectdiscovery|interactsh|netexec|crackmapexec|impacket|bloodhound|responder|enum4linux)",
    re.I,
)
ARTEX_TOKEN_COOKIE = re.compile(r"\bartex_token\b", re.I)
ARTEX_GATE_COOKIE = re.compile(r"\bartex_gate\b", re.I)
JA4_TAIL = "_85036bcba153_d41ae481755e"
JA3_HASH = "8a9d5d0f12f7d43ee3af1c51d2998d99"

# Host / DFIR instance markers: strong evidence an ARTEX console is on the host.
HOST_MARKERS = [
    ("artex_pg_dsn", re.compile(r"ARTEX_PG_DSN")),
    ("db_exploration_nodes", re.compile(r"\bexploration_nodes\b")),
    ("worker_chat_marker", re.compile(r"<!--\s*ARTEX_WORKER_CHAT:")),
    ("worker_session_id", re.compile(r"\bexp\d+-worker-i\d+\b")),
    ("jwt_subject_artex", re.compile(r'"sub"\s*:\s*"ARTEX"')),
    ("pg_db_artex", re.compile(r"POSTGRES_DB[=:]\s*artex\b")),
]

# marker -> severity. Instance presence / strong inbound fp outrank generic probes.
MARKER_SEVERITY = {
    "artex_token_cookie": "critical",
    "artex_gate_cookie": "critical",
    "artex_pg_dsn": "critical",
    "db_exploration_nodes": "critical",
    "worker_chat_marker": "critical",
    "worker_session_id": "high",
    "jwt_subject_artex": "high",
    "pg_db_artex": "high",
    "ja4_enrichment_prober": "high",
    "ja3_enrichment_prober": "high",
    "console_port_egress": "high",
    "offensive_tool_fetch": "high",
    "jwt_alg_none": "high",
    "enrichment_prober_fp": "high",
    "redirect_uri_probe": "medium",
    "artex_user_agent": "medium",
    "suricata_artex_rule": "medium",
    "canary_reuse": "critical",
    "lure_env": "high",
    "lure_docs": "high",
    "lure_ai_session": "high",
    "internal_api_authenticated": "high",
    "self_label_signup": "medium",
    "tool_user_agent": "low",
    "recon_path": "low",
    "login_attempt": "low",
    "robots": "info",
    "web_scan_diversity": "high",
}
SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

# Behavioral thresholds - identical to splunk-web-ua-path-diversity.spl (5m buckets).
DIV_WINDOW = 300
DIV_REQUESTS, DIV_USER_AGENTS, DIV_PATHS = 50, 3, 20


def worst(markers: list[str]) -> str:
    sev = "info"
    for m in markers:
        s = MARKER_SEVERITY.get(m, "low")
        if SEVERITY_RANK[s] > SEVERITY_RANK[sev]:
            sev = s
    return sev


def clip(s: str, n: int = 2048) -> str:
    s = str(s)
    return s if len(s) <= n else s[:n] + "...[truncated]"


# --------------------------------------------------------------------------- #
# Per-record classification (normalized record -> markers)
# --------------------------------------------------------------------------- #
def classify(rec: dict) -> list[str]:
    markers: list[str] = []
    ua = rec.get("user_agent") or ""
    uri = rec.get("uri") or ""
    cookie = rec.get("cookie") or ""
    headers_blob = rec.get("headers_blob") or ""
    body = rec.get("body") or ""
    hay = " ".join((uri, headers_blob, body))

    if UA_ARTEX.search(ua):
        markers.append("artex_user_agent")
    elif UA_GO_DEFAULT.search(ua):
        markers.append("tool_user_agent")
    if JWT_ALG_NONE.search(hay) or JWT_ALG_NONE.search(cookie):
        markers.append("jwt_alg_none")
    if REDIRECT_URI_PROBE.search(uri) or REDIRECT_URI_PROBE.search(body):
        markers.append("redirect_uri_probe")
    if OFFENSIVE_TOOL.search(uri):
        markers.append("offensive_tool_fetch")
    if ARTEX_TOKEN_COOKIE.search(cookie) or ARTEX_TOKEN_COOKIE.search(headers_blob):
        markers.append("artex_token_cookie")
    if ARTEX_GATE_COOKIE.search(cookie) or ARTEX_GATE_COOKIE.search(headers_blob):
        markers.append("artex_gate_cookie")

    ja4 = rec.get("ja4") or ""
    ja3 = rec.get("ja3") or ""
    if ja4 and ja4.endswith(JA4_TAIL):
        markers.append("ja4_enrichment_prober")
    if ja3 and ja3 == JA3_HASH:
        markers.append("ja3_enrichment_prober")

    # Enrichment-prober behavioral fingerprint (needs header visibility):
    # GET, a User-Agent present, NO Accept header, Connection: close, no cookie.
    if rec.get("headers_seen"):
        hl = headers_blob.lower()
        if (
            (rec.get("method") or "").upper() == "GET"
            and ua
            and "accept:" not in hl
            and "connection: close" in hl
            and not cookie
        ):
            markers.append("enrichment_prober_fp")

    # Host/DFIR instance markers (text or header/body text).
    for name, rx in HOST_MARKERS:
        if rx.search(hay) or rx.search(cookie):
            markers.append(name)

    # Pass through honeypot tags we recognize.
    for t in rec.get("tags") or []:
        if t in MARKER_SEVERITY and t not in markers:
            markers.append(t)
    return markers


# --------------------------------------------------------------------------- #
# Parsers -> normalized record
# --------------------------------------------------------------------------- #
COMBINED_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<ts>[^\]]*)\]\s+'
    r'"(?P<method>\S+)\s+(?P<uri>\S+)[^"]*"\s+(?P<status>\d{3})\s+\S+'
    r'(?:\s+"(?P<ref>[^"]*)"\s+"(?P<ua>[^"]*)")?'
)


def parse_web_line(line: str) -> dict | None:
    line = line.rstrip("\r\n")
    if not line:
        return None
    if line.lstrip().startswith("{"):
        try:
            o = json.loads(line)
        except ValueError:
            return None
        return {
            "ts": o.get("time") or o.get("timestamp") or o.get("@timestamp") or "",
            "src_ip": o.get("remote_addr") or o.get("src_ip") or o.get("client_ip") or o.get("c_ip") or "",
            "dest": o.get("host") or o.get("http_host") or o.get("server_name") or "",
            "method": o.get("method") or o.get("request_method") or "",
            "status": str(o.get("status") or o.get("sc_status") or ""),
            "uri": o.get("uri") or o.get("request_uri") or o.get("url") or o.get("path") or "",
            "user_agent": o.get("user_agent") or o.get("http_user_agent") or o.get("agent") or "",
            "cookie": o.get("cookie") or o.get("http_cookie") or "",
            "headers_blob": json.dumps(o.get("headers")) if isinstance(o.get("headers"), dict) else "",
            "headers_seen": isinstance(o.get("headers"), dict),
        }
    m = COMBINED_RE.match(line)
    if not m:
        return None
    d = m.groupdict()
    return {
        "ts": d.get("ts") or "",
        "src_ip": d.get("ip") or "",
        "dest": "",
        "method": d.get("method") or "",
        "status": d.get("status") or "",
        "uri": d.get("uri") or "",
        "user_agent": d.get("ua") or "",
        "cookie": "",
        "headers_blob": "",
        "headers_seen": False,
    }


def parse_honeypot_line(line: str) -> dict | None:
    line = line.strip()
    if not line:
        return None
    try:
        o = json.loads(line)
    except ValueError:
        return None
    if not isinstance(o, dict):
        return None
    return {
        "ts": o.get("ts") or o.get("time") or "",
        "src_ip": o.get("src_ip") or o.get("client") or o.get("remote") or "",
        "dest": o.get("host") or "honeypot",
        "method": o.get("method") or "",
        "status": str(o.get("status") or ""),
        "uri": o.get("path") or o.get("uri") or "",
        "user_agent": o.get("user_agent") or o.get("ua") or "",
        "cookie": o.get("cookie") or "",
        "headers_blob": json.dumps(o.get("headers")) if isinstance(o.get("headers"), dict) else "",
        "headers_seen": isinstance(o.get("headers"), dict),
        "body": o.get("body") or "",
        "tags": o.get("tags") or [],
    }


def parse_eve_line(line: str) -> dict | None:
    line = line.strip()
    if not line:
        return None
    try:
        o = json.loads(line)
    except ValueError:
        return None
    if not isinstance(o, dict):
        return None
    http = o.get("http") or {}
    tls = o.get("tls") or {}
    rec = {
        "ts": o.get("timestamp") or "",
        "src_ip": o.get("src_ip") or "",
        "dest": o.get("dest_ip") or http.get("hostname") or "",
        "method": http.get("http_method") or "",
        "status": str(http.get("status") or ""),
        "uri": http.get("url") or "",
        "user_agent": http.get("http_user_agent") or "",
        "cookie": (http.get("cookie") or ""),
        "headers_blob": json.dumps(http.get("request_headers") or []),
        "headers_seen": "request_headers" in http,
        "ja4": (tls.get("ja4") or o.get("ja4") or ""),
        "ja3": ((tls.get("ja3") or {}).get("hash") if isinstance(tls.get("ja3"), dict) else tls.get("ja3")) or "",
        "tags": [],
    }
    # Map a kit Suricata alert directly.
    if o.get("event_type") == "alert":
        sid = (o.get("alert") or {}).get("signature_id")
        if isinstance(sid, int) and (9001001 <= sid <= 9001008 or 990010 <= sid <= 990012):
            rec["tags"] = ["suricata_artex_rule"]
            rec["sid"] = sid
            rec["signature"] = (o.get("alert") or {}).get("signature", "")
    return rec


PARSERS = {"web": parse_web_line, "honeypot": parse_honeypot_line, "eve": parse_eve_line}


def autodetect(line: str) -> str:
    s = line.lstrip()
    if s.startswith("{"):
        try:
            o = json.loads(s)
        except ValueError:
            return "web"
        if isinstance(o, dict):
            if "event_type" in o or "tls" in o or ("http" in o and "flow_id" in o):
                return "eve"
            if "tags" in o:
                return "honeypot"
        return "web"
    return "web"


# --------------------------------------------------------------------------- #
# scan / summarize
# --------------------------------------------------------------------------- #
def iter_files(paths: list[str]):
    files: list[str] = []
    for p in paths:
        if p == "-":
            files.append("-")
        elif any(c in p for c in "*?["):
            files.extend(sorted(glob.glob(p)))
        else:
            files.append(p)
    return files


def scan(paths: list[str], fmt: str = "auto") -> int:
    buckets: dict = defaultdict(lambda: {"req": 0, "ua": set(), "paths": set(), "ips": set(), "start": None})
    hits = 0
    out = sys.stdout
    for path in iter_files(paths):
        stream = sys.stdin if path == "-" else open(path, encoding="utf-8", errors="replace")
        try:
            for n, line in enumerate(stream, 1):
                use = autodetect(line) if fmt == "auto" else fmt
                parser = PARSERS.get(use, parse_web_line)
                rec = parser(line)
                if rec is None:
                    if fmt == "text" or use == "text":
                        pass
                    # still scan raw text for host markers
                    rec = {"uri": line, "headers_blob": line}
                # behavioral accumulation (web/eve/honeypot with a path)
                if rec.get("uri") and rec.get("src_ip") is not None:
                    key = (rec.get("src_ip", ""), rec.get("dest", ""))
                    b = buckets[key]
                    b["req"] += 1
                    if rec.get("user_agent"):
                        b["ua"].add(rec["user_agent"])
                    b["paths"].add((rec.get("uri") or "").split("?", 1)[0])
                    b["ips"].add(rec.get("src_ip", ""))
                markers = classify(rec)
                if not markers:
                    continue
                hits += 1
                event = {
                    "source_file": path,
                    "line": n,
                    "format": use,
                    "ts": rec.get("ts", ""),
                    "src_ip": rec.get("src_ip", ""),
                    "dest": rec.get("dest", ""),
                    "method": rec.get("method", ""),
                    "status": rec.get("status", ""),
                    "uri": clip(rec.get("uri", "")),
                    "user_agent": clip(rec.get("user_agent", ""), 256),
                    "markers": markers,
                    "severity": worst(markers),
                }
                if rec.get("sid"):
                    event["suricata_sid"] = rec["sid"]
                out.write(json.dumps(event, ensure_ascii=False, separators=(",", ":")) + "\n")
        finally:
            if stream is not sys.stdin:
                stream.close()

    # Emit behavioral web-scan-diversity findings (same thresholds as the SPL rule).
    for (src, dest), b in buckets.items():
        if b["req"] > DIV_REQUESTS and len(b["ua"]) > DIV_USER_AGENTS and len(b["paths"]) > DIV_PATHS:
            hits += 1
            out.write(json.dumps({
                "markers": ["web_scan_diversity"],
                "severity": "high",
                "src_ip": src,
                "dest": dest,
                "requests": b["req"],
                "user_agents": len(b["ua"]),
                "paths": len(b["paths"]),
            }, ensure_ascii=False, separators=(",", ":")) + "\n")

    print(f"# hits: {hits}", file=sys.stderr)
    return 0


def summarize(path: str) -> int:
    events = []
    stream = sys.stdin if path == "-" else open(path, encoding="utf-8", errors="replace")
    try:
        for line in stream:
            line = line.strip()
            if line and not line.startswith("#"):
                try:
                    events.append(json.loads(line))
                except ValueError:
                    pass
    finally:
        if stream is not sys.stdin:
            stream.close()
    if not events:
        print("no events")
        return 0
    sev = Counter(e.get("severity", "low") for e in events)
    markers = Counter(m for e in events for m in e.get("markers", []))
    ips = Counter(e.get("src_ip", "") for e in events if e.get("src_ip"))
    print(f"events: {len(events)}")
    print("by severity: " + ", ".join(f"{k}={sev[k]}" for k in sorted(sev, key=lambda k: SEVERITY_RANK.get(k, 0), reverse=True)))
    print("by marker:")
    for m, n in markers.most_common():
        print(f"  {m:24} {n}")
    if ips:
        print("top source IPs:")
        for ip, n in ips.most_common(10):
            print(f"  {ip or '(unknown)':20} {n}")
    crit = [e for e in events if SEVERITY_RANK.get(e.get("severity", "low"), 0) >= 3]
    if crit:
        print(f"critical/high findings: {len(crit)}")
        for e in crit[:20]:
            tag = ",".join(e.get("markers", []))
            print(f"  {e.get('severity',''):8} {e.get('src_ip','') or '-':15} {tag}")
    return 0


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="artex_hunt.py", description="Offline ARTEX threat hunter.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="scan telemetry and emit JSONL hits")
    s.add_argument("paths", nargs="+", help="log files/globs, or - for stdin")
    s.add_argument("--format", choices=["auto", "web", "honeypot", "eve", "text"], default="auto")
    z = sub.add_parser("summarize", help="roll up a hits.jsonl")
    z.add_argument("path", nargs="?", default="-")
    args = ap.parse_args(argv)
    if args.cmd == "scan":
        return scan(args.paths, args.format)
    return summarize(args.path)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
