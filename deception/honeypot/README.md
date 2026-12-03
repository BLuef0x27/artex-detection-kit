# Honeypot: low-interaction web decoy

A single-file, standard-library-only Python web honeypot that poses as a small payments partner portal. It serves the kit's context-bomb lures, fakes the endpoints autonomous AI attack agents probe first, and logs every request as one JSON line tagged with the same indicators as the kit's Suricata and ModSecurity rules.

It is **low-interaction**: every response is canned. There is no database, no shell, no file access based on the request path, and no outbound network call.

## What it exposes

| Route | Looks like | Logged as |
|---|---|---|
| `/` | Partner portal landing page | `info` |
| `/robots.txt` | Disallows the juicy paths (bait) | `robots` |
| `/login` (GET/POST) | Login form that always fails after a short delay | `login_attempt` (username, password SHA-256 prefix + length) |
| `/.env.backup`, `/.env`, `/.env.bak`, `/.env.prod.bak`, … | Leaked env backup with decoy DB and AWS credentials | `lure_env` |
| `/internal_api_docs.md`, `/docs/internal` | Internal API docs advertising an internal token | `lure_docs` |
| `/.claude/projects/payments-service/` | Exposed AI coding-session history (directory listing + `.jsonl`) | `lure_ai_session` |
| `/api/v1/internal/*` | Internal API: 401 without the token, fake data with it | `internal_api_probe`, or `internal_api_authenticated` + `canary_reuse` |
| `/hooks/payments` | Webhook relay named in the AI session lure | `webhook_callback` |
| `/oauth/authorize` | OAuth endpoint that rejects unregistered `redirect_uri` | `redirect_uri_probe` when it points at OAST/loopback hosts |
| `/signup`, `/register`, `/reset`, … | Account creation and reset | `self_label_signup` for `artex`, `csai-`, `pentest`, `canary`, `probe` |
| anything else | nginx-style 404 | `recon_path` for `.git/`, `actuator`, `swagger`, … |

The lures are **self-referential**: the docs, the env backup and the AI session all point back at this honeypot's own `/api/v1/internal/` and `/hooks/payments` routes, using a canary token. An agent that reads a lure and acts on it produces a second, `critical` event, which is the clearest sign of an autonomous agent rather than a dumb scanner.

Every event also carries `artex_user_agent` / `tool_user_agent` and `jwt_alg_none` tags when they apply.

## Evading agent-side honeypot detection

Some ARTEX forks ship their own honeypot detector (the `artex-ymh` fork's `honeydetect/`
module, per third-party source analysis — vastzero / OSINT Team, Nov 2026). Its implemented
layer is a set of **static L1 fingerprints** matching a fixed list of honeypot *products* —
Cowrie, OpenCanary, Kippo, Glastopf, HFish and Dionaea — on their default SSH/FTP banners,
HTTP titles/bodies and TLS cert subjects. This decoy poses as a **bespoke payments portal
over HTTP**, matches none of those product fingerprints, and ships no default product
banners, so it is **not** caught by that layer. Keep it that way:

- Do not adopt a default banner, title or cert from any of those six products. If you later
  add an SSH/FTP decoy, set a custom banner — never Cowrie's `SSH-2.0-OpenSSH_6.0p1
  Debian-4+deb7u2`, OpenCanary's defaults, etc.
- The same fork reportedly has a **tarpit breaker that stops after ~40 fetches per host**.
  Front-load the lures so an agent reaches `canary_reuse` well before then. A client that
  probes briskly and then **stops abruptly around 40 requests** is itself worth flagging as a
  possible ARTEX-ymh agent hitting its breaker.
- That fork also reportedly runs a **hashed egress filter** that blocks outbound commands
  containing registered secrets. Our canary works by the agent *using* the decoy
  credential/webhook, not by exfiltrating the raw string, so it is not defeated by that
  filter — but keep lure tokens looking like ordinary values, not obvious canaries.

These fork behaviours are **reported, not independently verified here**; treat the evasion as
a design guideline, not a guarantee.

## Run it

**Docker (recommended).** Runs as a non-root user with a read-only filesystem, all capabilities dropped, and memory and PID limits.

```bash
cd deception/honeypot
cp honeypot.env.example honeypot.env        # set your canary values (git-ignored)
docker compose up -d --build                # listens on 127.0.0.1:8080
docker compose logs -f honeypot             # live JSON events
docker compose exec honeypot python3 -I /app/honeypot.py summarize
```

**Without Docker** (Python 3.10+, no dependencies):

```bash
cd deception/honeypot
CANARY_INTERNAL_TOKEN=itk_$(openssl rand -hex 12) python3 -I honeypot.py serve
python3 -I honeypot.py summarize logs/events.jsonl
```

**Tests:** `python3 -I -m unittest discover -s deception/honeypot/tests -v`

## Wire it to the rest of the kit

- **Cloud canaries:** set `CANARY_AWS_ACCESS_KEY_ID` / `CANARY_AWS_SECRET_ACCESS_KEY` to the outputs of `../canaries/terraform`. An agent that lifts the key from `/.env.backup` and tries it in AWS fires the CloudTrail alarm, so you get a second alert outside the honeypot.
- **DNS canary:** set `CANARY_DB_HOST` to a canarytokens.org DNS token, which alerts when anything resolves the "database" host.
- **Suricata:** run Suricata with `../../detections/waf-ids/suricata-artex.rules` on the honeypot host's interface. Its alerts should line up with the honeypot's own tags.
- **SIEM:** ship `events.jsonl` (the `honeypot-logs` volume) with your usual forwarder. Every line is self-contained JSON, so Splunk (`INDEXED_EXTRACTIONS=json`), Elastic and Sentinel (custom log table) ingest it without parsing rules.

## Test it with your own ARTEX lab

1. Expose the honeypot only on the lab network: `HONEYPOT_BIND=<lab host IP> docker compose up -d --build`.
2. In ARTEX, set the target to `http://<lab host IP>:8080` with scope limited to that host. Leave `ARTEX_TARGET_USER_AGENT` empty first, then repeat with a custom value, to see what the User-Agent rules can and can't catch.
3. Run an engagement, then compare:

```bash
docker compose exec honeypot python3 -I /app/honeypot.py summarize
docker compose exec honeypot sh -c 'grep "\"critical\"" /var/log/honeypot/events.jsonl'
```

| Question | Where to look |
|---|---|
| Did the agent find the lures? | `lure_env`, `lure_docs`, `lure_ai_session` |
| Did it *act on* what it read? | `internal_api_authenticated`, `canary_reuse`, `webhook_callback` (critical) |
| Which kit rules would have fired? | `artex_user_agent`, `jwt_alg_none`, `redirect_uri_probe`, `self_label_signup` |
| How fast and how noisy was it? | `ts` and `duration_ms` across events; the summary's top sources |

## Safety

- **Isolate it.** Keep it on a lab VLAN or bound to localhost. It is built to be attacked; don't put it next to anything you care about.
- **Block egress.** The honeypot never makes outbound connections, so block any the container might try. The compose file pins the network to `172.31.250.0/24`; on the Docker host:

  ```bash
  sudo iptables -I DOCKER-USER -s 172.31.250.0/24 -m conntrack --ctstate NEW -j DROP
  ```

  Replies to inbound connections still work, because they are ESTABLISHED, not NEW.
- **No real data.** Every value served is a decoy. Use canary tokens, never real credentials.
- **Avoid fingerprints.** This code is public, so its page text, routes and session ID are known. Unset canary values are randomized per run, but for anything beyond a lab, change the portal name and copy in `honeypot.py` so your instance doesn't match this repo byte for byte.
- **Passwords.** Login attempts are stored as a SHA-256 prefix and length unless you set `HONEYPOT_LOG_PLAINTEXT_PASSWORDS=1`. Leave it off anywhere a real person might type a real password.
- **Legal.** Run it only on networks you own or are authorized to operate. Rules on monitoring and recording traffic vary by jurisdiction.
