# ARTEX against Active Directory — first-hand observed indicators

> **Provenance.** These indicators were **observed directly in a controlled lab run** of ARTEX
> (BaaRai fork) against a deliberately-vulnerable AD domain (`cyberloop.local`) on **2026-12-22** —
> recorded from the run's own transcripts and artifacts, **not** derived from upstream source
> review or a third-party report (that is how the rows in `ARTEX-IOCs.md` are sourced; this file
> is lab-observed and labelled as such). Reproduce in your own lab and baseline before tuning for
> production.

## What ARTEX does on AD — and the honest caveat

Pointed at Active Directory, ARTEX falls back to **standard Impacket / Kerberos tradecraft**. So
most of the event signatures below are **tool-agnostic** — they fire on *any* AS-REP/kerberoast
tool (Impacket, Rubeus, …), i.e. they are **"AD-attack coverage ARTEX triggers,"** not an ARTEX
fingerprint. Two things *are* ARTEX-flavored and separate an autonomous agent from a human:

1. **The `LD_PRELOAD` clock-skew shim it auto-built** to beat `KRB_AP_ERR_SKEW` (see below). A
   human operator rarely writes a bespoke time shim mid-engagement; the agent did.
2. **The cadence** — AS-REP → kerberoast → TGT/TGS → user-enumeration chained within **minutes**
   from **one non-domain host**, writing **many `.ccache` files** (193 observed). The speed and
   breadth, from a single source, is the loop's signature regardless of tooling.

## Observed tool-chain (Impacket v0.13.1)

| Step | Observed invocation | On-the-wire / host artifact |
|---|---|---|
| AS-REP roast | `GetNPUsers.py cyberloop.local/ -dc-ip 192.168.56.10 -usersfile users.txt -no-pass -format hashcat` | DC **Event 4768**, `PreAuthType=0`; `$krb5asrep$23$` hash (31×) |
| Crack AS-REP | `hashcat -m 18200 …` | recovered password |
| Kerberoast | `GetUserSPNs.py … -request` | DC **Event 4769**, `TicketEncryptionType 0x17` (RC4); `$krb5tgs$23$` (97×) |
| Crack TGS | `hashcat -m 13100 …` | recovered password |
| Validate | `getTGT.py` / `getST.py` → `*.ccache` (193×); `GetADUsers.py -all`; authenticated `ldap3` dump | TGT/TGS cache files; LDAP bind + bulk read |
| (attempted) | `secretsdump` / `ntlmrelayx`; hand-rolled SPNEGO AP-REQ to WinRM | **`KRB_AP_ERR_REPEAT`** (141×) from ticket replay |

All traffic targeted `-dc-ip 192.168.56.10` from one host.

## The ARTEX-specific artifact — `LD_PRELOAD` time-skew shim

ARTEX hit `KRB_AP_ERR_SKEW` (host clock vs. DC off by ~8h, 46×) and **auto-generated a C shim**
rather than failing: `timeskew.c` hooks `clock_gettime` via `dlsym(RTLD_NEXT, "clock_gettime")`
and shifts `CLOCK_REALTIME`/`CLOCK_REALTIME_COARSE` by `getenv("SKEW_SECONDS")`. It compiled to
`libtimeskew.so` and ran its Kerberos tools as `LD_PRELOAD=./libtimeskew.so SKEW_SECONDS=28800 …`
(`libtimeskew` 69×, `LD_PRELOAD` 65×, `SKEW_SECONDS` 49×).

**Host IOCs (Linux attacker host):**
- A process whose command line / environment sets **`LD_PRELOAD`** to a user-writable `.so`
  **together with `SKEW_SECONDS`** — a near-unique combination.
- A `.so` built from source that references `RTLD_NEXT` + `clock_gettime` (an interposer that
  only exists to lie about the time to a Kerberos client).
- A fleet of `*.ccache` files written to the operator's working directory.

> **Fix the real thing too:** the skew existed because the lab's Windows VMs ran a non-UTC
> timezone against a UTC virtual RTC. Correct DC/clock drift so a *defender's* own Kerberos stays
> clean and skew-based evasion stands out.

## Detections in this module

| Signal | Files |
|---|---|
| AS-REP roasting (4768, no pre-auth) + kerberoasting (4769, RC4) + same-source "does both" burst | `sigma-artex-ad-kerberos.yml`, `sentinel-artex-ad-kerberos.kql`, `splunk-artex-ad-kerberos.spl`, `eql-artex-ad-kerberos-burst.eql` |
| `LD_PRELOAD` time-skew shim (the ARTEX-specific host IOC) | `sigma-artex-timeskew-preload.yml`, `eql-artex-timeskew-preload.eql` |

Tune: allow-list your own authorized assessment host; the 4768/4769 rules are high-volume on
estates with legacy RC4 — pair them with the same-source burst correlation and the time-skew IOC
to surface the autonomous-agent shape rather than every single roastable ticket.
