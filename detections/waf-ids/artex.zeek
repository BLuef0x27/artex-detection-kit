##! ARTEX Detection Kit - Zeek policy.
##! Flags ARTEX / fork indicators in HTTP and connection data and raises a Notice per hit:
##!   reported User-Agents, the artex_token / artex_gate console cookies, alg:none JWTs, OAuth
##!   redirect_uri probes, server-segment offensive-tool fetches, and connections to the console /
##!   capture-proxy ports. The enrichment-prober TLS fingerprint (JA3/JA4) is an optional add-on
##!   at the bottom (needs the zeek/ja3 + zeek/ja4 packages) so this script loads on base Zeek.
##! Load: add `@load ./artex.zeek` to local.zeek, or run `zeek -i <iface> artex.zeek`.
##! Tune: every pattern / port / hash below is &redef-able from your site policy.

@load base/frameworks/notice
@load base/protocols/http
@load base/protocols/conn

module ARTEX;

export {
    redef enum Notice::Type += {
        User_Agent,            ##< reported ARTEX / fork User-Agent
        Console_Cookie,        ##< artex_token / artex_gate console cookie
        JWT_AlgNone,           ##< unsigned JWT (alg:none) auth-bypass probe
        OAuth_Redirect_Probe,  ##< OAuth redirect_uri pointed out-of-band
        Tool_Fetch,            ##< server segment fetching offensive tooling
        Console_Port,          ##< outbound to the ARTEX console / capture proxy
    };

    const ua_pattern =
        /(artex|Norma\/0\.4|Rex_Enrich|infra-hunt|verify-911-probe|scopeweaver-selfupdate)/ &redef;
    const tool_pattern =
        /(nuclei|httpx|ffuf|subfinder|katana|naabu|dnsx|masscan|sqlmap|bbot|projectdiscovery|interactsh|netexec|crackmapexec|impacket|bloodhound|responder|enum4linux)/ &redef;
    const jwt_pattern = /(eyJhbGciOiJub25l|eyJhbGciOiAibm9uZS|eyJhbGciOiJOT05F)/ &redef;
    const redirect_probe =
        /redirect_uri=.*(webhook\.site|oast\.|interact\.sh|burpcollaborator|requestbin|pipedream\.net|ngrok|127\.0\.0\.1|localhost|illegal_redirect_uri)/ &redef;
    const console_ports: set[port] = { 8787/tcp, 8788/tcp } &redef;
}

event http_header(c: connection, is_orig: bool, name: string, value: string)
    {
    if ( ! is_orig )
        return;

    if ( name == "USER-AGENT" && ua_pattern in value )
        NOTICE([$note=User_Agent, $conn=c, $msg=fmt("ARTEX/fork User-Agent: %s", value)]);

    if ( name == "COOKIE" && ( /artex_token/ in value || /artex_gate/ in value ) )
        NOTICE([$note=Console_Cookie, $conn=c,
                $msg="ARTEX console cookie (artex_token / artex_gate)"]);

    if ( ( name == "AUTHORIZATION" || name == "COOKIE" ) && jwt_pattern in value )
        NOTICE([$note=JWT_AlgNone, $conn=c, $msg="Unsigned JWT (alg:none) presented"]);
    }

event http_request(c: connection, method: string, original_URI: string,
                   unescaped_URI: string, version: string)
    {
    if ( redirect_probe in unescaped_URI )
        NOTICE([$note=OAuth_Redirect_Probe, $conn=c,
                $msg=fmt("OAuth redirect_uri probe: %s", original_URI)]);

    if ( method == "GET" && tool_pattern in unescaped_URI )
        NOTICE([$note=Tool_Fetch, $conn=c,
                $msg=fmt("server-segment offensive-tool fetch: %s", original_URI)]);
    }

event connection_established(c: connection)
    {
    if ( c$id$resp_p in console_ports )
        NOTICE([$note=Console_Port, $conn=c,
                $msg=fmt("connection to ARTEX console/proxy port %s", c$id$resp_p)]);
    }

# --- Optional: enrichment-prober TLS fingerprint (JA3 / JA4) --------------------------------
# JA3/JA4 are not in base Zeek. Install the packages, then drop the snippet below into a
# separate file that @loads them, so this script keeps loading on a stock Zeek:
#
#   zkg install zeek/ja3
#   zkg install zeek/ja4
#
#   @load packages
#   event ssl_established(c: connection) {
#       if ( c?$ssl && c$ssl?$ja3 && c$ssl$ja3 == "8a9d5d0f12f7d43ee3af1c51d2998d99" )
#           NOTICE([$note=ARTEX::User_Agent, $conn=c,
#                   $msg="ARTEX enrichment-prober JA3 (Go stdlib default ClientHello - medium confidence)"]);
#       if ( c?$ssl && c$ssl?$ja4 && /_85036bcba153_d41ae481755e/ in c$ssl$ja4 )
#           NOTICE([$note=ARTEX::User_Agent, $conn=c, $msg="ARTEX enrichment-prober JA4 tail match"]);
#   }
#
# This is the Zeek twin of Suricata sid 9001008; see detections/ARTEX-IOCs.md for the hashes.
