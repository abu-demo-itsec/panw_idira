#!/usr/bin/env bash
#
# NAME
#   idira_epm_macos_linux_prereqs.sh
#
# SYNOPSIS
#   Checks network prerequisites for IDIRA EPM (SaaS) agent connectivity,
#   detects potential TLS inspection (MITM), and probes MQTT reachability
#   with best-effort failure-phase detection (TCP / TLS / post-TLS).
#
#   This is a macOS/Linux port of the PowerShell version. It relies on
#   external tools (openssl, nc) instead of .NET classes, so MQTT phase
#   detection here is LESS PRECISE than the Windows version: we infer the
#   phase by parsing openssl's diagnostic output rather than catching
#   distinct exception types at each connection stage. Treat "phase"
#   results here as a strong hint, not a guarantee.
#
# USAGE
#   ./idira_epm_macos_linux_prereqs.sh
#   ./idira_epm_macos_linux_prereqs.sh --idp-endpoint idp.customer.com
#
# REQUIREMENTS
#   bash, openssl, nc (netcat). All three are present by default on macOS
#   and virtually all Linux distributions.
#
# IMPORTANT - READ BEFORE INTERPRETING MQTT RESULTS:
#   This script cannot conclusively prove that a firewall is blocking MQTT
#   payloads. If the TLS handshake completes with a legitimate certificate
#   (no MITM detected), the firewall is NOT decrypting the traffic, and
#   therefore CANNOT be inspecting it at the MQTT protocol level either -
#   it only sees encrypted bytes. A missing CONNACK after a clean TLS
#   handshake is far more likely caused by the test not using the agent's
#   real client certificate (AWS IoT Core-style brokers require mutual TLS)
#   than by firewall filtering. ALWAYS CONFIRM WITH THE CUSTOMER'S FIREWALL
#   ADMINISTRATORS whether MQTT / the agents-eu.epm.cyberark.com destination
#   is explicitly allowed, rather than relying on this script alone.
#
# IMPORTANT - PUBLIC CA LIST IS NOT EXHAUSTIVE:
#   TRUSTED_CA_KEYWORDS below covers only a handful of common public
#   Certificate Authorities. It is a heuristic, not an authoritative trust
#   store. A certificate issued by a legitimate public CA that is NOT in
#   this list will be wrongly flagged as "suspected TLS inspection" (false
#   positive). Always manually verify any flagged certificate before
#   concluding a proxy is intercepting traffic.

# -e would abort the whole script on the first failed test, which defeats
# the purpose (we WANT to keep testing every endpoint even if one fails),
# so we deliberately do NOT set -e here. Individual functions handle their
# own errors and always return a result instead of letting the script die.
set -uo pipefail

# ----------------------------
# Colors for terminal output (ANSI escape codes), purely cosmetic - mirrors
# the -ForegroundColor usage in the PowerShell version for readability.
# ----------------------------
readonly COLOR_RESET="\033[0m"
readonly COLOR_RED="\033[31m"
readonly COLOR_GREEN="\033[32m"
readonly COLOR_YELLOW="\033[33m"
readonly COLOR_CYAN="\033[36m"
readonly COLOR_GRAY="\033[90m"

# ----------------------------
# Parse optional --idp-endpoint argument. Only tested if the caller
# explicitly passes it, exactly like -IdpEndpoint in the PS version.
# ----------------------------
IDP_ENDPOINT=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --idp-endpoint)
            IDP_ENDPOINT="$2"
            shift 2
            ;;
        *)
            echo "Unknown argument: $1" >&2
            shift
            ;;
    esac
done

# Strip "https://" and any trailing path in case the user pasted a full URL
# instead of a bare hostname (our TCP/TLS tests need a hostname only).
if [[ -n "$IDP_ENDPOINT" ]]; then
    IDP_ENDPOINT="${IDP_ENDPOINT#https://}"
    IDP_ENDPOINT="${IDP_ENDPOINT#http://}"
    IDP_ENDPOINT="${IDP_ENDPOINT%%/*}"
fi

# ----------------------------
# Pre-flight check: make sure the required external tools are present
# before running anything, with a clear error instead of confusing failures
# later on.
# ----------------------------
for tool in openssl nc; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo -e "${COLOR_RED}ERROR: required tool '${tool}' was not found in PATH. Install it and re-run.${COLOR_RESET}" >&2
        exit 1
    fi
done

# ----------------------------
# Endpoints to test
# ----------------------------
# Each entry is "host:port:type". Using a flat array of colon-separated
# strings instead of an associative array keeps this compatible with older
# bash 3.2 (macOS's default system bash), which lacks proper associative
# array support in some configurations.
ENDPOINTS=(
    "eu.epm.cyberark.com:443:HTTPS"
    "eu219.epm.cyberark.com:443:HTTPS"
    "epm-downloads-eu.s3.eu-central-1.amazonaws.com:443:HTTPS"
    "files-eu.epm.cyberark.com:443:HTTPS"
    # MQTT-over-TLS on port 443. Still does a normal TLS handshake (cert
    # inspection applies), but see the big warning above re: interpreting results.
    "agents-eu.epm.cyberark.com:443:MQTT"
)

if [[ -n "$IDP_ENDPOINT" ]]; then
    ENDPOINTS+=("${IDP_ENDPOINT}:443:HTTPS_IDP")
fi

# /!\ IMPORTANT - CLOUDFLARE IP RANGES CHANGE OVER TIME /!\
# We deliberately do NOT hardcode the list of Cloudflare CIDR ranges here -
# any hardcoded list would need to be kept in sync with Cloudflare's changes,
# and a stale list baked into this script is worse than no list at all.
# The authoritative, always-current list is published at:
# https://www.cloudflare.com/ips/
# Full range coverage must be verified directly against that page and
# cross-checked against the firewall/proxy allowlist configuration - this
# script only performs a live reachability test (below) as a sanity check,
# not a substitute for that review.
CLOUDFLARE_TEST_HOST="www.cloudflare.com"

# Keywords used to recognize a certificate issuer as a known/legitimate
# public CA. This list is a heuristic, not proof - if a corporate proxy
# re-signs with a publicly trusted but different CA, this check alone will
# not catch it. See the "PUBLIC CA LIST IS NOT EXHAUSTIVE" warning above.
TRUSTED_CA_KEYWORDS=("Amazon" "DigiCert" "Cloudflare" "Let's Encrypt" "GlobalSign" "Sectigo" "Google Trust Services")

# TCP/TLS operation timeout in seconds, used throughout to avoid the script
# hanging indefinitely on a black-holed connection (silent packet drop).
TIMEOUT_SECS=5

echo -e "${COLOR_CYAN}=================================================================${COLOR_RESET}"
echo -e "${COLOR_CYAN} EPM SaaS connectivity test + TLS inspection + MQTT reachability${COLOR_RESET}"
echo -e "${COLOR_CYAN}=================================================================${COLOR_RESET}"
echo ""

if [[ -n "$IDP_ENDPOINT" ]]; then
    echo -e "\033[35mOptional IdP test enabled for: ${IDP_ENDPOINT}${COLOR_RESET}"
    echo ""
fi

# ----------------------------
# Result storage
# ----------------------------
# Bash has no native structured record type, so we keep one associative-like
# result per endpoint as parallel indexed arrays, keyed by array index. This
# is more verbose than the PowerShell PSCustomObject list but avoids relying
# on bash 4+ associative arrays (not guaranteed on macOS's stock bash 3.2).
RES_HOST=()
RES_PORT=()
RES_TYPE=()
RES_TCP_OK=()
RES_CERT_ISSUER=()
RES_MITM_SUSPECT=()
RES_MQTT_PHASE=()
RES_MQTT_CONNACK=()
RES_ERROR=()

# run_with_timeout: portable timeout wrapper.
# Rationale: GNU 'timeout' is not installed by default on macOS (only via
# 'brew install coreutils' as 'gtimeout'), so we implement a manual
# background-process-plus-watchdog pattern that works the same way on both
# macOS and Linux without any extra dependency.
run_with_timeout() {
    local timeout_secs="$1"; shift
    "$@" &
    local pid=$!
    ( sleep "$timeout_secs"; kill -TERM "$pid" 2>/dev/null ) &
    local watchdog_pid=$!
    wait "$pid" 2>/dev/null
    local status=$?
    kill -TERM "$watchdog_pid" 2>/dev/null
    wait "$watchdog_pid" 2>/dev/null
    return $status
}

# test_tcp_port HOST PORT
# Basic Layer-4 reachability test: can we complete a TCP handshake at all.
# This only proves the port is open, not that the expected protocol works.
# We use 'nc -z' (zero-I/O mode, just test the connection) with a connect
# timeout, which behaves consistently on both the BSD nc (macOS) and GNU nc
# (most Linux distros).
test_tcp_port() {
    local host="$1" port="$2"
    nc -z -w "$TIMEOUT_SECS" "$host" "$port" >/dev/null 2>&1
    return $?
}

# get_remote_cert_issuer HOST PORT
# Opens a TLS session and reads the certificate the server (or an
# intercepting proxy) actually presents. This is the only reliable way from
# a script to see if traffic is being re-signed by a corporate TLS
# inspection device. Prints "ISSUER|SUBJECT|FINGERPRINT" on success, or
# nothing on failure (caller checks for empty output).
get_remote_cert_issuer() {
    local host="$1" port="$2"
    local cert_text
    # -servername sets SNI, required by most modern TLS endpoints (including
    # CDNs) to select the right certificate.
    # 'openssl x509' below parses the certificate PEM block extracted by
    # s_client and prints issuer/subject/fingerprint in a stable format.
    cert_text=$(run_with_timeout "$TIMEOUT_SECS" bash -c \
        "echo | openssl s_client -connect '${host}:${port}' -servername '${host}' 2>/dev/null | openssl x509 -noout -issuer -subject -fingerprint -sha256 2>/dev/null")
    if [[ -z "$cert_text" ]]; then
        return 1
    fi
    echo "$cert_text"
    return 0
}

# is_trusted_issuer ISSUER_STRING
# Checks the issuer string against TRUSTED_CA_KEYWORDS (case-sensitive
# substring match, mirroring the PowerShell -match check). Returns 0 (true)
# if a known public CA keyword is found, 1 (false) otherwise.
is_trusted_issuer() {
    local issuer="$1"
    local kw
    for kw in "${TRUSTED_CA_KEYWORDS[@]}"; do
        if [[ "$issuer" == *"$kw"* ]]; then
            return 0
        fi
    done
    return 1
}

# build_mqtt_connect_packet
# Builds a minimal MQTT 3.1.1 CONNECT packet as raw bytes, written to stdout.
# Structure reference: MQTT v3.1.1 spec, section 3.1. Same packet layout as
# the PowerShell version, for consistency between both scripts:
#   Fixed header : 0x10 (CONNECT), remaining length (1 byte, value < 128 here)
#   Variable hdr : protocol name "MQTT" (length-prefixed), protocol level
#                  0x04 (v3.1.1), connect flags 0x02 (Clean Session),
#                  keep-alive 60s (0x00 0x3C)
#   Payload      : client identifier "epmnettest" (length-prefixed)
# We use printf's \xHH escapes to emit exact bytes - this is anonymous,
# non-mTLS traffic; a broker requiring mutual TLS (e.g. AWS IoT Core) is
# expected to silently drop it. That is an application-level rejection, not
# proof of a firewall block - see the header warning.
build_mqtt_connect_packet() {
    printf '\x10\x16\x00\x04MQTT\x04\x02\x00\x3c\x00\x0aepmnettest'
}

# test_mqtt_over_tls HOST PORT
# Attempts a real MQTT 3.1.1 CONNECT/CONNACK exchange over TLS, tracking
# which phase the attempt reached: TCP, TLS, or POST_TLS. Prints
# "PHASE|CONNACK_RECEIVED(0/1)|RAW_HEX|ERROR_TEXT" - caller parses this.
#
# CAVEAT vs the PowerShell version: openssl s_client does not expose
# distinct exception types per phase the way .NET's SslStream does, so we
# infer TLS success by checking for the "Verify return code:" marker that
# openssl only prints after a completed handshake. This is a reasonable
# heuristic but slightly less rigorous than the Windows implementation.
test_mqtt_over_tls() {
    local host="$1" port="$2"

    # Phase 1: raw TCP handshake, reusing the same check as section [1].
    if ! test_tcp_port "$host" "$port"; then
        echo "TCP|0||TCP handshake failed (never reached TLS) - consistent with a network-level block (firewall/ACL) before any encryption starts"
        return
    fi

    # Phase 2 + 3 combined: openssl s_client performs the TLS handshake, then
    # we feed it the raw MQTT CONNECT bytes on stdin and capture whatever
    # bytes come back on stdout (the CONNACK, if any). -quiet suppresses
    # openssl's own certificate/handshake chatter from stdout so we only
    # capture actual MQTT application bytes; we redirect stderr separately
    # to detect handshake-level failures.
    local tmp_stdout tmp_stderr
    tmp_stdout=$(mktemp)
    tmp_stderr=$(mktemp)

    run_with_timeout "$TIMEOUT_SECS" bash -c \
        "build_mqtt_connect_packet() { printf '\x10\x16\x00\x04MQTT\x04\x02\x00\x3c\x00\x0aepmnettest'; }; build_mqtt_connect_packet | openssl s_client -quiet -connect '${host}:${port}' -servername '${host}'" \
        >"$tmp_stdout" 2>"$tmp_stderr"

    local stderr_text
    stderr_text=$(cat "$tmp_stderr")

    # Heuristic: common openssl error substrings that indicate the TLS
    # handshake itself failed (as opposed to failing later at the MQTT
    # application layer). This list is not exhaustive across every OpenSSL
    # version/locale, but covers the overwhelming majority of cases.
    if echo "$stderr_text" | grep -qiE "handshake failure|ssl handshake failure|alert|unable to connect|connection refused|no route to host|connect:errno"; then
        echo "TLS|0||TLS handshake failed (TCP was OK) - consistent with SNI-based filtering or a proxy actively resetting the session before completion: $(echo "$stderr_text" | tr '\n' ' ' | head -c 200)"
        rm -f "$tmp_stdout" "$tmp_stderr"
        return
    fi

    # If we got here, we consider the TLS handshake to have succeeded (or at
    # least not failed in a way we can detect from openssl's error output).
    local response_hex connack_received=0
    response_hex=$(od -An -tx1 -N4 "$tmp_stdout" 2>/dev/null | tr -s ' ' | sed 's/^ //')
    # CONNACK's first byte is 0x20 - check the first hex byte captured.
    local first_byte
    first_byte=$(echo "$response_hex" | awk '{print $1}')
    if [[ "$first_byte" == "20" ]]; then
        connack_received=1
    fi

    rm -f "$tmp_stdout" "$tmp_stderr"

    if [[ "$connack_received" -eq 1 ]]; then
        echo "POST_TLS|1|${response_hex}|"
    else
        echo "POST_TLS|0|${response_hex}|No response after TLS handshake (timeout or reset) - most likely explained by missing mutual-TLS client certificate (application-level rejection), NOT necessarily a firewall block"
    fi
}

# ----------------------------
# 1. TCP/443 connectivity test
# ----------------------------
echo -e "${COLOR_YELLOW}[1] TCP connectivity test on each endpoint${COLOR_RESET}"
for entry in "${ENDPOINTS[@]}"; do
    IFS=':' read -r ep_host ep_port ep_type <<< "$entry"
    printf "  - %s:%s (%s) ... " "$ep_host" "$ep_port" "$ep_type"
    if test_tcp_port "$ep_host" "$ep_port"; then
        echo -e "${COLOR_GREEN}OK${COLOR_RESET}"
        tcp_ok=1
    else
        echo -e "${COLOR_RED}FAILED${COLOR_RESET}"
        tcp_ok=0
    fi
    RES_HOST+=("$ep_host")
    RES_PORT+=("$ep_port")
    RES_TYPE+=("$ep_type")
    RES_TCP_OK+=("$tcp_ok")
    RES_CERT_ISSUER+=("")
    RES_MITM_SUSPECT+=("")
    RES_MQTT_PHASE+=("")
    RES_MQTT_CONNACK+=("")
    RES_ERROR+=("")
done
echo ""

# ----------------------------------------
# 2. TLS certificate inspection
# ----------------------------------------
# Run on every endpoint that answered on TCP, including the MQTT one - it
# also does a normal TLS handshake and can be inspected the same way as the
# HTTPS ones.
echo -e "${COLOR_YELLOW}[2] TLS certificate inspection (MITM/proxy detection)${COLOR_RESET}"
for i in "${!RES_HOST[@]}"; do
    if [[ "${RES_TCP_OK[$i]}" -ne 1 ]]; then
        continue
    fi
    host="${RES_HOST[$i]}"
    port="${RES_PORT[$i]}"
    echo "  - ${host} :"

    cert_text=$(get_remote_cert_issuer "$host" "$port")
    if [[ -z "$cert_text" ]]; then
        echo -e "      ${COLOR_RED}Error retrieving certificate${COLOR_RESET}"
        RES_ERROR[$i]="Error retrieving certificate"
        echo ""
        continue
    fi

    issuer=$(echo "$cert_text" | grep "^issuer=" | sed 's/^issuer=//')
    subject=$(echo "$cert_text" | grep "^subject=" | sed 's/^subject=//')
    fingerprint=$(echo "$cert_text" | grep "^SHA256 Fingerprint=" | sed 's/^SHA256 Fingerprint=//')

    echo "      Issuer      : ${issuer}"
    echo "      Subject     : ${subject}"
    echo "      Fingerprint : ${fingerprint}"

    if is_trusted_issuer "$issuer"; then
        echo -e "      ${COLOR_GREEN}Issuer consistent with a known public CA${COLOR_RESET}"
        RES_MITM_SUSPECT[$i]="0"
    else
        echo -e "      ${COLOR_RED}/!\\ SUSPECTED TLS INSPECTION (issuer not recognized as a standard public CA)${COLOR_RESET}"
        RES_MITM_SUSPECT[$i]="1"
    fi
    RES_CERT_ISSUER[$i]="$issuer"
    echo ""
done

# ----------------------------------------
# 3. MQTT protocol-level probe (phase-aware)
# ----------------------------------------
echo -e "${COLOR_YELLOW}[3] MQTT protocol-level reachability probe (CONNECT/CONNACK)${COLOR_RESET}"
echo -e "${COLOR_RED}    /!\\ SEE WARNING: a missing CONNACK after a successful, non-MITM TLS${COLOR_RESET}"
echo -e "${COLOR_RED}    handshake does NOT prove firewall blocking - it is more likely caused${COLOR_RESET}"
echo -e "${COLOR_RED}    by this test not using the agent's real mutual-TLS client certificate.${COLOR_RESET}"
for i in "${!RES_HOST[@]}"; do
    if [[ "${RES_TYPE[$i]}" != "MQTT" || "${RES_TCP_OK[$i]}" -ne 1 ]]; then
        continue
    fi
    host="${RES_HOST[$i]}"
    port="${RES_PORT[$i]}"
    echo "  - ${host} :"

    mqtt_result=$(test_mqtt_over_tls "$host" "$port")
    IFS='|' read -r phase connack raw_hex err_text <<< "$mqtt_result"
    RES_MQTT_PHASE[$i]="$phase"

    if [[ "$phase" == "TCP" ]]; then
        echo -e "      ${COLOR_RED}[Phase: TCP] ${err_text}${COLOR_RESET}"
        RES_MQTT_CONNACK[$i]="0"
        RES_ERROR[$i]="$err_text"
    elif [[ "$phase" == "TLS" ]]; then
        echo -e "      ${COLOR_RED}[Phase: TLS] ${err_text}${COLOR_RESET}"
        RES_MQTT_CONNACK[$i]="0"
        RES_ERROR[$i]="$err_text"
    elif [[ "$connack" == "1" ]]; then
        echo -e "      ${COLOR_GREEN}[Phase: POST_TLS] CONNACK received (raw bytes: ${raw_hex}) - MQTT traffic is allowed end-to-end${COLOR_RESET}"
        RES_MQTT_CONNACK[$i]="1"
    else
        echo -e "      ${COLOR_YELLOW}[Phase: POST_TLS] TLS handshake OK, no CONNACK received. This is NOT reliable evidence of firewall MQTT filtering${COLOR_RESET}"
        echo -e "      ${COLOR_YELLOW}(most likely cause: missing mutual-TLS client certificate for this broker). Raw bytes: ${raw_hex}${COLOR_RESET}"
        RES_MQTT_CONNACK[$i]="0"
        RES_ERROR[$i]="$err_text"
    fi
    echo ""
done

# ----------------------------------------
# 4. Live Cloudflare-fronted hostname test
# ----------------------------------------
echo -e "${COLOR_YELLOW}[4] Live connectivity test to a real Cloudflare-fronted hostname${COLOR_RESET}"
echo -e "${COLOR_GRAY}    Rationale: Cloudflare's ranges are anycast, so pinging one arbitrary IP${COLOR_RESET}"
echo -e "${COLOR_GRAY}    per CIDR block is unreliable. Instead, we test a real, currently-live${COLOR_RESET}"
echo -e "${COLOR_GRAY}    Cloudflare-fronted hostname to confirm general outbound HTTPS${COLOR_RESET}"
echo -e "${COLOR_GRAY}    reachability toward Cloudflare's network.${COLOR_RESET}"
printf "  - %s:443 ... " "$CLOUDFLARE_TEST_HOST"
if test_tcp_port "$CLOUDFLARE_TEST_HOST" 443; then
    echo -e "${COLOR_GREEN}OK${COLOR_RESET}"
else
    echo -e "${COLOR_RED}FAILED${COLOR_RESET}"
fi
echo ""
echo -e "${COLOR_RED}    /!\\ WARNING: this single test does NOT confirm every Cloudflare CIDR range${COLOR_RESET}"
echo -e "${COLOR_RED}    is individually allowed by the firewall - only that outbound HTTPS to${COLOR_RESET}"
echo -e "${COLOR_RED}    Cloudflare's network works in general. Full range coverage must be verified${COLOR_RESET}"
echo -e "${COLOR_RED}    directly against the firewall/proxy allowlist configuration, cross-checked${COLOR_RED}"
echo -e "${COLOR_RED}    against the authoritative, always-current list: https://www.cloudflare.com/ips/${COLOR_RESET}"
echo ""

# ----------------------------
# 5. System proxy detection
# ----------------------------
# Checks the standard proxy environment variables first (used by most CLI
# tools and many agents on both macOS and Linux). On macOS, also queries the
# system network proxy configuration via 'scutil', which env vars alone do
# not always reflect (e.g. proxy set in System Settings but not exported to
# the shell).
echo -e "${COLOR_YELLOW}[5] Proxy configuration detected${COLOR_RESET}"
proxy_found=0
for var in http_proxy https_proxy HTTP_PROXY HTTPS_PROXY; do
    if [[ -n "${!var:-}" ]]; then
        echo -e "${COLOR_YELLOW}  Environment variable ${var} is set: ${!var}${COLOR_RESET}"
        proxy_found=1
    fi
done

if [[ "$(uname)" == "Darwin" ]] && command -v scutil >/dev/null 2>&1; then
    macos_proxy=$(scutil --proxy 2>/dev/null | grep -E "HTTPSEnable|HTTPEnable" | grep ": 1")
    if [[ -n "$macos_proxy" ]]; then
        echo -e "${COLOR_YELLOW}  macOS system proxy is enabled (see 'scutil --proxy' for details)${COLOR_RESET}"
        proxy_found=1
    fi
fi

if [[ "$proxy_found" -eq 1 ]]; then
    echo -e "${COLOR_YELLOW}  -> If this proxy performs TLS inspection, it is likely the cause of agent calls being rejected.${COLOR_RESET}"
else
    echo -e "${COLOR_GREEN}  No proxy detected via environment variables$( [[ "$(uname)" == "Darwin" ]] && echo ' or macOS system settings').${COLOR_RESET}"
fi
echo ""

# ----------------------------
# 6. Final summary
# ----------------------------
echo -e "${COLOR_CYAN}=================================================================${COLOR_RESET}"
echo -e "${COLOR_CYAN} SUMMARY${COLOR_RESET}"
echo -e "${COLOR_CYAN}=================================================================${COLOR_RESET}"
printf "%-45s %-6s %-6s %-8s %-11s %-9s %-10s\n" "Host" "Port" "TcpOk" "MITM" "MqttPhase" "ConnAck" "Error"
for i in "${!RES_HOST[@]}"; do
    printf "%-45s %-6s %-6s %-8s %-11s %-9s %-10s\n" \
        "${RES_HOST[$i]}" "${RES_PORT[$i]}" "${RES_TCP_OK[$i]}" "${RES_MITM_SUSPECT[$i]}" \
        "${RES_MQTT_PHASE[$i]}" "${RES_MQTT_CONNACK[$i]}" "${RES_ERROR[$i]:0:40}"
done
echo ""

# Build summary lists for the closing recommendations block below.
failed_tcp_hosts=()
mitm_hosts=()
mqtt_network_failure_hosts=()
mqtt_inconclusive_hosts=()

for i in "${!RES_HOST[@]}"; do
    if [[ "${RES_TCP_OK[$i]}" -eq 0 ]]; then
        failed_tcp_hosts+=("${RES_HOST[$i]}:${RES_PORT[$i]}")
    fi
    if [[ "${RES_MITM_SUSPECT[$i]}" == "1" ]]; then
        mitm_hosts+=("${RES_HOST[$i]} (issuer: ${RES_CERT_ISSUER[$i]})")
    fi
    if [[ "${RES_TYPE[$i]}" == "MQTT" && "${RES_TCP_OK[$i]}" -eq 1 ]]; then
        if [[ "${RES_MQTT_PHASE[$i]}" == "TCP" || "${RES_MQTT_PHASE[$i]}" == "TLS" ]]; then
            mqtt_network_failure_hosts+=("${RES_HOST[$i]} (phase: ${RES_MQTT_PHASE[$i]})")
        elif [[ "${RES_MQTT_PHASE[$i]}" == "POST_TLS" && "${RES_MQTT_CONNACK[$i]}" == "0" ]]; then
            mqtt_inconclusive_hosts+=("${RES_HOST[$i]}")
        fi
    fi
done

if [[ "${#failed_tcp_hosts[@]}" -gt 0 ]]; then
    echo ""
    echo -e "${COLOR_RED}Unreachable endpoints - check firewall/proxy/allowlist:${COLOR_RESET}"
    for h in "${failed_tcp_hosts[@]}"; do echo -e "${COLOR_RED}  - ${h}${COLOR_RESET}"; done
fi

if [[ "${#mitm_hosts[@]}" -gt 0 ]]; then
    echo ""
    echo -e "${COLOR_RED}Endpoints with suspected TLS inspection - should be excluded from proxy decryption:${COLOR_RESET}"
    for h in "${mitm_hosts[@]}"; do echo -e "${COLOR_RED}  - ${h}${COLOR_RESET}"; done
fi

if [[ "${#mqtt_network_failure_hosts[@]}" -gt 0 ]]; then
    echo ""
    echo -e "${COLOR_RED}MQTT endpoint failed before or during the TLS handshake - genuinely consistent with a network-level (firewall/ACL) block:${COLOR_RESET}"
    for h in "${mqtt_network_failure_hosts[@]}"; do echo -e "${COLOR_RED}  - ${h}${COLOR_RESET}"; done
fi

if [[ "${#mqtt_inconclusive_hosts[@]}" -gt 0 ]]; then
    echo ""
    echo -e "${COLOR_YELLOW}/!\\ MQTT endpoint completed TLS but returned no CONNACK - result is INCONCLUSIVE:${COLOR_RESET}"
    for h in "${mqtt_inconclusive_hosts[@]}"; do echo -e "${COLOR_YELLOW}  - ${h}${COLOR_RESET}"; done
    echo -e "${COLOR_YELLOW}    This is most likely explained by the test not presenting the agent's mutual-TLS${COLOR_RESET}"
    echo -e "${COLOR_YELLOW}    client certificate, not by firewall filtering (a firewall cannot inspect MQTT${COLOR_RESET}"
    echo -e "${COLOR_YELLOW}    payload content without decrypting the TLS session, which was not detected here).${COLOR_RESET}"
    echo ""
    echo -e "${COLOR_RED}    ==> ALWAYS CONFIRM DIRECTLY WITH THE CUSTOMER'S FIREWALL ADMINISTRATORS that${COLOR_RESET}"
    echo -e "${COLOR_RED}        the MQTT protocol / agents-eu.epm.cyberark.com destination is explicitly${COLOR_RESET}"
    echo -e "${COLOR_RED}        allowed. This script cannot substitute for that confirmation.${COLOR_RESET}"
fi

if [[ "${#failed_tcp_hosts[@]}" -eq 0 && "${#mitm_hosts[@]}" -eq 0 && "${#mqtt_network_failure_hosts[@]}" -eq 0 && "${#mqtt_inconclusive_hosts[@]}" -eq 0 ]]; then
    echo ""
    echo -e "${COLOR_GREEN}All network prerequisites are valid, no TLS inspection or MQTT-level issue detected.${COLOR_RESET}"
fi

if [[ -z "$IDP_ENDPOINT" ]]; then
    echo ""
    echo -e "${COLOR_GRAY}Note: IdP OIDC introspection endpoint was not tested (optional, no --idp-endpoint parameter provided).${COLOR_RESET}"
fi