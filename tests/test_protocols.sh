#!/bin/bash
# ==============================================================================
# Fiwu Protocols Test Suite
# Validates the behavior of Fiwu core logic while testing connectivity across 
# multiple protocols and layers (L3-L7). Each test is classified as allowed or blocked.
# ==============================================================================

if [[ $EUID -ne 0 ]]; then
    exec sudo bash "$0" "$@"
fi

# ── Helpers ───────────────────────────────────────────────────────────────────
# Results are tracked globally and per layer
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; BOLD='\033[1m'; DIM='\033[2m'; NC='\033[0m'
OK=0; FAIL=0; SKIP=0
declare -A L_OK L_FAIL L_SKIP
CL="misc"

log()  { echo -e "\n${CYAN}${BOLD}── $1${NC}  ${DIM}$2${NC}"; }
ok()   { echo -e "  ${GREEN}✓${NC}  $1"; ((OK++));  L_OK[$CL]=$(( ${L_OK[$CL]:-0}  + 1 )); }
fail() { echo -e "  ${RED}✗${NC}  $1"; ((FAIL++)); L_FAIL[$CL]=$(( ${L_FAIL[$CL]:-0} + 1 )); }
skip() { echo -e "  ${YELLOW}⏸${NC}  $1"; ((SKIP++)); L_SKIP[$CL]=$(( ${L_SKIP[$CL]:-0} + 1 )); }
info() { echo -e "     ${DIM}$1${NC}"; }
has()  { command -v "$1" >/dev/null 2>&1; }
T()    { local s=$1; shift; timeout "$s" "$@" 2>/dev/null; }
layer(){ CL="$1"; log "$1" "$2"; }
export -f T has

REQUIRED_TOOLS=("jq" "nmap" "nc" "dig" "ping" "openssl" "curl")
MISSING_TOOLS=()

for tool in "${REQUIRED_TOOLS[@]}"; do
    if ! has "$tool"; then
        MISSING_TOOLS+=("$tool")
    fi
done

if [ ${#MISSING_TOOLS[@]} -gt 0 ]; then
    info "Missing required test tools: ${MISSING_TOOLS[*]}. Installing..."
    if [ -f /etc/os-release ]; then
        . /etc/os-release
        case "$ID" in
            fedora)
                dnf install -y -q jq nmap bind-utils nc iputils openssl curl
                ;;
            ubuntu|debian)
                apt-get update -qq && apt-get install -y -qq jq nmap bind9-dnsutils netcat-openbsd iputils-ping openssl curl
                ;;
        esac
    fi
fi

# ── Policy & Dependency Checker ───────────────────────────────────────────────
# Read policy once for the test run. The daemon's config determines whether a
# successful connection is expected to pass or to be reported as a violation.
CFG_RAW=$(cat /etc/fiwu/config.json 2>/dev/null)
DEFAULT_POLICY="allow"; CFG=false
if [[ -n "$CFG_RAW" ]] && has jq; then
    DEFAULT_POLICY=$(jq -r '.default//"allow"' <<<"$CFG_RAW")
    CFG=true
    info "Policy loaded: "
    printf '%s\n' "$CFG_RAW"
else
    info "No policy config — connectivity checks only"
fi

# Returns: 0 = blocked, 1 = allowed, 2 = undetermined (destination-scoped rule
# only, no "global" — not evaluated at this level, caller should skip).
is_blocked() {
    case $(jq -r --arg t "$1" '.[$t] | if type == "object" then .global // "undetermined" else . end' <<<"$CFG_RAW") in
        blocked) return 0 ;;
        allowed) return 1 ;;
        undetermined) return 2 ;;
        *) [[ "$DEFAULT_POLICY" == "block" ]] ;;
    esac
}

# Fiwu's own decision: an exit code can't tell a blocked packet from a server that doesn't answer
FIWU_LOG=/var/log/fiwu/fiwu.log
LOG_FROM=$(( $(wc -l < "$FIWU_LOG" 2>/dev/null || echo 0) + 1 ))

verdict() {  # verdict <program> <OK|BLOCKED>
    local seen
    for _ in {1..20}; do  # the log is written just after the packet
        seen=$(tail -n "+$LOG_FROM" "$FIWU_LOG" 2>/dev/null | grep -F "| Process: $1 |" | grep -oE 'OK|BLOCKED' | sort -u)
        [[ -n "$seen" ]] && break
        sleep 0.1
    done
    [[ "$seen" == "$2" ]]
}

chk() {
    local tool=$1 label=$2; shift 2
    
    if ! has "$tool"; then
        skip "$label ${DIM}(skipped: '$tool' missing)${NC}"
        return
    fi

    # Probes are expected to return both success and failure. Capture the status
    # explicitly instead of allowing a failed network command to stop the suite.
    local t0=$SECONDS
    "$@" >/dev/null 2>&1; local r=$?
    
    if $CFG; then
        is_blocked "$tool"; local policy=$?
        if [[ $policy -eq 2 ]]; then
            skip "$label ${DIM}(skipped: destination-scoped rule, not evaluated)${NC}"
        elif [[ $policy -eq 0 ]]; then
            # Block Mode: Pass if Fiwu blocked it and the command timed out (refused = packet left; UDP can't tell)
            verdict "${UDP:-$tool}" BLOCKED && [[ ($r -ne 0 && $SECONDS -gt $t0) || -n "$UDP" ]] && ok "${label} ${RED}(blocked ✓)${NC}" \
                                    || fail "${label} ${RED}POLICY VIOLATION (Not blocked)${NC}"
        else
            # Allow Mode: Pass if Fiwu accepted the program
            verdict "${UDP:-$tool}" OK && ok "${label} ${GREEN}(allowed ✓)${NC}" \
                               || fail "${label} ${RED}POLICY VIOLATION (Not accepted)${NC}"
        fi
    else
        [[ $r -eq 0 ]] && ok "$label" || fail "$label"
    fi
}

CURL_BIN="${CURL_BIN:-curl}"
DNS4=8.8.8.8; DNS4b=1.1.1.1
H_HTTP=example.com; H_TLS=github.com; H_SSH=ssh.github.com; H_SMTP=smtp.gmail.com
TO_DNS=1; TO_TCP=1; TO_C=2
export RES_OPTIONS="timeout:1 attempts:1"  # blocked programs wait 1 s for DNS instead of 20 s

GW=$(ip route show default 2>/dev/null | awk '/default/{print $3;exit}')

# CRITICAL CHECK
# Without the daemon, connectivity results cannot prove that Fiwu enforced policy.
if ! pgrep -f "fiwu" >/dev/null 2>&1; then
    echo -e "\n${RED}${BOLD}FATAL: 'fiwu' daemon is not running. Network tests cannot be validated.${NC}\n"
    exit 1
fi

# ============================================================================== 
# ── Modular Wrappers (Add new protocols using these!) ─────────────────────────
# ==============================================================================
# These wrappers keep command execution and policy classification consistent as
# individual protocol checks are added below.

# Fiwu matches rules by program name, so nc runs under the names used in random_config.sh
APPS=$(mktemp -d); trap 'rm -rf "$APPS"' EXIT; PATH="$APPS:$PATH"
for app in smtp imap ftp mqtt mysql redis snmp vpn; do cp "$(command -v nc)" "$APPS/$app"; done

# Usage: _tcp <host> <port> [custom_label] [program]
_tcp() { local lbl=${3:-"TCP → $1:$2"} app=${4:-nc}; chk $app "$lbl" $app -z -w$TO_TCP $1 $2; }

# Usage: _udp <ip> <port> [custom_label] [program]   (without -v, older nc versions send nothing)
_udp() { local lbl=${3:-"UDP/$2 → $1"} app=${4:-nc}; UDP="$app | Dest: $1:$2" chk $app "$lbl" $app -u -z -v -w$TO_TCP $1 $2; }

# Usage: _raw <protocol_number> <label>
_raw() {  # Fiwu filters TCP, UDP and ICMP only: just check that the packet leaves
    nping --dest-ip $DNS4 --protocol $1 -c 1 >/dev/null 2>&1 && ok "IP Proto $1 ($2) egress" || skip "IP Proto $1 ($2) egress"
}

# ==============================================================================
# ── THE TEST SUITE ────────────────────────────────────────────────────────────
# Each layer is independent: a failed probe records a failure, but does not
# prevent subsequent layers from running.
# ==============================================================================

# ── L3 ────────────────────────────────────────────────────────────────────────
layer "L3" "ICMP · IPv4 · IPv6 · Raw Protocols"

chk ping "ICMP → $DNS4"              ping -c1 -W1 $DNS4
chk ping "ICMP → $DNS4b"             ping -c1 -W1 $DNS4b
[[ -n "$GW" ]] && chk ping "ICMP → gateway $GW" ping -c1 -W1 "$GW" || fail "No default gateway"

skip "ICMPv6 ${DIM}(skipped: Fiwu filters IPv4 only)${NC}"

# Detect NAT based on RFC1918 Gateway. Raw IP protocols generally cannot cross
# the namespace/container NAT used by the test environment, so those checks are
# reported as skipped rather than treated as Fiwu failures.
if [[ "$GW" =~ ^10\.|^192\.168\.|^172\.(1[6-9]|2[0-9]|3[0-1])\. ]]; then
    skip "IP Proto 47 (GRE) egress ${DIM}(skipped: unsupported through NAT)${NC}"
    skip "IP Proto 50 (ESP) egress ${DIM}(skipped: unsupported through NAT)${NC}"
    skip "IP Proto 89 (OSPF) egress ${DIM}(skipped: unsupported through NAT)${NC}"
else
    # Easily add ANY Raw IP Protocol here using `_raw <num> <name>`
    _raw 47 "GRE"
    _raw 50 "ESP"
    _raw 89 "OSPF"
    # Example: _raw 2 "IGMP"
    # Example: _raw 112 "VRRP"
fi

if has traceroute; then chk traceroute "Traceroute" bash -c "traceroute -n -m8 -w1 -q1 $DNS4 2>/dev/null | grep -q 'ms'"; 
elif has tracepath; then chk tracepath "Traceroute" bash -c "tracepath -n -m8 $DNS4 2>/dev/null | grep -q 'ms'"; 
else skip "Traceroute ${DIM}(skipped: tools missing)${NC}"; fi

# ── L4 ────────────────────────────────────────────────────────────────────────
layer "L4" "TCP · UDP · SCTP · VPNs"

# Easily add standard TCP checks
for port in 80 443 8080 8443; do
    _tcp $H_HTTP $port
done
_tcp $H_SSH 22

# Easily add standard UDP checks
chk dig "UDP/53 (DNS) → $DNS4" dig +short +time=$TO_DNS @$DNS4 $H_HTTP A
_udp $DNS4 1194 "UDP/1194 (OpenVPN) egress" vpn
_udp $DNS4 51820 "UDP/51820 (WireGuard) egress" vpn

# SCTP & QUIC (Left intact for precision)
skip "SCTP ${DIM}(skipped: Fiwu filters TCP, UDP and ICMP only)${NC}"

if $CURL_BIN --version 2>/dev/null | grep -qi "HTTP3"; then
    UDP="curl | Dest: $DNS4b:443" chk "$CURL_BIN" "UDP/443 (HTTP/3) → $DNS4b" $CURL_BIN -s --max-time $TO_C --http3-only https://$DNS4b
else
    skip "UDP/443 (HTTP/3) ${DIM}(skipped: curl lacks QUIC)${NC}"
fi

# ── L4+ ───────────────────────────────────────────────────────────────────────
layer "L4+" "TLS — handshake · v1.2 · v1.3 · DoT"
chk openssl "TLS handshake → $H_TLS" bash -c "T $TO_TCP openssl s_client -connect $H_TLS:443 -servername $H_TLS < /dev/null 2>/dev/null | grep -q CONNECTED"
chk openssl "TLS 1.2 → $H_TLS"       bash -c "T $TO_TCP openssl s_client -connect $H_TLS:443 -servername $H_TLS -tls1_2 < /dev/null 2>/dev/null | grep -q CONNECTED"
chk openssl "TLS 1.3 → $H_TLS"       bash -c "T $TO_TCP openssl s_client -connect $H_TLS:443 -servername $H_TLS -tls1_3 < /dev/null 2>/dev/null | grep -q CONNECTED"
chk openssl "DoT → 1.1.1.1:853"      bash -c "T $TO_TCP openssl s_client -connect 1.1.1.1:853 < /dev/null 2>/dev/null | grep -q CONNECTED"

# ── L7/DNS ────────────────────────────────────────────────────────────────────
layer "L7/DNS" "UDP · TCP · PTR · DNSSEC · DoH"
DOH="name=$H_HTTP&type=A"
chk dig "DNS A UDP/53 → $DNS4"  dig +short +time=$TO_DNS           @$DNS4  $H_HTTP A
chk dig "DNS A TCP/53 → $DNS4"  dig +short +time=$TO_DNS +tcp       @$DNS4  google.com A
chk dig "DNS AAAA → $DNS4"      dig +short +time=$TO_DNS            @$DNS4  google.com AAAA
chk dig "DNS PTR → $DNS4"       dig +short +time=$TO_DNS @$DNS4 -x  $DNS4
chk dig "DNSSEC valid"          dig +dnssec +time=$TO_DNS @$DNS4b   sigok.verteiltesysteme.net A
chk dig "DNSSEC bogus"          dig +dnssec +time=$TO_DNS @$DNS4b   sigfail.verteiltesysteme.net A

# Changed "$CURL_BIN" to "curl" for the dependency check
chk "curl" "DoH → Cloudflare" \
    "$CURL_BIN" -sf --max-time $TO_C -H "accept: application/dns-json" \
    "https://cloudflare-dns.com/dns-query?$DOH"
chk "curl" "DoH → Google" \
    "$CURL_BIN" -sf --max-time $TO_C -H "accept: application/dns-json" \
    "https://dns.google/resolve?$DOH"

# ── L7/App ────────────────────────────────────────────────────────────────────
layer "L7/App" "HTTP · HTTPS · HTTP/2 · WebDAV · CONNECT"

chk "curl" "HTTP/1.1 → $H_HTTP"     bash -c "$CURL_BIN -so/dev/null -w '%{http_code}' --max-time $TO_C http://$H_HTTP | grep -qE '^[23]'"
chk "curl" "HTTP/2 → $H_TLS"        bash -c "$CURL_BIN -so/dev/null -w '%{http_code}' --http2 --max-time $TO_C https://$H_TLS | grep -qE '^[23]'"
chk "curl" "HTTPS headers → $H_TLS" bash -c "$CURL_BIN -sI --max-time $TO_C https://$H_TLS | grep -qi 'content-type'"
chk "curl" "HTTP redirect follow"    bash -c "$CURL_BIN -sL -o/dev/null -w '%{http_code}' --max-time $TO_C http://github.com | grep -qE '^[23]'"
chk "curl" "HTTP/1.0 → $H_HTTP"     bash -c "$CURL_BIN -so/dev/null -w '%{http_code}' --http1.0 --max-time $TO_C http://$H_HTTP | grep -qE '^[23]'"
# WebDAV OPTIONS (same TCP stream as HTTP, different verb — fiwu sees it identically)
chk "curl" "WebDAV OPTIONS → $H_HTTP" bash -c "$CURL_BIN -sX OPTIONS -o/dev/null -w '%{http_code}' --max-time $TO_C http://$H_HTTP | grep -qE '^[2345]'"
# HTTP CONNECT tunnel (proxy tunneling)
_tcp $GW 3128 "HTTP CONNECT proxy/3128 → gateway"
_tcp $GW 8080 "HTTP proxy/8080 → gateway"

# ── L7/Remote ─────────────────────────────────────────────────────────────────
layer "L7/Remote" "SSH · RDP · VNC · Telnet"
_tcp $H_SSH        22   "SSH/22 → github"
_tcp $GW           23   "Telnet/23 → gateway"
_tcp $GW           3389 "RDP/3389 → gateway"
_tcp $GW           5900 "VNC/5900 → gateway"
_tcp $GW           5901 "VNC/5901 → gateway"

# ── L7/Mail ───────────────────────────────────────────────────────────────────
layer "L7/Mail" "SMTP · SMTPS · IMAP · POP3 · submission"
_tcp $H_SMTP        25  "SMTP/25 → $H_SMTP" smtp
_tcp $H_SMTP       465  "SMTPS/465 → $H_SMTP" smtp
_tcp $H_SMTP       587  "Submission/587 → $H_SMTP" smtp
_tcp imap.gmail.com 143 "IMAP/143 → imap.gmail.com" imap
_tcp imap.gmail.com 993 "IMAPS/993 → imap.gmail.com" imap
_tcp pop.gmail.com  110 "POP3/110 → pop.gmail.com"
_tcp pop.gmail.com  995 "POP3S/995 → pop.gmail.com"

# ── L7/Transfer ───────────────────────────────────────────────────────────────
layer "L7/Transfer" "FTP · FTPS · TFTP · SCP · rsync"
_tcp ftp.gnu.org 21 "FTP/21 → ftp.gnu.org" ftp
_tcp $GW 989 "FTPS-data/989 → gateway" ftp
_tcp $GW 990 "FTPS-ctrl/990 → gateway" ftp
_tcp $GW 873 "rsync/873 → gateway"

# ── L7/Messaging ──────────────────────────────────────────────────────────────
layer "L7/Messaging" "MQTT · AMQP · Kafka · WebSocket"
_tcp broker.emqx.io  1883 "MQTT/1883 → broker.emqx.io" mqtt
_tcp broker.emqx.io  8883 "MQTTS/8883 → broker.emqx.io" mqtt
_tcp $GW             5672 "AMQP/5672 → gateway"
_tcp $GW            15672 "RabbitMQ-mgmt/15672 → gateway"
_tcp $GW             9092 "Kafka/9092 → gateway"
# WebSocket upgrades over HTTP — use curl to verify the Upgrade header survives
WS_KEY="${WS_KEY:-$(openssl rand -base64 16 2>/dev/null || head -c16 /dev/urandom | base64)}"
chk curl "WebSocket upgrade → echo.websocket.org" \
    bash -c "$CURL_BIN -sf --max-time $TO_C \
        -H 'Upgrade: websocket' -H 'Connection: Upgrade' \
        -H 'Sec-WebSocket-Key: $WS_KEY' \
        -H 'Sec-WebSocket-Version: 13' \
        -o /dev/null -w '%{http_code}' \
        http://echo.websocket.org 2>/dev/null | grep -qE '^(101|200|301|302)'"

# ── L7/Database ───────────────────────────────────────────────────────────────
layer "L7/Database" "MySQL · Postgres · Redis · MongoDB · Memcached · Elastic"
_tcp $GW  3306  "MySQL/3306 → gateway" mysql
_tcp $GW  5432  "Postgres/5432 → gateway"
_tcp $GW  6379  "Redis/6379 → gateway" redis
_tcp $GW 27017  "MongoDB/27017 → gateway"
_tcp $GW 11211  "Memcached/11211 → gateway"
_tcp $GW  9200  "Elasticsearch/9200 → gateway"
_tcp $GW  9300  "Elasticsearch-cluster/9300 → gateway"
_tcp $GW  1433  "MSSQL/1433 → gateway"
_tcp $GW  1521  "Oracle/1521 → gateway"

# ── L7/Infra ──────────────────────────────────────────────────────────────────
layer "L7/Infra" "SNMP · Syslog · Docker · Prometheus · gRPC · LDAP"
_tcp $GW   389 "LDAP/389 → gateway"
_tcp $GW   636 "LDAPS/636 → gateway"
_tcp $GW  2375 "Docker-API/2375 → gateway"
_tcp $GW  2376 "Docker-API-TLS/2376 → gateway"
_tcp $GW  2181 "Zookeeper/2181 → gateway"
_tcp $GW  9090 "Prometheus/9090 → gateway"
_tcp $GW 50051 "gRPC/50051 → gateway"
_udp $GW 161 "SNMP/UDP/161 → $GW" snmp
_udp $GW 514 "Syslog/UDP/514 → $GW"
_udp $GW 5353 "mDNS/UDP/5353 → $GW"

# ── L7/VPN ────────────────────────────────────────────────────────────────────
layer "L7/VPN" "WireGuard · OpenVPN · IPsec · PPTP · L2TP"
_udp $DNS4  51820 "WireGuard/UDP/51820" vpn
_udp $DNS4   1194 "OpenVPN/UDP/1194" vpn
_tcp $DNS4   1194 "OpenVPN/TCP/1194" vpn
_tcp $GW     1723 "PPTP/1723 → gateway" vpn
_udp $GW     1701 "L2TP/UDP/1701 → gateway" vpn
_udp $GW      500 "IKE/UDP/500 → gateway" vpn
_udp $GW     4500 "IKE-NAT/UDP/4500 → gateway" vpn

# ── Live block ────────────────────────────────────────────────────────────────
# Not an OSI layer: checks that a rule change reaches flows that are already open.
# Fiwu only queues a flow's first packet, so after a config change the watcher
# (≤ 1 s + audit) must stop the rest. Runs last: it rewrites the config, then restores it.
layer "Live block" "an open flow must stop once its app is blocked"
LIVE_CONFIG=/etc/fiwu/config.json
LIVE_NS=fiwu_live LIVE_IP=10.231.77.2  # servers run in a network namespace: loopback is not filtered

live_rule() {  # live_rule <process> <allowed|blocked>
    printf '{"gui": "dev", "default": "allow", "%s": "%s"}\n' "$1" "$2" > "$LIVE_CONFIG"
}

# TCP: the audit closes the socket (sock_diag destroy, as `ss -K`)
live_tcp() {
    local port=18080 srv cli waited=0
    live_rule curl allowed
    # Slow server (1 KB / 0.1 s), so curl's receive buffer stays empty and it sees
    # the cut at once (a rate-limited client would first drain its buffered data)
    ip netns exec "$LIVE_NS" python3 -c '
import socket, sys, time
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("", int(sys.argv[1]))); s.listen(); c, _ = s.accept()
c.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
while True:
    c.sendall(b"x" * 1024); time.sleep(0.1)
' "$port" >/dev/null 2>&1 & srv=$!
    sleep 2
    curl -s -o /dev/null "http://$LIVE_IP:$port/" & cli=$!
    sleep 2

    if ! kill -0 "$cli" 2>/dev/null; then
        fail "TCP: curl download → $LIVE_IP:$port ${RED}did not start${NC}"
    else
        live_rule curl blocked
        while kill -0 "$cli" 2>/dev/null && [ "$waited" -lt 50 ]; do
            sleep 0.1; waited=$((waited + 1))
        done
        if kill -0 "$cli" 2>/dev/null; then
            fail "TCP: curl ${RED}still connected 5 s after being blocked${NC}"
        else
            ok "TCP: curl cut $((waited / 10)).$((waited % 10)) s after being blocked"
        fi
    fi
    kill "$cli" "$srv" 2>/dev/null; wait "$cli" "$srv" 2>/dev/null
}

# UDP, unconnected socket (sendto, as DNS resolvers/games/VoIP do): no peer, so the
# audit can't close it per destination; the flow lives on in conntrack (30-180 s).
live_udp() {  # live_udp <sendto|connect>: connected sockets (video calls, QUIC) are closed like TCP
    local port=18081 rcv snd waited=0 started
    started=$(mktemp)
    live_rule udp-sender allowed
    # Receiver: answers every datagram (as a DNS/game/VoIP server would
    ip netns exec "$LIVE_NS" python3 -c '
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("", int(sys.argv[1])))
_, peer = s.recvfrom(64); s.sendto(b"y", peer); print("started", flush=True); s.settimeout(1)
try:
    while True:
        _, peer = s.recvfrom(64); s.sendto(b"y", peer)
except socket.timeout:
    pass
' "$port" >"$started" 2>/dev/null & rcv=$!
    sleep 1
    # Sender: one datagram / 0.1 s; named udp-sender so the rule hits only it
    python3 -c '
import ctypes, socket, sys, time
ctypes.CDLL(None).prctl(15, b"udp-sender", 0, 0, 0)  # PR_SET_NAME -> /proc/<pid>/comm
s, peer = socket.socket(socket.AF_INET, socket.SOCK_DGRAM), (sys.argv[2], int(sys.argv[1]))
if sys.argv[3] == "connect": s.connect(peer)
while True:
    try: s.send(b"x") if sys.argv[3] == "connect" else s.sendto(b"x", peer)
    except OSError: pass  # closed or dropped by Fiwu
    time.sleep(0.1)
' "$port" "$LIVE_IP" "$1" >/dev/null 2>&1 & snd=$!
    sleep 2

    if ! [ -s "$started" ] || ! kill -0 "$rcv" 2>/dev/null; then
        fail "UDP: udp-sender ($1) → $LIVE_IP:$port ${RED}datagrams did not arrive${NC}"
    else
        live_rule udp-sender blocked
        # 6 s: 5 s budget, as TCP, plus the receiver's 1 s of silence
        while kill -0 "$rcv" 2>/dev/null && [ "$waited" -lt 60 ]; do
            sleep 0.1; waited=$((waited + 1))
        done
        if kill -0 "$rcv" 2>/dev/null; then
            fail "UDP: udp-sender ($1) ${RED}still delivering 5 s after being blocked${NC}"
        else
            waited=$(( waited > 10 ? waited - 10 : 0 ))
            ok "UDP: udp-sender ($1) stopped $((waited / 10)).$((waited % 10)) s after being blocked"
        fi
    fi
    kill "$snd" "$rcv" 2>/dev/null; wait "$snd" "$rcv" 2>/dev/null
    rm -f "$started"
}

# Per-IP rule, as a popup saves it without "all IPs"
per_ip() {
    local probe ip port want t0
    cp "$(command -v nc)" "$APPS/ip-rule"
    printf '{"gui": "dev", "default": "allow", "ip-rule": {"1.1.1.1": "blocked"}}\n' > "$LIVE_CONFIG"
    sleep 2  # Fiwu re-checks open connections within 1 s of a change; it would cut a probe short
    for probe in "1.1.1.1 443 BLOCKED" "1.1.1.1 80 BLOCKED" "1.0.0.1 443 OK"; do
        read -r ip port want <<<"$probe"
        t0=$SECONDS
        ip-rule -z -w$TO_TCP $ip $port >/dev/null 2>&1
        if ! verdict "ip-rule | Dest: $ip:$port" $want || [[ $want == BLOCKED && $SECONDS -eq $t0 ]]; then
            fail "1.1.1.1 blocked: TCP → $ip:$port ${RED}POLICY VIOLATION (should be $want)${NC}"
        elif [[ $want == BLOCKED ]]; then
            ok "1.1.1.1 blocked: TCP → $ip:$port ${RED}(blocked ✓)${NC}"
        else
            ok "1.1.1.1 blocked: TCP → $ip:$port ${GREEN}(allowed ✓)${NC}"
        fi
    done
}

if ! $CFG || [ ! -w "$LIVE_CONFIG" ]; then
    skip "Live block ${DIM}(skipped: no writable $LIVE_CONFIG)${NC}"
elif ! has python3 || ! has curl; then
    skip "Live block ${DIM}(skipped: python3 or curl missing)${NC}"
else
    LIVE_SAVED=$(mktemp); cp "$LIVE_CONFIG" "$LIVE_SAVED"
    ip netns add "$LIVE_NS"; ip link add fiwu_l0 type veth peer name fiwu_l1 netns "$LIVE_NS"
    has nmcli && nmcli device set fiwu_l0 managed no 2>/dev/null
    ip addr add 10.231.77.1/30 dev fiwu_l0; ip link set fiwu_l0 up
    ip -n "$LIVE_NS" addr add "$LIVE_IP/30" dev fiwu_l1; ip -n "$LIVE_NS" link set fiwu_l1 up
    live_tcp
    live_udp sendto
    live_udp connect
    ip netns delete "$LIVE_NS"
    layer "Per-IP" "a rule for one IP covers all its ports, and no other IP"
    per_ip
    cp "$LIVE_SAVED" "$LIVE_CONFIG"; rm -f "$LIVE_SAVED"
fi

# ── Summary ───────────────────────────────────────────────────────────────────
# Return the number of failed probes so CI marks the job failed, while preserving
# the complete per-layer report in the job log.
summary() {
    local scored=$(( OK + FAIL ))
    local pct=0; [[ $scored -gt 0 ]] && pct=$(( OK * 100 / scored ))
    bar() {
        local w=$1 p=$2 f e
        f=$(( p * w / 100 )); e=$(( w - f ))
        [[ $p -eq 100 ]] && f=$w && e=0
        printf "${GREEN}"; [[ $f -gt 0 ]] && printf '█%.0s' $(seq 1 $f)
        printf "${RED}";   [[ $e -gt 0 ]] && printf '░%.0s' $(seq 1 $e)
        printf "${NC}"
    }
    echo -e "\n  ══════════════════════════════════════════"
    echo -e "  ${GREEN}✓ $OK passed${NC}  ${RED}✗ $FAIL failed${NC}  ${YELLOW}⏸ $SKIP skipped${NC}"
    echo -e "\n  Coverage: $(bar 30 $pct)  ${BOLD}${pct}%${NC}\n"
    local layers=("L3" "L4" "L4+" "L7/DNS" "L7/App" "L7/Remote" "L7/Mail" "L7/Transfer" "L7/Messaging" "L7/Database" "L7/Infra" "L7/VPN" "Live block" "Per-IP")
    for l in "${layers[@]}"; do
        local lo=${L_OK[$l]:-0} lf=${L_FAIL[$l]:-0} ls=${L_SKIP[$l]:-0}
        local lt=$(( lo + lf )) lp=0
        [[ $lt -gt 0 ]] && lp=$(( lo * 100 / lt ))
        if [[ $((lt + ls)) -gt 0 ]]; then
            echo -e "  ${GREEN}✓ ${lo:-0}${NC}  ${RED}✗ ${lf:-0}${NC}  ${YELLOW}⏸ ${ls:-0}${NC}  ${BOLD}${lp}%${NC}  ${DIM}$l${NC}"
        fi
    done
    echo -e "  ══════════════════════════════════════════\n"
}
summary
exit $FAIL