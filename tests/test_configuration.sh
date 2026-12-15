#!/bin/bash

# ── Setup Colors & Counters ───────────────────────────────────────────────────
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; BOLD='\033[1m'; DIM='\033[2m'; NC='\033[0m'

OK=0; FAIL=0; SKIP=0
declare -A L_OK L_FAIL

# ── Helper Functions ───────────────────────────────────────────────────────────
log() { echo -e "\n${CYAN}${BOLD}── $1${NC} ${DIM}$2${NC}"; }
ok()  { ((OK++)); }
fail(){ ((FAIL++)); }
skip(){ ((SKIP++)); }

# ── Environment Setup ─────────────────────────────────────────────────────────
CONFIG_FILE="/etc/fiwu/config.json"
TEST_CONFIG_FILE="$(dirname "$0")/test_config.json"

# Replace the core configuration file with the test configuration
log "Setup" "Replacing $CONFIG_FILE with $TEST_CONFIG_FILE"
cp "$TEST_CONFIG_FILE" "$CONFIG_FILE"

# Display the updated configuration file
#log "Setup" "Displaying updated configuration file"
#cat "$CONFIG_FILE"

# ── Live block ────────────────────────────────────────────────────────────────
# An open connection must be cut once its app gets blocked. Fiwu only sees a
# connection's first packet, so the config watcher has to close it (≤ 1 s + audit).
live_block_test() {
    local port=18080 ns=fiwu_live ip=10.231.77.2 saved srv cli waited=0
    # Server in a network namespace: loopback is not filtered
    ip netns add "$ns"; ip link add fiwu_l0 type veth peer name fiwu_l1 netns "$ns"
    command -v nmcli >/dev/null && nmcli device set fiwu_l0 managed no 2>/dev/null
    ip addr add 10.231.77.1/30 dev fiwu_l0; ip link set fiwu_l0 up
    ip -n "$ns" addr add "$ip/30" dev fiwu_l1; ip -n "$ns" link set fiwu_l1 up
    saved=$(mktemp)
    cp "$CONFIG_FILE" "$saved"

    printf '{"gui": "dev", "default": "allow", "curl": "allowed"}\n' > "$CONFIG_FILE"
    # Slow server (1 KB / 0.1 s), so curl's receive buffer stays empty and it sees
    # the cut at once (a rate-limited client would first drain its buffered data)
    ip netns exec "$ns" python3 -c '
import socket, sys, time
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("", int(sys.argv[1]))); s.listen(); c, _ = s.accept()
c.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
while True:
    c.sendall(b"x" * 1024); time.sleep(0.1)
' "$port" >/dev/null 2>&1 & srv=$!
    sleep 2
    curl -s -o /dev/null "http://$ip:$port/" & cli=$!
    sleep 2

    if ! kill -0 "$cli" 2>/dev/null; then
        fail; echo -e "  ${RED}✗ Live block: the curl download did not start${NC}"
    else
        printf '{"gui": "dev", "default": "allow", "curl": "blocked"}\n' > "$CONFIG_FILE"
        while kill -0 "$cli" 2>/dev/null && [ "$waited" -lt 50 ]; do
            sleep 0.1; waited=$((waited + 1))
        done
        if kill -0 "$cli" 2>/dev/null; then
            fail; echo -e "  ${RED}✗ Live block: curl still connected 5 s after being blocked${NC}"
        else
            ok; echo -e "  ${GREEN}✓ Live block: curl cut $((waited / 10)).$((waited % 10)) s after being blocked${NC}"
        fi
    fi

    kill "$cli" "$srv" 2>/dev/null; wait "$cli" "$srv" 2>/dev/null
    cp "$saved" "$CONFIG_FILE"; rm -f "$saved"; ip netns delete "$ns"
}

# ── Call test_protocols.sh ────────────────────────────────────────────────────
log "Calling test_protocols.sh"
bash "$(dirname "$0")/test_protocols.sh"; rc=$?

log "Live block" "an open connection must be cut once its app is blocked"
live_block_test
[ "$FAIL" -eq 0 ] || rc=1
exit $rc