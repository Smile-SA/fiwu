#!/bin/bash

CYAN='\033[0;36m'; BOLD='\033[1m'; DIM='\033[2m'; NC='\033[0m'
log() { echo -e "\n${CYAN}${BOLD}── $1${NC} ${DIM}$2${NC}"; }

# ── Environment Setup ─────────────────────────────────────────────────────────
CONFIG_FILE="/etc/fiwu/config.json"
TEST_CONFIG_FILE="$(dirname "$0")/test_config.json"

# Replace the core configuration file with the test configuration
log "Setup" "Replacing $CONFIG_FILE with $TEST_CONFIG_FILE"
cp "$TEST_CONFIG_FILE" "$CONFIG_FILE" || exit 1
sleep 2  # Fiwu re-checks open connections within 1 s of a change; it would cut a probe short

# ── Call test_protocols.sh ────────────────────────────────────────────────────
# Its exit code (number of failures, Live block included) is this script's.
log "Calling test_protocols.sh"
bash "$(dirname "$0")/test_protocols.sh"
