#!/bin/bash
# ==============================================================================
# Fiwu CLI Test Suite
# Validates the behavior of the Fiwu CLI commands, including daemon
# status, configuration reading, and GUI backend toggles.
# ==============================================================================

# --- Helper Functions ---
# Print a success message with a checkmark.
ok() {
    echo -e "  \033[0;32m✓\033[0m  $1"
}

# Print a failure message and exit immediately.
fail() {
    echo -e "  \033[0;31m✗\033[0m  $1"
    exit 1
}

# Summarize the status of the Fiwu service from systemctl output.
summarize_status() {
    echo "$1" | grep -E "^\s*(Active|Loaded):" | sed 's/^\s*/     /'
}

# Detect the active configuration file path used by Fiwu.
get_config_path() {
    if [ -f "/etc/fiwu/config.json" ]; then
        echo "/etc/fiwu/config.json"
    else
        echo ""
    fi
}

# --- Test Execution ---
# 1. Check Base Usage
echo -e "\n$ fiwu"
OUTPUT=$(fiwu 2>&1); CODE=$?
if [ $CODE -eq 0 ] && echo "$OUTPUT" | grep -q "usage: fiwu"; then
    ok "$OUTPUT"
else
    fail "$OUTPUT"
fi

# 2. Check Daemon Status
echo -e "\n$ fiwu -s"
OUTPUT=$(fiwu -s 2>&1)
if [ ! -d /run/systemd/system ]; then
    echo "  ⏸  skipped: no systemd here"
elif echo "$OUTPUT" | grep -q "Loaded: loaded"; then  # fiwu -s always exits 0
    ok "$(summarize_status "$OUTPUT")"
else
    fail "$OUTPUT"
fi

# 3. Check Configuration Reader
echo -e "\n$ fiwu -r"
OUTPUT=$(fiwu -r 2>&1); CODE=$?
if [ $CODE -eq 0 ] && echo "$OUTPUT" | grep -q "Configuration:" && ! echo "$OUTPUT" | grep -q "Config not found"; then
    ok "$OUTPUT"
else
    fail "$OUTPUT"
fi

# 4. Test GUI Toggle Setting
CONFIG_FILE=$(get_config_path)
for MODE in tkinter zenity; do
    echo -e "\n$ fiwu -g $MODE"
    OUTPUT=$(fiwu -g "$MODE" 2>&1); CODE=$?
    
    # Verify command succeeded, config file exists, and gui setting was updated.
    if [ $CODE -eq 0 ] && [ -n "$CONFIG_FILE" ] && grep -q "\"gui\": \"$MODE\"" "$CONFIG_FILE"; then
        ok "GUI set to $MODE successfully"
    else
        fail "Failed to update GUI setting to $MODE (Output: $OUTPUT)"
    fi
done

# 5. Test the Control Socket: GNOME and the CLI control rules through this.
if [ ! -S /run/fiwu/control.sock ] || [ $EUID -ne 0 ]; then
    echo -e "\n  ⏸  fiwu --control (skipped: needs root and a running Fiwu)"
else
    BEFORE=$(cat "$CONFIG_FILE")

    echo -e "\n$ fiwu --control put"
    OUTPUT=$(echo "$BEFORE" | jq '.["cli-test"] = "blocked"' | fiwu --control put 2>&1); CODE=$?
    grep -q cli-test "$CONFIG_FILE" && [ $CODE -eq 0 ] || fail "Rule not saved (Output: $OUTPUT)"
    OUTPUT=$(echo "$BEFORE" | fiwu --control put 2>&1) && ! grep -q cli-test "$CONFIG_FILE" || fail "Rule not removed (Output: $OUTPUT)"
    ok "Rule added, then removed"

    BEFORE=$(cat "$CONFIG_FILE")
    OUTPUT=$(echo '{broken' | fiwu --control put 2>&1)
    echo "$OUTPUT" | grep -q "invalid config" && [ "$(cat "$CONFIG_FILE")" = "$BEFORE" ] \
        && ok "Invalid JSON refused: $OUTPUT" || fail "Invalid JSON not refused (Output: $OUTPUT)"
    OUTPUT=$(echo '{}' | sudo -u nobody fiwu --control put 2>&1)
    echo "$OUTPUT" | grep -q "only root, admins" && [ "$(cat "$CONFIG_FILE")" = "$BEFORE" ] \
        && ok "User nobody refused: $OUTPUT" || fail "User nobody not refused (Output: $OUTPUT)"
fi

echo -e "\n\033[0;32mAll CLI tests passed.\033[0m"