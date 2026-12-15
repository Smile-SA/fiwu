#!/bin/bash
# Fiwu differential benchmark: what does running Fiwu cost outgoing traffic?
#
# nginx + iperf3 run in a "server" network namespace; wrk and the iperf3 client run on the
# host, so their outgoing packets pass through Fiwu's OUTPUT hook. Each test runs twice:
# baseline (Fiwu stopped) and active (Fiwu running from ./src, i.e. this checkout).
#
#   new connections/s  wrk, one request per connection  -> cost of identifying + deciding per connection
#   bulk Mbps          iperf3, one long transfer        -> cost per packet after the first
#
# Env: BENCHMARK_RATE   cap wrk at N req/s (0 = uncapped, default)
#      WRK_TIME         seconds per wrk run (default 5)
#      BENCH_LABEL      result-name suffix;  OS_TAG  result-name prefix (CI)
#      BENCH_SKIP_QUEUE_CHECK=1  don't fail when fewer packets were queued than expected
#      BENCH_PROFILE=1  run Fiwu under cProfile and print where its time goes (slower; result
#                       name gets "_profiled", so it isn't compared with normal runs)
set -e
export LC_ALL=C   # "." decimals for printf/awk/sort regardless of the machine's locale

[[ $EUID -eq 0 ]] || { echo "Error: must be run as root (sudo)." >&2; exit 1; }
for tool in iperf3 awk jq wrk nginx; do
    command -v "$tool" >/dev/null || { echo "Error: '$tool' is not installed." >&2; exit 1; }
done

BENCHMARK_RATE=${BENCHMARK_RATE:-0}; WRK_CONNECTIONS=50; WRK_TIME=${WRK_TIME:-5}; IPERF_TIME=5; IPERF_RUNS=3
SERVER_IP=10.200.0.2; HOST_IP=10.200.0.1
NS_NAME=bench_server; VETH_HOST=veth_bhost; VETH_SERVER=veth_bsrv
HTTP_PORT=8080; IPERF_PORT=5201
QUEUE_FILE=/proc/net/netfilter/nfnetlink_queue
CONFIG_PATH=/etc/fiwu/config.json
NGINX_CONF=/etc/nginx/fiwu_bench.conf; DOCROOT=/var/www/fiwu_bench
NETD_UNMANAGED=/run/systemd/network/00-fiwu-bench.network
BACKUP=$(mktemp); HAD_CONFIG=0; HTTP_PID=""; IPERF_PID=""; FIWU_PID=""

sysctl -w net.ipv4.tcp_tw_reuse=1 net.ipv4.ip_local_port_range="1024 65535" >/dev/null 2>&1 || true
ulimit -n 65535 2>/dev/null || true

ns() { ip netns exec "$NS_NAME" "$@"; }

# Stops any Fiwu (service or ours) and removes only Fiwu's NFQUEUE rules, whatever form the
# branch installs them in. Other host firewall rules are left alone.
stop_fiwu() {
    [ -n "$FIWU_PID" ] && kill "$FIWU_PID" 2>/dev/null || true
    systemctl stop fiwu.service 2>/dev/null || true
    pkill -f "fiwu\.fiwu" 2>/dev/null || true
    pkill -x fiwu 2>/dev/null || true
    for _ in $(seq 20); do pgrep -f "fiwu\.fiwu" >/dev/null || pgrep -x fiwu >/dev/null || break; sleep 0.25; done
    iptables -S OUTPUT | grep -E -- '-j NFQUEUE --queue-num 1( |$)' | sed 's/^-A /-D /' | while read -r rule; do
        eval "iptables $rule" 2>/dev/null || true
    done
}

cleanup() {
    echo "Cleaning up..."
    kill $HTTP_PID $IPERF_PID 2>/dev/null || true
    stop_fiwu
    ip netns delete "$NS_NAME" 2>/dev/null || true
    ip link delete "$VETH_HOST" 2>/dev/null || true
    [ -f "$NETD_UNMANAGED" ] && rm -f "$NETD_UNMANAGED" && { networkctl reload 2>/dev/null || true; }
    if [ "$HAD_CONFIG" = 1 ]; then mv "$BACKUP" "$CONFIG_PATH"; else rm -f "$CONFIG_PATH" "$BACKUP"; fi
}
trap cleanup EXIT

# Shown only when the host can't reach the server, to identify the broken layer.
probe() {
    set +e
    { echo "--- NETWORK PROBE ---"
      ip -4 addr show dev "$VETH_HOST" | grep -q "$HOST_IP" || echo "host address $HOST_IP MISSING on $VETH_HOST"
      ip -br addr show dev "$VETH_HOST"; ns ip -br addr; ns ss -ltn "sport = :$HTTP_PORT"
      iptables -S INPUT | head -5; nft list ruleset | head -30
    } >&2 2>&1
}

[ -f "$CONFIG_PATH" ] && { cp "$CONFIG_PATH" "$BACKUP"; HAD_CONFIG=1; }

# NetworkManager / systemd-networkd can reset or strip addresses on new veths on
# Debian, so mark ours unmanaged BEFORE creating them (only if those services run).
if systemctl is-active --quiet systemd-networkd 2>/dev/null; then
    mkdir -p /run/systemd/network
    printf '[Match]\nName=%s %s\n\n[Link]\nUnmanaged=yes\n' "$VETH_HOST" "$VETH_SERVER" > "$NETD_UNMANAGED"
    networkctl reload 2>/dev/null || true
fi

echo "Configuring network namespace..."
ip netns add "$NS_NAME"
ip link add "$VETH_HOST" type veth peer name "$VETH_SERVER"
if command -v nmcli >/dev/null && systemctl is-active --quiet NetworkManager 2>/dev/null; then
    nmcli device set "$VETH_HOST" managed no 2>/dev/null || true
fi
ip link set "$VETH_SERVER" netns "$NS_NAME"
ip addr add "$HOST_IP/24" dev "$VETH_HOST"
ip link set "$VETH_HOST" up
ns ip addr add "$SERVER_IP/24" dev "$VETH_SERVER"
ns ip link set "$VETH_SERVER" up
ns ip link set lo up

# gui=dev: no popups, unknown apps follow "default". The clients are allowed explicitly so
# the measured path is a normal rule match.
mkdir -p /etc/fiwu
cat > "$CONFIG_PATH" <<EOF
{ "gui": "dev", "default": "allow", "wrk": { "global": "allowed" }, "iperf3": { "global": "allowed" } }
EOF

systemctl stop nginx iperf3 2>/dev/null || true
pkill -x nginx 2>/dev/null || true
pkill -x iperf3 2>/dev/null || true

echo "Configuring nginx on $SERVER_IP..."
mkdir -p "$DOCROOT" /var/log/nginx
echo "OK" > "$DOCROOT/index.html"
chmod -R 755 "$DOCROOT"
cat > "$NGINX_CONF" <<EOF
error_log /var/log/nginx/fiwu_bench_error.log;
pid /run/fiwu_bench.pid;
worker_processes auto;
events { worker_connections 10240; multi_accept on; }
http {
    access_log off;
    keepalive_timeout 0;
    server { listen 0.0.0.0:$HTTP_PORT; root $DOCROOT; location / { try_files /index.html =404; } }
}
EOF
nginx -t -c "$NGINX_CONF" || { echo "Nginx config test failed!" >&2; exit 1; }

ns nginx -c "$NGINX_CONF" -g "daemon off;" >/dev/null 2>&1 &
HTTP_PID=$!
ns iperf3 -s -B 0.0.0.0 -p "$IPERF_PORT" >/tmp/iperf_bench.log 2>&1 &
IPERF_PID=$!
sleep 2

for spec in "nginx $HTTP_PID /var/log/nginx/fiwu_bench_error.log" "iperf3 $IPERF_PID /tmp/iperf_bench.log"; do
    read -r name pid log <<< "$spec"
    kill -0 "$pid" 2>/dev/null || { echo "Error: $name crashed on startup:" >&2; cat "$log" >&2; exit 1; }
done

echo "Verifying the host can reach nginx..."
for _ in $(seq 1 10); do
    bash -c "exec 3<>/dev/tcp/$SERVER_IP/$HTTP_PORT" 2>/dev/null && reachable=1 && break
    sleep 0.5
done
[ "$reachable" = 1 ] || { echo "Error: host cannot reach $SERVER_IP:$HTTP_PORT" >&2; probe; exit 1; }

# Prints requests/s. Every request is a new connection ("Connection: close").
measure_conn_rate() {
    local lua=()
    if [ "$BENCHMARK_RATE" -gt 0 ]; then   # wrk takes whole ms only: effective caps are 50000/N req/s
        printf 'function delay()\n    return math.floor(%s * 1000 / %s)\nend\n' "$WRK_CONNECTIONS" "$BENCHMARK_RATE" > /tmp/rate_limit.lua
        lua=(-s /tmp/rate_limit.lua)
    fi
    wrk -t"$(nproc)" -c"$WRK_CONNECTIONS" -d"${WRK_TIME}"s "${lua[@]}" -H "Connection: close" \
        "http://$SERVER_IP:$HTTP_PORT/index.html" > /tmp/wrk.log 2>&1 || true
    awk '/Requests\/sec:/ {r=$2} END {if (!r) exit 1; print r}' /tmp/wrk.log \
        || { echo "Error: wrk produced no results:" >&2; cat /tmp/wrk.log >&2; return 1; }
}

# Prints median received Mbps over IPERF_RUNS runs
measure_throughput() {
    local vals=() out val
    for _ in $(seq "$IPERF_RUNS"); do
        out=$(iperf3 -c "$SERVER_IP" -p "$IPERF_PORT" -t "$IPERF_TIME" -O 1 -J 2>&1) || true
        val=$(jq -e '.end.sum_received.bits_per_second / 1000000' <<<"$out" 2>/dev/null) \
            || { echo "Error: iperf3 failed: $(jq -r '.error // empty' <<<"$out" 2>/dev/null)" >&2; return 1; }
        vals+=("$val"); sleep 1
    done
    printf '%s\n' "${vals[@]}" | LC_ALL=C sort -n | awk '{a[NR]=$1} END {printf "%.1f", a[int((NR+1)/2)]}'
}

wrk_errors() { grep -E 'Socket errors|Non-2xx' /tmp/wrk.log | sed 's/^ *//' | paste -sd' ' -; }
queue_counter() { awk '{s+=$8} END {print s+0}' "$QUEUE_FILE" 2>/dev/null || echo 0; }
queue_drops() { awk '{s+=$6+$7} END {print s+0}' "$QUEUE_FILE" 2>/dev/null || echo 0; }
calc() { awk "BEGIN {printf \"$1\", $2}"; }
# loss_pct <fiwu> <baseline>: % of baseline performance lost with Fiwu (negative = noise, no measurable cost)
loss_pct() { awk "BEGIN {if ($2 > 0) printf \"%.1f\", 100 - ($1 / $2) * 100; else print 0}"; }

echo "--- WARMUP ---"
stop_fiwu
measure_conn_rate >/dev/null
iperf3 -c "$SERVER_IP" -p "$IPERF_PORT" -t "$IPERF_TIME" >/dev/null 2>&1 || true

echo "--- PHASE A: baseline (Fiwu stopped) ---"
stop_fiwu
CONN_BASE=$(measure_conn_rate)
[ -z "$(wrk_errors)" ] || echo "WARNING: baseline wrk errors: $(wrk_errors)" >&2
BULK_BASE=$(measure_throughput)
echo "new connections/s: $CONN_BASE   bulk: $BULK_BASE Mbps"

echo "--- PHASE B: active (Fiwu running from ./src) ---"
stop_fiwu
PROFILE_OUT=/tmp/fiwu_profile.out
FIWU_CMD=(python3 -m fiwu.fiwu)
[ "${BENCH_PROFILE:-0}" = 1 ] && FIWU_CMD=(python3 -m cProfile -o "$PROFILE_OUT" -m fiwu.fiwu)
env PYTHONPATH="$PWD/src${PYTHONPATH:+:$PYTHONPATH}" \
    "${FIWU_CMD[@]}" >/tmp/fiwu_run.log 2>&1 &
FIWU_PID=$!
fiwu_attached() { grep -q . "$QUEUE_FILE" 2>/dev/null && iptables -S OUTPUT | grep -q NFQUEUE; }
for _ in $(seq 1 20); do   # wait up to 10s for the daemon to bind NFQUEUE and install its rules
    fiwu_attached && break
    sleep 0.5
done
fiwu_attached || { echo "Error: Fiwu did not attach NFQUEUE:" >&2; head -n 40 /tmp/fiwu_run.log >&2; exit 1; }
sleep 0.2

# Fiwu logs which owner lookup it uses (eBPF or netlink, with the reason); recorded as "ebpf"
grep -m1 "Fiwu is using:" /tmp/fiwu_run.log 2>/dev/null || echo "Fiwu is using: not logged (netlink-only build)"
EBPF_ACTIVE=false
grep -q "Fiwu is using: eBPF" /tmp/fiwu_run.log 2>/dev/null && EBPF_ACTIVE=true

Q0=$(queue_counter); DROPS0=$(queue_drops)
CONN_ACTIVE=$(measure_conn_rate)
WRK_ERR=$(wrk_errors)
[ -z "$WRK_ERR" ] || echo "WARNING: active wrk errors: $WRK_ERR" >&2
Q1=$(queue_counter)
BULK_ACTIVE=$(measure_throughput)
Q2=$(queue_counter); DROPS2=$(queue_drops)
echo "new connections/s: $CONN_ACTIVE   bulk: $BULK_ACTIVE Mbps"

kill -0 "$FIWU_PID" 2>/dev/null || { echo "Error: Fiwu died during the active phase; results are invalid." >&2; exit 1; }

# Connections per process from Fiwu's log.
#"Unknown" = owner lookup missed.
PER_PROCESS=$(awk -F'Process: | [|] Dest:' '/Process:/ {
        n = 1; if (match($0, /\(\+[0-9]+ similar\)/)) n += substr($0, RSTART + 2) + 0; c[$2] += n }
    END {for (p in c) print c[p], p}' /tmp/fiwu_run.log | sort -rn)
echo "Connections per process (Fiwu log):"
echo "$PER_PROCESS" | head -5
UNKNOWN=$(echo "$PER_PROCESS" | awk '$2 == "Unknown" {print $1}'); UNKNOWN=${UNKNOWN:-0}
[ "$UNKNOWN" -eq 0 ] || echo "WARNING: $UNKNOWN connections with unknown owner" >&2

# Profile: written when Fiwu exits, so stop it first. Covers the packet thread (main thread)
# only; time other threads (logging, maintenance) hold the GIL shows up as slower calls.
if [ "${BENCH_PROFILE:-0}" = 1 ]; then
    kill "$FIWU_PID" 2>/dev/null || true
    wait "$FIWU_PID" 2>/dev/null || true
    FIWU_PID=""
    python3 - "$PROFILE_OUT" <<'PY' || echo "WARNING: no profile written" >&2
import pstats, sys
stats = pstats.Stats(sys.argv[1]).strip_dirs()
print("--- PROFILE: own time per function (where the time is spent) ---")
stats.sort_stats("tottime").print_stats(15)
print("--- PROFILE: time including callees (which step is expensive) ---")
stats.sort_stats("cumulative").print_stats(15)
PY
fi
Q_CONN=$((Q1 - Q0)); Q_BULK=$((Q2 - Q1)); Q_DROPPED=$((DROPS2 - DROPS0))
# Each request is a new connection, so each must queue >= 1 packet; fewer means Fiwu failed open.
Q_EXPECT=$(calc "%d" "$CONN_ACTIVE * $WRK_TIME * 0.9")
ALL_INSPECTED=true
if [ "$Q_CONN" -lt "$Q_EXPECT" ]; then
    ALL_INSPECTED=false
    if [ "${BENCH_SKIP_QUEUE_CHECK:-0}" != 1 ]; then
        echo "Error: only $Q_CONN packets queued for ~$Q_EXPECT connections; results are invalid." >&2
        exit 1
    fi
fi

# Closed loop (50 connections always busy): time per connection = connections / rate,
# TCP handshake included. The difference is what Fiwu adds to each new connection.
MS_BASE=$(calc "%.3f" "$WRK_CONNECTIONS * 1000 / $CONN_BASE")
MS_ACTIVE=$(calc "%.3f" "$WRK_CONNECTIONS * 1000 / $CONN_ACTIVE")
MS_ADDED=$(calc "%.3f" "$MS_ACTIVE - $MS_BASE")
PKTS_PER_CONN=$(calc "%.1f" "$Q_CONN / ($CONN_ACTIVE * $WRK_TIME)")
CONN_LOSS=$(loss_pct "$CONN_ACTIVE" "$CONN_BASE")
BULK_LOSS=$(loss_pct "$BULK_ACTIVE" "$BULK_BASE")
awk "BEGIN {exit !($BULK_LOSS < -10)}" && echo "WARNING: bulk loss < -10%: noisy baseline, don't trust it." >&2

TAG=${OS_TAG#lxc:}; TAG=${TAG:-local}
[ -n "${BENCH_LABEL:-}" ] && TAG="${TAG}_${BENCH_LABEL}"
[ "${BENCH_PROFILE:-0}" = 1 ] && TAG="${TAG}_profiled"
OUT_FILE="benchmark_results_${TAG}.json"
# One top-level key per run, so the CI bundle job can merge files without losing anything.
jq -n --arg tag "$TAG" --arg sha "${CI_COMMIT_SHORT_SHA:-$(git rev-parse --short HEAD 2>/dev/null || echo unknown)}" \
    --arg kernel "$(uname -r)" --argjson rate "$BENCHMARK_RATE" \
    --argjson cb "$CONN_BASE" --argjson ca "$CONN_ACTIVE" --argjson cl "$CONN_LOSS" \
    --argjson mb "$MS_BASE" --argjson ma "$MS_ACTIVE" --argjson madd "$MS_ADDED" \
    --argjson bb "$BULK_BASE" --argjson ba "$BULK_ACTIVE" --argjson bl "$BULK_LOSS" \
    --argjson ppc "$PKTS_PER_CONN" --argjson qb "$Q_BULK" --argjson qd "$Q_DROPPED" \
    --argjson ebpf "$EBPF_ACTIVE" --argjson inspected "$ALL_INSPECTED" --arg werr "${WRK_ERR:-none}" \
    --argjson unk "$UNKNOWN" \
    '{($tag): {
        commit: $sha, kernel: $kernel, rate_cap: $rate,
        conn_per_s:  {baseline: ($cb | round), fiwu: ($ca | round), loss_pct: $cl},
        ms_per_conn: {baseline: $mb, fiwu: $ma, added: $madd},
        bulk_mbps:   {baseline: ($bb | round), fiwu: ($ba | round), loss_pct: $bl},
        packets:     {per_conn: $ppc, bulk: $qb, lost: $qd},
        ebpf: $ebpf, all_inspected: $inspected, unknown_owner: $unk, wrk_errors: $werr}}' > "$OUT_FILE"

echo
echo "=============================== RESULTS ($OUT_FILE) ==============================="
jq . "$OUT_FILE"
