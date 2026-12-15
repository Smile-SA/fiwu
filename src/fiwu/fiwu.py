import os
import sys
import grp
import pwd
import json
import signal
import socket
import struct
import atexit
import threading
import subprocess
from pathlib import Path
from netfilterqueue import NetfilterQueue

from fiwu import ebpf_tracker
from fiwu.logger_config import logger
from fiwu.state_store import StateStore, RESOLVER_UID
from fiwu.packet_processor import PacketProcessor
from fiwu.gui.dialogs import prewarm_popup

SYSTEM_CONFIG = Path("/etc/fiwu/config.json")
DEV_CONFIG = Path(__file__).parent / "config.json"

def resolve_config_path() -> str:
    """Resolve configuration path, preferring system config over dev config."""
    if SYSTEM_CONFIG.exists():
        return str(SYSTEM_CONFIG)
    return str(DEV_CONFIG)

CONFIG_PATH = resolve_config_path()

# GNOME prefs and the CLI change rules through this socket (see control_server)
CONTROL_SOCKET = "/run/fiwu/control.sock"
CONTROL_GROUPS = {"sudo", "wheel", "admin", "fiwu"}
CONTROL_MAX_REQUEST = 1 << 20  # bytes; a config is a few KB

QUEUE = ["-j", "NFQUEUE", "--queue-num", "1", "--queue-bypass"]
NEW_ONLY = ["-m", "conntrack", "--ctstate", "NEW"]

# Never filtered, no popup; keep in sync with is_exempt in state_store.py
ALLOW_RULES = [
    ["-p", "udp", "--sport", "68", "--dport", "67", "-j", "ACCEPT"],  # DHCP
    ["-o", "lo", "-p", "tcp", "!", "--dport", "53", "-j", "ACCEPT"],  # loopback, except apps' DNS to 127.0.0.53
    ["-o", "lo", "-p", "udp", "!", "--dport", "53", "-j", "ACCEPT"],
    ["-o", "lo", "-p", "icmp", "-j", "ACCEPT"],
]
if RESOLVER_UID is not None:  # systemd-resolved's own DNS; the kernel checks the uid, so it can't be faked
    ALLOW_RULES += [["-p", proto, "-m", "multiport", "--dports", "53,853", "-m", "owner", "--uid-owner",
                     str(RESOLVER_UID), "-j", "ACCEPT"] for proto in ("udp", "tcp")]

# TCP/UDP: only a connection's first packet is queued; the kernel passes the rest.
# Connections are re-checked by audit_connections when the config changes.
# ICMP: every packet, since ping sockets can't be closed once allowed.
FIREWALL_RULES = [
    ["-p", "tcp", *NEW_ONLY, *QUEUE],
    ["-p", "udp", *NEW_ONLY, *QUEUE],
    ["-p", "icmp", *QUEUE],
]

# Rules from earlier versions; deleted too
LEGACY_RULES = [
    ["-p", "tcp", *QUEUE],
    ["-p", "udp", *QUEUE],
    ["-p", "udp", "--dport", "67", "-j", "ACCEPT"],
    ["!", "-o", "lo", *QUEUE],
]


def setup_firewall() -> None:
    """Setup iptables rules to queue traffic to NFQUEUE 1."""
    teardown_firewall()
    for rule in ALLOW_RULES + FIREWALL_RULES:
        subprocess.run(["iptables", "-A", "OUTPUT", *rule], check=rule in FIREWALL_RULES)  # no allow rule = a popup


def teardown_firewall() -> None:
    """Remove iptables rules added by setup_firewall (current and earlier versions)."""
    try:
        for rule in ALLOW_RULES + FIREWALL_RULES + LEGACY_RULES:
            subprocess.run(["iptables", "-D", "OUTPUT", *rule], stderr=subprocess.DEVNULL)
    except Exception as e:
        logger.debug(f"Teardown cleanup exception: {e}")


def maintenance_worker(state_store: StateStore, packet_processor: PacketProcessor) -> None:
    """Background loop, wakes every 1 s.

    - Config changed on disk (GNOME prefs, manual edit), and once at startup:
      re-check open connections against the rules.
    - Every 2 s: drop one-time rules of processes that have exited.
    """
    seen_version = None
    tick = 0
    while True:
        try:
            state_store.get_config()
            if state_store.config_version != seen_version:
                seen_version = state_store.config_version
                packet_processor.audit_connections()
        except Exception as e:
            logger.error(f"Connection audit error: {e}")
        if tick % 2 == 0:
            try:
                state_store.clean_dead_processes()
            except Exception as e:
                logger.debug(f"Process cleanup thread error: {e}")
        tick += 1
        threading.Event().wait(1.0)

def _peer_user(conn: socket.socket) -> tuple[int, bool]:
    """(uid, allowed) of the process at the other end, as the kernel reports it (SO_PEERCRED)."""
    _pid, uid, gid = struct.unpack(
        "3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
    if uid == 0:
        return uid, True
    try:
        gids = os.getgrouplist(pwd.getpwuid(uid).pw_name, gid)  # /etc/group now, no re-login needed
    except (KeyError, OSError):
        return uid, False
    for g in gids:
        try:
            if grp.getgrgid(g).gr_name in CONTROL_GROUPS:
                return uid, True
        except KeyError:
            continue
    return uid, False


# Run after the reply: the stop kills this process; start/enable stay in sudoers
STOP_COMMAND = ["systemctl", "--no-block", "disable", "--now", "fiwu.service"]


def _control_request(conn: socket.socket, state_store: StateStore) -> tuple[dict, bool]:
    """{"op": "put", "config": {...}} or {"op": "stop"} -> (reply, stop after replying)."""
    uid, allowed = _peer_user(conn)
    if not allowed:
        logger.warning(f"Control socket: uid {uid} refused (not root, admin, or in group fiwu)")
        return {"ok": False, "error": "permission denied"}, False
    data = b""
    while not data.endswith(b"\n"):
        chunk = conn.recv(65536)
        if not chunk:
            break
        data += chunk
        if len(data) > CONTROL_MAX_REQUEST:
            return {"ok": False, "error": "request too large"}, False
    try:
        req = json.loads(data)
    except ValueError:
        return {"ok": False, "error": "invalid JSON"}, False
    op = req.get("op") if isinstance(req, dict) else None
    if op == "stop":
        logger.info(f"Service stop requested through the control socket by uid {uid}")
        return {"ok": True}, True
    if op != "put" or not isinstance(req.get("config"), dict):
        return {"ok": False, "error": 'expected {"op": "put", "config": {...}} or {"op": "stop"}'}, False
    old_gui = str(state_store.get_config().get("gui", "")).lower()
    if not state_store.save_config(req["config"], reaudit=True):
        return {"ok": False, "error": "could not write the config"}, False
    logger.info(f"Config updated through the control socket by uid {uid}")
    new_gui = str(req["config"].get("gui", "")).lower()
    if new_gui != old_gui:
        logger.info(f"Popup engine switched from '{old_gui}' to '{new_gui}'")
        if new_gui in ("tkinter", "tk"):
            prewarm_popup()  # first popup after the switch is instant
    return {"ok": True}, False


def open_control_socket(path: str = CONTROL_SOCKET) -> socket.socket | None:
    """Bind the control socket; None (logged) if it can't be created."""
    try:
        os.makedirs(os.path.dirname(path) or ".", mode=0o755, exist_ok=True)
        if os.path.exists(path):
            os.unlink(path)  # left by a run that didn't stop cleanly
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(path)
        os.chmod(path, 0o666)
        srv.listen(8)
        return srv
    except OSError as e:
        logger.error(f"Control socket unavailable, GNOME prefs can't change rules: {e}")
        return None


def control_server(state_store: StateStore, srv: socket.socket) -> None:
    """One JSON line in, one out; anyone may connect (0666), callers are checked by kernel uid."""
    while True:
        try:
            conn, _ = srv.accept()
        except OSError as e:
            logger.debug(f"Control socket accept error: {e}")
            continue
        stop = False
        with conn:
            conn.settimeout(2.0)  # a stuck client must not block the next one
            try:
                reply, stop = _control_request(conn, state_store)
                conn.sendall(json.dumps(reply).encode() + b"\n")
            except (OSError, struct.error) as e:
                logger.debug(f"Control socket client error: {e}")
        if stop:
            # Logged, not raised: an exception would end this thread
            try:
                result = subprocess.run(STOP_COMMAND, capture_output=True, text=True, timeout=10)
                if result.returncode != 0:
                    logger.error(f"systemctl stop failed (exit {result.returncode}): "
                                 f"{result.stderr.strip()}")
            except (OSError, subprocess.TimeoutExpired) as e:
                logger.error(f"systemctl stop failed: {e}")


def sd_notify(state: str) -> None:
    """Report state to systemd (Type=notify) via $NOTIFY_SOCKET; no-op outside systemd."""
    addr = os.environ.get("NOTIFY_SOCKET")
    if not addr:
        return
    if addr.startswith("@"):
        addr = "\0" + addr[1:]
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
            s.sendto(state.encode(), addr)
    except OSError as e:
        logger.warning(f"systemd notify failed ({e}); `systemctl start` may time out")


def load_tcp_tracker() -> ebpf_tracker.TcpTracker | None:
    """eBPF owner lookup for TCP if it loads, else None (netlink). Logs which one, and why."""
    tracker, reason = ebpf_tracker.load()
    logger.info(ebpf_tracker.describe(tracker, reason))
    return tracker


def handle_sigterm(signum, frame) -> None:
    """Signal handler to tear down firewall and exit."""
    try:
        teardown_firewall()
    except Exception as e:
        logger.error(f"Error during teardown: {e}")
    finally:
        sys.exit(0)

def main() -> None:
    """Main entry point: configure GUI mode, setup firewall, and run NFQueue."""
    dev_mode = any(arg in sys.argv for arg in ["--dev", "-dev"])
    force_zenity = any(arg in sys.argv for arg in ["--zenity", "-zenity"])
    force_tk = any(arg in sys.argv for arg in ["--tk", "-tk"])

    # Config Guardrail: Check file status and mode if not explicitly overridden by CLI flags
    if not force_zenity and not force_tk:
        config_file = Path(CONFIG_PATH)
        if not config_file.exists():
            sd_notify(f"READY=1\nSTATUS=No config at {CONFIG_PATH}, not filtering")
            sys.exit(0)

        try:
            with open(config_file, "r") as f:
                config = json.load(f)
            mode = config.get("gui", "off")
        except Exception:
            mode = "off"

        if mode == "off":
            sd_notify('READY=1\nSTATUS="gui": "off" in config, not filtering')
            sys.exit(0)
        elif mode == "dev":
            dev_mode = True
        # zenity/tkinter are read per popup, so a switch applies live

    signal.signal(signal.SIGTERM, handle_sigterm)
    signal.signal(signal.SIGINT, handle_sigterm)

    state_store = StateStore(CONFIG_PATH, tcp_tracker=load_tcp_tracker())
    packet_processor = PacketProcessor(
        state_store=state_store,
        dev_mode=dev_mode,
        force_zenity=force_zenity,
        force_tk=force_tk
    )


    if not (dev_mode or force_zenity) and state_store.get_config().get("gui", "tkinter").lower() != "zenity":
        prewarm_popup()

    # Firewall setup and automatic exit teardown
    atexit.register(teardown_firewall)
    setup_firewall()

    # Start background threads
    threading.Thread(target=maintenance_worker, args=(state_store, packet_processor), daemon=True).start()
    control = open_control_socket()
    if control:
        threading.Thread(target=control_server, args=(state_store, control), daemon=True).start()

    try:
        nfqueue = NetfilterQueue()
        nfqueue.bind(1, packet_processor.process_packet)
        logger.info("Fiwu running (Service Ready)...")
        sd_notify("READY=1\nSTATUS=Filtering")  # `systemctl start` returns from here on
        nfqueue.run()
    except KeyboardInterrupt:
        logger.info("Program stopped")
    finally:
        teardown_firewall()

if __name__ == "__main__":
    main()