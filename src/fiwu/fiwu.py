import sys
import json
import signal
import atexit
import threading
import subprocess
from pathlib import Path
from netfilterqueue import NetfilterQueue

from fiwu.logger_config import logger
from fiwu.state_store import StateStore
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

QUEUE = ["-j", "NFQUEUE", "--queue-num", "1", "--queue-bypass"]
NEW_ONLY = ["-m", "conntrack", "--ctstate", "NEW"]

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
    for rule in FIREWALL_RULES:
        subprocess.run(["iptables", "-A", "OUTPUT", *rule], check=True)


def teardown_firewall() -> None:
    """Remove iptables rules added by setup_firewall (current and earlier versions)."""
    try:
        for rule in FIREWALL_RULES + LEGACY_RULES:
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
            sys.exit(0)

        try:
            with open(config_file, "r") as f:
                config = json.load(f)
            mode = config.get("gui", "off")
        except Exception:
            mode = "off"

        if mode == "off":
            sys.exit(0)
        elif mode == "zenity":
            force_zenity = True
        elif mode in ["tkinter", "tk"]:
            force_tk = True
        elif mode == "dev":
            dev_mode = True

    signal.signal(signal.SIGTERM, handle_sigterm)
    signal.signal(signal.SIGINT, handle_sigterm)

    state_store = StateStore(CONFIG_PATH)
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

    try:
        nfqueue = NetfilterQueue()
        nfqueue.bind(1, packet_processor.process_packet)
        logger.info("Fiwu running (Service Ready)...")
        nfqueue.run()
    except KeyboardInterrupt:
        logger.info("Program stopped")
    finally:
        teardown_firewall()

if __name__ == "__main__":
    main()