import socket
import struct
import threading
import time

from fiwu.logger_config import logger
from fiwu.state_store import (StateStore, list_connections, socket_owners, destroy_connection,
                              unconnected_udp_sockets, udp_flows_from, forget_udp_flow)
from fiwu.gui.dialogs import ask_user_gui

# Internal processes that get ignored
INTERNAL_PROCESSES = {"systemd-run", "fiwu"}

# IPv4 header (RFC 791): low 13 bits of the flags/fragment field = fragment offset
IP_FRAG_OFFSET_MASK = 0x1FFF

POPUP_RETRY_DELAY = 5.0  # seconds before asking again after a popup failed to open

# Identical verdict lines are logged at most once per window;
LOG_REPEAT_WINDOW = 1.0  # seconds
LOG_KEYS_MAX = 4096

def kill_active_connections(service_name: str, dst_ip: str | None = None) -> None:
    """Immediately close active connections for a specific service.
    
    If dst_ip is provided, only closes connections to that specific IP.
    Otherwise, closes all connections for the process.
    """
    try:
        conns, udp_flows = list_connections(ipv6=dst_ip is None), udp_flows_from(unconnected_udp_sockets())
        owners = socket_owners()
        for proto, src_ip, src_port, peer_ip, peer_port, inode in conns:
            if owners.get(inode) == service_name and dst_ip in (None, peer_ip):
                destroy_connection(proto, src_ip, src_port, peer_ip, peer_port)
        for src_ip, src_port, peer_ip, peer_port, inode in udp_flows:
            if owners.get(inode) == service_name and dst_ip in (None, peer_ip):
                forget_udp_flow(src_ip, src_port, peer_ip, peer_port)
        logger.info(f"Connections for {service_name} {'to ' + dst_ip if dst_ip else ''} cut immediately.")
    except Exception as e:
        logger.debug(f"Error cutting active connections for {service_name}: {e}")


class PacketProcessor:
    """Handles incoming network packets from NetfilterQueue.
    
    Evaluates rules against configuration and manages user prompts for new services.
    """
    def __init__(
        self, 
        state_store: StateStore, 
        dev_mode: bool = False, 
        force_zenity: bool = False, 
        force_tk: bool = False
    ):
        self.state_store = state_store
        self.dev_mode = dev_mode
        self.force_zenity = force_zenity
        self.force_tk = force_tk
        self._log_until = {}  # verdict line -> (log again after, similar lines skipped)
        if not dev_mode:
            threading.Thread(target=self._prompt_worker, daemon=True).start()

    def _log_verdict(self, action: str, service_name: str, dst_ip: str,
                     port: int | None, protocol: str) -> None:
        """Log one verdict line; an identical line at most once per LOG_REPEAT_WINDOW.
        The next line logged reports how many were skipped: "... | Proto: TCP (+523 similar)"."""
        key = (action, service_name, dst_ip, port, protocol)
        now = time.monotonic()
        until, skipped = self._log_until.get(key, (0.0, 0))
        if now < until:
            self._log_until[key] = (until, skipped + 1)
            return
        if len(self._log_until) >= LOG_KEYS_MAX:
            self._log_until.clear()
        self._log_until[key] = (now + LOG_REPEAT_WINDOW, 0)
        similar = f" (+{skipped} similar)" if skipped else ""
        logger.info(f"{'[OK]' if action == 'ACCEPT' else '[!!!] BLOCKED'} | Process: {service_name} "
                    f"| Dest: {dst_ip}:{port} | Proto: {protocol}{similar}")

    def handle_new_service_async(
        self, 
        service_name: str, 
        dst_ip: str, 
        port: int | None
    ) -> None:
        """Async handler for displaying UI prompts for new services.
        
        Coordinates with the state store to manage locking and rule updates.
        """
        prompt_key = f"{service_name}:{dst_ip}"
        return_code = 3

        try:
            # Check if a global rule already exists to avoid redundant popups
            current_cfg = self.state_store.get_config()
            if (
                service_name in current_cfg 
                and isinstance(current_cfg[service_name], dict) 
                and current_cfg[service_name].get(":all")
            ):
                logger.debug(f"[QUEUE SKIP] Global rule already exists for {service_name}. Silent pass.")
                return

            # Acquire UI lock to ensure only one popup is displayed at a time
            with self.state_store.ui_lock:
                # Double-check config in case it changed while waiting for lock
                current_cfg = self.state_store.get_config()
                if (
                    service_name in current_cfg 
                    and isinstance(current_cfg[service_name], dict) 
                    and current_cfg[service_name].get(":all")
                ):
                    return

                logger.info(f"[?] POPUP IN PROGRESS : {service_name} -> {dst_ip}")
                
                # Launch GUI dialog
                return_code = ask_user_gui(
                    service_name, dst_ip, port,
                    force_zenity=self.force_zenity,
                    force_tk=self.force_tk,
                    gui_engine_pref=current_cfg.get("gui", "tkinter").lower()
                )

                if return_code is None:  # popup failed, reason already logged; nothing recorded
                    time.sleep(POPUP_RETRY_DELAY)
                    return

                # Handle One-Time (Memory) Rules
                if return_code in [2, 3]:
                    is_allow = (return_code == 2)
                    self.state_store.add_transient_rule(service_name, dst_ip, allow=is_allow)
                    status_word = "allowed" if is_allow else "blocked"
                    logger.info(f"[{'+' if is_allow else '-'}] {service_name} -> {dst_ip} temporarily {status_word}")
                    
                    if not is_allow:
                        kill_active_connections(service_name, dst_ip)

                # Handle Permanent (Config JSON) Rules
                else:
                    status_str = "allowed" if return_code in [0, 4] else "blocked"
                    apply_to_all = return_code in [4, 5]

                    current_config = self.state_store.get_config().copy()
                    
                    if apply_to_all:
                        # Initialize structure if needed
                        if service_name not in current_config or isinstance(current_config[service_name], str):
                            current_config[service_name] = {}                   
                        current_config[service_name]["global"] = status_str
                        current_config[service_name][":all"] = True
                    else:
                        # Handle legacy string-based rules
                        if service_name not in current_config:
                            current_config[service_name] = {}
                        elif isinstance(current_config[service_name], str):
                            prev_global = current_config[service_name]
                            current_config[service_name] = {"global": prev_global}

                        current_config[service_name][dst_ip] = status_str

                    # Kill connections if blocking
                    if status_str == "blocked":
                        kill_active_connections(service_name, None if apply_to_all else dst_ip)

                    # Persist changes
                    if self.state_store.save_config(current_config):
                        all_ips_label = "all_ips=True" if apply_to_all else "all_ips=False"
                        logger.info(f"[{'+' if status_str == 'allowed' else '-'}] {service_name} recorded ('{status_str}', {all_ips_label}) in config.json")

        except Exception as e:
            logger.error(f"Error handling new service async for {service_name}: {e}", exc_info=True)
        finally:
            if return_code is not None:  # a failed popup stays queued
                self.state_store.release_prompt(prompt_key)

    def _prompt_worker(self) -> None:
        """Background thread: show the waiting popups one by one."""
        while True:
            self.handle_new_service_async(*self.state_store.next_prompt())

    def audit_connections(self) -> None:
        """Re-check every open outgoing connection against the current rules.

        Packets of established connections never reach process_packet (iptables only
        queues new ones), so this runs at startup and after every config change:
            - blocked connections are closed
            - those of a service without a rule get the same popup as a new connection
            - sockets without a known owner are left alone, as Unknown packets are accepted
            - blocked flows of unconnected UDP sockets lose their conntrack entry instead
        """
        config = self.state_store.get_config()
        conns = list_connections()
        udp_flows = udp_flows_from(unconnected_udp_sockets())
        owners = socket_owners() if conns or udp_flows else {}
        for proto, src_ip, src_port, dst_ip, dst_port, inode in conns:
            service_name = owners.get(inode)
            if not service_name or service_name in INTERNAL_PROCESSES:
                continue

            action = self.state_store.match_rule(service_name, dst_ip, config)
            if action is None:
                if not self.dev_mode:
                    self.state_store.claim_prompt(service_name, dst_ip, dst_port, open_conn=True)
                    continue
                default_policy = config.get("default", "allow").lower()
                action = "ACCEPT" if default_policy == "allow" else "DROP"

            if action == "DROP" and destroy_connection(proto, src_ip, src_port, dst_ip, dst_port):
                protocol = "TCP" if proto == socket.IPPROTO_TCP else "UDP"
                logger.info(f"[!!!] CUT | Process: {service_name} | Dest: {dst_ip}:{dst_port} | Proto: {protocol}")

        # Unconnected UDP: only DROP forgets a flow. Rule-less flows get no popup.
        for src_ip, src_port, dst_ip, dst_port, inode in udp_flows:
            service_name = owners.get(inode)
            if not service_name or service_name in INTERNAL_PROCESSES:
                continue
            action = self.state_store.match_rule(service_name, dst_ip, config)
            if action is None and self.dev_mode:
                action = "ACCEPT" if config.get("default", "allow").lower() == "allow" else "DROP"
            if action == "DROP" and forget_udp_flow(src_ip, src_port, dst_ip, dst_port):
                logger.info(f"[!!!] CUT | Process: {service_name} | Dest: {dst_ip}:{dst_port} | Proto: UDP")

    def process_packet(self, packet: object) -> None:
        """Main entry point for processing network packets.
        
        Extracts details, checks rules (temporary then permanent), 
        and decides whether to accept or drop the packet.
        """
        current_config = self.state_store.get_config()

        # Parse IPv4 header directly (fixed offsets, no Scapy)
        payload = packet.get_payload()
        if len(payload) < 20 or payload[0] >> 4 != 4:
            packet.accept()
            return

        ihl = (payload[0] & 0x0F) * 4
        proto_num = payload[9]
        dst_ip = socket.inet_ntoa(payload[16:20])
        protocol = "OTHER"
        port, local_port, icmp_type = None, None, None

        # L4 header is only present in the first fragment
        if (struct.unpack_from("!H", payload, 6)[0] & IP_FRAG_OFFSET_MASK) == 0 and len(payload) >= ihl + 4:
            if proto_num == 6:
                protocol = "TCP"
                local_port, port = struct.unpack_from("!HH", payload, ihl)
            elif proto_num == 17:
                protocol = "UDP"
                local_port, port = struct.unpack_from("!HH", payload, ihl)
            elif proto_num == 1:
                protocol = "ICMP"
                icmp_type = payload[ihl]

        # Identify the sending process from the packet's source address/port
        service_name = "Unknown"
        if protocol in ["TCP", "UDP"]:
            src_ip = socket.inet_ntoa(payload[12:16])
            service_name = self.state_store.get_service_for_flow(proto_num, src_ip, local_port, dst_ip, port)
        elif protocol == "ICMP" and icmp_type == 8:
            service_name = "ping"

        # Allow traffic for internal system processes
        if service_name in INTERNAL_PROCESSES:
            packet.accept()
            return

        # --- Rule Matching (one-time rules, then config) ---
        action = self.state_store.match_rule(service_name, dst_ip, current_config)

        # --- New Service Handling ---

        if action is None and service_name != "Unknown":
            if self.dev_mode:
                # In dev mode, bypass UI and strictly follow default policy
                default_policy = current_config.get("default", "allow").lower()
                action = "ACCEPT" if default_policy == "allow" else "DROP"
            else:
                self.state_store.claim_prompt(service_name, dst_ip, port, src_port=local_port)

                # Drop packet while waiting for user decision
                action = "DROP"
                logger.info(f"[!] WAITING : Packet for {service_name} -> {dst_ip} ignored pending your decision.")

        # --- Final Fallback ---
        
        if action is None:
            if self.dev_mode:
                default_policy = current_config.get("default", "allow").lower()
                action = "DROP" if default_policy in ["block", "blocked", "drop"] else "ACCEPT"
            else:
                # Default to allowing unknown internal processes, blocking external ones
                action = "ACCEPT" if service_name == "Unknown" else "DROP"

        self._log_verdict(action, service_name, dst_ip, port, protocol)

        # Apply Action
        if action == "DROP":
            packet.drop()
        else:
            packet.accept()