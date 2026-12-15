import threading
import contextlib
import stat
import tempfile
import socket
import struct
import time
import json
import os
import pwd
import math
import errno
from types import SimpleNamespace
from pyroute2.netlink import NLM_F_REQUEST, NLM_F_DUMP, NLM_F_ACK, nlmsgerr
from pyroute2.netlink.diag import (DiagSocket, inet_diag_req, SOCK_DIAG_BY_FAMILY, SOCK_DESTROY,
                                   SS_ALL, SS_LISTEN)

from fiwu.logger_config import logger

# Kernel UAPI (linux/inet_diag.h): ~0 in both cookie words = "don't check the cookie".
# Required for an exact (non-dump) lookup; a zero cookie is rejected with ESTALE.
# Not defined by pyroute2; the value is fixed kernel ABI, the same on every distro.
INET_DIAG_NOCOOKIE = 0xFFFFFFFFFFFFFFFF

OWNER_CACHE_TTL = 1.0    # seconds a flow's owner (or miss) is trusted before asking the kernel again
OWNER_CACHE_MAX = 4096   # at most this many flows cached; the oldest is dropped first

PROMPT_TTL = 30.0        # seconds without a packet before a waiting popup is dropped

RESOLVER_UID = next((u.pw_uid for u in pwd.getpwall() if u.pw_name == "systemd-resolve"), None)

_diag_error_logged = False
_destroy_error_logged = False
_conntrack_error_logged = False

_recent_pids = []  # pids that recently owned a socket; checked first


def _diag_req(proto: int, src_ip: str, src_port: int, dst_ip: str, dst_port: int) -> inet_diag_req:
    """sock_diag request addressing one exact socket."""
    msg = inet_diag_req()
    msg['sdiag_family'] = socket.AF_INET6 if ":" in dst_ip else socket.AF_INET
    msg['sdiag_protocol'] = proto
    msg['idiag_states'] = SS_ALL
    msg['idiag_sport'] = src_port
    msg['idiag_dport'] = dst_port
    msg['idiag_src'] = _ip_words(src_ip)
    msg['idiag_dst'] = _ip_words(dst_ip)
    msg['idiag_cookie'] = INET_DIAG_NOCOOKIE
    return msg


def _sock_inode(proto: int, src_ip: str, src_port: int, dst_ip: str, dst_port: int) -> int:
    """Find the socket that sent an outgoing IPv4 TCP/UDP packet. Returns inode or 0.

    src = this machine's side (the sending app's address/port), dst = the destination.
    """
    # TCP is looked up as sent (src, dst). UDP uses the kernel's receive-path
    # lookup, which expects the tuple as a reply would carry it: (dst, src).
    if proto == socket.IPPROTO_UDP:
        src_ip, src_port, dst_ip, dst_port = dst_ip, dst_port, src_ip, src_port
    try:
        with DiagSocket() as diag:
            msg = _diag_req(proto, src_ip, src_port, dst_ip, dst_port)

            # Exact match request (NLM_F_REQUEST without NLM_F_DUMP)
            for reply in diag.nlm_request(msg, SOCK_DIAG_BY_FAMILY, NLM_F_REQUEST):
                if reply['header']['type'] == SOCK_DIAG_BY_FAMILY:
                    return reply.get('idiag_inode', 0)
    except Exception as e:
        global _diag_error_logged
        if not _diag_error_logged:  # once: a broken backend must be visible, but not flood the log
            logger.warning(f"sock_diag lookup failed, connections will show as Unknown: {e}")
            _diag_error_logged = True
    return 0


def _ip_words(ip: str) -> tuple[int, int, int, int]:
    """IP string -> sock_diag address field (4 big-endian u32 words; IPv4 fills the first)."""
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    return struct.unpack("!4I", socket.inet_pton(family, ip).ljust(16, b"\0"))


def _pid_owns(pid: int, target: str) -> bool:
    try:
        for fd in os.listdir(f"/proc/{pid}/fd"):
            try:
                if os.readlink(f"/proc/{pid}/fd/{fd}") == target:
                    return True
            except OSError:
                continue
    except OSError:
        pass
    return False


def lookup_owner(proto: int, src_ip: str, src_port: int, dst_ip: str, dst_port: int) -> str | None:
    """Name of the process that sent an outgoing IPv4 TCP/UDP packet, without forking. None if unknown."""
    inode = _sock_inode(proto, src_ip, src_port, dst_ip, dst_port)
    if not inode:  # not found, or TIME_WAIT (inode 0)
        return None
    target = f"socket:[{inode}]"
    candidates = list(_recent_pids)
    candidates += [int(p) for p in os.listdir("/proc") if p.isdigit() and int(p) not in candidates]
    for pid in candidates:
        if _pid_owns(pid, target):
            if pid in _recent_pids:
                _recent_pids.remove(pid)
            _recent_pids.insert(0, pid)
            del _recent_pids[32:]
            if pid == os.getpid():
                return "fiwu"
            try:
                with open(f"/proc/{pid}/comm") as f:
                    return f.read().strip()
            except OSError:
                return None
    return None


def is_exempt(src_ip: str, src_port: int, dst_ip: str, dst_port: int, uid: int) -> bool:
    """Traffic Fiwu never filters: DHCP, systemd-resolved's DNS, loopback except DNS (ALLOW_RULES in fiwu.py)."""
    dhcp = src_port == 68 and dst_port == 67
    resolver = uid == RESOLVER_UID and dst_port in (53, 853)
    loopback = (dst_ip.startswith("127.") or dst_ip == src_ip) and dst_port != 53
    return dhcp or resolver or loopback


def list_connections(ipv6: bool = False) -> list[tuple[int, str, int, str, int, int]]:
    """Open outgoing IPv4 (and, if asked, IPv6) TCP/UDP connections: (proto, src_ip, src_port, dst_ip, dst_port, inode).

    One sock_diag dump per protocol. Skips listening and owner-less (TIME_WAIT) sockets,
    unconnected UDP sockets, and inbound TCP connections (local port is a listening port).
    """
    conns, listening = [], set()
    try:
        with DiagSocket() as diag:
            families = (socket.AF_INET, socket.AF_INET6) if ipv6 else (socket.AF_INET,)
            for family, proto in [(f, p) for f in families for p in (socket.IPPROTO_TCP, socket.IPPROTO_UDP)]:
                msg = inet_diag_req()
                msg['sdiag_family'] = family
                msg['sdiag_protocol'] = proto
                msg['idiag_states'] = SS_ALL
                for r in diag.nlm_request(msg, SOCK_DIAG_BY_FAMILY, NLM_F_REQUEST | NLM_F_DUMP):
                    if r['header']['type'] != SOCK_DIAG_BY_FAMILY:
                        continue
                    if proto == socket.IPPROTO_TCP and r['idiag_state'] == SS_LISTEN:
                        listening.add(r['idiag_sport'])
                    elif r['idiag_inode'] and r['idiag_dport'] and not is_exempt(
                            r['idiag_src'], r['idiag_sport'], r['idiag_dst'], r['idiag_dport'], r['idiag_uid']):
                        conns.append((proto, r['idiag_src'], r['idiag_sport'],
                                      r['idiag_dst'], r['idiag_dport'], r['idiag_inode']))
    except Exception as e:
        logger.warning(f"sock_diag dump failed, open connections were not re-checked: {e}")
        return []
    return [c for c in conns if not (c[0] == socket.IPPROTO_TCP and c[2] in listening)]


def socket_owners() -> dict[int, str]:
    """Map socket inode -> owning process name, from a single pass over /proc/*/fd."""
    owners = {}
    me = os.getpid()
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            fds = os.listdir(f"/proc/{pid}/fd")
            with open(f"/proc/{pid}/comm") as f:
                name = "fiwu" if int(pid) == me else f.read().strip()
        except OSError:
            continue
        for fd in fds:
            try:
                link = os.readlink(f"/proc/{pid}/fd/{fd}")
            except OSError:
                continue
            if link.startswith("socket:["):
                owners.setdefault(int(link[8:-1]), name)
    return owners


def destroy_connection(proto: int, src_ip: str, src_port: int, dst_ip: str, dst_port: int) -> bool:
    """Close one socket immediately, as `ss -K` does; the app gets ECONNABORTED.

    Needs CONFIG_INET_DIAG_DESTROY (on in Debian/Ubuntu/Fedora kernels). Unlike the
    lookup in _sock_inode, the kernel's UDP destroy takes the tuple as sent (src, dst).
    True if the kernel closed it.
    """
    global _destroy_error_logged
    try:
        with DiagSocket() as diag:
            msg = _diag_req(proto, src_ip, src_port, dst_ip, dst_port)
            reply = list(diag.nlm_request(msg, SOCK_DESTROY, NLM_F_REQUEST | NLM_F_ACK))[0]
        ack = nlmsgerr(reply.data, offset=reply.offset)  # kernel's answer: 0 or -errno
        ack.decode()
        err = ack['error']
    except Exception as e:
        err = e
    if err == 0:
        return True
    if err != -errno.ENOENT and not _destroy_error_logged:  # ENOENT: already closed
        logger.warning(f"Socket destroy failed ({err}); blocked connections stay open until they end")
        _destroy_error_logged = True
    return False

# Unconnected UDP sockets (sendto) have no peer, so list_connections skips them and they
# can't be destroyed per destination. Once a peer replies, conntrack marks that flow
# ESTABLISHED and its datagrams bypass NFQUEUE.
# Deleting the conntrack entry makes the next datagram NEW, so process_packet judges it.

def unconnected_udp_sockets() -> dict[int, tuple[str, int, int]]:
    """Local UDP sockets with no fixed peer: local port -> (bound IP, inode, uid)."""
    socks = {}
    try:
        with DiagSocket() as diag:
            msg = inet_diag_req()
            msg['sdiag_family'] = socket.AF_INET
            msg['sdiag_protocol'] = socket.IPPROTO_UDP
            msg['idiag_states'] = SS_ALL
            for r in diag.nlm_request(msg, SOCK_DIAG_BY_FAMILY, NLM_F_REQUEST | NLM_F_DUMP):
                if (r['header']['type'] == SOCK_DIAG_BY_FAMILY
                        and r['idiag_inode'] and not r['idiag_dport']):
                    socks.setdefault(r['idiag_sport'], (r['idiag_src'], r['idiag_inode'], r['idiag_uid']))
    except Exception as e:
        logger.warning(f"sock_diag dump failed, unconnected UDP flows were not re-checked: {e}")
    return socks


def _conntrack_failed(e: Exception) -> None:
    """Log once: no nf_conntrack_netlink, or a pyroute2 without Conntrack."""
    global _conntrack_error_logged
    if not _conntrack_error_logged:
        logger.warning(f"conntrack access failed; blocked unconnected UDP flows continue "
                       f"until they idle out (30-180 s): {e}")
        _conntrack_error_logged = True


def _conntrack_api():
    """(Conntrack, NFCTAttrTuple) from the distro's pyroute2.

    Not taken from the top-level package: 0.7.2 (Debian 12) doesn't export Conntrack there,
    and 0.6.x (Ubuntu 22.04) keeps it in its pr2modules split package.
    """
    try:
        from pyroute2.conntrack import Conntrack
        from pyroute2.netlink.nfnetlink.nfctsocket import NFCTAttrTuple
    except ImportError:
        from pr2modules.conntrack import Conntrack
        from pr2modules.netlink.nfnetlink.nfctsocket import NFCTAttrTuple
    return Conntrack, NFCTAttrTuple


def udp_flows_from(socks: dict[int, tuple[str, int, int]]) -> list[tuple[str, int, str, int, int]]:
    """Conntrack UDP flows sent by these sockets: (src_ip, src_port, dst_ip, dst_port, inode).

    Source must be an address of this host, so flows forwarded for containers/VMs that
    happen to use the same source port are never touched.
    """
    if not socks:
        return []
    try:
        from pyroute2 import IPRoute
        Conntrack, _ = _conntrack_api()
        with IPRoute() as ipr:
            local = {a.get_attr('IFA_LOCAL') or a.get_attr('IFA_ADDRESS')
                     for a in ipr.get_addr(family=socket.AF_INET)}
        flows = []
        ct = Conntrack()
        try:
            for entry in ct.dump_entries():  # unfiltered: kernel-side tuple filters need 5.8+
                t = entry.tuple_orig
                if t.proto != socket.IPPROTO_UDP or t.saddr not in local:
                    continue
                sock = socks.get(t.sport)
                if (sock and sock[0] in ("0.0.0.0", t.saddr)
                        and not is_exempt(t.saddr, t.sport, t.daddr, t.dport, sock[2])):
                    flows.append((t.saddr, t.sport, t.daddr, t.dport, sock[1]))
        finally:
            ct.close()
        return flows
    except Exception as e:
        _conntrack_failed(e)
        return []


def forget_udp_flow(src_ip: str, src_port: int, dst_ip: str, dst_port: int) -> bool:
    """Delete one UDP conntrack entry, as `conntrack -D` does; the socket stays open.

    True if the kernel deleted it (ENOENT: it already idled out).
    """
    try:
        Conntrack, NFCTAttrTuple = _conntrack_api()
        ct = Conntrack()
        try:
            ct.entry('del', tuple_orig=NFCTAttrTuple(
                saddr=src_ip, daddr=dst_ip, proto=socket.IPPROTO_UDP,
                sport=src_port, dport=dst_port))
        finally:
            ct.close()
        return True
    except Exception as e:
        if getattr(e, 'code', None) != errno.ENOENT:
            _conntrack_failed(e)
        return False


class StateStore:
    """Manages persistent configuration and transient state for the firewall.
    
    Handles flow-to-process lookup, rule caching, and UI interaction locks.
    Thread-safe via internal locking mechanisms.
    """

    def __init__(self, config_path: str, tcp_tracker=None):
        self.config_path = config_path
        self.tcp_tracker = tcp_tracker  # ebpf_tracker.TcpTracker, or None for netlink only
        self._data_lock = threading.Lock()
        self._ui_lock = threading.Lock()
        self._prompt_added = threading.Condition(self._data_lock)

        # Encapsulated state
        self.pending_prompts = {}  # "service:ip" -> waiting popup
        self.one_time_allow = set()
        self.one_time_block = set()
        self.cached_config = {}
        self.last_config_mtime = 0
        self.config_version = 0  # bumped on every reload from disk; lets a watcher spot changes
        self._owner_cache = {}  # (proto, src_ip, src_port, dst_ip, dst_port) -> (name, expires_at)

    # --- Flow Ownership ---
    def get_service_for_flow(self, proto: int, src_ip: str, src_port: int,
                             dst_ip: str, dst_port: int) -> str:
        """Name of the process that sent this outgoing IPv4 TCP/UDP packet, or 'Unknown'.

        A flow can be queued more than once (SYN retransmits while a popup is pending,
        UDP until a reply, ICMP), so results (including misses) are cached per flow for
        OWNER_CACHE_TTL seconds; the kernel is asked at most once per flow per TTL.
        Keyed by the full 5-tuple, so a reused source port can't inherit a stale owner.
        """
        if not src_port:
            return "Unknown"
        key = (proto, src_ip, src_port, dst_ip, dst_port)
        now = time.monotonic()
        with self._data_lock:
            hit = self._owner_cache.get(key)
        if hit and hit[1] > now:
            return hit[0]

        try:
            name = None
            if proto == socket.IPPROTO_TCP and self.tcp_tracker:  # recorded in-kernel at connect()
                name = self.tcp_tracker.lookup(src_ip, src_port, dst_ip, dst_port)
            name = name or lookup_owner(proto, src_ip, src_port, dst_ip, dst_port) or "Unknown"
        except Exception as e:
            logger.error(f"Unexpected error resolving owner of source port {src_port}: {e}")
            name = "Unknown"

        with self._data_lock:
            cache = self._owner_cache
            cache.pop(key, None)  # re-insert at the end: oldest entries stay first
            cache[key] = (name, now + OWNER_CACHE_TTL)
            while len(cache) > OWNER_CACHE_MAX:  # full: drop the oldest, O(1) per packet
                del cache[next(iter(cache))]
        return name

    # --- Config Management ---

    def get_config(self) -> dict:
        """Retrieve current configuration from disk, respecting file modification time.
        
        If the config file has been modified externally, it reloads from disk.
        """
        with self._data_lock:
            try:
                current_mtime = os.path.getmtime(self.config_path)
                
                # Reload only if the file has changed since last read
                if current_mtime != self.last_config_mtime:
                    with open(self.config_path, "r") as f:
                        self.cached_config = json.load(f)
                    self.last_config_mtime = current_mtime
                    self.config_version += 1
            except (OSError, json.JSONDecodeError) as e:
                logger.error(f"Config read error on {self.config_path}: {e}")
                
            return self.cached_config

    def _write_atomic(self, new_config: dict) -> None:
        """Write to a temp file and rename over the config, so readers never see a partial file."""
        target = os.path.realpath(self.config_path)  # replace the file, not a symlink to it
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(target), prefix=".config.", suffix=".tmp")
        try:
            with os.fdopen(fd, "w") as f:
                json.dump(new_config, f, indent=4)
                f.flush()
                os.fsync(f.fileno())
            st = os.stat(target) if os.path.exists(target) else None  # keep mode/owner; mkstemp makes 0600
            os.chmod(tmp, stat.S_IMODE(st.st_mode) if st else 0o664)
            if st and os.geteuid() == 0:  # only root can chown (dev runs as a user)
                os.chown(tmp, st.st_uid, st.st_gid)
            os.replace(tmp, target)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            raise

    def save_config(self, new_config: dict, reaudit: bool = False) -> bool:
        """Save configuration to disk and update cache.
        """
        with self._data_lock:
            try:
                self._write_atomic(new_config)
                self.cached_config = new_config
                self.last_config_mtime = os.path.getmtime(self.config_path)
                if reaudit:  # external change (GNOME prefs): re-check open connections
                    self.config_version += 1
                return True
            except (OSError, TypeError) as e:
                logger.error(f"Failed to save config to disk: {e}")
                return False

    # --- Rule Matching ---
    def match_rule(self, service_name: str, dst_ip: str, config: dict) -> str | None:
        """'ACCEPT' or 'DROP' for this service and destination; None if no rule covers it."""
        # 1. Temporary session rules (Live Memory)
        action = self.check_transient_rule(service_name, dst_ip)
        if action is not None:
            return action

        # 2. Permanent rules (Config JSON)
        service_rule = config.get(service_name)
        if isinstance(service_rule, str):
            return "DROP" if service_rule == "blocked" else "ACCEPT"
        if isinstance(service_rule, dict):
            # Global policy takes precedence over individual IP entries
            if "global" in service_rule:
                return "DROP" if service_rule["global"] == "blocked" else "ACCEPT"
            if dst_ip in service_rule:
                return "DROP" if service_rule[dst_ip] == "blocked" else "ACCEPT"
        return None

    # --- Temporary (One-Time) Decisions ---
    def check_transient_rule(self, service_name: str, dst_ip: str) -> str | None:
        """Check for a one-time allow/block rule in memory.
        
        Returns 'ACCEPT', 'DROP', or None if no transient rule exists.
        """
        with self._data_lock:
            if (service_name, dst_ip) in self.one_time_block:
                return "DROP"
            if (service_name, dst_ip) in self.one_time_allow:
                return "ACCEPT"
            return None

    def add_transient_rule(self, service_name: str, dst_ip: str, allow: bool) -> None:
        """Add a temporary rule to memory.
        
        These rules expire when the process dies or is cleaned up.
        """
        with self._data_lock:
            target_set = self.one_time_allow if allow else self.one_time_block
            target_set.add((service_name, dst_ip))

    def clean_dead_processes(self) -> None:
        """Remove transient rules for processes that no longer exist on the system."""
        try:
            # Get current running process names natively via /proc
            running_names = set()
            for pid_dir in os.listdir('/proc'):
                if pid_dir.isdigit():
                    try:
                        with open(f"/proc/{pid_dir}/comm", "r") as f:
                            running_names.add(f.read().strip())
                    except OSError:
                        continue
                    
            with self._data_lock:
                # Identify entries where the process name is no longer active
                dead_allows = {item for item in self.one_time_allow if item[0] not in running_names}
                dead_blocks = {item for item in self.one_time_block if item[0] not in running_names}

                for item in dead_allows:
                    self.one_time_allow.remove(item)
                    logger.debug(f"Memory cleanup: removed temporary allow for {item[0]} ({item[1]})")

                for item in dead_blocks:
                    self.one_time_block.remove(item)
                    logger.debug(f"Memory cleanup: removed temporary block for {item[0]} ({item[1]})")
        except Exception as e:
            logger.error(f"Unexpected error during process cleanup: {e}")
            
    # --- UI & Async Queue Locks ---
    def claim_prompt(self, service_name: str, dst_ip: str, port: int | None,
                     src_port: int | None = None, open_conn: bool = False) -> None:
        """Queue a popup, one per service:destination. A new connection moves it to the front."""
        now = time.monotonic()
        with self._prompt_added:
            prompt = self.pending_prompts.setdefault(f"{service_name}:{dst_ip}", SimpleNamespace(
                args=(service_name, dst_ip, port), asked=0.0, seen=0.0, src_ports=set()))
            prompt.seen = max(prompt.seen, math.inf if open_conn else now)  # open: no new packets, never expires
            if not open_conn and src_port not in prompt.src_ports:  # same source port = retransmit
                prompt.src_ports.add(src_port)
                prompt.asked = now
            self._prompt_added.notify()

    def next_prompt(self) -> tuple[str, str, int | None]:
        """Wait for a popup to show, newest request first. It stays pending until release_prompt."""
        with self._prompt_added:
            while True:
                for key, prompt in list(self.pending_prompts.items()):
                    if time.monotonic() - prompt.seen > PROMPT_TTL:
                        del self.pending_prompts[key]
                        logger.info(f"[?] EXPIRED : {key} stopped trying before its popup was shown")
                if self.pending_prompts:
                    return max(self.pending_prompts.values(), key=lambda p: p.asked).args
                self._prompt_added.wait()

    def release_prompt(self, prompt_key: str) -> None:
        """Remove a prompt key from the pending set."""
        with self._data_lock:
            self.pending_prompts.pop(prompt_key, None)

    @property
    def ui_lock(self) -> threading.Lock:
        """Return the lock used for UI thread serialization."""
        return self._ui_lock