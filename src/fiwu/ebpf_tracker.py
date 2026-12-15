"""eBPF owner lookup for new TCP connections (CO-RE object, loaded with libbpf through ctypes).

ebpf/fiwu_tracker.bpf.c, compiled once at package build, records inside the kernel which
process opened each TCP connection, before its first packet is sent. Fiwu then names the
owner of a new connection with one table lookup instead of a netlink query + a /proc scan.

Falls back in case of missing libbpf, the compiled object, kernel BTF, root, fentry support),
load() returns the reason and Fiwu keeps using netlink. UDP always uses netlink.
"""
import ctypes
import errno
import os
import resource
import socket
import struct
from pathlib import Path

OBJECT_NAME = "fiwu_tracker.bpf.o"
OBJECT_PATHS = [
    Path(__file__).parent / "ebpf" / OBJECT_NAME,  # source checkout, if compiled by hand
    Path("/usr/lib/fiwu") / OBJECT_NAME,           # installed by the .deb / .rpm
]
KERNEL_BTF = Path("/sys/kernel/btf/vmlinux")       # the kernel's type info, needed by CO-RE
LIBBPF_NAMES = ["libbpf.so.1", "libbpf.so.0"]      # 1.x, and 0.x (Ubuntu 22.04)

# Must match struct flow / struct owner in fiwu_tracker.bpf.c
KEY = struct.Struct("=4s4sHH")  # saddr, daddr (network byte order), sport, dport (host order)
PID = struct.Struct("=I")
VALUE_SIZE = PID.size + 16      # u32 pid + char comm[16]

ENOTSUPP = 524  # kernel-internal errno, returned when this CPU/kernel has no fentry support


class TcpTracker:
    """A loaded and attached tracker. Keep it referenced for the daemon's lifetime;
    the kernel detaches it automatically when the process exits, crash included."""

    def __init__(self, lib, obj, link, map_fd: int):
        self._lib, self._obj, self._link, self._map_fd = lib, obj, link, map_fd
        self._own_pid = os.getpid()

    def lookup(self, src_ip: str, src_port: int, dst_ip: str, dst_port: int) -> str | None:
        """Name of the process that opened this TCP connection, or None if not recorded
        (opened before Fiwu started, IPv6, or evicted from the table)."""
        key = KEY.pack(socket.inet_aton(src_ip), socket.inet_aton(dst_ip), src_port, dst_port)
        value = ctypes.create_string_buffer(VALUE_SIZE)
        if self._lib.bpf_map_lookup_elem(self._map_fd, key, value) != 0:
            return None
        if PID.unpack_from(value.raw)[0] == self._own_pid:
            return "fiwu"  # same name the netlink path gives Fiwu's own connections
        return value.raw[PID.size:].split(b"\0", 1)[0].decode(errors="replace") or None


def _open_libbpf():
    for name in LIBBPF_NAMES:
        try:
            lib = ctypes.CDLL(name, use_errno=True)
        except OSError:
            continue
        ptr, c_int, c_char_p = ctypes.c_void_p, ctypes.c_int, ctypes.c_char_p
        # (name, argument types, return type); all exist in libbpf 0.5 and 1.x
        for fn, args, ret in [
            ("bpf_object__open_file", [c_char_p, ptr], ptr),
            ("bpf_object__load", [ptr], c_int),
            ("bpf_object__close", [ptr], None),
            ("bpf_object__find_program_by_name", [ptr, c_char_p], ptr),
            ("bpf_object__find_map_fd_by_name", [ptr, c_char_p], c_int),
            ("bpf_program__attach", [ptr], ptr),
            ("bpf_map_lookup_elem", [c_int, ptr, ptr], c_int),
            ("libbpf_get_error", [ptr], ctypes.c_long),  # error of a returned pointer, 0.x and 1.x
            ("libbpf_set_print", [ptr], ptr),
        ]:
            f = getattr(lib, fn)
            f.argtypes, f.restype = args, ret
        return lib
    return None


def _reason(step: str, err: int) -> str:
    if err in (errno.EPERM, errno.EACCES):
        return "not permitted (needs root; can also be blocked by kernel lockdown)"
    if step == "load" and err == errno.ESRCH:
        return "the installed libbpf is too old to read this kernel's type info (kernel 6.0+ needs libbpf 1.x)"
    if err in (ENOTSUPP, errno.EOPNOTSUPP):
        return "this kernel can't attach to tcp_connect (no fentry support)"
    return f"{step} failed: {os.strerror(err)}"


def load(quiet: bool = False) -> tuple[TcpTracker | None, str | None]:
    """Load and attach the tracker. Returns (tracker, None), or (None, reason in plain words).
    quiet: hide libbpf's own messages (install-time check)."""
    lib = _open_libbpf()
    if lib is None:
        return None, "libbpf is not installed"
    obj_path = next((p for p in OBJECT_PATHS if p.is_file()), None)
    if obj_path is None:
        return None, "this Fiwu package was built without eBPF support"
    if not KERNEL_BTF.exists():
        return None, f"the kernel has no BTF type information ({KERNEL_BTF} missing)"
    if os.geteuid() != 0:
        return None, "not running as root"
    if quiet:
        lib.libbpf_set_print(None)
    try:  # kernels before 5.11 count eBPF memory against this limit (libbpf 0.x doesn't raise it)
        resource.setrlimit(resource.RLIMIT_MEMLOCK, (resource.RLIM_INFINITY, resource.RLIM_INFINITY))
    except (ValueError, OSError):
        pass

    obj = lib.bpf_object__open_file(str(obj_path).encode(), None)
    err = -lib.libbpf_get_error(obj)
    if err:
        return None, _reason("open", err)
    err = -lib.bpf_object__load(obj)
    if err:
        lib.bpf_object__close(obj)
        return None, _reason("load", err)
    prog = lib.bpf_object__find_program_by_name(obj, b"on_tcp_connect")
    map_fd = lib.bpf_object__find_map_fd_by_name(obj, b"tcp_owners")
    if not prog or map_fd < 0:
        lib.bpf_object__close(obj)
        return None, f"{obj_path} doesn't match this Fiwu version"
    link = lib.bpf_program__attach(prog)
    err = -lib.libbpf_get_error(link)
    if err:
        lib.bpf_object__close(obj)
        return None, _reason("attach", err)
    return TcpTracker(lib, obj, link, map_fd), None


def describe(tracker: TcpTracker | None, reason: str | None) -> str:
    if tracker:
        return "Fiwu is using: eBPF for TCP, netlink for UDP and fallback"
    return f"Fiwu is using: netlink (eBPF unavailable: {reason})"


if __name__ == "__main__":
    print(describe(*load(quiet=True)))
