// Fiwu TCP owner tracker (eBPF, CO-RE).
// Runs inside the kernel at tcp_connect(): after the source port is chosen and before the
// SYN is sent, so the entry exists before the first packet reaches Fiwu's NFQUEUE.

// Records  {src ip, dst ip, src port, dst port} -> {pid, process name}  in tcp_owners,
// which fiwu/ebpf_tracker.py reads with one lookup per new connection.

// Compiled once at package build:  clang -O2 -g -target bpf -c fiwu_tracker.bpf.c
// CO-RE: the structs below list only the fields we read. preserve_access_index makes libbpf
// find each field by name in the running kernel's BTF (/sys/kernel/btf/vmlinux) and fix the
// offsets at load time, so one object works on every kernel without kernel headers.

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>

#define TASK_COMM_LEN 16

struct sock_common {
    __be32 skc_daddr;
    __be32 skc_rcv_saddr;
    __be16 skc_dport;
    __u16 skc_num;
} __attribute__((preserve_access_index));

struct sock {
    struct sock_common __sk_common;
} __attribute__((preserve_access_index));

struct task_struct {
    struct task_struct *group_leader;
    char comm[TASK_COMM_LEN];
} __attribute__((preserve_access_index));

// Map key: one exact connection. Addresses in network byte order (as in the packet),
// ports in host byte order. 12 bytes, no padding; must match KEY in ebpf_tracker.py.
struct flow {
    __u32 saddr;
    __u32 daddr;
    __u16 sport;
    __u16 dport;
};

// Map value: 20 bytes; must match VALUE in ebpf_tracker.py.
struct owner {
    __u32 pid;                  // process id (thread group id)
    char comm[TASK_COMM_LEN];   // process name, as in /proc/<pid>/comm
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);   // full table: least recently used entry is evicted
    __uint(max_entries, 16384);
    __type(key, struct flow);
    __type(value, struct owner);
} tcp_owners SEC(".maps");

SEC("fentry/tcp_connect")
int BPF_PROG(on_tcp_connect, struct sock *sk)
{
    struct flow key = {
        .saddr = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr),
        .daddr = BPF_CORE_READ(sk, __sk_common.skc_daddr),
        .sport = BPF_CORE_READ(sk, __sk_common.skc_num),
        .dport = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport)),
    };
    if (!key.daddr)   // IPv6 connection: not handled yet, Fiwu falls back to netlink
        return 0;

    // Name of the process, not of the calling thread (a thread can be "Socket Thread"
    // instead of "firefox"); rules are keyed by process name.
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct task_struct *leader = BPF_CORE_READ(task, group_leader);
    struct owner value = { .pid = bpf_get_current_pid_tgid() >> 32 };
    bpf_core_read_str(&value.comm, sizeof(value.comm), &leader->comm);

    bpf_map_update_elem(&tcp_owners, &key, &value, BPF_ANY);
    return 0;
}

// The kernel allows the helpers used here only to GPL-compatible programs.
char LICENSE[] SEC("license") = "Dual BSD/GPL";
