// SPDX-License-Identifier: AGPL-3.0-only
// =============================================================================
// AEGIS KERNEL GUARD — PROGRAMMES eBPF CO-RE (Phase P2 / Verrou n°6C)
// 1. tracepoint/sched/sched_process_exec : détection temps réel (< 1 ms)
// 2. xdp : filtrage L3/L4 XDP_DROP sur paquets IPv4 TCP malformés avant sk_buff
// =============================================================================

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define TASK_COMM_LEN 16

struct aegis_exec_event {
    __u32 pid;
    __u32 ppid;
    __u32 uid;
    char comm[TASK_COMM_LEN];
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} aegis_exec_events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 4);
    __type(key, __u32);
    __type(value, __u64);
} aegis_xdp_drop_stats SEC(".maps");

static __always_inline void inc_drop_counter(__u32 key) {
    __u64 *val = bpf_map_lookup_elem(&aegis_xdp_drop_stats, &key);
    if (val) {
        __sync_fetch_and_add(val, 1);
    }
}

// -----------------------------------------------------------------------------
// 1. TRACEPOINT sched_process_exec (confinement Anti-Shell Spawn < 1 ms)
// -----------------------------------------------------------------------------
SEC("tracepoint/sched/sched_process_exec")
int aegis_trace_exec(void *ctx) {
    struct aegis_exec_event *ev = bpf_ringbuf_reserve(&aegis_exec_events, sizeof(*ev), 0);
    if (!ev) {
        return 0;
    }

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    ev->pid = (__u32)(pid_tgid >> 32);
    ev->ppid = 0; // Enrichi côté userspace ou via CO-RE task_struct->real_parent->tgid
    ev->uid = (__u32)bpf_get_current_uid_gid();
    bpf_get_current_comm(&ev->comm, sizeof(ev->comm));

    bpf_ringbuf_submit(ev, 0);
    return 0;
}

// -----------------------------------------------------------------------------
// 2. XDP_DROP — Filtrage L3/L4 IPv4 TCP malformés (SYN+FIN, SYN+RST, NULL, XMAS)
// -----------------------------------------------------------------------------
SEC("xdp")
int aegis_xdp_syn_guard(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) {
        return XDP_PASS;
    }
    if (eth->h_proto != bpf_htons(ETH_P_IP)) {
        return XDP_PASS;
    }

    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end) {
        inc_drop_counter(0);
        return XDP_DROP;
    }
    if (ip->ihl < 5) {
        inc_drop_counter(0);
        return XDP_DROP;
    }
    if (ip->protocol != IPPROTO_TCP) {
        return XDP_PASS;
    }

    struct tcphdr *tcp = (void *)ip + (ip->ihl * 4);
    if ((void *)(tcp + 1) > data_end) {
        inc_drop_counter(1);
        return XDP_DROP;
    }

    // Combinaisons de flags TCP illégales : SYN+FIN, SYN+RST, NULL scan, XMAS scan
    if (tcp->syn && tcp->fin) {
        inc_drop_counter(1);
        return XDP_DROP;
    }
    if (tcp->syn && tcp->rst) {
        inc_drop_counter(1);
        return XDP_DROP;
    }
    if (!tcp->fin && !tcp->syn && !tcp->rst && !tcp->psh && !tcp->ack && !tcp->urg) {
        inc_drop_counter(2);
        return XDP_DROP;
    }
    if (tcp->fin && tcp->psh && tcp->urg) {
        inc_drop_counter(3);
        return XDP_DROP;
    }

    return XDP_PASS;
}

char LICENSE[] SEC("license") = "GPL";
