// SPDX-License-Identifier: GPL-2.0
// Malachite OS Native eBPF/XDP Fast-Path Ingress Program (Linux 6.12+)
// Unwraps 802.1Q / QinQ VLAN headers, drops blocked IPv4s in the NIC RX ring
// before sk_buff allocation, and updates lockless per-CPU counters.

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

struct vlan_hdr {
    __be16 h_vlan_TCI;
    __be16 h_vlan_encapsulated_proto;
};

struct xdp_cpu_stats {
    __u64 rx_packets;
    __u64 rx_bytes;
    __u64 passed_packets;
    __u64 dropped_blocklist;
    __u64 vlan201_packets;
    __u64 syn_packets;
};

struct block_val {
    __u64 expires_ns; // 0 = permanent until removed
    __u64 drop_count;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, __u32); // IPv4 network byte order
    __type(value, struct block_val);
} blocked_ipv4 SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct xdp_cpu_stats);
} xdp_stats SEC(".maps");

SEC("xdp")
int malachite_xdp_prog(struct xdp_md *ctx)
{
    void *data     = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    __u32 zero = 0;
    struct xdp_cpu_stats *st = bpf_map_lookup_elem(&xdp_stats, &zero);
    if (st) {
        st->rx_packets += 1;
        st->rx_bytes += (__u64)(data_end - data);
    }

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) {
        if (st) st->passed_packets += 1;
        return XDP_PASS;
    }

    __u16 h_proto = eth->h_proto;
    void *nh = (void *)(eth + 1);

    // Unwrap up to 2 VLAN tags (802.1Q / QinQ) before parsing the inner IPv4 header
    #pragma unroll
    for (int i = 0; i < 2; i++) {
        if (h_proto == bpf_htons(ETH_P_8021Q) || h_proto == bpf_htons(ETH_P_8021AD)) {
            struct vlan_hdr *vh = nh;
            if ((void *)(vh + 1) > data_end) {
                if (st) st->passed_packets += 1;
                return XDP_PASS;
            }
            __u16 vid = bpf_ntohs(vh->h_vlan_TCI) & 0x0FFF;
            if (vid == 201 && st) {
                st->vlan201_packets += 1;
            }
            h_proto = vh->h_vlan_encapsulated_proto;
            nh = (void *)(vh + 1);
        }
    }

    if (h_proto != bpf_htons(ETH_P_IP)) {
        if (st) st->passed_packets += 1;
        return XDP_PASS;
    }

    struct iphdr *iph = nh;
    if ((void *)(iph + 1) > data_end) {
        if (st) st->passed_packets += 1;
        return XDP_PASS;
    }

    __u32 src_ip = iph->saddr;
    struct block_val *bv = bpf_map_lookup_elem(&blocked_ipv4, &src_ip);
    if (bv) {
        __u64 now = bpf_ktime_get_ns();
        if (bv->expires_ns == 0 || now < bv->expires_ns) {
            __sync_fetch_and_add(&bv->drop_count, 1);
            if (st) st->dropped_blocklist += 1;
            return XDP_DROP;
        }
    }

    __u32 dst_ip = iph->daddr;
    bv = bpf_map_lookup_elem(&blocked_ipv4, &dst_ip);
    if (bv) {
        __u64 now = bpf_ktime_get_ns();
        if (bv->expires_ns == 0 || now < bv->expires_ns) {
            __sync_fetch_and_add(&bv->drop_count, 1);
            if (st) st->dropped_blocklist += 1;
            return XDP_DROP;
        }
    }

    if (st) st->passed_packets += 1;
    return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
