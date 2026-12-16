// SPDX-License-Identifier: Apache-2.0
// Malachite OS XDP Userspace Controller (attach / detach / stats / block / unblock)
// Uses libbpf (BSD-2-Clause OR LGPL-2.1) to load & attach malachite_xdp.o in
// native xdpdrv mode (falling back to xdpgeneric), pins maps under
// /sys/fs/bpf/malachite/, and outputs JSON for malachited.

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_link.h>
#include <net/if.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#define PIN_DIR       "/sys/fs/bpf/malachite"
#define PIN_PROG      PIN_DIR "/xdp_prog"
#define PIN_BLOCKLIST PIN_DIR "/blocked_ipv4"
#define PIN_STATS     PIN_DIR "/xdp_stats"

struct xdp_cpu_stats {
    uint64_t rx_packets;
    uint64_t rx_bytes;
    uint64_t passed_packets;
    uint64_t dropped_blocklist;
    uint64_t vlan201_packets;
    uint64_t syn_packets;
};

struct block_val {
    uint64_t expires_ns;
    uint64_t drop_count;
};

static uint64_t mono_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int cmd_attach(const char *ifname, const char *obj_path) {
    unsigned int ifindex = if_nametoindex(ifname);
    if (!ifindex) {
        fprintf(stderr, "interface '%s' not found\n", ifname);
        return 1;
    }

    mkdir(PIN_DIR, 0700);
    unlink(PIN_PROG);
    unlink(PIN_BLOCKLIST);
    unlink(PIN_STATS);

    // Detach any stale XDP prog first
    bpf_xdp_detach(ifindex, XDP_FLAGS_DRV_MODE, NULL);
    bpf_xdp_detach(ifindex, XDP_FLAGS_SKB_MODE, NULL);

    struct bpf_object *obj = bpf_object__open_file(obj_path, NULL);
    if (!obj) {
        fprintf(stderr, "failed to open BPF object: %s\n", obj_path);
        return 1;
    }
    if (bpf_object__load(obj) != 0) {
        fprintf(stderr, "failed to load BPF object into kernel\n");
        bpf_object__close(obj);
        return 1;
    }

    struct bpf_program *prog = bpf_object__find_program_by_name(obj, "malachite_xdp_prog");
    if (!prog) {
        fprintf(stderr, "malachite_xdp_prog not found in object\n");
        bpf_object__close(obj);
        return 1;
    }
    int prog_fd = bpf_program__fd(prog);

    const char *mode = "xdpdrv";
    int err = bpf_xdp_attach(ifindex, prog_fd, XDP_FLAGS_DRV_MODE | XDP_FLAGS_UPDATE_IF_NOEXIST, NULL);
    if (err) {
        mode = "xdpgeneric";
        err = bpf_xdp_attach(ifindex, prog_fd, XDP_FLAGS_SKB_MODE | XDP_FLAGS_UPDATE_IF_NOEXIST, NULL);
    }
    if (err) {
        fprintf(stderr, "failed to attach XDP to %s: %s\n", ifname, strerror(-err));
        bpf_object__close(obj);
        return 1;
    }

    bpf_program__pin(prog, PIN_PROG);
    struct bpf_map *m_blk = bpf_object__find_map_by_name(obj, "blocked_ipv4");
    struct bpf_map *m_st  = bpf_object__find_map_by_name(obj, "xdp_stats");
    if (m_blk) bpf_map__pin(m_blk, PIN_BLOCKLIST);
    if (m_st)  bpf_map__pin(m_st, PIN_STATS);

    printf("{\"ok\":true,\"interface\":\"%s\",\"mode\":\"%s\",\"pinned\":\"%s\"}\n", ifname, mode, PIN_DIR);
    bpf_object__close(obj);
    return 0;
}

static int cmd_detach(const char *ifname) {
    unsigned int ifindex = if_nametoindex(ifname);
    if (ifindex) {
        bpf_xdp_detach(ifindex, XDP_FLAGS_DRV_MODE, NULL);
        bpf_xdp_detach(ifindex, XDP_FLAGS_SKB_MODE, NULL);
    }
    unlink(PIN_PROG);
    unlink(PIN_BLOCKLIST);
    unlink(PIN_STATS);
    printf("{\"ok\":true,\"detached\":\"%s\"}\n", ifname);
    return 0;
}

static int cmd_stats(void) {
    int fd = bpf_obj_get(PIN_STATS);
    if (fd < 0) {
        printf("{\"active\":false}\n");
        return 0;
    }
    int ncpus = libbpf_num_possible_cpus();
    if (ncpus <= 0) ncpus = 16;
    struct xdp_cpu_stats *vals = calloc((size_t)ncpus, sizeof(*vals));
    if (!vals) { close(fd); return 1; }

    uint32_t zero = 0;
    if (bpf_map_lookup_elem(fd, &zero, vals) != 0) {
        free(vals);
        close(fd);
        printf("{\"active\":false}\n");
        return 0;
    }

    struct xdp_cpu_stats tot = {0};
    for (int i = 0; i < ncpus; i++) {
        tot.rx_packets        += vals[i].rx_packets;
        tot.rx_bytes          += vals[i].rx_bytes;
        tot.passed_packets    += vals[i].passed_packets;
        tot.dropped_blocklist += vals[i].dropped_blocklist;
        tot.vlan201_packets   += vals[i].vlan201_packets;
    }
    free(vals);
    close(fd);

    // Count active entries in blocked_ipv4
    uint64_t blocked_entries = 0;
    int bfd = bpf_obj_get(PIN_BLOCKLIST);
    if (bfd >= 0) {
        uint32_t k = 0, next_k = 0;
        int has_prev = 0;
        while (bpf_map_get_next_key(bfd, has_prev ? &k : NULL, &next_k) == 0) {
            blocked_entries++;
            k = next_k;
            has_prev = 1;
        }
        close(bfd);
    }

    printf("{\"active\":true,\"rx_packets\":%llu,\"rx_bytes\":%llu,\"passed_packets\":%llu,\"dropped_blocklist\":%llu,\"vlan201_packets\":%llu,\"blocked_ips\":%llu}\n",
           (unsigned long long)tot.rx_packets,
           (unsigned long long)tot.rx_bytes,
           (unsigned long long)tot.passed_packets,
           (unsigned long long)tot.dropped_blocklist,
           (unsigned long long)tot.vlan201_packets,
           (unsigned long long)blocked_entries);
    return 0;
}

static int cmd_block(const char *ip_str, uint64_t ttl_secs) {
    struct in_addr addr;
    if (inet_pton(AF_INET, ip_str, &addr) != 1) {
        fprintf(stderr, "invalid IPv4: %s\n", ip_str);
        return 1;
    }
    int fd = bpf_obj_get(PIN_BLOCKLIST);
    if (fd < 0) {
        fprintf(stderr, "XDP blocklist map not pinned at %s\n", PIN_BLOCKLIST);
        return 1;
    }
    uint32_t key = addr.s_addr;
    /* L2: clamp TTL to 10 years so ttl_secs * 1e9 cannot overflow uint64_t. */
    if (ttl_secs > 315360000ULL) {
        ttl_secs = 315360000ULL;
    }
    struct block_val val = {
        .expires_ns = ttl_secs ? (mono_ns() + ttl_secs * 1000000000ULL) : 0,
        .drop_count = 0,
    };
    int rc = bpf_map_update_elem(fd, &key, &val, BPF_ANY);
    close(fd);
    if (rc != 0) {
        fprintf(stderr, "bpf_map_update_elem failed: %s\n", strerror(errno));
        return 1;
    }
    printf("{\"ok\":true,\"blocked\":\"%s\",\"ttl_secs\":%llu}\n", ip_str, (unsigned long long)ttl_secs);
    return 0;
}

static int cmd_unblock(const char *ip_str) {
    struct in_addr addr;
    if (inet_pton(AF_INET, ip_str, &addr) != 1) return 1;
    int fd = bpf_obj_get(PIN_BLOCKLIST);
    if (fd < 0) return 1;
    uint32_t key = addr.s_addr;
    bpf_map_delete_elem(fd, &key);
    close(fd);
    printf("{\"ok\":true,\"unblocked\":\"%s\"}\n", ip_str);
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s attach <if> <obj> | detach <if> | stats | block <ip> [ttl] | unblock <ip>\n", argv[0]);
        return 1;
    }
    if (strcmp(argv[1], "attach") == 0 && argc >= 4) return cmd_attach(argv[2], argv[3]);
    if (strcmp(argv[1], "detach") == 0 && argc >= 3) return cmd_detach(argv[2]);
    if (strcmp(argv[1], "stats") == 0) return cmd_stats();
    if (strcmp(argv[1], "block") == 0 && argc >= 3) {
        uint64_t ttl = argc >= 4 ? strtoull(argv[3], NULL, 10) : 900;
        return cmd_block(argv[2], ttl);
    }
    if (strcmp(argv[1], "unblock") == 0 && argc >= 3) return cmd_unblock(argv[2]);
    return 1;
}
