#include <linux/in.h>
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#ifndef AF_INET
#define AF_INET 2
#endif

#define MAX_BACKENDS 16

struct lb_config {
    __be32 vip;
    __u16  port;
    __u16  pad;
};

struct backend_entry {
    __be32 ip;
    __u32  weight;
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct lb_config);
} lb_cfg_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, MAX_BACKENDS);
    __type(key, __u32);
    __type(value, struct backend_entry);
} backends_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} backend_count_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, MAX_BACKENDS);
    __type(key, __u32);
    __type(value, __u64);
} pkt_stats_map SEC(".maps");

static __always_inline __u16 csum_fold_u32(__u32 csum) {
    csum = (csum & 0xffff) + (csum >> 16);
    csum = (csum & 0xffff) + (csum >> 16);
    return (__u16)~csum;
}

static __always_inline void csum_replace_u32(__sum16 *csum, __be32 old_val, __be32 new_val) {
    __u32 sum = (~bpf_ntohs(*csum)) & 0xffff;
    sum += (~bpf_ntohs(old_val)) & 0xffff;
    sum += (~bpf_ntohs((__be32)(bpf_ntohl(old_val) >> 16))) & 0xffff;
    sum += bpf_ntohs(new_val) & 0xffff;
    sum += bpf_ntohs((__be32)(bpf_ntohl(new_val) >> 16)) & 0xffff;
    *csum = bpf_htons(csum_fold_u32(sum));
}

static __always_inline void csum_replace_u16(__sum16 *csum, __u16 old_val, __u16 new_val) {
    __u32 sum = (~bpf_ntohs(*csum)) & 0xffff;
    sum += (~old_val) & 0xffff;
    sum += new_val;
    *csum = bpf_htons(csum_fold_u32(sum));
}

SEC("xdp")
int xdp_l4_dnat(struct xdp_md *ctx) {
    void *data_end = (void *)(long)ctx->data_end;
    void *data     = (void *)(long)ctx->data;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_DROP;
    if (bpf_ntohs(eth->h_proto) != ETH_P_IP)
        return XDP_PASS;

    struct iphdr *iph = (void *)(eth + 1);
    if ((void *)(iph + 1) > data_end)
        return XDP_DROP;

    __u32 ihl_bytes = (__u32)iph->ihl * 4;
    if (ihl_bytes < sizeof(*iph) || (void *)iph + ihl_bytes > data_end)
        return XDP_DROP;

    __u32 zero = 0;
    struct lb_config *cfg = bpf_map_lookup_elem(&lb_cfg_map, &zero);
    __u32 *be_count = bpf_map_lookup_elem(&backend_count_map, &zero);
    if (!cfg || !be_count || *be_count == 0)
        return XDP_PASS;

    __u32 count = *be_count;
    if (count > MAX_BACKENDS)
        count = MAX_BACKENDS;

    if (iph->daddr != cfg->vip || iph->ttl <= 1)
        return XDP_PASS;

    __u16 sport = 0, dport = 0;
    __sum16 *l4_csum = 0;

    if (iph->protocol == IPPROTO_TCP) {
        struct tcphdr *tcph = (void *)iph + ihl_bytes;
        if ((void *)(tcph + 1) > data_end)
            return XDP_DROP;
        sport = bpf_ntohs(tcph->source);
        dport = bpf_ntohs(tcph->dest);
        l4_csum = &tcph->check;
    } else if (iph->protocol == IPPROTO_UDP) {
        struct udphdr *udph = (void *)iph + ihl_bytes;
        if ((void *)(udph + 1) > data_end)
            return XDP_DROP;
        sport = bpf_ntohs(udph->source);
        dport = bpf_ntohs(udph->dest);
        l4_csum = &udph->check;
    } else {
        return XDP_PASS;
    }

    if (dport != cfg->port)
        return XDP_PASS;

    __u32 idx = (iph->saddr ^ (__u32)sport ^ (__u32)dport) % count;
    struct backend_entry *be = bpf_map_lookup_elem(&backends_map, &idx);
    if (!be || be->ip == 0)
        return XDP_PASS;

    __be32 old_dst = iph->daddr;
    __be32 new_dst = be->ip;
    __u8 old_ttl = iph->ttl;
    __u8 new_ttl = old_ttl - 1;

    iph->ttl = new_ttl;
    iph->daddr = new_dst;

    csum_replace_u16(&iph->check, bpf_htons((__u16)old_ttl << 8), bpf_htons((__u16)new_ttl << 8));
    csum_replace_u32(&iph->check, old_dst, new_dst);
    if (l4_csum && !(iph->protocol == IPPROTO_UDP && *l4_csum == 0))
        csum_replace_u32(l4_csum, old_dst, new_dst);

    struct bpf_fib_lookup fib = {};
    fib.family = AF_INET;
    fib.tos = iph->tos;
    fib.l4_protocol = iph->protocol;
    fib.sport = bpf_htons(sport);
    fib.dport = bpf_htons(dport);
    fib.tot_len = bpf_ntohs(iph->tot_len);
    fib.ipv4_src = iph->saddr;
    fib.ipv4_dst = new_dst;
    fib.ifindex = ctx->ingress_ifindex;

    if (bpf_fib_lookup(ctx, &fib, sizeof(fib), 0) != BPF_FIB_LKUP_RET_SUCCESS)
        return XDP_PASS;

    __builtin_memcpy(eth->h_source, fib.smac, ETH_ALEN);
    __builtin_memcpy(eth->h_dest, fib.dmac, ETH_ALEN);

    __u64 *pkts = bpf_map_lookup_elem(&pkt_stats_map, &idx);
    if (pkts)
        *pkts += 1;

    return bpf_redirect(fib.ifindex, 0);
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";
