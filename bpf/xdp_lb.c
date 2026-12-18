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

#define LB_VIP        bpf_htonl(0x0a0a0002) /* 10.10.0.2 */
#define BE1_IP        bpf_htonl(0x0a0a0102) /* 10.10.1.2 */
#define BE2_IP        bpf_htonl(0x0a0a0202) /* 10.10.2.2 */
#define TARGET_PORT   8080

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
    if ((void *)(eth + 1) > data_end) {
        return XDP_DROP;
    }
    if (bpf_ntohs(eth->h_proto) != ETH_P_IP) {
        return XDP_PASS;
    }

    struct iphdr *iph = (void *)(eth + 1);
    if ((void *)(iph + 1) > data_end) {
        return XDP_DROP;
    }

    __u32 ihl_bytes = (__u32)iph->ihl * 4;
    if (ihl_bytes < sizeof(*iph)) {
        return XDP_DROP;
    }
    if ((void *)iph + ihl_bytes > data_end) {
        return XDP_DROP;
    }

    if (iph->daddr != LB_VIP || iph->ttl <= 1) {
        return XDP_PASS;
    }

    __u16 sport = 0;
    __u16 dport = 0;
    __sum16 *l4_csum = 0;

    if (iph->protocol == IPPROTO_TCP) {
        struct tcphdr *tcph = (void *)iph + ihl_bytes;
        if ((void *)(tcph + 1) > data_end) {
            return XDP_DROP;
        }
        sport = bpf_ntohs(tcph->source);
        dport = bpf_ntohs(tcph->dest);
        l4_csum = &tcph->check;
    } else if (iph->protocol == IPPROTO_UDP) {
        struct udphdr *udph = (void *)iph + ihl_bytes;
        if ((void *)(udph + 1) > data_end) {
            return XDP_DROP;
        }
        sport = bpf_ntohs(udph->source);
        dport = bpf_ntohs(udph->dest);
        l4_csum = &udph->check;
    } else {
        return XDP_PASS;
    }

    if (dport != TARGET_PORT) {
        return XDP_PASS;
    }

    __u32 hash = iph->saddr ^ (__u32)sport ^ (__u32)dport;
    __be32 new_dst = (hash & 1) ? BE2_IP : BE1_IP;
    __be32 old_dst = iph->daddr;
    __u8 old_ttl = iph->ttl;
    __u8 new_ttl = old_ttl - 1;

    iph->ttl = new_ttl;
    iph->daddr = new_dst;

    /* Incremental IPv4 checksum updates for TTL (byte) and daddr (32-bit) */
    csum_replace_u16(&iph->check, bpf_htons((__u16)old_ttl << 8), bpf_htons((__u16)new_ttl << 8));
    csum_replace_u32(&iph->check, old_dst, new_dst);

    /* Incremental L4 pseudo-header checksum update for DNAT */
    if (l4_csum && !(iph->protocol == IPPROTO_UDP && *l4_csum == 0)) {
        csum_replace_u32(l4_csum, old_dst, new_dst);
    }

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

    int rc = bpf_fib_lookup(ctx, &fib, sizeof(fib), 0);
    if (rc != BPF_FIB_LKUP_RET_SUCCESS) {
        return XDP_PASS;
    }

    __builtin_memcpy(eth->h_source, fib.smac, ETH_ALEN);
    __builtin_memcpy(eth->h_dest, fib.dmac, ETH_ALEN);

    return bpf_redirect(fib.ifindex, 0);
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";
