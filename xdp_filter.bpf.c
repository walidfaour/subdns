#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <bpf/bpf_helpers.h>

struct dns_flow {
    __u32 resolver_ip;
    __u16 resolver_port;
    __u16 pad;
};

struct {
    __uint(type, BPF_MAP_TYPE_XSKMAP);
    __uint(max_entries, 64);
    __type(key, __u32);
    __type(value, __u32);
} dns_sockets SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u16);
    __type(value, struct dns_flow);
} dns_ports SEC(".maps");

SEC("xdp")
int dns_xdp_filter(struct xdp_md *ctx) {
    void *data=(void *)(long)ctx->data;
    void *end=(void *)(long)ctx->data_end;
    struct ethhdr *eth=data;
    if ((void *)(eth+1)>end || eth->h_proto!=__builtin_bswap16(ETH_P_IP))
        return XDP_PASS;
    struct iphdr *ip=(void *)(eth+1);
    if ((void *)(ip+1)>end || ip->version!=4 || ip->ihl!=5 || ip->protocol!=IPPROTO_UDP)
        return XDP_PASS;
    if (ip->frag_off & __builtin_bswap16(0x3fff)) return XDP_PASS;
    struct udphdr *udp=(void *)(ip+1);
    if ((void *)(udp+1)>end) return XDP_PASS;
    __u16 port=udp->dest;
    struct dns_flow *flow=bpf_map_lookup_elem(&dns_ports,&port);
    if (!flow || flow->resolver_ip!=ip->saddr || flow->resolver_port!=udp->source)
        return XDP_PASS;
    return bpf_redirect_map(&dns_sockets,ctx->rx_queue_index,XDP_PASS);
}

char LICENSE[] SEC("license")="GPL";
