#include <linux/bpf.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <bpf/bpf_helpers.h>
#include <linux/in.h>
#include <linux/ipv6.h>
#include "shared.h"
#include "shared_krings.h"
#include "epbf_helpers.h"

DEFINE_RULE_MAPS(INGRESS_IPV4_RULE_MAP_ID,
                 INGRESS_IPV6_RULE_MAP_ID,
                 INGRESS_PORT_RULE_MAP_ID);

volatile policy_t policy = POLICY_DEFAULT_DENY;

SEC("xdp")
int INGRESS_PROG_ID(struct xdp_md *ctx)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;

    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;

    void *ip = data + sizeof(*eth);
    struct parse_result pr = parse_ip(ip, data_end, eth->h_proto);
    if (pr.protocol == -1)
        return XDP_PASS;




    __u16 sport = 0, dport = 0;
    __u8 l4_proto = 0;
    extract_transport_ports(ip, data_end, pr.ip_type, &sport, &dport, &l4_proto);

    struct conn_key ck ; 
    make_conn_key(&ck, ip, ip, pr.ip_type, sport, dport, l4_proto) ; 
    void* status = bpf_map_lookup_elem(&CONNTRACK_MAP, &ck) ; 

    if(status && *((__u8*)status) == CONNTRACK_SEEN) {
        return XDP_PASS ; 
    }

    const rule_verdict_t ip_verdict = LOOKUP_IP_VERDICT(ip, pr.ip_type,
                                           INGRESS_IPV4_RULE_MAP_ID,
                                           INGRESS_IPV6_RULE_MAP_ID, saddr)  ; 

    const rule_verdict_t port_verdict = LOOKUP_PORT_VERDICT(INGRESS_PORT_RULE_MAP_ID, dport, l4_proto) ; 
    // if any of these are drop you drop the packet
    if (port_verdict == RULE_VERDICT_DROP || ip_verdict == RULE_VERDICT_DROP) 
        return XDP_DROP ; 
    // if ip verdict is allow you check the port verdit
    else if (ip_verdict == RULE_VERDICT_ALLOW && port_verdict == RULE_VERDICT_ALLOW) 
        return XDP_PASS ; 
    else if (ip_verdict == RULE_VERDICT_ALLOW && policy == POLICY_DEFAULT_DENY) 
        return XDP_DROP ; 
     else if (ip_verdict == )


    if (is_ip_blocked | is_port_blocked) {
        send_event(ip, pr.ip_type, sport, dport, l4_proto,
                   is_ip_blocked, INGRESS_BLOCKED_EVENT);
        return XDP_DROP;
    }

    return XDP_PASS;
}

char LICENSE[] SEC("license") = "GPL";
