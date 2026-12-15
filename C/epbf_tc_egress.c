#include <linux/bpf.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/pkt_cls.h>
#include <bpf/bpf_helpers.h>
#include <linux/in.h>
#include <linux/ipv6.h>
#include "shared.h"

#include "shared_krings.h"
#include "epbf_helpers.h"

DEFINE_RULE_MAPS(EGRESS_IPV4_RULE_MAP_ID,
                 EGRESS_IPV6_RULE_MAP_ID,
                 EGRESS_PORT_RULE_MAP_ID);

volatile policy_t policy = POLICY_DEFAULT_DENY;

SEC("tc/egress")
int EGRESS_PROG_ID(struct __sk_buff *skb) {
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return TC_ACT_OK;

    void *ip = data + sizeof(*eth);
    struct parse_result pr = parse_ip(ip, data_end, eth->h_proto);
    struct conn_key ck ; 
    if(pr.protocol == -1) 
        return TC_ACT_OK ;  // change this 

    __u16 sport = 0, dport = 0;
    __u8 l4_proto = 0 ; 
    extract_transport_ports(ip, data_end, pr.ip_type, &sport, &dport, &l4_proto);
    make_conn_key(&ck, ip, ip, pr.ip_type, sport, dport, l4_proto) ;
    void * status = bpf_map_lookup_elem(&CONNTRACK_MAP, &ck) ;
    __u8 established = status && *((__u8 *)status) == CONNTRACK_SEEN;

    const rule_verdict_t ip_verdict = LOOKUP_IP_VERDICT(ip, pr.ip_type,
                                           EGRESS_IPV4_RULE_MAP_ID,
                                           EGRESS_IPV6_RULE_MAP_ID, daddr);
    const rule_verdict_t port_verdict = LOOKUP_PORT_VERDICT(EGRESS_PORT_RULE_MAP_ID, dport, l4_proto);

    /* Read the policy once: userspace can change it at any moment, and the
     * decision and the logged reason must agree. */
    const policy_t cur_policy = policy;

    const block_cause_t cause = block_cause(ip_verdict, port_verdict, established, cur_policy);
    if (cause != BLOCK_CAUSE_NONE) {
        send_event(ip, pr.ip_type, sport, dport, l4_proto, cause,
                   PACK_REASON(ip_verdict, port_verdict, cur_policy), EGRESS_BLOCKED_EVENT);
        return TC_ACT_SHOT;
    }

    return TC_ACT_OK;
}
char LICENSE[] SEC("license") = "GPL";
