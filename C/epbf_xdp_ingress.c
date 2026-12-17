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

    const __u64 now = bpf_ktime_get_ns();
    struct conn_key ck;
    make_conn_key(&ck, ip, pr.ip_type, sport, dport, l4_proto);
    struct conn_state *st = bpf_map_lookup_elem(&CONNTRACK_MAP, &ck);
    const __u8 established = st && ct_is_live(st->last_seen_ns, now, l4_proto);

    const rule_verdict_t ip_verdict = LOOKUP_IP_VERDICT(ip, pr.ip_type,
                                           INGRESS_IPV4_RULE_MAP_ID,
                                           INGRESS_IPV6_RULE_MAP_ID, saddr);
    const rule_verdict_t port_verdict = LOOKUP_PORT_VERDICT(INGRESS_PORT_RULE_MAP_ID, dport, l4_proto);

    /* Read the policy once: userspace can change it at any moment, and the
     * decision and the logged reason must agree. */
    const policy_t cur_policy = policy;

    const block_cause_t cause = block_cause(ip_verdict, port_verdict, established, cur_policy);
    if (cause != BLOCK_CAUSE_NONE) {
        send_event(ip, pr.ip_type, sport, dport, l4_proto, cause,
                   PACK_REASON(ip_verdict, port_verdict, cur_policy), INGRESS_BLOCKED_EVENT);
        return XDP_DROP;
    }

    /* Only a packet that gets through opens or refreshes its flow. */
    ct_record(&ck, st, now);
    return XDP_PASS;
}

char LICENSE[] SEC("license") = "GPL";
