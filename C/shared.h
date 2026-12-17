#ifndef EPBF_FIREWALL_SHARED_H
#define EPBF_FIREWALL_SHARED_H

#include <linux/types.h>
#include <linux/in.h>
#include <linux/ipv6.h>

// Macro for stringification
#define _STR(x) #x
#define STR(x) _STR(x)

// Shared Constants
#define EVENT_LOG_MAP_ID events
#define EVENT_LOG_MAP_ALIAS STR(EVENT_LOG_MAP_ID)

#define MAX_BLOCKED_IPV4 1024
#define MAX_BLOCKED_IPV6 1024
#define MAX_BLOCKED_PORT 1024
typedef enum {
    RULE_VERDICT_DROP = 1,
    RULE_VERDICT_ALLOW = 0,
    RULE_VERDICT_NONE = 2   /* no rule matched; returned by lookups, never stored in a map */
} rule_verdict_t ;

typedef enum {
    POLICY_DEFAULT_ALLOW = 0,
    POLICY_DEFAULT_DENY = 1,
} policy_t;

/* ── Why a packet is dropped ─────────────────────────────────────────────── */
typedef enum {
    BLOCK_CAUSE_NONE         = 0,   /* not dropped */
    BLOCK_CAUSE_IP_RULE      = 1,   /* the IP rule says DROP */
    BLOCK_CAUSE_PORT_RULE    = 2,   /* the port rule says DROP */
    BLOCK_CAUSE_DEFAULT_DENY = 3,   /* no rule matched and the policy is deny */
} block_cause_t;

/* The only place the priority order is written. First match wins:
 *   1. IP rule says DROP        -> BLOCK_CAUSE_IP_RULE
 *   2. port rule says DROP      -> BLOCK_CAUSE_PORT_RULE
 *   3. established flow         -> pass (a live conntrack entry, see ct_is_live)
 *   4. IP or port says ALLOW    -> pass
 *   5. no rule matched          -> BLOCK_CAUSE_DEFAULT_DENY if the policy is deny, else pass
 * The eBPF programs call it to decide, and log its answer in event.cause, so
 * userspace never needs the priority order.
 *
 * static inline, not __always_inline: this header is also parsed by bindgen,
 * where __always_inline is not defined. clang inlines it at -O2 anyway. */
static inline block_cause_t
block_cause(rule_verdict_t ip_verdict, rule_verdict_t port_verdict,
            __u8 established, policy_t policy)
{
    if (ip_verdict == RULE_VERDICT_DROP)
        return BLOCK_CAUSE_IP_RULE;
    if (port_verdict == RULE_VERDICT_DROP)
        return BLOCK_CAUSE_PORT_RULE;
    if (established)
        return BLOCK_CAUSE_NONE;
    if (ip_verdict == RULE_VERDICT_ALLOW || port_verdict == RULE_VERDICT_ALLOW)
        return BLOCK_CAUSE_NONE;
    return policy == POLICY_DEFAULT_DENY ? BLOCK_CAUSE_DEFAULT_DENY : BLOCK_CAUSE_NONE;
}

/* ── event.reason: the inputs of a drop, one decimal digit each ──────────────
 *
 *   e.g. 120 = IP rule DROP, no port rule, policy allow.
 *        221 = no IP rule, no port rule, policy deny (a default-deny drop).
 *
 * The eBPF programs encode with PACK_REASON. Rust decodes with the same
 * REASON_* constants, which bindgen generates from this header, so the two
 * can't drift apart.
 */
#define REASON_BASE          10    /* one decimal digit per field */
#define REASON_IP_PLACE     100    /* hundreds: IP rule verdict   (rule_verdict_t) */
#define REASON_PORT_PLACE    10    /* tens:     port rule verdict (rule_verdict_t) */
#define REASON_POLICY_PLACE   1    /* ones:     default policy    (policy_t)       */

#define PACK_REASON(ip_verdict, port_verdict, policy)                          \
    ((__u8)((ip_verdict)   * REASON_IP_PLACE   +                               \
            (port_verdict) * REASON_PORT_PLACE +                               \
            (policy)       * REASON_POLICY_PLACE))

/* Each field must fit in one digit, and the largest code in event.reason (__u8). */
_Static_assert(RULE_VERDICT_NONE < REASON_BASE && POLICY_DEFAULT_DENY < REASON_BASE,
               "a reason field outgrew its decimal digit");
_Static_assert(RULE_VERDICT_NONE * REASON_IP_PLACE + RULE_VERDICT_NONE * REASON_PORT_PLACE +
               POLICY_DEFAULT_DENY * REASON_POLICY_PLACE <= 255,
               "PACK_REASON overflows __u8");


// Ingress (XDP) Constants
#define INGRESS_IPV4_RULE_MAP_ID ingress_ipv4_rule_table
#define INGRESS_IPV6_RULE_MAP_ID ingress_ipv6_rule_table
#define INGRESS_PORT_RULE_MAP_ID ingress_port_rule_table
#define INGRESS_PROG_ID xdp_prog

#define INGRESS_IPV4_RULE_MAP_ALIAS STR(INGRESS_IPV4_RULE_MAP_ID)
#define INGRESS_IPV6_RULE_MAP_ALIAS STR(INGRESS_IPV6_RULE_MAP_ID)
#define INGRESS_PORT_RULE_MAP_ALIAS STR(INGRESS_PORT_RULE_MAP_ID)
#define INGRESS_PROG_NAME STR(INGRESS_PROG_ID)

#define INGRESS_BLOCKED_EVENT 1

// Egress (TC) Constants
#define EGRESS_IPV4_RULE_MAP_ID egress_ipv4_rule_table
#define EGRESS_IPV6_RULE_MAP_ID egress_ipv6_rule_table
#define EGRESS_PORT_RULE_MAP_ID egress_port_rule_table
#define EGRESS_PROG_ID tc_prog

#define EGRESS_IPV4_RULE_MAP_ALIAS STR(EGRESS_IPV4_RULE_MAP_ID)
#define EGRESS_IPV6_RULE_MAP_ALIAS STR(EGRESS_IPV6_RULE_MAP_ID)
#define EGRESS_PORT_RULE_MAP_ALIAS STR(EGRESS_PORT_RULE_MAP_ID)
#define EGRESS_PROG_NAME STR(EGRESS_PROG_ID)

#define EGRESS_BLOCKED_EVENT 2

#define IPTYPE_IPV6 1
#define IPTYPE_IPV4 0

#define MAX_IPV6_EXT_HDRS 6

/* ── Connection tracking ─────────────────────────────────────────────────────
 *
 * One LRU hash, conntrack_map, shared by both programs (loader.c makes the
 * egress skeleton reuse the ingress map's fd). Every packet either program
 * lets through records its flow there, and a packet of a flow that was seen
 * recently, in either direction, counts as "established" in block_cause().
 *
 * So under ingress default-deny, replies to connections the host opened get
 * in, and under egress default-deny, replies to allowed inbound connections
 * get out. A DROP rule still beats an established flow.
 *
 * V1 is flow-seen semantics: no TCP state machine, so a flow stays open until
 * its timeout even after FIN or RST.
 */
#define CONNTRACK_MAP conntrack_map
#define CONNTRACK_MAX_FLOWS 65536

/* Both directions of a flow map to the same key: the larger (address, port)
 * endpoint is always side a. IPv4 addresses use word 0 and leave 1-3 zero.
 * Addresses and ports stay in network byte order; the ordering only has to be
 * consistent, not numerically meaningful. */
struct conn_key {
    __u32 ip_a[4];
    __u32 ip_b[4];
    __u16 p_a;        /* TCP/UDP port, or the ICMP echo id */
    __u16 p_b;
    __u8 proto;       /* IPPROTO_* */
    __u8 ip_type;     /* IPTYPE_IPV4 / IPTYPE_IPV6 */
    __u8 _pad[2];     /* explicit, so conn_key_init can zero every byte the hash sees */
};

struct conn_state {
    __u64 last_seen_ns;   /* bpf_ktime_get_ns() of the last packet let through */
};

/* How long a flow stays open after its last packet. Expiry is lazy: a stale
 * entry stays in the map until LRU evicts it, but lookups treat it as absent. */
#define CT_NSEC_PER_SEC     1000000000ULL
#define CT_TIMEOUT_TCP_NS   (300 * CT_NSEC_PER_SEC)
#define CT_TIMEOUT_UDP_NS   ( 60 * CT_NSEC_PER_SEC)
#define CT_TIMEOUT_ICMP_NS  ( 30 * CT_NSEC_PER_SEC)
#define CT_TIMEOUT_OTHER_NS ( 60 * CT_NSEC_PER_SEC)

static inline __u64
ct_timeout_ns(__u8 proto)
{
    switch (proto) {
    case IPPROTO_TCP:    return CT_TIMEOUT_TCP_NS;
    case IPPROTO_UDP:    return CT_TIMEOUT_UDP_NS;
    case IPPROTO_ICMP:
    case IPPROTO_ICMPV6: return CT_TIMEOUT_ICMP_NS;
    default:             return CT_TIMEOUT_OTHER_NS;
    }
}

/* 1 if a flow last seen at last_seen_ns is still open at now_ns.
 *
 * last_seen_ns can be ahead of now_ns: another CPU may refresh the entry
 * between this CPU's clock read and its map read. That flow is live, and the
 * unsigned subtraction would otherwise wrap and call it expired. */
static inline __u8
ct_is_live(__u64 last_seen_ns, __u64 now_ns, __u8 proto)
{
    return last_seen_ns >= now_ns || now_ns - last_seen_ns < ct_timeout_ns(proto);
}

/* Build the direction-independent key for one packet. src and dst are four
 * network-order words each (IPv4: word 0, the rest zero). Ports break the tie
 * when both addresses are equal, so A:1 -> A:2 and A:2 -> A:1 still agree. */
static inline void
conn_key_init(struct conn_key *key, const __u32 src[4], const __u32 dst[4],
              __u8 ip_type, __u16 sport, __u16 dport, __u8 proto)
{
    int cmp = 0;
    for (int i = 0; i < 4 && cmp == 0; i++)
        cmp = (src[i] > dst[i]) - (src[i] < dst[i]);
    if (cmp == 0)
        cmp = (sport > dport) - (sport < dport);
    const int src_is_a = cmp >= 0;

    __builtin_memset(key, 0, sizeof(*key));
    for (int i = 0; i < 4; i++) {
        key->ip_a[i] = src_is_a ? src[i] : dst[i];
        key->ip_b[i] = src_is_a ? dst[i] : src[i];
    }
    key->p_a = src_is_a ? sport : dport;
    key->p_b = src_is_a ? dport : sport;
    key->proto = proto;
    key->ip_type = ip_type;
}

typedef enum {
    RULE_ACTION_UPSERT = 0,
    RULE_ACTION_DELETE = 1,
} rule_action_t;

typedef enum {
    RULE_DIRECTION_INGRESS = 0,
    RULE_DIRECTION_EGRESS  = 1,
} rule_direction_t;

struct rule_table {
    const __u32 *ipv4_list;
    const __u32 *ipv4_prefix_len;
    int ipv4_count;
    const __u16 *port_list;
    int port_count;
};

struct ipv6_rule_key {
    __u32 prefixlen;
    struct in6_addr addr ; 
};

struct ipv4_rule_key {
    __u32 prefixlen;
    __u32 addr;
};

struct rule_value {
    __u8 verdict; /* rule_verdict_t, stored as __u8 to keep the map value 1 byte */
};

struct port_rule_key {
    __u16 port;
};

struct event {
    __u64 id; 
    __u32 src_ip[4];
    __u32 dst_ip[4];
    __u16 src_port;
    __u16 dst_port;
    __s8 protocol;
    __u8 reason;      /* PACK_REASON(): the inputs of the drop */
    __u8 event_type;
    __u8 ip_type;
    __u8 cause;       /* block_cause_t: why it was dropped, as block_cause() decided */
};

#endif
