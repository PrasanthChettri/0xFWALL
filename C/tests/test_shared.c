/* Userspace unit tests for the pure logic in shared.h: block_cause(),
 * PACK_REASON(), and the conntrack helpers (conn_key_init, ct_is_live,
 * ct_timeout_ns). shared.h is plain C, so this needs no root and no BPF.
 *
 *   make -C C test
 *
 * Both tables are written out in full on purpose. A loop that computed the
 * expected answer would be a second copy of block_cause(), and would drift
 * along with it.
 */
#include <stdio.h>
#include <string.h>
#include "shared.h"

#define D RULE_VERDICT_DROP
#define A RULE_VERDICT_ALLOW
#define N RULE_VERDICT_NONE

#define P_ALLOW POLICY_DEFAULT_ALLOW
#define P_DENY  POLICY_DEFAULT_DENY

#define PASS      BLOCK_CAUSE_NONE
#define IP_RULE   BLOCK_CAUSE_IP_RULE
#define PORT_RULE BLOCK_CAUSE_PORT_RULE
#define DEF_DENY  BLOCK_CAUSE_DEFAULT_DENY

/* event.reason is a __u8, so PACK_REASON must produce one. */
_Static_assert(sizeof(PACK_REASON(D, D, P_DENY)) == sizeof(__u8),
               "PACK_REASON must be a __u8 to fit event.reason");

static const char *verdict_str(rule_verdict_t v)
{
    return v == D ? "DROP" : v == A ? "ALLOW" : v == N ? "NONE" : "?";
}

static const char *policy_str(policy_t p)
{
    return p == P_DENY ? "deny" : p == P_ALLOW ? "allow" : "?";
}

/* ── block_cause(): every input combination (3 x 3 x 2 x 2 = 36) ─────────── */

struct cause_case {
    rule_verdict_t ip, port;
    __u8 established;
    policy_t policy;
    block_cause_t want;
};

static const struct cause_case cause_cases[] = {
    /* 1. IP rule DROP wins over everything, even an established flow. */
    { D, D, 0, P_ALLOW, IP_RULE   }, { D, D, 0, P_DENY, IP_RULE   },
    { D, D, 1, P_ALLOW, IP_RULE   }, { D, D, 1, P_DENY, IP_RULE   },
    { D, A, 0, P_ALLOW, IP_RULE   }, { D, A, 0, P_DENY, IP_RULE   },
    { D, A, 1, P_ALLOW, IP_RULE   }, { D, A, 1, P_DENY, IP_RULE   },
    { D, N, 0, P_ALLOW, IP_RULE   }, { D, N, 0, P_DENY, IP_RULE   },
    { D, N, 1, P_ALLOW, IP_RULE   }, { D, N, 1, P_DENY, IP_RULE   },

    /* 2. Port rule DROP wins over an IP ALLOW and over an established flow. */
    { A, D, 0, P_ALLOW, PORT_RULE }, { A, D, 0, P_DENY, PORT_RULE },
    { A, D, 1, P_ALLOW, PORT_RULE }, { A, D, 1, P_DENY, PORT_RULE },
    { N, D, 0, P_ALLOW, PORT_RULE }, { N, D, 0, P_DENY, PORT_RULE },
    { N, D, 1, P_ALLOW, PORT_RULE }, { N, D, 1, P_DENY, PORT_RULE },

    /* 3. Established flow, no DROP rule: pass, whatever the policy. */
    { N, N, 1, P_ALLOW, PASS      }, { N, N, 1, P_DENY, PASS      },

    /* 4. Either side says ALLOW, nothing says DROP: pass under deny too. */
    { A, A, 0, P_ALLOW, PASS      }, { A, A, 0, P_DENY, PASS      },
    { A, A, 1, P_ALLOW, PASS      }, { A, A, 1, P_DENY, PASS      },
    { A, N, 0, P_ALLOW, PASS      }, { A, N, 0, P_DENY, PASS      },
    { A, N, 1, P_ALLOW, PASS      }, { A, N, 1, P_DENY, PASS      },
    { N, A, 0, P_ALLOW, PASS      }, { N, A, 0, P_DENY, PASS      },
    { N, A, 1, P_ALLOW, PASS      }, { N, A, 1, P_DENY, PASS      },

    /* 5. No rule matched, new flow: the policy decides. */
    { N, N, 0, P_ALLOW, PASS      }, { N, N, 0, P_DENY, DEF_DENY  },
};

_Static_assert(sizeof(cause_cases) / sizeof(cause_cases[0]) == 3 * 3 * 2 * 2,
               "the block_cause table must cover every input combination");

static int test_block_cause(void)
{
    int failures = 0;
    for (unsigned i = 0; i < sizeof(cause_cases) / sizeof(cause_cases[0]); i++) {
        const struct cause_case *c = &cause_cases[i];
        block_cause_t got = block_cause(c->ip, c->port, c->established, c->policy);
        if (got != c->want) {
            fprintf(stderr,
                    "FAIL block_cause(ip=%s, port=%s, established=%u, policy=%s) = %d, want %d\n",
                    verdict_str(c->ip), verdict_str(c->port), c->established,
                    policy_str(c->policy), got, c->want);
            failures++;
        }
    }
    return failures;
}

/* ── PACK_REASON(): every input combination (3 x 3 x 2 = 18) ───────────────
 *
 * The codes are golden values: they are what lands in blocked.log, and
 * Rust_US/src/event/tests.rs decodes the same 18 codes back. A change to a
 * verdict or policy number, or to the digit places, fails here and there.
 */

struct reason_case {
    rule_verdict_t ip, port;
    policy_t policy;
    unsigned want;
};

static const struct reason_case reason_cases[] = {
    { A, A, P_ALLOW,   0 }, { A, A, P_DENY,   1 },
    { A, D, P_ALLOW,  10 }, { A, D, P_DENY,  11 },
    { A, N, P_ALLOW,  20 }, { A, N, P_DENY,  21 },
    { D, A, P_ALLOW, 100 }, { D, A, P_DENY, 101 },
    { D, D, P_ALLOW, 110 }, { D, D, P_DENY, 111 },
    { D, N, P_ALLOW, 120 }, { D, N, P_DENY, 121 },
    { N, A, P_ALLOW, 200 }, { N, A, P_DENY, 201 },
    { N, D, P_ALLOW, 210 }, { N, D, P_DENY, 211 },
    { N, N, P_ALLOW, 220 }, { N, N, P_DENY, 221 },
};

_Static_assert(sizeof(reason_cases) / sizeof(reason_cases[0]) == 3 * 3 * 2,
               "the PACK_REASON table must cover every input combination");

static int test_pack_reason(void)
{
    int failures = 0;
    for (unsigned i = 0; i < sizeof(reason_cases) / sizeof(reason_cases[0]); i++) {
        const struct reason_case *c = &reason_cases[i];
        unsigned got = PACK_REASON(c->ip, c->port, c->policy);
        if (got != c->want) {
            fprintf(stderr, "FAIL PACK_REASON(ip=%s, port=%s, policy=%s) = %u, want %u\n",
                    verdict_str(c->ip), verdict_str(c->port), policy_str(c->policy),
                    got, c->want);
            failures++;
        }
    }
    return failures;
}

/* ── conn_key_init(): both directions of a flow must produce the same key ────
 *
 * Addresses are written as they sit in a packet: network-order words. The
 * tests build keys from both directions and compare all bytes, padding
 * included, because that is what the kernel's hash compares.
 */

static int checks_run;

#define CHECK(cond, ...)                                                       \
    do {                                                                       \
        checks_run++;                                                          \
        if (!(cond)) {                                                         \
            fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__);               \
            fprintf(stderr, __VA_ARGS__);                                      \
            fputc('\n', stderr);                                               \
            failures++;                                                        \
        }                                                                      \
    } while (0)

/* A key built in memory that was full of junk first: proves conn_key_init
 * clears every byte, padding too. */
static struct conn_key key_of(const __u32 src[4], const __u32 dst[4], __u8 ip_type,
                              __u16 sport, __u16 dport, __u8 proto)
{
    struct conn_key k;
    memset(&k, 0xAB, sizeof(k));
    conn_key_init(&k, src, dst, ip_type, sport, dport, proto);
    return k;
}

static int same_key(const struct conn_key *a, const struct conn_key *b)
{
    return memcmp(a, b, sizeof(*a)) == 0;
}

static const __u32 V4_HOST[4] = { 0x0164a8c0, 0, 0, 0 };   /* 192.168.100.1 */
static const __u32 V4_PEER[4] = { 0x0264a8c0, 0, 0, 0 };   /* 192.168.100.2 */
static const __u32 V4_OTHER[4] = { 0x0364a8c0, 0, 0, 0 };  /* 192.168.100.3 */
/* 2001:db8:100::1 and ::2: equal in the first three words, so the
 * comparison has to reach the last one. */
static const __u32 V6_HOST[4] = { 0xb80d0120, 0x00000001, 0, 0x01000000 };
static const __u32 V6_PEER[4] = { 0xb80d0120, 0x00000001, 0, 0x02000000 };

#define P(port) ((__u16)(((port) >> 8) | (((port) & 0xff) << 8)))  /* htons */

static int test_conn_key(void)
{
    int failures = 0;
    struct conn_key out, back;

    /* IPv4 TCP: host:40000 -> peer:443 and the reply peer:443 -> host:40000. */
    out  = key_of(V4_HOST, V4_PEER, IPTYPE_IPV4, P(40000), P(443), IPPROTO_TCP);
    back = key_of(V4_PEER, V4_HOST, IPTYPE_IPV4, P(443), P(40000), IPPROTO_TCP);
    CHECK(same_key(&out, &back), "IPv4 TCP: the reply does not map to the request's key");
    CHECK(out._pad[0] == 0 && out._pad[1] == 0, "padding was not zeroed");
    CHECK(out.ip_a[1] == 0 && out.ip_a[2] == 0 && out.ip_a[3] == 0 &&
          out.ip_b[1] == 0 && out.ip_b[2] == 0 && out.ip_b[3] == 0,
          "IPv4 key has junk in address words 1-3");

    /* Ports travel with their address. */
    if (out.ip_a[0] == V4_HOST[0]) {
        CHECK(out.p_a == P(40000) && out.p_b == P(443), "ports not swapped with addresses");
    } else {
        CHECK(out.p_a == P(443) && out.p_b == P(40000), "ports not swapped with addresses");
    }

    /* IPv6 UDP, addresses that differ only in the last word. */
    out  = key_of(V6_HOST, V6_PEER, IPTYPE_IPV6, P(5353), P(53), IPPROTO_UDP);
    back = key_of(V6_PEER, V6_HOST, IPTYPE_IPV6, P(53), P(5353), IPPROTO_UDP);
    CHECK(same_key(&out, &back), "IPv6 UDP: the reply does not map to the request's key");

    /* Same address on both ends: the ports must decide the order. */
    out  = key_of(V4_HOST, V4_HOST, IPTYPE_IPV4, P(1), P(2), IPPROTO_TCP);
    back = key_of(V4_HOST, V4_HOST, IPTYPE_IPV4, P(2), P(1), IPPROTO_TCP);
    CHECK(same_key(&out, &back), "equal addresses: A:1->A:2 and A:2->A:1 differ");

    /* ICMP echo: the id sits in both ports. */
    out  = key_of(V4_HOST, V4_PEER, IPTYPE_IPV4, P(0x1234), P(0x1234), IPPROTO_ICMP);
    back = key_of(V4_PEER, V4_HOST, IPTYPE_IPV4, P(0x1234), P(0x1234), IPPROTO_ICMP);
    CHECK(same_key(&out, &back), "ICMP echo: the reply does not map to the request's key");

    /* Anything that is a different flow must be a different key. */
    struct conn_key base = key_of(V4_HOST, V4_PEER, IPTYPE_IPV4, P(40000), P(443), IPPROTO_TCP);
    struct conn_key k;

    k = key_of(V4_HOST, V4_PEER, IPTYPE_IPV4, P(40001), P(443), IPPROTO_TCP);
    CHECK(!same_key(&base, &k), "a different source port maps to the same flow");
    k = key_of(V4_HOST, V4_PEER, IPTYPE_IPV4, P(40000), P(444), IPPROTO_TCP);
    CHECK(!same_key(&base, &k), "a different destination port maps to the same flow");
    k = key_of(V4_HOST, V4_OTHER, IPTYPE_IPV4, P(40000), P(443), IPPROTO_TCP);
    CHECK(!same_key(&base, &k), "a different peer maps to the same flow");
    k = key_of(V4_HOST, V4_PEER, IPTYPE_IPV4, P(40000), P(443), IPPROTO_UDP);
    CHECK(!same_key(&base, &k), "UDP maps to the TCP flow with the same ports");
    k = key_of(V4_HOST, V4_PEER, IPTYPE_IPV4, P(443), P(40000), IPPROTO_TCP);
    CHECK(!same_key(&base, &k), "swapping only the ports maps to the same flow");

    return failures;
}

/* ── ct_is_live() and ct_timeout_ns() ──────────────────────────────────────── */

static int test_ct_expiry(void)
{
    int failures = 0;
    const __u64 S = CT_NSEC_PER_SEC;
    const __u64 seen = 1000 * S;

    /* Golden timeouts: changing one should be a decision, not an accident. */
    CHECK(ct_timeout_ns(IPPROTO_TCP)    == 300 * S, "TCP timeout");
    CHECK(ct_timeout_ns(IPPROTO_UDP)    ==  60 * S, "UDP timeout");
    CHECK(ct_timeout_ns(IPPROTO_ICMP)   ==  30 * S, "ICMP timeout");
    CHECK(ct_timeout_ns(IPPROTO_ICMPV6) ==  30 * S, "ICMPv6 timeout");
    CHECK(ct_timeout_ns(IPPROTO_GRE)    ==  60 * S, "timeout for other protocols");

    /* Live strictly before the timeout, expired at it. */
    CHECK( ct_is_live(seen, seen,                IPPROTO_TCP), "just seen");
    CHECK( ct_is_live(seen, seen + 300 * S - 1,  IPPROTO_TCP), "1 ns before the TCP timeout");
    CHECK(!ct_is_live(seen, seen + 300 * S,      IPPROTO_TCP), "at the TCP timeout");
    CHECK(!ct_is_live(seen, seen + 3600 * S,     IPPROTO_TCP), "an hour later");
    CHECK( ct_is_live(seen, seen + 59 * S,       IPPROTO_UDP), "59 s after a UDP packet");
    CHECK(!ct_is_live(seen, seen + 60 * S,       IPPROTO_UDP), "60 s after a UDP packet");
    CHECK(!ct_is_live(seen, seen + 30 * S,       IPPROTO_ICMP), "30 s after an ICMP echo");

    /* Another CPU refreshed the entry after this CPU read the clock. */
    CHECK( ct_is_live(seen + 5, seen, IPPROTO_UDP), "last_seen ahead of now must count as live");

    return failures;
}

int main(void)
{
    int failures = 0;
    failures += test_block_cause();
    failures += test_pack_reason();
    failures += test_conn_key();
    failures += test_ct_expiry();

    if (failures) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }
    printf("ok: block_cause (%zu cases), PACK_REASON (%zu cases), conntrack (%d checks)\n",
           sizeof(cause_cases) / sizeof(cause_cases[0]),
           sizeof(reason_cases) / sizeof(reason_cases[0]),
           checks_run);
    return 0;
}
