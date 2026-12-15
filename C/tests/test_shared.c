/* Userspace unit tests for the pure logic in shared.h: block_cause() and
 * PACK_REASON(). shared.h is plain C, so this needs no root and no BPF.
 *
 *   make -C C test
 *
 * Both tables are written out in full on purpose. A loop that computed the
 * expected answer would be a second copy of block_cause(), and would drift
 * along with it.
 */
#include <stdio.h>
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

int main(void)
{
    int failures = 0;
    failures += test_block_cause();
    failures += test_pack_reason();

    if (failures) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }
    printf("ok: block_cause (%zu cases), PACK_REASON (%zu cases)\n",
           sizeof(cause_cases) / sizeof(cause_cases[0]),
           sizeof(reason_cases) / sizeof(reason_cases[0]));
    return 0;
}
