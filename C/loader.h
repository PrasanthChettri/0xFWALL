#ifndef FWALL_LOADER_H
#define FWALL_LOADER_H

/*
 * Public API of libloader.a — the single source of truth for the C <-> Rust
 * FFI boundary. Rust_US/build.rs runs bindgen on this header, and loader.c
 * includes it so the C compiler checks the implementation against it.
 */

#include "shared.h"

/* Opaque to callers: only ever handled through a pointer. */
struct bpf_metadata;

/* Lifecycle */
int load_epbf(const char *ifname);
struct bpf_metadata *get_bpf_obj(void);
void cleanup(void *bpf_md);

/* Event polling: waits up to `ms` for block events and copies up to `cap` of
 * them into `events`. Returns how many it copied (0 on timeout, or when a
 * signal interrupted the wait), or a negative errno. Events beyond `cap` stay
 * in the ring buffer for the next call. */
int poll_logs(void *bpf_md, struct event *events, int cap, int ms);

/* Rule management: returns 0 on success, non-zero on error. */
int manage_ipv4_rule(const struct ipv4_rule_key *rk, const rule_verdict_t verdict, rule_action_t action, rule_direction_t direction);
int manage_ipv6_rule(const struct ipv6_rule_key *rk, const rule_verdict_t verdict, rule_action_t action, rule_direction_t direction);
int manage_port_rule(const struct port_rule_key *rk, const rule_verdict_t verdict, rule_action_t action, rule_direction_t direction);
int manage_policy(policy_t policy, rule_direction_t direction);

#endif /* FWALL_LOADER_H */
