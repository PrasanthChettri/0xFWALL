#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include <linux/if_link.h>
#include <net/if.h>
#include "shared.h"
#include "loader.h"
#include "target/epbf_xdp_ingress.skel.h"
#include "target/epbf_tc_egress.skel.h"

struct bpf_metadata {
    struct epbf_xdp_ingress *ingress_skel;
    struct epbf_tc_egress *egress_skel;

    int ingress_ifindex, ingress_ipv4_rule_map_fd, ingress_ipv6_rule_map_fd, ingress_port_rule_map_fd;
    int egress_ifindex, egress_ipv4_rule_map_fd, egress_ipv6_rule_map_fd, egress_port_rule_map_fd;
    
    /* Shared by both skeletons: the ingress one creates them, the egress one
     * reuses the fds (see load_tc). */
    int log_map_fd;
    int conntrack_map_fd;

    struct ring_buffer *log_rb;
    pthread_mutex_t log_rb_lock;

    /* The caller's buffer for the poll in progress, filled by handle_log_rb.
     * Only valid while poll_logs holds log_rb_lock. */
    struct event *batch;
    int batch_cap;
    int batch_len;
};

/* handle_log_rb's "batch is full" signal. A negative return stops
 * ring_buffer__poll after the current record, which has already been stored,
 * and the rest stay in the ring for the next poll. */
#define LOG_BATCH_FULL (-ENOSPC)

struct bpf_metadata *bm;

struct bpf_metadata* get_bpf_obj(void) {
    if (!bm) { return NULL; }
    return bm;
}

int handle_log_rb(void *ctx, void *data, size_t len) {
    struct bpf_metadata *bpf_md = (struct bpf_metadata *)ctx;

    /* Skip a record we can't use instead of failing the poll: an error here
     * would stop the poll and lose the records already in the batch. */
    if (!bpf_md || !bpf_md->batch || !data || len != sizeof(struct event)) {
        return 0;
    }

    memcpy(&bpf_md->batch[bpf_md->batch_len++], data, sizeof(struct event));
    return bpf_md->batch_len >= bpf_md->batch_cap ? LOG_BATCH_FULL : 0;
}

int load_xdp(const char *ifname) {
    int err;

    bm->ingress_skel = epbf_xdp_ingress__open();
    if (!bm->ingress_skel) {
        return -1;
    }

    err = epbf_xdp_ingress__load(bm->ingress_skel);
    if (err) {
        return err;
    }

    bm->ingress_ipv4_rule_map_fd = bpf_map__fd(bm->ingress_skel->maps.ingress_ipv4_rule_table);
    bm->ingress_ipv6_rule_map_fd = bpf_map__fd(bm->ingress_skel->maps.ingress_ipv6_rule_table);
    bm->ingress_port_rule_map_fd = bpf_map__fd(bm->ingress_skel->maps.ingress_port_rule_table);
    bm->log_map_fd = bpf_map__fd(bm->ingress_skel->maps.events);
    bm->conntrack_map_fd = bpf_map__fd(bm->ingress_skel->maps.conntrack_map);

    bm->log_rb = ring_buffer__new(bm->log_map_fd, handle_log_rb, bm, NULL);
    if (bm->ingress_port_rule_map_fd < 0 || bm->ingress_ipv4_rule_map_fd < 0 || bm->ingress_ipv6_rule_map_fd < 0 ||
        bm->log_map_fd < 0 || bm->conntrack_map_fd < 0 || !bm->log_rb) {
        return -1;
    }

    bm->ingress_ifindex = if_nametoindex(ifname);
    if (!bm->ingress_ifindex) {
        return -1;
    }

    bm->ingress_skel->links.xdp_prog = bpf_program__attach_xdp(bm->ingress_skel->progs.xdp_prog, bm->ingress_ifindex);
    if (libbpf_get_error(bm->ingress_skel->links.xdp_prog)) {
        return -1;
    }
    return 0;
}

int load_tc(const char* ifname) {
    int err;

    bm->egress_skel = epbf_tc_egress__open();
    if (!bm->egress_skel) {
        return -1;
    }

    /* Both programs declare the event ring buffer and the conntrack map
     * (shared_krings.h). Point the egress skeleton at the ingress instances
     * before __load(), which would otherwise create a second, unconnected
     * copy of each: egress would record flows that ingress never sees. */
    err = bpf_map__reuse_fd(bm->egress_skel->maps.events, bm->log_map_fd);
    if (err) {
        return err;
    }
    err = bpf_map__reuse_fd(bm->egress_skel->maps.conntrack_map, bm->conntrack_map_fd);
    if (err) {
        return err;
    }

    err = epbf_tc_egress__load(bm->egress_skel);
    if (err) {
        return err;
    }

    bm->egress_ipv4_rule_map_fd = bpf_map__fd(bm->egress_skel->maps.egress_ipv4_rule_table);
    bm->egress_ipv6_rule_map_fd = bpf_map__fd(bm->egress_skel->maps.egress_ipv6_rule_table);
    bm->egress_port_rule_map_fd = bpf_map__fd(bm->egress_skel->maps.egress_port_rule_table);

    bm->egress_ifindex = if_nametoindex(ifname);
    if (!bm->egress_ifindex) {
        return -1;
    }
    
    bm->egress_skel->links.tc_prog = bpf_program__attach_tcx(bm->egress_skel->progs.tc_prog, bm->egress_ifindex, NULL); 
    if (libbpf_get_error(bm->egress_skel->links.tc_prog)) {
        return -1;
    }

    return 0;
}

int load_epbf(const char *ifname) {
    int err;
    
    bm = malloc(sizeof(struct bpf_metadata));
    if (!bm) {
        return -1;
    }
    memset(bm, 0, sizeof(*bm));
    
    err = pthread_mutex_init(&bm->log_rb_lock, NULL);
    if (err != 0) {
        free(bm);
        bm = NULL;
        return -1;
    }

    err = load_xdp(ifname);
    if (err) {
        cleanup(bm);
        return err;
    }

    err = load_tc(ifname);
    if (err) {
        cleanup(bm);
        return err;
    }

    return 0;
}

void cleanup(void *bpf_md) {
    struct bpf_metadata *bpf_md_s = (struct bpf_metadata *)bpf_md;
    if (!bpf_md_s) {
        return;
    }
    
    pthread_mutex_lock(&bpf_md_s->log_rb_lock);
    if (bpf_md_s->log_rb) {
        ring_buffer__free(bpf_md_s->log_rb);
        bpf_md_s->log_rb = NULL;
    }
    bpf_md_s->batch = NULL;
    pthread_mutex_unlock(&bpf_md_s->log_rb_lock);
    pthread_mutex_destroy(&bpf_md_s->log_rb_lock);

    if (bpf_md_s->ingress_skel) {
        epbf_xdp_ingress__destroy(bpf_md_s->ingress_skel);
    }
    if (bpf_md_s->egress_skel) {
        epbf_tc_egress__destroy(bpf_md_s->egress_skel);
    }
    
    free(bpf_md_s);
    bm = NULL;
}

int poll_logs(void *bpf_md, struct event *events, int cap, int ms) {
    struct bpf_metadata *bpf_md_s = (struct bpf_metadata *)bpf_md;
    int err, n;

    if (!bpf_md_s || !events || cap <= 0 || !bpf_md_s->log_rb) {
        return -EINVAL;
    }

    pthread_mutex_lock(&bpf_md_s->log_rb_lock);
    bpf_md_s->batch = events;
    bpf_md_s->batch_cap = cap;
    bpf_md_s->batch_len = 0;
    err = ring_buffer__poll(bpf_md_s->log_rb, ms);
    n = bpf_md_s->batch_len;
    bpf_md_s->batch = NULL;
    pthread_mutex_unlock(&bpf_md_s->log_rb_lock);

    /* -EINTR: a signal (SIGHUP, SIGINT) landed during epoll_wait. Not an
     * error; the caller just polls again. */
    if (err == -EINTR || err == LOG_BATCH_FULL) {
        return n;
    }
    return err < 0 ? err : n;
}

/* Upsert or delete one key in a rule map. The three manage_*_rule functions
 * differ only in which map they pick. */
static int apply_rule(int fd, const void *key, rule_verdict_t verdict, rule_action_t action) {
    if (fd <= 0 || !key) {
        return -1;
    }

    struct rule_value rval = { .verdict = verdict };
    switch (action) {
        case RULE_ACTION_UPSERT:
            return bpf_map_update_elem(fd, key, &rval, BPF_ANY);
        case RULE_ACTION_DELETE:
            return bpf_map_delete_elem(fd, key);
        default:
            return -2;
    }
}

int manage_ipv4_rule(
    const struct ipv4_rule_key *rk, const rule_verdict_t verdict, rule_action_t action, rule_direction_t direction
) {
    if (!bm) {
        return -1;
    }
    int fd = (direction == RULE_DIRECTION_INGRESS) ? bm->ingress_ipv4_rule_map_fd : bm->egress_ipv4_rule_map_fd;
    return apply_rule(fd, rk, verdict, action);
}

int manage_ipv6_rule(
    const struct ipv6_rule_key *rk, const rule_verdict_t verdict, rule_action_t action, rule_direction_t direction
) {
    if (!bm) {
        return -1;
    }
    int fd = (direction == RULE_DIRECTION_INGRESS) ? bm->ingress_ipv6_rule_map_fd : bm->egress_ipv6_rule_map_fd;
    return apply_rule(fd, rk, verdict, action);
}

int manage_port_rule(
    const struct port_rule_key *rk, const rule_verdict_t verdict, rule_action_t action, rule_direction_t direction
) {
    if (!bm) {
        return -1;
    }
    int fd = (direction == RULE_DIRECTION_INGRESS) ? bm->ingress_port_rule_map_fd : bm->egress_port_rule_map_fd;
    return apply_rule(fd, rk, verdict, action);
}

int manage_policy(policy_t policy, rule_direction_t direction) {
    if (!bm) return -1;

    switch (direction) {
        case RULE_DIRECTION_INGRESS:
            if (!bm->ingress_skel || !bm->ingress_skel->data) {
                return -1;
            }
            bm->ingress_skel->data->policy = policy;
            return 0;
        case RULE_DIRECTION_EGRESS:
            if (!bm->egress_skel || !bm->egress_skel->data) {
                return -1;
            }
            bm->egress_skel->data->policy = policy;
            return 0;
        default:
            return -2;
    }
}
