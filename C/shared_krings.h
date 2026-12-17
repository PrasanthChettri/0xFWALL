#ifndef SHARED_KRINGS
#define SHARED_KRINGS
/* Maps both programs declare. Each skeleton would create its own copy, so
 * loader.c makes the egress skeleton reuse the ingress fds for both of them
 * (bpf_map__reuse_fd, between __open() and __load()). */

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 8 * 1024 * 1024); // 8 MiB
} EVENT_LOG_MAP_ID SEC(".maps");

/* Flows let through, in either direction. See "Connection tracking" in shared.h. */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, CONNTRACK_MAX_FLOWS);
    __type(key, struct conn_key);
    __type(value, struct conn_state);
} CONNTRACK_MAP SEC(".maps");
#endif
