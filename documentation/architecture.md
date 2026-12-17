# Architecture

How 0xFWALL works, layer by layer. For building and testing see [development.md](development.md). For configuration and usage see the [README](../README.md).

---

## 1. Three layers

| Layer | Code | Job |
|---|---|---|
| Kernel | `C/epbf_xdp_ingress.c`, `C/epbf_tc_egress.c`, `C/epbf_helpers.h` | Parse each packet, look up rules and flow state, decide, log drops |
| Loader | `C/loader.c` → `libloader.a` | libbpf plumbing: open, load and attach both programs, share maps, write rules and policy, poll the ring buffer |
| Daemon | `Rust_US/` | Read config and rules, diff rule sets on reload, write the event log, handle signals |

`C/shared.h` is the single source of truth for everything that crosses a boundary: map key and value structs, enums, constants, and the pure functions both programs use to decide. bindgen generates the Rust side of it at build time (`Rust_US/build.rs`), and `C/loader.h` declares the loader's FFI surface. Nothing that crosses the boundary is written by hand in Rust.

The rule this enforces: **the kernel computes a value once and logs it; userspace only decodes.** For example, the drop cause comes from `block_cause()` in the kernel. Rust prints it using the `BLOCK_CAUSE_*` constants it got from bindgen, and never re-derives the priority order.

---

## 2. The kernel side

### Maps

| Map | Type | Size | Key → value | Shared? |
|---|---|---|---|---|
| `{ingress,egress}_ipv4_rule_table` | `LPM_TRIE` | 1024 | `{prefixlen, addr}` → `{verdict}` | per program |
| `{ingress,egress}_ipv6_rule_table` | `LPM_TRIE` | 1024 | `{prefixlen, in6_addr}` → `{verdict}` | per program |
| `{ingress,egress}_port_rule_table` | `HASH` | 1024 | `{port}` → `{verdict}` | per program |
| `conntrack_map` | `LRU_HASH` | 65,536 | `struct conn_key` → `struct conn_state` | **both programs** |
| `events` | `RINGBUF` | 8 MiB | `struct event` records | **both programs** |
| `.data` → `policy` | global | 1 | `policy_t` | per program |

Blocked and allowed entries share one map per key type, and the value's `verdict` (`RULE_VERDICT_DROP` / `RULE_VERDICT_ALLOW`) says which. Lookups return `RULE_VERDICT_NONE` when nothing matches; that value is never stored. Addresses and ports are stored in network byte order. The daemon converts once, at rule-load time, so the hot path never byte-swaps.

**Shared maps.** `conntrack_map` and `events` are declared in `shared_krings.h`, which both programs include, so each skeleton would create its own copy. `load_tc()` in `loader.c` points the egress skeleton at the ingress instances with `bpf_map__reuse_fd()`. That call has to happen between `__open()` and `__load()`, because once `__load()` creates a map it can't be swapped. Without it, egress would record flows into a copy that ingress never reads, and nothing would report an error. `tests/e2e/test_conntrack.py::test_programs_share_one_conntrack_map` guards against that regression.

### Per-packet flow

Both programs run the same steps. Egress differs in three ways: it receives an `__sk_buff` rather than an `xdp_md`, returns `TC_ACT_*` rather than `XDP_*`, and matches IP rules on the destination address rather than the source.

```
parse_ip()                 not IPv4/IPv6, or truncated  → pass, untouched
extract_transport_ports()  ports (TCP/UDP), echo id (ICMP/ICMPv6 echo), protocol
make_conn_key()            direction-independent flow key
lookup conntrack_map       established = entry exists && ct_is_live()
LOOKUP_IP_VERDICT          LPM lookup on saddr (ingress) / daddr (egress)
LOOKUP_PORT_VERDICT        hash lookup on dport, TCP/UDP only
policy                     read the global once, so decision and log agree
block_cause()              → drop: send_event(), XDP_DROP / TC_ACT_SHOT
                           → pass: ct_record(), XDP_PASS / TC_ACT_OK
```

Map lookups are macros (`LOOKUP_*_VERDICT`, `send_event`), because a map must appear literally at the call site for the verifier. Everything else is a `static __always_inline` function. The decision helpers live in `shared.h` as plain `static inline`, because bindgen and the userspace C tests parse that header too.

### The decision: `block_cause()`

The only place the priority order is written. First match wins:

1. IP rule says DROP → `BLOCK_CAUSE_IP_RULE`
2. port rule says DROP → `BLOCK_CAUSE_PORT_RULE`
3. established flow → pass
4. IP or port rule says ALLOW → pass
5. nothing matched → `BLOCK_CAUSE_DEFAULT_DENY` if the policy is deny, else pass

Putting DROP rules above established flows is deliberate. A new block takes effect at once, even on an open connection. If conntrack were checked first, an open flow would bypass the blocklist.

`C/tests/test_shared.c` checks all 36 input combinations.

### Connection tracking

The goal is to make `default_policy: "deny"` usable. The host can reach out and get replies; servers it allows can answer; nothing else gets in.

**Key.** `conn_key_init()` sorts the two endpoints so that both directions of a flow produce the same key: the larger (address, port) pair is always side `a`. Addresses are compared word by word in network order. The ordering means nothing numerically, but it is consistent, and consistency is all the key needs. When both addresses are equal, the ports break the tie. The function zeroes the whole struct first, explicit padding included, because the hash compares every byte.

| Protocol | Ports in the key |
|---|---|
| TCP, UDP | source and destination ports |
| ICMP / ICMPv6 echo request and reply | the echo id, as both ports, so a ping and its reply match |
| other ICMP, other protocols | 0, so all such traffic between two hosts shares one key |

**Recording.** Every packet that passes, in either direction, opens or refreshes its flow (`ct_record()`). The program already looked the entry up for the decision, so a refresh is a plain store through that pointer, with no helper call. Only a new flow pays for `bpf_map_update_elem`. Dropped packets never record anything: a blocked outbound packet must not open an inbound hole.

Recording in both directions is what makes it symmetric. Under ingress `deny`, replies to outbound connections get in. Under egress `deny`, replies to allowed inbound connections get out.

**Expiry.** It's lazy. `struct conn_state` holds only `last_seen_ns`, and `ct_is_live()` treats an entry older than its protocol's timeout as absent:

| Protocol | Idle timeout |
|---|---|
| TCP | 300 s |
| UDP | 60 s |
| ICMP, ICMPv6 | 30 s |
| other | 60 s |

A stale entry keeps its slot until LRU evicts it, which is what LRU is for. That means no userspace sweeper, no extra FFI and no map iteration, and expiry is exact at the moment of lookup.

One race is handled explicitly. Another CPU can refresh an entry between this CPU's clock read and its map read, leaving `last_seen_ns` slightly ahead of `now`. `ct_is_live()` counts that as live, instead of letting the unsigned subtraction wrap and call it expired.

**What V1 doesn't do:** track TCP state (SYN/FIN/RST), validate sequence numbers, or match ICMP errors to the flow they quote. See the README's Limitations section.

### Packet parsing details

- **IPv4:** the L4 header is found at `ihl * 4`, so IP options are handled.
- **IPv6:** the walk follows hop-by-hop, routing, destination-options and fragment headers, up to `MAX_IPV6_EXT_HDRS` (6). The verifier needs a bound. A packet with more extension headers is treated as having no L4 header: ports 0, filtered by IP rules and the policy.
- **ICMP / ICMPv6:** the first 8 bytes of an echo message have the same layout in both, declared locally as `struct icmp_echo_hdr`. `<linux/icmp.h>` pulls in glibc socket headers that don't build for the BPF target.
- **Port rules apply to TCP and UDP only.** Without that guard, an ICMP payload byte sitting where a port would be could match a port rule.

### Event emission

Each drop reserves a `struct event` in the ring buffer. It carries the addresses, ports, protocol, direction, IP family, and two fields that explain the drop:

- `cause`: the answer, i.e. what `block_cause()` returned.
- `reason`: the inputs, packed by `PACK_REASON()` as one decimal digit each: `ip_verdict × 100 + port_verdict × 10 + policy`. For example, `120` means IP rule DROP, no port rule, policy allow.

`_Static_assert`s check that every field fits its digit and the largest code fits a `__u8`. The C tests pin all 18 codes, and `Rust_US/src/event/tests.rs` decodes the same 18.

---

## 3. The loader and the FFI boundary

`loader.c` compiles to a static library. The Rust crate links it directly, along with the system libbpf: no subprocess and no IPC. `build.rs` adds the link directives, runs bindgen on `loader.h`, and refuses to build when `shared.h` or `loader.h` is newer than `libloader.a`.

| `loader.h` | Does |
|---|---|
| `load_epbf(ifname)` | Allocate the loader state, load and attach both programs, share the maps |
| `get_bpf_obj()` | Return the loader state as an opaque handle |
| `manage_{ipv4,ipv6,port}_rule(key, verdict, action, direction)` | Upsert (DROP or ALLOW) or delete one rule |
| `manage_policy(policy, direction)` | Write the program's `policy` global through `skel->data`; it applies from the next packet |
| `poll_logs(handle, events, cap, ms)` | Wait up to `ms` and copy up to `cap` events into the caller's buffer. Returns the count, or a negative errno |
| `cleanup(handle)` | Free the ring buffer and destroy both skeletons, which detaches them |

**Attachment.** Ingress attaches with `bpf_program__attach_xdp`. Egress uses `bpf_program__attach_tcx`, which needs kernel 6.6 or later. Both return a `bpf_link` the skeleton owns. A link is an fd, so the kernel detaches the program when the process dies for any reason.

**Polling.** `ring_buffer__poll()` invokes a callback per record. The callback copies each record into the caller's array. When the array is full it returns a negative value, which stops the poll after the record it just stored, and the rest wait for the next call. A record with an unexpected size is skipped rather than failing the poll, since a failure would throw away the batch collected so far. `-EINTR`, from a signal arriving during `epoll_wait`, is reported as "no events" rather than as an error.

**State.** The loader keeps one process-wide state struct, so one daemon serves one interface. Rule calls and polling can run concurrently: rule calls only issue `bpf(2)` syscalls on map fds, each of which is atomic, and polling is serialised by a mutex inside the loader.

---

## 4. The daemon

### Tasks

```
SIGHUP task  ──AppEvent::ReloadConfig──►┐
Ctrl-C task  ──AppEvent::Shutdown──────►├─► central event loop ──► EPBFProgram (Arc)
                                         │                              ▲
log writer task ◄── mpsc ── event loop   │                              │
                ◄── mpsc ── poll thread ─┘    spawn_blocking: poll_logs(50 ms) in a loop
```

- **Signal tasks do no work.** Each one sends an `AppEvent`, and the single event loop acts on it. Two signals can't race to reload rules.
- **The poll loop runs on `spawn_blocking`,** because `ring_buffer__poll` blocks in `epoll_wait`. It hands events to the log writer with `try_send`, so a slow disk can never stall the drain. If the loader reports an error, the loop logs it and backs off for 500 ms rather than spinning.
- **`EPBFProgram`** is the only code that calls the loader. Its one lock, `Mutex<Option<Rules>>`, serialises reloads. Polling and reloading touch disjoint loader state, so they share no Rust lock.

### Rule reload: only the difference reaches the kernel

`Rules::get_diff(current, new)` takes a set difference in both directions for each of the six lists (blocked/allowed × IPv4/IPv6/ports) in each direction. An unchanged rule costs no syscalls. `reload_rules` applies the **deletes before the adds**. Blocked and allowed share one map per key type, so an entry moving from blocked to allowed appears in both halves of the diff. Upserting first would store ALLOW, and the delete would then remove it. The policy is written on every reload; it's a single store.

Rule files are validated before anything touches the kernel. CIDRs are normalised (host bits zeroed), and an entry in both a blocked and an allowed list is refused. At startup that's fatal. On reload the old rules stay loaded, and the log says why.

### Event log

`log_writer.rs` is an mpsc channel feeding one task that owns a `BufWriter`. It flushes every 3 seconds, and when the last sender is dropped. Shutdown order matters, and `main` follows it:

1. stop the poll loop
2. await it
3. drop every sender
4. await the writer, which then flushes and exits
5. drop the last `Arc<EPBFProgram>`, which detaches the programs
