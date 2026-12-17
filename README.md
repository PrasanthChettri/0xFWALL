# 0xFWALL

A stateful Linux firewall built on eBPF. Packets are filtered at two kernel hooks before they reach a socket: **XDP** on ingress, **TC (tcx)** on egress. A Rust daemon owns the lifecycle and drives the kernel side through a small C/libbpf loader linked in over FFI.

---

## Architecture

```
                     ┌───────────────────────────────────────────────────┐
                     │                   Linux kernel                    │
                     │                                                   │
 inbound packet ────►│  XDP hook   xdp_prog   ── XDP_DROP / XDP_PASS     │
                     │      │                                            │
                     │      ▼            BPF maps                        │
                     │   network     ┌───────────────────────────────┐   │
                     │   stack       │ rule maps   LPM trie (v4, v6) │   │
                     │               │             hash (ports)      │   │
 outbound packet ◄───│  TC hook    tc_prog    ── TC_ACT_SHOT / OK    │   │
                     │               │ conntrack   LRU hash, shared  │   │
                     │               │ events      ring buffer, shared│  │
                     │               └───────────────┬───────────────┘   │
                     └───────────────────────────────┼───────────────────┘
                                                     │ libbpf
                     ┌───────────────────────────────▼───────────────────┐
                     │  C/loader.c → libloader.a                         │
                     │  open/load/attach both skeletons, share maps,     │
                     │  rule map CRUD, policy writes, ring-buffer poll   │
                     └───────────────────────────────┬───────────────────┘
                                                     │ extern "C" (bindgen)
                     ┌───────────────────────────────▼───────────────────┐
                     │  Rust_US (tokio)                                  │
                     │  rules.json → diff → only changed rules to kernel │
                     │  SIGHUP reload, async buffered event log          │
                     └───────────────────────────────────────────────────┘
```

Every struct, constant and decision rule that both sides need is defined once in `C/shared.h`. The kernel decides why a packet is dropped and logs that answer. The Rust side gets the same types and constants from bindgen and only decodes. No filtering logic is written twice.

More detail: [documentation/architecture.md](documentation/architecture.md).

---

## Features

- **Two hooks.** XDP drops inbound packets before the kernel allocates an `sk_buff`. TC filters outbound traffic on the transmit path.
- **Stateful filtering.** Every packet either hook lets through records its flow in a shared conntrack map. Under `default_policy: "deny"`, replies to connections the host opened still get in, and replies to allowed inbound connections still get out. TCP, UDP, and ICMP/ICMPv6 echo (paired by echo id) are tracked, each with its own idle timeout.
- **Default policy per direction.** `allow` or `deny`, switchable at runtime.
- **Allow and block lists** for IPv4 CIDRs, IPv6 CIDRs and ports. CIDR matching is a single LPM-trie lookup, so a `/8` costs the same as a `/32`, and the most specific prefix wins.
- **IPv6, including extension headers.** Hop-by-hop, routing, destination-options and fragment headers are walked, up to 6.
- **Live reload on SIGHUP.** The new rule set is diffed against the loaded one, and only the changed entries are written to the kernel. A malformed or conflicting file is rejected, and the old rules stay in place.
- **Event log with the reason.** Every drop is logged with its cause (IP rule, port rule, default deny) and the inputs that produced it.
- **Safe detach.** Programs are attached through `bpf_link`, so they detach when the daemon exits, even on `SIGKILL` or a panic.

### How a packet is decided

One function, `block_cause()` in `C/shared.h`, decides for both hooks. The first match wins:

1. IP rule says **DROP** → drop
2. port rule says **DROP** → drop
3. packet belongs to an **established flow** → pass
4. IP or port rule says **ALLOW** → pass
5. nothing matched → `default_policy`

So a DROP always beats an open flow. Blocking a peer takes effect at once, even mid-connection. Ingress rules match the **source** address and egress rules the **destination** address. Port rules match the destination port, for TCP and UDP.

---

## Requirements

- Linux **kernel ≥ 6.6**: egress attaches with tcx links (`bpf_program__attach_tcx`).
- **libbpf ≥ 1.3**, plus `clang` with the BPF target, `bpftool` (for `gen skeleton`), `libelf`, `zlib` and `libclang` (for bindgen). Ubuntu 24.04 and Debian 13 work as they come; Ubuntu 22.04's libbpf is too old.
- A Rust toolchain (edition 2024, stable).
- Root, or `CAP_BPF` + `CAP_NET_ADMIN`, to run it.

`sudo tests/bootstrap_env.sh` installs the toolchain on Debian/Ubuntu and checks that the kernel can host both hooks. See [documentation/development.md](documentation/development.md).

---

## Build

```bash
make -C C                    # BPF objects, skeletons, C/target/libloader.a
(cd Rust_US && cargo build)  # the daemon; build.rs links libloader.a and runs bindgen
```

Run `make -C C` again whenever anything under `C/` changes. `cargo build` refuses to link a `libloader.a` that is older than `shared.h` or `loader.h`.

---

## Configure

Both files are read from the daemon's working directory.

**`Rust_US/config.yaml`**

```yaml
rules_path: "rules.json"
log_path:   "blocked.log"
interface:  "eth0"        # both hooks attach to this interface
```

**`Rust_US/rules.json`**: a host that accepts SSH and nothing else unsolicited, and can talk out freely:

```json
{
  "ingress": {
    "default_policy": "deny",
    "allowed_ports": [22],
    "blocked_ipv4": ["203.0.113.0/24"]
  },
  "egress": {
    "default_policy": "allow",
    "blocked_ports": [25]
  }
}
```

| Key (per direction) | Meaning |
|---|---|
| `default_policy` | `"allow"` or `"deny"` for packets no rule matches. **Defaults to `"deny"` if omitted.** |
| `blocked_ipv4`, `blocked_ipv6` | CIDRs to drop. Host bits are ignored (`1.2.3.10/24` is `1.2.3.0/24`). |
| `allowed_ipv4`, `allowed_ipv6` | CIDRs to let through under `deny`. |
| `blocked_ports`, `allowed_ports` | Destination ports, TCP and UDP. |

Every list is optional. The same entry in both a `blocked_*` and an `allowed_*` list is refused: startup exits, and a reload keeps the old rules. Overlapping CIDRs of different lengths are fine, because the most specific one wins.

> **Before you try `deny` on a remote machine:** keep your SSH port in `ingress.allowed_ports`. Under ingress `deny`, conntrack lets in replies to connections the host opened. Anything the host didn't ask for needs an explicit allow, including DHCP offers (UDP 68) and IPv6 neighbour discovery (see [Limitations](#limitations)).

---

## Run

```bash
cd Rust_US
sudo ./target/debug/Rust_US
tail -f blocked.log
```

- **Reload rules:** edit `rules.json`, then `sudo kill -HUP $(pgrep -x Rust_US)` (or `sudo python3 reload_firewall.py`). The log says `reloaded rules`, or why it refused.
- **Stop:** `Ctrl-C` / `SIGINT`. The poll loop stops, the log is flushed and both programs detach.

### Log format

```
[2026-12-17 11:32:01.443] [INFO] loaded rules
[2026-12-17 11:32:09.887] [EVENT] ID: 81231904417245 | TYPE: 1  | SRC: 203.0.113.9                            :51514 | DST: 192.168.1.20                           :   22 | PROTO:   6 | REASON: IP_BLOCK_INGRESS_V4 (ip=DROP port=ALLOW policy=deny)
[2026-12-17 11:32:15.002] [EVENT] ID: 81237019236114 | TYPE: 1  | SRC: 198.51.100.4                           :40000 | DST: 192.168.1.20                           : 8080 | PROTO:   6 | REASON: DEFAULT_DENY_INGRESS (ip=NONE port=NONE policy=deny)
```

| Field | Meaning |
|---|---|
| `ID` | Kernel monotonic time of the drop, in ns (`bpf_ktime_get_ns`) |
| `TYPE` | 1 ingress, 2 egress |
| `PROTO` | IP protocol number: 6 TCP, 17 UDP, 1 ICMP, 58 ICMPv6 |
| `SRC` / `DST` | Address (padded to 39 characters, room for any IPv6 address) and port. The port is the TCP/UDP port, the echo id for ICMP echo, or 0 for other ICMP |
| `REASON` | `IP_BLOCK_{INGRESS,EGRESS}_V{4,6}`, `PORT_BLOCK_{INGRESS,EGRESS}`, `DEFAULT_DENY_{INGRESS,EGRESS}` |
| `(ip= port= policy=)` | What the decision saw: each rule verdict `DROP` / `ALLOW` / `NONE`, and the policy |

The writer flushes every 3 seconds, so a line can appear up to 3 s after the drop.

---

## Tests

| Layer | Command | Root | What it covers |
|---|---|---|---|
| C truth tables | `make -C C test` | no | `block_cause()` on all 36 input combinations, all 18 `PACK_REASON` codes, conntrack key canonicalisation and expiry |
| Rust unit tests | `cd Rust_US && cargo test` | no | rule parsing, validation and diffing; event decoding against golden log lines |
| End to end | `sudo python3 -m pytest tests/e2e -v` | yes | 36 tests: the real daemon on a veth pair between two network namespaces, with scapy sending crafted packets each way |

CI runs the first two on every push. The E2E suite needs root and namespaces, so it runs locally.

---

## Layout

```
C/
  shared.h            types, constants, block_cause(), conntrack helpers: shared with Rust via bindgen
  shared_krings.h     the maps both programs share: events ring buffer, conntrack_map
  epbf_helpers.h      packet parsing, map lookups, event emission
  epbf_xdp_ingress.c  XDP program
  epbf_tc_egress.c    TC egress program
  loader.c, loader.h  libbpf loader, compiled to libloader.a; loader.h is the FFI surface
  tests/test_shared.c userspace truth tables for shared.h
Rust_US/
  src/epbf.rs         EPBFProgram: the only caller of the C loader
  src/rules.rs        rules.json parsing, validation, diffing
  src/event.rs        decoding block events into log lines
  src/main.rs         tokio runtime, signal handling, poll loop
tests/
  bootstrap_env.sh    toolchain install and kernel preflight
  e2e/                netns + scapy end-to-end suite
documentation/        architecture and development guides
```

---

## Limitations

- **Conntrack only records that a flow was seen.** There is no TCP state machine, so a flow stays open for its idle timeout (TCP 5 min, UDP 60 s, ICMP 30 s) even after FIN or RST, and sequence numbers are not checked.
- **ICMP errors aren't matched to the flow they report on.** A "port unreachable" for an outbound UDP packet is treated as new inbound traffic.
- **IPv6 neighbour discovery** isn't a flow conntrack can match: solicitations go to a multicast address, but adverts come back unicast. Under ingress `deny`, allow your on-link IPv6 peers or keep ingress on `allow`.
- **Every new flow is a map insert,** and the map holds 65,536 flows (LRU). A flood of spoofed flows can evict real ones, and under ingress `deny` their replies are then dropped.
- **No ICMP-specific rules.** ICMP is filtered by IP rules and the policy only.
- **Fragments aren't reassembled.** A non-first fragment has no L4 header, but the parser still reads ports at the L4 offset, so port rules and conntrack see payload bytes for it. In practice it is dropped under `deny` and passed under `allow`.
- **One interface per daemon,** and a single process-wide loader instance.
- **Observability is the log file.** No counters, metrics or status CLI.
