# Development

Setting up a machine, building, testing and debugging. How the code works is in [architecture.md](architecture.md).

---

## 1. Toolchain

Linux only, with **kernel ≥ 6.6** (tcx links) and **libbpf ≥ 1.3**. Ubuntu 24.04 and Debian 13 qualify as they come. Ubuntu 22.04 ships libbpf 0.5, which lacks `bpf_program__attach_tcx`.

### Debian / Ubuntu, with sudo

```bash
sudo tests/bootstrap_env.sh               # installs everything below, then checks the kernel
sudo tests/bootstrap_env.sh --check-only  # checks only
```

The script installs `clang llvm libbpf-dev libelf-dev zlib1g-dev libclang-dev iproute2 make pkg-config python3-venv`. Ubuntu's `bpftool` package is a wrapper that needs `linux-tools-$(uname -r)`, so the script installs the static upstream `bpftool` into `/usr/local/bin` instead. It then probes for namespaces, veth, and a real XDP attach of the built object. Rust is installed separately, as your own user:

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
```

### Without sudo (user-local toolchain)

Put `clang`, `bpftool`, libbpf and libclang under `~/.local`, then make them visible:

```bash
export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$PATH"
export C_INCLUDE_PATH="$HOME/.local/include:$HOME/.local/usr/include:$C_INCLUDE_PATH"
export LIBRARY_PATH="$HOME/.local/lib:$HOME/.local/usr/lib/x86_64-linux-gnu:$LIBRARY_PATH"
export LIBCLANG_PATH="$HOME/.local/lib"   # only if bindgen cannot find libclang
```

Running the firewall and the E2E suite still needs root. Under `sudo`, `PATH` is reset to `secure_path`, so a `bpftool` in `~/.local/bin` isn't visible to root. The one E2E test that uses it skips itself.

---

## 2. Build

```bash
make -C C                     # target/*.o → *.skel.h → libloader.a
(cd Rust_US && cargo build)   # bindgen from loader.h + shared.h, links libloader.a and libbpf
```

- **Order matters, and only part of it is enforced.** `build.rs` fails if `libloader.a` is missing, or older than `shared.h` or `loader.h`. It does not notice changes to `loader.c` or the `.c` programs, so run `make -C C` after any change under `C/`.
- `make -C C clean` removes `C/target/` entirely.
- The Makefile passes `-I/usr/include/$(uname -m)-linux-gnu` for the BPF build, and `build.rs` does the same for bindgen. Both assume glibc's multiarch layout. musl distros aren't supported.

---

## 3. Tests

| Layer | Command | Root | Count |
|---|---|---|---|
| C truth tables | `make -C C test` | no | 36 `block_cause` + 18 `PACK_REASON` cases, 25 conntrack checks |
| Rust unit tests | `cd Rust_US && cargo test` | no | 29 |
| End to end | `sudo python3 -m pytest tests/e2e -v` | yes | 36 |

### C truth tables (`C/tests/test_shared.c`)

These test the pure functions in `shared.h` in userspace: the drop decision, the reason packing, conntrack key canonicalisation (both directions, IPv6, equal addresses, padding) and expiry boundaries. The tables are written out in full on purpose. A loop that computed the expected answer would be a second copy of the code under test.

### Rust unit tests (`Rust_US/src/*/tests.rs`)

Rule parsing, normalisation, conflict validation and diffing (`rules`). Decoding of all 18 reason codes, and golden `Display` lines that the E2E log parser depends on (`event`). The policy mapping onto the C enum (`epbf`). Nothing here loads a BPF program.

### End to end (`tests/e2e/`)

Each test builds a fresh topology, starts the real daemon, sends crafted packets with scapy, and checks both whether the packet arrived and what the daemon logged.

```
ns_client                         ns_fw
veth_c  192.168.100.2  ◄──────►   veth_fw  192.168.100.1   ← XDP + TC attached here
        2001:db8:100::2                    2001:db8:100::1
```

| File | Job |
|---|---|
| `framework/topology.py` | Two namespaces, a veth pair, addresses, static ARP/NDP entries |
| `framework/daemon.py` | Writes `config.yaml` / `rules.json` into a temp dir, runs the binary inside `ns_fw`, sends SIGHUP and SIGINT |
| `framework/traffic.py` | Sender and sniffer subprocesses in the right namespaces. The sniffer reports ready only once its capture socket is open |
| `framework/log_parser.py` | Parses `blocked.log` and polls for a matching event, because the log flushes every 3 s |
| `framework/rules.py` | `make_rules()` / `ruleset()` helpers that always write `default_policy` |
| `test_conntrack.py` | Replies admitted under deny, in both directions; exact port pairs; ICMP echo ids; a DROP beating an open flow; one shared map |

Two harness details worth knowing:

- **Ingress** packets go from `ns_client` and are sniffed in `ns_fw`, after XDP. **Egress** packets go from `ns_fw` through the TC hook and are sniffed in `ns_client`.
- **An egress drop shows up as `ENOBUFS` on the sender.** `TC_ACT_SHOT` makes `dev_queue_xmit()` return `NET_XMIT_DROP`, which the packet socket reports as `ENOBUFS`. The harness counts that as the drop, then still checks that nothing arrived on the other side.

Run a single file or test:

```bash
sudo python3 -m pytest tests/e2e/test_conntrack.py -v
sudo python3 -m pytest "tests/e2e/test_conntrack.py::test_new_drop_rule_beats_an_open_flow" -v
```

Build both sides first; the harness runs `Rust_US/target/debug/Rust_US`. The suite needs `pytest`, `scapy` and `pyyaml` for the Python that root runs (`tests/requirements.txt`).

---

## 4. Debugging

```bash
sudo bpftool prog show name xdp_prog                  # is it attached? note its map_ids
sudo bpftool map show name conntrack_map              # exactly one while the daemon runs
sudo bpftool map dump name conntrack_map | head       # live flows (key bytes, last_seen_ns)
sudo bpftool map dump name ingress_port_rule_table    # rules as the kernel holds them
```

If a crashed run left something attached (normally `bpf_link` prevents that):

```bash
sudo ip link set dev <iface> xdp off
sudo bpftool net show dev <iface>                     # tcx programs show up here too
```

---

## 5. CI

`.github/workflows/rust.yml`, on `ubuntu-24.04`:
1. install the toolchain, plus the static bpftool
2. `make -C C`
3. `make -C C test`
4. `cargo build --locked`, `cargo fmt --check` and `cargo test --locked`

None of it needs root. The E2E suite needs root and network namespaces, so it runs locally.
