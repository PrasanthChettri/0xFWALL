#!/usr/bin/env bash
#
# 0xFWALL - test bed bootstrap & preflight
#
# Installs the toolchain the E2E suite needs, then asserts that this kernel can
# actually host the thing under test: XDP on ingress, clsact/TC BPF on egress,
# BPF ring buffers, and network namespaces.
#
# Usage:
#   sudo ./tests/bootstrap_env.sh              # install toolchain, then check
#   sudo ./tests/bootstrap_env.sh --check-only # assert only, install nothing
#
# Exits non-zero if any hard requirement is missing, so a CI job or a wrapper
# script can gate on it.

set -uo pipefail

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ARCH="$(uname -m)"
DO_INSTALL=1
FAILURES=0
WARNINGS=0

while [ $# -gt 0 ]; do
    case "$1" in
        --check-only|--no-install) DO_INSTALL=0 ;;
        -h|--help) sed -n '2,14p' "${BASH_SOURCE[0]}"; exit 0 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
    shift
done

pass() { printf '  \033[32m[ok]\033[0m   %s\n' "$*"; }
warn() { printf '  \033[33m[warn]\033[0m %s\n' "$*"; WARNINGS=$((WARNINGS + 1)); }
fail() { printf '  \033[31m[FAIL]\033[0m %s\n' "$*"; FAILURES=$((FAILURES + 1)); }
step() { printf '\n\033[1m[+] %s\033[0m\n' "$*"; }

if [ "$(id -u)" -ne 0 ]; then
    echo "[-] Must run as root: network namespaces, veth probes and apt all need it." >&2
    echo "    sudo $0 $*" >&2
    exit 1
fi

# ---------------------------------------------------------------------------
# 1. Distro sanity
#
# The build hardcodes glibc's multiarch include layout in two places
# (C/Makefile CFLAGS_BPF and Rust_US/build.rs), so a musl distro cannot
# compile this tree unmodified.
# ---------------------------------------------------------------------------
step "Distro & libc"

. /etc/os-release 2>/dev/null || true
echo "    ${PRETTY_NAME:-unknown} / kernel $(uname -r) / $ARCH"

if [ "${ID:-}" = "alpine" ] || ls /lib/ld-musl-* >/dev/null 2>&1; then
    fail "musl-based distro detected. C/Makefile and Rust_US/build.rs both pass
         -I/usr/include/$ARCH-linux-gnu, which only exists on glibc multiarch
         distros, and loader.c mixes <net/if.h> with <linux/if_link.h>, which
         collides on musl. Use Ubuntu 24.04 or Debian 13 instead."
    exit 1
fi

IS_DEBIAN_LIKE=0
case " ${ID:-} ${ID_LIKE:-} " in
    *" debian "*|*" ubuntu "*) IS_DEBIAN_LIKE=1 ;;
esac

if [ "$IS_DEBIAN_LIKE" -eq 1 ]; then
    pass "glibc / Debian-family (matches .github/workflows/rust.yml)"
else
    warn "not a Debian-family distro; skipping apt install, checks still run"
    DO_INSTALL=0
fi

# ---------------------------------------------------------------------------
# 2. Toolchain install
# ---------------------------------------------------------------------------
if [ "$DO_INSTALL" -eq 1 ]; then
    step "Installing toolchain via apt"
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq \
        clang llvm \
        libbpf-dev libelf-dev zlib1g-dev \
        libclang-dev \
        iproute2 make pkg-config curl ca-certificates \
        python3 python3-pip python3-venv \
        || fail "apt-get install failed"
    pass "packages installed"

    # Ubuntu has no standalone bpftool package; its linux-tools wrapper needs
    # linux-tools-$(uname -r), which never exists for WSL or other custom
    # kernels. Fall back to the upstream static release.
    if ! bpftool version >/dev/null 2>&1; then
        BPFTOOL_VER="v7.5.0"
        case "$ARCH" in
            x86_64)  BPFTOOL_ARCH=amd64 ;;
            aarch64) BPFTOOL_ARCH=arm64 ;;
            *)       BPFTOOL_ARCH="" ;;
        esac
        if [ -n "$BPFTOOL_ARCH" ]; then
            TMP_BPFTOOL="$(mktemp -d)"
            if curl -fsSL -o "$TMP_BPFTOOL/bpftool.tar.gz" \
                 "https://github.com/libbpf/bpftool/releases/download/$BPFTOOL_VER/bpftool-$BPFTOOL_VER-$BPFTOOL_ARCH.tar.gz" &&
               tar -xzf "$TMP_BPFTOOL/bpftool.tar.gz" -C "$TMP_BPFTOOL" &&
               install -m 0755 "$TMP_BPFTOOL/bpftool" /usr/local/bin/bpftool; then
                pass "bpftool $BPFTOOL_VER installed to /usr/local/bin (static upstream build)"
            else
                fail "could not download static bpftool $BPFTOOL_VER"
            fi
            rm -rf "$TMP_BPFTOOL"
        else
            fail "no static bpftool for $ARCH - build it from github.com/libbpf/bpftool"
        fi
    fi
else
    step "Toolchain install skipped"
fi

# ---------------------------------------------------------------------------
# 3. Build prerequisites
# ---------------------------------------------------------------------------
step "Build prerequisites"

need_cmd() {
    if command -v "$1" >/dev/null 2>&1; then
        pass "$1 - $(command -v "$1")"
    else
        fail "$1 not found${2:+ ($2)}"
    fi
}

need_cmd clang "compiles the BPF objects"
need_cmd bpftool "generates the .skel.h headers"
need_cmd ar "archives libloader.a"
need_cmd make
need_cmd ip "network namespace + veth provisioning"
need_cmd tc "clsact qdisc for the egress hook"
need_cmd python3

if clang -target bpf -print-supported-cpus >/dev/null 2>&1; then
    pass "clang has the bpf target"
else
    fail "clang cannot target bpf - install the matching llvm package"
fi

if ! bpftool version >/dev/null 2>&1; then
    fail "bpftool is on PATH but does not run (Ubuntu's linux-tools wrapper with
         no tools for kernel $(uname -r)?) - re-run without --check-only to
         install the static build into /usr/local/bin"
elif bpftool gen help 2>&1 | grep -q skeleton; then
    pass "bpftool gen skeleton available"
else
    fail "this bpftool has no 'gen skeleton' - C/Makefile needs it"
fi

# Hardcoded in C/Makefile CFLAGS_BPF and Rust_US/build.rs bindgen clang_arg.
if [ -d "/usr/include/$ARCH-linux-gnu" ]; then
    pass "/usr/include/$ARCH-linux-gnu present (both build steps assume it)"
else
    fail "/usr/include/$ARCH-linux-gnu missing - install libc6-dev"
fi

if [ -f /usr/include/bpf/libbpf.h ]; then
    pass "libbpf headers present"

    # loader.c attaches with bpf_program__attach_tcx (libbpf >= 1.3) and
    # bpf_program__attach_xdp (libbpf >= 0.7). Ubuntu 22.04 ships libbpf
    # 0.5.0, which has neither - the link step fails there, not the compile.
    for sym in bpf_program__attach_tcx bpf_program__attach_xdp; do
        if grep -rq "$sym" /usr/include/bpf/libbpf.h; then
            pass "libbpf exposes $sym"
        else
            fail "libbpf is too old: no $sym in /usr/include/bpf/libbpf.h.
         loader.c needs libbpf >= 1.3. Ubuntu 22.04 (jammy) only offers
         0.5.0 - use Ubuntu 24.04, or build libbpf into ~/.local per
         documentation/development.md (user-local toolchain)."
        fi
    done
else
    fail "libbpf headers missing - install libbpf-dev"
fi

# bindgen 0.72 (Rust_US/build.rs) dlopens libclang at build time.
if ls /usr/lib/"$ARCH"-linux-gnu/libclang.so* /usr/lib/llvm-*/lib/libclang.so* \
     >/dev/null 2>&1; then
    pass "libclang present (bindgen needs it)"
else
    fail "libclang not found - install libclang-dev, or export LIBCLANG_PATH"
fi

if command -v cargo >/dev/null 2>&1; then
    pass "cargo - $(cargo --version 2>/dev/null)"
else
    # Deliberately not auto-installed: rustup under sudo would land in root's
    # home, not the developer's.
    warn "cargo not found. Install as the user who will build, not as root:
         curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y"
fi

# ---------------------------------------------------------------------------
# 4. Kernel configuration
#
# Advisory only - the config file may be absent or trimmed on cloud and WSL
# kernels. Section 5 is the authoritative check.
# ---------------------------------------------------------------------------
step "Kernel configuration"

KVER="$(uname -r)"
KMAJ="${KVER%%.*}"
KMIN="${KVER#*.}"; KMIN="${KMIN%%.*}"
# The binding floor is TCX, not the ring buffer: loader.c attaches the egress
# program with bpf_program__attach_tcx, and fd-based TCX links landed in 6.6.
# (BPF_MAP_TYPE_RINGBUF in C/shared_krings.h only needs 5.8.)
if [ "${KMAJ:-0}" -gt 6 ] 2>/dev/null ||
   { [ "${KMAJ:-0}" -eq 6 ] && [ "${KMIN:-0}" -ge 6 ]; } 2>/dev/null; then
    pass "kernel $KVER >= 6.6 (TCX links, required by loader.c)"
else
    fail "kernel $KVER is older than 6.6. loader.c attaches the egress program
         via bpf_program__attach_tcx, and TCX did not exist before 6.6.
         The ingress/XDP half would still work; egress cannot attach."
fi

KCONFIG=""
for candidate in "/boot/config-$KVER" /proc/config.gz /boot/config; do
    [ -r "$candidate" ] && { KCONFIG="$candidate"; break; }
done

kconfig_get() {
    if [ "${KCONFIG##*.}" = "gz" ]; then
        zcat "$KCONFIG" 2>/dev/null | grep -E "^$1=" | head -1
    else
        grep -E "^$1=" "$KCONFIG" 2>/dev/null | head -1
    fi
}

check_kconfig() {
    local opt="$1" why="$2" line
    line="$(kconfig_get "$opt")"
    case "$line" in
        "$opt=y") pass "$opt=y - $why" ;;
        "$opt=m") pass "$opt=m (module, autoloaded on demand) - $why" ;;
        *)        warn "$opt not enabled in $KCONFIG - $why" ;;
    esac
}

if [ -n "$KCONFIG" ]; then
    echo "    reading $KCONFIG"
    check_kconfig CONFIG_BPF_SYSCALL     "bpf() syscall"
    check_kconfig CONFIG_BPF_JIT         "program JIT"
    check_kconfig CONFIG_NET_XGRESS      "TCX attach point used by the egress hook"
    check_kconfig CONFIG_VETH            "veth pair between ns_client and ns_fw"
    check_kconfig CONFIG_NET_NS          "test topology isolation"

    # Not used by this project - loader.c goes through TCX, not the legacy
    # clsact/cls_bpf path. Reported only so a future move off TCX is informed.
    for legacy in CONFIG_NET_CLS_BPF CONFIG_NET_SCH_INGRESS; do
        line="$(kconfig_get "$legacy")"
        echo "    (fyi) ${line:-$legacy not set} - legacy clsact path, unused here"
    done
else
    warn "no readable kernel config (checked /boot/config-$KVER, /proc/config.gz);
         relying on the functional probes below"
fi

# ---------------------------------------------------------------------------
# 5. Functional probes - ground truth
#
# Builds the real topology shape the suite uses, then tears it down.
# ---------------------------------------------------------------------------
step "Functional probes"

PROBE_NS="fwall_probe_ns"
PROBE_VETH="fwall_probe0"
PROBE_PEER="fwall_probe1"

probe_cleanup() {
    ip link del "$PROBE_VETH" >/dev/null 2>&1
    ip netns del "$PROBE_NS"  >/dev/null 2>&1
}
trap probe_cleanup EXIT
probe_cleanup

# Harmless if built in or already loaded; needed where they are modules and
# nothing has triggered an autoload yet.
modprobe sch_ingress >/dev/null 2>&1
modprobe cls_bpf     >/dev/null 2>&1

if ip netns add "$PROBE_NS" >/dev/null 2>&1; then
    pass "network namespace create/delete"
else
    fail "cannot create a network namespace - the E2E topology cannot be built"
fi

if ip link add "$PROBE_VETH" type veth peer name "$PROBE_PEER" >/dev/null 2>&1; then
    pass "veth pair create"
    ip link set "$PROBE_VETH" up >/dev/null 2>&1

    # TCX links can only be created through bpf(), so there is no tc/ip
    # command that probes them. The kernel >= 6.6 and CONFIG_NET_XGRESS
    # checks above are the signal; this just confirms the qdisc layer is
    # sane and reports whether the legacy path is also available.
    if tc qdisc add dev "$PROBE_VETH" clsact >/dev/null 2>&1; then
        echo "    (fyi) clsact also attaches - legacy TC path available"
        tc qdisc del dev "$PROBE_VETH" clsact >/dev/null 2>&1
    else
        echo "    (fyi) clsact unavailable - fine, loader.c uses TCX instead"
    fi
else
    fail "cannot create a veth pair - install iproute2 / enable CONFIG_VETH"
fi

# Deep probe: attach the project's own objects if they have been built.
XDP_OBJ="$PROJECT_ROOT/C/target/epbf_xdp_ingress.o"

if [ ! -f "$XDP_OBJ" ]; then
    warn "C/target/*.o not built, skipping the real attach probe.
         Run 'make -C C' then re-run this script for the authoritative check."
elif ! ip link show "$PROBE_VETH" >/dev/null 2>&1; then
    warn "no probe interface, skipping the real attach probe"
elif ip link set dev "$PROBE_VETH" xdpgeneric obj "$XDP_OBJ" sec xdp >/dev/null 2>&1; then
    pass "real XDP object loads and attaches (generic mode)"
    ip link set dev "$PROBE_VETH" xdpgeneric off >/dev/null 2>&1
else
    fail "failed to attach $XDP_OBJ in generic XDP mode - the loader or verifier
         is rejecting it on this kernel. Reproduce with:
         ip link set dev $PROBE_VETH xdpgeneric obj $XDP_OBJ sec xdp"
fi

# ---------------------------------------------------------------------------
# 6. Python test dependencies
#
# Ubuntu 24.04 marks the system interpreter externally-managed (PEP 668), so
# the suite gets its own venv rather than --break-system-packages.
# ---------------------------------------------------------------------------
step "Python test environment"

VENV="$PROJECT_ROOT/tests/.venv"
REQS="$PROJECT_ROOT/tests/requirements.txt"

if [ "$DO_INSTALL" -eq 1 ] && [ -f "$REQS" ]; then
    if [ ! -x "$VENV/bin/python" ]; then
        python3 -m venv "$VENV" >/dev/null 2>&1 ||
            fail "python3 -m venv failed - install python3-venv"
    fi
    if [ -x "$VENV/bin/pip" ]; then
        "$VENV/bin/pip" install -q --upgrade pip >/dev/null 2>&1
        if "$VENV/bin/pip" install -q -r "$REQS"; then
            pass "pytest/scapy/pyyaml installed into tests/.venv"
            echo "    the suite needs root: sudo tests/.venv/bin/pytest tests/e2e/ -v"
        else
            fail "pip install -r tests/requirements.txt failed"
        fi
    fi
elif [ -x "$VENV/bin/pytest" ]; then
    pass "tests/.venv already present"
else
    warn "tests/.venv not built (install skipped)"
fi

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------
printf '\n\033[1m[=] Summary\033[0m\n'
if [ "$FAILURES" -eq 0 ]; then
    printf '    \033[32m%d failures\033[0m, %d warnings - this host can run the E2E suite.\n' \
        "$FAILURES" "$WARNINGS"
    printf '    Next: make -C C && (cd Rust_US && cargo build)\n'
    exit 0
fi

printf '    \033[31m%d failures\033[0m, %d warnings - fix the [FAIL] lines above first.\n' \
    "$FAILURES" "$WARNINGS"
exit 1
