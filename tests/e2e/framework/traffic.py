import select
import subprocess
from scapy.all import Ether, IP, IPv6
from framework.config import CONFIG, TestConfig

READY = "READY"
# Upper bound for the sniffer subprocess to import scapy and open its socket.
SNIFFER_START_TIMEOUT = 10.0
# Sender exit code: the local TC egress hook dropped the frame. A TC_ACT_SHOT
# on egress makes dev_queue_xmit() return NET_XMIT_DROP, which the packet
# socket reports to sendp() as ENOBUFS.
SEND_DROPPED = 3


class TrafficEngine:
    def __init__(self, config: TestConfig = CONFIG):
        self.cfg = config

    def craft_ether(self, is_ingress=True) -> Ether:
        """Helper to create Ethernet header with configured MAC addresses"""
        if is_ingress:
            return Ether(src=self.cfg.client.mac, dst=self.cfg.firewall.mac)
        else:
            return Ether(src=self.cfg.firewall.mac, dst=self.cfg.client.mac)

    def _wait_ready(self, proc: subprocess.Popen, name: str):
        ready, _, _ = select.select([proc.stdout], [], [], SNIFFER_START_TIMEOUT)
        line = proc.stdout.readline().strip() if ready else ""
        if line != READY:
            proc.kill()
            proc.wait()
            raise RuntimeError(
                f"{name} did not become ready within {SNIFFER_START_TIMEOUT}s "
                f"(got {line!r}, exit code {proc.returncode})"
            )

    def _start_sender(self, pkt, endpoint) -> subprocess.Popen:
        """Start a sender in `endpoint`'s netns with scapy already imported.

        It prints READY, then sends the packet when a line arrives on stdin.
        """
        pkt_hex = bytes(pkt).hex()  # hex keeps the packet safe to pass on the command line
        send_code = (
            "import errno, sys\n"
            "from scapy.all import sendp, Ether\n"
            f"frame = Ether(bytes.fromhex({pkt_hex!r}))\n"
            f"print({READY!r}, flush=True)\n"
            "sys.stdin.readline()\n"
            "try:\n"
            f"    sendp(frame, iface={endpoint.iface_name!r}, verbose=False)\n"
            "except OSError as e:\n"
            "    if e.errno != errno.ENOBUFS:\n"
            "        raise\n"
            f"    raise SystemExit({SEND_DROPPED})\n"
        )
        proc = subprocess.Popen(
            ["ip", "netns", "exec", endpoint.ns_name, "python3", "-c", send_code],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        )
        self._wait_ready(proc, "sender")
        return proc

    def _start_sniffer(self, bpf_filter: str, timeout: float, endpoint) -> subprocess.Popen:
        """Start a sniffer on `endpoint`'s interface and block until it is listening.

        The sniffer prints READY from scapy's started_callback, which fires only
        after the capture socket is open. Sending before that point would make a
        passed packet look like a dropped one.
        """
        sniffer_code = (
            "from scapy.all import sniff\n"
            f"pkts = sniff(iface={endpoint.iface_name!r}, count=1, timeout={timeout}, "
            f"filter={bpf_filter!r}, started_callback=lambda: print({READY!r}, flush=True))\n"
            "raise SystemExit(0 if pkts else 1)\n"
        )
        proc = subprocess.Popen(
            ["ip", "netns", "exec", endpoint.ns_name, "python3", "-c", sniffer_code],
            stdout=subprocess.PIPE,
            text=True,
        )
        self._wait_ready(proc, "sniffer")
        return proc

    def send_and_check(self, pkt, expect_dropped=True, timeout=None, egress=False):
        """Send `pkt` across the veth pair and report whether it met the expectation.

        Ingress (default): sent from the client, sniffed on the firewall side,
        after XDP. Egress: sent from the firewall, through its TC egress hook,
        and sniffed on the client side. Build the frame with
        craft_ether(is_ingress=not egress) so the MACs match the direction.
        """
        timeout = timeout or self.cfg.default_timeout
        sender_end, sniffer_end = (
            (self.cfg.firewall, self.cfg.client) if egress else (self.cfg.client, self.cfg.firewall)
        )

        if IP in pkt:
            bpf_filter = f"ip src {pkt[IP].src} and ip dst {pkt[IP].dst}"
        elif IPv6 in pkt:
            bpf_filter = f"ip6 src {pkt[IPv6].src} and ip6 dst {pkt[IPv6].dst}"
        else:
            bpf_filter = ""

        # The sender imports scapy up front too, then waits for "go" on stdin, so
        # the packet goes out immediately instead of ~0.7 s into the sniff window.
        sender = self._start_sender(pkt, sender_end)
        try:
            sniff_proc = self._start_sniffer(bpf_filter, timeout, sniffer_end)
        except Exception:
            sender.kill()
            sender.wait()
            raise

        sender.communicate("go\n", timeout=SNIFFER_START_TIMEOUT)
        # Only egress has a hook on the sender's own interface; on ingress the
        # client has none, so ENOBUFS there is a harness problem.
        dropped_at_send = egress and sender.returncode == SEND_DROPPED
        if sender.returncode != 0 and not dropped_at_send:
            sniff_proc.kill()
            sniff_proc.wait()
            raise RuntimeError(f"packet sender failed with exit code {sender.returncode}")

        # Still wait out the sniffer: a drop reported at send must also mean
        # nothing arrived on the other side.
        packet_received = sniff_proc.wait() == 0
        if dropped_at_send and packet_received:
            raise RuntimeError("sendp reported an egress drop, but the packet arrived anyway")

        if expect_dropped:
            return not packet_received
        else:
            return packet_received
