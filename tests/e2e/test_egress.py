"""Egress: the TC hook on the firewall's interface, which matches on the
destination address and destination port of outgoing packets."""
from scapy.all import IP, IPv6, TCP

from framework.rules import make_rules, ruleset


def _out(firewall, l3):
    """A frame leaving the firewall towards the client."""
    return firewall["traffic"].craft_ether(is_ingress=False) / l3


def test_egress_blocked_ipv4_dst(firewall):
    cfg = firewall["config"]
    firewall["daemon"].start(make_rules(egress=ruleset(blocked_ipv4=[f"{cfg.client.ipv4}/32"])))

    pkt = _out(firewall, IP(src=cfg.firewall.ipv4, dst=cfg.client.ipv4) / TCP(dport=80, flags="S"))
    assert firewall["traffic"].send_and_check(pkt, expect_dropped=True, egress=True)
    firewall["logger"].assert_event("IP_BLOCK_EGRESS_V4", src=cfg.firewall.ipv4, dst=cfg.client.ipv4,
                                     detail="ip=DROP port=NONE policy=allow")

    # A /32 blocks only that host.
    other = _out(firewall, IP(src=cfg.firewall.ipv4, dst="192.168.100.3") / TCP(dport=80, flags="S"))
    assert firewall["traffic"].send_and_check(other, expect_dropped=False, egress=True)


def test_egress_blocked_ipv6_dst(firewall):
    cfg = firewall["config"]
    firewall["daemon"].start(make_rules(egress=ruleset(blocked_ipv6=[f"{cfg.client.ipv6}/128"])))

    pkt = _out(firewall, IPv6(src=cfg.firewall.ipv6, dst=cfg.client.ipv6) / TCP(dport=80, flags="S"))
    assert firewall["traffic"].send_and_check(pkt, expect_dropped=True, egress=True)
    firewall["logger"].assert_event("IP_BLOCK_EGRESS_V6", src=cfg.firewall.ipv6, dst=cfg.client.ipv6,
                                     detail="ip=DROP port=NONE policy=allow")


def test_egress_blocked_port(firewall):
    cfg = firewall["config"]
    firewall["daemon"].start(make_rules(egress=ruleset(blocked_ports=[443])))

    blocked = _out(firewall, IP(src=cfg.firewall.ipv4, dst=cfg.client.ipv4) / TCP(dport=443, flags="S"))
    assert firewall["traffic"].send_and_check(blocked, expect_dropped=True, egress=True)
    firewall["logger"].assert_event("PORT_BLOCK_EGRESS", dst=cfg.client.ipv4, dport=443, proto=6,
                                     detail="ip=NONE port=DROP policy=allow")

    allowed = _out(firewall, IP(src=cfg.firewall.ipv4, dst=cfg.client.ipv4) / TCP(dport=80, flags="S"))
    assert firewall["traffic"].send_and_check(allowed, expect_dropped=False, egress=True)


def test_ingress_rules_do_not_apply_to_egress(firewall):
    """Ingress and egress have separate maps: blocking a source on ingress
    must not stop the firewall sending to it."""
    cfg = firewall["config"]
    firewall["daemon"].start(make_rules(ingress=ruleset(blocked_ipv4=[f"{cfg.client.ipv4}/32"],
                                                        blocked_ports=[80])))

    pkt = _out(firewall, IP(src=cfg.firewall.ipv4, dst=cfg.client.ipv4) / TCP(dport=80, flags="S"))
    assert firewall["traffic"].send_and_check(pkt, expect_dropped=False, egress=True)
