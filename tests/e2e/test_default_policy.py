"""default_policy: what happens to a packet no rule matches, and how allow
rules open holes in a default-deny policy."""
from scapy.all import IP, IPv6, TCP

from framework.rules import make_rules, ruleset


def _in(firewall, l3):
    """A frame arriving at the firewall from the client side."""
    return firewall["traffic"].craft_ether() / l3


def _out(firewall, l3):
    """A frame leaving the firewall towards the client."""
    return firewall["traffic"].craft_ether(is_ingress=False) / l3


def test_ingress_default_deny_drops_unmatched(firewall):
    cfg = firewall["config"]
    firewall["daemon"].start(make_rules(ingress=ruleset("deny")))

    pkt = _in(firewall, IP(src=cfg.client.ipv4, dst=cfg.firewall.ipv4) / TCP(dport=80, flags="S"))
    assert firewall["traffic"].send_and_check(pkt, expect_dropped=True)
    firewall["logger"].assert_event("DEFAULT_DENY_INGRESS", src=cfg.client.ipv4, dport=80,
                                     detail="ip=NONE port=NONE policy=deny")


def test_ingress_default_allow_passes_unmatched(firewall):
    cfg = firewall["config"]
    firewall["daemon"].start(make_rules(ingress=ruleset("allow")))

    pkt = _in(firewall, IP(src=cfg.client.ipv4, dst=cfg.firewall.ipv4) / TCP(dport=80, flags="S"))
    assert firewall["traffic"].send_and_check(pkt, expect_dropped=False)


def test_egress_default_deny_drops_unmatched(firewall):
    cfg = firewall["config"]
    firewall["daemon"].start(make_rules(egress=ruleset("deny")))

    pkt = _out(firewall, IP(src=cfg.firewall.ipv4, dst=cfg.client.ipv4) / TCP(dport=80, flags="S"))
    assert firewall["traffic"].send_and_check(pkt, expect_dropped=True, egress=True)
    firewall["logger"].assert_event("DEFAULT_DENY_EGRESS", dst=cfg.client.ipv4, dport=80,
                                     detail="ip=NONE port=NONE policy=deny")


def test_allowed_ipv4_passes_default_deny(firewall):
    cfg = firewall["config"]
    firewall["daemon"].start(make_rules(ingress=ruleset("deny", allowed_ipv4=[f"{cfg.client.ipv4}/32"])))

    allowed = _in(firewall, IP(src=cfg.client.ipv4, dst=cfg.firewall.ipv4) / TCP(dport=80, flags="S"))
    assert firewall["traffic"].send_and_check(allowed, expect_dropped=False)

    stranger = _in(firewall, IP(src="10.9.9.9", dst=cfg.firewall.ipv4) / TCP(dport=80, flags="S"))
    assert firewall["traffic"].send_and_check(stranger, expect_dropped=True)
    firewall["logger"].assert_event("DEFAULT_DENY_INGRESS", src="10.9.9.9",
                                     detail="ip=NONE port=NONE policy=deny")


def test_allowed_ipv6_passes_default_deny(firewall):
    cfg = firewall["config"]
    firewall["daemon"].start(make_rules(ingress=ruleset("deny", allowed_ipv6=[f"{cfg.client.ipv6}/128"])))

    allowed = _in(firewall, IPv6(src=cfg.client.ipv6, dst=cfg.firewall.ipv6) / TCP(dport=80, flags="S"))
    assert firewall["traffic"].send_and_check(allowed, expect_dropped=False)

    stranger = _in(firewall, IPv6(src="2001:db8:100::99", dst=cfg.firewall.ipv6) / TCP(dport=80, flags="S"))
    assert firewall["traffic"].send_and_check(stranger, expect_dropped=True)
    firewall["logger"].assert_event("DEFAULT_DENY_INGRESS", src="2001:db8:100::99",
                                     detail="ip=NONE port=NONE policy=deny")


def test_allowed_port_passes_default_deny(firewall):
    cfg = firewall["config"]
    firewall["daemon"].start(make_rules(ingress=ruleset("deny", allowed_ports=[80])))

    allowed = _in(firewall, IP(src=cfg.client.ipv4, dst=cfg.firewall.ipv4) / TCP(dport=80, flags="S"))
    assert firewall["traffic"].send_and_check(allowed, expect_dropped=False)

    other = _in(firewall, IP(src=cfg.client.ipv4, dst=cfg.firewall.ipv4) / TCP(dport=81, flags="S"))
    assert firewall["traffic"].send_and_check(other, expect_dropped=True)
    firewall["logger"].assert_event("DEFAULT_DENY_INGRESS", dport=81,
                                     detail="ip=NONE port=NONE policy=deny")


def test_egress_allowed_port_passes_default_deny(firewall):
    cfg = firewall["config"]
    firewall["daemon"].start(make_rules(egress=ruleset("deny", allowed_ports=[443])))

    allowed = _out(firewall, IP(src=cfg.firewall.ipv4, dst=cfg.client.ipv4) / TCP(dport=443, flags="S"))
    assert firewall["traffic"].send_and_check(allowed, expect_dropped=False, egress=True)

    other = _out(firewall, IP(src=cfg.firewall.ipv4, dst=cfg.client.ipv4) / TCP(dport=444, flags="S"))
    assert firewall["traffic"].send_and_check(other, expect_dropped=True, egress=True)
    firewall["logger"].assert_event("DEFAULT_DENY_EGRESS", dport=444,
                                     detail="ip=NONE port=NONE policy=deny")


def test_missing_default_policy_means_deny(firewall):
    """A rules file without default_policy fails closed."""
    cfg = firewall["config"]
    rules = make_rules(ingress={"blocked_ports": []})  # no default_policy key at all
    firewall["daemon"].start(rules)

    pkt = _in(firewall, IP(src=cfg.client.ipv4, dst=cfg.firewall.ipv4) / TCP(dport=80, flags="S"))
    assert firewall["traffic"].send_and_check(pkt, expect_dropped=True)
    firewall["logger"].assert_event("DEFAULT_DENY_INGRESS", dport=80,
                                     detail="ip=NONE port=NONE policy=deny")
