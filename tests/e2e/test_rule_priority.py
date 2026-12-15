"""block_cause() priority, end to end: IP DROP, then port DROP, then any
ALLOW, then the policy. The full truth table is in C/tests/test_shared.c;
these check that the eBPF programs feed it the right verdicts."""
from scapy.all import IP, TCP

from framework.rules import make_rules, ruleset


def _in(firewall, l3):
    return firewall["traffic"].craft_ether() / l3


def test_ip_drop_beats_port_allow(firewall):
    cfg = firewall["config"]
    firewall["daemon"].start(make_rules(ingress=ruleset(
        "deny", blocked_ipv4=[f"{cfg.client.ipv4}/32"], allowed_ports=[80])))

    pkt = _in(firewall, IP(src=cfg.client.ipv4, dst=cfg.firewall.ipv4) / TCP(dport=80, flags="S"))
    assert firewall["traffic"].send_and_check(pkt, expect_dropped=True)
    firewall["logger"].assert_event("IP_BLOCK_INGRESS_V4", src=cfg.client.ipv4, dport=80,
                                     detail="ip=DROP port=ALLOW policy=deny")


def test_port_drop_beats_ip_allow(firewall):
    cfg = firewall["config"]
    firewall["daemon"].start(make_rules(ingress=ruleset(
        "deny", allowed_ipv4=[f"{cfg.client.ipv4}/32"], blocked_ports=[22])))

    ssh = _in(firewall, IP(src=cfg.client.ipv4, dst=cfg.firewall.ipv4) / TCP(dport=22, flags="S"))
    assert firewall["traffic"].send_and_check(ssh, expect_dropped=True)
    firewall["logger"].assert_event("PORT_BLOCK_INGRESS", src=cfg.client.ipv4, dport=22,
                                     detail="ip=ALLOW port=DROP policy=deny")

    # Any other port: the IP allow is enough, even under deny.
    web = _in(firewall, IP(src=cfg.client.ipv4, dst=cfg.firewall.ipv4) / TCP(dport=80, flags="S"))
    assert firewall["traffic"].send_and_check(web, expect_dropped=False)


def test_specific_allow_inside_blocked_cidr(firewall):
    """The LPM trie returns the most specific prefix: a /32 allow carves one
    host out of a blocked /8."""
    cfg = firewall["config"]
    firewall["daemon"].start(make_rules(ingress=ruleset(
        blocked_ipv4=["10.0.0.0/8"], allowed_ipv4=["10.42.1.99/32"])))

    allowed = _in(firewall, IP(src="10.42.1.99", dst=cfg.firewall.ipv4) / TCP(dport=80, flags="S"))
    assert firewall["traffic"].send_and_check(allowed, expect_dropped=False)

    neighbour = _in(firewall, IP(src="10.42.1.100", dst=cfg.firewall.ipv4) / TCP(dport=80, flags="S"))
    assert firewall["traffic"].send_and_check(neighbour, expect_dropped=True)
    firewall["logger"].assert_event("IP_BLOCK_INGRESS_V4", src="10.42.1.100",
                                     detail="ip=DROP port=NONE policy=allow")
