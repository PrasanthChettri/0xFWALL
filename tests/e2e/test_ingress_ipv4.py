import pytest
from scapy.all import IP, TCP, ICMP

def test_blocked_ipv4_host_32(firewall):
    """Test blocking configured client IPv4 address (/32)"""
    cfg = firewall["config"]
    rules = {
        "ingress": {"blocked_ipv4": [f"{cfg.client.ipv4}/32"], "blocked_ipv6": [], "blocked_ports": [], "default_policy": "allow"},
        "egress": {"blocked_ipv4": [], "blocked_ipv6": [], "blocked_ports": [], "default_policy": "allow"},
    }
    firewall["daemon"].start(rules)

    pkt = firewall["traffic"].craft_ether() / IP(src=cfg.client.ipv4, dst=cfg.firewall.ipv4) / ICMP()
    assert firewall["traffic"].send_and_check(pkt, expect_dropped=True)
    firewall["logger"].assert_event("IP_BLOCK_INGRESS_V4", src=cfg.client.ipv4,
                                     detail="ip=DROP port=NONE policy=allow")

def test_blocked_ipv4_cidr_subnet_8(firewall):
    """Test blocking a CIDR block (10.0.0.0/8) using forged packets"""
    cfg = firewall["config"]
    rules = {
        "ingress": {"blocked_ipv4": ["10.0.0.0/8"], "blocked_ipv6": [], "blocked_ports": [], "default_policy": "allow"},
        "egress": {"blocked_ipv4": [], "blocked_ipv6": [], "blocked_ports": [], "default_policy": "allow"},
    }
    firewall["daemon"].start(rules)

    # 1. Blocked: 10.42.1.99 matches 10.0.0.0/8
    pkt_blocked = firewall["traffic"].craft_ether() / IP(src="10.42.1.99", dst=cfg.firewall.ipv4) / TCP(dport=80, flags="S")
    assert firewall["traffic"].send_and_check(pkt_blocked, expect_dropped=True)
    firewall["logger"].assert_event("IP_BLOCK_INGRESS_V4", src="10.42.1.99", dport=80,
                                     detail="ip=DROP port=NONE policy=allow")

    # 2. Allowed: configured client IP does NOT match 10.0.0.0/8
    pkt_allowed = firewall["traffic"].craft_ether() / IP(src=cfg.client.ipv4, dst=cfg.firewall.ipv4) / TCP(dport=80, flags="S")
    assert firewall["traffic"].send_and_check(pkt_allowed, expect_dropped=False)
