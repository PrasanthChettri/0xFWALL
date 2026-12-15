import pytest
from scapy.all import IPv6, TCP, ICMPv6EchoRequest

def test_blocked_ipv6_host_128(firewall):
    """Test blocking configured client IPv6 address (/128)"""
    cfg = firewall["config"]
    rules = {
        "ingress": {"blocked_ipv4": [], "blocked_ipv6": [f"{cfg.client.ipv6}/128"], "blocked_ports": [], "default_policy": "allow"},
        "egress": {"blocked_ipv4": [], "blocked_ipv6": [], "blocked_ports": [], "default_policy": "allow"},
    }
    firewall["daemon"].start(rules)

    pkt = firewall["traffic"].craft_ether() / IPv6(src=cfg.client.ipv6, dst=cfg.firewall.ipv6) / ICMPv6EchoRequest()
    assert firewall["traffic"].send_and_check(pkt, expect_dropped=True)
    firewall["logger"].assert_event("IP_BLOCK_INGRESS_V6", src=cfg.client.ipv6,
                                     detail="ip=DROP port=NONE policy=allow")

def test_blocked_ipv6_subnet_64(firewall):
    """Test blocking an IPv6 /64 prefix"""
    cfg = firewall["config"]
    rules = {
        "ingress": {"blocked_ipv4": [], "blocked_ipv6": ["2001:db8:dead::/64"], "blocked_ports": [], "default_policy": "allow"},
        "egress": {"blocked_ipv4": [], "blocked_ipv6": [], "blocked_ports": [], "default_policy": "allow"},
    }
    firewall["daemon"].start(rules)

    pkt_blocked = firewall["traffic"].craft_ether() / IPv6(src="2001:db8:dead::beef", dst=cfg.firewall.ipv6) / TCP(dport=80)
    assert firewall["traffic"].send_and_check(pkt_blocked, expect_dropped=True)
    firewall["logger"].assert_event("IP_BLOCK_INGRESS_V6", src="2001:db8:dead::beef", dport=80,
                                     detail="ip=DROP port=NONE policy=allow")
