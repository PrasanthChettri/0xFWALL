import pytest
from scapy.all import IP, TCP, UDP

def test_blocked_tcp_ports(firewall):
    """Test blocking destination TCP ports 22 and 8080"""
    cfg = firewall["config"]
    rules = {
        "ingress": {"blocked_ipv4": [], "blocked_ipv6": [], "blocked_ports": [22, 8080], "default_policy": "allow"},
        "egress": {"blocked_ipv4": [], "blocked_ipv6": [], "blocked_ports": [], "default_policy": "allow"},
    }
    firewall["daemon"].start(rules)

    # 1. Port 22 (Blocked)
    pkt_ssh = firewall["traffic"].craft_ether() / IP(src=cfg.client.ipv4, dst=cfg.firewall.ipv4) / TCP(dport=22, flags="S")
    assert firewall["traffic"].send_and_check(pkt_ssh, expect_dropped=True)
    firewall["logger"].assert_event("PORT_BLOCK_INGRESS", dport=22, proto=6,
                                     detail="ip=NONE port=DROP policy=allow")

    # 2. Port 8080 (Blocked)
    pkt_alt = firewall["traffic"].craft_ether() / IP(src=cfg.client.ipv4, dst=cfg.firewall.ipv4) / TCP(dport=8080, flags="S")
    assert firewall["traffic"].send_and_check(pkt_alt, expect_dropped=True)
    firewall["logger"].assert_event("PORT_BLOCK_INGRESS", dport=8080, proto=6,
                                     detail="ip=NONE port=DROP policy=allow")

    # 3. Port 443 (Allowed)
    pkt_https = firewall["traffic"].craft_ether() / IP(src=cfg.client.ipv4, dst=cfg.firewall.ipv4) / TCP(dport=443, flags="S")
    assert firewall["traffic"].send_and_check(pkt_https, expect_dropped=False)

def test_blocked_udp_ports(firewall):
    """Test blocking UDP port 53"""
    cfg = firewall["config"]
    rules = {
        "ingress": {"blocked_ipv4": [], "blocked_ipv6": [], "blocked_ports": [53], "default_policy": "allow"},
        "egress": {"blocked_ipv4": [], "blocked_ipv6": [], "blocked_ports": [], "default_policy": "allow"},
    }
    firewall["daemon"].start(rules)

    pkt_dns = firewall["traffic"].craft_ether() / IP(src=cfg.client.ipv4, dst=cfg.firewall.ipv4) / UDP(dport=53)
    assert firewall["traffic"].send_and_check(pkt_dns, expect_dropped=True)
    firewall["logger"].assert_event("PORT_BLOCK_INGRESS", dport=53, proto=17,
                                     detail="ip=NONE port=DROP policy=allow")
