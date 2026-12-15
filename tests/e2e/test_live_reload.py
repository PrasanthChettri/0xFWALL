import pytest
from scapy.all import IP, TCP

from framework.rules import make_rules, ruleset

def test_sighup_live_rule_reload(firewall):
    """Test dynamic addition and removal of rules via SIGHUP without daemon restart"""
    cfg = firewall["config"]
    rules_initial = {
        "ingress": {"blocked_ipv4": [], "blocked_ipv6": [], "blocked_ports": [], "default_policy": "allow"},
        "egress": {"blocked_ipv4": [], "blocked_ipv6": [], "blocked_ports": [], "default_policy": "allow"},
    }
    firewall["daemon"].start(rules_initial)

    # 1. Allowed initial packet
    pkt1 = firewall["traffic"].craft_ether() / IP(src=cfg.client.ipv4, dst=cfg.firewall.ipv4) / TCP(sport=10001, dport=9999, flags="S")
    assert firewall["traffic"].send_and_check(pkt1, expect_dropped=False)

    # 2. Live reload: block port 9999
    rules_blocked = {
        "ingress": {"blocked_ipv4": [], "blocked_ipv6": [], "blocked_ports": [9999], "default_policy": "allow"},
        "egress": {"blocked_ipv4": [], "blocked_ipv6": [], "blocked_ports": [], "default_policy": "allow"},
    }
    firewall["daemon"].reload_rules(rules_blocked)

    # Port 9999 must now be dropped by XDP
    pkt2 = firewall["traffic"].craft_ether() / IP(src=cfg.client.ipv4, dst=cfg.firewall.ipv4) / TCP(sport=10002, dport=9999, flags="S")
    assert firewall["traffic"].send_and_check(pkt2, expect_dropped=True)
    firewall["logger"].assert_event("PORT_BLOCK_INGRESS", dport=9999,
                                     detail="ip=NONE port=DROP policy=allow")

    # 3. Live reload: unblock port 9999
    firewall["daemon"].reload_rules(rules_initial)

    # Port 9999 traffic must pass again
    pkt3 = firewall["traffic"].craft_ether() / IP(src=cfg.client.ipv4, dst=cfg.firewall.ipv4) / TCP(sport=10003, dport=9999, flags="S")
    assert firewall["traffic"].send_and_check(pkt3, expect_dropped=False)


def _syn(firewall, sport, dport):
    cfg = firewall["config"]
    return (firewall["traffic"].craft_ether()
            / IP(src=cfg.client.ipv4, dst=cfg.firewall.ipv4)
            / TCP(sport=sport, dport=dport, flags="S"))


def test_sighup_switches_default_policy(firewall):
    """A reload that changes only default_policy reaches the kernel."""
    firewall["daemon"].start(make_rules(ingress=ruleset("allow")))
    assert firewall["traffic"].send_and_check(_syn(firewall, 20001, 8000), expect_dropped=False)

    firewall["daemon"].reload_rules(make_rules(ingress=ruleset("deny")))
    assert firewall["traffic"].send_and_check(_syn(firewall, 20002, 8000), expect_dropped=True)
    firewall["logger"].assert_event("DEFAULT_DENY_INGRESS", dport=8000,
                                     detail="ip=NONE port=NONE policy=deny")

    firewall["daemon"].reload_rules(make_rules(ingress=ruleset("allow")))
    assert firewall["traffic"].send_and_check(_syn(firewall, 20003, 8000), expect_dropped=False)


def test_sighup_moves_port_from_blocked_to_allowed(firewall):
    """Blocked and allowed share one port map, so this reload deletes the key
    and upserts it again. If the upsert ran first, the delete would remove the
    new ALLOW and default deny would drop the packet."""
    firewall["daemon"].start(make_rules(ingress=ruleset("deny", blocked_ports=[9999])))
    assert firewall["traffic"].send_and_check(_syn(firewall, 20011, 9999), expect_dropped=True)
    firewall["logger"].assert_event("PORT_BLOCK_INGRESS", dport=9999,
                                     detail="ip=NONE port=DROP policy=deny")

    firewall["daemon"].reload_rules(make_rules(ingress=ruleset("deny", allowed_ports=[9999])))
    assert firewall["traffic"].send_and_check(_syn(firewall, 20012, 9999), expect_dropped=False)


def test_sighup_with_conflicting_rules_keeps_old_rules(firewall):
    firewall["daemon"].start(make_rules(ingress=ruleset(blocked_ports=[9999])))
    assert firewall["traffic"].send_and_check(_syn(firewall, 20021, 9999), expect_dropped=True)

    bad = make_rules(ingress=ruleset(blocked_ports=[9999], allowed_ports=[9999]))
    firewall["daemon"].reload_rules(bad)
    assert firewall["logger"].wait_for_text("failed to reload rules"), firewall["logger"].raw()
    assert not firewall["daemon"].has_exited()

    # The old rule set is still loaded.
    assert firewall["traffic"].send_and_check(_syn(firewall, 20022, 9999), expect_dropped=True)


def test_startup_refuses_conflicting_rules(firewall):
    bad = make_rules(ingress=ruleset(blocked_ports=[22], allowed_ports=[22]))
    firewall["daemon"].start(bad)

    assert firewall["daemon"].has_exited(), "daemon kept running with a conflicting rules file"
    assert firewall["logger"].wait_for_text("failed to load rules, exiting"), firewall["logger"].raw()
