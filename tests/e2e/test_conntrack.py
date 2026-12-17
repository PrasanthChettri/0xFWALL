"""Connection tracking, end to end.

A packet that either program lets through opens its flow. The other
direction of that flow then counts as established, and passes even under
default-deny. A DROP rule still beats an open flow.

Key canonicalisation and expiry are covered without root in
C/tests/test_shared.c. These tests check that the two programs share one map
and feed it.
"""
import json
import shutil
import subprocess

import pytest
from scapy.all import ICMP, IP, TCP, UDP, ICMPv6EchoReply, ICMPv6EchoRequest, IPv6

from framework.rules import make_rules, ruleset


def _in(firewall, l3):
    """A frame arriving at the firewall from the client."""
    return firewall["traffic"].craft_ether() / l3


def _out(firewall, l3):
    """A frame leaving the firewall towards the client."""
    return firewall["traffic"].craft_ether(is_ingress=False) / l3


def _send_out(firewall, l3):
    """Send from the firewall and require that the egress hook let it out."""
    assert firewall["traffic"].send_and_check(_out(firewall, l3), expect_dropped=False, egress=True)


def _v4(firewall, outbound: bool):
    cfg = firewall["config"]
    if outbound:
        return IP(src=cfg.firewall.ipv4, dst=cfg.client.ipv4)
    return IP(src=cfg.client.ipv4, dst=cfg.firewall.ipv4)


def test_outbound_flow_admits_reply_under_ingress_deny(firewall):
    cfg = firewall["config"]
    firewall["daemon"].start(make_rules(ingress=ruleset("deny")))
    reply = _v4(firewall, outbound=False) / TCP(sport=443, dport=40000, flags="SA")

    # Nothing has gone out yet, so this "reply" is unsolicited inbound traffic.
    assert firewall["traffic"].send_and_check(_in(firewall, reply), expect_dropped=True)
    firewall["logger"].assert_event("DEFAULT_DENY_INGRESS", src=cfg.client.ipv4, dport=40000,
                                     detail="ip=NONE port=NONE policy=deny")

    _send_out(firewall, _v4(firewall, outbound=True) / TCP(sport=40000, dport=443, flags="S"))
    assert firewall["traffic"].send_and_check(_in(firewall, reply), expect_dropped=False)


def test_flow_is_the_exact_port_pair(firewall):
    """An open flow admits its own reply, not a neighbour's."""
    cfg = firewall["config"]
    firewall["daemon"].start(make_rules(ingress=ruleset("deny")))
    _send_out(firewall, _v4(firewall, outbound=True) / TCP(sport=40000, dport=443, flags="S"))

    wrong_port = _v4(firewall, outbound=False) / TCP(sport=443, dport=40001, flags="SA")
    assert firewall["traffic"].send_and_check(_in(firewall, wrong_port), expect_dropped=True)
    firewall["logger"].assert_event("DEFAULT_DENY_INGRESS", src=cfg.client.ipv4, dport=40001,
                                     detail="ip=NONE port=NONE policy=deny")


def test_udp_reply_admitted(firewall):
    """The DNS shape: one datagram out, one back."""
    firewall["daemon"].start(make_rules(ingress=ruleset("deny")))
    _send_out(firewall, _v4(firewall, outbound=True) / UDP(sport=53000, dport=53))

    reply = _v4(firewall, outbound=False) / UDP(sport=53, dport=53000)
    assert firewall["traffic"].send_and_check(_in(firewall, reply), expect_dropped=False)


def test_ipv6_outbound_flow_admits_reply(firewall):
    cfg = firewall["config"]
    firewall["daemon"].start(make_rules(ingress=ruleset("deny")))
    _send_out(firewall, IPv6(src=cfg.firewall.ipv6, dst=cfg.client.ipv6) / TCP(sport=40000, dport=443, flags="S"))

    reply = IPv6(src=cfg.client.ipv6, dst=cfg.firewall.ipv6) / TCP(sport=443, dport=40000, flags="SA")
    assert firewall["traffic"].send_and_check(_in(firewall, reply), expect_dropped=False)


def test_ping_reply_matched_by_echo_id(firewall):
    cfg = firewall["config"]
    firewall["daemon"].start(make_rules(ingress=ruleset("deny")))
    _send_out(firewall, _v4(firewall, outbound=True) / ICMP(type="echo-request", id=0x1234, seq=1))

    reply = _v4(firewall, outbound=False) / ICMP(type="echo-reply", id=0x1234, seq=1)
    assert firewall["traffic"].send_and_check(_in(firewall, reply), expect_dropped=False)

    stranger = _v4(firewall, outbound=False) / ICMP(type="echo-reply", id=0x4321, seq=1)
    assert firewall["traffic"].send_and_check(_in(firewall, stranger), expect_dropped=True)
    firewall["logger"].assert_event("DEFAULT_DENY_INGRESS", src=cfg.client.ipv4, proto=1,
                                     detail="ip=NONE port=NONE policy=deny")


def test_ping6_reply_matched_by_echo_id(firewall):
    cfg = firewall["config"]
    firewall["daemon"].start(make_rules(ingress=ruleset("deny")))
    _send_out(firewall, IPv6(src=cfg.firewall.ipv6, dst=cfg.client.ipv6) / ICMPv6EchoRequest(id=0x1234, seq=1))

    reply = IPv6(src=cfg.client.ipv6, dst=cfg.firewall.ipv6) / ICMPv6EchoReply(id=0x1234, seq=1)
    assert firewall["traffic"].send_and_check(_in(firewall, reply), expect_dropped=False)

    stranger = IPv6(src=cfg.client.ipv6, dst=cfg.firewall.ipv6) / ICMPv6EchoReply(id=0x4321, seq=1)
    assert firewall["traffic"].send_and_check(_in(firewall, stranger), expect_dropped=True)
    # ICMPv6 is protocol 58: before conntrack, ICMPv6 drops were logged as 0.
    firewall["logger"].assert_event("DEFAULT_DENY_INGRESS", src=cfg.client.ipv6, proto=58,
                                     detail="ip=NONE port=NONE policy=deny")


def test_new_drop_rule_beats_an_open_flow(firewall):
    """Blocking a peer takes effect at once, even mid-conversation."""
    cfg = firewall["config"]
    firewall["daemon"].start(make_rules(ingress=ruleset("deny")))
    _send_out(firewall, _v4(firewall, outbound=True) / TCP(sport=40000, dport=443, flags="S"))

    reply = _v4(firewall, outbound=False) / TCP(sport=443, dport=40000, flags="A")
    assert firewall["traffic"].send_and_check(_in(firewall, reply), expect_dropped=False)

    firewall["daemon"].reload_rules(make_rules(ingress=ruleset("deny", blocked_ipv4=[f"{cfg.client.ipv4}/32"])))
    assert firewall["traffic"].send_and_check(_in(firewall, reply), expect_dropped=True)
    firewall["logger"].assert_event("IP_BLOCK_INGRESS_V4", src=cfg.client.ipv4, dport=40000,
                                     detail="ip=DROP port=NONE policy=deny")


def test_dropped_outbound_packet_opens_no_flow(firewall):
    cfg = firewall["config"]
    firewall["daemon"].start(make_rules(ingress=ruleset("deny"), egress=ruleset("allow", blocked_ports=[443])))

    out = _out(firewall, _v4(firewall, outbound=True) / TCP(sport=40000, dport=443, flags="S"))
    assert firewall["traffic"].send_and_check(out, expect_dropped=True, egress=True)

    reply = _v4(firewall, outbound=False) / TCP(sport=443, dport=40000, flags="SA")
    assert firewall["traffic"].send_and_check(_in(firewall, reply), expect_dropped=True)
    firewall["logger"].assert_event("DEFAULT_DENY_INGRESS", src=cfg.client.ipv4, dport=40000,
                                     detail="ip=NONE port=NONE policy=deny")


def test_allowed_inbound_flow_admits_reply_under_egress_deny(firewall):
    """A server behind egress deny: replies to an allowed inbound connection get out."""
    cfg = firewall["config"]
    firewall["daemon"].start(make_rules(ingress=ruleset("deny", allowed_ports=[22]), egress=ruleset("deny")))

    syn = _v4(firewall, outbound=False) / TCP(sport=50000, dport=22, flags="S")
    assert firewall["traffic"].send_and_check(_in(firewall, syn), expect_dropped=False)

    _send_out(firewall, _v4(firewall, outbound=True) / TCP(sport=22, dport=50000, flags="SA"))

    other = _out(firewall, _v4(firewall, outbound=True) / TCP(sport=22, dport=50001, flags="SA"))
    assert firewall["traffic"].send_and_check(other, expect_dropped=True, egress=True)
    firewall["logger"].assert_event("DEFAULT_DENY_EGRESS", dst=cfg.client.ipv4, dport=50001,
                                     detail="ip=NONE port=NONE policy=deny")


def _bpftool_json(bpftool, *args):
    out = subprocess.run([bpftool, "-j", *args], capture_output=True, text=True, check=True)
    return json.loads(out.stdout)


def test_programs_share_one_conntrack_map(firewall):
    """Each skeleton declares conntrack_map. If the loader stopped sharing it,
    egress would record flows into a copy ingress never reads, and every test
    above would fail with nothing in the logs to say why."""
    bpftool = shutil.which("bpftool")
    if bpftool is None:
        pytest.skip("bpftool not on root's PATH")
    firewall["daemon"].start(make_rules())

    names = {m["id"]: m.get("name") for m in _bpftool_json(bpftool, "map", "show")}

    def conntrack_maps_of(prog_name):
        return {
            map_id
            for prog in _bpftool_json(bpftool, "prog", "show")
            if prog.get("name") == prog_name
            for map_id in prog.get("map_ids", [])
            if names.get(map_id) == "conntrack_map"
        }

    ingress, egress = conntrack_maps_of("xdp_prog"), conntrack_maps_of("tc_prog")
    assert ingress, "the XDP program has no conntrack_map"
    assert ingress == egress, f"ingress uses conntrack_map {ingress}, egress uses {egress}"
