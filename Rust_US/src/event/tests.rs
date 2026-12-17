//! Unit tests for decoding and printing block events. No kernel needed: an
//! `Event` is plain data, built here the way the eBPF programs fill it.

use std::net::{Ipv4Addr, Ipv6Addr};

use super::*;

/// An event as the kernel would log it, with only the fields that decide its
/// name set.
fn drop_event(cause: block_cause_t, event_type: u32, ip_type: u32) -> Event {
    Event {
        cause: cause as u8,
        event_type: event_type as u8,
        ip_type: ip_type as u8,
        ..Default::default()
    }
}

/// The IPv6 address as the kernel stores it in `event.src_ip`/`dst_ip`: four
/// u32 words whose in-memory bytes are the octets in order.
fn kernel_ipv6_words(addr: Ipv6Addr) -> [u32; 4] {
    let o = addr.octets();
    std::array::from_fn(|i| {
        u32::from_ne_bytes([o[4 * i], o[4 * i + 1], o[4 * i + 2], o[4 * i + 3]])
    })
}

// ── reason_inputs ──────────────────────────────────────────────────────────

/// The same 18 golden codes C/tests/test_shared.c checks PACK_REASON against,
/// so encoder and decoder are pinned to one table.
#[test]
fn reason_inputs_decodes_every_packed_code() {
    const D: rule_verdict_t = RULE_VERDICT_DROP;
    const A: rule_verdict_t = RULE_VERDICT_ALLOW;
    const N: rule_verdict_t = RULE_VERDICT_NONE;
    const ALLOW: policy_t = POLICY_DEFAULT_ALLOW;
    const DENY: policy_t = POLICY_DEFAULT_DENY;

    let cases: [(u8, (rule_verdict_t, rule_verdict_t, policy_t)); 18] = [
        (0, (A, A, ALLOW)),
        (1, (A, A, DENY)),
        (10, (A, D, ALLOW)),
        (11, (A, D, DENY)),
        (20, (A, N, ALLOW)),
        (21, (A, N, DENY)),
        (100, (D, A, ALLOW)),
        (101, (D, A, DENY)),
        (110, (D, D, ALLOW)),
        (111, (D, D, DENY)),
        (120, (D, N, ALLOW)),
        (121, (D, N, DENY)),
        (200, (N, A, ALLOW)),
        (201, (N, A, DENY)),
        (210, (N, D, ALLOW)),
        (211, (N, D, DENY)),
        (220, (N, N, ALLOW)),
        (221, (N, N, DENY)),
    ];

    for (reason, want) in cases {
        let ev = Event {
            reason,
            ..Default::default()
        };
        assert_eq!(ev.reason_inputs(), want, "reason code {reason}");
    }
}

// ── cause_name ─────────────────────────────────────────────────────────────

#[test]
fn ip_rule_cause_is_named_by_direction_and_family() {
    let cases = [
        (INGRESS_BLOCKED_EVENT, IPTYPE_IPV4, "IP_BLOCK_INGRESS_V4"),
        (INGRESS_BLOCKED_EVENT, IPTYPE_IPV6, "IP_BLOCK_INGRESS_V6"),
        (EGRESS_BLOCKED_EVENT, IPTYPE_IPV4, "IP_BLOCK_EGRESS_V4"),
        (EGRESS_BLOCKED_EVENT, IPTYPE_IPV6, "IP_BLOCK_EGRESS_V6"),
    ];
    for (event_type, ip_type, want) in cases {
        assert_eq!(
            drop_event(BLOCK_CAUSE_IP_RULE, event_type, ip_type).cause_name(),
            want
        );
    }
}

#[test]
fn port_rule_and_default_deny_causes_are_named_by_direction_only() {
    let cases = [
        (
            BLOCK_CAUSE_PORT_RULE,
            INGRESS_BLOCKED_EVENT,
            "PORT_BLOCK_INGRESS",
        ),
        (
            BLOCK_CAUSE_PORT_RULE,
            EGRESS_BLOCKED_EVENT,
            "PORT_BLOCK_EGRESS",
        ),
        (
            BLOCK_CAUSE_DEFAULT_DENY,
            INGRESS_BLOCKED_EVENT,
            "DEFAULT_DENY_INGRESS",
        ),
        (
            BLOCK_CAUSE_DEFAULT_DENY,
            EGRESS_BLOCKED_EVENT,
            "DEFAULT_DENY_EGRESS",
        ),
    ];
    for (cause, event_type, want) in cases {
        for ip_type in [IPTYPE_IPV4, IPTYPE_IPV6] {
            assert_eq!(
                drop_event(cause, event_type, ip_type).cause_name(),
                want,
                "ip_type {ip_type}"
            );
        }
    }
}

/// The kernel only logs drops, so BLOCK_CAUSE_NONE in an event means a bug or
/// a layout mismatch; it must not be shown as a real reason.
#[test]
fn none_and_out_of_range_causes_are_unknown() {
    for cause in [
        BLOCK_CAUSE_NONE,
        BLOCK_CAUSE_DEFAULT_DENY + 1,
        u8::MAX.into(),
    ] {
        assert_eq!(
            drop_event(cause, INGRESS_BLOCKED_EVENT, IPTYPE_IPV4).cause_name(),
            "UNKNOWN",
            "cause {cause}"
        );
    }
}

// ── verdict_name / policy_name ─────────────────────────────────────────────

#[test]
fn verdict_names() {
    assert_eq!(verdict_name(RULE_VERDICT_ALLOW), "ALLOW");
    assert_eq!(verdict_name(RULE_VERDICT_DROP), "DROP");
    assert_eq!(verdict_name(RULE_VERDICT_NONE), "NONE");
    // A digit a newer kernel side could send that this build doesn't know.
    assert_eq!(verdict_name(9), "?");
}

#[test]
fn policy_names() {
    assert_eq!(policy_name(POLICY_DEFAULT_ALLOW), "allow");
    assert_eq!(policy_name(POLICY_DEFAULT_DENY), "deny");
    assert_eq!(policy_name(9), "?");
}

// ── Display: the line written to blocked.log ───────────────────────────────
//
// tests/e2e/framework/log_parser.py parses this line, so these pin the parts
// it reads: addresses, ports, protocol, and the REASON tail.

#[test]
fn display_ipv4_ingress_ip_block() {
    let ev = Event {
        id: 42,
        src_ip: [u32::from(Ipv4Addr::new(192, 168, 100, 2)).to_be(), 0, 0, 0],
        dst_ip: [u32::from(Ipv4Addr::new(192, 168, 100, 1)).to_be(), 0, 0, 0],
        src_port: 40000u16.to_be(),
        dst_port: 22u16.to_be(),
        protocol: 6,
        reason: 120,
        cause: BLOCK_CAUSE_IP_RULE as u8,
        event_type: INGRESS_BLOCKED_EVENT as u8,
        ip_type: IPTYPE_IPV4 as u8,
    };
    let line = ev.to_string();

    assert!(line.starts_with("ID: 42    | TYPE: 1  | "), "{line}");
    assert!(line.contains("SRC: 192.168.100.2"), "{line}");
    assert!(line.contains(":40000 | DST: 192.168.100.1"), "{line}");
    assert!(line.contains(":   22 | PROTO:   6 | "), "{line}");
    assert!(
        line.ends_with("| REASON: IP_BLOCK_INGRESS_V4 (ip=DROP port=NONE policy=allow)"),
        "{line}"
    );
}

#[test]
fn display_ipv6_egress_default_deny() {
    let src: Ipv6Addr = "2001:db8:100::1".parse().unwrap();
    let dst: Ipv6Addr = "2001:db8:100::2".parse().unwrap();
    let ev = Event {
        src_ip: kernel_ipv6_words(src),
        dst_ip: kernel_ipv6_words(dst),
        src_port: 5353u16.to_be(),
        dst_port: 443u16.to_be(),
        protocol: 17,
        reason: 221,
        cause: BLOCK_CAUSE_DEFAULT_DENY as u8,
        event_type: EGRESS_BLOCKED_EVENT as u8,
        ip_type: IPTYPE_IPV6 as u8,
        ..Default::default()
    };
    let line = ev.to_string();

    assert!(line.contains("SRC: 2001:db8:100::1 "), "{line}");
    assert!(line.contains(": 5353 | DST: 2001:db8:100::2 "), "{line}");
    assert!(line.contains(":  443 | PROTO:  17 | "), "{line}");
    assert!(
        line.ends_with("| REASON: DEFAULT_DENY_EGRESS (ip=NONE port=NONE policy=deny)"),
        "{line}"
    );
}

#[test]
fn display_port_block_shows_the_ip_verdict_it_overrode() {
    // An allowed source hitting a blocked port: ip=ALLOW, port=DROP, deny.
    let ev = Event {
        reason: 11,
        cause: BLOCK_CAUSE_PORT_RULE as u8,
        event_type: INGRESS_BLOCKED_EVENT as u8,
        ip_type: IPTYPE_IPV4 as u8,
        ..Default::default()
    };
    assert!(
        ev.to_string()
            .ends_with("| REASON: PORT_BLOCK_INGRESS (ip=ALLOW port=DROP policy=deny)"),
        "{ev}"
    );
}
