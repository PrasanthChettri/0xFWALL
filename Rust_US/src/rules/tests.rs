//! Unit tests for parsing, validating and diffing rule files.

use std::io::Write;

use super::*;

fn parse(json: &str) -> Rules {
    serde_json::from_str(json).expect("test JSON must parse")
}

fn v4(nets: &[&str]) -> HashSet<Ipv4Net> {
    nets.iter().map(|n| n.parse().unwrap()).collect()
}

fn v6(nets: &[&str]) -> HashSet<Ipv6Net> {
    nets.iter().map(|n| n.parse().unwrap()).collect()
}

fn ports(list: &[u16]) -> HashSet<u16> {
    list.iter().copied().collect()
}

fn is_empty(set: &RuleSet) -> bool {
    set.blocked_ipv4.is_empty()
        && set.blocked_ipv6.is_empty()
        && set.blocked_ports.is_empty()
        && set.allowed_ipv4.is_empty()
        && set.allowed_ipv6.is_empty()
        && set.allowed_ports.is_empty()
}

/// Write `content` to a temporary rules file and load it the way the daemon does.
fn load(content: &str) -> Result<Rules, String> {
    let mut file = tempfile::NamedTempFile::new().unwrap();
    file.write_all(content.as_bytes()).unwrap();
    Rules::load_from_file(file.path().to_str().unwrap())
}

// ── Parsing ────────────────────────────────────────────────────────────────

#[test]
fn missing_fields_mean_empty_lists_and_default_deny() {
    let rules = parse(r#"{ "ingress": {}, "egress": {} }"#);
    for set in [&rules.ingress, &rules.egress] {
        assert!(is_empty(set), "{set:?}");
        assert_eq!(set.default_policy, DefaultPolicy::Deny);
    }
}

#[test]
fn default_policy_is_read_per_direction() {
    let rules = parse(
        r#"{ "ingress": { "default_policy": "allow" }, "egress": { "default_policy": "deny" } }"#,
    );
    assert_eq!(rules.ingress.default_policy, DefaultPolicy::Allow);
    assert_eq!(rules.egress.default_policy, DefaultPolicy::Deny);
}

#[test]
fn default_policy_rejects_unknown_and_wrong_case_values() {
    for bad in ["drop", "Allow", "DENY", ""] {
        let json = format!(r#"{{ "ingress": {{ "default_policy": "{bad}" }}, "egress": {{}} }}"#);
        assert!(
            serde_json::from_str::<Rules>(&json).is_err(),
            "{bad:?} was accepted"
        );
    }
}

#[test]
fn every_list_is_read() {
    let rules = parse(
        r#"{
            "ingress": {
                "blocked_ipv4": ["10.0.0.0/8"], "allowed_ipv4": ["192.168.1.0/24"],
                "blocked_ipv6": ["2001:db8:dead::/48"], "allowed_ipv6": ["2001:db8:100::/64"],
                "blocked_ports": [22, 23], "allowed_ports": [80, 443]
            },
            "egress": {}
        }"#,
    );
    let ing = &rules.ingress;
    assert_eq!(ing.blocked_ipv4, v4(&["10.0.0.0/8"]));
    assert_eq!(ing.allowed_ipv4, v4(&["192.168.1.0/24"]));
    assert_eq!(ing.blocked_ipv6, v6(&["2001:db8:dead::/48"]));
    assert_eq!(ing.allowed_ipv6, v6(&["2001:db8:100::/64"]));
    assert_eq!(ing.blocked_ports, ports(&[22, 23]));
    assert_eq!(ing.allowed_ports, ports(&[80, 443]));
    assert!(is_empty(&rules.egress));
}

/// The kernel's LPM trie ignores host bits, so `1.2.3.10/24` and `1.2.3.0/24`
/// are one rule there and must be one entry here too.
#[test]
fn networks_are_normalised_to_their_prefix() {
    let rules = parse(
        r#"{
            "ingress": {
                "blocked_ipv4": ["1.2.3.10/24", "1.2.3.0/24"],
                "allowed_ipv4": ["10.1.2.3/8"],
                "blocked_ipv6": ["2001:db8::1/64", "2001:db8::/64"],
                "allowed_ipv6": ["2001:db8:aaaa::5/48"]
            },
            "egress": {}
        }"#,
    );
    assert_eq!(rules.ingress.blocked_ipv4, v4(&["1.2.3.0/24"]));
    assert_eq!(rules.ingress.allowed_ipv4, v4(&["10.0.0.0/8"]));
    assert_eq!(rules.ingress.blocked_ipv6, v6(&["2001:db8::/64"]));
    assert_eq!(rules.ingress.allowed_ipv6, v6(&["2001:db8:aaaa::/48"]));
}

#[test]
fn malformed_entries_are_rejected() {
    for bad in [
        r#"{ "ingress": { "blocked_ipv4": ["300.0.0.1/32"] }, "egress": {} }"#,
        r#"{ "ingress": { "allowed_ipv6": ["not-an-ip/64"] }, "egress": {} }"#,
        r#"{ "ingress": { "blocked_ports": [65536] }, "egress": {} }"#,
        r#"{ "ingress": {} }"#, // a direction is missing
    ] {
        assert!(
            serde_json::from_str::<Rules>(bad).is_err(),
            "accepted: {bad}"
        );
    }
}

// ── validate ───────────────────────────────────────────────────────────────

#[test]
fn validate_accepts_disjoint_lists() {
    let rules = parse(
        r#"{
            "ingress": { "blocked_ipv4": ["10.0.0.1/32"], "allowed_ipv4": ["10.0.0.2/32"],
                         "blocked_ports": [22], "allowed_ports": [80] },
            "egress": {}
        }"#,
    );
    assert_eq!(rules.ingress.validate("ingress"), Ok(()));
}

/// Different prefix lengths are different LPM keys, so they don't collide:
/// the most specific one wins in the kernel.
#[test]
fn validate_accepts_overlapping_prefixes() {
    let rules = parse(
        r#"{
            "ingress": { "allowed_ipv4": ["10.0.0.0/8"], "blocked_ipv4": ["10.0.0.5/32"],
                         "blocked_ipv6": ["2001:db8::/32"], "allowed_ipv6": ["2001:db8::1/128"] },
            "egress": {}
        }"#,
    );
    assert_eq!(rules.ingress.validate("ingress"), Ok(()));
}

#[test]
fn validate_reports_every_list_with_a_conflict() {
    let rules = parse(
        r#"{
            "ingress": {},
            "egress": {
                "blocked_ipv4": ["10.0.0.1/32"], "allowed_ipv4": ["10.0.0.1/32"],
                "blocked_ipv6": ["2001:db8::1/128"], "allowed_ipv6": ["2001:db8::1/128"],
                "blocked_ports": [22], "allowed_ports": [22]
            }
        }"#,
    );
    let err = rules.egress.validate("egress").unwrap_err();
    assert!(
        err.starts_with("egress: entries in both blocked and allowed"),
        "{err}"
    );
    assert!(err.contains("ipv4 [10.0.0.1/32]"), "{err}");
    assert!(err.contains("ipv6 [2001:db8::1/128]"), "{err}");
    assert!(err.contains("ports [22]"), "{err}");
}

#[test]
fn validate_reports_only_the_conflicting_list() {
    let rules = parse(
        r#"{ "ingress": { "blocked_ports": [22, 23], "allowed_ports": [23, 80] }, "egress": {} }"#,
    );
    let err = rules.ingress.validate("ingress").unwrap_err();
    assert!(err.contains("ports [23]"), "{err}");
    assert!(!err.contains("ipv4") && !err.contains("ipv6"), "{err}");
}

/// Two spellings of one network are one LPM key, so they conflict.
#[test]
fn validate_sees_conflicts_after_normalisation() {
    let rules = parse(
        r#"{ "ingress": { "blocked_ipv4": ["1.2.3.10/24"], "allowed_ipv4": ["1.2.3.0/24"] }, "egress": {} }"#,
    );
    assert!(rules.ingress.validate("ingress").is_err());
}

// ── load_from_file ─────────────────────────────────────────────────────────

#[test]
fn load_from_file_reads_a_valid_file() {
    let rules = load(
        r#"{ "ingress": { "blocked_ports": [22], "default_policy": "allow" }, "egress": {} }"#,
    )
    .unwrap();
    assert_eq!(rules.ingress.blocked_ports, ports(&[22]));
    assert_eq!(rules.ingress.default_policy, DefaultPolicy::Allow);
}

#[test]
fn load_from_file_names_the_missing_file() {
    let err = Rules::load_from_file("/nonexistent/0xfwall/rules.json").unwrap_err();
    assert!(
        err.starts_with("/nonexistent/0xfwall/rules.json: "),
        "{err}"
    );
}

#[test]
fn load_from_file_rejects_bad_json() {
    assert!(load("{ not json").is_err());
}

#[test]
fn load_from_file_rejects_conflicts_in_either_direction() {
    let ingress =
        load(r#"{ "ingress": { "blocked_ports": [22], "allowed_ports": [22] }, "egress": {} }"#);
    assert!(ingress.unwrap_err().starts_with("ingress: "));

    let egress =
        load(r#"{ "ingress": {}, "egress": { "blocked_ports": [22], "allowed_ports": [22] } }"#);
    assert!(egress.unwrap_err().starts_with("egress: "));
}

// ── get_diff ───────────────────────────────────────────────────────────────

#[test]
fn diff_of_identical_rules_is_empty() {
    let json = r#"{
        "ingress": { "blocked_ipv4": ["10.0.0.0/8"], "allowed_ports": [80], "default_policy": "deny" },
        "egress":  { "blocked_ipv6": ["2001:db8::/32"], "allowed_ipv4": ["1.1.1.1/32"] }
    }"#;
    let (add, delete) = Rules::get_diff(&parse(json), &parse(json));
    for set in [&add.ingress, &add.egress, &delete.ingress, &delete.egress] {
        assert!(is_empty(set), "{set:?}");
    }
}

#[test]
fn diff_splits_adds_and_deletes_per_list_and_direction() {
    let current = parse(
        r#"{
            "ingress": { "blocked_ipv4": ["10.0.0.1/32", "10.0.0.2/32"], "allowed_ports": [80] },
            "egress":  { "blocked_ipv6": ["2001:db8::1/128"] }
        }"#,
    );
    let new = parse(
        r#"{
            "ingress": { "blocked_ipv4": ["10.0.0.2/32", "10.0.0.3/32"], "allowed_ports": [80, 443] },
            "egress":  { "allowed_ipv6": ["2001:db8::2/128"] }
        }"#,
    );
    let (add, delete) = Rules::get_diff(&current, &new);

    assert_eq!(add.ingress.blocked_ipv4, v4(&["10.0.0.3/32"]));
    assert_eq!(delete.ingress.blocked_ipv4, v4(&["10.0.0.1/32"]));
    assert_eq!(add.ingress.allowed_ports, ports(&[443]));
    assert!(delete.ingress.allowed_ports.is_empty());

    assert_eq!(add.egress.allowed_ipv6, v6(&["2001:db8::2/128"]));
    assert_eq!(delete.egress.blocked_ipv6, v6(&["2001:db8::1/128"]));
    assert!(add.egress.blocked_ipv6.is_empty());
}

/// Blocked and allowed share one kernel map per key type. Moving an entry
/// between them must show up as a delete from one list and an add to the
/// other, so `reload_rules` can delete first and upsert second.
#[test]
fn diff_moves_an_entry_from_blocked_to_allowed() {
    let current = parse(r#"{ "ingress": { "blocked_ports": [9999] }, "egress": {} }"#);
    let new = parse(r#"{ "ingress": { "allowed_ports": [9999] }, "egress": {} }"#);
    let (add, delete) = Rules::get_diff(&current, &new);

    assert_eq!(delete.ingress.blocked_ports, ports(&[9999]));
    assert_eq!(add.ingress.allowed_ports, ports(&[9999]));
    assert!(add.ingress.blocked_ports.is_empty());
    assert!(delete.ingress.allowed_ports.is_empty());
}

/// Both halves carry the new policy, so whichever half `reload_rules` applies
/// last, the kernel ends up with the new policy.
#[test]
fn diff_carries_the_new_policy_in_both_halves() {
    let current = parse(
        r#"{ "ingress": { "default_policy": "deny" }, "egress": { "default_policy": "allow" } }"#,
    );
    let new = parse(
        r#"{ "ingress": { "default_policy": "allow" }, "egress": { "default_policy": "deny" } }"#,
    );
    let (add, delete) = Rules::get_diff(&current, &new);

    assert_eq!(add.ingress.default_policy, DefaultPolicy::Allow);
    assert_eq!(delete.ingress.default_policy, DefaultPolicy::Allow);
    assert_eq!(add.egress.default_policy, DefaultPolicy::Deny);
    assert_eq!(delete.egress.default_policy, DefaultPolicy::Deny);
}
