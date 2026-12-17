use ipnet::{Ipv4Net, Ipv6Net};
use serde::{Deserialize, Deserializer};
use std::collections::HashSet;
use std::fs;
use std::hash::Hash;

#[derive(Deserialize, Debug, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
#[repr(u8)]
pub enum DefaultPolicy {
    #[default]
    Deny,
    Allow,
}

/// Networks are normalised (host bits zeroed with `trunc()`) while they are
/// deserialised, so `1.2.3.10/24` and `1.2.3.0/24` are one entry here, just as
/// they are one entry in the kernel's LPM trie. Missing fields fall back to
/// `Default`: empty sets and `DefaultPolicy::Deny`.
#[derive(Deserialize, Debug, Default, Clone)]
#[serde(default)]
pub struct RuleSet {
    #[serde(deserialize_with = "ipv4_set")]
    pub blocked_ipv4: HashSet<Ipv4Net>,
    #[serde(deserialize_with = "ipv6_set")]
    pub blocked_ipv6: HashSet<Ipv6Net>,
    pub blocked_ports: HashSet<u16>,
    #[serde(deserialize_with = "ipv4_set")]
    pub allowed_ipv4: HashSet<Ipv4Net>,
    #[serde(deserialize_with = "ipv6_set")]
    pub allowed_ipv6: HashSet<Ipv6Net>,
    pub allowed_ports: HashSet<u16>,
    pub default_policy: DefaultPolicy,
}

fn ipv4_set<'de, D: Deserializer<'de>>(d: D) -> Result<HashSet<Ipv4Net>, D::Error> {
    Ok(Vec::<Ipv4Net>::deserialize(d)?
        .into_iter()
        .map(|n| n.trunc())
        .collect())
}

fn ipv6_set<'de, D: Deserializer<'de>>(d: D) -> Result<HashSet<Ipv6Net>, D::Error> {
    Ok(Vec::<Ipv6Net>::deserialize(d)?
        .into_iter()
        .map(|n| n.trunc())
        .collect())
}

#[derive(Deserialize, Debug, Clone)]
pub struct Rules {
    pub ingress: RuleSet,
    pub egress: RuleSet,
}

impl Rules {
    /// Read, parse and validate a rules file. The error is a readable message
    /// (I/O, JSON, or a blocked/allowed conflict) meant for the log.
    pub fn load_from_file(f_path: &str) -> Result<Self, String> {
        let content = fs::read_to_string(f_path).map_err(|e| format!("{f_path}: {e}"))?;
        let rules: Rules = serde_json::from_str(&content).map_err(|e| format!("{f_path}: {e}"))?;
        rules.ingress.validate("ingress")?;
        rules.egress.validate("egress")?;
        Ok(rules)
    }
    /// Returns `(to_add, to_delete)`: the list entries that appear only in
    /// `new_rules`, and the ones that appear only in `current_rules`.
    pub fn get_diff(current_rules: &Rules, new_rules: &Rules) -> (Rules, Rules) {
        let (ingress_add, ingress_delete) = current_rules.ingress.diff(&new_rules.ingress);
        let (egress_add, egress_delete) = current_rules.egress.diff(&new_rules.egress);
        (
            Rules {
                ingress: ingress_add,
                egress: egress_add,
            },
            Rules {
                ingress: ingress_delete,
                egress: egress_delete,
            },
        )
    }
}

impl RuleSet {
    /// Reject entries that are both blocked and allowed. Blocked and allowed
    /// share one map per key type, so such an entry would get whichever
    /// verdict was written last. Different prefix lengths that overlap
    /// (allow 10.0.0.0/8, block 10.0.0.5/32) are fine: LPM picks the most
    /// specific one.
    fn validate(&self, dir: &str) -> Result<(), String> {
        let mut problems = Vec::new();

        let v4: Vec<_> = self.blocked_ipv4.intersection(&self.allowed_ipv4).collect();
        if !v4.is_empty() {
            problems.push(format!("ipv4 {v4:?}"));
        }

        let v6: Vec<_> = self.blocked_ipv6.intersection(&self.allowed_ipv6).collect();
        if !v6.is_empty() {
            problems.push(format!("ipv6 {v6:?}"));
        }

        let ports: Vec<_> = self
            .blocked_ports
            .intersection(&self.allowed_ports)
            .collect();
        if !ports.is_empty() {
            problems.push(format!("ports {ports:?}"));
        }

        if problems.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "{dir}: entries in both blocked and allowed: {}",
                problems.join("; ")
            ))
        }
    }

    /// Per-list set difference against `new`. Both halves carry `new`'s
    /// `default_policy`: a delta has no policy of its own, so the caller
    /// must compare policies separately.
    fn diff(&self, new: &RuleSet) -> (RuleSet, RuleSet) {
        let (blocked_ipv4_add, blocked_ipv4_delete) =
            diff_set(&self.blocked_ipv4, &new.blocked_ipv4);
        let (blocked_ipv6_add, blocked_ipv6_delete) =
            diff_set(&self.blocked_ipv6, &new.blocked_ipv6);
        let (blocked_ports_add, blocked_ports_delete) =
            diff_set(&self.blocked_ports, &new.blocked_ports);
        let (allowed_ipv4_add, allowed_ipv4_delete) =
            diff_set(&self.allowed_ipv4, &new.allowed_ipv4);
        let (allowed_ipv6_add, allowed_ipv6_delete) =
            diff_set(&self.allowed_ipv6, &new.allowed_ipv6);
        let (allowed_ports_add, allowed_ports_delete) =
            diff_set(&self.allowed_ports, &new.allowed_ports);

        let to_add = RuleSet {
            blocked_ipv4: blocked_ipv4_add,
            blocked_ipv6: blocked_ipv6_add,
            blocked_ports: blocked_ports_add,
            allowed_ipv4: allowed_ipv4_add,
            allowed_ipv6: allowed_ipv6_add,
            allowed_ports: allowed_ports_add,
            default_policy: new.default_policy,
        };
        let to_delete = RuleSet {
            blocked_ipv4: blocked_ipv4_delete,
            blocked_ipv6: blocked_ipv6_delete,
            blocked_ports: blocked_ports_delete,
            allowed_ipv4: allowed_ipv4_delete,
            allowed_ipv6: allowed_ipv6_delete,
            allowed_ports: allowed_ports_delete,
            default_policy: new.default_policy,
        };
        (to_add, to_delete)
    }
}

/// Set difference in both directions: `(in new but not current, in current but not new)`.
fn diff_set<T: Eq + Hash + Clone>(
    current: &HashSet<T>,
    new: &HashSet<T>,
) -> (HashSet<T>, HashSet<T>) {
    (
        new.difference(current).cloned().collect(),
        current.difference(new).cloned().collect(),
    )
}

#[cfg(test)]
mod tests;
