use std::fs;
use serde::Deserialize;
use ipnet::{Ipv4Net, Ipv6Net};
use std::collections::HashSet;
use std::hash::Hash;


#[derive(Deserialize, Debug, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
#[repr(u8)]
pub enum DefaultPolicy {
    #[default] WhiteList,
    BlackList
}

#[derive(Deserialize, Debug, Default, Clone)]
pub struct RuleSet {
    pub blocked_ipv4: Vec<Ipv4Net>,
    pub blocked_ipv6: Vec<Ipv6Net>,
    pub blocked_ports: Vec<u16>,
    pub allowed_ipv4: Vec<Ipv4Net>,
    pub allowed_ipv6: Vec<Ipv6Net>,
    pub allowed_ports: Vec<u16>,
    pub default_policy: DefaultPolicy
}

#[derive(Deserialize, Debug, Clone)]
pub struct Rules {
    pub ingress: RuleSet,
    pub egress: RuleSet,
}

impl Rules {
    pub fn load_from_file(f_path : &str) -> Result<Self, i32> {
        let content =  fs::read_to_string(f_path).map_err(|_|  -1)? ; 
        let rules: Rules = serde_json::from_str(&content).map_err(|_|  -1)? ; 
        Ok(rules) 
    }
    /// Returns `(to_add, to_delete)`: the list entries that appear only in
    /// `new_rules`, and the ones that appear only in `current_rules`.
    pub fn get_diff(current_rules: &Rules, new_rules: &Rules) -> (Rules, Rules) {
        let (ingress_add, ingress_delete) = current_rules.ingress.diff(&new_rules.ingress);
        let (egress_add, egress_delete) = current_rules.egress.diff(&new_rules.egress);
        (
            Rules { ingress: ingress_add, egress: egress_add },
            Rules { ingress: ingress_delete, egress: egress_delete },
        )
    }
}

impl RuleSet {
    /// Per-list set difference against `new`. Both halves carry `new`'s
    /// `default_policy`: a delta has no policy of its own, so the caller
    /// must compare policies separately.
    fn diff(&self, new: &RuleSet) -> (RuleSet, RuleSet) {
        let (blocked_ipv4_add, blocked_ipv4_delete) = diff_list(&self.blocked_ipv4, &new.blocked_ipv4);
        let (blocked_ipv6_add, blocked_ipv6_delete) = diff_list(&self.blocked_ipv6, &new.blocked_ipv6);
        let (blocked_ports_add, blocked_ports_delete) = diff_list(&self.blocked_ports, &new.blocked_ports);
        let (allowed_ipv4_add, allowed_ipv4_delete) = diff_list(&self.allowed_ipv4, &new.allowed_ipv4);
        let (allowed_ipv6_add, allowed_ipv6_delete) = diff_list(&self.allowed_ipv6, &new.allowed_ipv6);
        let (allowed_ports_add, allowed_ports_delete) = diff_list(&self.allowed_ports, &new.allowed_ports);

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
/// Duplicates within a list collapse, and output order is unspecified.
fn diff_list<T: Eq + Hash + Clone>(current: &[T], new: &[T]) -> (Vec<T>, Vec<T>) {
    let current: HashSet<&T> = current.iter().collect();
    let new: HashSet<&T> = new.iter().collect();
    let to_add = new.difference(&current).map(|&x| x.clone()).collect();
    let to_delete = current.difference(&new).map(|&x| x.clone()).collect();
    (to_add, to_delete)
}
