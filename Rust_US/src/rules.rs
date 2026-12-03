use std::fs;
use serde::Deserialize;
use ipnet::{Ipv4Net, Ipv6Net};
use std::collections::HashSet ; 

#[derive(Deserialize, Debug)]
pub struct RuleSet {
    pub blocked_ipv4: Vec<Ipv4Net>,
    pub blocked_ipv6: Vec<Ipv6Net>,
    pub blocked_ports: Vec<u16>,
}

#[derive(Deserialize, Debug)]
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
    pub fn get_diff(current_rules: &Rules, new_rules: &Rules) -> (Rules, Rules) {
            // Convert current rules to HashSets
            let c_ipv4_ingress_set: HashSet<_> = current_rules.ingress.blocked_ipv4.iter().cloned().collect();
            let c_ipv6_ingress_set: HashSet<_> = current_rules.ingress.blocked_ipv6.iter().cloned().collect();
            let c_ipv4_egress_set: HashSet<_> = current_rules.egress.blocked_ipv4.iter().cloned().collect();
            let c_ipv6_egress_set: HashSet<_> = current_rules.egress.blocked_ipv6.iter().cloned().collect();
            let c_port_ingress_set: HashSet<_> = current_rules.ingress.blocked_ports.iter().cloned().collect();
            let c_port_egress_set: HashSet<_> = current_rules.egress.blocked_ports.iter().cloned().collect();

            // Convert new rules to HashSets
            let n_ipv4_ingress_set: HashSet<_> = new_rules.ingress.blocked_ipv4.iter().cloned().collect();
            let n_ipv6_ingress_set: HashSet<_> = new_rules.ingress.blocked_ipv6.iter().cloned().collect();
            let n_ipv4_egress_set: HashSet<_> = new_rules.egress.blocked_ipv4.iter().cloned().collect();
            let n_ipv6_egress_set: HashSet<_> = new_rules.egress.blocked_ipv6.iter().cloned().collect();
            let n_port_ingress_set: HashSet<_> = new_rules.ingress.blocked_ports.iter().cloned().collect();
            let n_port_egress_set: HashSet<_> = new_rules.egress.blocked_ports.iter().cloned().collect();

            // Calculate "to delete"
            let ipv4_ingress_to_delete: Vec<_> = c_ipv4_ingress_set.difference(&n_ipv4_ingress_set).cloned().collect();
            let ipv6_ingress_to_delete: Vec<_> = c_ipv6_ingress_set.difference(&n_ipv6_ingress_set).cloned().collect();
            let ipv4_egress_to_delete: Vec<_> = c_ipv4_egress_set.difference(&n_ipv4_egress_set).cloned().collect();
            let ipv6_egress_to_delete: Vec<_> = c_ipv6_egress_set.difference(&n_ipv6_egress_set).cloned().collect();
            let port_ingress_to_delete: Vec<_> = c_port_ingress_set.difference(&n_port_ingress_set).cloned().collect();
            let port_egress_to_delete: Vec<_> = c_port_egress_set.difference(&n_port_egress_set).cloned().collect();

            // Calculate "to add" (upsert)
            let ipv4_ingress_to_add: Vec<_> = n_ipv4_ingress_set.difference(&c_ipv4_ingress_set).cloned().collect();
            let ipv6_ingress_to_add: Vec<_> = n_ipv6_ingress_set.difference(&c_ipv6_ingress_set).cloned().collect();
            let ipv4_egress_to_add: Vec<_> = n_ipv4_egress_set.difference(&c_ipv4_egress_set).cloned().collect();
            let ipv6_egress_to_add: Vec<_> = n_ipv6_egress_set.difference(&c_ipv6_egress_set).cloned().collect();
            let port_ingress_to_add: Vec<_> = n_port_ingress_set.difference(&c_port_ingress_set).cloned().collect();
            let port_egress_to_add: Vec<_> = n_port_egress_set.difference(&c_port_egress_set).cloned().collect();

            let to_delete_rules = Rules {
                ingress: RuleSet {
                    blocked_ipv4: ipv4_ingress_to_delete,
                    blocked_ipv6: ipv6_ingress_to_delete,
                    blocked_ports: port_ingress_to_delete,
                },
                egress: RuleSet {
                    blocked_ipv4: ipv4_egress_to_delete,
                    blocked_ipv6: ipv6_egress_to_delete,
                    blocked_ports: port_egress_to_delete,
                },
            };
            let to_add_rules = Rules {
                ingress: RuleSet {
                    blocked_ipv4: ipv4_ingress_to_add,
                    blocked_ipv6: ipv6_ingress_to_add,
                    blocked_ports: port_ingress_to_add,
                },
                egress: RuleSet {
                    blocked_ipv4: ipv4_egress_to_add,
                    blocked_ipv6: ipv6_egress_to_add,
                    blocked_ports: port_egress_to_add,
                },
            };
            (to_add_rules, to_delete_rules)
        }

}
