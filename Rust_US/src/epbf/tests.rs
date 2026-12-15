//! Unit tests for the engine's conversions into C types.

use super::*;

#[test]
fn default_policy_maps_onto_c_policy() {
    assert_eq!(policy_t::from(DefaultPolicy::Allow), POLICY_DEFAULT_ALLOW);
    assert_eq!(policy_t::from(DefaultPolicy::Deny), POLICY_DEFAULT_DENY);
}
