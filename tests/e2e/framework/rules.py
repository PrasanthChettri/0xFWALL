"""Build rules.json documents for the daemon.

    make_rules(ingress=ruleset("deny", allowed_ports=[80]))

Every list is written out, and so is default_policy. When the key is missing,
the daemon itself falls back to "deny" (test_missing_default_policy_means_deny
covers that), so leaving it to the daemon would make tests about rules
silently depend on it.
"""

LISTS = (
    "blocked_ipv4", "blocked_ipv6", "blocked_ports",
    "allowed_ipv4", "allowed_ipv6", "allowed_ports",
)


def ruleset(policy: str = "allow", **lists) -> dict:
    """One direction of a rules file. Lists not named are empty."""
    unknown = set(lists) - set(LISTS)
    if unknown:
        raise TypeError(f"unknown rule list(s): {sorted(unknown)}")
    rs = {name: list(lists.get(name, [])) for name in LISTS}
    rs["default_policy"] = policy
    return rs


def make_rules(ingress: dict = None, egress: dict = None) -> dict:
    """A whole rules file. A direction not given allows everything."""
    return {
        "ingress": ingress if ingress is not None else ruleset(),
        "egress": egress if egress is not None else ruleset(),
    }
