from dataclasses import dataclass, field
import os

@dataclass(frozen=True)
class EndpointConfig:
    ns_name: str
    iface_name: str
    ipv4: str
    ipv4_prefix: int
    ipv6: str
    ipv6_prefix: int
    mac: str

    @property
    def ipv4_cidr(self) -> str:
        return f"{self.ipv4}/{self.ipv4_prefix}"

    @property
    def ipv6_cidr(self) -> str:
        return f"{self.ipv6}/{self.ipv6_prefix}"

@dataclass(frozen=True)
class TestConfig:
    # Client / Attacker Endpoint
    client: EndpointConfig = field(default_factory=lambda: EndpointConfig(
        ns_name=os.getenv("TEST_NS_CLIENT", "ns_client"),
        iface_name=os.getenv("TEST_IFACE_CLIENT", "veth_c"),
        ipv4=os.getenv("TEST_CLIENT_IPV4", "192.168.100.2"),
        ipv4_prefix=int(os.getenv("TEST_CLIENT_IPV4_PREFIX", "24")),
        ipv6=os.getenv("TEST_CLIENT_IPV6", "2001:db8:100::2"),
        ipv6_prefix=int(os.getenv("TEST_CLIENT_IPV6_PREFIX", "64")),
        mac=os.getenv("TEST_CLIENT_MAC", "02:00:00:00:00:02"),
    ))

    # Firewall Host Endpoint
    firewall: EndpointConfig = field(default_factory=lambda: EndpointConfig(
        ns_name=os.getenv("TEST_NS_FW", "ns_fw"),
        iface_name=os.getenv("TEST_IFACE_FW", "veth_fw"),
        ipv4=os.getenv("TEST_FW_IPV4", "192.168.100.1"),
        ipv4_prefix=int(os.getenv("TEST_FW_IPV4_PREFIX", "24")),
        ipv6=os.getenv("TEST_FW_IPV6", "2001:db8:100::1"),
        ipv6_prefix=int(os.getenv("TEST_FW_IPV6_PREFIX", "64")),
        mac=os.getenv("TEST_FW_MAC", "02:00:00:00:00:01"),
    ))

    # Execution Timeouts (in seconds)
    default_timeout: float = float(os.getenv("TEST_TIMEOUT", "0.8"))
    bpf_attach_delay: float = float(os.getenv("TEST_ATTACH_DELAY", "1.0"))
    sighup_reload_delay: float = float(os.getenv("TEST_SIGHUP_DELAY", "0.5"))

# Global default configuration instance
CONFIG = TestConfig()
