import subprocess
import time
from framework.config import CONFIG, TestConfig

class NetworkTopology:
    def __init__(self, config: TestConfig = CONFIG):
        self.cfg = config

    def setup(self):
        self.cleanup()

        # 1. Create namespaces
        subprocess.run(f"ip netns add {self.cfg.client.ns_name}", shell=True, check=True)
        subprocess.run(f"ip netns add {self.cfg.firewall.ns_name}", shell=True, check=True)

        # 2. Create veth pair with configured MAC addresses
        subprocess.run(
            f"ip link add {self.cfg.client.iface_name} address {self.cfg.client.mac} "
            f"type veth peer name {self.cfg.firewall.iface_name} address {self.cfg.firewall.mac}",
            shell=True, check=True
        )

        # 3. Move interfaces into namespaces
        subprocess.run(f"ip link set {self.cfg.client.iface_name} netns {self.cfg.client.ns_name}", shell=True, check=True)
        subprocess.run(f"ip link set {self.cfg.firewall.iface_name} netns {self.cfg.firewall.ns_name}", shell=True, check=True)

        # 4. Disable IPv6 Duplicate Address Detection (DAD) to ensure addresses are immediately ready
        subprocess.run(f"ip netns exec {self.cfg.client.ns_name} sysctl -w net.ipv6.conf.all.accept_dad=0 >/dev/null 2>&1 || true", shell=True)
        subprocess.run(f"ip netns exec {self.cfg.firewall.ns_name} sysctl -w net.ipv6.conf.all.accept_dad=0 >/dev/null 2>&1 || true", shell=True)

        # 5. Configure Client Namespace
        subprocess.run(f"ip -n {self.cfg.client.ns_name} addr add {self.cfg.client.ipv4_cidr} dev {self.cfg.client.iface_name}", shell=True, check=True)
        subprocess.run(f"ip -n {self.cfg.client.ns_name} addr add {self.cfg.client.ipv6_cidr} dev {self.cfg.client.iface_name}", shell=True, check=True)
        subprocess.run(f"ip -n {self.cfg.client.ns_name} link set {self.cfg.client.iface_name} up", shell=True, check=True)
        subprocess.run(f"ip -n {self.cfg.client.ns_name} link set lo up", shell=True, check=True)

        # 6. Configure Firewall Namespace
        subprocess.run(f"ip -n {self.cfg.firewall.ns_name} addr add {self.cfg.firewall.ipv4_cidr} dev {self.cfg.firewall.iface_name}", shell=True, check=True)
        subprocess.run(f"ip -n {self.cfg.firewall.ns_name} addr add {self.cfg.firewall.ipv6_cidr} dev {self.cfg.firewall.iface_name}", shell=True, check=True)
        subprocess.run(f"ip -n {self.cfg.firewall.ns_name} link set {self.cfg.firewall.iface_name} up", shell=True, check=True)
        subprocess.run(f"ip -n {self.cfg.firewall.ns_name} link set lo up", shell=True, check=True)

        # 7. Static ARP & IPv6 Neighbor entries
        subprocess.run(
            f"ip -n {self.cfg.client.ns_name} neigh add {self.cfg.firewall.ipv4} lladdr {self.cfg.firewall.mac} dev {self.cfg.client.iface_name}",
            shell=True, check=True
        )
        subprocess.run(
            f"ip -n {self.cfg.firewall.ns_name} neigh add {self.cfg.client.ipv4} lladdr {self.cfg.client.mac} dev {self.cfg.firewall.iface_name}",
            shell=True, check=True
        )
        subprocess.run(
            f"ip -n {self.cfg.client.ns_name} neigh add {self.cfg.firewall.ipv6} lladdr {self.cfg.firewall.mac} dev {self.cfg.client.iface_name}",
            shell=True, check=True
        )
        subprocess.run(
            f"ip -n {self.cfg.firewall.ns_name} neigh add {self.cfg.client.ipv6} lladdr {self.cfg.client.mac} dev {self.cfg.firewall.iface_name}",
            shell=True, check=True
        )

        time.sleep(0.2)

    def cleanup(self):
        subprocess.run(f"ip netns del {self.cfg.client.ns_name} 2>/dev/null || true", shell=True)
        subprocess.run(f"ip netns del {self.cfg.firewall.ns_name} 2>/dev/null || true", shell=True)
