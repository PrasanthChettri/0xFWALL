import subprocess
import signal
import time
import json
import yaml
from pathlib import Path
from framework.config import CONFIG, TestConfig

class FirewallDaemon:
    def __init__(self, work_dir: Path, config: TestConfig = CONFIG):
        self.cfg = config
        self.work_dir = work_dir
        self.config_path = work_dir / "config.yaml"
        self.rules_path = work_dir / "rules.json"
        self.log_path = work_dir / "blocked.log"
        self.repo_root = Path(__file__).parents[3]
        self.bin_path = self.repo_root / "Rust_US" / "target" / "debug" / "Rust_US"
        self.process = None

    def start(self, initial_rules: dict):
        self.write_rules(initial_rules)
        config_data = {
            "epbf_path_ingress": str(self.repo_root / "C" / "target" / "epbf_xdp_ingress.o"),
            "epbf_path_egress": str(self.repo_root / "C" / "target" / "epbf_tc_egress.o"),
            "rules_path": str(self.rules_path),
            "log_path": str(self.log_path),
            "interface": self.cfg.firewall.iface_name,
        }
        with open(self.config_path, "w") as f:
            yaml.dump(config_data, f)

        if self.log_path.exists():
            self.log_path.unlink()

        self.process = subprocess.Popen(
            ["ip", "netns", "exec", self.cfg.firewall.ns_name, str(self.bin_path)],
            cwd=self.work_dir
        )
        time.sleep(self.cfg.bpf_attach_delay)

    def reload_rules(self, new_rules: dict):
        self.write_rules(new_rules)
        if self.process and self.process.poll() is None:
            self.process.send_signal(signal.SIGHUP)
        time.sleep(self.cfg.sighup_reload_delay + 0.5)

    def has_exited(self) -> bool:
        return self.process is not None and self.process.poll() is not None

    def write_rules(self, rules: dict):
        with open(self.rules_path, "w") as f:
            json.dump(rules, f, indent=2)

    def stop(self):
        if self.process and self.process.poll() is None:
            self.process.send_signal(signal.SIGINT)
            try:
                self.process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.process.kill()
            self.process = None
            time.sleep(0.3)
