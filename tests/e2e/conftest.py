import pytest
import sys
from pathlib import Path

# Add tests/e2e to sys.path so framework can be imported directly
sys.path.insert(0, str(Path(__file__).parent))

from framework.config import CONFIG
from framework.topology import NetworkTopology
from framework.daemon import FirewallDaemon
from framework.traffic import TrafficEngine
from framework.log_parser import LogVerifier

@pytest.fixture(scope="session")
def config():
    return CONFIG

@pytest.fixture
def topology(config):
    """Create a fresh, isolated network topology for each test function to avoid device busy conflicts"""
    topo = NetworkTopology(config)
    topo.setup()
    yield topo
    topo.cleanup()

@pytest.fixture
def firewall(topology, config, tmp_path):
    daemon = FirewallDaemon(tmp_path, config)
    traffic = TrafficEngine(config)
    logger = LogVerifier(daemon.log_path)

    yield {"daemon": daemon, "traffic": traffic, "logger": logger, "config": config}

    daemon.stop()
