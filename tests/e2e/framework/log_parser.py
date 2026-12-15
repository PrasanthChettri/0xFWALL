from pathlib import Path
import re
import time

# One [EVENT] line of blocked.log, as Event's Display impl in Rust_US/src/event.rs
# writes it. The tail in parentheses is the decoded event.reason:
#   REASON: PORT_BLOCK_INGRESS (ip=ALLOW port=DROP policy=deny)
EVENT_RE = re.compile(
    r"\[(?P<time>[^\]]+)\]\s*\[EVENT\]\s+"
    r"ID:\s*(?P<id>\d+)\s*\|\s*"
    r"TYPE:\s*(?P<type>\d+)\s*\|\s*"
    r"SRC:\s*(?P<src_ip>.+?)\s*:\s*(?P<src_port>\d+)\s*\|\s*"
    r"DST:\s*(?P<dst_ip>.+?)\s*:\s*(?P<dst_port>\d+)\s*\|\s*"
    r"PROTO:\s*(?P<proto>\d+)\s*\|\s*"
    r"REASON:\s*(?P<reason>\S+)"
    r"(?:\s+\((?P<detail>[^)]*)\))?"
)

# Long enough for the daemon's 3 s periodic flush of blocked.log.
LOG_TIMEOUT = 4.5


class LogVerifier:
    def __init__(self, log_path: Path):
        self.log_path = log_path

    def raw(self) -> str:
        return self.log_path.read_text() if self.log_path.exists() else "<file not found>"

    def get_events(self) -> list:
        if not self.log_path.exists():
            return []
        events = []
        for line in self.log_path.read_text().splitlines():
            m = EVENT_RE.search(line)
            if m:
                events.append({k: (v or "").strip() for k, v in m.groupdict().items()})
        return events

    def get_last_event(self, timeout=LOG_TIMEOUT) -> dict:
        """Poll until a log event appears or timeout expires (accommodating 3s periodic ticker flush)"""
        start = time.time()
        while time.time() - start < timeout:
            events = self.get_events()
            if events:
                return events[-1]
            time.sleep(0.3)
        return {}

    def assert_last_event(self, expected_reason: str, expected_proto: int = None, expected_src: str = None, timeout=LOG_TIMEOUT):
        event = self.get_last_event(timeout=timeout)
        raw_content = self.raw()
        assert event, f"No event parsed in {self.log_path} within {timeout}s. Raw log content:\n{raw_content}"
        assert event["reason"] == expected_reason, f"Expected reason {expected_reason}, got {event['reason']}"
        if expected_proto is not None:
            assert int(event["proto"]) == expected_proto
        if expected_src is not None:
            assert event["src_ip"] == expected_src

    def assert_event(self, reason: str, *, src=None, dst=None, dport=None, proto=None,
                     detail=None, timeout=LOG_TIMEOUT) -> dict:
        """Poll until an event matching every given field is logged, and return it.

        Matches any event, not just the last: under a default-deny policy the
        kernel's own traffic (IPv6 MLD, router solicitations) is dropped and
        logged too, and can land after the packet under test. Give enough
        fields (dst/dport) to tell apart two drops with the same reason.

        `detail` is the decoded reason in the parentheses, for example
        "ip=DROP port=NONE policy=allow".
        """
        want = {"reason": reason, "src_ip": src, "dst_ip": dst, "dst_port": dport,
                "proto": proto, "detail": detail}
        want = {k: str(v) for k, v in want.items() if v is not None}

        deadline = time.time() + timeout
        while True:
            events = self.get_events()
            for event in reversed(events):
                if all(event[k] == v for k, v in want.items()):
                    return event
            if time.time() >= deadline:
                break
            time.sleep(0.3)

        listing = "\n".join(
            f"  {e['reason']} ({e['detail']}) {e['src_ip']}:{e['src_port']} -> "
            f"{e['dst_ip']}:{e['dst_port']} proto={e['proto']}"
            for e in events
        ) or "  <none>"
        raise AssertionError(
            f"No event matching {want} in {self.log_path} within {timeout}s.\n"
            f"Events logged:\n{listing}\nRaw log:\n{self.raw()}"
        )

    def wait_for_text(self, text: str, timeout=LOG_TIMEOUT) -> bool:
        """Poll until `text` appears anywhere in the log (daemon messages, not events)."""
        deadline = time.time() + timeout
        while True:
            if text in self.raw():
                return True
            if time.time() >= deadline:
                return False
            time.sleep(0.3)
