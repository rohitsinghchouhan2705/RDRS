"""Integration tests for real-time watchdog FileMonitor."""

import os
import time
from pathlib import Path

from app.core.config import RDRSConfig
from app.core.schemas import EventType, NormalizedFileEvent
from app.detectors.file_monitor import FileMonitor


def _wait_until(predicate, timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.05)
    return False


def test_file_monitor_captures_sandbox_events_and_ignores_outside(tmp_path: Path) -> None:
    sandbox = tmp_path / "sandbox"
    outside = tmp_path / "outside"
    sandbox.mkdir()
    outside.mkdir()

    cfg = RDRSConfig.model_validate(
        {
            "monitoring": {
                "watch_paths": [str(sandbox)],
                "deduplication_window_seconds": 0.1,
            },
            "response": {"quarantine_path": str(tmp_path / "quarantine")},
            "logging": {"directory": str(tmp_path / "logs")},
        }
    )

    observed: list[NormalizedFileEvent] = []
    monitor = FileMonitor(cfg, on_event=observed.append)
    monitor.start()
    try:
        # Outside file change must NOT be captured
        outside_file = outside / "ignore.txt"
        outside_file.write_text("outside", encoding="utf-8")

        # Create
        f = sandbox / "sample.txt"
        f.write_text("initial text content\n" * 10, encoding="utf-8")
        assert _wait_until(lambda: any(e.event_type == EventType.CREATE for e in observed))

        # Modify
        time.sleep(0.15)
        f.write_bytes(os.urandom(4096))
        assert _wait_until(lambda: any(e.event_type == EventType.MODIFY for e in observed))

        # Rename
        locked = sandbox / "sample.txt.locked"
        f.rename(locked)
        assert _wait_until(lambda: any(e.event_type == EventType.RENAME for e in observed))

        # Delete
        locked.unlink()
        assert _wait_until(lambda: any(e.event_type == EventType.DELETE for e in observed))

        assert monitor.event_count >= 4
        assert all(str(outside.resolve()) not in e.file_path for e in observed)
    finally:
        monitor.stop()
