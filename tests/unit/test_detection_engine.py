"""Unit tests for the SlidingWindowDetector."""

from datetime import timedelta

from app.core.config import RDRSConfig
from app.core.schemas import (
    EventType,
    NormalizedFileEvent,
    ProcessSnapshotData,
    utc_now,
)
from app.detectors.detection_engine import SlidingWindowDetector


def _make_config() -> RDRSConfig:
    return RDRSConfig.model_validate(
        {
            "detection": {
                "window_seconds": 60,
                "files_modified_per_minute_threshold": 10,
                "rename_count_threshold": 5,
                "extension_change_threshold": 4,
                "average_entropy_threshold": 7.2,
                "cpu_spike_threshold_percent": 80.0,
            }
        }
    )


def test_normal_low_volume_activity_stays_below_thresholds() -> None:
    detector = SlidingWindowDetector(_make_config())
    base = utc_now()

    for idx in range(3):
        detector.add_event(
            NormalizedFileEvent(
                event_type=EventType.MODIFY,
                file_path=f"data/sandbox/doc_{idx}.txt",
                timestamp=base + timedelta(seconds=idx),
                file_extension=".txt",
                entropy=3.4,
                entropy_status="ok",
            )
        )

    res = detector.evaluate(now=base + timedelta(seconds=5))
    assert res.files_modified_count == 3
    assert not res.signals["rapid_encryption"].triggered
    assert not res.signals["mass_rename"].triggered
    assert not res.signals["high_entropy"].triggered
    assert res.signals["cpu_spike"].available is False
    assert not res.signals["cpu_spike"].triggered


def test_distinguishes_unavailable_entropy_from_zero_entropy() -> None:
    detector = SlidingWindowDetector(_make_config())
    base = utc_now()

    # Delete event has no entropy
    detector.add_event(
        NormalizedFileEvent(
            event_type=EventType.DELETE,
            file_path="data/sandbox/gone.txt",
            timestamp=base,
            entropy=None,
            entropy_status="deleted",
        )
    )
    res_unavail = detector.evaluate(now=base + timedelta(seconds=1))
    assert res_unavail.average_entropy is None
    assert res_unavail.signals["high_entropy"].available is False

    # Zero-byte/uniform file has entropy == 0.0 -> available is True
    detector.add_event(
        NormalizedFileEvent(
            event_type=EventType.CREATE,
            file_path="data/sandbox/zeros.bin",
            timestamp=base + timedelta(seconds=2),
            entropy=0.0,
            entropy_status="ok",
        )
    )
    res_zero = detector.evaluate(now=base + timedelta(seconds=3))
    assert res_zero.average_entropy == 0.0
    assert res_zero.signals["high_entropy"].available is True
    assert res_zero.signals["high_entropy"].triggered is False


def test_burst_crosses_indicators_and_expires_after_window() -> None:
    detector = SlidingWindowDetector(_make_config())
    base = utc_now()

    # Two process snapshot batches to establish disk-write delta and CPU spike
    detector.add_process_snapshots(
        [
            ProcessSnapshotData(
                timestamp=base,
                pid=9999,
                ppid=1,
                name="sim_locker.exe",
                cpu_percent=45.0,
                disk_write_bytes=1000,
                is_known_safe=False,
            )
        ]
    )
    detector.add_process_snapshots(
        [
            ProcessSnapshotData(
                timestamp=base + timedelta(seconds=2),
                pid=9999,
                ppid=1,
                name="sim_locker.exe",
                cpu_percent=88.5,
                disk_write_bytes=500_000,
                is_known_safe=False,
            )
        ]
    )

    for idx in range(12):
        detector.add_event(
            NormalizedFileEvent(
                event_type=EventType.MODIFY,
                file_path=f"data/sandbox/file_{idx}.txt",
                timestamp=base + timedelta(seconds=3),
                file_extension=".txt",
                entropy=7.9,
                entropy_status="ok",
            )
        )
        detector.add_event(
            NormalizedFileEvent(
                event_type=EventType.RENAME,
                file_path=f"data/sandbox/file_{idx}.txt.locked",
                old_path=f"data/sandbox/file_{idx}.txt",
                timestamp=base + timedelta(seconds=4),
                file_extension=".locked",
                old_extension=".txt",
                entropy=7.9,
                entropy_status="ok",
                extension_changed=True,
            )
        )

    burst_res = detector.evaluate(now=base + timedelta(seconds=5))
    assert burst_res.signals["rapid_encryption"].triggered is True
    assert burst_res.signals["mass_rename"].triggered is True
    assert burst_res.signals["high_entropy"].triggered is True
    assert burst_res.signals["cpu_spike"].triggered is True
    assert burst_res.signals["unknown_program"].triggered is True
    assert burst_res.suspect_process is not None
    assert burst_res.suspect_process.name == "sim_locker.exe"

    # After 61 seconds, all events and snapshots expire
    expired_res = detector.evaluate(now=base + timedelta(seconds=66))
    assert expired_res.total_events_in_window == 0
    assert expired_res.files_modified_count == 0
    assert expired_res.rename_count == 0
    assert expired_res.average_entropy is None
    assert all(not sig.triggered for sig in expired_res.signals.values())
