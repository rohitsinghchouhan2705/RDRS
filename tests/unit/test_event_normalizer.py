"""Unit tests for event normalization and deduplication."""

import os
from pathlib import Path
from types import SimpleNamespace

from app.core.schemas import EventType
from app.detectors.event_normalizer import EventDeduplicator, EventNormalizer


def test_deduplicator_collapses_identical_events_within_window() -> None:
    dedup = EventDeduplicator(window_seconds=0.5)
    assert dedup.is_duplicate(EventType.MODIFY, "a.txt", None, now_monotonic=10.0) is False
    assert dedup.is_duplicate(EventType.MODIFY, "a.txt", None, now_monotonic=10.2) is True
    # Different event type for same path is not deduplicated
    assert dedup.is_duplicate(EventType.RENAME, "a.txt", "b.txt", now_monotonic=10.2) is False
    # Same event after window passes is accepted
    assert dedup.is_duplicate(EventType.MODIFY, "a.txt", None, now_monotonic=10.6) is False


def test_normalizer_handles_all_four_event_types(tmp_path: Path) -> None:
    normalizer = EventNormalizer(sample_bytes=65536, deduplication_window_seconds=0.0)

    target = tmp_path / "doc.txt"
    target.write_text("Hello safe world\n" * 20, encoding="utf-8")

    created = normalizer.normalize_watchdog_event(
        SimpleNamespace(is_directory=False, event_type="created", src_path=str(target))
    )
    assert created is not None
    assert created.event_type == EventType.CREATE
    assert created.file_extension == ".txt"
    assert created.entropy is not None
    assert 0.0 < created.entropy < 5.0

    # Overwrite with random bytes to simulate high-entropy modify
    target.write_bytes(os.urandom(8192))
    modified = normalizer.normalize_watchdog_event(
        SimpleNamespace(is_directory=False, event_type="modified", src_path=str(target))
    )
    assert modified is not None
    assert modified.event_type == EventType.MODIFY
    assert modified.entropy is not None and modified.entropy > 7.5

    # Rename to .locked
    locked = tmp_path / "doc.txt.locked"
    target.rename(locked)
    moved = normalizer.normalize_watchdog_event(
        SimpleNamespace(
            is_directory=False,
            event_type="moved",
            src_path=str(target),
            dest_path=str(locked),
        )
    )
    assert moved is not None
    assert moved.event_type == EventType.RENAME
    assert moved.old_path == str(target.resolve())
    assert moved.file_path == str(locked.resolve())
    assert moved.old_extension == ".txt"
    assert moved.file_extension == ".locked"
    assert moved.extension_changed is True

    # Delete
    locked.unlink()
    deleted = normalizer.normalize_watchdog_event(
        SimpleNamespace(is_directory=False, event_type="deleted", src_path=str(locked))
    )
    assert deleted is not None
    assert deleted.event_type == EventType.DELETE
    assert deleted.entropy is None
    assert deleted.entropy_status == "deleted"


def test_normalizer_ignores_directories(tmp_path: Path) -> None:
    normalizer = EventNormalizer()
    res = normalizer.normalize_watchdog_event(
        SimpleNamespace(is_directory=True, event_type="created", src_path=str(tmp_path))
    )
    assert res is None
