"""Integration tests covering false-positive scenarios (archives, bulk backups, safe edits)."""

import os
from datetime import timedelta
from pathlib import Path

from app.core.config import RDRSConfig
from app.core.entropy import calculate_shannon_entropy
from app.core.schemas import EventType, NormalizedFileEvent, ProcessSnapshotData, SeverityLevel, utc_now
from app.detectors.detection_engine import SlidingWindowDetector
from app.detectors.scoring_engine import ScoringEngine


def test_compressed_archive_creation_does_not_reach_critical() -> None:
    """Creating a few compressed .zip archives produces high entropy (~7.8)
    without rapid encryption rate or mass extension renaming, staying below Critical (70).
    """
    cfg = RDRSConfig()
    detector = SlidingWindowDetector(cfg)
    scorer = ScoringEngine(cfg)
    now = utc_now()

    for idx in range(3):
        detector.add_event(
            NormalizedFileEvent(
                event_type=EventType.CREATE,
                file_path=f"data/sandbox/backup_{idx}.zip",
                timestamp=now + timedelta(seconds=idx),
                file_extension=".zip",
                entropy=7.85,
                entropy_status="ok",
            )
        )

    detection = detector.evaluate(now=now + timedelta(seconds=5))
    score_res = scorer.score(detection)

    assert detection.signals["high_entropy"].triggered is True
    assert detection.signals["rapid_encryption"].triggered is False
    assert detection.signals["mass_rename"].triggered is False
    # Score is only 25 (Normal), NOT Warning or Critical!
    assert score_res.score == 25
    assert score_res.severity == SeverityLevel.NORMAL


def test_legitimate_bulk_rename_without_high_entropy_stays_normal() -> None:
    """Bulk renaming of low-entropy text files by a known tool triggers mass_rename (30)
    but not high_entropy or rapid_encryption, keeping score at 30 (Normal).
    """
    cfg = RDRSConfig()
    detector = SlidingWindowDetector(cfg)
    scorer = ScoringEngine(cfg)
    now = utc_now()

    detector.add_process_snapshots(
        [
            ProcessSnapshotData(
                timestamp=now,
                pid=2222,
                ppid=1,
                name="explorer.exe",
                cpu_percent=12.0,
                is_known_safe=True,
            )
        ]
    )

    low_entropy_val = calculate_shannon_entropy(b"Regular plain text document\n" * 40)
    for idx in range(25):
        detector.add_event(
            NormalizedFileEvent(
                event_type=EventType.RENAME,
                file_path=f"data/sandbox/archive_{idx}.txt",
                old_path=f"data/sandbox/draft_{idx}.txt",
                timestamp=now + timedelta(seconds=1),
                file_extension=".txt",
                old_extension=".txt",
                entropy=low_entropy_val,
                entropy_status="ok",
                extension_changed=False,
            )
        )

    detection = detector.evaluate(now=now + timedelta(seconds=5))
    score_res = scorer.score(detection)

    assert detection.signals["mass_rename"].triggered is True
    assert detection.signals["high_entropy"].triggered is False
    assert score_res.score == 30
    assert score_res.severity == SeverityLevel.NORMAL
