"""Unit tests for SQLite DatabaseManager and RDRSRepository."""

from datetime import timedelta
from pathlib import Path

from app.core.schemas import (
    EventType,
    EvidenceCopyResult,
    NormalizedFileEvent,
    ProcessSnapshotData,
    ScoreResult,
    SeverityLevel,
    SignalContribution,
    utc_now,
)
from app.database.db import DatabaseManager
from app.database.repository import RDRSRepository


def test_repository_persists_all_core_entities(tmp_path: Path) -> None:
    db_file = tmp_path / "test_rdrs.db"
    db = DatabaseManager(f"sqlite:///{db_file.as_posix()}")
    db.create_tables()
    assert db.health_check() is True

    repo = RDRSRepository(db)
    now = utc_now()
    try:
        evt_id = repo.save_event(
            NormalizedFileEvent(
                event_type=EventType.MODIFY,
                file_path=str(tmp_path / "doc.locked"),
                old_path=str(tmp_path / "doc.txt"),
                timestamp=now,
                file_extension=".locked",
                old_extension=".txt",
                file_size=2048,
                entropy=7.92,
                entropy_status="ok",
                extension_changed=True,
            )
        )
        assert evt_id > 0

        proc_ids = repo.save_process_snapshots(
            [
                ProcessSnapshotData(
                    timestamp=now,
                    pid=4242,
                    ppid=1,
                    name="unknown_sim.exe",
                    executable_path="C:/temp/unknown_sim.exe",
                    cpu_percent=88.5,
                    memory_percent=2.1,
                    disk_write_bytes=1048576,
                    access_status="ok",
                    is_known_safe=False,
                )
            ]
        )
        assert len(proc_ids) == 1

        score_res = ScoreResult(
            timestamp=now,
            window_start=now - timedelta(seconds=60),
            window_end=now,
            raw_score=95,
            score=95,
            severity=SeverityLevel.CRITICAL,
            triggered_signals=[
                SignalContribution(
                    signal="rapid_encryption",
                    triggered=True,
                    weight=40,
                    contribution=40,
                    reason="35 files/min",
                )
            ],
            explanation="Critical threshold exceeded",
        )
        score_id = repo.save_score(score_res)
        assert score_id > 0

        inc_id, alert_id = repo.create_incident_with_alert(
            score_result=score_res,
            summary="Simulated ransomware burst detected",
            affected_files=[str(tmp_path / "doc.locked")],
            suspect_process=ProcessSnapshotData(
                timestamp=now,
                pid=4242,
                ppid=1,
                name="unknown_sim.exe",
                cpu_percent=88.5,
                is_known_safe=False,
            ),
            suspect_process_status="correlated_by_cpu_and_io",
            evidence_directory=str(tmp_path / "quarantine" / "inc-1"),
            evidence_manifest=[
                EvidenceCopyResult(
                    source_path=str(tmp_path / "doc.locked"),
                    destination_path=str(tmp_path / "quarantine" / "inc-1" / "doc.locked"),
                    status="copied",
                    sha256="abc123",
                    file_size=2048,
                )
            ],
            window_start=now - timedelta(seconds=60),
            window_end=now,
        )
        assert inc_id > 0
        assert alert_id > 0

        assert repo.count_events() == 1
        assert len(repo.list_events()) == 1
        assert len(repo.list_processes()) == 1
        assert repo.get_latest_score().score == 95
        assert len(repo.list_alerts(severity="Critical")) == 1
        assert repo.acknowledge_alert(alert_id) is True
        assert repo.list_alerts()[0].status == "acknowledged"

        incident = repo.get_incident(inc_id)
        assert incident is not None
        assert incident.affected_file_count == 1
        assert len(repo.get_incident_events(inc_id)) == 1
    finally:
        db.dispose()
