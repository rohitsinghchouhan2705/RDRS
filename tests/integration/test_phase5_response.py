"""Integration test for Phase 5 end-to-end scoring, incident creation, and evidence copying."""

import os
from datetime import timedelta
from pathlib import Path

from app.core.config import RDRSConfig
from app.core.logging_config import configure_logging, shutdown_logging
from app.core.schemas import EventType, NormalizedFileEvent, ProcessSnapshotData, utc_now
from app.service import RDRSService


def test_simulated_burst_produces_critical_incident_alert_and_evidence(tmp_path: Path) -> None:
    sandbox = tmp_path / "sandbox"
    quarantine = tmp_path / "quarantine"
    logs_dir = tmp_path / "logs"
    sandbox.mkdir()

    cfg = RDRSConfig.model_validate(
        {
            "database": {"url": f"sqlite:///{(tmp_path / 'rdrs.db').as_posix()}"},
            "monitoring": {"watch_paths": [str(sandbox)]},
            "detection": {
                "window_seconds": 60,
                "files_modified_per_minute_threshold": 10,
                "rename_count_threshold": 5,
                "extension_change_threshold": 5,
                "average_entropy_threshold": 7.2,
                "cpu_spike_threshold_percent": 80.0,
            },
            "response": {
                "copy_evidence": True,
                "quarantine_path": str(quarantine),
                "incident_cooldown_seconds": 30,
            },
            "logging": {"directory": str(logs_dir)},
        }
    )

    configure_logging(cfg.logging, enable_console=False)
    service = RDRSService(cfg, base_dir=tmp_path)
    try:
        base = utc_now()
        service.detector.add_process_snapshots(
            [
                ProcessSnapshotData(
                    timestamp=base,
                    pid=7777,
                    ppid=1,
                    name="sim_ransom_test.exe",
                    cpu_percent=91.0,
                    disk_write_bytes=1024,
                    is_known_safe=False,
                )
            ]
        )

        created_files: list[Path] = []
        for idx in range(10):
            target = sandbox / f"doc_{idx}.txt.locked"
            target.write_bytes(os.urandom(4096))
            created_files.append(target)

            evt = NormalizedFileEvent(
                event_type=EventType.RENAME,
                file_path=str(target),
                old_path=str(sandbox / f"doc_{idx}.txt"),
                timestamp=base + timedelta(seconds=1),
                file_extension=".locked",
                old_extension=".txt",
                file_size=4096,
                entropy=7.9,
                entropy_status="ok",
                extension_changed=True,
            )
            mod_evt = NormalizedFileEvent(
                event_type=EventType.MODIFY,
                file_path=str(target),
                timestamp=base + timedelta(seconds=1),
                file_extension=".locked",
                file_size=4096,
                entropy=7.9,
                entropy_status="ok",
            )
            service.repository.save_event(mod_evt)
            service.repository.save_event(evt)
            service.detector.add_event(mod_evt)
            service.detector.add_event(evt)

        detection, score_res, outcome = service.evaluate_now(persist_normal=True)
        assert score_res.score == 100
        assert score_res.severity.value == "Critical"
        assert outcome["incident_id"] is not None
        assert outcome["alert_id"] is not None

        incident = service.repository.get_incident(int(outcome["incident_id"]))
        assert incident is not None
        assert incident.affected_file_count == 10
        assert incident.evidence_directory is not None
        assert Path(incident.evidence_directory).exists()

        # Verify originals remain intact in sandbox
        for f in created_files:
            assert f.exists()
            assert f.stat().st_size == 4096

        # Verify audit and alert logs captured records
        assert "alert_id=" in (logs_dir / "alerts.log").read_text(encoding="utf-8")
        assert "SIMULATION ONLY" in (logs_dir / "audit.log").read_text(encoding="utf-8")
    finally:
        service.db.dispose()
        shutdown_logging()
