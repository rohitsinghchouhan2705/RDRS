"""Integration test for non-blocking event persistence and real psutil snapshots."""

import time
from pathlib import Path

from app.core.config import RDRSConfig
from app.database.async_writer import AsyncPersistenceWorker
from app.database.db import DatabaseManager
from app.database.repository import RDRSRepository
from app.detectors.file_monitor import FileMonitor
from app.detectors.process_monitor import ProcessMonitor


def _wait_until(predicate, timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.05)
    return False


def test_file_events_and_process_snapshots_persist_to_sqlite(tmp_path: Path) -> None:
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    db_path = tmp_path / "rdrs.db"

    cfg = RDRSConfig.model_validate(
        {
            "database": {"url": f"sqlite:///{db_path.as_posix()}"},
            "monitoring": {
                "watch_paths": [str(sandbox)],
                "process_snapshot_interval_seconds": 0.5,
                "deduplication_window_seconds": 0.05,
            },
            "response": {"quarantine_path": str(tmp_path / "quarantine")},
            "logging": {"directory": str(tmp_path / "logs")},
        }
    )

    db = DatabaseManager(cfg.database.url)
    db.create_tables()
    repo = RDRSRepository(db)
    writer = AsyncPersistenceWorker(repo)
    writer.start()

    file_monitor = FileMonitor(cfg, on_event=writer.enqueue_event)
    proc_monitor = ProcessMonitor(cfg, on_snapshots=repo.save_process_snapshots)

    try:
        file_monitor.start()
        proc_monitor.start()
        time.sleep(0.2)

        sample = sandbox / "note.txt"
        sample.write_text("Test note for database persistence\n", encoding="utf-8")

        assert _wait_until(lambda: repo.count_events() >= 1, timeout=6.0)
        writer.flush(timeout=3.0)
        assert len(repo.list_processes(limit=20)) >= 1
    finally:
        proc_monitor.stop()
        file_monitor.stop()
        writer.stop()
        db.dispose()
