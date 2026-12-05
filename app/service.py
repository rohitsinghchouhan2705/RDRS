"""Unified RDRS runtime service orchestrating monitoring, detection, scoring, and response."""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Any

from app.core.config import RDRSConfig
from app.core.logging_config import audit_logger, system_logger
from app.core.schemas import (
    DetectionResult,
    NormalizedFileEvent,
    ProcessSnapshotData,
    ScoreResult,
)
from app.database.async_writer import AsyncPersistenceWorker
from app.database.db import DatabaseManager
from app.database.repository import RDRSRepository
from app.detectors.detection_engine import SlidingWindowDetector
from app.detectors.file_monitor import FileMonitor
from app.detectors.process_monitor import ProcessMonitor
from app.detectors.scoring_engine import ScoringEngine
from app.response.evidence import EvidenceHandler
from app.response.incident_service import IncidentService


class RDRSService:
    """Coordinates live monitoring, sliding-window detection, scoring, and incident response."""

    def __init__(self, config: RDRSConfig, base_dir: Path | None = None) -> None:
        self.config = config
        self.base_dir = base_dir or Path.cwd()
        self.db = DatabaseManager(config.database.url)
        self.db.create_tables()
        self.repository = RDRSRepository(self.db)

        self.detector = SlidingWindowDetector(config)
        self.scorer = ScoringEngine(config)
        self.evidence_handler = EvidenceHandler(config, base_dir=self.base_dir)
        self.incident_service = IncidentService(
            config,
            self.repository,
            evidence_handler=self.evidence_handler,
            base_dir=self.base_dir,
        )

        self.async_writer = AsyncPersistenceWorker(
            self.repository, on_event_persisted=self._on_event_persisted
        )
        self.file_monitor = FileMonitor(
            config, on_event=self.async_writer.enqueue_event, base_dir=self.base_dir
        )
        self.process_monitor = ProcessMonitor(
            config, on_snapshots=self._on_process_snapshots
        )

        self._lock = threading.Lock()
        self._latest_detection: DetectionResult | None = None
        self._latest_score: ScoreResult | None = None
        self._running = False

    @property
    def is_running(self) -> bool:
        with self._lock:
            return self._running

    @property
    def latest_detection(self) -> DetectionResult | None:
        with self._lock:
            return self._latest_detection

    @property
    def latest_score(self) -> ScoreResult | None:
        with self._lock:
            return self._latest_score

    def start(self) -> None:
        """Start background DB writer, process monitor, and file monitor if enabled."""
        with self._lock:
            if self._running:
                return
            self.async_writer.start()
            if self.config.monitoring.enabled:
                self.process_monitor.start()
                self.file_monitor.start()
            self._running = True
            system_logger.info("RDRSService started")

    def stop(self) -> None:
        """Stop all background monitors and flush queued persistence."""
        with self._lock:
            self._running = False
        self.file_monitor.stop()
        self.process_monitor.stop()
        self.async_writer.flush(timeout=5.0)
        self.async_writer.stop()
        self.db.dispose()
        system_logger.info("RDRSService stopped")

    def _on_event_persisted(self, event: NormalizedFileEvent) -> None:
        self.detector.add_event(event)
        self.evaluate_now(persist_normal=False)

    def _on_process_snapshots(self, snapshots: list[ProcessSnapshotData]) -> None:
        self.repository.save_process_snapshots(snapshots)
        self.detector.add_process_snapshots(snapshots)

    def evaluate_now(self, *, persist_normal: bool = True) -> tuple[DetectionResult, ScoreResult, dict[str, Any]]:
        """Run one detection + scoring + response cycle immediately."""
        detection = self.detector.evaluate()
        score_res = self.scorer.score(detection)
        with self._lock:
            self._latest_detection = detection
            self._latest_score = score_res

        if persist_normal or score_res.score > 0:
            outcome = self.incident_service.handle_evaluation(detection, score_res)
        else:
            outcome = {"severity": score_res.severity.value, "alert_id": None, "incident_id": None}
        return detection, score_res, outcome

    def run_on_demand_scan(self, target_subpath: str | None = None) -> dict[str, Any]:
        """Perform an active entropy and integrity scan across configured watch paths."""
        watch_roots = self.config.resolve_watch_paths(self.base_dir)
        scan_targets: list[Path] = []

        if target_subpath:
            candidate = Path(target_subpath)
            if not candidate.is_absolute():
                candidate = (self.base_dir / candidate).resolve()
            else:
                candidate = candidate.resolve()
            allowed = any(
                candidate == root or root in candidate.parents for root in watch_roots
            )
            if not allowed:
                raise ValueError(
                    "Requested scan path must be inside configured watch_paths"
                )
            scan_targets = [candidate]
        else:
            scan_targets = watch_roots

        scanned_files = 0
        high_entropy_files: list[str] = []
        suspicious_ext_files: list[str] = []
        suspicious_exts = set(self.config.detection.suspicious_extensions)
        normalizer = self.file_monitor.normalizer

        from app.core.schemas import EventType

        for root in scan_targets:
            if not root.exists():
                continue
            files = [root] if root.is_file() else [p for p in root.rglob("*") if p.is_file()]
            for file_path in files:
                scanned_files += 1
                evt = normalizer.normalize_raw(
                    EventType.MODIFY, file_path, skip_dedup=True
                )
                if evt is not None:
                    self.repository.save_event(evt)
                    self.detector.add_event(evt)
                    if (
                        evt.entropy is not None
                        and evt.entropy >= self.config.entropy.high_entropy_threshold
                    ):
                        high_entropy_files.append(str(file_path))
                    if evt.file_extension in suspicious_exts:
                        suspicious_ext_files.append(str(file_path))

        # Collect fresh process snapshot as part of scan
        snapshots = self.process_monitor.collect_once()
        if snapshots:
            self.repository.save_process_snapshots(snapshots)
            self.detector.add_process_snapshots(snapshots)

        detection, score_res, outcome = self.evaluate_now(persist_normal=True)
        audit_logger.info(
            f"on_demand_scan scanned_files={scanned_files} "
            f"high_entropy={len(high_entropy_files)} score={score_res.score} "
            f"severity={score_res.severity.value}"
        )
        return {
            "scanned_files": scanned_files,
            "high_entropy_files": high_entropy_files,
            "suspicious_extension_files": suspicious_ext_files,
            "score": score_res.score,
            "severity": score_res.severity.value,
            "alert_id": outcome["alert_id"],
            "incident_id": outcome["incident_id"],
            "explanation": score_res.explanation,
        }

    def apply_safe_settings(self, updates: dict[str, Any]) -> RDRSConfig:
        """Validate and apply safe runtime detection/scoring threshold updates."""
        current = self.config.model_dump()

        if "window_seconds" in updates and updates["window_seconds"] is not None:
            current["detection"]["window_seconds"] = updates["window_seconds"]
        if (
            "files_modified_per_minute_threshold" in updates
            and updates["files_modified_per_minute_threshold"] is not None
        ):
            current["detection"]["files_modified_per_minute_threshold"] = updates[
                "files_modified_per_minute_threshold"
            ]
        if (
            "rename_count_threshold" in updates
            and updates["rename_count_threshold"] is not None
        ):
            current["detection"]["rename_count_threshold"] = updates[
                "rename_count_threshold"
            ]
        if (
            "extension_change_threshold" in updates
            and updates["extension_change_threshold"] is not None
        ):
            current["detection"]["extension_change_threshold"] = updates[
                "extension_change_threshold"
            ]
        if (
            "average_entropy_threshold" in updates
            and updates["average_entropy_threshold"] is not None
        ):
            current["detection"]["average_entropy_threshold"] = updates[
                "average_entropy_threshold"
            ]
        if (
            "cpu_spike_threshold_percent" in updates
            and updates["cpu_spike_threshold_percent"] is not None
        ):
            current["detection"]["cpu_spike_threshold_percent"] = updates[
                "cpu_spike_threshold_percent"
            ]
        if "copy_evidence" in updates and updates["copy_evidence"] is not None:
            current["response"]["copy_evidence"] = updates["copy_evidence"]

        validated = RDRSConfig.model_validate(current)
        self.config = validated
        self.detector.update_config(validated)
        self.scorer.update_config(validated)
        self.incident_service.update_config(validated)
        audit_logger.info(f"runtime_settings_updated keys={sorted(updates.keys())}")
        return validated
