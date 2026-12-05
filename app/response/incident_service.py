"""Incident lifecycle and defensive response orchestration."""

from __future__ import annotations

import threading
from datetime import datetime, timedelta
from pathlib import Path

from app.core.config import RDRSConfig
from app.core.logging_config import alert_logger, audit_logger
from app.core.schemas import (
    DetectionResult,
    EvidenceCopyResult,
    ScoreResult,
    SeverityLevel,
)
from app.database.repository import RDRSRepository
from app.response.alert_service import AlertService
from app.response.evidence import EvidenceHandler


class IncidentService:
    """Coordinates score persistence, warning alerts, critical incidents, and evidence copy."""

    def __init__(
        self,
        config: RDRSConfig,
        repository: RDRSRepository,
        evidence_handler: EvidenceHandler | None = None,
        base_dir: Path | None = None,
    ) -> None:
        self.config = config
        self.repository = repository
        self.alert_service = AlertService(repository)
        self.evidence_handler = evidence_handler or EvidenceHandler(config, base_dir=base_dir)
        self._lock = threading.Lock()
        self._last_warning_at: datetime | None = None
        self._last_incident_at: datetime | None = None

    def update_config(self, config: RDRSConfig) -> None:
        with self._lock:
            self.config = config
            self.evidence_handler.config = config

    def handle_evaluation(
        self,
        detection: DetectionResult,
        score_result: ScoreResult,
    ) -> dict[str, int | str | None]:
        """Persist score and trigger alerts/incidents/evidence-copy according to severity."""
        self.repository.save_score(score_result)

        if score_result.severity == SeverityLevel.NORMAL:
            return {"severity": score_result.severity.value, "alert_id": None, "incident_id": None}

        now = score_result.timestamp
        cooldown = timedelta(seconds=self.config.response.incident_cooldown_seconds)

        if score_result.severity == SeverityLevel.WARNING:
            with self._lock:
                if self._last_warning_at is not None and (now - self._last_warning_at) < cooldown:
                    return {"severity": score_result.severity.value, "alert_id": None, "incident_id": None}
                self._last_warning_at = now

            alert_id = self.alert_service.emit_alert(
                score_result,
                message=f"Warning threshold reached: {score_result.explanation}",
            )
            return {
                "severity": score_result.severity.value,
                "alert_id": alert_id,
                "incident_id": None,
            }

        # SeverityLevel.CRITICAL
        with self._lock:
            if self._last_incident_at is not None and (now - self._last_incident_at) < cooldown:
                return {"severity": score_result.severity.value, "alert_id": None, "incident_id": None}
            self._last_incident_at = now

        suspect = detection.suspect_process
        if suspect is not None:
            suspect_status = (
                "correlated_unknown_active"
                if not suspect.is_known_safe and detection.unknown_active_processes
                else "best_effort_correlated"
            )
        else:
            suspect_status = "unavailable"

        evidence_dir_str: str | None = None
        evidence_manifest: list[EvidenceCopyResult] = []
        if self.config.response.copy_evidence and detection.affected_files:
            bundle = f"incident_{now.strftime('%Y%m%dT%H%M%SZ')}"
            dest_dir, evidence_manifest = self.evidence_handler.preserve_files(
                detection.affected_files,
                bundle_name=bundle,
                timestamp=now,
            )
            evidence_dir_str = str(dest_dir)

        summary = (
            f"Critical ransomware-like activity detected: score={score_result.score}/100, "
            f"affected_files={len(detection.affected_files)}, "
            f"modified_rate={detection.files_modified_rate_per_minute}/min, "
            f"renames={detection.rename_count}"
        )

        incident_id, alert_id = self.repository.create_incident_with_alert(
            score_result=score_result,
            summary=summary,
            affected_files=detection.affected_files,
            suspect_process=suspect,
            suspect_process_status=suspect_status,
            evidence_directory=evidence_dir_str,
            evidence_manifest=evidence_manifest,
            window_start=detection.window_start,
            window_end=detection.window_end,
        )

        alert_logger.critical(
            f"incident_id={incident_id} alert_id={alert_id} score={score_result.score} "
            f"affected_files={len(detection.affected_files)} summary={summary}"
        )
        audit_logger.info(
            f"incident_created incident_id={incident_id} simulation_mode={self.config.app.simulation_mode} "
            f"evidence_dir={evidence_dir_str or 'none'} copied_count="
            f"{sum(1 for e in evidence_manifest if e.status == 'copied')}"
        )

        if suspect is not None and self.config.response.process_termination_simulation_only:
            audit_logger.info(
                f"[SIMULATION ONLY] Would isolate/terminate suspect process "
                f"pid={suspect.pid} name={suspect.name}; actual process termination is disabled."
            )

        return {
            "severity": score_result.severity.value,
            "alert_id": alert_id,
            "incident_id": incident_id,
        }
