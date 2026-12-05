"""Alert creation and logging service."""

from __future__ import annotations

from app.core.logging_config import alert_logger
from app.core.schemas import ScoreResult
from app.database.repository import RDRSRepository


class AlertService:
    """Persists and logs Warning/Critical alerts."""

    def __init__(self, repository: RDRSRepository) -> None:
        self._repository = repository

    def emit_alert(
        self,
        score_result: ScoreResult,
        message: str,
        *,
        incident_id: int | None = None,
    ) -> int:
        """Save an alert record to SQLite and write to the alerts log."""
        signals_payload = [
            s.model_dump(mode="json") for s in score_result.triggered_signals
        ]
        alert_id = self._repository.save_alert(
            severity=score_result.severity.value,
            score=score_result.score,
            message=message,
            triggered_signals=signals_payload,
            incident_id=incident_id,
            timestamp=score_result.timestamp,
        )
        alert_logger.warning(
            f"alert_id={alert_id} severity={score_result.severity.value} "
            f"score={score_result.score} incident_id={incident_id} message={message}"
        )
        return alert_id
