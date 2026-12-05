"""Weighted 0-100 threat scoring engine and deterministic severity mapping."""

from __future__ import annotations

from app.core.config import RDRSConfig
from app.core.schemas import (
    DetectionResult,
    ScoreResult,
    SeverityLevel,
    SignalContribution,
)


class ScoringEngine:
    """Computes an explainable 0-100 threat score from DetectionResult signals."""

    def __init__(self, config: RDRSConfig) -> None:
        self._config = config

    def update_config(self, config: RDRSConfig) -> None:
        self._config = config

    def score(self, detection: DetectionResult) -> ScoreResult:
        """Sum weights of triggered signals, cap at maximum_score, and classify severity."""
        weights_map = {
            "rapid_encryption": self._config.scoring.weights.rapid_encryption,
            "mass_rename": self._config.scoring.weights.mass_rename,
            "high_entropy": self._config.scoring.weights.high_entropy,
            "cpu_spike": self._config.scoring.weights.cpu_spike,
            "unknown_program": self._config.scoring.weights.unknown_program,
        }

        contributions: list[SignalContribution] = []
        raw_score = 0
        triggered_parts: list[str] = []

        for signal_name, weight in weights_map.items():
            measurement = detection.signals.get(signal_name)
            triggered = bool(measurement and measurement.triggered)
            contrib = weight if triggered else 0
            raw_score += contrib
            reason = measurement.detail if measurement else "signal not evaluated"
            contributions.append(
                SignalContribution(
                    signal=signal_name,
                    triggered=triggered,
                    weight=weight,
                    contribution=contrib,
                    reason=reason,
                )
            )
            if triggered:
                triggered_parts.append(f"{signal_name}(+{weight}: {reason})")

        capped_score = min(raw_score, self._config.scoring.maximum_score)
        severity = self.classify_severity(capped_score)

        if triggered_parts:
            explanation = (
                f"Score {capped_score}/100 ({severity.value}, raw={raw_score}) "
                f"from signals: {'; '.join(triggered_parts)}"
            )
        else:
            explanation = f"Score {capped_score}/100 ({severity.value}); no detection thresholds crossed."

        return ScoreResult(
            timestamp=detection.timestamp,
            window_start=detection.window_start,
            window_end=detection.window_end,
            raw_score=raw_score,
            score=capped_score,
            severity=severity,
            triggered_signals=contributions,
            explanation=explanation,
        )

    def classify_severity(self, score: int) -> SeverityLevel:
        """Map numeric score using deterministic non-overlapping severity bands."""
        bands = self._config.scoring.severity_bands
        if score <= bands.normal_max:
            return SeverityLevel.NORMAL
        if score <= bands.warning_max:
            return SeverityLevel.WARNING
        return SeverityLevel.CRITICAL
