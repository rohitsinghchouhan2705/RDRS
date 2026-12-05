"""Unit tests for ScoringEngine weights, 100-point cap, and severity bands."""

from datetime import timedelta

from app.core.config import RDRSConfig
from app.core.schemas import DetectionResult, SeverityLevel, SignalMeasurement, utc_now
from app.detectors.scoring_engine import ScoringEngine


def _build_detection(triggered_names: list[str]) -> DetectionResult:
    now = utc_now()
    all_signals = [
        "rapid_encryption",
        "mass_rename",
        "high_entropy",
        "cpu_spike",
        "unknown_program",
    ]
    signals = {
        name: SignalMeasurement(
            name=name,
            triggered=(name in triggered_names),
            detail=f"{name} detail",
        )
        for name in all_signals
    }
    return DetectionResult(
        timestamp=now,
        window_start=now - timedelta(seconds=60),
        window_end=now,
        total_events_in_window=len(triggered_names) * 5,
        files_modified_count=10,
        files_modified_rate_per_minute=10.0,
        rename_count=0,
        extension_change_count=0,
        suspicious_extension_count=0,
        signals=signals,
    )


def test_individual_signal_weights_and_severity_bands() -> None:
    cfg = RDRSConfig()
    scorer = ScoringEngine(cfg)

    # Normal band (0..40)
    assert scorer.score(_build_detection([])).score == 0
    assert scorer.score(_build_detection([])).severity == SeverityLevel.NORMAL

    res_rapid = scorer.score(_build_detection(["rapid_encryption"]))
    assert res_rapid.score == 40
    assert res_rapid.severity == SeverityLevel.NORMAL

    # Warning band (41..69)
    res_warn = scorer.score(_build_detection(["mass_rename", "high_entropy"]))
    assert res_warn.score == 55
    assert res_warn.severity == SeverityLevel.WARNING

    res_upper_warn = scorer.score(_build_detection(["rapid_encryption", "high_entropy"]))
    assert res_upper_warn.score == 65
    assert res_upper_warn.severity == SeverityLevel.WARNING

    # Critical band (70..100)
    res_crit = scorer.score(_build_detection(["rapid_encryption", "mass_rename"]))
    assert res_crit.score == 70
    assert res_crit.severity == SeverityLevel.CRITICAL


def test_score_is_capped_at_100_when_all_signals_trigger() -> None:
    cfg = RDRSConfig()
    scorer = ScoringEngine(cfg)

    all_triggered = _build_detection(
        ["rapid_encryption", "mass_rename", "high_entropy", "cpu_spike", "unknown_program"]
    )
    res = scorer.score(all_triggered)
    # 40 + 30 + 25 + 15 + 10 = 120 raw, capped at 100
    assert res.raw_score == 120
    assert res.score == 100
    assert res.severity == SeverityLevel.CRITICAL
    assert "100/100" in res.explanation
