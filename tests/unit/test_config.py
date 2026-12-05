"""Unit tests for configuration loading and validation."""

from pathlib import Path

import pytest

from app.core.config import ConfigurationError, load_config


def test_load_default_config() -> None:
    config = load_config("config.yaml")
    assert config.app.name == "RDRS"
    assert config.app.simulation_mode is True
    assert config.monitoring.watch_paths == ["data/sandbox"]
    assert config.entropy.sample_bytes == 65536
    assert config.scoring.weights.rapid_encryption == 40
    assert config.scoring.severity_bands.normal_max == 40
    assert config.scoring.severity_bands.warning_max == 69
    assert config.scoring.severity_bands.critical_min == 70
    assert config.response.process_termination_enabled is False
    assert config.response.process_termination_simulation_only is True


def test_missing_config_raises_clear_error(tmp_path: Path) -> None:
    missing = tmp_path / "does_not_exist.yaml"
    with pytest.raises(ConfigurationError, match="not found"):
        load_config(missing)


def test_invalid_yaml_raises_configuration_error(tmp_path: Path) -> None:
    bad_yaml = tmp_path / "bad.yaml"
    bad_yaml.write_text("app:\n  name: [unclosed", encoding="utf-8")
    with pytest.raises(ConfigurationError, match="Failed to parse YAML"):
        load_config(bad_yaml)


def test_rejects_prohibited_system_watch_path(tmp_path: Path) -> None:
    cfg = tmp_path / "sys_path.yaml"
    cfg.write_text("monitoring:\n  watch_paths:\n    - /\n", encoding="utf-8")
    with pytest.raises(ConfigurationError, match="Broad system path"):
        load_config(cfg)


def test_rejects_process_termination_enabled(tmp_path: Path) -> None:
    cfg = tmp_path / "unsafe.yaml"
    cfg.write_text(
        "response:\n  process_termination_enabled: true\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigurationError, match="prohibited"):
        load_config(cfg)


def test_rejects_overlapping_severity_bands(tmp_path: Path) -> None:
    cfg = tmp_path / "bands.yaml"
    cfg.write_text(
        "scoring:\n  severity_bands:\n    normal_max: 40\n    warning_max: 70\n    critical_min: 70\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigurationError, match="strictly increasing"):
        load_config(cfg)


def test_rejects_quarantine_inside_watch_path(tmp_path: Path) -> None:
    watch = tmp_path / "sandbox"
    quarantine = watch / "quarantine"
    cfg = tmp_path / "overlap.yaml"
    cfg.write_text(
        f"monitoring:\n  watch_paths:\n    - {watch.as_posix()}\n"
        f"response:\n  quarantine_path: {quarantine.as_posix()}\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigurationError, match="quarantine_path"):
        load_config(cfg)
