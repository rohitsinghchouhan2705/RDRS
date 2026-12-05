"""Configuration loader and Pydantic validation for RDRS."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field, ValidationError, field_validator, model_validator


class ConfigurationError(Exception):
    """Raised when configuration loading or validation fails."""


_PROHIBITED_WATCH_PATHS = {
    "/",
    "\\",
    "c:\\",
    "c:/",
    "c:\\windows",
    "c:/windows",
    "c:\\program files",
    "c:/program files",
    "/etc",
    "/usr",
    "/bin",
    "/sbin",
    "/var",
}


class AppConfig(BaseModel):
    """Top-level application metadata and safety mode."""

    name: str = "RDRS"
    version: str = "1.0.0"
    environment: str = "development"
    simulation_mode: bool = True


class DatabaseConfig(BaseModel):
    """SQLite/SQLAlchemy connection configuration."""

    url: str = "sqlite:///data/rdrs.db"

    @field_validator("url")
    @classmethod
    def validate_url(cls, value: str) -> str:
        if not value or not value.strip():
            raise ValueError("database.url must not be empty")
        if not value.startswith("sqlite:///"):
            raise ValueError("database.url must use sqlite:/// scheme")
        return value.strip()


class MonitoringConfig(BaseModel):
    """File-system and process monitoring configuration."""

    enabled: bool = True
    watch_paths: list[str] = Field(default_factory=lambda: ["data/sandbox"])
    recursive: bool = True
    process_snapshot_interval_seconds: float = Field(default=2.0, gt=0.0, le=300.0)
    deduplication_window_seconds: float = Field(default=0.5, ge=0.0, le=10.0)

    @field_validator("watch_paths")
    @classmethod
    def validate_watch_paths(cls, paths: list[str]) -> list[str]:
        if not paths:
            raise ValueError("monitoring.watch_paths must contain at least one path")
        normalized: list[str] = []
        for raw in paths:
            cleaned = raw.strip()
            if not cleaned:
                raise ValueError("monitoring.watch_paths entries must not be empty")
            lowered = cleaned.lower().rstrip("/\\") or cleaned.lower()
            if lowered in _PROHIBITED_WATCH_PATHS:
                raise ValueError(
                    f"Broad system path '{cleaned}' is not permitted in watch_paths"
                )
            normalized.append(cleaned)
        return normalized


class EntropyConfig(BaseModel):
    """Shannon entropy sampling configuration."""

    sample_bytes: int = Field(default=65536, ge=1, le=1048576)
    high_entropy_threshold: float = Field(default=7.2, ge=0.0, le=8.0)


class DetectionConfig(BaseModel):
    """Sliding-window detection thresholds and rules."""

    window_seconds: int = Field(default=60, ge=5, le=3600)
    files_modified_per_minute_threshold: int = Field(default=30, ge=1)
    rename_count_threshold: int = Field(default=20, ge=1)
    extension_change_threshold: int = Field(default=10, ge=1)
    average_entropy_threshold: float = Field(default=7.2, ge=0.0, le=8.0)
    cpu_spike_threshold_percent: float = Field(default=80.0, ge=1.0, le=100.0)
    suspicious_extensions: list[str] = Field(
        default_factory=lambda: [
            ".locked",
            ".enc",
            ".encrypted",
            ".crypt",
            ".crypted",
            ".ransom",
            ".lock",
            ".crypto",
        ]
    )
    known_safe_processes: list[str] = Field(
        default_factory=lambda: [
            "System",
            "svchost.exe",
            "explorer.exe",
            "python.exe",
            "python3",
        ]
    )

    @field_validator("suspicious_extensions")
    @classmethod
    def normalize_extensions(cls, exts: list[str]) -> list[str]:
        result: list[str] = []
        for ext in exts:
            item = ext.strip().lower()
            if not item:
                continue
            if not item.startswith("."):
                item = f".{item}"
            result.append(item)
        return result


class ScoringWeightsConfig(BaseModel):
    """Weights for each behavioral signal."""

    rapid_encryption: int = Field(default=40, ge=0, le=100)
    mass_rename: int = Field(default=30, ge=0, le=100)
    high_entropy: int = Field(default=25, ge=0, le=100)
    cpu_spike: int = Field(default=15, ge=0, le=100)
    unknown_program: int = Field(default=10, ge=0, le=100)


class SeverityBandsConfig(BaseModel):
    """Non-overlapping severity score bands."""

    normal_max: int = Field(default=40, ge=0, le=100)
    warning_max: int = Field(default=69, ge=0, le=100)
    critical_min: int = Field(default=70, ge=1, le=100)

    @model_validator(mode="after")
    def validate_bands(self) -> "SeverityBandsConfig":
        if not (self.normal_max < self.warning_max < self.critical_min):
            raise ValueError(
                "Severity bands must be strictly increasing and non-overlapping: "
                "normal_max < warning_max < critical_min"
            )
        if self.warning_max + 1 != self.critical_min:
            raise ValueError(
                "Severity bands must have no gap between warning_max and critical_min "
                "(warning_max + 1 == critical_min)"
            )
        return self


class ScoringConfig(BaseModel):
    """Threat scoring configuration."""

    weights: ScoringWeightsConfig = Field(default_factory=ScoringWeightsConfig)
    maximum_score: int = Field(default=100, ge=1, le=100)
    severity_bands: SeverityBandsConfig = Field(default_factory=SeverityBandsConfig)


class ResponseConfig(BaseModel):
    """Defensive response and simulation-mode configuration."""

    copy_evidence: bool = True
    quarantine_path: str = "data/quarantine"
    process_termination_enabled: bool = False
    process_termination_simulation_only: bool = True
    incident_cooldown_seconds: int = Field(default=30, ge=0, le=3600)

    @field_validator("quarantine_path")
    @classmethod
    def validate_quarantine_path(cls, value: str) -> str:
        if not value or not value.strip():
            raise ValueError("response.quarantine_path must not be empty")
        return value.strip()

    @model_validator(mode="after")
    def enforce_defensive_safety(self) -> "ResponseConfig":
        if self.process_termination_enabled:
            raise ValueError(
                "Actual process termination is prohibited; "
                "process_termination_enabled must remain false"
            )
        if not self.process_termination_simulation_only:
            raise ValueError(
                "process_termination_simulation_only must remain true"
            )
        return self


class LoggingConfig(BaseModel):
    """Rotating log file settings."""

    directory: str = "logs"
    rotation: str = "10 MB"
    retention: str = "7 days"
    level: str = "INFO"

    @field_validator("level")
    @classmethod
    def validate_level(cls, value: str) -> str:
        allowed = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}
        upper = value.strip().upper()
        if upper not in allowed:
            raise ValueError(f"logging.level must be one of {sorted(allowed)}")
        return upper


class RDRSConfig(BaseModel):
    """Complete validated RDRS configuration."""

    app: AppConfig = Field(default_factory=AppConfig)
    database: DatabaseConfig = Field(default_factory=DatabaseConfig)
    monitoring: MonitoringConfig = Field(default_factory=MonitoringConfig)
    entropy: EntropyConfig = Field(default_factory=EntropyConfig)
    detection: DetectionConfig = Field(default_factory=DetectionConfig)
    scoring: ScoringConfig = Field(default_factory=ScoringConfig)
    response: ResponseConfig = Field(default_factory=ResponseConfig)
    logging: LoggingConfig = Field(default_factory=LoggingConfig)

    @model_validator(mode="after")
    def validate_path_separation(self) -> "RDRSConfig":
        quarantine_resolved = Path(self.response.quarantine_path).resolve()
        for raw_watch in self.monitoring.watch_paths:
            watch_resolved = Path(raw_watch).resolve()
            if quarantine_resolved == watch_resolved or watch_resolved in quarantine_resolved.parents:
                raise ValueError(
                    "response.quarantine_path must not be inside or equal to a watched path"
                )
        return self

    def resolve_watch_paths(self, base_dir: Path | None = None) -> list[Path]:
        """Return resolved Path objects for configured watch paths."""
        root = base_dir or Path.cwd()
        resolved: list[Path] = []
        for raw in self.monitoring.watch_paths:
            candidate = Path(raw)
            if not candidate.is_absolute():
                candidate = root / candidate
            resolved.append(candidate.resolve())
        return resolved

    def resolve_quarantine_path(self, base_dir: Path | None = None) -> Path:
        """Return the resolved quarantine directory path."""
        root = base_dir or Path.cwd()
        candidate = Path(self.response.quarantine_path)
        if not candidate.is_absolute():
            candidate = root / candidate
        return candidate.resolve()


def load_config(config_path: str | Path = "config.yaml") -> RDRSConfig:
    """Load and validate RDRS configuration from a YAML file.

    Raises:
        ConfigurationError: If the file cannot be read, parsed, or validated.
    """
    path = Path(config_path)
    if not path.exists():
        raise ConfigurationError(f"Configuration file not found: {path}")

    try:
        raw_text = path.read_text(encoding="utf-8")
        data: Any = yaml.safe_load(raw_text)
    except (OSError, yaml.YAMLError) as exc:
        raise ConfigurationError(f"Failed to parse YAML config '{path}': {exc}") from exc

    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise ConfigurationError(
            f"Configuration root in '{path}' must be a YAML mapping"
        )

    try:
        return RDRSConfig.model_validate(data)
    except ValidationError as exc:
        raise ConfigurationError(f"Invalid configuration in '{path}': {exc}") from exc
