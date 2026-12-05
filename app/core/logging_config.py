"""Structured rotating logging setup using Loguru for RDRS."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

from loguru import logger

from app.core.config import LoggingConfig

LOG_CATEGORIES = ("system", "events", "alerts", "errors", "audit")

_LOG_FORMAT = (
    "{time:YYYY-MM-DD HH:mm:ss.SSS} | {level: <8} | "
    "{extra[category]: <7} | {name}:{function}:{line} | {message}"
)

_configured_sink_ids: list[int] = []


def _category_filter(category: str):
    def _filter(record: dict[str, Any]) -> bool:
        return record["extra"].get("category") == category

    return _filter


def shutdown_logging() -> None:
    """Remove configured Loguru sinks and release file handles."""
    global _configured_sink_ids
    for sink_id in _configured_sink_ids:
        try:
            logger.remove(sink_id)
        except ValueError:
            pass
    _configured_sink_ids = []


def configure_logging(
    logging_config: LoggingConfig | None = None,
    *,
    enable_console: bool = True,
) -> Path:
    """Configure the five rotating category log files and optional console output.

    Categories:
        - system: startup, shutdown, config load, lifecycle
        - events: normalized file events
        - alerts: alert creation, score, severity
        - errors: exceptions, access denied, failed IO
        - audit: incidents, evidence copy, settings changes, simulated responses
    """
    cfg = logging_config or LoggingConfig()
    log_dir = Path(cfg.directory)
    log_dir.mkdir(parents=True, exist_ok=True)

    shutdown_logging()
    logger.remove()
    logger.configure(extra={"category": "system"})

    if enable_console:
        console_id = logger.add(
            sys.stderr,
            level=cfg.level,
            format=_LOG_FORMAT,
            colorize=False,
        )
        _configured_sink_ids.append(console_id)

    for category in LOG_CATEGORIES:
        file_level = "ERROR" if category == "errors" else cfg.level
        sink_id = logger.add(
            str(log_dir / f"{category}.log"),
            level=file_level,
            rotation=cfg.rotation,
            retention=cfg.retention,
            encoding="utf-8",
            format=_LOG_FORMAT,
            filter=_category_filter(category),
            enqueue=False,
        )
        _configured_sink_ids.append(sink_id)

    return log_dir.resolve()


def get_category_logger(category: str):
    """Return a Loguru logger bound to one of the five RDRS log categories."""
    if category not in LOG_CATEGORIES:
        raise ValueError(
            f"Unknown log category '{category}'. Expected one of {LOG_CATEGORIES}."
        )
    return logger.bind(category=category)


system_logger = get_category_logger("system")
event_logger = get_category_logger("events")
alert_logger = get_category_logger("alerts")
error_logger = get_category_logger("errors")
audit_logger = get_category_logger("audit")
