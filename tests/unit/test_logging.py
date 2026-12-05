"""Unit tests for Loguru category logging setup."""

from pathlib import Path

import pytest

from app.core.config import LoggingConfig
from app.core.logging_config import (
    LOG_CATEGORIES,
    configure_logging,
    get_category_logger,
    shutdown_logging,
)


def test_configure_logging_creates_all_category_files(tmp_path: Path) -> None:
    cfg = LoggingConfig(directory=str(tmp_path), rotation="1 MB", retention="1 day", level="INFO")
    try:
        configure_logging(cfg, enable_console=False)
        for category in LOG_CATEGORIES:
            cat_logger = get_category_logger(category)
            if category == "errors":
                cat_logger.error(f"test message for {category}")
            else:
                cat_logger.info(f"test message for {category}")

        for category in LOG_CATEGORIES:
            log_file = tmp_path / f"{category}.log"
            assert log_file.exists(), f"Missing {log_file}"
            content = log_file.read_text(encoding="utf-8")
            assert f"test message for {category}" in content
    finally:
        shutdown_logging()


def test_unknown_log_category_raises() -> None:
    with pytest.raises(ValueError, match="Unknown log category"):
        get_category_logger("unknown")
