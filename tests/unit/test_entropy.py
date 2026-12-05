"""Unit tests for Shannon entropy calculation and bounded file sampling."""

import os
from pathlib import Path

import pytest

from app.core.entropy import calculate_shannon_entropy, sample_file_entropy


def test_entropy_empty_bytes() -> None:
    assert calculate_shannon_entropy(b"") == 0.0


def test_entropy_repeated_single_byte() -> None:
    assert calculate_shannon_entropy(b"A" * 4096) == 0.0


def test_entropy_plain_text_is_low() -> None:
    text = (
        "Quarterly financial report summary for internal review. "
        "All numbers are verified and ready for archiving.\n"
    ) * 50
    entropy = calculate_shannon_entropy(text.encode("utf-8"))
    assert 0.0 < entropy < 5.0


def test_entropy_random_bytes_near_eight() -> None:
    random_data = os.urandom(65536)
    entropy = calculate_shannon_entropy(random_data)
    assert 7.9 <= entropy <= 8.0


def test_sample_file_entropy_bounds_to_64kb(tmp_path: Path) -> None:
    # First 64 KB are uniform zeros (entropy 0.0); tail is random high-entropy bytes
    target = tmp_path / "bounded.bin"
    target.write_bytes((b"\x00" * 65536) + os.urandom(65536))
    entropy, err = sample_file_entropy(target, max_bytes=65536)
    assert err is None
    assert entropy == 0.0


def test_sample_file_entropy_empty_vs_missing(tmp_path: Path) -> None:
    empty_file = tmp_path / "empty.txt"
    empty_file.write_bytes(b"")
    entropy, err = sample_file_entropy(empty_file)
    assert err is None
    assert entropy == 0.0

    missing_entropy, missing_err = sample_file_entropy(tmp_path / "missing.txt")
    assert missing_entropy is None
    assert missing_err == "file_not_found"


def test_sample_file_entropy_directory_and_invalid_max_bytes(tmp_path: Path) -> None:
    entropy, err = sample_file_entropy(tmp_path)
    assert entropy is None
    assert err == "is_directory"

    with pytest.raises(ValueError, match="positive"):
        sample_file_entropy(tmp_path / "any.txt", max_bytes=0)
