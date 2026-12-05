"""Bounded Shannon entropy calculation for file-content analysis."""

from __future__ import annotations

import math
from collections import Counter
from pathlib import Path

DEFAULT_SAMPLE_BYTES = 65536


def calculate_shannon_entropy(data: bytes) -> float:
    """Calculate Shannon entropy H = -sum(p_i * log2(p_i)) over byte frequencies.

    Args:
        data: Raw bytes sample.

    Returns:
        Entropy value in [0.0, 8.0]. Empty or uniform byte sequences return 0.0.
    """
    length = len(data)
    if length == 0:
        return 0.0

    counts = Counter(data)
    if len(counts) <= 1:
        return 0.0

    entropy = 0.0
    for count in counts.values():
        probability = count / length
        entropy -= probability * math.log2(probability)

    # Guard against tiny floating-point overshoot beyond [0.0, 8.0]
    return round(min(max(entropy, 0.0), 8.0), 6)


def sample_file_entropy(
    file_path: str | Path,
    max_bytes: int = DEFAULT_SAMPLE_BYTES,
) -> tuple[float | None, str | None]:
    """Read at most `max_bytes` from `file_path` and compute its Shannon entropy.

    Distinguishes unreadable/missing files (returns `(None, reason)`) from valid
    zero-byte files (returns `(0.0, None)`).
    """
    if max_bytes <= 0:
        raise ValueError("max_bytes must be positive")

    path = Path(file_path)
    try:
        if path.is_dir():
            return None, "is_directory"
        with path.open("rb") as handle:
            sample = handle.read(max_bytes)
        return calculate_shannon_entropy(sample), None
    except FileNotFoundError:
        return None, "file_not_found"
    except PermissionError:
        return None, "permission_denied"
    except IsADirectoryError:
        return None, "is_directory"
    except OSError as exc:
        return None, f"os_error: {exc.strerror or exc}"
