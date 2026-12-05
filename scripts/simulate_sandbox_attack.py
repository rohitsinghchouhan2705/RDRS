"""Safe sandbox-only test generator for RDRS demonstrations and false-positive testing.

PROHIBITED BY POLICY: Never run against personal, system, or production directories.
This script only generates benign throwaway files inside the approved sandbox directory.
"""

from __future__ import annotations

import argparse
import os
import sys
import time
import zipfile
from pathlib import Path


def _validate_sandbox_path(raw_path: str) -> Path:
    resolved = Path(raw_path).resolve()
    parts = [p.lower() for p in resolved.parts]
    if "sandbox" not in parts:
        raise ValueError(
            f"Safety block: target '{resolved}' must be inside a 'sandbox' directory."
        )
    resolved.mkdir(parents=True, exist_ok=True)
    return resolved


def run_attack_simulation(sandbox: Path, file_count: int = 35, delay: float = 0.02) -> None:
    """Create benign text files, overwrite with random bytes, and rename to .locked."""
    print(f"[SIMULATOR] Running safe ransomware-like burst in {sandbox} ({file_count} files)")
    created: list[Path] = []
    for idx in range(file_count):
        target = sandbox / f"sim_doc_{idx:03d}.txt"
        target.write_text(
            f"Benign sandbox document #{idx} created for defensive RDRS testing.\n" * 10,
            encoding="utf-8",
        )
        created.append(target)

    time.sleep(0.2)

    for idx, target in enumerate(created):
        target.write_bytes(os.urandom(8192))
        locked = sandbox / f"sim_doc_{idx:03d}.txt.locked"
        if locked.exists():
            locked.unlink()
        target.rename(locked)
        if delay > 0:
            time.sleep(delay)

    print(
        f"[SIMULATOR] Completed: wrote {file_count} high-entropy .locked files inside {sandbox}."
    )


def run_normal_activity(sandbox: Path, file_count: int = 4) -> None:
    """Create a small number of normal low-entropy text files."""
    print(f"[SIMULATOR] Running normal low-volume activity in {sandbox}")
    for idx in range(file_count):
        target = sandbox / f"notes_{idx:02d}.txt"
        target.write_text(
            f"Meeting notes #{idx}: regular low-entropy text editing.\n" * 12,
            encoding="utf-8",
        )
        time.sleep(0.15)
    print(f"[SIMULATOR] Created {file_count} normal text files.")


def run_false_positive_backup_archive(sandbox: Path, archive_count: int = 3) -> None:
    """Simulate compressed archive creation (high entropy, no mass .locked renames)."""
    print(f"[SIMULATOR] Running compressed backup false-positive scenario in {sandbox}")
    for idx in range(archive_count):
        zip_path = sandbox / f"backup_bundle_{idx:02d}.zip"
        with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for item in range(5):
                zf.writestr(
                    f"log_{item}.txt",
                    os.urandom(4096).hex(),
                )
        time.sleep(0.1)
    print(f"[SIMULATOR] Created {archive_count} compressed .zip archives.")


def cleanup_sandbox(sandbox: Path) -> None:
    """Remove only files inside the sandbox directory (preserving .gitkeep)."""
    removed = 0
    for item in sandbox.iterdir():
        if item.name == ".gitkeep":
            continue
        if item.is_file():
            item.unlink()
            removed += 1
    print(f"[SIMULATOR] Removed {removed} throwaway file(s) from {sandbox}.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Safe sandbox-only activity generator for RDRS"
    )
    parser.add_argument(
        "--mode",
        choices=["attack", "normal", "backup-fp", "cleanup"],
        default="attack",
        help="Simulation scenario to execute inside data/sandbox",
    )
    parser.add_argument(
        "--sandbox-dir",
        default="data/sandbox",
        help="Sandbox directory path (must contain 'sandbox' in path)",
    )
    parser.add_argument("--count", type=int, default=35, help="File count for attack mode")
    args = parser.parse_args(argv)

    try:
        sandbox = _validate_sandbox_path(args.sandbox_dir)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    if args.mode == "attack":
        run_attack_simulation(sandbox, file_count=args.count)
    elif args.mode == "normal":
        run_normal_activity(sandbox)
    elif args.mode == "backup-fp":
        run_false_positive_backup_archive(sandbox)
    elif args.mode == "cleanup":
        cleanup_sandbox(sandbox)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
