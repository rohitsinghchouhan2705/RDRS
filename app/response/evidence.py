"""Copy-only evidence preservation handler for simulation mode."""

from __future__ import annotations

import hashlib
import shutil
from datetime import datetime
from pathlib import Path

from app.core.config import RDRSConfig
from app.core.logging_config import audit_logger, error_logger
from app.core.schemas import EvidenceCopyResult, utc_now


class EvidenceHandler:
    """Safely copies available affected files into quarantine without altering originals."""

    def __init__(self, config: RDRSConfig, base_dir: Path | None = None) -> None:
        self.config = config
        self.base_dir = base_dir or Path.cwd()

    def quarantine_root(self) -> Path:
        root = self.config.resolve_quarantine_path(self.base_dir)
        root.mkdir(parents=True, exist_ok=True)
        return root

    def preserve_files(
        self,
        file_paths: list[str],
        *,
        bundle_name: str | None = None,
        timestamp: datetime | None = None,
    ) -> tuple[Path, list[EvidenceCopyResult]]:
        """Copy readable files to a dedicated quarantine directory.

        Original files are strictly read-only inputs and are never modified or deleted.
        """
        q_root = self.quarantine_root()
        stamp = (timestamp or utc_now()).strftime("%Y%m%dT%H%M%SZ")
        safe_bundle = self._sanitize_name(bundle_name or f"evidence_{stamp}")
        dest_dir = (q_root / safe_bundle).resolve()

        # Guarantee destination stays strictly inside quarantine root
        if q_root not in dest_dir.parents and dest_dir != q_root:
            raise ValueError("Evidence destination escaped quarantine directory")

        dest_dir.mkdir(parents=True, exist_ok=True)
        results: list[EvidenceCopyResult] = []
        used_names: dict[str, int] = {}

        for raw_path in file_paths:
            src = Path(raw_path)
            if not src.exists():
                result = EvidenceCopyResult(
                    source_path=str(src),
                    destination_path=None,
                    status="unavailable_missing",
                    detail="Original file no longer exists (e.g. deleted or renamed)",
                )
                results.append(result)
                audit_logger.info(
                    f"evidence_copy status=unavailable_missing src={src}"
                )
                continue

            if src.is_dir():
                continue

            base_name = self._sanitize_name(src.name) or "unnamed_evidence"
            count = used_names.get(base_name, 0)
            used_names[base_name] = count + 1
            dest_name = base_name if count == 0 else f"{count}_{base_name}"
            dest_path = (dest_dir / dest_name).resolve()

            if dest_dir not in dest_path.parents:
                raise ValueError("Evidence file path escaped incident bundle directory")

            try:
                shutil.copy2(src, dest_path)
                sha256_hex = self._compute_sha256(dest_path)
                size = dest_path.stat().st_size
                result = EvidenceCopyResult(
                    source_path=str(src),
                    destination_path=str(dest_path),
                    status="copied",
                    sha256=sha256_hex,
                    file_size=size,
                    detail="Copied to quarantine in simulation mode; original untouched",
                )
                audit_logger.info(
                    f"evidence_copy status=copied src={src} dst={dest_path} "
                    f"size={size} sha256={sha256_hex}"
                )
            except PermissionError as exc:
                error_logger.error(f"Permission denied copying evidence '{src}': {exc}")
                result = EvidenceCopyResult(
                    source_path=str(src),
                    destination_path=None,
                    status="unavailable_locked",
                    detail=f"Permission denied: {exc}",
                )
                audit_logger.warning(
                    f"evidence_copy status=unavailable_locked src={src}"
                )
            except OSError as exc:
                error_logger.error(f"OS error copying evidence '{src}': {exc}")
                result = EvidenceCopyResult(
                    source_path=str(src),
                    destination_path=None,
                    status="copy_failed",
                    detail=str(exc),
                )
                audit_logger.warning(
                    f"evidence_copy status=copy_failed src={src} err={exc}"
                )

            results.append(result)

        return dest_dir, results

    @staticmethod
    def _compute_sha256(path: Path) -> str:
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(65536), b""):
                digest.update(chunk)
        return digest.hexdigest()

    @staticmethod
    def _sanitize_name(name: str) -> str:
        return "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in name)
