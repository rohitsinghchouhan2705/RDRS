"""Unit tests for copy-only EvidenceHandler."""

from pathlib import Path

from app.core.config import RDRSConfig
from app.response.evidence import EvidenceHandler


def test_evidence_handler_copies_without_modifying_originals(tmp_path: Path) -> None:
    sandbox = tmp_path / "sandbox"
    quarantine = tmp_path / "quarantine"
    sandbox.mkdir()

    cfg = RDRSConfig.model_validate(
        {
            "monitoring": {"watch_paths": [str(sandbox)]},
            "response": {"quarantine_path": str(quarantine)},
            "logging": {"directory": str(tmp_path / "logs")},
        }
    )

    f1 = sandbox / "report.docx.locked"
    f1.write_bytes(b"ENCRYPTED_SIM_BYTES_12345")
    missing = sandbox / "deleted.txt"

    handler = EvidenceHandler(cfg)
    dest_dir, manifest = handler.preserve_files(
        [str(f1), str(missing)], bundle_name="incident_test"
    )

    assert dest_dir.exists()
    assert len(manifest) == 2

    copied = manifest[0]
    assert copied.status == "copied"
    assert copied.destination_path is not None
    copied_path = Path(copied.destination_path)
    assert copied_path.exists()
    assert copied_path.read_bytes() == b"ENCRYPTED_SIM_BYTES_12345"
    assert copied.sha256 is not None

    # Original file remains untouched
    assert f1.exists()
    assert f1.read_bytes() == b"ENCRYPTED_SIM_BYTES_12345"

    # Missing file recorded cleanly without crashing
    assert manifest[1].status == "unavailable_missing"
    assert manifest[1].destination_path is None
