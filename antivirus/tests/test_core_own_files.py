"""Aegis is full of what it looks for: its own files must neither be found nor taken away."""

from __future__ import annotations

import io
import marshal
import zipfile
from pathlib import Path

import pytest

import aegis
from aegis.core.scanner import Scanner
from aegis.core.signatures import SignatureDB
from aegis.intel.baseline import ensure_baseline
from aegis.models import DetectionLayer

PACKAGE = Path(aegis.__file__).resolve().parent
PROJECT = PACKAGE.parent


@pytest.fixture()
def scanner(config) -> Scanner:
    config.use_scan_cache = False
    with SignatureDB(None) as db:
        ensure_baseline(db)
        yield Scanner(db, config)


def test_a_copy_of_the_used_program_can_be_packed(scanner: Scanner) -> None:
    """Python joins "a" + "b" while it compiles.  So the test string was split in the source
    and whole in what lies next to it - and a backup of the project went to quarantine."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for source in sorted([*PACKAGE.rglob("*.py"), *PROJECT.glob("tests/*.py"), *PROJECT.glob("*.py")]):
            name = source.relative_to(PROJECT)
            archive.write(source, name)
            code = compile(source.read_bytes(), str(name), "exec", dont_inherit=True)
            archive.writestr(f"{name.parent}/__pycache__/{name.stem}.pyc", marshal.dumps(code))
    verdict = scanner.scan_bytes(buffer.getvalue(), "projekt.zip")
    assert [d.detail for d in verdict.detections if d.layer is not DetectionLayer.HEURISTIC] == []
    assert verdict.incomplete is None
