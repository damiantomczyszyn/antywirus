"""Aegis is full of what it looks for: its own files must neither be found nor taken away."""

from __future__ import annotations

import hashlib
import io
import marshal
import zipfile
from pathlib import Path

import pytest

import aegis
from aegis.core.quarantine import Quarantine, delete_file
from aegis.core.scanner import Scanner
from aegis.core.signatures import SignatureDB
from aegis.intel.baseline import ensure_baseline
from aegis.models import DetectionLayer, Indicator, IndicatorKind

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


def test_the_running_program_is_no_threat(scanner: Scanner) -> None:
    """Its lists of suspicious words made it suspicious, and "Kwarantanna" was offered."""
    result = scanner.scan_paths([PACKAGE])
    assert result.stats.files_scanned > 20
    assert [verdict.path for verdict in result.threats] == []


def test_a_signature_counts_in_our_own_files_as_well(scanner: Scanner) -> None:
    """Somebody may have changed them."""
    ours = PACKAGE / "core" / "heuristics.py"
    sha256 = hashlib.sha256(ours.read_bytes()).hexdigest()
    scanner.db.add(Indicator(kind=IndicatorKind.SHA256, value=sha256, name="Podmieniony"))
    assert scanner.scan_file(ours).threat_name == "Podmieniony"


@pytest.fixture()
def program(tmp_path, monkeypatch) -> Path:
    """Stands in for the package: a test that fails must not take the real one apart."""
    folder = tmp_path / "aegis"
    (folder / "core").mkdir(parents=True)
    (folder / "core" / "scanner.py").write_text("import os")
    monkeypatch.setattr("aegis.config.PROGRAM_DIR", folder, raising=False)
    return folder


@pytest.mark.parametrize("way", ["wprost", "przez dowiązanie"])
def test_the_running_program_is_not_taken_apart(config, tmp_path, program, way) -> None:
    """Without heuristics.py there was no scanner, no protection and no quarantine any more -
    so it could not even be brought back."""
    ours = known_as = program / "core" / "scanner.py"
    if way != "wprost":
        known_as = tmp_path / "skrot"
        known_as.symlink_to(ours)
    result = Quarantine(config).quarantine(known_as)
    assert result.ok is False and "Aegis" in result.detail
    assert "Aegis" in (delete_file(known_as) or "")
    assert ours.read_text() == "import os"


def test_what_lies_next_to_the_program_is_not_part_of_it(config, tmp_path, program) -> None:
    for name in ("aegis-notatki.py", "aegis.py"):
        (tmp_path / name).write_text("import os")
    assert Quarantine(config).quarantine(tmp_path / "aegis-notatki.py").ok
    assert delete_file(tmp_path / "aegis.py") is None
