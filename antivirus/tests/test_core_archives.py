"""Tests for aegis.core.archives, mostly through the scanner that uses it."""

from __future__ import annotations

import bz2
import gzip
import io
import lzma
import os
import struct
import tarfile
import time
import zipfile
import zlib

import pytest

from aegis.core import archives
from aegis.core.scanner import Scanner
from aegis.core.signatures import SignatureDB
from aegis.models import Indicator, IndicatorKind, Severity


@pytest.fixture()
def scanner(config, eicar_bytes) -> Scanner:
    config.use_scan_cache = False
    db = SignatureDB(None)
    db.add(Indicator(IndicatorKind.PATTERN, eicar_bytes.hex(), "Eicar"))
    return Scanner(db, config)


def make_tar(items: dict[str, bytes], mode: str = "w") -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode=mode) as tar:
        for name, content in items.items():
            info = tarfile.TarInfo(name)
            info.size = len(content)
            tar.addfile(info, io.BytesIO(content))
    return buffer.getvalue()


def make_zip(items: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in items.items():
            archive.writestr(name, content)
    return buffer.getvalue()


@pytest.mark.parametrize("mode", ["w", "w:gz", "w:bz2", "w:xz"])
def test_threat_inside_tar(scanner, eicar_bytes, mode) -> None:
    """The settings promise zip *and* tar; backups on Linux are mostly tar.gz."""
    verdict = scanner.scan_bytes(make_tar({"a.txt": b"nic", "x/e.com": eicar_bytes}, mode), "b.tar")
    assert verdict.severity is Severity.CRITICAL or verdict.score > 70
    assert any("x/e.com" in d.detail for d in verdict.detections)
    assert verdict.incomplete is None


@pytest.mark.parametrize("pack, suffix", [(gzip.compress, "gz"), (bz2.compress, "bz2"), (lzma.compress, "xz")])
def test_threat_inside_a_single_compressed_file(scanner, eicar_bytes, pack, suffix) -> None:
    verdict = scanner.scan_bytes(pack(eicar_bytes), f"faktura.pdf.exe.{suffix}")
    assert verdict.is_threat
    # The inner name is known, so the name-based rules work on it as well.
    assert any(d.rule == "double_extension" for d in verdict.detections)


def test_mixed_nesting(scanner, eicar_bytes) -> None:
    inner = make_tar({"e.com": eicar_bytes}, "w:gz")
    verdict = scanner.scan_bytes(make_zip({"kopia.tar.gz": inner}), "a.zip")
    assert any("kopia.tar.gz!/e.com" in d.detail for d in verdict.detections)


def test_zip_glued_to_another_file(scanner, eicar_bytes) -> None:
    picture = b"\xff\xd8\xff\xe0" + os.urandom(4000)
    assert scanner.scan_bytes(picture + make_zip({"e.com": eicar_bytes}), "a.jpg").is_threat


def test_program_mentioning_zip_magic_is_not_an_archive() -> None:
    """Every program that reads zips contains the end-record signature."""
    program = b"\x7fELF" + os.urandom(3000) + b"PK\x05\x06" + os.urandom(3000)
    assert archives.archive_kind(program) is None


def test_wrong_checksum_does_not_hide_a_member(scanner, eicar_bytes) -> None:
    data = bytearray(make_zip({"e.com": eicar_bytes + b" " * 200}))
    data[data.find(b"PK\x01\x02") + 16] ^= 0xFF
    assert scanner.scan_bytes(bytes(data), "a.zip").is_threat


def test_readable_part_of_a_damaged_file_is_scanned(scanner, eicar_bytes) -> None:
    verdict = scanner.scan_bytes(gzip.compress(eicar_bytes + os.urandom(4000))[:-900], "a.gz")
    assert verdict.is_threat
    assert verdict.incomplete == archives.NOTE_BROKEN


# --------------------------------------------------------------------------
# saying what was not checked
# --------------------------------------------------------------------------
def test_password_protected_member_is_reported(scanner) -> None:
    data = bytearray(make_zip({"a.txt": b"x" * 50}))
    data[data.find(b"PK\x01\x02") + 8] |= 1
    assert scanner.scan_bytes(bytes(data), "a.zip").incomplete == archives.NOTE_ENCRYPTED


def test_reaching_a_limit_is_reported(scanner, eicar_bytes) -> None:
    data = make_zip({**{f"{n}.txt": b"a" for n in range(20)}, "z.com": eicar_bytes})
    scanner.config.archive_max_members = 10
    verdict = scanner.scan_bytes(data, "a.zip")
    assert not verdict.is_threat and verdict.incomplete == archives.NOTE_MEMBERS
    scanner.config.archive_max_members = 21
    verdict = scanner.scan_bytes(data, "a.zip")
    assert verdict.is_threat and verdict.incomplete is None


def test_too_deep_nesting_is_reported(scanner, eicar_bytes) -> None:
    data = make_zip({"e.com": eicar_bytes})
    for _ in range(scanner.config.archive_max_depth):
        data = make_zip({"n.zip": data})
    assert scanner.scan_bytes(data, "a.zip").incomplete == archives.NOTE_DEPTH


def test_ordinary_archives_are_complete_and_clean(scanner) -> None:
    for data in (make_zip({"a.txt": b"x" * 99}), make_tar({"a.txt": b"x" * 99}, "w:gz")):
        verdict = scanner.scan_bytes(data, "a")
        assert not verdict.is_threat and verdict.incomplete is None


# --------------------------------------------------------------------------
# hostile sizes
# --------------------------------------------------------------------------
def _gzip_of_zeros(megabytes: int, head: bytes = b"") -> bytes:
    packer = zlib.compressobj(9, zlib.DEFLATED, 31)
    block = b"\0" * (1 << 20)
    return (
        packer.compress(head)
        + b"".join(packer.compress(block) for _ in range(megabytes))
        + packer.flush()
    )


@pytest.mark.parametrize("kind", ["gz", "tar.gz"])
def test_decompression_bomb_is_cut_off(scanner, kind) -> None:
    scanner.config.max_file_size = 4 << 20
    scanner.config.archive_max_uncompressed = 8 << 20
    head = b""
    if kind == "tar.gz":
        info = tarfile.TarInfo("wielki.bin")
        info.size = 300 << 20
        head = info.tobuf()
    bomb = _gzip_of_zeros(300, head)
    started = time.perf_counter()
    verdict = scanner.scan_bytes(bomb, f"bomba.{kind}")
    assert time.perf_counter() - started < 5
    assert verdict.incomplete == archives.NOTE_SIZE


def test_zip_with_a_gigantic_directory_is_refused() -> None:
    """Parsing it would cost gigabytes of memory before the first member."""
    record = struct.pack("<4s42x", b"PK\x01\x02")
    directory = record * ((archives.MAX_ZIP_DIRECTORY // len(record)) + 1)
    end = struct.pack("<4sHHHHIIH", b"PK\x05\x06", 0, 0, 0xFFFF, 0xFFFF, len(directory), 0, 0)
    budget = archives.ArchiveBudget(members_left=10, bytes_left=10)
    data = directory + end
    assert archives.archive_kind(data) == "zip"
    assert list(archives.iter_members(data, budget, member_cap=10)) == []
    assert budget.notes == {archives.NOTE_SIZE}
    assert archives.zip_directory(data) == []


@pytest.mark.parametrize("data", [b"", b"PK", b"PK\x03\x04", b"\x1f\x8b\x08", b"BZh91AY&SY", b"\xfd7zXZ\x00"])
def test_fragments_never_raise(scanner, data) -> None:
    assert scanner.scan_bytes(data, "x").error is None
