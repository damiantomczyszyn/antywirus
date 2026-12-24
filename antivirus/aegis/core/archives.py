"""Bounded, in-memory access to what is inside an archive.

Supported: zip (also appended to another file, as in self-extracting
installers), tar, and gzip / bzip2 / xz with either a tar or a single file
inside.  Nothing is ever written to disk, so member names cannot be used for
path traversal - they are only ever shown to the user.

Two rules shape this module:

* **An archive is hostile input.**  Every byte produced and every member
  visited is paid for from an :class:`ArchiveBudget`, including the bytes that
  are only skipped over, so a decompression bomb runs out of budget instead of
  taking the machine down.
* **Never pretend to have looked.**  Whatever could not be examined leaves a
  note in the budget.  The scanner passes those on, because "part of this was
  not checked" and "clean" are different answers.
"""

from __future__ import annotations

import bz2
import gzip
import io
import lzma
import struct
import tarfile
import zipfile
import zlib
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO, BinaryIO

__all__ = [
    "ArchiveBudget",
    "archive_kind",
    "iter_members",
    "zip_directory",
    "NOTE_BROKEN",
    "NOTE_DEPTH",
    "NOTE_ENCRYPTED",
    "NOTE_INTERRUPTED",
    "NOTE_MEMBERS",
    "NOTE_SIZE",
    "NOTE_UNSUPPORTED",
]

# Reasons a verdict is incomplete.  Shown verbatim in the GUI and the CLI.
NOTE_MEMBERS = "archiwum ma więcej plików, niż wynosi limit"
NOTE_SIZE = "zawartość archiwum przekracza limit rozmiaru po rozpakowaniu"
NOTE_DEPTH = "archiwa zagnieżdżone głębiej, niż wynosi limit"
NOTE_ENCRYPTED = "archiwum zawiera pliki chronione hasłem"
NOTE_BROKEN = "część archiwum jest uszkodzona"
NOTE_UNSUPPORTED = "archiwum używa nieobsługiwanej metody kompresji"
NOTE_INTERRUPTED = "skanowanie przerwane"

#: A zip's directory is parsed into Python objects before a single member can
#: be looked at, costing far more memory than its size on disk.  8 MiB is room
#: for roughly 80 000 ordinary files.
MAX_ZIP_DIRECTORY = 8 << 20

_READ_CHUNK = 1 << 20
_ZIP_MAGIC = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")
_BZ2_BLOCK = b"\x31\x41\x59\x26\x53\x59"

#: What the standard library raises on damaged input.
_BROKEN = (
    zipfile.BadZipFile, tarfile.TarError, zlib.error, lzma.LZMAError, EOFError,
    OSError, ValueError, struct.error, OverflowError, KeyError, IndexError,
)


class _BudgetExceeded(Exception):
    """A decompressed stream went past what the budget allows."""


@dataclass(slots=True)
class ArchiveBudget:
    """Shared ceiling for one file and everything nested inside it."""

    members_left: int
    bytes_left: int
    notes: set[str] = field(default_factory=set)

    def take_member(self) -> bool:
        """Pay for looking at one more member; False when out of budget."""
        if self.members_left <= 0:
            self.notes.add(NOTE_MEMBERS)
            return False
        if self.bytes_left <= 0:
            self.notes.add(NOTE_SIZE)
            return False
        self.members_left -= 1
        return True


class _CappedReader(io.RawIOBase):
    """Decompressed view of a stream that charges every byte to a budget."""

    def __init__(self, raw: IO[bytes], budget: ArchiveBudget) -> None:
        super().__init__()
        self._raw = raw
        self._budget = budget

    def readable(self) -> bool:
        return True

    def readinto(self, buffer) -> int:  # type: ignore[override]
        if self._budget.bytes_left <= 0:
            raise _BudgetExceeded
        chunk = self._raw.read(min(len(buffer), self._budget.bytes_left))
        self._budget.bytes_left -= len(chunk)
        buffer[: len(chunk)] = chunk
        return len(chunk)


def _open(source: bytes | Path) -> BinaryIO:
    return io.BytesIO(source) if isinstance(source, bytes) else open(source, "rb")


def archive_kind(source: bytes | Path) -> str | None:
    """``"zip"``, ``"tar"``, ``"gzip"``, ``"bzip2"``, ``"xz"`` or ``None``."""
    try:
        with _open(source) as fh:
            head = fh.read(512)
            if head[:4] in _ZIP_MAGIC:
                return "zip"
            if head[257:262] == b"ustar":
                return "tar"
            if head[:3] == b"\x1f\x8b\x08":
                return "gzip"
            if head[:3] == b"BZh" and head[4:10] == _BZ2_BLOCK:
                return "bzip2"
            if head[:6] == b"\xfd7zXZ\x00":
                return "xz"
            # A zip is read from its end, so one glued to a program or a
            # picture opens normally in every archiver.
            return "zip" if _ends_with_zip(fh) else None
    except _BROKEN:
        return None


def _zip_directory(fh: BinaryIO) -> tuple[int, int] | None:
    """``(offset, size)`` of the central directory, as the end record claims."""
    fh.seek(0, io.SEEK_END)
    start = max(0, fh.tell() - (1 << 16) - 100)
    fh.seek(start)
    tail = fh.read()
    end = tail.rfind(b"PK\x05\x06")
    if end < 0 or len(tail) - end < 22:
        return None
    (size,) = struct.unpack_from("<I", tail, end + 12)
    if size == 0xFFFFFFFF:
        # "See the zip64 record", which sits right before its 20-byte locator.
        record = end - 20 - 56
        if record >= 0 and tail[record : record + 4] == b"PK\x06\x06":
            (size,) = struct.unpack_from("<Q", tail, record + 40)
            end = record
    return start + end - size, size


def _ends_with_zip(fh: BinaryIO) -> bool:
    """Is a complete zip glued to the end of this file?

    Finding the end record is not enough: every program that can read zips
    contains those four bytes as a constant.
    """
    found = _zip_directory(fh)
    if found is None or found[0] < 0:
        return False
    fh.seek(found[0])
    return fh.read(4) == b"PK\x01\x02"


def open_zip(fh: BinaryIO) -> zipfile.ZipFile:
    """Open a zip, refusing one whose directory would exhaust memory.

    Raises :class:`zipfile.BadZipFile` for a damaged file and
    :class:`_BudgetExceeded` for an oversized directory.
    """
    found = _zip_directory(fh)
    if found is not None and found[1] > MAX_ZIP_DIRECTORY:
        raise _BudgetExceeded
    fh.seek(0)
    return zipfile.ZipFile(fh)


def zip_directory(source: bytes | Path) -> list[zipfile.ZipInfo]:
    """The member list of a zip; empty when it cannot or should not be read."""
    try:
        with _open(source) as fh, open_zip(fh) as archive:
            return archive.infolist()
    except (*_BROKEN, _BudgetExceeded):
        return []


def iter_members(
    source: bytes | Path,
    budget: ArchiveBudget,
    *,
    member_cap: int,
    name: str = "",
    cancelled: Callable[[], bool] = lambda: False,
) -> Iterator[tuple[str, bytes]]:
    """Yield ``(member name, content)`` for one level of an archive.

    *member_cap* bounds a single member; anything longer is cut there and noted.
    *name* is the container's own name, used to label the single file inside a
    bare ``.gz``.  Never raises on hostile input.
    """
    kind = archive_kind(source)
    if kind is None:
        return
    try:
        with _open(source) as fh:
            if kind == "zip":
                yield from _zip_members(fh, budget, member_cap, cancelled)
            elif kind == "tar":
                yield from _tar_members(fh, "r:", budget, member_cap, cancelled, charge=True)
            else:
                yield from _compressed_members(fh, kind, budget, member_cap, name, cancelled)
    except _BudgetExceeded:
        budget.notes.add(NOTE_SIZE)
    except _BROKEN:
        budget.notes.add(NOTE_BROKEN)


def _stopped(budget: ArchiveBudget, cancelled: Callable[[], bool]) -> bool:
    if cancelled():
        budget.notes.add(NOTE_INTERRUPTED)
        return True
    return False


def _read_member(handle: IO[bytes], budget: ArchiveBudget, cap: int, charge: bool) -> bytes:
    """Up to *cap* bytes, keeping what was readable when the rest is damaged.

    A corrupted tail must not hide the head: extractors that ignore errors
    would still put the readable part on the user's disk.
    """
    limit = min(cap, budget.bytes_left) if charge else cap
    parts: list[bytes] = []
    total = 0
    try:
        while total <= limit:
            block = handle.read(min(_READ_CHUNK, limit + 1 - total))
            if not block:
                break
            parts.append(block)
            total += len(block)
    except _BudgetExceeded:
        budget.notes.add(NOTE_SIZE)
    except _BROKEN:
        budget.notes.add(NOTE_BROKEN)
    payload = b"".join(parts)
    if len(payload) > limit:
        budget.notes.add(NOTE_SIZE)
        payload = payload[:limit]
    if charge:
        budget.bytes_left -= len(payload)
    return payload


def _zip_members(
    fh: BinaryIO, budget: ArchiveBudget, cap: int, cancelled: Callable[[], bool]
) -> Iterator[tuple[str, bytes]]:
    with open_zip(fh) as archive:
        for info in archive.infolist():
            if _stopped(budget, cancelled):
                return
            if info.is_dir():
                continue
            if not budget.take_member():
                return
            if info.flag_bits & 0x1:
                budget.notes.add(NOTE_ENCRYPTED)
                continue
            try:
                member = archive.open(info)
            except NotImplementedError:
                budget.notes.add(NOTE_UNSUPPORTED)
                continue
            except (*_BROKEN, RuntimeError):
                budget.notes.add(NOTE_BROKEN)
                continue
            with member:
                # Python drops a member's last block when the checksum is
                # wrong, while common extractors only warn and write the file.
                # Trusting the checksum would let one flipped byte hide a threat.
                if hasattr(member, "_expected_crc"):
                    member._expected_crc = None
                yield info.filename, _read_member(member, budget, cap, charge=True)


def _tar_members(
    fh: IO[bytes],
    mode: str,
    budget: ArchiveBudget,
    cap: int,
    cancelled: Callable[[], bool],
    *,
    charge: bool,
) -> Iterator[tuple[str, bytes]]:
    with tarfile.open(fileobj=fh, mode=mode) as archive:  # type: ignore[call-overload]
        while not _stopped(budget, cancelled):
            info = archive.next()
            # tarfile remembers every header it has seen; a stream of millions
            # of empty entries would otherwise only grow.
            archive.members = []
            if info is None:
                return
            # Links, devices and directories cost a header each, so they count.
            if not budget.take_member():
                return
            if not info.isreg():
                continue
            handle = archive.extractfile(info)
            if handle is not None:
                yield info.name, _read_member(handle, budget, cap, charge)


_SUFFIXES = {"gzip": (".gz", ".tgz"), "bzip2": (".bz2", ".tbz2"), "xz": (".xz", ".txz")}


def _compressed_members(
    fh: BinaryIO,
    kind: str,
    budget: ArchiveBudget,
    cap: int,
    name: str,
    cancelled: Callable[[], bool],
) -> Iterator[tuple[str, bytes]]:
    if kind == "gzip":
        raw: IO[bytes] = gzip.GzipFile(fileobj=fh)
    elif kind == "bzip2":
        raw = bz2.BZ2File(fh)
    else:
        raw = lzma.LZMAFile(fh)
    with raw:
        stream = io.BufferedReader(_CappedReader(raw, budget), buffer_size=1 << 16)
        if stream.peek(512)[257:262] == b"ustar":
            # The reader above already charges every decompressed byte, headers
            # and skipped members included.
            yield from _tar_members(stream, "r|", budget, cap, cancelled, charge=False)
            return
        if _stopped(budget, cancelled) or not budget.take_member():
            return
        base = name.rsplit("/", 1)[-1]
        for suffix in _SUFFIXES[kind]:
            if base.lower().endswith(suffix):
                base = base[: -len(suffix)]
                break
        yield base or "zawartość", _read_member(stream, budget, cap, charge=False)
