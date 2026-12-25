"""Bounded, in-memory access to what is inside an archive.

Supported: zip (also appended to another file, as in self-extracting
installers), tar, and gzip / bzip2 / xz / lzma with either a tar or a single file
inside.  Nothing is ever written to disk, so member names cannot be used for
path traversal - they are only ever shown to the user.

Three rules shape this module:

* **An archive is hostile input.**  Every byte produced and every member
  visited is paid for from an :class:`ArchiveBudget`, including the bytes that
  are only skipped over, so a decompression bomb runs out of budget instead of
  taking the machine down.
* **What an archive says about itself is a claim.**  Programs differ in which one
  they believe, and changing a few bytes must not make us see less than any of
  them.  So compressed data is read to where it really ends, and where two
  headers contradict each other, both versions are looked at.  That is why the
  readers in ``zipfile`` and ``gzip`` are not used: they believe what they are told.
* **Never pretend to have looked.**  Whatever could not be examined leaves a
  note in the budget.  The scanner passes those on, because "part of this was
  not checked" and "clean" are different answers.
"""

from __future__ import annotations

import bz2
import io
import lzma
import math
import os
import re
import struct
import tarfile
import zipfile
import zlib
from collections.abc import Callable, Generator, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from functools import partial
from itertools import islice
from pathlib import Path
from typing import Any, BinaryIO, NamedTuple

__all__ = [
    "ArchiveBudget",
    "ZipEntry",
    "archive_kind",
    "iter_members",
    "note_foreign",
    "zip_directory",
    "NOTE_BROKEN",
    "NOTE_DEPTH",
    "NOTE_ENCRYPTED",
    "NOTE_INTERRUPTED",
    "NOTE_LIES",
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
NOTE_LIES = "opis archiwum nie zgadza się z jego zawartością"
NOTE_UNSUPPORTED = "archiwum używa nieobsługiwanej metody kompresji"
NOTE_INTERRUPTED = "skanowanie przerwane"


def note_foreign(kind: str) -> str:
    """The note for an archive of a kind that is not opened at all."""
    return f"archiwum w formacie {kind}, którego Aegis nie otwiera"


#: A zip's directory is parsed into Python objects before a single member can
#: be looked at, costing far more memory than its size on disk.  8 MiB is room
#: for roughly 80 000 ordinary files.
MAX_ZIP_DIRECTORY = 8 << 20

#: More of a dictionary than this can only be of use past every limit.
_MAX_DICTIONARY = 1 << 28

#: What one member of a tar may have in headers: a long name, attributes, a list of holes.
_MAX_HEADERS = 1 << 20

_BLOCK = 512                         # of a tar
_READ_CHUNK = 1 << 20
_FEED = 1 << 13                      # compressed bytes taken at a time...
_PIECE = 1 << 12                     # ...and decompressed ones: all that an error can cost

#: What a member of a zip begins with, an entry of its directory, and the record behind that.
_MEMBER, _ENTRY, _LAST = b"PK\x03\x04", b"PK\x01\x02", b"PK\x05\x06"
_SIGNATURE = re.compile(rb"PK(?:\x03\x04|\x01\x02|\x05\x06|\x06\x06)")
_ZIP_MAGIC = (_MEMBER, _LAST, b"PK\x07\x08")
_BZ2_START = (b"\x31\x41\x59\x26\x53\x59", b"\x17\x72\x45\x38\x50\x90")      # data, or none

#: Formats that are recognised, but not opened.
_FOREIGN = (
    (b"7z\xbc\xaf\x27\x1c", "7z"), (b"Rar!\x1a\x07", "RAR"), (b"\x28\xb5\x2f\xfd", "Zstandard"),
    (b"\x04\x22\x4d\x18", "LZ4"), (b"LZIP\x01", "lzip"), (b"MSCF\0\0\0\0", "CAB"),
    (b"!<arch>\ndebian-binary", "deb"), (b"\xed\xab\xee\xdb", "RPM"),
)

#: What the standard library raises on damaged input.  ``tarfile`` calls itself for a
#: header that describes the next one, and there can be thousands of those in a row.
_BROKEN = (
    zipfile.BadZipFile, tarfile.TarError, zlib.error, lzma.LZMAError, EOFError,
    OSError, ValueError, struct.error, OverflowError, KeyError, IndexError, RecursionError,
)


class _BudgetExceeded(Exception):
    """A decompressed stream went past what the budget allows."""


@dataclass(slots=True)
class ArchiveBudget:
    """Shared ceiling for one file and everything nested inside it."""

    members_left: int
    bytes_left: int
    notes: set[str] = field(default_factory=set)
    gaps_left: int = 1 << 28                 # to be searched for members nobody has mentioned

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


@contextmanager
def _noting(budget: ArchiveBudget) -> Iterator[None]:
    """Hostile input raises nothing.  Whatever it did is written down."""
    try:
        yield
    except (_BudgetExceeded, MemoryError):
        budget.notes.add(NOTE_SIZE)
    except NotImplementedError:
        budget.notes.add(NOTE_UNSUPPORTED)
    except _BROKEN:
        budget.notes.add(NOTE_BROKEN)


# --------------------------------------------------------------------------
# What is it?
# --------------------------------------------------------------------------
def _open(source: bytes | Path) -> BinaryIO:
    return io.BytesIO(source) if isinstance(source, bytes) else open(source, "rb")


def archive_kind(source: bytes | Path, name: str = "") -> str | None:
    """``"zip"``, ``"tar"``, ``"gzip"``, ``"bzip2"``, ``"xz"``, ``"lzma"``, the name of a
    format that is not opened here, or ``None``."""
    try:
        with _open(source) as fh:
            head = fh.read(_BLOCK)
            if head[:4] in _ZIP_MAGIC:
                return "zip"
            if _is_tar(head):
                return "tar"
            kind = _compressed_kind(head)
            if kind is None and _is_lzma(head):
                kind = "lzma"
            if kind is not None:
                return kind
            for magic, foreign in _FOREIGN:
                if head.startswith(magic):
                    return foreign
            # A zip is read from its end, so one glued to a program or a
            # picture opens normally in every archiver.
            if next(_directories(fh), None):
                return "zip"
            # A tar can be damaged so badly that only its name still tells.  Its
            # program passes over whatever is in front of the first good header.
            return "tar" if name.lower().endswith(".tar") else None
    except _BROKEN:
        return None


def _is_tar(block: bytes) -> bool:
    return block[257:262] == b"ustar" or _is_tar_header(block)


def _is_tar_header(block: bytes) -> bool:
    """Is the checksum right?  The oldest tar format has no other mark."""
    try:
        tarfile.TarInfo.frombuf(block, "utf-8", "surrogateescape")
    except (tarfile.HeaderError, ValueError):
        return False
    return True


def _has_tar_header(fh: BinaryIO) -> bool:
    fh.seek(0)
    return any(map(_is_tar_header, iter(partial(fh.read, _BLOCK), b"")))


def _compressed_kind(head: bytes) -> str | None:
    if head[:3] == b"\x1f\x8b\x08":
        return "gzip"
    if head[:3] == b"BZh" and head[4:10] in _BZ2_START:
        return "bzip2"
    if head[:6] == b"\xfd7zXZ\x00":
        return "xz"
    return None


def _is_lzma(head: bytes) -> bool:
    """The predecessor of xz has no magic number, so all of its header has to make sense."""
    if head[:1] != b"\x5d" or head[13:14] != b"\0":              # so begins all data of this kind
        return False
    dictionary, size = struct.unpack_from("<LQ", head, 1)
    return dictionary in _DICTIONARIES and (size == (1 << 64) - 1 or size < 1 << 38)


#: Sizes that programs writing .lzma files choose from.
_DICTIONARIES = {1 << n for n in range(12, 32)} | {3 << n for n in range(11, 31)}


# --------------------------------------------------------------------------
# Compressed data
# --------------------------------------------------------------------------
class _Inflate:
    """``zlib`` with the manners of the decompressors in ``bz2`` and ``lzma``."""

    def __init__(self) -> None:
        self._zlib = zlib.decompressobj(-zlib.MAX_WBITS)

    @property
    def eof(self) -> bool:
        return self._zlib.eof

    @property
    def unused_data(self) -> bytes:
        return self._zlib.unused_data

    @property
    def needs_input(self) -> bool:
        return not self._zlib.unconsumed_tail

    def decompress(self, data: bytes, max_length: int) -> bytes:
        return self._zlib.decompress(self._zlib.unconsumed_tail + data, max_length)


_UNPACKERS: dict[str, Callable[[], Any]] = {
    "gzip": _Inflate,
    "bzip2": bz2.BZ2Decompressor,
    "xz": partial(lzma.LZMADecompressor, lzma.FORMAT_XZ),
    "lzma": partial(lzma.LZMADecompressor, lzma.FORMAT_ALONE),
}


def _unpack(fh: BinaryIO, unpacker: Any) -> Iterator[bytes]:
    """One compressed stream from where *fh* stands.  Leaves it right behind the end."""
    while not unpacker.eof:
        yield from _some(fh, unpacker, _PIECE)
    fh.seek(-len(unpacker.unused_data), io.SEEK_CUR)


def _some(fh: BinaryIO, unpacker: Any, most: int) -> Iterator[bytes]:
    hungry = unpacker.needs_input
    feed = fh.read(_FEED) if hungry else b""
    piece = unpacker.decompress(feed, most)
    if piece:
        yield piece
    elif hungry and not feed and not unpacker.eof:
        raise EOFError("cut off")


def _streams(fh: BinaryIO, kind: str) -> Iterator[bytes]:
    """What a compressed file contains.  Leaves *fh* right behind it.

    There may be several streams, one after another, with zeros in between: tools that
    keep all cores busy write such files, and everybody unpacks all of them.
    """
    while True:
        checksum = length = 0
        if kind == "gzip":
            _skip_gzip_header(fh)
        for piece in _unpack(fh, _UNPACKERS[kind]()):
            if kind == "gzip":
                checksum = zlib.crc32(piece, checksum)
                length = (length + len(piece)) & 0xFFFFFFFF
            yield piece
        if kind == "gzip" and struct.unpack("<LL", fh.read(8)) != (checksum, length):
            raise zlib.error("wrong checksum")
        end = fh.tell()
        while (block := fh.read(_READ_CHUNK)) and not block.strip(b"\0"):
            pass
        following = fh.tell() - len(block.lstrip(b"\0"))
        fh.seek(following)
        another = _compressed_kind(fh.read(16)) == kind
        fh.seek(following if another else end)
        if not another:
            return


def _skip_gzip_header(fh: BinaryIO) -> None:
    flags = fh.read(10)[3]
    if flags & 4:                                            # extra field
        fh.seek(struct.unpack("<H", fh.read(2))[0], io.SEEK_CUR)
    for flag in (8, 16):                                     # name, comment
        while flags & flag:
            text = fh.read(_FEED)
            if not text:
                raise EOFError("cut off")
            _, ends, rest = text.partition(b"\0")
            if ends:
                fh.seek(-len(rest), io.SEEK_CUR)
                break
    if flags & 2:                                            # checksum of the header
        fh.seek(2, io.SEEK_CUR)


class _Tape:
    """Data read front to back, every byte of it paid for from a budget.

    Trouble is only raised once everything before it has been handed out: extractors that
    ignore errors still put the readable part on the user's disk.
    """

    def __init__(self, pieces: Iterator[bytes], budget: ArchiveBudget) -> None:
        self._pieces = pieces
        self._budget = budget
        self._ready = bytearray()
        self._at = 0
        self.trouble: Exception | None = None
        self.last = b""                                      # what was read last
        self.fence: float = math.inf                         # for readers, the tape ends here

    def _load(self, size: int) -> None:
        while len(self._ready) < size and self.trouble is None:
            try:
                piece = next(self._pieces, b"")
            except Exception as exc:  # noqa: BLE001 - for whoever reads on
                self.trouble = exc
                return
            if not piece:
                return
            if len(piece) > self._budget.bytes_left:
                self.trouble = _BudgetExceeded()
                piece = piece[: max(0, self._budget.bytes_left)]
            self._budget.bytes_left -= len(piece)
            self._ready += piece

    def peek(self, size: int) -> bytes:
        self._load(size)
        if size and not self._ready and self.trouble is not None:
            raise self.trouble
        return bytes(self._ready[:size])

    def read(self, size: int) -> bytes:
        self.last = self.peek(int(min(size, max(0, self.fence - self._at))))
        del self._ready[: len(self.last)]
        self._at += len(self.last)
        return self.last

    def tell(self) -> int:
        return self._at

    def seek(self, position: int, _whence: int = 0) -> int:
        """Forward only, which is all ``tarfile`` needs if the archive is honest."""
        if position < self._at:
            raise tarfile.StreamError("seeking backwards is not allowed")
        while self._at < position and self.read(min(position - self._at, _READ_CHUNK)):
            pass
        return self._at


def _collect(
    read: Callable[[int], bytes], budget: ArchiveBudget, cap: int
) -> tuple[bytes, bool]:
    """Up to *cap* bytes of one member, and whether that was all of it."""
    parts: list[bytes] = []
    left, whole = cap + 1, False
    with _noting(budget):
        while left and (block := read(min(_READ_CHUNK, left))):
            parts.append(block)
            left -= len(block)
        whole = left > 0
        if not whole:
            raise _BudgetExceeded
    return b"".join(parts)[:cap], whole


# --------------------------------------------------------------------------
# Zip
# --------------------------------------------------------------------------
@dataclass(slots=True)
class ZipEntry:
    """What a zip says about one of its members, as a rule in the directory."""

    filename: str
    file_size: int
    compress_size: int
    compress_type: int
    flag_bits: int
    header_offsets: tuple[int, ...]           # where its own header may be
    listed: bool = True                       # False: all we have is that header


def _peek(fh: BinaryIO, position: int, size: int) -> bytes:
    """What is at *position*, which comes from the archive and need not be anywhere."""
    try:
        fh.seek(position)
        return fh.read(size)
    except (OSError, OverflowError, ValueError):
        return b""


class _Directory(NamedTuple):
    """Where the central directory of a zip is, going by one of its end records."""

    begin: int
    end: int                                  # there the end record begins...
    behind: int                               # ...and there it is over
    shift: int                                # so much is to be added to the offsets in it


def _end_records(fh: BinaryIO) -> Iterator[tuple[int, int, int, int, int]]:
    """``(begin, behind, size, offset, search)`` of what looks like one, the last one first.

    A directory ends where its end record begins.  It is *size* bytes long and begins at
    *offset*, or so it says.  libarchive, which file managers use, looks for it from *search* on.
    """
    fh.seek(0, io.SEEK_END)
    start = max(0, fh.tell() - (1 << 16) - 100)
    fh.seek(start)
    tail = fh.read()
    at = len(tail)
    while (at := tail.rfind(_LAST, 0, at)) >= 0:
        if len(tail) - at < 22:
            continue
        behind = start + at + 22
        if at >= 20 and tail[at - 20 : at - 16] == b"PK\x06\x07":
            # "See the zip64 record", which has room for bigger numbers.  It should be right in
            # front of these words, but they also say where it is.
            (told,) = struct.unpack_from("<Q", tail, at - 12)
            for record in dict.fromkeys((tail.rfind(b"PK\x06\x06", 0, at), told - start)):
                if 0 <= record <= at - 56 and tail[record : record + 4] == b"PK\x06\x06":
                    size, offset = struct.unpack_from("<QQ", tail, record + 40)
                    yield start + record, behind, size, offset, offset
        disk, first, here, total, size, offset = struct.unpack_from("<4H2L", tail, at + 4)
        begin = start + at
        plausible = disk == first == 0 and here == total and offset + size <= begin
        yield begin, behind, size, offset, begin - size if plausible else begin


def _directories(fh: BinaryIO) -> Iterator[list[_Directory]]:
    """The central directory that nearly everybody uses, and then any others there may be.

    Offsets in it are wrong if something was glued in front of the zip.  Finding an end
    record is not enough: every program that can read zips contains those four bytes as a
    constant, and they may be part of the comment.

    There are two if the record contradicts itself.  It says how long the directory is,
    which ends right there, and also where it begins.  Most programs go by the former.

    They also go by the last record.  But some turn that down if they do not like something
    about it, and take the one in front: that of another zip which this one was glued to.
    """
    seen: set[tuple[int, int]] = set()
    for number, (end, behind, size, offset, search) in enumerate(_end_records(fh)):
        places = [at for at in (end - size, offset) if at < end and _peek(fh, at, 4) == _ENTRY]
        if not places and number == 0:
            places = _first_entry(fh, search, end)
        found = [
            _Directory(at, end, behind, at - offset)
            for at in dict.fromkeys(places) if (at, at - offset) not in seen
        ]
        if found:
            seen.update((directory.begin, directory.shift) for directory in found)
            yield found


def _first_entry(fh: BinaryIO, begin: int, end: int) -> list[int]:
    for at in range(max(0, begin), end, _READ_CHUNK):
        found = _peek(fh, at, min(_READ_CHUNK + 3, end - at)).find(_ENTRY)
        if found >= 0:
            return [at + found]
    return []


def _read_directory(
    fh: BinaryIO, directories: list[_Directory], notes: set[str]
) -> list[ZipEntry]:
    """Raises :class:`_BudgetExceeded` for a directory that would exhaust memory."""
    entries: list[ZipEntry] = []
    for directory in directories:
        room = directory.end - directory.begin
        data = _peek(fh, directory.begin, min(room, MAX_ZIP_DIRECTORY))
        listed, at = _entries(data, directory.shift)
        if len(data) < room and at + 46 > len(data):
            raise _BudgetExceeded
        # A signature may follow, or, if the directory is in front, the members.
        if at < len(data) and data[at : at + 4] not in (b"PK\5\5", _LAST, _MEMBER):
            notes.add(NOTE_BROKEN)
        if directory.shift:
            # The member is read from the first of two places that has one.  There may be
            # another one in the second, but that has not been looked at then.
            for entry in listed:
                places = (at for at in entry.header_offsets if _peek(fh, at, 4) == _MEMBER)
                entry.header_offsets = tuple(islice(places, 1))
        known = {offset for entry in entries for offset in entry.header_offsets}
        more = [entry for entry in listed if known.isdisjoint(entry.header_offsets)]
        if known and more:
            notes.add(NOTE_LIES)
        entries += more
    return entries


def _entries(data: bytes, shift: int) -> tuple[list[ZipEntry], int]:
    """The entries at the beginning of *data*, and where they end."""
    entries: list[ZipEntry] = []
    at = 0
    while data[at : at + 4] == b"PK\x01\x02" and len(data) - at >= 46:
        flags, method = struct.unpack_from("<HH", data, at + 8)
        packed, size, name_len, extra_len, comment_len = struct.unpack_from("<LLHHH", data, at + 20)
        (offset,) = struct.unpack_from("<L", data, at + 42)
        name = data[at + 46 : at + 46 + name_len]
        extra = data[at + 46 + name_len : at + 46 + name_len + extra_len]
        size, packed, offset = _zip64(extra, size, packed, offset)
        entries.append(
            ZipEntry(
                filename=_member_name(name, flags),
                file_size=size, compress_size=packed, compress_type=method, flag_bits=flags,
                header_offsets=(offset + shift, offset) if shift else (offset,),
            )
        )
        at += 46 + name_len + extra_len + comment_len
    return entries, at


def _zip64(extra: bytes, *values: int) -> tuple[int, ...]:
    """Numbers that did not fit into their field are in an extra one, in the same order."""
    missing = values.count(0xFFFFFFFF)
    at = 0
    for _ in range(64):                              # there are not that many, but room for 16 000
        if not missing or at + 4 > len(extra):
            break
        tag, length = struct.unpack_from("<HH", extra, at)
        if tag == 1 and length >= 8 * missing and at + 4 + 8 * missing <= len(extra):
            real = iter(struct.unpack_from(f"<{missing}Q", extra, at + 4))
            return tuple(next(real) if value == 0xFFFFFFFF else value for value in values)
        at += 4 + length
    return values


def zip_directory(source: bytes | Path) -> list[ZipEntry]:
    """The member list of a zip; empty when it cannot or should not be read."""
    try:
        with _open(source) as fh:
            return _read_directory(fh, next(_directories(fh), []), set())
    except (*_BROKEN, _BudgetExceeded):
        return []


def _entry_at(fh: BinaryIO, offset: int) -> ZipEntry | None:
    """A member according to the header in front of its data.  Leaves *fh* at the data."""
    head = _peek(fh, offset, 30)
    if head[:4] != b"PK\x03\x04" or len(head) < 30:
        return None
    flags, method = struct.unpack_from("<HH", head, 6)
    packed, size, name_len, extra_len = struct.unpack_from("<LLHH", head, 18)
    name = fh.read(name_len)[-1024:]
    size, packed = _zip64(fh.read(extra_len), size, packed)
    return ZipEntry(_member_name(name, flags), size, packed, method, flags, (offset,), listed=False)


def _member_name(name: bytes, flags: int) -> str:
    return name.decode("utf-8" if flags & 0x800 else "cp437", "surrogateescape")


def _following(fh: BinaryIO, ends: set[int], budget: ArchiveBudget) -> list[int]:
    """Where there is another header behind a member that ends at one of *ends*.

    In between there may be its checksum and sizes, if they were not known before.  Programs
    that use libarchive pass over anything else as well, up to the directory.
    """
    found = []
    for end in ends:
        at, size = end, 28                                   # as a rule it is right there
        while block := _peek(fh, at, size):
            if (sign := _SIGNATURE.search(block)) is not None:
                if sign.group() == _MEMBER:
                    found.append(at + sign.start())
                break
            at, size = at + max(1, len(block) - 3), _FEED
            budget.gaps_left -= size
            if budget.gaps_left < 0:                         # a file is not that long
                budget.notes.add(NOTE_LIES)
                break
    return found


def _zip_data(
    fh: BinaryIO, entry: ZipEntry, start: int, method: int, size: int
) -> Iterator[bytes]:
    fh.seek(start)
    if method == zipfile.ZIP_STORED:
        while size > 0:
            piece = fh.read(min(size, _READ_CHUNK))
            if not piece:
                raise EOFError("cut off")
            size -= len(piece)
            yield piece
    elif method == zipfile.ZIP_DEFLATED:
        yield from _unpack(fh, _Inflate())
    elif method == zipfile.ZIP_BZIP2:
        yield from _unpack(fh, bz2.BZ2Decompressor())
    elif method == zipfile.ZIP_LZMA:
        _version, length = struct.unpack("<HH", fh.read(4))
        packed, dictionary = struct.unpack_from("<BL", fh.read(length))
        rest, lc = divmod(packed, 9)
        pb, lp = divmod(rest, 5)
        lzma1 = {
            "id": lzma.FILTER_LZMA1, "lc": lc, "lp": lp, "pb": pb,
            "dict_size": max(4096, min(dictionary, _MAX_DICTIONARY)),
        }
        unpacker = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[lzma1])
        if entry.flag_bits & 0x2:
            yield from _unpack(fh, unpacker)
            return
        # The one method whose data need not say where it ends.  Then everybody has to
        # believe the directory, for behind the end there is only nonsense.
        left = entry.file_size
        while left > 0 and not unpacker.eof:
            for piece in _some(fh, unpacker, min(left, _PIECE)):
                left -= len(piece)
                yield piece
        fh.seek(start + size)
    else:
        raise NotImplementedError(method)


def _zip_members(
    fh: BinaryIO, budget: ArchiveBudget, cap: int, cancelled: Callable[[], bool], passed: int = 0
) -> Iterator[tuple[str, bytes]]:
    """What is in the directory, and what other programs find besides.

    One that reads from a pipe has never seen the directory.  It goes from one header to the
    next, as each member is followed by another one, and can be shown what others do not see.
    And there may be more than one directory, see :func:`_directories`.

    Up to *passed* the file has been looked at as something else, with the archives in it.
    """
    directories = _directories(fh)
    entries = _read_directory(fh, next(directories, []), budget.notes)
    if not entries and _peek(fh, 0, 4) != _LAST:              # an empty zip is nothing but that
        budget.notes.add(NOTE_BROKEN)
    listed = len(entries)
    known = {offset for entry in entries for offset in entry.header_offsets}
    others = [directory for found in directories for directory in found]
    # As a rule they belong to an archive inside a member, and are looked at along with that.
    # But then their offsets count from where that one begins, and cannot be right here.
    within = {other: range(passed) for other in others if other.shift and other.behind <= passed}
    room = MAX_ZIP_DIRECTORY
    ends, at = {0} if _peek(fh, 0, 4) in (*_ZIP_MAGIC, b"PK00") else set(), 0
    while True:
        for offset in _following(fh, ends, budget):
            if offset not in known and (entry := _entry_at(fh, offset)) is not None:
                known.add(offset)
                entries.append(entry)
                if listed:
                    budget.notes.add(NOTE_LIES)
        ends = set()
        while at == len(entries) and others:
            other = others.pop(0)
            room -= other.end - other.begin
            if room < 0:
                raise _BudgetExceeded
            seen = within.get(other, range(0))
            more = [
                entry for entry in _read_directory(fh, [other], set() if seen else budget.notes)
                if known.isdisjoint(entry.header_offsets)
                and not (seen and all(offset in seen for offset in entry.header_offsets))
            ]
            if more:
                budget.notes.add(NOTE_LIES)
            known.update(offset for entry in more for offset in entry.header_offsets)
            entries += more
        if at == len(entries) or _stopped(budget, cancelled):
            return
        entry = entries[at]
        at += 1
        local = next(filter(None, (_entry_at(fh, offset) for offset in entry.header_offsets)), None)
        if local is None:
            budget.notes.add(NOTE_BROKEN)
            continue
        start = fh.tell()
        folder = entry.filename.endswith("/")
        if folder != local.filename.endswith("/"):
            budget.notes.add(NOTE_LIES)
            folder = False
        # There is nothing to look at in a folder.  How many are listed is limited by the
        # size of the directory, but the chain could go on for ever.
        if (not folder or not entry.listed) and not budget.take_member():
            return
        if local.flag_bits & 0x8:                       # it was not known when that was written
            local.compress_size, local.file_size = entry.compress_size, entry.file_size
        ends |= {start + entry.compress_size, start + local.compress_size}
        if folder:
            ends.add(start)                             # what else it says may be a lie
            continue
        if (entry.flag_bits | local.flag_bits) & 0x1:
            budget.notes.add(NOTE_ENCRYPTED)
            if entry.flag_bits & local.flag_bits & 0x1:                      # not just one says so
                continue
        # unzip goes by the header, others by the directory.  The size only matters for
        # stored data, as the rest shows where it ends: then there are up to four of them,
        # and somebody to believe each one.
        versions = set()
        for claim in (entry, local):
            stored = claim.compress_type == zipfile.ZIP_STORED
            sizes = {claim.compress_size, claim.file_size} if stored else {entry.compress_size}
            versions |= {(claim.compress_type, size) for size in sizes}
        if len(versions) > 1:
            budget.notes.add(NOTE_LIES)
        for method, size in sorted(versions):
            tape = _Tape(_zip_data(fh, entry, start, method, size), budget)
            payload, whole = _collect(tape.read, budget, cap)
            if whole:
                end = fh.tell()
                ends.add(end)
                for other in others:
                    if other.shift and start <= other.begin and other.behind <= end:
                        # It may also be there only as long as nobody unpacks the member.
                        if _peek(fh, other.begin, other.behind - other.begin) in payload:
                            within[other] = range(start, end)
                # Nobody knows the size of what was written to a pipe and is not listed.
                if len(payload) != entry.file_size and (entry.listed or not entry.flag_bits & 0x8):
                    budget.notes.add(NOTE_LIES)
            yield entry.filename, payload


# --------------------------------------------------------------------------
# Tar
# --------------------------------------------------------------------------
class _Unshared(dict[str, str]):
    """Where ``tarfile`` keeps what a tar says about all of its members at once.

    It is not kept.  Some programs go by it and others do not, and a size given that way
    would make the next member look shorter than it is.
    """

    def __setitem__(self, key: str, value: str) -> None:
        pass


def _tar_members(
    tape: _Tape, budget: ArchiveBudget, cap: int, cancelled: Callable[[], bool]
) -> Generator[tuple[str, bytes], None, int | None]:
    """Returns where the last member ends, unless there was no getting that far.

    ``tarfile`` stops at the first header that is damaged, exactly as it does at the end.
    Other programs go on with the next good one, so its place is taken by a new reader.
    """
    ends_at, over = 0, False                    # over: past the empty blocks at the end
    while block := tape.peek(_BLOCK):
        if _stopped(budget, cancelled):
            return None
        if not block.strip(b"\0") or not _is_tar_header(block):
            tape.read(_BLOCK)
        else:
            over = False
            tape.fence = tape.tell() + _MAX_HEADERS
            try:
                with tarfile.open(  # type: ignore[call-overload]
                    fileobj=tape, mode="r:", pax_headers=_Unshared()
                ) as archive:
                    while (info := archive.next()) is not None:
                        # tarfile remembers every header it has seen; a stream of
                        # millions of empty entries would otherwise only grow.
                        archive.members = []
                        # Links, devices and directories cost a header each, so they count.
                        if _stopped(budget, cancelled) or not budget.take_member():
                            return None
                        # All the rest, known or not, is unpacked as an ordinary file.
                        if not (info.isdir() or info.issym() or info.islnk() or info.isdev()):
                            tape.fence = archive.offset        # what follows is not its own
                            yield info.name, _tar_content(tape, archive, info, budget, cap)
                        tape.fence = archive.offset + _MAX_HEADERS
                block = tape.last                       # where the reader has given up
                ends_at = tape.tell() - len(block)
            except _BROKEN:
                budget.notes.add(NOTE_BROKEN)
                ends_at = tape.tell()
                if not budget.take_member():
                    return None
                continue
            finally:
                tape.fence = math.inf
        if not block.strip(b"\0"):
            over = True
        elif not over:
            budget.notes.add(NOTE_BROKEN)
    return ends_at


def _tar_content(
    tape: _Tape, archive: tarfile.TarFile, info: tarfile.TarInfo, budget: ArchiveBudget, cap: int
) -> bytes:
    handle = archive.extractfile(info)
    if handle is None:
        return b""
    read = handle.read1  # type: ignore[attr-defined]
    if info.issparse():
        # Holes take up no room in the archive, but whoever looks at them has to pay.
        read = _Tape(iter(partial(read, _READ_CHUNK), b""), budget).read
    content, whole = _collect(read, budget, cap)
    if whole and tape.tell() <= archive.offset - _BLOCK:
        budget.notes.add(NOTE_LIES)                         # there is more than it admits to
    return content


# --------------------------------------------------------------------------
# All of them
# --------------------------------------------------------------------------
#: What is left of a name once the file has been unpacked, as gunzip does it.
_SUFFIXES = {
    ".gz": "", ".bz2": "", ".xz": "", ".lzma": "", ".tgz": ".tar", ".tbz": ".tar",
    ".tbz2": ".tar", ".txz": ".tar", ".tlz": ".tar",
}


def _compressed_members(
    tape: _Tape, budget: ArchiveBudget, cap: int, name: str, cancelled: Callable[[], bool]
) -> Iterator[tuple[str, bytes]]:
    if _is_tar(tape.peek(_BLOCK)):
        yield from _tar_members(tape, budget, cap, cancelled)
        return
    if _stopped(budget, cancelled) or not budget.take_member():
        return
    base, suffix = os.path.splitext(name.rsplit("/", 1)[-1])
    base += _SUFFIXES.get(suffix.lower(), suffix)
    yield base or "zawartość", _collect(tape.read, budget, cap)[0]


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
    kind = archive_kind(source, name)
    if kind is None:
        return
    zipped = kind == "zip"
    with _noting(budget), _open(source) as fh:
        directories = [directory for found in _directories(fh) for directory in found]
        last = max((directory.begin for directory in directories), default=-1)
        # Offsets that are right for this very file.  Those of a zip that was packed are not.
        of_this_file = any(directory.shift == 0 for directory in directories)
        passed = 0
        # tar passes over a zip just like over anything else in front of the first good header.
        both = zipped and name.lower().endswith(".tar") and _has_tar_header(fh)
        fh.seek(0)
        if kind == "tar" or both:
            tape = _Tape(iter(partial(fh.read, _READ_CHUNK), b""), budget)
            ends_at = None
            with _noting(budget):
                ends_at = yield from _tar_members(tape, budget, member_cap, cancelled)
            if not both:
                zipped = of_this_file or (ends_at is not None and last >= ends_at)
                passed = ends_at or 0
        elif kind in _UNPACKERS:
            tape = _Tape(_streams(fh, kind), budget)
            with _noting(budget):
                yield from _compressed_members(tape, budget, member_cap, name, cancelled)
            if directories:
                # Data that does not compress is stored as it is.  So this may be a zip
                # that was packed, and has been looked at, rather than one glued on.
                with _noting(budget):
                    while tape.read(_READ_CHUNK):
                        pass
                passed = fh.tell() if tape.trouble is None else 0
                zipped = of_this_file or last >= passed
        elif not zipped:
            budget.notes.add(note_foreign(kind))
            zipped = bool(directories)
        if zipped:
            yield from _zip_members(fh, budget, member_cap, cancelled, passed)


def _stopped(budget: ArchiveBudget, cancelled: Callable[[], bool]) -> bool:
    if cancelled():
        budget.notes.add(NOTE_INTERRUPTED)
        return True
    return False
