"""Does a document go on the way it began?

Leaving the beginning alone is an easy way for ransomware not to be noticed by it, and one
that is in a hurry destroys no more than a part of each file anyway.  But most formats say
something about the rest.  An archive lists where its members are and what they add up to,
a PDF lists its objects, and in a photo only a few bytes may ever follow 0xFF.

Thousands of files may change at once, so a single one must not cost much: a long one is
looked at in some places only, and there is a limit to what is read and unpacked of it.
Nor is every fault damage.  A file that ends too early does not count, and neither do zeros
in the middle of one: that part may not have been written yet, or not have arrived.
"""

from __future__ import annotations

import re
import struct
import zlib
from bisect import bisect_right
from collections.abc import Callable, Iterator, Sequence
from itertools import accumulate

from .formats import is_text

__all__ = ["Reader", "expected_end", "falls_apart"]

#: Returns so many bytes from that place of a file, or what there is of them.
Reader = Callable[[int, int], bytes]

#: In how many places a long document is looked at, and how much of it in each.
_PLACES = 16
_PIECE = 4096

#: What one document may cost: so much is read, and so much unpacked.  That takes a few
#: milliseconds, about as long as everything else that is done with it.
_MOST_READ = 1 << 20
_MOST_UNPACKED = 3 << 20

#: The list at the end of an archive may be followed by a comment of 64 KB.
_END = 65536 + 22

#: So many zeros in a row are space that has been reserved: this is how disks are divided.
#: Fewer are nothing special, the blank parts of a scan look like that as well.
_SPACE = bytes(4096)
_NOTHING = bytes(4)
_NOT_PRINTED = bytes(set(range(256)) - set(range(32, 127)) - set(b"\t\n\r"))


class _File:
    """A file of which the beginning has been read already, and the rest is in parts."""

    def __init__(self, data: bytes, size: int, read: Reader | None) -> None:
        self.data = data
        self.size = size if read is not None else len(data)
        self.left = _MOST_READ               # so much may still be read
        self._may_unpack = _MOST_UNPACKED
        self._read = read

    def at(self, place: int, length: int) -> bytes:
        """What is there; nothing beyond the end, or once this file has cost enough."""
        if place < 0 or length <= 0:
            return b""
        if place + length <= len(self.data) or self._read is None:
            return self.data[place : place + length]
        length = min(length, self.left)
        if not length or place >= self.size:
            return b""
        self.left -= length
        return self._read(place, length)

    def is_filled(self, begin: int, end: int) -> bool:
        """Has everything there been written?  Or is it wrong for want of a part of it, so
        that there are zeros in it or next to it?"""
        begin = max(0, begin - len(_SPACE))
        end = max(begin, min(self.size, end + len(_SPACE)))
        if end <= len(self.data) or self._read is None or begin == end:
            return _SPACE not in self.data[begin:end]
        return _SPACE not in self._read(begin, end - begin)

    def places(self, begin: int, end: int) -> list[int]:
        """Where to look between those two, spread evenly."""
        last = max(begin, end - _PIECE)
        count = min(_PLACES, (last - begin) // _PIECE + 2)
        return [begin + (last - begin) * number // (count - 1) for number in range(count)]

    def can_be_unpacked(self, begin: int, length: int, among: int, crc: int | None = None) -> bool:
        """Is there something packed, and does it add up to *crc* if that is known?

        In doubt, yes.  This takes at most one of so many parts of what may still be spent.
        """
        packer = zlib.decompressobj(15 if crc is None else -15)
        packed = self.at(begin, min(length, self.left // among))
        try:
            content = packer.decompress(packed, max(1, self._may_unpack // among))
        except zlib.error as exc:            # a wrong sum at the end keeps nobody from reading it
            return "data check" in str(exc) or not self.is_filled(begin, begin + len(packed))
        self._may_unpack -= len(content)
        return (
            crc is None or not packer.eof or zlib.crc32(content) == crc
            or not self.is_filled(begin, begin + len(packed))
        )


def falls_apart(data: bytes, size: int = 0, read: Reader | None = None) -> bool:
    """Does it start like an ordinary document, but not go on like one?

    *data* is the beginning of a file of that *size*.  Without *read* nothing else counts.
    """
    file = _File(data, size, read)
    if data.startswith(b"PK\x03\x04"):
        return _zip_falls_apart(data) or (read is not None and _members_are_broken(file))
    if data.startswith(b"\xff\xd8\xff"):
        return _photo_falls_apart(file, 0, file.size)
    if data.startswith(b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR"):
        return _picture_parts_fall_apart(file)
    if data.startswith(b"ftyp", 4):                               # mp4, mov, heic
        return _film_parts_fall_apart(file)
    if data.startswith(b"%PDF"):
        return read is not None and _objects_are_broken(file)
    if data.startswith(b"{\\rtf"):
        return not is_text(data)
    if data.startswith(b"\xd0\xcf\x11\xe0"):
        return _tables_are_broken(file)
    if data.startswith(b"SQLite format 3\x00"):
        return data[21:24] not in (b"@  ", b"")
    return False


def expected_end(data: bytes) -> bytes:
    """What is found near the end of every file that starts like *data*; ``b""`` if nothing is.

    Where it is missing, the rest has been destroyed - or has not been written yet.
    """
    for start, end in (
        (b"PK\x03\x04", b"PK\x05\x06"), (b"%PDF", b"%%EOF"), (b"\x89PNG\r\n", b"IEND")
    ):
        if data.startswith(start):
            return end
    return b""


# --------------------------------------------------------------------------
# Archives, and the documents that are archives inside
# --------------------------------------------------------------------------
_LISTED = struct.Struct("<4s4x2H4x3I3H8xI")


def _zip_falls_apart(data: bytes) -> bool:
    """Is one member where the one before it ends?"""
    at = 0
    while at + 30 <= len(data) and data.startswith(b"PK\x03\x04", at):
        packed = int.from_bytes(data[at + 18 : at + 22], "little")
        names = int.from_bytes(data[at + 26 : at + 28], "little")
        more = int.from_bytes(data[at + 28 : at + 30], "little")
        if not names or b"\x00" in data[at + 30 : at + 30 + names].rstrip(b"\x00"):
            return True
        if data[at + 6] & 8 or packed == 0xFFFFFFFF:
            return False                     # does not say how long this one is
        at += 30 + names + more + packed
    return at + 4 <= len(data) and not data.startswith((b"PK", _NOTHING), at)


def _members_are_broken(file: _File) -> bool:
    """Is everything where the list at the end says, and does it add up to what that says?"""
    behind = max(0, file.size - _END)
    tail = file.at(behind, _END)
    at = tail.rfind(b"PK\x05\x06")
    if at < 0 or at + 22 > len(tail):
        return False                         # that is what expected_end() is for
    count, length, begin = struct.unpack_from("<H2I", tail, at + 10)
    if 0xFFFFFFFF in (length, begin) or not length:
        return False                         # too large for this, or empty
    # The list is right in front of its end, even if something was put before the archive or
    # taken away since.  Where the end says it is counts if there is something in between.
    for where in (behind + at - length, begin):
        listed = file.at(where, min(length, _MOST_READ // 4))
        if listed.startswith(b"PK\x01\x02"):
            break
    else:
        return bool(listed) and file.is_filled(begin, begin + 4)
    members = sorted(_members(listed, where - begin))
    if not members or (len(members) * 2 < count and len(listed) <= _END):
        return file.is_filled(where, where + len(listed))    # begins well, but does not go on
    begins = [member[0] for member in members]
    chosen = dict.fromkeys(
        max(0, bisect_right(begins, place) - 1) for place in file.places(0, where)
    )
    found = []
    for number in chosen:
        place, locked, method, crc, packed = members[number]
        head = file.at(place, 30)
        if len(head) < 30:
            continue
        if not head.startswith(b"PK\x03\x04"):
            if file.is_filled(place, place + 30):
                return True
        elif not locked and packed not in (0, 0xFFFFFFFF):
            names, more = struct.unpack_from("<2H", head, 26)
            found.append((packed, place + 30 + names + more, method, crc))
    found.sort()                             # what the small ones leave is for the large ones
    return any(
        _member_is_broken(file, *member, len(found) - number)
        for number, member in enumerate(found)
    )


def _members(listed: bytes, moved: int) -> Iterator[tuple[int, int, int, int, int]]:
    """Where they begin, and what else is said about them.  Of a long list, a part."""
    long, at = len(listed) > _END, 0
    while 0 <= at <= len(listed) - 46:
        sign, flags, method, crc, packed, _size, *others, place = _LISTED.unpack_from(listed, at)
        if sign != b"PK\x01\x02":
            return
        yield place + moved, flags & 1, method, crc, packed
        at = listed.find(sign, at + len(listed) // 256) if long else at + 46 + sum(others)


def _member_is_broken(
    file: _File, packed: int, begin: int, method: int, crc: int, among: int
) -> bool:
    if method == 8:
        return not file.can_be_unpacked(begin, packed, among, crc)
    if method != 0:
        return False
    if packed <= file.left // among:
        content = file.at(begin, packed)
        return (
            len(content) == packed and zlib.crc32(content) != crc
            and file.is_filled(begin, begin + packed)
        )
    return file.at(begin, 3) == b"\xff\xd8\xff" and _photo_falls_apart(file, begin, begin + packed)


# --------------------------------------------------------------------------
# Photos
# --------------------------------------------------------------------------
#: What a proper picture goes on with.  Without it there is nothing to go by.
_JPEG_PARTS = (
    b"JFIF\x00", b"Exif\x00", b"http:", b"ICC_PROFILE", b"Photoshop", b"Adobe", b"MPF\x00",
)

#: Within the picture itself, 0xFF is only ever followed by one of a few bytes.
_NOT_JPEG = re.compile(rb"\xff[^\x00\xff\xc0-\xc4\xd0-\xdb\xdd\xe0-\xef\xfe]")


def _photo_falls_apart(file: _File, begin: int, end: int) -> bool:
    """The same for a JPEG between those two places."""
    head = file.at(begin, 16)
    if not head.startswith(_JPEG_PARTS, 6) and head[3:5] != b"\xdb\x00":
        return False
    at = begin + 2
    for _part in range(256):
        part = file.at(at, 4)
        if len(part) < 4 or part[:2] == b"\xff\xf7":
            return False                     # over, or JPEG-LS, which has rules of its own
        if part[0] != 0xFF or part[1] < 0xC0:
            return part != _NOTHING and file.is_filled(at, at + 4)
        length = int.from_bytes(part[2:], "big")
        if part[1] == 0xDA:                                       # here the picture begins
            return _picture_falls_apart(file, at + 2 + length, end)
        at += 1 if part[1] == 0xFF else 2 + length
    return False


def _picture_falls_apart(file: _File, begin: int, end: int) -> bool:
    """What comes behind the picture is none of its business: phones put a film there."""
    picture, over, _others = file.data[begin:end].partition(b"\xff\xd9")
    faults = len(_NOT_JPEG.findall(picture))
    if faults >= 2 or over:
        return faults >= 2
    good = max(begin, len(file.data))
    if good >= end:
        return False
    for bad in file.places(good, end):
        fine = _is_picture(file.at(bad, _PIECE))
        if fine is False:
            break
        if fine:
            good = bad
    else:
        return False
    while bad - good > _PIECE * 8:           # where does it begin to be something else?
        middle = (good + bad) // 2
        fine = _is_picture(file.at(middle, _PIECE))
        if fine is None:
            break
        good, bad = (middle, bad) if fine else (good, middle)
    # From a place that is certainly in the picture on, nothing may be left out: only so is it
    # known whether it was over by then.
    picture = file.at(good, bad + _PIECE - good).partition(b"\xff\xd9")[0]
    return len(_NOT_JPEG.findall(picture)) >= 2 and _SPACE not in picture


def _is_picture(piece: bytes) -> bool | None:
    """Is this from the inside of a photo?  ``None`` if it might as well be something else."""
    if len(_NOT_JPEG.findall(piece)) >= 5:   # in noise there are fourteen on average
        return False
    # The numbers in the tables of a film have 0xFF in front of 0x00 as well, but more zeros.
    return (piece.count(b"\xff\x00") >= 4 and piece.count(0) * 8 < len(piece)) or None


# --------------------------------------------------------------------------
# Pictures and films made of parts, each with its length and a name of four letters
# --------------------------------------------------------------------------
def _picture_parts_fall_apart(file: _File) -> bool:
    at, begun = 8, False
    for _part in range(1024):
        head = file.at(at, 8)
        size, kind = int.from_bytes(head[:4], "big"), head[4:]
        if len(kind) < 4 or kind == b"IEND":
            return False
        if not re.fullmatch(rb"[A-Za-z]{4}", kind):
            return kind != _NOTHING and file.is_filled(at, at + 8)
        if len(file.data) < size <= file.left - 8:        # long enough to hide something
            part = file.at(at + 4, size + 8)
            if len(part) == size + 8 and zlib.crc32(part[:-4]) != int.from_bytes(part[-4:], "big"):
                return file.is_filled(at, at + size + 12)
        elif size > len(file.data) and kind == b"IDAT" and not begun:
            return not file.can_be_unpacked(at + 8, size, 1)
        begun = begun or kind == b"IDAT"
        at += size + 12
    return False


def _film_parts_fall_apart(file: _File) -> bool:
    at, kinds = 0, set()
    for _part in range(1024):
        head = file.at(at, 16)
        size, kind = int.from_bytes(head[:4], "big"), head[4:8]
        if len(kind) < 4 or {b"mdat", b"moov"} <= kinds:
            return False                                          # some cameras add more
        if not re.fullmatch(rb"[A-Za-z0-9 \xa9-]{4}", kind):
            return kind != _NOTHING and file.is_filled(at, at + 8)
        if size == 1:
            size = int.from_bytes(head[8:], "big")                # too long for four bytes
        if size < 8:
            return False                                          # "until the end"
        kinds.add(kind)
        at += size
    return False


# --------------------------------------------------------------------------
# PDF
# --------------------------------------------------------------------------
_OBJECT = re.compile(rb"\s*\d+\s+\d+\s+obj\b")
_STREAM = re.compile(rb"\s*\d+\s+\d+\s+obj\s*<<(.*?)>>\s*stream\r?\n", re.DOTALL)
_LIST = re.compile(rb"(?<!start)xref\b|/XRef\b")
_BEGIN = re.compile(rb"(?<!\d)\d{1,10}\s+\d{1,5}\s+obj\b")

#: So far around a place in a PDF something is looked for that should be right there.
_NEARBY = 4096


def _objects_are_broken(file: _File) -> bool:
    """Are the objects of a PDF where the list at its end says, and can they be read?

    Not every program takes care of that list, and those that read a PDF make a new one if
    it is wrong.  So nothing follows from it unless it was right once.
    """
    behind = max(0, file.size - _END)
    tail = file.at(behind, _END)
    found = re.findall(rb"startxref\s+(\d{1,10})\s", tail[-2048:])
    begins: set[int] = set()
    locked, at = False, int(found[-1]) if found else 0
    for _version in range(4):                # each one only lists what is new in it
        listed = file.at(at, _END) if 0 < at < file.size else b""
        if listed.lstrip().startswith(b"xref"):
            table, _, about = listed.partition(b"trailer")
            begins.update(map(int, re.findall(rb"(\d{10}) \d{5} n", table)))
        elif stream := _STREAM.match(listed):
            about = stream[1]
            begins.update(_listed_in_stream(about, listed[stream.end() :]))
        else:                                # destroyed, unless it never was in the right place
            if _is_binary(listed[:256]) and file.is_filled(at, at + 256) and not any(
                map(_LIST.search, (tail, _around(file, at)[1]))
            ):
                return True
            break
        locked = locked or not about or b"/Encrypt" in about      # or too long to tell
        before = re.search(rb"/Prev\s+(\d{1,10})", about)
        at = int(before[1]) if before else 0
    places = sorted(place for place in begins if 0 < place < file.size)
    chosen = dict.fromkeys(
        bisect_right(places, place) - 1 for place in file.places(places[0], file.size)
    ) if len(places) > 1 else ()
    right, wrong = [], []
    for number in chosen:
        head = file.at(places[number], 1024)
        if _OBJECT.match(head):
            end = (*places[number + 1 : number + 2], file.size)[0]
            right.append((end - places[number], places[number], head))
        elif _is_binary(head[:64]) and file.is_filled(places[number], places[number] + 64):
            wrong.append(places[number])
    if wrong and at > 0:                     # there are older versions of the list
        return bool(right)
    if wrong:                                # an object it does not know means that it is wrong
        return all(
            _are_listed(piece, begin, places) for begin, piece in (
                (0, file.data), (behind, tail), *(_around(file, place) for place in wrong)
            )
        )
    right.sort()
    return not locked and any(
        _stream_is_broken(file, *one, len(right) - number) for number, one in enumerate(right)
    )


def _around(file: _File, place: int) -> tuple[int, bytes]:
    begin = max(0, place - _NEARBY)
    return begin, file.at(begin, place + _NEARBY - begin)


def _are_listed(piece: bytes, at: int, places: list[int]) -> bool:
    """Is every object known that begins in this *piece* of a PDF, which is found *at* there?"""
    for found in _BEGIN.finditer(piece):
        nearest = places[bisect_right(places, at + found.start()) - 1] - at
        if nearest > found.start() or piece[max(0, nearest) : found.start()].strip():
            return False                     # the list may point to the space in front of it
    return True


def _listed_in_stream(about: bytes, content: bytes) -> Iterator[int]:
    """Newer ones pack the list as well, as a table with columns of so many bytes each."""
    widths = re.search(rb"/W\s*\[\s*(\d)\s+(\d)\s+(\d)\s*\]", about)
    try:
        rows = zlib.decompressobj().decompress(content, 100_000)
    except zlib.error:
        return
    if widths is None:
        return
    first, second, third = map(int, widths.groups())
    predicted = re.search(rb"/Predictor\s+1\d", about) is not None
    width = first + second + third + predicted
    columns: list[Sequence[int]] = [rows[number::width] for number in range(width)]
    if predicted:                            # each row says how it differs from the one above
        if set(columns.pop(0)) - {2}:
            return
        columns = [list(accumulate(column)) for column in columns]
    kinds = columns[0] if first else [1] * len(rows)
    for kind, *place in zip(kinds, *columns[first : first + second]):
        if kind & 255 == 1:
            yield int.from_bytes(bytes(byte & 255 for byte in place), "big")


def _stream_is_broken(file: _File, length: int, at: int, head: bytes, among: int) -> bool:
    """Is what is packed into this object of the PDF noise?"""
    stream = _STREAM.match(head[:length])
    packing = stream and re.search(rb"/Filter\s*\[?\s*/(\w+)", stream[1])
    if not packing:
        return False
    begin, end = at + stream.end(), at + length
    if packing[1] in (b"ASCII85Decode", b"ASCIIHexDecode"):
        return any(
            _is_binary(file.at(place, 256)) and file.is_filled(place, place + 256)
            for place in file.places(begin, end)
        )
    if packing[1] == b"DCTDecode":
        return file.at(begin, 3) == b"\xff\xd8\xff" and _photo_falls_apart(file, begin, end)
    begins = file.at(begin, 2)
    if packing[1] != b"FlateDecode" or begins[:1] != b"x" or int.from_bytes(begins, "big") % 31:
        return False
    return not file.can_be_unpacked(begin, end - begin, among)


def _is_binary(piece: bytes) -> bool:
    """Is this no place where a text could be?  Of noise, three in five are such bytes."""
    return (len(piece) - len(piece.translate(None, _NOT_PRINTED))) * 4 > len(piece)


# --------------------------------------------------------------------------
# Documents of older office programs
# --------------------------------------------------------------------------
#: No such file is longer than 2 GB, and the shortest parts have 512 bytes.
_MOST_PARTS = 1 << 22


def _tables_are_broken(file: _File) -> bool:
    """They are a file system of their own, with tables that say which part follows which."""
    data = file.data
    if data[28:30] not in (b"\xfe\xff", b""):
        return True
    if not 512 <= len(data) < file.size or data[30] not in (9, 12):
        return False
    tables = [number for number in struct.unpack_from("<109I", data, 76) if number < _MOST_PARTS]
    for number in tables[:: len(tables) // _PLACES + 1]:
        table = file.at((number + 1) << data[30], 1 << data[30])
        entries = struct.unpack(f"<{len(table) // 4}I", table[: len(table) // 4 * 4])
        if sum(_MOST_PARTS <= entry < 0xFFFFFFFA for entry in entries) * 2 > len(entries):
            return True
    return False
