"""What kind of thing is in a file, going by how it begins?

Every common format has a signature, and three bytes of one in front of noise are easily
written.  So nothing is taken for a picture or an archive only because it starts like one:
what follows has to make sense as well, as far as the beginning of a file can tell.  That
takes a few microseconds, and noise hardly ever passes.
"""

from __future__ import annotations

import codecs
import re
import struct
import zlib
from collections.abc import Callable

__all__ = [
    "DOCUMENT", "FILM", "FONT", "PACKED", "PICTURE", "PROGRAM", "TEXT", "ZIP", "begins_like",
    "is_only_begun", "is_text", "kind_of",
]

#: Kinds of content.  Finer distinctions are of no use: programs that save a picture as
#: another type of picture are common, those that save it as a font are not.
ZIP = "zip"                 # office documents of today, and whatever else is one inside
DOCUMENT = "document"       # those of yesterday, PDF, databases, drawings
PICTURE = "picture"
FILM = "film"               # and sound: many containers may hold either
PACKED = "packed"
PROGRAM = "program"
FONT = "font"
TEXT = "text"               # has no signature, see is_text()

#: Bytes that do not occur in a text, whatever its encoding.
_CONTROLS = bytes(set(range(32)) - set(b"\t\n\r\f\x1b"))

#: Four printable letters, which is how many formats name what comes next.
_NAME = rb"[ -~]{4}"

_BEGINNINGS: dict[str, bytes] = {
    ZIP: (
        rb"PK\x03\x04[\x00-\x64].{3}[\x00-\x14\x5d-\x63]\x00"           # docx, odt, jar, epub
        rb"|PK\x05\x06\x00{8}|PK\x07\x08PK\x03\x04"
    ),
    DOCUMENT: (
        rb"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1.{20}\xfe\xff"               # doc, xls, encrypted docx
        rb"|%PDF-\d|%!PS|\xc5\xd0\xd3\xc6.{2}\x00\x00|\{\\rtf"          # ps, eps, rtf
        rb"|SQLite format 3\x00.{5}@  |!BDN.{4}S[MO]"                   # sqlite, pst
        rb"|\x03\xd9\xa2\x9a[\x65-\x67]\xfb\x4b\xb5"                    # kdb, kdbx
        rb"|\x00\x01\x00\x00Standard|PGDMP|.{16}\xde\xc0\xef\xbe"       # mdb, PostgreSQL, LMDB
        rb"|\xe4\x52\x5c\x7b\x8c\xd8\xa7\x4d|\x06\x06\xed\xf5\xd8\x1d"  # one, indd
        rb"|AT&TFORM|.{60}(BOOKMOBI|TEXtREAd)|AC(10\d\d|\d\.\d)|AutoCAD Binary DXF"       # dwg
        rb"|BLENDER(\d\d)?[-_]|\x89HDF\r\n|\x93NUMPY[\x01-\x03]|bplist0"
        rb"|\xde\x12\x04\x95[\x00\x01]\x00|\x95\x04\x12\xde\x00[\x00\x01]"                # mo
        rb"|d\d+:[ -~]"                                                 # torrent
    ),
    PICTURE: (
        rb"\xff\xd8\xff|\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR|GIF8[79]a"
        rb"|BM.{4}\x00{4}.{4}[\x0c\x28\x34\x38\x40\x6c\x7c]\x00{3}|8BPS\x00[\x01\x02]\x00{6}"
        rb"|\x00\x00[\x01\x02]\x00[\x01-\x40]\x00.{3}[\x00\xff]"        # ico, cur
        rb"|II[*+]\x00|MM\x00[*+]"                                      # tif, nef, cr2, arw, dng
        rb"|IIR[OS].{3}\x00|IIU\x00.{3}\x00|FUJIFILMCCD-RAW"            # orf, rw2, raf
        rb"|\x00\x00\x00\x0c(jP  |JXL )\r\n\x87\n|\xff\x4f\xff\x51\x00"                   # jp2, jxl
        rb"|v/1\x01\x02|gimp xcf |RIFF.{4}WEBP"
        rb"|.{4}ftyp(hei|hev|mif|msf|avi|crx)"                          # heic, avif, cr3
    ),
    FILM: (
        rb"(RIFF|RF64|BW64|FORM|RIFX).{4}" + _NAME + _NAME              # wav, avi, aiff
        + rb"|.{4}ftyp" + _NAME + rb"|.{4}(moov|mdat|free|wide|skip|pnot).{4}"            # mp4, mov
        rb"|OggS\x00[\x00-\x07]|fLaC[\x00\x80]\x00\x00\x22|MThd\x00\x00\x00\x06|#!AMR"
        rb"|MAC .[\x0b-\x11]|ID3[\x02-\x04].{2}[\x00-\x7f]{4}|wvpk.{4}.\x04"              # ape, mp3, wv
        rb"|\xff[\xe2-\xe7\xf0-\xff]"                                   # mp3, aac without a header
        rb"|\x1aE\xdf\xa3.{0,64}?\x42\x82"                              # mkv, webm
        rb"|\x00\x00\x01\xba[\x21-\x2f\x44-\x7f]|\x00\x00\x01\xb3.{4,150}?\x00\x00\x01"   # mpg
        rb"|0&\xb2u\x8ef\xcf\x11|FLV\x01[\x00-\x05]\x00\x00\x00\x09"    # wmv, wma, flv
    ),
    PACKED: (
        rb"\x1f\x8b\x08[\x00-\x1f]|BZh[1-9](1AY&SY|\x17rE8P\x90)|\xfd7zXZ\x00\x00[\x00-\x0f]"
        rb"|\x28\xb5\x2f\xfd|[\x50-\x5f]\*M\x18.{4}\x28\xb5\x2f\xfd"    # zst
        rb"|\x04\"M\x18[\x40-\x7f][\x40-\x70]|\x02!L\x18|\x1f\x9d[\x89-\x90]"             # lz4, Z
        rb"|\x5d\x00\x00.{2}(\xff{8}|.{5}\x00{3})"                      # lzma
        rb"|x[\x01\x5e\x9c\xda]|Rar!\x1a\x07(\x00.{2}\x73|\x01\x00)|7z\xbc\xaf\x27\x1c\x00"
        rb"|MSCF\x00{4}|!<arch>\n|\xed\xab\xee\xdb[\x03\x04]|.{257}ustar|.{32769}(CD001|BEA01)"
    ),
    PROGRAM: (
        rb"MZ|\x7fELF[\x01\x02][\x01\x02]\x01|\xca\xfe\xba\xbe\x00\x00|[\xce\xcf]\xfa\xed\xfe.\x00"
        rb"|\x00asm.\x00|dex\n0\d\d\x00"
    ),
    FONT: (
        rb"(\x00\x01\x00\x00|OTTO|true)\x00[\x01-\x80].{6}" + _NAME
        + rb"|ttcf\x00[\x01\x02]|wOF[F2](\x00\x01\x00\x00|OTTO|true|ttcf)"
    ),
}
_BEGINS_LIKE = re.compile(
    b"|".join(b"(?P<%s>%s)" % (kind.encode(), how) for kind, how in _BEGINNINGS.items()), re.DOTALL
)


def begins_like(data: bytes) -> str:
    """Whose signature is it?  One of the kinds above, or ``""`` if it is none at all."""
    found = _BEGINS_LIKE.match(data)
    return (found.lastgroup or "") if found is not None else ""


def kind_of(data: bytes, size: int = 0) -> str:
    """The same, only that what follows the signature has to go with it.

    *data* is the beginning of a file that is *size* bytes long, or all of it.
    """
    kind, size = begins_like(data), max(size, len(data))
    if not kind:
        return _without_signature(data, size)
    for start, goes_on in _MORE:
        if data.startswith(start):
            return kind if goes_on(data, size) else ""
    return kind


def is_only_begun(data: bytes) -> bool:
    """Is that what a program writes first, and corrects once it has written the rest?

    Some formats have to say at the beginning where their list of contents is, which
    comes last.
    """
    return (
        data.startswith(b"7z\xbc\xaf\x27\x1c") and data[8:32] == bytes(24)
        or data.startswith((b"II*\x00", b"MM\x00*")) and data[4:8] == bytes(4)
    )


def is_text(data: bytes) -> bool:
    """Does all of *data* read as text, in whatever encoding?"""
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        try:
            codecs.getincrementaldecoder("utf-16")().decode(data)     # may be cut off anywhere
            return True
        except UnicodeDecodeError:
            return False
    if b"\x00" in data:
        return False
    try:
        data[: len(data) - 3 if len(data) > 3 else None].decode("utf-8")
        return True
    except UnicodeDecodeError:
        pass
    # An older encoding: accented letters, but hardly any controls, and a line ends somewhere.
    controls = len(data) - len(data.translate(None, _CONTROLS))
    if controls * 50 >= len(data):
        return False
    return len(data) < 1000 or sum(map(data.count, (b" ", b"\n", b"\r"))) * 2000 >= len(data)


def _without_signature(data: bytes, size: int) -> str:
    if data[:1] == b"\x00" and data.lstrip(b"\x00")[:1] == b"\xff":
        # Not a few programs leave some empty space in front of the first sound.
        rest = data.lstrip(b"\x00")
        return FILM if _frames(rest, size - len(data) + len(rest)) else ""
    if _is_mpeg_stream(data):
        return FILM
    return PACKED if _is_old_tar(data) else ""


# --------------------------------------------------------------------------
# Does it go on like that?
# --------------------------------------------------------------------------
def _found(data: bytes, at: int, what: tuple[bytes, ...], size: int) -> bool:
    """Whether one of *what* is there - or may be, if that much has not been read."""
    return data.startswith(what, at) if at < len(data) else at < size


def _jpeg(data: bytes, size: int) -> bool:
    """The first part has a length, and there the next one begins."""
    at = 3
    while data[at : at + 1] == b"\xff":                           # filled up with those
        at += 1
    if not data[at : at + 1] or not (0xC0 <= data[at] <= 0xCF or 0xDB <= data[at] <= 0xFE):
        return False
    length = int.from_bytes(data[at + 1 : at + 3], "big")
    return length >= 2 and _found(data, at + 1 + length, (b"\xff",), size)


def _gif(data: bytes, size: int) -> bool:
    colours = 3 << (data[10] & 7) + 1 if len(data) > 10 and data[10] & 0x80 else 0
    return _found(data, 13 + colours, (b"!", b",", b";"), size)


def _tiff(data: bytes, size: int) -> bool:
    """The first list of properties is in order, if it is not too far away."""
    order = "<" if data[:1] == b"I" else ">"
    if data[2 if order == "<" else 3] == 0x2B:                    # for very large ones
        return data[4:8] in (b"\x08\x00\x00\x00", b"\x00\x08\x00\x00")
    if len(data) < 8:
        return False
    at, = struct.unpack_from(order + "I", data, 4)
    if at + 2 > len(data) or not at:
        return at + 2 <= size                                     # see is_only_begun()
    count, = struct.unpack_from(order + "H", data, at)
    tags = [
        struct.unpack_from(order + "H", data, entry)[0]
        for entry in range(at + 2, min(at + 2 + 12 * count, len(data) - 1), 12)
    ]
    in_order = sum(one <= other for one, other in zip(tags, tags[1:]))
    return at >= 8 and 0 < count < 4096 and in_order >= len(tags) * 3 // 4


def _pdf(data: bytes, size: int) -> bool:
    return re.search(rb"\d\s+\d+\s+obj\b", data[:16384]) is not None


def _ogg(data: bytes, size: int) -> bool:
    """The first page of a stream is a short one."""
    parts = data[26] if len(data) > 26 else 0
    return _found(data, 27 + parts + sum(data[27 : 27 + parts]), (b"OggS",), size)


def _frames(data: bytes, size: int) -> bool:
    """MP3 and AAC consist of short pieces that all begin alike."""
    at, found = 0, 0
    while found < 3 and at + 7 <= len(data):
        length = _frame_length(data, at)
        if not length:
            return False
        at, found = at + length, found + 1
    return found > 1 or (found == 1 and at == size)


_BITRATES = {
    # MPEG 1, layers I to III, and MPEG 2, layer I, and the other two; in kbit/s
    (1, 1): (0, 32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448),
    (1, 2): (0, 32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384),
    (1, 3): (0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320),
    (2, 1): (0, 32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224, 256),
    (2, 2): (0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160),
}


def _frame_length(data: bytes, at: int) -> int:
    """Up to the next one.  0 if there is no such frame."""
    if data[at] != 0xFF or data[at + 1] < 0xE0:
        return 0
    layer, version = 4 - (data[at + 1] >> 1 & 3), data[at + 1] >> 3 & 3
    if layer == 4:                                                # AAC
        length = (data[at + 3] & 3) << 11 | data[at + 4] << 3 | data[at + 5] >> 5
        return length if data[at + 1] >= 0xF0 and length > 7 else 0
    rate, sampling = data[at + 2] >> 4, data[at + 2] >> 2 & 3
    if version == 1 or rate in (0, 15) or sampling == 3:
        return 0
    first = version == 3                                          # MPEG 1
    bits = _BITRATES[(1, layer) if first else (2, 1 if layer == 1 else 2)][rate] * 1000
    hertz = (44100, 48000, 32000)[sampling] // {3: 1, 2: 2, 0: 4}[version]
    padding = data[at + 2] >> 1 & 1
    if layer == 1:
        return (12 * bits // hertz + padding) * 4
    return (144 if layer == 2 or first else 72) * bits // hertz + padding


def _gzip(data: bytes, size: int) -> bool:
    if len(data) > 12 and data[3] & 4:                            # there is something extra
        at, end = 12, 12 + int.from_bytes(data[10:12], "little")
        while at + 4 <= min(end, len(data)):
            at += 4 + int.from_bytes(data[at + 2 : at + 4], "little")
        if end >= len(data):
            return end < size
        if at != end:
            return False
        data = data[:3] + bytes((data[3] & ~4,)) + data[4:10] + data[end : end + 4096]
    return _inflates(data, size)


def _inflates(data: bytes, size: int) -> bool:
    """As far as there is anything of it."""
    try:
        zlib.decompressobj(wbits=47).decompress(data[:4096], 65536)      # either kind of header
        return True
    except zlib.error:
        return False


def _xz(data: bytes, size: int) -> bool:
    return data[8:12] == zlib.crc32(data[6:8]).to_bytes(4, "little")


def _7z(data: bytes, size: int) -> bool:
    return is_only_begun(data) or data[8:12] == zlib.crc32(data[12:32]).to_bytes(4, "little")


def _zstd(data: bytes, size: int) -> bool:
    """One block after the other, none longer than 128 KB."""
    if len(data) < 9 or data[4] & 8:
        return False
    single, content_size = data[4] >> 5 & 1, data[4] >> 6
    at = 5 + (not single) + (0, 1, 2, 4)[data[4] & 3] + (single, 2, 4, 8)[content_size]
    for _block in range(4):
        if at + 3 > len(data):
            return at + 3 <= size
        header = int.from_bytes(data[at : at + 3], "little")
        kind, length = header >> 1 & 3, header >> 3
        if kind == 3 or length > 1 << 17:
            return False
        at += 3 + (1 if kind == 1 else length)
        if header & 1:                                            # the last one
            return at <= size
    return True


def _program(data: bytes, size: int) -> bool:
    """For Windows, or for DOS: that one has a header of a sensible size."""
    if len(data) < 64:
        return False
    more, = struct.unpack_from("<I", data, 60)
    if data[more : more + 2] in (b"PE", b"NE", b"LE", b"LX"):
        return True
    rest, _pages, _moved, header = struct.unpack_from("<4H", data, 2)
    return rest < 512 and header < 1024


def _mpeg(data: bytes, size: int) -> bool:
    """The first part is short, and the next one begins as they all do."""
    newer = data[4] >= 0x40
    if len(data) < 14:
        return False
    return data.startswith(b"\x00\x00\x01", 14 + (data[13] & 7) if newer else 12)


def _is_old_tar(data: bytes) -> bool:
    """The oldest kind has no signature, only a checksum."""
    noted = re.fullmatch(rb" *([0-7]{1,7})[ \x00]*", data[148:156])
    return noted is not None and len(data) >= 512 and (
        int(noted[1], 8) == sum(data[:148]) + 8 * 32 + sum(data[156:512])
    )


def _is_mpeg_stream(data: bytes) -> bool:
    """From a camera or a TV card: packets of equal length that start with the same byte."""
    return any(
        len(data) > start + 2 * step and data[start : start + 2 * step + 1 : step] == b"GGG"
        for start, step in ((0, 188), (4, 192))
    )


_MORE: tuple[tuple[bytes, Callable[[bytes, int], bool]], ...] = (
    (b"\xff\xd8\xff", _jpeg), (b"GIF8", _gif), (b"II*\x00", _tiff), (b"MM\x00*", _tiff),
    (b"II+\x00", _tiff), (b"MM\x00+", _tiff), (b"%PDF", _pdf), (b"OggS", _ogg),
    (b"\x00\x00\x01\xba", _mpeg),
    (b"\x1f\x8b", _gzip), (b"x\x01", _inflates), (b"x\x5e", _inflates),
    (b"x\x9c", _inflates), (b"x\xda", _inflates),
    (b"\xfd7zXZ", _xz), (b"7z\xbc\xaf", _7z), (b"(\xb5/\xfd", _zstd), (b"MZ", _program),
    (b"\xff\x4f\xff\x51", lambda data, size: True), (b"\xff", _frames),
)
