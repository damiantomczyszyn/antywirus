"""Does a file's content match what its name promises?

Encryption destroys two things at once: the content turns into noise, and the
signature every common format starts with disappears.  A ``.pdf`` that is random
bytes and does not begin with ``%PDF`` is therefore telling on its own - without
having to know what the file looked like before.  That matters, because the
documents worth protecting were usually there long before protection was
switched on.

High entropy alone proves nothing: photos, archives and modern office documents
are all close to 8 bits per byte.  Nor does a low one: a short file cannot reach
8 bits, and noise written down in letters and digits (base64) passes for text.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import functools
import math
import re
from collections import Counter

__all__ = [
    "claims_a_type", "content_fits_name", "decoded_length", "encoded_noise", "expected_end",
    "falls_apart",
    "is_program", "is_recognised", "is_text", "is_wiped", "known_extension", "noise_level",
]

#: Formats recognised by how they start.
_STARTS: tuple[bytes, ...] = (
    b"PK\x03\x04", b"PK\x05\x06",                                # zip, docx, odt, jar, epub
    b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",                         # doc, xls, msi, encrypted docx
    b"%PDF", b"%!PS", b"\xc5\xd0\xd3\xc6",                       # pdf, ps, eps
    b"{\\rtf", b"!BDN", b"SQLite format 3\x00",                  # rtf, pst, sqlite
    b"\x03\xd9\xa2\x9a", b"BLENDER", b"gimp xcf", b"AT&TFORM",   # kdbx, blend, xcf, djvu
    b"\xe4\x52\x5c\x7b\x8c\xd8\xa7\x4d", b"\x06\x06\xed\xf5",    # one, indd
    b"\xff\xd8\xff", b"\x89PNG", b"GIF8", b"BM", b"8BPS", b"\x00\x00\x01\x00",
    b"II*\x00", b"MM\x00*", b"II+\x00", b"MM\x00+",              # tif, nef, cr2, arw, dng
    b"IIRO", b"IIRS", b"IIU\x00", b"FUJIFILMCCD-RAW",            # orf, rw2, raf
    b"\x00\x00\x00\x0cjP", b"\x00\x00\x00\x0cJXL", b"\xff\x0a", b"v/1\x01",       # jp2, jxl, exr
    b"RIFF", b"OggS", b"fLaC", b"ID3", b"FORM", b"MThd", b"#!AMR", b"MAC ", b"wvpk",
    b"\xff\xfb", b"\xff\xf3", b"\xff\xf2", b"\xff\xfa", b"\xff\xe3", b"\xff\xf1", b"\xff\xf9",
    b"\x1aE\xdf\xa3", b"\x00\x00\x01\xba", b"\x00\x00\x01\xb3", b"0&\xb2u", b"FLV\x01",
    b"\x1f\x8b", b"BZh", b"\xfd7zXZ", b"(\xb5/\xfd", b"\x04\"M\x18", b"\x5d\x00\x00", b"\x1f\x9d",
    b"x\x01", b"x\x9c", b"x\xda",                                 # zlib, by itself
    b"Rar!", b"7z\xbc\xaf\x27\x1c", b"MSCF", b"!<arch>\n", b"\xed\xab\xee\xdb",
    b"MZ", b"\x7fELF", b"\xca\xfe\xba\xbe", b"\xcf\xfa\xed\xfe", b"\x00asm", b"dex\n",
    b"\x00\x01\x00\x00Standard", b"AC10", b"AutoCAD Binary DXF",                  # mdb, dwg, dxf
    b"\x00\x01\x00\x00\x00", b"OTTO", b"ttcf", b"wOFF", b"wOF2",                  # fonts
    b"\x89HDF", b"\x93NUMPY", b"bplist00", b"\xde\x12\x04\x95", b"d8:announce",
)

#: Of those, the ones that no text starts with.
_NOT_TEXT = tuple(start for start in _STARTS if any(b < 32 or b > 126 for b in start))

#: The same for those that have their signature further on: ``(offset, bytes)``.
_FURTHER_ON: tuple[tuple[int, bytes], ...] = (
    (4, b"ftyp"), (4, b"moov"), (4, b"mdat"), (4, b"free"), (4, b"wide"), (4, b"skip"),
    (257, b"ustar"), (60, b"BOOKMOBI"), (32769, b"CD001"), (32769, b"BEA01"),
)

#: Extensions whose content always starts with one of the signatures above, or is text.
_BINARY = frozenset(
    ".zip .docx .xlsx .pptx .docm .xlsm .xlsb .pptm .dotx .xltx .potx .ppsx .vsdx .odt .ods .odp "
    ".odg .odb .ott .ots .otp .epub .mobi .azw3 .cbz .cbr .djvu .xps .jar .apk .doc .xls .ppt "
    ".vsd .pub .mpp .msg .one .msi .pdf .ps .eps .ai .indd .rtf .pst .sqlite .sqlite3 .kdbx .kdb "
    ".jpg .jpeg .png .gif .bmp .tif .tiff .psd .psb .ico .webp .jp2 .jxl .exr .xcf .kra .ora "
    ".nef .cr2 .cr3 .arw .dng .orf .rw2 .raf .pef .srw .heic .heif .avif "
    ".wav .avi .ogg .oga .ogv .opus .flac .mp3 .aac .aif .aiff .mid .midi .amr .ape .wv .mp4 .m4a "
    ".m4b .m4v .mov .3gp .mkv .mka .webm .mpg .mpeg .vob .ts .mts .m2ts .wmv .wma .flv "
    ".gz .tgz .bz2 .xz .zst .lz4 .rar .7z .tar .iso .exe .dll .mdb .accdb .dwg .dxf .blend .3mf "
    ".fcstd .kmz .mscz .ttf .otf .woff .woff2 .svg .plist".split()
)

#: Extensions of plain text.
_TEXT = frozenset(
    ".txt .text .csv .tsv .md .markdown .rst .adoc .org .json .jsonl .geojson .ipynb .xml .html "
    ".htm .xhtml .css .scss .less .js .mjs .cjs .jsx .tsx .vue .py .c .cc .cxx .h .cpp .hpp .cs "
    ".java .go .rs .rb .php .pl .r .jl .f90 .pas .bas .vbs .asm .scala .dart .hs .tcl .sh .bash "
    ".bat .cmd .ps1 .ini .cfg .conf .toml .yaml .yml .log .sql .tex .bib .srt .vtt .ass .eml "
    ".mbox .ics .vcf .gpx .kml .opml .diff .patch .po .ino .lua .kt .kts .gradle .swift "
    ".properties .env .ovpn .fodt .fods .scad .gcode .step .stp .kicad_pcb .kicad_sch".split()
)

#: Bytes that do not occur in a text, whatever its encoding.
_CONTROLS = bytes(set(range(32)) - set(b"\t\n\r\f\x1b"))


# --------------------------------------------------------------------------
# What the name says
# --------------------------------------------------------------------------
def _suffix(path: str) -> tuple[str, str]:
    """``("/a/b.txt", ".locked")`` for ``/a/b.txt.locked``."""
    stem, dot, ext = path.rpartition(".")
    if not dot or "/" in ext or "\\" in ext or not stem or stem[-1] in "/\\":
        return path, ""
    return stem, f".{ext.lower()}"


def claims_a_type(name: str) -> bool:
    """Does the last extension of *name* say what has to be in the file?"""
    ext = _suffix(name)[1]
    return ext in _BINARY or ext in _TEXT


def known_extension(path: str) -> str:
    """The extension that says what a file holds, or ``""``.

    An unknown last extension is looked through once, because that is exactly
    what gets appended: ``umowa.docx.locked`` still claims to be a ``.docx``.
    """
    stem, ext = _suffix(path)
    if ext in _BINARY or ext in _TEXT:
        return ext
    inner = _suffix(stem)[1] if ext else ""
    return inner if inner in _BINARY or inner in _TEXT else ""


# --------------------------------------------------------------------------
# What the content says
# --------------------------------------------------------------------------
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
    # An older single-byte encoding: accented letters, but hardly any controls.
    controls = len(data) - len(data.translate(None, _CONTROLS))
    return controls * 50 < len(data)


def _is_mpeg_stream(data: bytes) -> bool:
    """From a camera or a TV card: packets of equal length that start with the same byte."""
    return any(
        len(data) > start + 2 * step and data[start : start + 2 * step + 1 : step] == b"GGG"
        for start, step in ((0, 188), (4, 192))
    )


def content_fits_name(path: str, data: bytes) -> bool | None:
    """Is *data* the kind of content *path* claims to hold?

    ``None`` when the name makes no claim that could be checked.  A picture saved
    under the wrong picture extension fits, and so does a compressed web page: what
    counts is whether the content is recognisable at all.
    """
    ext = known_extension(path)
    if not ext or not data:
        return None
    if ext in _TEXT:
        return is_text(data) or data.startswith(_NOT_TEXT)
    return is_recognised(data)


def is_recognised(data: bytes) -> bool:
    """Does *data* start like any known format, or read as text?"""
    return (
        data.startswith(_STARTS)
        or any(data.startswith(magic, at) for at, magic in _FURTHER_ON)
        or _is_mpeg_stream(data)
        or is_text(data)
    )


def is_program(data: bytes) -> bool:
    """Native executable (Windows PE or Linux ELF)."""
    return data[:2] == b"MZ" or data[:4] == b"\x7fELF"


def is_wiped(data: bytes) -> bool:
    """Nothing but one and the same meaningless byte, zeros as a rule."""
    return len(data) >= 16 and not data.strip(data[:1]) and not 32 < data[0] < 127


# --------------------------------------------------------------------------
# Noise
# --------------------------------------------------------------------------
def noise_level(data: bytes) -> float:
    """How close *data* comes to pure noise, from 0 to 8.

    That is its entropy, only that short data is measured by what noise of the same
    length has: 90 bytes cannot have more than 6.5 bits, however well they have been
    encrypted.
    """
    return _compared_to_noise(data, 256) if len(data) > 1 else 0.0


def _compared_to_noise(data: bytes, symbols: int) -> float:
    total = len(data)
    entropy = math.log2(total) - sum(n * math.log2(n) for n in Counter(data).values()) / total
    return 8.0 * entropy / _entropy_of_noise(total, symbols)


@functools.lru_cache(maxsize=2048)
def _entropy_of_noise(length: int, symbols: int) -> float:
    """What to expect of that many symbols picked at random."""
    if length > 8 * symbols:
        return math.log2(symbols) - (symbols - 1) / (2 * length * math.log(2))
    share = 1 / symbols
    chance, expected = (1 - share) ** length, 0.0
    for times in range(1, min(length, 80) + 1):          # that one symbol turns up
        chance *= (length - times + 1) / times * share / (1 - share)
        expected += chance * times * math.log2(times)
    return math.log2(length) - symbols * expected / length


#: What base64 and hex are written in, with line breaks, and what they are looked for with.
_CODE = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/-_\r\n"
_ONLY_CODE = bytes(byte if byte in _CODE else 32 for byte in range(256))
_SHORTEST_CODE = 160

#: What encodes noise for a good reason: keys, certificates, somebody's own secrets.
_KNOWN_WRAPPING = re.compile(rb"\s*(-----BEGIN (?!PGP MESSAGE|AGE ENCR)|\$ANSIBLE_VAULT;)")


def encoded_noise(data: bytes) -> float:
    """:func:`noise_level` of what is in a file holding little more than base64 or hex.

    0.0 for anything else, and also for a picture, an archive or a text that somebody
    has encoded: the question is whether anything meaningful is left.
    """
    word = _code_word(data)
    if not word or data.startswith(_STARTS) or _KNOWN_WRAPPING.match(data):
        return 0.0                           # PostScript spells out its pictures, too
    if _bits(word) == 6:
        content = base64.b64decode(word[: len(word) // 4 * 4])
    else:
        word = word.lower()
        content = binascii.unhexlify(word[: len(word) // 2 * 2])
    return 0.0 if is_recognised(content) else _compared_to_noise(word, 1 << _bits(word))


def decoded_length(data: bytes, size: int) -> int:
    """How long is what a file of that *size* holds in base64 or hex, if it goes on like *data*?"""
    word = _code_word(data)
    # At the end of what has been read there may be one letter more or less of a line.
    return len(word) * _bits(word) * size // (8 * len(data)) + (size - len(data)) // len(data)


def _code_word(data: bytes) -> bytes:
    """The one endless word that is most of the file, without line breaks, or nothing."""
    if data[len(data) // 4 : len(data) * 3 // 4].translate(None, _CODE):
        return b""
    word = max(data.translate(_ONLY_CODE).split(b" "), key=len)
    if len(word) < max(_SHORTEST_CODE, len(data) * 3 // 4):
        return b""
    return word.translate(bytes.maketrans(b"-_", b"+/"), b"\r\n")


def _bits(word: bytes) -> int:
    """How much one letter of it stands for."""
    return 6 if word.translate(None, b"0123456789abcdefABCDEF") else 4


# --------------------------------------------------------------------------
# Documents whose beginning was left alone
# --------------------------------------------------------------------------
def falls_apart(data: bytes) -> bool:
    """Does it start like an ordinary document, but not go on like one?

    Leaving the beginning alone is an easy way for ransomware not to be noticed by it.
    But most formats say where their next part begins, and there has to be one.  A file
    that ends too early does not count, nor does one where only zeros follow: that part
    may not have been written yet.
    """
    if data.startswith(b"PK\x03\x04"):
        return _zip_falls_apart(data)
    if data.startswith(b"\xff\xd8\xff"):
        return _jpeg_falls_apart(data)
    if data.startswith(b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR"):
        return _parts_fall_apart(data, 8, 12)
    if data.startswith(b"ftyp", 4):                               # mp4, mov, heic
        return _parts_fall_apart(data, 0, 0)
    if data.startswith(b"{\\rtf"):
        return not is_text(data)
    if data.startswith(b"\xd0\xcf\x11\xe0"):
        return data[28:30] not in (b"\xfe\xff", b"")
    if data.startswith(b"SQLite format 3\x00"):
        return data[21:24] not in (b"@  ", b"")
    return False


_NOTHING = bytes(4)


def _zip_falls_apart(data: bytes) -> bool:
    at = 0
    while at + 30 <= len(data) and data.startswith(b"PK\x03\x04", at):
        packed = int.from_bytes(data[at + 18 : at + 22], "little")
        names = int.from_bytes(data[at + 26 : at + 28], "little")
        more = int.from_bytes(data[at + 28 : at + 30], "little")
        if not names or b"\x00" in data[at + 30 : at + 30 + names].rstrip(b"\x00"):
            return True
        if data[at + 6] & 8 or packed == 0xFFFFFFFF:
            return False                     # does not say how long this part is
        at += 30 + names + more + packed
    return at + 4 <= len(data) and not data.startswith((b"PK", _NOTHING), at)


def _parts_fall_apart(data: bytes, at: int, extra: int) -> bool:
    """Parts that begin with their length and a name of four letters."""
    while at + 8 <= len(data):
        size, kind = int.from_bytes(data[at : at + 4], "big"), data[at + 4 : at + 8]
        if not re.fullmatch(rb"[A-Za-z0-9 \xa9-]{4}", kind):
            return kind != _NOTHING
        if not extra and size < 8:
            return False                     # "until the end", or a longer number follows
        at += size + extra
    return False


#: What a proper picture goes on with.  Without it there is nothing to go by.
_JPEG_PARTS = (
    b"JFIF\x00", b"Exif\x00", b"http:", b"ICC_PROFILE", b"Photoshop", b"Adobe", b"MPF\x00",
)

#: Within the picture itself, 0xFF is only ever followed by one of a few bytes.
_NOT_JPEG = re.compile(rb"\xff[^\x00\xff\xc0-\xc4\xd0-\xdb\xdd\xe0-\xef\xfe]")


def _jpeg_falls_apart(data: bytes) -> bool:
    if not data.startswith(_JPEG_PARTS, 6) and data[3:5] != b"\xdb\x00":
        return False
    at = 2
    while at + 4 <= len(data):
        if data[at] != 0xFF or data[at + 1] < 0xC0:
            return not data.startswith(_NOTHING, at)
        length = int.from_bytes(data[at + 2 : at + 4], "big")
        if data[at + 1] == 0xDA:                                  # here the picture begins
            picture = data[at + 2 + length :].partition(b"\xff\xd9")[0]
            return len(_NOT_JPEG.findall(picture)) >= 2
        at += 1 if data[at + 1] == 0xFF else 2 + length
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
