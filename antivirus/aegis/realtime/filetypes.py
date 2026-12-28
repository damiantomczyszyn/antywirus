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
And whoever only wants to destroy need not leave any noise: the same picture in
the place of every document will do.
"""

from __future__ import annotations

import base64
import binascii
import functools
import math
import os
import re
from collections import Counter
from collections.abc import Iterator

from .formats import (
    DOCUMENT,
    FILM,
    FONT,
    PACKED,
    PICTURE,
    PROGRAM,
    TEXT,
    ZIP,
    begins_like,
    is_text,
    kind_of,
)
from .structure import expected_end, falls_apart

__all__ = [
    "claims_a_type", "content_fits_name", "content_kind", "decoded_length", "does_not_belong",
    "encoded_noise", "expected_end", "falls_apart", "is_program", "is_recognised", "is_text",
    "is_wiped", "known_extension", "locked_in", "noise_level",
]

#: What a file with such an extension may hold.  Where a type has been replaced by another,
#: both are in use, and programs do not mind if one bears the name of the other.
_KINDS: dict[str, frozenset[str]] = {
    extension: frozenset(kinds) for kinds, extensions in (
        # Word and Excel keep a document with a password in a file of the old type.
        ((ZIP, DOCUMENT),
         ".docx .xlsx .pptx .docm .xlsm .xlsb .pptm .dotx .xltx .potx .ppsx .vsdx .odt .ods .odp "
         ".odg .odb .ott .ots .otp"),
        ((DOCUMENT, ZIP, PACKED, TEXT), ".doc .xls .ppt .pub .msg .ps .eps .ai .dxf .plist"),
        ((DOCUMENT, PACKED),
         ".pdf .rtf .vsd .mpp .one .msi .indd .djvu .mobi .azw3 .pst .sqlite .sqlite3 .mdb .accdb "
         ".kdbx .kdb .dwg .blend"),
        ((PACKED, ZIP),
         ".zip .gz .tgz .bz2 .xz .zst .lz4 .rar .7z .tar .iso .epub .cbz .cbr .xps .jar .apk .3mf "
         ".fcstd .kmz .mscz .kra .ora"),
        ((PICTURE, PACKED),
         ".jpg .jpeg .png .gif .bmp .tif .tiff .psd .psb .ico .webp .jp2 .jxl .exr .xcf .nef .cr2 "
         ".cr3 .arw .dng .orf .rw2 .raf .pef .srw"),
        ((PICTURE, FILM), ".heic .heif .avif"),
        ((FILM,),
         ".wav .avi .ogg .oga .ogv .opus .flac .mp3 .aac .aif .aiff .mid .midi .amr .ape .wv .mp4 "
         ".m4a .m4b .m4v .mov .3gp .mkv .mka .webm .mpg .mpeg .vob .m2ts .wmv .wma .flv"),
        ((FILM, TEXT), ".ts .mts"),              # or TypeScript
        ((TEXT, PACKED), ".svg"),
        ((PROGRAM,), ".exe .dll"),
        ((FONT,), ".ttf .otf .woff .woff2"),
        # A web page may have been compressed for the server, which keeps the name.
        ((TEXT, PACKED, ZIP, DOCUMENT),
         ".txt .text .csv .tsv .md .markdown .rst .adoc .org .json .jsonl .geojson .ipynb .xml "
         ".html .htm .xhtml .css .scss .less .js .mjs .cjs .jsx .tsx .vue .py .c .cc .cxx .h .cpp "
         ".hpp .cs .java .go .rs .rb .php .pl .r .jl .f90 .pas .bas .vbs .asm .scala .dart .hs "
         ".tcl .sh .bash .bat .cmd .ps1 .ini .cfg .conf .toml .yaml .yml .log .sql .tex .bib .srt "
         ".vtt .ass .eml .mbox .ics .vcf .gpx .kml .opml .diff .patch .po .ino .lua .kt .kts "
         ".gradle .swift .properties .env .ovpn .fodt .fods .scad .gcode .step .stp .kicad_pcb "
         ".kicad_sch"),
    ) for extension in extensions.split()
}

#: Of those, the ones that are nothing but text.
_ONLY_TEXT = frozenset(
    extension for extension, kinds in _KINDS.items() if TEXT in kinds and extension not in
    ".doc .xls .ppt .pub .msg .ps .eps .ai .dxf .plist .ts .mts".split()
)

#: Shorter than that, unknown content says nothing.
_SHORTEST_UNKNOWN = 1024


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
    return ext in _KINDS


def known_extension(path: str) -> str:
    """The extension that says what a file holds, or ``""``.

    An unknown last extension is looked through once, because that is exactly
    what gets appended: ``umowa.docx.locked`` still claims to be a ``.docx``.
    """
    stem, ext = _suffix(path)
    if ext in _KINDS:
        return ext
    inner = _suffix(stem)[1] if ext else ""
    return inner if inner in _KINDS else ""


# --------------------------------------------------------------------------
# What the content says
# --------------------------------------------------------------------------
def content_fits_name(path: str, data: bytes, size: int = 0) -> bool | None:
    """Is *data* the kind of content *path* claims to hold?

    ``None`` when the name makes no claim that could be checked.  What counts is whether
    the content is recognisable at all.  Whether a picture is what somebody who opens a
    contract expects is another question: see :func:`does_not_belong`.
    """
    if not known_extension(path) or not data:
        return None
    return bool(content_kind(data, size, path))


def content_kind(data: bytes, size: int = 0, path: str = "") -> str:
    """What is in a file that begins with *data*?  See :mod:`~aegis.realtime.formats`;
    ``""`` stands for something unknown, which noise is."""
    if data.startswith(b"\xff\n") and path[-4:].lower() == ".jxl":
        return PICTURE                       # that is too short to be believed anywhere else
    return kind_of(data, size) or (TEXT if is_text(data) else "")


def is_recognised(data: bytes, size: int = 0) -> bool:
    """Is *data* the beginning of a file in any known format, or a text?"""
    return bool(content_kind(data, size))


def does_not_belong(path: str, data: bytes, kind: str) -> bool:
    """Is this *kind* of content something that nobody keeps under such a name?

    A program for contracts cannot open a photo, nor one for photos a text.  If there was
    a document before, it is gone.  Only the last extension counts here: what is in
    ``zdjecie.jpg.xmp`` are notes about the photo.
    """
    extension = _suffix(path)[1]
    kinds = _KINDS.get(extension)
    if kinds is None or not data or kind in kinds:
        return False
    if kind == TEXT:                         # "%PDF-1.7", and nothing else so far?
        return begins_like(data) not in kinds and not _is_kept_elsewhere(extension, data)
    return bool(kind) or (extension not in _ONLY_TEXT and len(data) >= _SHORTEST_UNKNOWN)


def _is_kept_elsewhere(extension: str, data: bytes) -> bool:
    """Does this text say where the document is, in the place of the document itself?

    Git LFS and git-annex work like that, and where there are no symbolic links, git writes
    down where one would lead to.
    """
    if data.startswith((b"version https://git-lfs.github.com/", b"/annex/objects/")):
        return True
    beginning = data[:1024].lower().splitlines()[:3]
    return any(b"/" in line and line.endswith(extension.encode()) for line in beginning)


def locked_in(data: bytes) -> str | None:
    """The first file in a zip archive that takes a password to open, by its name in there.

    ``None`` if this is no such archive.  The names themselves are not encrypted.
    """
    if not data.startswith(b"PK\x03\x04") or len(data) < 31 or not data[6] & 1:
        return None
    name = data[30 : 30 + int.from_bytes(data[26:28], "little")]
    return name.decode("utf-8", "replace") if data[7] & 8 else os.fsdecode(name)


def is_program(data: bytes) -> bool:
    """Native executable (Windows PE or Linux ELF)."""
    return data[:2] == b"MZ" or data[:4] == b"\x7fELF"


def is_wiped(data: bytes) -> bool:
    """Nothing but the same few meaningless bytes over and over, zeros as a rule."""
    if len(data) < 16:
        return False
    if not data.strip(data[:1]):
        return not 32 < data[0] < 127
    step = data.find(data[:8], 1, 72)        # 0xDEADBEEF, or a longer pattern
    if step < 0 or step * 4 > len(data) or not data.startswith(data[step:]):
        return False
    return not is_text(data[:step]) or not any(32 < byte < 127 for byte in data[:step])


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


#: What base64 is written in, with line breaks, and what it is looked for with.  Hex and
#: base32 make do with a part of that.
_CODE = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/-_\r\n"
_ONLY_CODE = bytes(byte if byte in _CODE else 32 for byte in range(256))
_SHORTEST_CODE = 160

#: Base85 takes nearly everything that can be printed.
_PRINTED = bytes(range(33, 127)) + b"\r\n"
_ONLY_PRINTED = bytes(byte if byte in _PRINTED else 32 for byte in range(256))

#: Bytes one by one: ``de ad be ef``, or with colons.
_BYTE_BY_BYTE = re.compile(rb"\s*(?:[0-9a-fA-F]{2}[ :]\s*){12}")

#: Lists of checksums and the like come close to it, with letters, digits and commas.
#: They reach 7.55 at most, and noise 7.75 at least.
_NOISE_IN_85 = 7.65

#: So many bytes are written in so many letters.
_RATIO = {16: (1, 2), 32: (5, 8), 64: (3, 4), 85: (4, 5)}

#: What encodes noise for a good reason: keys, certificates, somebody's own secrets.
_KNOWN_WRAPPING = re.compile(rb"\s*(-----BEGIN (?!PGP MESSAGE|AGE ENCR)|\$ANSIBLE_VAULT;)")


def encoded_noise(data: bytes) -> float:
    """:func:`noise_level` of what is in a file holding little more than base64, base32,
    base85 or hex.

    0.0 for anything else, and also for a picture, an archive or a text that somebody
    has encoded: the question is whether anything meaningful is left.
    """
    word, letters = _code_word(data)
    if not word or begins_like(data) or _KNOWN_WRAPPING.match(data):
        return 0.0                           # PostScript spells out its pictures, too
    level = _compared_to_noise(word, letters)
    if letters == 85 and level < _NOISE_IN_85:
        return 0.0
    return 0.0 if any(map(is_recognised, _decoded(word, letters))) else level


def decoded_length(data: bytes, size: int) -> int:
    """How long is what a file of that *size* holds in one of these, if it goes on like *data*?"""
    word, letters = _code_word(data)
    some, many = _RATIO[letters]
    # At the end of what has been read there may be one letter more or less of a line.
    return len(word) * some * size // (many * len(data)) + (size - len(data)) // len(data)


def _code_word(data: bytes) -> tuple[bytes, int]:
    """The one endless word that is most of the file, without line breaks, or nothing, and
    how many letters it is written in."""
    if _BYTE_BY_BYTE.match(data):
        data = data.translate(None, b" :\t")
    middle, only, letters = data[len(data) // 4 : len(data) * 3 // 4], _ONLY_CODE, 64
    if middle.translate(None, _CODE):
        if b" " in middle or middle.translate(None, _PRINTED):
            return b"", 64
        only, letters = _ONLY_PRINTED, 85
    word = max(data.translate(only).split(b" "), key=len)
    if len(word) < max(_SHORTEST_CODE, len(data) * 3 // 4):
        return b"", 64
    word = word.translate(None, b"\r\n")
    if letters == 64:
        if not word.translate(None, b"0123456789abcdefABCDEF"):
            return word.lower(), 16
        if not word.upper().translate(None, b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"):
            return word.upper(), 32
        word = word.translate(bytes.maketrans(b"-_", b"+/"))
    return word, letters


def _decoded(word: bytes, letters: int) -> Iterator[bytes]:
    """What it may stand for: there is more than one way to write base85."""
    some, many = _RATIO[letters]
    for decode in {
        16: (binascii.unhexlify,), 32: (base64.b32decode,), 64: (base64.b64decode,),
        85: (base64.b85decode, base64.a85decode),
    }[letters]:
        try:
            yield decode(word[: len(word) // (many * 4) * many * 4])
        except ValueError:                   # not in this alphabet
            continue

