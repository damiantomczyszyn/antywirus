"""Does a file's content match what its name promises?

Encryption destroys two things at once: the content turns into noise, and the
signature every common format starts with disappears.  A ``.pdf`` that is random
bytes and does not begin with ``%PDF`` is therefore telling on its own - without
having to know what the file looked like before.  That matters, because the
documents worth protecting were usually there long before protection was
switched on.

High entropy alone proves nothing: photos, archives and modern office documents
are all close to 8 bits per byte.
"""

from __future__ import annotations

__all__ = ["content_fits_name", "is_program", "is_recognised", "known_extension"]

#: Formats recognised by how they start: ``(offset, bytes)``.
_MAGIC: tuple[tuple[int, bytes], ...] = (
    (0, b"PK\x03\x04"), (0, b"PK\x05\x06"),                      # zip, docx, odt, jar, epub
    (0, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"),                    # doc, xls, msi, encrypted docx
    (0, b"%PDF"), (0, b"%!PS"), (0, b"\xc5\xd0\xd3\xc6"),        # pdf, ps, eps
    (0, b"{\\rtf"), (0, b"!BDN"), (0, b"SQLite format 3\x00"),   # rtf, pst, sqlite
    (0, b"\xff\xd8\xff"), (0, b"\x89PNG"), (0, b"GIF8"), (0, b"BM"),
    (0, b"II*\x00"), (0, b"MM\x00*"), (0, b"8BPS"), (0, b"\x00\x00\x01\x00"),
    (0, b"RIFF"), (0, b"OggS"), (0, b"fLaC"), (0, b"ID3"), (0, b"FORM"),
    (0, b"\xff\xfb"), (0, b"\xff\xf3"), (0, b"\xff\xf2"), (0, b"\xff\xfa"), (0, b"\xff\xf1"),
    (4, b"ftyp"), (4, b"moov"), (4, b"mdat"), (4, b"free"), (4, b"wide"),
    (0, b"\x1aE\xdf\xa3"), (0, b"\x00\x00\x01\xba"), (0, b"\x00\x00\x01\xb3"), (0, b"0&\xb2u"),
    (0, b"\x1f\x8b"), (0, b"BZh"), (0, b"\xfd7zXZ"), (0, b"(\xb5/\xfd"), (0, b"\x04\"M\x18"),
    (0, b"Rar!"), (0, b"7z\xbc\xaf\x27\x1c"), (257, b"ustar"),
    (0, b"MZ"), (0, b"\x7fELF"), (0, b"\x00\x01\x00\x00Standard"), (0, b"AC10"),
)

#: Extensions whose content always starts with one of the signatures above.
_BINARY = frozenset(
    ".zip .docx .xlsx .pptx .docm .xlsm .odt .ods .odp .epub .jar .apk .doc .xls .ppt .msi "
    ".pdf .ps .eps .ai .rtf .pst .sqlite .jpg .jpeg .png .gif .bmp .tif .tiff .psd .ico .webp "
    ".nef .cr2 .arw .dng .heic .avif .wav .avi .ogg .opus .flac .mp3 .aac .mp4 .m4a .m4v .mov "
    ".mkv .webm .mpg .mpeg .wmv .wma .gz .tgz .bz2 .xz .zst .rar .7z .tar .exe .dll .mdb "
    ".accdb .dwg".split()
)

#: Extensions of plain text.
_TEXT = frozenset(
    ".txt .csv .tsv .md .rst .json .xml .html .htm .css .js .jsx .ts .tsx .py .c .h .cpp .hpp "
    ".cs .java .go .rs .rb .php .sh .bat .cmd .ps1 .ini .cfg .conf .toml .yaml .yml .log .sql "
    ".tex .srt .svg .eml .ics .vcf .ino .lua .kt .swift .properties .env".split()
)


def _suffix(path: str) -> tuple[str, str]:
    """``("/a/b.txt", ".locked")`` for ``/a/b.txt.locked``."""
    stem, dot, ext = path.rpartition(".")
    if not dot or "/" in ext or "\\" in ext or not stem or stem[-1] in "/\\":
        return path, ""
    return stem, f".{ext.lower()}"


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


def _is_text(data: bytes) -> bool:
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return True
    sample = data[:4096]
    if b"\x00" in sample:
        return False
    try:
        sample[: len(sample) - 3 if len(sample) > 3 else None].decode("utf-8")
        return True
    except UnicodeDecodeError:
        pass
    # An older single-byte encoding: accented letters, but hardly any controls.
    controls = sum(1 for byte in sample if byte < 32 and byte not in b"\t\n\r\f\x1b")
    return controls * 50 < len(sample)


def content_fits_name(path: str, data: bytes) -> bool | None:
    """Is *data* the kind of content *path* claims to hold?

    ``None`` when the name makes no claim that could be checked.  A picture saved
    under the wrong picture extension fits: what counts is whether the content is
    recognisable at all.
    """
    ext = known_extension(path)
    if not ext or not data:
        return None
    if ext in _TEXT:
        return _is_text(data)
    return is_recognised(data)


def is_recognised(data: bytes) -> bool:
    """Does *data* start like any known format, or read as text?"""
    return any(data[at : at + len(magic)] == magic for at, magic in _MAGIC) or _is_text(data)


def is_program(data: bytes) -> bool:
    """Native executable (Windows PE or Linux ELF)."""
    return data[:2] == b"MZ" or data[:4] == b"\x7fELF"
