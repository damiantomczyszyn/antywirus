"""Telling a document from the noise that encryption leaves behind."""

from __future__ import annotations

import base64
import bz2
import gzip
import io
import lzma
import random
import sqlite3
import struct
import tarfile
import textwrap
import wave
import zipfile
import zlib

import pytest

from aegis.realtime.filetypes import (
    claims_a_type,
    content_fits_name,
    content_kind,
    decoded_length,
    does_not_belong,
    encoded_noise,
    expected_end,
    falls_apart,
    is_program,
    is_recognised,
    is_text,
    is_wiped,
    known_extension,
    locked_in,
    noise_level,
)
from aegis.realtime.formats import is_only_begun, kind_of

#: The same every time: one in a few hundred random files looks like something by chance.
_noise = random.Random(20).randbytes

NOISE = bytes(range(128, 256)) * 8 + _noise(4000)
TEXT = "Zażółć gęślą jaźń, a potem jeszcze raz.\n".encode() * 200


def _zip() -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for number in range(4):
            archive.writestr(f"word/czesc{number}.xml", _noise(1500).hex())
    return buffer.getvalue()


def _segment(marker: int, content: bytes) -> bytes:
    return bytes([0xFF, marker]) + (len(content) + 2).to_bytes(2, "big") + content


def _jpeg() -> bytes:
    picture = _noise(9000).replace(b"\xff", b"\xff\x00")
    return (
        b"\xff\xd8" + _segment(0xE0, b"JFIF\x00\x01\x01" + bytes(7)) + _segment(0xDB, bytes(65))
        + _segment(0xE1, b"Exif\x00\x00" + _noise(3000)) + _segment(0xDA, bytes(10))
        + picture + b"\xff\xd9"
    )


def _png() -> bytes:
    def chunk(kind: bytes, content: bytes) -> bytes:
        return len(content).to_bytes(4, "big") + kind + content + bytes(4)

    return (
        b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", bytes(13)) + chunk(b"IDAT", _noise(2000))
        + chunk(b"IDAT", _noise(6000)) + chunk(b"IEND", b"")
    )


@pytest.mark.parametrize(
    "name, data",
    [
        ("umowa.pdf", b"%PDF-1.7\nstream"),
        ("umowa.docx", _zip()),
        ("stare.doc", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + bytes(16) + b">\x00\x03\x00\xfe\xff" + NOISE),
        ("zdjecie.JPG", _jpeg()),
        ("film.mp4", b"\x00\x00\x00\x20ftypisom" + NOISE),
        ("notatki.txt", "Zażółć gęślą jaźń. ".encode() * 40),
        ("notatki.txt", "Zażółć gęślą jaźń. ".encode("cp1250") * 40),
        ("notatki.txt", "Zażółć gęślą jaźń. ".encode("utf-16") * 40),
        # Saved under the wrong name, but plainly a picture and not noise.
        ("obrazek.png", _jpeg()),
        # Compressed for a web server, which keeps the name.
        ("strona.html", gzip.compress(TEXT)),
        ("hasla.kdbx", b"\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5" + NOISE),
        ("scena.blend", b"BLENDER-v405" + NOISE),
        ("plakat.xcf", b"gimp xcf v011\x00" + NOISE),
        ("wykres.ipynb", b'{"cells": [{"source": ["x = 1"]}]}' * 50),
        ("czcionka.woff2", b"wOF2\x00\x01\x00\x00" + NOISE),
        ("zdjecie.JXL", b"\xff\x0a\xfa\x7f" + NOISE),
        # A recording, or the source of a program.
        ("kamera.ts", (b"G" + bytes(range(1, 188))) * 30),
        ("modul.ts", b"export const x: number = 1;\n" * 30),
    ],
)
def test_ordinary_documents_are_what_they_claim(name, data):
    assert content_fits_name(name, data) is True


@pytest.mark.parametrize(
    "name",
    [
        "umowa.pdf", "umowa.docx", "zdjecie.jpg", "notatki.txt", "arkusz.csv", "umowa.pdf.locked",
        "hasla.kdbx", "scena.blend", "plakat.xcf", "wykres.ipynb", "kamera.ts",
    ],
)
def test_encrypted_documents_are_not(name):
    assert content_fits_name(name, NOISE) is False
    assert content_fits_name(name, b"\xff\x0a" + NOISE) is False      # only for a .jxl
    # Without a single zero byte, which would give it away at once.
    assert content_fits_name(name, bytes(range(1, 256)) * 16) is False


# --------------------------------------------------------------------------
# Signatures
# --------------------------------------------------------------------------
@pytest.mark.parametrize("start", [
    b"\xff\xd8\xff", b"\xff\xd8\xff\xe0", b"\xff\xd8\xff\xe0\x00\x10JFIF\x00", b"PK\x03\x04", b"%PDF-1.7\n",
    b"\x1f\x8b", b"\x1f\x8b\x08\x00", b"7z\xbc\xaf\x27\x1c", b"BZh9", b"\xfd7zXZ\x00", b"x\x9c", b"BM",
    b"GIF89a", b"II*\x00", b"MM\x00*", b"RIFF", b"OggS", b"ID3", b"\xff\xfb", b"\xff\xf1", b"MZ",
    b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", b"SQLite format 3\x00", b"Rar!\x1a\x07", b"\x00\x01\x00\x00\x00",
], ids=lambda start: start.hex())
def test_a_signature_in_front_of_noise_is_not_enough(start):
    """It is written in no time, and used to make a proper file of anything."""
    passed = sum(bool(kind_of(start + _noise(3000))) for _ in range(40))
    assert passed <= 3


def _bmp() -> bytes:
    return b"BM" + struct.pack("<IIIIiiHHIIiiII", 654, 0, 54, 40, 10, 20, 1, 24, 0, 600, 0, 0, 0, 0) + (
        _noise(600))


def _tiff(order: str, at: int) -> bytes:
    entries = b"".join(struct.pack(order + "HHII", tag, 3, 1, 1) for tag in (256, 257, 258, 273))
    start = {"<": b"II*\x00", ">": b"MM\x00*"}[order] + struct.pack(order + "I", at)
    return start + _noise(at - 8) + struct.pack(order + "H", 4) + entries + bytes(4) + _noise(300)


def _wav() -> bytes:
    buffer = io.BytesIO()
    with wave.open(buffer, "wb") as sound:
        sound.setparams((1, 2, 8000, 0, "NONE", ""))
        sound.writeframes(_noise(3000))
    return buffer.getvalue()


def _tar(format: int) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=format) as archive:
        member = tarfile.TarInfo("notatka.txt")
        member.size = len(TEXT)
        archive.addfile(member, io.BytesIO(TEXT))
    return buffer.getvalue()


def _old_tar() -> bytes:
    """As it was before there was a signature."""
    data = bytearray(_tar(tarfile.USTAR_FORMAT))
    data[257:512] = bytes(255)
    data[148:156] = b"%06o\0 " % (sum(data[:148]) + 8 * 32 + sum(data[156:512]))
    return bytes(data)


def _sqlite() -> bytes:
    with sqlite3.connect(":memory:") as database:
        database.execute("create table osoby (imie, nazwisko)")
        if hasattr(database, "serialize"):                        # since Python 3.11
            return database.serialize()
    return b"SQLite format 3\x00\x10\x00\x01\x01\x00\x40\x20\x20" + bytes(4076)


def _gzip_in_blocks() -> bytes:
    """With an extra field that says how long each block is, like bgzip does it."""
    plain = gzip.compress(TEXT)
    return plain[:3] + b"\x04" + plain[4:10] + b"\x06\x00BC\x02\x00\x1b\x00" + plain[10:]


SOUND = (b"\xff\xfb\x90\x00" + _noise(413)) * 6                        # 128 kbit/s at 44.1 kHz
OLD_SOUND = (b"\xff\xf3\x40\x00" + _noise(100)) * 6                    # MPEG 2, 32 kbit/s


@pytest.mark.parametrize("name, data", [
    ("a.zip", _zip()), ("a.jpg", _jpeg()), ("a.bmp", _bmp()), ("a.wav", _wav()),
    ("a.jpg", b"\xff\xd8\xff\xfe\x00\x06mama" + _jpeg()[2:]),
    ("skan.tif", _tiff("<", 8)), ("skan.tif", _tiff(">", 8)), ("skan.tif", _tiff("<", 5000)),
    ("a.gif", b"GIF89a\x01\x00\x01\x00\x80\x00\x00" + _noise(6) + b"!\xf9\x04" + _noise(300)),
    ("a.mp3", SOUND), ("a.mp3", bytes(700) + SOUND), ("a.mp3", OLD_SOUND),
    ("a.mp3", b"ID3\x04\x00\x00\x00\x00\x0b\x76" + SOUND),
    ("a.aac", (b"\xff\xf1\x50\x80\x2e\x7f\xfc" + _noise(364)) * 6),
    ("a.ogg", b"OggS\x00\x02" + bytes(20) + b"\x01\x1e" + _noise(30) + b"OggS\x00\x00" + _noise(300)),
    ("a.mpg", b"\x00\x00\x01\xba\x44\x00\x04\x00\x04\x01\x01\x89\xc3\xf8\x00\x00\x01\xbb" + _noise(300)),
    ("a.gz", gzip.compress(TEXT)), ("a.gz", _gzip_in_blocks()), ("a.bz2", bz2.compress(TEXT)),
    ("a.xz", lzma.compress(TEXT)), ("a.tar", _tar(tarfile.GNU_FORMAT)), ("a.tar", _old_tar()),
    ("a.zst", b"\x28\xb5\x2f\xfd\x04\x58\x85\x00\x00" + _noise(16) + bytes(4)),
    ("a.sqlite", _sqlite()), ("a.exe", b"MZ\x90\x00" + bytes(56) + b"\x40\x00\x00\x00PE" + _noise(300)),
], ids=lambda value: value if isinstance(value, str) else "")
def test_what_ordinary_programs_write_is_recognised(name, data):
    """Whoever is more particular about signatures must not turn proper files away."""
    kind = kind_of(data)
    assert kind and not does_not_belong(name, data, kind)
    # The same if there is more of it than has been read.
    assert kind_of(data, len(data) + 100_000) == kind


def test_a_file_that_has_only_been_begun():
    """7-Zip and many scanners write down last what comes first."""
    for begun in (b"7z\xbc\xaf\x27\x1c\x00\x04" + bytes(24), b"II*\x00" + bytes(4), b"MM\x00*" + bytes(4)):
        assert is_only_begun(begun + NOISE) and kind_of(begun + NOISE)
    assert not any(map(is_only_begun, (_zip(), _tiff("<", 8), b"", bytes(100))))


@pytest.mark.parametrize("name, data", [
    ("umowa.docx", _jpeg()), ("umowa.docx", TEXT), ("faktura.pdf", TEXT), ("faktura.pdf", _jpeg()),
    ("zdjecie.jpg", TEXT), ("zdjecie.jpg", _zip()), ("film.mp4", _jpeg()), ("notatki.txt", _jpeg()),
    ("strona.html", SOUND), ("archiwum.zip", TEXT), ("hasla.kdbx", b"hahaha"),
    ("umowa.docx", bytes(range(1, 20)) * 100),
], ids=lambda value: value if isinstance(value, str) else "")
def test_what_nobody_keeps_under_such_a_name(name, data):
    """The same picture in the place of every document leaves no noise, and no document."""
    assert does_not_belong(name, data, content_kind(data)) is True


@pytest.mark.parametrize("name, data", [
    # Another program saved it, or it has a password now.
    ("zdjecie.jpg", _png()), ("ikona.ico", _png()), ("umowa.docx", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" +
     bytes(16) + b">\x00\x03\x00\xfe\xff" + NOISE), ("komiks.cbr", _zip()), ("kopia.7z", _zip()),
    # An old habit of many a server, and of many a program.
    ("raport.xls", b"<html><table><tr><td>1</td></tr></table></html>"), ("cv.doc", b"{\\rtf1 Jan}"),
    ("strona.html", gzip.compress(TEXT)), ("tabela.csv", _zip()), ("rysunek.svg", TEXT),
    # Names that mean different things to different people.
    ("klucz.pub", b"ssh-ed25519 AAAAC3NzaC1lZDI1 jan@dom\n"), ("modul.ts", TEXT),
    ("zdjecie.jpg.xmp", b"<x:xmpmeta/>"), ("umowa.docx.md5", b"d41d8cd98f00b204  umowa.docx\n"),
    # The document is somewhere else, and this says where.
    ("projekt.psd", b"version https://git-lfs.github.com/spec/v1\noid sha256:4d7a\nsize 12345\n"),
    ("film.mp4", b"/annex/objects/SHA256E-s30--4d7a.mp4\n"), ("logo.png", b"../wspolne/logo.png"),
    # Not enough to tell.
    ("faktura.pdf", b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n"), ("dane.sqlite", b"\x00\x01\x02\x03" * 20),
    ("pusty.docx", b""), ("Makefile", _jpeg()),
], ids=lambda value: value if isinstance(value, str) else "")
def test_what_does_no_harm_under_that_name(name, data):
    assert does_not_belong(name, data, content_kind(data) if data else "") is False


def test_an_archive_with_a_password():
    archive = bytearray(_zip())
    assert locked_in(bytes(archive)) is None and locked_in(b"") is None and locked_in(TEXT) is None
    archive[6] |= 1                                          # what "zip -P" sets
    assert locked_in(bytes(archive)) == "word/czesc0.xml"


@pytest.mark.parametrize(
    "name", ["klucz.gpg", "skarbiec.hc", "dane.bin", "bez_rozszerzenia", ".bashrc", "kopia.tar.gpg"]
)
def test_no_claim_means_no_judgement(name):
    """Files that are supposed to look like noise must not count as ruined."""
    if name == "kopia.tar.gpg":
        # One extension is looked through; what that means is up to the caller.
        assert content_fits_name(name, NOISE) is False
    else:
        assert content_fits_name(name, NOISE) is None
    assert content_fits_name("pusty.pdf", b"") is None


@pytest.mark.parametrize(
    "path, expected",
    [
        ("/dom/umowa.docx", ".docx"),
        ("/dom/umowa.docx.locked", ".docx"),
        ("/dom/umowa.docx.a.b", ""),
        ("/dom/katalog.pdf/plik", ""),
        ("C:\\dom\\katalog.pdf\\plik", ""),
        ("/dom/.txt", ""),
        ("", ""),
    ],
)
def test_extension_that_says_what_is_inside(path, expected):
    assert known_extension(path) == expected


def test_programs_and_anything_recognisable():
    assert is_program(b"MZ\x90\x00") and is_program(b"\x7fELF\x02")
    assert not is_program(b"#!/bin/sh\n") and not is_program(b"")
    assert is_recognised(_zip()) and is_recognised(b"zwykly tekst")
    assert not is_recognised(NOISE)


@pytest.mark.parametrize("name, claims", [
    ("umowa.DOCX", True), ("kod.py", True), ("baza.sql.gpg", False), ("umowa.docx.locked", False),
    ("Makefile", False), (".txt", False),
])
def test_only_the_last_extension_is_a_promise(name, claims):
    """Nobody expects to be able to read a backup called ``baza.sql.gpg``."""
    assert claims_a_type(name) is claims


# --------------------------------------------------------------------------
# Noise that does not look like it
# --------------------------------------------------------------------------
@pytest.mark.parametrize("length", [60, 90, 300, 4096, 65536])
def test_noise_is_noise_however_short(length):
    """90 bytes cannot reach the 7.2 bits per byte that a long file has to exceed."""
    assert noise_level(_noise(length)) > 7.2
    assert noise_level((TEXT * 40)[:length]) < 7.0


def _armour(data: bytes, what: str) -> bytes:
    lines = "\n".join(textwrap.wrap(base64.b64encode(data).decode(), 64))
    return f"-----BEGIN {what}-----\n\n{lines}\n-----END {what}-----\n".encode()


@pytest.mark.parametrize("encode", [
    base64.b64encode,
    lambda data: b"gAAAA" + base64.urlsafe_b64encode(data),       # Fernet
    base64.encodebytes,                                           # openssl enc -a
    lambda data: data.hex().encode(),
    lambda data: _armour(data, "PGP MESSAGE"),
    lambda data: data.hex(" ").upper().encode(), lambda data: data.hex(":").encode(),
    base64.b32encode, base64.b85encode, lambda data: base64.a85encode(data, wrapcol=72),
], ids=["base64", "fernet", "w-liniach", "hex", "gpg-a", "hex-ze-spacjami", "hex-z-dwukropkami",
        "base32", "base85", "ascii85"])
@pytest.mark.parametrize("length", [200, 5000])
def test_noise_in_letters_and_digits_is_still_noise(encode, length):
    assert is_text(encode(NOISE[-length:]))
    assert encoded_noise(encode(_noise(length))) > 7.2


@pytest.mark.parametrize("harmless", [
    TEXT, b"", b"A" * 20000, b"0123456789\n" * 500,
    b"\n".join(b"slowo%d" % n for n in range(900)),
    base64.b64encode(_jpeg()), base64.b64encode(_zip()),
    base64.b64encode(zlib.compress(TEXT * 40 + _noise(3000))), base64.b64encode(TEXT),
    _armour(NOISE, "CERTIFICATE"), b"$ANSIBLE_VAULT;1.1;AES256\n" + NOISE.hex().encode(),
    b"%!PS-Adobe-3.0\n" + NOISE.hex().encode(),
    base64.b85encode(_jpeg()), base64.a85encode(_zip()), base64.b32encode(gzip.compress(TEXT)),
    _jpeg().hex(" ").encode(), b"ACDEFGHIKLMNPQRSTVWY" * 40,
    # As pip writes down what belongs to a package: noise in part, with much in between.
    b"\n".join(
        b"six/modul%d.py,sha256=%s,%d" % (n, base64.urlsafe_b64encode(_noise(32)).rstrip(b"="), n * 97)
        for n in range(60)
    ),
], ids=["tekst", "pusty", "A", "liczby", "slowa", "zdjecie", "archiwum", "zlib", "zakodowany-tekst",
        "certyfikat", "vault", "postscript", "zdjecie-base85", "archiwum-ascii85", "gzip-base32",
        "zdjecie-hex", "bialko", "sumy-kontrolne"])
def test_what_is_encoded_for_a_good_reason(harmless):
    assert encoded_noise(harmless) < 7.2


@pytest.mark.parametrize("encode", [
    base64.b64encode, base64.encodebytes, base64.b32encode, base64.b85encode, base64.a85encode,
    lambda data: data.hex().encode(), lambda data: data.hex(" ").encode(),
], ids=["base64", "w-liniach", "base32", "base85", "ascii85", "hex", "hex-ze-spacjami"])
def test_the_length_of_what_is_encoded(encode):
    """That is what tells an encrypted copy from any other file full of noise."""
    for length in (200, 333, 5000):
        written = encode(_noise(length))
        assert abs(decoded_length(written, len(written)) - length) <= 2


@pytest.mark.parametrize("data, wiped", [
    (bytes(5000), True), (b"\xff" * 5000, True), (b"A" * 5000, False), (bytes(5000) + b"x", False),
    (b"", False), (b"\n", False), (b"\xde\xad\xbe\xef" * 999, True), (b"\xde\xad\xbe\xef" * 99 + b"\xde", True),
    (_noise(32) * 50, True), (b"0,0,0\n" * 500, False), (b"\xde\xad\xbe\xef" * 99 + b"x", False),
    (_noise(32), False),
], ids=["zera", "jedynki", "litery", "nie-same-zera", "pusty", "koniec-linii", "deadbeef",
        "ucięte-deadbeef", "wzorek", "tabela-zer", "coś-jeszcze", "jeden-raz"])
def test_wiped(data, wiped):
    assert is_wiped(data) is wiped


# --------------------------------------------------------------------------
# A beginning that was left alone
# --------------------------------------------------------------------------
PROPER = {
    "docx": _zip(), "jpg": _jpeg(), "png": _png(),
    "heic": b"\x00\x00\x00\x18ftypheic" + bytes(12) + b"\x00\x00\x10\x00meta" + _noise(4088)
            + b"\x00\x00\x20\x00mdat" + _noise(8184),
    "rtf": b"{\\rtf1\\ansi " + TEXT + b"}",
}


@pytest.mark.parametrize("kind", PROPER)
def test_a_document_that_goes_on_as_noise(kind):
    """Leaving a few bytes alone was enough to pass for an undamaged document."""
    proper = PROPER[kind]
    assert is_recognised(proper) and not falls_apart(proper)
    for kept in (32, 512, 4096):
        assert falls_apart(proper[:kept] + _noise(len(proper) - kept)), kept
        # No more has been written so far, or into space that had been reserved.
        assert not falls_apart(proper[:kept])
        assert kind == "rtf" or not falls_apart(proper[:kept] + bytes(len(proper) - kept))


def test_what_has_to_be_at_the_end():
    pdf = b"%PDF-1.7\n" + NOISE + b"\nstartxref\n9\n%%EOF\n"
    for proper in (pdf, PROPER["docx"], PROPER["png"]):
        assert expected_end(proper) and expected_end(proper) in proper[-100:]
        assert expected_end(proper) not in proper[:-100]
    assert expected_end(TEXT) == expected_end(PROPER["jpg"]) == b""


def test_letters_without_a_single_blank_are_no_text():
    """Shifting every byte by the same amount makes accented letters of all others."""
    assert not is_text(bytes(byte | 0x80 for byte in b"Zakupy, plany i adresy na nowy rok. " * 100))
    for encoding, text in (("cp1251", "Покупки, планы и адреса на новый год.\n"),
                           ("shift-jis", "\u8cb7\u3044\u7269\u3068\u8a08\u753b\u3002" * 20 + "\n"), ("cp1250", TEXT.decode()[:39])):
        assert is_text((text * 100).encode(encoding)), encoding


def test_a_long_text_is_read_to_the_end():
    """Only its first 4 KB used to be looked at."""
    assert is_text(TEXT) and not is_text(TEXT + NOISE)
    assert not is_text("Notatka".encode("utf-16") + _noise(3000))
