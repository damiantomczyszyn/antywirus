"""Telling a document from the noise that encryption leaves behind."""

from __future__ import annotations

import base64
import io
import random
import textwrap
import zipfile
import zlib

import pytest

from aegis.realtime.filetypes import (
    claims_a_type,
    content_fits_name,
    encoded_noise,
    expected_end,
    falls_apart,
    is_program,
    is_recognised,
    is_text,
    is_wiped,
    known_extension,
    noise_level,
)

#: The same every time: one in a few hundred random files looks like something by chance.
_noise = random.Random(20).randbytes

NOISE = bytes(range(128, 256)) * 8 + _noise(4000)
TEXT = "Zażółć gęślą jaźń, a potem jeszcze raz.\n".encode() * 200


@pytest.mark.parametrize(
    "name, data",
    [
        ("umowa.pdf", b"%PDF-1.7\nstream"),
        ("umowa.docx", b"PK\x03\x04" + NOISE),
        ("stare.doc", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + NOISE),
        ("zdjecie.JPG", b"\xff\xd8\xff\xe0" + NOISE),
        ("film.mp4", b"\x00\x00\x00\x20ftypisom" + NOISE),
        ("notatki.txt", "Zażółć gęślą jaźń. ".encode() * 40),
        ("notatki.txt", "Zażółć gęślą jaźń. ".encode("cp1250") * 40),
        ("notatki.txt", "Zażółć gęślą jaźń. ".encode("utf-16") * 40),
        # Saved under the wrong name, but plainly a picture and not noise.
        ("obrazek.png", b"\xff\xd8\xff\xe0" + NOISE),
        # Compressed for a web server, which keeps the name.
        ("strona.html", b"\x1f\x8b\x08" + NOISE),
        ("hasla.kdbx", b"\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5" + NOISE),
        ("scena.blend", b"BLENDER-v405" + NOISE),
        ("plakat.xcf", b"gimp xcf v011\x00" + NOISE),
        ("wykres.ipynb", b'{"cells": [{"source": ["x = 1"]}]}' * 50),
        ("czcionka.woff2", b"wOF2" + NOISE),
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
    # Without a single zero byte, which would give it away at once.
    assert content_fits_name(name, bytes(range(1, 256)) * 16) is False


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
    assert is_recognised(b"PK\x03\x04") and is_recognised(b"zwykly tekst")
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
], ids=["base64", "fernet", "w-liniach", "hex", "gpg-a"])
@pytest.mark.parametrize("length", [200, 5000])
def test_noise_in_letters_and_digits_is_still_noise(encode, length):
    assert is_text(encode(NOISE[-length:]))
    assert encoded_noise(encode(_noise(length))) > 7.2


@pytest.mark.parametrize("harmless", [
    TEXT, b"", b"A" * 20000, b"0123456789\n" * 500,
    b"\n".join(b"slowo%d" % n for n in range(900)),
    base64.b64encode(b"\xff\xd8\xff\xe0" + NOISE), base64.b64encode(b"PK\x03\x04" + NOISE),
    base64.b64encode(zlib.compress(TEXT * 40 + _noise(3000))), base64.b64encode(TEXT),
    _armour(NOISE, "CERTIFICATE"), b"$ANSIBLE_VAULT;1.1;AES256\n" + NOISE.hex().encode(),
    b"%!PS-Adobe-3.0\n" + NOISE.hex().encode(),
], ids=["tekst", "pusty", "A", "liczby", "slowa", "zdjecie", "archiwum", "zlib", "zakodowany-tekst",
        "certyfikat", "vault", "postscript"])
def test_what_is_encoded_for_a_good_reason(harmless):
    assert encoded_noise(harmless) < 7.2


@pytest.mark.parametrize("data, wiped", [
    (bytes(5000), True), (b"\xff" * 5000, True), (b"A" * 5000, False), (bytes(5000) + b"x", False),
    (b"", False), (b"\n", False),
], ids=["zera", "jedynki", "litery", "nie-same-zera", "pusty", "koniec-linii"])
def test_wiped(data, wiped):
    assert is_wiped(data) is wiped


# --------------------------------------------------------------------------
# A beginning that was left alone
# --------------------------------------------------------------------------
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


def test_a_long_text_is_read_to_the_end():
    """Only its first 4 KB used to be looked at."""
    assert is_text(TEXT) and not is_text(TEXT + NOISE)
    assert not is_text("Notatka".encode("utf-16") + _noise(3000))
