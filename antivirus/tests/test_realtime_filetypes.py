"""Telling a document from the noise that encryption leaves behind."""

from __future__ import annotations

import os

import pytest

from aegis.realtime.filetypes import (
    content_fits_name,
    is_program,
    is_recognised,
    known_extension,
)

NOISE = bytes(range(128, 256)) * 8 + os.urandom(4000)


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
    ],
)
def test_ordinary_documents_are_what_they_claim(name, data):
    assert content_fits_name(name, data) is True


@pytest.mark.parametrize(
    "name",
    ["umowa.pdf", "umowa.docx", "zdjecie.jpg", "notatki.txt", "arkusz.csv", "umowa.pdf.locked"],
)
def test_encrypted_documents_are_not(name):
    assert content_fits_name(name, NOISE) is False
    # Without a single zero byte, which would give it away at once.
    assert content_fits_name(name, bytes(range(1, 256)) * 16) is False


@pytest.mark.parametrize(
    "name", ["klucz.gpg", "hasla.kdbx", "dane.bin", "bez_rozszerzenia", ".bashrc", "kopia.tar.gpg"]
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
