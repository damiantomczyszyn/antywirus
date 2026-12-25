"""Tests for aegis.core.archives, mostly through the scanner that uses it."""

from __future__ import annotations

import bz2
import gzip
import hashlib
import io
import lzma
import os
import struct
import tarfile
import time
import tracemalloc
import zipfile
import zlib

import pytest

from aegis.core import archives
from aegis.core.scanner import Scanner
from aegis.core.signatures import SignatureDB
from aegis.models import Indicator, IndicatorKind, Severity

#: Known by its checksum only, so it is found if every single byte of it was read.
SECRET = b"".join(b"%d nieznany nikomu " % n for n in range(2000))


@pytest.fixture()
def scanner(config, eicar_bytes) -> Scanner:
    config.use_scan_cache = False
    db = SignatureDB(None)
    db.add(Indicator(IndicatorKind.PATTERN, eicar_bytes.hex(), "Eicar"))
    db.add(Indicator(IndicatorKind.SHA256, hashlib.sha256(SECRET).hexdigest(), "Tylko.Skrot"))
    return Scanner(db, config)


def look(scanner: Scanner, data: bytes, name: str = "a") -> tuple[int, str | None]:
    """How many times SECRET was found, and what was not examined."""
    verdict = scanner.scan_bytes(data, name)
    return sum(d.threat_name == "Tylko.Skrot" for d in verdict.detections), verdict.incomplete


def make_tar(items: dict[str, bytes], mode: str = "w") -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode=mode) as tar:
        for name, content in items.items():
            info = tarfile.TarInfo(name)
            info.size = len(content)
            tar.addfile(info, io.BytesIO(content))
    return buffer.getvalue()


def make_zip(items: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in items.items():
            archive.writestr(name, content)
    return buffer.getvalue()


@pytest.mark.parametrize("mode", ["w", "w:gz", "w:bz2", "w:xz"])
def test_threat_inside_tar(scanner, eicar_bytes, mode) -> None:
    """The settings promise zip *and* tar; backups on Linux are mostly tar.gz."""
    verdict = scanner.scan_bytes(make_tar({"a.txt": b"nic", "x/e.com": eicar_bytes}, mode), "b.tar")
    assert verdict.severity is Severity.CRITICAL or verdict.score > 70
    assert any("x/e.com" in d.detail for d in verdict.detections)
    assert verdict.incomplete is None


@pytest.mark.parametrize("pack, suffix", [(gzip.compress, "gz"), (bz2.compress, "bz2"), (lzma.compress, "xz")])
def test_threat_inside_a_single_compressed_file(scanner, eicar_bytes, pack, suffix) -> None:
    verdict = scanner.scan_bytes(pack(eicar_bytes), f"faktura.pdf.exe.{suffix}")
    assert verdict.is_threat
    # The inner name is known, so the name-based rules work on it as well.
    assert any(d.rule == "double_extension" for d in verdict.detections)


def test_mixed_nesting(scanner, eicar_bytes) -> None:
    inner = make_tar({"e.com": eicar_bytes}, "w:gz")
    verdict = scanner.scan_bytes(make_zip({"kopia.tar.gz": inner}), "a.zip")
    assert any("kopia.tar.gz!/e.com" in d.detail for d in verdict.detections)


def test_zip_glued_to_another_file(scanner, eicar_bytes) -> None:
    picture = b"\xff\xd8\xff\xe0" + os.urandom(4000)
    assert scanner.scan_bytes(picture + make_zip({"e.com": eicar_bytes}), "a.jpg").is_threat


def test_program_mentioning_zip_magic_is_not_an_archive() -> None:
    """Every program that reads zips contains the end-record signature."""
    program = b"\x7fELF" + os.urandom(3000) + b"PK\x05\x06" + os.urandom(3000)
    assert archives.archive_kind(program) is None


def test_wrong_checksum_does_not_hide_a_member(scanner, eicar_bytes) -> None:
    data = bytearray(make_zip({"e.com": eicar_bytes + b" " * 200}))
    data[data.find(b"PK\x01\x02") + 16] ^= 0xFF
    assert scanner.scan_bytes(bytes(data), "a.zip").is_threat


def test_readable_part_of_a_damaged_file_is_scanned(scanner, eicar_bytes) -> None:
    verdict = scanner.scan_bytes(gzip.compress(eicar_bytes + os.urandom(4000))[:-900], "a.gz")
    assert verdict.is_threat
    assert verdict.incomplete == archives.NOTE_BROKEN


# --------------------------------------------------------------------------
# saying what was not checked
# --------------------------------------------------------------------------
def test_password_protected_member_is_reported(scanner) -> None:
    data = bytearray(make_zip({"a.txt": b"x" * 50}))
    data[data.find(b"PK\x01\x02") + 8] |= 1
    assert scanner.scan_bytes(bytes(data), "a.zip").incomplete == archives.NOTE_ENCRYPTED


def test_reaching_a_limit_is_reported(scanner, eicar_bytes) -> None:
    data = make_zip({**{f"{n}.txt": b"a" for n in range(20)}, "z.com": eicar_bytes})
    scanner.config.archive_max_members = 10
    verdict = scanner.scan_bytes(data, "a.zip")
    assert not verdict.is_threat and verdict.incomplete == archives.NOTE_MEMBERS
    scanner.config.archive_max_members = 21
    verdict = scanner.scan_bytes(data, "a.zip")
    assert verdict.is_threat and verdict.incomplete is None


def test_too_deep_nesting_is_reported(scanner, eicar_bytes) -> None:
    data = make_zip({"e.com": eicar_bytes})
    for _ in range(scanner.config.archive_max_depth):
        data = make_zip({"n.zip": data})
    assert scanner.scan_bytes(data, "a.zip").incomplete == archives.NOTE_DEPTH


def test_ordinary_archives_are_complete_and_clean(scanner) -> None:
    for data in (make_zip({"a.txt": b"x" * 99}), make_tar({"a.txt": b"x" * 99}, "w:gz")):
        verdict = scanner.scan_bytes(data, "a")
        assert not verdict.is_threat and verdict.incomplete is None


# --------------------------------------------------------------------------
# hostile sizes
# --------------------------------------------------------------------------
def _gzip_of_zeros(megabytes: int, head: bytes = b"") -> bytes:
    packer = zlib.compressobj(9, zlib.DEFLATED, 31)
    block = b"\0" * (1 << 20)
    return (
        packer.compress(head)
        + b"".join(packer.compress(block) for _ in range(megabytes))
        + packer.flush()
    )


@pytest.mark.parametrize("kind", ["gz", "tar.gz"])
def test_decompression_bomb_is_cut_off(scanner, kind) -> None:
    scanner.config.max_file_size = 4 << 20
    scanner.config.archive_max_uncompressed = 8 << 20
    head = b""
    if kind == "tar.gz":
        info = tarfile.TarInfo("wielki.bin")
        info.size = 300 << 20
        head = info.tobuf()
    bomb = _gzip_of_zeros(300, head)
    started = time.perf_counter()
    verdict = scanner.scan_bytes(bomb, f"bomba.{kind}")
    assert time.perf_counter() - started < 5
    assert verdict.incomplete == archives.NOTE_SIZE


def test_zip_with_a_gigantic_directory_is_refused() -> None:
    """Parsing it would cost gigabytes of memory before the first member."""
    record = struct.pack("<4s42x", b"PK\x01\x02")
    directory = record * ((archives.MAX_ZIP_DIRECTORY // len(record)) + 1)
    end = struct.pack("<4sHHHHIIH", b"PK\x05\x06", 0, 0, 0xFFFF, 0xFFFF, len(directory), 0, 0)
    budget = archives.ArchiveBudget(members_left=10, bytes_left=10)
    data = directory + end
    assert archives.archive_kind(data) == "zip"
    assert list(archives.iter_members(data, budget, member_cap=10)) == []
    assert budget.notes == {archives.NOTE_SIZE}
    assert archives.zip_directory(data) == []


@pytest.mark.parametrize("data", [b"", b"PK", b"PK\x03\x04", b"\x1f\x8b\x08", b"BZh91AY&SY", b"\xfd7zXZ\x00"])
def test_fragments_never_raise(scanner, data) -> None:
    assert scanner.scan_bytes(data, "x").error is None


# --------------------------------------------------------------------------
# zips that lie about themselves
# --------------------------------------------------------------------------
def forge(data: bytes, *changes: tuple[str, int, str, int]) -> bytes:
    """Overwrite numbers in the first ``local`` header or in the ``directory``."""
    out = bytearray(data)
    for where, offset, kind, value in changes:
        header = out.rfind(b"PK\x01\x02") if where == "directory" else 0
        struct.pack_into(kind, out, header + offset, value)
    return bytes(out)


_LOCAL = b"PK\x03\x04"
PACKED, SIZE = 20, 24                         # where they are in the directory
LOCAL_PACKED, LOCAL_SIZE = 18, 22             # and in front of the data


@pytest.mark.parametrize(
    "changes, contradiction",
    [
        ([("directory", SIZE, "<L", 0)], True),
        ([("directory", SIZE, "<L", 5)], True),
        ([("directory", SIZE, "<L", 10**6)], True),
        ([("directory", SIZE, "<L", 0), ("local", LOCAL_SIZE, "<L", 0)], True),
        ([("directory", PACKED, "<L", 0)], False),
        ([("directory", PACKED, "<L", 5)], False),
        ([("directory", PACKED, "<L", 10**6)], False),
        ([("directory", PACKED, "<L", 0), ("directory", SIZE, "<L", 0)], True),
        ([("directory", 10, "<H", 0)], True),
        ([("local", 8, "<H", 0)], True),
        ([("directory", 6, "<H", 99)], False),
        ([("local", 30, "<H", 0x4141)], False),
        ([("directory", 8, "<H", 0x800), ("directory", 46, "<H", 0xFFFF)], False),
    ],
    ids=[
        "rozmiar-0", "rozmiar-5", "rozmiar-za-duzy", "rozmiar-w-obu", "spakowany-0",
        "spakowany-5", "spakowany-za-duzy", "oba-rozmiary", "metoda", "metoda-przy-danych",
        "wymagana-wersja", "inna-nazwa", "nazwa-nie-utf8",
    ],
)
def test_a_zip_cannot_talk_itself_out_of_it(scanner, changes, contradiction) -> None:
    """unzip takes no notice of these numbers, and used to get more out of it than we."""
    found, incomplete = look(scanner, forge(make_zip({"zly.bin": SECRET}), *changes))
    assert found == 1
    assert (archives.NOTE_LIES in (incomplete or "")) is contradiction
    assert contradiction or incomplete is None


def test_a_stored_member_is_read_with_every_size_it_claims_to_have(scanner) -> None:
    """Nothing in the data shows where it ends, and extractors differ in whom they believe."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("zly.bin", SECRET)
    data = buffer.getvalue()
    places = [
        ("directory", PACKED), ("directory", SIZE), ("local", LOCAL_PACKED), ("local", LOCAL_SIZE)
    ]
    for honest in places:
        lies = [(*place, "<L", 7) for place in places if place != honest]
        assert look(scanner, forge(data, *lies)) == (1, archives.NOTE_LIES), honest
    # "Too big for this field, see elsewhere", but there is nothing elsewhere.
    lies = [(*place, "<L", 0xFFFFFFFF if place == places[2] else 7) for place in places]
    _, incomplete = look(scanner, forge(data, *lies))
    assert incomplete and archives.NOTE_LIES in incomplete


def test_a_directory_that_is_not_where_it_should_be(scanner) -> None:
    """The size in the end record is wrong, but the offset is right.  unzip finds it."""
    data = bytearray(make_zip({"zly.bin": SECRET}))
    struct.pack_into("<L", data, data.rfind(b"PK\x05\x06") + 12, 9)
    assert look(scanner, bytes(data)) == (1, None)


def test_a_directory_in_front_of_the_members(scanner) -> None:
    """Firefox comes with archives like this.  Nothing is wrong with them."""
    plain = make_zip({f"{n}.txt": b"nic" for n in range(30)} | {"zly.bin": SECRET})
    offset = plain.find(b"PK\x01\x02")
    members, directory, last = plain[:offset], bytearray(plain[offset:-22]), bytearray(plain[-22:])
    at = 0
    while at < len(directory):
        (old,) = struct.unpack_from("<L", directory, at + 42)
        struct.pack_into("<L", directory, at + 42, old + 4 + len(directory))
        at += 46 + sum(struct.unpack_from("<3H", directory, at + 28))
    struct.pack_into("<L", last, 16, 4)
    data = b"\x00\x01\x00\x00" + directory + members + last
    with zipfile.ZipFile(io.BytesIO(plain)) as archive:
        assert len(archive.namelist()) == 31
    assert look(scanner, bytes(data)) == (1, None)


def test_a_chain_of_folders_has_an_end(scanner) -> None:
    """The directory limits how many there are.  Without one, something else has to."""
    folder = struct.pack("<4s5H3L2H", b"PK\x03\x04", 20, 0, 0, 0, 0, 0, 0, 0, 2, 0) + b"a/"
    end = struct.pack("<4s4H2LH", b"PK\x05\x06", 0, 0, 0, 0, 0, 0, 0)
    scanner.config.archive_max_members = 100
    _, incomplete = look(scanner, folder * 101 + end)
    assert incomplete and archives.NOTE_MEMBERS in incomplete


def test_headers_full_of_nothing_do_not_take_all_day(scanner) -> None:
    """All entries share one header that says "see the extra field", and that one is long."""
    extra, name = b"\x01\x02\x00\x00" * 16000, b"a/"
    big = 0xFFFFFFFF
    header = struct.pack("<4s5H3L2H", b"PK\x03\x04", 20, 0, 0, 0, 0, 0, big, big, 2, len(extra))
    entry = struct.pack("<4s6H3L5H2L", b"PK\x01\x02", 20, 20, *[0] * 7, 2, *[0] * 6) + name
    member, directory = header + name + extra, entry * 1500
    end = struct.pack(
        "<4s4H2LH", b"PK\x05\x06", 0, 0, 1500, 1500, len(directory), len(member), 0
    )
    started = time.perf_counter()
    look(scanner, member + directory + end)
    assert time.perf_counter() - started < 2


class _Unseekable(io.BytesIO):
    """As when a zip is written to a pipe: the sizes come after the data."""

    def seekable(self) -> bool:
        return False

    def tell(self) -> int:
        raise io.UnsupportedOperation

    seek = tell


@pytest.mark.parametrize(
    "method", [zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED, zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA]
)
@pytest.mark.parametrize("how", ["zwykły", "do-potoku", "zip64", "doklejony", "z-komentarzem"])
def test_honest_zips_are_read_completely(scanner, method, how) -> None:
    buffer = _Unseekable() if how == "do-potoku" else io.BytesIO()
    with zipfile.ZipFile(buffer, "w", method) as archive:
        archive.writestr("katalog/", b"")
        with archive.open("a.txt", "w", force_zip64=how == "zip64") as member:
            member.write(b"nic " * 500)
        with archive.open("b/zly.bin", "w", force_zip64=how == "zip64") as member:
            member.write(SECRET)
        if how == "z-komentarzem":
            archive.comment = b"PK\x01\x02 komentarz " * 99
    data = buffer.getvalue()
    if how == "doklejony":
        data = b"\x89PNG\r\n\x1a\n" + os.urandom(3000) + data
    assert look(scanner, data) == (1, None)


def unlist(data: bytes, name: bytes) -> bytes:
    """Take a member out of the directory, and leave it in the archive."""
    end = data.rfind(b"PK\x05\x06")
    total, _size, offset = struct.unpack_from("<HLL", data, end + 10)
    kept, at = b"", offset
    while at < end:
        length = 46 + sum(struct.unpack_from("<3H", data, at + 28))
        if data[at + 46 : at + 46 + len(name)] != name:
            kept += data[at : at + length]
        at += length
    last = struct.pack("<4s4H2LH", b"PK\x05\x06", 0, 0, total - 1, total - 1, len(kept), offset, 0)
    return data[:offset] + kept + last


@pytest.mark.parametrize(
    "method", [zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED, zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA]
)
@pytest.mark.parametrize("piped", [False, True], ids=["zwykły", "do-potoku"])
def test_a_member_the_directory_does_not_mention(scanner, method, piped) -> None:
    """A program that reads from a pipe unpacks it: it gets to the directory last."""
    # Nobody can tell where this one ends, not even such a program.
    lost = piped and method == zipfile.ZIP_STORED
    for names in (("zly", "a", "b"), ("a", "zly", "b"), ("a", "b", "zly")):
        buffer = _Unseekable() if piped else io.BytesIO()
        with zipfile.ZipFile(buffer, "w", method) as archive:
            for name in names:
                archive.writestr(name, SECRET if name == "zly" else b"nic " * 99)
        data = unlist(buffer.getvalue(), b"zly")
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            assert archive.namelist() == ["a", "b"]
        assert look(scanner, data) == (0 if lost else 1, archives.NOTE_LIES), names


@pytest.mark.parametrize("piped", [False, True], ids=["zwykły", "do-potoku"])
def test_a_zip_without_its_end(scanner, piped) -> None:
    """A download that broke off.  The directory is gone, but not what is in front of it."""
    buffer = _Unseekable() if piped else io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, body in (("a.txt", b"nic"), ("zly.bin", SECRET), ("b.txt", b"nic")):
            archive.writestr(name, body)
    data = buffer.getvalue()
    assert look(scanner, data[: data.find(b"PK\x01\x02")]) == (1, archives.NOTE_BROKEN)


def listed(name: bytes, offset: int, body: bytes, extra: bytes = b"") -> bytes:
    """One entry of a directory, for a member that is just stored."""
    return struct.pack(
        "<4s6H3L5H2L", b"PK\x01\x02", 20, 20, 0, 0, 0, 0, 0,
        0xFFFFFFFF if extra else len(body), len(body), len(name), len(extra), 0, 0, 0, 0,
        0xFFFFFFFF if extra else offset,
    ) + name + extra


def member(name: bytes, body: bytes) -> bytes:
    sizes = zlib.crc32(body), len(body), len(body), len(name), 0
    return struct.pack("<4s5H3L2H", b"PK\x03\x04", 20, 0, 0, 0, 0, *sizes) + name + body


def end_record(size: int, offset: int, comment: bytes = b"") -> bytes:
    return struct.pack("<4s4H2LH", b"PK\x05\x06", 0, 0, 1, 1, size, offset, len(comment)) + comment


def test_numbers_out_of_this_world_concern_only_one_member(scanner) -> None:
    first = b"MZ" + bytes(500) + member(b"a", b"nic")
    evil = member(b"zly", SECRET)
    for numbers in ((1 << 64) - 1, 502), (5, (1 << 64) - 1), (1 << 63, 1 << 63):
        nonsense = listed(b"a", 502, b"nic", struct.pack("<HH2Q", 1, 16, *numbers))
        directory = nonsense + listed(b"zly", len(first), SECRET)
        data = first + evil + directory + end_record(len(directory), len(first + evil))
        found, incomplete = look(scanner, data)
        assert found and incomplete, numbers


def test_an_end_record_that_contradicts_itself(scanner) -> None:
    """The directory ends where this record begins, and it says how long it is - but also
    where it begins.  Programs differ in what they go by."""
    decoy, evil = member(b"a", b"nic"), member(b"zly", SECRET)
    stub = b"MZ" + bytes(500)                       # so that there is no chain to follow
    body = stub + evil + decoy
    real, fake = listed(b"zly", 502, SECRET), listed(b"a", 502 + len(evil), b"nic")
    data = body + real + b"PK\x05\x05\0\0" + fake + end_record(len(fake), len(body))
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        assert archive.namelist() == ["a"]
    assert look(scanner, data) == (1, archives.NOTE_LIES)


def test_a_comment_that_looks_like_the_end(scanner) -> None:
    """Whoever checks what an end record says goes on to the one in front of it."""
    evil = b"MZ" + bytes(500) + member(b"zly", SECRET)
    directory = listed(b"zly", 502, SECRET)
    for comment in (end_record(0, 0), end_record(1 << 31, 7), b"PK\x05\x06" * 9 + bytes(20)):
        data = evil + directory + end_record(len(directory), len(evil), comment)
        assert look(scanner, data) == (1, None)


def test_a_member_passed_off_as_something_that_cannot_be_read(scanner) -> None:
    data = make_zip({"zly.bin": SECRET})
    folder = forge(data, ("directory", 46 + len("zly.bin") - 1, "<B", ord("/")))
    assert look(scanner, folder) == (1, archives.NOTE_LIES)
    encrypted = forge(data, ("directory", 8, "<H", 1))
    assert look(scanner, encrypted) == (1, archives.NOTE_ENCRYPTED)
    misplaced = make_zip({"a.txt": b"nic", "zly.bin": SECRET})
    found, incomplete = look(scanner, forge(misplaced, ("directory", 42, "<L", 0)))   # it is a.txt
    assert found == 1 and archives.NOTE_LIES in incomplete


def test_lzma_that_does_not_say_where_it_ends(scanner) -> None:
    """7-Zip writes such members; there the size in the directory is all there is to go by."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_LZMA) as archive:
        archive.writestr("zly.bin", SECRET)
    data = bytearray(buffer.getvalue())
    end = data.rfind(b"PK\x01\x02")
    data[end - 7 : end] = b"PK\x03\x04\x14\0\0"           # instead of the mark at the end
    for flags in (6, end + 8):
        data[flags] &= ~2
    assert look(scanner, bytes(data)) == (1, None)


# --------------------------------------------------------------------------
# more than one zip in a file
# --------------------------------------------------------------------------
STUB = b"MZ" + bytes(500)


def adjusted(data: bytes, by: int) -> bytes:
    """The offsets are right although so much is in front, as after ``zip -A``."""
    out, at = bytearray(data), data.find(b"PK\x01\x02")
    while out[at : at + 4] == b"PK\x01\x02":
        struct.pack_into("<L", out, at + 42, struct.unpack_from("<L", out, at + 42)[0] + by)
        at += 46 + sum(struct.unpack_from("<3H", out, at + 28))
    struct.pack_into("<L", out, at + 16, struct.unpack_from("<L", out, at + 16)[0] + by)
    return bytes(out)


@pytest.mark.parametrize("front", [b"", STUB], ids=["od-początku", "za-programem"])
@pytest.mark.parametrize("right", [False, True], ids=["przesunięte", "poprawione"])
@pytest.mark.parametrize("order", ["zły dobry", "dobry zły", "zły dobry dobry", "dobry zły dobry"])
def test_all_zips_in_one_file_are_looked_at(scanner, front, right, order) -> None:
    """``cat wirus.zip niewinny.zip > oferta.zip``: unzip opens the last one, PHP the first,
    and Java one or the other."""
    parts = {"zły": make_zip({"zly.bin": SECRET}), "dobry": make_zip({"oferta.txt": b"nic " * 50})}
    data = front
    for name in order.split():
        data += adjusted(parts[name], len(data)) if right else parts[name]
    for end in (b"", b"\0"):                       # Java takes that for a reason to look elsewhere
        assert look(scanner, data + end) == (1, archives.NOTE_LIES)


@pytest.mark.parametrize("method", [zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED])
@pytest.mark.parametrize("piped", [False, True], ids=["zwykły", "do-potoku"])
def test_a_zip_in_a_zip_is_looked_at_once(scanner, method, piped) -> None:
    """All of it is there to be seen, end record included.  Nothing is wrong with that."""
    inner = make_zip({"zly.bin": SECRET, "b/": b"", "c.txt": b"nic"})
    buffer = _Unseekable() if piped else io.BytesIO()
    with zipfile.ZipFile(buffer, "w", method, compresslevel=0) as archive:
        archive.writestr("a.txt", b"nic")
        archive.writestr("w-srodku.zip", inner)
        archive.writestr("w-srodku.docx", make_zip({"d.txt": b"nic"}))
    data = buffer.getvalue()
    assert inner[-60:] in data, "test niczego nie sprawdza"
    for end in (b"", b"\0"):
        assert look(scanner, data + end) == (1, None)


def test_an_end_record_inside_a_member(scanner) -> None:
    """It is part of a file in the last zip, but speaks of what is in front of that."""
    evil = member(b"zly", SECRET)
    directory = listed(b"zly", len(STUB), SECRET)
    data = STUB + evil + directory
    body = end_record(len(directory), len(STUB + evil))
    last = listed(b"a.bin", len(data), body)
    data += member(b"a.bin", body)
    data += last + end_record(len(last), len(data))
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        assert archive.namelist() == ["a.bin"]
    assert look(scanner, data) == (1, archives.NOTE_LIES)


def test_a_directory_that_has_to_be_searched_for(scanner) -> None:
    """All numbers in the end record are wrong.  File managers find it nevertheless."""
    data = bytearray(STUB + make_zip({"zly.bin": SECRET}))
    end = data.rfind(b"PK\x05\x06")
    struct.pack_into("<L", data, end + 12, struct.unpack_from("<L", data, end + 12)[0] + 8)
    assert archives.archive_kind(bytes(data)) == "zip"
    assert look(scanner, bytes(data)) == (1, None)


@pytest.mark.parametrize("honest", ["zwykły", "zip64", "wskazany"])
def test_two_end_records_for_different_programs(scanner, honest) -> None:
    """Some do not know the one with room for bigger numbers, or look only where they are told."""
    files = STUB + member(b"zly", SECRET) + member(b"a", b"nic")
    evil = listed(b"zly", len(STUB), SECRET)
    decoy = listed(b"a", len(files) - 34, b"nic")
    data, places = files, {}
    for name, directory in (("zly", evil), ("a", decoy)):
        places[name] = len(directory), len(data)
        data += directory + b"PK\5\5\0\0"
    told = len(data)
    for name in ("zly" if honest == "wskazany" else "a", "zly" if honest == "zip64" else "a"):
        data += struct.pack("<4sQ2H2L4Q", b"PK\x06\x06", 44, 45, 45, 0, 0, 1, 1, *places[name])
    data += struct.pack("<4sLQL", b"PK\x06\x07", 0, told, 1)
    data += end_record(*places["zly" if honest == "zwykły" else "a"])
    found, incomplete = look(scanner, data)
    assert found == 1 and archives.NOTE_LIES in incomplete


def folder_and_more(local: bytes, entry: bytes) -> bytes:
    """A folder, a member the directory does not mention, and an innocent one."""
    body = local + member(b"zly", SECRET)
    directory = entry + listed(b"a", len(body), b"nic")
    body += member(b"a", b"nic")
    return body + directory + end_record(len(directory), len(body))


@pytest.mark.parametrize("kind", ["dwa bajty", "z deskryptorem", "bez znaku", "zapisany"])
def test_a_folder_does_not_hide_what_follows_it(scanner, kind) -> None:
    """The directory says that it is empty.  Whoever reads from a pipe unpacks what is in it."""
    method, flags, size, body = {
        "dwa bajty": (8, 0, 2, b"\3\0"), "zapisany": (0, 0, 7, b"1234567"),
        "z deskryptorem": (8, 8, 0, b"\3\0PK\x07\x08" + struct.pack("<3L", 0, 2, 0)),
        "bez znaku": (8, 8, 0, b"\3\0" + struct.pack("<3L", 0, 2, 0)),
    }[kind]
    local = struct.pack("<4s5H3L2H", _LOCAL, 20, flags, method, 0, 0, 0, size, 0, 2, 0) + b"d/"
    data = folder_and_more(local + body, listed(b"d/", 0, b""))
    assert look(scanner, data) == (1, archives.NOTE_LIES)


def test_a_folder_as_java_writes_it(scanner) -> None:
    """Two bytes that unpack to nothing.  That is no contradiction."""
    java = struct.pack("<4s5H3L2H", _LOCAL, 20, 8, 8, 0, 0, 0, 0, 0, 2, 0) + b"d/\3\0PK\x07\x08"
    java += struct.pack("<3L", 0, 2, 0)
    entry = struct.pack("<4s6H3L5H2L", b"PK\x01\x02", 20, 20, 8, 8, 0, 0, 0, 2, 0, 2, *[0] * 6) + b"d/"
    body = java + member(b"zly", SECRET)
    directory = entry + listed(b"zly", len(java), SECRET)
    assert look(scanner, body + directory + end_record(len(directory), len(body))) == (1, None)


def test_nonsense_in_front_of_a_member_nobody_mentions(scanner) -> None:
    """Programs that use libarchive pass over it."""
    for gap in (b"smieci", bytes(30_000)):
        body = member(b"a", b"nic") + gap + member(b"zly", SECRET)
        directory = listed(b"a", 0, b"nic")
        data = body + directory + end_record(len(directory), len(body))
        assert look(scanner, data) == (1, archives.NOTE_LIES)


def test_members_that_end_in_front_of_a_lot_of_nothing(scanner) -> None:
    """Going through all of it for every single one would take hours."""
    count, name, big = 3000, b"b%05d", 20 << 20
    row = 30 + 6 + 1
    heads, directory = b"", b""
    for n in range(count):
        size = (count - n) * row + 5
        heads += struct.pack("<4s5H3L2H", _LOCAL, 20, 0, 8, 0, 0, 0, size, 0, 6, 0) + name % n + b"\7"
        directory += struct.pack(
            "<4s6H3L5H2L", b"PK\x01\x02", 20, 20, 0, 8, 0, 0, 0, size, 0, 6, *[0] * 5, n * row
        ) + name % n
    directory += listed(b"zly", len(heads) + big, SECRET)
    body = heads + bytes(big) + member(b"zly", SECRET)
    started = time.perf_counter()
    found, incomplete = look(scanner, body + directory + end_record(len(directory), len(body)))
    assert found == 1 and incomplete
    assert time.perf_counter() - started < 5


# --------------------------------------------------------------------------
# tars and compressed files that are not what they seem
# --------------------------------------------------------------------------
@pytest.mark.parametrize("pack", [bytes, gzip.compress], ids=["tar", "tar.gz"])
@pytest.mark.parametrize("damaged", [0, 1024], ids=["na-początku", "w-środku"])
def test_a_damaged_header_does_not_hide_what_follows(scanner, pack, damaged) -> None:
    """tar says "Skipping to next header" and goes on."""
    data = bytearray(make_tar({"a.txt": b"x", "b.txt": b"y", "zly.bin": SECRET}))
    data[damaged + 3] ^= 0xFF
    assert look(scanner, pack(bytes(data))) == (1, archives.NOTE_BROKEN)


@pytest.mark.parametrize("name", ["a.tar", "a.tar.gz", "a.TGZ", "a.txz"])
def test_a_tar_whose_beginning_is_gone(scanner, name) -> None:
    """Only its name still tells what it is.  tar skips to the next header here as well."""
    pack = {".tar": bytes, ".txz": lzma.compress}.get(name[-4:], gzip.compress)
    data = os.urandom(1024) + make_tar({"b.txt": b"y", "zly.bin": SECRET})[512:]
    assert look(scanner, pack(data), name) == (1, archives.NOTE_BROKEN)
    # An empty one is nothing but zeros, and nothing is wrong with it.
    assert look(scanner, pack(bytes(10240)), name) == (0, None)


def test_damage_right_after_an_extended_header(scanner) -> None:
    long_name = "b" * 150
    data = bytearray(make_tar({"a.txt": b"x", long_name: b"y", "zly.bin": SECRET}))
    header = data.find(long_name[:99].encode(), 2048)      # the ordinary one after it
    data[header + 3] ^= 0xFF
    assert look(scanner, gzip.compress(bytes(data))) == (1, archives.NOTE_BROKEN)


def test_what_follows_the_end_of_a_tar(scanner) -> None:
    harmless, evil = make_tar({"a.txt": b"x"}), make_tar({"zly.bin": SECRET})
    assert look(scanner, gzip.compress(harmless + evil)) == (1, None)      # tar -i
    assert look(scanner, gzip.compress(evil + b"smieci" * 999)) == (1, None)
    assert look(scanner, gzip.compress(evil[:-len(evil) % 10240 or None])) == (1, None)
    assert look(scanner, gzip.compress(evil[:9000])) == (0, archives.NOTE_BROKEN)


@pytest.mark.parametrize("pack", [bytes, gzip.compress], ids=["tar", "tar.gz"])
def test_the_oldest_kind_of_tar_is_recognised(scanner, pack) -> None:
    """``tar --format=v7`` puts no mark in, only a checksum."""
    data = bytearray(make_tar({"zly.bin": SECRET}))
    header = data[:257] + bytes(255)
    header[148:156] = b"%06o\0 " % (sum(header[:148]) + 8 * 32 + sum(header[156:]))
    data[:512] = header
    assert b"ustar" not in data
    assert look(scanner, pack(bytes(data))) == (1, None)


def test_an_unknown_kind_of_member_is_an_ordinary_file(scanner) -> None:
    """That is what tar makes of it."""
    data = bytearray(make_tar({"zly.bin": SECRET}))
    data[156:157] = b"Z"
    data[148:156] = b"%06o\0 " % (sum(data[:148]) + 8 * 32 + sum(data[156:512]))
    assert look(scanner, gzip.compress(bytes(data))) == (1, None)


def tar_header(kind: bytes, size: int, name: str = "x", **sparse: int) -> bytes:
    """One header with a right checksum, whatever nonsense it says."""
    info = tarfile.TarInfo(name)
    info.type, info.size = kind, size
    block = bytearray(info.tobuf(tarfile.GNU_FORMAT))
    if sparse:                                 # one piece of data, the rest is a hole
        for offset, value in ((386, sparse["at"]), (398, sparse["length"]), (483, sparse["real"])):
            block[offset : offset + 12] = b"\x80" + value.to_bytes(11, "big")
    block[148:156] = b"%06o\0 " % (sum(block[:148]) + 8 * 32 + sum(block[156:]))
    return bytes(block)


def padded(data: bytes) -> bytes:
    return data + bytes(-len(data) % 512)


def test_an_endless_chain_of_headers_is_no_way_out(scanner, eicar_bytes) -> None:
    """tarfile calls itself for each of them.  What was found besides must not be lost."""
    chain = (tar_header(b"x", 512) + padded(b"13 comment=a\n")) * 1500
    for pack in (bytes, gzip.compress):
        verdict = scanner.scan_bytes(pack(make_tar({"e.com": eicar_bytes})[:1024] + chain), "a")
        assert verdict.is_threat
        assert verdict.incomplete == archives.NOTE_BROKEN


def test_a_header_as_long_as_a_file_is_not_swallowed_whole(scanner) -> None:
    """Names and attributes fit on a page.  Taking the claim at its word costs memory."""
    long = 16 << 20
    data = gzip.compress(tar_header(b"L", long, "././@LongLink") + bytes(long), 1)
    evil = gzip.compress(make_tar({"zly.bin": SECRET}))
    tracemalloc.start()
    try:
        assert look(scanner, data + evil) == (1, archives.NOTE_BROKEN)
        assert tracemalloc.get_traced_memory()[1] < 8 << 20
    finally:
        tracemalloc.stop()


@pytest.mark.parametrize("pack", [bytes, gzip.compress], ids=["tar", "tar.gz"])
def test_holes_are_paid_for_like_everything_else(scanner, config, pack) -> None:
    """A sparse file of any size takes up one block in the archive."""
    config.archive_max_uncompressed = 5 << 20
    hole = tar_header(b"S", 0, at=0, length=0, real=1 << 20)
    budget = archives.ArchiveBudget(1000, 5 << 20)
    unpacked = [len(c) for _, c in archives.iter_members(pack(hole * 50), budget, member_cap=1 << 30)]
    assert sum(unpacked) <= 5 << 20
    assert archives.NOTE_SIZE in budget.notes


def test_a_sparse_file_is_unpacked_with_its_holes(scanner) -> None:
    """GNU tar -S.  The checksum of the file is that of the data and the holes together."""
    whole = bytes(4096) + SECRET + bytes(9000)
    scanner.db.add(Indicator(IndicatorKind.SHA256, hashlib.sha256(whole).hexdigest(), "Tylko.Skrot"))
    member = tar_header(b"S", len(SECRET), at=4096, length=len(SECRET), real=len(whole))
    data = member + padded(SECRET) + make_tar({"zly.bin": SECRET})
    assert look(scanner, gzip.compress(data)) == (2, None)


def test_a_sparse_file_does_not_reach_into_its_neighbours(scanner) -> None:
    """It claims to have more data than there is, all of it belonging to the next member."""
    member = tar_header(b"S", 512, at=0, length=9999, real=9999)
    data = member + bytes(512) + make_tar({"zly.bin": SECRET, "b.bin": b"b", "c.bin": SECRET})
    found, incomplete = look(scanner, gzip.compress(data))
    assert found and incomplete == archives.NOTE_BROKEN


def test_a_sparse_file_that_admits_to_less_than_there_is(scanner) -> None:
    data = tar_header(b"S", len(SECRET), at=0, length=0, real=0) + padded(SECRET) + bytes(1024)
    assert look(scanner, gzip.compress(data)) == (0, archives.NOTE_LIES)


def test_a_size_given_for_all_members_at_once(scanner) -> None:
    """Some programs go by it, others by what is written next to each member."""
    data = tar_header(b"g", 512) + padded(b"9 size=0\n") + make_tar({"zly.bin": SECRET})
    assert look(scanner, gzip.compress(data)) == (1, None)


PACKERS = {
    "gzip": gzip.compress, "bzip2": bz2.compress, "xz": lzma.compress,
    "lzma": lambda data: lzma.compress(data, format=lzma.FORMAT_ALONE),
}


@pytest.mark.parametrize("kind", ["tar", *PACKERS, "7z"])
def test_a_zip_glued_to_another_archive(scanner, kind) -> None:
    front = {
        "tar": make_tar({"a.txt": b"x"}), "7z": b"7z\xbc\xaf\x27\x1c\x00\x04" + os.urandom(900),
        **{name: pack(b"nic takiego") for name, pack in PACKERS.items()},
    }[kind]
    expected = archives.note_foreign("7z") if kind == "7z" else None
    assert look(scanner, front + make_zip({"zly.bin": SECRET})) == (1, expected)


@pytest.mark.parametrize("pack", ["tar", "gzip", "xz"])
def test_a_zip_inside_an_archive_is_not_taken_for_one_glued_on(scanner, pack) -> None:
    """Data that does not compress is stored as it is, directory of the zip and all."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("zly.bin", SECRET)
        archive.writestr("szum.bin", os.urandom(200_000))
    data = make_tar({"dokumenty.zip": buffer.getvalue()})
    if pack != "tar":
        data = data[: 512 + -(-len(buffer.getvalue()) // 512) * 512]       # no empty blocks
        data = gzip.compress(data, 0) if pack == "gzip" else lzma.compress(data, preset=0)
    assert b"PK\x05\x06" in data[-(1 << 16):], "test niczego nie sprawdza"
    assert look(scanner, data) == (1, None)


def test_a_zip_with_the_right_offsets_inside_a_tar(scanner) -> None:
    """Made for whoever opens the file as a zip.  Inside a tar none is, unless on purpose."""
    front = bytes(512) + STUB                                       # the header of the tar
    body = front + member(b"zly", SECRET)
    directory = listed(b"zly", len(front), SECRET)
    content = (body + directory + bytes(99) + end_record(len(directory), len(body)))[512:]
    data = make_tar({"a.bin": content, "b.zip": make_zip({"b.txt": b"nic"})})
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        assert archive.namelist() == ["b.txt"]
    found, incomplete = look(scanner, data, "a.zip")
    assert found == 1 and archives.NOTE_LIES in incomplete


@pytest.mark.parametrize("pack", [bytes, gzip.compress], ids=["tar", "tar.gz"])
def test_a_tar_behind_a_zip(scanner, pack) -> None:
    """tar passes over it: "Skipping to next header"."""
    front = make_zip({"oferta.txt": b"nic"})
    front = make_zip({"oferta.txt": os.urandom(512 - len(front) % 512)})
    front += bytes(-len(front) % 512)
    name = "a.tar" if pack is bytes else "a.tar.gz"
    data = pack(front + make_tar({"zly.bin": SECRET}))
    assert look(scanner, data, name) == (1, archives.NOTE_BROKEN)
    # Somebody has given a zip the wrong name, that is all.
    assert look(scanner, pack(make_zip({"zly.bin": SECRET})), name) == (1, None)


def test_several_streams_in_one_file(scanner) -> None:
    """Written by tools that use all cores.  With zeros in between, too."""
    evil = SECRET
    for kind, gap in (("gzip", b""), ("gzip", bytes(9000)), ("bzip2", b""), ("xz", bytes(4))):
        pack = PACKERS[kind]
        parts = [pack(evil[:700]), pack(b""), pack(evil[700:])]
        assert look(scanner, gap.join(parts)) == (1, None), (kind, gap[:4])


def test_all_parts_of_a_gzip_header(scanner) -> None:
    body = gzip.compress(SECRET)[10:]
    head = b"\x1f\x8b\x08\x1e" + bytes(6) + struct.pack("<H", 5) + b"extra"
    head += b"n" * 9000 + b"\0" + b"komentarz\0" + b"\0\0"
    assert look(scanner, head + body) == (1, None)
    assert look(scanner, head[:5000]) == (0, archives.NOTE_BROKEN)


@pytest.mark.parametrize("kind", ["gzip", "bzip2", "xz", "zip"])
def test_the_readable_part_of_a_damaged_file_is_not_lost(scanner, eicar_bytes, kind) -> None:
    content = eicar_bytes + b"".join(b"%d " % n for n in range(60_000))
    if kind == "zip":
        damaged = bytearray(make_zip({"a.bin": content}))
        damaged[len(damaged) // 2] ^= 0xFF
        data = bytes(damaged)
    else:
        pack = {
            "gzip": lambda: gzip.compress(content, 1), "bzip2": lambda: bz2.compress(content, 1),
            "xz": lambda: lzma.compress(content, preset=0),
        }[kind]
        data = pack()[:-300]
    verdict = scanner.scan_bytes(data, "a")
    assert eicar_bytes not in data and verdict.is_threat
    assert verdict.incomplete in (archives.NOTE_BROKEN, archives.NOTE_LIES)


@pytest.mark.parametrize("where", [-8, -4], ids=["suma", "długość"])
def test_wrong_numbers_at_the_end_do_not_hide_the_content(scanner, where) -> None:
    data = bytearray(gzip.compress(SECRET))
    data[where] ^= 0xFF
    assert look(scanner, bytes(data)) == (1, archives.NOTE_BROKEN)


@pytest.mark.parametrize(
    "start, name",
    [
        (b"7z\xbc\xaf\x27\x1c\x00\x04", "7z"), (b"Rar!\x1a\x07\x01\x00", "RAR"),
        (b"Rar!\x1a\x07\x00", "RAR"), (b"MSCF\0\0\0\0", "CAB"),
        (b"\x04\x22\x4d\x18", "LZ4"), (b"!<arch>\ndebian-binary   ", "deb"),
        (b"\x28\xb5\x2f\xfd", "Zstandard"),
    ],
)
def test_formats_that_are_not_opened_are_named(scanner, start, name) -> None:
    """They passed for clean, although nobody had looked inside."""
    data = start + os.urandom(900)
    for file, where in ((data, name), (make_zip({"w-srodku": data}), name)):
        verdict = scanner.scan_bytes(file, "a")
        assert not verdict.is_threat
        assert verdict.incomplete == archives.note_foreign(where)


def test_an_archive_that_wants_more_memory_than_there_is(scanner, monkeypatch, eicar_bytes) -> None:
    """Up to 4 GB, if it says so.  That costs its content, not the rest of the result."""
    def refusing(*_args, **_kwargs):
        raise MemoryError

    monkeypatch.setattr(lzma, "LZMADecompressor", refusing)
    monkeypatch.setitem(archives._UNPACKERS, "xz", refusing)
    for data in (lzma.compress(SECRET), PACKERS["lzma"](SECRET)[:5] + b"\xff" * 8 + bytes(99)):
        verdict = scanner.scan_bytes(data + eicar_bytes, "a")
        assert verdict.is_threat
        assert verdict.incomplete in (archives.NOTE_SIZE, archives.NOTE_BROKEN)


def test_data_that_looks_a_little_like_lzma(scanner) -> None:
    """That format has no magic number."""
    for data in (b"]\0\0" + os.urandom(500), b"]" + bytes(500), b"]\0\0\x80\0" + os.urandom(500)):
        assert archives.archive_kind(data) is None
        assert scanner.scan_bytes(data, "a.bin").incomplete is None
