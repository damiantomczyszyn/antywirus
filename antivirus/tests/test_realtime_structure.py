"""Long documents whose beginning was left alone, and what else can be odd about one.

Everything is put together here byte by byte, the way ordinary programs do it: with the
lists, lengths and sums that say what has to be where.  Half of the cases break that, the
other half are things that look broken at first and are not.
"""

from __future__ import annotations

import hashlib
import io
import random
import struct
import zipfile
import zlib
from collections.abc import Callable, Iterable

import pytest

from aegis.realtime.structure import expected_end, falls_apart

#: So much of a file has always been read before anybody asks.
HEAD = 65536


def noise(length: int, seed: str = "") -> bytes:
    """The same every time, so that a failure can be repeated."""
    return hashlib.shake_256(f"{seed}{length}".encode()).digest(length)


class Reading:
    """A file on a disk, and what it cost to look at it."""

    def __init__(self, data: bytes) -> None:
        self.file = io.BytesIO(data)
        self.times = self.bytes = 0

    def __call__(self, place: int, length: int) -> bytes:
        assert place >= 0 and length > 0
        self.file.seek(place)
        self.times += 1
        self.bytes += length
        return self.file.read(length)


def is_broken(data: bytes) -> bool:
    return falls_apart(data[:HEAD], len(data), Reading(data))


# --------------------------------------------------------------------------
# What ordinary programs write
# --------------------------------------------------------------------------
def photo(length: int = 250_000, seed: str = "", ending: bytes = b"\xff\xd9") -> bytes:
    """Within the picture, 0xFF is only ever followed by one of a few bytes."""
    picture = noise(length, f"zdjecie{seed}").replace(b"\xff", b"\xff\x00")
    return (
        b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01" + bytes(7)
        + b"\xff\xdb\x00\x43\x00" + bytes(range(1, 65)) + b"\xff\xda\x00\x0c" + bytes(10)
        + picture + ending
    )


def archive(method: int = zipfile.ZIP_DEFLATED, comment: bytes = b"", photos: int = 3) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", method) as packed:
        packed.writestr("[Content_Types].xml", "<Types>" + "<Default/>" * 40 + "</Types>")
        packed.writestr("word/document.xml", noise(90_000, "tekst").hex())
        for number in range(photos):
            packed.writestr(f"word/media/image{number}.jpeg", photo(50_000, str(number)))
        for number in range(20):
            packed.writestr(f"word/arkusz{number}.xml", noise(700, str(number)).hex())
        packed.comment = comment
    return buffer.getvalue()


def part(name: bytes, content: bytes) -> bytes:
    sum_of_it = zlib.crc32(name + content).to_bytes(4, "big")
    return len(content).to_bytes(4, "big") + name + content + sum_of_it


def picture(pixels: int = 250_000, length: int = 8192) -> bytes:
    """A PNG: a chain of parts, each with its length, its name and a sum."""
    packed = zlib.compress(noise(pixels, "obraz"), 1)
    return (
        b"\x89PNG\r\n\x1a\n" + part(b"IHDR", struct.pack(">2I5B", 500, pixels // 500, 8, 0, 0, 0, 0))
        + b"".join(
            part(b"IDAT", packed[at : at + length]) for at in range(0, len(packed), length)
        )
        + part(b"IEND", b"")
    )


def film() -> bytes:
    return (
        b"\x00\x00\x00\x18ftypmp42" + bytes(4) + b"isommp42\x00\x00\x00\x08free"
        + (120_016).to_bytes(4, "big") + b"mdat" + noise(120_008, "film")
        + (60_000).to_bytes(4, "big") + b"moov" + bytes(59_992)
    )


def old_document(sectors: int = 500) -> bytes:
    """A .doc is a file system of its own.  Its tables are spread over the file."""
    data = bytearray(noise(sectors * 512, "doc"))
    tables = range(0, sectors, 128)
    follows = [number + 1 if (number + 1) % 7 else 0xFFFFFFFE for number in range(sectors)]
    for number in tables:
        follows[number] = 0xFFFFFFFD
    follows += [0xFFFFFFFF] * (len(tables) * 128 - sectors)
    for number, place in enumerate(tables):
        data[place * 512 : place * 512 + 512] = struct.pack("<128I", *follows[number * 128 :][:128])
    head = (
        b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + bytes(16) + b"\x3e\x00\x03\x00\xfe\xff\x09\x00\x06\x00"
        + bytes(42) + struct.pack("<109I", *tables, *[0xFFFFFFFF] * (109 - len(tables)))
    )
    assert len(head) == 512
    return head + bytes(data)


def pdf(
    *, packed_list: bool = False, displaced: int = 0, about: bytes = b"", images: int = 4,
    list_displaced: int | None = None, length: int = 40_000,
    text: Callable[[bytes], bytes] = zlib.compress, packing: bytes = b"/FlateDecode",
) -> bytes:
    """Objects one after the other, and at the end a list of where each of them begins."""
    contents: list[tuple[bytes, bytes]] = [(b"<< /Type /Catalog /Pages 2 0 R >>", b"")]
    contents += [(b"<< /Type /Pages /Kids [] /Count 0 >>", b"")]
    for number in range(images):
        page = b"0 0 Td (Strona) Tj " * 50 + noise(20_000, f"strona{number}").hex().encode()
        contents += [
            (b"<< /Filter " + packing + b" >>", text(page)),
            (b"<< /Subtype /Image /Filter /DCTDecode >>", photo(length, f"pdf{number}")),
        ]
    data, places = b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n", []
    for number, (head, stream) in enumerate(contents, 1):
        places.append(max(0, len(data) + displaced))
        data += b"%d 0 obj\n" % number + head
        data += b"\nstream\n" + stream + b"\nendstream" if stream else b""
        data += b"\nendobj\n"
    where = len(data)
    if packed_list:
        rows = [b"\x01" + place.to_bytes(3, "big") + b"\x00" for place in (*places, where)]
        above = [bytes(5), *rows]
        rows = [                             # only what is different from the row above
            b"\x02" + bytes((new - old) & 255 for new, old in zip(row, last))
            for row, last in zip(rows, above)
        ]
        data += (
            b"%d 0 obj\n<< /Type /XRef /W [1 3 1] /Filter /FlateDecode "
            b"/DecodeParms << /Columns 5 /Predictor 12 >> " % (len(places) + 1) + about
            + b" >>\nstream\n" + zlib.compress(b"".join(rows)) + b"\nendstream\nendobj\n"
        )
    else:
        data += b"xref\n0 %d\n0000000000 65535 f \n" % (len(places) + 1)
        data += b"".join(b"%010d 00000 n \n" % place for place in places)
        data += b"trailer\n<< /Size %d /Root 1 0 R " % (len(places) + 1) + about + b" >>\n"
    where += displaced if list_displaced is None else list_displaced
    return data + b"startxref\n%d\n%%%%EOF\n" % where


DOCUMENTS = {
    "zdjecie": photo(), "docx": archive(), "docx-bez-pakowania": archive(zipfile.ZIP_STORED),
    "docx-z-komentarzem": archive(comment=b"Umowa " * 9000), "png": picture(),
    "png-w-kawalkach-po-100-kb": picture(length=100_000),
    "png-w-jednym-kawalku": picture(1_300_000, 1 << 30),
    "pdf": pdf(), "pdf-ze-spakowana-lista": pdf(packed_list=True),
    "pdf-base85": pdf(text=lambda page: page[:30_000], packing=b"[/ASCII85Decode /FlateDecode]"),
}

#: Of these, only the framework can be checked, not what is in it.
FRAMEWORK_ONLY = {"doc": old_document(), "film": film()}

DAMAGE = {
    "reszta": lambda data: data[:HEAD] + noise(len(data) - HEAD),
    "srodek": lambda data: data[:80_000] + noise(len(data) - 150_000) + data[-70_000:],
    "co-drugi-kawalek": lambda data: b"".join(
        noise(len(data[at : at + 32768]), str(at)) if at // 32768 % 2 and at >= HEAD
        else data[at : at + 32768] for at in range(0, len(data), 32768)
    ),
}


# --------------------------------------------------------------------------
# Destroyed
# --------------------------------------------------------------------------
@pytest.mark.parametrize("damage", DAMAGE.values(), ids=DAMAGE.keys())
@pytest.mark.parametrize("name", DOCUMENTS)
def test_the_rest_of_a_long_document(name, damage):
    """Ransomware left the first 64 KB alone, and every other document passed for sound."""
    proper = DOCUMENTS[name]
    assert not is_broken(proper)
    damaged = damage(proper)
    end = expected_end(proper)
    assert is_broken(damaged) or (end and end not in damaged[-HEAD:])


@pytest.mark.parametrize("name", FRAMEWORK_ONLY)
def test_a_framework_that_is_gone(name):
    proper = FRAMEWORK_ONLY[name]
    assert not is_broken(proper)
    assert is_broken(DAMAGE["reszta"](proper))


@pytest.mark.parametrize("name", [*DOCUMENTS, *FRAMEWORK_ONLY])
def test_its_beginning_alone_says_nothing_about_the_rest(name):
    """Half of a document is no destroyed one, neither here nor by itself."""
    proper = (DOCUMENTS | FRAMEWORK_ONLY)[name]
    assert not falls_apart(proper[:HEAD])
    assert not falls_apart(proper[:HEAD], len(proper))


def test_one_photo_in_a_long_document():
    """Only one page of the scan was hit, right in the middle of the picture."""
    sound = pdf(images=9)
    at = sound.index(b"\xff\xd8", len(sound) // 2) + 5000
    assert not is_broken(sound)
    assert is_broken(sound[:at] + noise(30_000) + sound[at + 30_000 :])
    sound = archive(zipfile.ZIP_STORED, photos=6)
    at = sound.index(b"\xff\xd8", len(sound) // 2) + 5000
    assert is_broken(sound[:at] + noise(30_000) + sound[at + 30_000 :])


def test_a_photo_that_is_too_long_to_be_read_in_an_archive():
    buffer = io.BytesIO()
    big = photo(1_500_000)
    with zipfile.ZipFile(buffer, "w") as packed:
        packed.writestr("DCIM/IMG_1.jpg", big)
    sound = buffer.getvalue()
    assert not is_broken(sound)
    assert is_broken(sound[:400_000] + noise(500_000) + sound[900_000:])


# --------------------------------------------------------------------------
# Sound
# --------------------------------------------------------------------------
def table(entries: int) -> bytes:
    """Where the pictures of a film begin: ever higher numbers of four bytes."""
    return b"".join(number.to_bytes(4, "big") for number in range(5000, 5000 + entries * 4711, 4711))


@pytest.mark.parametrize("behind", {
    "nic": b"", "zera": bytes(150_000), "xmp": b"<x:xmpmeta attribute='value'/>\n" * 5000,
    "film": b"\x00\x00\x00\x18ftypmp42" + table(500) + noise(300_000),
    "dlugi-film": b"\x00\x00\x00\x18ftypmp42" + table(30_000) + noise(500_000),
    "drugie-zdjecie-i-film": photo(60_000, "2") + b"\x00\x00\x00\x18ftypmp42" + noise(200_000),
    "cos-nieznanego": noise(400_000),
}.items(), ids=lambda case: case[0])
def test_what_is_behind_a_photo(behind):
    """Phones put a short film there, and some cameras what only they understand."""
    for length in (HEAD - 700, 90_000, 130_000, 400_000):
        sound = photo(length)
        assert not is_broken(sound + behind[1]), length
    damaged = sound[:100_000] + noise(200_000, "x") + sound[300_000:] + behind[1]
    assert is_broken(damaged)


def test_a_photo_with_an_unusual_beginning():
    plain = photo()
    for more in (
        b"\xff\xe1\xff\xfeExif\x00\x00" + noise(65_526),              # with a preview inside
        (b"\xff\xe2\xff\xfeICC_PROFILE\x00" + noise(65_520)) * 3,
        b"\xff" * 9,
    ):
        sound = plain[:20] + more + plain[20:]
        assert not is_broken(sound)
        assert is_broken(sound[: len(sound) - 150_000] + noise(150_000))
    lossless = plain[:20] + b"\xff\xf7\x00\x0b" + bytes(9) + noise(200_000)
    assert not is_broken(lossless), "to JPEG-LS: tam obowiązują inne zasady"


def lists_written_by_careless_programs() -> Iterable[tuple[str, bytes]]:
    yield "przesuniete-o-3", pdf(displaced=3)
    yield "przesuniete-o-700", pdf(displaced=700)
    yield "do-tylu", pdf(displaced=-9000)
    yield "spakowane-i-przesuniete", pdf(displaced=-9000, packed_list=True)
    yield "tylko-lista-na-miejscu", pdf(displaced=-9000, list_displaced=0)
    yield "tylko-spakowana-na-miejscu", pdf(displaced=-9000, list_displaced=0, packed_list=True)
    yield "bez-listy", pdf()[:-600] + b"\n%%EOF\n"
    yield "lista-donikad", pdf().replace(b"startxref\n", b"startxref\n9999")
    yield "poprzednia-lista-donikad", pdf(about=b"/Prev 77777777")
    yield "przesuniete-i-poprzednia-donikad", pdf(
        displaced=-9000, list_displaced=0, about=b"/Prev 77777777"
    )
    yield "nieznana-lista", pdf(packed_list=True).replace(b"/W [1 3 1]", b"/W [0 0 0]")
    yield "inny-sposob", pdf(packed_list=True).replace(b"/Predictor 12", b"/Predictor 15")


@pytest.mark.parametrize("data", [
    pytest.param(data, id=name) for name, data in lists_written_by_careless_programs()
])
def test_a_pdf_whose_list_has_never_been_right(data):
    """Programs that read a PDF put up with that, and so do we."""
    assert not is_broken(data)


def added_to(old: bytes, number: int, more: bytes = b"") -> bytes:
    """A signature, for example: the old list stays, and a short one is added."""
    before = int(old[old.rindex(b"startxref\n") + 10 :].split()[0])
    new = old + b"%d 0 obj\n<< /Sig 1 >>\nstream\n" % number + more + b"\nendstream\nendobj\n"
    return new + (
        b"xref\n%d 1\n%010d 00000 n \ntrailer\n<< /Prev %d >>\nstartxref\n%d\n%%%%EOF\n"
        % (number, len(old), before, len(new))
    )


def put_in(data: bytes, before: int, what: bytes) -> bytes:
    """Something new in front of one object, and all that was corrected is where the list is."""
    at, where = data.index(b"\n%d 0 obj" % before) + 1, data.rindex(b"startxref\n") + 10
    begin = int(data[where:].split()[0])
    return data[:at] + what + data[at:where] + b"%d\n%%%%EOF\n" % (begin + len(what))


@pytest.mark.parametrize("length", [300, 9000])
@pytest.mark.parametrize("before", [3, 6, 9])
@pytest.mark.parametrize("data", [
    pytest.param(pdf(), id="spis"), pytest.param(pdf(packed_list=True), id="spakowany-spis"),
])
def test_a_pdf_that_was_changed_without_its_list(data, before, length):
    """From there on nothing is where the list says, and in between is what has been packed."""
    assert not is_broken(put_in(data, before, b"% " + b"x" * (length - 3) + b"\n"))


def test_a_pdf_with_long_photos_that_was_changed_without_its_list():
    """There, no other object may begin for a long way."""
    assert not is_broken(put_in(pdf(length=150_000), 5, b"/" * 300 + b"\n"))


def test_a_pdf_that_has_lost_its_beginning_and_was_added_to_since():
    """What came in front of it was taken away.  Whoever added the photo put its place on
    the list, and only at the beginning is there anything that shows how old the rest is."""
    old = pdf(images=1, displaced=30_000, list_displaced=0)
    assert not is_broken(added_to(old, 5, photo(150_000)))


def test_a_list_may_point_to_the_space_in_front_of_an_object():
    data = pdf(displaced=-1, list_displaced=0)
    assert not is_broken(data)
    assert is_broken(data[:90_000] + noise(60_000) + data[150_000:])


def test_a_pdf_with_a_long_list_that_is_not_quite_where_it_should_be():
    """The word it begins with is further away from the end than is read of that."""
    data = pdf()
    begin = data.index(b"xref\n")
    entries = b"0000000099 00000 n \n" * 4000
    data = data[: begin + 7] + b"4011\n" + entries + data[data.index(b"trailer") :]
    assert not is_broken(data)
    closer = data.replace(b"startxref\n%d" % begin, b"startxref\n%d" % (begin - 900))
    assert closer != data and not is_broken(closer)
    assert is_broken(data[: begin - 9000] + noise(18_000) + data[begin + 9000 :])


def test_a_pdf_with_a_password():
    """Everything in it is noise, and says so."""
    sound = pdf(about=b"/Encrypt 9 0 R", text=lambda page: b"x\x9c" + noise(20_000))
    assert not is_broken(sound)
    assert is_broken(sound[:HEAD] + noise(len(sound) - HEAD - 2000) + sound[-2000:]), (
        "gdzie zaczynają się jego części, wiadomo mimo to"
    )


def test_a_pdf_that_was_added_to():
    new = added_to(pdf(), 3)
    assert not is_broken(new)
    assert is_broken(new[:90_000] + noise(60_000) + new[150_000:])


def test_a_pdf_that_was_added_to_again_and_again():
    """The first lists are not even read then, so there are more objects than we know of."""
    new = pdf(images=1)
    for number in range(7):
        new = added_to(new, 20 + number, photo(40_000, f"wersja{number}"))
    assert not is_broken(new)
    begin = new.index(b"25 0 obj") - 9000
    assert is_broken(new[:begin] + noise(18_000) + new[begin + 18_000 :])


def rebased(data: bytes, by: int) -> bytes:
    """As if so many bytes had been in front of the archive when the list was written."""
    changed = bytearray(data)
    for sign, where in ((b"PK\x01\x02", 42), (b"PK\x05\x06", 16)):
        at = data.find(sign)
        while at >= 0:
            place, = struct.unpack_from("<I", data, at + where)
            struct.pack_into("<I", changed, at + where, place + by)
            at = data.find(sign, at + 1)
    return bytes(changed)


def test_a_list_that_goes_on_as_noise():
    """What is still listed is in order.  The rest nobody will ever find again."""
    sound = archive()
    begin, end = sound.index(b"PK\x01\x02") + 200, sound.index(b"PK\x05\x06")
    assert is_broken(sound[:begin] + noise(end - begin) + sound[end:])
    assert is_broken(sound[: begin - 200] + noise(end - begin + 200) + sound[end:])


def test_archives_that_are_odd_but_sound():
    plain = archive()
    many = io.BytesIO()
    with zipfile.ZipFile(many, "w") as packed:
        for number in range(1200):
            packed.writestr(f"src/main/java/pl/przyklad/projekt/Klasa{number}.java", b"class A {}")
    odd = {
        "bez programu, który je rozpakowywał": rebased(plain, 70_000),
        "z długim spisem": many.getvalue(),
        "z innym archiwum z przodu": plain + plain,
        "z innym archiwum z przodu i długim spisem": plain + many.getvalue(),
        "z czymś z tyłu": plain + noise(3000),
        "z czymś pomiędzy": plain.replace(b"PK\x05\x06", b"PK\x06\x06" + bytes(52) + b"PK\x05\x06"),
        "bez spisu": plain[: plain.index(b"PK\x01\x02")],
    }
    for how, data in odd.items():
        assert not is_broken(data), how


def with_a_password(data: bytes) -> bytes:
    """Every member says so, once where it is and once in the list."""
    changed = bytearray(data)
    for sign, flags in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
        at = data.find(sign)
        while at >= 0:
            changed[at + flags] |= 1
            at = data.find(sign, at + 1)
    return bytes(changed)


def test_an_archive_with_a_password_holds_noise():
    """What a member adds up to is said about what is in it, not about what can be read."""
    sound = archive()
    wrong = bytearray(sound)
    for at in range(sound.index(b"PK\x01\x02"), len(sound) - 46):
        if sound.startswith(b"PK\x01\x02", at):
            wrong[at + 16] ^= 0xFF
    assert is_broken(bytes(wrong)) and not is_broken(with_a_password(bytes(wrong)))


@pytest.mark.parametrize("name", [*DOCUMENTS, *FRAMEWORK_ONLY])
def test_what_has_not_arrived_yet(name):
    """Pieces of a download come in any order, and there are zeros where others belong."""
    proper = (DOCUMENTS | FRAMEWORK_ONLY)[name]
    chance = random.Random(name)
    for size in (4096, 16384, 65536, 65536, 100_000):
        parts = [proper[at : at + size] for at in range(HEAD, len(proper), size)]
        there = proper[:HEAD] + b"".join(
            one if chance.random() < 0.5 else bytes(len(one)) for one in parts
        )
        assert not is_broken(there), size
        end = chance.randrange(HEAD, len(proper))
        assert not is_broken(proper[:end]), end
        assert not is_broken(proper[:end] + bytes(len(proper) - end)), end


# --------------------------------------------------------------------------
# What it may cost, and what may happen
# --------------------------------------------------------------------------
def bomb() -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED, compresslevel=1) as packed:
        for number in range(3):
            packed.writestr(f"{number}.xml", bytes(30_000_000))
    return buffer.getvalue()


@pytest.mark.parametrize("data", [
    pytest.param(archive(photos=60), id="duzo-zdjec"),
    pytest.param(archive(zipfile.ZIP_STORED, photos=60), id="bez-pakowania"),
    pytest.param(pdf(images=60), id="dlugi-pdf"), pytest.param(photo(4_000_000), id="duze-zdjecie"),
    pytest.param(picture(3_000_000), id="duzy-obraz"),
    pytest.param(picture(3_000_000, 1 << 30), id="w-jednym-kawalku"),
    pytest.param(bomb(), id="sto-razy-wiecej-po-rozpakowaniu"),
])
def test_a_long_document_costs_no_more_than_others(data):
    """Thousands may change at once, and each of them is looked at."""
    for content in (data, DAMAGE["reszta"](data), DAMAGE["co-drugi-kawalek"](data)):
        reading = Reading(content)
        falls_apart(content[:HEAD], len(content), reading)
        assert reading.bytes < 2_500_000 and reading.times <= 1100


@pytest.mark.parametrize("name", [*DOCUMENTS, *FRAMEWORK_ONLY])
def test_no_content_can_stop_us(name):
    """Whatever the numbers in a file say, looking at it ends with an answer."""
    proper = (DOCUMENTS | FRAMEWORK_ONLY)[name]
    chance = random.Random(name)
    signs = (
        b"PK\x01\x02", b"PK\x05\x06", b"PK\x03\x04", b"startxref", b"/W", b"/Prev", b"/Predictor",
        b" obj", b" n ", b"IDAT", b"mdat", b"\xff\xda", b"\xd0\xcf",
    )
    for _ in range(40):
        damaged = bytearray(proper)
        for _ in range(chance.choice((1, 3))):
            at = proper.find(chance.choice(signs), chance.randrange(len(proper)))
            at = max(0, at) + chance.randrange(60)
            count = chance.choice((1, 2, 4, 8))
            damaged[at : at + count] = chance.choice((b"\xff", b"\x00", b"9", b"\x80")) * count
        is_broken(bytes(damaged))
        falls_apart(bytes(damaged[: chance.randrange(700)]))
