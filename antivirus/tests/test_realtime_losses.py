"""When is a document lost, and when does it only look like that?

Real files on both ways of watching, with nobody to blame: who did it is a different
question.  Every case is a short piece of work on the documents of an ordinary folder.
Half of them destroy documents, each in a way that once went unnoticed, and the number
has to be exact.  The other half are things that ordinary programs do all day.
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import io
import math
import mmap
import os
import shutil
import struct
import tarfile
import threading
import time
import zipfile
from collections.abc import Callable
from pathlib import Path

import pytest

from aegis.models import BehaviorKind, Severity
from aegis.realtime import rounds, unfinished
from aegis.realtime import watcher as module
from aegis.realtime.attribution import WriterTracker
from aegis.realtime.behavior import BehaviorEngine
from aegis.realtime.structure import expected_end
from aegis.realtime.watcher import HAVE_WATCHDOG, RealtimeMonitor

BOTH = ["polling", pytest.param("watchdog", marks=pytest.mark.skipif(
    not HAVE_WATCHDOG, reason="brak pakietu watchdog"))]


needs_procfs = pytest.mark.skipif(
    not os.path.isdir("/proc/self/fdinfo"), reason="nie wiadomo, kto ma otwarty plik"
)


def noise(length: int, seed: str = "") -> bytes:
    """The same every time, so that a failure can be repeated."""
    return hashlib.shake_256(f"{seed}{length}".encode()).digest(length)


def document(name: str) -> bytes:
    """What an ordinary program would put into a file of that name."""
    kind = name.rpartition(".")[2]
    if kind in ("docx", "zip"):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
            for part in range(3):
                archive.writestr(f"word/{part}.xml", noise(4000, f"{name}{part}").hex())
        return buffer.getvalue()
    if kind == "pdf":
        return b"%PDF-1.7\n1 0 obj\nstream\n" + noise(9000, name) + b"\nendstream\n%%EOF\n"
    if kind == "jpg":
        picture = noise(9000, name).replace(b"\xff", b"\xff\x00")
        return (
            b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01" + bytes(7) + b"\xff\xda\x00\x0c" + bytes(10)
            + picture + b"\xff\xd9"
        )
    signatures = {
        "kdbx": b"\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5", "mkv": b"\x1aE\xdf\xa3\x9f\x42\x82\x88matroska",
        "blend": b"BLENDER-v405", "xcf": b"gimp xcf v011\x00",
    }
    if kind in signatures:
        return signatures[kind] + noise(9000, name)
    return f"{name}: zakupy, plany i adresy na nowy rok. ".encode() * 200


def long_document(name: str) -> bytes:
    """The same with everything that says where the rest of it is; a few times as long as
    what is always read of a file."""
    parts = [
        b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01" + bytes(7) + b"\xff\xda\x00\x0c" + bytes(10)
        + noise(60_000, f"{name}{part}").replace(b"\xff", b"\xff\x00") + b"\xff\xd9"
        for part in range(4)
    ]
    kind = name.rpartition(".")[2]
    if kind == "docx":
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("[Content_Types].xml", "<Types/>")
            for number, part in enumerate(parts):
                archive.writestr(f"word/media/image{number}.jpeg", part)
        return buffer.getvalue()
    if kind == "pdf":
        data, places = b"%PDF-1.7\n", []
        for number, part in enumerate(parts, 1):
            places.append(len(data))
            data += b"%d 0 obj\n<< /Filter /DCTDecode >>\nstream\n" % number + part
            data += b"\nendstream\nendobj\n"
        return (
            data + b"xref\n1 4\n" + b"".join(b"%010d 00000 n \n" % place for place in places)
            + b"trailer\n<< /Size 5 >>\nstartxref\n%d\n%%%%EOF\n" % len(data)
        )
    return parts[0][:-2] + b"".join(part[20 + 14 : -2] for part in parts[1:]) + b"\xff\xd9"


NAMES = (
    "umowa.docx", "faktura.pdf", "zdjecie.jpg", "notatka.txt", "strona.html", "kod.py",
    "archiwum.zip", "tabela.csv", "umowa2.docx", "faktura2.pdf",
)
LETTERS = [f"umow{'a' * number}.txt" for number in range(12)]        # each of another size


class Folder:
    """A protected folder and what the monitor thinks has been lost in it."""

    def __init__(self, config, bus, backend: str) -> None:
        self.path = Path(config.realtime_paths[0])
        self.outside = self.path.parent / "poza"
        self.outside.mkdir()
        self.backend = backend
        self.behavior = BehaviorEngine(config, bus)
        self.looked_at: list[str] = []
        self.monitor = RealtimeMonitor(
            self, config, bus, behavior=self.behavior, backend=backend,
            tracker=WriterTracker(backend="none"),
        )

    def scan_file(self, path, *, data=None):
        self.looked_at.append(str(path))

    def fill(self, names=NAMES, below: str = "rok") -> list[Path]:
        (self.path / below).mkdir(exist_ok=True)
        paths = [self.path / below / name for name in names]
        for path in paths:
            path.write_bytes(document(path.name))
            os.utime(path, (1e9, 1e9))                # it has been there for years
        return paths

    def look(self) -> None:
        """Let everything that has happened so far be examined."""
        if self.backend == "polling":
            self.monitor.drain_once()
            return
        last = self.path / f"znak{time.monotonic_ns()}.log"       # the news comes in order
        last.write_text("koniec")
        deadline = time.monotonic() + 8
        while str(last) not in self.looked_at:
            assert time.monotonic() < deadline, "zdarzenia nie dotarły"
            time.sleep(0.005)
            self.monitor.drain_once()

    @property
    def lost(self) -> list[str]:
        return [os.path.basename(path) for path in self.behavior.lost_files(None)]

    @property
    def alarm(self) -> str:
        """What the user would be told about lost documents."""
        verdict = self.behavior.verdict_for(None)
        found = verdict.detections if verdict is not None else []
        return next((d.detail for d in found if d.rule == "encrypt_in_place"), "")


@pytest.fixture(params=BOTH)
def folder(request, config, bus):
    built = Folder(config, bus, request.param)
    yield built
    built.monitor.stop()


# --------------------------------------------------------------------------
# Destroyed
# --------------------------------------------------------------------------
def in_letters(path: Path, folder: Folder) -> None:
    path.write_bytes(b"gAAAA" + base64.urlsafe_b64encode(noise(path.stat().st_size)))


def from_outside(path: Path, folder: Folder) -> None:
    temporary = folder.outside / "x"
    temporary.write_bytes(noise(path.stat().st_size))
    os.replace(temporary, path)


def from_outside_with_its_date(path: Path, folder: Folder) -> None:
    temporary, stat = folder.outside / "x", path.stat()
    temporary.write_bytes(noise(stat.st_size))
    os.utime(temporary, ns=(stat.st_atime_ns, stat.st_mtime_ns))
    os.replace(temporary, path)


def out_and_back(path: Path, folder: Folder) -> None:
    temporary = folder.outside / "x"
    os.replace(path, temporary)
    temporary.write_bytes(noise(temporary.stat().st_size))
    os.replace(temporary, path)


def but_the_beginning(path: Path, folder: Folder) -> None:
    data = path.read_bytes()
    path.write_bytes(data[:4096] + noise(len(data) - 4096))


def with_zeros(path: Path, folder: Folder) -> None:
    path.write_bytes(bytes(path.stat().st_size))


def time_put_back(path: Path, folder: Folder) -> None:
    stat = path.stat()
    path.write_bytes(noise(stat.st_size))
    os.utime(path, ns=(stat.st_atime_ns, stat.st_mtime_ns))


def through_memory(path: Path, folder: Folder) -> None:
    with open(path, "r+b") as handle, mmap.mmap(handle.fileno(), 0) as memory:
        memory[:] = noise(len(memory))


def by_a_copy(path: Path, folder: Folder) -> None:
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_bytes(noise(path.stat().st_size))
    temporary.rename(path.with_name(path.name + ".LOCKED"))
    path.unlink()


def by_a_copy_and_emptied(path: Path, folder: Folder) -> None:
    path.with_name(path.name + ".wncry").write_bytes(noise(path.stat().st_size))
    path.write_bytes(b"")


def written(how: Callable[[bytes], bytes]) -> Callable[[Path, Folder], None]:
    """Overwritten with what *how* makes of so much noise."""
    def attack(path: Path, folder: Folder) -> None:
        path.write_bytes(how(noise(path.stat().st_size, path.name)))
    return attack


def out_of_reach(path: Path, folder: Folder) -> None:
    path.write_bytes(noise(path.stat().st_size))
    path.chmod(0)


def out_of_reach_from_outside(path: Path, folder: Folder) -> None:
    temporary = folder.outside / "x"
    temporary.write_bytes(noise(path.stat().st_size))
    temporary.chmod(0)
    os.replace(temporary, path)


def locked_up(path: Path, folder: Folder) -> None:
    """What "zip -m -P haslo" does: the archive is in order, and so is every bit in it."""
    path.with_name(path.name + ".zip").write_bytes(password_zip(path))
    path.unlink()


def locked_up_under_a_short_name(path: Path, folder: Folder) -> None:
    path.with_suffix(".zip" if path.suffix != ".zip" else ".zip.zip").write_bytes(password_zip(path))
    path.unlink()


def password_zip(path: Path) -> bytes:
    content = noise(path.stat().st_size + 12, path.name)
    name = path.name.encode()
    return (
        struct.pack("<4s5H3I2H", b"PK\x03\x04", 20, 9, 8, 0, 33, 0, 0, 0, len(name), 0) + name
        + content + b"PK\x01\x02" + bytes(42) + name + b"PK\x05\x06" + bytes(18)
    )


DESTROYED = {
    "w-base64": in_letters, "podmiana-z-zewnatrz": from_outside,
    "podmiana-ze-stara-data": from_outside_with_its_date, "tam-i-z-powrotem": out_and_back,
    "bez-poczatku": but_the_beginning, "zerami": with_zeros, "z-cofnietym-czasem": time_put_back,
    "przez-pamiec": through_memory, "kopia-i-kasowanie": by_a_copy,
    "kopia-i-oproznienie": by_a_copy_and_emptied,
    "nie-do-odczytania": out_of_reach, "nie-do-odczytania-z-zewnatrz": out_of_reach_from_outside,
    "za-naglowkiem-jpeg": written(lambda data: b"\xff\xd8\xff" + data),
    "za-naglowkiem-gzip": written(lambda data: b"\x1f\x8b\x08\x00" + data),
    "za-naglowkiem-7z": written(lambda data: b"7z\xbc\xaf\x27\x1c\x00\x04" + data),
    "ten-sam-obrazek": written(lambda data: document("obrazek.jpg")),
    "ten-sam-tekst": written(lambda data: b"Twoje pliki sa nasze.\n" * 50),
    "deadbeef": written(lambda data: (b"\xde\xad\xbe\xef" * len(data))[:len(data)]),
    "base85": written(base64.b85encode), "base32": written(base64.b32encode),
    "hex-ze-spacjami": written(lambda data: data.hex(" ").encode()),
    "zip-z-haslem": locked_up, "zip-z-haslem-pod-krotka-nazwa": locked_up_under_a_short_name,
}

#: What the user is told about most of them.  Of the rest: that there is only noise left.
TOLD = {
    "zerami": "10 dokumentów wymazanych", "deadbeef": "10 dokumentów wymazanych",
    "nie-do-odczytania": "10 dokumentów, których nie da się już odczytać",
    "nie-do-odczytania-z-zewnatrz": "10 dokumentów, których nie da się już odczytać",
    "ten-sam-obrazek": "9 dokumentów zastąpionych czymś innym, 1 dokument zastąpiony tą samą treścią",
    "ten-sam-tekst": "6 dokumentów zastąpionych czymś innym, 4 dokumenty zastąpione tą samą treścią",
}


@pytest.mark.parametrize("how", DESTROYED)
def test_a_document_is_missed_however_it_was_destroyed(folder, how):
    if how.startswith("nie-do-odczytania") and (os.name != "posix" or os.geteuid() == 0):
        pytest.skip("tu wszystko da się odczytać")
    paths = folder.fill()
    folder.fill(["zostaje.docx"], below="inne")
    folder.monitor.start(background=False)
    for path in paths:
        DESTROYED[how](path, folder)
    folder.look()
    assert sorted(folder.lost) == sorted(NAMES), "wszystkie, i każdy raz"
    assert folder.alarm == TOLD.get(how, "10 dokumentów zamienionych w szum")


def encrypted(path: Path) -> bytes:
    """What a cipher makes of it: noise, and a few bytes more."""
    return noise(path.stat().st_size + 28, path.name)


def secret(path: Path) -> str:
    return hashlib.sha256(path.name.encode()).hexdigest()[:16]


def one_by_one(paths: list[Path], folder: Folder) -> None:
    for path in paths:
        path.with_name(secret(path)).write_bytes(encrypted(path))
        path.unlink()


def elsewhere_and_as_text(paths: list[Path], folder: Folder) -> None:
    (folder.path / "x").mkdir()
    for path in paths:
        (folder.path / "x" / secret(path)).write_bytes(base64.b64encode(encrypted(path)))
        path.unlink()


def everything_first(paths: list[Path], folder: Folder) -> None:
    for path in paths:
        (folder.path / f"{secret(path)}.dat").write_bytes(encrypted(path))
    folder.look()
    assert folder.lost == [], "na razie wszystko jest na swoim miejscu"
    for path in paths:
        path.unlink()


def deleted_before_the_copy(paths: list[Path], folder: Folder) -> None:
    for path in paths:
        content = encrypted(path)
        path.unlink()
        path.with_name(secret(path)).write_bytes(content)


@pytest.mark.parametrize("attack", [
    one_by_one, elsewhere_and_as_text, everything_first, deleted_before_the_copy,
], ids=["obok", "gdzie-indziej-w-base64", "najpierw-wszystkie-kopie", "najpierw-kasuje"])
def test_only_a_copy_under_a_random_name_is_left(folder, attack):
    paths = folder.fill()
    folder.fill(["zostaje.docx"], below="inne")
    folder.monitor.start(background=False)
    attack(paths, folder)
    folder.look()
    assert sorted(folder.lost) == sorted(NAMES)
    assert folder.alarm.startswith("10 dokumentów zamienionych w szum")


@pytest.mark.parametrize("more", [0, 400_000], ids=["tylko-one", "nie-tylko-one"])
def test_everything_in_one_archive(folder, bus, monkeypatch, more):
    """A backup that holds something else as well was made before they were deleted, too."""
    monkeypatch.setattr("aegis.realtime.behavior.ALL_GONE", 60)
    names = [f"{word}{number}.{ext}" for number in range(4) for word, ext in (
        ("umowa", "docx"), ("faktura", "pdf"), ("zdjecie", "jpg"),
    )]
    for path in folder.fill(names):
        path.write_bytes(long_document(path.name))
        os.utime(path, (1e9, 1e9))
    told: list[str] = []
    bus.subscribe(lambda event: told.append(event.message) if event.level == "warning" else None)
    folder.monitor.start(background=False)
    packed = io.BytesIO()
    with tarfile.open(fileobj=packed, mode="w") as archive:
        archive.add(folder.path / "rok", "rok")
    (folder.path / "wszystko.enc").write_bytes(noise(len(packed.getvalue()) + 32 + more))
    shutil.rmtree(folder.path / "rok")
    folder.look()
    assert told == [], "może to jeszcze nie koniec"
    monkeypatch.setattr("aegis.realtime.behavior.ALL_GONE", 0)
    wait_for(lambda: folder.monitor.drain_once() == 0 and folder.behavior._deleting is None)    # noqa: SLF001
    assert [("wszystko.enc" in message, "12 dokumentów" in message) for message in told] == (
        [(True, True)] if not more else []
    )
    assert folder.lost == [], "każdy z nich da się odzyskać tylko z tego pliku"


def test_types_that_are_not_so_common(folder):
    names = ["hasla.kdbx", "scena.blend", "plakat.xcf", "wykres.ipynb"]
    folder.fill(names)
    folder.monitor.start(background=False)
    for name in names:
        (folder.path / "rok" / name).write_bytes(noise(5000, name))
    folder.look()
    assert sorted(folder.lost) == sorted(names) and folder.alarm


def test_notes_of_one_line_count_as_well(folder):
    """Noise that short has less entropy than an ordinary text of some length."""
    names = [f"haslo{number}.txt" for number in range(12)]
    for name in names:
        (folder.path / name).write_text(f"{name}: jan, haslo Kot1Pies2!, https://bank.example/\n")
    folder.monitor.start(background=False)
    for name in names:
        (folder.path / name).write_bytes(noise(70, name))
    folder.look()
    assert sorted(folder.lost) == sorted(names) and folder.alarm


@pytest.mark.skipif(
    not HAVE_WATCHDOG or os.name != "posix" or os.geteuid() == 0, reason="tu wszystko widać"
)
def test_a_folder_that_is_shut_after_everything_in_it_was_ruined(config, bus):
    folder = Folder(config, bus, "watchdog")
    paths = folder.fill()
    closed = folder.path / "rok"
    folder.monitor.start(background=False)
    try:
        closed.chmod(0)                      # only that: nothing has been written
        folder.look()
        closed.chmod(0o700)
        folder.look()
        assert folder.lost == []
        for path in paths:
            path.write_bytes(noise(path.stat().st_size, path.name))
        closed.chmod(0)
        folder.look()
        assert sorted(folder.lost) == sorted(NAMES)
        assert folder.alarm == "10 dokumentów, których nie da się już odczytać"
    finally:
        closed.chmod(0o700)
        folder.monitor.stop()


def test_photos_that_are_all_the_same_now(folder):
    """There is nothing wrong with any of them."""
    names = [f"IMG_{number}.jpg" for number in range(6)]
    for number, path in enumerate(folder.fill(names)):
        path.write_bytes(path.read_bytes() + bytes(100 * number))      # cameras do that
    folder.monitor.start(background=False)
    for count, name in enumerate(names, 1):
        (folder.path / "rok" / name).write_bytes(document("kotek.jpg"))
        folder.look()
        assert len(folder.lost) == (count if count >= 5 else 0)
    assert folder.alarm == "6 dokumentów zastąpionych tą samą treścią"
    # Looked at once more, they are still the same.
    folder.monitor._last_handled.clear()                                  # noqa: SLF001
    os.utime(folder.path / "rok" / names[0])
    folder.look()
    assert len(folder.lost) == 6
    (folder.path / "rok" / names[0]).write_bytes(document(names[0]))
    folder.look()
    assert sorted(folder.lost) == names[1:], "ta wróciła z kopii"


def test_content_that_no_program_knows(folder):
    """Drawings, databases and older documents have little entropy, before and after."""
    paths = folder.fill(["plan.bmp", "baza.sqlite", "stare.xls"])
    plain = b"Zakupy, plany i adresy na nowy rok. " * 300
    paths[0].write_bytes(b"BM" + struct.pack("<IIIIiiHHII", 10854, 0, 54, 40, 90, 40, 1, 24, 0, 0)
                         + bytes(16) + plain)
    paths[1].write_bytes(b"SQLite format 3\x00\x10\x00\x01\x01\x00\x40\x20\x20" + bytes(76) + plain)
    paths[2].write_bytes(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + bytes(16) + b">\x00\x03\x00\xfe\xff"
                         + bytes(482) + plain)
    folder.monitor.start(background=False)
    for path in paths:
        path.write_bytes(path.read_bytes() + plain)
    folder.look()
    assert folder.lost == [], "zapisane przez swój program"
    for path in paths:
        path.write_bytes(bytes(byte ^ 0xA5 for byte in path.read_bytes()))
    folder.look()
    assert sorted(folder.lost) == ["baza.sqlite", "plan.bmp", "stare.xls"] and folder.alarm


@pytest.mark.parametrize("name", ["zdjecie{}.jpg", "umowa{}.docx", "skan{}.pdf"])
def test_the_rest_of_a_long_document(folder, name):
    """Leaving the first 64 KB alone was enough for nobody to notice anything."""
    names = [name.format(number) for number in range(6)]
    paths = folder.fill(names)
    for path in paths:
        path.write_bytes(long_document(path.name))
        os.utime(path, (1e9, 1e9))
    folder.monitor.start(background=False)
    for number, path in enumerate(paths):
        size = path.stat().st_size
        with open(path, "r+b") as handle:
            handle.seek(65536)
            # Half of them keep the end as well, with everything that is written there.
            handle.write(noise(size - 65536 - 70_000 * (number % 2), f"szum{number}"))
    folder.look()
    assert sorted(folder.lost) == names
    assert "6 dokumentów zamienionych w szum" in folder.alarm


def test_the_rest_of_a_long_text(folder):
    """Only its first 64 KB are read in full."""
    path = folder.path / "dziennik.txt"
    text = "Wpis w dzienniku, nic ciekawego.\n".encode() * 9000
    path.write_bytes(text)
    folder.monitor.start(background=False)
    path.write_bytes(text + b"jeszcze jeden\n")
    folder.look()
    assert folder.lost == []
    path.write_bytes(text[:100_000] + noise(len(text) - 100_000))
    folder.look()
    assert folder.lost == ["dziennik.txt"]


def test_a_whole_folder_away_and_back(folder):
    paths = folder.fill()
    folder.monitor.start(background=False)
    os.rename(folder.path / "rok", folder.outside / "rok")
    folder.look()
    for name in NAMES:
        (folder.outside / "rok" / name).write_bytes(noise(5000, name))
    os.rename(folder.outside / "rok", folder.path / "rok")
    folder.look()
    assert sorted(folder.lost) == sorted(path.name for path in paths) and folder.alarm


def test_a_new_name_first_and_noise_later(folder):
    paths = folder.fill()
    folder.monitor.start(background=False)
    for path in paths:
        path.rename(path.with_name(path.name + ".locked"))
    folder.look()
    assert folder.lost == []
    for path in paths:
        path.with_name(path.name + ".locked").write_bytes(noise(5000, path.name))
    folder.look()
    assert len(folder.lost) == len(paths) and folder.alarm


def test_a_name_that_promises_nothing(folder):
    """Then somebody has to have seen what was in the file.  With one that has not been
    touched since protection was switched on, nobody has."""
    paths = [folder.path / f"Notatki {number}" for number in range(8)]
    for path in paths:
        path.write_bytes(document("a.txt"))
    folder.monitor.start(background=False)
    for path in paths[:4]:
        path.write_bytes(document("b.txt"))
    folder.look()
    for path in paths:
        path.write_bytes(noise(path.stat().st_size, path.name))
    folder.look()
    assert sorted(folder.lost) == [path.name for path in paths[:4]] and folder.alarm


def test_documents_that_are_not_older_than_protection(folder):
    folder.monitor.start(background=False)
    paths = folder.fill()
    folder.look()
    for path in paths:
        from_outside(path, folder)
    folder.look()
    assert sorted(folder.lost) == sorted(NAMES) and folder.alarm


# --------------------------------------------------------------------------
# Not destroyed
# --------------------------------------------------------------------------
def backups_from_a_server(folder: Folder) -> None:
    """Syncthing, Nextcloud and rsync write under another name first."""
    for number in range(12):
        temporary = folder.path / f".syncthing.baza{number}.sql.gpg.tmp"
        temporary.write_bytes(noise(5000, str(number)))
        os.replace(temporary, folder.path / f"baza{number}.sql.gpg")


def a_slow_download(folder: Folder) -> None:
    for part in (3000, 6000, 9000):
        for number in range(6):
            name = f"odcinek{number}.sql.gpg" if number % 2 else f"odcinek{number}.zip"
            content = noise(9000, name) if number % 2 else document(name)
            (folder.path / name).write_bytes(content[:part] if part < 9000 else content)
        folder.look()


def pieces_in_any_order(folder: Folder) -> None:
    """Torrents: space is reserved first, and the beginning may well come last."""
    whole = {f"odcinek{number}.mkv": document(f"odcinek{number}.mkv") * 3 for number in range(6)}
    for pieces in ((), (1,), (1, 2), (0, 1, 2)):
        for name, data in whole.items():
            part = len(data) // 3
            (folder.path / name).write_bytes(b"".join(
                data[n * part : (n + 1) * part] if n in pieces else bytes(part) for n in range(3)
            ))
        folder.look()


def the_same_backup_every_night(folder: Folder) -> None:
    for night in range(3):
        for number in range(12):
            path = folder.path / "kopie" / f"baza{number}.sql.gpg"
            path.write_bytes(noise(5000 + night, str(number)))
        folder.look()


def last_weeks_backups_go(folder: Folder) -> None:
    for number in range(12):
        (folder.path / f"nowa{number}.sql.gpg").write_bytes(noise(5000, str(number)))
        (folder.path / "kopie" / f"baza{number}.sql.gpg").unlink()


def a_dump_encrypted_and_deleted(folder: Folder) -> None:
    for number in range(12):
        dump = folder.path / f"zrzut{number}.sql"
        dump.write_text("INSERT INTO klienci VALUES (1, 'Jan');\n" * 200)
        dump.with_name(dump.name + ".enc").write_bytes(noise(8000, str(number)))
        folder.look() if number == 5 else None
        dump.unlink()


def a_web_site_built_again(folder: Folder) -> None:
    """Brotli has no signature, and ``.br`` lies next to the file it was made from."""
    dist = folder.path / "strona" / "dist"
    for build in range(3):
        shutil.rmtree(dist, ignore_errors=True)
        dist.mkdir(parents=True)
        for number in range(12):
            source = f"function f{build}() {{ return {number}; }}\n" * 90
            (dist / f"modul{number}.js").write_text(source)
            (dist / f"modul{number}.js.br").write_bytes(noise(1500, f"{build}{number}"))
        folder.look()


def a_folder_emptied_and_filled(folder: Folder) -> None:
    """What somebody has done elsewhere arrives: old documents go, encrypted backups come."""
    shutil.rmtree(folder.path / "rok")
    folder.look()
    backups_from_a_server(folder)


def copies_from_a_stick(folder: Folder) -> None:
    """Somebody brings encrypted backups, and then tidies up."""
    for number in range(12):
        (folder.path / f"kopia{number}.tar.gpg").write_bytes(noise(20_000 + 977 * number))
    folder.look()
    for path in sorted((folder.path / "rok").iterdir())[:12]:
        path.unlink()


def a_backup_of_everything(folder: Folder) -> None:
    """The programs for that store what they have encrypted under names nobody can read."""
    (folder.path / "kopia").mkdir()
    documents = sorted((folder.path / "rok").iterdir())
    for path in documents:
        (folder.path / "kopia" / secret(path)).write_bytes(encrypted(path))
        if path.name.startswith("wakacje"):
            folder.look()
    for path in documents[:5]:               # of eighteen: those are not needed any more
        path.unlink()


def tidying_up_during_a_backup(folder: Folder) -> None:
    """It takes everything in pieces of its own, so nothing is as long as it was."""
    (folder.path / "kopia").mkdir()
    for number, path in enumerate(sorted((folder.path / "rok").iterdir())):
        (folder.path / "kopia" / f"{number:08x}").write_bytes(noise(30_000 + 1231 * number))
        path.unlink()


def exiftool(folder: Folder) -> None:
    for path in sorted((folder.path / "rok").glob("*.jpg")):
        changed = path.with_name(path.name + "_exiftool_tmp")
        changed.write_bytes(path.read_bytes() + b"podpis")
        path.rename(path.with_name(path.name + "_original"))
        changed.rename(path)


def originals_put_away(folder: Folder) -> None:
    """Somebody encrypts his documents himself, and keeps the originals in another place."""
    for number, path in enumerate(sorted((folder.path / "listy").iterdir())):
        copy = path.with_name(path.name + ".gpg" if number % 2 else f"{number:012x}")
        copy.write_bytes(noise(path.stat().st_size + 28, path.name))
        path.rename(folder.path / "kopie" / path.name)


def photos_sorted_while_backups_arrive(folder: Folder) -> None:
    for number, path in enumerate(sorted((folder.path / "rok").glob("wakacje*.jpg"))):
        path.with_name(f"kopia{number}.sql.gpg").write_bytes(noise(5000 + 77 * number, path.name))
        path.rename(folder.path / "kopie" / path.name)


def saved_in_every_way(folder: Folder) -> None:
    for round_ in range(3):
        for number, path in enumerate(sorted((folder.path / "rok").iterdir())):
            if path.name.endswith("~"):
                continue
            content = document(path.name) + b"\n" * round_
            if number % 3 == round_ % 3:
                path.write_bytes(content)                          # simply overwritten
            elif number % 3 == 1:
                temporary = path.with_name(f".~{path.name}.tmp")   # by way of another file
                temporary.write_bytes(content)
                os.replace(temporary, path)
            else:
                path.rename(path.with_name(path.name + "~"))       # with the old one put aside
                path.write_bytes(content)
        folder.look()


def folders_moved_around(folder: Folder) -> None:
    os.rename(folder.path / "rok", folder.path / "lata")
    folder.look()
    os.rename(folder.path / "lata", folder.outside / "lata")
    folder.look()
    os.rename(folder.outside / "lata", folder.path / "rok")


def new_rights_for_everybody(folder: Folder) -> None:
    for path in folder.path.rglob("*"):
        path.chmod(0o700)
    folder.look()
    (folder.path / "zaszyfrowany.txt").chmod(0o600)


def the_same_rights_again(folder: Folder) -> None:
    """``chmod -R`` and ``chown -R`` also touch files that are the way they should be."""
    for path in folder.path.rglob("*"):
        path.chmod(path.stat().st_mode & 0o777)


def locked_away(folder: Folder) -> None:
    """Somebody does not want his little brother to read them, nor himself."""
    for path in sorted((folder.path / "rok").iterdir()):
        path.chmod(0)
    folder.look()
    for path in sorted((folder.path / "rok").iterdir()):
        path.chmod(0o400)


def saved_by_another_program(folder: Folder) -> None:
    """Another type of picture, a password for the contract, a web page for the server."""
    rok = folder.path / "rok"
    picture = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" + bytes(17)
    for path in rok.glob("*.jpg"):
        size = path.stat().st_size
        path.write_bytes(
            picture + struct.pack(">I", size) + b"IDAT" + noise(size + 4, path.name)
            + bytes(4) + b"IEND" + bytes(4)
        )
    for path in rok.glob("*.docx"):
        path.write_bytes(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + bytes(16) + b">\x00\x03\x00\xfe\xff"
                         + noise(9000, path.name))
    for path in (*rok.glob("*.html"), *rok.glob("*.csv")):
        path.write_bytes(gzip.compress(path.read_bytes()))


def git_puts_them_back(folder: Folder) -> None:
    """Lessons without the answers, and pictures that are too big for a repository."""
    for number in range(12):
        (folder.path / f"zadanie{number}.py").write_text(f"def odpowiedz():\n    return {number}\n" * (
            number + 1))
    folder.look()
    for number in range(12):
        (folder.path / f"zadanie{number}.py").write_text("# Tu wpisz rozwiązanie.\n")
    for path in (folder.path / "rok").glob("*.jpg"):
        path.write_text(f"version https://git-lfs.github.com/spec/v1\noid sha256:{secret(path)}\n")


def from_a_template(folder: Folder) -> None:
    """Four forms are filled in anew, and one is filled in many times."""
    for path in sorted((folder.path / "rok").glob("wakacje*.jpg"))[:4]:
        path.write_bytes(document("pusta.jpg"))
    form = folder.path / "rok" / "umowa.docx"
    for number in range(8):
        form.write_bytes(document("szablon.docx"))
        folder.look()
        form.write_bytes(document(f"{number}.docx"))
        folder.look()


def only_other_names(folder: Folder) -> None:
    """That takes nothing away, not even from what nobody could open in the first place."""
    for path in sorted((folder.path / "rok").iterdir()):
        path.rename(path.with_suffix(".pdf" if path.suffix in (".txt", ".html") else path.suffix.upper()))
    for path in sorted((folder.path / "stare").iterdir()):
        path.rename(path.with_stem("wakacje_" + path.stem))


def never_what_the_name_says(folder: Folder) -> None:
    """A shop's web server calls a table ``.xlsx`` that has always been a web page."""
    for day in range(3):
        for number in range(6):
            page = f"<html><table><tr><td>{day * number}</td></tr></table></html>" * 40
            (folder.path / f"sprzedaz{number}.xlsx").write_text(page)
        folder.look()


def new_editions_of_long_documents(folder: Folder) -> None:
    """Written over the old ones, in several pieces, or put in their place."""
    names = [f"{kind}{number}.{ext}" for number in range(3) for kind, ext in (
        ("album", "jpg"), ("raport", "docx"), ("skan", "pdf"))]
    for name in names:
        (folder.path / name).write_bytes(long_document(name))
    folder.look()
    for number, name in enumerate(names):
        path, newer = folder.path / name, long_document(f"nowy-{name}")
        if number % 3 == 0:
            path.with_suffix(".tmp").write_bytes(newer)
            path.with_suffix(".tmp").replace(path)
            continue
        with open(path, "r+b" if number % 3 == 1 else "wb") as handle:
            for at in range(0, len(newer), 50_000):
                handle.write(newer[at : at + 50_000])
                handle.flush()
            handle.truncate()


def photos_from_a_phone(folder: Folder) -> None:
    """With a short film behind each of them.  Now they get a description as well."""
    film = b"\x00\x00\x00\x18ftypmp42" + bytes(12) + noise(150_000, "film")
    names = [f"IMG_2024{number}.jpg" for number in range(9)]
    for name in names:
        (folder.path / name).write_bytes(long_document(name) + film)
    folder.look()
    for name in names:
        path = folder.path / name
        photo, about = path.read_bytes(), b"\xff\xe1\x00\x17http://ns.adobe.com/x"
        path.with_name(name + "_exiftool_tmp").write_bytes(photo[:20] + about + photo[20:])
        path.with_name(name + "_exiftool_tmp").replace(path)


def invoices_put_back_from_a_backup(folder: Folder) -> None:
    """Whatever made them adds a line in front of an object, and does not correct the list of
    where each begins.  Nobody notices, as programs that show a PDF do without it if need be."""
    invoices = {}
    for number in range(9):
        sound = long_document(f"faktura{number}.pdf")
        at, end = sound.index(b"3 0 obj"), sound.rindex(b"startxref\n") + 10
        line = b"% Program do faktur\n" * 30
        invoices[folder.path / f"faktura_2024{number}.pdf"] = (
            sound[:at] + line + sound[at:end]
            + b"%d\n%%%%EOF\n" % (int(sound[end:].split()[0]) + len(line))
        )
    for _time in range(2):
        for path, content in invoices.items():
            path.write_bytes(content)
        folder.look()


INTACT = {
    "kopie-z-serwera": backups_from_a_server, "powolne-pobieranie": a_slow_download,
    "torrent": pieces_in_any_order, "co-noc-ta-sama-kopia": the_same_backup_every_night,
    "oryginaly-gdzie-indziej": originals_put_away,
    "zdjecia-do-folderu": photos_sorted_while_backups_arrive,
    "stare-kopie-znikaja": last_weeks_backups_go, "zrzut-bazy": a_dump_encrypted_and_deleted,
    "budowanie-strony": a_web_site_built_again, "synchronizacja": a_folder_emptied_and_filled,
    "kopie-z-pendrivea": copies_from_a_stick, "kopia-wszystkiego": a_backup_of_everything,
    "porzadki-w-trakcie-kopii": tidying_up_during_a_backup,
    "exiftool": exiftool, "zapisywanie": saved_in_every_way, "przenoszenie": folders_moved_around,
    "chmod": new_rights_for_everybody, "te-same-prawa": the_same_rights_again,
    "zamkniete": locked_away, "inny-program": saved_by_another_program, "git": git_puts_them_back,
    "z-szablonu": from_a_template, "inne-nazwy": only_other_names,
    "strona-jako-arkusz": never_what_the_name_says,
    "nowe-wersje-dlugich": new_editions_of_long_documents, "zdjecia-z-telefonu": photos_from_a_phone,
    "faktury-z-kopii": invoices_put_back_from_a_backup,
}


@pytest.mark.parametrize("work", INTACT.values(), ids=INTACT.keys())
def test_ordinary_work_loses_nothing(folder, work):
    folder.fill([*NAMES, *(f"wakacje{number}.jpg" for number in range(8))])
    folder.fill(LETTERS, below="listy")
    folder.fill([f"baza{number}.sql.gpg" for number in range(12)], below="kopie")
    for path in (folder.path / "kopie").iterdir():
        path.write_bytes(noise(5000, path.name))
    (folder.path / "zaszyfrowany.txt").write_bytes(noise(5000))
    for path in (*folder.fill([f"IMG_{number}.jpg" for number in range(8)], below="stare"),):
        path.write_bytes(noise(5000, path.name))
        os.utime(path, (1e9, 1e9))
    os.utime(folder.path / "zaszyfrowany.txt", (1e9, 1e9))          # nor is that anything new
    folder.monitor.start(background=False)
    work(folder)
    folder.look()
    assert folder.lost == [] and folder.alarm == ""
    for verdict in folder.behavior.verdicts():
        assert verdict.severity is Severity.LOW
        assert {d.rule for d in verdict.detections} <= {"mass_file_modify", "mass_delete"}, (
            "liczba zmian to jedyne, co można powiedzieć"
        )


def into_another_protected_folder(folder: Folder, paths: list[Path]) -> Path:
    for path in paths:
        path.rename(folder.outside / path.name)
    return folder.outside


def into_one_that_is_brand_new(folder: Folder, paths: list[Path]) -> Path:
    """Nobody watches it yet.  To be sure of that, whoever wants to has to wait."""
    lock = threading.Lock()
    if folder.backend == "watchdog":
        _watch, emitter = folder.monitor._watches._watched[str(folder.path)]          # noqa: SLF001
        lock = getattr(emitter.folders, "_lock", None) or emitter.folders._inotify._lock  # noqa: SLF001
    new = folder.path / "sejf"
    with lock:
        new.mkdir()
        for path in paths:
            path.rename(new / path.name)
    return new


@pytest.mark.parametrize("backend", BOTH)
@pytest.mark.parametrize("put_away", [into_another_protected_folder, into_one_that_is_brand_new])
def test_a_document_that_was_only_moved_is_not_gone(config, bus, backend, put_away):
    """In both cases the kernel says that there is a new file, and half a second later that the
    old one is gone.  Whoever had encrypted his documents and put the originals away had lost
    all of them, and was suspended for it."""
    config.realtime_debounce_ms = 20
    folder = Folder(config, bus, backend)
    config.realtime_paths = [*config.realtime_paths, str(folder.outside)]
    paths = folder.fill([f"umow{'a' * number}.txt" for number in range(30)])
    folder.monitor.start(background=False)
    try:
        for path in paths:
            copy = path.with_name(path.name + ".gpg")
            copy.write_bytes(noise(path.stat().st_size + 28, path.name))
        folder.look()
        if folder.backend == "watchdog":
            folder.monitor._patrol.step(math.inf)                       # noqa: SLF001
        backups = sorted((folder.path / "rok").glob("*.gpg"))
        there = put_away(folder, paths + backups[:10])
        folder.look()
        assert (folder.lost, folder.alarm, folder.monitor.status()["deleted"]) == ([], "", 0)
        assert all(str(there / path.name) in folder.monitor._documents for path in paths)  # noqa: SLF001
        assert not any(str(path) in folder.monitor._documents for path in paths)       # noqa: SLF001
        for path in paths[:3]:                                         # and these really are
            (there / path.name).unlink()
        folder.look()
        assert folder.monitor.status()["deleted"] == 3
    finally:
        folder.monitor.stop()


@pytest.mark.skipif(not HAVE_WATCHDOG, reason="brak pakietu watchdog")
def test_opening_a_file_does_not_change_it(config, bus):
    """The kernel says that a file open for writing was closed, not whether that was used."""
    folder = Folder(config, bus, "watchdog")
    try:
        paths = folder.fill([f"tabela{number}.csv" for number in range(30)])
        time.sleep(0.05)                     # the times of files are not that exact
        folder.monitor.start(background=False)
        for path in paths:
            open(path, "r+b").close()
        folder.look()
        written = {path for _when, path in folder.behavior._actors[None].writes}  # noqa: SLF001
        assert not written & {str(path) for path in paths}
    finally:
        folder.monitor.stop()


# --------------------------------------------------------------------------
# What there was before
# --------------------------------------------------------------------------
@pytest.mark.skipif(not HAVE_WATCHDOG, reason="brak pakietu watchdog")
def test_protection_does_not_wait_for_the_list_of_documents(config, bus, monkeypatch):
    """With a hundred thousand files, or a slow disk, making it takes a while."""
    folder = Folder(config, bus, "watchdog")
    paths = folder.fill()
    may_go_on = threading.Event()
    real = rounds.stamp_of

    def slow(info):
        may_go_on.wait(10)
        return real(info)

    monkeypatch.setattr(rounds, "stamp_of", slow)
    config.realtime_debounce_ms = 20
    try:
        started = time.monotonic()
        folder.monitor.start()
        assert time.monotonic() - started < 2
        # What is changed was there before.  Of a new file nobody can tell yet, and to
        # suspect every download that begins together with protection would be worse.
        paths[0].write_bytes(noise(5000))
        from_outside(paths[1], folder)
        (folder.path / "pobierany.docx").write_bytes(noise(5000))
        wait_for(lambda: str(folder.path / "pobierany.docx") in folder.looked_at)
        assert folder.lost == [paths[0].name]
        may_go_on.set()
        wait_for(lambda: str(paths[2]) in folder.monitor._documents)      # noqa: SLF001
        from_outside(paths[2], folder)
        wait_for(lambda: len(folder.lost) == 2)
        folder.looked_at.clear()
        (folder.path / "pobierany.docx").write_bytes(noise(6000))
        wait_for(lambda: str(folder.path / "pobierany.docx") in folder.looked_at)
        assert folder.lost == [paths[0].name, paths[2].name]
    finally:
        may_go_on.set()
        folder.monitor.stop()


@pytest.mark.skipif(not HAVE_WATCHDOG, reason="brak pakietu watchdog")
@pytest.mark.parametrize("system", ["ext4", "overlay"])
def test_what_the_kernel_does_not_report_is_noticed_all_the_same(
    config, bus, monkeypatch, tmp_path, system
):
    """A hard link lies outside the protected folder.  The kernel only reports a change to
    the folder through which the file was opened, so nobody hears of it.

    In a container everything is on an overlay.  It was taken for a drive far away, whose files
    are only to be looked at when there is news about them."""
    if hasattr(os, "major"):
        device, table = tmp_path.stat().st_dev, tmp_path / "mountinfo"
        where = f"{os.major(device)}:{os.minor(device)}"
        table.write_text(f"28 1 {where} / / rw - {system} {system} rw\n")
        monkeypatch.setattr("aegis.realtime.mounts._TABLE", str(table), raising=False)
    monkeypatch.setattr("aegis.realtime.rounds._TOLD_SEC", 0.1, raising=False)
    monkeypatch.setattr("aegis.realtime.patrol._PACE_SEC", 0.2, raising=False)
    config.realtime_debounce_ms = 20
    folder = Folder(config, bus, "watchdog")
    paths = folder.fill()
    for path in paths:
        os.link(path, folder.outside / path.name)
    try:
        folder.monitor.start()
        wait_for(lambda: all(str(path) in folder.monitor._documents for path in paths))  # noqa: SLF001
        for name in NAMES:
            (folder.outside / name).write_bytes(noise(5000, name))
        wait_for(lambda: len(folder.lost) == len(NAMES))
        assert sorted(folder.lost) == sorted(NAMES) and folder.alarm
    finally:
        folder.monitor.stop()


@pytest.mark.skipif(not HAVE_WATCHDOG, reason="brak pakietu watchdog")
def test_the_news_come_later_than_the_list(config, bus, monkeypatch):
    """Somebody is copying encrypted files while protection starts.  The list of what was
    there finds some of them before anybody has reported that they are new."""
    monkeypatch.setattr("aegis.realtime.rounds._SOON_SEC", 0.5)
    folder = Folder(config, bus, "watchdog")
    old, *others = folder.fill()
    listed, monitor = threading.Event(), folder.monitor
    read, take_in, submit = monitor._read_folder, monitor._take_in_secrets, monitor.submit  # noqa: SLF001

    def with_a_download(where):
        everywhere = monitor._watches.covers(str(old.parent))                 # noqa: SLF001
        if everywhere and not (folder.path / "kopia0.docx").exists():
            time.sleep(0.05)                 # the times of files are not that exact
            for number in range(6):
                (folder.path / f"kopia{number}.docx").write_bytes(noise(5000, str(number)))
            old.write_bytes(noise(5000))
        return read(where)

    def once_all_have_been_seen(*args):
        take_in(*args)
        listed.set()

    def later(*args, **kwargs):
        listed.wait(10)
        time.sleep(0.002)
        return submit(*args, **kwargs)

    monkeypatch.setattr(monitor, "_read_folder", with_a_download)
    monkeypatch.setattr(monitor, "_take_in_secrets", once_all_have_been_seen)
    monkeypatch.setattr(monitor, "submit", later)
    config.realtime_debounce_ms = 20
    try:
        monitor.start()
        wait_for(lambda: len(folder.looked_at) >= 7)
        assert folder.lost == [old.name], "a nie to, co dopiero przybyło"
        others[0].write_bytes(noise(5000))
        wait_for(lambda: len(folder.lost) == 2)
        # From then on, whatever is not on the list was not there before.
        wait_for(lambda: not monitor._documents._listing)                     # noqa: SLF001
    finally:
        folder.monitor.stop()


def in_place(path: Path, folder: Folder) -> None:
    path.write_bytes(noise(path.stat().st_size, path.name))


def with_a_new_name(path: Path, folder: Folder) -> None:
    in_place(path, folder)
    path.rename(path.with_name(path.name + ".locked"))


def by_a_copy_afterwards(path: Path, folder: Folder) -> None:
    content = noise(path.stat().st_size, path.name)
    path.unlink()
    path.with_name(path.name + ".locked").write_bytes(content)


def by_a_copy_called_otherwise(path: Path, folder: Folder) -> None:
    name = hashlib.sha256(path.name.encode()).hexdigest()[:12]
    path.with_name(name).write_bytes(noise(path.stat().st_size + 28, path.name))
    path.unlink()


@pytest.fixture()
def flooded(config, bus, monkeypatch):
    """A big archive is being unpacked, so the news of the kernel are seconds late: those about
    the documents are somewhere behind all the new files."""
    monkeypatch.setattr(module, "_FLOOD", 100.0)         # not every computer is that fast
    config.realtime_debounce_ms = 20
    folder = Folder(config, bus, "watchdog")
    unpacked = [folder.outside / f"{number}.txt" for number in range(4000)]
    for path in unpacked:
        path.write_text("z paczki")
    real, late, over = folder.monitor.submit, [], threading.Event()

    def submit(path, kind, **more):
        if more.get("secret"):
            return real(path, kind, **more)
        late.append((path, kind, more))                  # it will come in later on
        return True

    def report() -> None:
        for number, path in enumerate(unpacked):
            real(str(path), BehaviorKind.FILE_CREATE)
            if number % 4 == 0 and over.wait(0.01):
                break

    def go_on() -> None:
        """Now the rest of the news comes in, too."""
        over.set()
        thread.join()
        folder.monitor.submit = real
        for path, kind, more in late:
            real(path, kind, **more)

    thread = threading.Thread(target=report)
    folder.monitor.submit, folder.late, folder.go_on = submit, thread, go_on
    yield folder
    over.set()
    folder.monitor.stop()


@pytest.mark.skipif(not HAVE_WATCHDOG, reason="brak pakietu watchdog")
@pytest.mark.parametrize("how", [
    in_place, with_a_new_name, by_a_copy, by_a_copy_afterwards, by_a_copy_called_otherwise,
])
def test_a_document_is_missed_before_the_kernel_has_told_of_it(flooded, how, monkeypatch):
    monkeypatch.setattr("aegis.realtime.rounds._TOLD_SEC", 30.0)     # that would be too late
    written = set()
    monkeypatch.setattr(flooded.monitor._tracker, "authors", lambda changes, topic="": (    # noqa: SLF001
        written.update(change.path for change in changes if change.written) or {}
    ))
    paths = flooded.fill()
    flooded.monitor.start()
    wait_for(lambda: all(str(path) in flooded.monitor._documents for path in paths))  # noqa: SLF001
    flooded.late.start()
    for path in paths:
        time.sleep(0.05)
        how(path, flooded)
    wait_for(lambda: len(flooded.lost) == len(NAMES))
    assert flooded.late.is_alive(), "a nie dopiero, gdy wszystko już wiadomo"
    assert flooded.alarm.startswith("10 dokumentów")
    assert len([path for path in written if path.startswith(str(flooded.path))]) == 10, (
        "kto to był, widać po tym, ile zapisał"
    )
    # In the end everybody has told of all of it.
    flooded.go_on()
    monkeypatch.setattr("aegis.realtime.rounds._TOLD_SEC", 0.0)
    now, patrol = time.time(), flooded.monitor._patrol                    # noqa: SLF001
    patrol.look_now()
    wait_for(lambda: patrol.known_until > now and not flooded.monitor.status()["pending"])
    flooded.look()
    assert len(flooded.lost) == len(NAMES), "wszystkie, i każdy raz"


@pytest.mark.skipif(not HAVE_WATCHDOG, reason="brak pakietu watchdog")
def test_ordinary_work_loses_nothing_while_the_news_are_late(flooded, monkeypatch):
    written = []
    monkeypatch.setattr(flooded.monitor._tracker, "authors", lambda changes, topic="": (    # noqa: SLF001
        written.extend(change.path for change in changes if change.written) or {}
    ))
    letters = flooded.fill(LETTERS, below="listy")
    paths = flooded.fill([*NAMES, *(f"wakacje{number}.jpg" for number in range(8))])
    backups = flooded.fill([f"baza{number}.sql.gpg" for number in range(12)], below="kopie")
    for path in backups:
        path.write_bytes(noise(5000, path.name))
    flooded.monitor.start()
    wait_for(lambda: all(
        str(path) in flooded.monitor._documents for path in letters + paths      # noqa: SLF001
    ))
    flooded.late.start()
    with monkeypatch.context() as patch:
        patch.setattr(flooded, "look", lambda: time.sleep(0.3))           # it comes by meanwhile
        saved_in_every_way(flooded)
        flooded.look()
        for path in paths[:4]:
            path.rename(path.with_name(path.name + ".bak"))
        for path in paths[4:8]:
            path.rename(path.with_name(f"stara {path.name}"))
        flooded.look()
        assert not [path for path in written if path.endswith(".bak") or "stara" in path], (
            "zmieniła się tylko nazwa"
        )
        for work in (
            exiftool, a_web_site_built_again, a_dump_encrypted_and_deleted, backups_from_a_server,
            last_weeks_backups_go, originals_put_away, photos_sorted_while_backups_arrive,
        ):
            work(flooded)
            flooded.look()
            assert (flooded.lost, flooded.alarm) == ([], ""), work.__name__
    assert written and flooded.late.is_alive(), "wieści z jądra jeszcze w drodze"
    flooded.go_on()
    wait_for(lambda: not flooded.monitor.status()["pending"])
    flooded.look()
    assert (flooded.lost, flooded.alarm) == ([], "")


@pytest.mark.skipif(not HAVE_WATCHDOG, reason="brak pakietu watchdog")
@pytest.mark.parametrize("ending", [".txt.old", ".html"])
def test_what_was_noticed_before_the_kernel_told_of_it_does_not_count_twice(
    flooded, ending, monkeypatch
):
    """Whoever converted a dozen files had deleted two dozen, and that is what an attack is like."""
    paths, said = flooded.fill([f"notatk{'a' * number}.txt" for number in range(12)]), []
    observe = flooded.behavior.observe
    monkeypatch.setattr(
        flooded.behavior, "observe", lambda event, *args: said.append(event) or observe(event, *args)
    )

    def counted() -> dict[bool, list[str]]:
        names: dict[bool, list[str]] = {False: [], True: []}
        for event in said:
            if event.path.startswith(str(flooded.path / "rok")):
                names[event.kind is BehaviorKind.FILE_DELETE].append(os.path.basename(event.path))
        return {gone: sorted(which) for gone, which in names.items()}

    flooded.monitor.start()
    wait_for(lambda: all(str(path) in flooded.monitor._documents for path in paths))  # noqa: SLF001
    flooded.late.start()
    converted = [path.with_suffix(ending) for path in paths]
    for path, new in zip(paths, converted):
        path.with_name("robocze.tmp").write_bytes(b"<p>" + document(path.name) + b"</p>")
        path.with_name("robocze.tmp").rename(new)
        path.unlink()
        time.sleep(0.02)
    once = {gone: sorted(p.name for p in which) for gone, which in ((False, converted), (True, paths))}
    wait_for(lambda: counted() == once)
    assert flooded.late.is_alive(), "wieści z jądra jeszcze w drodze"
    flooded.go_on()
    flooded.look()
    assert counted() == once
    assert all(str(path) in flooded.monitor._documents for path in converted)         # noqa: SLF001
    # That is only about what has been seen already.
    converted[0].write_bytes(noise(5000))
    flooded.look()
    assert flooded.lost == [converted[0].name]


@pytest.mark.skipif(not HAVE_WATCHDOG, reason="brak pakietu watchdog")
def test_nobody_goes_ahead_of_news_that_come_in_as_it_happens(config, bus, monkeypatch):
    monkeypatch.setattr(module, "_FLOOD", 100.0)
    config.realtime_debounce_ms = 0
    folder, ahead = Folder(config, bus, "watchdog"), []
    try:
        folder.monitor.start(background=False)
        monkeypatch.setattr(folder.monitor._patrol, "go_ahead", lambda: ahead.append(True))  # noqa: SLF001
        for late in (False, True):
            for number in range(300):
                path = folder.outside / f"{late}{number}.txt"
                path.write_text("z paczki")
                if not late:
                    folder.monitor.submit(str(path), BehaviorKind.FILE_CREATE)
            if late:
                time.sleep(0.2)
                for path in folder.outside.glob("True*"):
                    folder.monitor.submit(str(path), BehaviorKind.FILE_CREATE)
            assert folder.monitor.drain_once(force=False) == 300
            assert bool(ahead) is late
    finally:
        folder.monitor.stop()


@pytest.mark.skipif(not HAVE_WATCHDOG, reason="brak pakietu watchdog")
def test_new_files_are_left_to_a_kernel_that_is_late(config, bus, monkeypatch):
    """Or each of the thousands being unpacked would be looked at twice.  That a document was
    noticed at once in the meantime does not mean that the news are not late any more."""
    monkeypatch.setattr("aegis.realtime.rounds._TOLD_SEC", 0.0)
    folder = Folder(config, bus, "watchdog")
    ruined, told = folder.fill()[0], folder.path / "nowy1.docx"
    untold = folder.path / "nowy2.docx"
    os.link(ruined, folder.outside / ruined.name)
    try:
        folder.monitor.start(background=False)
        with monkeypatch.context() as patch:
            patch.setattr(folder.monitor, "submit", lambda *args, **kwargs: False)
            for path in (told, untold):
                path.write_bytes(document(path.name))
            time.sleep(0.7)
        folder.monitor.submit(str(told), BehaviorKind.FILE_CREATE)
        folder.monitor.drain_once()
        (folder.outside / ruined.name).write_bytes(noise(5000))
        folder.monitor._patrol.go_ahead()                                 # noqa: SLF001
        for _ in range(3):
            folder.monitor._patrol.step(math.inf)                         # noqa: SLF001
            folder.monitor.drain_once()
        assert folder.lost == [ruined.name]
        assert set(folder.looked_at) == {str(told), str(ruined)}
    finally:
        folder.monitor.stop()


@pytest.fixture()
def beside(config, bus, monkeypatch):
    """A folder of which the kernel reports the changes, and what is done besides."""
    monkeypatch.setattr("aegis.realtime.rounds._TOLD_SEC", 0.0)          # nothing is under way
    monkeypatch.setattr("aegis.realtime.watcher._SILENCE_SEC", 0.0)
    folder = Folder(config, bus, "watchdog")

    def compare() -> None:
        folder.monitor._patrol.step(math.inf)                             # noqa: SLF001
        folder.monitor.drain_once()

    folder.compare = compare
    yield folder
    folder.monitor.stop()


@pytest.mark.skipif(not HAVE_WATCHDOG, reason="brak pakietu watchdog")
def test_what_the_kernel_reports_is_not_looked_at_twice(beside):
    """Comparing everything finds the same differences, a moment later."""
    paths = beside.fill([f"umowa{number}.docx" for number in range(6)])
    beside.monitor.start(background=False)
    paths[0].write_bytes(document("inna.docx"))
    os.replace(paths[1], paths[2])
    os.rename(paths[3], paths[3].with_name("umowa7.docx"))
    paths[4].unlink()
    (beside.path / "nowy" / "gleboko").mkdir(parents=True)
    (beside.path / "nowy" / "gleboko" / "nowa.docx").write_bytes(document("nowa.docx"))
    (beside.path / "wychodzi").mkdir()
    (beside.path / "wychodzi" / "raport.docx").write_bytes(document("raport.docx"))
    beside.look()
    os.rename(beside.path / "wychodzi", beside.path / "wchodzi")
    beside.look()
    beside.looked_at.clear()
    events = beside.monitor.status()["events"]
    for _ in range(3):
        beside.compare()
    assert beside.looked_at == [] and beside.monitor.status()["events"] == events
    # It is still known what all of these are.
    left = [path for path in beside.path.rglob("*.docx")]
    for path in left:
        path.write_bytes(noise(5000, path.name))
    beside.look()
    assert sorted(beside.lost) == sorted(path.name for path in left)


@pytest.mark.skipif(not HAVE_WATCHDOG, reason="brak pakietu watchdog")
def test_what_has_happened_since_is_not_undone_by_old_news(beside):
    """By the time that a folder is noticed to be somewhere else there is a new one in its place."""
    (beside.path / "rok").mkdir()
    beside.monitor.start(background=False)
    os.rename(beside.path / "rok", beside.path / "stary")
    paths = beside.fill()
    beside.look()
    beside.compare()
    for path in paths:
        path.write_bytes(noise(5000, path.name))
    beside.look()
    assert sorted(beside.lost) == sorted(NAMES)


@pytest.mark.skipif(not HAVE_WATCHDOG, reason="brak pakietu watchdog")
def test_news_that_were_lost_are_made_up_for(beside, monkeypatch):
    """The kernel only keeps so many of them for somebody who has no time to listen."""
    paths = beside.fill()
    moved, folder = paths[0].with_name("przeniesiona.docx"), beside.path / "w innym"
    beside.monitor.start(background=False)
    with monkeypatch.context() as patch:
        for deaf in ("submit", "directory_moved", "directory_deleted"):
            patch.setattr(beside.monitor, deaf, lambda *args, **kwargs: False)
        os.rename(paths[0], moved)
        paths[1].write_bytes(noise(5000))
        paths[2].unlink()
        (beside.path / "nowy.docx").write_bytes(document("nowy.docx"))
        time.sleep(0.8)                      # older versions of watchdog wait for the other half
    beside.compare()
    assert beside.lost == [paths[1].name]
    assert {str(moved), str(paths[1]), str(beside.path / "nowy.docx")} == set(beside.looked_at)
    # And whole folders.
    with monkeypatch.context() as patch:
        for deaf in ("submit", "directory_moved", "directory_deleted"):
            patch.setattr(beside.monitor, deaf, lambda *args, **kwargs: False)
        os.rename(beside.path / "rok", folder)
        time.sleep(0.8)
    beside.compare()
    (folder / paths[3].name).write_bytes(noise(5000))
    beside.look()
    assert sorted(beside.lost) == sorted([paths[1].name, paths[3].name])


def wait_for(condition, timeout: float = 8.0) -> None:
    deadline = time.monotonic() + timeout
    while not condition():
        assert time.monotonic() < deadline, "nie doczekano się"
        time.sleep(0.01)


def test_more_at_once_than_the_queue_can_hold(config, bus, folder):
    """What did not fit is caught up with later, and nobody has forgotten what it was."""
    names = [f"umowa{number}.docx" for number in range(30)]
    paths = folder.fill(names)
    folder.monitor._max_pending = 5                                       # noqa: SLF001
    folder.monitor.start(background=False)
    for path in paths:
        path.write_bytes(noise(5000, path.name))
    if folder.backend == "watchdog":
        wait_for(lambda: folder.monitor.status()["dropped"])
    deadline = time.monotonic() + 8
    while len(folder.lost) < 30 and time.monotonic() < deadline:
        folder.monitor.drain_once()
        time.sleep(0.005)
    assert sorted(folder.lost) == sorted(names)
    assert folder.monitor.status()["dropped"] > 0


def test_the_protected_folder_itself_away_and_back(folder):
    folder.fill()
    folder.monitor.start(background=False)
    os.rename(folder.path, folder.outside / "x")
    folder.monitor.drain_once()
    assert folder.monitor.missing_paths == [str(folder.path)]
    for name in NAMES:
        (folder.outside / "x" / "rok" / name).write_bytes(noise(5000, name))
    os.rename(folder.outside / "x", folder.path)
    folder.monitor.drain_once()
    folder.look()
    assert sorted(folder.lost) == sorted(NAMES)


def test_a_drive_seen_for_the_first_time(folder):
    """What is on it may have been noise for years."""
    drive, another = folder.path, folder.outside / "inne"
    drive.rmdir()
    another.mkdir()
    folder.monitor.start([str(another), str(drive)], background=False)
    assert folder.monitor.missing_paths == [str(drive)]
    drive.mkdir()
    for number in range(12):
        (drive / f"umowa{number}.docx").write_bytes(noise(5000, str(number)))
    (drive / "dobra.docx").write_bytes(document("dobra.docx"))
    folder.monitor.drain_once()
    folder.monitor.drain_once()
    assert folder.lost == [] and folder.monitor.missing_paths == []
    (drive / "dobra.docx").write_bytes(noise(5000))
    folder.look()
    assert folder.lost == ["dobra.docx"]


def test_many_files_with_the_time_put_back(config, bus):
    """Only a few are looked at each time round, or going through the folders would last."""
    folder = Folder(config, bus, "polling")
    count = module._BATCH + 20                                            # noqa: SLF001
    paths = folder.fill([f"notatka{number}.txt" for number in range(count)])
    folder.monitor.start(background=False)
    for path in paths:
        time_put_back(path, folder)
    folder.look()
    assert 0 < len(folder.lost) <= module._BATCH                          # noqa: SLF001
    folder.look()
    assert len(folder.lost) == count
    folder.monitor.stop()


def test_two_may_come_across_them_at_the_same_time(config, bus, monkeypatch):
    """There is the patrol, and the rounds through folders that the kernel has no room for."""
    folder = Folder(config, bus, "polling")
    monitor, paths = folder.monitor, folder.fill()
    monitor.start(background=False)
    for path in paths:
        time_put_back(path, folder)
    others = [paths, paths[5:]]

    def take_in(some: list[Path]) -> None:
        touched = [(str(path), rounds.stamp_of(path.stat())) for path in some]
        monitor._take_in(rounds.News(touched=touched), monitor._rounds, secret=True)  # noqa: SLF001

    real = monitor._read_prefix                                           # noqa: SLF001

    def read(*args):
        if others:                                   # this very moment
            take_in(others.pop())
        return real(*args)

    monkeypatch.setattr(monitor, "_read_prefix", read)
    take_in(others.pop(0))
    assert monitor.status()["pending"] == len(paths)
    monitor.stop()


# --------------------------------------------------------------------------
# Not yet clear
# --------------------------------------------------------------------------
def test_somebody_is_still_writing(folder, monkeypatch):
    """A big archive copied over an older one has no end for a while."""
    path, = folder.fill(["projekt.zip"])
    folder.monitor.start(background=False)
    folder.monitor._config.realtime_debounce_ms = 0
    newer = document("nowszy.zip")

    def notice() -> None:
        path.write_bytes(newer[:-300])
        deadline = time.monotonic() + 8
        while not folder.monitor.status()["pending"]:
            assert time.monotonic() < deadline
            folder.monitor._poll_filesystem() if folder.backend == "polling" else time.sleep(0.005)

    monkeypatch.setattr(module, "_SETTLED_SEC", 60.0)
    notice()
    assert folder.monitor.drain_once(force=False) == 0, "za wcześnie, żeby coś powiedzieć"
    assert folder.monitor.status()["pending"] == 1, "trzeba spojrzeć jeszcze raz"
    monkeypatch.setattr(module, "_SETTLED_SEC", 0.0)
    folder.monitor.drain_once(force=False)
    assert folder.lost == ["projekt.zip"], "nikt już nic nie dopisuje"
    path.write_bytes(newer)
    folder.look()
    assert folder.lost == [], "a jednak: plik jest cały"


#: What a document looks like while somebody is bringing it up to date where it is.
HALF = {
    "bez-konca": lambda data: data[:-300],
    "miejsce-na-reszte": lambda data: bytes(len(data)),
    "sam-poczatek": lambda data: data[:3000],
}


def wait_for_news(folder: Folder) -> None:
    deadline = time.monotonic() + 8
    while not folder.monitor.status()["pending"]:
        assert time.monotonic() < deadline, "zdarzenia nie dotarły"
        folder.monitor._poll_filesystem() if folder.backend == "polling" else time.sleep(0.005)


@pytest.fixture
def slow(folder, monkeypatch):
    """Everything has been like that for a while already, and is looked at right away."""
    monkeypatch.setattr(module, "_SETTLED_SEC", 0.0)
    folder.monitor._config.realtime_debounce_ms = 0
    return folder


@needs_procfs
@pytest.mark.parametrize("name", ["umowa.docx", "faktura.pdf"])
@pytest.mark.parametrize("half", HALF.values(), ids=HALF.keys())
def test_a_document_is_not_finished_while_somebody_has_it_open(slow, name, half):
    path, = slow.fill([name])
    newer = document(f"nowsza.{name[-4:]}")
    slow.monitor.start(background=False)
    with open(path, "wb") as handle:
        handle.write(half(newer))
        handle.flush()
        wait_for_news(slow)
        assert slow.monitor.drain_once(force=False) == 0, "za wcześnie, żeby coś powiedzieć"
        assert slow.lost == []
        assert slow.monitor._known_until() > time.time() - 5, "nikt na to nie czeka"
        handle.seek(0)
        handle.write(newer)
    wait_for_news(slow)
    assert slow.monitor.drain_once(force=False) == 1
    assert slow.lost == [] and str(path) in slow.monitor._documents


@needs_procfs
@pytest.mark.parametrize("ext", ["jpg", "docx", "pdf"])
def test_a_long_document_is_brought_up_to_date_where_it_is(slow, ext):
    """As "rsync --inplace" does: for a while, the rest of it is that of the old one."""
    path = slow.path / f"dlugi.{ext}"
    path.write_bytes(long_document(path.name))
    newer = long_document(f"nowszy.{ext}")
    newer = newer[:20] + b"\xff\xe1\x00\x07Exif\x00" * (ext == "jpg") + newer[20:]
    slow.monitor.start(background=False)
    with open(path, "r+b") as handle:
        handle.write(newer[:100_000])
        handle.flush()
        wait_for_news(slow)
        slow.monitor.drain_once(force=False)
        assert slow.lost == []
        handle.write(newer[100_000:])
        handle.truncate()
    wait_for_news(slow)
    slow.monitor.drain_once(force=False)
    assert slow.lost == [] and str(path) in slow.monitor._documents


def test_a_document_is_saved_while_we_are_looking_at_it(slow, monkeypatch):
    """Then its beginning is that of the old one, and the rest does not go with it."""
    path = slow.path / "umowa.docx"
    path.write_bytes(long_document("umowa.docx"))
    slow.monitor.start(background=False)
    editions = [long_document("druga.docx"), long_document("trzecia.docx")]
    path.write_bytes(editions.pop(0))
    wait_for_news(slow)

    def in_the_middle(data: bytes) -> bytes:
        if editions:
            path.write_bytes(editions.pop())
        return expected_end(data)

    monkeypatch.setattr(module, "expected_end", in_the_middle)
    slow.monitor.drain_once(force=False)
    assert slow.lost == [] and not editions
    slow.look()
    assert slow.lost == [] and str(path) in slow.monitor._documents


@needs_procfs
def test_a_document_is_cut_off_once_it_has_been_closed(slow):
    path, = slow.fill(["umowa.docx"])
    slow.monitor.start(background=False)
    data = path.read_bytes()
    with open(path, "wb") as handle:
        handle.write(data[:-300])
        handle.flush()
        wait_for_news(slow)
        slow.monitor.drain_once(force=False)
        assert slow.lost == []
    wait_for(lambda: slow.monitor.drain_once(force=False) or slow.lost)
    assert slow.lost == ["umowa.docx"]


@needs_procfs
def test_noise_is_noise_even_if_somebody_is_still_at_it(slow):
    path, = slow.fill(["umowa.docx"])
    slow.monitor.start(background=False)
    with open(path, "r+b") as handle:
        handle.write(noise(3000))
        handle.flush()
        wait_for_news(slow)
        slow.monitor.drain_once(force=False)
        assert slow.lost == ["umowa.docx"]


@needs_procfs
def test_nobody_gets_away_with_leaving_everything_open(slow, monkeypatch):
    monkeypatch.setattr(unfinished, "MOST_AT_ONCE", 3)
    paths = slow.fill([f"umowa{number}.docx" for number in range(8)])
    slow.monitor.start(background=False)
    handles = [open(path, "r+b") for path in paths]
    try:
        for handle in handles:
            handle.truncate(4000)
        wait_for_news(slow)
        wait_for(lambda: slow.monitor.drain_once(force=False) or len(slow.lost) == 5)
    finally:
        for handle in handles:
            handle.close()
    wait_for(lambda: slow.monitor.drain_once(force=False) or len(slow.lost) == 8)


#: Programs that keep what they have encrypted under names that promise something else.
LIKE_THAT_ALL_THE_TIME = {
    "notatki.json": lambda length, seed: (
        b'{"dane": "' + base64.urlsafe_b64encode(noise(length, seed)) + b'"}'
    ),
    "hasla.txt": lambda length, seed: b"VimCrypt~03!" + noise(length, seed),
    "dziennik.md": noise,
    "wpis.xml": lambda length, seed: noise(length, seed).hex().encode(),
}


@pytest.mark.parametrize("name", LIKE_THAT_ALL_THE_TIME)
def test_what_was_noise_all_the_time_is_not_lost(folder, name):
    make, names = LIKE_THAT_ALL_THE_TIME[name], [f"{number}-{name}" for number in range(6)]
    paths = folder.fill([*names, "zakupy.txt", "zakupy.json", "zakupy.md", "zakupy.xml"])
    for path in paths[:6]:
        path.write_bytes(make(3000, path.name))
    folder.monitor.start(background=False)
    for path in paths[:6]:
        path.write_bytes(make(3100, path.name))
    folder.look()
    assert folder.lost == [] and folder.alarm == ""

    for path in paths[6:]:                                     # these are next to them
        path.write_bytes(make(3000, path.name))
    folder.look()
    assert sorted(folder.lost) == ["zakupy.json", "zakupy.md", "zakupy.txt", "zakupy.xml"]


def test_protection_does_not_wait_until_all_have_been_looked_into(folder):
    """Nor does whoever does so go home for good: a drive may be plugged in later."""
    monitor, drive = folder.monitor, folder.outside / "dysk"
    *paths, sound = folder.fill([*(f"wpis{number}.md" for number in range(6)), "zakupy.txt"])
    for path in paths:
        path.write_bytes(noise(3000, path.name))
    shutil.copytree(folder.path, drive)
    time.sleep(0.05)
    monitor.start()

    def known_for_what_they_are() -> bool:
        documents = [path for path in (*paths, sound) if str(path) in monitor._documents]
        return documents == [sound] and not monitor.status()["pending"]

    wait_for(known_for_what_they_are)
    folder.path.rename(folder.outside / "schowany")
    monitor._roots_checked = 0.0
    wait_for(lambda: monitor.missing_paths and str(sound) not in monitor._documents)
    drive.rename(folder.path)
    monitor._roots_checked = 0.0
    wait_for(known_for_what_they_are)
    for path in paths:
        path.write_bytes(noise(3100, path.name))
    wait_for(lambda: len({path for path in folder.looked_at if path.endswith(".md")}) == 6)
    monitor.stop()
    assert folder.lost == [] and folder.alarm == ""


def test_an_attack_that_had_begun_before_protection(folder):
    """Half a folder of noise is not how it has to be: the other half is lost all the same."""
    paths = folder.fill([f"umowa{number}.docx" for number in range(12)])
    for path in paths[:6]:
        path.write_bytes(noise(4000, path.name))
    folder.monitor.start(background=False)
    for path in paths[6:]:
        path.write_bytes(noise(4000, path.name))
    folder.look()
    assert sorted(folder.lost) == sorted(path.name for path in paths[6:])


def test_what_becomes_of_a_document_before_anybody_has_looked_at_it(config, bus):
    """It was fine when protection began.  Nobody may take the damage for its usual state."""
    folder = Folder(config, bus, "polling")
    paths = folder.fill()
    folder.monitor.start(background=False)
    for path in paths:
        path.write_bytes(noise(4000, path.name))
        assert folder.monitor._was_fine(str(path))                        # noqa: SLF001
    folder.look()
    assert sorted(folder.lost) == sorted(NAMES)
    folder.monitor.stop()


def test_what_never_was_what_its_name_says_is_a_document_all_the_same(folder):
    """What a shop calls ``faktura.pdf`` may well be a web page."""
    paths = folder.fill([f"faktura{number}.pdf" for number in range(6)])
    page = "<html><table><tr><td>Zażółć gęślą jaźń</td></tr>{}</table></html>"
    for number, path in enumerate(paths):
        path.write_text(page.format("<tr></tr>" * (300 + number)), encoding="utf-8")
    folder.monitor.start(background=False)
    for number, path in enumerate(paths):
        path.write_text(page.format("<tr></tr>" * (400 + number)), encoding="utf-8")
    folder.look()
    assert folder.lost == []
    for path in paths:
        path.write_bytes(noise(4000, path.name))
    folder.look()
    assert len(folder.lost) == 6


def test_what_was_restored_is_not_lost(folder):
    """And the alarm that was raised over it is taken back."""
    paths = folder.fill()
    folder.monitor.start(background=False)
    before = {path: path.read_bytes() for path in paths}
    for path in paths:
        path.write_bytes(noise(5000, path.name))
    folder.look()
    assert folder.alarm
    for path, content in before.items():
        path.write_bytes(content)
    folder.look()
    assert folder.lost == [] and folder.alarm == ""
