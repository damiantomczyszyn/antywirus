"""Watched folders that move, vanish and come back, on both ways of watching.

Files dropped here are EICAR, so "was it noticed?" has a simple answer: the real
scanner recognises the file and the real quarantine takes it away.
"""

from __future__ import annotations

import ctypes
import errno
import math
import os
import random
import shutil
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
from collections.abc import Callable, Sequence
from pathlib import Path

import pytest

from aegis.core.quarantine import Quarantine
from aegis.core.scanner import Scanner
from aegis.core.signatures import SignatureDB
from aegis.intel.baseline import ensure_baseline
from aegis.models import Indicator, IndicatorKind
from aegis.realtime.behavior import BehaviorEngine
from aegis.realtime.responder import Responder
from aegis.realtime.watcher import HAVE_WATCHDOG, RealtimeMonitor

BOTH = ["polling", pytest.param("watchdog", marks=pytest.mark.skipif(
    not HAVE_WATCHDOG, reason="brak pakietu watchdog"))]


@pytest.fixture()
def guard(config, bus):
    """Builds monitors that are stopped again whatever happens."""
    config.realtime_debounce_ms = 50
    folder = Path(config.realtime_paths[0])
    db = SignatureDB(None)
    ensure_baseline(db)
    built: list[RealtimeMonitor] = []

    def build(
        backend: str, *, background: bool = True, path: Path = folder,
        also: Sequence[Path] = (), **settings,
    ) -> RealtimeMonitor:
        for name, value in settings.items():
            setattr(config, name, value)
        scanner = Scanner(db, config, bus)
        quarantine = Quarantine(config, bus, scanner=scanner)
        monitor = RealtimeMonitor(
            scanner, config, bus, quarantine, BehaviorEngine(config, bus, db),
            Responder(config, bus, quarantine), backend=backend,
        )
        built.append(monitor)
        monitor.start([str(path), *map(str, also)], background=background)
        return monitor

    build.folder = folder
    yield build
    for monitor in built:
        monitor.stop()
    db.close()


def wait(condition, timeout: float = 8.0) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end and not condition():
        time.sleep(0.03)
    return bool(condition())


def rules(monitor: RealtimeMonitor) -> set[str]:
    return {d.rule for v in monitor._behavior.verdicts() for d in v.detections}  # noqa: SLF001


# --------------------------------------------------------------------------
# The folder itself
# --------------------------------------------------------------------------
@pytest.mark.parametrize("backend", BOTH)
@pytest.mark.parametrize("gap", [0.0, 1.5], ids=["od-razu", "po-chwili"])
def test_a_folder_that_was_replaced_is_still_watched(guard, eicar_bytes, backend, gap):
    """The kernel watches the old folder, which no longer exists."""
    monitor = guard(backend)
    shutil.rmtree(guard.folder)
    time.sleep(gap)
    guard.folder.mkdir()
    (guard.folder / "zaraz.com").write_bytes(eicar_bytes)
    assert wait(lambda: not (guard.folder / "zaraz.com").exists())
    (guard.folder / "pozniej.com").write_bytes(eicar_bytes)
    assert wait(lambda: not (guard.folder / "pozniej.com").exists())
    assert wait(lambda: monitor.missing_paths == [])


@pytest.mark.parametrize("backend", BOTH)
def test_a_missing_folder_is_reported(guard, backend):
    """"Protected" must not be said of a folder nobody can see."""
    monitor = guard(backend)
    shutil.rmtree(guard.folder)
    assert wait(lambda: monitor.missing_paths == [str(guard.folder)])


@pytest.mark.parametrize("backend", BOTH)
def test_a_folder_that_does_not_exist_yet_is_waited_for(guard, eicar_bytes, backend):
    """A disk that is not plugged in.  With no other folder, protection promised to start
    guarding it when it appears, and did not start at all."""
    disk = guard.folder / "media" / "dysk"
    monitor = guard(backend, path=disk, background=False)
    assert monitor.is_running and monitor.missing_paths == [str(disk)]
    disk.mkdir(parents=True)
    for name in ("zaraz.com", "pozniej.com"):
        (disk / name).write_bytes(eicar_bytes)
        assert wait(lambda: monitor.drain_once() >= 0 and not (disk / name).exists())
        assert monitor.missing_paths == []


@pytest.mark.skipif(sys.platform == "win32", reason="dowiązania wymagają tam uprawnień")
@pytest.mark.parametrize("backend", BOTH)
def test_a_protected_folder_that_is_a_link_is_watched(guard, eicar_bytes, tmp_path, backend):
    """The documents are on another disk, and ~/Dokumenty leads there.  Protection was said
    to be on, but only the subfolders that had been there at the start were watched."""
    disk, link = tmp_path / "dysk", guard.folder / "Dokumenty"
    (disk / "stary").mkdir(parents=True)
    link.symlink_to(disk)
    monitor = guard(backend, path=link)
    (link / "nowy").mkdir()
    for name in ("sam.com", "stary/w.com", "nowy/w.com"):
        (link / name).write_bytes(eicar_bytes)
    assert wait(lambda: not list(disk.rglob("*.com")))
    assert monitor.missing_paths == []


@pytest.mark.skipif(sys.platform == "win32", reason="dowiązania wymagają tam uprawnień")
@pytest.mark.parametrize("backend", BOTH)
def test_a_link_that_leads_somewhere_else_now_is_followed_there(
    guard, eicar_bytes, tmp_path, backend
):
    """After moving to a bigger disk."""
    link = guard.folder / "Dokumenty"
    for name in ("dysk", "wiekszy"):
        (tmp_path / name).mkdir()
    link.symlink_to(tmp_path / "dysk")
    guard(backend, path=link)
    (guard.folder / "nowe").symlink_to(tmp_path / "wiekszy")
    (guard.folder / "nowe").rename(link)
    for name in ("zaraz.com", "pozniej.com"):
        (link / name).write_bytes(eicar_bytes)
        assert wait(lambda: not (tmp_path / "wiekszy" / name).exists())


@pytest.mark.skipif(sys.platform == "win32", reason="dowiązania wymagają tam uprawnień")
@pytest.mark.parametrize("backend", BOTH)
def test_links_met_on_the_way_are_left_alone(guard, eicar_bytes, tmp_path, backend):
    """They may lead anywhere, also back up, and whatever is there need not be protected."""
    outside = tmp_path / "gdzie-indziej"
    outside.mkdir()
    monitor = guard(backend, background=False)
    (guard.folder / "skrot").symlink_to(outside)
    (guard.folder / "do-siebie").symlink_to(guard.folder)
    (outside / "obcy.com").write_bytes(eicar_bytes)
    (guard.folder / "swoj.com").write_bytes(eicar_bytes)
    assert wait(lambda: monitor.drain_once() >= 0 and not (guard.folder / "swoj.com").exists())
    monitor.drain_once()
    assert (outside / "obcy.com").exists()
    assert monitor.status()["scanned"] == 1


@pytest.mark.parametrize("backend", BOTH)
def test_folders_that_arrive_whole_are_examined(guard, eicar_bytes, tmp_path, backend):
    outside = tmp_path / "zewnatrz" / "sub"
    outside.mkdir(parents=True)
    (outside / "e.com").write_bytes(eicar_bytes)
    guard(backend)
    shutil.move(outside.parent, guard.folder / "wniesiony")
    deep = guard.folder / "nowy" / "a" / "b"
    deep.mkdir(parents=True)
    (deep / "e.com").write_bytes(eicar_bytes)
    assert wait(lambda: not list(guard.folder.rglob("e.com")))


def test_starting_and_stopping_leaves_no_threads_behind(guard):
    before = threading.active_count()
    for backend in ["polling"] + (["watchdog"] if HAVE_WATCHDOG else []):
        for _ in range(3):
            guard(backend).stop()
    assert wait(lambda: threading.active_count() <= before)


# --------------------------------------------------------------------------
# Files that only have a new path
# --------------------------------------------------------------------------
def quiet(monitor: RealtimeMonitor) -> bool:
    """Nothing is waiting any more, and nobody is in the middle of something, either."""
    with monitor._in_hand:  # noqa: SLF001
        status = monitor.status()
        busy = any(monitor._checks._under_way)  # noqa: SLF001
    return not (busy or status["pending"] or status["catching_up"] or status["unchecked"])


@pytest.mark.parametrize("backend", BOTH)
def test_renaming_a_folder_is_no_reason_to_check_all_of_it(guard, eicar_bytes, backend):
    """Nothing in it has changed, and with a thousand Word files that took minutes."""
    old, new = guard.folder / "Praca", guard.folder / "Praca 2025"
    for number in range(30):
        (old / f"{number % 3}").mkdir(parents=True, exist_ok=True)
        (old / f"{number % 3}" / f"{number}.txt").write_text(f"Notatka numer {number}. " * 20)
    monitor = guard(backend)
    assert wait(lambda: len(monitor._documents) == 30)  # noqa: SLF001
    old.rename(new)
    assert wait(lambda: str(new / "2" / "2.txt") in monitor._documents)  # noqa: SLF001
    (new / "2" / "w.com").write_bytes(eicar_bytes)
    assert wait(lambda: not (new / "2" / "w.com").exists())
    assert wait(lambda: quiet(monitor)) and monitor.status()["scanned"] == 1


@pytest.mark.parametrize("backend", BOTH)
def test_what_has_been_checked_is_not_checked_again_because_of_its_path(guard, backend):
    old, new = guard.folder / "Pobrane z poczty", guard.folder / "Faktury"
    monitor = guard(backend)
    old.mkdir()
    for number in range(5):
        (old / f"{number}.txt").write_text(f"Faktura numer {number}. " * 20)

    def scanned() -> int:
        """Nothing is under way any more, not even what happened a moment ago."""
        before = monitor.status()["scanned"]
        last = guard.folder.with_name("koniec.txt")
        last.write_text(f"{time.time()}")
        last.replace(guard.folder / last.name)       # at once: nobody can come across half of it
        assert wait(lambda: monitor.status()["scanned"] > before)
        time.sleep(0.2)
        assert wait(lambda: quiet(monitor))
        return monitor.status()["scanned"]

    assert wait(lambda: monitor.status()["scanned"] == 5 and quiet(monitor))
    old.rename(new)
    assert scanned() == 6
    (new / "0.txt").rename(new / "zero.txt")
    assert scanned() == 7
    # But what it is called may tell something about it, and so does what is in it now.
    (new / "1.txt").rename(new / "1.txt.bat")
    assert scanned() == 9
    (new / "2.txt").write_text("Coś zupełnie innego. " * 20)
    (new / "2.txt").rename(new / "dwa.txt")
    assert scanned() == 11
    # Nor is it an answer for ever: today more is known than yesterday.
    news = Indicator(IndicatorKind.SHA256, "ab" * 32, name="Wirus.Dzisiejszy")
    assert monitor._scanner.db.add(news)  # noqa: SLF001
    (new / "3.txt").rename(new / "trzy.txt")
    assert scanned() == 13


class OnAStick:
    """What is said about a file on most USB sticks.  FAT keeps no record of when something was
    done to a file, so for ctime it gives the date as well."""

    def __init__(self, info: os.stat_result) -> None:
        self._info = info

    def __getattr__(self, name: str) -> object:
        return getattr(self._info, name.replace("ctime", "mtime"))

    def __getitem__(self, at: int | slice) -> object:
        return self._info[at]


@pytest.fixture()
def stick(monkeypatch, tmp_path):
    """All of this lies on one."""
    device, table, stat = os.stat(tmp_path).st_dev, tmp_path / "mountinfo", os.stat
    table.write_text(f"28 1 {os.major(device)}:{os.minor(device)} / / rw - vfat /dev/sdb1 rw\n")
    monkeypatch.setattr("aegis.realtime.mounts._TABLE", str(table))
    monkeypatch.setattr(os, "stat", lambda path, **how: OnAStick(stat(path, **how)))


@pytest.mark.parametrize("backend", BOTH)
@pytest.mark.parametrize("size", [68, 300_000], ids=["maly", "duzy"])
@pytest.mark.parametrize("where", ["dysk", pytest.param("pendrive", marks=pytest.mark.skipif(
    not hasattr(os, "major"), reason="w Windows nie ma listy dysków"))])
def test_what_only_seems_to_have_another_name_is_checked(guard, request, size, backend, where):
    """Somebody has written something else into it and put the date back before renaming it.
    Without the kernel nobody tells us about that."""
    if where == "pendrive":
        request.getfixturevalue("stick")
    monitor = guard(backend, background=False)

    def scanned() -> int:
        monitor.drain_once()
        return monitor.status()["scanned"]

    old, new = guard.folder / "lista.txt", guard.folder / "zakupy.txt"
    old.write_bytes(b"x" * size)
    assert wait(lambda: scanned() == 1)
    before = old.stat()
    old.write_bytes(b"y" * size)
    os.utime(old, ns=(before.st_atime_ns, before.st_mtime_ns))
    old.rename(new)
    assert wait(lambda: scanned() >= 2, 3)


@pytest.mark.parametrize("backend", BOTH)
def test_what_got_another_name_before_it_was_checked_is_checked_under_that(
    guard, monkeypatch, backend,
):
    """Somebody had been told that it was written to.  When its turn came it was not there any
    more, and what is there now has the size and the date of what was harmless."""
    monitor = guard(backend, background=False)
    scanner, checked, long_ago = monitor._scanner, [], (10**18, 10**18)  # noqa: SLF001
    scan = scanner.scan_file
    old, new = guard.folder / "lista.txt", guard.folder / "zakupy.txt"

    def rename_and_scan(path, **options):
        if checked and old.exists():
            os.utime(old, ns=long_ago)
            old.rename(new)
        if os.path.exists(path):
            checked.append(path)
        return scan(path, **options)

    monkeypatch.setattr(scanner, "scan_file", rename_and_scan)
    old.write_bytes(b"x" * 300_000)          # too big to keep in mind what was in it
    os.utime(old, ns=long_ago)
    assert wait(lambda: monitor.drain_once() >= 0 and checked == [str(old)])
    old.write_bytes(b"y" * 300_000)
    assert wait(lambda: monitor.drain_once() >= 0 and checked == [str(old), str(new)], 3)


@pytest.mark.skipif(os.name != "posix", reason="nie widać tam, czy ktoś cofnął datę")
@pytest.mark.parametrize("backend", BOTH)
def test_not_even_big_files_are_checked_again_because_of_their_folder(
    guard, eicar_bytes, backend,
):
    old, new = guard.folder / "Pobrane z poczty", guard.folder / "Faktury"
    monitor = guard(backend, background=False)
    old.mkdir()
    (old / "umowa.txt").write_text("Strony zawierają umowę. " * 20_000)
    assert wait(lambda: monitor.drain_once() >= 0 and monitor.status()["scanned"] == 1)
    old.rename(new)
    (new / "w.com").write_bytes(eicar_bytes)
    assert wait(lambda: monitor.drain_once() >= 0 and not (new / "w.com").exists())
    assert wait(lambda: monitor.drain_once() == 0) and monitor.status()["scanned"] == 2


@pytest.mark.parametrize("backend", BOTH)
def test_a_folder_that_gets_its_name_in_the_end_is_checked(guard, eicar_bytes, backend):
    """That is how archives are unpacked.  What was in it may still be waiting then."""
    old, new = guard.folder / ".rozpakowywane", guard.folder / "Paczka"
    monitor = guard(backend, background=False, realtime_debounce_ms=60_000)
    old.mkdir()
    (old / "w.com").write_bytes(eicar_bytes)
    assert wait(lambda: monitor.drain_once(force=False) or monitor.status()["pending"])
    old.rename(new)
    assert wait(lambda: monitor.drain_once() or not (new / "w.com").exists())


@pytest.mark.parametrize("backend", BOTH)
def test_also_if_it_gets_it_while_somebody_is_looking(guard, eicar_bytes, monkeypatch, backend):
    """The file is not waiting any more then, and has not been looked at, either."""
    old, new = guard.folder / ".rozpakowywane", guard.folder / "Paczka"
    monitor = guard(backend, background=False)
    look = monitor._tracker.look  # noqa: SLF001

    def rename_and_look() -> None:
        if old.exists():
            old.rename(new)
            time.sleep(0.3)                  # and somebody has already been told
        look()

    old.mkdir()
    (old / "w.com").write_bytes(eicar_bytes)
    assert wait(lambda: monitor.drain_once(force=False) or monitor.status()["pending"])
    monkeypatch.setattr(monitor._tracker, "look", rename_and_look)  # noqa: SLF001
    assert wait(lambda: monitor.drain_once() or not (new / "w.com").exists())


@pytest.mark.parametrize("backend", BOTH)
def test_or_while_it_is_being_checked(guard, eicar_bytes, monkeypatch, backend):
    """The virus was found then, but not where it had been a moment before."""
    old, new = guard.folder / ".rozpakowywane", guard.folder / "Paczka"
    monitor = guard(backend)
    scanner, begun, go_on = monitor._scanner, threading.Event(), threading.Event()  # noqa: SLF001
    scan = scanner.scan_file

    def slowly(path, **options):
        begun.set()
        go_on.wait(5)
        return scan(path, **options)

    monkeypatch.setattr(scanner, "scan_file", slowly)
    old.mkdir()
    for name in ("w.com", "w2.com"):         # one of them is waiting for the other
        (old / name).write_bytes(eicar_bytes)
    assert wait(lambda: begun.is_set() and monitor.status()["unchecked"] == 1)
    old.rename(new)
    time.sleep(0.3)
    go_on.set()
    assert wait(lambda: not list(new.iterdir()))


@pytest.mark.parametrize("backend", BOTH)
def test_a_folder_that_was_left_out_so_far_is_checked(guard, eicar_bytes, backend):
    old, new = guard.folder / "pomijany", guard.folder / "zwykły"
    old.mkdir()
    (old / "w.com").write_bytes(eicar_bytes)
    guard(backend, excluded_names=["pomijany"])
    old.rename(new)
    assert wait(lambda: not (new / "w.com").exists())


@pytest.mark.parametrize("backend", BOTH)
def test_what_is_known_about_a_file_goes_along_with_it(guard, backend):
    """The name of these says nothing.  Only who knows what was in them can tell the loss."""
    old, new = guard.folder / "Pomiary", guard.folder / "Pomiary z maja"
    monitor = guard(backend, background=False)
    old.mkdir()
    names = [f"{number}.xyz" for number in range(6)]
    for name in names:
        (old / name).write_text("Napięcie 230 V, prąd 5 A, temperatura 21 stopni. " * 80)
    assert wait(lambda: monitor.drain_once() >= 0 and monitor.status()["processed"] >= 6)
    old.rename(new)
    register = monitor._documents  # noqa: SLF001
    assert wait(lambda: monitor.drain_once() >= 0 and str(new / "0.xyz") in register)
    for number, name in enumerate(names):    # (random noise can look like the start of a song)
        (new / name).write_bytes(random.Random(number).randbytes((new / name).stat().st_size))
    assert wait(lambda: monitor.drain_once() >= 0 and "encrypt_in_place" in rules(monitor))


# --------------------------------------------------------------------------
# What the kernel has an eye on
# --------------------------------------------------------------------------
class Kernel:
    """The real one, except that it has only so much *room*, and that something can happen
    right before it begins to watch a folder."""

    def __init__(self, monkeypatch) -> None:
        from watchdog.observers import inotify_c

        self.room = math.inf
        self.watched: set[str] = set()
        self.before: dict[str, Callable[[], None]] = {}
        self._watch = inotify_c.inotify_add_watch
        monkeypatch.setattr(inotify_c, "inotify_add_watch", self._add)

    def _add(self, instance: int, path: bytes, what: int) -> int:
        folder = os.path.normpath(os.fsdecode(path))
        self.before.pop(os.path.basename(folder), lambda: None)()
        if folder not in self.watched and len(self.watched) >= self.room:
            ctypes.set_errno(errno.ENOSPC)
            return -1
        self.watched.add(folder)
        return self._watch(instance, path, what)


@pytest.fixture()
def kernel(monkeypatch) -> Kernel:
    if not (HAVE_WATCHDOG and sys.platform.startswith("linux")):
        pytest.skip("tylko inotify, przez pakiet watchdog")
    # Everything is compared once, and then not again: what is noticed after that has been
    # reported, or we have looked there because we know that it will not be.
    monkeypatch.setattr("aegis.realtime.patrol._PACE_SEC", 60.0)
    return Kernel(monkeypatch)


def said(bus, words: str) -> int:
    return sum(words in event.message for event in bus.history())


def test_folders_without_room_are_gone_through(guard, eicar_bytes, kernel, bus):
    """There are only so many watches for all the programs of a user, 8192 on older systems.
    If they were not enough at the start, protection did without the kernel altogether."""
    for name in ("a", "b", "c"):
        (guard.folder / name).mkdir()
    kernel.room = 2                          # for the protected folder, and one of these
    monitor = guard("watchdog")
    assert monitor.backend == "watchdog"
    assert wait(lambda: len(monitor.status()["unwatched"]) == 2)
    for name in ("a", "b", "c"):
        (guard.folder / name / "w.com").write_bytes(eicar_bytes)
    assert wait(lambda: not list(guard.folder.rglob("w.com")))
    assert said(bus, "fs.inotify.max_user_watches") == 1


def test_so_are_new_ones(guard, eicar_bytes, kernel, bus):
    """If there was not enough room later on, nobody said anything, or looked in there."""
    kernel.room = 2
    monitor = guard("watchdog")
    folders = [guard.folder / "pierwszy", guard.folder / "drugi", guard.folder / "drugi" / "w-nim"]
    for folder in folders:
        folder.mkdir()
        time.sleep(0.1)
    for folder in folders:
        (folder / "w.com").write_bytes(eicar_bytes)
    assert wait(lambda: not list(guard.folder.rglob("w.com")), 4)
    assert monitor.status()["unwatched"] == [str(folders[1])]
    assert said(bus, "fs.inotify.max_user_watches") == 1


def test_with_too_many_of_them_all_of_the_protected_folder_is_gone_through(
    guard, eicar_bytes, kernel
):
    """Nobody would read a list of a thousand folders."""
    for number in range(80):
        (guard.folder / f"{number}").mkdir()
    kernel.room = 1
    monitor = guard("watchdog")
    assert wait(lambda: monitor.status()["unwatched"] == [str(guard.folder)])
    (guard.folder / "79" / "w.com").write_bytes(eicar_bytes)
    assert wait(lambda: not (guard.folder / "79" / "w.com").exists())


def test_there_may_be_as_many_protected_folders(guard, eicar_bytes, kernel, tmp_path, monkeypatch):
    monkeypatch.setattr("aegis.realtime.watcher._MOST_UNWATCHED", 2)
    others = [tmp_path / f"{number}" for number in range(4)]
    for folder in others:
        folder.mkdir()
    kernel.room = 1
    monitor = guard("watchdog", also=others)
    assert monitor.status()["unwatched"] == [str(folder) for folder in others]
    for folder in others:
        (folder / "w.com").write_bytes(eicar_bytes)
    assert wait(lambda: not list(tmp_path.rglob("w.com")))


def test_a_protected_folder_without_room_gets_it_later_on(
    guard, eicar_bytes, kernel, tmp_path, monkeypatch
):
    """Programs come and go, and some of them watch a lot."""
    monkeypatch.setattr("aegis.realtime.watcher._ROOT_CHECK_SEC", 0.1)
    monkeypatch.setattr("aegis.realtime.watcher._TRY_AGAIN_SEC", 0.3, raising=False)
    other = tmp_path / "drugi"
    (other / "w-srodku").mkdir(parents=True)
    kernel.room = 1
    monitor = guard("watchdog", also=[other])
    assert monitor.backend == "watchdog" and monitor.status()["unwatched"] == [str(other)]
    (other / "w-srodku" / "w.com").write_bytes(eicar_bytes)
    assert wait(lambda: not list(other.rglob("w.com")))
    kernel.room = math.inf
    assert wait(lambda: monitor.status()["unwatched"] == [])
    assert str(other / "w-srodku") in kernel.watched


def test_without_any_room_all_folders_are_gone_through(guard, eicar_bytes, kernel, bus):
    kernel.room = 0
    monitor = guard("watchdog")
    assert monitor.is_running and monitor.backend == "polling"
    (guard.folder / "w.com").write_bytes(eicar_bytes)
    assert wait(lambda: not (guard.folder / "w.com").exists())
    assert said(bus, "fs.inotify.max_user_watches") == 1


def test_the_kernel_is_asked_again_when_protection_is_switched_on_again(guard, kernel):
    """The limit has been raised, as the log said.  But until the program was started anew it
    did without the kernel, and nobody was told."""
    kernel.room = 0
    monitor = guard("watchdog")
    monitor.stop()
    kernel.room = math.inf
    monitor.start([str(guard.folder)])
    assert monitor.backend == "watchdog" and kernel.watched == {str(guard.folder)}


def test_a_folder_that_vanishes_during_the_start_does_not_matter(guard, eicar_bytes, kernel):
    """Under "/" there is always one that does.  "No such file or directory" was reason enough
    to do without the kernel until the next start."""
    vanishing = guard.folder / "chwilowy"
    for folder in (vanishing, guard.folder / "staly"):
        folder.mkdir()
    kernel.before["chwilowy"] = vanishing.rmdir
    monitor = guard("watchdog")
    assert monitor.backend == "watchdog" and not vanishing.exists()
    (guard.folder / "staly" / "w.com").write_bytes(eicar_bytes)
    assert wait(lambda: not (guard.folder / "staly" / "w.com").exists())


def test_what_is_left_out_is_not_watched_either(guard, kernel):
    """Whoever protects "/" had tens of thousands of watches in /proc and /sys, and it took
    half a minute until protection was on."""
    (guard.folder / "pomijany" / "glebiej").mkdir(parents=True)
    (guard.folder / "zwykly").mkdir()
    guard("watchdog", excluded_names=["pomijany"])
    assert kernel.watched == {str(guard.folder), str(guard.folder / "zwykly")}


def test_a_folder_moved_in_is_watched_from_then_on(guard, eicar_bytes, kernel, tmp_path):
    """watchdog reports what is in there, but does not watch it before version 7."""
    outside = tmp_path / "zewnatrz"
    (outside / "a" / "b").mkdir(parents=True)
    (outside / "a" / "b" / "od-razu.com").write_bytes(eicar_bytes)
    guard("watchdog")
    inside = Path(shutil.move(outside, guard.folder / "wniesiony"))
    assert wait(lambda: not (inside / "a" / "b" / "od-razu.com").exists())
    for folder in (inside, inside / "a", inside / "a" / "b"):
        assert wait(lambda: str(folder) in kernel.watched)                       # noqa: B023
        (folder / "pozniej.com").write_bytes(eicar_bytes)
    assert wait(lambda: not list(inside.rglob("*.com")))


def test_a_folder_that_is_new_and_already_called_something_else(
    guard, eicar_bytes, kernel, tmp_path
):
    """So quickly that nobody has heard of the file in it, only of the folder."""
    outside, old, new = tmp_path / "a", guard.folder / "a", guard.folder / "b"
    outside.mkdir()
    (outside / "w.com").write_bytes(eicar_bytes)
    guard("watchdog")
    kernel.before["a"] = lambda: old.rename(new)
    outside.rename(old)
    assert wait(lambda: new.exists() and not (new / "w.com").exists())


def test_one_folder_that_cannot_be_watched_is_no_reason_to_stop_listening(
    guard, eicar_bytes, kernel
):
    """watchdog did not know what to make of it, and from then on nobody heard of anything."""
    new = guard.folder / "nowy"

    def quickly() -> None:                   # there is no room for this one any more
        (new / "zaraz").mkdir()
        (new / "zaraz" / "plik.txt").write_text("treść")
        kernel.room = len(kernel.watched) + 1

    guard("watchdog")
    kernel.before["nowy"] = quickly
    new.mkdir()
    assert wait(lambda: str(new) in kernel.watched)
    (guard.folder / "w.com").write_bytes(eicar_bytes)
    assert wait(lambda: not (guard.folder / "w.com").exists(), 3)


def test_if_nobody_listens_any_more_somebody_else_does(guard, eicar_bytes, kernel, monkeypatch):
    """Whatever may have gone wrong in there."""
    monkeypatch.setattr("aegis.realtime.watcher._ROOT_CHECK_SEC", 0.1)
    (guard.folder / "w-srodku").mkdir()
    guard("watchdog")
    for thread in threading.enumerate():
        if type(thread).__name__ in ("InotifyBuffer", "InotifyFD"):
            thread.stop()
            thread.join(5)
    time.sleep(0.3)
    for folder in (guard.folder, guard.folder / "w-srodku"):
        (folder / "w.com").write_bytes(eicar_bytes)
    assert wait(lambda: not list(guard.folder.rglob("w.com")), 3)


def test_a_mistake_about_one_change_does_not_cost_the_rest(guard, eicar_bytes, kernel, monkeypatch):
    """Not even if it is ours.  They all come through the same thread, and it would just end."""
    monitor = guard("watchdog")
    monkeypatch.setattr(monitor, "directory_created", lambda path: 1 / 0)
    (guard.folder / "nowy").mkdir()
    time.sleep(0.3)
    (guard.folder / "w.com").write_bytes(eicar_bytes)
    assert wait(lambda: not (guard.folder / "w.com").exists(), 3)
    assert monitor.status()["errors"] == 1


def test_links_are_watched_if_they_are_to_be_followed(guard, eicar_bytes, kernel, tmp_path):
    outside = tmp_path / "zewnatrz" / "glebiej"
    outside.mkdir(parents=True)
    (guard.folder / "skrot").symlink_to(outside.parent)
    guard("watchdog", follow_symlinks=True)
    assert wait(lambda: str(guard.folder / "skrot" / "glebiej") in kernel.watched)
    (outside / "w.com").write_bytes(eicar_bytes)
    assert wait(lambda: not (outside / "w.com").exists())


# --------------------------------------------------------------------------
# Drives
# --------------------------------------------------------------------------
IN_A_NAMESPACE = ("unshare", "--user", "--map-current-user", "--keep-caps", "--mount")


def may_mount() -> bool:
    try:
        return subprocess.run([*IN_A_NAMESPACE, "true"], capture_output=True).returncode == 0
    except OSError:
        return False


#: Protects a folder called ``media``, in a process of its own that may mount things.
GUARD = """
    import shutil, subprocess, sys, time
    from pathlib import Path
    from aegis.config import Config
    from aegis.core.quarantine import Quarantine
    from aegis.core.scanner import Scanner
    from aegis.core.signatures import SignatureDB
    from aegis.events import EventBus
    from aegis.intel.baseline import ensure_baseline
    from aegis.realtime import mounts, patrol, watcher
    from aegis.realtime.responder import Responder

    def mount(*what):
        subprocess.run(["mount", *map(str, what)], check=True)

    def wait(condition):
        end = time.monotonic() + 6
        while time.monotonic() < end and not condition():
            time.sleep(0.02)
        return condition()

    def infect(name):
        shutil.copy(base / "e.com", place / name)
        return place / name

    base = Path(sys.argv[1])
    media, drive = base / "media", base / "nosnik"
    place = media / "PENDRIVE"
    for folder in (place, drive):
        folder.mkdir(parents=True)
    patrol._PACE_SEC, watcher._ROOT_CHECK_SEC = 60.0, 0.1
    config, bus, db = Config(data_dir=base / "dane"), EventBus(), SignatureDB(None)
    config.realtime_debounce_ms = 20
    ensure_baseline(db)
    scanner = Scanner(db, config, bus)
    quarantine = Quarantine(config, bus, scanner=scanner)
    monitor = watcher.RealtimeMonitor(
        scanner, config, bus, quarantine, responder=Responder(config, bus, quarantine),
        backend=sys.argv[2],
    )
    mount("-t", "tmpfs", "aegis-test", drive)
    (drive / "folder").mkdir()
    shutil.copy(base / "e.com", drive / "folder" / "stary.com")
"""


def in_a_namespace(program: str, folder: Path, backend: str) -> None:
    done = subprocess.run(
        [*IN_A_NAMESPACE, sys.executable, "-c", textwrap.dedent(GUARD) + textwrap.dedent(program),
         folder, backend],
        cwd=Path(__file__).parent.parent, capture_output=True, text=True, timeout=60,
        env={**os.environ, "HOME": str(folder), "PYTHONDONTWRITEBYTECODE": "1"},
    )
    assert done.returncode == 0, done.stderr


@pytest.mark.skipif(not may_mount(), reason="tu nie wolno niczego montować")
@pytest.mark.parametrize("backend", BOTH)
def test_a_drive_mounted_in_a_protected_folder_is_watched(tmp_path, eicar_bytes, backend):
    """The kernel does not tell of that.  So /media could be protected, but no stick that was
    plugged in was ever looked at."""
    (tmp_path / "e.com").write_bytes(eicar_bytes)
    in_a_namespace("""
        monitor.start([str(media)])
        mount("--bind", drive, place)
        assert wait(lambda: not (place / "folder" / "stary.com").exists()), "co na nim jest"
        new = infect("folder/nowy.com")
        assert wait(lambda: not new.exists()), "co się na nim zmienia"
        for number in range(30):
            (place / f"{number}.txt").write_text("treść")
        assert wait(lambda: monitor.status()["scanned"] >= 32)
        subprocess.run(["umount", str(place)], check=True)
        place.rmdir()
        time.sleep(0.5)
        assert monitor.status()["deleted"] == 0, "odłączyć to nie skasować"
        monitor.stop()
        assert [e.message for e in bus.history() if "ysk" in e.message] == [
            f"W pilnowanym folderze pojawił się dysk: {place}. Pilnuję go i sprawdzam, co na "
            "nim jest.", f"Dysk {place} został odłączony.",
        ]
    """, tmp_path, backend)


@pytest.mark.skipif(not may_mount(), reason="tu nie wolno niczego montować")
@pytest.mark.parametrize("backend", BOTH)
def test_a_network_drive_is_not_downloaded(tmp_path, eicar_bytes, backend):
    """To look into every file on it means just that.  What changes there is looked at."""
    (tmp_path / "e.com").write_bytes(eicar_bytes)
    in_a_namespace("""
        table = Path(mounts._TABLE)
        mounts._TABLE = str(base / "mountinfo")

        def look():
            text = table.read_text().replace("- tmpfs aegis-test", "- nfs4 nas:/dom")
            Path(mounts._TABLE + "~").write_text(text)
            Path(mounts._TABLE + "~").replace(mounts._TABLE)

        look()
        monitor.start([str(media)])
        look_now = mounts.Mounts._read
        mounts.Mounts._read = lambda self: (look(), look_now(self))[1]
        mount("--bind", drive, place)
        assert wait(lambda: any("pojawił się dysk" in e.message for e in bus.history()))
        time.sleep(0.3)
        for name in ("nowy.com", "folder/nowy.com"):
            new = infect(name)
            assert wait(lambda: not new.exists()), name
        assert (place / "folder" / "stary.com").exists()
        assert monitor.status()["scanned"] == 2
        monitor.stop()
        assert "wygląda na dysk sieciowy" in next(
            e.message for e in bus.history() if "pojawił się dysk" in e.message
        )
    """, tmp_path, backend)


def test_protection_starts_without_a_network_drive_that_does_not_answer(
    guard, eicar_bytes, tmp_path, kernel, monkeypatch
):
    """The server is switched off, and nobody comes back from there for minutes."""
    for name in ("NAS", "praca/faktury"):
        (guard.folder / name).mkdir(parents=True)
    table, answer, real = tmp_path / "mountinfo", threading.Event(), os.scandir
    table.write_text(f"91 28 0:55 / {guard.folder / 'NAS'} rw - cifs //nas/dom rw\n")
    monkeypatch.setattr("aegis.realtime.mounts._TABLE", str(table), raising=False)
    monkeypatch.setattr("aegis.realtime.watcher._FIRST_ROUND_SEC", 0.3)

    def scandir(path="."):
        if os.path.basename(os.fsdecode(path)) == "NAS":
            answer.wait(6)
        return real(path)

    monkeypatch.setattr(os, "scandir", scandir)
    try:
        started = time.monotonic()
        guard("watchdog")
        assert time.monotonic() - started < 3
        infected = guard.folder / "praca" / "faktury" / "w.com"
        infected.write_bytes(eicar_bytes)
        assert wait(lambda: not infected.exists(), 2)
    finally:
        answer.set()


# --------------------------------------------------------------------------
# Awkward files
# --------------------------------------------------------------------------
@pytest.mark.parametrize("backend", BOTH)
def test_a_file_swapped_for_another_is_examined(guard, eicar_bytes, backend):
    program = guard.folder / "program.exe"
    program.write_bytes(b"dobry program")
    guard(backend)
    program.unlink()
    program.write_bytes(eicar_bytes)
    assert wait(lambda: not program.exists())


@pytest.mark.parametrize("backend", BOTH)
def test_a_file_that_never_stops_growing_is_examined(guard, eicar_bytes, backend):
    """Waiting for the writing to end would be an easy way to go unnoticed."""
    guard(backend, realtime_debounce_ms=200)
    growing = guard.folder / "rosnie.bin"
    with open(growing, "ab") as handle:
        handle.write(eicar_bytes)
        handle.flush()

        def gone() -> bool:
            handle.write(b".")
            handle.flush()
            return not growing.exists()

        assert wait(gone)


@pytest.mark.parametrize("backend", BOTH)
def test_what_did_not_fit_into_the_queue_is_caught_up_with(guard, eicar_bytes, backend):
    guard(backend, realtime_queue_size=5)
    for number in range(20):                 # four times as many as fit
        (guard.folder / f"p{number}.com").write_bytes(eicar_bytes)
    assert wait(lambda: not list(guard.folder.iterdir())), "część plików przepadła"


@pytest.mark.skipif(sys.platform in ("win32", "darwin"), reason="nazwy są tam zawsze w Unicode")
@pytest.mark.parametrize("backend", BOTH)
def test_a_file_whose_name_is_not_utf8_is_taken_away(guard, eicar_bytes, backend):
    """Names from before UTF-8 are nothing unusual, and anybody can choose such a one."""
    guard(backend)
    name = os.fsencode(guard.folder) + "/życzenia.com".encode("iso-8859-2")
    with open(name, "wb") as handle:
        handle.write(eicar_bytes)
    assert wait(lambda: not os.path.exists(name))


@pytest.mark.parametrize("backend", BOTH)
def test_a_protected_folder_may_be_called_anything(guard, eicar_bytes, backend):
    """Whoever protects a folder called ``venv`` means it."""
    folder = guard.folder / "venv" / "site-packages"
    (folder / "node_modules").mkdir(parents=True)
    guard(backend, path=folder)
    (folder / "e.com").write_bytes(eicar_bytes)
    (folder / "node_modules" / "e.com").write_bytes(eicar_bytes)
    assert wait(lambda: not list(folder.rglob("e.com")))


@pytest.mark.skipif(not os.access("/dev/shm", os.W_OK), reason="brak /dev/shm")
@pytest.mark.parametrize("backend", BOTH)
def test_a_protected_folder_may_lie_anywhere(guard, eicar_bytes, backend):
    """A USB stick in /run/media was listed as guarded, and then ignored."""
    folder = Path(tempfile.mkdtemp(dir="/dev/shm", prefix="aegis-test-"))
    try:
        (folder / "sub").mkdir()
        guard(backend, path=folder)
        (folder / "e.com").write_bytes(eicar_bytes)
        (folder / "sub" / "e.com").write_bytes(eicar_bytes)
        assert wait(lambda: not list(folder.rglob("e.com")))
    finally:
        shutil.rmtree(folder)


# --------------------------------------------------------------------------
# What it costs
# --------------------------------------------------------------------------
def test_going_through_the_folders_is_cheap(guard, config, monkeypatch):
    """Resolving the path of every file twice a second took a whole core."""
    for number in range(300):
        (guard.folder / f"{number}.txt").write_text("x")
    monitor = guard("polling", background=False)
    asked = []
    real = type(config).is_internal
    monkeypatch.setattr(type(config), "is_internal", lambda self, p: asked.append(p) or real(self, p))
    monitor.drain_once()
    assert len(asked) < 10


def test_a_change_from_a_moment_ago_need_not_settle_again(guard, config, eicar_bytes):
    """Seen while going through the folders, it was looked at only the next time round."""
    monitor = guard("polling", background=False, realtime_debounce_ms=400)
    (guard.folder / "e.com").write_bytes(eicar_bytes)
    time.sleep(0.5)
    monitor.drain_once(force=False)
    assert not (guard.folder / "e.com").exists()
    # One that is still being written has to wait, though.
    (guard.folder / "f.com").write_bytes(eicar_bytes)
    monitor.drain_once(force=False)
    assert (guard.folder / "f.com").exists()


def test_slow_folders_are_gone_through_less_often(guard, monkeypatch):
    """A network drive, or a hundred thousand files."""
    rounds = []
    real = RealtimeMonitor._read_folder                              # noqa: SLF001

    def slow(*args):
        rounds.append(time.monotonic())
        time.sleep(0.06)
        return real(*args)

    monkeypatch.setattr(RealtimeMonitor, "_read_folder", slow)
    guard("polling")
    rounds.clear()
    time.sleep(3.2)
    assert 2 <= len(rounds) <= 5, "odpytywanie ma zajmować najwyżej dziesiątą część czasu"


# --------------------------------------------------------------------------
# Things that did not happen
# --------------------------------------------------------------------------
def test_an_unreadable_folder_is_not_a_massacre(guard, monkeypatch):
    """For a moment 60 files cannot be listed.  Nobody deleted them."""
    folder = guard.folder / "dokumenty"
    folder.mkdir()
    for number in range(60):
        (folder / f"{number}.txt").write_text(str(number))
    monitor = guard("polling", background=False)
    real = os.scandir

    def unreadable(path=".", *args):
        if str(path) == str(folder):
            raise PermissionError(13, "chwilowy błąd")
        return real(path, *args)

    with monkeypatch.context() as patch:
        patch.setattr(os, "scandir", unreadable)
        monitor.drain_once()
    monitor.drain_once()
    assert rules(monitor) == set()


def test_our_own_quarantine_is_not_somebody_deleting_files(guard, eicar_bytes):
    monitor = guard("polling", background=False)
    for number in range(40):
        (guard.folder / f"w{number}.com").write_bytes(eicar_bytes)
    assert wait(lambda: monitor.drain_once() == 0 and not list(guard.folder.iterdir()))
    monitor.drain_once()
    assert "mass_delete" not in rules(monitor)
