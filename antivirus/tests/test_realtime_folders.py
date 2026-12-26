"""Watched folders that move, vanish and come back, on both ways of watching.

Files dropped here are EICAR, so "was it noticed?" has a simple answer: the real
scanner recognises the file and the real quarantine takes it away.
"""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
import threading
import time
from pathlib import Path

import pytest

from aegis.core.quarantine import Quarantine
from aegis.core.scanner import Scanner
from aegis.core.signatures import SignatureDB
from aegis.intel.baseline import ensure_baseline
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
        backend: str, *, background: bool = True, path: Path = folder, **settings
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
        monitor.start([str(path)], background=background)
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
