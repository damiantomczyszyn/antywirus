"""Watched folders that move, vanish and come back, on both ways of watching.

Files dropped here are EICAR, so "was it noticed?" has a simple answer: the real
scanner recognises the file and the real quarantine takes it away.
"""

from __future__ import annotations

import os
import shutil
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

    def build(backend: str, *, background: bool = True, **settings) -> RealtimeMonitor:
        for name, value in settings.items():
            setattr(config, name, value)
        quarantine = Quarantine(config, bus)
        monitor = RealtimeMonitor(
            Scanner(db, config, bus), config, bus, quarantine, BehaviorEngine(config, bus, db),
            Responder(config, bus, quarantine), backend=backend,
        )
        built.append(monitor)
        monitor.start([str(folder)], background=background)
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
