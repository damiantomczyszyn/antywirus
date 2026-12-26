"""Keeping programs suspended although somebody wakes them up."""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from aegis.realtime.grip import Grip, _wakings, find_waker
from conftest import process_state
from test_realtime_responder import BUSY, WAKER

pytestmark = pytest.mark.skipif(not os.path.isdir("/proc/self"), reason="wymaga /proc")
ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture()
def run():
    started: list[subprocess.Popen] = []

    def start(code: str, *arguments: object) -> subprocess.Popen:
        started.append(
            subprocess.Popen([sys.executable, "-c", code, *map(str, arguments)])
        )
        return started[-1]

    yield start
    for process in started:
        process.kill()
        process.wait(5)


@pytest.fixture()
def busy(run, tmp_path):
    """A program at work, and a way to ask how much it gets done in some time."""
    counter = tmp_path / "licznik"
    process = run(BUSY, counter)

    def done() -> int:
        while not counter.exists() or len(text := counter.read_text()) != 9:
            time.sleep(0.001)
        return int(text)

    def progress(seconds: float) -> int:
        before = done()
        time.sleep(seconds)
        return done() - before

    done()
    return process, progress


def test_who_is_held_down_gets_nothing_done(run, busy):
    """At least now and then: on a busy machine the holder has to wait for its turn, too."""
    process, progress = busy
    run(WAKER, process.pid, 0.01)
    os.kill(process.pid, signal.SIGSTOP)
    time.sleep(0.1)
    free = progress(0.3)
    assert free > 30, "samo zatrzymanie niczego nie daje"
    grip = Grip()
    try:
        held = free
        for _ in range(8):
            assert grip.hold({process.pid}) == set() and grip.held == {process.pid}
            time.sleep(0.1)
            held = min(held, progress(0.3))
            grip.has_stirred(grip.held)
            deadline = time.monotonic() + 2.0            # the one who is held waits for his turn, too
            while not (stirred := grip.has_stirred(grip.held)) and time.monotonic() < deadline:
                time.sleep(0.01)
            assert stirred, "widać, że ktoś próbuje"
            assert grip.hold(()) == {process.pid} and grip.held == set()
            if held <= free / 3:
                break
        assert held <= free / 3
    finally:
        grip.hold(())


def test_it_shows_when_nobody_tries_any_more(run, busy):
    process, _progress = busy
    waker = run(WAKER, process.pid, 0.002)
    grip = Grip()
    try:
        grip.hold({process.pid})
        time.sleep(0.1)
        waker.kill()
        waker.wait(5)
        time.sleep(0.05)
        grip.has_stirred(grip.held)
        time.sleep(0.2)
        assert not grip.has_stirred(grip.held)
    finally:
        grip.hold(())


def test_nobody_is_held_for_good(run, busy, tmp_path):
    """The one who holds it is a process of its own, and must not outlive its purpose."""
    process, _progress = busy
    aegis = subprocess.Popen(
        [sys.executable, "-c",
         "import sys, time; from aegis.core.helpers import ours; from aegis.realtime.grip import "
         "Grip; Grip().hold({int(sys.argv[1])}); print(*ours(), flush=True); time.sleep(60)",
         str(process.pid)],
        stdout=subprocess.PIPE, text=True, cwd=ROOT,
    )
    assert aegis.stdout is not None
    holder = int(aegis.stdout.readline())
    assert process_state(holder) not in ("", "Z")
    aegis.kill()
    aegis.communicate()
    deadline = time.monotonic() + 5
    while process_state(holder) not in ("", "Z") and time.monotonic() < deadline:
        time.sleep(0.01)
    assert process_state(holder) in ("", "Z")
    os.kill(process.pid, signal.SIGCONT)
    time.sleep(0.05)
    assert process_state(process.pid) != "T"


@pytest.mark.parametrize("pause, before", [
    (0, ""), (0.002, ""), (0.002, "import ctypes; ctypes.CDLL(None).prctl(4, 0)\n"),
], ids=["bez przerwy", "co 2 ms", "nikt nie zajrzy"])
def test_the_waker_is_found_among_others(run, busy, pause, before):
    """Some of them are just as busy.  They stand still for a moment, and that is all."""
    process, _progress = busy
    others = [run("while True: pass"), run("import time\nwhile True: time.sleep(0.001)")]
    waker = run(before + WAKER, process.pid, pause)
    deadline = time.monotonic() + 10
    while not _wakings(process.pid, 0.01) and time.monotonic() < deadline:
        pass                                 # it has not begun yet
    found = {find_waker(process.pid, {os.getpid()}) for _ in range(5)}
    assert found - {None} == {waker.pid}, f"inni: {[other.pid for other in others]}"
    assert "T" not in {process_state(other.pid) for other in (*others, waker)}


def test_peace_by_chance_is_no_proof(run, busy, monkeypatch):
    """It has to begin when a program is stopped, and to end when that one goes on."""
    process, _progress = busy
    others = [run("while True: pass") for _ in range(2)]
    os.kill(process.pid, signal.SIGSTOP)
    answers = iter([40, *[0] * 100])         # often enough at first, and then it stopped
    monkeypatch.setattr("aegis.realtime.grip._wakings", lambda *_, **__: next(answers))
    assert find_waker(process.pid, {os.getpid()}) is None
    assert "T" not in {process_state(other.pid) for other in others}


def test_nobody_is_accused_if_nobody_wakes_it(run, busy):
    process, _progress = busy
    run("while True: pass")
    os.kill(process.pid, signal.SIGSTOP)
    time.sleep(0.05)
    assert find_waker(process.pid, {os.getpid()}) is None
    assert find_waker(2**22 + 5, set()) is None
