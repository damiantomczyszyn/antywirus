"""The lock that several Aegis processes share."""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from aegis.locking import SharedLock

ROOT = Path(__file__).resolve().parents[1]

#: Reads a number, takes its time, writes back one more.
COUNT = """
import sys, time
sys.path.insert(0, sys.argv[1])
from aegis.locking import SharedLock
number, lock = sys.argv[2], SharedLock(sys.argv[2] + ".lock", patience=30)
for _ in range(60):
    with lock:
        value = int(open(number).read())
        time.sleep(.001)
        open(number, "w").write(str(value + 1))
"""

HOLD = """
import sys, time
sys.path.insert(0, sys.argv[1])
from aegis.locking import SharedLock
with SharedLock(sys.argv[2]):
    print("mam", flush=True)
    time.sleep(60)
"""


def test_processes_take_turns(tmp_path: Path) -> None:
    number = tmp_path / "liczba"
    number.write_text("0")
    counters = [
        subprocess.Popen([sys.executable, "-c", COUNT, str(ROOT), str(number)]) for _ in range(3)
    ]
    assert [counter.wait(60) for counter in counters] == [0, 0, 0]
    assert number.read_text() == "180"


def test_threads_take_turns_and_one_may_enter_twice(tmp_path: Path) -> None:
    lock, seen = SharedLock(tmp_path / "zamek"), []

    def work() -> None:
        for _ in range(50):
            with lock, lock:
                seen.append("in")
                assert lock.shared
                seen.append("out")

    threads = [threading.Thread(target=work) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)
    assert seen == ["in", "out"] * 200
    assert not lock.shared


@pytest.mark.skipif(not hasattr(signal, "SIGSTOP"), reason="nothing can be frozen here")
def test_somebody_frozen_with_the_lock_in_hand_does_not_freeze_the_rest(tmp_path: Path) -> None:
    path = tmp_path / "zamek"
    holder = subprocess.Popen(
        [sys.executable, "-c", HOLD, str(ROOT), str(path)], stdout=subprocess.PIPE, text=True
    )
    try:
        assert holder.stdout is not None and holder.stdout.readline() == "mam\n"
        os.kill(holder.pid, signal.SIGSTOP)
        began = time.monotonic()
        with SharedLock(path, patience=0.2) as lock:
            assert not lock.shared
        assert 0.2 <= time.monotonic() - began < 2
    finally:
        holder.kill()
        holder.communicate()
    with SharedLock(path, patience=0.2) as lock:           # died with it, and it is free
        assert lock.shared


def test_a_place_that_cannot_be_locked_is_no_obstacle(tmp_path: Path) -> None:
    with SharedLock(tmp_path / "nie ma" / "zamek") as lock:
        assert not lock.shared
