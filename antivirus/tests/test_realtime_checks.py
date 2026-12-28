"""Files are checked on the side: in a sensible order, and nobody has to wait for it."""

from __future__ import annotations

import os
import threading
import time

import pytest

from aegis.realtime import checks as module
from aegis.realtime.checks import QUICK_SIZE, Check, Checks


class Desk:
    """Does the work, but only as long as the door is open."""

    def __init__(self) -> None:
        self.done: list[str] = []
        self.begun: list[str] = []
        self.door = threading.Event()
        self.checks = Checks(self.work)

    def work(self, check: Check, over) -> None:
        self.begun.append(check.path)
        while not self.door.wait(0.005):
            if over():
                return
        self.done.append(check.path)

    def wait_for(self, *paths: str, at: list[str] | None = None) -> None:
        end = time.monotonic() + 5
        while not set(paths) <= set(self.done if at is None else at):
            assert time.monotonic() < end, (paths, self.begun, self.done)
            time.sleep(0.002)


@pytest.fixture()
def desk():
    built = Desk()
    built.checks.start()
    yield built
    built.checks.stop()
    built.checks.join()


def test_programs_first_and_big_files_last(desk):
    """A virus that is saved after two hundred photos must not have to wait for them."""
    desk.checks.put(Check("pierwszy"))
    desk.wait_for("pierwszy", at=desk.begun)
    for number in range(3):
        desk.checks.put(Check(f"zdjecie{number}.jpg", 2_000_000))
    desk.checks.put(Check("notatka.txt", 100))
    desk.checks.put(Check("wirus.exe", 3_000_000, program=True))
    desk.checks.put(Check("pytanie", then=lambda verdict: None))
    assert desk.checks.waiting == 6
    desk.door.set()
    desk.wait_for("zdjecie2.jpg")
    assert desk.done == [
        "pierwszy", "pytanie", "wirus.exe", "notatka.txt",
        "zdjecie0.jpg", "zdjecie1.jpg", "zdjecie2.jpg",
    ]


def test_but_nobody_waits_for_ever(desk, monkeypatch):
    monkeypatch.setattr(module, "_LONG_ENOUGH", 0.1)
    desk.checks.put(Check("pierwszy"))
    desk.wait_for("pierwszy", at=desk.begun)
    desk.checks.put(Check("film.mkv", 3_000_000))
    time.sleep(0.15)
    for number in range(5):
        desk.checks.put(Check(f"{number}.sh", 10, program=True))
    desk.door.set()
    desk.wait_for("4.sh")
    assert desk.done[1] == "film.mkv"


@pytest.mark.parametrize("big", [Check("a.zip", 900_000), Check("film", QUICK_SIZE + 1)])
def test_a_file_that_takes_for_ever_blocks_nobody_else(desk, big):
    """An archive of 900 KB can be made to take a minute."""
    desk.checks.put(big, slow=big.size <= QUICK_SIZE)
    desk.wait_for(big.path, at=desk.begun)
    desk.checks.put(Check("wirus.exe", 100, program=True))
    desk.wait_for("wirus.exe", at=desk.begun)


def test_a_file_that_changes_again_is_checked_once(desk):
    """As it is now, and in its turn."""
    seen: list[Check] = []
    desk.checks = Checks(lambda check, over: (desk.work(check, over), seen.append(check)))
    desk.checks.start()
    desk.checks.put(Check("pierwszy"))
    desk.wait_for("pierwszy", at=desk.begun)
    for size in (10, 20, QUICK_SIZE + 1, 30):
        desk.checks.put(Check("plik", size, b"x" * min(size, 40)))
    assert desk.checks.waiting == 1
    desk.door.set()
    desk.wait_for("plik")
    time.sleep(0.02)
    assert [(check.path, check.size) for check in seen] == [("pierwszy", 0), ("plik", 30)]


def test_whoever_asked_gets_an_answer_even_if_the_file_changes(desk):
    answers = []
    desk.checks = Checks(lambda check, over: (desk.work(check, over), check.then and check.then(1)))
    desk.checks.start()
    desk.checks.put(Check("pierwszy"))
    desk.wait_for("pierwszy", at=desk.begun)
    desk.checks.put(Check("program", then=answers.append))
    desk.checks.put(Check("program", 50))
    desk.door.set()
    desk.wait_for("program")
    time.sleep(0.02)
    assert answers == [1]


def test_a_log_is_not_read_again_with_every_line(monkeypatch):
    """60 MB of it, and one more line every three seconds: that took 76 % of a core."""
    read: list[float] = []

    def work(check: Check, over) -> None:
        if check.path == "dziennik":
            read.append(time.monotonic())
            time.sleep(0.11)

    checks = Checks(work)
    checks.start()
    end = time.monotonic() + 0.9
    while time.monotonic() < end:
        checks.put(Check("dziennik", 10))
        time.sleep(0.01)
    assert len(read) == 1, "po 0,11 s pracy należy się sekunda przerwy"
    others = threading.Event()
    checks._work = lambda check, over: others.set()                  # noqa: SLF001
    checks.put(Check("inny"))
    assert others.wait(1), "innych to nie dotyczy"
    assert checks.stop() == 1, "a o ostatnich wierszach nikt nie zapomniał"
    checks.join()


def test_switching_off_leaves_the_rest(desk):
    """And says how much that is."""
    desk.checks.put(Check("pierwszy"))
    desk.wait_for("pierwszy", at=desk.begun)
    for number in range(7):
        desk.checks.put(Check(str(number)))
    started = time.monotonic()
    assert desk.checks.stop() == 7
    desk.checks.join()
    assert time.monotonic() - started < 1 and desk.done == [] and not desk.checks.running
    desk.checks.put(Check("za-pozno"))
    assert desk.checks.waiting == 0
    desk.door.set()
    desk.checks.start()
    desk.checks.put(Check("znowu"))
    desk.wait_for("znowu")
    assert desk.done == ["znowu"]


def test_what_is_waiting_goes_along_with_its_folder(desk):
    """Also what is being checked at that moment: it may not have been found any more."""
    stary, nowy = os.path.join("Pobrane", "tmp"), os.path.join("Pobrane", "Paczka")
    first, second = os.path.join(stary, "pierwszy"), os.path.join(stary, "w", "drugi.exe")
    desk.checks.put(Check(first, 10, b"x" * 10))
    desk.wait_for(first, at=desk.begun)
    desk.checks.put(Check(second, 7, b"y" * 7, program=True))
    desk.checks.put(Check(stary + "-inny"))
    assert first in desk.checks and second in desk.checks and nowy not in desk.checks
    desk.checks.folder_moved(stary, nowy)
    assert desk.checks.waiting == 3 and second not in desk.checks
    desk.door.set()
    again = os.path.join(nowy, "pierwszy")
    desk.wait_for(again, stary + "-inny")
    assert desk.done == [first, os.path.join(nowy, "w", "drugi.exe"), stary + "-inny", again]
    assert first not in desk.checks and again not in desk.checks
    assert desk.checks._held == 0  # noqa: SLF001


def test_there_is_a_limit_to_everything(desk, monkeypatch):
    monkeypatch.setattr(module, "_MOST_WAITING", 5)
    monkeypatch.setattr(module, "_MOST_DATA", 25)
    desk.checks.put(Check("pierwszy"))
    desk.wait_for("pierwszy", at=desk.begun)
    checks = [Check(str(number), 10, b"x" * 10) for number in range(8)]
    for check in checks:
        desk.checks.put(check)
    assert desk.checks.waiting == 5 and desk.checks.given_up == 3
    assert [check.data is not None for check in checks[:5]] == [True, True, False, False, False]
    assert desk.checks.stop() == 8, "te, których się nie zmieściło, też nie zostały sprawdzone"
