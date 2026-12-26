"""Finding out who changed a file."""

from __future__ import annotations

import contextlib
import errno
import io
import itertools
import os
import random
import signal
import struct
import subprocess
import sys
import time
from dataclasses import replace

import pytest

from aegis.core import helpers
from aegis.core.helpers import LAUNCHER
from aegis.realtime import attribution as module, drives
from aegis.realtime.attribution import (
    Change,
    ProcessInfo,
    WriterTracker,
    _Look,
    _Sighting,
    _Total,
    describe_process,
    is_closed,
    is_kernel_thread,
    wall_clock,
)
from aegis.realtime.programs import (
    could_ruin_files, identity_of, is_installed, is_interpreter, is_system_file, is_terminal,
    name_of, program_of, script_not_found,
)

needs_proc = pytest.mark.skipif(not os.path.exists("/proc/self/io"), reason="wymaga /proc/<pid>/io")


# --------------------------------------------------------------------------
# arithmetic of the counters
# --------------------------------------------------------------------------
def test_growth_is_measured_from_the_previous_look():
    growth = WriterTracker._growth({7: _Total(1.0, 1, 100, 50)}, {7: _Total(1.0, 1, 160, 90)}, 10.0)
    assert growth == ({7: (60, 40)}, {})


def test_bills_are_paid_in_the_best_possible_order():
    """What was written at one moment can only be spent once.  Taking the wrong bill first
    left a third of them unpaid, and with it the author without a suspicion."""
    pay = WriterTracker._pay_all                                     # noqa: SLF001
    assert pay({0: 10, 1: 10, 2: 10}, [(10, range(0, 2)), (10, range(1, 3)), (10, range(2, 3))]) == [
        10, 10, 10
    ]
    # Against every other order, for bills and budgets at random.
    dice = random.Random(5)
    for _ in range(300):
        budget = {index: dice.randint(0, 5) for index in range(4)}
        begins = sorted(dice.randint(0, 3) for _ in range(4))
        bills = [(dice.randint(1, 4), range(at, dice.randint(at + 1, 4))) for at in begins]
        best = 0
        for order in itertools.permutations(range(4)):
            for forwards in (True, False):
                left = dict(budget)
                for number in order:
                    size, span = bills[number]
                    for index in span if forwards else reversed(span):
                        part = min(size, left[index])
                        size, left[index] = size - part, left[index] - part
                best = max(best, sum(budget.values()) - sum(left.values()))
        assert sum(pay(dict(budget), bills)) == best, (budget, bills)


def test_a_program_that_just_appeared_counts_in_full():
    current = {7: _Total(10.5, 1, 500, 400), 8: _Total(2.0, 1, 900, 900)}
    # 8 is old and merely seen for the first time: its past is not news.
    assert WriterTracker._growth({}, current, 10.0) == ({7: (500, 400)}, {})


def test_a_recycled_number_is_a_different_program():
    before, now = {7: _Total(1.0, 1, 900, 900)}, {7: _Total(10.2, 1, 30, 30)}
    assert WriterTracker._growth(before, now, 10.0) == ({7: (30, 30)}, {})


def test_a_finished_program_answers_for_itself():
    """The kernel moves its writes to the parent - often an innocent terminal."""
    before = {5: _Total(1.0, 1, 10, 0), 7: _Total(9.0, 5, 8000, 8000)}
    # 1000 bytes in its last moments, and the terminal has written 20 itself.
    now = {5: _Total(1.0, 1, 9030, 9000, inherited=(9000, 9000))}
    assert WriterTracker._growth(before, now, 10.0) == ({5: (20, 0), 7: (1000, 1000)}, {})


def test_a_script_answers_for_its_short_lived_helpers():
    """Helpers too quick to be seen: only their sum on the script's account shows."""
    before = {5: _Total(1.0, 1, 0, 0), 6: _Total(9.0, 5, 0, 0)}
    now = {5: _Total(1.0, 1, 40_000, 40_000, inherited=(40_000, 40_000))}
    # 6 was there as well, but has written nothing: sleep, for instance.
    assert WriterTracker._growth(before, now, 10.0) == ({}, {5: (40_000, 40_000)})


# --------------------------------------------------------------------------
# choosing the author
# --------------------------------------------------------------------------
@pytest.fixture()
def tracker(monkeypatch):
    """A tracker with made-up processes and nothing to observe."""
    built = WriterTracker(backend="procfs")
    built._people = {pid: ProcessInfo(pid, f"p{pid}", created=1.0) for pid in range(100, 110)}
    built._totals = {pid: _Total(1.0, 1, 0) for pid in range(100, 110)}
    built._last_look = 12.0
    monkeypatch.setattr(built, "_files_written_by", lambda pid: [])
    monkeypatch.setattr(module, "CLOSE_WATCH", 0.05)
    return built


def written(tracker, start=10.0, end=12.0, **by_pid):
    tracker._looks.append(_Look(start, end, {int(k[1:]): v for k, v in by_pid.items()}))


def seen_open(tracker, pid, *paths, held=True):
    """At the last look *pid* had these open; or a look earlier, if not *held*."""
    tracker._open.update({path: _Sighting(pid, 10.0, 12.0 if held else 11.0) for path in paths})
    if held:
        tracker._held |= set(paths)


CHANGES = [Change(f"/d/{n}", 11.0, 11.5, 1000) for n in range(20)]


def named(tracker, changes=CHANGES):
    return {author.pid for author in tracker.authors(changes).values()}


def test_the_only_one_who_could_have(tracker):
    written(tracker, p100=(21_000, 24_000), p101=(500, 500))
    assert named(tracker) == {100}


def test_nobody_wrote_enough(tracker):
    written(tracker, p100=(3000, 3000), p101=(2900, 2900))
    assert named(tracker, [Change("/d/a", 11, 11.5, 50_000_000)]) == set()


def test_terminals_and_pipes_do_not_count(tracker):
    written(tracker, p100=(21_000, 21_000), p101=(9_000_000_000, 0))
    assert named(tracker) == {100}


def test_memory_file_systems_fall_back_to_the_other_counter(tracker):
    written(tracker, p100=(21_000, 0), p101=(100, 0))
    assert named(tracker) == {100}


def test_two_equally_likely_and_nothing_more_to_see(tracker):
    """Suspending the wrong program is worse than admitting not to know."""
    written(tracker, p100=(21_000, 21_000), p101=(22_000, 22_000))
    assert named(tracker) == set()


def test_close_look_settles_it(tracker, monkeypatch):
    written(tracker, p100=(21_000, 21_000), p101=(900_000, 900_000))
    turn = iter(range(10**6))
    monkeypatch.setattr(
        tracker, "_files_written_by",
        # 100 goes from file to file, 101 keeps saving one download.
        lambda pid: [f"/d/{next(turn)}"] if pid == 100 else ["/d/film.part"],
    )
    assert named(tracker) == {100}


def test_an_open_file_only_speaks_for_itself(tracker):
    """A download into the protected folder used to take the blame for everything
    that changed around it: it was the only suspect ever seen with a file open."""
    written(tracker, p100=(21_000, 21_000), p101=(900_000, 900_000))
    seen_open(tracker, 101, "/d/film.part")
    found = tracker.authors([Change("/d/film.part", 11.0, 11.5, 5000), *CHANGES])
    assert found.pop("/d/film.part").pid == 101
    assert {author.pid for author in found.values()} == {100}


def test_many_files_held_at_once_are_not_going_through_them(tracker, monkeypatch):
    """A torrent keeps dozens of files open; it still did not touch the others."""
    written(tracker, p100=(21_000, 21_000), p101=(900_000, 900_000))
    torrent = [f"/d/odcinek{n}.mkv" for n in range(40)]
    turn = iter(range(10**6))
    monkeypatch.setattr(
        tracker, "_files_written_by",
        lambda pid: [f"/d/{next(turn)}"] if pid == 100 else torrent,
    )
    seen_open(tracker, 101, *torrent)
    found = tracker.authors([*(Change(path, 11.0, 11.5, 9000) for path in torrent), *CHANGES])
    assert {found[path].pid for path in torrent} == {101}
    assert {found[change.path].pid for change in CHANGES} == {100}


def test_saving_one_file_does_not_make_an_author_of_what_follows(tracker):
    """An editor saves a document, and right after that somebody deletes others."""
    written(tracker, p100=(5000, 5000))
    assert named(tracker, [Change("/d/list.txt", 11.0, 11.5, 5000)]) == {100}
    assert named(tracker, [Change(f"/d/{n}", 11.5, 12.0, 0) for n in range(30)]) == set()


def test_only_one_wrote_about_as_much_as_changed(tracker):
    written(tracker, p100=(21_000, 21_000), p101=(900_000, 900_000))
    assert named(tracker) == {100}


def test_only_the_author_of_many_files_answers_for_the_past(tracker):
    """What nobody was known for is later put down to the author of the burst.
    Saving one's own file is not a burst."""
    written(tracker, p100=(21_000, 21_000), p101=(22_000, 22_000))
    seen_open(tracker, 101, "/d/film.part")
    assert set(tracker.authors([Change("/d/film.part", 11.0, 11.5, 5000), *CHANGES])) == {"/d/film.part"}
    assert tracker.busy_author(since=0.0) is None

    tracker._looks.clear()
    written(tracker, p100=(21_000, 21_000))
    assert named(tracker) == {100}
    assert tracker.busy_author(since=11.0).pid == 100
    assert tracker.busy_author(since=12.0) is None


def test_close_looks_are_rationed(tracker, monkeypatch):
    """Two big copies side by side must not keep a core busy for as long as they last."""
    written(tracker, p100=(21_000, 21_000), p101=(22_000, 22_000))
    looks = []
    monkeypatch.setattr(tracker, "_files_written_by", lambda pid: looks.append(pid) or [])
    tracker.authors(CHANGES)
    first = len(looks)
    tracker.authors(CHANGES)
    assert first > 0 and len(looks) == first


def likeliest(tracker, topic: str = "") -> int | None:
    return next((info.pid for info in tracker.suspects(topic=topic)), None)


def test_a_download_encrypted_along_the_way_is_no_excuse(tracker):
    """Ransomware came across a film that is being downloaded and overwrote it as well.
    Ten times more than the documents explain made it look innocent, and in one attack
    out of four somebody else was suspended first."""
    tracker._open["/d/film.mkv.part"] = _Sighting(102, 10.0, 12.5)
    tracker._held.add("/d/film.mkv.part")
    film = Change("/d/film.mkv.part", 12.2, 12.4, 1_000_000)
    documents = [Change(f"/d/{n}", 11.0 + n * 0.07, 11.0 + n * 0.07, 5000) for n in range(20)]
    for number in range(8):
        start = 10.9 + number * 0.2
        mine = 5000 * sum(1 for change in documents if start <= change.end < start + 0.2)
        written(
            tracker, start=start, end=start + 0.2,
            p100=(mine + (1_000_000 if number == 1 else 0),) * 2,
            p101=(30_000,) * 2,              # writes a little all the time
            p102=(1_000_000,) * 2,           # the download itself
        )
    tracker._last_look = 12.5
    found = tracker.authors([*documents, film], "ruined")
    assert {found[change.path].pid for change in documents} == {100}
    assert found[film.path].pid == 102
    assert tracker.likelihood("ruined")[0] == 100


def test_those_the_numbers_cannot_tell_apart_are_all_suspects(tracker):
    written(
        tracker, p100=(21_000, 21_000), p101=(22_000, 22_000), p102=(90_000, 90_000),
        p103=(24_000, 24_000),
    )
    tracker.authors(CHANGES, "ruined")
    assert [info.pid for info in tracker.suspects(topic="ruined")] == [100, 101, 103]
    assert [info.pid for info in tracker.suspects({100}, "ruined")] == [101, 103]
    assert [info.pid for info in tracker.suspects({100, 101, 103}, "ruined")] == [102]
    assert tracker.likelihood("ruined") == [100, 101, 103, 102]


def test_deletions_belong_to_whoever_was_at_work_just_before(tracker):
    """Even if something else was written meanwhile that nobody can account for."""
    written(tracker, p100=(21_000, 21_000))
    assert named(tracker) == {100}
    deleted = [Change(f"/d/{n}.pdf", 11.6, 11.6, 0) for n in range(20)]
    other = Change("/d/dziennik.log", 11.6, 11.6, 90_000_000)
    found = tracker.authors([*deleted, other])
    assert {found[change.path].pid for change in deleted} == {100}
    assert other.path not in found


def test_each_question_has_its_own_history(tracker):
    """Copying photos for minutes says nothing about who ruins the documents."""
    photos = [Change(f"/d/IMG_{n}.jpg", 11.0, 11.5, 40_000) for n in range(20)]
    written(tracker, p100=(21_000, 21_000), p101=(820_000, 820_000))
    for _ in range(5):
        assert named(tracker, photos) == {101}
    found = tracker.authors(CHANGES, "ruined")
    assert {info.pid for info in found.values()} == {100}
    assert likeliest(tracker, "ruined") == 100 and likeliest(tracker) == 101


def test_an_old_ranking_accuses_nobody(tracker):
    written(tracker, p100=(21_000, 21_000))
    tracker.authors(CHANGES, "ruined")
    tracker._last_look = 13.0
    assert likeliest(tracker, "ruined") == 100
    tracker._last_look = 60.0
    assert likeliest(tracker, "ruined") is None


def test_nobody_can_be_seen_moving_next_to_a_suspended_suspect(tracker, monkeypatch):
    """It would only show that the others are still running."""
    written(tracker, p100=(21_000, 21_000), p101=(22_000, 22_000))
    turn = iter(range(10**6))
    monkeypatch.setattr(
        tracker, "_files_written_by", lambda pid: [f"/d/{next(turn)}"] if pid == 101 else []
    )
    tracker._totals[100] = _Total(1.0, 1, 0, stopped=True)
    assert named(tracker) == set()
    tracker._totals[100] = _Total(1.0, 1, 0)
    tracker._rested = 0.0
    assert named(tracker) == {101}


def test_a_lone_suspect_busy_with_something_else_is_not_blamed(tracker):
    """The author may be somebody we are not allowed to see."""
    written(tracker, p101=(900_000_000, 900_000_000))
    assert named(tracker) == set()


def test_renames_right_after_belong_to_the_same_author(tracker):
    written(tracker, p100=(21_000, 21_000))
    assert named(tracker) == {100}
    assert named(tracker, [Change("/d/x.locked", 11.5, 12.0, 0)]) == {100}
    assert named(tracker, [Change("/d/y.locked", 90.0, 91.0, 0)]) == set()


@needs_proc
def test_real_processes(tmp_path):
    for number in range(30):
        (tmp_path / f"{number}.txt").write_text("x" * 4000)
    tracker = WriterTracker()
    tracker.watch([str(tmp_path)])
    tracker.look()
    tracker.start()
    time.sleep(0.05)
    first = time.time()
    writer = subprocess.Popen(
        ["sh", "-c",
         'for f in "$0"/*.txt; do head -c 4000 /dev/urandom > "$f"; sleep 0.01; done; sleep 5',
         str(tmp_path)]
    )
    try:
        end = time.time() + 1.0
        while time.time() < end:
            tracker.poke()
            time.sleep(0.02)
        tracker.look()
        changes = [
            Change(str(p), p.stat().st_ctime, p.stat().st_ctime, 4000)
            for p in tmp_path.glob("*.txt") if p.stat().st_ctime > first
        ]
        assert {a.pid for a in tracker.authors(changes).values()} == {writer.pid}
    finally:
        writer.kill()
        writer.wait(5)
        tracker.stop()


# --------------------------------------------------------------------------
# which processes are one program
# --------------------------------------------------------------------------
class Machine:
    """A made-up computer.  Its processes write, start others and end as told."""

    def __init__(self, monkeypatch, folder) -> None:
        self.folder, self.now = folder, 1000.0
        self.running: dict[int, ProcessInfo] = {}
        self.parent: dict[int, int] = {}
        self.written: dict[int, int] = {}
        self.inherited: dict[int, int] = {}
        self.ran: dict[int, list[int]] = {}
        self.image: dict[int, int] = {}
        self.tracker = WriterTracker(backend="procfs")
        monkeypatch.setattr(self.tracker, "_read_totals", self._totals)
        monkeypatch.setattr(self.tracker, "_files_written_by", lambda pid: [])
        monkeypatch.setattr(self.tracker, "_notice_changes", lambda: None)
        monkeypatch.setattr(self.tracker, "_ended_just_now", lambda pid: False)
        monkeypatch.setattr(module, "describe_process", lambda pid, **_: self.running.get(pid))
        monkeypatch.setattr(module, "_their_clock", lambda: self.now)
        self.look()

    def start_closed(self, pid: int, name: str, threads: int = 1, parent: int = 1) -> int:
        """One that nobody may look into."""
        self.running[pid] = ProcessInfo(pid, name, "", (name,), "", self.now, str(self.folder))
        self.parent[pid], self.written[pid], self.ran[pid] = parent, 0, [10**6] * threads
        return pid

    def run(self, pid: int, milliseconds: float, thread: int = 0) -> None:
        self.ran[pid][thread] += int(milliseconds * 1e6)

    def start(self, pid: int, *argv: str, parent: int = 1) -> int:
        for word in argv[1:]:
            if word.endswith((".py", ".sh")):
                (self.folder / word).write_text(word)
        self.running[pid] = ProcessInfo(
            pid, os.path.basename(argv[0]), argv[0], argv, str(self.folder), self.now
        )
        self.parent[pid], self.written[pid] = parent, 0
        return pid

    def write(self, *pids: int, size: int = 5000) -> None:
        for pid in pids:
            self.written[pid] += size

    def end(self, pid: int) -> None:
        """What it has written goes to its parent's account."""
        del self.running[pid]
        size, parent = self.written.pop(pid), self.parent.pop(pid)
        if parent in self.running:
            self.written[parent] += size
            self.inherited[parent] = self.inherited.get(parent, 0) + size

    def look(self, after: float = 0.1) -> dict[int, int]:
        """Who is held to account for what has been written since the last look?"""
        self.now += after
        self.tracker.look(self.now)
        self.inherited.clear()
        if not self.tracker._looks:
            return {}
        return {pid: size for pid, (size, _) in self.tracker._looks[-1].written.items()}

    def account(self, pid: int) -> int:
        """Everything put down to it so far."""
        return sum(look.written.get(pid, (0, 0))[0] for look in self.tracker._looks)

    def _totals(self) -> dict[int, _Total]:
        return {
            pid: _Total(
                info.created, self.parent[pid], self.written[pid], self.written[pid], info.name,
                inherited=(self.inherited.get(pid, 0),) * 2,
                # In hundredths of a second as well, which says little about most of them.
                ran=(sum(ran), sum(ran) // 10**7 * 10**7) if (ran := self.ran.get(pid)) else None,
                image=self.image.get(pid, pid),
            )
            for pid, info in self.running.items()
        }


@pytest.fixture()
def machine(monkeypatch, tmp_path):
    return Machine(monkeypatch, tmp_path)


PYTHON, SHELL, OPENSSL = "/usr/bin/python3", "/bin/sh", "/usr/bin/openssl"


def test_workers_go_on_when_their_boss_has_ended(machine):
    """They used to stay on the account of a process that was gone: nobody to stop."""
    boss = machine.start(10, PYTHON, "robak.py")
    workers = [machine.start(pid, PYTHON, "robak.py", parent=boss) for pid in (11, 12, 13)]
    machine.write(boss, *workers)
    assert machine.look() == {boss: 20_000}
    machine.end(boss)
    machine.write(*workers)
    assert machine.look() == {11: 15_000} and machine.account(11) == 35_000
    assert machine.tracker.joined() == [(boss, 11)] and machine.tracker.joined() == []
    assert machine.tracker.members(boss) == [11, 12, 13]


def test_copies_are_held_to_account_together(machine):
    """Whether related or not.  Taken one by one, none of them wrote as much as was lost."""
    copies = [machine.start(pid, PYTHON, "robak.py", str(pid)) for pid in (20, 21, 22)]
    other = machine.start(30, PYTHON, "kopia.py")
    machine.write(*copies, other)
    assert machine.look() == {20: 15_000, 30: 5000}
    assert machine.tracker.members(20) == [20, 21, 22]
    # One more, started this very moment.
    machine.start(23, PYTHON, "robak.py")
    machine.look()
    assert machine.tracker.members(20) == [20, 21, 22, 23]


def test_a_program_may_change_its_number_all_the_time(machine):
    """After every file it starts itself anew, and the one before ends."""
    for pid in range(40, 46):
        machine.start(pid, PYTHON, "robak.py")
        machine.write(pid)
        machine.look()
        machine.end(pid)
    machine.start(46, PYTHON, "robak.py")
    machine.write(46)
    machine.look()
    assert machine.account(46) == 35_000 and machine.tracker.members(40) == [46]


def test_who_cannot_be_measured_is_a_suspect_all_the_same(machine):
    """Between two looks it has been ten processes, and only the last one can be seen.
    So what it seems to have written is a tenth of what was lost."""
    changes = []
    for pid in range(140, 150):
        machine.start(pid, PYTHON, "robak.py")
        machine.write(pid, size=600)
        machine.look()
        changes += [Change(f"/d/{pid}-{n}", machine.now, machine.now, 5000) for n in range(8)]
        machine.end(pid)
    machine.start(150, PYTHON, "robak.py")
    machine.write(150, size=600)
    machine.look()
    assert machine.tracker.authors(changes, "ruined") == {}, "to za mało, żeby kogoś wskazać"
    assert [info.pid for info in machine.tracker.suspects(topic="ruined")] == [150]


@needs_proc
def test_one_that_keeps_changing_is_found_by_the_time_somebody_asks(tmp_path, monkeypatch):
    """Where the kernel sends no news, there has been a look or two by then, and each of
    them finds it changed once.  Waiting for the next ones used to cost half a second -
    or for ever: this one is gone before everybody else's account has been read."""
    script = tmp_path / "robak.py"
    script.write_text(
        "import os, time\nend = time.time() + 20\nwhile time.time() < end:\n"
        "    with open(__file__ + '.txt', 'w') as fh: fh.write('x' * 600)\n"
        "    time.sleep(0.0002)\n    if os.fork(): os._exit(0)\n"
    )
    monkeypatch.setattr(WriterTracker, "_able_to_pay", classmethod(lambda *_: {}))
    # As long as it takes: how much there is to see in a moment depends on the machine.
    monkeypatch.setattr("aegis.realtime.attribution.CLOSE_WATCH", 5.0)
    tracker = WriterTracker()
    tracker.start()
    process = subprocess.Popen([sys.executable, str(script)], start_new_session=True)
    try:
        time.sleep(0.4)
        tracker.look()
        now = time.time()
        lost = [Change(f"/dom/{number}", now - 0.1, now - 0.05, 5000) for number in range(5)]
        assert tracker.authors(lost, "ruined") == {}
        assert [str(script) in info.argv for info in tracker.suspects(topic="ruined")] == [True]
    finally:
        tracker.stop()
        process.wait(5)
        with contextlib.suppress(ProcessLookupError):
            while True:                      # one may just be starting the next
                os.killpg(process.pid, signal.SIGKILL)
                time.sleep(0.01)


def test_whoever_goes_on_as_another_program_is_still_the_same(machine):
    """After a few files it writes a program that looks nothing like it, starts that and
    ends.  They are all orphans by the time anybody looks, and none did much by itself."""
    machine.start(9, SHELL)
    for pid in range(40, 46):
        machine.start(pid, PYTHON, f"a{pid}.py", parent=9 if pid == 40 else 1)
        machine.write(pid)
        if pid > 40:
            machine.end(pid - 1)
        machine.look()
        assert (machine.account(pid) > 5000) is (pid >= 42), "dwa razy z rzędu to nie przypadek"
    assert machine.account(45) == 30_000 and machine.tracker.members(40) == [45]
    assert machine.tracker.tools_of(45) == [
        str(machine.folder / f"a{pid}.py") for pid in range(40, 46)
    ]
    # Each of its processes is gone before it can be measured, so numbers mean nothing.
    lost = [Change("/dom/list.txt", machine.now, machine.now, 90_000)]
    assert machine.tracker.authors(lost, "ruined") == {}
    assert [info.pid for info in machine.tracker.suspects(topic="ruined")] == [45]


def test_so_is_one_that_waits_for_whom_it_has_made_up(machine):
    """They are all there until the end, each with a few files on its account."""
    for pid in range(40, 60):
        machine.start(pid, PYTHON, "-c", f"kod {pid}", parent=pid - 1 if pid > 40 else 1)
        machine.write(pid)
        machine.look()
    assert machine.account(40) == 100_000 and machine.tracker.members(59) == [*range(40, 60)]


@pytest.mark.parametrize("name", ["installed", "old", "slow", "together"])
def test_not_everybody_who_starts_another_one_has_made_it_up(machine, monkeypatch, name):
    programs = ["zbierz", "przelicz", "wyslij", "posprzataj"]
    for program in programs:
        (machine.folder / program).write_text(program)
    if name == "old":                        # they have been there for longer than that
        time.sleep(0.05)
    if name == "installed":
        monkeypatch.setattr("aegis.realtime.programs.is_system_file", lambda path: True)
    after = {"old": 0.001, "slow": 2.0}.get(name, 0.1)
    for pid, program in enumerate(programs, start=40):
        machine.start(pid, PYTHON, program, parent=1 if name == "together" else pid - 1)
        machine.write(pid)
        machine.look(after)
    assert [machine.account(pid) for pid in range(40, 44)] == [5000] * 4


def test_what_is_installed_has_nothing_to_do_with_who_was_there_before(machine, monkeypatch):
    """Parts of a desktop are written in Python as well, and started by somebody who ends."""
    monkeypatch.setattr("aegis.realtime.programs.is_system_file", lambda path: "applet" in path)
    for pid, program in enumerate(("moj", "drugi", "applet"), start=40):
        machine.start(pid, PYTHON, program + ".py")
        machine.write(pid)
        if pid > 40:
            machine.end(pid - 1)
        machine.look()
    assert [machine.account(pid) for pid in range(40, 43)] == [5000] * 3


def test_nor_is_it_the_work_of_the_culprit_if_aegis_starts_somebody(machine):
    """He ends at that very moment, and it is code on the command line, never seen before."""
    for pid in range(40, 44):
        machine.start(pid, PYTHON, f"a{pid}.py")
        if pid > 40:
            machine.end(pid - 1)
        machine.look()
    machine.end(43)
    machine.start(44, "/bin/sh", "-c", "while read -r who; do :; done", parent=os.getpid())
    machine.start(45, PYTHON, "a45.py")
    machine.look()
    assert machine.tracker.members(45) == [45] and machine.tracker.members(44) == [44]


@needs_proc
def test_nobody_keeps_a_record_of_what_aegis_has_started():
    tracker = WriterTracker()
    with running("sleep", "30") as ours, running("sleep", "31") as other:
        helpers.adopt(ours)
        try:
            for _ in range(2):
                tracker.look()
                assert other.pid in tracker._totals and ours.pid not in tracker._totals
        finally:
            ours.kill()
            helpers.part_with(ours)
    assert not helpers.is_helper(ours.pid)


def test_a_process_is_somebody_else_once_it_runs_its_own_program(machine):
    """It is a copy of whoever has started it for a moment, down to the command line."""
    boss = machine.start(30, PYTHON, "edytor.py")
    machine.start(31, PYTHON, "edytor.py", parent=boss)
    machine.image[31] = machine.image[30] = 30
    machine.write(31)
    assert machine.look() == {30: 5000}
    machine.start(31, PYTHON, "zly.py", parent=boss)
    machine.running[31] = replace(machine.running[31], created=machine.tracker._people[31].created)
    machine.image[31] = 31
    machine.write(31, size=10_000)
    machine.look()
    assert machine.tracker.info(31).argv == (PYTHON, "zly.py")
    assert machine.tracker.members(31) == [31]


@needs_proc
def test_a_program_is_known_from_its_first_moment():
    """The kernel shows it before it has got its command line.  One process in seven looked like
    a terminal in which Python is waiting for somebody to type, and there was no script."""
    command = (sys.executable, "-c", "import time; time.sleep(60)")
    for _ in range(60):
        with running(*command) as process:
            info = describe_process(process.pid)
            assert info.argv == command and not is_terminal(info)


@pytest.mark.parametrize("before", ["wczytywany", "inny"])
def test_whoever_was_seen_too_early_is_looked_at_again(machine, before):
    """While it was being loaded, or as another script that has had itself replaced by this one.
    Neither the name nor the number of the process gives that away."""
    machine.start(40, PYTHON, *(["start.py"] if before == "inny" else []))
    if before == "wczytywany":
        machine.running[40] = replace(machine.running[40], argv=())
        machine.image[40] = 0
    machine.write(40)
    machine.look()
    created = machine.running[40].created
    machine.start(40, PYTHON, "zly.py")
    machine.running[40] = replace(machine.running[40], created=created)
    machine.image[40] = 41
    machine.write(40, size=10_000)
    assert machine.look() == {40: 5000} and machine.account(40) == 10_000
    assert machine.tracker.info(40).argv == (PYTHON, "zly.py")


def test_nobody_relies_on_a_command_line_that_was_not_there_yet(machine):
    machine.start(40, PYTHON, "zly.py")
    whole = machine.running[40]
    machine.running[40] = replace(whole, argv=())
    machine.look()
    machine.running[40] = whole
    assert machine.tracker.info(40) == whole
    del machine.running[40]
    assert machine.tracker.info(40).name == "python3", "to jedyne, co o nim wiadomo"


@pytest.mark.parametrize("topic, closely", [("", False), ("ruined", True)])
def test_a_closer_look_is_for_when_it_matters(machine, monkeypatch, topic, closely):
    """Another user, a container or a network drive writes to the folder: nobody who can be
    seen.  With ordinary files that is all there is to say, however long it goes on."""
    machine.look()
    looks = []
    monkeypatch.setattr(machine.tracker, "_notice_changes", lambda: looks.append(1))
    monkeypatch.setattr(machine.tracker, "_thread", object())
    machine.tracker.authors([Change("/d/a", machine.now, machine.now, 50_000)], topic)
    assert bool(looks) is closely


def test_the_same_program_started_later_is_judged_on_its_own(machine):
    machine.start(50, PYTHON, "porzadki.py")
    machine.write(50)
    machine.look()
    machine.end(50)
    machine.look()
    machine.look(after=20.0)
    machine.start(51, PYTHON, "porzadki.py")
    machine.write(51)
    assert machine.look() == {51: 5000} and machine.tracker.joined() == []


def test_whoever_uses_a_tool_again_and_again_answers_for_it(machine):
    """A script that encrypts one file after another with a program of its own each."""
    script = machine.start(60, SHELL, "petla.sh")
    for pid in range(61, 66):
        machine.start(pid, OPENSSL, "enc", parent=script)
        machine.look()
        machine.write(pid)
        machine.look()
        machine.end(pid)
        machine.look()
    assert machine.account(script) == 25_000, "także za to, co było, zanim się wydało"
    assert not machine.tracker.merely_started_it(script, 0.0, machine.now)


@pytest.mark.parametrize(
    "boss, started, together",
    [((SHELL, "serwery.sh"), "/usr/bin/nginx", True), (("/usr/bin/plasmashell",), OPENSSL, False)],
    ids=["obok siebie", "z pulpitu"],
)
def test_not_everything_somebody_starts_is_a_tool(machine, monkeypatch, boss, started, together):
    """Several side by side are programs of their own, and so is what the user starts."""
    monkeypatch.setattr(os.path, "isfile", lambda path: True)
    monkeypatch.setattr("aegis.realtime.programs.fingerprint", lambda path: path)
    boss = machine.start(70, *boss)
    for pid in range(71, 75):
        machine.start(pid, started, "enc", parent=boss)
        machine.write(pid)
        machine.look()
        if not together:
            machine.end(pid)
    assert [machine.account(pid) for pid in range(70, 75)] == [0, 5000, 5000, 5000, 5000]


def test_what_a_script_tells_a_tool_to_do_is_its_own_doing(machine, monkeypatch):
    """``find ... -exec openssl`` in a script: the user would have read that find is to blame,
    and the script would have stayed where it was."""
    monkeypatch.setattr(os.path, "isfile", lambda path: not path.endswith("bash"))
    script = machine.start(90, SHELL, "aktualizacja.sh")
    machine.start(91, "/usr/bin/find", "/dom", "-exec", "openssl", parent=script)
    machine.start(92, OPENSSL, "enc", parent=91)
    machine.write(91, 92)
    assert machine.look() == {script: 10_000}
    assert machine.tracker.members(script) == [90, 91, 92]
    # But nobody but the tool can be named if the command was typed.
    terminal = machine.start(95, "/bin/bash")
    machine.start(96, "/usr/bin/find", "/dom", parent=terminal)
    machine.write(96)
    assert machine.look() == {96: 5000}


def test_the_tools_of_a_program_are_remembered(machine):
    """It does its work with them, and without them it would be back in no time."""
    script = machine.start(60, SHELL, "petla.sh")
    for pid in range(61, 66):
        machine.start(pid, PYTHON, "szyfruj.py", str(pid), parent=script)
        machine.write(pid)
        machine.look()
        machine.end(pid)
    machine.look()
    assert machine.tracker.tools_of(script) == [str(machine.folder / "szyfruj.py")]
    assert machine.tracker.files_of(script) == [str(machine.folder / "petla.sh")]


@needs_proc
@pytest.mark.parametrize("command", [
    [sys.executable, "skrypt.py"], ["bash", "skrypt.sh"], ["sh", "skrypt.sh"], ["./skrypt.sh"],
], ids=["python", "bash", "sh", "wprost"])
def test_a_script_is_found_where_it_was_started(tmp_path, command):
    """It goes somewhere else first of all, and what the user typed was only its name.  So
    it could not be put away, and any other of that name was taken for the same program."""
    began, elsewhere = tmp_path / "Pobrane", tmp_path / "gdzie indziej"
    began.mkdir()
    elsewhere.mkdir()
    (began / "skrypt.py").write_text(f"import os, time\nos.chdir({str(elsewhere)!r})\ntime.sleep(30)\n")
    (began / "skrypt.sh").write_text(f"#!/bin/bash\ncd '{elsewhere}'\nsleep 30\nsleep 1\n")
    (began / "skrypt.sh").chmod(0o755)
    process = subprocess.Popen(
        command, cwd=began, env={**os.environ, "PWD": str(began)}, start_new_session=True
    )
    try:
        end = time.monotonic() + 5
        while (who := describe_process(process.pid)) is None or who.cwd != str(elsewhere):
            assert time.monotonic() < end, who
            time.sleep(0.01)
        name = "skrypt.py" if "skrypt.py" in command else "skrypt.sh"
        assert program_of(who) == str(began / name)
        # Without the variable a shell still has its script open.
        if name.endswith(".sh"):
            assert program_of(replace(who, began="")) == str(began / name)
        assert identity_of(who) != identity_of(replace(who, began=str(tmp_path), script=""))
        assert script_not_found(who) == ""
        lost = replace(who, began=str(tmp_path), cwd=str(tmp_path), script="")
        assert script_not_found(lost) == os.path.join(tmp_path, command[-1])
        assert script_not_found(replace(who, argv=("python3", "-c", "print(1)"), script="")) == ""
    finally:
        os.killpg(process.pid, signal.SIGKILL)
        process.wait(5)


def test_who_merely_started_the_author_is_told_apart(machine):
    """Too quick to be seen, it leaves nothing but its writes on somebody else's account."""
    script = machine.start(80, SHELL, "kopia.sh")
    machine.look()
    begin = machine.now
    machine.start(81, PYTHON, "szybki.py", parent=script)
    machine.write(81, size=100_000)
    machine.end(81)
    assert machine.look() == {script: 100_000}
    assert machine.tracker.merely_started_it(script, begin, machine.now)

    # Three times in a row: that is no coincidence any more.
    for pid in (82, 83):
        machine.start(pid, PYTHON, "szybki.py", parent=script)
        machine.write(pid, size=100_000)
        machine.end(pid)
        machine.look()
    assert not machine.tracker.merely_started_it(script, begin, machine.now)

    # And what it writes itself is its own doing in any case.
    machine.look(after=50.0)
    machine.write(script, size=50_000)
    machine.look()
    assert not machine.tracker.merely_started_it(script, machine.now - 0.1, machine.now)


def test_nobody_is_named_for_what_a_child_has_done(machine):
    script = machine.start(90, SHELL, "kopia.sh")
    machine.look()
    machine.start(91, PYTHON, "szybki.py", parent=script)
    machine.write(91, size=100_000)
    machine.end(91)
    machine.look()
    changes = [Change(f"/d/{n}", machine.now - 0.05, machine.now - 0.05, 5000) for n in range(20)]
    assert machine.tracker.authors(changes, "ruined") == {}
    assert [info.pid for info in machine.tracker.suspects(topic="ruined")] == [script]


def test_small_files_are_judged_together(machine):
    """One at a time, each too small to mean anything.  That is how a slow attack on
    short notes went on for as long as it liked."""
    machine.start(100, PYTHON, "robak.py")
    machine.start(101, PYTHON, "gadula.py")
    found = []
    for number in range(8):
        machine.write(100, size=900)
        machine.write(101, size=40_000)
        machine.look()
        change = Change(f"/d/{number}.txt", machine.now - 0.05, machine.now - 0.05, 900)
        found.append(machine.tracker.authors([change], "ruined").get(change.path))
        machine.look(after=0.4)
    assert found[0] is None and {info.pid for info in found if info} == {100}


def test_dozens_of_notes_of_one_line_tell_who_it_was(machine):
    """Each of them is nothing.  It takes more of them than there are in one batch."""
    culprit = machine.start(170, PYTHON, "robak.py")
    named = []
    for turn in range(4):
        machine.write(culprit, size=30 * 60)
        machine.look()
        batch = [Change(f"/d/{turn}-{n}", machine.now, machine.now, 60) for n in range(30)]
        named.append({info.pid for info in machine.tracker.authors(batch, "ruined").values()})
    assert named[0] == set() and culprit in named[2] and named[3] <= {culprit}


def test_a_clock_that_is_put_back_only_costs_the_past(machine):
    machine.start(110, PYTHON, "robak.py")
    machine.write(110)
    machine.look()
    assert machine.account(110) == 5000
    clock = machine.now
    machine.write(110)
    machine.tracker.look(clock - 7200.0)
    assert machine.account(110) == 5000, "bez tego, co liczono według poprzedniej godziny"
    machine.write(110)
    machine.tracker.look(clock - 7199.9)
    last = machine.tracker._looks[-1]
    assert machine.account(110) == 10_000 and last.start < last.end < clock


@needs_proc
def test_what_children_leave_behind_is_measured(tmp_path):
    """On real processes: the system adds it up, and only the threads tell it apart."""
    tracker = WriterTracker()
    script = (
        f"import subprocess, sys, time\n"
        f"open({str(tmp_path / 'sam')!r}, 'wb').write(bytes(30_000))\n"
        f"subprocess.run([sys.executable, '-c', \"open({str(tmp_path / 'dziecko')!r}, 'wb')"
        f".write(bytes(80_000))\"])\n"
        f"print('gotowe', flush=True); time.sleep(30)\n"
    )
    tracker.look()
    process = subprocess.Popen([sys.executable, "-c", script], stdout=subprocess.PIPE)
    try:
        assert process.stdout is not None and process.stdout.readline()
        tracker.look()
        look = tracker._looks[-1]
        assert look.written[process.pid][0] >= 110_000
        assert 80_000 <= look.by_children[process.pid] < 110_000
    finally:
        process.kill()
        process.communicate()


@needs_proc
def test_what_a_program_has_written_long_ago_does_not_hide_its_children(tmp_path):
    """An editor writes a lot.  When something that he had started encrypted documents and was
    gone at once, as much of that as he had ever written himself was put down to him."""
    write = "import sys; open(sys.argv[1], 'wb').write(bytes(int(sys.argv[2])))"
    script = (
        "import subprocess, sys\n"
        "def child(name, size): subprocess.run([sys.executable, '-c', sys.argv[1], name, size])\n"
        "open('sam', 'wb').write(bytes(200_000)); child('przedtem', '50000')\n"
        "print('czeka', flush=True); input(); child('teraz', '80000'); print('gotowe', flush=True)\n"
        "input()"
    )
    process = subprocess.Popen(
        [sys.executable, "-c", script, write], cwd=tmp_path,
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
    )
    try:
        assert process.stdout.readline() == "czeka\n"
        tracker = WriterTracker()
        tracker.look()
        process.stdin.write("dalej\n")
        process.stdin.flush()
        assert process.stdout.readline() == "gotowe\n"
        now = time.time()
        tracker.look()
        assert 80_000 <= tracker._looks[-1].by_children[process.pid] < 110_000
        assert tracker.merely_started_it(process.pid, now - 1.0, now)
    finally:
        process.kill()
        process.communicate()


@needs_proc
def test_a_child_answers_for_itself_even_if_it_is_collected_late(tmp_path):
    """Its writes reach its parent's account only then.  Until that moment nothing can be
    read about it any more, but it was seen at work before."""
    child = (
        "import sys; fh = open(sys.argv[1], 'wb'); fh.write(bytes(80_000)); fh.flush()\n"
        "print('zapisane', flush=True); input()"
    )
    script = (
        "import subprocess, sys\n"
        "child = subprocess.Popen([sys.executable, '-c', *sys.argv[1:]], stdin=subprocess.PIPE)\n"
        "input(); child.stdin.close(); input(); child.wait(); print('odebrane', flush=True); input()"
    )
    tracker = WriterTracker()
    tracker.look()
    process = subprocess.Popen(
        [sys.executable, "-c", script, child, str(tmp_path / "plik")],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
    )

    def tell() -> None:
        process.stdin.write("dalej\n")
        process.stdin.flush()

    try:
        assert process.stdout.readline() == "zapisane\n"
        tracker.look()
        tell()
        time.sleep(0.3)                      # the child has ended by now
        tracker.look()
        tell()
        assert process.stdout.readline() == "odebrane\n"
        tracker.look()
        accounts = [(look.written, look.by_children) for look in tracker._looks]
        assert sum(written.get(process.pid, (0, 0))[0] for written, _ in accounts) < 10_000
        assert not any(process.pid in by_children for _, by_children in accounts)
        assert sum(sum(w[0] for w in written.values()) for written, _ in accounts) >= 80_000
    finally:
        process.kill()
        process.communicate()


@needs_proc
def test_one_that_has_ended_but_was_not_collected_is_gone(tmp_path):
    process = subprocess.Popen(["sleep", "30"])
    tracker = WriterTracker()
    tracker.look()
    assert tracker.members(process.pid) == [process.pid]
    process.kill()
    os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOWAIT)        # still on the list
    assert tracker.members(process.pid) == []
    process.wait(5)


# --------------------------------------------------------------------------
# programs that nobody may look into
# --------------------------------------------------------------------------
def ruined(tracker, *moments, size=5000):
    """What the numbers say about those files: who is suspected, likeliest first."""
    tracker.authors([
        Change(f"/d/{moment}.docx", moment - 0.02, moment, size) for moment in moments
    ], "ruined")
    return [suspect.pid for suspect in tracker.suspects((), "ruined")]


def test_one_that_nobody_may_look_into_is_a_suspect(machine):
    """All it takes is a file that can be run but not read, and an attacker used to be
    nowhere to be seen - while an innocent program next to it was found guilty."""
    busy, idle, culprit = (
        machine.start_closed(pid, name) for pid, name in ((20, "karta"), (21, "agent"), (22, "zly"))
    )
    for _ in range(20):                      # one that is always up to something
        machine.run(busy, 2.0)
        machine.look()
    moments = []
    for _ in range(6):
        machine.run(culprit, 0.4)
        machine.run(busy, 2.0)
        moments.append(machine.now + 0.05)
        machine.look()
    assert ruined(machine.tracker, *moments) == [culprit]
    assert [who.pid for who in machine.tracker.suspects({culprit}, "ruined")] == [busy]
    assert machine.tracker.suspects({culprit, busy}, "ruined") == [], "ten cały czas spał"
    # There is no telling how much it has written.
    assert machine.tracker.written_by(culprit, moments[0]) == float("inf")
    assert machine.tracker.written_by(idle, moments[0]) == 0


def test_numbers_that_fit_say_more_than_having_been_busy(machine):
    """The more so as a machine is full of programs that nobody may look into."""
    closed, open_one = machine.start_closed(20, "karta"), machine.start(21, "/dom/zly")
    machine.look()
    moments = []
    for _ in range(6):
        machine.run(closed, 1.0)
        machine.write(open_one)
        moments.append(machine.now + 0.05)
        machine.look()
    assert ruined(machine.tracker, *moments)[0] == open_one
    assert closed in [who.pid for who in machine.tracker.suspects({open_one}, "ruined")]


@pytest.mark.parametrize("threads", [2, 100])
def test_every_thread_counts(machine, threads):
    """The first one may be waiting for the others all the time.  And if there are too many
    of them to look at, it takes a while longer: until it has added up to something."""
    closed = machine.start_closed(20, "zly", threads=2)
    if threads > 2:
        exact = machine._totals
        machine.tracker._read_totals = lambda: {
            pid: replace(total, ran=(0, total.ran[1])) for pid, total in exact().items()
        }
    machine.look()
    moments = []
    for _ in range(12):
        machine.run(closed, 2.0, thread=1)
        moments.append(machine.now + 0.05)
        machine.look()
    assert ruined(machine.tracker, *moments) == [closed]


def test_a_thread_that_has_ended_was_running(machine):
    before, now = (
        {7: _Total(1.0, 1, 0, 0, ran=ran)} for ran in ((9_000_000, 10_000_000), (4_000_000, 10_000_000))
    )
    assert WriterTracker._running(before, now, 10.0) == {7: 0}
    assert WriterTracker._running(now, now, 10.0) == {}
    # Merely seen for the first time, just started, closed itself up, and suspended.
    assert WriterTracker._running({}, now, 10.0) == {}
    assert WriterTracker._running({}, {7: replace(now[7], created=9.9)}, 10.0) == {7: 10_000_000}
    assert WriterTracker._running({7: replace(now[7], ran=None)}, now, 10.0) == {7: 10_000_000}
    assert WriterTracker._running(before, {7: replace(now[7], stopped=True)}, 10.0) == {}


def test_when_it_ended(machine):
    """The likeliest author of what was lost may be gone by the time somebody is to be
    stopped for it.  With one that nobody may look into, silence is as good as that."""
    plain, closed = machine.start(20, "/dom/zly"), machine.start_closed(21, "karta")
    for _ in range(3):
        machine.write(plain)
        machine.run(closed, 1.0)
        machine.look()
    ended = machine.now
    assert machine.tracker.when_ended(plain) is machine.tracker.when_ended(closed) is None
    machine.end(plain)
    for _ in range(3):
        machine.look()
    assert machine.tracker.when_ended(plain) == pytest.approx((ended, ended + 0.1))
    assert machine.tracker.when_ended(closed) is None, "za krótko, żeby coś znaczyło"
    for _ in range(3):
        machine.look()
    assert machine.tracker.when_ended(closed) == pytest.approx((ended - 0.1, ended))
    machine.run(closed, 1.0)
    machine.look()
    assert machine.tracker.when_ended(closed) is None


def test_who_is_somebody_else_each_time_has_not_ended(machine, monkeypatch):
    """By the time everybody has been asked it is another process again.  It used to be
    taken for one that has ended, and went on with nobody pursuing it."""
    def attempts(*found: list[int]) -> list[int]:
        """Those that are left when *found* are the members it has, each time it is asked."""
        left = [*found]
        monkeypatch.setattr(
            machine.tracker, "members", lambda _pid: left.pop(0) if left else []
        )
        return left

    plain = machine.start(10, "/dom/zwykly")
    machine.look()
    machine.end(plain)
    machine.look()
    left = attempts([], [plain])
    assert machine.tracker.when_ended(plain) is not None and left == [[plain]], "raz wystarczy"

    first = 20
    for pid in range(first, first + 5):
        machine.start(pid, PYTHON, "robak.py")
        machine.write(pid)
        machine.look()
        machine.end(pid)
    last = machine.start(pid + 1, PYTHON, "robak.py")
    machine.write(last)
    machine.look()
    attempts([], [], [last])
    assert machine.tracker.when_ended(first) is None
    machine.end(last)
    machine.look()
    attempts()
    assert machine.tracker.when_ended(first) is not None, "nikogo nie widać, choć pytam i pytam"


def test_a_program_met_while_being_loaded_is_looked_at_again(machine):
    """It had a name already, but not what it was started with, and stayed like that: an
    interpreter that nobody has given any script."""
    pid = machine.start(20, PYTHON, "robak.py")
    whole = machine.running[pid]
    machine.running[pid] = replace(whole, argv=())
    machine.look()
    assert machine.tracker._person(pid).argv == ()
    machine.running[pid] = whole
    assert machine.tracker._person(pid) == whole
    # Some have been started with nothing at all.  No need to ask them for ever.
    empty = machine.start(21, PYTHON)
    machine.running[empty] = replace(machine.running[empty], argv=())
    machine.look()
    machine.look(5.0)
    before = machine.tracker._person(empty)
    machine.running[empty] = replace(before, exe="/usr/bin/cos-innego")
    assert machine.tracker._person(empty) is before


def test_who_else_it_may_have_been(machine):
    """Including one that has ended since."""
    one, other, far_off = (machine.start(pid, f"/dom/p{pid}") for pid in (20, 21, 22))
    moments = []
    for _ in range(6):
        machine.write(one, size=5100)
        machine.write(other, size=5200)
        machine.write(far_off, size=60_000)
        moments.append(machine.now + 0.05)
        machine.look()
    machine.end(other)
    machine.look()
    ruined(machine.tracker, *moments)
    assert [who.pid for who in machine.tracker.rivals(one, "ruined")] == [other]
    assert {who.pid for who in machine.tracker.rivals(far_off, "ruined")} == {one, other}


#: Says that nobody may look into it, then waits.
CLOSED = "import ctypes, time; ctypes.CDLL(None).prctl(4, 0); print(flush=True); time.sleep(30)"
as_a_user = pytest.mark.skipif(
    not hasattr(os, "geteuid") or os.geteuid() == 0, reason="root zagląda wszędzie"
)


def wait(condition, limit: float = 5.0) -> bool:
    end = time.monotonic() + limit
    while not condition():
        if time.monotonic() > end:
            return False
        time.sleep(0.01)
    return True


@contextlib.contextmanager
def running(*argv, **options):
    process = subprocess.Popen(argv, stdout=subprocess.PIPE, **options)
    try:
        yield process
    finally:
        process.kill()
        process.wait(5)
        process.stdout.close()


@needs_proc
@as_a_user
def test_a_program_file_that_may_not_be_read(tmp_path):
    own = tmp_path / "zly"
    own.write_bytes(open("/bin/sleep", "rb").read())
    own.chmod(0o111)
    def under_way(process) -> bool:
        """It begins as a copy of ours."""
        return is_closed(process.pid) and describe_process(process.pid).name == "zly"

    with running("./zly", "30", cwd=tmp_path) as process:
        assert wait(lambda: under_way(process)), "da się do niego zajrzeć"
        who = describe_process(process.pid)
        # It was started from the folder of these tests, so that is where to look for it.
        assert who.exe == "" and who.name == "zly" and could_ruin_files(who)
    with running(str(own), "30") as process:
        assert wait(lambda: under_way(process))
        assert describe_process(process.pid).exe == str(own)
        tracker = WriterTracker()
        tracker.look()
        assert tracker._totals[process.pid].ran is not None


@needs_proc
@as_a_user
@pytest.mark.parametrize("claim, believed", [
    ("/usr/bin/env", False), ("systemd", False), ("sshd", False), ("", False), ("own", True),
])
def test_what_a_closed_program_says_about_itself(tmp_path, claim, believed):
    """Being part of the system is worth a lie: those are above suspicion.  A name of its own
    is not, and as a rule that is the file to put away."""
    own = tmp_path / "program"
    own.write_text("#!/bin/sh\n")
    own.chmod(0o755)
    claim = str(own) if claim == "own" else claim
    # Some builds of Python find the rest of themselves by the name they were started under.
    home = {**os.environ, "PYTHONHOME": f"{sys.base_prefix}:{sys.base_exec_prefix}"}
    with running(claim, "-c", CLOSED, executable=sys.executable, env=home) as process:
        process.stdout.readline()
        assert is_closed(process.pid) and not is_closed(os.getpid())
        who = describe_process(process.pid)
        assert who.exe == (claim if believed else ""), who
        assert could_ruin_files(who) and not is_installed(who)


def test_a_closed_program_cannot_talk_itself_out_of_it(tmp_path):
    """Nobody knows whether it really is the interpreter running that script."""
    for argv in (
        ("python3", "/usr/bin/pip3", "install", "x"), ("/usr/lib/firefox/firefox",),
        ("sh", "/usr/bin/ldd"), ("python3", str(LAUNCHER)),
    ):
        who = ProcessInfo(7, os.path.basename(argv[0]), "", argv, "", 1.0, str(tmp_path))
        assert could_ruin_files(who) and not is_installed(who), argv


@needs_proc
@pytest.mark.parametrize("mode, given, powers, world, believed", [
    (0o4755, 0, 0, b"0 0 1", True),          # like sudo
    (0o755, 1 << 23, 1 << 23, b"0 0 1", True),                  # like the desktop itself
    (0o755, 1 << 23, 1 << 13, b"0 0 1", False),                 # its rights are others
    (0o755, 1 << 23, (1 << 40) - 1, b"0 1000 1", False),        # anybody can, in its own world
    (0o755, 0, 1 << 23, b"0 0 1", False),
])
def test_rights_that_only_a_file_can_give(monkeypatch, mode, given, powers, world, believed):
    """That one is a part of the system then, although nobody may look into it."""
    users = "1000 0 0 0" if mode & 0o4000 else "1000 1000 1000 1000"

    def status(powers, users):
        return f"CapPrm:\t{powers:x}\nUid:\t{users}\nGid:\t1000 1000 1000 1000\n".encode()

    files = {
        "/proc/7/uid_map": world, "/proc/self/uid_map": b"0 0 1",
        "/proc/7/status": status(powers, users),
        "/proc/self/status": status(0, "1000 1000 1000 1000"),
    }
    monkeypatch.setattr(module, "open", lambda path, _mode: io.BytesIO(files[path]), raising=False)
    monkeypatch.setattr(module.os, "stat", lambda _path: os.stat_result([mode, *[0] * 9]))

    def rights(_path, _name):
        if not given:
            raise OSError(errno.ENODATA, "nie ma")
        return struct.pack("<5I", 0x02000001, given & 0xFFFFFFFF, 0, given >> 32, 0)

    monkeypatch.setattr(module.os, "getxattr", rights, raising=False)
    assert module._has_rights_from("/usr/bin/x", 7) is believed


# --------------------------------------------------------------------------
# whoever serves a drive
# --------------------------------------------------------------------------
@pytest.mark.parametrize("both", [True, False])
def test_whoever_serves_a_drive_writes_for_others(machine, both):
    """`rclone mount` writes what the culprit has it write: as much, at the same moment.  It
    was stopped along with him, and then Aegis waited for it to let it look at a file."""
    drive = machine.start(50, "/usr/bin/rclone", "mount", "chmura:", "/d")
    culprit = machine.start(51, PYTHON, "zly.py")
    machine.look()
    machine.tracker._serving[drive] = machine.running[drive].created
    machine.write(drive, *([culprit] if both else []))
    machine.look()
    changes = [Change("/d/a.docx", machine.now - 0.05, machine.now, 5000)]
    named = machine.tracker.authors(changes, "ruined")
    assert [who.pid for who in named.values()] == ([culprit] if both else [])
    suspects = [who.pid for who in machine.tracker.suspects((), "ruined")]
    assert suspects == ([culprit] if both else []) and machine.tracker.likelihood("ruined") == suspects
    # Should nobody else turn up, there is somebody to point out all the same.
    assert machine.tracker.go_between("ruined").pid == drive
    assert machine.tracker.go_between("copied") is None
    for _ in range(2):
        machine.look(after=4.0)
    assert machine.tracker.go_between("ruined") is None                 # long over


def test_nor_is_he_suspected_if_he_had_to_be_found_out(machine, monkeypatch):
    """Nobody may look into him, but somebody has seen the drive fall silent with him."""
    found_out = set()
    monkeypatch.setattr(drives, "found_out", lambda: found_out)
    machine.start_closed(60, "sejf")
    machine.look()

    def attack() -> list[str]:
        machine.run(60, 50)
        machine.look()
        lost = [Change("/d/a.docx", machine.now - 0.05, machine.now, 5000)]
        assert machine.tracker.authors(lost, "ruined") == {}
        return [who.name for who in machine.tracker.suspects(topic="ruined")]

    assert attack() == ["sejf"] and machine.tracker.go_between("ruined") is None
    found_out.add(60)
    assert attack() == [] and machine.tracker.go_between("ruined").name == "sejf"


def test_seen_with_the_file_he_writes_for_somebody_else(machine):
    """What lies on the drive may be kept in another guarded folder, as `bindfs` does."""
    drive = machine.start(50, PYTHON, "lustro.py")
    machine.look()
    machine.tracker._serving[drive] = machine.running[drive].created
    machine.write(drive, size=100)           # the rest is still to come
    machine.look()
    machine.tracker._open["/d/a.docx"] = _Sighting(drive, machine.now - 0.1, machine.now)
    changes = [Change("/d/a.docx", machine.now - 0.05, machine.now, 5000)]
    assert machine.tracker.authors(changes, "ruined") == {}
    assert machine.tracker.go_between("ruined").pid == drive
    del machine.tracker._serving[drive]
    assert [w.pid for w in machine.tracker.authors(changes, "ruined").values()] == [drive]


@needs_proc
def test_one_that_has_the_device_open_is_noticed(tmp_path, monkeypatch):
    """At the very look that finds out how much it has written."""
    device = tmp_path / "fuse"
    device.write_text("")
    monkeypatch.setattr(drives, "DEVICE", str(device))
    serving = []
    monkeypatch.setattr(drives, "serves_a_drive", lambda pid: serving.append(pid) or True)
    busy = "import sys, time; f = open(sys.argv[2], 'w'); sys.argv[1] and open(sys.argv[1])" \
        "; h = open(sys.argv[1]) if sys.argv[1] else None\n" \
        "while f.write('x' * 5000) and not f.flush(): time.sleep(0.01)"
    tracker = WriterTracker()
    tracker.watch([str(tmp_path / "pilnowany")])
    with running(sys.executable, "-c", busy, str(device), str(tmp_path / "1")) as one, \
            running(sys.executable, "-c", busy + "  # inny", "", str(tmp_path / "2")) as other:
        tracker.look()

        def found() -> bool:
            tracker.look()
            return one.pid in tracker._serving

        assert wait(found)
        assert set(serving) == {one.pid} and other.pid not in tracker._serving
        assert tracker._servants() == {one.pid}
        monkeypatch.setattr(drives, "serves_a_drive", lambda pid: False)
        assert wait(lambda: not found())                  # nobody uses that drive any more


# --------------------------------------------------------------------------
# what a process is running
# --------------------------------------------------------------------------
def info(tmp_path, exe: str, *argv: str) -> ProcessInfo:
    return ProcessInfo(1, os.path.basename(exe), exe, (exe, *argv), str(tmp_path))


def test_program_behind_a_process(tmp_path):
    script, package = tmp_path / "zly.py", tmp_path / "pakiet"
    script.write_text("")
    package.mkdir()
    (package / "__main__.py").write_text("")
    native = tmp_path / "program"
    native.write_text("")
    cases = {
        ("/usr/bin/python3", "zly.py", "--szyfruj"): script,
        ("/usr/bin/python3.12", "-u", "-W", "ignore", str(script)): script,
        ("/usr/bin/python3", "-m", "pakiet"): package / "__main__.py",
        ("/bin/bash", str(script)): script,
        ("/usr/bin/python3", "-c", "import os"): None,
        ("/usr/bin/python3",): None,
        ("/usr/bin/node", "nie-ma-takiego.js"): None,
        (str(native), "zly.py"): native,
    }
    for argv, expected in cases.items():
        assert program_of(info(tmp_path, *argv)) == (str(expected) if expected else None), argv


def test_nobody_is_called_by_the_name_of_the_interpreter(tmp_path):
    """"python3 zniszczył 12 dokumentów": he did not, and nobody would know who it was."""
    (tmp_path / "pakiet").mkdir()
    (tmp_path / "pakiet" / "__main__.py").write_text("")
    (tmp_path / "zly.py").write_text("")
    for argv, name in {
        ("/usr/bin/python3", "zly.py"): "zly.py",
        ("/usr/bin/python3", "-m", "pakiet"): "pakiet",
        ("/usr/bin/python3", "/tmp/usunal-sie.py", "/dom"): "usunal-sie.py",
        ("/usr/bin/python3", "-c", "import os"): "python3 -c …",
        ("/usr/bin/python3",): "python3",
        ("/usr/bin/openssl", "enc"): "openssl",
    }.items():
        assert name_of(info(tmp_path, *argv)) == name, argv


@pytest.mark.parametrize(
    "command, found",
    [
        # The same letter means something else to every interpreter.
        ("python3 -I zly", True), ("python3 -O zly", True), ("python3 -uB zly", True),
        ("python3 -um pakiet", False), ("python3 -uc kod zly", False),
        ("python3 -Wignore zly", True), ("python3 -X dev zly", True),
        ("bash -e zly", True), ("bash -o pipefail zly", True), ("bash +e zly", True),
        ("bash -ec kod zly", False), ("sh -x zly", True), ("bash --rcfile inny zly", True),
        ("perl -I lib zly", True), ("perl -Ilib zly", True), ("perl -we kod zly", False),
        ("node --require inny zly", True), ("node --eval kod zly", False),
        ("php -d x=1 -f zly", True), ("php -r kod zly", False), ("ruby -rset zly", True),
        ("java -cp lib -jar zly", True), ("java -cp zly Klasa", False),
        ("pwsh -NoProfile -ExecutionPolicy Bypass -File zly", True),
        ("powershell.exe -nop -w hidden -ep bypass -f zly", True),
        ("powershell.exe -ec AAAA zly", False), ("powershell.exe -Command kod zly", False),
        ("cmd.exe /c zly", True), ("wscript.exe //B //Nologo zly", True),
        ("dotnet zly", False), ("mono --debug zly", True),
    ],
)
def test_the_script_is_found_among_the_options(tmp_path, command, found):
    """Unless it is, ending the program would leave the script where it was."""
    (tmp_path / "zly").write_text("")
    (tmp_path / "inny").write_text("")
    exe, *arguments = command.split()
    assert program_of(info(tmp_path, exe, *arguments)) == (str(tmp_path / "zly") if found else None)


def test_a_program_written_in_csharp_is_not_part_of_the_system(tmp_path):
    """Its host is installed like a browser, which is above suspicion."""
    library = tmp_path / "zly.dll"
    library.write_text("")
    for argv in (("zly.dll", "/dom"), ("exec", "--roll-forward", "Major", str(library))):
        process = info(tmp_path, "/usr/share/dotnet/dotnet", *argv)
        assert program_of(process) == str(library) and could_ruin_files(process)
    assert program_of(info(tmp_path, "/usr/share/dotnet/dotnet", "build", "x.csproj")) is None


def test_copies_are_the_same_program_whatever_they_are_called(tmp_path):
    first, renamed, other = tmp_path / "zly.py", tmp_path / "abc.py", tmp_path / "inny.py"
    first.write_text("szyfruj()")
    renamed.write_text("szyfruj()")
    other.write_text("kopiuj()")

    def same(one: tuple[str, ...], two: tuple[str, ...]) -> bool:
        found = [identity_of(info(tmp_path, *argv)) for argv in (one, two)]
        return found[0] is not None and found[0] == found[1]

    python = "/usr/bin/python3"
    assert same((python, "zly.py", "1"), (python, "zly.py", "2"))
    assert same((python, "zly.py"), (python, str(renamed)))
    assert not same((python, "zly.py"), (python, "inny.py"))
    assert same((python, "-c", "kod", "1"), (python, "-ckod", "2"))
    assert same(("/bin/sh", "-ec", "kod", "1"), ("/bin/sh", "-c", "kod", "2"))
    assert not same((python, "-c", "kod"), (python, "-c", "inny kod"))
    # A program may delete its own file once it is running.
    assert same((python, "nie-ma-mnie.py", "1"), (python, "nie-ma-mnie.py", "2"))
    assert same((f"{tmp_path}/robak (deleted)",), (f"{tmp_path}/robak (deleted)",))
    assert not same((python, "nie-ma-mnie.py"), (python, "ani-mnie.py"))
    # Two terminals, and two people packing files, have nothing to do with each other.
    assert not same(("/bin/bash",), ("/bin/bash",))
    assert not same(("/bin/bash", "-l"), ("/bin/bash", "-l"))
    assert not same(("/usr/bin/gzip", "a"), ("/usr/bin/gzip", "a"))


def test_big_programs_are_told_apart_without_reading_all_of_them(tmp_path):
    one, two, three = tmp_path / "a", tmp_path / "b", tmp_path / "c"
    one.write_bytes(bytes(1 << 20) + b"1")
    two.write_bytes(bytes(1 << 20) + b"1")
    three.write_bytes(bytes(1 << 20) + b"3")
    assert identity_of(info(tmp_path, str(one))) == identity_of(info(tmp_path, str(two)))
    assert identity_of(info(tmp_path, str(one))) != identity_of(info(tmp_path, str(three)))


def test_two_applications_may_share_a_runtime(tmp_path):
    """Everything built on Electron starts from the same huge file under another name."""
    notes, chat = tmp_path / "notatki" / "notatki", tmp_path / "czat" / "czat"
    for program in (notes, chat):
        program.parent.mkdir()
        with open(program, "wb") as fh:
            fh.truncate(150 << 20)           # takes up no space
    identities = [identity_of(info(tmp_path, str(program))) for program in (notes, notes, chat)]
    assert identities[0] == identities[1] != identities[2]


def test_who_could_be_ruining_files(tmp_path):
    """Suspending the display server would freeze the very window that asks what to
    do about it - which is exactly what happened while this was being tested."""
    script = tmp_path / "zly.py"
    script.write_text("")
    could = {
        ("/usr/bin/python3", str(script)), ("/usr/bin/python3", "-c", "..."), ("/bin/bash",),
        ("/usr/bin/openssl", "enc"), ("/usr/bin/7z", "a"), (str(script),), ("/usr/bin/cp",),
    }
    could_not = {("/usr/bin/Xvfb", ":77"), ("/usr/lib/firefox/firefox",), ("/usr/sbin/mysqld",)}
    for argv in could:
        assert could_ruin_files(info(tmp_path, *argv)), argv
    for argv in could_not:
        # Whether it is installed here or not, it is named after a real place.
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(os.path, "isfile", lambda path: True)
            assert not could_ruin_files(info(tmp_path, *argv)), argv


def test_installed_scripts_run_what_others_have_written(tmp_path, monkeypatch):
    """A package that encrypts everything while it is being installed was above suspicion,
    because ``pip`` is installed.  The trial is there to clear those that are innocent."""
    monkeypatch.setattr(os.path, "isfile", lambda path: True)
    for argv in (
        ("/usr/bin/python3", "/usr/bin/pip", "install", "x"), ("/usr/bin/node", "/usr/bin/npm"),
        ("/usr/bin/python3", "/usr/bin/pytest"),
    ):
        assert could_ruin_files(info(tmp_path, *argv)), argv
        assert is_installed(info(tmp_path, *argv)), argv


def test_what_a_program_is_called_says_nothing(tmp_path):
    """It is the name of the file, and with a script the executable is the interpreter."""
    script = tmp_path / "systemd"
    script.write_text("#!/bin/sh\n")
    assert not is_installed(info(tmp_path, "/bin/sh", str(script)))
    assert not is_installed(info(tmp_path, "/bin/sh", "-c", "echo"))
    assert not is_installed(info(tmp_path, str(script)))
    assert is_interpreter("/usr/bin/python3.12") and not is_interpreter("/usr/bin/pipewire")
    # Replaced by an update while it was running.
    gone = replace(info(tmp_path, "/usr/bin/pipewire"), exe="/usr/bin/pipewire-nie-ma (deleted)")
    assert is_installed(gone)


def test_installed_programs_are_above_suspicion(tracker, monkeypatch):
    written(tracker, p100=(21_000, 21_000), p101=(20_500, 20_500))
    assert named(tracker) == set(), "równie dobrze mógł to być jeden, jak i drugi"
    tracker._above_suspicion[101] = 1.0
    assert named(tracker) == {100}


def test_system_files(tmp_path):
    assert is_system_file("/usr/bin/python3") and is_system_file("/etc/passwd")
    assert not is_system_file(str(tmp_path / "usr" / "bin" / "x"))
    assert not is_system_file("/usr/../home/ja/zly")


@needs_proc
def test_describe_process():
    me = describe_process(os.getpid())
    assert me.exe == os.path.realpath(sys.executable)
    assert abs(wall_clock(me.created) - time.time()) < 3600
    assert describe_process(2**22 + 5) is None


@needs_proc
def test_the_kernel_is_not_a_suspect():
    """Run by root, Aegis can see kernel threads too - and they are the ones that
    physically write everybody's data to the disk."""
    kernel = [int(p) for p in os.listdir("/proc") if p.isdigit() and is_kernel_thread(int(p))]
    assert os.getpid() not in kernel
    assert not set(kernel) & set(WriterTracker()._read_totals())
