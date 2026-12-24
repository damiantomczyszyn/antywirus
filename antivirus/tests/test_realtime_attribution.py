"""Finding out who changed a file."""

from __future__ import annotations

import os
import subprocess
import sys
import time

import pytest

from aegis.realtime import attribution as module
from aegis.realtime.attribution import (
    Change,
    ProcessInfo,
    WriterTracker,
    _Look,
    _Sighting,
    _Total,
    describe_process,
    is_kernel_thread,
)
from aegis.realtime.programs import is_system_file, program_of

needs_proc = pytest.mark.skipif(not os.path.exists("/proc/self/io"), reason="wymaga /proc/<pid>/io")


# --------------------------------------------------------------------------
# arithmetic of the counters
# --------------------------------------------------------------------------
def test_growth_is_measured_from_the_previous_look():
    growth = WriterTracker._growth({7: _Total(1.0, 1, 100, 50)}, {7: _Total(1.0, 1, 160, 90)}, 10.0)
    assert growth == {7: (60, 40)}


def test_a_program_that_just_appeared_counts_in_full():
    current = {7: _Total(10.5, 1, 500, 400), 8: _Total(2.0, 1, 900, 900)}
    # 8 is old and merely seen for the first time: its past is not news.
    assert WriterTracker._growth({}, current, 10.0) == {7: (500, 400)}


def test_a_recycled_number_is_a_different_program():
    before, now = {7: _Total(1.0, 1, 900, 900)}, {7: _Total(10.2, 1, 30, 30)}
    assert WriterTracker._growth(before, now, 10.0) == {7: (30, 30)}


def test_a_finished_program_answers_for_itself():
    """The kernel moves its writes to the parent - often an innocent terminal."""
    before = {5: _Total(1.0, 1, 10, 0), 7: _Total(9.0, 5, 8000, 8000)}
    now = {5: _Total(1.0, 1, 9010, 9000)}
    assert WriterTracker._growth(before, now, 10.0) == {7: (9000, 9000)}


def test_a_script_answers_for_its_short_lived_helpers():
    """Helpers too quick to be seen: only their sum on the script's account shows."""
    before, now = {5: _Total(1.0, 1, 0, 0)}, {5: _Total(1.0, 1, 40_000, 40_000)}
    assert WriterTracker._growth(before, now, 10.0) == {5: (40_000, 40_000)}


# --------------------------------------------------------------------------
# choosing the author
# --------------------------------------------------------------------------
@pytest.fixture()
def tracker(monkeypatch):
    """A tracker with made-up processes and nothing to observe."""
    built = WriterTracker(backend="procfs")
    built._people = {pid: ProcessInfo(pid, f"p{pid}", created=1.0) for pid in range(100, 110)}
    built._totals = {pid: _Total(1.0, 1, 0) for pid in range(100, 110)}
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
    return {author.process.pid for author in tracker.authors(changes).values()}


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
    assert found.pop("/d/film.part").process.pid == 101
    assert {author.process.pid for author in found.values()} == {100}
    assert not any(author.seen for author in found.values()), "to tylko wniosek z liczb"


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
    assert {found[path].process.pid for path in torrent} == {101}
    assert {found[change.path].process.pid for change in CHANGES} == {100}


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
        changes = [Change(str(p), first, time.time(), 4000) for p in tmp_path.glob("*.txt")]
        assert {a.process.pid for a in tracker.authors(changes).values()} == {writer.pid}
    finally:
        writer.kill()
        writer.wait(5)
        tracker.stop()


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


def test_system_files(tmp_path):
    assert is_system_file("/usr/bin/python3") and is_system_file("/etc/passwd")
    assert not is_system_file(str(tmp_path / "usr" / "bin" / "x"))
    assert not is_system_file("/usr/../home/ja/zly")


@needs_proc
def test_describe_process():
    me = describe_process(os.getpid())
    assert me.exe == os.path.realpath(sys.executable) and abs(me.created - time.time()) < 3600
    assert describe_process(2**22 + 5) is None


@needs_proc
def test_the_kernel_is_not_a_suspect():
    """Run by root, Aegis can see kernel threads too - and they are the ones that
    physically write everybody's data to the disk."""
    kernel = [int(p) for p in os.listdir("/proc") if p.isdigit() and is_kernel_thread(int(p))]
    assert os.getpid() not in kernel
    assert not set(kernel) & set(WriterTracker()._read_totals())
