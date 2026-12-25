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
from aegis.realtime.programs import could_ruin_files, is_system_file, program_of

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
    ],
)
def test_the_script_is_found_among_the_options(tmp_path, command, found):
    """Unless it is, ending the program would leave the script where it was."""
    (tmp_path / "zly").write_text("")
    (tmp_path / "inny").write_text("")
    exe, *arguments = command.split()
    assert program_of(info(tmp_path, exe, *arguments)) == (str(tmp_path / "zly") if found else None)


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
    assert me.exe == os.path.realpath(sys.executable) and abs(me.created - time.time()) < 3600
    assert describe_process(2**22 + 5) is None


@needs_proc
def test_the_kernel_is_not_a_suspect():
    """Run by root, Aegis can see kernel threads too - and they are the ones that
    physically write everybody's data to the disk."""
    kernel = [int(p) for p in os.listdir("/proc") if p.isdigit() and is_kernel_thread(int(p))]
    assert os.getpid() not in kernel
    assert not set(kernel) & set(WriterTracker()._read_totals())
