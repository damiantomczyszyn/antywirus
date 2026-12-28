"""Who is still writing to a document, and how long is that worth waiting for?

With real files and processes, but a clock of our own.
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
from types import SimpleNamespace

import pytest

from aegis.realtime import unfinished as module
from aegis.realtime.unfinished import MOST_AT_ONCE, PATIENCE_SEC, Unfinished

pytestmark = pytest.mark.skipif(
    not os.path.isdir("/proc/self/fdinfo"), reason="nie wiadomo, kto ma otwarty plik"
)

HOLDS_IT_OPEN = "import sys; handle = open(sys.argv[1], 'r+b'); print('mam', flush=True); input()"


@pytest.fixture
def clock(monkeypatch):
    """Passes only when we say so."""
    now = SimpleNamespace(value=1000.0)
    monkeypatch.setattr(module, "time", SimpleNamespace(monotonic=lambda: now.value))
    return now


@pytest.fixture
def path(tmp_path):
    path = tmp_path / "umowa.docx"
    path.write_bytes(b"PK\x03\x04")
    return path


@pytest.fixture
def writer(path):
    """Another program, which has it open for writing."""
    process = subprocess.Popen(
        [sys.executable, "-c", HOLDS_IT_OPEN, str(path)],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
    )
    assert process.stdout.readline() == "mam\n"
    yield process
    process.kill()
    process.communicate()


def state(pid: int) -> str:
    with open(f"/proc/{pid}/stat", encoding="utf-8") as handle:
        return handle.read().rpartition(")")[2].split()[0]


def test_only_who_writes_can_complete_it(path):
    files = Unfinished()
    assert not files.may_be_completed(str(path), 1), "nikt go nie ma otwartego"
    with open(path, "rb"):
        assert not Unfinished().may_be_completed(str(path), 1), "to tylko czytanie"
    for mode in ("ab", "r+b", "wb"):
        with open(path, mode):
            assert Unfinished().may_be_completed(str(path), 1), mode


def test_another_file_put_in_its_place_is_not_the_one_being_written(path):
    with open(path, "r+b"):
        path.unlink()
        path.write_bytes(b"PK\x03\x04")
        assert not Unfinished().may_be_completed(str(path), 1)


def test_the_folder_may_go_by_another_name(path, tmp_path):
    (tmp_path / "skrot").symlink_to(tmp_path)
    with open(path, "r+b"):
        assert Unfinished().may_be_completed(str(tmp_path / "skrot" / path.name), 1)


def test_another_program(path, writer):
    files = Unfinished()
    assert files.may_be_completed(str(path), 1)
    writer.communicate("koniec\n")
    assert not files.may_be_completed(str(path), 1)


def test_nobody_waits_forever(path, clock):
    files = Unfinished()
    with open(path, "r+b"):
        assert files.may_be_completed(str(path), 1)
        clock.value += PATIENCE_SEC - 1
        assert files.may_be_completed(str(path), 1)
        assert files.may_be_completed(str(path), 2), "przybyło treści, więc od nowa"
        clock.value += PATIENCE_SEC - 1
        assert files.may_be_completed(str(path), 2)
        clock.value += 2
        assert not files.may_be_completed(str(path), 2)


def test_whoever_has_been_stopped_cannot_go_on(path, writer, clock):
    files = Unfinished()
    assert files.may_be_completed(str(path), 1)
    os.kill(writer.pid, signal.SIGSTOP)
    deadline = time.monotonic() + 5
    while state(writer.pid) != "T":
        assert time.monotonic() < deadline
    assert files.put_off(str(path), "rzecz")
    for _ in range(5):
        clock.value += PATIENCE_SEC
        assert files.due(()) == [], "stoi, więc to nie jego wina"
    os.kill(writer.pid, signal.SIGCONT)
    while state(writer.pid) == "T":
        assert time.monotonic() < deadline
    clock.value += PATIENCE_SEC - 1
    assert files.due(()) == [], "ma tyle samo czasu, co przedtem"
    clock.value += 2
    assert files.due(()) == ["rzecz"]
    assert not files.may_be_completed(str(path), 1)


def test_what_was_put_off_comes_up_again(path, clock):
    files = Unfinished()
    assert not files.put_off(str(path), "nic z tego"), "nikt go nie zapisuje"
    with open(path, "r+b"):
        assert files.may_be_completed(str(path), 1)
        assert files.put_off(str(path), "rzecz")
        clock.value += 2
        assert files.due(()) == []
        assert files.due({str(path)}) == ["rzecz"], "coś się z nim stało"
        assert files.due({str(path)}) == [], "tylko raz"
        assert files.may_be_completed(str(path), 2) and files.put_off(str(path), "rzecz")
        clock.value += 2
        assert files.due(()) == []
    clock.value += 0.1
    assert files.due(()) == [], "nie ma powodu sprawdzać bez przerwy"
    clock.value += 1
    assert files.due(()) == ["rzecz"], "został zamknięty"


def test_nobody_writes_to_that_many_at_once(tmp_path):
    files, handles = Unfinished(), []
    try:
        for number in range(MOST_AT_ONCE + 3):
            handles.append(open(tmp_path / f"{number}.docx", "wb"))
        answers = [files.may_be_completed(handle.name, 1) for handle in handles]
    finally:
        for handle in handles:
            handle.close()
    assert answers == [True] * MOST_AT_ONCE + [False] * 3


def test_the_completed_ones_are_forgotten(tmp_path, clock):
    """Even if somebody keeps them open: what matters is how many are being written."""
    files, handles = Unfinished(), []
    try:
        for number in range(MOST_AT_ONCE + 3):
            handles.append(open(tmp_path / f"{number}.docx", "wb"))
            assert files.may_be_completed(handles[-1].name, 1)
            clock.value += 2                         # and then it was complete
            assert files.due(()) == []
    finally:
        for handle in handles:
            handle.close()


def test_where_nobody_says_who_has_a_file_open(path, monkeypatch):
    def refuse(name):
        raise FileNotFoundError(name)

    monkeypatch.setattr(module.os, "listdir", refuse)
    with open(path, "r+b"):
        assert not Unfinished().may_be_completed(str(path), 1)
