"""Files are looked into by other processes, and nothing else is different."""

from __future__ import annotations

import contextlib
import gzip
import io
import json
import os
import signal
import sqlite3
import subprocess
import sys
import threading
import time
import zipfile
from pathlib import Path

import pytest

from aegis.config import Config
from aegis.core import helpers as module
from aegis.core.hashing import hash_bytes
from aegis.core.helpers import Helpers, is_helper
from aegis.core.scanner import CancellationToken, Scanner
from aegis.core.signatures import SignatureDB
from aegis.models import FileVerdict, Indicator, IndicatorKind, Severity
from conftest import EICAR, process_state


def known(value: str, name: str) -> Indicator:
    return Indicator(
        kind=IndicatorKind.SHA256, value=value, name=name, severity=Severity.CRITICAL, source="test"
    )


@pytest.fixture()
def db(config):
    database = SignatureDB(config.db_path)
    database.add_many([known(hash_bytes(EICAR).sha256, "EICAR.Test.File")])
    yield database
    database.close()


@pytest.fixture()
def scanner(db, config):
    """With one helper, and without a memory of its own."""
    config.use_scan_cache = False
    built = Scanner(db, config, helpers=Helpers(config, config.db_path))
    yield built
    built.helpers.close()


def one(scanner: Scanner) -> int:
    """The helper it has got, after its first file."""
    [helper] = scanner.helpers._idle                                 # noqa: SLF001
    return helper._process.pid                                       # noqa: SLF001


def packed(name: str, content: bytes) -> bytes:
    with io.BytesIO() as out:
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr(name, content)
        return out.getvalue()


def gone(pid: int, within: float = 5.0) -> bool:
    end = time.monotonic() + within
    while process_state(pid) not in ("", "Z"):
        if time.monotonic() > end:
            return False
        time.sleep(0.01)
    return True


def test_a_helper_says_the_same(scanner, db, config, tmp_path):
    folder = tmp_path / "pliki"
    folder.mkdir()
    contents = {
        "wirus.txt": EICAR, "notatka.txt": b"kup mleko", "pusty": b"",
        "paczka.zip": packed("w środku.txt", EICAR), "ciasny.gz": gzip.compress(b"x" * 5000),
        "uszkodzony.zip": packed("a", b"b" * 900)[:-30], "zażółć\ngęślą": b"nic",
        "szum.bin": os.urandom(300_000),
    }
    for name, content in contents.items():
        (folder / name).write_bytes(content)
    with open(os.fsencode(folder) + b"/nie-utf8-\xff.txt", "wb") as handle:
        handle.write(EICAR)
    alone = Scanner(db, config)

    def what(verdict: FileVerdict) -> dict:
        said = verdict.to_dict()
        for key in ("scanned_at", "duration_ms"):
            del said[key]
        for detection in said["detections"]:
            del detection["timestamp"]
        return said

    paths = [entry.path for entry in os.scandir(folder)] + [str(folder), str(folder / "nie-ma")]
    assert len(paths) == 11
    for path in paths:
        assert what(scanner.scan_file(path)) == what(alone.scan_file(path)), path
    assert sum(scanner.scan_file(path).is_threat for path in paths) == 3
    assert is_helper(one(scanner)) and not is_helper(os.getpid())


def test_what_was_in_it_still_counts_if_the_file_has_gone(scanner, tmp_path):
    """A program can write one, start it and delete it, all in a moment."""
    verdict = scanner.scan_file(tmp_path / "juz-nie-ma.exe", data=EICAR)
    assert verdict.threat_name == "EICAR.Test.File" and not verdict.error
    # But what is there now is what counts, if there is anything.
    (tmp_path / "jest.txt").write_bytes(b"nic takiego")
    assert not scanner.scan_file(tmp_path / "jest.txt", data=EICAR).is_threat


def test_settings_and_signatures_reach_it(scanner, db, config, tmp_path):
    file, nested = tmp_path / "plik.txt", tmp_path / "paczka.zip"
    file.write_bytes(b"cos nowego")
    nested.write_bytes(packed("plik.txt", EICAR))
    assert not scanner.scan_file(file).is_threat and scanner.scan_file(nested).is_threat
    helper = one(scanner)

    db.add_many([known(hash_bytes(b"cos nowego").sha256, "Nowy.Wirus")])
    config.scan_archives = False
    assert scanner.scan_file(file).threat_name == "Nowy.Wirus"
    assert not scanner.scan_file(nested).is_threat
    config.trusted_files.append(hash_bytes(b"cos nowego").sha256)
    verdict = scanner.scan_file(file)
    assert verdict.trusted and not verdict.is_threat
    assert one(scanner) == helper, "i to wciąż ten sam"


def test_one_that_dies_is_replaced(scanner, tmp_path):
    (tmp_path / "a.txt").write_bytes(EICAR)
    assert scanner.scan_file(tmp_path / "a.txt").is_threat
    first = one(scanner)
    os.kill(first, signal.SIGKILL)
    assert gone(first)
    assert scanner.scan_file(tmp_path / "a.txt").is_threat
    assert one(scanner) != first and not is_helper(first)


def test_a_file_that_kills_its_helper_is_not_called_clean(scanner, tmp_path, monkeypatch):
    """An archive can be made to take up all the memory there is."""
    (tmp_path / "bomba.bin").write_bytes(b"x")
    ask, dead = module._Helper.ask, []                               # noqa: SLF001

    def dies(helper, *question):
        dead.append(helper._process.pid)                             # noqa: SLF001
        helper.end()
        return ask(helper, *question)

    monkeypatch.setattr(module._Helper, "ask", dies)                 # noqa: SLF001
    verdict = scanner.scan_file(tmp_path / "bomba.bin")
    assert verdict.error and verdict.skipped and not verdict.was_checked
    assert len(set(dead)) == 2, "za drugim razem to już nie przypadek"
    monkeypatch.setattr(module._Helper, "ask", ask)                  # noqa: SLF001
    assert scanner.scan_file(tmp_path / "bomba.bin").was_checked


def slow_archive(path: Path) -> None:
    """Takes seconds to look through."""
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        text = "zwykły tekst, nic takiego " * 2000
        for number in range(1500):
            archive.writestr(f"{number}.txt", f"{number} {text}")


def test_cancelling_does_not_wait_for_a_big_archive(scanner, tmp_path):
    slow_archive(tmp_path / "wielkie.zip")
    token = CancellationToken()
    threading.Timer(0.6, token.cancel).start()
    started = time.monotonic()
    result = scanner.scan_paths([tmp_path / "wielkie.zip"], token=token)
    assert time.monotonic() - started < 1.6 and result.cancelled
    assert not any(verdict.was_checked and not verdict.incomplete for verdict in result.verdicts)


def test_closing_ends_everything_and_it_can_be_used_again(scanner, tmp_path):
    slow_archive(tmp_path / "wielkie.zip")
    (tmp_path / "a.txt").write_bytes(EICAR)
    said: list[FileVerdict] = []
    thread = threading.Thread(target=lambda: said.append(scanner.scan_file(tmp_path / "wielkie.zip")))
    thread.start()
    while not scanner.helpers._busy:                                 # noqa: SLF001
        time.sleep(0.01)
    [helper] = scanner.helpers._busy                                 # noqa: SLF001
    scanner.helpers.close()
    thread.join(5)
    assert said and said[0].incomplete, "nie wolno mówić, że jest czysty"
    assert gone(helper._process.pid) and not module._ours            # noqa: SLF001
    assert scanner.scan_file(tmp_path / "a.txt").incomplete
    scanner.helpers.open()
    assert scanner.scan_file(tmp_path / "a.txt").is_threat


def test_an_interrupted_look_is_not_remembered(scanner, config, tmp_path):
    """The next scan would take it for everything that can be said about the file."""
    config.use_scan_cache = True
    (tmp_path / "a.txt").write_bytes(EICAR)
    scanner.helpers.close()
    assert scanner.scan_file(tmp_path / "a.txt").incomplete
    scanner.helpers.open()
    verdict = scanner.scan_file(tmp_path / "a.txt")
    assert verdict.is_threat and not verdict.incomplete


def test_without_any_helper_the_scanner_does_it_itself(scanner, tmp_path, monkeypatch):
    (tmp_path / "a.txt").write_bytes(EICAR)
    monkeypatch.setattr(sys, "executable", str(tmp_path / "nie-ma-takiego"))
    assert scanner.scan_file(tmp_path / "a.txt").is_threat
    monkeypatch.undo()
    assert not scanner.helpers._idle, "nie próbuje przy każdym pliku od nowa"        # noqa: SLF001


def test_they_go_home_when_there_is_nothing_to_do(scanner, tmp_path, monkeypatch):
    monkeypatch.setattr(module, "IDLE_SEC", 0.2)
    (tmp_path / "a.txt").write_bytes(b"x")
    scanner.scan_file(tmp_path / "a.txt")
    helper = one(scanner)
    assert gone(helper) and not is_helper(helper)
    assert scanner.scan_file(tmp_path / "a.txt").was_checked


def test_for_a_file_or_two_nobody_is_sent_for(db, config, tmp_path):
    (tmp_path / "a.txt").write_bytes(EICAR)
    config.use_scan_cache = False
    scanner = Scanner(db, config, helpers=Helpers(config, config.db_path, after=0.3))
    assert scanner.scan_file(tmp_path / "a.txt").is_threat
    assert not scanner.helpers._idle                                 # noqa: SLF001
    end = time.monotonic() + 5
    while not scanner.helpers._idle and time.monotonic() < end:      # noqa: SLF001
        assert scanner.scan_file(tmp_path / "a.txt").is_threat
    assert one(scanner)
    scanner.helpers.close()


def test_nothing_from_the_current_folder_is_run(scanner, tmp_path, monkeypatch):
    """Whoever scans a folder is quite likely to be in it."""
    planted = tmp_path / "tu"
    planted.mkdir()
    for name in ("json", "aegis", "zipfile", "re"):
        (planted / f"{name}.py").write_text(f"open({str(tmp_path / 'uruchomiony')!r}, 'w')")
    monkeypatch.chdir(planted)
    monkeypatch.setenv("PYTHONPATH", str(planted))
    (tmp_path / "a.txt").write_bytes(EICAR)
    assert scanner.scan_file(tmp_path / "a.txt").is_threat and one(scanner)
    assert not (tmp_path / "uruchomiony").exists()


def test_a_damaged_database_is_not_for_a_helper_to_replace(config, tmp_path):
    config.db_path.write_bytes(b"to nie jest baza" * 500)
    helpers = Helpers(config, config.db_path)
    (tmp_path / "a.txt").write_bytes(b"x")
    assert helpers.look_into(str(tmp_path / "a.txt")) is None
    assert config.db_path.read_bytes().startswith(b"to nie jest baza")
    assert not list(config.db_path.parent.glob("*uszkodzona*"))
    helpers.close()


def test_nor_does_a_helper_take_over_what_is_left_in_one(config, tmp_path):
    """Whoever has put it aside is at it.  Four of them doing the same would take all day."""
    aside = config.db_path.with_name("signatures.uszkodzona.db")
    with SignatureDB(aside) as former, SignatureDB(config.db_path) as db:
        former.add(Indicator(IndicatorKind.SHA256, "a" * 64, source="import"))
        db._note("rescue", "1")                                      # noqa: SLF001
    helpers = Helpers(config, config.db_path)
    (tmp_path / "a.txt").write_bytes(b"x")
    assert helpers.look_into(str(tmp_path / "a.txt")).was_checked
    helpers.close()
    with contextlib.closing(sqlite3.connect(config.db_path)) as conn:
        assert conn.execute("SELECT COUNT(*) FROM indicators").fetchone() == (0,)
    with SignatureDB(config.db_path) as db:
        assert len(db) == 1


@pytest.mark.skipif(os.name == "nt", reason="needs SIGKILL")
def test_they_do_not_outlive_whoever_has_started_them(config, tmp_path):
    """Killed, it has no time to say good-bye."""
    SignatureDB(config.db_path).close()
    (tmp_path / "a.txt").write_bytes(b"x")
    code = (
        "import sys, time; sys.path.insert(0, sys.argv[1])\n"
        "from aegis.config import Config; from aegis.core.helpers import Helpers, _ours\n"
        "from pathlib import Path\n"
        "config = Config(data_dir=Path(sys.argv[2]))\n"
        "assert Helpers(config, config.db_path).look_into(sys.argv[3]).was_checked\n"
        "print(*_ours, flush=True); time.sleep(60)\n"
    )
    boss = subprocess.Popen(
        [sys.executable, "-c", code, str(Path(module.__file__).parents[2]), str(config.data_dir),
         str(tmp_path / "a.txt")],
        stdout=subprocess.PIPE,
    )
    helper = int(boss.stdout.readline())
    assert process_state(helper) not in ("", "Z")
    boss.kill()
    boss.wait(5)
    boss.stdout.close()
    assert gone(helper)


def test_there_is_hardly_anything_to_say_about_a_clean_file(scanner, tmp_path, monkeypatch):
    """To another Aegis this is somebody writing just when documents change.  Whoever writes
    as much as they contain would be the prime suspect."""
    said: list[int] = []
    ask = module._Helper.ask                                         # noqa: SLF001

    def listen(helper, *question):
        answer = ask(helper, *question)
        said.append(len(json.dumps(answer)))
        return answer

    monkeypatch.setattr(module._Helper, "ask", listen)               # noqa: SLF001
    (tmp_path / "umowa.txt").write_text("Umowa najmu lokalu. " * 40, encoding="utf-8")
    content = (tmp_path / "umowa.txt").read_bytes()
    assert scanner.scan_file(tmp_path / "umowa.txt", data=content).was_checked
    assert len(said) == 1 and said[0] < 250


def test_their_paths_may_be_strange(scanner, tmp_path):
    for name in ("a b", "ż\u202eółw", "x" * 200, "'\"\\$(ls)", "tab\ti\nwiersz"):
        (tmp_path / name).write_bytes(EICAR)
        assert scanner.scan_file(tmp_path / name).is_threat, name


def test_several_at_once(db, config, tmp_path):
    for number in range(60):
        (tmp_path / f"{number}.txt").write_bytes(EICAR if number % 10 == 0 else b"%d" % number)
    config.scan_threads = 4
    scanner = Scanner(db, config, helpers=Helpers(config, config.db_path, 4))
    result = scanner.scan_paths([tmp_path])
    names = {Path(v.path).name for v in result.verdicts if v.is_threat}
    assert names == {f"{number}.txt" for number in range(0, 60, 10)}
    assert 1 <= len(scanner.helpers._idle) <= 4                      # noqa: SLF001
    scanner.helpers.close()


def test_the_configuration_survives_the_journey(config):
    config.trusted_files.append("a" * 64)
    config.excluded_paths.append("/tmp/\udcff")
    there = Config.from_dict(json.loads(json.dumps(config.to_dict())))
    assert there.to_dict() == config.to_dict()
