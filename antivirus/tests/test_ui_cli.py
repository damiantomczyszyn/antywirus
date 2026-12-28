"""Tests for the command line interface (``python3 -m aegis``).

``main([...])`` is called directly so exit codes and output can be asserted
without spawning a process.  Every invocation passes ``--data-dir`` into
``tmp_path``, so no test can reach the real ``~/.aegis``; no test reaches the
network either (the intel updater is monkeypatched).
"""

from __future__ import annotations

import errno
import hashlib
import importlib.util
import io
import json
import os
import random
import re
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from aegis import cli
from aegis.config import Config
from aegis.core.signatures import SignatureDB
from aegis.events import EventBus, EventType
from aegis.gui import controller as controller_mod
from aegis.gui.controller import AegisController
from aegis.models import FeedResult, Indicator, IndicatorKind
from aegis.realtime.attribution import boot_id, describe_process
from aegis.realtime.trial import Trial
from conftest import EICAR
from test_core_signatures import database, spoil_an_index_page, spoil_pages

ROOT = Path(__file__).resolve().parents[1]


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------
@pytest.fixture()
def run_cli(tmp_path, capsys):
    """Invoke ``cli.main`` and return ``(exit_code, stdout, stderr)``."""
    data_dir = tmp_path / "aegis-cli"

    def run(*args: str):
        code = cli.main(["--data-dir", str(data_dir), *args])
        captured = capsys.readouterr()
        return code, captured.out, captured.err

    run.data_dir = data_dir  # type: ignore[attr-defined]
    run.tmp = tmp_path  # type: ignore[attr-defined]
    return run


@pytest.fixture()
def clean_dir(tmp_path) -> Path:
    target = tmp_path / "czyste"
    target.mkdir()
    (target / "notatka.txt") .write_bytes(b"nic podejrzanego\n")
    return target


@pytest.fixture()
def eicar_dir(tmp_path, eicar_bytes) -> Path:
    target = tmp_path / "zarazone"
    target.mkdir()
    (target / "eicar.com").write_bytes(eicar_bytes)
    (target / "notatka.txt").write_bytes(b"nic podejrzanego\n")
    return target


def _scanner_available() -> bool:
    try:
        from aegis.core import scanner  # noqa: F401
    except Exception:  # noqa: BLE001
        return False
    return True


requires_scanner = pytest.mark.skipif(
    not _scanner_available(), reason="aegis.core.scanner jest niedostępny"
)


# --------------------------------------------------------------------------
# Plumbing
# --------------------------------------------------------------------------
def test_exit_codes_are_the_documented_ones():
    assert (cli.EXIT_CLEAN, cli.EXIT_THREATS, cli.EXIT_ERROR) == (0, 1, 2)


#: What Python and the system would say in the middle of a Polish sentence.
ENGLISH = re.compile(
    r"usage|error:|\bargument \S+:|positional|options:|show this|invalid|unrecognized|required"
    r"|expected|choose from|not allowed|ambiguous|ignored|denied|no such|not a dir|is a dir|errno",
    re.IGNORECASE,
)


@pytest.mark.parametrize(
    "command, reason",
    [
        ("scna", "nie ma czegoś takiego jak „scna”; do wyboru: scan, realtime, update"),
        ("db usun", "nie ma czegoś takiego jak „usun”; do wyboru: stats, export, import, remove"),
        ("scan /tmp --costam", "nieznane argumenty: --costam"),
        ("scan /tmp --qu", "--qu pasuje do kilku opcji: --quick, --quarantine"),
        ("scan --json=tak /tmp", "--json: nie przyjmuje wartości"),
        ("scan --no-recursive --recursive /tmp", "--recursive: nie łączy się z --no-recursive"),
        ("quarantine restore", "brakuje: ID"),
        ("realtime --duration dlugo", "--duration: „dlugo” nie jest liczbą"),
        ("suspended end abc", "PID: „abc” nie jest liczbą całkowitą"),
        ("realtime --paths", "--paths: brakuje wartości"),
        ("update --feed", "--feed: brakuje wartości"),
        ("--data-dir", "--data-dir: brakuje wartości"),
    ],
)
def test_a_mistake_in_the_command_is_explained_in_polish(capsys, command, reason):
    with pytest.raises(SystemExit) as ended:
        cli.main(command.split())
    out, err = capsys.readouterr()
    assert (ended.value.code, out) == (cli.EXIT_ERROR, "")
    assert err.startswith("użycie: ") and reason in " ".join(err.split())
    assert not ENGLISH.search(err), err


@pytest.mark.parametrize(
    "command",
    ["", "scan", "realtime", "update", "db", "db import", "quarantine", "quarantine restore",
     "suspended", "suspended end", "status", "gui"],
)
def test_the_help_is_all_in_polish(capsys, command):
    with pytest.raises(SystemExit) as ended:
        cli.main([*command.split(), "--help"])
    said = capsys.readouterr().out
    assert ended.value.code == 0 and "pokaż tę pomoc" in said
    assert not ENGLISH.search(said), said


@pytest.mark.parametrize(
    "command, reason",
    [
        ("scan {}/nie-ma", "Nie można odczytać metadanych: nie ma takiego pliku ani katalogu"),
        ("scan {}/plik.txt/nie-ma", "na tej ścieżce jest plik zamiast katalogu"),
    ],
)
def test_a_refusal_of_the_system_is_explained_in_polish(run_cli, tmp_path, command, reason):
    (tmp_path / "plik.txt").write_text("nic")
    code, out, err = run_cli(*command.format(tmp_path).split())
    assert code == cli.EXIT_ERROR and reason in out + err
    assert not ENGLISH.search(out + err), out + err


def test_what_is_missing_is_named_in_polish(tmp_path, capsys):
    (tmp_path / "plik.txt").write_text("nic")
    cli.main(["--data-dir", str(tmp_path / "plik.txt"), "scan", str(tmp_path)])
    said = capsys.readouterr().err
    assert "niedostępne moduły: baza sygnatur, skaner plików" in said
    assert f": {tmp_path / 'plik.txt'})" in said, "o czym mowa"
    assert not ENGLISH.search(said) and "Error" not in said, said


def test_version_flag(capsys):
    with pytest.raises(SystemExit) as excinfo:
        cli.main(["--version"])
    assert excinfo.value.code == 0
    assert "Aegis AV" in capsys.readouterr().out


def test_no_command_prints_help_and_fails(run_cli):
    code, out, _err = run_cli()
    assert code == cli.EXIT_ERROR
    assert "POLECENIE" in out
    assert "scan" in out and "quarantine" in out and "gui" in out


def test_help_lists_every_command(capsys):
    with pytest.raises(SystemExit):
        cli.main(["--help"])
    out = capsys.readouterr().out
    for command in ("scan", "realtime", "update", "db", "quarantine", "status", "gui"):
        assert command in out


def test_parser_builds_without_a_controller():
    parser = cli.build_parser()
    args = parser.parse_args(["scan", "/tmp", "--quick", "--json", "--quarantine"])
    assert args.command == "scan"
    assert args.recursive is True
    assert args.quick is True and args.json is True and args.quarantine is True
    args = parser.parse_args(["scan", "/tmp", "--no-recursive"])
    assert args.recursive is False


def test_data_dir_is_respected_and_home_is_untouched(run_cli):
    code, _out, _err = run_cli("status")
    assert code in (cli.EXIT_CLEAN, cli.EXIT_THREATS)
    assert run_cli.data_dir.is_dir()
    assert (run_cli.data_dir / "quarantine").is_dir()


def test_data_dir_picks_up_a_saved_config(run_cli, tmp_path):
    watched = tmp_path / "pilnowane"
    watched.mkdir()
    config = Config(data_dir=run_cli.data_dir)
    config.realtime_paths = [str(watched)]
    config.scan_threads = 3
    config.save()
    code, out, _err = run_cli("status")
    assert code in (cli.EXIT_CLEAN, cli.EXIT_THREATS)
    assert str(run_cli.data_dir) in out


@requires_scanner
@pytest.mark.parametrize(
    "content",
    ["[]", "null", '{"trusted_files": null}', '{"max_file_size": null}', '{"excluded_names": null}'],
)
def test_a_damaged_settings_file_does_not_stop_a_scan(run_cli, eicar_dir, content):
    run_cli.data_dir.mkdir()
    (run_cli.data_dir / "config.json").write_text(content)
    code, out, _err = run_cli("scan", str(eicar_dir))
    assert code == cli.EXIT_THREATS and "eicar.com" in out


@pytest.fixture()
def homeless(monkeypatch):
    """A user the system knows nothing about, as in ``docker run --user 4321``."""
    pwd = pytest.importorskip("pwd")
    for name in ("HOME", "XDG_DATA_HOME", "AEGIS_DATA_DIR"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(pwd, "getpwuid", lambda uid: (_ for _ in ()).throw(KeyError(uid)))


@requires_scanner
def test_no_home_directory_is_needed(run_cli, eicar_dir, homeless):
    for _ in range(2):                                    # without a settings file, and with one
        assert run_cli("scan", str(eicar_dir))[0] == cli.EXIT_THREATS
        assert run_cli("status")[0] == cli.EXIT_CLEAN
        Config(data_dir=run_cli.data_dir).save()
    code, _out, err = run_cli("scan", "--quick")
    assert code == cli.EXIT_ERROR and "ścieżkę" in err


def test_without_a_home_directory_the_user_is_told_what_to_do(capsys, homeless):
    assert cli.main(["status"]) == cli.EXIT_ERROR
    err = capsys.readouterr().err
    assert "--data-dir" in err and "AEGIS_DATA_DIR" in err


# --------------------------------------------------------------------------
# status
# --------------------------------------------------------------------------
def test_status_human_output_is_polish(run_cli):
    code, out, _err = run_cli("status")
    assert code in (cli.EXIT_CLEAN, cli.EXIT_THREATS)
    assert "Stan ochrony" in out
    assert "wersja bazy" in out
    assert "ochrona w czasie rzeczywistym" in out
    assert "katalog danych" in out


def test_status_json_output(run_cli):
    code, out, _err = run_cli("status", "--json")
    assert code in (cli.EXIT_CLEAN, cli.EXIT_THREATS)
    data = json.loads(out)
    assert data["status"] in ("protected", "warning", "threat")
    assert "counts" in data and "realtime" in data and "db_version" in data


@pytest.mark.skipif(not Path("/proc/self/stat").exists(), reason="wymaga /proc")
def test_status_knows_what_running_protection_has_found(run_cli, tmp_path, eicar_bytes):
    """It said 0 files, 0 threats and 0 alerts, whatever had been found: those were its own."""
    watched = tmp_path / "pilnowane"
    watched.mkdir()
    code, out, _err = run_cli("status")
    assert not any(word in out for word in ("przeskanowane", "wykryte", "alerty"))
    protection = subprocess.Popen(
        [sys.executable, "-m", "aegis", "--data-dir", str(run_cli.data_dir), "realtime",
         "--paths", str(watched), "--duration", "60"],
        cwd=ROOT, stdout=subprocess.PIPE, encoding="utf-8",
    )
    try:
        assert any("Ctrl+C" in line for line in protection.stdout)
        (watched / "wirus.com").write_bytes(eicar_bytes)
        (watched / "notatka.txt").write_text("nic")
        end = time.monotonic() + 10
        while True:
            guards = json.loads(run_cli("status", "--json")[1])["realtime"]["guards"]
            if [(guard["scanned"], guard["threats"]) for guard in guards] == [(2, 1)]:
                break
            assert time.monotonic() < end, guards
            time.sleep(0.1)
        rows = run_cli("status")[1].splitlines()
        for label, number in ("przeskanowane pliki", "2"), ("wykryte zagrożenia", "1"):
            [row] = [row for row in rows if f"{label} (proces {protection.pid})" in row]
            assert row.split()[-1] == number
    finally:
        protection.kill()
        protection.wait(5)
        protection.stdout.close()


@pytest.fixture()
def left_alone(tmp_path, eicar_bytes):
    """A file with a virus in it, and what has been found out about it."""
    virus = tmp_path / "wirus.com"
    virus.write_bytes(eicar_bytes)
    controller = AegisController(Config(data_dir=tmp_path / "gdzie-indziej"))
    try:
        return controller.scanner.scan_file(str(virus))
    finally:
        controller.shutdown()


@pytest.mark.skipif(not Path("/proc/self/stat").exists(), reason="wymaga /proc")
def test_status_names_the_files_nobody_has_dealt_with(run_cli, left_alone):
    """It counted them - "wykryte zagrożenia: 1" - and said that all was well."""
    run_cli("status")
    parent = describe_process(os.getppid())
    mark = run_cli.data_dir / f"realtime-{parent.pid}.json"
    mark.write_text(json.dumps({
        "pid": parent.pid, "created": parent.created, "boot": boot_id(), "threats": 1,
        "unhandled": [{"found_at": time.time(), "verdict": left_alone.to_dict()}],
    }))
    code, out, _err = run_cli("status")
    assert code == cli.EXIT_THREATS and "Nieobsłużone zagrożenia (1): wirus.com." in out
    [row] = [row for row in out.splitlines() if left_alone.path in row]
    assert left_alone.threat_name in row and "krytyczny" in row
    # What it says is to be done about it does work.
    [hint] = [row.split(cli.PROG)[1] for row in out.splitlines() if "--quarantine" in row]
    code, out, _err = run_cli(*hint.replace("PLIK", left_alone.path).split())
    assert "ok" in out and not os.path.exists(left_alone.path)
    code, out, _err = run_cli("status")
    assert code == cli.EXIT_CLEAN and "wirus.com" not in out


def test_protection_ends_with_the_files_it_has_left_alone(run_cli, monkeypatch, left_alone):
    """After some days the line in which they were reported is far away, if it is there."""
    def look(controller: AegisController) -> None:
        for event, more in (EventType.THREAT_FOUND, {"verdict": left_alone}), (
            EventType.ACTION_TAKEN, {"kind": "report", "target": left_alone.path, "ok": True},
        ):
            controller.bus.publish(event, "", **more)
        raise KeyboardInterrupt

    monkeypatch.setattr(AegisController, "keep_mark", look)
    folder = str(run_cli.tmp)
    code, out, _err = run_cli("realtime", "--paths", folder)
    assert code == cli.EXIT_THREATS
    summary = out.split("Zatrzymywanie ochrony...")[1]
    assert "Pliki czekające na decyzję: 1" in summary and left_alone.path in summary
    said = json.loads(run_cli("realtime", "--paths", folder, "--json")[1])
    assert [row["path"] for row in said["unhandled"]] == [left_alone.path]


def test_the_user_hears_about_settings_that_cannot_be_read(run_cli, tmp_path):
    """The defaults applied without a word: no trusted files, no exclusions, and other
    folders than the ones that were to be guarded."""
    run_cli.data_dir.mkdir()
    settings = run_cli.data_dir / "config.json"
    settings.write_text('{"trusted_files": ["abc"],}')
    code, out, err = run_cli("status")
    assert code == cli.EXIT_CLEAN
    assert f"Nie da się odczytać ustawień z pliku {settings}" in err and str(settings) in out
    assert settings.read_text() == '{"trusted_files": ["abc"],}', "da się to jeszcze poprawić"
    config = Config.load(settings)
    config.save()
    assert config.notice == "" and "ustawień" not in run_cli("status")[2]


@pytest.fixture()
def terminal(monkeypatch):
    """Somebody reads what the command writes, unlike the output of a job."""
    genuine = cli._interactive                                       # noqa: SLF001
    monkeypatch.setattr(cli, "_interactive", lambda *stream: bool(stream) or genuine())


def test_status_tells_about_a_damaged_database_once(run_cli, terminal):
    run_cli("status")
    (run_cli.data_dir / "signatures.db").write_bytes(b"to nie jest baza" * 500)
    code, out, err = run_cli("status")
    aside = run_cli.data_dir / "signatures.uszkodzona.db"
    assert code == cli.EXIT_CLEAN and aside.is_file()
    assert str(aside) in err and str(aside) in out
    code, out, err = run_cli("status")
    assert (code, err) == (cli.EXIT_CLEAN, "") and str(aside) not in out


@pytest.mark.parametrize("job", ["scan", "update"])
def test_a_job_does_not_keep_to_itself_that_the_database_was_damaged(run_cli, terminal, clean_dir, job):
    """Nobody read what it wrote, and from then on everybody else was silent about it."""
    command = [job, str(clean_dir)] if job == "scan" else [job, "--feed", "builtin"]
    run_cli.data_dir.mkdir()
    spoil_an_index_page(database(run_cli.data_dir / "signatures.db"))
    aside = str(run_cli.data_dir / "signatures.uszkodzona.db")
    for _night in range(2):
        code, out, err = run_cli(*command, "--json")
        [said] = json.loads(out)["notices"]
        assert aside in said and "900 wskaźników" in said and (code, err) == (cli.EXIT_CLEAN, "")
    code, out, err = run_cli("status")
    assert said in err and said in out
    assert not any(aside in text for text in run_cli("status")[1:])
    assert json.loads(run_cli(*command, "--json")[1])["notices"] == []


def test_what_ends_up_in_a_file_has_not_been_read(run_cli):
    run_cli.data_dir.mkdir()
    spoil_an_index_page(database(run_cli.data_dir / "signatures.db"))
    first, second = run_cli("db", "stats")[2], run_cli("db", "stats")[2]
    assert "signatures.uszkodzona.db" in first and second == first


@requires_scanner
def test_damage_that_a_command_comes_upon_is_told_at_its_end(run_cli, terminal, clean_dir):
    """It shows when that very page is needed, which may be never."""
    run_cli.data_dir.mkdir()
    path = database(run_cli.data_dir / "signatures.db")
    digest = hashlib.sha256((clean_dir / "notatka.txt").read_bytes()).hexdigest()
    with SignatureDB(path) as db:
        db.add(Indicator(IndicatorKind.SHA256, digest, source="import"))
    spoil_pages(path, lambda page: page[0] == 0x0D and digest.encode() in page)
    assert run_cli("status")[2] == ""
    code, _out, err = run_cli("scan", str(clean_dir))
    assert code == cli.EXIT_CLEAN and err.count("signatures.uszkodzona.db") == 1
    assert "własne listy najlepiej zaimportować ponownie" in err and run_cli("status")[2] == ""


@pytest.mark.parametrize("extra", [(), ("--json",)])
def test_status_without_a_database_is_an_error(run_cli, extra):
    """No scanner, no protection, no updates - and exit code 0."""
    (run_cli.data_dir / "signatures.db").mkdir(parents=True)
    code, out, err = run_cli("status", *extra)
    assert code == cli.EXIT_ERROR
    assert str(run_cli.data_dir / "signatures.db") in out
    if extra:
        assert json.loads(out)["degraded"] is True
    else:
        assert str(run_cli.data_dir / "signatures.db") in err


# --------------------------------------------------------------------------
# scan
# --------------------------------------------------------------------------
def test_scan_without_paths_is_a_usage_error(run_cli):
    code, _out, err = run_cli("scan")
    assert code == cli.EXIT_ERROR
    assert "Podaj przynajmniej jedną ścieżkę" in err


@requires_scanner
def test_scan_clean_directory_exits_zero(run_cli, clean_dir):
    code, out, _err = run_cli("scan", str(clean_dir))
    assert code == cli.EXIT_CLEAN
    assert "Nie znaleziono zagrożeń" in out
    assert "Podsumowanie skanowania" in out
    assert "przeskanowane pliki" in out


@requires_scanner
def test_scan_eicar_exits_one_and_explains_why(run_cli, eicar_dir):
    code, out, _err = run_cli("scan", str(eicar_dir))
    assert code == cli.EXIT_THREATS
    assert "Wykryte zagrożenia: 1" in out
    assert "eicar.com" in out
    assert "krytyczny" in out
    # the hybrid-analysis breakdown must be visible, layer by layer
    assert "Dlaczego" in out
    assert "WYNIK:" in out
    assert "sygnatura" in out


@requires_scanner
def test_scan_json_output_is_machine_readable(run_cli, eicar_dir):
    code, out, _err = run_cli("scan", str(eicar_dir), "--json")
    assert code == cli.EXIT_THREATS
    data = json.loads(out)
    assert data["exit_code"] == 1
    assert data["stats"]["files_scanned"] >= 2
    assert len(data["threats"]) == 1
    threat = data["threats"][0]
    assert threat["path"].endswith("eicar.com")
    assert threat["severity"] == "critical"
    assert threat["detections"], "każde zagrożenie musi nieść swoje wykrycia"
    assert data["verdicts"]


@requires_scanner
def test_scan_no_recursive_stays_on_one_level(run_cli, tmp_path, eicar_bytes):
    root = tmp_path / "zewnetrzny"
    nested = root / "wewnetrzny"
    nested.mkdir(parents=True)
    (nested / "eicar.com").write_bytes(eicar_bytes)
    code, _out, _err = run_cli("scan", str(root), "--no-recursive")
    assert code == cli.EXIT_CLEAN
    code, _out, _err = run_cli("scan", str(root), "--recursive")
    assert code == cli.EXIT_THREATS


@requires_scanner
def test_scan_quick_uses_the_configured_paths(run_cli, tmp_path, eicar_bytes):
    watched = tmp_path / "pilnowane"
    watched.mkdir()
    (watched / "eicar.com").write_bytes(eicar_bytes)
    config = Config(data_dir=run_cli.data_dir)
    config.realtime_paths = [str(watched)]
    config.save()
    code, out, _err = run_cli("scan", "--quick")
    assert code == cli.EXIT_THREATS
    assert str(watched) in out


def test_scan_of_a_missing_path_is_not_a_clean_bill_of_health(run_cli, tmp_path):
    """It used to say "nothing found, all clean" and exit with 0."""
    code, out, err = run_cli("scan", str(tmp_path / "nie-ma-mnie"))
    assert "nie istnieje" in err
    assert "czyste" not in out and "Nie znaleziono zagrożeń" not in out
    assert code == cli.EXIT_ERROR


@requires_scanner
def test_unreadable_files_are_named_and_reported(run_cli, tmp_path, monkeypatch):
    from aegis.core import scanner as scanner_mod

    folder = tmp_path / "dokumenty"
    folder.mkdir()
    (folder / "jawny.txt").write_text("nic ciekawego")
    (folder / "tajny.txt").write_text("nie dla nas")
    read = scanner_mod.Scanner._read_and_hash

    def refusing(self, path, stat_result):
        if path.name == "tajny.txt":
            raise PermissionError(13, "Permission denied")
        return read(self, path, stat_result)

    monkeypatch.setattr(scanner_mod.Scanner, "_read_and_hash", refusing)
    code, out, _err = run_cli("scan", str(folder))
    assert code == cli.EXIT_ERROR
    assert "tajny.txt" in out and "nie sprawdzono" in out.lower()
    code, out, _err = run_cli("scan", str(folder), "--json")
    assert json.loads(out)["exit_code"] == cli.EXIT_ERROR


@requires_scanner
def test_a_folder_that_stayed_shut_is_named_and_reported(run_cli, clean_dir, monkeypatch):
    shut, scandir = clean_dir / "prywatne", os.scandir
    shut.mkdir()

    def refusing(path="."):
        if str(path) == str(shut):
            raise PermissionError(13, "Permission denied")
        return scandir(path)

    monkeypatch.setattr(os, "scandir", refusing)
    for start in (clean_dir, shut):
        code, out, _err = run_cli("scan", str(start))
        assert code == cli.EXIT_ERROR
        assert str(shut) in out and "Obiekty czyste" not in out


@requires_scanner
def test_what_was_not_examined_completely_is_named_with_the_reason(run_cli, clean_dir):
    for number in range(25):
        (clean_dir / f"kopia{number:02}.7z").write_bytes(b"7z\xbc\xaf\x27\x1c" + bytes(99))
    code, out, _err = run_cli("scan", str(clean_dir))
    assert code == cli.EXIT_CLEAN
    assert "Sprawdzono tylko częściowo: 25" in out
    assert "w formacie 7z" in out and "i jeszcze 5" in out
    assert "Obiekty czyste" not in out
    # Folders are read, and files done, in any order.  The list is to be the same every time.
    assert re.findall(r"kopia(\d\d)\.7z", out) == [f"{number:02}" for number in range(20)]


@pytest.fixture()
def big(run_cli, clean_dir) -> Path:
    """A downloaded installer above the limit, with a virus at the beginning."""
    run_cli.data_dir.mkdir(parents=True)
    (run_cli.data_dir / "config.json").write_text(json.dumps({"max_file_size": 2 * 1024 * 1024}))
    installer = clean_dir / "instalator.exe"
    installer.write_bytes(EICAR + bytes(3 * 1024 * 1024))
    return installer


@requires_scanner
def test_a_file_that_is_too_big_to_be_checked_is_not_called_clean(run_cli, clean_dir, big):
    """"Nie znaleziono zagrożeń. Obiekty czyste.", and only --json knew that it had not been
    looked at.  Many installers are above the limit."""
    code, out, _err = run_cli("scan", str(clean_dir))
    assert "Nie sprawdzono, bo są za duże: 1" in out
    [row] = [line for line in out.splitlines() if str(big) in line]
    assert "3.0 MB" in row and "limit 2.0 MB" in row
    assert "Obiekty czyste" not in out and "W sprawdzonych plikach nie znaleziono" in out
    # Whoever has films in his home folder does not want to hear about them every night.
    assert code == cli.EXIT_CLEAN


@requires_scanner
@pytest.mark.parametrize("what", ["za duży", "dowiązanie", "wykluczony"])
def test_what_was_asked_for_and_not_checked_is_no_success(run_cli, big, tmp_path, what):
    """``aegis scan PLIK && ./PLIK`` in a script: 0 means that it is clean."""
    target, reason = big, "limit 2.0 MB"
    if what == "dowiązanie":
        target, reason = tmp_path / "skrot.exe", "link symboliczny"
        target.symlink_to(big)
    elif what == "wykluczony":
        reason = "wykluczony ze skanowania"
        (run_cli.data_dir / "config.json").write_text(json.dumps({"excluded_paths": [str(big)]}))
    code, out, _err = run_cli("scan", str(target))
    assert code == cli.EXIT_ERROR
    assert "Nie sprawdzono żadnego pliku." in out
    assert any(str(target) in line and reason in line for line in out.splitlines()), out
    assert json.loads(run_cli("scan", str(target), "--json")[1])["exit_code"] == cli.EXIT_ERROR


@requires_scanner
def test_a_folder_the_user_has_excluded_does_not_spoil_every_quick_scan(run_cli, clean_dir):
    """He has not asked for it by name, but has said that he does not want it checked."""
    left_out = clean_dir / "maszyny"
    left_out.mkdir()
    run_cli.data_dir.mkdir(parents=True)
    (run_cli.data_dir / "config.json").write_text(json.dumps({
        "realtime_paths": [str(clean_dir), str(left_out)], "excluded_paths": [str(left_out)],
    }))
    code, out, _err = run_cli("scan", "--quick")
    assert code == cli.EXIT_CLEAN
    assert "Pominięto zgodnie z ustawieniami" in out and str(left_out) in out


@requires_scanner
def test_what_the_settings_leave_out_is_not_called_clean(run_cli, eicar_dir):
    settings = run_cli.data_dir / "config.json"
    settings.parent.mkdir(parents=True)
    settings.write_text(json.dumps({"excluded_names": ["node_modules"]}))
    (eicar_dir / "node_modules").mkdir()
    (eicar_dir / "eicar.com").rename(eicar_dir / "node_modules" / "eicar.com")
    code, out, _err = run_cli("scan", str(eicar_dir))
    assert code == cli.EXIT_CLEAN
    assert str(eicar_dir / "node_modules") in out and "Obiekty czyste" not in out
    code, out, _err = run_cli("scan", str(eicar_dir / "node_modules"))
    assert code == cli.EXIT_THREATS, "wskazany wprost jest sprawdzany"


def test_scan_with_quarantine_moves_the_file(run_cli, eicar_dir):
    sample = eicar_dir / "eicar.com"
    code, out, _err = run_cli("scan", str(eicar_dir), "--quarantine")
    assert code == cli.EXIT_THREATS
    assert "Wykonane akcje" in out
    assert not sample.exists()

    code, out, _err = run_cli("quarantine", "list")
    assert code == cli.EXIT_CLEAN
    assert "eicar.com" in out
    assert "krytyczny" in out


@pytest.fixture()
def interrupt(run_cli, monkeypatch):
    """``interrupt(3)``: Ctrl+C arrives when three files have been examined, not earlier
    and not later."""
    from aegis.core.scanner import Scanner
    from aegis.gui.controller import AegisController

    Config(data_dir=run_cli.data_dir, scan_threads=1).save()         # one file after another
    reached, cancelled = threading.Event(), threading.Event()
    cancel, wait = AegisController.cancel_scan, AegisController.wait_for_scan

    def cancelling(self):
        cancel(self)
        cancelled.set()

    def waiting(self, timeout=None):
        if cancelled.is_set():
            return wait(self, timeout)
        assert reached.wait(10)
        signal.raise_signal(signal.SIGINT)
        return False

    def after(files: int) -> None:
        name, owner = ("_read_and_hash", Scanner) if files else ("_estimate_total", AegisController)
        real, seen = getattr(owner, name), []

        def halting(*args, **kwargs):
            if len(seen) == files:
                reached.set()
                cancelled.wait(10)
            seen.append(args)
            return real(*args, **kwargs)

        monkeypatch.setattr(owner, name, halting)
        monkeypatch.setattr(AegisController, "cancel_scan", cancelling)
        monkeypatch.setattr(AegisController, "wait_for_scan", waiting)

    return after


@requires_scanner
@pytest.mark.parametrize(
    "files, code, verdict",
    [
        (0, cli.EXIT_ERROR, "Nie sprawdzono żadnego pliku."),
        (2, cli.EXIT_ERROR, "W sprawdzonej części nie znaleziono zagrożeń; reszty nie sprawdzono."),
        (5, cli.EXIT_THREATS, "Wykryte zagrożenia: 1"),
    ],
)
def test_what_was_not_reached_is_not_called_clean(
    run_cli, interrupt, tmp_path, eicar_bytes, files, code, verdict
):
    """After Ctrl+C it said "Obiekty czyste" and exited with 0, a virus or not."""
    for number in range(8):
        (tmp_path / f"{number}.txt").write_bytes(eicar_bytes if number == 4 else b"notatka")
    targets = [str(tmp_path / f"{number}.txt") for number in range(8)]
    interrupt(files)
    got, out, _err = run_cli("scan", *targets)
    assert got == code
    assert verdict in out and "Obiekty czyste" not in out
    assert "Przerwano skanowanie" in out


@requires_scanner
def test_an_interrupted_scan_says_so_in_json(run_cli, interrupt, clean_dir):
    interrupt(0)
    code, out, _err = run_cli("scan", str(clean_dir), "--json")
    said = json.loads(out)
    assert (code, said["exit_code"], said["cancelled"]) == (cli.EXIT_ERROR, cli.EXIT_ERROR, True)


@requires_scanner
@pytest.mark.parametrize("reaction", ["delete", "report", "quarantine"])
def test_quarantine_on_request_means_quarantine(run_cli, tmp_path, eicar_bytes, reaction):
    """What realtime protection should do, and from which level on, is another matter.

    With "delete" in the settings the files were gone for good.
    """
    config = Config(data_dir=run_cli.data_dir, realtime_action=reaction)
    config.realtime_min_severity = "critical"
    config.save()
    folder = tmp_path / "zarazone"
    folder.mkdir()
    harmful = {"eicar.com": eicar_bytes, "okup.txt": b"-".join((b"AEGIS-SIM", b"RANSOM-NOTE"))}
    for name, content in harmful.items():
        (folder / name).write_bytes(content)
    # Suspicious for the way it is built, and nothing else speaks against it.
    (folder / "instalator.exe").write_bytes(b"MZ" + random.Random(1).randbytes(200_000))

    code, out, _err = run_cli("scan", str(folder), "--quarantine")
    assert code == cli.EXIT_THREATS and "Wykryte zagrożenia: 2" in out
    assert os.listdir(folder) == ["instalator.exe"]
    stored = json.loads(run_cli("quarantine", "list", "--json")[1])
    assert {os.path.basename(entry["original_path"]) for entry in stored} == set(harmful)
    table = out.split("Wykonane akcje")[1].splitlines()
    done = {line.split()[1]: line for line in table if "/" in line}
    assert all(done[str(folder / name)].split()[0] == "kwarantanna" for name in harmful)
    assert "pozostaje na miejscu" in done[str(folder / "instalator.exe")]


@requires_scanner
@pytest.mark.parametrize("with_a_virus", [False, True])
def test_the_terminal_and_the_window_count_alike(run_cli, tmp_path, eicar_bytes, with_a_virus):
    """Weak hints are worth a look, not an alarm.  Here the same scan had found six threats
    that the window and the log knew nothing about."""
    folder = tmp_path / "pobrane"
    folder.mkdir()
    (folder / "instalator.exe").write_bytes(b"MZ" + random.Random(1).randbytes(200_000))
    if with_a_virus:
        (folder / "eicar.com").write_bytes(eicar_bytes)
    code, out, _err = run_cli("scan", str(folder))
    data = json.loads(run_cli("scan", str(folder), "--json")[1])
    window = AegisController(Config(data_dir=tmp_path / "okno"))
    try:
        assert window.start_scan([str(folder)]) and window.wait_for_scan(20)
        found = window.scan_progress()["threats"]
        labels = {row["name"]: row["result"] for row in window.scan_rows()}
    finally:
        window.shutdown()
    assert (found, labels["instalator.exe"]) == (int(with_a_virus), "podejrzany")
    assert re.search(rf"wykryte zagrożenia +{found}$", out, re.M)
    assert re.search(r"podejrzane pliki +1$", out, re.M)
    assert len(data["threats"]) == found == data["stats"]["threats_found"]
    assert [os.path.basename(one["path"]) for one in data["suspicious"]] == ["instalator.exe"]
    assert code == data["exit_code"] == (cli.EXIT_THREATS if with_a_virus else cli.EXIT_CLEAN)
    # It is named, with the reasons, and not called clean.
    assert "Podejrzane pliki, poziom niski: 1" in out and "Obiekty czyste" not in out
    assert f"=== {folder / 'instalator.exe'} ===" in out


@requires_scanner
def test_another_name_of_a_quarantined_file_is_mentioned(run_cli, eicar_dir, tmp_path):
    os.link(eicar_dir / "eicar.com", tmp_path / "kopia-zapasowa.com")
    _code, out, _err = run_cli("scan", str(eicar_dir), "--quarantine")
    assert "nadal na dysku pod 1 inną nazwą" in out
    _code, out, _err = run_cli("scan", str(tmp_path / "kopia-zapasowa.com"), "--quarantine")
    assert "Wykonane akcje" in out and "nadal na dysku" not in out


# --------------------------------------------------------------------------
# quarantine
# --------------------------------------------------------------------------
def test_quarantine_without_subcommand_fails(run_cli):
    code, _out, err = run_cli("quarantine")
    assert code == cli.EXIT_ERROR
    assert "Podaj podpolecenie" in err


def test_quarantine_list_is_empty_at_first(run_cli):
    code, out, _err = run_cli("quarantine", "list")
    assert code == cli.EXIT_CLEAN
    assert "wpisów: 0" in out
    code, out, _err = run_cli("quarantine", "list", "--json")
    assert json.loads(out) == []


@pytest.mark.parametrize("trouble", ["brak modułu", "nie da się otworzyć"])
@pytest.mark.parametrize("command", ["list", "purge --yes", "restore abc", "delete abc"])
def test_a_quarantine_that_cannot_be_opened_is_not_an_empty_one(
    run_cli, monkeypatch, trouble, command
):
    """"Wpisów: 0", and the only copy of the user's file was in there."""
    if trouble == "brak modułu":
        genuine = controller_mod._import_module
        monkeypatch.setattr(
            controller_mod, "_import_module",
            lambda name: None if name == "core.quarantine" else genuine(name),
        )
    else:
        run_cli.data_dir.mkdir(parents=True, exist_ok=True)
        (run_cli.data_dir / "quarantine").write_bytes(b"to nie jest folder")
    code, out, err = run_cli("quarantine", *command.split())
    assert code == cli.EXIT_ERROR and out == ""
    assert "kwarantann" in err
    code, out, err = run_cli("quarantine", *command.split(), "--json")
    assert code == cli.EXIT_ERROR and "kwarantann" in out


def test_quarantine_restore_of_unknown_id_fails(run_cli):
    code, _out, err = run_cli("quarantine", "restore", "brak-takiego-id")
    assert code == cli.EXIT_ERROR
    assert "Nie udało się" in err


@requires_scanner
def test_what_could_not_be_deleted_from_quarantine_is_no_success(run_cli, eicar_dir, monkeypatch):
    run_cli("scan", str(eicar_dir), "--quarantine")

    def refused(self, entry_id):
        raise PermissionError(errno.EACCES, "Permission denied")

    monkeypatch.setattr("aegis.core.quarantine.Quarantine._destroy", refused)
    code, _out, err = run_cli("quarantine", "purge", "--yes")
    assert code == cli.EXIT_ERROR and "Kwarantanna nie jest pusta" in err


@requires_scanner
def test_quarantine_restore_and_purge_round_trip(run_cli, eicar_dir):
    sample = eicar_dir / "eicar.com"
    run_cli("scan", str(eicar_dir), "--quarantine")

    code, out, _err = run_cli("quarantine", "list", "--json")
    entries = json.loads(out)
    assert len(entries) == 1
    entry_id = entries[0]["entry_id"]

    code, out, _err = run_cli("quarantine", "restore", entry_id)
    assert code == cli.EXIT_CLEAN
    assert "Przywrócono" in out
    assert sample.exists()

    # Given back on purpose, so it is not taken away again...
    code, _out, _err = run_cli("scan", str(eicar_dir), "--quarantine")
    assert code == cli.EXIT_CLEAN and sample.exists()
    # ...but only exactly this content.
    sample.write_bytes(sample.read_bytes() + b"\n")
    code, _out, _err = run_cli("scan", str(eicar_dir), "--quarantine")
    assert code == cli.EXIT_THREATS and not sample.exists()

    code, out, _err = run_cli("quarantine", "purge", "--yes")
    assert code == cli.EXIT_CLEAN
    assert "Usunięto wpisów: 1" in out
    code, out, _err = run_cli("quarantine", "list", "--json")
    assert json.loads(out) == []


@requires_scanner
def test_what_has_not_come_back_with_the_file_is_said(run_cli, eicar_dir, monkeypatch):
    """It used to stand in the log alone."""
    run_cli("scan", str(eicar_dir), "--quarantine")
    entry_id = json.loads(run_cli("quarantine", "list", "--json")[1])[0]["entry_id"]
    monkeypatch.setattr(
        "aegis.core.quarantine._Rights.give_to", lambda *_: "Nie udało się odtworzyć: grupy."
    )
    code, out, _err = run_cli("quarantine", "restore", entry_id)
    assert code == cli.EXIT_CLEAN and "Przywrócono" in out and "odtworzyć: grupy." in out


class Keyboard(io.StringIO):
    """Somebody sits at the terminal and has typed this."""

    def isatty(self) -> bool:
        return True


@requires_scanner
@pytest.mark.parametrize("answer, left", [("n\n", 1), ("", 1), ("\n", 1), ("tak\n", 0)])
@pytest.mark.parametrize("output", [[], ["--json"]], ids=["tekst", "json"])
def test_the_quarantine_is_not_emptied_without_asking(
    run_cli, eicar_dir, monkeypatch, answer, left, output
):
    """It asked only if the *output* was a terminal, so ``purge | tee log`` destroyed the
    only copy of every file.  Ctrl+D is no "yes" either."""
    run_cli("scan", str(eicar_dir), "--quarantine")
    monkeypatch.setattr(sys, "stdin", Keyboard(answer))
    code, out, err = run_cli("quarantine", "purge", *output)
    assert code == cli.EXIT_CLEAN
    assert "Usunąć trwale całą zawartość kwarantanny?" in err, "stdout może iść do pliku"
    if output:
        assert json.loads(out) == {"removed": 1 - left}
    assert len(json.loads(run_cli("quarantine", "list", "--json")[1])) == left


@requires_scanner
def test_the_quarantine_is_not_emptied_when_nobody_can_be_asked(run_cli, eicar_dir, monkeypatch):
    run_cli("scan", str(eicar_dir), "--quarantine")
    monkeypatch.setattr(sys, "stdin", io.StringIO("tak\n"))
    code, out, err = run_cli("quarantine", "purge")
    assert (code, out) == (cli.EXIT_ERROR, "") and "--yes" in err
    monkeypatch.setattr(sys, "stdin", None)              # how a service may be started
    assert run_cli("quarantine", "purge")[0] == cli.EXIT_ERROR
    assert len(json.loads(run_cli("quarantine", "list", "--json")[1])) == 1


@requires_scanner
def test_restore_without_vouching_for_the_file(run_cli, eicar_dir):
    run_cli("scan", str(eicar_dir), "--quarantine")
    entry_id = json.loads(run_cli("quarantine", "list", "--json")[1])[0]["entry_id"]
    assert run_cli("quarantine", "restore", entry_id, "--no-trust")[0] == cli.EXIT_CLEAN
    assert run_cli("scan", str(eicar_dir))[0] == cli.EXIT_THREATS


@requires_scanner
def test_quarantine_delete_removes_the_entry(run_cli, eicar_dir):
    run_cli("scan", str(eicar_dir), "--quarantine")
    _code, out, _err = run_cli("quarantine", "list", "--json")
    entry_id = json.loads(out)[0]["entry_id"]
    code, out, _err = run_cli("quarantine", "delete", entry_id, "--json")
    assert code == cli.EXIT_CLEAN
    assert json.loads(out)["ok"] is True


# --------------------------------------------------------------------------
# db
# --------------------------------------------------------------------------
def test_db_without_subcommand_fails(run_cli):
    code, _out, err = run_cli("db")
    assert code == cli.EXIT_ERROR
    assert "Podaj podpolecenie" in err


def test_db_stats_human_and_json(run_cli):
    code, out, _err = run_cli("db", "stats")
    assert code == cli.EXIT_CLEAN
    assert "Baza wirusów" in out
    assert "Według rodzaju" in out and "Według źródła" in out

    code, out, _err = run_cli("db", "stats", "--json")
    assert code == cli.EXIT_CLEAN
    data = json.loads(out)
    for key in ("total", "by_kind", "by_source", "version"):
        assert key in data


def test_db_export_then_import(run_cli, tmp_path):
    target = tmp_path / "wskazniki.json"
    code, out, _err = run_cli("db", "export", str(target))
    assert code == cli.EXIT_CLEAN
    assert target.is_file()
    assert "Wyeksportowano" in out

    code, out, _err = run_cli("db", "import", str(target), "--json")
    assert code == cli.EXIT_CLEAN
    payload = json.loads(out)
    assert payload["added"] >= 0 and payload["updated"] >= 0


def test_db_import_says_what_it_did(run_cli, tmp_path):
    rows = [{"kind": "md5", "value": "ab" * 16}, {"kind": "domain", "value": "github.com"}, 7]
    source = tmp_path / "moje.json"
    source.write_text(json.dumps(rows), encoding="utf-8")
    code, out, _err = run_cli("db", "import", str(source))
    assert code == cli.EXIT_CLEAN and "nowych 1" in out and "pominięto 2" in out.lower()
    code, out, _err = run_cli("db", "import", str(source), "--json")
    assert code == cli.EXIT_CLEAN
    assert json.loads(out) == {"added": 0, "updated": 0, "left_out": 2, "path": str(source)}
    _code, out, _err = run_cli("db", "stats", "--json")
    assert json.loads(out)["by_source"]["import"] == 1, "następne polecenie też go zna"


@pytest.mark.parametrize("extra", [(), ("--json",)])
@pytest.mark.parametrize("content", ["nie json", "[1, 2, 3]", '{"theme": "dark"}'])
def test_db_import_that_fails_says_so(run_cli, tmp_path, content, extra):
    """A script went on as if the list had been loaded."""
    source = tmp_path / "zla.json"
    source.write_text(content)
    code, out, err = run_cli("db", "import", str(source), *extra)
    assert code == cli.EXIT_ERROR
    assert "nie udał" in err and "Zaimportowano" not in out
    if extra:
        assert "nie udał" in json.loads(out)["error"]


@pytest.mark.parametrize("extra", [(), ("--json",)])
def test_db_export_that_fails_says_so_even_if_something_is_there(run_cli, tmp_path, extra):
    """An older copy, or just a folder of that name, passed for a fresh backup."""
    folder = tmp_path / "kopia.json"
    folder.mkdir()
    code, out, err = run_cli("db", "export", str(folder), *extra)
    assert code == cli.EXIT_ERROR
    assert "nie udał" in err and "Wyeksportowano" not in out
    if extra:
        assert "nie udał" in json.loads(out)["error"]


def test_exporting_an_empty_database_is_no_failure(run_cli, tmp_path, monkeypatch):
    from aegis.intel import baseline

    monkeypatch.setattr(baseline, "ensure_baseline", lambda db: 0)
    code, out, err = run_cli("db", "export", str(tmp_path / "pusta.json"))
    assert (code, err) == (cli.EXIT_CLEAN, "") and "wskaźników: 0" in out
    code, _out, _err = run_cli("db", "import", str(tmp_path / "pusta.json"))
    assert code == cli.EXIT_CLEAN


def test_db_remove_takes_an_import_back(run_cli, tmp_path):
    """An imported list stays for good now, so there has to be a way to get rid of it."""
    source = tmp_path / "moje.json"
    source.write_text(json.dumps([{"kind": "md5", "value": f"{n:032x}"} for n in range(3)]))
    run_cli("db", "import", str(source))
    code, out, _err = run_cli("db", "remove", "import")
    assert code == cli.EXIT_CLEAN and "3" in out and "import" in out
    _code, out, _err = run_cli("db", "stats", "--json")
    assert set(json.loads(out)["by_source"]) == {"builtin"}

    run_cli("db", "import", str(source))
    code, out, _err = run_cli("db", "remove", "import", "--json")
    assert code == cli.EXIT_CLEAN and json.loads(out) == {"removed": 3, "source": "import"}


@pytest.mark.parametrize("source, reason", [("import", "builtin"), ("builtin", "częścią programu")])
def test_db_remove_says_what_it_cannot_do(run_cli, source, reason):
    code, out, err = run_cli("db", "remove", source)
    assert code == cli.EXIT_ERROR and reason in err and not out
    code, out, _err = run_cli("db", "remove", source, "--json")
    assert code == cli.EXIT_ERROR and reason in json.loads(out)["error"]


def sources(run_cli) -> dict[str, dict]:
    code, out, _err = run_cli("db", "sources", "--json")
    assert code == cli.EXIT_CLEAN
    return {row["id"]: row for row in json.loads(out)}


def test_sources_can_be_switched_in_the_terminal(run_cli, monkeypatch):
    """There was no way short of editing config.json."""
    code, out, _err = run_cli("db", "sources")
    assert code == cli.EXIT_CLEAN and "urlhaus_online" in out and "wymaga klucza" in out
    assert not sources(run_cli)["urlhaus_online"]["enabled"]

    code, out, _err = run_cli("db", "enable", "urlhaus_online", "feodo_aggressive")
    assert code == cli.EXIT_CLEAN and "URLhaus" in out
    assert "aegis update" in out, "nic się jeszcze nie pobrało"
    assert "auth.abuse.ch" in out, "bez klucza się nie pobierze"
    rows = sources(run_cli)
    assert rows["urlhaus_online"]["enabled"] and rows["feodo_aggressive"]["enabled"]
    assert rows["github_curated"]["enabled"], "reszta zostaje, jaka była"

    monkeypatch.setenv("AEGIS_ABUSE_CH_KEY", "k")
    code, out, _err = run_cli("db", "enable", "urlhaus_online", "--json")
    assert (code, json.loads(out)) == (
        cli.EXIT_CLEAN, {"sources": ["urlhaus_online"], "enabled": True, "notes": []}
    )
    code, out, _err = run_cli("db", "disable", "urlhaus_online")
    assert code == cli.EXIT_CLEAN and "URLhaus" in out and "aegis update" not in out
    rows = sources(run_cli)
    assert not rows["urlhaus_online"]["enabled"] and rows["feodo_aggressive"]["enabled"]


def test_a_list_switched_off_in_the_terminal_is_gone_at_once(run_cli):
    """The process is about to end, so nothing may be left to a thread of its own."""
    from aegis.core.signatures import SignatureDB
    from aegis.models import Indicator, IndicatorKind

    run_cli("db", "enable", "feodo_aggressive", "malwarebazaar_recent")
    with SignatureDB(run_cli.data_dir / "signatures.db") as db:
        db.sync_source("feodo_aggressive", [Indicator(IndicatorKind.IPV4, "45.99.0.1", source="x")])
        db.add_many([Indicator(IndicatorKind.SHA256, "ab" * 32, source="malwarebazaar_recent")])
    code, out, _err = run_cli("db", "disable", "feodo_aggressive", "malwarebazaar_recent")
    assert code == cli.EXIT_CLEAN
    assert "nie podaje nikt inny: 1" in out and "db remove malwarebazaar_recent" in out
    _code, out, _err = run_cli("db", "stats", "--json")
    assert set(json.loads(out)["by_source"]) == {"builtin", "malwarebazaar_recent"}


@pytest.mark.parametrize("extra", [(), ("--json",)])
@pytest.mark.parametrize(
    "command, reason",
    [
        (("enable", "urlhaus"), "urlhaus_online"),                    # that is what it is called
        (("disable", "feodo_ipblocklist", "import"), "import"),       # then not the first either
        (("disable", "builtin"), "częścią programu"),
    ],
)
def test_sources_that_cannot_be_switched(run_cli, command, reason, extra):
    before = sources(run_cli)
    code, out, err = run_cli("db", *command, *extra)
    assert code == cli.EXIT_ERROR and reason in err
    assert out == "" if not extra else reason in json.loads(out)["error"]
    assert sources(run_cli) == before


def test_sources_are_not_switched_on_top_of_settings_nobody_can_read(run_cli):
    """The settings would have been replaced by the defaults and this one source, and the next
    update would have deleted the lists of all the others the user has switched on."""
    run_cli("db", "enable", "feodo_aggressive")
    settings = run_cli.data_dir / "config.json"
    damaged = settings.read_text(encoding="utf-8")[:-1] + ",}"
    settings.write_text(damaged, encoding="utf-8")
    code, _out, err = run_cli("db", "enable", "sslbl_certs")
    assert code == cli.EXIT_ERROR and str(settings) in err
    assert settings.read_text(encoding="utf-8") == damaged


def test_db_import_of_a_missing_file_fails(run_cli, tmp_path):
    code, _out, err = run_cli("db", "import", str(tmp_path / "nie-ma.json"))
    assert code == cli.EXIT_ERROR
    assert "Nie ma takiego pliku" in err


# --------------------------------------------------------------------------
# update (never over the network)
# --------------------------------------------------------------------------
@pytest.fixture()
def fake_feeds(monkeypatch):
    """Replace IntelUpdater.update so no test can reach the internet."""
    try:
        from aegis.intel import feeds
    except Exception:  # noqa: BLE001
        pytest.skip("aegis.intel.feeds jest niedostępny")

    calls: list[dict[str, object]] = []
    outcome = {"results": [FeedResult(feed_id="builtin", ok=True, count=18, added=7, updated=2)]}

    def fake_update(self, feed_ids=None, *, force=False):
        calls.append({"feed_ids": list(feed_ids) if feed_ids else None, "force": force})
        return outcome["results"]

    monkeypatch.setattr(feeds.IntelUpdater, "update", fake_update, raising=True)
    return calls, outcome


def test_update_all_feeds(run_cli, fake_feeds):
    calls, _outcome = fake_feeds
    code, out, _err = run_cli("update")
    assert code == cli.EXIT_CLEAN
    assert calls == [{"feed_ids": None, "force": False}]
    assert re.search(r"^ *źródło +status +wskaźniki +nowe +zmienione ", out, re.MULTILINE)
    assert re.search(r"^ *builtin +ok +18 +7 +2 ", out, re.MULTILINE)
    assert "Baza wirusów: wersja" in out


def test_update_selected_feed_with_force(run_cli, fake_feeds):
    calls, _outcome = fake_feeds
    code, out, _err = run_cli("update", "--feed", "builtin", "--feed", "urlhaus_online", "--force")
    assert code == cli.EXIT_CLEAN
    assert calls[0]["feed_ids"] == ["builtin", "urlhaus_online"]
    assert calls[0]["force"] is True


def test_update_json_output(run_cli, fake_feeds):
    code, out, _err = run_cli("update", "--json")
    assert code == cli.EXIT_CLEAN
    data = json.loads(out)
    assert data["ok"] is True
    assert (data["feeds"][0]["count"], data["feeds"][0]["added"]) == (18, 7)
    assert "db" in data


def test_update_tells_that_the_key_opens_nothing(run_cli, fake_feeds, monkeypatch):
    """``AEGIS_ABUSE_CH_KEY=... aegis update``, as the README advises, updated the sources
    that need no key, and did not mention the others."""
    assert "db enable" not in run_cli("update")[1]
    monkeypatch.setenv("AEGIS_ABUSE_CH_KEY", "k")
    code, out, _err = run_cli("update")
    [hint] = [line for line in out.splitlines() if "db enable" in line]
    assert code == cli.EXIT_CLEAN and "MalwareBazaar, URLhaus, ThreatFox" in out
    for quiet in (("--json",), ("--feed", "builtin")):
        assert "db enable" not in "".join(run_cli("update", *quiet)[1:])

    # The advice is meant to be copied.
    code, _out, _err = run_cli(*hint.partition(f"{cli.PROG} ")[2].split())
    assert code == cli.EXIT_CLEAN
    assert "db enable" not in run_cli("update")[1]
    for feed_id in ("malwarebazaar_recent", "urlhaus_online", "threatfox_recent"):
        run_cli("db", "disable", feed_id)
    assert "db enable" not in run_cli("update")[1], "sam je wyłączył, więc wie"


def test_update_reports_a_failing_feed(run_cli, fake_feeds):
    _calls, outcome = fake_feeds
    outcome["results"] = [FeedResult(feed_id="urlhaus_online", ok=False, error="brak sieci")]
    code, out, _err = run_cli("update")
    assert code == cli.EXIT_ERROR
    assert "brak sieci" in out


@pytest.mark.parametrize("options", [(), ("--json",)])
def test_an_update_that_was_broken_off_is_no_success(run_cli, fake_feeds, monkeypatch, options):
    """Nothing had been downloaded by then, so nothing had failed either."""
    _calls, outcome = fake_feeds
    outcome["results"] = []
    real = AegisController.wait_for_update

    def interrupted(self, timeout=None):
        monkeypatch.setattr(AegisController, "wait_for_update", real)
        raise KeyboardInterrupt

    monkeypatch.setattr(AegisController, "wait_for_update", interrupted)
    code, out, _err = run_cli("update", *options)
    assert code == cli.EXIT_ERROR
    assert (json.loads(out)["ok"] is False) if options else ("Przerwano" in out)


@pytest.mark.skipif(not hasattr(signal, "pthread_kill"), reason="wymaga sygnałów POSIX")
def test_what_is_being_downloaded_is_waited_for(run_cli, fake_feeds, monkeypatch, handlers):
    """So it said, but up to Python 3.12 a thread counts as ended once waiting for it has been
    interrupted.  The table was empty, and the download was cut off by the end of the program."""
    _calls, outcome = fake_feeds
    done = []

    def slow_update(self, feed_ids=None, *, force=False):
        time.sleep(0.1)                                      # until it is being waited for
        signal.pthread_kill(threading.main_thread().ident, signal.SIGINT)
        time.sleep(0.8)
        done.append(True)
        return outcome["results"]

    monkeypatch.setattr("aegis.intel.feeds.IntelUpdater.update", slow_update)
    code, out, _err = run_cli("update")
    assert done and re.search(r"^ *builtin +ok +18 +7 +2 ", out, re.MULTILINE)
    assert code == cli.EXIT_ERROR and "Przerwano" in out


# --------------------------------------------------------------------------
# realtime
# --------------------------------------------------------------------------
def test_realtime_runs_for_a_bounded_time(run_cli, tmp_path):
    watched = tmp_path / "pilnowane"
    watched.mkdir()
    code, out, err = run_cli("realtime", "--paths", str(watched), "--duration", "0.3")
    if code == cli.EXIT_ERROR:
        assert "ochron" in err.lower()
        pytest.skip("monitor czasu rzeczywistego jest niedostępny")
    assert code == cli.EXIT_CLEAN
    assert "Ochrona w czasie rzeczywistym — włączona" in out
    assert "mechanizm" in out
    assert "Ctrl+C" in out
    assert "wykryte zagrożenia" in out


def test_realtime_waits_for_a_folder_and_says_so(run_cli, tmp_path):
    later = tmp_path / "dysk"
    code, out, _err = run_cli("realtime", "--paths", str(later), "--duration", "0.1")
    assert code == cli.EXIT_CLEAN
    assert f"{later} (jeszcze nie istnieje)" in out and "nie wystartowała" not in out


def test_realtime_says_what_it_cannot_guard(run_cli, tmp_path, monkeypatch):
    monkeypatch.setattr("aegis.realtime.watcher.HAVE_WATCHDOG", False)
    monkeypatch.setattr("aegis.realtime.watcher.MOST_FILES", 5)
    for number in range(20):
        (tmp_path / "zdjęcia" / f"{number}").mkdir(parents=True)
        (tmp_path / "zdjęcia" / f"{number}" / "a.jpg").touch()
    folder = str(tmp_path / "zdjęcia")
    code, out, _err = run_cli("realtime", "--paths", folder, "--duration", "0.1")
    assert code == cli.EXIT_CLEAN
    assert f"{folder} (za dużo plików, żeby pilnować wszystkich)" in out
    code, out, _err = run_cli("realtime", "--paths", folder, "--duration", "0.1", "--json")
    assert json.loads(out)["uncovered"] == [folder]


def test_realtime_that_cannot_run_is_an_error(run_cli):
    """It said "włączona", ran on doing nothing, and returned 0."""
    code, out, err = run_cli("realtime", "--paths", str(run_cli.data_dir), "--duration", "0.3")
    assert (code, out) == (cli.EXIT_ERROR, "")
    assert "Nie udało się włączyć ochrony" in err and "brak katalogów" in err


def test_realtime_json_summary(run_cli, tmp_path):
    watched = tmp_path / "pilnowane"
    watched.mkdir()
    later = str(tmp_path / "dysk")
    code, out, _err = run_cli(
        "realtime", "--paths", str(watched), later, "--duration", "0.3", "--json"
    )
    if code == cli.EXIT_ERROR:
        pytest.skip("monitor czasu rzeczywistego jest niedostępny")
    data = json.loads(out)
    assert data["threats"] == 0
    assert data["paths"] == [str(watched), later]
    assert data["missing"] == [later]


# --------------------------------------------------------------------------
# Interrupts and failures must never show a traceback
# --------------------------------------------------------------------------
@pytest.mark.parametrize("command", ["scan", "status", "realtime"])
def test_ctrl_c_shows_no_traceback(run_cli, monkeypatch, command):
    """At any moment, also before there is anything to say.  Whatever was interrupted is
    not finished, so 0 would be a lie - unless it is protection, which ends that way."""
    def interrupt(controller, args):
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, f"_cmd_{command}", interrupt)
    code, out, _err = run_cli(command)
    assert code == (cli.EXIT_CLEAN if command == "realtime" else cli.EXIT_ERROR)
    assert "Przerwano przez użytkownika." in out


@pytest.mark.skipif(not hasattr(signal, "SIGHUP"), reason="wymaga sygnałów POSIX")
@pytest.mark.parametrize(
    "ignored, sent, ends",
    [
        (signal.SIGINT, "SIGTERM", True),        # "&" in a script, then kill
        (None, "SIGHUP", True),                  # the terminal is closed
        (signal.SIGHUP if hasattr(signal, "SIGHUP") else None, "SIGHUP", False),      # nohup
    ],
    ids=["skrypt", "zamknięty-terminal", "nohup"],
)
def test_protection_ends_tidily_when_told_to(run_cli, tmp_path, ignored, sent, ends):
    """Started from a script it could only be ended with SIGKILL, which leaves programs
    that are merely on trial standing still, and nobody to let them go."""
    watched = tmp_path / "pilnowane"
    watched.mkdir()
    process = subprocess.Popen(
        [sys.executable, "-m", "aegis", "--data-dir", str(run_cli.data_dir), "realtime",
         "--paths", str(watched), "--duration", "60"],
        cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, encoding="utf-8",
        preexec_fn=lambda: ignored and signal.signal(ignored, signal.SIG_IGN),
    )
    try:
        assert any("Ctrl+C" in line for line in process.stdout)
        process.send_signal(getattr(signal, sent))
        if ends:
            rest = process.communicate(timeout=10)[0]
            assert process.returncode == cli.EXIT_CLEAN and "alerty behawioralne" in rest
        else:
            with pytest.raises(subprocess.TimeoutExpired):
                process.wait(0.3)
    finally:
        process.kill()
        process.wait(5)
        process.stdout.close()


class _JustTaken:
    """A lock, and a signal at the worst moment: it has been taken, and the ``with`` that
    is going to give it back has not begun yet."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.acquire, self.release = self._lock.acquire, self._lock.release
        self._calm, self.waited_in_vain = False, False

    def __enter__(self) -> bool:
        if not self._lock.acquire(timeout=0.5):
            self.waited_in_vain = True
            raise RuntimeError("tego zamka nikt już nie odda")
        if not self._calm and threading.current_thread() is threading.main_thread():
            self._calm = True
            signal.raise_signal(signal.SIGTERM)
        return True

    def __exit__(self, *_: object) -> None:
        self._lock.release()


@pytest.fixture()
def handlers():
    """``main`` is not going to end the process here, so somebody has to tidy up after it."""
    numbers = [getattr(signal, n) for n in ("SIGINT", "SIGTERM", "SIGHUP") if hasattr(signal, n)]
    before = {number: signal.getsignal(number) for number in numbers}
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    yield numbers
    for number, handler in before.items():
        signal.signal(number, handler)


def test_protection_can_be_ended_at_any_moment(run_cli, clean_dir, monkeypatch, handlers):
    """Once in a while it hung: the interruption had come while the main thread was taking
    the next message, and nobody could deliver one any more, not even the last."""
    lock, listen = _JustTaken(), EventBus.listen

    def listening(self, *args):
        token, events = listen(self, *args)
        events.mutex = lock
        events.not_empty, events.not_full = threading.Condition(lock), threading.Condition(lock)
        return token, events

    monkeypatch.setattr(EventBus, "listen", listening)
    code, out, _err = run_cli("realtime", "--paths", str(clean_dir), "--duration", "20")
    assert not lock.waited_in_vain
    assert code == cli.EXIT_CLEAN and "Zatrzymywanie ochrony" in out and "alerty" in out


@pytest.mark.skipif(not hasattr(signal, "SIGHUP"), reason="wymaga sygnałów POSIX")
def test_a_closed_terminal_may_say_so_twice(run_cli, clean_dir, monkeypatch, handlers):
    """The shell does, and so does the system.  The second time cut short the tidying up,
    and programs that were only on trial were never let go."""
    let_go, close = [], Trial.close

    def closing(self, now):
        signal.raise_signal(signal.SIGHUP)
        let_go.append(close(self, now))
        return let_go[-1]

    signal.signal(signal.SIGHUP, signal.SIG_DFL)
    monkeypatch.setattr(Trial, "close", closing)
    monkeypatch.setattr(
        AegisController, "keep_mark", lambda self: signal.raise_signal(signal.SIGHUP)
    )
    code, out, _err = run_cli("realtime", "--paths", str(clean_dir), "--duration", "20")
    assert let_go == [[]]
    assert code == cli.EXIT_CLEAN and "alerty behawioralne" in out and "Przerwano" not in out


def test_a_second_ctrl_c_is_as_quiet_as_the_first(run_cli, monkeypatch, handlers):
    """Many press it twice.  The second one comes when everything is being closed."""
    shutdown, closed = AegisController.shutdown, []

    def closing(self):
        signal.raise_signal(signal.SIGINT)
        shutdown(self)
        closed.append(True)

    monkeypatch.setattr(AegisController, "shutdown", closing)
    try:
        code, _out, _err = run_cli("status")
    except KeyboardInterrupt:
        pytest.fail("widać go na ekranie, razem z miejscem w programie")
    assert (code, closed) == (cli.EXIT_CLEAN, [True])


def test_whoever_is_tired_of_waiting_can_leave_at_once(monkeypatch, handlers):
    with cli._InGoodTime() as interruption:
        interruption.now()                             # nobody has said anything
        for number in (signal.SIGINT, signal.SIGINT, signal.SIGTERM):
            signal.raise_signal(number)                # noted, but not in the middle of things
        with pytest.raises(KeyboardInterrupt):
            interruption.now()
        monkeypatch.setattr(cli, "_PATIENCE_SEC", -1.0)
        with pytest.raises(KeyboardInterrupt):
            signal.raise_signal(signal.SIGINT)
    assert signal.getsignal(signal.SIGINT) is signal.default_int_handler


def test_unexpected_error_becomes_exit_code_two(run_cli, monkeypatch):
    def boom(controller, args):
        raise RuntimeError("awaria testowa")

    monkeypatch.setattr(cli, "_cmd_status", boom)
    code, _out, err = run_cli("status")
    assert code == cli.EXIT_ERROR
    assert "Błąd: RuntimeError: awaria testowa" in err
    assert "Traceback" not in err


def test_controller_is_shut_down_even_on_failure(run_cli, monkeypatch):
    shutdowns: list[int] = []
    from aegis.gui.controller import AegisController

    original = AegisController.shutdown

    def counting_shutdown(self):
        shutdowns.append(1)
        original(self)

    monkeypatch.setattr(AegisController, "shutdown", counting_shutdown)
    monkeypatch.setattr(cli, "_cmd_status", lambda c, a: (_ for _ in ()).throw(RuntimeError("x")))
    run_cli("status")
    assert shutdowns, "main() musi zawsze zamknąć kontroler"


# --------------------------------------------------------------------------
# gui wiring
# --------------------------------------------------------------------------
def test_gui_command_delegates_to_the_gui_package(run_cli, monkeypatch):
    import aegis.gui as gui_pkg

    seen: list[list[str]] = []
    monkeypatch.setattr(gui_pkg, "run", lambda argv=None: seen.append(list(argv or [])) or 0)
    code, _out, _err = run_cli("gui")
    assert code == cli.EXIT_CLEAN
    assert seen and seen[0][0] == "--data-dir"


def test_app_main_explains_a_missing_tkinter(capsys):
    from aegis.gui import app

    if app.tkinter_available():
        pytest.skip("Tkinter jest dostępny - ta ścieżka dotyczy maszyn bez python3-tk")
    assert app.main([]) == 2
    err = capsys.readouterr().err
    assert "sudo apt install python3-tk" in err
    assert "python3 -m aegis" in err
    assert "Traceback" not in err


def test_tk_missing_message_names_every_platform():
    from aegis.gui import app

    for needle in ("python3-tk", "python3-tkinter", "pacman -S tk", "python.org"):
        assert needle in app.TK_MISSING_MESSAGE


# --------------------------------------------------------------------------
# Real process entry points
# --------------------------------------------------------------------------
def test_python_m_aegis_works(tmp_path):
    env = dict(os.environ, AEGIS_DATA_DIR=str(tmp_path / "aegis-env"), PYTHONIOENCODING="utf-8")
    proc = subprocess.run(
        [sys.executable, "-m", "aegis", "--version"],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert proc.returncode == 0
    assert "Aegis AV" in proc.stdout


def test_python_m_aegis_status_json(tmp_path):
    env = dict(os.environ, PYTHONIOENCODING="utf-8")
    proc = subprocess.run(
        [
            sys.executable, "-m", "aegis",
            "--data-dir", str(tmp_path / "aegis-sub"),
            "status", "--json",
        ],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert proc.returncode in (0, 1)
    assert json.loads(proc.stdout)["status"] in ("protected", "warning", "threat")


@pytest.mark.skipif(
    importlib.util.find_spec("tkinter") is not None,
    reason="z działającym Tkinterem run_gui.py otworzyłby okno i zablokował test",
)
def test_run_gui_launcher_explains_the_missing_toolkit(tmp_path):
    env = dict(os.environ, AEGIS_DATA_DIR=str(tmp_path / "aegis-gui"), PYTHONIOENCODING="utf-8")
    proc = subprocess.run(
        [sys.executable, str(ROOT / "run_gui.py")],
        cwd=str(tmp_path),
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert proc.returncode == 2
    assert "python3-tk" in proc.stderr
    assert "Traceback" not in proc.stderr


# --------------------------------------------------------------------------
# Programs waiting for a decision
# --------------------------------------------------------------------------
@pytest.fixture()
def suspect(run_cli, tmp_path):
    """A real program, suspended by another Aegis with the same data directory."""
    from aegis.core.quarantine import Quarantine
    from aegis.events import EventBus
    from aegis.models import Detection, DetectionLayer, ProcessVerdict
    from aegis.engine.verdict import apply_to_process_verdict
    from aegis.realtime.attribution import describe_process
    from aegis.realtime.responder import Responder

    if not os.path.exists("/proc/self/stat"):
        pytest.skip("wymaga /proc")
    program = tmp_path / "podejrzany.py"
    program.write_text("import time\nprint('gotowy', flush=True)\ntime.sleep(60)\n")
    process = subprocess.Popen([sys.executable, str(program)], stdout=subprocess.PIPE)
    process.stdout.readline()
    info = describe_process(process.pid)
    verdict = ProcessVerdict(
        pid=process.pid, process=info.name, cmdline=info.cmdline, created=info.created,
        program=str(program),
    )
    for rule, threat in (("encrypt_in_place", "Behav.EncryptInPlace"),
                         ("mass_rename_extension", "Behav.MassRename")):
        verdict.detections.append(
            Detection(layer=DetectionLayer.BEHAVIOR, rule=rule, threat_name=threat, score=55.0,
                      detail="17 dokumentów zamienionych w szum")
        )
    config = Config(data_dir=run_cli.data_dir)
    config.ensure_dirs()
    bus = EventBus()
    Responder(config, bus, Quarantine(config, bus)).handle_process_threat(
        apply_to_process_verdict(verdict)
    )
    deadline = time.monotonic() + 5          # on a busy machine it takes a moment to obey
    while state_of(process) != "T" and time.monotonic() < deadline:
        time.sleep(0.01)
    assert state_of(process) == "T"
    process.program = program
    yield process
    process.kill()
    process.wait(5)
    process.stdout.close()


def state_of(process) -> str:
    with open(f"/proc/{process.pid}/stat", encoding="ascii") as handle:
        return handle.read().rsplit(")", 1)[1].split()[0]


def test_nothing_is_waiting(run_cli):
    code, out, _err = run_cli("suspended", "list")
    assert code == cli.EXIT_CLEAN and "Żaden program nie czeka" in out
    code, _out, err = run_cli("suspended", "end", "999999")
    assert code == cli.EXIT_ERROR and "999999" in err


def test_waiting_programs_are_listed(run_cli, suspect):
    code, out, _err = run_cli("suspended", "list")
    assert code == cli.EXIT_THREATS
    assert str(suspect.pid) in out and str(suspect.program) in out
    assert "17 dokumentów zamienionych w szum" in out and "suspended end PID" in out
    code, out, _err = run_cli("suspended", "list", "--json")
    assert [row["pid"] for row in json.loads(out)] == [suspect.pid]
    code, out, _err = run_cli("status", "--json")
    assert [row["pid"] for row in json.loads(out)["suspended"]] == [suspect.pid]


def test_ending_a_program_from_the_terminal(run_cli, suspect):
    code, out, _err = run_cli("suspended", "end", str(suspect.pid))
    assert code == cli.EXIT_CLEAN, out
    assert "zakończono 1 z 1 procesu (" in out
    assert f"Przeniesiono do kwarantanny: {suspect.program}" in out
    assert suspect.wait(5) is not None
    assert not suspect.program.exists(), "plik programu trafia do kwarantanny"
    entries = json.loads(run_cli("quarantine", "list", "--json")[1])
    assert [entry["original_path"] for entry in entries] == [str(suspect.program)]
    assert run_cli("suspended", "list")[0] == cli.EXIT_CLEAN


def test_what_a_program_has_left_can_be_put_away_from_the_terminal(run_cli, suspect):
    """It has ended before anybody decided, and could be started again."""
    suspect.kill()
    suspect.wait(5)
    code, out, _err = run_cli("suspended", "list")
    assert code == cli.EXIT_THREATS
    assert "już nie działa, został plik" in out and "straci plik (end)" in out
    code, out, _err = run_cli("suspended", "end", str(suspect.pid))
    assert code == cli.EXIT_CLEAN, out
    assert f"Przeniesiono do kwarantanny: {suspect.program}" in out
    assert not suspect.program.exists()
    assert run_cli("suspended", "list")[0] == cli.EXIT_CLEAN


def test_resuming_a_program_from_the_terminal(run_cli, suspect):
    code, out, _err = run_cli("suspended", "resume", str(suspect.pid))
    assert code == cli.EXIT_CLEAN, out
    assert suspect.poll() is None and state_of(suspect) != "T"
    assert suspect.program.exists()
    assert run_cli("suspended", "list")[0] == cli.EXIT_CLEAN
