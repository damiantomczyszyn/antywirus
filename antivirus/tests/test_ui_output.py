"""What gets to the terminal, whatever a file is called and whoever is reading.

The streams are real ones, and where the environment decides about them, so are the
processes: what is under test here is just what the usual capturing would hide.
"""

from __future__ import annotations

import errno
import io
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from aegis import cli
from aegis.config import Config
from aegis.engine.verdict import reason_pl, trouble_pl
from aegis.events import EventType
from aegis.gui.controller import AegisController

ROOT = Path(__file__).resolve().parents[1]

#: How a file may be called: in the encoding of an old disk, with a symbol few encodings
#: have, with a line break and an order to erase the line, with its end turned around.
NAMES = [
    b"\xb3\xf3d\xbc.com", "żółw \U0001f600.com".encode(), b"a\n\x1b[2K\rb.com",
    "faktura\u202emoc.exe".encode(),
]

#: Terminals: the encoding by name, or the environment that brings it about.
TERMINALS = {
    "utf-8": {}, "cp1250": {}, "ascii": {},
    "cron": {"LC_ALL": "C"},
    # And neither of the two ways in which Python switches to UTF-8 by itself then.
    "locale-c": {"LC_ALL": "C", "PYTHONUTF8": "0", "PYTHONCOERCECLOCALE": "0"},
}


@pytest.fixture()
def aegis(tmp_path, monkeypatch, capfd):
    """Run the program on some terminal: ``(exit code, stdout as bytes, stderr)``."""
    data = tmp_path / "dane"
    # Neither of these two files is a matter of the terminal.
    config = Config(data_dir=data, use_scan_cache=False, auto_update_on_start=False)
    config.ensure_dirs()
    config.save()

    def start(*arguments: object, terminal: str = "cron", **streams) -> subprocess.Popen:
        ours = ("LC_", "LANG", "PYTHONIOENCODING", "PYTHONUTF8", "PYTHONUNBUFFERED")
        env = {name: value for name, value in os.environ.items() if not name.startswith(ours)}
        return subprocess.Popen(
            [sys.executable, "-m", "aegis", "--data-dir", str(data), *map(str, arguments)],
            cwd=ROOT, env={**env, **TERMINALS[terminal]}, stdin=subprocess.DEVNULL,
            **{"stdout": subprocess.PIPE, "stderr": subprocess.PIPE, **streams},
        )

    def run(*arguments: object, terminal: str) -> tuple[int, bytes, str]:
        if TERMINALS[terminal]:
            process = start(*arguments, terminal=terminal)
            out, err = process.communicate(timeout=60)
            return process.returncode, out, err.decode()
        with monkeypatch.context() as patch:
            patch.setattr(sys, "stdout", io.TextIOWrapper(io.BytesIO(), encoding=terminal))
            code = cli.main(["--data-dir", str(data), *map(str, arguments)])
            sys.stdout.flush()
            out = sys.stdout.buffer.getvalue()
        return code, out, "".join(capfd.readouterr())

    run.start, run.data = start, data                                # type: ignore[attr-defined]
    return run


@pytest.fixture()
def oddly_named(tmp_path, eicar_bytes) -> Path:
    folder = tmp_path / "stary dysk"
    folder.mkdir()
    try:
        for name in NAMES:
            with open(os.fsencode(folder) + b"/" + name, "wb") as handle:
                handle.write(eicar_bytes)
    except (OSError, ValueError):
        pytest.skip("ten system nie pozwala tak nazwać pliku")
    return folder


def text(out: bytes, terminal: str) -> str:
    return out.decode("cp1250" if terminal == "cp1250" else "utf-8")


# --------------------------------------------------------------------------
# Any name, any terminal
# --------------------------------------------------------------------------
@pytest.mark.parametrize("terminal", ["utf-8", "cp1250", "ascii", "locale-c"])
def test_every_threat_has_its_line_in_the_table(aegis, oddly_named, terminal):
    """The program gave up while printing, after the files had already been moved."""
    code, out, err = aegis("scan", oddly_named, terminal=terminal)
    said = text(out, terminal)
    assert (code, err) == (cli.EXIT_THREATS, ""), said
    assert "\x1b" not in said and "\u202e" not in said, "nazwa pliku steruje terminalem"
    table = said.split("Wykryte", 1)[1].split("Dlaczego")[0].splitlines()
    rows = [line for line in table if "EICAR" in line]
    assert len(rows) == len(NAMES) and all(str(oddly_named) in line for line in rows)
    columns = {line.index("EICAR") for line in rows} | {table[1].index("zagro")}
    assert len(columns) == 1, "kolumny się rozjechały"


@pytest.mark.parametrize("terminal", ["utf-8", "cp1250", "ascii", "cron"])
def test_json_tells_the_name_to_the_byte(aegis, oddly_named, terminal):
    code, out, err = aegis("scan", oddly_named, "--json", terminal=terminal)
    assert (code, err) == (cli.EXIT_THREATS, "")
    threats = json.loads(text(out, terminal))["threats"]
    assert {os.path.basename(os.fsencode(threat["path"])) for threat in threats} == set(NAMES)


def test_json_stays_readable_where_that_is_possible(aegis):
    said = text(aegis("status", "--json", terminal="utf-8")[1], "utf-8")
    assert "wyłączona" in said and "\\u" not in said


@pytest.mark.parametrize("terminal", ["utf-8", "cp1250", "ascii"])
def test_the_vault_can_be_listed(aegis, tmp_path, terminal):
    """Prepared by hand: how such a name gets into the vault is another matter."""
    entry = "0123456789abcdef"
    path = os.fsencode(tmp_path) + b"/" + NAMES[0]
    described = {
        "entry_id": entry, "original_path": path.decode("utf-8", "surrogateescape"),
        "vault_name": f"{entry}.aegis-quarantine", "size": 1, "sha256": "0" * 64,
        "threat_name": "Żółty.Wirus", "severity": "high", "quarantined_at": 1.0,
    }
    (aegis.data / "quarantine" / f"{entry}.json").write_text(
        json.dumps({"format": 2, "key": "00" * 32, "entry": described}), encoding="ascii"
    )
    code, out, err = aegis("quarantine", "list", terminal=terminal)
    assert (code, err) == (cli.EXIT_CLEAN, "") and "\\udcb3" in text(out, terminal)
    code, out, err = aegis("quarantine", "list", "--json", terminal=terminal)
    said = json.loads(text(out, terminal))
    assert (code, err, said) == (cli.EXIT_CLEAN, "", [{**described, "detections": [],
                                                       "original_mode": None}])


def refusal(number: int, text: str = "", **more) -> OSError:
    """What Python raises if the system refuses something."""
    exc = OSError(number, text or os.strerror(number), more.pop("path", None))
    for name, value in more.items():
        setattr(exc, name, value)
    return exc


@pytest.mark.parametrize(
    "trouble, reason",
    [
        (refusal(errno.EACCES), "brak uprawnień"),
        (refusal(errno.ENOSPC), "brak miejsca na dysku"),
        (refusal(errno.ENOENT, path="/dom/a"), "nie ma takiego pliku ani katalogu"),
        # Windows, which says it in the language of the system and has more reasons.
        (refusal(errno.EACCES, "Odmowa dostępu", winerror=5), "brak uprawnień"),
        (refusal(errno.EACCES, "The process cannot...", winerror=32), "używa go inny program"),
        # Said by Aegis itself, or by nobody else.
        (refusal(errno.EACCES, "Nie ruszam tego pliku."), "Nie ruszam tego pliku"),
        (refusal(errno.ENOTTY), os.strerror(errno.ENOTTY)),
        (OSError("bez numeru"), "bez numeru"),
        (ValueError("To nie jest lista."), "To nie jest lista"),
    ],
)
def test_the_reason_for_a_failure_is_in_polish(trouble, reason):
    assert reason_pl(trouble) == reason


def test_a_failure_nobody_was_prepared_for_says_where_it_was():
    assert trouble_pl(refusal(errno.EACCES, path="/dom/a.txt")) == "brak uprawnień: /dom/a.txt"
    assert trouble_pl(refusal(errno.EIO)) == "błąd odczytu lub zapisu na dysku"
    assert trouble_pl(refusal(errno.EBADF, path=7)) == os.strerror(errno.EBADF)
    assert trouble_pl(KeyError("x")) == "KeyError: 'x'", "samo 'x' nic nie mówi"


@pytest.mark.parametrize("command", ["status", "--help"])
def test_a_terminal_that_knows_no_polish_letters(aegis, command):
    code, out, err = aegis(command, terminal="locale-c")
    assert (code, err) == (cli.EXIT_CLEAN, "")
    out.decode("ascii")


def test_the_log_takes_any_name(config, bus, tmp_path, capfd):
    """Python printed a traceback on the terminal for every event that did not fit."""
    name = NAMES[0].decode("utf-8", "surrogateescape")
    with AegisController(config, bus) as controller:
        bus.publish(EventType.LOG, f"Do kwarantanny trafił plik {name}", level="warning")
        bus.publish(EventType.LOG, "plik x\n[2026-12-25 08:00:00] skanowanie: wszystko czyste")
        assert controller.export_log(str(tmp_path / "dziennik.log")) is True
    assert "Traceback" not in "".join(capfd.readouterr())
    for log in (config.log_path, tmp_path / "dziennik.log"):
        written = log.read_text(encoding="utf-8")
        assert "trafił plik \\udcb3\\udcf3d\\udcbc.com" in written
        assert "\n[2026-12-25 08:00:00]" not in written, "nazwa pliku dopisała się do dziennika"


def test_a_log_that_cannot_be_written_is_no_reason_for_tracebacks(config, bus, capfd):
    """On a full disk, for instance, or when the file belongs to root after ``sudo``."""
    config.log_path.mkdir()
    with AegisController(config, bus) as controller:
        bus.publish(EventType.LOG, "zdarzenie", level="warning")
        assert controller.log_history()[-1].message == "zdarzenie"
    assert "Traceback" not in "".join(capfd.readouterr())


# --------------------------------------------------------------------------
# Whoever is reading
# --------------------------------------------------------------------------
def test_a_reader_who_leaves_early_does_not_stop_the_work(aegis, tmp_path, eicar_bytes):
    """``aegis scan ... | head -1`` ended with an error message and code 2."""
    folder = tmp_path / "duzo"
    folder.mkdir()
    for number in range(30):                 # more to say than is held back in a buffer
        (folder / f"{'dluga-nazwa-' * 12}{number}.com").write_bytes(eicar_bytes)
    process = aegis.start("scan", folder, "--quarantine")
    with process.stderr:
        assert process.stdout.readline().startswith(b"Aegis")
        process.stdout.close()
        complaint = process.stderr.read()
    assert (process.wait(30), complaint) == (cli.EXIT_THREATS, b"")
    assert list(folder.iterdir()) == [], "praca ma być dokończona, choć nikt nie czyta"


def test_events_can_be_followed_in_a_file(aegis, tmp_path):
    """``aegis realtime > file`` said nothing before it ended."""
    watched, said = tmp_path / "pilnowane", tmp_path / "wyjscie.txt"
    watched.mkdir()
    with open(said, "wb") as out:
        process = aegis.start(
            "realtime", "--paths", watched, "--duration", "30", stdout=out, stderr=out
        )
    try:
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline and b"Ctrl+C" not in said.read_bytes():
            time.sleep(0.05)
        assert process.poll() is None and b"Ctrl+C" in said.read_bytes()
    finally:
        process.terminate()
        process.wait(15)
