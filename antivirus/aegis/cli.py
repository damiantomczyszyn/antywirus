"""Command line interface - ``python3 -m aegis <polecenie>``.

Exit codes are deliberately script friendly::

    0   wszystko czyste (lub operacja się udała)
    1   znaleziono zagrożenia
    2   błąd (zły argument, niedostępny moduł, awaria operacji) - także wtedy, gdy
        nic nie znaleziono, ale części plików nie udało się odczytać albo skanowanie
        przerwano

Every user facing string is Polish; docstrings and comments stay English per
the integration contract.  ``--json`` switches the output to machine readable
JSON built from the models' own ``to_dict()`` methods.
"""

from __future__ import annotations

import argparse
import errno
import json
import os
import queue
import re
import signal
import sys
import threading
import time
from pathlib import Path
from typing import Any, NoReturn, Sequence

from . import __version__
from .config import Config
from .engine.verdict import explain, trouble_pl
from .events import Event, EventType
from .gui.controller import (
    LAYER_LABELS_PL, MANY_UNCHECKED, SEVERITY_LABELS_PL, SUBSYSTEM_LABELS_PL, AegisController,
    one_line,
)
from .models import ActionKind, FileVerdict, Severity

__all__ = ["main", "build_parser"]

EXIT_CLEAN = 0
EXIT_THREATS = 1
EXIT_ERROR = 2

PROG = "python3 -m aegis"

LEVEL_MARK: dict[str, str] = {
    "info": "i",
    "success": "+",
    "warning": "!",
    "error": "x",
}

#: What was done about a file.
ACTIONS_PL: dict[ActionKind, str] = {
    ActionKind.QUARANTINE: "kwarantanna",
    ActionKind.DELETE: "usunięcie",
    ActionKind.REPORT: "zgłoszenie",
}

#: What running protection says about itself in its mark, see ``AegisController.guards``.
GUARD_FIGURES: tuple[tuple[str, str], ...] = (
    ("scanned", "przeskanowane pliki"),
    ("unchecked", "jeszcze niesprawdzone nowe pliki"),
    ("threats", "wykryte zagrożenia"),
    ("behavior_alerts", "alerty behawioralne"),
)

#: Whoever presses Ctrl+C again after this long is tired of waiting for a tidy end.
_PATIENCE_SEC = 3.0

#: Events worth echoing while realtime protection runs in the foreground.
REALTIME_EVENTS: frozenset[EventType] = frozenset(
    {
        EventType.THREAT_FOUND,
        EventType.BEHAVIOR_ALERT,
        EventType.ACTION_TAKEN,
        EventType.REALTIME_STARTED,
        EventType.REALTIME_STOPPED,
        EventType.LOG,
    }
)


# --------------------------------------------------------------------------
# Output helpers
# --------------------------------------------------------------------------
#: Whoever was reading has gone: ``head`` has seen enough, or the terminal was closed.
_NOBODY_READS = {errno.EPIPE, errno.EIO} | ({errno.EINVAL} if os.name == "nt" else set())


def _prepare_output() -> None:
    """Let nothing that is to be printed stop the program.

    A file name need not be valid in any encoding, and a terminal may know nothing but
    ASCII.  Python would give up with an error, possibly after files have been moved.
    So whatever does not fit is spelled out instead (``\\udcb3``, ``\\u0142``).

    A line goes out as soon as it is complete, or a file that is to be watched while
    protection runs would stay empty until the end.
    """
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="backslashreplace", line_buffering=True)
        except (AttributeError, OSError, ValueError):     # replaced by something simpler
            pass


def _out(text: str = "") -> None:
    _write(sys.stdout, text)


def _err(text: str) -> None:
    _write(sys.stderr, text)


def _write(stream: Any, text: str) -> None:
    """Print, but finish the work in any case if there is nobody left to read about it."""
    try:
        print(text, file=stream)
    except OSError as exc:
        if exc.errno not in _NOBODY_READS:
            raise
        nowhere = os.open(os.devnull, os.O_WRONLY)
        os.dup2(nowhere, stream.fileno())
        os.close(nowhere)


def _shown(value: Any) -> str:
    """*value* on a single line, exactly the way it is going to appear."""
    encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
    return one_line(value).encode(encoding, "backslashreplace").decode(encoding)


class _InGoodTime:
    """Ctrl+C, `kill` or a closed terminal, at a moment that suits us.

    An exception out of nowhere can strike when a lock has just been taken.  It is never
    given back then, and whoever needs it next waits for ever: ourselves, on our way out.
    Nor must it cut short what is done there.  A closed terminal says so twice, and programs
    that are only on trial have to be let go first.
    """

    def __init__(self) -> None:
        self._told = 0.0                      # when
        self._before: dict[int, Any] = {}

    def __enter__(self) -> _InGoodTime:
        if threading.current_thread() is threading.main_thread():
            for name in ("SIGINT", "SIGTERM", "SIGHUP"):
                number = getattr(signal, name, None)
                if number and signal.getsignal(number) is signal.default_int_handler:
                    self._before[number] = signal.signal(number, self._take_note)
        return self

    def __exit__(self, *_: object) -> None:
        for number, handler in self._before.items():
            signal.signal(number, handler)

    def _take_note(self, number: int, _frame: Any) -> None:
        now = time.monotonic()
        if not self._told:
            self._told = now
        elif number == signal.SIGINT and now - self._told > _PATIENCE_SEC:
            raise KeyboardInterrupt

    def now(self) -> None:
        """Nothing is in the middle of anything here."""
        if self._told:
            raise KeyboardInterrupt


def _dump_json(payload: Any) -> None:
    """Print JSON, readable where the stream allows it.

    Otherwise JSON has to do the escaping itself: what a stream would make of a letter it
    does not know (``\\xf3``) is not valid there.  A name that is no valid UTF-8 is given
    as Python sees it, so ``os.fsencode()`` turns it back into the exact bytes.
    """
    text = json.dumps(payload, ensure_ascii=False, indent=2, default=str)
    try:
        text.encode(getattr(sys.stdout, "encoding", None) or "utf-8")
    except UnicodeEncodeError:
        text = json.dumps(payload, ensure_ascii=True, indent=2, default=str)
    _out(text)


def _interactive(stream: Any = None) -> bool:
    """Does somebody look at what is written to it?"""
    try:
        return (stream or sys.stdout).isatty()
    except Exception:  # noqa: BLE001
        return False


def _confirmed(question: str) -> bool | None:
    """The user's answer, or ``None`` if there is nobody to ask.

    Only the keyboard counts.  stdout may well lead to a file while the user sits in
    front of the terminal, which is why the question goes to stderr.
    """
    try:
        if not sys.stdin.isatty():
            return None
    except (AttributeError, ValueError):          # started without stdin, or it is closed
        return None
    print(f"{question} [t/N]", end=" ", file=sys.stderr, flush=True)
    return sys.stdin.readline().strip().lower() in ("t", "tak", "y", "yes")


def _table(headers: Sequence[str], rows: Sequence[Sequence[Any]], indent: str = "  ") -> str:
    """Render a fixed width table; empty input renders as a dash."""
    if not rows:
        return f"{indent}(brak)"
    heads = [_shown(head) for head in headers]
    cells = [[_shown(value) for value in row] for row in rows]
    widths = [len(head) for head in heads]
    for row in cells:
        for index, value in enumerate(row):
            if index < len(widths):
                widths[index] = max(widths[index], len(value))
    lines = [indent + "  ".join(head.ljust(widths[i]) for i, head in enumerate(heads)).rstrip()]
    lines.append(indent + "  ".join("-" * width for width in widths))
    for row in cells:
        lines.append(
            indent + "  ".join(value.ljust(widths[i]) for i, value in enumerate(row)).rstrip()
        )
    return "\n".join(lines)


def _fmt_size(size: int | float | None) -> str:
    """Human readable byte count (the GUI uses the same wording)."""
    try:
        value = float(size or 0)
    except (TypeError, ValueError):
        return "0 B"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} TB"


def _fmt_time(value: float | None) -> str:
    if not value:
        return "nigdy"
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(float(value)))
    except (OSError, OverflowError, ValueError):
        return "nieznana"


def _format_event(event: Event) -> str:
    mark = LEVEL_MARK.get(event.level, "i")
    stamp = time.strftime("%H:%M:%S", time.localtime(event.timestamp))
    return f"[{stamp}] [{mark}] {_shown(event.message or event.type.value)}"


def _severity_label(value: Any) -> str:
    try:
        return SEVERITY_LABELS_PL[Severity(value)]
    except (ValueError, KeyError):
        return str(value)


# --------------------------------------------------------------------------
# Argument parser
# --------------------------------------------------------------------------
#: What argparse may find fault with.  It knows no language but English, and there is no
#: catalogue in which it would look up another one.
_MISTAKES_PL = (
    (r"^argument ", ""),
    (r"invalid choice: '(.+?)'(?:, maybe you meant .+\?)? \(choose from (.+)\)$",
     lambda found: f"nie ma czegoś takiego jak „{found[1]}”; do wyboru: "
     + found[2].replace("'", "")),
    (r"^unrecognized arguments: ", "nieznane argumenty: "),
    (r"^ambiguous option: (\S+) could match ", r"\1 pasuje do kilku opcji: "),
    (r"^the following arguments are required: ", "brakuje: "),
    (r"expected (at least )?one argument$", "brakuje wartości"),
    (r"invalid float value: '(.*)'$", r"„\1” nie jest liczbą"),
    (r"invalid int value: '(.*)'$", r"„\1” nie jest liczbą całkowitą"),
    (r"ignored explicit argument '(.*)'$", r"nie przyjmuje wartości, a podano „\1”"),
    (r"not allowed with argument (.+)$", r"nie łączy się z \1"),
)


class _Usage(argparse.HelpFormatter):
    def add_usage(self, usage: Any, actions: Any, groups: Any, prefix: str | None = None) -> None:
        super().add_usage(usage, actions, groups, "użycie: " if prefix is None else prefix)


class _Parser(argparse.ArgumentParser):
    """What the user reads if he asks for help or makes a mistake, in Polish as well."""

    def __init__(self, **options: Any) -> None:
        super().__init__(add_help=False, formatter_class=_Usage, **options)
        self._positionals.title, self._optionals.title = "argumenty", "opcje"
        self.add_argument("-h", "--help", action="help", help="pokaż tę pomoc i wyjdź")

    def error(self, message: str) -> NoReturn:
        for english, polish in _MISTAKES_PL:
            message = re.sub(english, polish, message)
        self.print_usage(sys.stderr)
        self.exit(EXIT_ERROR, f"{self.prog}: {message}\n")


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog=PROG,
        description="Aegis AV — hybrydowy skaner antywirusowy (wiersz poleceń).",
        epilog="Przykład: %(prog)s scan ~/Pobrane --quarantine",
    )
    parser.add_argument(
        "--version", action="version", version=f"Aegis AV {__version__}", help="pokaż wersję i wyjdź"
    )
    parser.add_argument(
        "--data-dir",
        metavar="KATALOG",
        default=None,
        help="katalog danych programu (domyślnie ~/.aegis)",
    )
    parser.add_argument("--quiet", "-q", action="store_true", help="nie pokazuj postępu")

    sub = parser.add_subparsers(dest="command", metavar="POLECENIE")

    # -- scan ----------------------------------------------------------
    scan = sub.add_parser("scan", help="przeskanuj pliki lub katalogi")
    scan.add_argument("paths", nargs="*", metavar="ŚCIEŻKA", help="pliki i katalogi do skanowania")
    recursive = scan.add_mutually_exclusive_group()
    recursive.add_argument(
        "--recursive", dest="recursive", action="store_true", default=True,
        help="wchodź w podkatalogi (domyślnie)",
    )
    recursive.add_argument(
        "--no-recursive", dest="recursive", action="store_false", help="tylko wskazany poziom"
    )
    scan.add_argument("--quick", action="store_true", help="szybkie skanowanie katalogów użytkownika")
    scan.add_argument("--full", action="store_true", help="pełne skanowanie całego systemu")
    scan.add_argument("--json", action="store_true", help="wynik w formacie JSON")
    scan.add_argument(
        "--quarantine", action="store_true",
        help="przenieś wykryte zagrożenia do kwarantanny (prócz plików, przeciw którym są "
        "same poszlaki)",
    )

    # -- realtime ------------------------------------------------------
    realtime = sub.add_parser(
        "realtime", help="ochrona w czasie rzeczywistym (do przerwania Ctrl+C)"
    )
    realtime.add_argument(
        "--paths", nargs="+", metavar="KATALOG", default=None, help="katalogi do pilnowania"
    )
    realtime.add_argument(
        "--duration",
        type=float,
        default=None,
        metavar="SEKUNDY",
        help="zatrzymaj się automatycznie po N sekundach",
    )
    realtime.add_argument("--json", action="store_true", help="podsumowanie w formacie JSON")

    # -- update --------------------------------------------------------
    update = sub.add_parser("update", help="zaktualizuj bazę wirusów ze źródeł threat intel")
    update.add_argument(
        "--feed", action="append", metavar="ID", default=None, help="tylko wskazane źródło (można powtórzyć)"
    )
    update.add_argument("--force", action="store_true", help="pobierz nawet jeśli nic się nie zmieniło")
    update.add_argument("--json", action="store_true", help="wynik w formacie JSON")

    # -- db ------------------------------------------------------------
    db = sub.add_parser("db", help="operacje na bazie sygnatur")
    db_sub = db.add_subparsers(dest="db_command", metavar="PODPOLECENIE")
    db_stats = db_sub.add_parser("stats", help="statystyki bazy")
    db_stats.add_argument("--json", action="store_true", help="wynik w formacie JSON")
    db_export = db_sub.add_parser("export", help="wyeksportuj wskaźniki do pliku JSON")
    db_export.add_argument("path", metavar="PLIK")
    db_export.add_argument("--json", action="store_true", help="wynik w formacie JSON")
    db_import = db_sub.add_parser("import", help="zaimportuj wskaźniki z pliku JSON")
    db_import.add_argument("path", metavar="PLIK")
    db_import.add_argument("--json", action="store_true", help="wynik w formacie JSON")
    db_remove = db_sub.add_parser(
        "remove", help="usuń z bazy wszystko z jednego źródła, na przykład import"
    )
    db_remove.add_argument("source", metavar="ŹRÓDŁO", help="nazwa taka, jak w `db stats`")
    db_remove.add_argument("--json", action="store_true", help="wynik w formacie JSON")
    db_sources = db_sub.add_parser("sources", help="pokaż źródła i które z nich są włączone")
    db_sources.add_argument("--json", action="store_true", help="wynik w formacie JSON")
    for name, text in (
        ("enable", "włącz źródła, żeby pobierała je każda aktualizacja"),
        ("disable", "wyłącz źródła i usuń z bazy listy, które podają"),
    ):
        command = db_sub.add_parser(name, help=text)
        command.add_argument(
            "sources", nargs="+", metavar="ŹRÓDŁO", help="nazwa taka, jak w `db sources`"
        )
        command.add_argument("--json", action="store_true", help="wynik w formacie JSON")

    # -- quarantine ----------------------------------------------------
    quarantine = sub.add_parser("quarantine", help="zarządzaj kwarantanną")
    q_sub = quarantine.add_subparsers(dest="quarantine_command", metavar="PODPOLECENIE")
    q_list = q_sub.add_parser("list", help="pokaż zawartość kwarantanny")
    q_list.add_argument("--json", action="store_true", help="wynik w formacie JSON")
    q_restore = q_sub.add_parser("restore", help="przywróć plik z kwarantanny")
    q_restore.add_argument("entry_id", metavar="ID")
    q_restore.add_argument(
        "--no-trust", dest="trust", action="store_false",
        help="nie zapamiętuj pliku jako zaufanego (zostanie znów wykryty)",
    )
    q_restore.add_argument("--json", action="store_true", help="wynik w formacie JSON")
    q_delete = q_sub.add_parser("delete", help="usuń trwale wpis z kwarantanny")
    q_delete.add_argument("entry_id", metavar="ID")
    q_delete.add_argument("--json", action="store_true", help="wynik w formacie JSON")
    q_purge = q_sub.add_parser("purge", help="wyczyść całą kwarantannę")
    q_purge.add_argument("--yes", "-y", action="store_true", help="nie pytaj o potwierdzenie")
    q_purge.add_argument("--json", action="store_true", help="wynik w formacie JSON")

    # -- suspended programs --------------------------------------------
    suspended = sub.add_parser(
        "suspended", help="programy wstrzymane za podejrzane zachowanie: zakończ je albo wznów"
    )
    s_sub = suspended.add_subparsers(dest="suspended_command", metavar="PODPOLECENIE")
    s_list = s_sub.add_parser("list", help="pokaż programy czekające na decyzję")
    s_list.add_argument("--json", action="store_true", help="wynik w formacie JSON")
    for name, text in (
        ("end", "zakończ program i przenieś jego plik do kwarantanny"),
        ("resume", "wznów program - znam go i mu ufam"),
    ):
        command = s_sub.add_parser(name, help=text)
        command.add_argument("pid", metavar="PID", type=int)
        command.add_argument("--json", action="store_true", help="wynik w formacie JSON")

    # -- status / gui --------------------------------------------------
    status = sub.add_parser("status", help="pokaż stan ochrony")
    status.add_argument("--json", action="store_true", help="wynik w formacie JSON")

    sub.add_parser("gui", help="uruchom okno programu (Tkinter)")

    return parser


# --------------------------------------------------------------------------
# Controller construction
# --------------------------------------------------------------------------
def _build_config(args: argparse.Namespace) -> Config:
    """Load settings, honouring ``--data-dir``.

    With the flag we read ``<katalog>/config.json`` when it exists but keep the
    directory the user asked for, so the real ``~/.aegis`` is never touched.
    """
    if getattr(args, "data_dir", None):
        root = Path(args.data_dir).expanduser()
        candidate = root / "config.json"
        if candidate.is_file():
            config = Config.load(candidate)
            config.data_dir = root
            return config
        return Config(data_dir=root)
    return Config.load()


def _report_notices(controller: AegisController, told: set[str]) -> None:
    """Say what the user has to know about our own files, unless it has been *told* already.

    What a job writes may end up nowhere, so there the next one gets to hear it as well.
    """
    for notice in controller.notices():
        if notice not in told:
            told.add(notice)
            _err(f"Uwaga: {_shown(notice)}")
    if _interactive(sys.stderr):
        controller.notices_seen()


def _report_degraded(controller: AegisController, json_mode: bool, told: set[str]) -> None:
    if json_mode:
        return
    _report_notices(controller, told)
    if controller.degraded:
        _err(
            "Uwaga: tryb ograniczony — niedostępne moduły: "
            + ", ".join(SUBSYSTEM_LABELS_PL.get(key, key) for key in controller.missing_subsystems())
        )


# --------------------------------------------------------------------------
# scan
# --------------------------------------------------------------------------
def _cmd_scan(controller: AegisController, args: argparse.Namespace) -> int:
    if args.quick:
        paths = controller.quick_scan_paths()
    elif args.full:
        paths = controller.full_scan_paths()
    else:
        paths = [str(p) for p in (args.paths or [])]
    if not paths:
        _err("Podaj przynajmniej jedną ścieżkę albo użyj --quick / --full.")
        return EXIT_ERROR

    missing = [p for p in paths if not os.path.exists(p)]
    if missing and not args.json:
        for path in missing:
            _err(f"Ostrzeżenie: ścieżka nie istnieje: {_shown(path)}")

    if not args.json:
        _out("Aegis AV — skanowanie")
        _out(_table(["cel"], [[p] for p in paths]))
        _out()

    if not controller.start_scan(paths, recursive=args.recursive, keep_clean=args.json):
        _err("Nie udało się rozpocząć skanowania (zobacz dziennik).")
        return EXIT_ERROR

    show_progress = not args.json and not args.quiet and _interactive()
    try:
        with _InGoodTime() as interruption:
            while not controller.wait_for_scan(0.2):
                interruption.now()
                if show_progress:
                    progress = controller.scan_progress()
                    total = progress.get("total")
                    done = progress.get("done", 0)
                    counter = f"{done}/{total}" if total else str(done)
                    current = _shown(os.path.basename(str(progress.get("current", ""))))[:48]
                    sys.stdout.write(f"\r  skanowanie {counter} — {current:<48}")
                    sys.stdout.flush()
    except KeyboardInterrupt:
        controller.cancel_scan()
        controller.wait_for_scan(15.0)
    finally:
        if show_progress:
            sys.stdout.write("\r" + " " * 78 + "\r")
            sys.stdout.flush()

    result = controller.last_scan()
    if result is None:
        _err("Skanowanie nie zwróciło wyniku (zobacz dziennik).")
        return EXIT_ERROR

    verdicts = [v for v in getattr(result, "verdicts", None) or [] if isinstance(v, FileVerdict)]
    threats = [v for v in verdicts if v.is_threat and v.severity is not Severity.LOW]
    # Weak hints alone: worth a look, not worth an alarm.  The window sees it like that.
    suspicious = [v for v in verdicts if v.severity is Severity.LOW]
    unread = [v for v in verdicts if v.error]
    # What is left out on the way does not matter to the exit code, as long as it is named.
    # But 0 must not be the answer to whoever has asked about just this file.
    by_name = [] if args.quick or args.full else [os.path.abspath(path) for path in paths]
    unchecked = [v for v in verdicts if v.skipped and os.path.abspath(v.path) in by_name]
    cancelled = bool(getattr(result, "cancelled", False))
    incomplete = bool(unread or unchecked or missing or cancelled)
    exit_code = EXIT_THREATS if threats else EXIT_ERROR if incomplete else EXIT_CLEAN
    actions: list[Any] = []
    if args.quarantine and (threats or suspicious):
        actions = controller.handle_threats(
            [*threats, *suspicious], action=ActionKind.QUARANTINE
        )

    if args.json:
        _dump_json(
            {
                "paths": paths,
                "recursive": bool(args.recursive),
                "cancelled": cancelled,
                "stats": {
                    **getattr(getattr(result, "stats", None), "to_dict", dict)(),
                    "threats_found": len(threats),
                },
                "threats": [v.to_dict() for v in threats],
                "suspicious": [v.to_dict() for v in suspicious],
                "verdicts": [v.to_dict() for v in verdicts],
                "actions": [a.to_dict() for a in actions if hasattr(a, "to_dict")],
                "notices": controller.notices(),
                "exit_code": exit_code,
            }
        )
    else:
        if cancelled:
            _out("Przerwano skanowanie na żądanie użytkownika.")
        _print_scan_summary(
            result, threats, suspicious, unread, unchecked, actions,
            controller.config.max_file_size,
        )

    return exit_code


def _what_was_found(verdict: FileVerdict) -> list[Any]:
    layers = sorted({d.layer for d in verdict.detections}, key=lambda layer: layer.value)
    return [
        verdict.path,
        verdict.threat_name or "nieznane",
        "+".join(LAYER_LABELS_PL.get(layer, layer.value) for layer in layers) or "-",
        f"{verdict.score:.1f}",
        _severity_label(verdict.severity),
    ]


def _print_scan_summary(
    result: Any,
    threats: Sequence[FileVerdict],
    suspicious: Sequence[FileVerdict],
    unread: Sequence[FileVerdict],
    unchecked: Sequence[FileVerdict],
    actions: Sequence[Any],
    limit: int,
) -> None:
    stats = getattr(result, "stats", None)
    _out("Podsumowanie skanowania")
    _out(
        _table(
            ["pozycja", "wartość"],
            [
                ["przeskanowane pliki", int(getattr(stats, "files_scanned", 0) or 0)],
                ["pominięte pliki", int(getattr(stats, "files_skipped", 0) or 0)],
                ["sprawdzone częściowo", int(getattr(stats, "files_incomplete", 0) or 0)],
                ["przeczytane dane", _fmt_size(getattr(stats, "bytes_scanned", 0))],
                ["wykryte zagrożenia", len(threats)],
                ["podejrzane pliki", len(suspicious)],
                ["błędy", int(getattr(stats, "errors", 0) or 0)],
                ["czas", f"{float(getattr(stats, 'duration', 0.0) or 0.0):.2f} s"],
                ["przerwane", "tak" if getattr(result, "cancelled", False) else "nie"],
            ],
        )
    )
    _out()

    partly = [
        v for v in getattr(result, "verdicts", None) or []
        if isinstance(v, FileVerdict) and v.incomplete
    ]
    left_out, too_big = getattr(result, "left_out", []), getattr(result, "too_big", [])
    others = [v for v in unchecked if not (v.error or v in left_out or v in too_big)]
    for heading, reasons in (
        ("Nie sprawdzono, bo nie dało się odczytać", [[v.path, v.error] for v in unread]),
        (
            "Nie sprawdzono, bo są za duże",
            [[v.path, f"{_fmt_size(v.size)}, limit {_fmt_size(limit)}"] for v in too_big],
        ),
        ("Nie sprawdzono", [[v.path, v.skipped] for v in others]),
        ("Pominięto zgodnie z ustawieniami", [[v.path, v.skipped] for v in left_out]),
        ("Sprawdzono tylko częściowo", [[v.path, v.incomplete] for v in partly]),
    ):
        if reasons:
            _out(f"{heading}: {len(reasons)}")
            reasons.sort()                       # they come in the order they were done
            if len(reasons) > 20:
                reasons[20:] = [["...", f"i jeszcze {len(reasons) - 20}"]]
            _out(_table(["ścieżka", "powód"], reasons))
            _out()

    for heading, found in (
        ("Wykryte zagrożenia", threats), ("Podejrzane pliki, poziom niski", suspicious)
    ):
        if found:
            _out(f"{heading}: {len(found)}")
            _out(
                _table(
                    ["ścieżka", "zagrożenie", "warstwa", "wynik", "poziom"],
                    [_what_was_found(verdict) for verdict in found],
                )
            )
            _out()

    if threats or suspicious:
        _out("Dlaczego — rozbicie analizy hybrydowej")
        for verdict in [*threats, *suspicious]:
            _out(f"  === {_shown(verdict.path)} ===")
            for line in explain(verdict.detections).splitlines():
                _out(f"    {_shown(line)}")
            _out()

    if actions:
        _out("Wykonane akcje")
        _out(
            _table(
                ["akcja", "obiekt", "wynik", "szczegóły"],
                [
                    [
                        ACTIONS_PL.get(action.kind, str(action.kind)),
                        getattr(action, "target", ""),
                        "ok" if getattr(action, "ok", False) else "błąd",
                        f'{getattr(action, "detail", "")} {getattr(action, "note", "")}'.strip(),
                    ]
                    for action in actions
                ],
            )
        )
        _out()

    if not threats:
        if not int(getattr(stats, "files_scanned", 0) or 0):
            _out("Nie sprawdzono żadnego pliku.")
        elif getattr(result, "cancelled", False):
            _out("W sprawdzonej części nie znaleziono zagrożeń; reszty nie sprawdzono.")
        elif unread:
            _out("W plikach, które udało się odczytać, nie znaleziono zagrożeń.")
        elif too_big:
            _out("W sprawdzonych plikach nie znaleziono zagrożeń.")
        elif partly:
            _out("Nie znaleziono zagrożeń, ale nie wszystko dało się sprawdzić.")
        elif left_out:
            _out("Nie znaleziono zagrożeń w tym, czego nie wykluczają ustawienia.")
        elif suspicious:
            _out("Nie znaleziono zagrożeń, a tylko poszlaki w wymienionych plikach.")
        else:
            _out("Nie znaleziono zagrożeń. Obiekty czyste.")


# --------------------------------------------------------------------------
# realtime
# --------------------------------------------------------------------------
def _cmd_realtime(controller: AegisController, args: argparse.Namespace) -> int:
    with _InGoodTime() as interruption:
        return _keep_guard(controller, args, interruption)


def _keep_guard(
    controller: AegisController, args: argparse.Namespace, interruption: _InGoodTime
) -> int:
    if args.paths:
        controller.config.realtime_paths = [str(p) for p in args.paths]

    token, events = controller.bus.listen()
    status: dict[str, Any] = {}

    def take_note(event: Event) -> None:
        if not args.json and event.type in REALTIME_EVENTS:
            _out(_format_event(event))

    try:
        if not controller.set_realtime(True):
            _err("Nie udało się włączyć ochrony w czasie rzeczywistym.")
            while not events.empty():
                event = events.get()
                if event.level in ("warning", "error"):
                    _err(f"  {_shown(event.message)}")
            return EXIT_ERROR
        status = controller.realtime_status()
        if not args.json:
            missing, uncovered = status.get("missing") or [], status.get("uncovered") or []
            folders = [
                f"{path} (jeszcze nie istnieje)" if path in missing
                else f"{path} (za dużo plików, żeby pilnować wszystkich)" if path in uncovered
                else path
                for path in status.get("paths", [])
            ]
            behavior = "tak" if controller.behavior_status()["available"] else "nie"
            _out("Ochrona w czasie rzeczywistym — włączona")
            _out(
                _table(
                    ["pozycja", "wartość"],
                    [
                        ["mechanizm", status.get("backend", "?")],
                        ["pilnowane katalogi", ", ".join(folders)],
                        ["akcja przy wykryciu", status.get("action_label", "?")],
                        ["analiza behawioralna", behavior],
                        ["monitor procesów", controller.procmon_status().get("backend", "?")],
                    ],
                )
            )
            _out("Naciśnij Ctrl+C, aby zakończyć.")
            _out()

        deadline = time.monotonic() + args.duration if args.duration else None
        next_update = time.monotonic()
        while True:
            interruption.now()
            if deadline is not None and time.monotonic() >= deadline:
                break
            if deadline is None and time.monotonic() >= next_update:
                next_update = time.monotonic() + 600.0
                controller.update_if_due()
            controller.keep_mark()
            try:
                take_note(events.get(timeout=0.25))
            except queue.Empty:
                continue
    except KeyboardInterrupt:
        if not args.json:
            _out()
            _out("Zatrzymywanie ochrony...")
    finally:
        in_the_end = controller.realtime_status()          # while there is somebody to ask
        controller.set_realtime(False)
        controller.bus.unsubscribe(token)
    while not events.empty():                # some things are only settled at the very end
        take_note(events.get())

    waiting = controller.suspended_rows()
    missing, uncovered = in_the_end["missing"], in_the_end["uncovered"]
    # Programs as well as files, like in the window.
    data = controller.dashboard()
    counts = data["counts"]
    summary = {
        "suspended": waiting,
        "unhandled": data["unhandled"],
        "threats": counts["threats"],
        "behavior_alerts": counts["behavior_alerts"],
        "backend": status.get("backend", "?"),
        "paths": status.get("paths", []),
        "missing": missing,
        "uncovered": uncovered,
    }
    if args.json:
        _dump_json(summary)
    else:
        _out()
        _out(
            _table(
                ["pozycja", "wartość"],
                [
                    ["wykryte zagrożenia", counts["threats"]],
                    ["alerty behawioralne", counts["behavior_alerts"]],
                    *(["nieistniejący katalog", path] for path in missing),
                    *(["za dużo plików, żeby pilnować wszystkich", path] for path in uncovered),
                ],
            )
        )
        if waiting:
            _out()
            _print_suspended(controller, waiting)
            if any(row["running"] for row in waiting):
                _out()
                _out("  Od teraz nikt nie pilnuje, żeby się nie obudziły - zdecyduj od razu.")
        _print_unhandled(data)
    return EXIT_THREATS if counts["threats"] or waiting else EXIT_CLEAN


# --------------------------------------------------------------------------
# suspended programs
# --------------------------------------------------------------------------
def _print_suspended(controller: AegisController, rows: Sequence[dict[str, Any]]) -> None:
    _out(f"Programy czekające na decyzję: {len(rows)}")
    _out(
        _table(
            ["PID", "program", "rozpoznanie", "od", "stan"],
            [
                [
                    r["pid"], r["program"] or r["cmdline"][:60] or r["name"], r["threat"],
                    r["since"], r["state"],
                ]
                for r in rows
            ],
        )
    )
    for row in rows:
        _out()
        for line in row["reasons"]:
            _out(f"  [{row['pid']}] {_shown(line)}")
        if row["at_large"]:
            _out(f"  [{row['pid']}] Nie zatrzymano go: {_shown(row['at_large'])}")
        lost, number, rest = controller.lost_to(row)
        if lost:
            _out(f"  [{row['pid']}] Zniszczone pliki ({number}):")
            for line in [*lost, rest]:
                if line:
                    _out(f"      {_shown(line)}")
    if known := [row for row in rows if row["pid"]]:
        _out()
        _out(f"  Zakończ:  {PROG} suspended end PID")
        _out(f"  Wznów:    {PROG} suspended resume PID")
        if not all(row["running"] or row["again"] for row in known):
            _out("  Program, który już nie działa, straci plik (end) albo go zachowa (resume).")
        if any(row["ends"] for row in known):
            _out("  Przy kim stoi godzina, tego Aegis wtedy sam zakończy, chyba że go wznowisz.")
        if not all(row["certain"] for row in known):
            _out("  Kogo nie dało się zatrzymać i sprawdzić, ten jest tylko podejrzany.")
    if len(known) < len(rows):
        _out()
        _out("  Pod numerem 0 jest sprawca, którego nie udało się ustalić. Może dalej działać, więc")
        _out("  przeskanuj komputer. Gdy już o tym wiesz, zdejmij ten wpis z listy:")
        _out(f"    {PROG} suspended resume 0")


def _print_unhandled(data: dict[str, Any]) -> None:
    """Files that something has been found in and nothing has been done about."""
    rows, number = data["unhandled"][:20], data["counts"]["outstanding"]
    if not rows:
        return
    _out()
    _out(f"Pliki czekające na decyzję: {number}")
    listed = [
        [row["path"], row["threat"], _severity_label(row["severity"]), row["since"]] for row in rows
    ]
    if number > len(rows):
        listed.append(["...", f"i jeszcze {number - len(rows)}", "", ""])
    _out(_table(["plik", "zagrożenie", "poziom", "od"], listed))
    _out()
    _out(f"  Zabierz do kwarantanny:  {PROG} scan PLIK --quarantine")


def _cmd_suspended(controller: AegisController, args: argparse.Namespace) -> int:
    command = getattr(args, "suspended_command", None) or "list"
    if command == "list":
        rows = controller.suspended_rows()
        if getattr(args, "json", False):
            _dump_json(rows)
        elif rows:
            _print_suspended(controller, rows)
        else:
            _out("Żaden program nie czeka na decyzję.")
        return EXIT_THREATS if rows else EXIT_CLEAN

    results = (
        controller.end_suspended(args.pid)
        if command == "end" else [controller.resume_suspended(args.pid)]
    )
    if args.json:
        _dump_json([result.to_dict() for result in results])
    else:
        for result in results:
            (_out if result.ok else _err)(_shown(result.describe()))
    return EXIT_CLEAN if results and all(result.ok for result in results) else EXIT_ERROR


# --------------------------------------------------------------------------
# update
# --------------------------------------------------------------------------
def _cmd_update(controller: AegisController, args: argparse.Namespace) -> int:
    feeds = list(args.feed) if args.feed else None
    if not args.json:
        target = ", ".join(feeds) if feeds else "wszystkie włączone źródła"
        _out(f"Aktualizacja bazy wirusów — {target}")

    if not controller.update_database(feeds, force=bool(args.force)):
        _err("Nie udało się rozpocząć aktualizacji bazy.")
        return EXIT_ERROR

    show_progress = not args.json and not args.quiet and _interactive()
    interrupted = False
    with _InGoodTime() as interruption:
        try:
            while not controller.wait_for_update(0.5):
                interruption.now()
                if show_progress:
                    sys.stdout.write(".")
                    sys.stdout.flush()
        except KeyboardInterrupt:
            interrupted = True
            if not args.json:
                _out()
                _out("Przerwano — czekam na zakończenie pobierania...")
            controller.wait_for_update(30.0)
    if show_progress:
        _out()

    results = controller.last_update_results()
    stats = controller.db_stats()
    failed = [r for r in results if not getattr(r, "ok", False)]

    if args.json:
        _dump_json(
            {
                "feeds": [r.to_dict() for r in results if hasattr(r, "to_dict")],
                "db": stats,
                "notices": controller.notices(),
                "ok": not failed and not interrupted,
            }
        )
    else:
        rows = [
            [
                getattr(r, "feed_id", "?"),
                "ok" if getattr(r, "ok", False) else "błąd",
                getattr(r, "count", 0),
                getattr(r, "added", 0),
                getattr(r, "updated", 0),
                "tak" if getattr(r, "skipped_unchanged", False) else "nie",
                getattr(r, "error", "") or "",
            ]
            for r in results
        ]
        _out(
            _table(
                ["źródło", "status", "wskaźniki", "nowe", "zmienione", "bez zmian", "błąd"], rows
            )
        )
        _out()
        _out(f"Baza wirusów: wersja {stats.get('version', '?')}, wskaźników {stats.get('total', 0)}.")
        if not feeds and (shut := controller.unused_key()):
            _out()
            _out(
                "Masz klucz abuse.ch, ale źródła, które otwiera, są wyłączone: "
                f"{', '.join(row['short_name'] for row in shut)}. Włącza je polecenie:"
            )
            _out(f"  {PROG} db enable {' '.join(row['id'] for row in shut)}")
    return EXIT_ERROR if failed or interrupted else EXIT_CLEAN


# --------------------------------------------------------------------------
# db
# --------------------------------------------------------------------------
def _failed(controller: AegisController, args: argparse.Namespace) -> int:
    """Say why the last operation failed.  The controller leaves that in the log."""
    reasons = controller.log_history(1, min_level="warning")
    reason = reasons[-1].message if reasons else "Operacja nie udała się."
    if args.json:
        _dump_json({"error": reason})
    _err(reason)
    return EXIT_ERROR


def _cmd_db(controller: AegisController, args: argparse.Namespace) -> int:
    command = getattr(args, "db_command", None)
    if command is None:
        _err("Podaj podpolecenie: stats, sources, enable, disable, export, import albo remove.")
        return EXIT_ERROR

    if command == "stats":
        stats = controller.db_stats()
        if args.json:
            _dump_json(stats)
            return EXIT_CLEAN
        _out("Baza wirusów")
        _out(
            _table(
                ["pozycja", "wartość"],
                [
                    ["wersja", stats.get("version", "?")],
                    ["wskaźniki", stats.get("total", 0)],
                    ["ostatnia aktualizacja", controller.db_last_update_text()],
                    ["plik", str(controller.config.db_path)],
                ],
            )
        )
        _out()
        _out("Według rodzaju")
        _out(_table(["rodzaj", "liczba"], sorted((stats.get("by_kind") or {}).items())))
        _out()
        _out("Według źródła")
        _out(_table(["źródło", "liczba"], sorted((stats.get("by_source") or {}).items())))
        return EXIT_CLEAN

    if command == "export":
        count = controller.export_database(args.path)
        if count is None:
            return _failed(controller, args)
        if args.json:
            _dump_json({"exported": count, "path": args.path})
        else:
            _out(f"Wyeksportowano wskaźników: {count} → {args.path}")
        return EXIT_CLEAN

    if command == "import":
        if not os.path.isfile(args.path):
            _err(f"Nie ma takiego pliku: {args.path}")
            return EXIT_ERROR
        result = controller.import_database(args.path)
        if result is None:
            return _failed(controller, args)
        added, updated, left_out = result
        if args.json:
            _dump_json(
                {"added": added, "updated": updated, "left_out": left_out, "path": args.path}
            )
        else:
            _out(f"Zaimportowano: nowych {added}, zmienionych {updated}.")
            if left_out:
                _out(f"Pominięto {left_out}: są niepoprawne albo wywoływałyby fałszywe alarmy.")
        return EXIT_CLEAN

    if command == "remove":
        gone = controller.remove_source(args.source)
        if gone is None:
            return _failed(controller, args)
        if args.json:
            _dump_json({"removed": gone, "source": args.source})
        else:
            _out(f"Usunięto źródło {args.source}. Ubyło wskaźników: {gone}.")
        return EXIT_CLEAN

    if command == "sources":
        rows = controller.feeds()
        if args.json:
            _dump_json(rows)
            return EXIT_CLEAN
        _out(
            _table(
                ["źródło", "włączone", "stan", "wskaźniki", "ostatnia aktualizacja"],
                [
                    [
                        row["id"], "tak" if row["enabled"] else "nie", row["status"],
                        row["indicators"], row["last_update_text"],
                    ]
                    for row in rows
                ],
            )
        )
        return EXIT_CLEAN

    if command in ("enable", "disable"):
        on = command == "enable"
        notes = controller.switch_sources(args.sources, on)
        if notes is None:
            return _failed(controller, args)
        if args.json:
            _dump_json({"sources": args.sources, "enabled": on, "notes": notes})
            return EXIT_CLEAN
        rows = [row for row in controller.feeds() if row["id"] in args.sources]
        _out(f"{'Włączone' if on else 'Wyłączone'}: {', '.join(row['short_name'] for row in rows)}.")
        for note in notes:
            _out(note)
        if locked := [r["short_name"] for r in rows if on and r["requires_key"] and not r["has_key"]]:
            _out(
                f"Darmowego klucza z https://auth.abuse.ch/ wymaga: {', '.join(locked)}. Wpisz go "
                "w Ustawieniach okna albo w zmiennej środowiskowej AEGIS_ABUSE_CH_KEY."
            )
        if on:
            _out(f"Listy pobiera najbliższa aktualizacja:  {PROG} update")
        return EXIT_CLEAN

    _err(f"Nieznane podpolecenie: {command}")
    return EXIT_ERROR


# --------------------------------------------------------------------------
# quarantine
# --------------------------------------------------------------------------
def _cmd_quarantine(controller: AegisController, args: argparse.Namespace) -> int:
    command = getattr(args, "quarantine_command", None)
    if command is None:
        _err("Podaj podpolecenie: list, restore, delete albo purge.")
        return EXIT_ERROR

    if notice := controller.quarantine_notice():
        if args.json:
            _dump_json({"error": notice})
        else:
            _err("Nie wiadomo, co jest w kwarantannie.")        # why has already been said
        return EXIT_ERROR

    if command == "list":
        entries = controller.quarantine_items()
        if args.json:
            _dump_json([entry.to_dict() for entry in entries])
            return EXIT_CLEAN
        _out(f"Kwarantanna — wpisów: {len(entries)}")
        _out(
            _table(
                ["id", "plik", "zagrożenie", "poziom", "data"],
                [
                    [
                        entry.entry_id,
                        entry.original_path,
                        entry.threat_name or "-",
                        _severity_label(entry.severity),
                        _fmt_time(entry.quarantined_at),
                    ]
                    for entry in entries
                ],
            )
        )
        return EXIT_CLEAN

    if command in ("restore", "delete"):
        result = (
            controller.restore(args.entry_id, trust=args.trust)
            if command == "restore"
            else controller.delete(args.entry_id)
        )
        if args.json:
            _dump_json(result.to_dict())
        else:
            verb = "Przywrócono" if command == "restore" else "Usunięto"
            if result.ok:
                _out(f"{verb}: {_shown(result.target)} ({result.detail})")
                if result.note:
                    _out(_shown(result.note))
            else:
                _err(f"Nie udało się: {result.detail}")
        return EXIT_CLEAN if result.ok else EXIT_ERROR

    if command == "purge":
        sure = args.yes or _confirmed("Usunąć trwale całą zawartość kwarantanny?")
        if sure is None:
            _err("Niczego nie usunięto, bo nie ma kogo zapytać. Dodaj --yes, aby potwierdzić.")
            return EXIT_ERROR
        removed = controller.purge_quarantine() if sure else 0
        if args.json:
            _dump_json({"removed": removed})
        else:
            _out(f"Usunięto wpisów: {removed}." if sure else "Anulowano.")
        if sure and (left := len(controller.quarantine_items())):
            _err(f"Kwarantanna nie jest pusta. Wpisów, które zostały: {left}.")
            return EXIT_ERROR
        return EXIT_CLEAN

    _err(f"Nieznane podpolecenie: {command}")
    return EXIT_ERROR


# --------------------------------------------------------------------------
# status
# --------------------------------------------------------------------------
def _cmd_status(controller: AegisController, args: argparse.Namespace) -> int:
    data = controller.dashboard()
    code = (
        EXIT_THREATS if data["status"] == "threat"
        else EXIT_ERROR if data["degraded"] else EXIT_CLEAN
    )
    # This command has scanned nothing itself, and its zeros looked like an answer.  Whoever
    # has protection running knows more.
    data["counts"] = {key: data["counts"][key] for key in ("quarantined", "outstanding")}
    if args.json:
        _dump_json(data)
        return code

    _out(f"Stan ochrony: {data['status_label'].upper()}")
    for reason in data["status_reasons"]:
        _out(f"  • {_shown(reason)}")
    if data["suspended"]:
        _out(f"  Kto czeka na decyzję i co zrobił:  {PROG} suspended list")
    _out()
    _out(
        _table(
            ["pozycja", "wartość"],
            [
                ["wersja bazy", data["db_version"]],
                ["wskaźniki w bazie", data["db_indicators"]],
                ["ostatnia aktualizacja", data["db_last_update_text"]],
                ["ochrona w czasie rzeczywistym", data["realtime"]["state"]],
                *(
                    [f"{label} (proces {guard['pid']})", guard[key]]
                    for guard in data["realtime"]["guards"] for key, label in GUARD_FIGURES
                    if guard.get(key, -1) >= (MANY_UNCHECKED if key == "unchecked" else 0)
                ),
                ["programy czekające na decyzję", len(data["suspended"])],
                ["mechanizm", data["realtime"].get("backend", "?")],
                ["w kwarantannie", data["counts"]["quarantined"]],
                ["katalog danych", data["data_dir"]],
            ],
        )
    )
    _print_unhandled(data)
    if data["degraded"]:
        _out()
        _out("Tryb ograniczony — niedostępne moduły:")
        errors = controller.subsystem_errors()
        _out(_table(["moduł", "powód"], [[key, errors.get(key, "?")] for key in data["missing"]]))
    return code


# --------------------------------------------------------------------------
# gui
# --------------------------------------------------------------------------
def _cmd_gui(args: argparse.Namespace) -> int:
    from .gui import run

    extra: list[str] = []
    if getattr(args, "data_dir", None):
        extra += ["--data-dir", str(args.data_dir)]
    return run(extra)


# --------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------
def main(argv: Sequence[str] | None = None) -> int:
    _prepare_output()
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    if not args.command:
        parser.print_help()
        return EXIT_ERROR

    if args.command == "gui":
        try:
            return _cmd_gui(args)
        except KeyboardInterrupt:
            return EXIT_CLEAN

    # `systemctl stop`, `kill` or a closed terminal: leave as tidily as after Ctrl+C, but
    # not by way of SIGINT, which is ignored in whatever a script starts with "&".
    if threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGTERM, signal.default_int_handler)
        if hasattr(signal, "SIGHUP") and signal.getsignal(signal.SIGHUP) is signal.SIG_DFL:
            signal.signal(signal.SIGHUP, signal.default_int_handler)       # else: nohup

    json_mode = bool(getattr(args, "json", False))
    controller: AegisController | None = None
    told: set[str] = set()
    try:
        controller = AegisController(_build_config(args))
        _report_degraded(controller, json_mode, told)
        if args.command == "scan":
            return _cmd_scan(controller, args)
        if args.command == "realtime":
            return _cmd_realtime(controller, args)
        if args.command == "update":
            return _cmd_update(controller, args)
        if args.command == "db":
            return _cmd_db(controller, args)
        if args.command == "quarantine":
            return _cmd_quarantine(controller, args)
        if args.command == "suspended":
            return _cmd_suspended(controller, args)
        if args.command == "status":
            return _cmd_status(controller, args)
        parser.print_help()
        return EXIT_ERROR
    except KeyboardInterrupt:
        _out()
        _out("Przerwano przez użytkownika.")
        # Protection is meant to be ended like this.  Anything else has not been
        # finished, and 0 would say that it has, or that everything is clean.
        return EXIT_CLEAN if args.command == "realtime" else EXIT_ERROR
    except Exception as exc:  # noqa: BLE001 - a CLI must not print a traceback
        _err(f"Błąd: {trouble_pl(exc)}")
        return EXIT_ERROR
    finally:
        if controller is not None:
            with _InGoodTime():
                try:
                    if not json_mode:        # the command may have come upon something
                        _report_notices(controller, told)
                except Exception:  # noqa: BLE001
                    pass
                try:
                    controller.shutdown()
                except Exception:  # noqa: BLE001
                    pass


if __name__ == "__main__":  # pragma: no cover - module executed via __main__.py
    sys.exit(main())
