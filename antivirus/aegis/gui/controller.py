"""Headless application controller - every bit of UI logic lives here.

Design rules enforced by this module
------------------------------------
* **Zero GUI imports.**  Nothing here knows that Tkinter exists, which is what
  makes the whole interface testable on a headless box.
* **Lazy, fault tolerant engine imports.**  ``aegis.core``, ``aegis.intel`` and
  ``aegis.realtime`` are imported through :func:`_import_module` and every
  subsystem is built inside its own ``try``.  A missing or broken subsystem
  degrades the controller instead of killing it: the object still constructs,
  :meth:`availability` reports what is gone, and the affected operations return
  ``False`` / a failed :class:`~aegis.models.ActionResult` after publishing a
  Polish warning on the bus.
* **Threading.**  Long jobs (scan, database update) run on worker threads owned
  by this class.  Mutable controller state is guarded by one re-entrant lock;
  engine calls themselves happen outside the lock so a running scan never
  blocks :meth:`dashboard`.  The UI thread only ever calls short, locked
  methods and drains :meth:`EventBus.listen` - it never touches an engine
  object from a worker callback.
"""

from __future__ import annotations

import importlib
import json
import logging
import logging.handlers
import os
import re
import threading
import time
from collections import deque
from pathlib import Path
from typing import TYPE_CHECKING, Any, Iterable, Sequence

from ..config import DECISIONS, Config
from ..engine.verdict import (
    LAYER_LABELS_PL, SEVERITY_LABELS_PL, count_pl, explain, reason_pl, trouble_pl,
)
from ..events import Event, EventBus, EventType
from ..models import (
    SEVERITY_ORDER,
    ActionKind,
    ActionResult,
    Detection,
    DetectionLayer,
    FileVerdict,
    QuarantineEntry,
    Severity,
)
from ..realtime.attribution import boot_id, describe_process
from ..realtime.behavior import describe_threat

if TYPE_CHECKING:  # pragma: no cover - typing only
    from ..core.scanner import ScanResult

__all__ = [
    "AegisController",
    "SEVERITY_LABELS_PL",
    "LAYER_LABELS_PL",
    "ACTION_LABELS_PL",
    "STATUS_PROTECTED",
    "STATUS_WARNING",
    "STATUS_THREAT",
    "SETTINGS_FIELDS",
    "one_line",
]

# --------------------------------------------------------------------------
# Presentation vocabulary (Polish).  Kept next to the logic so that the widget
# layer stays dumb and so that the CLI and the GUI always agree on wording.
# --------------------------------------------------------------------------
STATUS_PROTECTED = "protected"
STATUS_WARNING = "warning"
STATUS_THREAT = "threat"

STATUS_LABELS_PL: dict[str, str] = {
    STATUS_PROTECTED: "Chroniony",
    STATUS_WARNING: "Uwaga",
    STATUS_THREAT: "Zagrożenie",
}

ACTION_LABELS_PL: dict[ActionKind, str] = {
    ActionKind.NONE: "brak",
    ActionKind.REPORT: "tylko zgłoś",
    ActionKind.QUARANTINE: "kwarantanna",
    ActionKind.DELETE: "usuń plik",
    ActionKind.SUSPEND_PROCESS: "wstrzymaj program",
    ActionKind.RESUME_PROCESS: "wznów program",
    ActionKind.KILL_PROCESS: "zakończ program",
    ActionKind.RESTORE: "przywróć",
}

#: What the results say about a file once something has been done about it.
SETTLED_PL: dict[str, str] = {
    ActionKind.QUARANTINE.value: "w kwarantannie",
    ActionKind.DELETE.value: "usunięty",
    ActionKind.RESTORE.value: "przywrócony",
    ActionKind.NONE.value: "ignorowany",
}

#: To whoever wants to switch off what comes with the program.
ALWAYS_ON_PL = "Wbudowanych wskaźników nie da się wyłączyć, bo są częścią programu."

#: Meant for the window rather than for the log: one per file, or something that is
#: also announced in more detail.
SIGNALS = frozenset(
    {
        EventType.SCAN_FILE_DONE, EventType.SCAN_PROGRESS, EventType.SCAN_FINISHED,
        EventType.SCAN_CANCELLED, EventType.DB_UPDATE_FINISHED, EventType.QUARANTINE_CHANGED,
    }
)

EVENT_LABELS_PL: dict[EventType, str] = {
    EventType.LOG: "informacja",
    EventType.SCAN_STARTED: "skanowanie",
    EventType.THREAT_FOUND: "zagrożenie",
    EventType.BEHAVIOR_ALERT: "zachowanie",
    EventType.ACTION_TAKEN: "reakcja",
    EventType.REALTIME_STARTED: "ochrona",
    EventType.REALTIME_STOPPED: "ochrona",
    EventType.DB_UPDATE_STARTED: "baza",
    EventType.DB_UPDATE_FEED: "baza",
    EventType.DB_LOADED: "baza",
}

#: Human label for every subsystem, used in degraded-mode messages.
SUBSYSTEM_LABELS_PL: dict[str, str] = {
    "db": "baza sygnatur",
    "scanner": "skaner plików",
    "quarantine": "kwarantanna",
    "behavior": "silnik behawioralny",
    "responder": "moduł reakcji",
    "monitor": "monitor plików",
    "procmon": "monitor procesów",
    "updater": "aktualizacja bazy wirusów",
}

#: What a name must not do to the place where it is shown: break the line, move the
#: cursor, erase what was said about it, turn the direction of writing around.
_COMMANDS: dict[int, str] = {
    **{code: f"\\x{code:02x}" for code in (*range(0x20), *range(0x7F, 0xA0))},
    **{code: f"\\u{code:04x}" for code in (*range(0x202A, 0x202F), *range(0x2066, 0x206A))},
}

_HINTS_ONLY = LAYER_LABELS_PL[DetectionLayer.HEURISTIC]
#: How often the mark of running protection is brought up to date at most.
_MARK_SEC = 0.5
#: So many new files waiting to be checked are worth a word.  A few are there all the time.
MANY_UNCHECKED = 10
#: So many of the files that nothing has been done about are shown at a time.
MAX_UNHANDLED = 100
#: What protection has found it deals with itself.  If nothing has come of it by now, the
#: user has to.
_IN_HAND_SEC = 3.0
_MB = 1024 * 1024

#: Declarative description of the settings the UI exposes.  ``app.py`` renders
#: this list; :meth:`AegisController.apply_settings` validates it.  Keeping the
#: schema here means the settings tab is covered by headless tests.
SETTINGS_FIELDS: list[dict[str, Any]] = [
    {
        "key": "realtime_action",
        "label": "Szkodliwy plik",
        "kind": "choice",
        "choices": [
            (ActionKind.REPORT.value, ACTION_LABELS_PL[ActionKind.REPORT]),
            (ActionKind.QUARANTINE.value, ACTION_LABELS_PL[ActionKind.QUARANTINE]),
            (ActionKind.DELETE.value, ACTION_LABELS_PL[ActionKind.DELETE]),
        ],
    },
    {
        "key": "behavior_action",
        "label": "Program, który szkodzi",
        "kind": "choice",
        "choices": [
            (ActionKind.SUSPEND_PROCESS.value, "wstrzymaj i zapytaj"),
            (ActionKind.KILL_PROCESS.value, "zakończ od razu"),
            (ActionKind.QUARANTINE.value, "zabierz jego pliki"),
            (ActionKind.REPORT.value, ACTION_LABELS_PL[ActionKind.REPORT]),
        ],
    },
    {
        "key": "realtime_min_severity",
        "label": "Reaguj od poziomu",
        "kind": "choice",
        "choices": [
            (Severity.LOW.value, SEVERITY_LABELS_PL[Severity.LOW]),
            (Severity.MEDIUM.value, SEVERITY_LABELS_PL[Severity.MEDIUM]),
            (Severity.HIGH.value, SEVERITY_LABELS_PL[Severity.HIGH]),
            (Severity.CRITICAL.value, SEVERITY_LABELS_PL[Severity.CRITICAL]),
        ],
    },
    {
        "key": "max_file_size",
        "label": "Maksymalny rozmiar pliku (MB)",
        "kind": "int",
        "scale": _MB,
        "min": 1,
        "max": 8192,
    },
    {"key": "scan_threads", "label": "Liczba wątków skanowania", "kind": "int", "min": 1, "max": 64},
    {"key": "scan_archives", "label": "Skanuj archiwa (zip/tar)", "kind": "bool"},
    {
        "key": "archive_max_depth",
        "label": "Maksymalna głębokość archiwów",
        "kind": "int",
        "min": 0,
        "max": 8,
    },
    {"key": "use_scan_cache", "label": "Używaj pamięci podręcznej skanowania", "kind": "bool"},
    {"key": "behavior_enabled", "label": "Analiza behawioralna", "kind": "bool"},
    {"key": "procmon_enabled", "label": "Monitor procesów", "kind": "bool"},
    {
        "key": "behavior_mass_ops_threshold",
        "label": "Próg operacji masowych",
        "kind": "int",
        "min": 2,
        "max": 10_000,
    },
    {
        "key": "behavior_entropy_threshold",
        "label": "Próg entropii (0-8)",
        "kind": "float",
        "min": 0.0,
        "max": 8.0,
    },
    {"key": "auto_update_on_start", "label": "Aktualizuj bazę automatycznie", "kind": "bool"},
    {
        "key": "update_interval_hours",
        "label": "Co ile godzin aktualizować",
        "kind": "float",
        "min": 0.5,
        "max": 720.0,
    },
    {
        "key": "abuse_ch_key",
        "label": "Klucz abuse.ch (darmowy)",
        "kind": "secret",
    },
    {
        "key": "excluded_paths",
        "label": "Wykluczone ścieżki (jedna na wiersz)",
        "kind": "list",
    },
    {
        "key": "trusted_files",
        "label": "Zaufane pliki (SHA-256, jeden na wiersz)",
        "kind": "list",
    },
    {
        "key": "theme",
        "label": "Motyw",
        "kind": "choice",
        "choices": [("dark", "ciemny"), ("light", "jasny")],
    },
]

_ROOT_PACKAGE = (__package__ or "aegis.gui").rsplit(".", 1)[0] or "aegis"


def _import_module(relative: str) -> Any | None:
    """Import ``aegis.<relative>``; return ``None`` if it is missing or broken.

    Agents A/B/C may not have landed their packages yet, and optional third
    party extras may be absent, so *any* exception has to degrade gracefully -
    not only :class:`ImportError`.
    """
    try:
        return importlib.import_module(f"{_ROOT_PACKAGE}.{relative}")
    except Exception:  # noqa: BLE001 - a broken subsystem must not kill the UI
        return None


def one_line(text: Any) -> str:
    """*text* as harmless characters on a single line: a file can be called anything.

    What is not even a character is spelled out, like the rest.  Tk would draw nothing at
    all then, neither the name nor what stands next to it.
    """
    return str(text).translate(_COMMANDS).encode("utf-8", "backslashreplace").decode("utf-8")


def _readable(text: str) -> str:
    """The same for a text of several lines."""
    return "\n".join(one_line(line) for line in text.split("\n"))


def _lines(raw: Any) -> list[str]:
    """The entries of a list field, which is edited as text with one on each line."""
    items = raw if isinstance(raw, (list, tuple)) else str(raw).splitlines()
    return [item for item in (str(item).strip() for item in items) if item]


def _checked(key: str, lines: list[str], known: Sequence[str]) -> tuple[list[str], str]:
    """The entries of list field *key* as they are to be stored, and what is wrong with them.

    What is *known* has been on the list before, and nothing is demanded of it: "Ignoruj" puts
    any file there, even one with a line break in its name.
    """
    if key == "trusted_files":
        lines = [line.lower() if _SHA256.fullmatch(line) else line for line in lines]
        wrong = [line for line in lines if line not in known and not _SHA256.fullmatch(line)]
        problem = "skrót SHA-256 to 64 cyfry szesnastkowe, a nie {}."
    else:
        # A part of a path would mean another place to every process.
        wrong = [line for line in lines if line not in known and not _is_complete(line)]
        problem = "podaj pełną ścieżkę, na przykład {example}, zamiast {}."
    if not wrong:
        return list(dict.fromkeys(lines)), ""
    return lines, problem.format(
        _the_first([f"„{one_line(line)}”" for line in wrong]),
        example=one_line(os.path.join(os.path.expanduser("~"), wrong[0])),
    )


_SHA256 = re.compile("[0-9a-fA-F]{64}")


def _is_complete(path: str) -> bool:
    path = os.path.expanduser(path)
    return os.path.isabs(path) or path.startswith("/")   # for Windows, a place on this drive


def _safe_bool(value: Any) -> bool:
    """Read a possibly-property-backed flag without ever raising."""
    try:
        return bool(value)
    except Exception:  # noqa: BLE001
        return False


def _reason(exc: BaseException) -> str:
    """Why something failed, without what only a programmer wants to know."""
    return reason_pl(exc)


def _fmt_timestamp(value: float | None) -> str:
    if not value:
        return "nigdy"
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(float(value)))
    except (OSError, OverflowError, ValueError):
        return "nieznana"


def _fmt_age(since: float) -> str:
    """How long ago that is: "5 dni", or "7 godzin" if it is less than two of them."""
    hours = max(0, int((time.time() - since) // 3600))
    if hours < 48:
        return count_pl(hours, "godzina", "godziny", "godzin")
    return count_pl(hours // 24, "dzień", "dni", "dni")


def _name_of(source: dict[str, Any]) -> str:
    return str(source.get("short_name") or source["name"])


def _names_of(sources: Iterable[dict[str, Any]]) -> str:
    return ", ".join(map(_name_of, sources))


def _fmt_clock(value: float) -> str:
    """The time of day, for what is going to happen within minutes; "" if nothing is."""
    return time.strftime("%H:%M:%S", time.localtime(value)) if value else ""


def _the_first(names: Sequence[str], limit: int = 4) -> str:
    """As many of them as fit into a sentence."""
    rest = len(names) - limit
    return ", ".join(names[:limit]) + (f" i jeszcze {rest}" if rest > 0 else "")


def _fmt_size(size: int | float | None) -> str:
    try:
        value = float(size or 0)
    except (TypeError, ValueError):
        return "0 B"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} TB"


def detection_from_dict(data: dict[str, Any]) -> Detection | None:
    """Rebuild a :class:`Detection` from its ``to_dict()`` form, or None.

    Thin wrapper over :meth:`aegis.models.Detection.from_dict` that swallows
    malformed input: quarantine entries and bus payloads carry detections as
    plain dictionaries, and a corrupt one must not take the window down.
    """
    if not isinstance(data, dict):
        return None
    try:
        return Detection.from_dict(data)
    except Exception:  # noqa: BLE001 - malformed payloads are not fatal
        return None


def detections_from_dicts(items: Iterable[Any]) -> list[Detection]:
    out: list[Detection] = []
    for item in items or ():
        if isinstance(item, Detection):
            out.append(item)
            continue
        rebuilt = detection_from_dict(item)
        if rebuilt is not None:
            out.append(rebuilt)
    return out


class _FallbackToken:
    """Stand-in for ``aegis.core.scanner.CancellationToken``.

    Used when the scanner package is unavailable (or does not export the
    token), so cancellation semantics are identical either way.
    """

    __slots__ = ("_event",)

    def __init__(self) -> None:
        self._event = threading.Event()

    def cancel(self) -> None:
        self._event.set()

    @property
    def cancelled(self) -> bool:
        return self._event.is_set()


class AegisController:
    """Owns the lifecycle of every engine object and all UI-facing logic."""

    #: Events drained per GUI tick is bounded by the view; the controller keeps
    #: its own bounded buffers so a flood can never grow without limit.
    MAX_ROWS = 5000              # of files with nothing to report; the rest are always kept
    MAX_ALERTS = 400
    MAX_LOG = 5000
    DB_STATS_TTL = 2.0

    def __init__(self, config: Config | None = None, bus: EventBus | None = None) -> None:
        self.config: Config = config or Config.load()
        self.bus: EventBus = bus or EventBus()

        self._lock = threading.RLock()
        #: Protection is switched by the window and by its background tasks, and two of
        #: them at once would start it twice.
        self._switching = threading.RLock()
        self._scan_thread: threading.Thread | None = None
        self._update_thread: threading.Thread | None = None
        self._tasks: list[threading.Thread] = []
        self._token: Any | None = None
        self._last_scan: Any | None = None
        self._shutdown = False

        self._rows: list[dict[str, Any]] = []
        self._row_index: dict[str, int] = {}
        self._row_cursor = 0
        self._rows_changed: set[int] = set()         # among those already taken
        self._verdicts: dict[str, FileVerdict] = {}
        self._alerts: deque[dict[str, Any]] = deque(maxlen=self.MAX_ALERTS)
        self._log: deque[Event] = deque(maxlen=self.MAX_LOG)
        self._log_file = self._open_log_file()
        #: Files that something has been found in and nothing has been done about.
        self._outstanding: dict[str, dict[str, Any]] = {}
        self._examined = 0                           # how far we are with looking after them
        #: Those that protection in other processes mentions, and when we found them harmless.
        self._told_of: dict[str, float] = {}
        self._counts: dict[str, int] = {
            "scanned": 0,
            "threats": 0,
            "quarantined": 0,
            "deleted": 0,
            "behavior_alerts": 0,
            "actions": 0,
        }
        self._progress: dict[str, Any] = self._blank_progress()
        self._update_results: list[Any] = []
        self._fetch_next: list[str] = []              # as soon as the running update is done
        self._mark: dict[str, Any] | None = None      # what ours says, if there is one
        self._marked_at = 0.0
        self._found_out: set[int | None] = set()      # programs; None is somebody unknown
        self._quarantine_cache: list[QuarantineEntry] | None = None
        self._db_stats_cache: tuple[float, dict[str, Any]] | None = None
        self._db_stats_refresh: threading.Thread | None = None
        self._errors: dict[str, str] = {}

        # Subsystems (any of them may legitimately be ``None``).
        self.db: Any | None = None
        self.scanner: Any | None = None
        self.quarantine: Any | None = None
        self.behavior: Any | None = None
        self.responder: Any | None = None
        self.monitor: Any | None = None
        self.procmon: Any | None = None
        self.updater: Any | None = None
        self._token_factory: Any | None = None

        try:
            self.config.ensure_dirs()
        except OSError as exc:
            self._errors["config"] = trouble_pl(exc)

        self._bus_token = self.bus.subscribe(self._on_event)
        if self.config.notice:
            self._warn(self.config.notice)
        self._build_subsystems()

    # ------------------------------------------------------------------
    # Construction helpers
    # ------------------------------------------------------------------
    def _open_log_file(self) -> logging.Logger | None:
        """A log that is still there tomorrow, kept to a few megabytes."""
        try:
            self.config.data_dir.mkdir(parents=True, exist_ok=True)
            handler = logging.handlers.RotatingFileHandler(
                self.config.log_path, maxBytes=1_000_000, backupCount=3, encoding="utf-8",
                errors="backslashreplace", delay=True,       # names need not be valid UTF-8
            )
        except OSError:
            return None
        handler.setFormatter(logging.Formatter("%(message)s"))
        # A full disk, say.  The user sees the event all the same; by default there
        # would be a traceback on the terminal as well, for every single one.
        handler.handleError = lambda record: None  # type: ignore[method-assign]
        logger = logging.Logger(f"aegis.{id(self)}")
        logger.addHandler(handler)
        return logger

    def _persist(self) -> None:
        """Keep a change made outside the settings form, where nothing says "save"."""
        try:
            self.config.save()
        except OSError as exc:
            self._warn(
                "Zmiana działa, ale nie udało się jej zapamiętać w pliku "
                f"{self.config.config_path}: {_reason(exc)}."
            )

    @staticmethod
    def _blank_progress() -> dict[str, Any]:
        return {
            "running": False,
            "current": "",
            "done": 0,
            "total": None,                    # as long as nobody knows
            "percent": 0.0,
            "threats": 0,
            "started_at": None,
            "finished_at": None,
            "cancelled": False,
            "paths": [],
        }

    def _build_subsystems(self) -> None:
        """Instantiate everything that is available, remember what is not."""
        signatures = _import_module("core.signatures")
        heuristics_mod = _import_module("core.heuristics")
        scanner_mod = _import_module("core.scanner")
        quarantine_mod = _import_module("core.quarantine")
        baseline_mod = _import_module("intel.baseline")
        feeds_mod = _import_module("intel.feeds")
        behavior_mod = _import_module("realtime.behavior")
        responder_mod = _import_module("realtime.responder")
        watcher_mod = _import_module("realtime.watcher")
        procmon_mod = _import_module("realtime.procmon")

        self._heuristics = heuristics_mod
        self._feeds_mod = feeds_mod

        self.db = self._make("db", signatures, "SignatureDB", lambda cls: cls(self.config.db_path, bus=self.bus))
        if self.db is not None and baseline_mod is not None:
            try:
                added = baseline_mod.ensure_baseline(self.db)
                if added:
                    self.bus.publish(
                        EventType.DB_LOADED,
                        f"Wczytano wbudowane sygnatury: {added}.",
                        level="info",
                        added=added,
                    )
            except Exception as exc:  # noqa: BLE001
                self._errors["baseline"] = trouble_pl(exc)

        if scanner_mod is not None:
            self._token_factory = getattr(scanner_mod, "CancellationToken", None)
        if self.db is not None:
            self.scanner = self._make(
                "scanner", scanner_mod, "Scanner",
                lambda cls: cls(
                    self.db, self.config, bus=self.bus,
                    helpers=self._helpers(int(self.config.scan_threads or 1), after=0.3),
                ),
            )
        else:
            self._errors.setdefault("scanner", "brak bazy sygnatur")

        self.quarantine = self._make(
            "quarantine", quarantine_mod, "Quarantine",
            lambda cls: cls(self.config, bus=self.bus, scanner=self.scanner),
        )
        self.behavior = self._make(
            "behavior",
            behavior_mod,
            "BehaviorEngine",
            lambda cls: cls(self.config, bus=self.bus, db=self.db),
        )
        if self.quarantine is not None:
            self.responder = self._make(
                "responder",
                responder_mod,
                "Responder",
                lambda cls: cls(self.config, self.bus, self.quarantine),
            )
        else:
            self._errors.setdefault("responder", "brak kwarantanny")

        if self.scanner is not None:
            self.monitor = self._make(
                "monitor",
                watcher_mod,
                "RealtimeMonitor",
                lambda cls: cls(
                    self._make(
                        "scanner", scanner_mod, "Scanner",
                        # Two for what comes in, and one for what cannot wait for them.
                        lambda cls: cls(
                            self.db, self.config, bus=self.bus, helpers=self._helpers(3)
                        ),
                    ),
                    self.config,
                    self.bus,
                    quarantine=self.quarantine,
                    behavior=self.behavior,
                    responder=self.responder,
                ),
            )
        else:
            self._errors.setdefault("monitor", "brak skanera")

        if self.behavior is not None:
            self.procmon = self._make(
                "procmon",
                procmon_mod,
                "ProcessMonitor",
                lambda cls: cls(self.config, self.bus, self.behavior, db=self.db),
            )
        else:
            self._errors.setdefault("procmon", "brak silnika behawioralnego")

        if self.db is not None:
            self.updater = self._make(
                "updater", feeds_mod, "IntelUpdater", lambda cls: cls(self.db, self.config, bus=self.bus)
            )
        else:
            self._errors.setdefault("updater", "brak bazy sygnatur")
        if self.updater is not None:
            self.updater.considerate = lambda: self.realtime_running

        missing = self.missing_subsystems()
        if missing:
            names = ", ".join(SUBSYSTEM_LABELS_PL.get(key, key) for key in missing)
            self.bus.publish(
                EventType.LOG,
                f"Tryb ograniczony — niedostępne moduły: {names}.",
                level="warning",
                missing=missing,
            )

    def _helpers(self, most: int, *, after: float = 0.0) -> Any:
        """Processes to look into files, so that protection goes on meanwhile.

        A scan somebody asked for may be over before they have even started, so that they
        are only sent for *after* some work of a scan has been done.
        """
        from ..core.helpers import Helpers

        return Helpers(self.config, self.config.db_path, min(most, os.cpu_count() or 1), after=after)

    def _make(self, key: str, module: Any | None, attr: str, factory: Any) -> Any | None:
        """Build one subsystem, recording why it could not be built."""
        if module is None:
            self._errors.setdefault(key, f"nie zaimportowano {attr}")
            return None
        cls = getattr(module, attr, None)
        if cls is None:
            self._errors.setdefault(key, f"moduł nie udostępnia {attr}")
            return None
        try:
            return factory(cls)
        except Exception as exc:  # noqa: BLE001
            self._errors[key] = trouble_pl(exc)
            return None

    # ------------------------------------------------------------------
    # Availability / degraded mode
    # ------------------------------------------------------------------
    def availability(self) -> dict[str, bool]:
        """Which subsystems are live.  Rendered by the dashboard."""
        return {
            "db": self.db is not None,
            "scanner": self.scanner is not None,
            "quarantine": self.quarantine is not None,
            "behavior": self.behavior is not None,
            "responder": self.responder is not None,
            "monitor": self.monitor is not None,
            "procmon": self.procmon is not None,
            "updater": self.updater is not None,
        }

    def missing_subsystems(self) -> list[str]:
        return [key for key, ok in self.availability().items() if not ok]

    def subsystem_errors(self) -> dict[str, str]:
        with self._lock:
            return dict(self._errors)

    @property
    def degraded(self) -> bool:
        return bool(self.missing_subsystems())

    def _warn(self, message: str, **payload: Any) -> None:
        """Publish a Polish warning for the log tab / CLI."""
        self.bus.publish(EventType.LOG, message, level="warning", **payload)

    def _unavailable(self, key: str, action: str) -> str:
        label = SUBSYSTEM_LABELS_PL.get(key, key)
        reason = self.subsystem_errors().get(key, "moduł niedostępny")
        return f"Nie można {action} — brak modułu „{label}” ({reason})."

    # ------------------------------------------------------------------
    # Bus plumbing.  NOTE: runs on the *publisher* thread - keep it cheap and
    # never publish from here (that would recurse through EventBus.emit).
    # ------------------------------------------------------------------
    def _on_event(self, event: Event) -> None:
        try:
            self._handle_event(event)
        except Exception:  # noqa: BLE001 - a bookkeeping bug must not stop the engine
            pass

    def _handle_event(self, event: Event) -> None:
        payload = event.payload if isinstance(event.payload, dict) else {}
        etype = event.type

        if etype is EventType.SCAN_FILE_DONE or etype is EventType.SCAN_PROGRESS:
            # The same scanner also looks at single files for realtime protection.
            # Those belong neither to the table of results nor to the progress bar.
            job = etype is EventType.SCAN_PROGRESS or bool(payload.get("job", True))
            row = self._row_from_payload(payload, event.message)
            with self._lock:
                if etype is EventType.SCAN_FILE_DONE:
                    self._counts["scanned"] += 1
                    if job:
                        self._progress["done"] += 1
                    if row and row["tag"] in ("clean", Severity.LOW.value):
                        self._outstanding.pop(row["path"], None)      # fixed meanwhile
                        self._verdicts.pop(row["path"], None)
                        if row["path"] in self._told_of:
                            self._told_of[row["path"]] = event.timestamp
                if row and job:
                    self._progress["current"] = row.get("path", self._progress["current"])
                    if etype is EventType.SCAN_FILE_DONE:
                        self._remember_row(row)
                total, done = self._progress["total"], self._progress["done"]
                if total and done > total:
                    self._progress["total"] = None    # there are more now than were counted
                elif total:
                    self._progress["percent"] = 100.0 * done / total
            return

        if etype not in SIGNALS:
            self._log.append(event)
            if self._log_file is not None:
                self._log_file.info(self.format_event(event))

        if etype is EventType.THREAT_FOUND:
            job = bool(payload.get("job", True))
            row = self._row_from_payload(payload, event.message)
            serious = row is None or row["severity"] != Severity.LOW.value
            with self._lock:
                if serious:
                    self._counts["threats"] += 1
                    self._progress["threats"] += int(job)
                if row:
                    if job:
                        self._remember_row(row)
                    # Protection leaves files alone against which there are only hints in
                    # the way they are built.  Nor are they worth an alarm.
                    if serious and (job or row["layers"] != _HINTS_ONLY):
                        self._leave_open(row, in_hand=not job)
            return

        if etype is EventType.BEHAVIOR_ALERT:
            with self._lock:
                self._counts["behavior_alerts"] += 1
                self._alerts.append(self.alert_from_event(event))
            return

        if etype is EventType.ACTION_TAKEN:
            kind = str(payload.get("kind", payload.get("action", "")))
            target = str(payload.get("target", payload.get("path", "")))
            ok = payload.get("ok", True)
            with self._lock:
                self._counts["actions"] += 1
                # Dangerous programs count too, not only files - but not one that
                # is merely on trial, as it may well be innocent.
                if payload.get("culprit"):
                    self._found_out.add(payload.get("pid"))
                if ok and kind == ActionKind.QUARANTINE.value:
                    self._counts["quarantined"] += 1
                    self._quarantine_cache = None
                if ok and kind == ActionKind.DELETE.value:
                    self._counts["deleted"] += 1
                if target in self._outstanding:
                    self._outstanding[target]["counts_from"] = 0.0     # unless that was it
                if ok and target:
                    self._settle(target, kind)
            return

        if etype is EventType.QUARANTINE_CHANGED:
            with self._lock:
                self._quarantine_cache = None
            return

        if etype in (EventType.DB_UPDATE_FINISHED, EventType.DB_LOADED):
            self._expire_db_stats()
            return

    @staticmethod
    def alert_from_event(event: Event) -> dict[str, Any]:
        """What the table of alerts shows of one ``BEHAVIOR_ALERT``."""
        payload = event.payload if isinstance(event.payload, dict) else {}
        return {
            "timestamp": event.timestamp,
            "time": _fmt_timestamp(event.timestamp),
            "message": event.message,
            "level": event.level,
            "pid": payload.get("pid"),
            "process": payload.get("process") or payload.get("name") or "",
            "rule": payload.get("rule", ""),
            "threat": payload.get("threat_name", "") or event.message,
            "severity": str(payload.get("severity", "")),
        }

    def _leave_open(self, row: dict[str, Any], *, in_hand: bool = False) -> None:
        """Something has to be done about this file (caller holds the lock).

        With *in_hand* protection has found it and is about to do so.
        """
        now = time.time()
        before = self._outstanding.get(row["path"], {})
        self._outstanding[row["path"]] = {
            **{key: row[key] for key in ("path", "name", "threat", "severity")},
            "found_at": before.get("found_at", now),
            "counts_from": now + _IN_HAND_SEC if in_hand else now,
        }

    def _unhandled(self) -> list[dict[str, Any]]:
        """Files somebody has to decide about, the worst first, whoever has found them."""
        return self._worst_first([*self._unhandled_here(), *self._unhandled_elsewhere()])

    @staticmethod
    def _worst_first(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return sorted(
            rows, key=lambda row: (-SEVERITY_ORDER[Severity(row["severity"])], row["found_at"])
        )

    def _is_over(self, path: str, verdict: FileVerdict | None) -> bool:
        """The user has taken it away by hand, or has said, wherever, that he knows it: this
        file, its folder, or another one with the same content."""
        return (
            not os.path.lexists(path) or self.config.is_excluded(path)
            or verdict is not None and self.config.is_trusted(verdict.sha256)
        )

    def _unhandled_here(self) -> list[dict[str, Any]]:
        """Those that this process has found.

        There may be thousands, so only some are looked at each time.
        """
        with self._lock:
            paths = list(self._outstanding)
            start = self._examined if self._examined < len(paths) else 0
            self._examined = start + MAX_UNHANDLED
            for path in paths[start:self._examined]:
                if self._is_over(path, self._verdicts.get(path)):
                    del self._outstanding[path]
            now = time.time()
            rows = [row for row in self._outstanding.values() if row["counts_from"] <= now]
        return self._worst_first(rows)

    def _unhandled_elsewhere(self) -> list[dict[str, Any]]:
        """Those that protection in other processes has left alone, as their marks say."""
        told: dict[str, tuple[float, FileVerdict]] = {}
        for item in (item for guard in self.guards() for item in guard.get("unhandled", ())):
            try:
                found_at, verdict = float(item["found_at"]), FileVerdict.from_dict(item["verdict"])
            except (ValueError, TypeError, KeyError, AttributeError):
                continue
            if not self._is_over(verdict.path, verdict):
                told[verdict.path] = found_at, verdict
        rows = []
        with self._lock:
            self._told_of = {path: self._told_of.get(path, 0.0) for path in told}
            for path, (found_at, verdict) in told.items():
                # What we have found out ourselves since then counts for more.
                if path not in self._outstanding and self._told_of[path] < verdict.scanned_at:
                    self._verdicts[path] = verdict     # to say why, and to put it away
                    rows.append({**self.row_from_verdict(verdict), "found_at": found_at})
        return rows

    def is_unhandled(self, path: str) -> bool:
        with self._lock:
            if path in self._outstanding:
                return True
        return any(row["path"] == path for row in self._unhandled_elsewhere())

    def _settle(self, path: str, kind: str) -> None:
        """Something has been done about *path*: no open threat any more, and the results
        say what it was (caller holds the lock).  Reporting it is not doing something."""
        if kind == ActionKind.REPORT.value:
            return
        self._outstanding.pop(path, None)
        index = self._row_index.get(path)
        if index is None or kind not in SETTLED_PL:
            return
        self._rows[index] = {
            **self._rows[index], "result": SETTLED_PL[kind], "tag": "unchecked",
            "is_threat": False, "settled": True,
        }
        self._row_changed(index)

    def _row_changed(self, index: int) -> None:
        if index < self._row_cursor:
            self._rows_changed.add(index)

    def _expire_db_stats(self) -> None:
        """Have the numbers read again, while the old ones can still be shown."""
        with self._lock:
            if self._db_stats_cache is not None:
                self._db_stats_cache = (float("-inf"), self._db_stats_cache[1])

    def _remember_row(self, row: dict[str, Any]) -> None:
        """Insert or upgrade one result row (caller holds the lock)."""
        path = row.get("path") or ""
        if not path:
            return
        existing = self._row_index.get(path)
        if existing is not None:
            old = self._rows[existing]
            row["seq"] = old.get("seq", existing)
            # At the end of a scan all its findings come once more.  That is no news, and
            # what the user has done about one of them meanwhile still holds.
            if row == old or old["settled"]:
                return
            if (
                float(row.get("score", 0.0)) >= float(old.get("score", 0.0))
                or (row["result"] != old["result"] and row["tag"] != "clean")
            ):
                self._rows[existing] = row
                self._row_changed(existing)
            return
        # Files with nothing to report may fill the table up, but a threat found
        # after them must still be shown.
        if row["tag"] == "clean" and len(self._rows) >= self.MAX_ROWS:
            return
        if len(self._rows) >= self.MAX_ROWS * 4:
            return
        row["seq"] = len(self._rows)
        self._row_index[path] = len(self._rows)
        self._rows.append(row)

    # ------------------------------------------------------------------
    # Row / verdict presentation
    # ------------------------------------------------------------------
    def row_from_verdict(self, verdict: FileVerdict) -> dict[str, Any]:
        """Flatten a :class:`FileVerdict` into the dict the table renders."""
        layers = sorted({d.layer for d in verdict.detections}, key=lambda layer: layer.value)
        result, tag = self._result_of(verdict)
        return {
            "tag": tag,
            "path": verdict.path,
            "name": os.path.basename(verdict.path) or verdict.path,
            "folder": os.path.dirname(verdict.path),
            "threat": verdict.threat_name or ("-" if not verdict.is_threat else "nieznane"),
            "layers": "+".join(LAYER_LABELS_PL.get(layer, layer.value) for layer in layers) or "-",
            "score": float(verdict.score),
            "severity": verdict.severity.value,
            "severity_label": (
                SEVERITY_LABELS_PL.get(verdict.severity, verdict.severity.value)
                if tag != "unchecked" else "?"
            ),
            "result": result,
            "size": int(verdict.size or 0),
            "size_text": _fmt_size(verdict.size),
            "sha256": verdict.sha256,
            "detail": verdict.error or verdict.skipped or verdict.incomplete or "",
            "is_threat": verdict.is_threat,
            "settled": False,                 # nothing has been done about it yet
        }

    @staticmethod
    def _result_of(verdict: FileVerdict) -> tuple[str, str]:
        """What to call the outcome, and the colour it gets in the table.

        "Nothing found" is only said about files that were actually read.
        """
        if not verdict.was_checked:
            return "nie sprawdzono", "unchecked"
        if verdict.is_threat:
            # Weak hints alone: worth a look, not worth an alarm.
            weak = verdict.severity is Severity.LOW
            return ("podejrzany" if weak else "zagrożenie"), verdict.severity.value
        if verdict.trusted:
            return "zaufany", "clean"
        if verdict.incomplete:
            return "sprawdzono częściowo", "unchecked"
        return "czysty", "clean"

    def _row_from_payload(self, payload: dict[str, Any], message: str = "") -> dict[str, Any] | None:
        """Build a row from whatever shape the engine put on the bus.

        The scanner is free to publish a :class:`FileVerdict`, its ``to_dict``
        form, or just a path - all three are accepted.
        """
        verdict = payload.get("verdict") or payload.get("file_verdict") or payload.get("result")
        if isinstance(verdict, FileVerdict):
            self._verdicts[verdict.path] = verdict
            return self.row_from_verdict(verdict)

        if isinstance(verdict, dict):
            data = verdict
        elif any(key in payload for key in ("path", "file", "target", "current")):
            data = payload
        else:
            return None

        path = str(data.get("path") or data.get("file") or data.get("target") or data.get("current") or "")
        if not path:
            return None
        detections = detections_from_dicts(data.get("detections") or ())
        try:
            severity = Severity(data.get("severity", Severity.CLEAN))
        except ValueError:
            severity = Severity.CLEAN
        known = FileVerdict(
            path=path,
            size=int(data.get("size", 0) or 0),
            sha256=str(data.get("sha256", "") or ""),
            score=float(data.get("score", 0.0) or 0.0),
            severity=severity,
            detections=detections,
            error=str(data["error"]) if data.get("error") else None,
            skipped=str(data["skipped"]) if data.get("skipped") else None,
            incomplete=str(data["incomplete"]) if data.get("incomplete") else None,
            trusted=bool(data.get("trusted")),
        )
        if detections:
            self._verdicts[path] = known               # not what was found some time ago
        row = self.row_from_verdict(known)
        named = str(data.get("threat_name") or data.get("threat") or "")
        if named:
            row["threat"] = named
        row["hints"] = data.get("hints") or []
        return row

    def scan_rows(self) -> list[dict[str, Any]]:
        """Every row of the current/last scan."""
        with self._lock:
            return [dict(row) for row in self._rows]

    def take_new_rows(self) -> list[dict[str, Any]]:
        """Rows added or changed since the previous call - the GUI shows these live."""
        with self._lock:
            changed = [dict(self._rows[index]) for index in sorted(self._rows_changed)]
            self._rows_changed.clear()
            fresh = [dict(row) for row in self._rows[self._row_cursor :]]
            self._row_cursor = len(self._rows)
            return changed + fresh

    def whereabouts(self, path: str) -> str:
        """``"w kwarantannie"`` or ``"usunięty"`` if a file is not in its place any more."""
        gone = (SETTLED_PL[ActionKind.QUARANTINE.value], SETTLED_PL[ActionKind.DELETE.value])
        with self._lock:
            index = self._row_index.get(path)
            result = self._rows[index]["result"] if index is not None else ""
            verdict = self._verdicts.get(path)
        if result in gone:
            return result
        # What protection has found has no row among the results, here or elsewhere.
        if verdict is not None and not os.path.lexists(path) and any(
            (entry.original_path, entry.sha256) == (path, verdict.sha256)
            for entry in self.quarantine_items()
        ):
            return gone[0]
        return ""

    def verdict_for_path(self, path: str) -> FileVerdict | None:
        with self._lock:
            return self._verdicts.get(path)

    def explain_path(self, path: str) -> str:
        """The hybrid-analysis breakdown shown in the details dialog."""
        verdict = self.verdict_for_path(path)
        if verdict is None:
            with self._lock:
                index = self._row_index.get(path)
                hints = self._rows[index].get("hints") if index is not None else None
            if hints:
                return (
                    f"Plik: {one_line(path)}\n\n"
                    "Są w nim słabe poszlaki, ale za mało, żeby uznać go za podejrzany.\n\n"
                    + self.explain_detections(hints)
                )
            if index is not None:
                return (
                    f"Plik: {one_line(path)}\n\n"
                    "Nic podejrzanego nie znaleziono: ani w bazie sygnatur, ani w budowie pliku."
                )
            return (
                "Brak szczegółów dla tego obiektu — nie zachowano wykryć.\n"
                "Uruchom skanowanie ponownie, aby odświeżyć analizę."
            )
        return self.explain_verdict(verdict)

    def explain_verdict(self, verdict: FileVerdict) -> str:
        header = [
            f"Plik: {one_line(verdict.path)}",
            f"Rozmiar: {_fmt_size(verdict.size)}",
        ]
        if not verdict.was_checked:
            return "\n".join(
                [
                    *header, "",
                    "Tego pliku NIE SPRAWDZONO, więc nie wiadomo, czy jest bezpieczny.",
                    f"Powód: {verdict.error or verdict.skipped}.",
                ]
            )
        header += [
            f"SHA-256: {verdict.sha256 or '-'}",
            f"Poziom: {SEVERITY_LABELS_PL.get(verdict.severity, verdict.severity.value)}",
            "",
        ]
        if verdict.trusted:
            return "\n".join(
                [
                    *header,
                    "Dokładnie taka zawartość została uznana za zaufaną przy przywracaniu",
                    "z kwarantanny. Listę zaufanych plików można zmienić w Ustawieniach.",
                ]
            )
        if verdict.incomplete:
            header += [f"Uwaga: sprawdzono tylko część pliku ({verdict.incomplete}).", ""]
        header += ["Analiza hybrydowa — wkład poszczególnych warstw:", ""]
        return "\n".join(header) + _readable(explain(verdict.detections))

    def explain_detections(self, detections: Iterable[Any]) -> str:
        return _readable(explain(detections_from_dicts(detections)))

    def explain_quarantine_entry(self, entry_id: str) -> str:
        entry = self.quarantine_entry(entry_id)
        if entry is None:
            return "Nie znaleziono wpisu kwarantanny."
        header = [
            f"Plik: {one_line(entry.original_path)}",
            f"Zagrożenie: {entry.threat_name or '-'}",
            f"Poziom: {SEVERITY_LABELS_PL.get(entry.severity, entry.severity.value)}",
            f"Rozmiar: {_fmt_size(entry.size)}",
            f"SHA-256: {entry.sha256 or '-'}",
            f"Data: {_fmt_timestamp(entry.quarantined_at)}",
            "",
        ]
        return "\n".join(header) + self.explain_detections(entry.detections)

    # ------------------------------------------------------------------
    # Scanning
    # ------------------------------------------------------------------
    def _new_token(self) -> Any:
        factory = self._token_factory
        if factory is not None:
            try:
                return factory()
            except Exception:  # noqa: BLE001
                pass
        return _FallbackToken()

    def quick_scan_paths(self) -> list[str]:
        """Directories a quick scan covers: the protected user folders."""
        paths = [p for p in (self.config.realtime_paths or []) if p and os.path.isdir(p)]
        if not paths:
            try:
                paths = [str(Path.home())]
            except RuntimeError:
                pass                     # no home directory: nothing to choose from
        return paths

    def full_scan_paths(self) -> list[str]:
        """Everything the OS exposes; /proc & co are left out on the way."""
        if os.name == "nt":  # pragma: no cover - Windows only
            drives = [f"{letter}:\\" for letter in "CDEFGHIJKLMNOPQRSTUVWXYZ"]
            found = [d for d in drives if os.path.isdir(d)]
            return found or [str(Path.home())]
        return ["/"]

    @property
    def scan_running(self) -> bool:
        with self._lock:
            thread = self._scan_thread
        return thread is not None and thread.is_alive()

    def last_scan(self) -> "ScanResult | None":
        with self._lock:
            return self._last_scan

    def scan_progress(self) -> dict[str, Any]:
        with self._lock:
            progress = dict(self._progress)
        progress["running"] = self.scan_running
        return progress

    def start_scan(
        self, paths: Sequence[str], *, recursive: bool = True, keep_clean: bool = False
    ) -> bool:
        """Spawn a scan worker.  ``False`` if a scan already runs or is impossible.

        *keep_clean* also keeps the verdicts of files with nothing to report.
        """
        targets = [str(p) for p in (paths or []) if str(p).strip()]
        if not targets:
            self._warn("Nie wskazano żadnej ścieżki do skanowania.")
            return False
        if self.scanner is None:
            self._warn(self._unavailable("scanner", "rozpocząć skanowania"))
            return False
        with self._lock:
            if self._shutdown:
                return False
            if self._scan_thread is not None and self._scan_thread.is_alive():
                self._warn("Skanowanie już trwa — najpierw je zakończ lub anuluj.")
                return False
            token = self._new_token()
            self._token = token
            self._rows.clear()
            self._row_index.clear()
            # Whoever has not decided yet will want to know what is wrong with a file.
            for path in self._verdicts.keys() - self._outstanding.keys():
                del self._verdicts[path]
            self._row_cursor = 0
            self._rows_changed.clear()
            self._progress = self._blank_progress()
            self._progress.update(running=True, started_at=time.time(), paths=list(targets))
            thread = threading.Thread(
                target=self._scan_worker,
                args=(targets, recursive, token, keep_clean),
                name="aegis-scan",
                daemon=True,
            )
            self._scan_thread = thread
        thread.start()
        return True

    def start_quick_scan(self) -> bool:
        return self.start_scan(self.quick_scan_paths(), recursive=True)

    def start_full_scan(self) -> bool:
        return self.start_scan(self.full_scan_paths(), recursive=True)

    def cancel_scan(self) -> None:
        """Ask the running scan to stop.  Safe to call when nothing runs."""
        with self._lock:
            token = self._token
            running = self._scan_thread is not None and self._scan_thread.is_alive()
            if running:
                self._progress["cancelled"] = True
        if token is not None:
            try:
                token.cancel()
            except Exception:  # noqa: BLE001
                pass
        if running:
            self.bus.publish(EventType.LOG, "Anulowanie skanowania...", level="warning")

    def wait_for_scan(self, timeout: float | None = None) -> bool:
        """Block until the scan worker finishes.  ``True`` when it is done."""
        with self._lock:
            thread = self._scan_thread
        if thread is None:
            return True
        thread.join(timeout)
        return not thread.is_alive()

    def _scan_worker(
        self, paths: list[str], recursive: bool, token: Any, keep_clean: bool = False
    ) -> None:
        result: Any | None = None
        try:
            total, truncated = self._estimate_total(paths, recursive, token)
            with self._lock:
                self._progress["total"] = None if truncated else total
            scanner = self.scanner
            if scanner is None:  # pragma: no cover - guarded by start_scan
                return
            result = scanner.scan_paths(
                paths, token=token, recursive=recursive, keep_clean=keep_clean
            )
        except Exception as exc:  # noqa: BLE001 - engine bugs must not kill the UI
            self.bus.publish(
                EventType.LOG,
                f"Skanowanie zakończone błędem: {trouble_pl(exc)}",
                level="error",
            )
        finally:
            self._finish_scan(result, token)

    def _finish_scan(self, result: Any | None, token: Any) -> None:
        verdicts: list[FileVerdict] = []
        stats: Any | None = None
        if result is not None:
            verdicts = list(getattr(result, "verdicts", []) or [])
            stats = getattr(result, "stats", None)

        with self._lock:
            observed_rows = len(self._rows)
            for verdict in verdicts:
                if isinstance(verdict, FileVerdict):
                    self._verdicts[verdict.path] = verdict
                    self._remember_row(self.row_from_verdict(verdict))
            # If the engine published no per-file events, trust the stats.
            if observed_rows == 0 and stats is not None:
                scanned = int(getattr(stats, "files_scanned", 0) or 0)
                if scanned and self._progress["done"] == 0:
                    self._progress["done"] = scanned
                    self._counts["scanned"] += scanned
            threats = [
                v for v in verdicts
                if isinstance(v, FileVerdict) and v.is_threat and v.severity is not Severity.LOW
            ]
            unread = [v for v in verdicts if isinstance(v, FileVerdict) and v.error]
            if threats and self._progress["threats"] == 0:
                self._progress["threats"] = len(threats)
                self._counts["threats"] += len(threats)
            for verdict in threats:
                index = self._row_index.get(verdict.path)
                if index is None or not self._rows[index]["settled"]:
                    self._leave_open(self.row_from_verdict(verdict))
            self._last_scan = result
            self._progress["running"] = False
            self._progress["finished_at"] = time.time()
            self._progress["cancelled"] = bool(
                getattr(result, "cancelled", False) or _safe_bool(getattr(token, "cancelled", False))
            )
            done = self._progress["done"]
            found = self._progress["threats"]
            cancelled = self._progress["cancelled"]
            if result is not None and not cancelled:
                self._progress["percent"] = 100.0         # with whatever was left out on the way
            self._scan_thread = None

        if result is not None:
            verb = "przerwane" if cancelled else "zakończone"
            level = "warning" if found or unread else "success"
            self.bus.publish(
                EventType.LOG,
                f"Skanowanie {verb}: przeskanowano {count_pl(done, 'plik', 'pliki', 'plików')}, "
                f"wykryto zagrożeń: {found}."
                + (f" Nie udało się odczytać: {len(unread)}." if unread else ""),
                level=level,
                files=done,
                threats=found,
                cancelled=cancelled,
            )

    def _estimate_total(
        self,
        paths: Sequence[str],
        recursive: bool,
        token: Any,
        *,
        cap: int = 40_000,
        budget: float = 1.5,
    ) -> tuple[int | None, bool]:
        """Cheap bounded pre-count so the progress bar can be determinate.

        Returns ``(total, truncated)``.  ``truncated`` means the walk hit its
        time/entry budget, so *total* is no total and there can be no such bar.
        """
        deadline = time.monotonic() + budget
        excluded = set(self.config.excluded_names or ())
        total = 0
        truncated = False
        for raw in paths:
            if _safe_bool(getattr(token, "cancelled", False)):
                return (total or None), True
            if total >= cap or time.monotonic() > deadline:
                truncated = True
                break
            try:
                if os.path.isfile(raw):
                    total += 1
                    continue
            except OSError:
                continue
            stack = [str(raw)]
            while stack:
                if (
                    total >= cap
                    or time.monotonic() > deadline
                    or _safe_bool(getattr(token, "cancelled", False))
                ):
                    truncated = True
                    stack.clear()
                    break
                current = stack.pop()
                try:
                    with os.scandir(current) as entries:
                        for entry in entries:
                            # The cap has to bite inside a single huge directory
                            # too, otherwise one folder with a million files
                            # blows the whole budget.
                            if total >= cap or time.monotonic() > deadline:
                                truncated = True
                                stack.clear()
                                break
                            try:
                                if entry.is_dir(follow_symlinks=False):
                                    if not recursive or entry.name in excluded:
                                        continue
                                    if self.config.is_internal(entry.path):
                                        continue
                                    stack.append(entry.path)
                                elif entry.is_file(follow_symlinks=False):
                                    total += 1
                            except OSError:
                                continue
                except OSError:
                    continue
        return (total or None), truncated

    # ------------------------------------------------------------------
    # Per-result actions
    # ------------------------------------------------------------------
    def quarantine_path(self, path: str) -> ActionResult:
        """Move one file into the vault."""
        if self.quarantine is None:
            detail = self._unavailable("quarantine", "przenieść pliku do kwarantanny")
            self._warn(detail)
            return ActionResult(kind=ActionKind.QUARANTINE, target=str(path), ok=False, detail=detail)
        verdict = self.verdict_for_path(str(path))
        try:
            result = self.quarantine.quarantine(
                path, verdict=verdict, threat_name=verdict.threat_name if verdict else ""
            )
        except Exception as exc:  # noqa: BLE001
            detail = f"Błąd kwarantanny: {trouble_pl(exc)}"
            self._warn(detail)
            return ActionResult(kind=ActionKind.QUARANTINE, target=str(path), ok=False, detail=detail)
        self._after_action(result, str(path))
        return result

    def delete_path(self, path: str) -> ActionResult:
        """Remove one file from disk permanently."""
        from ..core.quarantine import delete_file

        target = str(path)
        verdict = self.verdict_for_path(target)
        why_not = delete_file(target, verdict.sha256 if verdict is not None else "")
        result = ActionResult(
            kind=ActionKind.DELETE, target=target, ok=why_not is None,
            detail=f"Nie można usunąć pliku: {why_not}" if why_not else "Plik usunięty trwale.",
        )
        self._after_action(result, target)
        return result

    def ignore_path(self, path: str) -> ActionResult:
        """Whitelist a path: it is excluded from future scans."""
        target = str(path)
        if self.config.decide("excluded_paths", add=[target]):
            self._persist()
        result = ActionResult(
            kind=ActionKind.NONE, target=target, ok=True, detail="Dodano do wykluczeń."
        )
        self._after_action(result, target)
        return result

    def _after_action(self, result: ActionResult, target: str) -> None:
        """Publish the outcome and refresh derived state."""
        with self._lock:
            self._quarantine_cache = None
            if result.ok:
                self._settle(target, result.kind.value)
        try:
            payload = result.to_dict()
        except Exception:  # noqa: BLE001
            payload = {"kind": str(result.kind), "target": target, "ok": result.ok}
        self.bus.publish(
            EventType.ACTION_TAKEN,
            result.describe(),
            level="success" if result.ok else "error",
            **payload,
        )

    def handle_threats(
        self, verdicts: Sequence[FileVerdict] | None = None, *, action: ActionKind | None = None
    ) -> list[ActionResult]:
        """React to every threat of the last scan: with *action*, or else as configured."""
        if verdicts is None:
            result = self.last_scan()
            verdicts = [
                v
                for v in (getattr(result, "verdicts", []) or [])
                if isinstance(v, FileVerdict) and v.is_threat
            ]
        actions: list[ActionResult] = []
        for verdict in verdicts:
            if self.responder is not None:
                try:
                    actions.extend(self.responder.handle_file_threat(verdict, action=action) or [])
                    continue
                except Exception as exc:  # noqa: BLE001
                    self._warn(f"Moduł reakcji zawiódł dla {verdict.path}: {_reason(exc)}")
            if any(d.layer is not DetectionLayer.HEURISTIC for d in verdict.detections):
                actions.append(self.quarantine_path(verdict.path))
            else:
                actions.append(
                    ActionResult(
                        kind=ActionKind.REPORT, target=verdict.path, ok=True,
                        detail="same poszlaki w budowie pliku - plik pozostaje na miejscu",
                    )
                )
        return actions

    # ------------------------------------------------------------------
    # Quarantine
    # ------------------------------------------------------------------
    def quarantine_notice(self) -> str:
        """Why it cannot be said what is in quarantine, if so.  The list is empty then."""
        if self.quarantine is None:
            return self._unavailable("quarantine", "otworzyć kwarantanny")
        return str(getattr(self.quarantine, "notice", "") or "")

    def quarantine_items(self) -> list[QuarantineEntry]:
        with self._lock:
            cached = self._quarantine_cache
        if cached is not None:
            return list(cached)
        if self.quarantine is None:
            return []
        try:
            items = list(self.quarantine.list() or [])
        except Exception as exc:  # noqa: BLE001
            self._warn(f"Nie można odczytać kwarantanny: {_reason(exc)}")
            return []
        items.sort(key=lambda e: e.quarantined_at, reverse=True)
        with self._lock:
            self._quarantine_cache = items
        return list(items)

    def quarantine_entry(self, entry_id: str) -> QuarantineEntry | None:
        if self.quarantine is None:
            return None
        try:
            entry = self.quarantine.get(entry_id)
        except Exception:  # noqa: BLE001
            entry = None
        if entry is not None:
            return entry
        for item in self.quarantine_items():
            if item.entry_id == entry_id:
                return item
        return None

    def quarantine_rows(self) -> list[dict[str, Any]]:
        """Table rows for the quarantine tab."""
        rows: list[dict[str, Any]] = []
        for entry in self.quarantine_items():
            rows.append(
                {
                    "entry_id": entry.entry_id,
                    "path": entry.original_path,
                    "name": os.path.basename(entry.original_path) or entry.original_path,
                    "threat": entry.threat_name or "-",
                    "severity": entry.severity.value,
                    "severity_label": SEVERITY_LABELS_PL.get(entry.severity, entry.severity.value),
                    "date": _fmt_timestamp(entry.quarantined_at),
                    "size": int(entry.size or 0),
                    "size_text": _fmt_size(entry.size),
                    "sha256": entry.sha256,
                }
            )
        return rows

    def restore(self, entry_id: str, *, trust: bool = True) -> ActionResult:
        """Give a file back.

        With *trust* its exact content is remembered as harmless.  Otherwise
        realtime protection would take the file away again a second later.
        """
        if self.quarantine is None:
            detail = self._unavailable("quarantine", "przywrócić pliku")
            self._warn(detail)
            return ActionResult(kind=ActionKind.RESTORE, target=str(entry_id), ok=False, detail=detail)
        entry = self.quarantine_entry(entry_id)
        sha256 = entry.sha256 if entry is not None else ""
        newly_trusted = bool(trust and sha256) and self.config.decide(
            "trusted_files", add=[sha256]
        )
        if newly_trusted:
            # Written down before the file appears: protection may be running in another
            # process, and it is faster than we are.
            self._persist()
        try:
            result = self.quarantine.restore(entry_id)
        except Exception as exc:  # noqa: BLE001
            detail = f"Błąd przywracania: {trouble_pl(exc)}"
            self._warn(detail)
            result = ActionResult(
                kind=ActionKind.RESTORE, target=str(entry_id), ok=False, detail=detail
            )
        if newly_trusted and not result.ok:
            self.config.decide("trusted_files", drop=[sha256])
            self._persist()
        self._after_action(result, result.target or str(entry_id))
        return result

    def delete(self, entry_id: str) -> ActionResult:
        if self.quarantine is None:
            detail = self._unavailable("quarantine", "usunąć pliku z kwarantanny")
            self._warn(detail)
            return ActionResult(kind=ActionKind.DELETE, target=str(entry_id), ok=False, detail=detail)
        try:
            result = self.quarantine.delete(entry_id)
        except Exception as exc:  # noqa: BLE001
            detail = f"Błąd usuwania: {trouble_pl(exc)}"
            self._warn(detail)
            return ActionResult(kind=ActionKind.DELETE, target=str(entry_id), ok=False, detail=detail)
        self._after_action(result, result.target or str(entry_id))
        return result

    def purge_quarantine(self) -> int:
        if notice := self.quarantine_notice():
            self._warn(notice)
            return 0
        try:
            removed = int(self.quarantine.purge_all() or 0)
        except Exception as exc:  # noqa: BLE001
            self._warn(f"Nie można wyczyścić kwarantanny: {_reason(exc)}")
            return 0
        with self._lock:
            self._quarantine_cache = None
        items = self.quarantine_items()
        left = {entry.original_path for entry in items}
        with self._lock:
            for path, index in self._row_index.items():
                put_away = self._rows[index]["result"] == SETTLED_PL[ActionKind.QUARANTINE.value]
                if put_away and path not in left:
                    self._settle(path, ActionKind.DELETE.value)
        message = f"usunięto {count_pl(removed, 'wpis', 'wpisy', 'wpisów')}"
        self.bus.publish(                            # for the log; the vault tells the window
            EventType.LOG,
            f"Kwarantanna nie jest pusta: {message}, a nadal tam jest {len(items)}." if items
            else f"Kwarantanna wyczyszczona — {message}.",
            level="warning" if items else "success",
            removed=removed,
        )
        return removed

    def rescan_quarantine_entry(self, entry_id: str) -> FileVerdict | None:
        """Re-analyse a vaulted sample without restoring it to disk."""
        if self.quarantine is None or self.scanner is None:
            self._warn(self._unavailable("scanner", "przeskanować wpisu kwarantanny"))
            return None
        entry = self.quarantine_entry(entry_id)
        if entry is None:
            self._warn(f"Nie znaleziono wpisu kwarantanny: {entry_id}")
            return None
        try:
            payload = self.quarantine.read_payload(entry_id)
            verdict = self.scanner.scan_bytes(payload, entry.original_path, announce=False)
        except Exception as exc:  # noqa: BLE001
            self._warn(f"Nie można przeskanować wpisu {entry_id}: {_reason(exc)}")
            return None
        if isinstance(verdict, FileVerdict):
            self.bus.publish(
                EventType.LOG,
                f"Ponowna analiza: {entry.original_path} -> "
                f"{SEVERITY_LABELS_PL.get(verdict.severity, verdict.severity.value)} "
                f"({verdict.score:.1f}/100).",
                level="warning" if verdict.is_threat else "success",
            )
        return verdict

    # ------------------------------------------------------------------
    # Realtime protection
    # ------------------------------------------------------------------
    def set_realtime(self, enabled: bool, *, remember: bool = False) -> bool:
        """Turn realtime protection on/off.  Idempotent, never raises.

        ``True`` means that this is how things are now.  *remember* makes it the user's
        choice for the next start as well, even if there is nothing to guard yet.
        """
        with self._switching:
            if enabled and self._shutdown:
                return False
            return self._switch_realtime(enabled, remember)

    def _switch_realtime(self, enabled: bool, remember: bool) -> bool:
        monitor = self.monitor
        procmon = self.procmon
        if enabled:
            if monitor is None:
                self._warn(self._unavailable("monitor", "włączyć ochrony w czasie rzeczywistym"))
                return False
            if remember and not self.config.realtime_enabled:
                self.config.realtime_enabled = True
                self._persist()
            try:
                if not _safe_bool(getattr(monitor, "is_running", False)):
                    monitor.start(list(self.config.realtime_paths or []))
            except Exception as exc:  # noqa: BLE001
                self._warn(f"Nie można włączyć ochrony w czasie rzeczywistym: {_reason(exc)}")
                return False
            if not self.realtime_running:
                return False                  # the monitor has said why
            if procmon is not None and self.config.procmon_enabled:
                try:
                    if not _safe_bool(getattr(procmon, "is_running", False)):
                        procmon.start()
                except Exception as exc:  # noqa: BLE001
                    self._warn(f"Nie można uruchomić monitora procesów: {_reason(exc)}")
            self._mark_running(True)
            return True

        ok = True
        if monitor is not None:
            try:
                if _safe_bool(getattr(monitor, "is_running", False)):
                    monitor.stop()
                    self._leave_them_to_the_user()
            except Exception as exc:  # noqa: BLE001
                self._warn(f"Nie można zatrzymać ochrony w czasie rzeczywistym: {_reason(exc)}")
                ok = False
        if procmon is not None:
            try:
                if _safe_bool(getattr(procmon, "is_running", False)):
                    procmon.stop()
            except Exception as exc:  # noqa: BLE001
                self._warn(f"Nie można zatrzymać monitora procesów: {_reason(exc)}")
                ok = False
        self._mark_running(self.realtime_running)
        if remember and self.config.realtime_enabled:
            self.config.realtime_enabled = False
            self._persist()
        return ok

    def _mark_running(self, running: bool) -> None:
        """Let other Aegis processes know that somebody is keeping watch, and over what.

        Each process has a mark of its own.  With a common one, whoever ended first took
        away that of all the others.
        """
        me = describe_process(os.getpid())
        mark = Path(self.config.data_dir) / f"realtime-{os.getpid()}.json"
        fresh = mark.with_suffix(".tmp")
        try:
            if running and me is not None:
                self._mark = {
                    "pid": me.pid, "created": me.created, "boot": boot_id(),
                    **self._news_for_others(),
                }
                # Whoever reads it at this moment must find all of it, or he would say that
                # nobody is keeping watch.
                fresh.write_text(json.dumps(self._mark), encoding="utf-8")
                os.replace(fresh, mark)
            elif self._mark is not None:
                self._mark = None
                mark.unlink(missing_ok=True)
                fresh.unlink(missing_ok=True)
        except OSError:
            pass                              # only a courtesy to `aegis status`

    def keep_mark(self) -> None:
        """Bring the mark up to date.  Whoever has protection running calls this again and
        again: `aegis status` is over in a moment and has no numbers of its own."""
        if self._mark is None or time.monotonic() < self._marked_at + _MARK_SEC:
            return
        if not self._switching.acquire(blocking=False):
            return                            # it is being switched on or off right now
        try:
            self._marked_at = time.monotonic()
            if self.realtime_running and {**self._mark, **self._news_for_others()} != self._mark:
                self._mark_running(True)
        finally:
            self._switching.release()

    def _news_for_others(self) -> dict[str, Any]:
        """What we guard, what has been found, and what is left for the user to decide."""
        says, left = self._monitor_says(), self._unhandled_here()[:MAX_UNHANDLED]
        with self._lock:
            known = [(row["found_at"], self._verdicts.get(row["path"])) for row in left]
        return {
            "paths": says.get("paths", []), "missing": says.get("missing", []),
            "uncovered": says.get("uncovered", []), "backend": str(says.get("backend", "")),
            "unchecked": says.get("unchecked", 0), **self._found_so_far(),
            "unhandled": [
                {"found_at": found_at, "verdict": verdict.to_dict()}
                for found_at, verdict in known if verdict is not None
            ],
        }

    def _found_so_far(self) -> dict[str, int]:
        """Since this process was started, by protection as well as by scans."""
        with self._lock:
            return {
                "scanned": self._counts["scanned"],
                "threats": self._counts["threats"] + len(self._found_out),
                "behavior_alerts": self._counts["behavior_alerts"],
            }

    def guards(self) -> list[dict[str, Any]]:
        """Other Aegis processes that have realtime protection running, by their marks.

        *paths* are the folders one of them guards, or None: older versions do not say.
        Nor do they say what they have found so far, and what they have left alone.
        """
        others: list[dict[str, Any]] = []
        for mark in sorted(Path(self.config.data_dir).glob("realtime-*.json")):
            try:
                said = json.loads(mark.read_text(encoding="utf-8"))
                pid, created = int(said["pid"]), float(said["created"])
                same_boot = said["boot"] == boot_id()      # start times count from there
            except (OSError, ValueError, KeyError, TypeError):
                continue
            if pid == os.getpid():
                continue
            info = describe_process(pid)
            if same_boot and info is not None and abs(info.created - created) < 1.5:
                folders, left = said.get("paths"), said.get("unhandled")
                missing, uncovered = said.get("missing"), said.get("uncovered")
                others.append({
                    "pid": pid,
                    "paths": [*map(str, folders)] if isinstance(folders, list) else None,
                    "missing": [*map(str, missing)] if isinstance(missing, list) else [],
                    "uncovered": [*map(str, uncovered)] if isinstance(uncovered, list) else [],
                    "unhandled": left if isinstance(left, list) else [],
                    "backend": str(said.get("backend") or ""),
                    **{
                        key: said[key] for key in ("unchecked", *self._found_so_far())
                        if isinstance(said.get(key), int)
                    },
                })
                continue
            try:
                mark.unlink(missing_ok=True)  # killed, it could not do so itself
            except OSError:
                pass
        return others

    def guarded_by(self) -> int | None:
        """PID of another Aegis that has realtime protection running, if any."""
        return next((guard["pid"] for guard in self.guards()), None)

    def _unguarded(self, watched: Sequence[str]) -> list[str]:
        """Folders from the settings that are neither among these nor part of one."""
        def place(path: str) -> str:
            return os.path.normcase(os.path.abspath(os.path.expanduser(path)))

        def is_part_of(path: str, folder: str) -> bool:
            return path.startswith(folder.rstrip(os.sep) + os.sep) and not self.config.is_excluded(
                path, below=folder
            )

        places = {place(path) for path in watched}
        left = [path for path in self.config.realtime_paths or [] if place(path) not in places]
        if not left or not places:
            return left                       # as usual, and without a look at the disk
        places = {os.path.realpath(path) for path in places}
        return [
            path for path in left
            if (real := os.path.realpath(place(path))) not in places
            and not any(is_part_of(real, folder) for folder in places)
        ]

    @property
    def realtime_running(self) -> bool:
        monitor = self.monitor
        return monitor is not None and _safe_bool(getattr(monitor, "is_running", False))

    def _monitor_says(self) -> dict[str, Any]:
        try:
            says = self.monitor.status() if self.monitor is not None else None
        except Exception:  # noqa: BLE001
            return {}
        return dict(says) if isinstance(says, dict) else {}

    def realtime_status(self) -> dict[str, Any]:
        """Everything the realtime tab shows."""
        monitor = self.monitor
        status = self._monitor_says()
        running = self.realtime_running
        folders = self.config.realtime_paths or []
        unguarded = self._unguarded(status.get("paths", ()) if running else ())
        others = self.guards() if unguarded or not running else []
        if unguarded and others:
            watched = [path for guard in others for path in guard["paths"] or folders]
            unguarded = self._unguarded(watched + (status.get("paths", []) if running else []))
        elsewhere = None if running or not others else others[0]["pid"]
        if not running and not others:
            state = "wyłączona"
        elif len(unguarded) == len(folders):
            state = "wyłączona dla katalogów z ustawień"
        else:
            state = ("włączona częściowo" if unguarded else "włączona") + (
                f" (w procesie {elsewhere})" if elsewhere else ""
            )
        for key in ("missing", "uncovered"):
            own = list(status.get(key) or ())
            theirs = {path for guard in others for path in guard[key]} - set(own)
            status[key] = own + [path for path in folders if path in theirs]
        status.setdefault("backend", getattr(monitor, "backend", "brak") if monitor else "brak")
        if elsewhere is not None and others[0].get("backend"):
            status["backend"] = others[0]["backend"]    # not what this process would make use of
        status.setdefault("paths", list(folders))
        status.update(
            {
                "available": monitor is not None,
                "running": running,
                "guarded_by": elsewhere,
                "guards": others,
                "unguarded": unguarded,
                "state": state,
                "enabled": bool(self.config.realtime_enabled),
                "min_severity": self.config.realtime_min_severity,
                "action": self.config.realtime_action.value,
                "action_label": ACTION_LABELS_PL.get(
                    self.config.realtime_action, self.config.realtime_action.value
                ),
            }
        )
        return status

    def procmon_status(self) -> dict[str, Any]:
        procmon = self.procmon
        status: dict[str, Any] = {}
        if procmon is not None:
            try:
                raw = procmon.status()
                if isinstance(raw, dict):
                    status = dict(raw)
            except Exception:  # noqa: BLE001
                status = {}
        status.setdefault("backend", getattr(procmon, "backend", "brak") if procmon else "brak")
        status.update(
            {
                "available": procmon is not None,
                "running": procmon is not None and _safe_bool(getattr(procmon, "is_running", False)),
                "enabled": bool(self.config.procmon_enabled),
            }
        )
        return status

    def _live_verdicts(self) -> list[Any]:
        """Current verdicts about programs, without those that the user has settled or that
        have ended."""
        if self.behavior is None:
            return []
        try:
            verdicts = list(self.behavior.verdicts(now=time.time()) or [])
        except Exception:  # noqa: BLE001
            return []
        if self.responder is None:
            return verdicts
        return [
            v for v in verdicts
            if v.pid is None
            or self._still_runs(v) and not self.responder.is_let_go(v.pid, v.created)
        ]

    def _serious_verdicts(self) -> list[Any]:
        """Verdicts that call for something to be done, or at least to be known, apart from
        those that there is a decision to be made about already.

        Also about programs that have ended, unless the matter has been settled: whoever
        destroys documents and is over in no time is no less of a danger.
        """
        if self.behavior is None:
            return []
        try:
            verdicts = list(self.behavior.verdicts(now=time.time()) or [])
        except Exception:  # noqa: BLE001
            return []
        return [
            v for v in verdicts
            if v.severity in (Severity.HIGH, Severity.CRITICAL) and (
                v.pid is None or self.responder is None
                or not self.responder.is_on_record(v.pid, v.created)
                and not self.responder.is_settled(v.pid, v.created)
                and (self._still_runs(v) or self.lost_files(v.pid))
            )
        ]

    @staticmethod
    def _describe_away(row: dict[str, Any]) -> str:
        """News of somebody who was over before he could be stopped, or has come back."""
        number = count_pl(row["lost_in_all"], "dokument", "dokumenty", "dokumentów")
        if not row["pid"]:
            return f"Nie udało się ustalić, który program zniszczył {number}."
        said = f"Program {row['name']} " + ("" if row["certain"] else "prawdopodobnie ") + (
            f"zniszczył {number}" if row["lost_in_all"] else f"szkodził ({row['threat']})"
        )
        if row["again"]:
            numbers = ", ".join(map(str, row["again"]))
            said += (
                f" i nadal działa (PID {numbers})" if row["at_large"]
                else f", a teraz znowu działa (PID {numbers})"
            )
        else:
            said += " i już nie działa" + (", ale został jego plik" if row["file_left"] else "")
        return f"{said}. Zdecyduj, co z nim zrobić." if row["again"] or row["file_left"] else (
            f"{said}."
        )

    @staticmethod
    def _still_runs(verdict: Any) -> bool:
        info = describe_process(verdict.pid)
        return info is not None and (
            not verdict.created or abs(info.created - verdict.created) < 1.5
        )

    # -- programs waiting for a decision ---------------------------------
    def suspended_rows(self) -> list[dict[str, Any]]:
        """Programs waiting for a decision, oldest first, ready for display.

        Also those that have ended before there was one.  Their files may still be there, and
        *again* lists the processes of whoever has been started once more - or goes on, as
        nobody has stopped it, and *at_large* says why.  If nobody knows who has destroyed some
        documents, *pid* is 0, and it is for the user to take note of that.
        """
        if self.responder is None:
            return []
        try:
            records = [(record, True, []) for record in self.responder.suspended()]
            records += [(record, False, again) for record, again in self.responder.ended()]
            if (unsolved := self.responder.unsolved()) is not None:
                records.append((unsolved, False, []))
        except Exception as exc:  # noqa: BLE001
            self._warn(f"Nie można sprawdzić wstrzymanych programów: {_reason(exc)}")
            return []
        return [
            {
                "pid": record.pid,
                "created": record.created,
                "name": record.label,
                "process": record.name,
                "program": record.program or "",
                "cmdline": record.cmdline,
                "threat": describe_threat(record.threat_name),
                "score": record.score,
                "severity": record.severity,
                "severity_label": SEVERITY_LABELS_PL.get(Severity(record.severity), record.severity),
                "reasons": list(record.reasons),
                "since": _fmt_timestamp(record.since),
                "lost": list(record.lost),
                "lost_in_all": record.lost_in_all,
                "on_trial": record.presumed,
                "running": running,
                "again": again,
                "at_large": (
                    at_large := record.at_large if any(pid in record.tree for pid in again) else ""
                ),
                "got_away": record.got_away,
                "certain": record.is_certain,
                "formerly": list(record.formerly),
                "ends": (ends := _fmt_clock(self.responder.will_end_at(record))),
                "file_left": bool(left := self.responder.files_left(record)),
                "state": (
                    "nie wiadomo, kto to był" if not record.pid
                    else "nadal działa" if at_large
                    else "znowu działa" if again
                    else "już nie działa, został plik" if not running and left
                    else "już nie działa" if not running
                    else "sprawdzany" if record.presumed
                    else f"zakończę o {ends}" if ends else "czeka na decyzję"
                ),
            }
            for record, running, again in records
        ]

    @staticmethod
    def choices(row: dict[str, Any]) -> dict[str, str]:
        """What the question about a program is called, and its possible answers.

        Without *end* there is nothing left to be ended or put away, and nothing to be
        decided *later*.
        """
        name, over = one_line(row["name"]), not row["running"]
        if over and not row["again"] and not row["file_left"]:
            return {
                "title": f"Program „{name}” już nie działa" if row["pid"]
                else "Nie wiadomo, kto zniszczył pliki", "end": "", "keep": "Rozumiem",
                "later": "",
            }
        if over and not row["again"]:
            title, end = f"Został plik programu „{name}”", "Zabierz do kwarantanny"
        else:
            title, end = f"Zatrzymałem program „{name}”", "Zakończ program"
            if over:
                title = f"Program „{name}” {'nadal' if row['at_large'] else 'znowu'} działa"
            elif row["on_trial"]:
                title = f"Sprawdzam program „{name}”"
        return {
            "title": title, "end": end, "keep": f"{'Zostaw' if over else 'Wznów'} — znam ten program",
            "later": "Nie kończ — zdecyduję później" if row["ends"] else "Zdecyduję później",
        }

    def answered(self, row: dict[str, Any]) -> dict[str, str]:
        """What takes the place of a question about a program that waits no more.

        *how* it ended is "" if nobody knows.  For some minutes somebody does.
        """
        name, outcome = one_line(row["name"]), None
        if not row["pid"]:
            return {
                "title": "Tej wiadomości nie ma już na liście", "how": "",
                "text": "Sprawca się znalazł albo ktoś już przyjął ją do wiadomości.",
            }
        if self.responder is not None:
            outcome = self.responder.what_became_of(row["pid"], row["created"])
        if outcome is None:
            return {
                "title": f"Program „{name}” nie czeka już na decyzję", "how": "",
                "text": "Nie ma już o czym decydować.",
            }
        how, what = outcome.how, outcome.describe()
        if how == "ended" and not row["running"] and not row["again"]:
            how, what = "taken", "przestał działać już wcześniej" + (
                ", a jego plik jest w kwarantannie" if outcome.put_away else ""
            )
        title = {
            "ended": f"Program „{name}” został zakończony",
            "resumed": f"Program „{name}” został wznowiony",
            "released": f"Program „{name}” działa dalej — to nie on niszczył pliki",
            "cleared": f"To nie program „{name}” zniszczył pliki",
            "kept": f"Plik programu „{name}” zostaje na miejscu",
        }.get(how, f"Program „{name}” już nie działa")
        text = f"Nie ma już o czym decydować: {what}."
        if outcome.put_away:
            text += " Jeśli to był Twój program, przywróć jego plik w zakładce Kwarantanna."
        return {"title": title, "how": how, "text": text}

    @staticmethod
    def advise_suspended(row: dict[str, Any]) -> str:
        """What there is to decide about a stopped program."""
        if not row["pid"]:
            return (
                "Nie udało się ustalić, który program to zrobił, więc może dalej działać. Uruchom "
                "pełne skanowanie, a zniszczone pliki odtwórz z kopii zapasowej."
            )
        if row["on_trial"]:
            return (
                "Wskazują na niego poszlaki. Jeśli pliki będą niszczone dalej, choć ten program "
                "stoi, zostanie wznowiony sam."
            )
        if not row["running"]:
            if row["at_large"]:
                return ("" if row["certain"] else "Wskazują na niego tylko poszlaki. ") + (
                    f"Program działa dalej. Nie zatrzymałem go: {row['at_large']}. Jeśli go nie "
                    "znasz, zakończ go" + (
                        ", a jego plik trafi do kwarantanny." if row["file_left"] else "."
                    )
                )
            doubt = "" if row["certain"] else (
                "Skończył się, zanim dało się go zatrzymać i sprawdzić, więc wskazują na niego "
                "tylko poszlaki. "
            )
            if row["again"]:
                numbers = ", ".join(map(str, row["again"]))
                return doubt + (
                    f"Ktoś uruchomił ten program od nowa i teraz działa (PID {numbers}). Jeśli go "
                    "nie znasz, zakończ go, a jego plik trafi do kwarantanny."
                )
            if row["file_left"]:
                return doubt + (
                    "Program już nie działa, ale jego plik nadal jest na dysku i można go "
                    "uruchomić od nowa. Jeśli go nie znasz, zabierz plik do kwarantanny."
                )
            return doubt + (
                "Program już nie działa, a jego pliku nie ma na dysku, więc nie ma czego zabrać. "
                "Zniszczone pliki trzeba odtworzyć z kopii zapasowej."
            )
        if row["ends"]:
            return (
                f"Program stoi i nic już nie zrobi. Zgodnie z ustawieniami o {row['ends']} zakończę "
                "go sam, a jego plik zabiorę do kwarantanny. Jeśli go znasz i to Ty zleciłeś tę "
                "pracę, wznów go przed tą godziną."
            )
        return (
            "Program stoi i nic już nie zrobi. Jeśli go znasz i to Ty zleciłeś tę pracę, "
            "wznów go. W przeciwnym razie zakończ go."
        )

    def explain_suspended(self, row: dict[str, Any], *, advice: bool = True) -> str:
        """Why a program was stopped, in words meant for the person deciding."""
        lines = [
            f"Program: {one_line(row['program'] or row['process'] or '?')}",
            f"Polecenie: {one_line(row['cmdline'] or '-')}",
            f"PID: {row['pid']}, " + (
                f"zauważony o {row['since']}" + ("" if row["at_large"] else ", gdy już się skończył")
                if row["got_away"] else f"wstrzymany o {row['since']}"
            ),
        ] if row["pid"] else [f"Zauważono: {row['since']}"]
        lines += [
            f"Rozpoznanie: {row['threat']} (poziom: {row['severity_label']}, {row['score']:.0f}/100)",
            "",
            "Po czym go rozpoznano:" if row["pid"] else "Po czym to rozpoznano:",
            *(f"  • {one_line(reason)}" for reason in row["reasons"]),
            "",
        ]
        lost, number, rest = self.lost_to(row)
        if lost:
            lines.append(f"Zniszczone pliki ({number}), do odtworzenia z kopii zapasowej:")
            lines += [f"  • {one_line(path)}" for path in lost]
            if rest:
                lines.append(f"  • {rest}")
            lines.append("")
        if advice:
            lines.append(self.advise_suspended(row))
        return "\n".join(lines).rstrip()

    def lost_to(self, row: dict[str, Any], show: int = 8) -> tuple[list[str], int, str]:
        """Some of the documents a stopped program has destroyed, how many there are in all,
        and where to find those that are not among the first ones."""
        known = sorted({*row["lost"], *self.lost_files(row["pid"] or None)})
        number = max(len(known), row["lost_in_all"])
        rest = ""
        if number > show:
            # As long as somebody is on trial, it is not settled whose doing it was.
            where = "trafią do dziennika" if row["on_trial"] else "wymienia dziennik"
            rest = f"...i jeszcze {number - show}; wszystkie {where}: {self.config.log_path}"
        return known[:show], number, rest

    def lost_files(self, pid: int | None) -> list[str]:
        """Documents this program (or somebody unknown) has destroyed, as far as this process
        has been watching."""
        if self.behavior is None:
            return []
        try:
            return sorted(self.behavior.lost_files(pid))
        except Exception:  # noqa: BLE001 - extra information only
            return []

    def end_suspended(self, pid: int) -> list[ActionResult]:
        """The user confirms: end the program and put its file away."""
        if self.responder is None:
            self._warn(self._unavailable("responder", "zakończyć programu"))
            return []
        results = list(self.responder.end_suspended(int(pid)))
        if results and results[0].ok and self.behavior is not None:
            self.behavior.forget(int(pid))
        with self._lock:
            self._quarantine_cache = None
        return results

    def postpone(self, pid: int) -> str | None:
        """The user does not want it to be ended before he has decided.  Returns why, if
        that cannot be done any more."""
        return self.responder.postpone(int(pid)) if self.responder is not None else None

    def _leave_them_to_the_user(self) -> None:
        """Protection was going to end these in a minute, and there is none any more."""
        for record in self.responder.suspended() if self.responder is not None else ():
            if record.ends_at and not self.responder.is_examined_elsewhere(record):
                self.responder.postpone(record.pid)

    def resume_suspended(self, pid: int) -> ActionResult:
        """The user vouches for the program, or knows by now that somebody unknown has
        destroyed documents (0)."""
        if self.responder is None:
            detail = self._unavailable("responder", "wznowić programu")
            self._warn(detail)
            return ActionResult(
                kind=ActionKind.RESUME_PROCESS, target=f"pid:{pid}", ok=False, detail=detail
            )
        if not pid:
            result = self.responder.take_note()
            if result.ok and self.behavior is not None:
                self.behavior.forget(None)
            return result
        return self.responder.resume_process(int(pid))

    def release_suspects(self) -> None:
        """Let everybody go who stands still on mere suspicion, with nobody to clear them.

        Protection does that itself when it ends.  This is for whoever it leaves behind if
        it is killed.  Where another Aegis is keeping watch, they are its own affair.
        """
        if self.responder is None or self.realtime_running or self.guarded_by() is not None:
            return
        for row in self.suspended_rows():
            if row["on_trial"]:
                self.responder.release(row["pid"], "nikt już nie sprawdza, czy to jego sprawka")

    def behavior_status(self) -> dict[str, Any]:
        engine = self.behavior
        verdicts = self._live_verdicts()
        threats = [v for v in verdicts if v.severity in (Severity.HIGH, Severity.CRITICAL)]
        with self._lock:
            alerts = self._counts["behavior_alerts"]
        return {
            "available": engine is not None,
            "enabled": bool(self.config.behavior_enabled),
            "rules": len(self.behavior_rules()),
            "tracked": len(verdicts),
            "threats": len(threats),
            "alerts": alerts,
            "window_sec": self.config.behavior_window_sec,
            "mass_ops_threshold": self.config.behavior_mass_ops_threshold,
            "entropy_threshold": self.config.behavior_entropy_threshold,
        }

    def behavior_rules(self) -> list[dict[str, Any]]:
        engine = self.behavior
        if engine is None:
            return []
        try:
            return [dict(rule) for rule in (engine.rules() or []) if isinstance(rule, dict)]
        except Exception:  # noqa: BLE001
            return []

    def behavior_verdicts(self) -> list[dict[str, Any]]:
        raw = self._live_verdicts()
        rows: list[dict[str, Any]] = []
        for verdict in raw:
            try:
                rows.append(
                    {
                        "pid": getattr(verdict, "pid", None),
                        "process": getattr(verdict, "process", "") or "(nieprzypisane)",
                        "threat": verdict.threat_name or "-",
                        "score": float(getattr(verdict, "score", 0.0) or 0.0),
                        "severity": Severity(verdict.severity).value,
                        "events": int(getattr(verdict, "event_count", 0) or 0),
                    }
                )
            except Exception:  # noqa: BLE001
                continue
        return rows

    def recent_alerts(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            items = list(self._alerts)
        return items[-limit:]

    def add_realtime_path(self, path: str) -> bool:
        target = str(path).strip()
        if not target:
            return False
        if not os.path.isdir(target):
            self._warn(f"Ścieżka nie jest katalogiem: {target}")
            return False
        if target in self.config.realtime_paths:
            return False
        self.config.realtime_paths.append(target)
        self._persist()
        self.bus.publish(
            EventType.LOG, f"Dodano katalog do ochrony: {target}", level="info", path=target
        )
        # Also when it is not running although the user wants it to: it stopped when the
        # last folder was taken off the list.
        if self.realtime_running or self.config.realtime_enabled:
            self.set_realtime(False)
            self.set_realtime(True)
        return True

    def remove_realtime_path(self, path: str) -> bool:
        target = str(path)
        if target not in self.config.realtime_paths:
            return False
        self.config.realtime_paths.remove(target)
        self._persist()
        self.bus.publish(
            EventType.LOG, f"Usunięto katalog z ochrony: {target}", level="info", path=target
        )
        if self.realtime_running:
            self.set_realtime(False)
            self.set_realtime(True)
        return True

    # ------------------------------------------------------------------
    # Virus database / threat intel
    # ------------------------------------------------------------------
    def db_version(self) -> str:
        if self.db is None:
            return "brak"
        try:
            return str(self.db.version())
        except Exception:  # noqa: BLE001
            return "nieznana"

    def notices(self) -> list[str]:
        """What the user has to know about our own files."""
        notices = (self.config.notice, self.db_notice(), self.quarantine_notice())
        return [notice for notice in notices if notice]

    def notices_seen(self) -> None:
        """The user has read them.  What has happened once need not be told by others, too."""
        if seen := getattr(self.db, "notice_seen", None):
            seen()

    def db_notice(self) -> str:
        """What the user has to know about the file with the database, if anything."""
        if self.db is None:
            return f"Nie udało się otworzyć bazy wirusów ({self.subsystem_errors().get('db', '?')})."
        return str(getattr(self.db, "notice", "") or "")

    def db_stats(self) -> dict[str, Any]:
        """Numbers about the signature database.

        The dashboard asks for them all the time, and while an update is being
        written the database is busy for seconds.  So an outdated answer is given
        at once and renewed in the background; only the first one is waited for.
        """
        now = time.monotonic()
        with self._lock:
            cached = self._db_stats_cache
            if cached is not None:
                busy = self._db_stats_refresh is not None and self._db_stats_refresh.is_alive()
                if now - cached[0] >= self.DB_STATS_TTL and not busy and not self._shutdown:
                    self._db_stats_refresh = threading.Thread(
                        target=self._read_db_stats, name="aegis-db-stats", daemon=True
                    )
                    self._db_stats_refresh.start()
                return dict(cached[1])
        return dict(self._read_db_stats())

    def _read_db_stats(self) -> dict[str, Any]:
        if self.db is None:
            stats = {"total": 0, "by_kind": {}, "by_source": {}, "version": "brak"}
        else:
            try:
                raw = self.db.stats()
                stats = dict(raw) if isinstance(raw, dict) else {}
            except Exception as exc:  # noqa: BLE001
                stats = {"total": 0, "by_kind": {}, "by_source": {}, "version": "nieznana", "error": str(exc)}
        stats.setdefault("total", 0)
        stats.setdefault("by_kind", {})
        stats.setdefault("by_source", {})
        stats.setdefault("version", self.db_version())
        with self._lock:
            self._db_stats_cache = (time.monotonic(), dict(stats))
        return stats

    def db_last_update(self) -> float | None:
        if self.updater is None:
            return None
        try:
            value = self.updater.last_update()
            return float(value) if value else None
        except Exception:  # noqa: BLE001
            return None

    def db_last_update_text(self, feeds: Sequence[dict[str, Any]] | None = None) -> str:
        """With lists in the database, "never" cannot be the answer."""
        last = self.db_last_update()
        rows = self.feeds() if feeds is None else feeds
        undated = not last and any(row["indicators"] and row["id"] != "builtin" for row in rows)
        return "nieznana" if undated else _fmt_timestamp(last)

    def feeds(self) -> list[dict[str, Any]]:
        """Rows for the virus-database tab."""
        if self.updater is None:
            return []
        try:
            raw = self.updater.available() or []
        except Exception as exc:  # noqa: BLE001
            self._warn(f"Nie można odczytać listy źródeł: {_reason(exc)}")
            return []
        own = self.db_stats().get("by_source") or {}
        rows: list[dict[str, Any]] = []
        for item in raw:
            if not isinstance(item, dict):
                continue
            row = dict(item)
            builtin = row["id"] == "builtin"
            last = row.get("last_success")
            row["indicators"] = own.get(row["id"], 0)
            row["status"], row["tag"] = self._feed_status(row, last)
            row["source"] = "część programu" if builtin else row.get("homepage") or row.get("url", "")
            row["last_update"] = last
            row["last_update_text"] = (
                "-" if builtin else
                "nieznana" if row["indicators"] and not last else _fmt_timestamp(last)
            )
            rows.append(row)
        return rows

    def _feed_status(self, row: dict[str, Any], last: float | None) -> tuple[str, str]:
        """State of one source in a few words, and the colour of its row."""
        no_key = bool(row.get("requires_key") and not row.get("has_key"))
        if row["id"] == "builtin":
            return "wbudowane", "clean"
        if not row.get("enabled"):
            if row.get("indicators"):
                return "wyłączone, wskaźniki zostały", "unchecked"
            return ("wyłączone, wymaga klucza" if no_key else "wyłączone"), "unchecked"
        old = not last or self._is_old(last)
        if no_key and old:                 # otherwise another process has one, and uses it
            return "wymaga klucza", "medium"
        if row.get("last_error"):
            return f"błąd: {row.get('why') or row['last_error']}", "high"
        if not last:
            return ("nieaktualne" if row.get("indicators") else "jeszcze nie pobrane"), "low"
        return ("nieaktualne", "low") if old else ("aktualne", "clean")

    def _is_old(self, last: float) -> bool:
        """Has an update that should have happened since then failed to appear?"""
        return time.time() - last > max(1.0, float(self.config.update_interval_hours)) * 2 * 3600

    def _about_sources(self, feeds: Sequence[dict[str, Any]]) -> tuple[list[str], list[str]]:
        """What the main page has to say about them: ``(warnings, remarks)``.

        One that could not be reached today still has the list of yesterday.  That is worth
        a remark, but no alarm.
        """
        on = [row for row in feeds if row.get("enabled") and row["id"] != "builtin"]
        never = [row for row in on if not row["last_update"] and not row.get("indicators")]
        # From a damaged database, or with a clock that was wrong.
        undated = [row for row in on if not row["last_update"] and row.get("indicators")]
        old = [row for row in on if row["last_update"] and self._is_old(row["last_update"])]
        failed = [
            row for row in on
            if row.get("last_error") and not any(row in rows for rows in (never, undated, old))
        ]
        warnings: list[str] = []
        if never:
            warnings.append(
                f"Baza wirusów nie była jeszcze aktualizowana{self._reasons(never, alone=True)}."
                if len(never) == len(on) else
                f"Baza wirusów jest niepełna, nie pobrano{self._reasons(never)}."
            )
        if undated:
            warnings.append(f"Nie wiadomo, z kiedy są listy w bazie{self._reasons(undated)}.")
        if old:
            whole = len(old) + len(never) == len(on)
            warnings.append(
                f"{'Baza' if whole else 'Część bazy'} wirusów jest przestarzała"
                f"{self._reasons(old, ages=True)}."
            )
        remarks: list[str] = []
        if failed:
            remarks.append(
                f"Nie udało się ostatnio odświeżyć{self._reasons(failed)}. "
                "Nadal działa poprzednia lista."
            )
        if shut := self.unused_key(feeds):
            remarks.append(
                "Masz klucz abuse.ch, ale źródła, które otwiera, są wyłączone: "
                f"{_names_of(shut)}."
            )
        return warnings, remarks

    def unused_key(self, feeds: Sequence[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
        """Sources that are off although there is the key they need, and nobody wanted that.

        Whoever has switched one of them on, or off, knows how to, and has made a choice.
        """
        opened = [
            row for row in (self.feeds() if feeds is None else feeds)
            if row.get("requires_key") and row.get("has_key")
        ]
        if any(row.get("enabled") for row in opened):
            return []
        return [row for row in opened if row["id"] not in self.config.feeds_declined]

    def what_failed(self, feed_ids: Iterable[str]) -> str:
        """Which of these sources that was, and why, as the rest of a sentence."""
        failed = set(feed_ids)
        return self._reasons([row for row in self.feeds() if row["id"] in failed])

    @staticmethod
    def _reasons(
        rows: Sequence[dict[str, Any]], *, ages: bool = False, alone: bool = False
    ) -> str:
        """``: URLhaus, ThreatFox (30 dni, awaria serwera, HTTP 503); GitHub (3 dni)``.

        Named together if it is the same with all of them.  If they are all there are, the
        reason *alone* will do.
        """
        groups: dict[str, list[dict[str, Any]]] = {}
        for row in rows:
            reason = "wymaga klucza" if row["status"] == "wymaga klucza" else (
                (row.get("why") or row["last_error"]) if row.get("last_error") else ""
            )
            age = _fmt_age(row["last_update"]) if ages else ""
            groups.setdefault(", ".join(filter(None, (age, reason))), []).append(row)
        if alone and len(groups) == 1:
            [reason] = groups
            return f": {reason}" if reason else ""
        return ": " + "; ".join(
            _names_of(group) + (f" ({reason})" if reason else "") for reason, group in groups.items()
        )

    def set_feed_enabled(self, feed_id: str, enabled: bool) -> None:
        changed = self._decide_on_sources([feed_id], enabled)
        self._persist()
        if changed and not enabled:
            self.run_background(self._feed_switched_off, feed_id, label="wyłączanie źródła")

    def _decide_on_sources(self, feed_ids: Sequence[str], on: bool) -> bool:
        """Switch them, without saving that yet; False if that is how they already were."""
        if on:
            self.config.decide("feeds_declined", drop=feed_ids)
            return self.config.decide("feeds_enabled", add=feed_ids)
        # As long as there is no key they are of no use anyway, so that decides nothing.
        self.config.decide("feeds_declined", add=[
            row["id"] for row in self.feeds()
            if row["id"] in feed_ids and row["requires_key"] and row["has_key"]
        ])
        return self.config.decide("feeds_enabled", drop=feed_ids)

    def switch_sources(self, feed_ids: Sequence[str], on: bool) -> list[str] | None:
        """The same from the terminal: done when it returns, or not at all.

        Returns what there is to say about it.  None means that nothing was changed, and the
        log says why.
        """
        known = [row["id"] for row in self.feeds()]
        problem = ""
        if self.updater is None:
            problem = self._unavailable("updater", "przełączyć źródeł")
        elif strangers := [feed_id for feed_id in feed_ids if feed_id not in known]:
            problem = f"Nie ma źródła „{strangers[0]}”, a tylko: {', '.join(known)}."
        elif not on and "builtin" in feed_ids:
            problem = ALWAYS_ON_PL
        elif self.config.notice:
            # What applies now are the defaults.  Saved, they would switch off all the others.
            problem = (
                "Źródła zostają, jakie były, bo nie da się odczytać ustawień z pliku "
                f"{self.config.config_path}. Popraw go i spróbuj ponownie."
            )
        else:
            self._decide_on_sources(feed_ids, on)
            try:
                self.config.save()
            except OSError as exc:
                problem = f"Nie udało się zapisać ustawień: {_reason(exc)}"
        if problem:
            self._warn(problem)
            return None
        said = [] if on else [self._feed_switched_off(feed_id) for feed_id in feed_ids]
        return [message for message in said if message]

    def put_key_to_use(self, former: str) -> str:
        """A key of abuse.ch has just been saved in place of *former*: fetch what it opens.

        The first one switches the sources on that have been waiting for it.  Until then they
        are off, and nobody would look for another switch after having entered it.  Returns a
        sentence about that for the user.
        """
        if self.updater is None or self.config.abuse_ch_key in ("", former):
            return ""
        opened = [row for row in self.feeds() if row["requires_key"] and row["has_key"]]
        waiting = [] if former else [
            row for row in opened
            if not row["enabled"] and row["id"] not in self.config.feeds_declined
        ]
        if waiting:
            self._decide_on_sources([row["id"] for row in waiting], True)
            self._persist()
            self.bus.publish(
                EventType.LOG,
                f"Wpisany klucz otwiera źródła: {_names_of(waiting)}. Zostały włączone, a wyłącza "
                "się je w zakładce „Baza wirusów”.",
            )
        using = [row for row in opened if row["enabled"] or row in waiting]
        if not using:
            return "Źródła, które otwiera ten klucz, są wyłączone."
        self.fetch_soon([row["id"] for row in using])
        return (                                       # still true in an hour, if it stays there
            f"{'Klucz włączył' if waiting else 'Klucza używają'}: {_names_of(waiting or using)}. "
            "Ich stan pokazuje zakładka „Baza wirusów”."
        )

    def fetch_soon(self, feed_ids: Sequence[str]) -> None:
        """Fetch sources that have just been switched on: now, or right after the update that
        is under way.  One that needs a key has to wait until there is one."""
        within_reach = [
            row["id"] for row in self.feeds()
            if row["id"] in feed_ids and (row["has_key"] or not row["requires_key"])
        ]
        with self._lock:
            if self.update_running:
                self._fetch_next += [i for i in within_reach if i not in self._fetch_next]
            elif within_reach:
                self.update_database(within_reach, by_name=False)

    def _feed_switched_off(self, feed_id: str) -> str:
        """Whoever switches off a list because of its false alarms wants to be rid of them,
        and nobody would keep it up to date any more.  Hashes that have been collected
        day by day are another matter: they cannot be downloaded a second time.  Returns
        which of the two it was."""
        spec = getattr(self._feeds_mod, "AVAILABLE_FEEDS", {}).get(feed_id)
        if spec is None or feed_id == "builtin" or self.updater is None:
            return ""
        if spec.snapshot:
            self.config.refresh()
            if feed_id in self.config.feeds_enabled:
                return ""                                # and on again, just as quickly
            gone = self.updater.forget(feed_id)
            message = f"Usunięte wskaźniki, których nie podaje nikt inny: {gone}."
        else:
            kept = self.db.count_of(feed_id)
            if not kept:
                return ""
            message = (
                f"Zebrane wskaźniki ({kept}) zostają w bazie, bo nie da się ich pobrać drugi "
                f"raz. Usuwa je polecenie: python3 -m aegis db remove {feed_id}"
            )
        self._expire_db_stats()
        message = f"Źródło „{spec.name}” wyłączone. {message}"
        self.bus.publish(EventType.LOG, message)
        return message

    def remove_source(self, source: str) -> int | None:
        """Take everything *source* has provided out of the database, be it a feed or an
        import; how many indicators that were.  None means that nothing was done, and the
        log says why."""
        if self.db is None:
            self._warn(self._unavailable("db", "usunąć wskaźników"))
            return None
        if source == "builtin":
            self._warn("Wbudowanych wskaźników nie da się usunąć, bo są częścią programu.")
            return None
        try:
            if not self.db.count_of(source):
                known = ", ".join(sorted(self.db.stats()["by_source"])) or "żadnego"
                self._warn(f"W bazie nie ma wskaźników ze źródła „{source}”, a tylko z: {known}.")
                return None
            gone = (self.updater.forget if self.updater else self.db.clear_source)(source)
        except Exception as exc:  # noqa: BLE001
            self._warn(f"Nie udało się usunąć wskaźników ze źródła „{source}”: {_reason(exc)}.")
            return None
        self._expire_db_stats()
        message = f"Usunięto z bazy źródło „{source}”. Ubyło wskaźników: {gone}."
        self.config.refresh()
        if source in self.config.feeds_enabled:
            message += " Jest wciąż włączone, więc najbliższa aktualizacja pobierze je znowu."
        self.bus.publish(EventType.LOG, message, level="success")
        return int(gone)

    @property
    def update_running(self) -> bool:
        with self._lock:
            thread = self._update_thread
        return thread is not None and thread.is_alive()

    def update_database(
        self, feed_ids: Sequence[str] | None = None, *, force: bool = False, by_name: bool = True
    ) -> bool:
        """Pull threat-intel feeds on a worker thread.

        For ``force`` and ``by_name`` see :meth:`IntelUpdater.update`.
        """
        if self.updater is None:
            self._warn(self._unavailable("updater", "zaktualizować bazy wirusów"))
            return False
        with self._lock:
            if self._shutdown:
                return False
            if self._update_thread is not None and self._update_thread.is_alive():
                self._warn("Aktualizacja bazy już trwa.")
                return False
            ids = list(feed_ids) if feed_ids else None
            thread = threading.Thread(
                target=self._update_worker,
                args=(ids, bool(force), by_name),
                name="aegis-update",
                daemon=True,
            )
            self._update_thread = thread
        thread.start()
        return True

    def update_if_due(self) -> bool:
        """Update whatever source is older than the user wants it to be.

        Called now and then by whatever keeps running: the window, or realtime
        protection on the command line.
        """
        self.config.refresh()
        if not self.config.auto_update_on_start or self.updater is None or self.update_running:
            return False
        due = self.updater.due()
        return bool(due) and self.update_database(due, by_name=False)

    def _update_worker(
        self, feed_ids: list[str] | None, force: bool = False, by_name: bool = True
    ) -> None:
        results: list[Any] = []
        options = {"force": force} if by_name else {"force": force, "by_name": False}
        try:
            results = list(self.updater.update(feed_ids, **options) or [])
        except Exception as exc:  # noqa: BLE001
            self.bus.publish(
                EventType.LOG,
                f"Aktualizacja bazy nie udała się: {trouble_pl(exc)}",
                level="error",
            )
        finally:
            added = sum(int(getattr(r, "added", 0) or 0) for r in results)
            updated = sum(int(getattr(r, "updated", 0) or 0) for r in results)
            failed = [getattr(r, "feed_id", "?") for r in results if not _safe_bool(getattr(r, "ok", False))]
            with self._lock:
                self._update_results = results
                self._update_thread = None
                following, self._fetch_next = self._fetch_next, []
                self._db_stats_cache = None           # whoever waited wants the new numbers
            removed = sum(int(getattr(r, "removed", 0) or 0) for r in results)
            message = (
                f"Aktualizacja bazy zakończona: nowych {added}, zmienionych {updated}, "
                f"wycofanych {removed}."
            )
            if failed:
                message += f" Nieudane źródła: {', '.join(failed)}."
            self.bus.publish(
                EventType.LOG,
                message,
                level="warning" if failed else "success",
                added=added,
                updated=updated,
                failed=failed,
            )
            if following:
                self.fetch_soon(following)

    def wait_for_update(self, timeout: float | None = None) -> bool:
        with self._lock:
            thread = self._update_thread
        if thread is None:
            return True
        thread.join(timeout)
        return not thread.is_alive()

    def last_update_results(self) -> list[Any]:
        with self._lock:
            return list(self._update_results)

    def export_database(self, path: str) -> int | None:
        """Write a copy; how many indicators it holds.  None means that there is no copy,
        and the log says why.  Zero is the size of an empty database, not a failure."""
        if self.db is None:
            self._warn(self._unavailable("db", "wyeksportować bazy"))
            return None
        try:
            count = int(self.db.export_json(path))
        except Exception as exc:  # noqa: BLE001
            self._warn(f"Eksport bazy do {path} nie udał się: {_reason(exc)}.")
            return None
        number = count_pl(count, "wskaźnik", "wskaźniki", "wskaźników")
        self.bus.publish(EventType.LOG, f"Wyeksportowano {number} do {path}.", level="success")
        return count

    def import_database(self, path: str) -> tuple[int, int, int] | None:
        """Add a list from a file: ``(new, changed, left out)``.  None means that nothing
        was imported, and the log says why."""
        if self.db is None:
            self._warn(self._unavailable("db", "zaimportować bazy"))
            return None
        try:
            added, updated, left_out = self.db.import_json(path)
        except Exception as exc:  # noqa: BLE001
            self._warn(f"Import bazy z {path} nie udał się: {_reason(exc)}.")
            return None
        with self._lock:
            self._db_stats_cache = None
        message = f"Zaimportowano wskaźniki z {path}: nowych {added}, zmienionych {updated}."
        if left_out:
            message += (
                f" Pominięto {left_out}: są niepoprawne albo wywoływałyby fałszywe alarmy."
            )
        self.bus.publish(
            EventType.LOG, message, level="warning" if left_out else "success"
        )
        return (added, updated, left_out)

    def heuristic_rules(self) -> list[dict[str, Any]]:
        module = getattr(self, "_heuristics", None)
        rules = getattr(module, "HEURISTIC_RULES", None) if module else None
        if not rules:
            return []
        return [dict(rule) for rule in rules if isinstance(rule, dict)]

    # ------------------------------------------------------------------
    # Dashboard
    # ------------------------------------------------------------------
    def dashboard(self) -> dict[str, Any]:
        """One flat dict the GUI renders.  All 'am I protected' logic is here."""
        stats = self.db_stats()
        realtime = self.realtime_status()
        behavior = self.behavior_status()
        last_update = self.db_last_update()
        feeds = self.feeds()
        progress = self.scan_progress()
        suspended = self.suspended_rows()
        unhandled = self._unhandled()
        with self._lock:
            counts = dict(self._counts)
            last_scan = self._last_scan
            counts["threats"] += len(self._found_out)
        counts["quarantined"] = len(self.quarantine_items())
        counts["outstanding"] = len(unhandled)

        reasons: list[str] = []
        status = STATUS_PROTECTED

        if unhandled:
            status = STATUS_THREAT
            reasons.append(
                f"Nieobsłużone zagrożenia ({len(unhandled)}): "
                f"{_the_first([row['name'] for row in unhandled], 3)}. "
                f"Zdecyduj, co z {'nimi' if len(unhandled) > 1 else 'nim'} zrobić."
            )
        waiting = [row for row in suspended if not row["on_trial"]]
        away = [row for row in waiting if row["got_away"] or row["again"]]
        for running, what in (
            (False, "Szkodliwy program już nie działa, ale został jego plik"),
            (True, "Wstrzymano podejrzany program"),
        ):
            names = ", ".join(
                row["name"] for row in waiting
                if row["running"] is running and row not in away and not row["ends"]
            )
            if names:
                reasons.insert(0, f"{what}: {names}. Zdecyduj, co z nim zrobić.")
        reasons[:0] = (
            f"Wstrzymano podejrzany program: {row['name']}. O {row['ends']} zakończę go sam, "
            "chyba że zdecydujesz inaczej."
            for row in waiting if row["ends"]
        )
        reasons[:0] = map(self._describe_away, away)
        for verdict in self._serious_verdicts():
            threat = describe_threat(verdict.threat_name)
            if verdict.pid is None:
                recorded = next((row["lost_in_all"] for row in waiting if not row["pid"]), -1)
                if len(self.lost_files(None)) > recorded:      # and it goes on, as it seems
                    reasons.append(
                        f"Ktoś niszczy pliki ({threat}), ale nie udało się ustalić, "
                        "który to program."
                    )
                continue
            name = self.responder.name_of(verdict) if self.responder else verdict.process or "?"
            if self._still_runs(verdict):
                reasons.append(
                    f"Działa niebezpieczny program {name} (PID {verdict.pid}): {threat}."
                )
            else:                            # in a moment there will be a record of that
                reasons.append(self._describe_away({
                    "pid": verdict.pid, "name": name, "certain": False, "again": [],
                    "at_large": "", "file_left": False,
                    "lost_in_all": len(self.lost_files(verdict.pid)), "threat": threat,
                }))
        if reasons:
            status = STATUS_THREAT

        warnings: list[str] = []
        remarks: list[str] = []                  # nothing to worry about
        if len(waiting) < len(suspended):
            warnings.append("Sprawdzam, który program niszczy pliki — podejrzane na chwilę stoją.")
        gone = realtime.get("missing") or []
        if gone:
            warnings.append(f"Nie istnieje pilnowany katalog: {', '.join(gone)}.")
        if realtime.get("uncovered"):
            warnings.append(
                "Jest za dużo plików, żeby pilnować wszystkich, w katalogu: "
                f"{', '.join(realtime['uncovered'])}."
            )
        missing = self.missing_subsystems()
        if missing:
            names = ", ".join(SUBSYSTEM_LABELS_PL.get(key, key) for key in missing)
            warnings.append(f"Tryb ograniczony — brak modułów: {names}.")
        warnings.extend(self._describe_gaps(realtime))
        warnings.extend(self.notices())
        if self.db is None:
            pass                                 # nothing else to be said about it
        elif not stats.get("total"):
            warnings.append("Baza wirusów jest pusta — zaktualizuj ją.")
        else:
            about_sources, remarks = self._about_sources(feeds)
            warnings.extend(about_sources)
        if not behavior["enabled"] or not behavior["available"]:
            warnings.append("Analiza behawioralna jest nieaktywna.")

        if status is not STATUS_THREAT and warnings:
            status = STATUS_WARNING
        reasons.extend(warnings)
        if status is STATUS_PROTECTED:
            reasons.append("Wszystkie moduły ochrony działają poprawnie.")
        reasons.extend(remarks)

        last_scan_info: dict[str, Any] | None = None
        if last_scan is not None:
            scan_stats = getattr(last_scan, "stats", None)
            verdicts = getattr(last_scan, "verdicts", []) or []
            threats = [v for v in verdicts if isinstance(v, FileVerdict) and v.is_threat]
            finished = getattr(scan_stats, "finished_at", None) if scan_stats else None
            last_scan_info = {
                "files_scanned": int(getattr(scan_stats, "files_scanned", len(verdicts)) or 0),
                "files_skipped": int(getattr(scan_stats, "files_skipped", 0) or 0),
                "files_incomplete": int(getattr(scan_stats, "files_incomplete", 0) or 0),
                "threats_found": int(getattr(scan_stats, "threats_found", len(threats)) or 0),
                "errors": int(getattr(scan_stats, "errors", 0) or 0),
                "bytes_scanned": int(getattr(scan_stats, "bytes_scanned", 0) or 0),
                "duration": float(getattr(scan_stats, "duration", 0.0) or 0.0),
                "finished_at": finished,
                "finished_text": _fmt_timestamp(finished),
                "cancelled": _safe_bool(getattr(last_scan, "cancelled", False)),
            }

        return {
            "status": status,
            "status_label": STATUS_LABELS_PL[status],
            "status_detail": reasons[0] if reasons else "",
            "status_reasons": reasons,
            "db_version": str(stats.get("version") or self.db_version()),
            "db_indicators": int(stats.get("total") or 0),
            "db_stats": stats,
            "db_last_update": last_update,
            "db_last_update_text": self.db_last_update_text(feeds),
            "feeds": [
                {key: row.get(key) for key in (
                    "id", "name", "enabled", "status", "indicators", "last_update", "last_error"
                )}
                for row in feeds
            ],
            "counts": counts,
            "last_scan": last_scan_info,
            "scan": progress,
            "realtime": realtime,
            "suspended": suspended,
            "unhandled": [
                {
                    **{key: row[key] for key in ("path", "name", "threat", "severity")},
                    "since": _fmt_timestamp(row["found_at"]), "state": "czeka na decyzję",
                }
                for row in unhandled[:MAX_UNHANDLED]
            ],
            "behavior": behavior,
            "procmon": self.procmon_status(),
            "degraded": bool(missing),
            "missing": missing,
            "subsystems": self.availability(),
            "data_dir": str(self.config.data_dir),
            "version": self._app_version(),
            "update_running": self.update_running,
        }

    def _describe_gaps(self, realtime: dict[str, Any]) -> list[str]:
        """What realtime protection does not cover, wherever it is running."""
        unguarded, folders = realtime["unguarded"], self.config.realtime_paths
        if not realtime["running"] and len(unguarded) == len(folders):
            said = "Ochrona w czasie rzeczywistym jest wyłączona."
        elif unguarded:
            said = f"Nikt nie pilnuje: {_the_first(unguarded)}."
        else:
            return []
        return [said + "".join(
            f" Proces {guard['pid']} pilnuje tylko: {_the_first(guard['paths'])}."
            for guard in realtime["guards"] if guard["paths"]
        )]

    @staticmethod
    def _app_version() -> str:
        try:
            from .. import __version__

            return str(__version__)
        except Exception:  # noqa: BLE001
            return "?"

    # ------------------------------------------------------------------
    # Settings
    # ------------------------------------------------------------------
    def settings_fields(self) -> list[dict[str, Any]]:
        return [dict(field) for field in SETTINGS_FIELDS]

    def form_values(self) -> dict[str, Any]:
        """Current config rendered as form-ready values (strings / bools)."""
        self.config.refresh()
        return self._form_values_of(self.config)

    def default_form_values(self) -> dict[str, Any]:
        """The form with everything back to normal.  Nothing applies before it is saved."""
        values = self._form_values_of(Config(data_dir=self.config.data_dir))
        now = self.form_values()
        # Not mere preferences: files the user vouches for, and a key they applied for.
        return {**values, **{key: now[key] for key in ("trusted_files", "abuse_ch_key")}}

    @staticmethod
    def _form_values_of(config: Config) -> dict[str, Any]:
        values: dict[str, Any] = {}
        for field in SETTINGS_FIELDS:
            key = field["key"]
            raw = getattr(config, key, None)
            kind = field["kind"]
            if kind == "bool":
                values[key] = bool(raw)
            elif kind == "list":
                values[key] = "\n".join(str(item) for item in (raw or []))
            elif kind == "int":
                scale = int(field.get("scale", 1) or 1)
                values[key] = str(int(raw or 0) // scale)
            elif kind == "float":
                values[key] = f"{float(raw or 0.0):g}"
            else:
                values[key] = str(getattr(raw, "value", raw) or "")
        return values

    def apply_settings(
        self, values: dict[str, Any], *, shown: dict[str, Any] | None = None
    ) -> tuple[bool, list[str]]:
        """Validate and apply a settings form.  Returns ``(ok, errors_pl)``.

        *shown* is what the form said before anybody touched it.  Then only the edits
        count: the rest may have changed meanwhile, for instance by restoring a file from
        quarantine, and must not be undone by a form that does not know.
        """
        errors: list[str] = []
        staged: dict[str, Any] = {}
        for field in SETTINGS_FIELDS:
            key = field["key"]
            if key not in values or (shown is not None and values[key] == shown.get(key)):
                continue
            raw = values[key]
            label = field["label"]
            kind = field["kind"]
            try:
                if kind == "bool":
                    staged[key] = bool(raw)
                elif kind == "secret":
                    staged[key] = str(raw).strip()
                elif kind == "list":
                    before = _lines(shown.get(key, "")) if shown is not None else ()
                    staged[key], wrong = _checked(key, _lines(raw), before)
                    if wrong:
                        errors.append(f"{label.partition(' (')[0]}: {wrong}")
                elif kind == "int":
                    scale = int(field.get("scale", 1) or 1)
                    number = int(float(str(raw).strip().replace(",", ".")))
                    if number < int(field.get("min", 0)) or number > int(field.get("max", 1 << 40)):
                        errors.append(
                            f"{label}: wartość musi być w zakresie "
                            f"{field.get('min', 0)}-{field.get('max', '?')}."
                        )
                        continue
                    staged[key] = number * scale
                elif kind == "float":
                    number = float(str(raw).strip().replace(",", "."))
                    # The other way round, "nan" would pass: it is not outside either.
                    if not float(field.get("min", 0.0)) <= number <= float(field.get("max", 1e9)):
                        errors.append(
                            f"{label}: wartość musi być w zakresie "
                            f"{field.get('min', 0)}-{field.get('max', '?')}."
                        )
                        continue
                    staged[key] = number
                else:
                    allowed = {choice[0] for choice in field.get("choices", ())}
                    text = str(getattr(raw, "value", raw))
                    if allowed and text not in allowed:
                        errors.append(f"{label}: nieznana wartość '{text}'.")
                        continue
                    if key in ("realtime_action", "behavior_action"):
                        staged[key] = ActionKind(text)
                    else:
                        staged[key] = text
            except (TypeError, ValueError, OverflowError):
                errors.append(f"{label}: '{raw}' nie jest poprawną wartością.")
        if errors:
            self._warn("Nie zapisano ustawień: " + " ".join(errors))
            return False, errors
        for key, value in staged.items():
            if shown is not None and key in DECISIONS:
                seen = _lines(shown[key])
                removed = set(seen) - set(value)
                self.config.decide(
                    key,
                    add=[line for line in value if line not in seen],
                    drop=[
                        item for item in getattr(self.config, key)
                        if not removed.isdisjoint(_lines(item))
                    ],
                )
            else:
                setattr(self.config, key, value)
        # The process monitor is the one part that has to be switched on and off.
        if self.realtime_running and self.procmon is not None:
            running = _safe_bool(getattr(self.procmon, "is_running", False))
            if running != bool(self.config.procmon_enabled):
                try:
                    self.procmon.stop() if running else self.procmon.start()
                except Exception as exc:  # noqa: BLE001
                    self._warn(f"Nie można przełączyć monitora procesów: {_reason(exc)}")
        return True, []

    def save_config(self) -> bool:
        try:
            self.config.save()
        except OSError as exc:
            self._warn(f"Nie można zapisać ustawień w pliku {self.config.config_path}: {_reason(exc)}.")
            return False
        self.bus.publish(EventType.LOG, "Ustawienia zapisane.", level="success")
        return True

    # ------------------------------------------------------------------
    # Log helpers
    # ------------------------------------------------------------------
    def log_history(self, limit: int = 500, min_level: str | None = None) -> list[Event]:
        with self._lock:
            events = list(self._log)
        if min_level:
            order = {"info": 0, "success": 0, "warning": 1, "error": 2}
            floor = order.get(min_level, 0)
            events = [e for e in events if order.get(e.level, 0) >= floor]
        return events[-limit:]

    @staticmethod
    def format_event(event: Event) -> str:
        kind = EVENT_LABELS_PL.get(event.type, event.type.value)
        return f"[{_fmt_timestamp(event.timestamp)}] {kind}: {one_line(event.message)}"

    def export_log(self, path: str) -> bool:
        try:
            with open(path, "w", encoding="utf-8", errors="backslashreplace") as handle:
                for event in self.log_history(self.MAX_LOG):
                    handle.write(self.format_event(event) + "\n")
        except OSError as exc:
            self._warn(f"Nie można zapisać dziennika w pliku {path}: {_reason(exc)}.")
            return False
        self.bus.publish(EventType.LOG, f"Dziennik zapisany do {path}.", level="success")
        return True

    # ------------------------------------------------------------------
    # Generic background task helper
    # ------------------------------------------------------------------
    def run_background(self, func: Any, *args: Any, label: str = "operacja", **kwargs: Any) -> bool:
        """Run one short engine call off the UI thread.

        The GUI uses this for per-row actions (quarantine, delete, rescan) and
        for the realtime switch, so that a slow filesystem can never freeze the
        Tk main loop.  Outcomes reach the UI as bus events, never as a return
        value, because the caller must not block waiting for one.
        """
        with self._lock:
            if self._shutdown:
                return False

        def worker() -> None:
            try:
                func(*args, **kwargs)
            except Exception as exc:  # noqa: BLE001
                self.bus.publish(
                    EventType.LOG,
                    f"Operacja „{label}” nie udała się: {trouble_pl(exc)}",
                    level="error",
                )

        thread = threading.Thread(target=worker, name=f"aegis-task-{label}", daemon=True)
        with self._lock:
            self._tasks = [t for t in self._tasks if t.is_alive()]
            self._tasks.append(thread)
        thread.start()
        return True

    # ------------------------------------------------------------------
    # Shutdown
    # ------------------------------------------------------------------
    def shutdown(self) -> None:
        """Stop every thread and close the database.  Safe to call twice."""
        with self._lock:
            if self._shutdown:
                return
            self._shutdown = True
            scan_thread = self._scan_thread
            update_thread = self._update_thread
            tasks = list(self._tasks)
            token = self._token

        if token is not None:
            try:
                token.cancel()
            except Exception:  # noqa: BLE001
                pass
        self.set_realtime(False)
        if self._log_file is not None:
            for handler in self._log_file.handlers:
                handler.close()

        for thread in [scan_thread, update_thread, *tasks]:
            if thread is not None and thread.is_alive():
                thread.join(5.0)
        if getattr(self.scanner, "helpers", None) is not None:
            self.scanner.helpers.close()

        try:
            self.bus.unsubscribe(self._bus_token)
        except Exception:  # noqa: BLE001
            pass
        if self.db is not None:
            try:
                self.db.close()
            except Exception:  # noqa: BLE001
                pass

    def __enter__(self) -> "AegisController":
        return self

    def __exit__(self, *exc_info: Any) -> None:
        self.shutdown()
