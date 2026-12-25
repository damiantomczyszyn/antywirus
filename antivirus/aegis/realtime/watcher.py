"""Realtime filesystem protection - the hybrid entry point.

Every change inside ``config.realtime_paths`` is translated into **two**
independent things:

1. a **scan request** for the static engine (hash / pattern / heuristics), and
2. a **behaviour observation** for :class:`~aegis.realtime.behavior.BehaviorEngine`,
   together with the process that made the change whenever
   :mod:`~aegis.realtime.attribution` can tell.

The scan catches what has been seen before, the behaviour stream catches the
ransomware that was compiled this morning.  They meet again when a process is
judged: what the static engine thinks of the program itself is added to what the
process has been doing, and the combined evidence decides (see
:func:`aegis.engine.verdict.fuse`).

Backends
--------
``watchdog``
    Kernel notifications (inotify / FSEvents / ReadDirectoryChangesW).
``polling``
    A snapshot differ: walk the watched trees, keep a ``path -> (size,
    mtime_ns)`` map and diff it on an interval.  Slower, but it needs nothing
    but the standard library.

Safety properties
-----------------
* **No feedback loop.** ``config.is_internal(path)`` is checked when an event is
  queued *and* again when it is processed, and files Aegis itself removed do not
  count as somebody deleting them.
* **Debounce, with a limit.** Events for one path are coalesced until it has
  been quiet for ``config.realtime_debounce_ms`` - but not forever, or a file
  that is written to all the time would never be looked at.
* **Bounded queue, nothing forgotten.** Past the cap, events are counted and
  only the *directory* is remembered; it is gone through again once there is
  room.
* **No false security.** A protected directory that disappears is reported and
  re-armed when it comes back, instead of silently watching a deleted inode.
* **No invented evidence.** A directory that cannot be read right now has not
  been emptied: files are only reported as deleted when their absence was seen.
"""

from __future__ import annotations

import hashlib
import math
import os
import threading
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Callable, Iterable, Sequence

from ..config import Config
from ..engine.verdict import apply_to_process_verdict
from ..events import EventBus, EventType
from ..models import (
    ActionKind,
    ActionResult,
    BehaviorEvent,
    BehaviorKind,
    Detection,
    FileVerdict,
    ProcessVerdict,
    Severity,
)
from .attribution import Change, ProcessInfo, WriterTracker, wall_clock
from .behavior import BehaviorEngine, parse_severity, severity_at_least
from .filetypes import content_fits_name, is_program, is_recognised
from .programs import program_of
from .responder import Responder
from .trial import RUINED, Trial

if TYPE_CHECKING:  # pragma: no cover - optional sibling modules
    from ..core.quarantine import Quarantine
    from ..core.scanner import Scanner

try:  # pragma: no cover - presence depends on the environment
    from watchdog.events import FileSystemEventHandler
    from watchdog.observers import Observer

    HAVE_WATCHDOG = True
except Exception:  # noqa: BLE001 - watchdog raises more than ImportError
    FileSystemEventHandler = object  # type: ignore[assignment,misc]
    Observer = None  # type: ignore[assignment]
    HAVE_WATCHDOG = False

__all__ = ["RealtimeMonitor", "HAVE_WATCHDOG", "ENTROPY_PREFIX_BYTES"]

#: How much of a changed file is read to estimate entropy and hash content.
ENTROPY_PREFIX_BYTES = 64 * 1024

#: The very beginning is judged separately: some ransomware only encrypts that,
#: because it is enough to make the file useless and much faster.
HEAD_BYTES = 4096

#: Longest text snippet handed to the ransom-note language rule.
SAMPLE_TEXT_BYTES = 8 * 1024

_MAX_PENDING = 2048
_MAX_WALK_FILES = 50_000
_MAX_FILE_STATE = 8192
_MAX_OVERFLOW_DIRS = 512
_PROCESS_ACTION_COOLDOWN = 60.0
_ROOT_CHECK_SEC = 2.0
_OWN_ACTION_SEC = 30.0
_ADOPT_SEC = 3.0
_BATCH = 64                          # files examined between two looks at the culprits
#: How often to look after programs that are suspended.
_GUARD_SEC = 0.1
#: Break between two rounds through the folders, where the kernel sends no news: usually,
#: and for a while after documents have been destroyed.
_ROUND_SEC = 0.5
_ROUND_ALARM_SEC = 0.15
_ALARM_SEC = 3.0
#: A smaller step back is a clock being adjusted and does no harm.
_CLOCK_PUT_BACK_SEC = 1.0

#: Notifications arrive within a few milliseconds; this leaves room for a busy machine.
_NOTIFY_DELAY = 0.05

#: A file that never stops changing is examined after this long, then after twice
#: as long, and so on - a big download would otherwise be re-read all the time.
_MAX_WAIT_FIRST = 2.0
_MAX_WAIT_LONGEST = 60.0


@dataclass(slots=True)
class _Pending:
    """One coalesced, debounced change waiting to be processed."""

    path: str
    kind: BehaviorKind
    first_ts: float
    last_ts: float
    old_path: str | None = None
    hits: int = 1
    wrote: bool = False              # content was written, not just moved around


@dataclass(slots=True)
class _Finding:
    """What a changed file turned out to be, before asking who changed it."""

    item: _Pending
    kind: BehaviorKind
    size: int = 0
    mtime_ns: int = 0
    touched: float = 0.0             # when it was last changed, by its own clock
    entropy: float | None = None
    noise: bool = False              # meaningless content where there should be some
    data: bytes | None = None        # the content, unless it is a big file
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class _Root:
    """One protected directory and the directory it was when we armed it."""

    path: str
    identity: tuple[int, int] | None = None
    watch: Any = None


@dataclass(slots=True)
class _Snapshot:
    """Result of walking the protected trees."""

    files: dict[str, tuple[int, int]] = field(default_factory=dict)
    listed: set[str] = field(default_factory=set)


def _shannon_entropy(data: bytes) -> float:
    """Shannon entropy in bits per byte, 0.0..8.0.

    Prefers :func:`aegis.core.heuristics.shannon_entropy` so that the whole
    product agrees on one definition, but keeps a local implementation so that
    realtime protection never depends on the static engine being importable.
    """
    if not data:
        return 0.0
    external = _external_entropy()
    if external is not None:
        try:
            return float(external(data))
        except Exception:  # noqa: BLE001 - fall back to the local version
            pass
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    total = len(data)
    return -sum((c / total) * math.log2(c / total) for c in counts if c)


_entropy_fn: Callable[[bytes], float] | None = None
_entropy_looked_up = False


def _external_entropy() -> Callable[[bytes], float] | None:
    global _entropy_fn, _entropy_looked_up
    if not _entropy_looked_up:
        _entropy_looked_up = True
        try:  # pragma: no cover - depends on the static engine being present
            from ..core.heuristics import shannon_entropy

            _entropy_fn = shannon_entropy
        except Exception:  # noqa: BLE001
            _entropy_fn = None
    return _entropy_fn


def _touched(stat: os.stat_result) -> float:
    """When a file was last changed.  Programs can set mtime at will, but on POSIX
    that itself moves ctime."""
    return max(stat.st_mtime, stat.st_ctime)


def _identity(path: str) -> tuple[int, int] | None:
    """Which directory is this really?  ``None`` when there is none."""
    try:
        info = os.stat(path)
    except OSError:
        return None
    return (info.st_dev, info.st_ino) if os.path.isdir(path) else None


if HAVE_WATCHDOG:  # pragma: no cover - thin adapter, exercised by the live demo

    class _WatchdogHandler(FileSystemEventHandler):  # type: ignore[misc,valid-type]
        """Translates watchdog callbacks into queue entries."""

        def __init__(self, monitor: "RealtimeMonitor") -> None:
            super().__init__()
            self._monitor = monitor

        def on_created(self, event: Any) -> None:
            if not event.is_directory:
                self._monitor.submit(event.src_path, BehaviorKind.FILE_CREATE)

        def on_modified(self, event: Any) -> None:
            if not event.is_directory:
                self._monitor.submit(event.src_path, BehaviorKind.FILE_MODIFY)

        def on_moved(self, event: Any) -> None:
            if not event.is_directory:
                self._monitor.submit(
                    event.dest_path, BehaviorKind.FILE_RENAME, old_path=event.src_path
                )

        def on_deleted(self, event: Any) -> None:
            if not event.is_directory:
                self._monitor.submit(event.src_path, BehaviorKind.FILE_DELETE)
            else:
                self._monitor.directory_deleted(event.src_path)

else:  # pragma: no cover
    _WatchdogHandler = None  # type: ignore[assignment,misc]


class RealtimeMonitor:
    """Watches directories and drives the scanner, behaviour engine and responder."""

    def __init__(
        self,
        scanner: "Scanner",
        config: Config,
        bus: EventBus,
        quarantine: "Quarantine | None" = None,
        behavior: BehaviorEngine | None = None,
        responder: Responder | None = None,
        *,
        backend: str | None = None,
        tracker: WriterTracker | None = None,
    ) -> None:
        self._scanner = scanner
        self._config = config
        self._bus = bus
        self._quarantine = quarantine
        self._behavior = behavior
        self._responder = responder
        self._tracker = tracker if tracker is not None else WriterTracker()

        if backend in ("watchdog", "polling"):
            self._backend = backend
        else:
            self._backend = "watchdog" if HAVE_WATCHDOG else "polling"
        if self._backend == "watchdog" and not HAVE_WATCHDOG:
            self._backend = "polling"

        # Let the responder verify files after it stops a process, without
        # requiring the GUI controller to wire it up by hand.
        if responder is not None and scanner is not None:
            setter = getattr(responder, "set_scanner", None)
            if callable(setter):
                setter(scanner)
        # And let it find every process of a program that has to be stopped.
        members = getattr(self._tracker, "members", None)
        if hasattr(responder, "set_members") and members is not None:
            responder.set_members(members, getattr(self._tracker, "files_of", None))

        self._lock = threading.RLock()
        # One event per run.  A thread that outlived stop() keeps its own, set
        # one, so the next start() cannot bring it back to life.
        self._stop = threading.Event()
        self._stop.set()
        self._rush = threading.Event()               # too much at once to wait for things to settle
        self._rush_at = max(1, int(config.behavior_mass_ops_threshold))
        self._thread: threading.Thread | None = None
        self._observer: Any = None
        self._handler: Any = None
        self._roots: list[_Root] = []
        self._roots_checked = 0.0
        self._pending: dict[str, _Pending] = {}
        self._overflow: dict[str, float] = {}         # directory -> when it first overflowed
        self._snapshot: dict[str, tuple[int, int]] = {}
        self._polled_at = 0.0
        self._clock = (time.time(), time.monotonic())
        self._poll_cost = 0.0                         # seconds one round takes
        self._alarm_until = 0.0
        self._primed = False
        self._file_state: dict[str, tuple[int, float | None]] = {}
        self._last_handled: dict[str, tuple[float, int, int]] = {}
        self._waits: dict[str, float] = {}            # path -> next forced look
        self._trial = (
            Trial(
                self._tracker, behavior, responder,
                complete=self._add_program_evidence, known_until=self._known_until,
            )
            if behavior is not None and responder is not None else None
        )
        self._own_actions: dict[str, float] = {}
        self._authors_known: set[tuple[int, float]] = set()
        self._caught_with: frozenset[str] = frozenset()   # ruined files somebody was seen with
        self._handled_actors: dict[tuple[int | None, float], tuple[float, float]] = {}
        self._programs: dict[tuple[int, float], tuple[str | None, list[Detection]]] = {}

        self._counters: dict[str, int] = {
            "events": 0,
            "coalesced": 0,
            "dropped": 0,
            "recovered": 0,
            "debounced": 0,
            "processed": 0,
            "attributed": 0,
            "scanned": 0,
            "threats": 0,
            "actions": 0,
            "skipped_internal": 0,
            "skipped_excluded": 0,
            "skipped_large": 0,
            "deleted": 0,
            "errors": 0,
        }
        self._max_pending = int(config.realtime_queue_size or _MAX_PENDING)

    # ------------------------------------------------------------------
    # Introspection
    # ------------------------------------------------------------------
    @property
    def backend(self) -> str:
        return self._backend

    @property
    def is_running(self) -> bool:
        if self._stop.is_set():
            return False
        thread = self._thread
        if thread is not None:
            return thread.is_alive()
        # Manual-pump mode (``start(background=False)``): no drain thread, but
        # the backend is armed and the watched paths are live.
        return bool(self._roots) and (self._observer is not None or self._backend == "polling")

    @property
    def paths(self) -> list[str]:
        with self._lock:
            return [root.path for root in self._roots]

    @property
    def missing_paths(self) -> list[str]:
        """Protected directories that do not exist right now."""
        with self._lock:
            return [root.path for root in self._roots if root.identity is None]

    @property
    def behavior(self) -> BehaviorEngine | None:
        return self._behavior

    def status(self) -> dict[str, Any]:
        with self._lock:
            data: dict[str, Any] = {
                "backend": self._backend,
                "running": self.is_running,
                "paths": self.paths,
                "missing": self.missing_paths,
                "attribution": self._tracker.backend,
                "pending": len(self._pending),
                "catching_up": len(self._overflow),
                "queue_limit": self._max_pending,
                "debounce_ms": int(self._config.realtime_debounce_ms),
                "min_severity": self._file_floor().value,
                "action": self._config.realtime_action.value,
            }
            data.update(self._counters)
            return data

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------
    def start(self, paths: Sequence[str] | None = None, *, background: bool = True) -> None:
        """Begin watching *paths* (default: ``config.realtime_paths``).

        With ``background=False`` the backend is armed but no thread is started,
        so the caller owns the pump and must call :meth:`drain_once` itself.
        That is what the tests use: a background thread racing an explicit
        ``drain_once()`` would make the processed counts non-deterministic.
        """
        if self.is_running:
            return
        wanted = list(paths) if paths else list(self._config.realtime_paths)
        roots: list[_Root] = []
        for raw in wanted:
            path = os.path.abspath(os.path.expanduser(str(raw)))
            if self._config.is_internal(path):
                self._log(f"Pomijam ścieżkę należącą do Aegis: {path}", level="warning")
                continue
            if any(root.path == path for root in roots):
                continue
            identity = _identity(path)
            if identity is None and os.path.exists(path):
                self._log(f"Pomijam, bo to nie jest katalog: {path}", level="warning")
                continue
            if identity is None:
                self._log(
                    f"Katalog {path} nie istnieje - zacznę go pilnować, gdy się pojawi.",
                    level="warning",
                )
            roots.append(_Root(path, identity))

        # Folders that are all missing are no reason to give up: a disk may be plugged in
        # later, and _check_roots() is there to notice.
        if not roots:
            with self._lock:
                self._roots = []
            self._log(
                "Ochrona w czasie rzeczywistym nie wystartowała: brak katalogów do obserwacji.",
                level="error",
            )
            return

        stop = threading.Event()
        with self._lock:
            self._roots = roots
            self._pending.clear()
            self._overflow.clear()
            self._primed = False
            self._snapshot = {}
            self._stop = stop
        self._roots_checked = time.time()
        self._tracker.watch(root.path for root in roots)
        self._tracker.look()

        if self._backend == "watchdog" and not self._start_watchdog():
            self._backend = "polling"
        if self._backend == "polling":
            self._poll_filesystem()  # prime: existing files are not "changes"

        if background:
            self._tracker.start()
            thread = threading.Thread(
                target=self._loop, args=(stop,), name="aegis-realtime", daemon=True
            )
            self._thread = thread
            thread.start()

        missing = sum(root.identity is None for root in roots)
        self._publish(
            EventType.REALTIME_STARTED,
            f"Ochrona w czasie rzeczywistym włączona (backend: {self._backend}, "
            f"katalogi: {len(roots)}"
            + (f", w tym jeszcze nieistniejące: {missing}" if missing else "") + ").",
            level="success",
            backend=self._backend,
            paths=[root.path for root in roots],
        )

    def _start_watchdog(self) -> bool:
        try:
            observer = Observer()
            observer.daemon = True
            handler = _WatchdogHandler(self)
            for root in self._roots:
                if root.identity is not None:
                    root.watch = observer.schedule(handler, root.path, recursive=True)
            observer.start()
        except Exception as exc:  # noqa: BLE001 - inotify limits, permissions, ...
            self._log(
                f"Backend watchdog niedostępny ({exc}); przechodzę na odpytywanie.",
                level="warning",
            )
            self._observer = None
            return False
        self._observer, self._handler = observer, handler
        return True

    def stop(self, timeout: float = 5.0) -> None:
        """Stop watching and release the backend."""
        self._stop.set()
        self._rush.set()                             # wake the loop so it can end
        observer, self._observer = self._observer, None
        if observer is not None:
            try:
                observer.stop()
                observer.join(timeout=timeout)
            except Exception:  # noqa: BLE001 - never let shutdown raise
                pass
        self._tracker.stop()
        thread, self._thread = self._thread, None
        if thread and thread is not threading.current_thread():
            thread.join(timeout=timeout)
        if self._trial is not None:
            self._note_results(self._trial.close(time.time()))
        self._publish(
            EventType.REALTIME_STOPPED,
            "Ochrona w czasie rzeczywistym wyłączona.",
            level="info",
        )

    def _loop(self, stop: threading.Event) -> None:
        while not stop.is_set():
            self._survive(self._mind_the_clock)
            self._survive(self.drain_once, False)
            pause = self._pause()
            if not self._survive(self._keep_guard, stop, time.monotonic() + pause):
                stop.wait(pause)

    def _pause(self) -> float:
        """How long to wait for something to happen before looking around again."""
        pause = max(0.1, float(self._config.realtime_debounce_ms) / 1000.0)
        if self._backend != "polling":
            return pause
        if self._on_trial or time.monotonic() < self._alarm_until:
            pause = _ROUND_ALARM_SEC         # each round comes too late for some documents
        else:
            pause = max(pause, _ROUND_SEC)
        # Going through the folders again and again must not take more than a tenth of
        # one core, however many files there are.
        return max(pause, self._poll_cost * 9)

    def _survive(self, step: Callable[..., object], *args: object) -> bool:
        """Protection has to go on, whatever goes wrong in one of its steps."""
        try:
            step(*args)
            return True
        except Exception as exc:  # noqa: BLE001 - the thread must survive anything
            self._count("errors")
            self._log(f"Błąd pętli ochrony: {exc}", level="error")
            return False

    def _keep_guard(self, stop: threading.Event, due: float) -> None:
        """Wait for something to do, with an eye on those who are suspended."""
        while not stop.is_set() and (left := due - time.monotonic()) > 0:
            held = self._responder is not None and self._responder.holding
            if self._rush.wait(min(left, _GUARD_SEC) if held else left):
                self._rush.clear()
                stop.wait(0.05)                      # let a few more arrive, not hundreds
                return
            if held:
                # Somebody may wake up whoever is suspended, and somebody on
                # trial may be innocent.  Neither can wait.
                self._note_results(self._responder.enforce())
                if self._on_trial and self._backend != "polling":
                    return

    def _mind_the_clock(self) -> None:
        """Start afresh if the clock has been put back.

        That is ordinary: a computer that has another system on it as well starts with
        its clock an hour or two ahead, until it asks somebody for the right time.
        Everything seen before would lie in the future then, and what comes next would
        look long out of date.
        """
        wall, steady = time.time(), time.monotonic()
        (was, then), self._clock = self._clock, (wall, steady)
        back = (was - wall) + (steady - then)
        if back < _CLOCK_PUT_BACK_SEC:
            return
        with self._lock:
            for item in self._pending.values():
                item.first_ts -= back
                item.last_ts -= back
            self._overflow = {path: since - back for path, since in self._overflow.items()}
            self._last_handled.clear()
            self._handled_actors.clear()
            self._own_actions.clear()
            self._roots_checked = 0.0
            self._polled_at -= back
        if self._behavior is not None:
            self._behavior.reset()
        if self._responder is not None:
            self._responder.clock_put_back(back)
        if self._trial is not None:
            self._trial.clock_put_back(back)
        self._log("Zegar systemowy został cofnięty - obserwuję programy od nowa.", level="info")

    # ------------------------------------------------------------------
    # Protected directories that come and go
    # ------------------------------------------------------------------
    def _check_roots(self) -> None:
        """Notice directories that vanished, came back, or were swapped.

        A kernel watch belongs to the directory that existed when it was set.
        After ``rm -rf`` and ``mkdir``, or when a drive is plugged in again, it
        stays attached to something nobody uses any more.  Comparing inodes is
        not enough: the new directory often gets the number of the old one.
        """
        for root in self._roots:
            now = _identity(root.path)
            if now == root.identity and not self._watch_is_dead(root):
                continue
            if self._observer is not None and root.watch is not None:
                try:
                    self._observer.unschedule(root.watch)
                except Exception:  # noqa: BLE001 - it may be gone already
                    pass
                root.watch = None
            root.identity = now
            prefix = os.path.join(root.path, "")
            with self._lock:
                self._snapshot = {
                    path: seen
                    for path, seen in self._snapshot.items()
                    if not path.startswith(prefix)
                }
            if now is None:
                self._log(
                    f"Pilnowany katalog zniknął: {root.path}. Wznowię ochronę, gdy wróci.",
                    level="error",
                )
                continue
            if self._observer is not None:
                try:
                    root.watch = self._observer.schedule(self._handler, root.path, recursive=True)
                except Exception as exc:  # noqa: BLE001 - try again on the next check
                    root.identity = None
                    self._log(f"Nie udało się wznowić ochrony {root.path}: {exc}", level="error")
                    continue
                # Whatever arrived before the new watch was set has not been seen.
                for path in self._walk([root.path]).files:
                    self.submit(path, BehaviorKind.FILE_CREATE)
            self._tracker.watch(item.path for item in self._roots)
            self._log(f"Katalog jest na miejscu, więc go pilnuję: {root.path}", level="success")

    def _watch_is_dead(self, root: _Root) -> bool:
        if self._observer is None or root.watch is None:
            return False
        return not any(
            emitter.watch == root.watch and emitter.is_alive()
            for emitter in self._observer.emitters
        )

    def directory_deleted(self, path: str) -> None:
        """Called by the backend; matters only for a protected directory itself."""
        path = os.path.abspath(path)
        with self._lock:
            for root in self._roots:
                if root.path == path:
                    root.identity = None
                    self._roots_checked = 0.0     # look again right away

    # ------------------------------------------------------------------
    # Event intake
    # ------------------------------------------------------------------
    def submit(
        self, path: str, kind: BehaviorKind, *, old_path: str | None = None,
        changed: float | None = None,
    ) -> bool:
        """Queue one filesystem change.  Thread-safe; called by both backends.

        *changed* says when it happened, if that was not just now.
        """
        if not path:
            return False
        path = os.path.abspath(path)
        if self._should_skip(path):
            return False
        self._tracker.poke()

        now = time.time()
        if changed is not None and now - _MAX_WAIT_FIRST < changed < now:
            now = changed         # otherwise a clock that is not ours, or a date somebody set
        wrote = kind in (BehaviorKind.FILE_CREATE, BehaviorKind.FILE_MODIFY)
        with self._lock:
            self._counters["events"] += 1
            earlier = None
            if kind is BehaviorKind.FILE_RENAME and old_path:
                # What was waiting under the old name now lives under the new one.
                old_path = os.path.abspath(old_path)
                earlier = self._pending.pop(old_path, None)
            if earlier is not None:
                wrote = wrote or earlier.wrote
                old_path = earlier.old_path or old_path

            item = self._pending.get(path)
            if item is not None:
                self._counters["coalesced"] += 1
                if kind is BehaviorKind.FILE_DELETE and item.kind is BehaviorKind.FILE_CREATE:
                    del self._pending[path]          # came and went: nothing is left
                    return True
                item.last_ts = now
                item.hits += 1
                item.wrote = item.wrote or wrote
                item.kind = self._merge_kind(item.kind, kind)
                if old_path and not item.old_path:
                    item.old_path = old_path
                return True
            if len(self._pending) >= self._max_pending:
                # A bounded queue beats one that eats the machine during a big
                # unzip.  The directory is remembered and gone through later.
                self._counters["dropped"] += 1
                if len(self._overflow) < _MAX_OVERFLOW_DIRS:
                    self._overflow.setdefault(os.path.dirname(path), now)
                else:
                    for root in self._roots:
                        self._overflow.setdefault(root.path, now)
                return False
            self._pending[path] = _Pending(
                path=path,
                kind=kind,
                first_ts=earlier.first_ts if earlier else now,
                last_ts=now,
                old_path=old_path,
                hits=1 + (earlier.hits if earlier else 0),
                wrote=wrote,
            )
            if len(self._pending) >= self._rush_at:
                self._rush.set()
            return True

    @staticmethod
    def _merge_kind(current: BehaviorKind, incoming: BehaviorKind) -> BehaviorKind:
        """What several events for one path amount to.

        The last state wins between "gone" and "there": a file deleted and
        written again within the debounce window is a file with new content, and
        must be scanned like one.
        """
        if incoming is BehaviorKind.FILE_DELETE:
            return incoming
        if current is BehaviorKind.FILE_DELETE:
            if incoming is BehaviorKind.FILE_RENAME:
                return incoming
            return BehaviorKind.FILE_MODIFY
        order = {
            BehaviorKind.FILE_MODIFY: 0,
            BehaviorKind.FILE_CREATE: 1,
            BehaviorKind.FILE_RENAME: 2,
        }
        return incoming if order.get(incoming, 0) > order.get(current, 0) else current

    def _should_skip(self, path: str) -> bool:
        """The loop breaker: never look at our own data directory."""
        try:
            if self._config.is_internal(path):
                self._count("skipped_internal")
                return True
        except Exception:  # noqa: BLE001 - a weird path is not a reason to crash
            return True
        if self._is_excluded(path):
            self._count("skipped_excluded")
            return True
        return False

    def _is_excluded(self, path: str) -> bool:
        # The innermost protected directory counts if one lies within another.
        above = [
            root.path for root in self._roots if path.startswith(os.path.join(root.path, ""))
        ]
        return self._config.is_excluded(path, below=max(above, key=len, default=""))

    # ------------------------------------------------------------------
    # Draining
    # ------------------------------------------------------------------
    def drain_once(self, force: bool = True) -> int:
        """Process the pending queue and return how many files were handled.

        With ``force=True`` (the default, and what the tests use) every pending
        entry is processed immediately.  The background thread calls it with
        ``force=False``, which only processes entries that have settled or
        waited long enough.  In ``polling`` mode a fresh filesystem snapshot is
        taken first, so a test can drive the whole pipeline synchronously
        without a single ``sleep``.
        """
        now = time.time()
        if force or now - self._roots_checked >= _ROOT_CHECK_SEC:
            self._roots_checked = now
            self._check_roots()
        if self._backend == "polling":
            self._poll_filesystem()

        debounce = max(0.0, float(self._config.realtime_debounce_ms) / 1000.0)
        if self._on_trial:
            debounce = min(debounce, _GUARD_SEC)     # programs are standing still for this
        ready = self._take_ready(now, debounce, force)
        handled = 0
        for start in range(0, len(ready), _BATCH):
            handled += self._handle(ready[start : start + _BATCH], debounce, now)
            # With hundreds of files waiting, whoever keeps changing them should
            # not have to wait as well.
            self._check_process_threats()
        self._count("processed", handled)
        self._recover_overflow()
        if not ready:
            # Even when no file changed: an actor can also escalate on evidence from
            # the process monitor (a blocklisted connection), which has no responder
            # of its own by contract, and an experiment may have come to its end.
            self._check_process_threats()
        return handled

    @property
    def _on_trial(self) -> bool:
        return self._trial is not None and self._trial.in_progress

    def _known_until(self) -> float:
        """Every change before this moment has been looked at."""
        latest = self._polled_at if self._backend == "polling" else time.time() - _NOTIFY_DELAY
        with self._lock:
            return min([latest, *(item.last_ts for item in self._pending.values())])

    def _handle(self, batch: Sequence[_Pending], debounce: float, now: float) -> int:
        """Examine a batch of changed files, find out who changed them, react."""
        # The counters have to include what these very changes wrote.
        self._tracker.look()
        findings: list[_Finding] = []
        for item in batch:
            try:
                finding = self._examine(item, debounce)
            except Exception as exc:  # noqa: BLE001 - one bad file is not fatal
                self._failed(item, exc)
                continue
            if finding is not None:
                findings.append(finding)

        # Asked separately, because the two may be the work of different programs:
        # photos being copied while something encrypts the documents next to them.
        authors: dict[str, ProcessInfo] = {}
        self._caught_with = frozenset()
        for noise, topic in ((True, RUINED), (False, "")):
            group = [finding for finding in findings if finding.noise is noise]
            authors.update(self._find_authors(group, topic))
            if noise and group and self._behavior is not None:
                self._caught_with = self._tracker.seen_with
        self._join_accounts()

        handled = 0
        for finding in findings:
            try:
                self._conclude(finding, authors.get(finding.item.path))
                handled += 1
            except Exception as exc:  # noqa: BLE001
                self._failed(finding.item, exc)
        self._introduce(now)
        return handled

    def _join_accounts(self) -> None:
        """Processes that turned out to be one program are held to account together."""
        if self._behavior is None:
            return
        for former, leader in self._tracker.joined():
            info = self._tracker.info(leader)
            if info is not None:
                self._behavior.adopt(info, source=former)
            if self._trial is not None:
                self._trial.joined(former, leader)

    def _failed(self, item: _Pending, exc: Exception) -> None:
        self._count("errors")
        self._log(f"Błąd przetwarzania {item.path}: {exc}", level="error")

    def _take_ready(self, now: float, debounce: float, force: bool) -> list[_Pending]:
        with self._lock:
            if force or len(self._pending) >= self._rush_at:
                # Dozens of files at once: whatever is doing this will not wait
                # for them to settle, so neither do we.  Files still being
                # written report again and are looked at a second time.
                ready = list(self._pending.values())
                self._pending.clear()
                return ready
            ready = []
            for item in list(self._pending.values()):
                if now - item.last_ts >= debounce:
                    self._waits.pop(item.path, None)
                elif now - item.first_ts >= self._waits.get(item.path, _MAX_WAIT_FIRST):
                    if len(self._waits) > _MAX_FILE_STATE:
                        self._waits.clear()
                    waited = self._waits.get(item.path, _MAX_WAIT_FIRST)
                    self._waits[item.path] = min(waited * 2, _MAX_WAIT_LONGEST)
                else:
                    continue
                del self._pending[item.path]
                ready.append(item)
            return ready

    def _recover_overflow(self) -> None:
        """Look again at directories whose events did not fit in the queue."""
        while True:
            with self._lock:
                if not self._overflow or len(self._pending) * 2 > self._max_pending:
                    return
                directory = next(iter(self._overflow))
                since = self._overflow.pop(directory)
            deep = any(root.path == directory for root in self._roots)
            for path, (size, mtime_ns) in self._walk([directory], recursive=deep).files.items():
                try:
                    changed = max(mtime_ns, os.stat(path).st_ctime_ns) / 1e9
                except OSError:
                    continue
                known = self._last_handled.get(path)
                if changed < since - 5.0 or (known and known[1:] == (size, mtime_ns)):
                    continue
                if not self.submit(path, BehaviorKind.FILE_CREATE):
                    return                    # full again; the directory is back on the list
                self._count("recovered")

    def _find_authors(self, findings: Sequence[_Finding], topic: str) -> dict[str, ProcessInfo]:
        """Ask who made these changes."""
        if self._behavior is None or not findings:
            return {}
        changes = []
        for finding in findings:
            item = finding.item
            begin, end = item.first_ts - _NOTIFY_DELAY, item.last_ts
            if begin - 5.0 < finding.touched <= end + 1.0:   # else the file's clock is not ours
                begin, end = min(begin, finding.touched), finding.touched
            elif not finding.touched:
                begin = end                                  # deleted: no more to learn
            changes.append(Change(item.path, begin, end, finding.size if item.wrote else 0))
        try:
            authors = self._tracker.authors(changes, topic)
        except Exception as exc:  # noqa: BLE001 - attribution is best effort
            self._log(f"Nie udało się ustalić autora zmian: {exc}", level="error")
            return {}
        self._count("attributed", len(authors))
        return authors

    def _introduce(self, now: float) -> None:
        """Whoever turns out to be behind many changes answers for the start too."""
        if self._behavior is None:
            return
        info = self._tracker.busy_author(now - _ADOPT_SEC)
        if info is None or (info.pid, info.created) in self._authors_known:
            return
        if len(self._authors_known) > 1024:
            self._authors_known.clear()
        self._authors_known.add((info.pid, info.created))
        self._behavior.adopt(info, since=now - _ADOPT_SEC)

    def _examine(self, item: _Pending, debounce: float) -> _Finding | None:
        """Look at one changed file.  ``None`` when there is nothing to say about it."""
        path = item.path
        # Second guard: the path may have become internal (or the config may
        # have changed) between queueing and processing.
        if self._config.is_internal(path):
            self._count("skipped_internal")
            return None

        try:
            stat = os.stat(path, follow_symlinks=bool(self._config.follow_symlinks))
        except (OSError, ValueError):
            stat = None

        extra: dict[str, Any] = {"backend": self._backend}
        if stat is None:
            self._forget(path)
            # Only a reported deletion is one.  A file that is simply not there
            # any more has usually been renamed, which arrives as its own event.
            if item.kind is not BehaviorKind.FILE_DELETE or self._was_us(path):
                return None
            return _Finding(item, BehaviorKind.FILE_DELETE, extra=extra)

        if not os.path.isfile(path):
            return None

        size = int(stat.st_size)
        mtime_ns = int(stat.st_mtime_ns)
        previous_handled = self._last_handled.get(path)
        if (
            previous_handled is not None
            and time.time() - previous_handled[0] < debounce
            and (size, mtime_ns) == previous_handled[1:]
        ):
            # The editor wrote the same bytes again: nothing new to look at.
            self._count("debounced")
            return None

        data, complete = self._read_prefix(path, size)
        entropy = _shannon_entropy(data) if data else None
        known = self._file_state.get(path)
        if known is None and item.old_path:
            known = self._file_state.get(item.old_path)
        prev_size, prev_entropy = known if known is not None else (None, None)

        extra["hits"] = item.hits
        if prev_size is not None:
            extra["prev_size"] = prev_size
        if prev_entropy is not None:
            extra["prev_entropy"] = prev_entropy
        if complete and data:
            extra["content_hash"] = hashlib.sha256(data).hexdigest()
        level = entropy or 0.0
        if len(data) > HEAD_BYTES:
            extra["head_entropy"] = _shannon_entropy(data[:HEAD_BYTES])
            level = max(level, extra["head_entropy"])
        fits = content_fits_name(path, data)
        if fits is None and item.old_path:
            fits = content_fits_name(item.old_path, data)
        extra["fits_name"] = fits
        extra["recognised"] = is_recognised(data) if data else True
        extra["is_program"] = is_program(data)
        sample = self._sample_text(data)
        if sample:
            extra["sample_text"] = sample

        return _Finding(
            item=item,
            kind=(
                BehaviorKind.FILE_MODIFY                 # it is there after all
                if item.kind is BehaviorKind.FILE_DELETE else item.kind
            ),
            size=size,
            mtime_ns=mtime_ns,
            touched=_touched(stat),
            entropy=entropy,
            noise=fits is not True and level >= float(self._config.behavior_entropy_threshold),
            data=data if complete else None,
            extra=extra,
        )

    def _conclude(self, finding: _Finding, author: ProcessInfo | None) -> None:
        """Put one change on record, scan the file and react to what is found."""
        item, path = finding.item, finding.item.path
        if finding.kind is BehaviorKind.FILE_DELETE:
            self._observe(item, author, finding.kind, extra=finding.extra)
            self._count("deleted")
            return

        now = time.time()
        self._observe(
            item, author, finding.kind, timestamp=now, size=finding.size,
            entropy=finding.entropy, extra=finding.extra,
        )
        if item.old_path:
            self._forget(item.old_path)
        if self._trial is not None:
            pid = author.pid if author is not None else None
            # Not when good content is put back in its place.
            if finding.noise and self._behavior.spoiled(path, pid):
                self._alarm_until = time.monotonic() + _ALARM_SEC
                self._trial.harm(path, finding.touched, pid, seen=path in self._caught_with)
        self._remember(path, finding.size, finding.entropy)
        with self._lock:
            self._last_handled[path] = (now, finding.size, finding.mtime_ns)
            if len(self._last_handled) > _MAX_FILE_STATE:
                self._last_handled.clear()

        self._scan_and_respond(path, finding.size, finding.data)

    def _scan_and_respond(self, path: str, size: int, data: bytes | None) -> None:
        if self._scanner is None:
            return
        if size > int(self._config.max_file_size):
            self._count("skipped_large")
            return
        try:
            verdict = self._scanner.scan_file(path, data=data)
        except Exception as exc:  # noqa: BLE001 - a scanner bug must not stop realtime
            self._log(f"Skanowanie {path} nie powiodło się: {exc}", level="error")
            self._count("errors")
            return

        self._count("scanned")
        if verdict is None or not isinstance(verdict, FileVerdict) or not verdict.is_threat:
            return
        self._count("threats")

        if self._responder is None:
            self._log(
                f"Zagrożenie {verdict.threat_name} w {path} - brak modułu reakcji, "
                "tylko zgłoszenie.",
                level="warning",
            )
            return
        if not severity_at_least(verdict.severity, self._file_floor()):
            return
        try:
            results = self._responder.handle_file_threat(verdict)
        except Exception as exc:  # noqa: BLE001
            self._log(f"Reakcja na {path} nie powiodła się: {exc}", level="error")
            self._count("errors")
            return
        self._note_own(results)
        self._count("actions", len(results))

    # ------------------------------------------------------------------
    # Judging processes
    # ------------------------------------------------------------------
    def _check_process_threats(self) -> None:
        """Hand escalated behavioural verdicts to the responder, once each."""
        if self._behavior is None or self._responder is None:
            return
        self._note_results(self._responder.enforce())
        now = time.time()
        if self._trial is not None:
            self._note_results(self._trial.review(now))
        try:
            # One level below the threshold as well: what is known about the
            # program itself may be what tips the scales.
            verdicts = self._behavior.verdicts(min_severity=Severity.MEDIUM, now=now)
        except Exception:  # noqa: BLE001
            return
        floor = getattr(self._responder, "process_min_severity", Severity.HIGH)
        standing_still = {record.pid for record in self._responder.suspended()}
        for verdict in verdicts:
            if verdict.pid in standing_still:
                continue
            self._add_program_evidence(verdict)
            if not severity_at_least(verdict.severity, floor):
                continue
            if self._trial is not None and (verdict.pid is None or verdict.circumstantial):
                if (
                    verdict.pid is not None and self._trial.in_progress
                    and self._trial.should_join(verdict.pid)
                ):
                    pass                     # named by the evidence, which beats a guess
                elif self._trial.in_progress or self._trial.explained(now):
                    continue                 # somebody else is already standing still for it
                if verdict.pid is None:
                    results = self._trial.accuse_next(now)
                    if results:
                        self._note_results(results)
                        continue
            key = (verdict.pid, verdict.created)
            last = self._handled_actors.get(key)
            if last is not None:
                handled_at, last_score = last
                fresh = max((d.timestamp for d in verdict.detections), default=0.0)
                # Say it again only if it got worse, or is still going on.
                if verdict.score <= last_score and (
                    now - handled_at < _PROCESS_ACTION_COOLDOWN or fresh <= handled_at
                ):
                    continue
            if len(self._handled_actors) > 512:
                self._handled_actors.clear()
            self._handled_actors[key] = (now, verdict.score)
            if self._trial is not None:
                self._trial.charge(verdict)
            try:
                results = self._responder.handle_process_threat(verdict)
            except Exception as exc:  # noqa: BLE001
                self._log(f"Reakcja na proces {verdict.pid} nie powiodła się: {exc}", level="error")
                continue
            self._note_results(results)

    def _note_results(self, results: Sequence[ActionResult]) -> None:
        self._note_own(results)
        self._count("actions", len(results))
        for result in results:
            if result.kind is ActionKind.KILL_PROCESS and result.ok:
                self._behavior.forget(int(result.target.removeprefix("pid:")))
            if result.kind is ActionKind.RESUME_PROCESS:
                # Free again, so what it does from now on is judged afresh.
                self._handled_actors = {
                    key: seen for key, seen in self._handled_actors.items()
                    if f"pid:{key[0]}" != result.target
                }

    def _add_program_evidence(self, verdict: ProcessVerdict) -> None:
        """Combine what a process does with what the static engine sees in it.

        This is where the analysis is actually hybrid: a packed program that
        also turns documents into noise is worth more than either finding.
        """
        if verdict.pid is None:
            return
        self._add_static_evidence(verdict)
        verdict.circumstantial = self._behavior.is_circumstantial(verdict)

    def _add_static_evidence(self, verdict: ProcessVerdict) -> None:
        info = self._tracker.info(verdict.pid)
        if info is None:
            return
        # Is this still the process the evidence is about?  It cannot have done
        # anything before it was started.
        if abs(info.created - verdict.created) > 1.5 if verdict.created else (
            wall_clock(info.created) > verdict.first_seen + 1.5
        ):
            return
        verdict.created = info.created
        verdict.process = verdict.process or info.name
        verdict.cmdline = verdict.cmdline or info.cmdline
        key = (info.pid, info.created)
        if key not in self._programs:
            if len(self._programs) > 256:
                self._programs.clear()
            program = program_of(info)
            found: list[Detection] = []
            if program is not None and self._scanner is not None:
                try:
                    found = list(self._scanner.scan_file(program).detections)
                except Exception as exc:  # noqa: BLE001 - behaviour alone still counts
                    self._log(f"Nie udało się sprawdzić programu {program}: {exc}", level="error")
            self._programs[key] = (program, found)
        verdict.program, found = self._programs[key]
        if found:
            verdict.detections = [*verdict.detections, *found]
            apply_to_process_verdict(verdict)

    def _note_own(self, results: Iterable[Any]) -> None:
        """Remember files we removed, so they are not blamed on anybody."""
        now = time.time()
        with self._lock:
            for result in results or ():
                kind = getattr(result, "kind", None)
                if result.ok and kind in (ActionKind.QUARANTINE, ActionKind.DELETE):
                    self._own_actions[os.path.abspath(result.target)] = now
            for path in [p for p, t in self._own_actions.items() if now - t > _OWN_ACTION_SEC]:
                del self._own_actions[path]

    def _was_us(self, path: str) -> bool:
        with self._lock:
            return self._own_actions.pop(path, None) is not None

    # ------------------------------------------------------------------
    # Polling backend
    # ------------------------------------------------------------------
    def _poll_filesystem(self) -> int:
        """Diff a fresh snapshot of the watched trees against the previous one."""
        self._polled_at = time.time()
        started = time.monotonic()
        found = self._walk([root.path for root in self._roots if root.identity is not None])
        self._poll_cost = time.monotonic() - started
        with self._lock:
            previous, primed = self._snapshot, self._primed
            self._primed = True
        current = found.files
        gone: list[str] = []
        for path, seen in previous.items():
            if path in current:
                continue
            if self._is_gone(os.path.dirname(path), found.listed):
                gone.append(path)
            else:
                current[path] = seen         # could not look this time
        with self._lock:
            self._snapshot = current
        if not primed:
            return 0  # the files that already existed are not changes

        changes = [
            (path, BehaviorKind.FILE_MODIFY if path in previous else BehaviorKind.FILE_CREATE)
            for path, seen in current.items()
            if previous.get(path) != seen
        ]
        changes.extend((path, BehaviorKind.FILE_DELETE) for path in gone)
        queued = 0
        for path, kind in changes:
            with self._lock:
                full = len(self._pending) >= self._max_pending and path not in self._pending
            if full:
                # Leave the snapshot as it was for this file, so the change is
                # found again next time.
                self._count("dropped")
                if path in previous:
                    current[path] = previous[path]
                else:
                    current.pop(path, None)
                continue
            # Most have been left alone since long before we came by again, so there
            # is no point in waiting until next time to look at them.
            changed = current[path][1] / 1e9 if path in current else None
            queued += int(self.submit(path, kind, changed=changed))
        return queued

    @staticmethod
    def _is_gone(directory: str, listed: set[str]) -> bool:
        """Was the absence of a file in *directory* actually seen?"""
        while directory not in listed:
            if os.path.lexists(directory):
                return False                 # exists, but could not be read
            parent = os.path.dirname(directory)
            if parent == directory:
                return False
            directory = parent
        return True

    def _walk(self, roots: Sequence[str], *, recursive: bool = True) -> _Snapshot:
        found = _Snapshot()
        follow = bool(self._config.follow_symlinks)
        config = self._config
        names, excluded = config.exclusions()
        places = set(excluded)
        for root in roots:
            root = os.path.abspath(root)
            stack = [root]
            while stack:
                if len(found.files) >= _MAX_WALK_FILES:
                    self._log(
                        f"Przerwano przeglądanie po {_MAX_WALK_FILES} plikach - "
                        "zawęź listę obserwowanych katalogów.",
                        level="warning",
                    )
                    return found
                directory = stack.pop()
                try:
                    entries = list(os.scandir(directory))
                except (OSError, ValueError):
                    continue
                found.listed.add(directory)
                for entry in entries:
                    try:
                        path = entry.path
                        if entry.is_dir(follow_symlinks=follow):
                            if not recursive or path in found.listed or config.is_internal(path):
                                continue
                            if config.is_excluded(path, below=root):
                                stack.extend(config.mount_points(path))
                            else:
                                stack.append(path)
                            continue
                        if not entry.is_file(follow_symlinks=follow):
                            continue
                        # Where the directory is fine, so is the file, unless it is
                        # excluded by itself or leads somewhere else.  This is done
                        # for every file, over and over, so it has to be cheap.
                        if entry.name in names or (
                            places and path.replace("\\", "/") in places
                        ) or (
                            follow and entry.is_symlink() and config.is_internal(path)
                        ):
                            continue
                        stat = entry.stat(follow_symlinks=follow)
                        found.files[path] = (int(stat.st_size), int(stat.st_mtime_ns))
                    except (OSError, ValueError):
                        continue  # vanished mid-walk: normal
        return found

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------
    def _file_floor(self) -> Severity:
        return parse_severity(self._config.realtime_min_severity, Severity.MEDIUM)

    def _observe(
        self,
        item: _Pending,
        author: ProcessInfo | None,
        kind: BehaviorKind,
        *,
        extra: dict[str, Any],
        **values: Any,
    ) -> None:
        if self._behavior is None:
            return
        if author is not None:
            extra.update(
                exe=author.exe, create_time=author.created, started=wall_clock(author.created)
            )
            values.update(pid=author.pid, process=author.name, cmdline=author.cmdline)
        event = BehaviorEvent(
            kind=kind, path=item.path, old_path=item.old_path, extra=extra, **values
        )
        try:
            self._behavior.observe(event)
        except Exception as exc:  # noqa: BLE001 - a rule bug must not stop scanning
            self._log(f"Analiza behawioralna nie powiodła się: {exc}", level="error")
            self._count("errors")

    @staticmethod
    def _read_prefix(path: str, size: int) -> tuple[bytes, bool]:
        """Read at most :data:`ENTROPY_PREFIX_BYTES`; report whether that is all of it."""
        try:
            with open(path, "rb") as fh:
                data = fh.read(ENTROPY_PREFIX_BYTES)
        except OSError:
            return b"", False
        return data, len(data) == size

    @staticmethod
    def _sample_text(data: bytes) -> str:
        """Decode a short text prefix for the ransom-note language rule."""
        if not data or b"\x00" in data[:512]:
            return ""
        return data[:SAMPLE_TEXT_BYTES].decode("utf-8", "ignore")

    def _remember(self, path: str, size: int, entropy: float | None) -> None:
        with self._lock:
            self._file_state.pop(path, None)
            self._file_state[path] = (size, entropy)
            while len(self._file_state) > _MAX_FILE_STATE:
                del self._file_state[next(iter(self._file_state))]

    def _forget(self, path: str) -> None:
        with self._lock:
            self._file_state.pop(path, None)
            self._last_handled.pop(path, None)
            self._waits.pop(path, None)

    def _count(self, counter: str, amount: int = 1) -> None:
        with self._lock:
            self._counters[counter] += amount

    def _log(self, message: str, level: str = "info") -> None:
        self._publish(EventType.LOG, message, level=level, source="realtime")

    def _publish(self, kind: EventType, message: str, level: str = "info", **payload: Any) -> None:
        if self._bus is None:
            return
        try:
            self._bus.publish(kind, message, level=level, **payload)
        except Exception:  # noqa: BLE001 - best effort
            pass
