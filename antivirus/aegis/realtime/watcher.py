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
    A snapshot differ: walk the watched trees, keep a map of size and time
    stamps, and diff it on an interval.  Slower, but it needs nothing but the
    standard library.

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
  A file that is still being written is not judged by what is missing yet.
* **What there was before is known.** Whether a change destroyed anything depends on
  what it replaced, so that is settled when the news comes in, even if there is no
  room for it in the queue (:mod:`aegis.realtime.documents`).
"""

from __future__ import annotations

import hashlib
import itertools
import math
import os
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from stat import S_ISREG
from typing import TYPE_CHECKING, Any, Callable, Iterable, Iterator, Mapping, Sequence

from ..config import Config
from ..core.archives import archive_kind
from ..engine.verdict import apply_to_process_verdict, count_pl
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
from .before import Before, is_elsewhere
from .behavior import BehaviorEngine, parse_severity, severity_at_least
from .checks import QUICK_SIZE, Check, Checks
from .documents import Documents
from .filetypes import (
    claims_a_type,
    content_kind,
    decoded_length,
    does_not_belong,
    encoded_noise,
    expected_end,
    falls_apart,
    is_program,
    is_text,
    is_wiped,
    known_extension,
    locked_in,
    noise_level,
)
from .formats import is_only_begun
from .programs import program_of
from .responder import Responder
from .trial import RUINED, Trial
from .unfinished import Unfinished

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

#: Older versions of watchdog do not tell new rights (chmod) from new content.  On Linux
#: the difference shows all the same: a file that was written to is closed in the end, and
#: that is reported as well.
_RIGHTS_COUNT_AS_CONTENT = (
    HAVE_WATCHDOG and sys.platform.startswith("linux")
    and hasattr(FileSystemEventHandler, "on_closed")
    and not hasattr(FileSystemEventHandler, "on_attrib")
)

#: How much of a changed file is read to estimate entropy and hash content.
ENTROPY_PREFIX_BYTES = 64 * 1024

#: The end of an archive may be followed by a comment of 64 KB.
_END_BYTES = ENTROPY_PREFIX_BYTES + 22

#: The very beginning is judged separately: some ransomware only encrypts that,
#: because it is enough to make the file useless and much faster.  Some leaves just
#: that alone, so a document is judged by all parts of this size.
HEAD_BYTES = 4096

#: A document that has lost its end, or holds nothing but zeros, may be one that is being
#: written at this moment.  If nothing more has come for so long, that is all there is -
#: unless somebody still has it open, see :mod:`~aegis.realtime.unfinished`.
_SETTLED_SEC = 0.3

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
#: Started by a double click, whatever they contain.
_RUNS = (
    ".exe", ".scr", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta", ".msi", ".dll",
    ".lnk", ".jar", ".apk", ".appimage", ".run", ".bin", ".sh", ".desktop", ".py", ".elf",
)
#: How often to look after programs that are suspended.
_GUARD_SEC = 0.1
#: Break between two rounds through the folders, where the kernel sends no news: usually,
#: and for a while after documents have been destroyed.
_ROUND_SEC = 0.5
_ROUND_ALARM_SEC = 0.15
_ALARM_SEC = 3.0
#: No document lost for so long: this is a good moment to take stock.
_CALM_SEC = 1.0
#: A smaller step back is a clock being adjusted and does no harm.
_CLOCK_PUT_BACK_SEC = 1.0

#: Notifications arrive within a few milliseconds; this leaves room for a busy machine.
_NOTIFY_DELAY = 0.05
#: Many thousands of them arrive one after another, the last ones that much later.
_NEWS_LAG = 60.0
#: The time stamp of a file may be that much older than the moment it was written.
_CLOCK_LAG = 0.02

#: A file that never stops changing is examined after this long, then after twice
#: as long, and so on - a big download would otherwise be re-read all the time.
_MAX_WAIT_FIRST = 2.0
_MAX_WAIT_LONGEST = 60.0


#: What a change of a file can be told by: its size, when it was written to, when anything
#: about it was changed, and what else there is to change - rights, owner, links.
_Stamp = tuple[int, int, int, int]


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
    document: bool = False           # there was one before, under this name or the old one
    quiet: bool = False              # it was closed; nobody has said that it was changed
    vague: bool = False              # it was changed, or perhaps only its rights were
    asked: _Stamp | None = None      # what it was like when we asked who had changed it
    author: ProcessInfo | None = None                  # and the answer, if it was clear
    seen: bool = False               # was that one seen with it?


@dataclass(slots=True)
class _Finding:
    """What a changed file turned out to be, before asking who changed it."""

    item: _Pending
    kind: BehaviorKind
    size: int = 0
    stamp: _Stamp = (0, 0, 0, 0)
    touched: float = 0.0             # when it was last changed, by its own clock
    entropy: float | None = None
    noise: bool = False              # no meaningful content, though there should be some
    unsure: bool = False             # that is, unless somebody is still writing it
    sound: bool | None = None        # is there a document now?  None: that remains to be seen
    data: bytes | None = None        # the content, unless it is a big file
    archive: bool = False            # there is no telling how long it takes to look into it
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

    files: dict[str, _Stamp] = field(default_factory=dict)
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


def _takes_long(path: str) -> bool:
    """To be looked into, that is."""
    try:
        return os.path.getsize(path) > QUICK_SIZE or archive_kind(Path(path), path) is not None
    except OSError:
        return False


def _stamp(stat: os.stat_result) -> _Stamp:
    others = hash((stat.st_mode, stat.st_uid, stat.st_gid, stat.st_nlink))
    return int(stat.st_size), int(stat.st_mtime_ns), int(stat.st_ctime_ns), others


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
                self._monitor.submit(
                    event.src_path, BehaviorKind.FILE_MODIFY, vague=_RIGHTS_COUNT_AS_CONTENT
                )

        def on_closed(self, event: Any) -> None:
            # After writing.  Nothing else is heard of a file changed through memory
            # (mmap): the kernel does not report that as a modification.
            if not event.is_directory:
                self._monitor.submit(event.src_path, BehaviorKind.FILE_MODIFY, quiet=True)

        def on_moved(self, event: Any) -> None:
            if not event.is_directory:
                self._monitor.submit(
                    event.dest_path, BehaviorKind.FILE_RENAME, old_path=event.src_path
                )
            else:
                self._monitor.directory_moved(event.src_path, event.dest_path)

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
        if hasattr(responder, "set_witness") and behavior is not None:
            responder.set_witness(behavior.lost_files, getattr(self._tracker, "info", None))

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
        self._began = 0.0                             # when protection was switched on
        self._pending: dict[str, _Pending] = {}
        self._waiting: Sequence[_Pending] = ()       # taken out of there, but not examined yet
        self._overflow: dict[str, float] = {}         # directory -> when it first overflowed
        self._missed: list[str] = []                  # files in such directories, not yet queued
        self._documents = Documents()
        self._unfinished = Unfinished()
        self._snapshot: dict[str, _Stamp] = {}
        self._polled_at = 0.0
        self._polled_before = 0.0                     # the time before that
        self._clock = (time.time(), time.monotonic())
        self._poll_cost = 0.0                         # seconds one round takes
        self._alarm_until = 0.0
        self._primed = False
        self._file_state: dict[str, tuple[int, float | None]] = {}
        self._last_handled: dict[str, tuple[float, _Stamp, bool | None]] = {}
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

        #: Whatever takes longer than a glance is done on the side.
        self._checks = Checks(lambda check, over: self._survive(self._check, check, over))
        self._mentioned: dict[str, None] = {}         # said already, oldest first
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
                "unchecked": self._checks.waiting + self._checks.given_up,
                "catching_up": len(self._overflow) + bool(self._missed),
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
            self._missed.clear()
            self._primed = False
            self._snapshot = {}
            self._documents = Documents()
            self._unfinished = Unfinished()
            self._stop = stop
        self._roots_checked = time.time()
        self._began = time.time() - _CLOCK_LAG
        self._tracker.watch(root.path for root in roots)
        self._tracker.look()

        if self._backend == "watchdog" and not self._start_watchdog():
            self._backend = "polling"
        if self._backend == "polling":
            self._poll_filesystem()  # prime: existing files are not "changes"

        if background:
            self._tracker.start()
            self._scan_apart(True)
            self._checks.start()
            thread = threading.Thread(
                target=self._loop, args=(stop,), name="aegis-realtime", daemon=True
            )
            self._thread = thread
            thread.start()
        self._list_documents(stop, background)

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

    def _list_documents(self, stop: threading.Event, background: bool) -> None:
        """Take down what was there before us, to tell a lost document from a new file.

        Watching has begun already and does not wait for this, which takes most of a second
        with 100,000 files, and far longer if the disk is slow.  What is changed meanwhile is
        judged by the kind of change, see :class:`~aegis.realtime.documents.Documents`.
        """
        documents, before = self._documents, Before()
        roots = [root.path for root in self._roots if root.identity]
        polled = list(self._snapshot.items())        # empty, unless that has said it all

        def look() -> None:
            if self._backend != "polling":
                for folder, files in self._folders(_Snapshot(), roots):
                    if stop.is_set():
                        return
                    names = [entry.name for entry in files]
                    known = [self._length_and_time(entry) for entry in files]
                    documents.listed(folder, names, (length for length, _when in known))
                    before.note(folder, zip(names, (when for _length, when in known)))
                if background:
                    stop.wait(_NOTIFY_DELAY * 4)     # there may be news still on their way
                documents.all_listed()
            for folder, group in itertools.groupby(polled, lambda one: os.path.dirname(one[0])):
                before.note(folder, (
                    (os.path.basename(path), stamp[1] / 1e9) for path, stamp in group
                ))
            before.go_through(self._was_fine, stop, gently=background)

        def look_around() -> None:
            try:
                look()
            except Exception as exc:  # noqa: BLE001 - what is missing is judged by its name
                self._log(f"Nie udało się spisać wszystkich dokumentów: {exc}", level="error")

        if background:
            threading.Thread(target=look_around, name="aegis-documents", daemon=True).start()
        else:
            look_around()

    def _length_and_time(self, entry: os.DirEntry[str]) -> tuple[int, float]:
        """Of a file that was there before us.  The length is -1 for one that has been written
        since.  (If its time lies in the future, the clock is not ours, and there is nothing
        to be learned.)"""
        try:
            stat = entry.stat(follow_symlinks=bool(self._config.follow_symlinks))
        except OSError:                      # vanished meanwhile, or not for us to see
            return 0, 0.0
        since = not self._is_from_before(stat.st_ctime) and stat.st_ctime < time.time() + 1.0
        return -1 if since else stat.st_size, stat.st_mtime

    def _was_fine(self, path: str) -> bool:
        """Did this document hold anything when we came?  If not, that cannot be lost."""
        follow = bool(self._config.follow_symlinks)
        try:
            stat = os.stat(path, follow_symlinks=follow)
            if not S_ISREG(stat.st_mode) or not stat.st_size or is_elsewhere(stat):
                return True
            with open(path, "rb", buffering=0) as fh:
                head = fh.read(HEAD_BYTES)
                kind, end = content_kind(head, stat.st_size, path), expected_end(head)
                if end:
                    fh.seek(max(0, stat.st_size - _END_BYTES))
                complete = not end or end in fh.read(_END_BYTES)
            if (
                complete and kind and not does_not_belong(path, head, kind)
                and encoded_noise(head) < float(self._config.behavior_entropy_threshold)
            ):
                return True                  # most are, and this is all it takes to see that
            lost = self._ruin_of(path, stat.st_size)
            if lost is None or not self._is_from_before(
                _touched(os.stat(path, follow_symlinks=follow))
            ):
                return True                  # or it is the work of somebody who has just begun
        except (OSError, ValueError):
            return True
        # What has always been a web page is still a document, whatever its name says.
        self._documents.seen(path, lost["replaced"], stat.st_size, odd=lost["replaced"])
        return False

    def _is_from_before(self, when: float) -> bool:
        """Is that time of a file older than our protection?  In doubt, it is."""
        return when <= self._began + _CLOCK_LAG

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
        left = self._checks.stop()
        self._scan_apart(False)
        self._checks.join()
        if left:
            self._log(
                f"Nie zdążono sprawdzić {count_pl(left, 'pliku', 'plików', 'plików')}, "
                "bo ochrona została wyłączona.", level="warning",
            )
        if self._trial is not None:
            self._note_results(self._trial.close(time.time()))
        self._survive(self._take_stock)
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
            for item in (*self._pending.values(), *self._unfinished.put_off_so_far()):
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
            self._documents.folder_deleted(root.path)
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
                found = self._walk([root.path]).files
                for path in found:
                    self.submit(path, BehaviorKind.FILE_CREATE, found=True)
                self._take_down(found)
            self._tracker.watch(item.path for item in self._roots)
            self._log(f"Katalog jest na miejscu, więc go pilnuję: {root.path}", level="success")

    def _watch_is_dead(self, root: _Root) -> bool:
        if self._observer is None or root.watch is None:
            return False
        return not any(
            emitter.watch == root.watch and emitter.is_alive()
            for emitter in self._observer.emitters
        )

    def directory_moved(self, old_path: str, path: str) -> None:
        """Called by the backend, before it reports every single file in there."""
        self._documents.folder_moved(os.path.abspath(old_path), os.path.abspath(path))

    def directory_deleted(self, path: str) -> None:
        """Called by the backend, also when it was moved to where nobody is watching."""
        path = os.path.abspath(path)
        self._documents.folder_deleted(path)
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
        changed: float | None = None, quiet: bool = False, vague: bool = False,
        found: bool = False,
    ) -> bool:
        """Queue one filesystem change.  Thread-safe; called by both backends.

        *changed* says when it happened, if that was not just now.  A *quiet* or a *vague*
        one may turn out to be none.  A file that was *found* need not have been changed
        lately: it is on a drive that has just been plugged in, say.
        """
        if not path:
            return False
        path = os.path.abspath(path)
        old_path = os.path.abspath(old_path) if old_path else None
        if self._should_skip(path):
            if old_path:
                self._documents.deleted(old_path)    # it went where we do not look
            return False
        document = (
            self._documents.had(path) if found else self._note_change(path, kind, old_path)
        )
        if document and kind is BehaviorKind.FILE_CREATE:
            kind = BehaviorKind.FILE_MODIFY          # something was moved over it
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
                earlier = self._pending.pop(old_path, None)
            if earlier is not None:
                wrote = wrote or earlier.wrote
                document = document or earlier.document
                old_path = earlier.old_path or old_path

            item = self._pending.get(path)
            if item is not None:
                self._counters["coalesced"] += 1
                if kind is BehaviorKind.FILE_DELETE and item.kind is BehaviorKind.FILE_CREATE:
                    del self._pending[path]          # came and went: nothing is left
                    return True
                item.last_ts = now
                item.hits += 1
                item.quiet, item.vague = item.quiet and quiet, item.vague and vague
                item.document = item.document or document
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
                document=document,
                quiet=quiet,
                vague=vague,
            )
            if len(self._pending) >= self._rush_at:
                self._rush.set()
            return True

    def _note_change(self, path: str, kind: BehaviorKind, old_path: str | None) -> bool:
        """Keep the register of documents up to date.  Was there one before this change?

        Done as soon as the news comes in, and also if there is no room for it in the
        queue: later on nobody could say any more what there was before.
        """
        if kind is BehaviorKind.FILE_DELETE:
            return self._documents.deleted(path)
        if kind is BehaviorKind.FILE_RENAME and old_path and not self._is_excluded(old_path):
            return self._documents.moved(old_path, path)
        if kind is BehaviorKind.FILE_MODIFY:
            return self._documents.changed(path)
        return self._documents.created(path)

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
            self._polled_before = self._polled_at
            self._poll_filesystem()

        debounce = max(0.0, float(self._config.realtime_debounce_ms) / 1000.0)
        if self._on_trial:
            debounce = min(debounce, _GUARD_SEC)     # programs are standing still for this
        for item in self._unfinished.due(self._pending):
            self._look_again(item)
        self._waiting = ready = self._take_ready(now, debounce, force)
        handled = 0
        for start in range(0, len(ready), _BATCH):
            findings = self._handle(ready[start : start + _BATCH], debounce, now, force)
            self._waiting = ready[start + _BATCH :]
            # With hundreds of files waiting, whoever keeps changing them should
            # not have to wait as well - nor until these have been scanned.
            self._check_process_threats()
            for finding in findings:
                if finding.kind is not BehaviorKind.FILE_DELETE:
                    check = Check(
                        finding.item.path, finding.size, finding.data,
                        program=finding.extra.get("is_program", False)
                        or finding.item.path.lower().endswith(_RUNS),
                    )
                    if self._checks.running:
                        self._checks.put(check, slow=finding.archive)
                    else:
                        self._check(check)
            handled += len(findings)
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
            waiting = (*self._pending.values(), *self._waiting)
        return min([latest, *(item.last_ts for item in waiting)])

    def _handle(
        self, batch: Sequence[_Pending], debounce: float, now: float, force: bool
    ) -> list[_Finding]:
        """Examine a batch of changed files and find out who changed them."""
        # The counters have to include what these very changes wrote.
        self._tracker.look()
        findings: list[_Finding] = []
        for item in batch:
            try:
                finding = self._examine(item, debounce, force)
            except Exception as exc:  # noqa: BLE001 - one bad file is not fatal
                self._failed(item, exc)
                continue
            if finding is not None:
                findings.append(finding)
        # What is harmless comes first, as it may explain the rest: the file that something
        # is a copy of has only just been made, or its copy is being deleted as well.
        findings.sort(
            key=lambda f: f.noise or (f.kind is BehaviorKind.FILE_DELETE and f.item.document)
        )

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

        concluded = []
        for finding in findings:
            item = finding.item
            if item.asked == finding.stamp:
                author = item.author
            else:
                author, item.seen = authors.get(item.path), item.path in self._caught_with
            if finding.unsure:
                item.asked, item.author = finding.stamp, author
                if not self._unfinished.put_off(item.path, item):
                    self._look_again(item)
                continue
            try:
                self._conclude(finding, author)
                concluded.append(finding)
            except Exception as exc:  # noqa: BLE001
                self._failed(item, exc)
        self._introduce(now)
        if self._behavior is not None:
            for loss in self._behavior.losses():
                self._harm_done(*loss)
        return concluded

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
        """Look again at directories whose events did not fit in the queue.

        That may be more than fits this time, too.  The rest waits for its turn instead of
        being looked for again, which would lead to the same files, or to none at all: by
        then it is no longer plain that they belong to what was missed.
        """
        while True:
            with self._lock:
                if len(self._pending) * 2 > self._max_pending:
                    return
                if not self._missed:
                    if not self._overflow:
                        return
                    directory = next(iter(self._overflow))
                    since = self._overflow.pop(directory) - _NEWS_LAG
            if self._missed:
                self.submit(self._missed.pop(), BehaviorKind.FILE_CREATE)
                self._count("recovered")
                continue
            deep = any(root.path == directory for root in self._roots)
            for path, stamp in self._walk([directory], recursive=deep).files.items():
                known = self._last_handled.get(path)
                if max(stamp[1:3]) / 1e9 >= since and not (known and known[1][:3] == stamp[:3]):
                    self._missed.append(path)

    def _find_authors(self, findings: Sequence[_Finding], topic: str) -> dict[str, ProcessInfo]:
        """Ask who made these changes.

        That is a matter of what else was written at the same moment, so it cannot wait until
        it is clear what has become of a file - and is not asked again once that is settled.
        """
        findings = [finding for finding in findings if finding.item.asked != finding.stamp]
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

    def _examine(self, item: _Pending, debounce: float, force: bool) -> _Finding | None:
        """Look at one changed file.  ``None`` when there is nothing to say about it."""
        path = item.path
        # Second guard: the path may have become internal (or the config may
        # have changed) between queueing and processing.
        if self._config.is_internal(path):
            self._count("skipped_internal")
            return None

        extra: dict[str, Any] = {"backend": self._backend, "document": item.document}
        follow = bool(self._config.follow_symlinks)
        try:
            stat = os.stat(path, follow_symlinks=follow)
        except (OSError, ValueError) as exc:
            stat = None
            if isinstance(exc, PermissionError) and item.document and self._is_shut_in(item):
                extra.update(noise=True, locked=True, fits_name=False)
                return _Finding(
                    item, item.kind, self._documents.length(path), touched=item.last_ts,
                    noise=True, sound=False, extra=extra,
                )

        if stat is None:
            self._forget(path)
            # Only a reported deletion is one.  A file that is simply not there
            # any more has usually been renamed, which arrives as its own event.
            if item.kind is not BehaviorKind.FILE_DELETE or self._was_us(path):
                return None
            return _Finding(
                item, BehaviorKind.FILE_DELETE, size=self._documents.length(path), extra=extra
            )

        if not os.path.isfile(path):
            return None

        size, stamp = int(stat.st_size), _stamp(stat)
        handled_at, handled, sound = self._last_handled.get(path, (0.0, None, None))
        if stamp == handled and (item.quiet or time.time() - handled_at < debounce):
            # The editor wrote the same bytes again: nothing new to look at.
            self._count("debounced")
            if sound is not None:
                self._documents.seen(path, sound, size)
            return None
        # (A beginning that lies in the future means that the clock has been put back.)
        if item.quiet and _touched(stat) < self._began <= item.first_ts:
            return None                      # had been open for writing, that was all
        if item.vague and size and stat.st_mtime < item.first_ts - _MAX_WAIT_FIRST:
            return None                      # only the rights, or it would be closed by now

        data, complete = self._read_prefix(path, size)
        if not data and size and item.document and self._is_out_of_reach(item, stat):
            extra.update(noise=True, locked=True, fits_name=False)
            return _Finding(
                item, item.kind, size, stamp, touched=_touched(stat), noise=True, sound=False,
                extra=extra,
            )
        entropy = _shannon_entropy(data) if data else None
        known = self._file_state.get(path)
        if known is None and item.old_path:
            known = self._file_state.get(item.old_path)
        prev_size, prev_entropy = known if known is not None else (None, None)

        extra["hits"] = item.hits
        if item.document:
            extra["length_before"] = self._documents.length(path)
            prev_size = prev_size if prev_size is not None else extra["length_before"] or None
        if prev_size is not None:
            extra["prev_size"] = prev_size
        if prev_entropy is not None:
            extra["prev_entropy"] = prev_entropy
        if data and (complete or item.document):
            extra["begins"] = hashlib.sha256(data).hexdigest()
            if complete:
                extra["content_hash"] = extra["begins"]

        def still_written() -> bool:
            if force:
                return False
            if 0 <= time.time() - _touched(stat) < _SETTLED_SEC:
                return True
            try:                             # while we were looking at it?
                changed = _stamp(os.stat(path, follow_symlinks=follow)) != stamp
            except (OSError, ValueError):
                changed = True
            return changed or self._unfinished.may_be_completed(path, stamp)

        noise, sound = self._judge(item, data, size, entropy or 0.0, still_written, extra)
        if noise is None:
            return _Finding(
                item, item.kind, size, stamp, touched=_touched(stat), noise=True, unsure=True
            )
        if (
            noise and item.kind is BehaviorKind.FILE_RENAME and not item.wrote
            and self._is_from_before(stat.st_mtime) and item.old_path not in self._last_handled
        ):
            noise = extra["noise"] = False   # it has another name, and has been like that before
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
            stamp=stamp,
            touched=_touched(stat),
            entropy=entropy,
            # Nobody can lose what was noise before, like a password store.
            noise=noise and (item.document or self._documents.is_new(path)),
            sound=sound,
            data=data if complete else None,
            archive=archive_kind(data, path) is not None,
            extra=extra,
        )

    @staticmethod
    def _is_shut_in(item: _Pending) -> bool:
        """Has somebody rewritten this file, and then shut the folder it is in, which is ours?"""
        if os.name != "posix" or not item.wrote or item.quiet or item.vague:
            return False
        folder = os.path.dirname(item.path)
        while folder != os.path.dirname(folder):
            try:
                stat = os.stat(folder)
            except OSError:                  # an even larger one is shut
                folder = os.path.dirname(folder)
                continue
            return stat.st_uid == os.geteuid() and not stat.st_mode & 0o100
        return False

    def _is_out_of_reach(self, item: _Pending, stat: os.stat_result) -> bool:
        """Has somebody rewritten this file of ours, and then forbidden us to read it?

        Nobody does that to a document that is still one.  Only locking it away leaves the
        content alone.  Windows refuses to open files as well, but there somebody is
        merely using them.
        """
        if os.name != "posix" or stat.st_uid != os.geteuid() or stat.st_mode & 0o400:
            return False
        length = self._documents.length(item.path)
        return (
            stat.st_mtime >= item.first_ts - _MAX_WAIT_FIRST
            or bool(length) and length != stat.st_size
            or self._backend != "polling" and not (item.quiet or item.vague)
        )

    def _judge(
        self, item: _Pending, data: bytes, size: int, entropy: float,
        still_written: Callable[[], bool], extra: dict[str, Any],
    ) -> tuple[bool | None, bool | None]:
        """Has the file lost its meaning?  And is it a document now?

        There is no answer to the first (``None``) as long as somebody is writing to it and
        the rest may be on its way, and none to the second while a new file is incomplete.
        What a document has become is looked at more closely than anything else, for the
        same content in a new file does not mean that anything was lost.
        """
        path, enough = item.path, float(self._config.behavior_entropy_threshold)
        kind = content_kind(data, size, path) if data else ""
        recognised = bool(kind) or not data
        fits = None
        if data and (known_extension(path) or known_extension(item.old_path or "")):
            fits = recognised
        end = expected_end(data)
        unfinished = is_only_begun(data) or (
            bool(end) and end not in self._read_from(path, -_END_BYTES)
            and self._noisiest(data) >= enough
        )
        wiped, emptied = is_wiped(data), item.document and not size
        # The old name counts as well: what has merely been given another is still the same.
        names = [name for name in (path, item.old_path) if name and claims_a_type(name)]
        odd = bool(names) and all(does_not_belong(name, data, kind) for name in names)
        gone = item.document and odd and not wiped and not self._documents.is_odd(path)
        spoiled, locked_up = encoded_noise(data) >= enough, locked_in(data)
        if locked_up is not None:
            extra["locked_up"] = locked_up
        if spoiled:
            extra["content"] = decoded_length(data, size)
        elif item.document:
            spoiled = (
                falls_apart(data) or self._goes_wrong_later(path, data, size)
                or (locked_up is not None and any(name[-4:].lower() != ".zip" for name in names))
                or (fits is False and self._noisiest(data) >= enough)   # a part, or a short one
            )
            # Of a new edition being written over an old one, only a part is there yet.
            torn = not spoiled and self._is_torn(path, data, size)
            if (unfinished or wiped or emptied or gone or torn) and not spoiled and still_written():
                return None, None
            spoiled = spoiled or unfinished or torn
        if spoiled:
            fits, recognised = None if fits is None else False, False

        unknown = fits is False or (fits is None and not recognised)
        noise = (
            spoiled or gone or (item.document and wiped)
            or (unknown and max(entropy, _shannon_entropy(data[:HEAD_BYTES])) >= enough)
        )
        if gone:
            fits = False
        extra.update(
            fits_name=fits, recognised=recognised, noise=noise, wiped=wiped, emptied=emptied,
            kind=kind, odd=odd, replaced=gone and not spoiled,
        )
        if noise:
            return True, False
        if not data or wiped or unfinished or (
            # Pieces of a download: some have arrived, the place of others is still empty.
            not recognised and bytes(HEAD_BYTES) in data and self._noisiest(data) >= enough
        ):
            return False, None
        return False, True

    @staticmethod
    def _noisiest(data: bytes) -> float:
        """Level of noise in the worst part of a file."""
        parts = (data[at : at + HEAD_BYTES] for at in range(0, len(data), HEAD_BYTES))
        return max((noise_level(part) for part in parts if len(part) >= 16), default=0.0)

    def _goes_wrong_later(self, path: str, data: bytes, size: int) -> bool:
        """Does a long text turn into noise beyond what has been read of it?"""
        if size <= len(data) or not is_text(data) or data[:2] in (b"\xff\xfe", b"\xfe\xff"):
            return False                     # UTF-16 only makes sense from the beginning
        enough = float(self._config.behavior_entropy_threshold)
        step = max(HEAD_BYTES, (size - len(data)) // 4)
        for at in (*range(len(data), size - HEAD_BYTES, step), -HEAD_BYTES):
            part = self._read_from(path, at, HEAD_BYTES)
            if not is_text(part) and self._noisiest(part) >= enough:
                return True
        return False

    @staticmethod
    def _is_torn(path: str, data: bytes, size: int) -> bool:
        """Does the rest of a long document not go with its beginning?"""
        if size <= len(data):
            return False
        try:
            with open(path, "rb", buffering=0) as fh:
                def read(at: int, length: int) -> bytes:
                    fh.seek(at)
                    return fh.read(length)

                return falls_apart(data, size, read)
        except OSError:
            return False

    def _look_again(self, item: _Pending) -> None:
        """Later, when whoever is writing to the file is likely to have finished."""
        with self._lock:
            news = self._pending.setdefault(item.path, item)
            if news is not item:
                news.kind = self._merge_kind(item.kind, news.kind)
                news.first_ts = item.first_ts
                news.old_path = item.old_path or news.old_path
                news.wrote = news.wrote or item.wrote
                news.quiet, news.vague = news.quiet and item.quiet, news.vague and item.vague
                news.asked, news.author, news.seen = item.asked, item.author, item.seen
                news.document = news.document or item.document

    def _conclude(self, finding: _Finding, author: ProcessInfo | None) -> None:
        """Put one change on record."""
        item, path, extra = finding.item, finding.item.path, finding.extra
        if finding.kind is BehaviorKind.FILE_DELETE:
            copy = self._behavior.encrypted_copy(path) if self._behavior is not None else None
            extra["copy_gone"] = copy is not None and not os.path.lexists(copy)
            # No later than this, for who did it may have been stopped in the meantime.
            extra["touched"] = (
                self._polled_before if self._backend == "polling"
                else item.last_ts - _NOTIFY_DELAY
            )
            self._observe(item, author, finding.kind, size=finding.size, extra=extra)
            self._count("deleted")
            return

        extra["new"], extra["sound"] = self._documents.is_new(path), finding.sound
        if extra["new"] and (finding.noise or "locked_up" in extra):
            # Next to a document, and named after it?  Or is that one in there?
            original, inside = os.path.splitext(path)[0], extra.get("locked_up")
            if inside and not self._documents.had(original):
                original = os.path.join(os.path.dirname(path), os.path.basename(inside))
            extra["copy"], extra["original"] = self._documents.had(original), original
            extra["since"] = item.first_ts
        extra["touched"], extra["seen"] = finding.touched, item.seen
        now = time.time()
        self._observe(
            item, author, finding.kind, timestamp=now, size=finding.size,
            entropy=finding.entropy, extra=extra,
        )
        if finding.sound is not None:
            self._documents.seen(
                path, finding.sound, finding.size, odd=bool(extra.get("odd"))
            )
        if item.old_path:
            self._forget(item.old_path)
        if self._trial is not None and finding.noise:
            pid = author.pid if author is not None else None
            # Not when good content is put back in its place.
            if self._behavior.spoiled(path, pid):
                self._harm_done(path, finding.touched, pid, item.seen)
        self._remember(path, finding.size, finding.entropy)
        with self._lock:
            self._last_handled[path] = (now, finding.stamp, finding.sound)
            if len(self._last_handled) > _MAX_FILE_STATE:
                self._last_handled.clear()

    def _harm_done(self, path: str, when: float, by: int | None, seen: bool) -> None:
        """A document has been lost: turned into noise, or replaced by a copy."""
        if self._trial is not None:
            self._alarm_until = time.monotonic() + _ALARM_SEC
            self._trial.harm(path, when, by, seen=seen)

    def _scan_apart(self, running: bool) -> None:
        """The scanner may have processes of its own to do the work, see Helpers."""
        helpers = getattr(self._scanner, "helpers", None)
        if helpers is not None:
            helpers.open() if running else helpers.close()

    def _check(self, check: Check, over: Callable[[], bool] = lambda: False) -> None:
        """Look into one file.  As a rule this happens on the side, see Checks."""
        path = check.path
        if self._scanner is None:
            return
        if check.then is None and check.size > (most := int(self._config.max_file_size)):
            self._count("skipped_large")
            self._mention(
                f"Nie sprawdzono pliku {path}: jest większy niż limit w ustawieniach "
                f"({most / 1024 / 1024:.0f} MB)."
            )
            return
        try:
            verdict = self._scanner.scan_file(path, data=check.data)
        except Exception as exc:  # noqa: BLE001 - a scanner bug must not stop realtime
            self._log(f"Skanowanie {path} nie powiodło się: {exc}", level="error")
            self._count("errors")
            return
        if check.then is not None:
            check.then(verdict)
            return
        if over():
            return                            # protection has been switched off

        self._count("scanned")
        if not isinstance(verdict, FileVerdict):
            return
        if verdict.incomplete:
            self._mention(f"Plik {path} sprawdzono tylko częściowo: {verdict.incomplete}.")
        if not verdict.is_threat:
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
        self._expect_it_to_go(path)
        try:
            results = self._responder.handle_file_threat(verdict)
        except Exception as exc:  # noqa: BLE001
            self._log(f"Reakcja na {path} nie powiodła się: {exc}", level="error")
            self._count("errors")
            return
        self._note_own(results)
        if not any(r.ok and r.kind in (ActionKind.QUARANTINE, ActionKind.DELETE) for r in results):
            self._was_us(os.path.abspath(path))       # it is still there
        self._count("actions", len(results))

    def _mention(self, what: str) -> None:
        """Say once which file nobody has looked at, or not at all of it."""
        with self._lock:
            if what in self._mentioned:
                return
            self._mentioned[what] = None
            if len(self._mentioned) > 1024:
                del self._mentioned[next(iter(self._mentioned))]
        self._log(what, level="warning")

    # ------------------------------------------------------------------
    # Judging processes
    # ------------------------------------------------------------------
    def _check_process_threats(self) -> None:
        """Hand escalated behavioural verdicts to the responder, once each."""
        if self._behavior is None:
            return
        self._behavior.look_back(self._known_until())
        if self._responder is None:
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
        # In the middle of it the list would come in pieces, and with somebody on trial it
        # is not settled whose doing it was.
        behind = time.time() - self._known_until()
        if not self._on_trial and (
            time.monotonic() - behind >= self._alarm_until - _ALARM_SEC + _CALM_SEC
        ):
            self._take_stock()

    def _take_stock(self) -> None:
        """Have it written down which documents are lost, to whom, and who has got away."""
        if self._behavior is None or self._responder is None:
            return
        floor = getattr(self._responder, "process_min_severity", Severity.HIGH)
        serious, others = [], []
        for verdict in self._behavior.verdicts(min_severity=Severity.MEDIUM, now=time.time()):
            self._add_program_evidence(verdict)
            (serious if severity_at_least(verdict.severity, floor) else others).append(verdict)
        done, wronged = self._responder.take_stock(serious, others)
        for pid in done:
            self._behavior.forget(pid)
        for pid in wronged:
            self._behavior.disown(pid)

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
            self._programs[key] = (program, [])
            if program is not None and self._scanner is not None:

                def then(result: Any) -> None:
                    self._programs[key] = (program, list(result.detections))

                check = Check(program, then=then)
                if self._checks.running:
                    # What it does counts at once.  What it looks like may take a moment.
                    self._checks.put(check, slow=_takes_long(program))
                else:
                    self._check(check)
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

    def _expect_it_to_go(self, path: str) -> None:
        """News of it may come in before whoever is removing it has finished."""
        with self._lock:
            self._own_actions[os.path.abspath(path)] = time.time()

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
            self._take_down(current)
            return 0  # the files that already existed are not changes

        changes, touched = [], []
        for path, seen in current.items():
            before = previous.get(path)
            if before is None:
                changes.append((path, BehaviorKind.FILE_CREATE))
            elif before[:2] != seen[:2]:
                changes.append((path, BehaviorKind.FILE_MODIFY))
            elif before != seen and before[3] == seen[3] and path in self._documents:
                touched.append(path)
        # Something was done to these, but their size and date are what they were.  That is how
        # it looks if somebody has put the date back so as not to be noticed - or only after
        # reading, and ``chmod -R`` does the same to files that had these rights already.  It
        # takes a look at the content to tell, though not at all of them in one go.  If most
        # are fine, nobody has ruined the others, either: they were like that before.
        sample = touched[:: len(touched) // _BATCH + 1]
        ruined = [path for path in sample if self._ruin_of(path, current[path][0]) is not None]
        if len(ruined) * 2 > len(sample):
            changes.extend((path, BehaviorKind.FILE_MODIFY) for path in ruined)
            for path in set(touched).difference(sample):
                current[path] = previous[path]       # next time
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

    def _take_down(self, files: Mapping[str, _Stamp]) -> None:
        """Enter the documents among *files*, which come folder by folder."""
        for folder, group in itertools.groupby(files, key=os.path.dirname):
            paths = list(group)
            self._documents.listed(
                folder, map(os.path.basename, paths), (files[path][0] for path in paths)
            )
        self._documents.all_listed()

    def _ruin_of(self, path: str, size: int) -> dict[str, Any] | None:
        """What has become of this document?  ``None`` if it is still one."""
        item = _Pending(path, BehaviorKind.FILE_MODIFY, 0.0, 0.0, document=True)
        data, _complete = self._read_prefix(path, size)
        extra: dict[str, Any] = {}
        noise, _sound = self._judge(
            item, data, size, _shannon_entropy(data), lambda: False, extra
        )
        return extra if noise else None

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
        for directory, files in self._folders(found, roots, recursive=recursive):
            if len(found.files) >= _MAX_WALK_FILES:
                self._log(
                    f"Przerwano przeglądanie po {_MAX_WALK_FILES} plikach - "
                    "zawęź listę obserwowanych katalogów.",
                    level="warning",
                )
                found.listed.discard(directory)
                break
            for entry in files:
                try:
                    found.files[entry.path] = _stamp(entry.stat(follow_symlinks=follow))
                except (OSError, ValueError):
                    continue                 # vanished mid-walk: normal
        return found

    def _folders(
        self, found: _Snapshot, roots: Sequence[str], *, recursive: bool = True
    ) -> Iterator[tuple[str, list[os.DirEntry[str]]]]:
        """Every folder below *roots* that could be read, with the files in it.

        They are listed in *found* as well, and none is gone through twice.
        """
        follow = bool(self._config.follow_symlinks)
        config = self._config
        names, excluded = config.exclusions()
        places = set(excluded)
        for root in roots:
            root = os.path.abspath(root)
            stack = [root]
            while stack:
                directory = stack.pop()
                try:
                    entries = list(os.scandir(directory))
                except (OSError, ValueError):
                    continue
                found.listed.add(directory)
                files = []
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
                        files.append(entry)
                    except (OSError, ValueError):
                        continue  # vanished mid-walk: normal
                yield directory, files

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
    def _read_from(path: str, at: int, length: int = -1) -> bytes:
        """A part of a file; a negative *at* counts from its end."""
        try:
            with open(path, "rb") as fh:
                if at < 0:
                    at = max(0, fh.seek(0, os.SEEK_END) + at)
                fh.seek(at)
                return fh.read(length)
        except OSError:
            return b""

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
