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
    Kernel notifications (inotify / FSEvents / ReadDirectoryChangesW).  What they leave out is
    noticed a little later, see :mod:`aegis.realtime.patrol`.  Folders that the kernel has no
    room for are gone through as with the other one.
``polling``
    Going through the watched folders over and over, and comparing sizes and dates
    (:mod:`aegis.realtime.rounds`).  Slower, but it needs nothing but the standard
    library.

Safety properties
-----------------
* **No feedback loop.** ``config.is_internal(path)`` is checked when an event is
  queued *and* again when it is processed, and files Aegis itself removed do not
  count as somebody deleting them.
* **Debounce, with a limit.** Events for one path are coalesced until it has
  been quiet for ``config.realtime_debounce_ms`` - but not forever, or a file
  that is written to all the time would never be looked at.
* **Bounded queue, nothing forgotten.** Past the cap, only the path is remembered, and
  queued once there is room.  Changes of documents have room of their own.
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

import errno
import hashlib
import math
import os
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from itertools import zip_longest
from pathlib import Path
from stat import S_ISREG
from typing import TYPE_CHECKING, Any, Callable, Iterable, Iterator, Sequence

from ..config import Config
from ..core.archives import archive_kind
from ..core.heuristics import looks_runnable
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
from .mounts import Mounts
from .patrol import Patrol
from .programs import file_of
from .responder import Responder
from .rounds import FOUND, MOST_FILES, SHARE, THERE_BEFORE, News, Rounds, Stamp, stamp_of
from .trial import RUINED, Trial
from .unfinished import Unfinished

if TYPE_CHECKING:  # pragma: no cover - optional sibling modules
    from ..core.quarantine import Quarantine
    from ..core.scanner import Scanner

try:  # pragma: no cover - presence depends on the environment
    from watchdog.events import FileSystemEventHandler

    from .watches import Watches

    HAVE_WATCHDOG = True
except Exception:  # noqa: BLE001 - watchdog raises more than ImportError
    FileSystemEventHandler = object  # type: ignore[assignment,misc]
    Watches = None  # type: ignore[assignment,misc]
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
_MAX_FILE_STATE = 8192
_MAX_FOLDERS = 65_536
#: So many new files can wait for a place in the queue.  More than anybody has, and what is
#: beyond that is counted, and mentioned.
_MOST_PUT_OFF = 200_000
#: So many files that have been looked at are remembered until everything has been compared.
_MOST_TOLD = 200_000
#: And so many in which nothing was found, in case they are only given another path.
_MOST_HARMLESS = 30_000
_PROCESS_ACTION_COOLDOWN = 60.0
_ROOT_CHECK_SEC = 2.0
#: Programs come and go, and there may be room for a protected folder that did not get any.
_TRY_AGAIN_SEC = 60.0
#: So many single folders are gone through because the kernel does not watch them.  If there
#: are more, it is all of the protected folder that they are in.
_MOST_UNWATCHED = 64
#: The reasons, and what to do about them.
_LIMITS = {
    errno.ENOSPC: "fs.inotify.max_user_watches", errno.EMFILE: "fs.inotify.max_user_instances",
}
_NO_ROOM_PL = (
    "Jądro systemu nie ma już miejsca na pilnowanie kolejnych folderów. Te, dla których go "
    "zabrakło, przeglądam co chwilę, więc zmiany w nich zauważę trochę później. Pomaga "
    "podniesienie limitu {limit}."
)
_OWN_ACTION_SEC = 30.0
_ADOPT_SEC = 3.0
_BATCH = 64                          # files examined between two looks at the culprits
_FOR_THE_REST = 16                   # places in it that changed documents cannot take up
#: So many times as many changes of documents may be waiting as of anything else.
_MORE_DOCUMENTS = 4
#: Documents with a copy next to them that may be deleted at any moment.
_MOST_COPIED = 8192
#: And if the copy is called anything?  Then it is among the new files that came right before
#: the end of the document, or a while ago into the same folder.
_RIGHT_BEFORE, _A_WHILE_AGO = 16, 256
#: New files that may turn out to be old ones.  That many come in at most until we hear that
#: they are not where they were.
_MOST_ARRIVED = 16_384
#: More changes a second than this, and taking them down is work enough for one interpreter.
_FLOOD = 1000.0
#: Until it is over, new files get one moment out of so many, and none of the others is longer.
_ONE_IN = 5
_LONGEST_BREAK = 1.0
#: And whatever has happened longer ago than this when it comes in, comes in late.
_LATE_SEC = 0.1
#: Whoever excludes something does not mind if it takes that long to be noticed.
_RULES_SEC = 0.25
#: Started by a double click, whatever they contain.
_RUNS = (
    ".exe", ".scr", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta", ".msi", ".dll",
    ".lnk", ".jar", ".apk", ".appimage", ".run", ".bin", ".sh", ".desktop", ".py", ".elf",
)
#: How often to look after programs that are suspended.
_GUARD_SEC = 0.1
#: Break between two rounds through the folders, where the kernel sends no news: usually,
#: and for a while after documents have been destroyed.  Then they may take that much of a core.
_ROUND_SEC = 0.5
_ROUND_ALARM_SEC = 0.15
_SHARE_ALARM = 0.5
_ALARM_SEC = 3.0
#: With many files a round takes longer than what it finds can wait, so there are breaks.
_SLICE_SEC = 0.1
#: Usually this is enough to go through what there is before protection is said to be on.
_FIRST_ROUND_SEC = 2.0
#: No document lost for so long: this is a good moment to take stock.
_CALM_SEC = 1.0
#: A smaller step back is a clock being adjusted and does no harm.
_CLOCK_PUT_BACK_SEC = 1.0

#: Notifications arrive within a few milliseconds; this leaves room for a busy machine.
_NOTIFY_DELAY = 0.05
#: With tens of thousands of them at once they can be far behind.  But as soon as there have
#: been none for so long, nothing is under way any more.
_SILENCE_SEC = 1.0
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
    copy: bool = False               # called after a document, or one that has a file so called
    missing: bool = False            # a document that is gone; what is left may be in line
    secret: bool = False             # nobody has told us, see Patrol,
    silent: bool = False             # although whoever does was not late, nor has he since
    quiet: bool = False              # it was closed; nobody has said that it was changed
    vague: bool = False              # it was changed, or perhaps only its rights were
    asked: _Stamp | None = None      # what it was like when we asked who had changed it
    author: ProcessInfo | None = None                  # and the answer, if it was clear
    seen: bool = False               # was that one seen with it?
    since: float = 0.0               # if it is gone: when we last knew that it was there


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


def _state(path: str, stamp: Sequence[int]) -> int:
    """Stands for this file with this size and these dates, in whichever folder it lies."""
    return hash((os.path.basename(path), *stamp[:3]))


def _marks(path: str, stat: os.stat_result, data: bytes | None, on_record: bool) -> list[int]:
    """Stand for this content under such a name, whichever folder it lies in.  The best first.

    Size and date do not.  Anybody can write something else into a file, put its date back and
    rename it, and nobody may have told us about the first two, or not in time.  So it takes
    the *data* themselves: those of a small file have been read in any case.  Or the time that
    nobody can set, if there is one *on record*.  With only the folder renamed, that is the same.
    """
    name = os.path.basename(path)
    if name.count(".") == 1 and name.isprintable() and not looks_runnable(name, b""):
        name = name[name.index(".") :].lower()       # nobody asks for the rest of it
    what = name, stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns
    proofs = [data, stat.st_ctime_ns if on_record else None]
    return [hash((*what, proof)) for proof in proofs if proof is not None]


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

        def dispatch(self, event: Any) -> None:
            # Whatever goes wrong with one of them: whoever brings the others must not give up.
            self._monitor._survive(super().dispatch, event)

        def on_created(self, event: Any) -> None:
            if not event.is_directory:
                self._monitor.submit(event.src_path, BehaviorKind.FILE_CREATE)
            else:
                self._monitor.directory_created(event.src_path)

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
            if getattr(event, "is_synthetic", False):        # its folder was, or one above that
                if not event.is_directory:
                    self._monitor.moved_along(event.src_path, event.dest_path)
            elif not event.is_directory:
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

        def on_events_lost(self, event: Any) -> None:    # older versions do not mention it
            self._monitor.news_lost()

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
        self._ask_the_kernel = self._backend == "watchdog"       # whenever it is switched on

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
        if hasattr(responder, "set_tools") and hasattr(self._tracker, "tools_of"):
            responder.set_tools(self._tracker.tools_of)
        if hasattr(responder, "set_witness") and behavior is not None:
            responder.set_witness(behavior.lost_files, getattr(self._tracker, "info", None))

        self._lock = threading.RLock()
        # One event per run.  A thread that outlived stop() keeps its own, set
        # one, so the next start() cannot bring it back to life.
        self._stop = threading.Event()
        self._stop.set()
        self._rush = threading.Event()               # too much at once to wait for things to settle
        self._urgent = threading.Event()             # a document has been changed
        self._rush_at = max(1, int(config.behavior_mass_ops_threshold))
        self._thread: threading.Thread | None = None
        self._watches: Any = None                    # the kernel's, if it tells us anything
        #: Folders that it has no room for, each with a slash at the end; and those that have
        #: turned out to be such since everything was gone through for the last time.
        self._unwatched: tuple[str, ...] = ()
        self._no_room: set[str] = set()
        self._tried = 0.0                             # to find room for a protected folder
        self._mounts = Mounts()
        self._roots: list[_Root] = []
        self._roots_checked = 0.0
        self._began = 0.0                             # when protection was switched on
        self._looked_at = 0.0                         # at who has written how much
        self._news = (0, 0.0)                         # how many changes there had been, and when
        self._pending: dict[str, _Pending] = {}
        #: Documents, and other files, that did not fit: when was that, and were they *found*?
        #: (``None`` for those that are gone, and until when they were there comes last.)
        self._put_off: tuple[dict[str, tuple[float, bool | None, float]], ...] = ({}, {})
        self._put_off_since = 0.0                     # when the first of these documents changed
        #: Changes of files that were not there any more.  They may turn up under another name.
        self._vanished: dict[str, _Pending] = {}
        #: Held by whoever has taken files from one of these lists and not put them into the
        #: next one yet.  If their folder was renamed in the meantime, nobody would tell him.
        #: (Whoever holds it must not touch the folders that are watched: their news may be
        #: waiting for him.)
        self._in_hand = threading.RLock()
        #: Files in which nothing was found, see _marks(), and by which state of the database:
        #: the latest ones, and those before.
        self._harmless: tuple[dict[int, int], dict[int, int]] = ({}, {})
        self._documents = Documents()
        self._before = Before()                       # those to have a look into, and who does so
        self._reader: threading.Thread | None = None
        self._at_leisure = True
        self._rounds = self._new_rounds()
        self._patrol: Patrol | None = None            # next to the notifications
        #: Files that have been looked at, each in one state: since everything has been
        #: compared for the last time, and since the time before that.
        self._told: tuple[set[int], set[int]] = (set(), set())
        self._heard = 0.0                             # when the kernel had anything to say
        self._lag = 0.0                               # and how old that was by then
        self._copied: dict[str, None] = {}            # documents, see _is_about_a_copy()
        self._arrived: dict[str, str] = {}            # new files by their names, see _is_now()
        self._lately: deque[str] = deque(maxlen=_A_WHILE_AGO)    # new files, see _bring_along()
        self._spare = 0                               # new files of noise nobody is missed for
        self._absent = 0                              # documents that wait for one, all in all
        self._latest = ("", 0.0)                      # the last file it has told us about
        self._quiet = 0.0                             # the last time nothing was waiting
        self._reports = 0                             # and how many changes that makes
        self._touched: dict[str, int] = {}            # documents to have a look at, see _take_in()
        self._unfinished = Unfinished()
        self._clock = (time.time(), time.monotonic())
        self._alarm_until = 0.0
        self._file_state: dict[str, tuple[int, float | None]] = {}
        self._last_handled: dict[str, tuple[float, _Stamp, bool | None]] = {}
        self._noticed: set[str] = set()               # those that nobody had told us about by then
        self._waits: dict[str, float] = {}            # path -> next forced look
        self._rules: tuple[str, ...] | None = None    # what the user has excluded,
        self._rules_until = 0.0                       # until it is worth asking again,
        self._names_left_out: set[str] = set()        # sorted into names
        self._places_left_out: set[str] = set()       # and places,
        self._above_places: set[str] = set()          # and the folders these are in,
        self._our_names: set[str] = set()             # what our own folder may be called,
        self._folders_left_out: dict[str, str] = {}   # and what follows for each folder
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
        return bool(self._roots) and (self._watches is not None or self._backend == "polling")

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
                "uncovered": list(self._rounds.uncovered),
                "unwatched": [os.path.dirname(folder) for folder in self._unwatched],
                "attribution": self._tracker.backend,
                "pending": len(self._pending),
                "unchecked": self._checks.waiting + self._checks.given_up,
                "catching_up": sum(map(len, self._put_off)),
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
            elif not os.access(path, os.R_OK | os.X_OK):
                self._log(
                    f"Nie mam prawa zaglądać do katalogu {path}, więc nie mogę go pilnować.",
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
            self._put_off, self._vanished = ({}, {}), {}
            self._documents, self._before = Documents(), Before()
            self._copied, self._arrived = {}, {}
            self._reader, self._at_leisure = None, background
            self._spare = self._absent = 0
            self._lately.clear()
            self._mounts.changes()                   # these are there already
            self._rounds, self._touched = self._new_rounds(), {}
            self._patrol, self._told, self._heard, self._lag = None, (set(), set()), 0.0, 0.0
            self._unwatched, self._no_room, self._tried = (), set(), time.monotonic()
            self._rules, self._rules_until = None, 0.0
            self._unfinished = Unfinished()
            self._stop = stop
        self._roots_checked = time.time()
        self._began = time.time() - _CLOCK_LAG
        self._tracker.watch(root.path for root in roots)
        self._tracker.look()

        if self._ask_the_kernel:
            self._backend = "watchdog" if self._start_watching() else "polling"
        # What is there already is no news, but it has to be known: only so a lost document
        # can be told from a new file.
        rounds = self._rounds if self._backend == "polling" else self._new_rounds(beside=True)
        for root in roots:
            rounds.add(root.path, THERE_BEFORE if root.identity else FOUND)
        if self._backend == "polling":
            self._poll_filesystem(_FIRST_ROUND_SEC if background else math.inf)
        else:
            # The folders come first.  Making a list of the files takes a second if there are
            # 100,000, and far longer if the disk is slow, but nothing has to wait for it: what
            # is changed meanwhile is judged by the kind of change, see Documents.
            self._patrol = Patrol(
                rounds, self._take_in_patrol, self._survive, first=self._watch_all()
            )
            if background:
                self._patrol.start(_FIRST_ROUND_SEC)
            else:
                self._patrol.step(math.inf)

        if background:
            self._tracker.start()
            self._scan_apart(True)
            self._checks.start()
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

    def _look_into_those_from_before(self) -> None:
        """Are there documents among them that held nothing to begin with?

        That may take a while, so somebody else has to do it.  Whatever turns up meanwhile,
        on a drive that has just been plugged in, has to wait until he is back.
        """
        if not self._before or self._reader is not None and self._reader.is_alive():
            return
        before, self._before = self._before, Before()
        if self._at_leisure:
            self._reader = threading.Thread(
                target=self._survive, args=(before.go_through, self._was_fine, self._stop),
                name="aegis-documents", daemon=True,
            )
            self._reader.start()
        else:
            before.go_through(self._was_fine, self._stop, gently=False)

    def _was_fine(self, path: str) -> bool:
        """Did this document hold anything when we came?  If not, that cannot be lost."""
        follow = bool(self._config.follow_symlinks)
        try:
            stat = os.stat(path, follow_symlinks=follow)
            if not S_ISREG(stat.st_mode) or not stat.st_size:
                return True
            if is_elsewhere(stat) or self._mounts.is_far(stat.st_dev):
                return True                  # it would have to be fetched first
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

    def _start_watching(self) -> bool:
        """Have the kernel say what happens in the protected folders.  Can it, in any of them?"""
        try:
            self._watches = Watches(_WatchdogHandler(self))
        except Exception as exc:  # noqa: BLE001 - inotify limits, permissions, ...
            self._log(
                f"Backend watchdog niedostępny ({exc}); przechodzę na odpytywanie.",
                level="warning",
            )
            return False
        armed = [self._arm(root) for root in self._roots if root.identity is not None]
        if any(armed) or not armed:
            return True
        self._watches.stop(1.0)
        self._watches, self._unwatched = None, ()
        return False

    def _arm(self, root: _Root) -> bool:
        """Have the kernel watch a protected folder.  If it does not, we look ourselves."""
        try:
            self._watches.add(root.path)
            return True
        except (FileNotFoundError, NotADirectoryError):
            root.identity = None                     # that will be noticed in a moment
        except Exception as exc:  # noqa: BLE001 - every system has reasons of its own
            self._look_ourselves([root.path])
            limit = _LIMITS.get(getattr(exc, "errno", None) or 0)
            if not isinstance(exc, PermissionError):         # that has been said already
                self._mention(
                    _NO_ROOM_PL.format(limit=limit) if limit else
                    f"System nie zawiadamia o zmianach w {root.path} ({exc}), więc przeglądam "
                    "ten folder co chwilę."
                )
        return False

    def _watch_all(self) -> Iterator[None]:
        """Have the kernel watch the folders in the protected ones, beginning at the top.

        The patrol does that as well, wherever it comes by.  But it asks about every file on
        the way, and until then nobody would hear of what happens in the folders at the end.
        """
        watches = self._watches
        todo = deque(root.path for root in self._roots if root.identity is not None)
        last: deque[str] = deque()                   # a network drive may take its time
        far = {path for place in self._mounts.far_places() for path in self._known_as(place)}
        while (todo or last) and watches.one_by_one:
            folder = (todo or last).popleft()
            try:
                _files, folders = self._read_and_watch(folder)
            except (OSError, ValueError):
                continue                             # gone, or not for us to read
            if not self._is_polled(folder):
                for name in folders:
                    path = os.path.join(folder, name)
                    if not os.path.islink(path):
                        (last if path in far else todo).append(path)
            yield

    def _watch_this(self, folder: str) -> None:
        """Have the kernel say what happens in there from now on, as far as it can."""
        watches = self._watches
        if watches is not None and not watches.cover(folder):
            self._no_room.add(folder)
            if not self._is_polled(folder):
                self._look_ourselves([folder])
                self._mention(_NO_ROOM_PL.format(limit=_LIMITS[errno.ENOSPC]))

    def _look_ourselves(self, folders: Iterable[str], *, only: bool = False) -> None:
        """Nobody says what happens in these, so we go through them over and over - together
        with those that we go through already, unless these are the *only* ones."""
        folders = self._topmost(os.path.join(folder, "") for folder in folders)
        with self._lock:
            self._unwatched = folders if only else self._topmost([*self._unwatched, *folders])

    def _topmost(self, folders: Iterable[str]) -> tuple[str, ...]:
        """Those that the others are in.  If that is still a lot, the protected ones it is."""
        topmost: list[str] = []
        for folder in sorted(folders):
            if not topmost or not folder.startswith(topmost[-1]):
                topmost.append(folder)
        protected = {os.path.join(root.path, "") for root in self._roots}
        if len(topmost) > _MOST_UNWATCHED and not protected.issuperset(topmost):
            return self._topmost(
                root for root in protected if any(folder.startswith(root) for folder in topmost)
            )
        return tuple(topmost)

    def _is_polled(self, folder: str) -> bool:
        """Is this one of the folders that we go through over and over next to the news?"""
        return os.path.join(folder, "").startswith(self._unwatched)

    def stop(self, timeout: float = 5.0) -> None:
        """Stop watching and release the backend."""
        self._stop.set()
        self._rush.set()                             # wake the loop so it can end
        if self._patrol is not None:
            self._patrol.stop(timeout)
        if self._watches is not None:
            try:
                self._watches.stop(timeout)
            except Exception:  # noqa: BLE001 - never let shutdown raise
                pass
        self._tracker.stop()
        thread, self._thread = self._thread, None
        if thread and thread is not threading.current_thread():
            thread.join(timeout=timeout)
        rounds, self._patrol = self._new_rounds(), None      # the old ones remember a lot
        rounds.uncovered, self._rounds = self._rounds.uncovered, rounds
        self._watches, self._unwatched, self._no_room = None, (), set()
        left = self._checks.stop() + self._unseen()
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
            self._survive(self.drain_once, False, stop)
            pause = self._pause()
            if not self._survive(self._keep_guard, stop, time.monotonic() + pause):
                stop.wait(pause)

    def _unseen(self) -> int:
        """How many files is nobody going to look at, now that this is over?"""
        with self._lock:
            waiting = [item.kind is not BehaviorKind.FILE_DELETE for item in self._pending.values()]
            put_off = [it[1] is not None for files in self._put_off for it in files.values()]
        return sum(waiting) + sum(put_off)

    def _pause(self) -> float:
        """How long to wait for something to happen before looking around again."""
        if self._backend != "polling" and not self._unwatched:
            return max(0.1, float(self._config.realtime_debounce_ms) / 1000.0)
        self._set_the_pace()
        return self._rounds.pause

    def _set_the_pace(self) -> None:
        """Of the rounds, and how much of the time may go to them."""
        rounds = self._rounds
        if self._on_trial or time.monotonic() < self._alarm_until:
            # Each round comes too late for some documents, and somebody innocent may have to
            # stand still until it has been everywhere.
            rounds.pace, rounds.share = _ROUND_ALARM_SEC, _SHARE_ALARM
        else:
            rounds.pace = max(float(self._config.realtime_debounce_ms) / 1000.0, _ROUND_SEC)
            rounds.share = SHARE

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
            self._put_off_since -= back
            self._last_handled.clear()
            self._handled_actors.clear()
            self._own_actions.clear()
            self._roots_checked = self._looked_at = 0.0
            self._rounds.clock_put_back(back)
            if self._patrol is not None:
                self._patrol.clock_put_back(back)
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
        self._notice_drives()
        watches = self._watches
        try_again = watches is not None and time.monotonic() - self._tried > _TRY_AGAIN_SEC
        if try_again:
            self._tried = time.monotonic()
        for root in self._roots:
            now = _identity(root.path)
            if now == root.identity and not (watches is not None and watches.is_over(root.path)):
                if (
                    try_again and now is not None and root.path not in watches
                    and self._arm(root)
                ):
                    self._patrol.look_now()          # those in it are next
                continue
            if watches is not None:
                watches.remove(root.path)
            root.identity = now
            self._folders_left_out = {}
            self._documents.folder_deleted(root.path)
            if now is not None and watches is not None:
                self._arm(root)                      # and only then see what is in there
            (self._patrol or self._rounds).drop(root.path)
            if root.identity is None:
                self._log(
                    f"Pilnowany katalog zniknął: {root.path}. Wznowię ochronę, gdy wróci.",
                    level="error",
                )
                continue
            if self._patrol is not None and self._thread is None:
                self._patrol.step(math.inf)
            self._tracker.watch(item.path for item in self._roots)
            self._log(f"Katalog jest na miejscu, więc go pilnuję: {root.path}", level="success")

    def _notice_drives(self) -> list[str]:
        """In which folders of ours is something else than there was, because a drive has been
        mounted there, or is not any more?  What was on it has not been deleted."""
        came, gone = self._mounts.changes()
        places: list[str] = []
        for mount in (*gone, *came):
            for folder in self._known_as(mount.place):
                places.append(os.path.join(folder, ""))
                self._documents.folder_deleted(folder)
                if self._watches is not None:
                    self._watches.replaced(folder)
                # To look at what used to be a network drive could be enough to get it back.
                (self._patrol or self._rounds).drop(folder, look=mount in came or not mount.far)
                if mount not in came:
                    self._log(f"Dysk {folder} został odłączony.")
                elif mount.far:
                    self._log(
                        f"W pilnowanym folderze pojawił się dysk: {folder}. Pilnuję w nim "
                        "zmian, ale nie sprawdzam plików, które już na nim są: wygląda na dysk "
                        "sieciowy i trzeba by je wszystkie pobrać."
                    )
                else:
                    self._log(
                        f"W pilnowanym folderze pojawił się dysk: {folder}. Pilnuję go i "
                        "sprawdzam, co na nim jest."
                    )
        return places

    def _known_as(self, place: str) -> set[str]:
        """What it is called for somebody who gets there through a protected folder."""
        names = set()
        for root in self._roots:
            real = os.path.join(os.path.realpath(root.path), "")
            if root.identity is not None and place.startswith(real):
                names.add(os.path.join(root.path, place[len(real) :]))
        self._know_the_rules()
        return {name for name in names if not self._folder_left_out(name)}

    def directory_created(self, path: str) -> None:
        """Called by the backend, also when it was moved here from where nobody is watching."""
        self._make_sure_of(os.path.abspath(path))

    def _make_sure_of(self, folder: str) -> None:
        """Not every new folder is watched right away, and some of them cannot be.

        If the one above is not watched either, it is that one where we have to go, or have
        been sent to already.
        """
        patrol, watches = self._patrol, self._watches
        if patrol is None or watches is None or watches.covers(folder):
            return
        self._know_the_rules()
        if watches.covers(os.path.dirname(folder)) and not self._folder_left_out(folder):
            patrol.visit(folder)

    def directory_moved(self, old_path: str, path: str) -> None:
        """Called by the backend, before it reports every single file in there."""
        old_path, path = os.path.abspath(old_path), os.path.abspath(path)
        self._documents.folder_moved(old_path, path)
        self._follow(old_path, path)
        # And what if there is something in it that nobody has told us about?
        if self._patrol is not None and not self._folder_left_out(path):
            self._patrol.visit(path)

    def _follow(self, old_path: str, path: str) -> None:
        """A folder has been renamed.

        The files in there are the same as before, so there is nothing to say about them:
        except for those that are still waiting, and those that somebody has written to not
        long ago.  Of these more is known than that they are there, and it goes by their path.
        """
        inside = os.path.join(old_path, "")
        with self._in_hand:
            self._checks.folder_moved(old_path, path)
            with self._lock:
                for files in self._put_off:
                    for old in [old for old in files if old.startswith(inside)]:
                        files[os.path.join(path, old[len(inside) :])] = files.pop(old)
                concerned = dict.fromkeys(
                    old for files in (self._vanished, self._pending, self._file_state)
                    for old in files if old.startswith(inside)
                )
                for item in self._pending.values():
                    if item.kind is BehaviorKind.FILE_DELETE:
                        concerned.pop(item.path, None)   # that was before
            for old in concerned:
                self.submit(
                    os.path.join(path, old[len(inside) :]), BehaviorKind.FILE_RENAME,
                    old_path=old, found=True,
                )

    def moved_along(self, old_path: str, path: str) -> None:
        """Called by the backend for every file in a folder that was moved.  Those that nobody
        has cared about where they were are news."""
        try:
            known = not self._left_out(os.path.abspath(old_path))
        except Exception:  # noqa: BLE001 - see _should_skip()
            known = False
        if not known:
            self.submit(path, BehaviorKind.FILE_RENAME, old_path=old_path)

    def directory_deleted(self, path: str) -> None:
        """Called by the backend, also when it was moved to where nobody is watching."""
        path = os.path.abspath(path)
        self._documents.folder_deleted(path)
        with self._lock:
            for root in self._roots:
                if root.path == path:
                    root.identity = None
                    self._roots_checked = 0.0     # look again right away

    def news_lost(self) -> None:
        """Called by the backend: too much was going on for the kernel to report all of it."""
        if self._patrol is not None:
            self._patrol.look_now()

    # ------------------------------------------------------------------
    # Event intake
    # ------------------------------------------------------------------
    def submit(
        self, path: str, kind: BehaviorKind, *, old_path: str | None = None, copy: bool = False,
        changed: float | None = None, quiet: bool = False, vague: bool = False,
        found: bool = False, secret: bool = False, since: float = 0.0,
    ) -> bool:
        """Queue one filesystem change.  Thread-safe; called by both backends.

        A *copy* is known to be all that is left of a document, whatever it is called.
        *changed* says when it happened, if that was not just now.  A *quiet* or a *vague*
        one may turn out to be none.  A file that was *found* need not have been changed
        lately: it is on a drive that has just been plugged in, say.  A *secret* change is
        one that the kernel has not reported.  A file that is gone was still there *since*
        then, if that is not just before.
        """
        if not path:
            return False
        path = os.path.abspath(path)
        old_path = os.path.abspath(old_path) if old_path else None
        if kind is BehaviorKind.FILE_CREATE:
            self._note_arrival(path)
        elif kind is BehaviorKind.FILE_DELETE and not secret and (there := self._is_now(path)):
            path, old_path, kind = there, path, BehaviorKind.FILE_RENAME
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
        silent = secret and self._patrol is not None and not self._patrol.news_are_late
        if changed is None and not (found or secret):
            self._heard = now
            self._reports += 1
            if kind is not BehaviorKind.FILE_DELETE:
                self._latest = path, now
        if kind is BehaviorKind.FILE_DELETE and not document and self._documents.is_missed(path):
            return False          # we had noticed that before we were told, and once is enough
        if changed is not None and changed < now:
            now = changed         # otherwise it is a date that somebody has set
        wrote = kind in (BehaviorKind.FILE_CREATE, BehaviorKind.FILE_MODIFY)
        with self._lock:
            self._counters["events"] += 1
            copy = self._is_about_a_copy(path, kind) or copy
            earlier, missing = None, False
            if kind is BehaviorKind.FILE_DELETE:
                missing = document and not copy and self._bring_along(path)
            elif not document:
                self._lately.append(path)
            if kind is BehaviorKind.FILE_RENAME and old_path:
                # What was waiting under the old name now lives under the new one.
                put_off = self._take_up(old_path)
                earlier = (
                    self._pending.pop(old_path, None) or self._vanished.pop(old_path, None)
                    or put_off
                )
            if earlier is not None:
                wrote = wrote or earlier.wrote
                document = document or earlier.document
                copy = copy or earlier.copy
                old_path = earlier.old_path or old_path

            self._vanished.pop(path, None)
            item = self._pending.get(path)
            if item is not None:
                self._counters["coalesced"] += 1
                if kind is BehaviorKind.FILE_DELETE and item.kind is BehaviorKind.FILE_CREATE:
                    del self._pending[path]          # came and went: nothing is left
                    return True
                item.last_ts, item.since = now, since
                item.hits += 1
                item.quiet, item.vague = item.quiet and quiet, item.vague and vague
                if copy and not item.copy:
                    self._urgent.set()
                item.document, item.copy = item.document or document, item.copy or copy
                item.missing = missing
                item.secret, item.silent = item.secret or secret, item.silent and secret
                item.wrote = item.wrote or wrote
                item.kind = self._merge_kind(item.kind, kind)
                if old_path and not item.old_path:
                    item.old_path = old_path
                return True
            if self._take_up(path):
                quiet = vague = False                # nobody has looked at it so far
                if kind is BehaviorKind.FILE_DELETE and not document:
                    return True                      # came and went, too
            if self._is_full(document or copy):
                self._counters["dropped"] += 1
                if kind is BehaviorKind.FILE_DELETE:
                    if not document:
                        return False
                    found = None                     # it will not be, and that is the news
                when = earlier.first_ts if earlier else now
                return self._put_it_off(path, document or copy, found, when, since)
            self._pending[path] = _Pending(
                path=path,
                kind=kind,
                first_ts=earlier.first_ts if earlier else now,
                last_ts=now,
                old_path=old_path,
                hits=1 + (earlier.hits if earlier else 0),
                wrote=wrote,
                document=document,
                copy=copy,
                missing=missing,
                secret=secret,
                silent=silent,
                quiet=quiet,
                vague=vague,
                since=since,
            )
            if document or copy:
                self._urgent.set()
            if len(self._pending) >= self._rush_at:
                self._rush.set()
            return True

    def _note_arrival(self, path: str) -> None:
        name = os.path.basename(path)
        with self._lock:
            self._arrived.pop(name, None)                # the latest one is at the end
            self._arrived[name] = path
            if len(self._arrived) > _MOST_ARRIVED:
                del self._arrived[next(iter(self._arrived))]

    def _is_now(self, gone: str) -> str:
        """The kernel says that this file is gone.  Where is it, if it was only moved?

        Between two protected folders, or into one that is so new that nobody watched it yet,
        nobody puts two and two together.  What we hear of then is a new file, and half a second
        later that the old one is gone.
        """
        there, patrol = self._arrived.get(os.path.basename(gone), gone), self._patrol
        if there == gone or patrol is None:
            return ""
        before = patrol.last_seen(gone)
        try:
            now = stamp_of(os.stat(there))
        except (OSError, ValueError):
            return ""
        # A list on Windows has no numbers.  But there it says when the file was made.
        number = 4 if before is not None and before[4] else 2
        same = before is not None and (*before[:2], before[number]) == (*now[:2], now[number])
        return there if same else ""

    def _is_about_a_copy(self, path: str, kind: BehaviorKind) -> bool:
        """Is there a new ``umowa.txt.locked`` next to a document, or was this one copied so?

        Whoever encrypts copies and deletes the originals will not wait, either.  With such a
        name it does not matter which of the two is noticed first.
        """
        if kind is BehaviorKind.FILE_DELETE:
            return self._copied.pop(path, False) is None
        original = self._original_of(path)
        if not original:
            return False
        self._copied[original] = None
        if len(self._copied) > _MOST_COPIED:
            del self._copied[next(iter(self._copied))]
        if (item := self._pending.get(original)) is not None:
            item.copy, item.missing = True, False    # that may be about its end
        return True

    def _bring_along(self, gone: str) -> bool:
        """A document is gone.  Does that have to wait for new files that are in line before it?

        One of them may be what is left of it, whatever it is called, and that is only found
        out from both together - see :meth:`_take_batch`.  So the likely ones are next.
        """
        others = self._put_off[1]
        if not others and len(self._pending) < _BATCH:
            return False                             # it is their turn now, in this order
        folder = os.path.dirname(gone)
        for age, path in enumerate(reversed(self._lately)):
            if age >= _RIGHT_BEFORE and os.path.dirname(path) != folder:
                continue
            if (item := self._pending.get(path)) is not None:
                item.copy = True
            elif path in others and not self._is_full(True):
                when, _found, _since = others.pop(path)
                self._counters["recovered"] += 1
                self._pending[path] = _Pending(
                    path, BehaviorKind.FILE_CREATE, when, when, wrote=True, copy=True
                )
        return True

    def _original_of(self, path: str) -> str:
        """The document that this file is called after, whether it is still there or not."""
        original, ending = os.path.splitext(path)
        return original if ending and self._documents.had(original) else ""

    def _put_it_off(
        self, path: str, document: bool, found: bool | None, now: float, since: float
    ) -> bool:
        """A bounded queue beats one that eats the machine during a big unzip.  The path alone
        does not take much, and its turn will come."""
        documents, others = self._put_off
        if document:
            self._put_off_since = min(now, self._put_off_since) if documents else now
            documents[path] = now, found, since
        elif len(others) < _MOST_PUT_OFF:
            if not others:
                self._spare = 0
            others[path] = now, found, since
        else:
            self._checks.given_up += 1
        return False

    def _take_up(self, path: str) -> _Pending | None:
        """Has it been put off?  Not any more.  When that was is all we know, and that somebody
        had written to it, or may have."""
        documents, others = self._put_off
        document, other = documents.pop(path, None), others.pop(path, None)
        if document is None and other is None:
            return None
        when = (document or other)[0]
        return _Pending(path, BehaviorKind.FILE_CREATE, when, when, wrote=True)

    def _is_full(self, document: bool) -> bool:
        """No more room for this change?  Those of documents have some of their own, or an
        attack would be lost among the files of a big archive being unpacked."""
        waiting = len(self._pending) - self._absent
        return waiting >= self._max_pending * (1 + _MORE_DOCUMENTS * document)

    def _note_change(self, path: str, kind: BehaviorKind, old_path: str | None) -> bool:
        """Keep the register of documents up to date.  Was there one before this change?

        Done as soon as the news comes in, and also if there is no room for it in the
        queue: later on nobody could say any more what there was before.
        """
        if kind is BehaviorKind.FILE_DELETE:
            return self._documents.deleted(path)
        if kind is BehaviorKind.FILE_RENAME and old_path and not self._left_out(old_path):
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
            why = self._left_out(path)
        except Exception:  # noqa: BLE001 - a weird path is not a reason to crash
            return True
        if why:
            self._count(why)
        return bool(why)

    def _left_out(self, path: str) -> str:
        """Which counter it is one for, if it is none of our business.  "" if it is.

        This is asked about every single change, thousands of times a second while something
        is being unpacked, and the news about the documents is behind all that.  So nothing
        in here may take long, and least of all wait for the disk: whoever does so has to
        queue for the interpreter again afterwards.  A file that leads from here to our own
        data is caught later on, when it is looked at.
        """
        self._know_the_rules()
        folder, name = os.path.split(path)
        why = self._folders_left_out.get(folder)
        if why is None:
            why = self._folder_left_out(folder)
        if not why and (
            name in self._names_left_out or path.replace("\\", "/") in self._places_left_out
        ):
            return "skipped_excluded"
        return why

    def _know_the_rules(self) -> None:
        now = time.monotonic()
        if now < self._rules_until:
            return
        config = self._config
        config.refresh()
        rules = (str(config.data_dir), *config.excluded_names, "", *config.excluded_paths)
        if rules != self._rules:
            names, places = config.exclusions()
            self._names_left_out, self._places_left_out = names, set(places)
            self._above_places = {os.path.dirname(place) for place in places}
            self._our_names = {
                os.path.normcase(os.path.basename(place))
                for place in (config.data_dir, *config.internal_paths())
            }
            self._rules, self._folders_left_out = rules, {}
        self._rules_until = now + _RULES_SEC

    def _folder_left_out(self, folder: str) -> str:
        """The same for a folder.  Where the one above is fine, so is this one, unless it is
        one of ours, is excluded by itself or leads somewhere else."""
        known = self._folders_left_out               # another thread may put away this one
        above, name = os.path.split(folder)
        if known.get(above) == "" and not (
            name in self._names_left_out
            or folder.replace("\\", "/") in self._places_left_out
            or os.path.normcase(name) in self._our_names
            or os.path.islink(folder)
        ):
            why = ""
        elif self._config.is_internal(folder):
            why = "skipped_internal"
        else:
            # (The slash is for one that is protected itself, whatever it may be called.)
            why = "skipped_excluded" if self._is_excluded(os.path.join(folder, "")) else ""
        if len(known) > _MAX_FOLDERS:
            self._folders_left_out = known = {}
        known[folder] = why
        return why

    def _is_excluded(self, path: str) -> bool:
        # The innermost protected directory counts if one lies within another.
        above = [
            root.path for root in self._roots if path.startswith(os.path.join(root.path, ""))
        ]
        return self._config.is_excluded(path, below=max(above, key=len, default=""))

    # ------------------------------------------------------------------
    # Draining
    # ------------------------------------------------------------------
    def drain_once(self, force: bool = True, stop: threading.Event | None = None) -> int:
        """Process the pending queue and return how many files were handled.

        With ``force=True`` (the default, and what the tests use) every pending
        entry is processed immediately.  The background thread calls it with
        ``force=False``, which only processes entries that have settled or
        waited long enough.  In ``polling`` mode a fresh filesystem snapshot is
        taken first, so a test can drive the whole pipeline synchronously
        without a single ``sleep``.  Once *stop* is set, what is left stays there.
        """
        now = time.time()
        if force or now - self._roots_checked >= _ROOT_CHECK_SEC:
            self._roots_checked = now
            self._check_roots()
        if not (self._pending or self._put_off[0] or self._put_off[1]):
            self._quiet = time.monotonic()
        self._look_around(math.inf if force or self._thread is None else _SLICE_SEC)

        debounce = max(0.0, float(self._config.realtime_debounce_ms) / 1000.0)
        if self._on_trial:
            debounce = min(debounce, _GUARD_SEC)     # programs are standing still for this
        for item in self._unfinished.due(self._pending):
            self._look_again(item)
        handled, begun, done = 0, time.time(), set()
        started = time.monotonic()
        while stop is None or not stop.is_set():
            with self._in_hand:
                batch = self._take_batch(begun, debounce, force, done)
                findings = self._handle(batch, debounce, time.time(), force) if batch else []
                on_the_side = self._checks.running
                checks = [
                    (one.archive, Check(
                        one.item.path, one.size, one.data, one.stamp[:3],
                        program=one.extra.get("is_program", False)
                        or one.item.path.lower().endswith(_RUNS),
                    ))
                    for one in findings
                    if one.kind is not BehaviorKind.FILE_DELETE and not self._is_checked(one)
                ]
                if on_the_side:
                    for slow, check in checks:
                        self._checks.put(check, slow=slow)
            if not batch:
                break
            done.update(item.path for item in batch)
            # With hundreds of files waiting, whoever keeps changing them should
            # not have to wait as well - nor until these have been scanned.
            self._check_process_threats()
            if not on_the_side and (stop is None or not stop.is_set()):
                for _slow, check in checks:
                    self._check(check)
            handled += len(findings)
            if not force:
                self._let_the_news_in(time.monotonic() - started)
                self._look_around(_SLICE_SEC, ahead=True)
            started = time.monotonic()
        self._count("processed", handled)
        self._catch_up()
        if self._checks.given_up:
            self._mention(
                "Nowych plików było naraz tak dużo, że nie wszystkie zostaną sprawdzone. "
                "Przeskanuj pilnowane foldery."
            )
        if not done:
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
        latest, patrol = time.time() - _NOTIFY_DELAY, self._patrol
        if self._backend == "polling":
            latest = self._rounds.known_until
        else:                                            # not everything is reported
            if self._unwatched:
                latest = min(latest, self._rounds.known_until)
            if patrol is not None and patrol.in_a_hurry:
                latest = min(latest, patrol.known_until)
        with self._lock:
            if self._put_off[0]:
                latest = min(latest, self._put_off_since)
            return min([
                latest, *(item.last_ts for item in self._pending.values() if not item.missing)
            ])

    def _handle(
        self, batch: Sequence[_Pending], debounce: float, now: float, force: bool
    ) -> list[_Finding]:
        """Examine a batch of changed files and find out who changed them."""
        # The counters have to include what these very changes wrote.  Most of those that have
        # been waiting were there already the last time.
        if max((item.last_ts for item in batch), default=0.0) + _CLOCK_LAG >= self._looked_at:
            self._looked_at = time.time()
            self._tracker.look()
        findings: list[_Finding] = []
        for item in batch:
            item.quiet = item.quiet or self._is_old_news(item)
            try:
                finding = self._examine(item, debounce, force)
            except Exception as exc:  # noqa: BLE001 - one bad file is not fatal
                self._failed(item, exc)
                continue
            if finding is not None:
                findings.append(finding)
            elif item.kind is not BehaviorKind.FILE_DELETE:
                self._perhaps_vanished(item.path, item)
        self._remember_looking_at(findings)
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
            silent = any(finding.item.silent for finding in concluded)
            for path, when, by, seen in self._behavior.losses():
                self._harm_done(path, when, by, seen, silent)
        return concluded

    def _is_old_news(self, item: _Pending) -> bool:
        """Is the kernel telling us of what we have noticed ahead of it?

        If nothing has been done to the file since, it must not count twice.  Else whoever saves
        a dozen files looks like somebody who has written two dozen, and an encrypted copy like
        one that was made long after the document was deleted.
        """
        if item.secret or item.path not in self._noticed or (
            item.old_path in self._last_handled and not os.path.lexists(item.old_path)
        ):
            return False                     # nobody knows yet that these two are the same
        try:
            stat = os.stat(item.path, follow_symlinks=bool(self._config.follow_symlinks))
        except (OSError, ValueError):
            return False
        return self._mounts.keeps_track(stat.st_dev)     # so it would show

    def _perhaps_vanished(self, path: str, item: _Pending | None = None) -> None:
        """If a file is not there any more, it has been renamed, as a rule, and that is about to
        be reported.  But if it was its folder, nobody will mention the file."""
        if os.path.lexists(path):
            return
        now = time.time()
        with self._lock:
            self._vanished[path] = item or _Pending(path, BehaviorKind.FILE_CREATE, now, now)
            if len(self._vanished) > _MAX_FILE_STATE:
                del self._vanished[next(iter(self._vanished))]

    def _is_checked(self, finding: _Finding) -> bool:
        """Has this very content been checked already, and only its path is new?"""
        item = finding.item
        if item.old_path and item.old_path in self._checks:
            return False                     # not yet, and there it will not be found any more
        try:
            stat = os.stat(item.path, follow_symlinks=bool(self._config.follow_symlinks))
        except (OSError, ValueError):
            return False
        on_record = self._mounts.keeps_track(stat.st_dev)
        marks = _marks(item.path, stat, finding.data, on_record)
        for harmless in self._harmless:
            then = next((harmless[mark] for mark in marks if mark in harmless), None)
            if then is not None:
                return then == self._database_state()
        return False

    def _note_harmless(self, check: Check, database: int) -> None:
        """Unless something has been done to it while we were looking."""
        try:
            stat = os.stat(check.path, follow_symlinks=bool(self._config.follow_symlinks))
        except (OSError, ValueError):
            return
        if _stamp(stat)[:3] == check.stamp:
            on_record = self._mounts.keeps_track(stat.st_dev)
            for mark in _marks(check.path, stat, check.data, on_record)[:1]:
                self._harmless[0][mark] = database
            if len(self._harmless[0]) > _MOST_HARMLESS:
                self._harmless = {}, self._harmless[0]

    def _database_state(self) -> int:
        """What nobody knew yesterday may be in it today."""
        try:
            return self._scanner.db.revision()
        except Exception:  # noqa: BLE001 - whatever is wrong with it, the scanner will say so
            return -1

    def _remember_looking_at(self, findings: Sequence[_Finding]) -> None:
        """So that nobody takes these files for changed ones, see :meth:`_is_known`."""
        if self._patrol is None:
            return
        looked_at, late = self._told[0], []
        for finding in findings:
            if finding.kind is not BehaviorKind.FILE_DELETE:
                looked_at.add(_state(finding.item.path, finding.stamp))
                if not finding.item.secret:
                    late.append(finding.item.first_ts - finding.touched)
        if late:
            self._lag = max(0.0, *late)
        if len(looked_at) > _MOST_TOLD:
            self._told = set(), looked_at

    def _was_looked_at(self, path: str, stamp: Stamp) -> bool:
        """In this very state, that is."""
        state = _state(path, stamp)
        return any(state in told for told in self._told)

    def _is_known(self, path: str, stamp: Stamp) -> bool | None:
        """Has somebody looked at the file in this very state?  ``None``: he is about to."""
        if self._was_looked_at(path, stamp):
            return True
        with self._lock:
            if path in self._pending or any(path in files for files in self._put_off):
                return None
        # In the middle of a big unzip the news can be a long way behind.  Nobody waits for what
        # they say about documents - unless one is empty: that depends on what is next to it.
        if self._patrol is not None and self._patrol.is_ahead and (
            path in self._documents or self._original_of(path)
        ):
            return None if not stamp[0] else False
        # Of the rest they will tell: they do not stop.
        now = time.time()
        if abs(now - self._heard) < _SILENCE_SEC and any(
            0 <= now - date / 1e9 < 2 * self._lag for date in stamp[1:3]
        ):
            return None
        return False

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

    def _take_batch(
        self, begun: float, debounce: float, force: bool, done: set[str]
    ) -> list[_Pending]:
        """What to look at next, at most :data:`_BATCH` files.  Nothing: that was all.

        Whoever changes one document will go on with the next, so those come first, also if
        the news has only just come in.  A new file can wait - behind the others, but not for
        ever, so some places are kept for them.  Deletions stay among the new files, in the
        order it happened: that a document is gone only means something if a copy full of
        noise was there first.  And if some of those that came before have been put off?  Then
        it waits until noise has turned up, or everything older than that has been looked at.
        From then on it takes turns with further copies, or these would take up all the places.

        What else has come in since we have *begun*, or was looked at then, is for the next
        time.  Otherwise somebody who never stops writing would keep us here.
        """
        now = time.time()
        with self._lock:
            self._urgent.clear()
            # Dozens of files at once: whatever is doing this will not wait for them to
            # settle, so neither do we.  Files still being written report again and are
            # looked at a second time.
            rush = force or len(self._pending) >= self._rush_at
            documents, copies, missing, others = [], [], [], []
            oldest = next(iter(self._put_off[1].values()), (math.inf,))[0]
            for item in self._pending.values():
                if item.path in done or not (rush or self._may_be_ready(item, now, debounce)):
                    continue
                gone = item.kind is BehaviorKind.FILE_DELETE
                if not gone and not item.document:
                    oldest = min(oldest, item.first_ts)
                if gone and item.missing:
                    missing.append(item)
                elif item.document and not gone:
                    documents.append(item)
                elif item.copy:
                    copies.append(item)
                elif item.first_ts <= begun:
                    others.append(item)
            enough = max(self._spare, len(missing) - self._max_pending)
            clear = [item for n, item in enumerate(missing) if n < enough or item.last_ts < oldest]
            documents += [
                item for both in zip_longest(clear, copies) for item in both if item is not None
            ]
            self._absent = len(missing) - len(clear)
            if not others and not any(item.first_ts <= begun for item in documents):
                return []
            batch = documents[: _BATCH - min(len(others), _FOR_THE_REST)]
            batch += others[: _BATCH - len(batch)]
            self._spare = max(0, self._spare - sum(item.missing for item in batch))
            for item in batch:
                del self._pending[item.path]
                if not rush:
                    self._note_the_wait(item, now, debounce)
            return batch

    def _let_the_news_in(self, spent: float) -> None:
        """Stand back for a while if thousands of files are being reported right now.

        Only one thread at a time gets anywhere in one interpreter, and what is happening to
        the documents is somewhere behind all those.  The new files can wait until it has
        come in, though not for ever: they get their share of the time.
        """
        news, now = self._reports, time.monotonic()
        (before, then), self._news = self._news, (news, now)
        if news - before > _FLOOD * (now - then):
            if self._patrol is not None and self._is_late():
                self._patrol.go_ahead()
            self._urgent.wait(min(spent * (_ONE_IN - 1), _LONGEST_BREAK))

    def _is_late(self) -> bool:
        """Had what we hear of only now happened a while ago?"""
        path, when = self._latest
        try:
            return when - _touched(os.stat(path)) > _LATE_SEC
        except (OSError, ValueError):
            return False

    def _may_be_ready(self, item: _Pending, now: float, debounce: float) -> bool:
        """Is nobody writing to it any more, or has that gone on for long enough?"""
        return (
            now - item.last_ts >= debounce
            or now - item.first_ts >= self._waits.get(item.path, _MAX_WAIT_FIRST)
        )

    def _note_the_wait(self, item: _Pending, now: float, debounce: float) -> None:
        """One that never settles is looked at again after twice as long."""
        waited = self._waits.pop(item.path, _MAX_WAIT_FIRST)
        if now - item.last_ts < debounce:
            if len(self._waits) > _MAX_FILE_STATE:
                self._waits.clear()
            self._waits[item.path] = min(waited * 2, _MAX_WAIT_LONGEST)

    def _catch_up(self) -> None:
        """Queue what did not fit before, as far as there is room by now."""
        while True:
            with self._in_hand:
                with self._lock:
                    waiting = self._put_off[0] or self._put_off[1]
                    if not waiting or (
                        (len(self._pending) - self._absent) * 2 > self._max_pending
                    ):
                        return
                    path = next(iter(waiting))
                    when, found, since = waiting.pop(path)
                    if found is None:
                        self._pending[path] = _Pending(
                            path, BehaviorKind.FILE_DELETE, when, when, document=True, missing=True,
                            since=since,
                        )
                if found is not None:
                    self.submit(path, BehaviorKind.FILE_CREATE, changed=when, found=found)
            self._count("recovered")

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
            extra["touched"] = item.since or item.last_ts - _NOTIFY_DELAY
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
                self._harm_done(path, finding.touched, pid, item.seen, item.silent)
        self._remember(path, finding.size, finding.entropy)
        with self._lock:
            self._spare += finding.noise and extra["new"] and not extra["copy"]
            self._last_handled[path] = (now, finding.stamp, finding.sound)
            if item.secret:
                self._noticed.add(path)
            else:
                self._noticed.discard(path)
            if len(self._last_handled) > _MAX_FILE_STATE:
                self._last_handled.clear()
                self._noticed.clear()

    def _harm_done(
        self, path: str, when: float, by: int | None, seen: bool, silent: bool
    ) -> None:
        """A document has been lost: turned into noise, or replaced by a copy."""
        if self._trial is not None:
            self._alarm_until = time.monotonic() + _ALARM_SEC
            if silent and self._patrol is not None and not self._is_polled(path):
                self._patrol.hurry()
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
        database = self._database_state()
        try:
            verdict = self._scanner.scan_file(path, data=check.data)
        except Exception as exc:  # noqa: BLE001 - a scanner bug must not stop realtime
            if not over():                    # or else its database has just been closed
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
            if not verdict.was_checked:
                self._perhaps_vanished(path)
            elif not (verdict.incomplete or verdict.trusted or verdict.let_through):
                self._note_harmless(check, database)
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
            self._was_us(os.path.abspath(path))       # it is still there, or somewhere else
            self._perhaps_vanished(path)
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
        if not self._absent:                 # or it would not be all that has been deleted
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
                    if results or self._trial.explained(now):
                        self._note_results(results)
                        continue             # if there are none, whoever it was has ended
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
        key, program = (info.pid, info.created), file_of(info)
        if key not in self._programs or program not in (None, self._programs[key][0]):
            if len(self._programs) > 256:
                self._programs.clear()
            self._programs[key] = (program, [])
            if program is not None and self._scanner is not None:

                def then(result: Any) -> None:
                    if self._programs.get(key, (None, []))[0] == program:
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
    def _new_rounds(self, *, beside: bool = False) -> Rounds:
        """All there is to notice a change, or something *beside* the news from the kernel."""
        return Rounds(
            self._read_and_watch if beside else self._read_folder, since=time.time(),
            follow=bool(self._config.follow_symlinks), known=self._is_known if beside else None,
            missed=lambda path: not beside or path in self._documents,
            far=self._mounts.is_far, view=self._mounts.is_view, limit=MOST_FILES,
        )

    def _look_around(self, seconds: float, *, ahead: bool = False) -> None:
        """What happens where nobody tells us, we have to see for ourselves.

        *ahead* of all the new files that are waiting to be looked into, which may take half a
        minute: this is about what was there before they came.
        """
        if self._backend == "polling" or self._unwatched or self._rounds.roots:
            self._set_the_pace()
            self._poll_filesystem(seconds)
            if ahead:
                self._poll_filesystem(seconds, ahead=True)

    def _poll_filesystem(self, seconds: float = math.inf, *, ahead: bool = False) -> None:
        """Go through the folders that nobody watches, as far as it is time for that and as it
        can be done in so many *seconds* - or through all of them."""
        rounds = self._rounds

        def look() -> News:
            return rounds.look_ahead(seconds, self._quiet) if ahead else rounds.look(seconds)

        if self._backend == "polling":
            news = look()
            elsewhere = tuple(self._notice_drives())
            news.gone = [path for path in news.gone if not path.startswith(elsewhere)]
            self._take_in(news, rounds)
            self._note_the_end_of_the_list(rounds)
        else:
            wanted = [os.path.dirname(folder) for folder in self._unwatched]
            for folder in set(rounds.roots).difference(wanted):
                rounds.remove(folder)
            for folder in set(wanted).difference(rounds.roots):
                rounds.add(folder)
            news = look()
            for changes in (news.found, news.new, news.changed, news.touched):
                changes[:] = [it for it in changes if not self._was_looked_at(*it)]
            self._take_in_secrets(news, rounds)
        for folder in rounds.uncovered:
            self._mention(
                f"W katalogu {folder} jest za dużo plików, żeby pilnować wszystkich. "
                "Wskaż w ustawieniach tylko te foldery w nim, które są ważne."
            )

    def _note_the_end_of_the_list(self, rounds: Rounds) -> None:
        """Have all documents been found by now?

        Of some that have just been written nobody can tell whether they were there before.
        The news of them do, but those may still be on their way.  And with more files than
        can be kept track of, documents that are missing have to be told by their names.
        """
        settled = not rounds.undecided or rounds.known_until > self._began
        if rounds.known_until and settled and not rounds.uncovered:
            self._documents.all_listed()
        if rounds.known_until:
            self._look_into_those_from_before()

    def _take_in_patrol(self, news: News, rounds: Rounds) -> None:
        """What has been noticed next to the news from the kernel."""
        self._take_in_secrets(news, rounds)
        self._note_the_end_of_the_list(rounds)
        if rounds.known_until > news.since:              # everything has been compared
            self._told = set(), self._told[0]
            no_room, self._no_room = self._no_room, set()
            self._look_ourselves(no_room, only=not rounds.uncovered)

    def _take_in_secrets(self, news: News, rounds: Rounds) -> None:
        """What has turned out to be different without a word from the kernel."""
        self._notice_drives()
        # Of most that has been moved or deleted it has told us, and the register is ahead.
        news.folders = [(old, path) for old, path in news.folders if not os.path.lexists(old)]
        news.gone = [path for path in news.gone if path in self._documents]
        self._take_in(news, rounds, secret=True)

    def _take_in(self, news: News, rounds: Rounds, *, secret: bool = False) -> None:
        """Queue what has turned out to be different."""

        def when(stamp: Stamp) -> float | None:
            # Most have been left alone since long before we came by again, so there is no
            # point in waiting until next time to look at them.  And who has written so much
            # is a question about that moment, not about this one.
            changed = max(stamp[1:3]) / 1e9
            return changed if changed > news.since - _CLOCK_PUT_BACK_SEC else None

        for old, path in news.folders:
            if not (secret and self._documents.has_folder(path)):
                self._documents.folder_moved(old, path)
            self._follow(old, path)
        for path, _stamp_then in news.found:
            self.submit(path, BehaviorKind.FILE_CREATE, found=True, secret=secret)
        copies = set(news.replaced.values())
        for path, stamp in news.new:
            original = os.path.splitext(path)[0]
            before = news.missing.get(original)
            if before is None or not stamp[4] or before[4] != stamp[4]:
                self.submit(
                    path, BehaviorKind.FILE_CREATE, changed=when(stamp), secret=secret,
                    copy=path in copies,
                )
                continue
            # The very same file, only that its name goes on.
            if before[:2] != stamp[:2]:              # and that it has been written to as well
                self.submit(original, BehaviorKind.FILE_MODIFY, changed=when(stamp), secret=secret)
            self.submit(
                path, BehaviorKind.FILE_RENAME, old_path=original, changed=when(stamp),
                secret=secret,
            )
        for folder, files in news.listed:    # except for those that are new
            self._documents.listed(folder, files, (size for size, _when in files.values()))
            self._before.note(folder, ((name, when / 1e9) for name, (_s, when) in files.items()))
        for old, path, stamp in news.moved:
            self.submit(
                path, BehaviorKind.FILE_RENAME, old_path=old, changed=when(stamp), secret=secret
            )
        for path, stamp in news.changed:
            self.submit(path, BehaviorKind.FILE_MODIFY, changed=when(stamp), secret=secret)
        touched = {path: stamp[0] for path, stamp in news.touched if path in self._documents}
        for path in self._ruined_secretly(touched):
            self.submit(path, BehaviorKind.FILE_MODIFY, secret=secret)
        for path in news.gone:
            self.submit(path, BehaviorKind.FILE_DELETE, secret=secret, since=news.since)
        missing = [                          # of all others the kernel will tell in good time
            path for path in news.missing
            if path in self._documents and (path in self._copied or path in news.replaced)
        ]
        for path in rounds.gone_for_good(missing):
            self.submit(path, BehaviorKind.FILE_DELETE, secret=secret, since=news.since)

    def _ruined_secretly(self, touched: dict[str, int]) -> list[str]:
        """Something was done to these documents, but their size and date are what they were.

        That is how it looks if somebody has put the date back so as not to be noticed - or
        only after reading, and ``chmod -R`` does the same to files that had these rights
        already.  It takes a look at the content to tell, though not at all of them in one
        go.  If most are fine, nobody has ruined the others, either: they were like that
        before.
        """
        with self._lock:                     # the patrol and the rounds may both come by here
            touched, self._touched = {**self._touched, **touched}, {}
        sample = list(touched)[:: len(touched) // _BATCH + 1]
        ruined = [
            path for path in sample if self._ruin_of(path, touched.pop(path)) is not None
        ]
        if len(ruined) * 2 <= len(sample):
            return []
        with self._lock:                     # next time some more
            self._touched = {**touched, **self._touched}
        return ruined

    def _ruin_of(self, path: str, size: int) -> dict[str, Any] | None:
        """What has become of this document?  ``None`` if it is still one."""
        item = _Pending(path, BehaviorKind.FILE_MODIFY, 0.0, 0.0, document=True)
        data, _complete = self._read_prefix(path, size)
        extra: dict[str, Any] = {}
        noise, _sound = self._judge(
            item, data, size, _shannon_entropy(data), lambda: False, extra
        )
        return extra if noise else None

    def _read_and_watch(self, folder: str) -> tuple[list[os.DirEntry[str]], list[str]]:
        """Have it watched first.  So what happens meanwhile is seen twice, but not missed."""
        # (As long as we are ahead of the news these are folders that we know, and whoever would
        # watch them has his hands full.  We would have to wait for him.)
        if self._patrol is None or not self._patrol.is_ahead:
            with os.scandir(folder):                 # or else it is not for us to read
                self._watch_this(folder)
        return self._read_folder(folder)

    def _read_folder(self, folder: str) -> tuple[list[os.DirEntry[str]], list[str]]:
        """The files in it, and the folders to go on with - which may be more than one step
        away.  Without those that are left out."""
        self._know_the_rules()
        follow = bool(self._config.follow_symlinks)
        names, known = self._names_left_out, self._folders_left_out
        places = self._places_left_out if folder in self._above_places else ()
        files, folders = [], []
        for entry in os.scandir(folder):
            try:
                # This is done for every file, over and over, so it has to be cheap.
                if entry.is_dir(follow_symlinks=follow):
                    path = entry.path
                    why = known.get(path)
                    if why is None:
                        why = self._folder_left_out(path)
                    if not why:
                        folders.append(entry.name)
                    elif why == "skipped_excluded":
                        folders += [
                            os.path.relpath(place, folder)
                            for place in self._config.mount_points(path)
                        ]
                elif entry.is_file(follow_symlinks=follow) and entry.name not in names and not (
                    places and entry.path.replace("\\", "/") in places
                    or follow and entry.is_symlink() and self._config.is_internal(entry.path)
                ):
                    files.append(entry)
            except (OSError, ValueError):
                continue                     # vanished this very moment: normal
        return files, folders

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
            self._noticed.discard(path)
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
