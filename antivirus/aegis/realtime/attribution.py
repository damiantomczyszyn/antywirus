"""Working out which process is changing the user's files.

File system notifications say *what* changed, never *who* did it, and without a
culprit there is nothing to stop.  Asking the kernel properly takes a driver or
root (fanotify, ETW), so this module draws the conclusion from two things any
process may look at, for processes of the same user:

* **files held open for writing** - direct proof, when we happen to look at the
  right millisecond, but only about that one file;
* **how much each process has written, and when** - whoever changed 40 files must
  have written at least as many bytes as those files hold, at the very moments
  those files were changed.  The counters are cumulative, so nothing is missed
  between two looks.  Linux keeps two of them: bytes sent to a disk, which ignores
  terminals, pipes and sockets, and bytes written anywhere, which also covers file
  systems kept in memory.  And it adds a finished child's writes to its parent.

Whoever gets named is a program, not a process, because nothing is easier than to
spread the work over many processes.  One program are:

* a process and the workers it has started, also when it ends and they go on;
* copies of the same program, related or not, whatever their files are called;
* a script and the tool it uses again and again, ``openssl`` once per file for
  instance.  A script that ran something *once* is another matter: that it is still
  there while the culprit has ended is no reason to blame it;
* one that makes up another program and starts it right away, if that one does the same.
  No two of them need have anything in common, but nobody else has written them.

Numbers never speak against installed software that has no business ruining
files - see :func:`aegis.realtime.programs.could_ruin_files`.

A program can be closed to everybody, even to whoever has started it: a file that can be
run but not read will do.  Then there are no numbers.  But it can be stopped like any
other, and the time it spends on a processor is there for all to see.  So it is a suspect
if it was running whenever a document was destroyed, and only the trial can tell more.

Nor can the numbers tell whoever serves a drive (:mod:`aegis.realtime.drives`) from those who
use it.  It is never named, and only pointed out when nobody else is left.

What gives a culprit away beyond doubt is going *through* files: opening one after
another and closing them again.  A download, a torrent or a database keeps its own
files open and stays put.  So when the numbers fit several processes, they are
observed for a fraction of a second to see which of them is on the move.

If that does not settle it either, nobody is named.  And even a name is only a
well-founded suspicion: a file seen in somebody's hands may have been ruined by
somebody else a moment later.  So before anything irreversible happens, it is put
to the test - see :mod:`aegis.realtime.trial`.

Backends: ``procfs`` (Linux), ``psutil`` (where it offers I/O counters, i.e.
Windows), otherwise ``none`` - every answer is then "unknown" and file events
stay in the unattributed bucket.
"""

from __future__ import annotations

import os
import shutil
import stat
import struct
import threading
import time
from bisect import bisect_left, bisect_right
from collections import deque
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field, replace
from heapq import heappop, heappush

from ..core.helpers import ours
from . import drives

try:  # pragma: no cover - presence depends on the environment
    import psutil
except ImportError:  # pragma: no cover
    psutil = None  # type: ignore[assignment]

__all__ = [
    "Change", "ProcessInfo", "WriterTracker", "boot_id", "describe_process", "is_closed",
    "is_kernel_thread", "wall_clock",
]

#: Pause between looks while files are changing, and while nothing happens.
BUSY_INTERVAL = 0.1
IDLE_INTERVAL = 2.0
#: How long after the last change to keep looking closely.
BUSY_TAIL = 3.0

_HISTORY_SEC = 60.0
_RECENT_TTL = 5.0
_MAX_OPEN = 8192

#: Share of the changed bytes a process must have written to be the author.  Not
#: 1.0, because a file may still have grown after it was measured.
_ENOUGH = 0.8
#: Below this the volume says nothing: everything writes a few bytes now and then.
_MIN_VOLUME = 4096
#: Least a process writes when it changes a file at all.
_MIN_PER_FILE = 512
#: Whoever wrote this many times more than what changed, at the same moments, is
#: mostly busy with something else.
_PLAUSIBLE = 3.0
#: A match this close stands on its own if the next best is off by this much more.
_EXACT = 1.0
_LEAD = 1.0
#: Anybody can match a handful of changes by accident, but not one batch after
#: another.  So matches are averaged over this long, a miss counting this much.
_MATCH_SEC = 3.0
_MISS = 10.0
#: File time stamps are a little behind the clock the looks are timed with.
_SLACK = 0.02

#: Longest close look at the suspects, and the most of them worth looking at.
CLOSE_WATCH = 0.15
_MAX_SUSPECTS = 12
#: A close look takes a whole core, so it is followed by this many times as much
#: rest.  Until then the last answer it gave still holds.
_CLOSE_WATCH_REST = 2

#: This many files by one author at once are a piece of work, not a coincidence.
_SEVERAL = 5

#: Whoever starts the same program this many times, one right after the other, is
#: using it as a tool.
_AGAIN_AND_AGAIN = 3
_RIGHT_AFTER = 1.5
#: A program that has gone on under another number this many times lately cannot be
#: measured: what each of its processes has written is lost with it.
_ALL_THE_TIME = 3
_LATELY_SEC = 2.0
#: Nor can it be found each time: by the time everybody has been asked it is somebody else
#: again.  So it takes this many vain attempts to say that it has ended.
_VAIN_ATTEMPTS = 10
#: One that cannot be measured and has not been running for this many looks is done.
_FALLEN_SILENT = 5
#: Changes too small to say anything are put together with earlier ones this recent.
_TOGETHER_SEC = 10.0
_MOST_TOGETHER = 512
#: Whoever has gone on as another program this many times in a row is still the same.
_SHAPES = 2
#: Of so many programs it is remembered where they have been run from.
_MOST_PROGRAMS = 1024
#: More threads than this are not worth adding up.
_MAX_THREADS = 64
#: Loading a program takes less than a thousandth of a second, unless the computer is busy.
_LOADING_SEC = 0.05


@dataclass(frozen=True, slots=True)
class ProcessInfo:
    """Identity of a process.

    ``created`` tells a recycled pid apart.  On Linux it is counted from the start of
    the system: a clock that is put right must not turn everybody into somebody else.
    See :func:`wall_clock`.
    """

    pid: int
    name: str = ""
    #: Empty if nobody may look into it, and what it says about itself cannot be believed.
    exe: str = ""
    argv: tuple[str, ...] = ()
    cwd: str = ""
    created: float = 0.0
    #: Where it was when it was started, as far as is known: that is what the names in its
    #: command line refer to.  Many a program goes somewhere else afterwards.
    began: str = ""
    #: The script it has open.  Shells read theirs as they go along.
    script: str = ""

    @property
    def cmdline(self) -> str:
        return " ".join(self.argv)


@dataclass(frozen=True, slots=True)
class Change:
    """One changed file, as far as attribution is concerned.

    The times should be as exact as possible: the narrower the window, the fewer
    processes happen to have written the right amount in it.
    """

    path: str
    begin: float                 # earliest moment it may have been written to
    end: float                   # when it was last touched
    written: int = 0             # bytes that must have been written; 0 for a rename


@dataclass(frozen=True, slots=True)
class _Total:
    """Counters of one process since it started."""

    created: float
    parent: int
    anywhere: int                # bytes passed to write()
    to_disk: int = 0             # memory pages made ready for the disk, in bytes
    name: str = ""
    stopped: bool = False        # suspended, by us or by somebody else
    ended: bool = False          # not collected yet by whoever started it
    # Both counters, of what was added since the previous look: written by children
    # that have ended meanwhile.
    inherited: tuple[int, int] = (0, 0)
    # For how long one has been running that nobody may look into, see _has_run().
    ran: tuple[int, int] | None = None
    # Where its command line is kept.  That changes when it becomes another program.
    image: int = 0


_ANYWHERE, _TO_DISK = 0, 1


@dataclass(frozen=True, slots=True)
class _Shape:
    """A process that goes on with what another one has begun, as a program made for that."""

    created: float
    former: int                  # whose place it has taken
    began: float                 # when the first of them was started
    number: int                  # how many there were before it


@dataclass(slots=True)
class _Sighting:
    """Somebody had a file open for writing."""

    pid: int
    after: float                 # it was not open yet at this moment
    last: float                  # the last look at which it was


@dataclass(slots=True)
class _Look:
    """Bytes written per program between two looks: ``(anywhere, to disk)``."""

    start: float
    end: float
    written: dict[int, tuple[int, int]] = field(default_factory=dict)
    # How much of that was the work of children nobody has seen, that have ended.
    by_children: dict[int, int] = field(default_factory=dict)
    # Those that were running although nobody may look into them, and for how many
    # nanoseconds at least.
    busy: dict[int, int] = field(default_factory=dict)


# --------------------------------------------------------------------------
# reading processes
# --------------------------------------------------------------------------
_TICKS = float(os.sysconf("SC_CLK_TCK")) if hasattr(os, "sysconf") else 100.0
_HAVE_PROC = os.path.isdir("/proc/self")


def _their_clock() -> float:
    """Now, on the clock that start times of processes are given by."""
    return time.clock_gettime(time.CLOCK_BOOTTIME) if _HAVE_PROC else time.time()


def wall_clock(created: float) -> float:
    """When a process was started, by the clock on the wall as it is set now."""
    return created + (time.time() - _their_clock())


def boot_id() -> str:
    """Start times and process numbers mean nothing once the system has been restarted."""
    try:
        with open("/proc/sys/kernel/random/boot_id", encoding="ascii") as fh:
            return fh.read().strip()
    except OSError:
        return ""


def _stat(pid: int) -> tuple[str, list[bytes]]:
    """Name of a process and the remaining fields of ``/proc/<pid>/stat``."""
    with open(f"/proc/{pid}/stat", "rb") as fh:
        raw = fh.read()
    end = raw.rindex(b")")                   # the name may contain anything, even ")"
    return raw[raw.index(b"(") + 1 : end].decode("utf-8", "replace"), raw[end + 2 :].split()


def _has_ended(fields: list[bytes]) -> bool:
    return fields[0] in (b"Z", b"X")


def _is_kernel(fields: list[bytes]) -> bool:
    return bool(int(fields[6]) & 0x00200000)      # PF_KTHREAD


def is_kernel_thread(pid: int) -> bool:
    """Part of the kernel rather than a program?  Signals mean nothing to those."""
    try:
        return _is_kernel(_stat(pid)[1])
    except (OSError, ValueError, IndexError):
        return False


def _created_procfs(fields: list[bytes]) -> float:
    return int(fields[19]) / _TICKS


def _image(fields: list[bytes]) -> int:
    return int(fields[45])


def _counters(path: str) -> tuple[int, int]:
    """Bytes written anywhere, and to a disk."""
    with open(path, "rb") as fh:
        found = dict(line.split(b": ") for line in fh.read().splitlines())
    return int(found[b"wchar"]), int(found[b"write_bytes"])


def _own_writes(pid: int) -> tuple[int, int] | None:
    """What the threads of a process have written themselves, without its children."""
    anywhere = to_disk = 0
    try:
        threads = os.listdir(f"/proc/{pid}/task")
        if len(threads) > _MAX_THREADS:
            return None
        for thread in threads:
            try:
                counters = _counters(f"/proc/{pid}/task/{thread}/io")
            except FileNotFoundError:
                continue                     # has just ended
            anywhere, to_disk = anywhere + counters[0], to_disk + counters[1]
    except (OSError, ValueError, KeyError):
        return None
    return anywhere, to_disk


def _may_be_stopped(pid: int) -> bool:
    """Is it one of ours?  Those of other users are none of our business."""
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def is_closed(pid: int) -> bool:
    """May nobody look into this process, although it is one of ours?"""
    try:
        os.readlink(f"/proc/{pid}/exe")
    except PermissionError:
        return _may_be_stopped(pid)
    except OSError:
        pass
    return False


def _has_run(pid: int, fields: list[bytes]) -> tuple[int, int]:
    """For how many nanoseconds the threads of a process have been running so far.

    To the point for those it has now, and in hundredths of a second for all it ever had.
    """
    exactly = 0
    try:
        threads = os.listdir(f"/proc/{pid}/task")
        for thread in threads if len(threads) <= _MAX_THREADS else ():
            with open(f"/proc/{pid}/task/{thread}/schedstat", "rb") as fh:
                exactly += int(fh.read().split()[0])
    except (OSError, ValueError, IndexError):
        exactly = 0                          # not every kernel keeps such a record
    return exactly, (int(fields[11]) + int(fields[12])) * int(1e9 / _TICKS)


#: Lets users in from elsewhere: a session begins with a process of theirs that nobody may
#: look into, started by one that belongs to the system.
_LETS_USERS_IN = ("sshd", "sshd-session")


def _program_from_outside(pid: int, name: str, argv: Sequence[str], folder: str, boss: int) -> str:
    """The program of a process that nobody may look into, as far as there is any telling.

    It can say about itself what it likes.  To be taken for a part of the system is worth a
    lie, so that takes proof.  Any other name it may give would not do it any good.
    """
    from .programs import is_system_file

    if name in _LETS_USERS_IN:
        try:
            if _stat(boss)[0] in _LETS_USERS_IN and not _may_be_stopped(boss):
                return "/usr/sbin/sshd"
        except (OSError, ValueError, IndexError):
            pass
    word = argv[0] if argv else ""
    if "/" in word:
        path = os.path.normpath(os.path.join(folder or os.sep, word))
    else:
        path = shutil.which(word) or "" if word else ""
    if not path or not os.path.isfile(path) or not os.access(path, os.X_OK):
        return ""
    real = os.path.realpath(path)
    if not is_system_file(real):
        return real
    return real if _has_rights_from(real, pid) else ""


def _has_rights_from(path: str, pid: int) -> bool:
    """Has the process got rights that we lack, and that running *path* gives?

    It takes an administrator to give any to a file.  But in a world of its own, which
    anybody may create, a process can have all the rights there are.
    """

    def standing(who: int | str) -> tuple[bytes, int, set[int], set[int]]:
        with open(f"/proc/{who}/uid_map", "rb") as fh:
            world = fh.read()
        with open(f"/proc/{who}/status", "rb") as fh:
            found = dict(line.split(b":", 1) for line in fh if b":" in line)
        users, groups = (set(map(int, found[key].split())) for key in (b"Uid", b"Gid"))
        return world, int(found[b"CapPrm"], 16), users, groups

    try:
        file = os.stat(path)
        theirs, powers, users, groups = standing(pid)
        ours, mine, me, my_groups = standing("self")
        if theirs != ours:
            return False
        if (
            file.st_mode & stat.S_ISUID and file.st_uid in users - me
            or file.st_mode & stat.S_ISGID and file.st_gid in groups - my_groups
        ):
            return True
        _version, low, _, high, _ = struct.unpack_from(
            "<5I", os.getxattr(path, "security.capability")
        )
        return bool(powers & ~mine & (low | high << 32))
    except (OSError, ValueError, KeyError, struct.error):
        return False


def _beginnings(pid: int, argv: Sequence[str]) -> tuple[str, str]:
    """The folder that names in *argv* refer to, and the script it is reading."""
    names = {os.path.basename(word) for word in argv[1:6] if word[:1] not in ("/", "-", "")}
    if not names:
        return "", ""
    script = began = ""
    try:
        for handle in os.listdir(f"/proc/{pid}/fd")[:64]:
            target = os.readlink(f"/proc/{pid}/fd/{handle}") if int(handle) > 2 else ""
            if target[:1] == "/" and os.path.basename(target) in names:
                script = target
                break
    except (OSError, ValueError):
        pass                                 # not ours to look at, or closed meanwhile
    try:
        with open(f"/proc/{pid}/environ", "rb") as fh:
            began = next(
                (os.fsdecode(line[4:]) for line in fh.read().split(b"\0") if line[:4] == b"PWD="), ""
            )
    except OSError:
        pass
    return began if began[:1] == "/" else "", script


def _command_line(pid: int, patience: float) -> tuple[str, list[bytes], bytes]:
    """Name, fields of ``/proc/<pid>/stat`` and command line of a process.

    While a program is being loaded, its command line is not there yet, and it would look
    like an interpreter that somebody has started without any script.
    """
    until, before = time.monotonic() + patience, None
    while True:
        name, fields = _stat(pid)
        with open(f"/proc/{pid}/cmdline", "rb") as fh:
            words = fh.read()
        image = _image(fields)
        if (
            words or time.monotonic() >= until or _is_kernel(fields) or _has_ended(fields)
            or image and image == before     # there is one, and it is empty
        ):
            return name, fields, words
        before = image
        time.sleep(0.001)


def describe_process(pid: int, *, patience: float = _LOADING_SEC) -> ProcessInfo | None:
    """Who is *pid*?  ``None`` when it is gone or not ours to look at."""
    if _HAVE_PROC:
        try:
            name, fields, words = _command_line(pid, patience)
            created = _created_procfs(fields)
            # Names of files are bytes, and have to be found again as they are.
            argv = tuple(os.fsdecode(part) for part in words.split(b"\x00") if part)
        except (OSError, ValueError, IndexError):
            return None
        links = {}
        for link in ("exe", "cwd"):
            try:
                links[link] = os.readlink(f"/proc/{pid}/{link}")
            except PermissionError:
                boss = int(fields[1])
                try:
                    folder = os.readlink(f"/proc/{boss}/cwd")     # it was started there, as a rule
                except OSError:
                    folder = ""
                exe = _program_from_outside(pid, name, argv, folder, boss)
                return ProcessInfo(pid, name, exe, argv, "", created, folder)
            except OSError:
                links[link] = ""
        return ProcessInfo(
            pid, name, links["exe"], argv, links["cwd"], created, *_beginnings(pid, argv)
        )
    if psutil is None:
        return None
    try:
        proc = psutil.Process(pid)
        with proc.oneshot():
            values = {}
            for key in ("name", "exe", "cmdline", "cwd"):
                try:
                    values[key] = getattr(proc, key)()
                except psutil.AccessDenied:
                    values[key] = [] if key == "cmdline" else ""
            return ProcessInfo(
                pid, values["name"], values["exe"] or "", tuple(values["cmdline"] or ()),
                values["cwd"] or "", proc.create_time(),
            )
    except (psutil.Error, OSError):
        return None


def _identity_of(info: ProcessInfo) -> str | None:
    from .programs import identity_of

    return identity_of(info)


def _own_program(info: ProcessInfo) -> str | None:
    """The file it runs, unless that has been installed."""
    from .programs import is_system_file, program_of

    path = program_of(info)
    return path if path is not None and not is_system_file(path) else None


def _same_program(worker: ProcessInfo, boss: ProcessInfo) -> bool:
    """Is *worker* a helper process of the program that *boss* is running?

    ``multiprocessing`` and browsers start copies of themselves.  A script started
    from a terminal is *not* the terminal's shell, although both run ``bash``.
    """
    from .programs import program_of

    if not worker.exe or not boss.exe:       # nobody may look into one of them
        return bool(boss.argv) and (worker.name, worker.argv) == (boss.name, boss.argv)
    if worker.exe != boss.exe:
        return False
    program = program_of(boss)
    return program is not None and program_of(worker) in (program, None)


def _was_made_for_it(info: ProcessInfo, since: float) -> bool:
    """Has nobody had that program before then?  Code on the command line is made on the spot."""
    from .programs import program_of

    path = program_of(info)
    try:
        return path is None or os.stat(path).st_ctime >= wall_clock(since)
    except OSError:
        return True                          # gone already


def _does_as_told(tool: ProcessInfo, boss: ProcessInfo) -> bool:
    """Is that a script making use of ``xargs`` or ``openssl``, or ``xargs`` of ``openssl``?

    They do what they are told, and the script says what that is.  So it is the script that
    does it, from the first time on, and it is what the user knows.  Not so if somebody has
    typed the command: there is no file behind a terminal.
    """
    from .programs import is_interpreter, is_system_file, is_tool, program_of

    if not is_tool(tool):
        return False
    script = program_of(boss) if is_interpreter(boss.exe) else None
    return is_tool(boss) if script is None else not is_system_file(script)


def _could_ruin_files(info: ProcessInfo) -> bool:
    from .programs import could_ruin_files

    return could_ruin_files(info)


class WriterTracker:
    """Keeps enough recent history to say who wrote a file.

    :meth:`look` takes one reading.  A background thread does that every
    :data:`IDLE_INTERVAL` seconds, and ten times a second from :meth:`poke` until
    things calm down again - a constant close watch would cost more CPU than the
    rest of the product together.
    """

    def __init__(self, *, backend: str | None = None) -> None:
        self._backend = backend or self._pick_backend()
        self._own = os.getpid()
        self._lock = threading.RLock()
        self._looking = threading.Lock()                    # one reading at a time
        self._totals: dict[int, _Total] = {}
        # pid -> created, a number that grows with every child collected, whether it has
        # just done so, and what others have written on its account as far as measured
        self._accounts: dict[int, tuple[float, int, bool, tuple[int, int] | None]] = {}
        self._not_ours: set[int] = set()                    # processes we may not look into
        self._ended: set[int] = set()                       # since the last look, as far as known
        self._last_look: float | None = None
        self._last_look_theirs = 0.0                        # by the clock of start times
        self._looks: deque[_Look] = deque()
        self._open: dict[str, _Sighting] = {}
        self._held: set[str] = set()                        # open at the last look
        self._recent: tuple[float, int] | None = None       # last author of _SEVERAL files
        self._rested = 0.0                                  # when a close look is allowed again
        self._roots: tuple[str, ...] = ()
        self._people: dict[int, ProcessInfo] = {}
        # A program is known by one of its processes, its leader.
        self._leaders: dict[int, tuple[float, int]] = {}    # pid -> (created, its leader)
        self._programs: dict[str, int] = {}                 # identity -> leader of all copies
        self._gone: dict[int, float] = {}                   # pid -> when it was last there
        self._heirs: dict[int, int] = {}                    # a former leader -> the one after it
        self._joined: list[tuple[int, int]] = []            # the same, for others to catch up
        self._runs: dict[tuple[int, float, str], list[int]] = {}   # who started what, in a row
        self._renewed: dict[int, list[float]] = {}          # when it went on under another number
        self._files: dict[str, set[str]] = {}               # identity -> where it was run from
        self._tools: dict[int, set[str]] = {}               # leader -> files it runs all the time
        self._shapes: dict[int, _Shape | None] = {}
        self._images: dict[int, int] = {}                   # what it ran when it was described
        self._unborn: set[int] = set()                      # still a copy of its parent, or less
        self._adopters = {1}                                # who gets the children of the dead
        self._above_suspicion: dict[int, float] = {}        # pid -> created
        self._serving: dict[int, float] = {}                # the same: whoever serves a drive
        # topic -> when, and who has written it all, but maybe on behalf of others
        self._go_betweens: dict[str, tuple[float, int]] = {}
        # Both per topic: whoever is copying photos has no bearing on the question of
        # who is ruining documents.
        self._matches: dict[str, deque[tuple[float, int, dict[int, float]]]] = {}
        # topic -> when, and pid -> how badly its numbers fit, likeliest author first
        self._rankings: dict[str, tuple[float, dict[int, float]]] = {}
        self._began: dict[str, tuple[float, float]] = {}    # and its first change, and the last
        self._too_small: dict[str, list[Change]] = {}       # to be judged with later ones
        #: Those of the last answers that somebody was seen with, not just likely to have made.
        self.seen_with: frozenset[str] = frozenset()
        self._wake = threading.Event()
        self._busy_until = 0.0
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()

    @staticmethod
    def _pick_backend() -> str:
        if os.path.exists("/proc/self/io"):
            return "procfs"
        if psutil is not None and hasattr(psutil.Process, "io_counters"):
            return "psutil"
        return "none"

    @property
    def backend(self) -> str:
        return self._backend

    # ------------------------------------------------------------------
    # lifecycle
    # ------------------------------------------------------------------
    def watch(self, roots: Iterable[str]) -> None:
        """Set the directories whose open files are of interest."""
        self._roots = tuple(os.path.join(os.path.realpath(root), "") for root in roots)

    def start(self) -> None:
        if self._backend == "none" or (self._thread and self._thread.is_alive()):
            return
        self._stop = threading.Event()
        self._thread = threading.Thread(
            target=self._loop, args=(self._stop,), name="aegis-attribution", daemon=True
        )
        self._thread.start()

    def stop(self, timeout: float = 2.0) -> None:
        self._stop.set()
        self._wake.set()
        thread, self._thread = self._thread, None
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout)

    def poke(self) -> None:
        """Files are changing: look closely for a while."""
        now = time.monotonic()
        idle = now >= self._busy_until
        self._busy_until = now + BUSY_TAIL
        if idle:
            self._wake.set()

    def _loop(self, stop: threading.Event) -> None:
        while not stop.is_set():
            started = time.monotonic()
            try:
                self.look()
            except Exception:  # noqa: BLE001 - attribution is best effort
                pass
            spent = time.monotonic() - started
            if time.monotonic() < self._busy_until:
                # Never use more than a quarter of one core, however many
                # processes there are.
                stop.wait(max(BUSY_INTERVAL, spent * 3))
            else:
                self._wake.wait(IDLE_INTERVAL)
                self._wake.clear()

    # ------------------------------------------------------------------
    # observing
    # ------------------------------------------------------------------
    def look(self, now: float | None = None) -> None:
        """Take one reading of what every visible process has written so far."""
        if self._backend == "none":
            return
        with self._looking:
            self._look(time.time() if now is None else now)

    def _look(self, now: float) -> None:
        theirs = _their_clock()
        totals = self._read_totals()
        # The counters are read over a few milliseconds, so what happened meanwhile
        # may belong to this look or to the next one.
        elapsed = time.time() - now
        end = now + elapsed if 0.0 <= elapsed < 5.0 else now
        with self._lock:
            previous, last = self._totals, self._last_look
            if last is not None and now < last - 1.0:
                self._forget_when()
                last = now
            before_theirs, self._last_look_theirs = self._last_look_theirs, theirs
            self._totals, self._last_look = totals, now
            self._ended.clear()
            self._unborn.clear()
            if last is not None:
                self._gone.update({
                    pid: last for pid, total in previous.items()
                    if not total.ended and (pid not in totals or totals[pid].ended)
                })
                self._adopters.update(
                    total.parent for pid, total in totals.items()
                    if (before := previous.get(pid)) is not None
                    and before.created == total.created and before.parent != total.parent
                )
                for pid in sorted(totals.keys() - previous.keys()):
                    self._leader_of(pid)     # some are gone the next time
            written: dict[int, tuple[int, int]] = {}
            by_children: dict[int, int] = {}
            busy: dict[int, int] = {}
            workers: dict[int, int] = {}
            own, left = self._growth(
                previous, totals, before_theirs if last is not None else None
            )
            for growth in (own, left):
                for pid, (anywhere, to_disk) in growth.items():
                    leader = self._leader_of(pid)
                    so_far = written.get(leader, (0, 0))
                    written[leader] = (so_far[0] + anywhere, so_far[1] + to_disk)
                    if growth is own:
                        workers[pid] = leader
                    else:
                        by_children[leader] = by_children.get(leader, 0) + max(anywhere, to_disk)
            for pid, ran in self._running(previous, totals, before_theirs).items():
                leader = self._leader_of(pid)
                busy[leader] = busy.get(leader, 0) + ran
            before = self._looks[-1].end if self._looks else 0.0
            if last is not None:
                look = _Look(last, end)
                for pid, part in written.items():
                    # Some may have turned out to belong to somebody else on the way.
                    self._credit(look, self._now_led_by(pid), part, by_children.get(pid, 0))
                for pid, ran in busy.items():
                    leader = self._now_led_by(pid)
                    look.busy[leader] = look.busy.get(leader, 0) + ran
                self._looks.append(look)
        holding = {path: pid for pid in workers for path in self._files_written_by(pid)}
        with self._lock:
            while self._looks and self._looks[0].end < now - _HISTORY_SEC:
                self._looks.popleft()
            for path, pid in holding.items():
                leader = self._leader_of(pid)
                earlier = self._open.pop(path, None)
                same = earlier is not None and earlier.pid == leader and path in self._held
                self._open[path] = _Sighting(leader, earlier.after if same else before, end)
            self._held = set(holding)
            self._tidy_up(now)

    @staticmethod
    def _credit(look: _Look, pid: int, part: tuple[int, int], by_children: int) -> None:
        so_far = look.written.get(pid, (0, 0))
        look.written[pid] = (so_far[0] + part[0], so_far[1] + part[1])
        if by_children:
            look.by_children[pid] = look.by_children.get(pid, 0) + by_children

    def _forget_when(self) -> None:
        """The clock has been put back: nothing that was timed by it can be compared."""
        for history in (
            self._looks, self._open, self._held, self._gone, self._matches, self._rankings,
            self._too_small, self._renewed, self._began, self._go_betweens,
        ):
            history.clear()
        self._recent = None

    def _tidy_up(self, now: float) -> None:
        while self._open:
            oldest = next(iter(self._open))
            if self._open[oldest].last >= now - _HISTORY_SEC and len(self._open) <= _MAX_OPEN:
                break
            del self._open[oldest]
        while self._gone:
            first = next(iter(self._gone))
            if self._gone[first] >= now - _HISTORY_SEC:
                break
            del self._gone[first]
        if len(self._people) > 2048:
            keep = self._totals.keys() | self._gone.keys()
            for known in (
                self._people, self._leaders, self._above_suspicion, self._heirs, self._renewed,
                self._tools, self._serving, self._shapes, self._images,
            ):
                for pid in known.keys() - keep:
                    del known[pid]
            self._programs = {what: pid for what, pid in self._programs.items() if pid in keep}
        if len(self._runs) > 1024:
            self._runs = {key: runs for key, runs in self._runs.items() if key[0] in self._totals}

    def _person(self, pid: int) -> ProcessInfo | None:
        """Description of *pid*, remembered for as long as it is the same process."""
        total, known = self._totals.get(pid), self._people.get(pid)
        if known is None or (
            total is not None
            # Another process with the same number, or one that has since become
            # a different program: a shell does that with its last command.
            and (
                known.created != total.created or (total.name and known.name != total.name)
                or total.image != self._images.get(pid, total.image)
                # Met at the very moment it was loaded, when it had a name and no arguments yet.
                or not known.argv and _their_clock() - total.created < _RIGHT_AFTER
            )
        ):
            self._leaders.pop(pid, None)
            self._heirs.pop(pid, None)
            self._shapes.pop(pid, None)
            self._images.pop(pid, None)
            if total is not None:
                self._images[pid] = total.image
                boss = self._totals.get(total.parent)
                if not total.image or boss is not None and total.image == boss.image:
                    self._unborn.add(pid)
            # Nobody waits here for a program that is still being loaded: the next look will do.
            known = describe_process(pid, patience=0)
            if known is not None:
                self._people[pid] = known
                if _could_ruin_files(known):
                    self._above_suspicion.pop(pid, None)
                else:
                    self._above_suspicion[pid] = known.created
        return known

    # -- which processes are one program ----------------------------------
    def _leader_of(self, pid: int) -> int:
        """Whoever stands for the program that *pid* is a process of."""
        total = self._totals.get(pid)
        if total is not None:
            self._person(pid)                # drops what was known if it is another program now
        known = self._leaders.get(pid)
        if total is None:
            return known[1] if known is not None else pid
        former = known[1] if known is not None and known[0] == total.created else None
        if former is not None and self._is_alive(former):
            return former
        leader = self._find_leader(pid)
        self._leaders[pid] = (total.created, leader)
        if former is not None:
            self._join(former, leader)       # it has ended, and the others go on
        return leader

    def _is_alive(self, pid: int) -> bool:
        total = self._totals.get(pid)
        return total is not None and not total.ended and pid not in self._ended

    def _now_led_by(self, pid: int) -> int:
        """Whoever stands for the program *pid* used to stand for."""
        for _ in range(64):
            if pid not in self._heirs:
                break
            pid = self._heirs[pid]
        return pid

    def _find_leader(self, pid: int) -> int:
        leader = pid
        for _ in range(8):
            person, above = self._person(leader), self._totals.get(leader)
            boss = self._person(above.parent) if above and self._is_alive(above.parent) else None
            if person is None or boss is None or boss.pid <= 0:
                break
            if not (
                _same_program(person, boss) or _does_as_told(person, boss)
                or self._is_a_tool_of(person, boss)
            ):
                break
            leader = boss.pid
        return self._first_copy(self._first_shape(leader))

    def _first_shape(self, pid: int) -> int:
        """Whoever stands for a program that keeps going on as another one.

        That is the first of them that is still there.
        """
        shape = self._shape_of(pid)
        if shape is None or shape.number < _SHAPES:
            return pid
        line = [shape.former]
        while len(line) < _SHAPES and (before := self._shapes.get(line[-1])) is not None:
            line.append(before.former)
        first = next((one for one in reversed(line) if self._is_alive(one)), pid)
        leader = self._leader_of(first) if first != pid else pid
        for one in reversed(line):
            self._join(one, leader)
        if leader == pid and self._last_look is not None:
            news = len(line) if shape.number == _SHAPES else 1
            self._renewed.setdefault(pid, []).extend([self._last_look] * news)
        self._tools.setdefault(leader, set()).update(
            path for one in (pid, *line)
            if (person := self._people.get(one)) is not None
            and (path := _own_program(person)) is not None
        )
        return leader

    def _shape_of(self, pid: int) -> _Shape | None:
        """Is this one the work of somebody who has made it up to go on in his place?"""
        person, total = self._person(pid), self._totals.get(pid)
        if person is None or total is None or self._backend != "procfs":
            return None
        if pid not in self._shapes:
            self._shapes[pid] = None
            for former in self._could_have_started(total) if _identity_of(person) else ():
                line = self._shapes.get(former.pid)
                began = line.began if line is not None else former.created
                orphan = total.parent != former.pid
                if (
                    former.exe == person.exe and orphan or _was_made_for_it(person, began)
                ) and _identity_of(former):
                    number = line.number + 1 if line is not None else 1
                    self._shapes[pid] = _Shape(person.created, former.pid, began, number)
                    break
        return self._shapes[pid]

    def _could_have_started(self, total: _Total) -> list[ProcessInfo]:
        """The parent of a process, or whoever may have been that until he ended.

        Nobody who had been there for long: those who change all the time are in a hurry.
        """
        boss = self._totals.get(total.parent)
        if boss is not None and total.parent not in self._adopters and boss.name != "systemd":
            pids = {total.parent}
        elif boss is None and total.parent in (self._not_ours | {self._own}) - {1}:
            pids = set()
        else:
            pids = {pid for pid in self._gone if self._was_there_lately(pid)} | self._ended
        found = [
            person for pid in pids if (person := self._people.get(pid)) is not None
            and 0.0 <= total.created - person.created <= _RIGHT_AFTER
        ]
        return sorted(found, key=lambda person: (person.created, person.pid), reverse=True)

    def _first_copy(self, pid: int) -> int:
        """The leader of all copies of the program *pid* is running."""
        person = self._people.get(pid)
        identity = _identity_of(person) if person is not None else None
        if person is None or identity is None:
            return pid
        self._remember_file(person, identity)
        first = self._now_led_by(self._programs.get(identity, pid))
        if first != pid and self._is_alive(first):
            if not self._ended_just_now(first):
                return first
            self._ended.add(first)
        self._programs[identity] = pid
        if first != pid and self._was_there_lately(first):
            self._join(first, pid)           # carries on where that one has left off
            if self._last_look is not None:
                self._renewed.setdefault(pid, []).append(self._last_look)
        return pid

    def _remember_file(self, person: ProcessInfo, identity: str) -> None:
        from .programs import program_of

        path = program_of(person)
        if path is not None:
            if identity not in self._files and len(self._files) >= _MOST_PROGRAMS:
                del self._files[next(iter(self._files))]
            self._files.setdefault(identity, set()).add(path)

    def files_of(self, pid: int) -> list[str]:
        """Every file that the program *pid* stands for has been run from.

        Malware makes copies of itself.  Whichever of them is left can be started again.
        """
        with self._lock:
            person = self._people.get(self._now_led_by(pid))
            identity = _identity_of(person) if person is not None else None
            return sorted(self._files.get(identity, ())) if identity is not None else []

    def tools_of(self, pid: int) -> list[str]:
        """What the program *pid* stands for runs again and again to do its work."""
        with self._lock:
            return sorted(self._tools.get(self._now_led_by(pid), ()))

    def _was_there_lately(self, pid: int) -> bool:
        return self._is_alive(pid) or pid in self._ended or (
            self._last_look is not None
            and self._last_look - self._gone.get(pid, 0.0) <= _RIGHT_AFTER
        )

    def _is_a_tool_of(self, person: ProcessInfo, boss: ProcessInfo) -> bool:
        """Does *boss* run this program again and again, once per file perhaps?

        Then it is the one to be stopped, or the next one is started right away.  Not
        so for several that go on side by side.
        """
        from .programs import program_of

        what = program_of(person) or _identity_of(person) or person.exe
        if not what or boss.pid in self._above_suspicion:
            return False                     # the desktop starts all sorts of things
        runs = self._runs.setdefault((boss.pid, boss.created, what), [])
        if person.pid not in runs:
            if runs and not self._was_there_lately(runs[-1]):
                runs.clear()
            runs.append(person.pid)
        ended = [pid for pid in runs if not self._is_alive(pid)]
        if len(ended) < _AGAIN_AND_AGAIN - 1:
            return False
        for pid in ended:
            if self._now_led_by(pid) == pid:
                self._join(pid, boss.pid)
        del runs[:-_AGAIN_AND_AGAIN]
        if (path := program_of(person)) is not None:
            self._tools.setdefault(self._now_led_by(boss.pid), set()).add(path)
        return True

    def _join(self, former: int, leader: int) -> None:
        """Whatever was put down to *former* is the business of *leader* from now on."""
        former, leader = self._now_led_by(former), self._now_led_by(leader)
        if former == leader:
            return
        for look in self._looks:
            part = look.written.pop(former, None)
            if part is not None:
                self._credit(look, leader, part, look.by_children.pop(former, 0))
        for sighting in self._open.values():
            if sighting.pid == former:
                sighting.pid = leader
        rankings = [ranking for _when, ranking in self._rankings.values()]
        for match in [*(m for matches in self._matches.values() for _, _, m in matches), *rankings]:
            if former in match:
                match[leader] = min(match.pop(former), match.get(leader, _MISS))
        if self._recent is not None and self._recent[1] == former:
            self._recent = (self._recent[0], leader)
        if former in self._tools:
            self._tools.setdefault(leader, set()).update(self._tools.pop(former))
        if former in self._renewed:
            self._renewed.setdefault(leader, [])[:0] = self._renewed.pop(former)[-_ALL_THE_TIME:]
        for pid, (created, boss) in self._leaders.items():
            if boss == former:
                self._leaders[pid] = (created, leader)
        self._heirs.pop(leader, None)        # the number may have been in use before
        self._heirs[former] = leader
        self._joined.append((former, leader))

    def joined(self) -> list[tuple[int, int]]:
        """Programs that turned out to be the same since this was last asked.

        Pairs of numbers: what has been said about the first one goes for the second.
        """
        with self._lock:
            news, self._joined = self._joined, []
            return news

    def members(self, pid: int) -> list[int]:
        """Every process of the program that *pid* stands for, or did until it ended.

        The one that stands for it now comes first.  Those that have been started this
        very moment are found as well: this is asked when a program has to be stopped.
        """
        if self._backend == "none":
            return [pid]
        with self._lock:
            self._notice_changes()
            while True:
                for other in [other for other in self._totals if self._is_alive(other)]:
                    self._leader_of(other)
                leader = self._now_led_by(pid)
                if self._is_alive(leader):
                    leader = self._leader_of(leader)
                found = [
                    other for other, (_created, boss) in self._leaders.items()
                    if boss == leader and self._is_alive(other)
                ]
                # One that ends stays listed until it is collected.
                ended = {other for other in found if self._ended_just_now(other)}
                if not ended:
                    return sorted(found, key=lambda other: other != leader)
                self._ended |= ended

    def _ended_just_now(self, pid: int) -> bool:
        if self._backend != "procfs":
            return False
        try:
            return _has_ended(_stat(pid)[1])
        except (OSError, ValueError, IndexError):
            return True

    def _notice_changes(self) -> None:
        """Processes that have ended since the last look, or been started.

        What the new ones have written counts at the next one.  But who they are is asked
        right away, beginning with the latest: some are gone in a moment.  And again if one
        was still a copy of its parent, about to become somebody else.
        """
        if self._backend != "procfs":
            return
        us = ours() | {self._own}
        here = {int(entry) for entry in os.listdir("/proc") if entry.isdigit()} - us
        self._ended = self._totals.keys() - here
        for pid in self._unborn & here:
            try:
                name, fields = _stat(pid)
                image = _image(fields)
            except (OSError, ValueError, IndexError):
                continue
            if image != self._totals[pid].image and not _has_ended(fields):
                self._unborn.discard(pid)
                self._totals[pid] = replace(self._totals[pid], name=name, image=image)
                self._leader_of(pid)
        new = sorted(here - self._totals.keys() - self._not_ours)
        for pid in reversed(new):
            try:
                name, fields = _stat(pid)
                if _has_ended(fields):
                    continue
                with open(f"/proc/{pid}/io", "rb"):
                    pass                     # allowed to?
            except PermissionError:
                total = self._from_outside(pid)
                if total is None:
                    self._not_ours.add(pid)
                else:                        # all it has done so far is news
                    self._totals[pid] = replace(total, ran=(0, 0))
                    self._person(pid)
                continue
            except (OSError, ValueError, IndexError):
                continue
            if not _is_kernel(fields):
                self._totals[pid] = _Total(
                    _created_procfs(fields), int(fields[1]), 0, 0, name, image=_image(fields)
                )
                self._person(pid)
        for pid in new:                      # parents before their children
            if pid in self._totals:
                self._leader_of(pid)

    def merely_started_it(self, pid: int, begin: float, end: float) -> bool:
        """Did *pid* write what it seems to have written then, or did a program it had
        started and that has ended since?  One or two at most: many are its tools."""
        with self._lock:
            span = [look for look in self._looks if look.end >= begin and look.start <= end]
            written = sum(max(look.written.get(pid, (0, 0))) for look in span)
            left = [part for look in span if (part := look.by_children.get(pid))]
            return sum(left) * 2 > written and len(left) < _AGAIN_AND_AGAIN

    def written_by(self, pid: int, since: float, until: float = float("inf")) -> float:
        """Bytes *pid* has written between these moments, as far as that is remembered.

        At most, that is: one that cannot be measured may have written any amount.
        """
        with self._lock:
            pid = self._now_led_by(pid)
            looks = [look for look in self._looks if look.end >= since and look.start <= until]
            if any(pid in look.busy for look in looks):
                return float("inf")
            return sum(max(look.written.get(pid, (0, 0))) for look in looks)

    def when_ended(self, pid: int) -> tuple[float, float] | None:
        """Between which moments the program *pid* stands for has ended, if it has.

        One that cannot be measured and has not been running since is as good as ended.
        """
        for _ in range(_VAIN_ATTEMPTS):
            members = self.members(pid)
            with self._lock:
                if members or not self._is_always_changing(self._now_led_by(pid)):
                    break
        with self._lock:
            pid = self._now_led_by(pid)
            if not members:
                last = self._gone.get(pid, self._last_look or 0.0)
                after = bisect_left(self._looks, last, key=lambda look: look.start)
                return last, self._looks[after].end if after < len(self._looks) else time.time()
            if any(
                total.ran is None or total.stopped
                for member in members if (total := self._totals.get(member))
            ):
                return None                  # there are better ways to tell what it is doing
            for ago, look in enumerate(reversed(self._looks)):
                if pid in look.busy:
                    return (look.start, look.end) if ago >= _FALLEN_SILENT else None
            return None

    # -- reading the counters ----------------------------------------------
    @staticmethod
    def _running(
        previous: dict[int, _Total], current: dict[int, _Total], last: float
    ) -> dict[int, int]:
        """Those that nobody may look into and that have been running since the last look.

        And for how long, as far as that shows: nought if there is no telling.
        """
        out = {}
        for pid, now in current.items():
            if now.ran is None or now.stopped:
                continue
            before = previous.get(pid)
            known = before is not None and before.created == now.created
            if known and before.ran is not None:
                exactly, roughly = (new - old for new, old in zip(now.ran, before.ran))
            elif known or now.created >= last - 1.0:
                exactly, roughly = now.ran   # has just been started, or closed itself up
            else:
                continue                     # seen for the first time
            if exactly or roughly or not now.ran[0]:
                out[pid] = max(exactly, roughly, 0)          # fewer, if a thread has ended
        return out

    @staticmethod
    def _growth(
        previous: dict[int, _Total], current: dict[int, _Total], last: float | None
    ) -> tuple[dict[int, tuple[int, int]], dict[int, tuple[int, int]]]:
        """What each process has written since the previous look.

        And, apart from that, what has been added to its account by children that have
        ended and that nobody has seen: the system lets their parent have it.
        """
        own: dict[int, tuple[int, int]] = {}
        left: dict[int, tuple[int, int]] = {}
        for pid, now in current.items():
            before = previous.get(pid)
            if before is not None and before.created == now.created:
                grown = now.anywhere - before.anywhere, now.to_disk - before.to_disk
            elif last is not None and now.created >= last - 1.0:
                grown = now.anywhere, now.to_disk                    # started meanwhile
            else:
                continue                                             # seen for the first time
            by_children = now.inherited
            mine = max(grown[0] - by_children[0], 0), max(grown[1] - by_children[1], 0)
            if any(mine):
                own[pid] = mine
            if any(by_children):
                left[pid] = by_children

        # Children that have been seen answer for themselves, also for what they did
        # between the last look and their end.
        ended: dict[int, list[int]] = {}
        for pid, before in previous.items():
            now = current.get(pid)
            if before.parent in left and (now is None or now.created != before.created):
                ended.setdefault(before.parent, []).append(pid)
        for parent, children in ended.items():
            anywhere, to_disk = left.pop(parent)
            anywhere -= sum(previous[pid].anywhere for pid in children)
            to_disk -= sum(previous[pid].to_disk for pid in children)
            rest = max(anywhere, 0), max(to_disk, 0)
            if not any(rest):
                continue
            writers = [
                pid for pid in children
                if previous[pid].anywhere or previous[pid].to_disk or previous[pid].ran is not None
            ]
            if len(writers) == 1 and writers[0] not in current:
                own[writers[0]] = rest
            else:
                left[parent] = rest
        return own, left

    def _read_totals(self) -> dict[int, _Total]:
        out: dict[int, _Total] = {}
        us = ours() | {self._own}
        if self._backend == "procfs":
            accounts: dict[int, tuple[float, int, bool, tuple[int, int] | None]] = {}
            not_ours: set[int] = set()
            for entry in os.listdir("/proc"):
                if not entry.isdigit() or int(entry) in us:
                    continue
                pid = int(entry)
                try:
                    written = _counters(f"/proc/{pid}/io")
                    name, fields = _stat(pid)
                    if _is_kernel(fields):
                        continue      # carries other people's data to the disk
                    created = _created_procfs(fields)
                    # The page faults of children; there is no child without any.
                    accounts[pid], inherited = self._settle_accounts(
                        pid, created, written, int(fields[8])
                    )
                    out[pid] = _Total(
                        created=created,
                        parent=int(fields[1]),
                        anywhere=written[0],
                        to_disk=written[1],
                        name=name,
                        stopped=fields[0] in (b"T", b"t"),
                        inherited=inherited,
                        image=_image(fields),
                    )
                except PermissionError:
                    total = self._from_outside(pid)
                    if total is None:
                        not_ours.add(pid)
                    else:
                        out[pid] = total
                except (OSError, ValueError, IndexError, KeyError):
                    continue          # gone, or a kernel thread
            self._accounts, self._not_ours = accounts, not_ours
            return out
        for proc in psutil.process_iter():
            if proc.pid in us:
                continue
            try:
                # Windows does not credit parents, so there is nothing to undo.
                out[proc.pid] = _Total(proc.create_time(), 0, int(proc.io_counters().write_bytes))
            except (psutil.Error, OSError, AttributeError):
                continue
        return out

    def _from_outside(self, pid: int) -> _Total | None:
        """What there is to say about a process that nobody may look into.

        One that has ended is like that.  But what it has written is only added to its
        parent's account once it is collected.  Others are closed on purpose, and can be
        stopped all the same.  ``None`` for those of other users.
        """
        try:
            name, fields = _stat(pid)
            created, parent = _created_procfs(fields), int(fields[1])
            known = self._totals.get(pid)
            if known is None or known.created != created:
                known = _Total(created, parent, 0, 0, name)
            if _has_ended(fields):
                return replace(known, ended=True, inherited=(0, 0))
            if not _may_be_stopped(pid):
                return None
            return replace(
                known, parent=parent, name=name, stopped=fields[0] in (b"T", b"t"),
                inherited=(0, 0), ran=_has_run(pid, fields),
            )
        except (OSError, ValueError, IndexError):
            return None

    def _settle_accounts(
        self, pid: int, created: float, written: tuple[int, int], collected: int
    ) -> tuple[tuple[float, int, bool, tuple[int, int] | None], tuple[int, int]]:
        """How much of what was added since the last look comes from children that ended?

        Measured only if there were any, because it takes a look at every thread.  To begin
        with that goes for all there have ever been, or nobody could tell the next ones from
        what the program itself has written long ago.
        """
        nothing = (0, 0)
        if self._last_look is None:
            mine = _own_writes(pid) if collected else written
            others = None if mine is None else (
                max(written[0] - mine[0], 0), max(written[1] - mine[1], 0)
            )
            return (created, collected, False, others), nothing
        known, before = self._accounts.get(pid), self._totals.get(pid)
        if before is not None and before.created != created:
            before = None
        if known is None or known[0] != created:
            known = (created, 0, False, None)            # started since the last look
        _, had, late, others = known
        news = collected != had
        if not news and not late:            # the two files are not read at the same moment
            return (created, collected, False, others), nothing
        mine = _own_writes(pid)
        if mine is None:
            return (created, collected, news, others), nothing
        now = max(written[0] - mine[0], 0), max(written[1] - mine[1], 0)
        inherited = []
        for i in (0, 1):
            total = written[i] - ((before.anywhere, before.to_disk)[i] if before is not None else 0)
            part = now[i] - others[i] if others is not None else total - mine[i]
            inherited.append(min(max(part, 0), max(total, 0)))
        return (created, collected, news, now), (inherited[0], inherited[1])

    def _files_written_by(self, pid: int) -> list[str]:
        """Files below the watched directories that *pid* has open for writing."""
        if not self._roots or self._backend != "procfs":
            return []             # psutil.open_files() may hang on Windows
        found: list[str] = []
        serving = False
        try:
            handles = os.listdir(f"/proc/{pid}/fd")
        except OSError:
            return found
        for handle in handles:
            try:
                path = os.readlink(f"/proc/{pid}/fd/{handle}")
                serving = serving or path == drives.DEVICE
                if not path.startswith(self._roots):
                    continue
                with open(f"/proc/{pid}/fdinfo/{handle}", "rb") as fh:
                    flags = next(line for line in fh if line.startswith(b"flags:"))
                if int(flags.split()[1], 8) & (os.O_WRONLY | os.O_RDWR):
                    found.append(path.removesuffix(" (deleted)"))
            except (OSError, ValueError, StopIteration, IndexError):
                continue
        total = self._totals.get(pid)
        if serving and total is not None and drives.serves_a_drive(pid):
            self._serving[pid] = total.created
        else:
            self._serving.pop(pid, None)
        return found

    def _servants(self) -> set[int]:
        """Programs that serve a drive, and so write whatever others have them write."""
        return {
            self._leader_of(pid) for pid, created in list(self._serving.items())
            if pid in self._totals and self._totals[pid].created == created
        } | {self._leader_of(pid) for pid in drives.found_out()}

    # ------------------------------------------------------------------
    # answering
    # ------------------------------------------------------------------
    def authors(self, changes: Sequence[Change], topic: str = "") -> dict[str, ProcessInfo]:
        """Who made each of these changes, for those where that is clear.

        The changes should be the ones that became known together: taken as a
        whole they are much harder to match by accident.  *topic* sets apart kinds
        of changes that are likely to have different authors.
        """
        self.seen_with = frozenset()
        if self._backend == "none" or not changes:
            return {}
        out: dict[str, int] = {}
        moved: dict[int, int] = {}           # pid -> files it opened and closed again
        now = max(change.end for change in changes)
        with self._lock:
            looks, servants = list(self._looks), self._servants()
            for change in changes:
                path = os.path.realpath(change.path)
                sighting = self._open.get(path)
                if sighting is None or not self._explains(sighting, change, looks):
                    continue
                if sighting.pid in servants:
                    self._go_betweens[topic] = now, sighting.pid
                    continue
                pid = out[change.path] = sighting.pid
                if path not in self._held:
                    moved[pid] = moved.get(pid, 0) + 1
            self.seen_with = frozenset(out)
            rest = [change for change in changes if change.path not in out]
            judged = self._together(rest, now, topic) if topic else rest
        suspects, exact = self._suspects(
            judged, [c for c in changes if c.path in out], looks, topic, now
        )
        suspects = self._averaged(
            suspects, self._busy_meanwhile(judged, looks, topic) if topic else {},
            len(judged), now, topic,
        )
        culprit = self._settle(suspects, exact, moved)
        if culprit is not None and culprit not in moved:
            begin = min((change.begin for change in judged), default=now)
            if self.merely_started_it(culprit, begin - _SLACK, now + _SLACK):
                culprit = None

        with self._lock:
            if topic and culprit is None:
                self._too_small[topic] = judged[-_MOST_TOGETHER:]
            elif topic:
                self._too_small.pop(topic, None)
            before = self._recent
            if culprit is not None and len(judged) >= _SEVERAL:
                self._recent = (now, culprit)
            for change in rest:
                if culprit is not None:
                    out[change.path] = culprit
                elif not change.written and before and now - before[0] <= _RECENT_TTL:
                    # Renames and deletions write nothing.  When they come right after
                    # changes with a clear author, they are the same piece of work.
                    out[change.path] = before[1]
            return {path: self._people[pid] for path, pid in out.items() if pid in self._people}

    def _together(self, changes: list[Change], now: float, topic: str) -> list[Change]:
        """Small changes, along with the ones before them that nobody was found for.

        A few kilobytes are nothing, everybody writes that much now and then.  But
        hardly anybody does so each time a document is changed.
        """
        if not changes or sum(change.written for change in changes) >= _MIN_VOLUME:
            return changes
        return [
            *(c for c in self._too_small.get(topic, ()) if now - _TOGETHER_SEC <= c.end <= now),
            *changes,
        ]

    def suspects(self, exclude: Iterable[int] = (), topic: str = "") -> list[ProcessInfo]:
        """Whose work the last changes could be, likeliest first, clear or not.

        Only as many as the numbers cannot tell apart from the likeliest one.
        """
        with self._lock:
            ruled_out = {*exclude, *self._servants()}
            when, ranking = self._rankings.get(topic, (0.0, {}))
            if self._last_look is None or self._last_look - when > _RECENT_TTL:
                return []                    # about something long gone
            # One that has just ended may go on under another number, see members().
            left = [
                pid for pid in ranking
                if pid not in ruled_out and self._was_there_lately(pid) and pid in self._people
            ]
            return [
                self._people[pid] for pid in left if ranking[pid] < ranking[left[0]] + _LEAD
            ]

    def rivals(self, pid: int, topic: str = "") -> list[ProcessInfo]:
        """Everybody else the numbers fit about as well as *pid*, or better.

        Also those that have ended since.
        """
        with self._lock:
            _when, ranking = self._rankings.get(topic, (0.0, {}))
            leader = self._now_led_by(pid)
            most = ranking.get(leader, _MISS) + _LEAD
            return [
                self._people[other] for other, fit in ranking.items()
                if fit < most and self._now_led_by(other) != leader and other in self._people
            ]

    def go_between(self, topic: str = "") -> ProcessInfo | None:
        """Who has written the last changes, although maybe on behalf of somebody else.

        He serves a drive (:mod:`aegis.realtime.drives`), and is never named as an author.
        """
        with self._lock:
            when, pid = self._go_betweens.get(topic, (0.0, 0))
            if self._last_look is None or self._last_look - when > _RECENT_TTL:
                return None
            return self._people.get(self._now_led_by(pid))

    def likelihood(self, topic: str = "") -> list[int]:
        """Everybody the last changes were compared with, likeliest author first."""
        with self._lock:
            return list(self._rankings.get(topic, (0.0, {}))[1])

    def busy_author(self, since: float) -> ProcessInfo | None:
        """Who was last found changing many files at once, if after *since*.

        Not simply "the author of something": a program saving its own file is
        known for that file and has nothing to do with the rest.
        """
        with self._lock:
            if self._recent is None or self._recent[0] < since:
                return None
            return self._people.get(self._recent[1])

    @staticmethod
    def _span(change: Change, looks: Sequence[_Look]) -> range:
        """Looks during which the change may have been made."""
        return range(
            bisect_left(looks, change.begin - _SLACK, key=lambda look: look.end),
            bisect_right(looks, change.end + _SLACK, key=lambda look: look.start),
        )

    def _explains(self, sighting: _Sighting, change: Change, looks: Sequence[_Look]) -> bool:
        """Is the change the work of whoever was seen with the file open?"""
        if change.end < sighting.after - _SLACK:
            return False                     # had been changed before it was opened
        following = bisect_right(looks, sighting.last, key=lambda look: look.end)
        if following < len(looks) and looks[following].end < change.begin - _SLACK:
            return False                     # had been let go of by then
        # Many programs keep files open for writing without ever doing so.
        return any(sighting.pid in looks[i].written for i in self._span(change, looks))

    def _suspects(
        self, changes: Sequence[Change], others: Sequence[Change], looks: Sequence[_Look],
        topic: str, now: float,
    ) -> tuple[dict[int, float], bool]:
        """Who could have written all *changes*, and by how much their numbers are off.

        Compared look by look: writing a similar amount within the same minute is
        common, doing so at the very same moments is not.  The number is the
        surplus, as a multiple of what was needed.  Files already put down to
        somebody (*others*) may explain it: ransomware does not spare a file just
        because another program has it open.  The second value says whether the
        surplus means anything at all.

        Whoever serves a drive is none of them, see :mod:`aegis.realtime.drives`.
        """
        bills, extra = (
            [
                (change.written, span) for change in group
                if change.written and (span := self._span(change, looks))
            ]
            for group in (changes, others)
        )
        bills.sort(key=lambda bill: bill[1].start)
        exact = True
        able: dict[int, float] = {}
        if sum(size for size, _ in bills) >= _MIN_VOLUME:
            able = self._able_to_pay(bills, extra, looks)
            if not able:
                # Changing a few bytes inside big files takes far less than their size.
                bills = [(min(size, _MIN_PER_FILE), span) for size, span in bills]
                able, exact = self._able_to_pay(bills, extra, looks), False
        with self._lock:
            able = {pid: s for pid, s in able.items() if pid not in self._above_suspicion}
            servants = able.keys() & self._servants()
            if servants:
                self._go_betweens[topic] = now, min(servants, key=lambda pid: able[pid])
                able = {pid: s for pid, s in able.items() if pid not in servants}
        if bills and not able:
            # Files written by another user or a container are ordinary, and go on for ever.
            found = self._find_ever_changing() if topic else self._ever_changing()
            able, exact = dict.fromkeys(found, _EXACT), False
        return able, exact

    def _find_ever_changing(self) -> list[int]:
        """The same as :meth:`_ever_changing`, after a closer look if it takes one.

        Each look finds such a program changed once at most, however often it does that,
        and reading everybody's account takes far longer than one of its processes lives.
        So this one is only about who has just come and gone.
        """
        started = time.monotonic()
        while True:
            with self._lock:
                found = self._ever_changing()
                if found or self._thread is None or started < self._rested or (
                    time.monotonic() - started >= CLOSE_WATCH
                ):
                    break
                self._notice_changes()
            time.sleep(0.001)                # others want to know things, too
        if self._thread is not None and started >= self._rested:
            self._rested = time.monotonic() + (time.monotonic() - started) * _CLOSE_WATCH_REST
        return found

    def _ever_changing(self) -> list[int]:
        """Programs that have become another process again and again just now."""
        return [
            pid for pid in self._renewed
            if self._is_always_changing(pid) and pid not in self._above_suspicion
        ]

    def _is_always_changing(self, pid: int) -> bool:
        since = (self._last_look or 0.0) - _LATELY_SEC
        return sum(1 for when in self._renewed.get(pid, ()) if when >= since) >= _ALL_THE_TIME

    @classmethod
    def _able_to_pay(
        cls,
        bills: Sequence[tuple[int, range]],
        extra: Sequence[tuple[int, range]],
        looks: Sequence[_Look],
    ) -> dict[int, float]:
        """Whoever wrote enough at the right moments: ``pid -> surplus``.

        Either counter will do, because each has a blind spot.  The disk counter
        works in whole pages, and misses pages that were waiting to be written
        already; the other one also counts terminals and network connections.
        """
        needed = sum(size for size, _ in bills)
        whole = range(min(span.start for _, span in bills), max(span.stop for _, span in bills))
        able: dict[int, float] = {}
        for counter in (_TO_DISK, _ANYWHERE):
            budgets: dict[int, dict[int, int]] = {}
            for index in {index for _, span in bills for index in span}:
                for pid, written in looks[index].written.items():
                    if written[counter] > 0:
                        budgets.setdefault(pid, {})[index] = written[counter]
            for pid, budget in budgets.items():
                if sum(budget.values()) < needed * _ENOUGH:
                    continue
                paid = cls._pay_all(budget, bills)
                if sum(paid) < needed * _ENOUGH:
                    continue
                # Copying a few big photos explains most of the bytes, but not the
                # dozens of small documents that changed meanwhile.
                settled = sum(1 for got, bill in zip(paid, bills) if got >= bill[0] * _ENOUGH)
                if settled < len(bills) * _ENOUGH:
                    continue
                for size, _span in extra:
                    cls._pay_at_once(budget, size, whole)
                surplus = sum(budget.values()) / needed
                able[pid] = min(surplus, able.get(pid, surplus))
        return able

    @staticmethod
    def _pay_all(budget: dict[int, int], bills: Sequence[tuple[int, range]]) -> list[int]:
        """Pay as much as possible of each bill out of what was written during its span.

        Moment by moment, and whoever cannot wait any longer goes first.  No other order
        gets more of them paid - and what is not paid speaks for somebody's innocence.
        The *bills* are sorted by when their span begins.
        """
        paid = [0] * len(bills)
        waiting: list[tuple[int, int]] = []           # until when, and which
        coming = 0
        for index in sorted(budget):
            while coming < len(bills) and bills[coming][1].start <= index:
                heappush(waiting, (bills[coming][1].stop, coming))
                coming += 1
            while waiting and budget[index]:
                stop, number = waiting[0]
                part = min(bills[number][0] - paid[number], budget[index]) if stop > index else 0
                paid[number] += part
                budget[index] -= part
                if stop <= index or paid[number] == bills[number][0]:
                    heappop(waiting)
        return paid

    @staticmethod
    def _pay(budget: dict[int, int], size: int, span: range) -> int:
        """Take *size* bytes out of what was written during *span*; return how many."""
        paid = 0
        for index in reversed(span):
            part = min(size - paid, budget.get(index, 0))
            if part:
                budget[index] -= part
                paid += part
        return paid

    @classmethod
    def _pay_at_once(cls, budget: dict[int, int], size: int, whole: range) -> None:
        """Take *size* bytes out of a single moment, if that much was written in it.

        When a file that somebody else keeps writing to was overwritten as well is
        unknown.  But it was done in one go, which is not what those who write a
        little all the time look like.
        """
        for index in whole:
            moment = range(index, index + 2)             # it may fall between two looks
            if sum(budget.get(i, 0) for i in moment) >= size * _ENOUGH:
                cls._pay(budget, size, moment)
                return

    def _busy_meanwhile(
        self, changes: Sequence[Change], looks: Sequence[_Look], topic: str
    ) -> dict[int, float]:
        """Those that cannot be measured, and how likely each of them is the author.

        1 is one that was running each time a file was changed and never before.  Many are
        running all the time, though, or not when it mattered.
        """
        spans = [span for change in changes if (span := self._span(change, looks))]
        if not spans:
            return {}
        now = max(change.end for change in changes)
        with self._lock:
            began, last = self._began.get(topic, (0.0, float("-inf")))
            if now - last > _TOGETHER_SEC:
                began = min(change.begin for change in changes)
            self._began[topic] = began, now
            innocent = set(self._above_suspicion)
        meanwhile = {index for span in spans for index in span}
        earlier = range(bisect_right(looks, began, key=lambda look: look.end))

        def busy(pid: int, indices: Iterable[int]) -> float:
            """What share of that time it was running for."""
            seconds = sum(looks[index].end - looks[index].start for index in indices)
            return sum(looks[index].busy.get(pid, 0) for index in indices) / 1e9 / (seconds or 1.0)

        out: dict[int, float] = {}
        for pid in {pid for index in meanwhile for pid in looks[index].busy} - innocent:
            then, before = busy(pid, meanwhile), busy(pid, earlier)
            there = sum(1 for span in spans if any(pid in looks[index].busy for index in span))
            out[pid] = min(
                1.0 + _PLAUSIBLE * before / then + _MISS * (1 - there / len(spans)), _MISS
            ) if then else _MISS
        with self._lock:
            servants = out.keys() & self._servants()
            if servants:
                self._go_betweens[topic] = now, min(servants, key=lambda pid: out[pid])
        return {pid: fit for pid, fit in out.items() if pid not in servants}

    def _averaged(
        self, suspects: dict[int, float], unmeasured: dict[int, float], weight: int, now: float,
        topic: str,
    ) -> dict[int, float]:
        """Judge the suspects by the last few batches rather than by one."""
        found: list[dict[int, float]] = []
        with self._lock:
            for name, those in ((topic, suspects), (f"{topic}?", unmeasured)):
                matches = self._matches.setdefault(name, deque())
                if those:
                    matches.append((now, weight, those))
                while matches and matches[0][0] < now - _MATCH_SEC:
                    matches.popleft()
                total = sum(weight for _, weight, _ in matches)
                found.append({
                    pid: sum(
                        weight * min(match.get(pid, _MISS), _MISS) for _, weight, match in matches
                    ) / total
                    for pid in {pid for _, _, match in matches for pid in match}
                })
            average, others = found
            if suspects or unmeasured:
                # Numbers that fit say more than being busy at the time.
                handicap = _LEAD if average else 0.0
                ranking = {**{pid: fit + handicap for pid, fit in others.items()}, **average}
                self._rankings[topic] = (
                    now, dict(sorted(ranking.items(), key=lambda entry: entry[1]))
                )
        return {pid: average[pid] for pid in suspects}

    def _settle(
        self, suspects: dict[int, float], exact: bool, moved: dict[int, int]
    ) -> int | None:
        """Pick the author among the suspects, or nobody."""
        ranked = sorted(suspects, key=lambda pid: suspects[pid])
        if not ranked:
            return None
        found = self._on_the_move({pid: moved.get(pid, 0) for pid in ranked})
        if found is not None:
            return found
        plausible = [pid for pid in ranked if exact and suspects[pid] <= _PLAUSIBLE]
        if len(plausible) == len(ranked) == 1:
            return plausible[0]
        if len(plausible) > 1:
            best, second = suspects[plausible[0]], suspects[plausible[1]]
            if best <= _EXACT and second >= best + _LEAD:
                return plausible[0]
        started = time.monotonic()
        if started < self._rested:
            return self._recent[1] if self._recent and self._recent[1] in suspects else None
        found = self._watch_closely(ranked)
        self._rested = time.monotonic() + (time.monotonic() - started) * _CLOSE_WATCH_REST
        if found is None and len(plausible) == 1:
            # Nobody was caught in the act, but only one wrote about as much as
            # has changed.  The others are up to their ears in something else.
            return plausible[0]
        return found

    @staticmethod
    def _on_the_move(files: dict[int, int]) -> int | None:
        """The one going through several files, if nobody else comes close."""
        ranked = sorted(files, key=lambda pid: files[pid], reverse=True)
        runner_up = files[ranked[1]] if len(ranked) > 1 else 0
        most = files[ranked[0]]
        return ranked[0] if most >= 2 and most > runner_up * 2 else None

    def _watch_closely(self, suspects: Iterable[int]) -> int | None:
        """See who is working through the protected files right now."""
        ever: dict[int, set[str]] = {pid: set() for pid in suspects}
        always: dict[int, set[str]] = {}
        if len(ever) > _MAX_SUSPECTS:
            return None
        with self._lock:
            # News of what a suspended program did may still be coming in.  Then the
            # others are the only ones that move, which says nothing against them.
            if any(pid in self._totals and self._totals[pid].stopped for pid in ever):
                return None
        deadline = time.monotonic() + CLOSE_WATCH
        workers: dict[int, list[int]] = {pid: [pid] for pid in ever}
        with self._lock:
            for pid, (_created, leader) in self._leaders.items():
                if leader in workers and pid != leader and pid in self._totals:
                    workers[leader].append(pid)
        while time.monotonic() < deadline:
            for pid, files in ever.items():
                held = {path for worker in workers[pid] for path in self._files_written_by(worker)}
                files |= held
                always[pid] = always.get(pid, held) & held
            found = self._on_the_move({pid: len(ever[pid] - always[pid]) for pid in ever})
            if found is not None:
                return found
        return None

    def info(self, pid: int) -> ProcessInfo | None:
        """What is known about a process, even if it is gone by now."""
        with self._lock:
            known = self._people.get(pid)
        return known if known is not None and known.argv else describe_process(pid) or known
