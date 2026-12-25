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
  systems kept in memory.  And it adds a finished child's writes to its parent, so
  a script that runs ``openssl`` once per file is recognised as the common cause.

A program and its own worker processes count as one: that is who gets named.
Numbers never speak against installed software that has no business ruining
files - see :func:`aegis.realtime.programs.could_ruin_files`.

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
import threading
import time
from bisect import bisect_left, bisect_right
from collections import deque
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field

try:  # pragma: no cover - presence depends on the environment
    import psutil
except ImportError:  # pragma: no cover
    psutil = None  # type: ignore[assignment]

__all__ = [
    "Change", "ProcessInfo", "WriterTracker", "describe_process", "is_kernel_thread",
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


@dataclass(frozen=True, slots=True)
class ProcessInfo:
    """Identity of a process.  ``created`` tells a recycled pid apart."""

    pid: int
    name: str = ""
    exe: str = ""
    argv: tuple[str, ...] = ()
    cwd: str = ""
    created: float = 0.0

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


_ANYWHERE, _TO_DISK = 0, 1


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


# --------------------------------------------------------------------------
# reading processes
# --------------------------------------------------------------------------
def _boot_time() -> float:
    try:
        with open("/proc/stat", encoding="ascii") as fh:
            for line in fh:
                if line.startswith("btime "):
                    return float(line.split()[1])
    except (OSError, ValueError, IndexError):
        pass
    return 0.0


_BOOT = _boot_time()
_TICKS = float(os.sysconf("SC_CLK_TCK")) if hasattr(os, "sysconf") else 100.0


def _stat(pid: int) -> tuple[str, list[bytes]]:
    """Name of a process and the remaining fields of ``/proc/<pid>/stat``."""
    with open(f"/proc/{pid}/stat", "rb") as fh:
        raw = fh.read()
    end = raw.rindex(b")")                   # the name may contain anything, even ")"
    return raw[raw.index(b"(") + 1 : end].decode("utf-8", "replace"), raw[end + 2 :].split()


def _is_kernel(fields: list[bytes]) -> bool:
    return bool(int(fields[6]) & 0x00200000)      # PF_KTHREAD


def is_kernel_thread(pid: int) -> bool:
    """Part of the kernel rather than a program?  Signals mean nothing to those."""
    try:
        return _is_kernel(_stat(pid)[1])
    except (OSError, ValueError, IndexError):
        return False


def _created_procfs(fields: list[bytes]) -> float:
    return _BOOT + int(fields[19]) / _TICKS


def describe_process(pid: int) -> ProcessInfo | None:
    """Who is *pid*?  ``None`` when it is gone or not ours to look at."""
    if os.path.isdir("/proc/self"):
        try:
            name, fields = _stat(pid)
            created = _created_procfs(fields)
            with open(f"/proc/{pid}/cmdline", "rb") as fh:
                argv = tuple(
                    part.decode("utf-8", "replace") for part in fh.read().split(b"\x00") if part
                )
        except (OSError, ValueError, IndexError):
            return None
        links = {}
        for link in ("exe", "cwd"):
            try:
                links[link] = os.readlink(f"/proc/{pid}/{link}")
            except OSError:
                links[link] = ""
        return ProcessInfo(pid, name, links["exe"], argv, links["cwd"], created)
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


def _same_program(worker: ProcessInfo, boss: ProcessInfo) -> bool:
    """Is *worker* a helper process of the program that *boss* is running?

    ``multiprocessing`` and browsers start copies of themselves.  A script started
    from a terminal is *not* the terminal's shell, although both run ``bash``.
    """
    from .programs import program_of

    if not worker.exe or worker.exe != boss.exe:
        return False
    program = program_of(boss)
    return program is not None and program_of(worker) in (program, None)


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
        self._last_look: float | None = None
        self._looks: deque[_Look] = deque()
        self._open: dict[str, _Sighting] = {}
        self._held: set[str] = set()                        # open at the last look
        self._recent: tuple[float, int] | None = None       # last author of _SEVERAL files
        self._rested = 0.0                                  # when a close look is allowed again
        self._roots: tuple[str, ...] = ()
        self._people: dict[int, ProcessInfo] = {}
        self._leaders: dict[int, tuple[float, int]] = {}    # pid -> (created, program it belongs to)
        self._above_suspicion: dict[int, float] = {}        # pid -> created
        # Both per topic: whoever is copying photos has no bearing on the question of
        # who is ruining documents.
        self._matches: dict[str, deque[tuple[float, int, dict[int, float]]]] = {}
        # topic -> when, and pid -> how badly its numbers fit, likeliest author first
        self._rankings: dict[str, tuple[float, dict[int, float]]] = {}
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
        totals = self._read_totals()
        # The counters are read over a few milliseconds, so what happened meanwhile
        # may belong to this look or to the next one.
        elapsed = time.time() - now
        end = now + elapsed if 0.0 <= elapsed < 5.0 else now
        with self._lock:
            previous, last = self._totals, self._last_look
            self._totals, self._last_look = totals, now
            written: dict[int, tuple[int, int]] = {}
            workers: dict[int, int] = {}
            for pid, (anywhere, to_disk) in self._growth(previous, totals, last).items():
                workers[pid] = leader = self._leader_of(pid)
                so_far = written.get(leader, (0, 0))
                written[leader] = (so_far[0] + anywhere, so_far[1] + to_disk)
        holding = {
            path: leader for pid, leader in workers.items() for path in self._files_written_by(pid)
        }
        with self._lock:
            before = self._looks[-1].end if self._looks else 0.0
            if last is not None:
                self._looks.append(_Look(last, end, written))
            while self._looks and self._looks[0].end < now - _HISTORY_SEC:
                self._looks.popleft()
            for path, pid in holding.items():
                earlier = self._open.pop(path, None)
                same = earlier is not None and earlier.pid == pid and path in self._held
                self._open[path] = _Sighting(pid, earlier.after if same else before, end)
            self._held = set(holding)
            while self._open:
                oldest = next(iter(self._open))
                if self._open[oldest].last >= now - _HISTORY_SEC and len(self._open) <= _MAX_OPEN:
                    break
                del self._open[oldest]
            if len(self._people) > 2048:
                self._people = {p: i for p, i in self._people.items() if p in totals}
                self._leaders = {p: v for p, v in self._leaders.items() if p in totals}
                self._above_suspicion = {
                    p: v for p, v in self._above_suspicion.items() if p in totals
                }

    def _person(self, pid: int) -> ProcessInfo | None:
        """Description of *pid*, remembered for as long as it is the same process."""
        total, known = self._totals.get(pid), self._people.get(pid)
        if known is None or (
            total is not None
            # Another process with the same number, or one that has since become
            # a different program: a shell does that with its last command.
            and (known.created != total.created or (total.name and known.name != total.name))
        ):
            self._leaders.pop(pid, None)
            known = describe_process(pid)
            if known is not None:
                self._people[pid] = known
                if _could_ruin_files(known):
                    self._above_suspicion.pop(pid, None)
                else:
                    self._above_suspicion[pid] = known.created
        return known

    def _leader_of(self, pid: int) -> int:
        """The first process of the program that *pid* is a worker of."""
        total = self._totals.get(pid)
        if total is None:
            return self._leaders.get(pid, (0.0, pid))[1]
        self._person(pid)
        known = self._leaders.get(pid)
        if known is not None and known[0] == total.created:
            return known[1]
        leader = pid
        for _ in range(8):
            person, above = self._person(leader), self._totals.get(leader)
            boss = self._person(above.parent) if above and above.parent in self._totals else None
            if person is None or boss is None or not _same_program(person, boss):
                break
            leader = boss.pid
        self._leaders[pid] = (total.created, leader)
        return leader

    @staticmethod
    def _growth(
        previous: dict[int, _Total], current: dict[int, _Total], last: float | None
    ) -> dict[int, tuple[int, int]]:
        """What each process has written since the previous look."""
        out: dict[int, tuple[int, int]] = {}
        for pid, now in current.items():
            before = previous.get(pid)
            if before is not None and before.created == now.created:
                anywhere, to_disk = now.anywhere - before.anywhere, now.to_disk - before.to_disk
            elif last is not None and now.created >= last - 1.0:
                anywhere, to_disk = now.anywhere, now.to_disk        # started meanwhile
            else:
                continue                                             # seen for the first time
            if anywhere > 0 or to_disk > 0:
                out[pid] = (max(anywhere, 0), max(to_disk, 0))

        # When a program ends, its whole lifetime of writes appears on the
        # account of whoever started it - a terminal, the desktop.  If we have
        # seen that program, it answers for them itself.
        for pid, before in previous.items():
            if pid in current or before.parent not in out:
                continue
            anywhere, to_disk = out[before.parent]
            if before.anywhere * 2 >= anywhere:
                own = out.get(pid, (0, 0))
                out[pid] = (own[0] + anywhere, own[1] + to_disk)
                del out[before.parent]
            else:
                out[before.parent] = (
                    anywhere - before.anywhere, max(0, to_disk - before.to_disk)
                )
        return out

    def _read_totals(self) -> dict[int, _Total]:
        out: dict[int, _Total] = {}
        if self._backend == "procfs":
            for entry in os.listdir("/proc"):
                if not entry.isdigit() or int(entry) == self._own:
                    continue
                pid = int(entry)
                try:
                    with open(f"/proc/{pid}/io", "rb") as fh:
                        counters = dict(line.split(b": ") for line in fh.read().splitlines())
                    name, fields = _stat(pid)
                    if _is_kernel(fields):
                        continue      # carries other people's data to the disk
                    out[pid] = _Total(
                        created=_created_procfs(fields),
                        parent=int(fields[1]),
                        anywhere=int(counters[b"wchar"]),
                        to_disk=int(counters[b"write_bytes"]),
                        name=name,
                        stopped=fields[0] in (b"T", b"t"),
                    )
                except (OSError, ValueError, IndexError, KeyError):
                    continue          # gone, a kernel thread, or somebody else's
            return out
        for proc in psutil.process_iter():
            if proc.pid == self._own:
                continue
            try:
                # Windows does not credit parents, so there is nothing to undo.
                out[proc.pid] = _Total(proc.create_time(), 0, int(proc.io_counters().write_bytes))
            except (psutil.Error, OSError, AttributeError):
                continue
        return out

    def _files_written_by(self, pid: int) -> list[str]:
        """Files below the watched directories that *pid* has open for writing."""
        if not self._roots or self._backend != "procfs":
            return []             # psutil.open_files() may hang on Windows
        found: list[str] = []
        try:
            handles = os.listdir(f"/proc/{pid}/fd")
        except OSError:
            return found
        for handle in handles:
            try:
                path = os.readlink(f"/proc/{pid}/fd/{handle}")
                if not path.startswith(self._roots):
                    continue
                with open(f"/proc/{pid}/fdinfo/{handle}", "rb") as fh:
                    flags = next(line for line in fh if line.startswith(b"flags:"))
                if int(flags.split()[1], 8) & (os.O_WRONLY | os.O_RDWR):
                    found.append(path.removesuffix(" (deleted)"))
            except (OSError, ValueError, StopIteration, IndexError):
                continue
        return found

    # ------------------------------------------------------------------
    # answering
    # ------------------------------------------------------------------
    def authors(self, changes: Sequence[Change], topic: str = "") -> dict[str, ProcessInfo]:
        """Who made each of these changes, for those where that is clear.

        The changes should be the ones that became known together: taken as a
        whole they are much harder to match by accident.  *topic* sets apart kinds
        of changes that are likely to have different authors.
        """
        if self._backend == "none" or not changes:
            return {}
        out: dict[str, int] = {}
        moved: dict[int, int] = {}           # pid -> files it opened and closed again
        with self._lock:
            looks = list(self._looks)
            for change in changes:
                path = os.path.realpath(change.path)
                sighting = self._open.get(path)
                if sighting is None or not self._explains(sighting, change, looks):
                    continue
                pid = out[change.path] = sighting.pid
                if path not in self._held:
                    moved[pid] = moved.get(pid, 0) + 1
            rest = [change for change in changes if change.path not in out]
        now = max(change.end for change in changes)
        suspects, exact = self._suspects(rest, [c for c in changes if c.path in out], looks)
        if suspects:
            suspects = self._averaged(suspects, len(rest), now, topic)
        culprit = self._settle(suspects, exact, moved)

        with self._lock:
            before = self._recent
            if culprit is not None and len(rest) >= _SEVERAL:
                self._recent = (now, culprit)
            for change in rest:
                if culprit is not None:
                    out[change.path] = culprit
                elif not change.written and before and now - before[0] <= _RECENT_TTL:
                    # Renames and deletions write nothing.  When they come right after
                    # changes with a clear author, they are the same piece of work.
                    out[change.path] = before[1]
            return {path: self._people[pid] for path, pid in out.items() if pid in self._people}

    def suspects(self, exclude: Iterable[int] = (), topic: str = "") -> list[ProcessInfo]:
        """Whose work the last changes could be, likeliest first, clear or not.

        Only as many as the numbers cannot tell apart from the likeliest one.
        """
        ruled_out = set(exclude)
        with self._lock:
            when, ranking = self._rankings.get(topic, (0.0, {}))
            if self._last_look is None or self._last_look - when > _RECENT_TTL:
                return []                    # about something long gone
            left = [
                pid for pid in ranking
                if pid not in ruled_out and pid in self._totals and pid in self._people
            ]
            return [
                self._people[pid] for pid in left if ranking[pid] < ranking[left[0]] + _LEAD
            ]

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
        self, changes: Sequence[Change], others: Sequence[Change], looks: Sequence[_Look]
    ) -> tuple[dict[int, float], bool]:
        """Who could have written all *changes*, and by how much their numbers are off.

        Compared look by look: writing a similar amount within the same minute is
        common, doing so at the very same moments is not.  The number is the
        surplus, as a multiple of what was needed.  Files already put down to
        somebody (*others*) may explain it: ransomware does not spare a file just
        because another program has it open.  The second value says whether the
        surplus means anything at all.
        """
        bills, extra = (
            [
                (change.written, span) for change in group
                if change.written and (span := self._span(change, looks))
            ]
            for group in (changes, others)
        )
        # Those with the least choice go first.
        bills.sort(key=lambda bill: len(bill[1]))
        exact = True
        able: dict[int, float] = {}
        if sum(size for size, _ in bills) >= _MIN_VOLUME:
            able = self._able_to_pay(bills, extra, looks)
            if not able:
                # Changing a few bytes inside big files takes far less than their size.
                bills = [(min(size, _MIN_PER_FILE), span) for size, span in bills]
                able, exact = self._able_to_pay(bills, extra, looks), False
        with self._lock:
            return {p: s for p, s in able.items() if p not in self._above_suspicion}, exact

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
                paid = [cls._pay(budget, *bill) for bill in bills]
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

    def _averaged(
        self, suspects: dict[int, float], weight: int, now: float, topic: str
    ) -> dict[int, float]:
        """Judge the suspects by the last few batches rather than by one."""
        with self._lock:
            matches = self._matches.setdefault(topic, deque())
            matches.append((now, weight, suspects))
            while matches[0][0] < now - _MATCH_SEC:
                matches.popleft()
            total = sum(weight for _, weight, _ in matches)
            average = {
                pid: sum(
                    weight * min(match.get(pid, _MISS), _MISS) for _, weight, match in matches
                ) / total
                for pid in {pid for _, _, match in matches for pid in match}
            }
            self._rankings[topic] = (
                now, dict(sorted(average.items(), key=lambda entry: entry[1]))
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
            return self._people.get(pid) or describe_process(pid)
