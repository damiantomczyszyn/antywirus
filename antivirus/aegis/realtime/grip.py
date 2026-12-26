"""Keeping a program suspended against the will of somebody else.

Suspending is a request that anybody may take back: any program of the same user can
tell a stopped one to go on.  A helper that does so 500 times a second makes suspending
pointless, because whoever it helps is running again before anybody has looked.

Two things can be done about it, both only while somebody is at it:

* **hold it down** - order it to stop more often than anybody wakes it up.  It never gets
  to do anything then, but that takes a processor core, and somebody who wakes it without
  the slightest pause is just as fast;
* **find out who it is** - and that takes no guessing, either: if nobody wakes it up as
  long as a certain program stands still, and it starts again when that one goes on, it
  is the one.

Being woken up shows in how often a process gets its turn on a processor.  One that is
left alone while suspended never does.
"""

from __future__ import annotations

import os
import signal
import subprocess
import time
from collections.abc import Collection, Iterable

from .attribution import describe_process, is_closed
from .programs import could_ruin_files

__all__ = ["Grip", "find_waker"]

_HAVE_PROC = os.path.isfile("/proc/self/status")

#: Order them to stop some 300,000 times a second.  Done by a shell, because threads of
#: this process would have to wait for each other.  It ends by itself after a while, or
#: as soon as Aegis has: nobody must be left held for good.
_HOLD = 'n=0; while [ $n -lt 5000000 ] && kill -0 $PPID && kill -STOP "$@"; do n=$((n+1)); done'

#: How long to watch who is busy.  If it is not woken up at least this often meanwhile,
#: holding it down will do, and there would be too little to go by.
_WATCH_SEC = 0.05
_OFTEN = 5
#: Each candidate stands still for as long as it usually takes to be woken up this often.
_ENOUGH = 8
_MOST_CANDIDATES = 8


def _turns(pid: int) -> int | None:
    """How many times it has had its turn on a processor so far."""
    try:
        with open(f"/proc/{pid}/status", encoding="ascii", errors="replace") as fh:
            return sum(int(line.split()[1]) for line in fh if "ctxt_switches" in line)
    except (OSError, ValueError, IndexError):
        return None


class Grip:
    """Holds suspended processes down for as long as somebody tries to wake them."""

    def __init__(self) -> None:
        self._holder: subprocess.Popen[bytes] | None = None
        self._held: frozenset[int] = frozenset()
        self._seen: dict[int, int] = {}

    @property
    def held(self) -> frozenset[int]:
        """Those who are being held down right now."""
        if self._holder is None or self._holder.poll() is not None:
            return frozenset()               # it also ends when one of them has
        return self._held

    @property
    def workers(self) -> frozenset[int]:
        """Our own helpers, busy as nobody else and not to be suspected of anything."""
        return frozenset() if self._holder is None else frozenset({self._holder.pid})

    def hold(self, pids: Collection[int]) -> frozenset[int]:
        """Hold down exactly these.  Returns those who were until now and are no longer."""
        wanted, before, holder = frozenset(pids), self._held, self._holder
        if wanted == before and (not wanted or self.held):
            return frozenset()
        self._holder, self._held = None, frozenset()
        if wanted and _HAVE_PROC:            # nowhere else could it be told when to stop
            try:
                self._holder = subprocess.Popen(
                    ["/bin/sh", "-c", _HOLD, "aegis", *map(str, sorted(wanted))],
                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                )
                self._held = wanted
            except OSError:
                pass
        if holder is not None:
            holder.kill()
            holder.wait()
        self._seen = {pid: turns for pid, turns in self._seen.items() if pid in self._held}
        return before - self._held

    def has_stirred(self, pids: Iterable[int]) -> bool:
        """Has anybody tried to wake up one of these since this was last asked?"""
        found = False
        for pid in pids:
            turns = _turns(pid)
            if turns is not None:
                found |= turns > self._seen.get(pid, turns)
                self._seen[pid] = turns
        return found


def find_waker(pid: int, leave_alone: Collection[int]) -> int | None:
    """Who keeps waking up *pid*, which is suspended?  Takes a fraction of a second.

    Only programs that could do harm are tested, and nobody of *leave_alone*.  Each has to
    stand still for some ten milliseconds.
    """
    if not _HAVE_PROC:
        return None
    before = {
        int(entry): _turns(int(entry)) for entry in os.listdir("/proc")
        if entry.isdigit() and int(entry) not in leave_alone and int(entry) != pid
    }
    woken = _wakings(pid, _WATCH_SEC)
    if woken < _OFTEN:
        return None
    candidates = []
    for other, turns in before.items():
        # Whoever does it needs a turn each time - or never stops.
        more = (_turns(other) or 0) - (turns or 0)
        if more * 2 >= woken or _is_running(other):
            info = describe_process(other)
            ours = os.access(f"/proc/{other}/io", os.R_OK) or is_closed(other)
            if ours and info is not None and could_ruin_files(info):
                candidates.append((-more, other))
    long_enough = _WATCH_SEC * _ENOUGH / woken
    for _, other in sorted(candidates)[:_MOST_CANDIDATES]:
        if _is_the_waker(other, pid, long_enough):
            return other
    return None


def _wakings(pid: int, seconds: float, *, any_will_do: bool = False) -> int:
    """How many times it is woken up, if it is stopped again every time."""
    before, end = _turns(pid), time.monotonic() + seconds
    count = 0
    while time.monotonic() < end and not (any_will_do and count):
        try:
            os.kill(pid, signal.SIGSTOP)
        except OSError:
            return 0
        time.sleep(0.0005)
        now = _turns(pid)
        count = now - before if now is not None and before is not None else 0
    return count


def _is_running(pid: int) -> bool:
    try:
        with open(f"/proc/{pid}/stat", "rb") as fh:
            return fh.read().rsplit(b")", 1)[1].split()[0] == b"R"
    except (OSError, IndexError):
        return False


def _is_the_waker(suspect: int, pid: int, seconds: float) -> bool:
    """Peace while it stands still, and none when it does not, twice in a row."""
    for _ in range(2):
        try:
            os.kill(suspect, signal.SIGSTOP)
            try:
                _wakings(pid, 0.002)         # what is still on its way
                if _wakings(pid, seconds, any_will_do=True):
                    return False
            finally:
                os.kill(suspect, signal.SIGCONT)
        except OSError:
            return False                     # it has ended
        # On a busy machine it may take a while until it gets its turn again.
        if not _wakings(pid, 5 * seconds, any_will_do=True):
            return False
    return True
