"""Files waiting to be scanned, while the monitor goes on watching.

Checking a file takes a few milliseconds, or a minute if it is a big archive.  Who is
changing the documents meanwhile cannot wait for that, so it is done on the side.

There are two lanes, so that nothing gets stuck behind an archive that was made to take for
ever: that is where a virus would like to be.  And in each of them programs come first and
big files last, or it would have to wait for two hundred photos.

A file that never stops changing, like a log, is checked again after a rest, which is the
longer the more there is to read.
"""

from __future__ import annotations

import os
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass, field, replace

__all__ = ["Check", "Checks"]

#: A file bigger than this takes a while,
QUICK_SIZE = 4 * 1024 * 1024
#: and one no bigger than this none at all.
_SMALL = 256 * 1024
#: Nobody has to let others go first for longer than this.
_LONG_ENOUGH = 20.0
#: Checking the same file over and over must not take more than a tenth of one core.
_REST = 9
_WORTH_A_REST = 0.1
#: Content that has been read already is kept for this much altogether, and read again then.
_MOST_DATA = 32 * 1024 * 1024
#: More than anybody has.  What is beyond that is counted, not forgotten.
_MOST_WAITING = 200_000


@dataclass(slots=True)
class Check:
    """One file to be looked into, and what for."""

    path: str
    size: int = 0
    data: bytes | None = None
    #: Its size and dates, which tell afterwards whether it is still the same.
    stamp: tuple[int, ...] = ()
    #: Can it do anything by itself?
    program: bool = False
    #: Who wants to know.  Nobody in particular: whether it is harmful.
    then: Callable[[object], None] | None = field(default=None, compare=False)
    since: float = field(default_factory=time.monotonic, compare=False)

    @property
    def rank(self) -> int:
        """Who comes first."""
        if self.then is not None:
            return 0
        return 1 if self.program else 2 if self.size <= _SMALL else 3


#: By rank, and in each of them those that have been waiting for longest come first.
_Lane = tuple["OrderedDict[str, Check]", ...]


class Checks:
    """Does *work* for every :class:`Check`, in threads of its own.

    It is given the check, and a way to ask whether anybody is interested any more.
    """

    def __init__(self, work: Callable[[Check, Callable[[], bool]], object]) -> None:
        self._work = work
        self._news = threading.Condition()
        self._lanes: tuple[_Lane, ...] = tuple(
            tuple(OrderedDict() for _rank in range(4)) for _speed in range(2)
        )
        self._under_way: list[Check | None] = [None] * len(self._lanes)
        self._resting: dict[str, float] = {}      # path -> not before
        self._held = 0                            # bytes of content in the lanes
        self._threads: list[threading.Thread] = []
        self._stop = threading.Event()
        self._stop.set()
        #: Files nobody will look at, because there were too many.
        self.given_up = 0

    @property
    def running(self) -> bool:
        return not self._stop.is_set()

    @property
    def waiting(self) -> int:
        with self._news:
            return self._count()

    def _count(self) -> int:
        return sum(len(files) for lane in self._lanes for files in lane)

    def start(self) -> None:
        if self.running:
            return
        self._stop = stop = threading.Event()
        self.given_up = 0
        self._threads = [
            threading.Thread(target=self._go_on, args=(speed, stop), name=name, daemon=True)
            for speed, name in enumerate(("aegis-check", "aegis-check-big"))
        ]
        for thread in self._threads:
            thread.start()

    def stop(self) -> int:
        """Leave everything as it is.  Returns how many files have not been checked."""
        self._stop.set()
        with self._news:
            left = self._count() + self.given_up
            for lane in self._lanes:
                for files in lane:
                    files.clear()
            self._resting.clear()
            self._held = 0
            self._news.notify_all()
        return left

    def join(self, timeout: float = 2.0) -> None:
        """After :meth:`stop`: wait for those that are in the middle of something."""
        threads, self._threads = self._threads, []
        for thread in threads:
            if thread is not threading.current_thread():
                thread.join(timeout)

    def put(self, check: Check, *, slow: bool = False) -> None:
        """Have it checked as soon as possible."""
        with self._news:
            if not self.running:
                return
            for files in (files for lane in self._lanes for files in lane):
                before = files.pop(check.path, None)
                if before is not None:        # what it was like then is of no interest now
                    self._held -= len(before.data or b"")
                    check.since, check.then = before.since, check.then or before.then
            if self._count() >= _MOST_WAITING:
                self.given_up += 1
                return
            if check.data is not None and self._held + len(check.data) > _MOST_DATA:
                check.data = None
            self._held += len(check.data or b"")
            self._lanes[slow or check.size > QUICK_SIZE][check.rank][check.path] = check
            self._news.notify_all()

    def __contains__(self, path: str) -> bool:
        """Is this file waiting, or being checked right now?"""
        with self._news:
            return any(path in files for lane in self._lanes for files in lane) or any(
                check is not None and check.path == path for check in self._under_way
            )

    def folder_moved(self, old: str, new: str) -> None:
        """The files in there are called something else now."""
        inside = os.path.join(old, "")
        with self._news:
            moved = [
                (speed, files[path]) for speed, lane in enumerate(self._lanes) for files in lane
                for path in files if path.startswith(inside)
            ]
            for speed, check in moved:
                self._take_out(speed, check)
            moved += [                            # these may not have been found any more
                (speed, replace(check, data=None)) for speed, check in enumerate(self._under_way)
                if check is not None and check.path.startswith(inside)
            ]
            for speed, check in moved:
                path = os.path.join(new, check.path[len(inside) :])
                self.put(replace(check, path=path), slow=bool(speed))

    def _take_out(self, speed: int, check: Check) -> None:
        del self._lanes[speed][check.rank][check.path]
        self._held -= len(check.data or b"")

    def _next(self, speed: int, stop: threading.Event) -> Check | None:
        """Wait for one whose time has come.  ``None``: that was all."""
        lane = self._lanes[speed]
        with self._news:
            while not stop.is_set():
                now, soon = time.monotonic(), 60.0
                self._resting = {path: t for path, t in self._resting.items() if t > now}
                ready: list[Check] = []       # the first of each rank
                for files in lane:
                    for path, check in files.items():
                        rest = self._resting.get(path, 0.0) - now
                        if rest <= 0.0 or check.then is not None:
                            ready.append(check)
                            break
                        soon = min(soon, rest)
                if ready:
                    check = min(ready, key=lambda one: one.since)
                    if now - check.since < _LONG_ENOUGH:
                        check = ready[0]
                    self._take_out(speed, check)
                    self._under_way[speed] = check
                    return check
                self._news.wait(soon)
            return None

    def _go_on(self, speed: int, stop: threading.Event) -> None:
        while (check := self._next(speed, stop)) is not None:
            began = time.monotonic()
            self._work(check, stop.is_set)
            took = time.monotonic() - began
            with self._news:
                if self._under_way[speed] is check:       # else that was before a new start
                    self._under_way[speed] = None
                if took >= _WORTH_A_REST:
                    self._resting[check.path] = time.monotonic() + took * _REST
