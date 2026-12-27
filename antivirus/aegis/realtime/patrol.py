"""What the news from the kernel leave out.

As long as they come, there is no need to go through the folders over and over: they are
there at once, and cost next to nothing.  But they do not tell of everything, and nobody says
so.  A file can be written to through another name that it has somewhere else (a hard link).
And when too much is going on at once, some of the news get lost.

So next to them everything is compared with what it was before, slowly and every now and then:
the fewer files there are, the more often.  Whatever is different, and has not been looked at
yet, goes the same way as any other change.

And sometimes the news are only late.  When a big archive is unpacked, what happens to the
documents meanwhile is behind tens of thousands of new files, and by the time that it comes in
it would be over.  So for these few seconds the files we know are looked at all the time.
"""

from __future__ import annotations

import math
import threading
import time
from collections.abc import Callable, Iterable

from .rounds import NEW, SHARE, News, Rounds, Stamp

__all__ = ["Patrol"]

#: Everything is compared this often, as long as that takes no more than a hundredth of one
#: core, and once a minute if it takes more.
_PACE_SEC, _PACE_LONGEST = 5.0, 60.0
_REST = 100
#: Documents are being destroyed, and the kernel does not say a word.  Until that has not
#: happened for so long, there is nothing more important: whoever has been suspended for it
#: stands still until everything has been compared, and it may take half of one core.
_HURRY_SEC, _PACE_IN_A_HURRY, _SHARE_IN_A_HURRY = 60.0, 2.0, 0.5
#: The news are far behind, until nobody has said so for a while.  Every so often everything
#: else gets its turn even so: that may go on for minutes.
_AHEAD_SEC, _ASIDE_SEC = 2.0, 2.0
#: At one go.  Everybody else has to queue for the interpreter meanwhile.
_SLICE_SEC = 0.02
#: Whatever has gone wrong may well go wrong again.
_AFTER_A_FAILURE = 5.0


class Patrol:
    """Goes through the folders on the side, and has the monitor *take in* what is different.

    *survive* calls a function and tells whether that went well.  Whatever has to be done
    *first* is done one step after the other.
    """

    def __init__(
        self,
        rounds: Rounds,
        take_in: Callable[[News, Rounds], None],
        survive: Callable[..., bool],
        first: Iterable[None] = (),
    ) -> None:
        self._rounds = rounds
        self._take_in = take_in
        self._survive = survive
        self._first = iter(first)
        self._ready = threading.Event()                  # that much is done
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._wake = threading.Event()
        self._lock = threading.Lock()
        self._orders: list[Callable[[], None]] = []      # Rounds are for one thread only
        self._hurry_until = self._late_until = self._aside_at = -math.inf
        self._were_late = False
        #: Of the news from the kernel, that is, and in this very step.
        self.is_ahead = False

    # ------------------------------------------------------------------
    # asked by others
    # ------------------------------------------------------------------
    @property
    def known_until(self) -> float:
        """Whatever happened before this moment has been noticed, announced or not."""
        return self._rounds.known_until

    def last_seen(self, path: str) -> Stamp | None:
        """What this file was like the last time."""
        return self._rounds.last_seen(path)

    @property
    def in_a_hurry(self) -> bool:
        return time.monotonic() < self._hurry_until

    def hurry(self) -> None:
        """Somebody destroys documents, and only we have noticed."""
        self._hurry_until = time.monotonic() + _HURRY_SEC
        self._wake.set()

    def go_ahead(self) -> None:
        """So much is being reported right now that nothing comes in as it happens."""
        self._late_until = time.monotonic() + _AHEAD_SEC
        self._wake.set()

    @property
    def news_are_late(self) -> bool:
        """(Until we know our way around there is nothing we could do about it.)"""
        return time.monotonic() < self._late_until and self.known_until > 0

    def visit(self, folder: str, kind: int = NEW) -> None:
        """Something has been going on in there that nobody tells us about."""
        self._order(lambda: self._rounds.visit(folder, kind))

    def look_now(self) -> None:
        """Some news may have been lost, so do not wait until it is time again."""
        self._order(self._rounds.begin_again)

    def drop(self, folder: str, *, look: bool = True) -> None:
        """This folder is gone, or another one is in its place."""
        self._order(lambda: self._rounds.drop(folder, look=look))

    def clock_put_back(self, seconds: float) -> None:
        self._order(lambda: self._rounds.clock_put_back(seconds))

    def _order(self, what: Callable[[], None]) -> None:
        with self._lock:
            self._orders.append(what)
        self._wake.set()

    # ------------------------------------------------------------------
    # doing it
    # ------------------------------------------------------------------
    def start(self, wait: float = 0.0) -> None:
        """What has to be done first is worth waiting for, but no longer than so many seconds:
        there may be a network drive that does not answer."""
        self._thread = threading.Thread(target=self._loop, name="aegis-patrol", daemon=True)
        self._thread.start()
        self._ready.wait(wait)

    def stop(self, timeout: float = 5.0) -> None:
        self._stop.set()
        self._wake.set()
        thread, self._thread = self._thread, None
        if thread is not None:
            thread.join(timeout=timeout)

    def _loop(self) -> None:
        while not self._stop.is_set():
            if not self._survive(self.step):
                pause = _AFTER_A_FAILURE
            else:
                pause = self._rounds.pause_ahead if self.news_are_late else self._rounds.pause
            self._wake.wait(pause)
            self._wake.clear()

    def step(self, seconds: float = _SLICE_SEC) -> None:
        """Do what is due, for about so many *seconds*."""
        started = time.monotonic()
        for _done in self._first:
            if time.monotonic() - started >= seconds:
                return
        self._ready.set()
        with self._lock:
            orders, self._orders = self._orders, []
        for order in orders:
            order()
        rounds, late = self._rounds, self.news_are_late
        if self._were_late and not late:
            rounds.begin_again()                         # there is something left to do
        self._were_late, self.is_ahead = late, late and started < self._aside_at
        if self.is_ahead:
            self._take_in(rounds.look_ahead(seconds), rounds)
            return
        self._aside_at = started + _ASIDE_SEC
        if self.in_a_hurry:
            rounds.pace, rounds.share = _PACE_IN_A_HURRY, _SHARE_IN_A_HURRY
        else:
            rounds.pace = min(max(_PACE_SEC, rounds.took * _REST), _PACE_LONGEST)
            rounds.share = SHARE
        self._take_in(rounds.look(seconds), rounds)
