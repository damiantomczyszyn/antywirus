"""Telling the culprit from a bystander by experiment.

Who changes the files can often only be inferred (:mod:`aegis.realtime.attribution`),
and an inference can hit somebody who merely wrote about as much at that moment.
So a program suspended on such grounds alone is on trial:

* documents keep being destroyed while it stands still - then it was not it, or
  not only it, and the next likeliest program is suspended as well;
* the destruction stops - the last one suspended was behind it, and those
  suspended before it are let go;
* nobody is left to suspect - everybody is let go, and the user is told that the
  culprit is unknown.

For a bystander this means standing still for a second or two, which harms nobody
and is what makes the experiment acceptable.  It only takes place while documents
are being lost.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Iterable

from ..models import ActionKind, ActionResult, ProcessVerdict
from .attribution import WriterTracker, describe_process
from .behavior import BehaviorEngine
from .responder import Responder, SuspendedProcess

__all__ = ["RUINED", "Trial"]

#: What the tracker is asked about: who ruins documents, not who writes files.
RUINED = "ruined"

#: This many documents lost after a program was suspended clear it.
ENOUGH_HARM = 3
#: A write that had already begun still gets finished.
GRACE = 0.1
#: How long it has to stay quiet before the last one suspended is held to be the
#: culprit - longer if files were being lost slowly.
QUIET_SEC = 1.5
QUIET_LONGEST = 60.0
#: Most programs suspended at the same time on suspicion.
MAX_HELD = 5
#: How long somebody cleared is not suspected again on numbers alone.
CLEARED_SEC = 600.0


class Trial:
    """Keeps an eye on programs suspended on circumstantial evidence."""

    def __init__(
        self,
        tracker: WriterTracker,
        behavior: BehaviorEngine,
        responder: Responder,
        *,
        complete: Callable[[ProcessVerdict], None] = lambda verdict: None,
    ) -> None:
        self._tracker = tracker
        self._behavior = behavior
        self._responder = responder
        self._complete = complete
        self._harm: dict[str, float] = {}
        self._last_stop = 0.0                 # when somebody was last suspended
        self._cleared: dict[tuple[int, float], float] = {}

    def harm(self, path: str, when: float) -> None:
        """A document was turned into noise at that moment."""
        self._harm.pop(path, None)
        self._harm[path] = when
        if len(self._harm) > 1024:
            del self._harm[next(iter(self._harm))]

    @property
    def in_progress(self) -> bool:
        """Is somebody suspended without being found guilty yet?"""
        return any(record.presumed for record in self._responder.suspended())

    def _harm_since(self, moment: float, now: float) -> int:
        """Documents lost since then.  Later than *now* means a clock that is not ours."""
        return sum(1 for t in self._harm.values() if moment + GRACE < t <= now + 1.0)

    def explained(self, now: float) -> bool:
        """Is everything lost so far the work of somebody already suspended?

        What was lost before that moment is put down to them.  News of it may well
        arrive afterwards, and is no reason to turn on anybody else.
        """
        self._standing_still()
        return bool(self._last_stop) and self._harm_since(self._last_stop, now) < ENOUGH_HARM

    def _standing_still(self) -> list[SuspendedProcess]:
        """Everybody suspended; the time of the last one is remembered, because the
        user may end the culprit any moment."""
        records = self._responder.suspended()
        self._last_stop = max([self._last_stop, *(record.since for record in records)])
        return records

    @property
    def cleared(self) -> set[tuple[int, float]]:
        """``(pid, start time)`` of programs shown not to be behind it."""
        now = time.time()
        self._cleared = {who: t for who, t in self._cleared.items() if now - t < CLEARED_SEC}
        return set(self._cleared)

    def review(self, now: float) -> list[ActionResult]:
        """Draw conclusions from what has happened since the last suspension."""
        everybody = self._standing_still()
        held = [record for record in everybody if record.presumed]
        if not held:
            return []
        latest = max(everybody, key=lambda record: record.since)
        if self._harm_since(latest.since, now) >= ENOUGH_HARM:
            for record in held:
                self._behavior.disown(record.pid)
            results = self.accuse_next(now)
            if results:
                return results
            for record in held:
                self._cleared[(record.pid, record.created)] = now
            return self._let_go(
                held, "pliki niszczą się dalej, choć ten program stoi - to nie jego sprawka"
            )
        if now - latest.since < self._quiet_needed(latest.since):
            return []
        others = [record for record in held if record.pid != latest.pid]
        # What had been put down to anybody else was its work, too.
        for pid in self._behavior.suspected_of_ruin():
            if pid != latest.pid:
                self._behavior.disown(pid)
        culprit = describe_process(latest.pid)
        if culprit is not None:
            self._behavior.adopt(culprit)
        return [
            *self._responder.confirm(latest.pid),
            *self._let_go(others, f"za niszczeniem plików stał {latest.name or latest.pid}"),
        ]

    def close(self, now: float) -> list[ActionResult]:
        """Protection is being switched off: come to a conclusion right away.

        Nobody may be left standing still on mere suspicion once there is nobody to
        clear them.  Only the last one suspended stays, if that did put an end to it.
        """
        held = [record for record in self._responder.suspended() if record.presumed]
        if not held:
            return []
        latest = max(held, key=lambda record: record.since)
        guilty = self._harm_since(latest.since, now) < ENOUGH_HARM
        return [
            *(self._responder.confirm(latest.pid, ask=True) if guilty else []),
            *self._let_go(
                [record for record in held if not guilty or record.pid != latest.pid],
                "wyłączono ochronę, a były przeciw niemu tylko poszlaki",
            ),
        ]

    def accuse_next(self, now: float) -> list[ActionResult]:
        """Suspend the likeliest program that has not been considered yet.

        For when documents are being lost and the evidence names nobody.
        """
        if ActionKind(self._responder.process_action) not in (
            ActionKind.SUSPEND_PROCESS, ActionKind.KILL_PROCESS
        ):
            return []
        held = self._responder.suspended()
        if sum(1 for record in held if record.presumed) >= MAX_HELD or self.explained(now):
            return []
        passed_over = {record.pid for record in held} | {pid for pid, _created in self.cleared}
        while (suspect := self._tracker.guess(passed_over, RUINED)) is not None:
            if self._responder.is_let_go(suspect.pid, suspect.created):
                return []                     # the user's own doing, so nobody else's
            passed_over.add(suspect.pid)
            self._behavior.adopt(suspect)
            verdict = self._behavior.verdict_for(suspect.pid)
            if verdict is None:
                continue
            self._complete(verdict)
            verdict.circumstantial = self._behavior.is_circumstantial(verdict)
            results = self._responder.handle_process_threat(verdict)
            if any(r.ok and r.kind is ActionKind.SUSPEND_PROCESS for r in results):
                self._standing_still()
                return results
            # Not one we may touch - part of the desktop, say, or let go by the user.
            self._behavior.disown(suspect.pid)
        return []

    def _let_go(self, records: Iterable[SuspendedProcess], why: str) -> list[ActionResult]:
        return [self._responder.release(record.pid, why) for record in records]

    def _quiet_needed(self, since: float) -> float:
        """Slow destruction has to be absent for longer before it counts as over."""
        before = sorted(t for t in self._harm.values() if t <= since + GRACE)[-10:]
        pace = (before[-1] - before[0]) / (len(before) - 1) if len(before) > 1 else 0.0
        return min(max(QUIET_SEC, pace * 5.0), QUIET_LONGEST)
