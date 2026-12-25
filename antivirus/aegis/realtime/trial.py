"""Telling the culprit from a bystander by experiment.

Who changes the files can often only be inferred (:mod:`aegis.realtime.attribution`),
and an inference can hit somebody who merely wrote about as much at that moment.
So a program suspended on such grounds alone is on trial, and the only proof that
counts is this: **documents are safe while it alone stands still and everybody else
is running**.

1. Everybody the numbers cannot tell apart is suspended at once.  Trying one after
   another would cost dozens of documents for every wrong guess.
2. Documents keep being destroyed: it was none of them, or not only them, so the
   next likeliest join them.
3. It has stopped: once all news from before has come in, only the most suspicious
   one stays and the others go on.  If the destruction comes back with them, they
   are stopped again, and the one who stood still meanwhile has an alibi.
4. It stays quiet: that is the culprit, and the user is asked what to do with it.
   Unless it had become quiet before anybody was stopped, say because there was
   nothing left to destroy.  That proves nothing against anybody.

For a bystander this means standing still for a fraction of a second, two if things
are unclear, which harms nobody and is what makes the experiment acceptable.  It only
takes place while documents are being lost.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Iterable, Sequence
from dataclasses import replace

from ..models import ActionKind, ActionResult, ProcessVerdict
from .attribution import ProcessInfo, WriterTracker, describe_process
from .behavior import BehaviorEngine
from .responder import Responder, SuspendedProcess

__all__ = ["RUINED", "Trial"]

#: What the tracker is asked about: who ruins documents, not who writes files.
RUINED = "ruined"

#: This many documents lost after a program was suspended speak for it.
ENOUGH_HARM = 3
#: A write that had already begun still gets finished.
GRACE = 0.1
#: How long news of a change may be on its way to us, at least.
NEWS_DELAY = 0.2
#: How long it has to stay quiet before whoever stands still is held to be the
#: culprit - longer if files were being lost slowly.
QUIET_SEC = 1.5
QUIET_LONGEST = 60.0
#: The end of it counts as brought about by a suspension this long afterwards at most
#: - or by five times the usual time between two documents.
CAUSED_WITHIN = 0.3
#: Most programs suspended on suspicion: by one guess, and altogether.  The rest is
#: for somebody the evidence names later on.
MAX_GUESSED = 4
MAX_HELD = 5
#: How long somebody cleared is not suspected again on numbers alone.
CLEARED_SEC = 600.0


class Trial:
    """Keeps an eye on programs suspended on circumstantial evidence.

    *complete* adds what is known about a program itself to a verdict; *examined* tells
    whether everything that changed before a given moment has been looked at.
    """

    def __init__(
        self,
        tracker: WriterTracker,
        behavior: BehaviorEngine,
        responder: Responder,
        *,
        complete: Callable[[ProcessVerdict], None] = lambda verdict: None,
        examined: Callable[[float], bool] = lambda moment: True,
    ) -> None:
        self._tracker = tracker
        self._behavior = behavior
        self._responder = responder
        self._complete = complete
        self._examined = examined
        self._harm: dict[str, tuple[float, int | None]] = {}    # path -> when, and by whom
        self._last_stop = 0.0                 # when somebody was last suspended,
        self._last_release = 0.0              # and let go because of somebody else
        self._alibi: set[tuple[int, float]] = set()     # stood still while it went on
        self._cleared: dict[tuple[int, float], float] = {}
        self._unproven: dict[tuple[int, float], float] = {}

    def harm(self, path: str, when: float, by: int | None = None) -> None:
        """A document was turned into noise at that moment, by *by* if that is clear."""
        self._harm.pop(path, None)
        self._harm[path] = (when, by)
        if len(self._harm) > 1024:
            del self._harm[next(iter(self._harm))]

    @property
    def in_progress(self) -> bool:
        """Is somebody suspended without being found guilty yet?"""
        return bool(self._on_trial())

    def _on_trial(self) -> list[SuspendedProcess]:
        if not self._responder.holding:
            return []
        return [record for record in self._responder.suspended() if record.presumed]

    @property
    def guessing(self) -> bool:
        """Are those on trial there only because it had to be somebody?

        Then whoever the evidence names has to join them right away.
        """
        held = self._on_trial()
        return len(held) < MAX_HELD and not any(self._named(record.pid) for record in held)

    def _named(self, pid: int) -> int:
        """How many of the lost documents the evidence puts down to *pid*."""
        return sum(1 for _when, by in self._harm.values() if by == pid)

    def _harm_since(self, moment: float, now: float) -> int:
        """Documents lost since then.  Later than *now* means a clock that is not ours."""
        return sum(1 for when, _by in self._harm.values() if moment < when <= now + 1.0)

    @property
    def _last_change(self) -> float:
        """Since when exactly those who stand still now have been doing so."""
        return max(self._last_stop + GRACE, self._last_release)

    def explained(self, now: float) -> bool:
        """Is everything lost so far the work of somebody already suspended?

        What was lost before that moment is put down to them.  News of it may well
        arrive afterwards, and is no reason to turn on anybody else.
        """
        self._standing_still()
        return (
            bool(self._last_stop)
            and self._harm_since(self._last_stop + GRACE, now) < ENOUGH_HARM
        )

    def _standing_still(self) -> list[SuspendedProcess]:
        """Everybody suspended; the time of the last one is remembered, because the
        user may end the culprit any moment."""
        records = self._responder.suspended()
        self._last_stop = max([self._last_stop, *(record.since for record in records)])
        return records

    @property
    def cleared(self) -> set[tuple[int, float]]:
        """``(pid, start time)`` of programs shown not to be behind it."""
        self._cleared = _recent(self._cleared)
        return set(self._cleared)

    def review(self, now: float) -> list[ActionResult]:
        """Draw conclusions from what has happened since anybody was stopped or let go."""
        held = [record for record in self._standing_still() if record.presumed]
        if not held:
            self._alibi.clear()
            return []
        if self._harm_since(self._last_change, now) >= ENOUGH_HARM:
            return self._it_goes_on(held, now)
        doubtful = [record for record in held if _who(record) not in self._alibi]
        if (
            len(held) > 1 and doubtful
            and now - self._last_stop >= NEWS_DELAY and self._examined(self._last_stop)
        ):
            return self._leave_one(held, self._likeliest(doubtful), now)
        if now - self._last_change < self._quiet_needed():
            return []
        proven = [record for record in held if self._stopped_it(record)]
        for record in held:
            if record not in proven:
                self._behavior.disown(record.pid)
                self._unproven[_who(record)] = now
        return [
            *(self._found(proven) if proven else []),
            *self._let_go(
                [record for record in held if record not in proven],
                "niszczenie plików ustało, zanim ten program został wstrzymany",
            ),
        ]

    def _stopped_it(self, record: SuspendedProcess) -> bool:
        """Did it become quiet when this one was suspended, and not before?"""
        self._unproven = _recent(self._unproven)
        if self._named(record.pid) >= ENOUGH_HARM or _who(record) in self._unproven:
            # Caught by the evidence in any case.  Or it has been here before: let go for
            # want of proof, and the destruction came back.  Some work in bursts, and
            # are never stopped but in between.
            return True
        before = [when for when, _by in self._harm.values() if when <= record.since + GRACE]
        return bool(before) and record.since - max(before) <= max(CAUSED_WITHIN, self._pace() * 5)

    def _it_goes_on(self, held: Sequence[SuspendedProcess], now: float) -> list[ActionResult]:
        """In spite of everybody who stands still: somebody else has to join them."""
        for record in held:
            self._alibi.add(_who(record))
            self._behavior.disown(record.pid)
        results = self.accuse_next(now)
        if results:
            return results
        for record in held:
            self._cleared[_who(record)] = now
        return self._let_go(
            held, "pliki niszczą się dalej, choć ten program stoi - to nie jego sprawka"
        )

    def _leave_one(
        self, held: Sequence[SuspendedProcess], suspect: SuspendedProcess, now: float
    ) -> list[ActionResult]:
        """It is quiet with all of them standing still.  Is it with this one alone?"""
        for record in held:
            if record is not suspect:
                self._behavior.disown(record.pid)
        self._put_down_to([suspect])
        self._last_release = now
        return self._let_go(
            [record for record in held if record is not suspect],
            f"bardziej podejrzany jest {suspect.label}",
        )

    def _found(self, held: Sequence[SuspendedProcess]) -> list[ActionResult]:
        """The files have been safe ever since: with these standing still, and nobody else.

        More than one only if letting go of any of them brought the destruction back.
        """
        self._put_down_to(held)
        self._alibi.clear()
        return [
            result for record in held
            for result in self._responder.confirm(record.pid, ask=len(held) > 1)
        ]

    def _put_down_to(self, held: Sequence[SuspendedProcess]) -> None:
        """Whatever anybody else was blamed for was the work of these, too."""
        for pid in self._behavior.suspected_of_ruin():
            if pid not in {record.pid for record in held}:
                self._behavior.disown(pid)
        for record in held:
            info = describe_process(record.pid)
            if info is not None:
                self._behavior.adopt(info)

    def _likeliest(self, records: Sequence[SuspendedProcess]) -> SuspendedProcess:
        """Whom the evidence names outright; failing that, whose numbers fit best."""
        order = {pid: place for place, pid in enumerate(self._tracker.likelihood(RUINED))}
        return min(
            records,
            key=lambda record: (
                _who(record) in self._alibi, -self._named(record.pid),
                order.get(record.pid, len(order)), -record.since,
            ),
        )

    def close(self, now: float) -> list[ActionResult]:
        """Protection is being switched off: come to a conclusion right away.

        Nobody may be left standing still on mere suspicion once there is nobody to
        clear them.  Only the likeliest one stays, if that did put an end to it.
        """
        held = [record for record in self._standing_still() if record.presumed]
        if not held:
            return []
        quiet = self._harm_since(self._last_change, now) < ENOUGH_HARM
        guilty = self._likeliest(held) if quiet else None
        if guilty is not None and not self._stopped_it(guilty):
            guilty = None
        return [
            *(self._responder.confirm(guilty.pid, ask=True) if guilty is not None else []),
            *self._let_go(
                [record for record in held if record is not guilty],
                "wyłączono ochronę, a były przeciw niemu tylko poszlaki",
            ),
        ]

    def accuse_next(self, now: float) -> list[ActionResult]:
        """Suspend the likeliest programs that have not been considered yet.

        For when documents are being lost and the evidence names nobody.
        """
        if ActionKind(self._responder.process_action) not in (
            ActionKind.SUSPEND_PROCESS, ActionKind.KILL_PROCESS
        ):
            return []
        held = self._responder.suspended()
        room = min(MAX_GUESSED, MAX_HELD - sum(1 for record in held if record.presumed))
        if room <= 0 or self.explained(now):
            return []
        passed_over = {record.pid for record in held} | {pid for pid, _created in self.cleared}
        while suspects := self._tracker.suspects(passed_over, RUINED):
            if self._responder.is_let_go(suspects[0].pid, suspects[0].created):
                return []                     # the user's own doing, so nobody else's
            suspects = suspects[:room]
            passed_over |= {suspect.pid for suspect in suspects}
            results = self._suspend_all(suspects)
            if results:
                self._standing_still()
                return results
        return []

    def _suspend_all(self, suspects: Iterable[ProcessInfo]) -> list[ActionResult]:
        """The same charges against each of them: it could be the work of any."""
        results: list[ActionResult] = []
        charges: ProcessVerdict | None = None
        for suspect in suspects:
            if charges is None:
                self._behavior.adopt(suspect)
                verdict = self._behavior.verdict_for(suspect.pid)
                if verdict is None:
                    continue
                seen = list(verdict.detections)
            else:
                verdict = replace(
                    charges, pid=suspect.pid, process=suspect.name, cmdline=suspect.cmdline,
                    created=suspect.created, program=None, detections=list(seen), touched_paths=[],
                )
            self._complete(verdict)
            verdict.circumstantial = self._behavior.is_circumstantial(verdict)
            outcome = self._responder.handle_process_threat(verdict)
            if any(r.ok and r.kind is ActionKind.SUSPEND_PROCESS for r in outcome):
                results += outcome
                charges = charges or verdict
            elif charges is None:
                # Not one we may touch - part of the desktop, say, or let go by the user.
                self._behavior.disown(suspect.pid)
        return results

    def _let_go(self, records: Iterable[SuspendedProcess], why: str) -> list[ActionResult]:
        return [self._responder.release(record.pid, why) for record in records]

    def _quiet_needed(self) -> float:
        """Slow destruction has to be absent for longer before it counts as over."""
        return min(max(QUIET_SEC, self._pace() * 5.0), QUIET_LONGEST)

    def _pace(self) -> float:
        """Seconds from one document to the next, before anybody was stopped."""
        before = sorted(
            when for when, _by in self._harm.values() if when <= self._last_stop + GRACE
        )[-10:]
        return (before[-1] - before[0]) / (len(before) - 1) if len(before) > 1 else 0.0


def _who(record: SuspendedProcess) -> tuple[int, float]:
    return (record.pid, record.created)


def _recent(noted: dict[tuple[int, float], float]) -> dict[tuple[int, float], float]:
    now = time.time()
    return {who: when for who, when in noted.items() if now - when < CLEARED_SEC}
