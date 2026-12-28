"""Telling the culprit from a bystander by experiment.

Who changes the files can often only be inferred (:mod:`aegis.realtime.attribution`),
and an inference can hit somebody who merely wrote about as much at that moment.
So a program suspended on such grounds alone is on trial, and what counts as proof is
this: **documents are safe while it stands still, and not when it is running**.

1. Everybody the numbers cannot tell apart is suspended at once.  Trying one after
   another would cost dozens of documents for every wrong guess.
2. Documents keep being destroyed: it was none of them, or not only them, so the
   next likeliest join them.
3. It has stopped: once all news from before has come in, only the most suspicious
   one stays and the others go on.  If it stays quiet, that is the culprit.
4. If the destruction comes back, one of the others was behind it.  They are stopped
   again, and this time let go one by one, the least suspicious first.  When it
   comes back right after a single program was let go, that is the one - unless it
   had become quiet by itself, before anybody was suspended.  Then this may
   have been the end of a pause, and it has to come back with that program once more,
   which is made to stand still for longer than such a pause this time.

One culprit is found at a time.  Everybody else is let go then, and if there is a
second one, it will give itself away soon enough.  So if it starts again, that may have
been a mistake or somebody else's work.  Whoever was found guilty stands still until it
is known who that is, and is only let go if that one can have done all of it.

Somebody may keep waking up a suspect (:mod:`aegis.realtime.grip`).  He is stopped as
well and becomes a suspect himself, but as long as the other one is to stand still, he
has to, too.  If he has been writing, it takes letting that one go to tell which of
them it is.  Whoever helped the culprit shares its fate.

There may be several Aegis at work, and only one of them holds court at a time: with two
that suspend and release as they see fit, neither could tell what follows from what.  It
is whoever has suspended somebody first.  The others do not even begin, unless documents
go on being lost where they are looking and nothing is done about it.

Quiet by itself proves little: an attack may have come to its end, for want of
anything left to destroy, or merely pause.  So it has to have come together with the
suspension, and the one suspended must have done the writing itself: whoever started
a program that has ended since is no culprit.  Nor does it prove anything if somebody just
as likely has ended at that very moment.  Whoever that cannot be shown of is let
go, and watched: see step 4.  And even then the verdict can be revised for a while,
which is why nothing irreversible is based on quiet alone.

If the likeliest has ended before anybody was suspended, it may well be over.  So nobody
else is troubled, unless it goes on.

For a bystander this means standing still for a fraction of a second, or for some
seconds if the attack makes long pauses, which harms nobody and is what makes the
experiment acceptable.  It only takes place while documents are being lost.
"""

from __future__ import annotations

import time
from bisect import bisect_right
from collections import deque
from collections.abc import Callable, Iterable, Sequence
from dataclasses import replace

from ..models import ActionKind, ActionResult, ProcessVerdict
from .attribution import ProcessInfo, WriterTracker, describe_process
from .behavior import BehaviorEngine
from .responder import Responder, SuspendedProcess

__all__ = ["RUINED", "Trial"]

#: What the tracker is asked about: who ruins documents, not who writes files.
RUINED = "ruined"

#: This many documents lost while a program stands still speak for it.
ENOUGH_HARM = 3
#: A write that had already begun still gets finished.
GRACE = 0.1
#: This long without a document lost, and it has stopped - unless it is a slow one.
HAS_STOPPED = 0.2
#: How long it has to stay quiet before whoever stands still is held to be the
#: culprit, and before one that was let go by itself is held to be harmless.  Longer
#: if files were being lost slowly or in bursts.
QUIET_SEC = 1.5
PAROLE_SEC = 0.7
QUIET_LONGEST = 60.0
#: The end of it counts as brought about by a suspension this long afterwards at most
#: - or by five times the usual time between two documents.
CAUSED_WITHIN = 0.15
#: It has to come back this soon to be put down to the program that was let go, or
#: within twice the usual time between two documents - and to have been quiet for much
#: longer before.  Otherwise it may just as well have been the end of a pause.
PROMPTLY = 0.15
MUCH_LONGER = 3.0
#: Most programs suspended on suspicion: by one guess, and altogether.  The rest is
#: for somebody the evidence names later on.
MAX_GUESSED = 4
MAX_HELD = 5
#: More if it has become this much slower since they were stopped: then some of them are
#: behind it, along with somebody who is still running.
MUCH_SLOWER = 1.5
MAX_ACCOMPLICES = 12
#: Whoever has written less than this in all is not the one ruining documents.
WROTE_NOTHING = 1024
#: How long somebody cleared is not suspected again on numbers alone: this long for the
#: first time, and twice as long with each time after that.  It may have been a mistake.
CLEARED_SEC = 5.0
CLEARED_LONGEST = 60.0
#: How long after a verdict its reasons may still turn out to be wrong.
REOPEN_SEC = 60.0
#: If it goes on for this long without anybody to accuse, whoever was found guilty before
#: is let go.
STILL_NOBODY = 1.0

#: Another Aegis that sees the same as we do has done something about it by then.
LEAVE_IT_SEC = 1.0

#: The clock that files are stamped with is up to so much behind.
_TICK = 0.01

Who = tuple[int, float]                      # pid and start time


class Trial:
    """Keeps an eye on programs suspended on circumstantial evidence.

    *complete* adds what is known about a program itself to a verdict.  *known_until*
    tells the moment up to which every change has been looked at: news takes its time,
    and that none has come in does not mean that nothing has happened.
    """

    def __init__(
        self,
        tracker: WriterTracker,
        behavior: BehaviorEngine,
        responder: Responder,
        *,
        complete: Callable[[ProcessVerdict], None] = lambda verdict: None,
        known_until: Callable[[], float] = time.time,
    ) -> None:
        self._tracker = tracker
        self._behavior = behavior
        self._responder = responder
        self._complete = complete
        self._known_until = known_until
        # path -> when, by whom, and was that one seen with it?
        self._harm: dict[str, tuple[float, int | None, bool]] = {}
        self._in_order: list[float] | None = []                 # the times, sorted
        self._first_stop = 0.0                # when this trial began,
        self._pace_at_first = 0.0             # and how fast it went until then
        self._last_stop = 0.0                 # when somebody was last suspended or ended
        self._stops: deque[tuple[Who, float]] = deque(maxlen=64)
        self._releases: deque[float] = deque([0.0], maxlen=64)
        self._found_at = 0.0                  # when somebody was last found guilty
        self._guilty: dict[Who, float] = {}   # everybody who was, and when
        self._seen: dict[Who, bool] = {}      # who stood still last time, and on trial?
        self._elsewhere: set[Who] = set()     # those among them whom another Aegis examines
        self._charges: dict[Who, ProcessVerdict] = {}
        self._alibi: set[Who] = set()         # stood still while it went on
        self._harmless: set[Who] = set()      # let go by itself, and nothing happened
        self._parole: Who | None = None       # the only one that was let go last time,
        self._quiet_before = 0.0              # how long it had been quiet by then,
        self._quiet_by_itself = False         # and was that not our doing?
        # With whom it came back once already: when, and after how long a quiet.
        self._came_back: dict[Who, tuple[float, float]] = {}
        self._one_by_one = False              # letting several go at once went wrong
        self._patience = 1.0                  # grows with every coincidence
        self._cleared: dict[Who, tuple[float, float]] = {}     # since when, and for how long
        self._convicted: dict[Who, float] = {}          # because it became quiet
        # But then it started again without them: when they were convicted, and since when.
        self._doubted: dict[Who, tuple[float, float]] = {}
        # Whoever is held to be behind it although he had ended by himself, and when that was.
        self._over: tuple[ProcessInfo, float] | None = None
        # Since when there has been nobody left to accuse, and when that was last so.
        self._nobody: tuple[float, float] | None = None

    # ------------------------------------------------------------------
    # what is known
    # ------------------------------------------------------------------
    def harm(
        self, path: str, when: float, by: int | None = None, *, seen: bool = False
    ) -> None:
        """A document was turned into noise at that moment, by *by* if that is clear.

        It is clearest if that one was *seen* with the very file.  Otherwise it is only
        about the right amount of data at about the right time.
        """
        self._harm.pop(path, None)
        self._harm[path] = (when, by, seen)
        self._in_order = None
        if len(self._harm) > 1024:
            del self._harm[next(iter(self._harm))]

    def joined(self, former: int, leader: int) -> None:
        """Both numbers stand for one program, which goes by the second from now on."""
        for path, (when, by, seen) in self._harm.items():
            if by == former:
                self._harm[path] = (when, leader, seen)

    def charge(self, verdict: ProcessVerdict) -> None:
        """Somebody is about to be suspended because the evidence names him."""
        if verdict.pid is not None:
            self._charges[(verdict.pid, verdict.created)] = _copy_of(verdict)

    def clock_put_back(self, seconds: float) -> None:
        """Nothing timed by the clock on the wall can be compared with what comes next."""
        self._harm.clear()
        self._in_order = None
        self._last_stop -= seconds
        self._first_stop -= seconds
        self._found_at -= seconds
        self._releases = deque((when - seconds for when in self._releases), maxlen=64)
        self._stops = deque(((who, when - seconds) for who, when in self._stops), maxlen=64)
        for known in (self._convicted, self._guilty):
            for who in known:
                known[who] -= seconds
        if self._over is not None:
            self._over = self._over[0], self._over[1] - seconds
        self._nobody = None
        self._cleared = {who: (t - seconds, span) for who, (t, span) in self._cleared.items()}
        self._doubted = {w: (t - seconds, d - seconds) for w, (t, d) in self._doubted.items()}
        self._came_back = {who: (t - seconds, gap) for who, (t, gap) in self._came_back.items()}

    @property
    def in_progress(self) -> bool:
        """Have we suspended somebody without finding him guilty yet?"""
        return bool(self._on_trial())

    def _on_trial(self) -> list[SuspendedProcess]:
        if not self._responder.holding:
            return []
        return [
            record for record in self._responder.suspended()
            if record.presumed and _who(record) not in self._doubted
            and not self._responder.is_examined_elsewhere(record)
        ]

    def should_join(self, pid: int) -> bool:
        """Does the evidence name *pid* more often than anybody on trial?

        Then it has to join them right away, whoever has been guessed to be behind it.
        """
        held = self._on_trial()
        return self._places_taken(held) < MAX_HELD and self._named(pid) > max(
            (self._named(record.pid) for record in held), default=0
        )

    def _places_taken(self, held: Iterable[SuspendedProcess]) -> int:
        """Whoever was only stopped along with somebody does not count: helpers, and what
        a suspect has started.  There can be as many of them as somebody likes."""
        return sum(
            1 for record in held
            if record.presumed and not record.companion and _who(record) not in self._doubted
        )

    @staticmethod
    def _helpers(
        suspect: SuspendedProcess, held: Sequence[SuspendedProcess]
    ) -> list[SuspendedProcess]:
        """Those who would wake it up as soon as they were let go themselves."""
        found: list[SuspendedProcess] = []
        names = {_who(suspect), *suspect.formerly}
        while more := [
            record for record in held
            if record is not suspect and not any(record is other for other in found)
            and not names.isdisjoint(record.wakes)
        ]:
            found += more                     # and those who would wake up these
            names.update(who for record in more for who in (_who(record), *record.formerly))
        return found

    def _could_be_the_one(self, helper: SuspendedProcess) -> bool:
        """Has he written anything himself, or is waking others all he does?"""
        return self._tracker.written_by(
            helper.pid, self._first_stop - QUIET_LONGEST
        ) >= WROTE_NOTHING

    def _named(self, pid: int) -> int:
        """How many of the lost documents the evidence puts down to *pid*."""
        return sum(1 for _when, by, _seen in self._harm.values() if by == pid)

    def _seen_at_it(self, pid: int) -> int:
        """How many of them it was seen with."""
        return sum(1 for _when, by, seen in self._harm.values() if seen and by == pid)

    def _harm_since(self, moment: float, now: float) -> int:
        """Documents lost since then.  Later than *now* means a clock that is not ours."""
        times = self._times(until=now + 1.0)
        return len(times) - bisect_right(times, moment)

    @property
    def _last_change(self) -> float:
        """Since when exactly those who stand still now have been doing so."""
        return max(self._last_stop + GRACE, self._releases[-1] - _TICK)

    def explained(self, now: float) -> bool:
        """Is everything lost so far the work of somebody already suspended?

        What was lost before that moment is put down to them.  News of it may well
        arrive afterwards, and is no reason to turn on anybody else.
        """
        self._standing_still()
        return (
            bool(self._last_stop)
            and self._harm_since(self._last_stop + GRACE, now) < ENOUGH_HARM
        ) or bool(self._elsewhere) and now - self._last_change < LEAVE_IT_SEC

    def _standing_still(self) -> list[SuspendedProcess]:
        """Everybody suspended, while keeping track of when somebody was last stopped.

        Being ended counts as well, whoever did it: the user, or we ourselves with a
        culprit that kept being woken up.  It may have gone on until that very moment.
        Not so if the user has let one go: that says nothing about the others.
        """
        records = self._responder.suspended()
        for record in records:
            for former in record.formerly:
                self._goes_by(former, _who(record))
        here = {_who(record): record.presumed for record in records}
        if records and not self._seen:
            self._first_stop, self._pace_at_first = min(record.since for record in records), 0.0
            if self._first_stop - max(self._last_stop, self._releases[-1]) > REOPEN_SEC:
                self._start_afresh()
        gone = self._seen.keys() - here.keys()
        # Another Aegis knows what it is doing.  If one it had suspended has gone, that one
        # was let go, as a rule: whoever is found guilty stays.
        gone_elsewhere, gone = gone & self._elsewhere, gone - self._elsewhere
        self._elsewhere = {
            _who(record) for record in records
            if record.presumed and self._responder.is_examined_elsewhere(record)
        }
        if gone_elsewhere or any(self._responder.is_let_go(*who) for who in gone):
            self._releases.append(time.time())
        elif gone:
            self._last_stop = self._found_at = max(self._last_stop, time.time())
            self._guilty.update(dict.fromkeys(gone, self._found_at))
        # Also one who never was on trial: caught in the act, or by another Aegis.
        for who, on_trial in here.items():
            if not on_trial and self._seen.get(who, True):
                self._guilty[who] = self._found_at = time.time()
        self._seen = here
        for record in records:
            # Again and again, if somebody keeps waking it up.
            if (_who(record), record.since) not in self._stops:
                self._stops.append((_who(record), record.since))
        self._last_stop = max([self._last_stop, *(record.since for record in records)])
        return records

    def _start_afresh(self) -> None:
        """This is about another attack.  Who had no hand in the last one may be behind it."""
        self._alibi.clear()
        self._harmless.clear()
        self._came_back.clear()
        self._parole, self._one_by_one, self._patience = None, False, 1.0

    def _goes_by(self, former: Who, now: Who) -> None:
        """The process a program was known by has ended, but others carry on."""
        for known in (
            self._seen, self._charges, self._cleared, self._convicted, self._came_back,
            self._guilty, self._doubted,
        ):
            if former in known:
                known[now] = known.pop(former)
        for group in (self._alibi, self._harmless):
            if former in group:
                group.remove(former)
                group.add(now)
        if self._parole == former:
            self._parole = now
        self._stops = deque(
            ((now if who == former else who, when) for who, when in self._stops), maxlen=64
        )
        self.joined(former[0], now[0])

    @property
    def cleared(self) -> set[Who]:
        """Programs shown not to be behind it."""
        now = time.time()
        self._cleared = {
            who: (when, span) for who, (when, span) in self._cleared.items()
            if now - when < span + REOPEN_SEC
        }
        return {who for who, (when, span) in self._cleared.items() if now - when < span}

    def _pace(self) -> float:
        """Seconds from one document to the next, before anybody was stopped."""
        before = self._times(until=self._last_stop + GRACE)[-10:]
        return (before[-1] - before[0]) / (len(before) - 1) if len(before) > 1 else 0.0

    def _much_slower(self, now: float) -> bool:
        """Are documents still being lost, but far fewer than before anybody was stopped?"""

        def pace(times: list[float]) -> float:
            """From one document to the next, leaving out the pauses attacks like to make."""
            gaps = sorted(after - before for before, after in zip(times, times[1:]))
            gaps = gaps[: len(gaps) - len(gaps) // 10]
            return sum(gaps) / len(gaps)

        times = self._times(until=now + 1.0)
        before = [when for when in times if when <= self._first_stop + GRACE][-40:]
        since = [when for when in times if when > self._last_change]
        if len(before) >= 2 * ENOUGH_HARM:    # not everything is remembered for ever
            self._pace_at_first = pace(before)
        return (
            len(since) >= ENOUGH_HARM and self._pace_at_first > 0.0
            and pace(since) >= MUCH_SLOWER * self._pace_at_first
        )

    def _times(self, until: float) -> list[float]:
        if self._in_order is None:
            self._in_order = sorted(when for when, _by, _seen in self._harm.values())
        return self._in_order[: bisect_right(self._in_order, until)]

    def _longest_pause(self) -> float:
        """Between two documents of this attack, as far as it was not our doing.

        If it goes on without anybody having been let go, whoever is behind it has been
        running all along.  Otherwise at least since somebody was let go for the last time.
        """
        now = time.time()
        times = self._times(until=now)
        times = times[bisect_right(times, now - QUIET_LONGEST) :]
        releases = sorted(self._releases)
        longest = 0.0
        for before, after in zip(times, times[1:]):
            if after - before > longest:      # or it does not matter what happened in between
                last = bisect_right(releases, after)
                longest = max(
                    longest, after - (max(before, releases[last - 1]) if last else before)
                )
        return longest

    def _quiet_for(self, now: float) -> float:
        """Not a single document lost for this long, with the same ones standing still."""
        return min(now, self._known_until()) - max(
            [self._last_change, *self._times(until=now)[-1:]]
        )

    def _quiet_needed(self, usually: float, suspect: Who | None = None) -> float:
        """How long it has to stay quiet to mean something.

        If it was the end of a pause that made it come back with this *suspect*, whoever is
        behind it is still running, and will go on within that time.
        """
        _when, pause = self._came_back.get(suspect, (0.0, 0.0)) if suspect else (0.0, 0.0)
        return min(
            max(
                usually * self._patience, self._pace() * 5, self._longest_pause() * 1.5, pause * 1.5
            ),
            QUIET_LONGEST,
        )

    # ------------------------------------------------------------------
    # drawing conclusions
    # ------------------------------------------------------------------
    def review(self, now: float) -> list[ActionResult]:
        """Draw conclusions from what has happened since anybody was stopped or let go."""
        everybody = self._standing_still()
        results = self._after_a_while(everybody, now)
        if results:
            return results
        if self._over is not None:
            late, when = self._over
            if self._harm_since(when + GRACE, now) >= ENOUGH_HARM:
                self._over = None
                if now - when < REOPEN_SEC:                  # so it was not him
                    self._guilty.pop((late.pid, late.created), None)
                    self._behavior.disown(late.pid)
            elif min(now, self._known_until()) - when < REOPEN_SEC:
                # Most of what is done in no time comes to light only after he has been named.
                self._behavior.adopt(late)
        if self._last_stop > self._releases[-1] or self._parole in self._seen:
            self._parole = None               # somebody has been stopped since then
        goes_on = self._harm_since(self._last_change, now) >= ENOUGH_HARM
        if goes_on and self._parole is not None:
            who, self._parole = self._parole, None
            self._one_by_one = True
            if self._came_back_with_it():
                return self._caught(who, now)
            self._patience = min(self._patience * 2, 16.0)       # a pause, perhaps
        if goes_on:
            self._doubt(everybody, now)
        held = self._on_trial()
        if not held:
            if self._quiet_for(now) >= self._quiet_needed(PAROLE_SEC):
                self._parole = None
            return self._settle_doubts(everybody, goes_on, now)
        if self._found_at > max(record.since for record in held):
            # One that kept being woken up, for instance.  If these had a hand in it as
            # well, it will not take long to find out.
            return self._let_go(held, "za niszczeniem plików stał inny program")
        if goes_on:
            return self._it_goes_on(held, now)
        if self._parole is not None:
            if self._quiet_for(now) < self._quiet_needed(PAROLE_SEC):
                return []
            who, self._parole = self._parole, None
            if self._came_back_with_it():     # one document or two, and then the next pause
                return self._caught(who, now)
            self._harmless.add(who)
        results = self._excuse_the_idle(held, now)
        if results:
            return results
        suspect = min(held, key=self._suspicion())
        helpers = self._helpers(suspect, held)
        others = len(held) - 1 - len(helpers)
        if others or any(self._could_be_the_one(helper) for helper in helpers):
            if self._quiet_for(now) < max(HAS_STOPPED, self._pace() * (ENOUGH_HARM + 1)):
                return []
            if others and not self._one_by_one:
                return self._leave_one(suspect, helpers, held, now)
            return self._try_one(held, now)
        if self._quiet_for(now) < self._quiet_needed(QUIET_SEC, _who(suspect)):
            return []
        return self._conclude(suspect, now)

    def _excuse_the_idle(
        self, held: Iterable[SuspendedProcess], now: float
    ) -> list[ActionResult]:
        """Of those who were only stopped along with somebody, most have not done anything:
        the jobs in a terminal, say.  They need not wait for what comes of all this."""
        if self._quiet_for(now) < HAS_STOPPED:
            return []                         # what they have written may still be coming in
        results = []
        for record in held:
            if record.companion and not record.wakes and not self._could_be_the_one(record):
                self._behavior.disown(record.pid)
                self._seen.pop(_who(record), None)
                results.append(self._responder.release(record.pid, "sam niczego nie zapisał"))
        return results

    def _it_goes_on(self, held: Sequence[SuspendedProcess], now: float) -> list[ActionResult]:
        """In spite of everybody who stands still: somebody else has to join them."""
        if self._releases[-1] > self._last_stop:
            self._one_by_one = True           # one of those we let go, no idea which
        self._harmless.clear()                # they are running, so it may be one of them
        # Somebody being woken up all the time may have gone on himself.
        still = [record for record in held if not record.restless]
        for record in still:
            self._alibi.add(_who(record))
            self._behavior.disown(record.pid)
        several = self._much_slower(now)
        results = self.accuse_next(now, at_most=MAX_ACCOMPLICES if several else MAX_HELD)
        if results:
            return results
        if len(still) < len(held):
            return []
        if several:
            # Letting them go would make it worse, and clearing them would be wrong.
            if now - self._first_stop < QUIET_LONGEST:
                return []
        else:
            for record in held:
                _when, before = self._cleared.get(_who(record), (0.0, CLEARED_SEC / 2))
                self._cleared[_who(record)] = now, min(before * 2, CLEARED_LONGEST)
        return self._let_go(
            held, "pliki niszczą się dalej, choć ten program stoi - to nie jego sprawka"
        )

    def _leave_one(
        self, suspect: SuspendedProcess, helpers: Sequence[SuspendedProcess],
        held: Sequence[SuspendedProcess], now: float,
    ) -> list[ActionResult]:
        """It is quiet with all of them standing still.  Is it with the likeliest alone?"""
        stay = {_who(record) for record in (suspect, *helpers)}
        others = [record for record in held if _who(record) not in stay]
        self._put_down_to(suspect)
        return self._let_go(others, f"bardziej podejrzany jest {suspect.label}", now)

    def _try_one(self, held: Sequence[SuspendedProcess], now: float) -> list[ActionResult]:
        """The same, but with the least suspicious one running and all others not.

        Helpers have to wait until nobody is left whom they would wake up.
        """
        helpers = {
            _who(helper) for record in held for helper in self._helpers(record, held)
        }
        free = [record for record in held if _who(record) not in helpers] or held
        candidate = max(free, key=self._suspicion())
        # It has to be quiet beyond doubt first, or what comes next means nothing.
        _when, pause = self._came_back.get(_who(candidate), (0.0, 0.0))
        if self._quiet_for(now) < min(
            max(MUCH_LONGER * GRACE, self._longest_pause() * 1.5, pause * 1.5), QUIET_LONGEST
        ):
            return []
        return self._let_go([candidate], "sprawdzam podejrzanych po kolei", now)

    def _conclude(self, record: SuspendedProcess, now: float) -> list[ActionResult]:
        """It has been quiet for long enough with only this one standing still."""
        if not self._became_quiet_with(record):
            self._patience = min(self._patience * 2, 16.0)
            results = self._let_go(
                [record], "niszczenie plików ustało z innego powodu niż jego wstrzymanie", now
            )
            if (rival := self._ended_just_then(record)) is not None:
                self._put_down_to_the_late(rival, record.since)
            return results
        self._convicted[_who(record)] = now
        return self._found(record, beyond_doubt=False)

    def _after_a_while(
        self, everybody: Sequence[SuspendedProcess], now: float
    ) -> list[ActionResult]:
        """It has stayed quiet ever since the verdict, so that will not be revised."""
        results: list[ActionResult] = []
        for record in everybody:
            if now - self._convicted.get(_who(record), now) >= REOPEN_SEC:
                del self._convicted[_who(record)]
                results += self._responder.confirm(record.pid)
        if results:
            self._standing_still()
        return results

    def _became_quiet_with(self, record: SuspendedProcess) -> bool:
        """Did it stop when this one was suspended, neither before nor after?"""
        who = _who(record)
        if who in self._alibi or record.wakes and not self._could_be_the_one(record):
            return False
        before = self._times(until=record.since + GRACE)
        first = max(before[0], record.since - QUIET_LONGEST) if before else record.since
        if self._tracker.merely_started_it(record.pid, first, record.since + GRACE):
            return False                      # what it had started may simply have ended
        if self._seen_at_it(record.pid) >= ENOUGH_HARM:
            return True                       # caught in the act in any case
        return bool(before) and self._explains(
            before[-1], (when for stopped, when in self._stops if stopped == who)
        ) and self._ended_just_then(record) is None

    def _explains(self, last: float, stops: Iterable[float], *, within: float = 0.0) -> bool:
        """Is one of these why no document was lost any more after the *last* one?

        Or may it be, if they are only known to within that many seconds?
        """
        soon = max(CAUSED_WITHIN, self._pace() * 5)
        return any(last - GRACE <= stop <= last + soon + within for stop in stops)

    def _ended_just_then(self, record: SuspendedProcess) -> ProcessInfo | None:
        """Somebody just as likely to be behind it who has ended when it became quiet.

        It would have, then, whoever was suspended.
        """
        before = self._times(until=record.since + GRACE)
        if not before or self._seen_at_it(record.pid) >= ENOUGH_HARM:
            return None
        for rival in self._tracker.rivals(record.pid, RUINED):
            who = rival.pid, rival.created
            ended = self._tracker.when_ended(rival.pid)
            if who in self._alibi or who in self._harmless or ended is None:
                continue
            if any(
                stopped == who and ended[0] - GRACE <= when <= ended[1] + GRACE
                for stopped, when in self._stops
            ):
                continue                      # it was us who put an end to what he was doing
            if self._explains(before[-1], [ended[1]], within=ended[1] - ended[0]):
                return rival
        return None

    def _put_down_to_the_late(self, who: ProcessInfo, when: float) -> None:
        """He is held to be behind it unless it goes on, although he had ended by himself."""
        self._behavior.adopt(who)
        self._over = who, when
        self._guilty[(who.pid, who.created)] = self._found_at = time.time()

    def _came_back_with_it(self) -> bool:
        """Did it start again as soon as one was let go, after a much longer quiet?"""
        release = self._releases[-1]
        times = self._times(until=float("inf"))
        since = times[bisect_right(times, release - _TICK) :]
        if not since:
            return False
        took = since[0] - release
        return (
            took <= max(PROMPTLY, self._pace() * 2)
            and self._quiet_before >= MUCH_LONGER * max(took, GRACE)
        )

    def _caught(self, who: Who, now: float) -> list[ActionResult]:
        """Stop it again; as a rule there is nothing more to find out about it."""
        release = self._releases[-1]
        results = [
            r for r in self._responder.handle_process_threat(_copy_of(self._charges[who]))
            if r.kind is ActionKind.SUSPEND_PROCESS
        ]
        record = next(
            (r for r in self._standing_still() if who in (_who(r), *r.formerly)), None
        )
        if record is None:
            return results                    # it is gone, and with it the trouble
        if self._quiet_by_itself and now - self._came_back.get(who, (0.0, 0.0))[0] > REOPEN_SEC:
            times = self._times(until=float("inf"))
            back = bisect_right(times, release - _TICK)
            self._came_back[who] = now, times[back] - times[back - 1] if back else 0.0
            self._patience = 1.0
            return results
        return results + self._found(record)

    def _found(
        self, record: SuspendedProcess, *, beyond_doubt: bool = True
    ) -> list[ActionResult]:
        """This is the culprit.  Everybody else is let go."""
        self._put_down_to(record, since=max(
            (
                other.since + GRACE for other in self._responder.suspended()
                if _who(other) in self._doubted
                and not self._could_have_done_it([_who(record)], other)
            ), default=0.0,
        ))
        others = self._join_helpers(record, self._on_trial())
        self._start_afresh()
        evidence = self._behavior.verdict_for(record.pid)
        if evidence is not None:
            evidence = _copy_of(evidence)
            self._complete(evidence)
        results = self._responder.confirm(
            record.pid, beyond_doubt=beyond_doubt, evidence=evidence
        )
        self._standing_still()
        return results + self._let_go(others, f"za niszczeniem plików stał {record.label}")

    def _join_helpers(
        self, culprit: SuspendedProcess, held: Sequence[SuspendedProcess]
    ) -> list[SuspendedProcess]:
        """Whoever would not let it stand still belongs to it.  Returns all the others."""
        helpers = self._helpers(culprit, held)
        self._responder.share_fate(culprit.pid, [helper.pid for helper in helpers])
        for helper in helpers:
            self._seen.pop(_who(helper), None)
        stay = {_who(record) for record in (culprit, *helpers)}
        return [record for record in held if _who(record) not in stay]

    def _doubt(self, everybody: Sequence[SuspendedProcess], now: float) -> None:
        """It became quiet when they were suspended, but now it goes on without them."""
        self._convicted = {w: t for w, t in self._convicted.items() if now - t < REOPEN_SEC}
        for record in everybody:
            if not record.restless and _who(record) in self._convicted:
                self._doubted[_who(record)] = self._convicted.pop(_who(record)), now
                self._behavior.disown(record.pid)        # it counts against whoever is next
                self._responder.reconsider(
                    record.pid, "pliki niszczą się dalej, choć ten program stoi"
                )

    def _settle_doubts(
        self, everybody: Sequence[SuspendedProcess], goes_on: bool, now: float
    ) -> list[ActionResult]:
        """Has somebody been found guilty wrongly, or are there two of them?

        They stay where they are until it is known who went on.  If that one has not
        written anything before they were stopped, there are two.
        """
        doubted = [record for record in everybody if _who(record) in self._doubted]
        self._doubted = {_who(record): self._doubted[_who(record)] for record in doubted}
        if not doubted:
            return []
        since = min(when for _convicted, when in self._doubted.values())
        found = [who for who, when in self._guilty.items() if when > since]
        if not found:
            if goes_on:
                results = self.accuse_next(now)
                if results or now - since < STILL_NOBODY:
                    return results
            elif self._quiet_for(now) < self._quiet_needed(QUIET_SEC):
                return []
            # Whoever it is, he cannot be seen, and may have been there all along.
            self._doubted.clear()
            return self._let_go(doubted, "pliki niszczyły się dalej, choć ten program stał", now)
        results, wrongly = [], []
        for record in doubted:
            if self._could_have_done_it(found, record):
                del self._doubted[_who(record)]
                wrongly.append(record)
            else:
                results += self._guilty_all_the_same(record)
        return results + self._let_go(wrongly, "za niszczeniem plików stał inny program", now)

    def _guilty_all_the_same(
        self, record: SuspendedProcess, *, ask: bool = False
    ) -> list[ActionResult]:
        self._convicted[_who(record)], _since = self._doubted.pop(_who(record))
        self._seen[_who(record)] = False      # this is no news
        info = describe_process(record.pid)
        if info is not None:
            self._behavior.adopt(info)        # what nobody else has been found to have done
        return self._responder.confirm(record.pid, ask=ask, beyond_doubt=False)

    def _could_have_done_it(self, found: Iterable[Who], record: SuspendedProcess) -> bool:
        """What this *record* is about, that is: did they write anything before then?"""
        return any(
            self._tracker.written_by(pid, record.since - QUIET_LONGEST, record.since)
            >= WROTE_NOTHING for pid, _created in found
        )

    def _put_down_to(self, record: SuspendedProcess, *, since: float = 0.0) -> None:
        """Whatever anybody else was blamed for was the work of this one, too.

        All *since* then, that is, and not what others have been found guilty of.
        """
        spared = {pid for pid, _created in self._convicted} - {record.pid}
        if not since:
            spared.add(record.pid)
        for pid in self._behavior.suspected_of_ruin():
            if pid not in spared:
                self._behavior.disown(pid)
        info = describe_process(record.pid)
        if info is not None:
            self._behavior.adopt(info, since)

    def _suspicion(self) -> Callable[[SuspendedProcess], tuple[object, ...]]:
        """The lower, the likelier: with whom it came back once already; whom the evidence
        names outright; failing that, whose numbers fit best."""
        order = {pid: place for place, pid in enumerate(self._tracker.likelihood(RUINED))}
        return lambda record: (
            _who(record) in self._alibi, _who(record) not in self._came_back,
            -self._named(record.pid),
            order.get(record.pid, len(order)), -record.since, record.pid,
        )

    def close(self, now: float) -> list[ActionResult]:
        """Protection is being switched off: come to a conclusion right away.

        Nobody may be left standing still on mere suspicion once there is nobody to
        clear them.  Only the likeliest one stays, if that did put an end to it.
        """
        results: list[ActionResult] = []
        for record in self._standing_still():
            if _who(record) in self._doubted:
                results += self._guilty_all_the_same(record, ask=True)
        held = self._on_trial()
        if not held:
            return results
        guilty = min(held, key=self._suspicion())
        quiet = self._harm_since(self._last_change, now) < ENOUGH_HARM
        if quiet and self._became_quiet_with(guilty):
            held = self._join_helpers(guilty, held)
            results += self._responder.confirm(guilty.pid, ask=True, beyond_doubt=False)
        return results + self._let_go(
            held, "wyłączono ochronę, a były przeciw niemu tylko poszlaki"
        )

    # ------------------------------------------------------------------
    # stopping and letting go
    # ------------------------------------------------------------------
    def accuse_next(self, now: float, *, at_most: int = MAX_HELD) -> list[ActionResult]:
        """Suspend the likeliest programs that have not been considered yet.

        For when documents are being lost and the evidence names nobody.
        """
        if ActionKind(self._responder.process_action) not in (
            ActionKind.SUSPEND_PROCESS, ActionKind.KILL_PROCESS
        ):
            return []
        if self._parole is not None:
            return []                         # we are about to see what comes of that
        held = self._responder.suspended()
        room = min(MAX_GUESSED, at_most - self._places_taken(held))
        if room <= 0 or self.explained(now):
            return []
        passed_over = {record.pid for record in held}
        passed_over |= {pid for pid, _created in self.cleared | self._harmless}
        while everybody := self._tracker.suspects(passed_over, RUINED):
            suspects = [
                suspect for suspect in everybody
                if not self._responder.is_let_go(suspect.pid, suspect.created)
            ]
            if not suspects:
                return []                     # the user's own doing, so nobody else's
            for suspect in suspects:
                ended = self._tracker.when_ended(suspect.pid)
                if ended is None:
                    continue
                if self._harm_since(ended[1] + GRACE, now) < ENOUGH_HARM:
                    self._last_stop = max(self._last_stop, ended[1])
                    self._put_down_to_the_late(suspect, ended[1])
                    return []
                passed_over.add(suspect.pid)
            suspects = [suspect for suspect in suspects if suspect.pid not in passed_over][:room]
            if not suspects:
                continue
            passed_over |= {suspect.pid for suspect in suspects}
            results = self._suspend_all(suspects)
            if results:
                self._standing_still()
                return results
        self._point_out_the_go_between(now)
        return []

    def _point_out_the_go_between(self, now: float) -> None:
        """Nobody is left who could be put to the test.  Is there somebody who cannot be?

        Whoever serves a drive (:mod:`aegis.realtime.drives`) writes what others have him
        write.  If none of those turns up for a while, it may be his own work after all, and
        the user is the only one who can do anything about that.
        """
        since, last = self._nobody or (now, now)
        if now - last > STILL_NOBODY:
            since = now                       # that was another time
        self._nobody = since, now
        who = self._tracker.go_between(RUINED)
        if who is not None and now - since >= STILL_NOBODY:
            self._behavior.adopt(who)

    def _suspend_all(self, suspects: Iterable[ProcessInfo]) -> list[ActionResult]:
        """The same charges against each of them: it could be the work of any."""
        results: list[ActionResult] = []
        charges: ProcessVerdict | None = None
        for suspect in suspects:
            if self._responder.serves_a_drive(suspect.pid):
                continue                      # only found out now, see _point_out_the_go_between()
            if charges is None:
                self._behavior.adopt(suspect)
                seen = self._behavior.verdict_for(suspect.pid)
                if seen is None:
                    continue
                verdict = _copy_of(seen)
            else:
                verdict = replace(
                    _copy_of(charges), pid=suspect.pid, process=suspect.name,
                    cmdline=suspect.cmdline, created=suspect.created,
                )
            pristine = _copy_of(verdict)
            self._complete(verdict)
            verdict.circumstantial = self._behavior.is_circumstantial(verdict)
            self._charges[(suspect.pid, suspect.created)] = _copy_of(verdict)
            outcome = self._responder.handle_process_threat(verdict)
            if any(r.ok and r.kind is ActionKind.SUSPEND_PROCESS for r in outcome):
                results += outcome
                charges = charges or pristine
            elif charges is None:
                # Not one we may touch - part of the desktop, say, or let go by the user.
                self._behavior.disown(suspect.pid)
        if len(self._charges) > 256:
            self._charges = {_who(r): self._charges[_who(r)] for r in self._on_trial()
                             if _who(r) in self._charges}
        return results

    def _let_go(
        self, records: Sequence[SuspendedProcess], why: str, now: float | None = None
    ) -> list[ActionResult]:
        """Let them go on.  With *now* it is part of the experiment."""
        if not records:
            return []
        if now is not None:
            self._parole = _who(records[0]) if len(records) == 1 else None
            if self._parole not in self._charges:
                self._parole = None           # a helper: nothing would follow from it
            harm = self._times(until=now)
            self._quiet_before = now - max([self._last_stop, *harm[-1:]])
            self._quiet_by_itself = not harm or not self._explains(
                harm[-1], (when for _who, when in self._stops)
            )
        results = []
        for record in records:
            self._behavior.disown(record.pid)
            self._seen.pop(_who(record), None)
            results.append(self._responder.release(record.pid, why))
        self._releases.append(time.time() if now is None else now)
        return results


def _who(record: SuspendedProcess) -> Who:
    return (record.pid, record.created)


def _copy_of(verdict: ProcessVerdict) -> ProcessVerdict:
    return replace(
        verdict, detections=list(verdict.detections), touched_paths=list(verdict.touched_paths)
    )
