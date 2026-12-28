"""Finding the culprit by experiment - and letting bystanders go."""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import time

import pytest

from aegis.models import (
    ActionKind,
    BehaviorEvent,
    BehaviorKind,
    Detection,
    DetectionLayer,
    Severity,
)
from aegis.realtime import trial as module
from aegis.realtime.attribution import describe_process
from aegis.realtime.behavior import BehaviorEngine
from aegis.realtime.responder import Responder, SuspendedProcess
from aegis.realtime.trial import Trial
from conftest import process_state


class GuessingTracker:
    """Suspects in a fixed order of likelihood; by default only one stands out."""

    def __init__(self, *suspects) -> None:
        self.order = list(suspects)
        self.alike = 1                       # how many the numbers cannot tell apart
        self.only_started: set[int] = set()  # what wrote the files, and ended since
        self.written: dict[int, int] = {}    # pid -> bytes
        self.was_there: set[int] = set()     # who had written something before, too
        self.ended: dict[int, float] = {}    # pid -> when
        self.server = None                   # writes it for others, and cannot be stopped

    def suspects(self, exclude=(), topic=""):
        return [who for who in self.order if who.pid not in set(exclude)][: self.alike]

    def rivals(self, pid, topic=""):
        return [who for who in self.order[: self.alike] if who.pid != pid]

    def when_ended(self, pid):
        return (self.ended[pid] - 0.1, self.ended[pid]) if pid in self.ended else None

    def likelihood(self, topic=""):
        return [who.pid for who in self.order]

    def go_between(self, topic=""):
        return self.server

    def merely_started_it(self, pid, begin, end):
        return pid in self.only_started

    def written_by(self, pid, since, until=None):
        if until is not None:
            return 50_000 if pid in self.was_there else 0
        return self.written.get(pid, 0)


@pytest.fixture()
def programs():
    """Three ordinary programs, minding their own business."""
    started = [subprocess.Popen(["sleep", "60"]) for _ in range(3)]
    yield [describe_process(process.pid) for process in started]
    for process in started:
        process.kill()
        process.wait(5)


@pytest.fixture()
def court(config, bus, programs):
    engine = BehaviorEngine(config, bus)
    responder = Responder(config, bus, None)
    tracker = GuessingTracker(*programs)
    # Everything is known at once, unless a test says otherwise.
    trial = Trial(tracker, engine, responder, known_until=lambda: float("inf"))

    class Court:
        def __init__(self) -> None:
            self.engine, self.responder, self.trial, self.tracker = engine, responder, trial, tracker
            self.bus, self.lost = bus, 0

        def documents_lost(
            self, count: int, when: float | None = None, by=None, seen: bool = False
        ) -> None:
            """Files turned into noise by nobody knows whom, unless *by* says."""
            if when is None:
                time.sleep(module.GRACE + 0.03)        # clearly after the last suspension
                when = time.time()
            for _ in range(count):
                self.lost += 1
                path = f"/dom/umowa{self.lost}.docx"
                engine.observe(
                    BehaviorEvent(
                        kind=BehaviorKind.FILE_MODIFY, path=path, size=5000, entropy=7.95,
                        timestamp=when, pid=by.pid if by else None,
                        process=by.name if by else "",
                        extra={"fits_name": False, "create_time": by.created if by else 0.0},
                    )
                )
                assert engine.spoiled(path, by.pid if by else None)
                trial.harm(path, when, by.pid if by else None, seen=seen)

        def attack(self) -> float:
            """Twelve documents, the last one just now."""
            now = time.time()
            for number in range(12):
                self.documents_lost(1, now - 0.6 + number * 0.05)
            return now

        def stopped(self) -> list[bool]:
            """Or ordered to: on a busy machine it takes a moment to obey."""
            return [Responder._is_stopped(p.pid) for p in programs]  # noqa: SLF001

        def waiting(self) -> dict[int, bool]:
            return {record.pid: record.presumed for record in responder.suspended()}

    return Court()


# --------------------------------------------------------------------------
# One suspect
# --------------------------------------------------------------------------
def test_harm_stops_with_the_right_one(court, programs):
    court.attack()
    assert court.engine.verdict_for(None).severity is Severity.HIGH

    assert court.trial.accuse_next(time.time())
    assert court.stopped() == [True, False, False]
    assert court.waiting() == {programs[0].pid: True}, "na razie tylko na próbę"
    assert court.engine.verdict_for(None).detections == [], "obserwacje przechodzą na podejrzanego"

    now = time.time()
    assert court.trial.review(now + 0.5) == [], "za wcześnie na wniosek"
    confirmed = court.trial.review(now + 2.0)
    assert [r.kind for r in confirmed] == [ActionKind.SUSPEND_PROCESS]
    assert court.waiting() == {programs[0].pid: False}
    assert court.stopped() == [True, False, False]


def test_a_wrong_guess_is_corrected(court, programs):
    court.attack()
    court.trial.accuse_next(time.time())

    # It stands still, and yet documents keep being destroyed.
    court.documents_lost(3)
    assert court.trial.review(time.time())
    assert court.stopped() == [True, True, False]
    assert court.engine.verdict_for(programs[0].pid).detections == []

    # As soon as the news from before is in, the one with an alibi may go on.
    results = court.trial.review(time.time() + 0.6)
    assert [r.kind for r in results] == [ActionKind.RESUME_PROCESS]
    assert court.stopped() == [False, True, False]
    # Everything known so far now speaks against the second one.
    assert court.engine.verdict_for(programs[1].pid).severity is Severity.HIGH

    assert court.trial.review(time.time() + 1.2) == []
    assert court.trial.review(time.time() + 3.0)
    assert court.waiting() == {programs[1].pid: False}


def test_an_attack_that_ended_by_itself_proves_nothing(court, programs):
    """There was nothing left to destroy.  The quiet afterwards used to be put down to
    whoever had been suspended last - an innocent program, while the culprit went free."""
    now = time.time()
    for number in range(12):
        court.documents_lost(1, now - 1.6 + number * 0.05)        # over for a second
    court.trial.accuse_next(time.time())
    assert court.stopped() == [True, False, False]
    results = court.trial.review(time.time() + 2.5)
    assert [r.kind for r in results] == [ActionKind.RESUME_PROCESS]
    assert "z innego powodu" in results[0].detail
    assert court.waiting() == {} and court.stopped() == [False, False, False]
    assert court.engine.verdict_for(None).severity is Severity.HIGH, "alarm pozostaje, bez sprawcy"


def test_the_evidence_holds_even_if_the_attack_is_over(court, programs):
    """Seen with the very files, that is.  To have written about as much proves nothing."""
    now = time.time()
    for number in range(12):
        court.documents_lost(1, now - 1.6 + number * 0.05, by=programs[2], seen=number % 3 == 0)
    verdict = court.engine.verdict_for(programs[2].pid)
    verdict.circumstantial = True
    court.responder.handle_process_threat(verdict)
    court.trial.review(time.time() + 2.5)
    assert court.waiting() == {programs[2].pid: False}


def test_numbers_alone_do_not_hold_once_the_attack_is_over(court, programs):
    """An innocent program saving photos into the same folder was found guilty like that."""
    now = time.time()
    for number in range(12):
        court.documents_lost(1, now - 1.6 + number * 0.05, by=programs[2])
    verdict = court.engine.verdict_for(programs[2].pid)
    verdict.circumstantial = True
    court.responder.handle_process_threat(verdict)
    court.trial.review(time.time() + 2.5)
    assert court.waiting() == {} and court.stopped() == [False, False, False]


# --------------------------------------------------------------------------
# Whoever has ended by himself
# --------------------------------------------------------------------------
def test_nobody_is_troubled_if_the_likeliest_has_ended(court, programs):
    """Thirty documents were gone in less than a second, and so was the program.  The next
    likeliest used to be stopped, and as it was quiet from then on, found guilty."""
    first, second, _ = programs
    over = court.attack()
    court.tracker.ended[first.pid] = over
    assert court.trial.accuse_next(time.time()) == []
    assert court.trial.explained(time.time()) and court.stopped() == [False] * 3
    # It is put down to him, for the user to know.
    assert court.engine.verdict_for(first.pid).severity is Severity.HIGH
    assert len(court.engine.lost_files(first.pid)) == 12
    assert court.trial.review(time.time() + 30.0) == []

    # A document or two may still have been on the way.  But now it goes on without him.
    court.documents_lost(2)
    court.trial.review(time.time())
    assert court.trial.explained(time.time())
    court.documents_lost(1)
    court.trial.review(time.time())
    assert not court.trial.explained(time.time())
    assert court.engine.verdict_for(first.pid).detections == []
    court.trial.accuse_next(time.time())
    assert court.waiting() == {second.pid: True}, "kto skończył się wcześniej, tego nie szukamy"


def test_all_that_he_had_done_is_put_down_to_him(court, programs):
    """Three hundred documents in a tenth of a second.  The first ones that were looked at
    counted against him, and all the others against somebody unknown who "may still run"."""
    first, *_ = programs
    over = court.attack()
    court.tracker.ended[first.pid] = over
    court.trial.accuse_next(time.time())
    court.documents_lost(20, over - 0.1)
    assert court.trial.explained(time.time())
    court.trial.review(time.time())
    assert len(court.engine.lost_files(first.pid)) == 32
    assert court.engine.lost_files(None) == [] and court.stopped() == [False] * 3
    # What is lost an hour later has nothing to do with him.
    later = over + 3600.0
    court.documents_lost(1, later)
    court.trial.review(later)
    assert len(court.engine.lost_files(first.pid)) == 32


@pytest.mark.parametrize("when, guilty", [(0.0, False), (0.1, False), (-1.0, True), (1.0, True)])
def test_who_was_stopped_when_somebody_else_ended(court, programs, when, guilty):
    """It became quiet at that very moment, and it would have anyway."""
    first, second, _ = programs
    court.tracker.alike = 2
    court.attack()
    court.tracker.suspects = lambda exclude=(), topic="": [first] if not exclude else []
    court.trial.accuse_next(time.time())
    assert court.waiting() == {first.pid: True}
    court.tracker.ended[second.pid] = time.time() + when
    later = time.time() + 2.5
    results = court.trial.review(later)
    if guilty:
        assert court.waiting() == {first.pid: False}
        return
    assert [r.kind for r in results] == [ActionKind.RESUME_PROCESS]
    assert "z innego powodu" in results[0].detail and court.stopped() == [False] * 3
    assert len(court.engine.lost_files(second.pid)) == 12
    # Unless it comes back as soon as he is let go.  Then it was him after all.
    court.documents_lost(3, later + 0.05)
    court.trial.review(later + 0.06)
    assert court.waiting() == {first.pid: False}
    assert len(court.engine.lost_files(second.pid)) == 0


def test_it_was_us_who_put_an_end_to_that(court, programs):
    """One that nobody may look into counts as done when it falls silent.  So it does when
    it is suspended, and that is no excuse for the one that was stopped along with it."""
    first, second, _ = programs
    court.tracker.alike = 2
    court.attack()
    court.trial.accuse_next(time.time())
    assert court.stopped() == [True, True, False]
    court.trial.review(time.time() + 0.6)
    assert court.stopped() == [True, False, False]
    court.tracker.ended[second.pid] = time.time()
    court.trial.review(time.time() + 3.5)
    assert court.waiting() == {first.pid: False}


# --------------------------------------------------------------------------
# Several who cannot be told apart
# --------------------------------------------------------------------------
def test_all_likely_suspects_stand_still_at_once(court, programs):
    """One after another, every wrong guess would cost dozens of documents."""
    court.tracker.alike = 2
    court.attack()
    results = court.trial.accuse_next(time.time())
    assert [r.kind for r in results] == [ActionKind.SUSPEND_PROCESS] * 2
    assert court.stopped() == [True, True, False]
    assert all("poszlaki" in result.detail for result in results)

    # Only the likelier one stays for longer than it takes to hear the news.
    assert court.trial.review(time.time() + 0.1) == []
    court.trial.review(time.time() + 0.3)
    assert court.stopped() == [True, False, False]
    assert len(court.engine.lost_files(programs[0].pid)) == 12
    court.trial.review(time.time() + 2.5)
    assert court.waiting() == {programs[0].pid: False}


def test_news_that_is_still_coming_in_is_waited_for(court, programs):
    court.tracker.alike = 2
    stop = time.time()
    court.trial._known_until = lambda: stop                          # noqa: SLF001
    court.attack()
    court.trial.accuse_next(time.time())
    assert court.trial.review(time.time() + 0.6) == []
    assert court.stopped() == [True, True, False]
    # It names somebody after all, and not the one who looked likelier.
    court.documents_lost(4, time.time() - 0.3, by=programs[1])
    court.trial._known_until = lambda: stop + 60                     # noqa: SLF001
    court.trial.review(time.time() + 0.6)
    assert court.stopped() == [False, True, False]


@pytest.mark.parametrize("how", ["skazany", "zakończony"])
def test_the_others_are_let_go_once_somebody_is_found_guilty(court, programs, how):
    """The culprit was woken up over and over until it had to be ended.  An innocent
    program on trial with it was forgotten there - and found guilty, for it was quiet."""
    court.tracker.alike = 2
    court.attack()
    court.trial.accuse_next(time.time())
    court.documents_lost(1)
    court.trial.review(time.time())
    assert court.stopped() == [True, True, False]
    if how == "skazany":
        court.responder.confirm(programs[0].pid, ask=True)
    else:
        court.responder.end_suspended(programs[0].pid)
    results = court.trial.review(time.time() + 0.05)
    assert [r.kind for r in results] == [ActionKind.RESUME_PROCESS]
    assert court.stopped()[1:] == [False, False]
    assert programs[1].pid not in court.waiting()


def test_going_on_while_being_woken_up_is_no_alibi(court, programs):
    """Suspended, and yet documents are lost - but somebody keeps waking it up, so it may
    have been at it all the same.  It must not be let go for that, let alone cleared."""
    court.attack()
    court.trial.accuse_next(time.time())
    court.tracker.order = programs[:1]
    court.responder.suspended()[0].woken_at = time.time() + 0.1
    court.documents_lost(4)
    assert court.trial.review(time.time()) == []
    assert court.waiting() == {programs[0].pid: True} and not court.trial.cleared
    # Without anybody waking it up that would have been the end of the matter.
    court.responder.suspended()[0].woken_at = 0.0
    court.documents_lost(4)
    results = court.trial.review(time.time())
    assert [r.kind for r in results] == [ActionKind.RESUME_PROCESS] and court.trial.cleared


def test_the_evidence_beats_a_guess(court, programs):
    """Named while somebody else is on trial for want of a better idea."""
    first, _, third = programs
    court.attack()
    court.trial.accuse_next(time.time())
    assert not court.trial.should_join(third.pid), "nic na niego nie wskazuje"
    # A program saving files into the same folder is taken for the author now and then.
    court.documents_lost(4, time.time() - 0.25, by=first)
    court.documents_lost(3, time.time() - 0.2, by=third)
    assert not court.trial.should_join(third.pid)
    court.documents_lost(9, time.time() - 0.2, by=third)
    assert court.trial.should_join(third.pid), "ma do nich dołączyć od razu"
    verdict = court.engine.verdict_for(third.pid)
    verdict.circumstantial = True
    court.responder.handle_process_threat(verdict)
    assert court.stopped() == [True, False, True] and not court.trial.should_join(third.pid)
    court.trial.review(time.time() + 0.3)
    assert court.stopped() == [False, False, True]
    court.trial.review(time.time() + 2.5)
    assert court.waiting() == {programs[2].pid: False}


def test_not_everybody_is_stopped_at_once(court, programs, monkeypatch):
    monkeypatch.setattr(module, "MAX_GUESSED", 2)
    court.tracker.alike = 3
    court.attack()
    court.trial.accuse_next(time.time())
    assert court.stopped() == [True, True, False]


def test_everybody_is_let_go_when_it_was_none_of_them(court, programs):
    """The culprit may belong to another user, where we cannot see it."""
    court.attack()
    court.trial.accuse_next(time.time())
    for _ in range(2):
        court.documents_lost(3)
        court.trial.review(time.time())
    assert court.stopped() == [True, True, True]

    court.documents_lost(3)
    results = court.trial.review(time.time())
    assert [r.kind for r in results] == [ActionKind.RESUME_PROCESS] * 3
    assert court.stopped() == [False, False, False] and court.waiting() == {}
    assert court.engine.verdict_for(None).severity is Severity.HIGH, "alarm pozostaje, bez sprawcy"
    # And nobody is stopped for the same thing over and over.
    assert court.trial.accuse_next(time.time()) == []


def test_an_alibi_is_for_one_attack_only(court, programs):
    """Nobody was found guilty of the first one, so nothing was ever forgotten.  Whoever had
    stood still then could not be convicted any more: let go time after time."""
    first, second, _third = programs
    court.tracker.order = [first, second]
    court.attack()
    court.trial.accuse_next(time.time())
    court.documents_lost(3)
    court.trial.review(time.time())
    assert court.waiting() == {first.pid: True, second.pid: True}
    for pid in court.waiting():
        court.responder.release(pid, "atak się skończył")
    court.trial.review(time.time())

    # An hour later it is the first one after all.
    court.trial.clock_put_back(3600)
    court.engine.reset()
    now = court.attack()
    court.trial.accuse_next(now)
    assert court.waiting() == {first.pid: True}
    for later in (1.0, 2.0, 3.0):
        court.trial.review(now + later)
    assert court.waiting() == {first.pid: False}


def test_late_news_does_not_turn_on_the_neighbour(court, programs):
    """Files ruined just before the culprit was stopped are looked at just after.
    By then the only program still moving is an innocent one."""
    before = time.time()
    court.documents_lost(12, before - 1)
    court.trial.accuse_next(time.time())
    court.documents_lost(12, before - 0.1)
    assert court.trial.explained(time.time())
    assert court.trial.accuse_next(time.time()) == []
    assert court.stopped() == [True, False, False]

    court.documents_lost(module.ENOUGH_HARM)
    assert not court.trial.explained(time.time()), "a to już naprawdę ktoś inny"


def test_the_culprit_takes_over_what_others_were_blamed_for(court, programs):
    court.attack()
    for number in range(12):
        spoil(court.engine, programs[2], 100 + number)
    assert court.engine.verdict_for(programs[2].pid).severity is Severity.HIGH
    court.trial.accuse_next(time.time())
    court.trial.review(time.time() + 3)
    assert court.engine.verdict_for(programs[2].pid).detections == []
    assert len(court.engine.lost_files(programs[0].pid)) == 24


def test_slow_destruction_takes_longer_to_be_over(court, programs):
    """One file every four seconds: two quiet seconds prove nothing."""
    now = time.time()
    for number in range(12):
        court.documents_lost(1, now - 50 + number * 4)
    court.trial.accuse_next(now)
    assert court.trial.review(time.time() + 3) == []
    assert court.waiting() == {programs[0].pid: True}
    assert court.trial.review(time.time() + 25)
    assert court.waiting() == {programs[0].pid: False}


def test_ending_the_culprit_settles_the_matter(court, programs):
    """Late news must not start the search all over again."""
    before = time.time()
    court.documents_lost(12, before - 1)
    court.trial.accuse_next(time.time())
    court.trial.review(time.time() + 2.5)
    court.responder.end_suspended(programs[0].pid)
    court.engine.forget(programs[0].pid)
    court.documents_lost(12, before - 0.1)
    assert court.trial.accuse_next(time.time()) == []
    assert court.waiting() == {}


def test_nobody_else_is_blamed_for_the_last_moments_of_the_culprit(court, programs):
    """Woken up over and over, it goes on until it is ended.  News of its last files
    arrives afterwards, and an innocent program used to be found guilty of those."""
    court.attack()
    court.trial.accuse_next(time.time())
    court.trial.review(time.time() + 2.5)
    assert court.waiting() == {programs[0].pid: False}
    time.sleep(module.GRACE + 0.05)
    last = time.time()                       # long after it was suspended
    court.responder.end_suspended(programs[0].pid)
    court.engine.forget(programs[0].pid)
    court.documents_lost(12, last)
    assert court.trial.explained(time.time())
    assert court.trial.accuse_next(time.time()) == []
    assert court.stopped()[1:] == [False, False]
    # What happens later on is another matter.
    court.documents_lost(12)
    assert court.trial.accuse_next(time.time())
    assert court.stopped()[1:] == [True, False]


def test_what_the_user_vouched_for_explains_the_damage(court, programs):
    """Encrypting one's own files is allowed, and nobody else is to blame for it."""
    court.attack()
    court.trial.accuse_next(time.time())
    court.responder.resume_process(programs[0].pid)
    court.documents_lost(12)
    assert court.trial.accuse_next(time.time()) == []
    assert court.stopped() == [False, False, False]


@pytest.mark.parametrize("switched_off", [False, True], ids=["pracuje", "konczy"])
def test_another_aegis_has_cases_of_its_own(court, config, bus, programs, switched_off):
    """The window guards one folder, a terminal another one.  From where nothing is being
    destroyed it looks as if it had been quiet all along, with or without the suspect."""
    suspect, _other, terminal = programs
    court.responder._me = (terminal.pid, terminal.created)           # noqa: SLF001
    now = court.attack()
    court.trial.accuse_next(now)
    window = Trial(
        GuessingTracker(*programs), BehaviorEngine(config, bus), Responder(config, bus, None),
        known_until=lambda: float("inf"),
    )

    def comes_to_a_verdict():
        return window.close(now + 9.0) if switched_off else window.review(now + 9.0)

    assert comes_to_a_verdict() == [] and court.waiting() == {suspect.pid: True}
    # But nobody is left behind by one that has ended.
    os.kill(terminal.pid, signal.SIGKILL)
    while process_state(terminal.pid) not in ("", "Z"):
        time.sleep(0.01)
    assert [r.kind for r in comes_to_a_verdict()] == [ActionKind.RESUME_PROCESS]
    assert court.waiting() == {} and court.stopped()[0] is False


def another_aegis(court, config, bus, programs, *order) -> Trial:
    """The one we have been talking about so far runs in a terminal.  This is the window."""
    terminal = programs[2]
    court.responder._me = (terminal.pid, terminal.created)           # noqa: SLF001
    return Trial(
        GuessingTracker(*order), BehaviorEngine(config, bus), Responder(config, bus, None),
        known_until=lambda: float("inf"),
    )


def sees_it_too(window: Trial, now: float, count: int = 12) -> None:
    for number in range(count):
        window.harm(f"/dom/{number}", now - 0.05 * (count - 1 - number))
        window._behavior.observe(                                    # noqa: SLF001
            BehaviorEvent(
                kind=BehaviorKind.FILE_MODIFY, path=f"/dom/{number}", size=5000, entropy=7.95,
                timestamp=now - 0.05 * (count - 1 - number), extra={"fits_name": False},
            )
        )


def test_two_that_see_the_same_do_not_convict_two(court, config, bus, programs):
    """They guard the same folder.  It becomes quiet, and each used to have a suspect of its
    own.  Only one of them holds court: whoever has suspended somebody first."""
    culprit, bystander, _ = programs
    window = another_aegis(court, config, bus, programs, bystander)
    now = court.attack()
    sees_it_too(window, now)
    court.trial.accuse_next(now)
    assert window.explained(time.time()) and window.accuse_next(time.time()) == []
    assert window.review(now + 3.0) == [], "to nie jego sprawa"
    assert court.waiting() == {culprit.pid: True} and not window.in_progress
    court.trial.review(now + 3.0)
    assert window.review(now + 3.1) == [] and court.waiting() == {culprit.pid: False}


@pytest.fixture()
def two_courts(court, config, bus, programs, monkeypatch):
    """The first one has suspended somebody, and where the second one is looking it goes on.
    So it may be looking somewhere else, and that one turns on somebody as well."""
    monkeypatch.setattr("aegis.realtime.responder._JUST_NOW", 0.1)
    monkeypatch.setattr(module, "LEAVE_IT_SEC", 0.3)
    suspect, culprit, _ = programs
    window = another_aegis(court, config, bus, programs, culprit)
    court.trial.accuse_next(court.attack())
    time.sleep(module.GRACE + 0.05)
    sees_it_too(window, time.time(), count=5)
    sees_it_too(window, time.time(), count=12)
    assert window.accuse_next(time.time()) == [], "tamten może właśnie coś z tym robić"
    time.sleep(0.35)
    sees_it_too(window, time.time(), count=14)
    assert window.accuse_next(time.time())
    assert court.waiting() == {suspect.pid: True, culprit.pid: True}
    return window, suspect, culprit


def test_each_decides_about_those_it_has_suspended(court, two_courts):
    window, suspect, culprit = two_courts
    now = time.time()
    window.review(now + 3.0)
    assert court.waiting() == {suspect.pid: True, culprit.pid: False}
    # So the first one knows that it was somebody else.
    court.trial.review(now + 3.1)
    assert court.waiting() == {culprit.pid: False} and court.stopped()[0] is False


def test_who_is_let_go_elsewhere_was_not_the_culprit(court, two_courts):
    """He has disappeared from the list.  That used to be taken for the end of him, and of
    the matter, so everybody else was let go as well: the real culprit, for one."""
    window, suspect, culprit = two_courts
    court.responder.release(suspect.pid, "to nie on")
    assert window.review(time.time() + 0.3) == []
    assert court.waiting() == {culprit.pid: True} and window.in_progress


def test_two_begin_at_the_very_same_moment(court, config, bus, programs):
    """Each has looked at the list, found it empty and picked somebody."""
    first, second, _ = programs
    window = another_aegis(court, config, bus, programs, second)
    now = court.attack()
    sees_it_too(window, now)
    window.explained = lambda now: False                 # as it was a moment ago
    court.trial.accuse_next(now)
    assert window.accuse_next(now) == []
    assert court.waiting() == {first.pid: True} and court.stopped() == [True, False, False]


def test_vouching_for_one_says_nothing_about_the_others(court, programs):
    """They used to be let go along with it, as if it had been the culprit."""
    court.tracker.alike = 3
    now = court.attack()
    court.trial.accuse_next(now)
    assert court.responder.resume_process(programs[0].pid).ok
    assert court.trial.review(time.time() + 0.1) == []
    assert court.waiting() == {programs[1].pid: True, programs[2].pid: True}


def test_vouching_for_one_does_not_shield_those_just_like_it(court, programs):
    """The user has let an innocent program go on.  That it tops the list by a hair used
    to be taken as the explanation for everything, and the culprit was left alone."""
    court.attack()
    court.trial.accuse_next(time.time())
    court.responder.resume_process(programs[0].pid)
    court.trial.review(time.time())          # takes notice, as it does all the time
    court.tracker.alike = 3
    court.documents_lost(12)
    assert court.trial.accuse_next(time.time())
    assert court.stopped() == [False, True, True]


@pytest.mark.parametrize("goes_on", [False, True], ids=["ustało", "trwa"])
def test_switching_protection_off_leaves_nobody_hanging(court, programs, goes_on):
    """Whoever stands still on mere suspicion would do so for good."""
    court.attack()
    court.trial.accuse_next(time.time())
    court.documents_lost(3)
    court.trial.review(time.time())
    assert court.stopped() == [True, True, False]
    if goes_on:
        court.documents_lost(3)
    court.trial.close(time.time())
    assert court.stopped() == [False, not goes_on, False]
    assert court.waiting() == ({} if goes_on else {programs[1].pid: False})


def test_an_experiment_is_not_cut_short(court, programs):
    """One was let go to see what happens.  After the first two documents he used to be
    stopped again, for the old evidence, and that it had come back with him was lost."""
    suspect = programs[0]
    now = court.attack()
    court.trial.accuse_next(now)
    # Quiet for longer than it takes, but it had begun before: some other reason.
    court.responder.suspended()[0].since += 0.5
    court.trial._stops.clear()                                       # noqa: SLF001
    results = court.trial.review(now + 2.5)
    assert [r.kind for r in results] == [ActionKind.RESUME_PROCESS]
    court.documents_lost(1, now + 2.5)       # clocks of files are a little behind
    court.documents_lost(2, now + 2.55)
    assert court.trial.accuse_next(now + 2.6) == [] and court.waiting() == {}
    court.documents_lost(1, now + 2.6)
    assert court.trial.review(now + 2.7), "wróciło razem z nim"
    assert court.waiting() == {suspect.pid: True}, "ale za pierwszym razem to może być przypadek"


def test_a_document_or_two_are_no_proof_of_innocence(court, programs):
    """An attack that works in bursts had two left to do when it was stopped.  It did those
    as soon as it was let go, and paused.  So did the others, one after another."""
    likelier, culprit, _other = programs
    court.tracker.alike = 2
    now = court.attack()
    court.trial.accuse_next(now)
    court.trial._one_by_one = True                                   # noqa: SLF001
    results = court.trial.review(now + 0.6)
    assert [r.target for r in results] == [f"pid:{culprit.pid}"]
    court.documents_lost(2, now + 0.595)     # the clock of files is a little behind
    assert court.trial.review(now + 0.7) == []
    court.trial.review(now + 3.0)
    assert court.waiting() == {culprit.pid: False}


def test_nobody_is_killed_as_long_as_the_verdict_may_be_wrong(court, config, programs):
    """Even if the user wants dangerous programs ended at once.  Quiet alone is no more
    than a good reason: an attack that merely pauses looks just the same."""
    config.behavior_action = ActionKind.KILL_PROCESS.value
    court.attack()
    court.trial.accuse_next(time.time())
    assert court.stopped()[0] and court.waiting() == {programs[0].pid: True}

    now = time.time()
    results = court.trial.review(now + 2.5)
    assert [r.kind for r in results] == [ActionKind.SUSPEND_PROCESS]
    assert "za minutę go zakończę" in results[0].detail
    assert court.waiting() == {programs[0].pid: False} and court.stopped()[0]
    assert court.trial.review(now + 30.0) == [], "jeszcze może się okazać, że to nie on"
    results = court.trial.review(now + 2.5 + module.REOPEN_SEC)
    assert [(r.kind, r.ok) for r in results] == [(ActionKind.KILL_PROCESS, True)]
    assert process_state(programs[0].pid) in ("", "Z")


def goes_on_without_the_culprit(court, programs) -> float:
    """The first one has been found guilty, and a while later documents are lost again."""
    first = programs[0]
    now = court.attack()
    court.trial.accuse_next(now)
    court.trial.review(now + 2.0)
    assert court.waiting() == {first.pid: False}
    court.documents_lost(3)
    return time.time()


@pytest.mark.parametrize("was_there", [False, True], ids=["nowy", "byl-tam"])
def test_somebody_else_goes_on(court, programs, was_there):
    """So there are two of them - or it was a mistake.  A program that had been found guilty
    was let go on the spot and destroyed the rest, while the window was still saying that
    it stands still and will not do anything any more."""
    first, second, _ = programs
    now = goes_on_without_the_culprit(court, programs)
    if was_there:
        court.tracker.was_there = {second.pid}
    assert court.trial.review(now)
    assert court.waiting() == {first.pid: True, second.pid: True}, "wyrok jest zawieszony"
    assert court.stopped() == [True, True, False]

    court.trial.review(now + 1.7)
    assert court.waiting() == {first.pid: True, second.pid: False}
    results = court.trial.review(now + 1.8)
    if was_there:
        assert [r.kind for r in results] == [ActionKind.RESUME_PROCESS]
        assert court.waiting() == {second.pid: False} and court.stopped()[0] is False
    else:
        assert [r.kind for r in results] == [ActionKind.SUSPEND_PROCESS]
        assert court.waiting() == {first.pid: False, second.pid: False}
    assert court.trial.review(now + 9.0) == []


def test_what_each_of_two_culprits_did_is_not_mixed_up(court, programs):
    first, second, _ = programs
    now = goes_on_without_the_culprit(court, programs)
    court.trial.review(now)
    court.trial.review(now + 1.7)
    court.trial.review(now + 1.8)
    assert len(court.engine.lost_files(first.pid)) == 12
    assert len(court.engine.lost_files(second.pid)) == 3


def test_he_who_was_let_go_is_watched(court, programs):
    """The second one could have done it all, so the first is let go.  If it starts again
    at that very moment, that is as good as proof, and neither is let go any more."""
    first, second, _ = programs
    now = goes_on_without_the_culprit(court, programs)
    court.tracker.was_there = {second.pid}
    court.trial.review(now)
    court.trial.review(now + 1.7)
    released = time.time()
    assert court.trial.review(released + 1.8)
    assert court.waiting() == {second.pid: False}
    court.documents_lost(3, released + 1.85)
    court.trial.review(released + 1.9)
    assert court.waiting() == {first.pid: False, second.pid: False}
    assert {r.pid: r.proven for r in court.responder.suspended()} == {
        first.pid: True, second.pid: False
    }


def test_nobody_can_be_found_who_goes_on(court, programs):
    """Another user, say.  He may have been there all along, and we have the wrong one."""
    first = programs[0]
    now = goes_on_without_the_culprit(court, programs)
    court.tracker.order = [first]
    assert court.trial.review(now) == [] and court.waiting() == {first.pid: True}
    assert court.trial.review(now + 0.5) == [], "tak szybko nikogo się nie znajdzie"
    assert [r.kind for r in court.trial.review(now + 1.1)] == [ActionKind.RESUME_PROCESS]
    assert court.waiting() == {} and first not in court.trial.cleared


def test_a_verdict_in_doubt_is_left_to_the_user(court, programs):
    """When protection is switched off.  It was one, after all."""
    now = goes_on_without_the_culprit(court, programs)
    court.tracker.order = programs[:1]
    court.trial.review(now)
    court.trial.close(now + 0.1)
    assert court.waiting() == {programs[0].pid: False} and court.stopped()[0]


def test_nobody_is_above_suspicion_for_long(court, programs, monkeypatch):
    """Whoever was cleared because of what somebody else did could go on undisturbed for a
    minute.  Again and again, though, nobody has to stand still for nothing."""
    first = programs[0]
    court.tracker.order = [first]
    clock = time.time
    spans, ahead = [], 0.0
    monkeypatch.setattr(module.time, "time", lambda: clock() + ahead)
    for _ in range(6):
        record = SuspendedProcess(pid=first.pid, created=first.created, name=first.name)
        court.trial._it_goes_on([record], time.time())               # noqa: SLF001
        start = ahead
        while court.trial.cleared:
            ahead += 0.5
        spans.append(round(ahead - start))
    assert spans == [5, 10, 20, 40, 60, 60]


def test_whoever_started_the_culprit_is_not_the_culprit(court, programs):
    """A script runs a program that ruins files and comes to its end.  All of its writes
    are on the script's account then, and it has been quiet since the script stands still."""
    court.tracker.only_started = {programs[0].pid}
    court.attack()
    assert court.trial.accuse_next(time.time())
    results = court.trial.review(time.time() + 2.5)
    assert [r.kind for r in results] == [ActionKind.RESUME_PROCESS]
    assert court.waiting() == {} and court.stopped() == [False, False, False]


# --------------------------------------------------------------------------
# Somebody who does not want them to stand still
# --------------------------------------------------------------------------
def helped(court, suspect, helper, *children) -> None:
    """The responder has found out that *helper* keeps waking *suspect* up."""
    responder, stopped = court.responder, {}
    with responder._lock:                                            # noqa: SLF001
        records = [record for record in responder.suspended() if record.pid == suspect.pid]
        for who in (helper, *children):
            stopped |= responder._freeze(who.pid)                    # noqa: SLF001
        responder._suspect_as_well(helper.pid, stopped, records)     # noqa: SLF001


def test_a_helper_and_what_he_started_stand_for_themselves(court, programs):
    """A program copying photos was suspected first.  The helper of the attack woke it up
    along with its own, and was stopped with everything he had started: with the
    culprit, that is.  It became quiet, and the photos program was found guilty."""
    album, helper, culprit = programs
    now = court.attack()
    court.trial.accuse_next(now)
    assert court.waiting() == {album.pid: True}
    court.documents_lost(4, now + 0.05, by=culprit)
    court.tracker.written[culprit.pid] = 60_000
    helped(court, album, helper, culprit)
    assert court.waiting() == {who.pid: True for who in programs}

    now = time.time()
    results = court.trial.review(now + 0.7)
    assert [(r.kind, r.target) for r in results] == [
        (ActionKind.RESUME_PROCESS, f"pid:{album.pid}")
    ], "pomocnik zaraz obudziłby tego, kto został"
    court.trial.review(now + 6.0)
    waiting = court.responder.suspended()
    assert [(r.pid, r.presumed) for r in waiting] == [(culprit.pid, False)]
    assert set(waiting[0].tree) == {culprit.pid, helper.pid}, "pomocnik dzieli jego los"
    assert any("szum" in reason for reason in waiting[0].reasons), "wiadomo, co zrobił"
    assert any("wznawiał" in reason for reason in waiting[0].reasons), "i kto mu pomagał"
    assert court.stopped() == [False, True, True]


def test_whoever_has_written_nothing_need_not_wait(court, programs, bus):
    """A terminal is suspected, and all the jobs in it are stopped along with it.  Those that
    have not written anything cannot have destroyed anything either."""
    terminal, idle, busy = programs
    responder = court.responder
    now = court.attack()
    court.trial.accuse_next(now)
    with responder._lock:                                            # noqa: SLF001
        [suspect] = responder.suspended()
        responder._try_as_well(                                      # noqa: SLF001
            [responder._freeze(who.pid) for who in (idle, busy)], suspect, "test"        # noqa: SLF001
        )
    court.tracker.written = {terminal.pid: 50_000, busy.pid: 50_000}
    now = time.time()
    assert court.trial.review(now + 0.1) == [], "wieści mogą być jeszcze w drodze"
    results = court.trial.review(now + 0.35)
    assert [r.target for r in results] == [f"pid:{idle.pid}"]
    assert "niczego nie zapisał" in results[0].detail
    # That says nothing about the others, and does not start their waiting anew.
    quiet = court.trial._quiet_for(now + 0.4)                        # noqa: SLF001
    assert quiet > 0.2 and court.waiting() == {terminal.pid: True, busy.pid: True}


@pytest.mark.parametrize("guilty", ["podejrzany", "pomocnik"])
def test_a_helper_who_writes_may_be_the_culprit_himself(court, programs, guilty):
    """With both of them standing still there is no telling.  So the one being woken up
    is let go, and the other one is not."""
    suspect, helper, _other = programs
    now = court.attack()
    court.trial.accuse_next(now)
    helped(court, suspect, helper)
    court.tracker.written[helper.pid] = 60_000

    now = time.time()
    results = court.trial.review(now + 0.9)
    assert [(r.kind, r.target) for r in results] == [
        (ActionKind.RESUME_PROCESS, f"pid:{suspect.pid}")
    ]
    assert court.stopped() == [False, True, False]
    if guilty == "podejrzany":
        court.documents_lost(3, now + 0.95)
        court.trial.review(now + 1.0)
        assert court.waiting() == {suspect.pid: False}, "zniszczenia wróciły razem z nim"
        assert set(court.responder.suspended()[0].tree) == {suspect.pid, helper.pid}
    else:
        for later in (3.0, 6.0, 9.0):
            court.trial.review(now + later)
        assert court.waiting() == {helper.pid: False} and court.stopped()[0] is False


def test_a_helper_is_not_the_culprit_for_want_of_anybody_else(court, programs):
    """All he does is wake others.  The user has let go the one he was waking up, and
    that leaves nobody but him."""
    suspect, helper, _other = programs
    now = court.attack()
    court.trial.accuse_next(now)
    helped(court, suspect, helper)
    assert court.responder.resume_process(suspect.pid).ok
    for later in (2.0, 4.0, 8.0):
        court.trial.review(time.time() + later)
    assert court.waiting() == {} and court.stopped() == [False] * 3


def test_nothing_follows_from_what_happens_after_a_helper_was_let_go(court, programs):
    """It may come back with him, because he wakes up somebody else, or by chance."""
    suspect, helper, other = programs
    court.tracker.order, court.tracker.alike = [suspect, other], 2
    now = court.attack()
    court.trial.accuse_next(now)
    helped(court, other, helper)
    assert court.responder.resume_process(other.pid).ok              # says the user
    court.trial._one_by_one = True                                   # noqa: SLF001
    now = time.time()
    results = court.trial.review(now + 0.9)
    assert [r.target for r in results] == [f"pid:{helper.pid}"]
    court.documents_lost(3, now + 0.95)
    court.trial.review(now + 1.1)
    assert not any(r.pid == helper.pid and not r.presumed for r in court.responder.suspended())


def test_it_was_our_doing_even_if_somebody_was_stopped_again_later(court, programs):
    """It has been quiet since they were suspended.  That one of them was woken up and had
    to be stopped once more does not make it a pause of the attack."""
    likelier, culprit, _other = programs
    court.tracker.alike = 2
    now = court.attack()
    court.trial.accuse_next(now)
    court.trial.review(now + 0.05)
    next(r for r in court.responder.suspended() if r.pid == likelier.pid).since += 0.5
    court.trial._one_by_one = True                                   # noqa: SLF001
    results = court.trial.review(now + 1.2)
    assert [r.target for r in results] == [f"pid:{culprit.pid}"], "mniej podejrzany pierwszy"
    court.documents_lost(3, now + 1.25)
    court.trial.review(now + 1.35)
    assert court.waiting() == {culprit.pid: False}


def test_with_whom_it_came_back_is_the_likeliest(court, programs):
    """However well the numbers of somebody else fit."""
    likelier, first, _other = programs
    court.tracker.alike = 2
    court.attack()
    court.trial.accuse_next(time.time())
    court.trial._came_back[(first.pid, first.created)] = time.time(), 0.0        # noqa: SLF001
    court.trial.review(time.time() + 0.6)
    assert court.waiting() == {first.pid: True}, "ten drugi może iść"


def test_helpers_do_not_take_up_the_places_of_suspects(court, programs, monkeypatch):
    """Somebody could start as many of them as it takes for the culprit to go free."""
    monkeypatch.setattr(module, "MAX_HELD", 2)
    suspect, helper, culprit = programs
    now = court.attack()
    court.trial.accuse_next(now)
    helped(court, suspect, helper)
    court.tracker.order = [suspect, culprit]
    court.documents_lost(3)
    court.trial.review(time.time())
    assert court.waiting() == {who.pid: True for who in programs}


def test_switching_protection_off_keeps_the_helper_as_well(court, programs):
    """There would be nobody left to stop the culprit again."""
    suspect, helper, other = programs
    now = court.attack()
    court.trial.accuse_next(now)
    helped(court, suspect, helper, other)
    court.trial.close(time.time() + 0.5)
    waiting = court.responder.suspended()
    assert [(r.pid, set(r.tree)) for r in waiting] == [(suspect.pid, {suspect.pid, helper.pid})]
    assert court.stopped() == [True, True, False]


def test_reporting_only_means_reporting_only(court, config):
    config.behavior_action = ActionKind.REPORT.value
    court.attack()
    assert court.trial.accuse_next(time.time()) == []
    assert court.stopped() == [False, False, False]


def test_untouchable_suspects_are_skipped(court, programs):
    """Aegis itself, its parents and the desktop are never part of the experiment."""
    court.tracker.order.insert(0, describe_process(os.getppid()))
    court.attack()
    assert court.trial.accuse_next(time.time())
    assert court.waiting() == {programs[0].pid: True}


def test_the_one_who_cannot_be_tried_is_pointed_out_at_last(court, programs, monkeypatch):
    """Whoever serves a drive writes what others have him write, so the others come first.
    But if nobody turns up, it may well be his own work, and only the user can end it."""
    clock, ahead = time.time, 0.0
    monkeypatch.setattr(module.time, "time", lambda: clock() + ahead)
    server, neighbour = programs[0], programs[1]
    court.tracker.order, court.tracker.server = [neighbour], server
    court.attack()
    assert court.trial.accuse_next(time.time())
    court.documents_lost(3)
    court.trial.review(time.time())
    assert court.stopped() == [False] * 3, "to nie sąsiad"
    assert not court.trial.accuse_next(time.time())
    assert not court.engine.suspected_of_ruin(), "ktoś może się jeszcze znaleźć"
    # The next attack is another matter, for which there may be somebody.
    court.tracker.order.clear()
    ahead += 30.0
    court.documents_lost(3)
    assert not court.trial.accuse_next(time.time()) and not court.engine.suspected_of_ruin()
    ahead += module.STILL_NOBODY / 2
    assert not court.trial.accuse_next(time.time()) and not court.engine.suspected_of_ruin()
    ahead += module.STILL_NOBODY / 2
    assert not court.trial.accuse_next(time.time())
    assert court.engine.suspected_of_ruin() == [server.pid] and court.stopped() == [False] * 3


def test_nor_is_he_tried_if_it_is_found_out_only_now(court, programs, monkeypatch):
    """He lets nobody look into him.  So he is among the suspects until he is to be stopped."""
    server, culprit, _ = programs
    monkeypatch.setattr(court.responder, "serves_a_drive", lambda pid: pid == server.pid)
    said = []
    court.bus.subscribe(said.append)
    court.tracker.alike = 2                  # as likely as the culprit
    court.attack()
    assert court.trial.accuse_next(time.time())
    assert court.stopped() == [False, True, False] and court.waiting() == {culprit.pid: True}
    assert not any("obsługuje" in event.message for event in said), "są jeszcze inni"


# --------------------------------------------------------------------------
# What counts as proof
# --------------------------------------------------------------------------
def spoil(engine, who, number: int) -> None:
    engine.observe(
        BehaviorEvent(
            kind=BehaviorKind.FILE_MODIFY, path=f"/dom/{number}.docx", size=5000, entropy=7.95,
            pid=who.pid, process=who.name, cmdline=who.cmdline,
            extra={"fits_name": False, "create_time": who.created},
        )
    )


def test_known_malware_needs_no_experiment(config, bus, programs):
    """What its own program contains is certain, whoever destroyed the files."""
    engine = BehaviorEngine(config, bus)
    for number in range(12):
        spoil(engine, programs[0], number)
    verdict = engine.verdict_for(programs[0].pid)
    assert engine.is_circumstantial(verdict)
    verdict.detections.append(
        Detection(
            layer=DetectionLayer.SIGNATURE, rule="sha256", threat_name="Win.Ransom.X", score=100.0
        )
    )
    assert not engine.is_circumstantial(verdict)


def test_command_line_is_judged_once_not_for_every_file(config, bus, programs):
    """File changes carry the command line of whoever made them."""
    engine = BehaviorEngine(config, bus)
    who = programs[0]
    engine.observe(
        BehaviorEvent(
            kind=BehaviorKind.FILE_MODIFY, path="/dom/a.txt", pid=who.pid, process=who.name,
            cmdline="editor 'vssadmin delete shadows.txt'", extra={"create_time": who.created},
        )
    )
    assert engine.verdict_for(who.pid).detections == []


# --------------------------------------------------------------------------
# The real thing, starting from a wrong lead
# --------------------------------------------------------------------------
@pytest.mark.skipif(not os.path.exists("/proc/self/io"), reason="wymaga /proc/<pid>/io")
def test_wrong_lead_is_corrected_while_the_attack_goes_on(config, bus, tmp_path, programs):
    """The numbers point at an innocent program.  It is suspended, the encryption
    goes on, so it is let go again and the real culprit found."""
    from test_realtime_attacks import ATTACKS, SCRAMBLE, Stack, documents

    from pathlib import Path

    stack = Stack(config, bus, Path(config.realtime_paths[0]))
    documents(stack.folder, 400)
    script = tmp_path / "pobrane.py"
    script.write_text(SCRAMBLE.replace("{body}", ATTACKS["w-miejscu"]))
    innocent = programs[0].pid
    tracker = stack.monitor._tracker                                  # noqa: SLF001
    settle = tracker._settle                                          # noqa: SLF001

    def misled(suspects, exact, moved):
        honest = settle(suspects, exact, moved)
        frozen = process_state(innocent) == "T"
        if suspects and not frozen and not misled.done:
            tracker._person(innocent)                                 # noqa: SLF001
            return innocent
        misled.done = True
        return honest

    misled.done = False
    tracker._settle = misled                                          # noqa: SLF001
    stack.monitor.start([str(stack.folder)])
    attack = subprocess.Popen([sys.executable, str(script), str(stack.folder)])
    try:
        deadline = time.monotonic() + 12
        was_suspended = False
        while time.monotonic() < deadline:
            waiting = {r.pid: r.presumed for r in stack.responder.suspended()}
            was_suspended = was_suspended or innocent in waiting
            if waiting == {attack.pid: False}:
                break
            time.sleep(0.02)
        assert was_suspended, "test nie sprawdził tego, co miał"
        assert waiting == {attack.pid: False}, "sprawca ma czekać na decyzję, niewinny ma działać"
        assert process_state(innocent) != "T"
    finally:
        attack.kill()
        attack.wait(5)
        stack.monitor.stop()
        stack.db.close()
