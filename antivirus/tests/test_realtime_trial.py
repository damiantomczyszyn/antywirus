"""Finding the culprit by experiment - and letting bystanders go."""

from __future__ import annotations

import os
import subprocess
import sys
import time

import psutil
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
from aegis.realtime.responder import Responder
from aegis.realtime.trial import Trial


class GuessingTracker:
    """Suspects in a fixed order of likelihood."""

    def __init__(self, *suspects) -> None:
        self.suspects = list(suspects)

    def guess(self, exclude=(), topic=""):
        return next((s for s in self.suspects if s.pid not in set(exclude)), None)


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
    trial = Trial(GuessingTracker(*programs), engine, responder)

    class Court:
        def __init__(self) -> None:
            self.engine, self.responder, self.trial = engine, responder, trial
            self.lost = 0

        def documents_lost(self, count: int, when: float | None = None) -> None:
            """Files turned into noise by nobody knows whom."""
            if when is None:
                time.sleep(module.GRACE + 0.03)        # clearly after the last suspension
                when = time.time()
            for _ in range(count):
                self.lost += 1
                path = f"/dom/umowa{self.lost}.docx"
                engine.observe(
                    BehaviorEvent(
                        kind=BehaviorKind.FILE_MODIFY, path=path, size=5000, entropy=7.95,
                        timestamp=when, extra={"fits_name": False},
                    )
                )
                assert engine.spoiled(path, None)
                trial.harm(path, when)

        def stopped(self) -> list[bool]:
            return [psutil.Process(p.pid).status() == psutil.STATUS_STOPPED for p in programs]

        def waiting(self) -> dict[int, bool]:
            return {record.pid: record.presumed for record in responder.suspended()}

    return Court()


def test_harm_stops_with_the_right_one(court, programs):
    now = time.time()
    court.documents_lost(12, now - 1)
    assert court.engine.verdict_for(None).severity is Severity.HIGH

    assert court.trial.accuse_next(now)
    assert court.stopped() == [True, False, False]
    assert court.waiting() == {programs[0].pid: True}, "na razie tylko na próbę"
    assert court.engine.verdict_for(None).detections == [], "obserwacje przechodzą na podejrzanego"

    now = time.time()
    assert court.trial.review(now + 0.5) == [], "za wcześnie na wniosek"
    confirmed = court.trial.review(now + 2.0)
    assert [r.kind for r in confirmed] == [ActionKind.SUSPEND_PROCESS]
    assert court.waiting() == {programs[0].pid: False}
    assert court.stopped() == [True, False, False]


def test_bystander_is_let_go_once_the_culprit_is_found(court, programs):
    court.documents_lost(12, time.time() - 1)
    court.trial.accuse_next(time.time())

    # It stands still, and yet documents keep being destroyed.
    court.documents_lost(3)
    assert court.trial.review(time.time())
    assert court.stopped() == [True, True, False]
    # Everything known so far now speaks against the second one.
    assert court.engine.verdict_for(programs[0].pid).detections == []
    assert court.engine.verdict_for(programs[1].pid).severity is Severity.HIGH

    results = court.trial.review(time.time() + 2.5)
    assert {r.kind for r in results} == {ActionKind.SUSPEND_PROCESS, ActionKind.RESUME_PROCESS}
    assert court.stopped() == [False, True, False]
    assert court.waiting() == {programs[1].pid: False}


def test_everybody_is_let_go_when_it_was_none_of_them(court, programs):
    """The culprit may belong to another user, where we cannot see it."""
    court.documents_lost(12, time.time() - 1)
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


def test_two_culprits_end_up_suspended_both(court, programs):
    """Let go because somebody else was found - but it was both of them."""
    court.documents_lost(12, time.time() - 1)
    court.trial.accuse_next(time.time())
    court.documents_lost(3)
    court.trial.review(time.time())
    court.trial.review(time.time() + 2.5)
    assert court.stopped() == [False, True, False]

    court.documents_lost(12)
    court.trial.accuse_next(time.time())
    court.trial.review(time.time() + 2.5)
    assert court.stopped() == [True, True, False]
    assert court.waiting() == {programs[0].pid: False, programs[1].pid: False}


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
    court.documents_lost(12, time.time() - 1)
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


def test_what_the_user_vouched_for_explains_the_damage(court, programs):
    """Encrypting one's own files is allowed, and nobody else is to blame for it."""
    court.documents_lost(12, time.time() - 1)
    court.trial.accuse_next(time.time())
    court.responder.resume_process(programs[0].pid)
    court.documents_lost(12)
    assert court.trial.accuse_next(time.time()) == []
    assert court.stopped() == [False, False, False]


@pytest.mark.parametrize("goes_on", [False, True], ids=["ustało", "trwa"])
def test_switching_protection_off_leaves_nobody_hanging(court, programs, goes_on):
    """Whoever stands still on mere suspicion would do so for good."""
    court.documents_lost(12, time.time() - 1)
    court.trial.accuse_next(time.time())
    court.documents_lost(3)
    court.trial.review(time.time())
    assert court.stopped() == [True, True, False]
    if goes_on:
        court.documents_lost(3)
    court.trial.close(time.time())
    assert court.stopped() == [False, not goes_on, False]
    assert court.waiting() == ({} if goes_on else {programs[1].pid: False})


def test_nobody_is_killed_on_suspicion(court, config, programs):
    """Even if the user wants dangerous programs ended at once."""
    config.behavior_action = ActionKind.KILL_PROCESS.value
    court.documents_lost(12, time.time() - 1)
    court.trial.accuse_next(time.time())
    assert court.stopped()[0] and court.waiting() == {programs[0].pid: True}

    results = court.trial.review(time.time() + 2.5)
    assert results[0].kind is ActionKind.KILL_PROCESS and results[0].ok
    with pytest.raises(psutil.NoSuchProcess):
        court.stopped()


def test_reporting_only_means_reporting_only(court, config):
    config.behavior_action = ActionKind.REPORT.value
    court.documents_lost(12, time.time() - 1)
    assert court.trial.accuse_next(time.time()) == []
    assert court.stopped() == [False, False, False]


def test_untouchable_suspects_are_skipped(court, programs):
    """Aegis itself, its parents and the desktop are never part of the experiment."""
    court.trial._tracker.suspects.insert(0, describe_process(os.getppid()))   # noqa: SLF001
    court.documents_lost(12, time.time() - 1)
    assert court.trial.accuse_next(time.time())
    assert court.waiting() == {programs[0].pid: True}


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
        frozen = psutil.Process(innocent).status() == psutil.STATUS_STOPPED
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
        assert psutil.Process(innocent).status() != psutil.STATUS_STOPPED
    finally:
        attack.kill()
        attack.wait(5)
        stack.monitor.stop()
        stack.db.close()
