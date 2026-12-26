"""Thousands of investigations in a second: the trial against a made-up world.

Time is simulated and so are the programs, so every order of events is cheap to try:
suspects that look alike, evidence that comes late, attacks that end by themselves,
come in bursts, are slow, have two authors or a helper that wakes them up.  What must
never happen is checked in all of them.
"""

from __future__ import annotations

import random
from typing import Any

import pytest

from aegis.models import ActionKind, ActionResult, Detection, DetectionLayer, ProcessVerdict
from aegis.realtime import trial as module
from aegis.realtime.attribution import ProcessInfo
from aegis.realtime.responder import SuspendedProcess
from aegis.realtime.trial import RUINED, Trial

ALARM = 10                                   # documents lost before anything is done
STEP = 0.1                                   # how often the monitor comes round


class World:
    """Some programs, one or two of which destroy documents while they are running.

    Everything that is not given is a matter of chance, the same for the same *seed*.
    """

    def __init__(self, seed: int, *, culprits: int | None = None, **given: Any) -> None:
        dice = self.dice = random.Random(seed)
        self.seed = seed
        self.now = 1_000.0
        self.people = [
            ProcessInfo(pid, f"program{pid}", f"/dom/program{pid}", (f"/dom/program{pid}",), "/", 1.0)
            for pid in range(10, 10 + dice.randint(3, 9))
        ]
        count = dice.choice([1, 1, 1, 2])
        self.culprits = set(dice.sample([p.pid for p in self.people], culprits or count))
        self.pace = dice.choice([0.01, 0.01, 0.02, 0.07, 0.4])       # seconds per document
        self.left = dice.choice([60, 160, 400, 3000, 3000])          # there is no more
        self.burst = dice.choice([None, None, None, (12, 0.8), (25, 2.5)])
        self.delay = dice.choice([0.1, 0.2, 0.4])                    # until a change is noticed
        self.named = dice.choice([0.0, 0.0, 0.2, 0.7])               # how often it is clear who
        # A helper wakes up the culprits, or simply everybody.
        self.woken = dice.choices(["nobody", "culprits", "all"], [0.85, 0.12, 0.03])[0]
        # He may be found out.  Then he is a program of his own, or the one who has started
        # the culprits, or a culprit himself.
        self.helper_is = None
        # An innocent program has started the culprits, and is suspected before them.
        self.started_by_another = False
        self.alike = False                   # everybody writes exactly like the culprit
        self.second_after = None             # one of two culprits is only started later on
        self.kills = False                   # the user wants dangerous programs ended
        self.ends = False                    # a culprit ends as soon as nothing is left
        for name, value in given.items():
            assert hasattr(self, name), name
            setattr(self, name, value)
        if self.burst == "any":
            self.burst = (dice.choice([12, 25, 40]), dice.uniform(0.5, 6.0))
        # How much the numbers of each resemble those of the culprit; lower is likelier.
        self.likeness = {
            p.pid: dice.uniform(0.0, 0.4) if p.pid in self.culprits else dice.uniform(0.0, 4.0)
            for p in self.people
        }
        if self.alike:
            self.likeness = dict.fromkeys(self.likeness, 0.0)
        self.helper = min(self.culprits) if self.helper_is == "culprit" else 5
        if self.helper_is:
            self.people.append(ProcessInfo(5, "pomocnik", "/dom/pomocnik", (), "/", 1.0))
        self.sharing: dict[int, int] = {}    # helper -> whose fate he shares
        self.starter = 6 if self.started_by_another else None
        if self.starter:
            self.people.append(ProcessInfo(6, "pobieracz", "/dom/pobieracz", (), "/", 1.0))
            self.likeness[6] = min(self.likeness.values()) - 0.1
        self.records: dict[int, SuspendedProcess] = {}
        self.ended: set[int] = set()
        self.ended_at: dict[int, float] = {}                         # by themselves, that is
        self.on_the_way: list[tuple[float, str, float, int | None]] = []
        self.lost: list[tuple[float, int]] = []
        self.orders = 0
        self.next_at = {pid: self.now + dice.uniform(0.0, self.pace) for pid in self.culprits}
        self.second = max(self.culprits) if self.second_after else None
        self.starts = {self.second: self.now + self.second_after} if self.second else {}
        self.next_at |= self.starts
        self.done = {pid: 0 for pid in self.culprits}
        self.charged: dict[int, int] = {}                            # evidence held against
        self.unexplained = 0
        self.convicted: dict[int, float] = {}
        self.relapses = 0                    # documents lost to somebody who had been convicted
        self.ever_convicted: set[int] = set()
        self.coincidences: set[int] = set()  # found guilty when there was nothing left
        self.stood: list[float] = []         # how long bystanders had to stand still

    # -- what happens on its own ------------------------------------------
    def pass_time(self, seconds: float) -> None:
        end = self.now + seconds
        for pid in self.culprits:
            while self.next_at[pid] < end and self.left and pid not in self.ended:
                when = self.next_at[pid]
                self.next_at[pid] = when + self.pace
                if pid in self.sharing or pid in self.records and not self._just_woken(pid):
                    # Stands still; goes on where it was once it is let go.
                    self.next_at[pid] = end
                    break
                self.left -= 1
                self.done[pid] += 1
                if self.burst and self.done[pid] % self.burst[0] == 0:
                    self.next_at[pid] = when + self.burst[1]
                self.lost.append((when, pid))
                self.relapses += pid in self.ever_convicted
                self.on_the_way.append((
                    when + self.delay + self.dice.uniform(0.0, 0.1), f"/dom/{len(self.lost)}",
                    when, pid if self.dice.random() < self.named else None,
                ))
        self.now = end
        if self.ends and not self.left:
            for pid in self.culprits - self.ended:
                if self._is_running(pid):
                    self.ended.add(pid)
                    self.ended_at[pid] = end
        protected = [record for pid, record in self.records.items() if self._protected(pid)]
        for record in protected:
            if self._just_woken(record.pid):
                record.since = self.now                              # stopped again, for good
            record.woken += 1
            record.woken_at = self.now
        if self.helper_is and any(record.woken > 2 for record in protected):
            self._helper_found_out(protected)

    def _protected(self, pid: int) -> bool:
        if self.helper_is and not self._is_running(self.helper):
            return False
        return self.woken == "all" or self.woken == "culprits" and pid in self.culprits

    def _is_running(self, pid: int) -> bool:
        return pid not in self.records and pid not in self.sharing and pid not in self.ended

    def _helper_found_out(self, woken: list[SuspendedProcess]) -> None:
        for record in woken:
            record.since, record.woken, record.woken_at = self.now, 0, 0.0
        guilty = [record for record in woken if not record.presumed]
        if guilty:
            self.sharing[self.helper] = guilty[0].pid
            return
        stopped = {self.helper, *(self.culprits if self.helper_is == "boss" else ())}
        for pid in stopped - self.records.keys() - self.ended - self.sharing.keys():
            self.records[pid] = SuspendedProcess(
                pid=pid, created=1.0, name=f"program{pid}", since=self.now, presumed=True
            )
        self.records[self.helper].wakes = [
            (pid, 1.0) for pid in {record.pid for record in woken} | stopped - {self.helper}
        ]

    def _just_woken(self, pid: int) -> bool:
        """The first time comes as a surprise.  From then on it is held down."""
        return self._protected(pid) and self.records[pid].woken == 0

    def news(self) -> list[tuple[str, float, int | None]]:
        ready = [item for item in self.on_the_way if item[0] <= self.now]
        self.on_the_way = [item for item in self.on_the_way if item[0] > self.now]
        return [item[1:] for item in sorted(ready)]

    # -- the tracker ------------------------------------------------------
    def likelihood(self, topic: str = "") -> list[int]:
        assert topic == RUINED
        return sorted(self.likeness, key=lambda pid: self.likeness[pid])

    def suspects(self, exclude=(), topic: str = "") -> list[ProcessInfo]:
        left = [
            p for p in self.likelihood(topic)
            if p not in set(exclude) and p not in self.ended and self.starts.get(p, 0.0) <= self.now
        ]
        by_pid = {p.pid: p for p in self.people}
        return [by_pid[p] for p in left if self.likeness[p] < self.likeness[left[0]] + 1.0]

    def rivals(self, pid: int, topic: str = "") -> list[ProcessInfo]:
        return [
            p for p in self.people if p.pid in self.likeness and p.pid != pid
            and self.likeness[p.pid] < self.likeness.get(pid, 0.0) + 1.0
        ]

    def go_between(self, topic: str = "") -> None:
        return None

    def when_ended(self, pid: int) -> tuple[float, float] | None:
        when = self.ended_at.get(pid)
        return None if when is None else (when - STEP, when)

    def merely_started_it(self, pid: int, begin: float, end: float) -> bool:
        return False

    def written_by(self, pid: int, since: float, until: float = float("inf")) -> int:
        return 0 if pid == 5 or self.starts.get(pid, 0.0) > until else 1_000_000

    # -- the behaviour engine ---------------------------------------------
    def adopt(self, who: ProcessInfo, since: float = 0.0) -> None:
        self.charged[who.pid] = self.charged.get(who.pid, 0) + self.unexplained
        self.unexplained = 0

    def disown(self, pid: int) -> None:
        self.unexplained += self.charged.pop(pid, 0)

    def suspected_of_ruin(self) -> list[int]:
        return [pid for pid, count in self.charged.items() if count]

    def verdict_for(self, pid: int) -> ProcessVerdict:
        return ProcessVerdict(
            pid=pid, process=f"program{pid}", created=1.0, score=90.0,
            detections=[Detection(DetectionLayer.BEHAVIOR, "encrypt_in_place", "Behav.X", 90.0)],
        )

    def is_circumstantial(self, verdict: ProcessVerdict) -> bool:
        return True

    # -- the responder ----------------------------------------------------
    process_action = ActionKind.SUSPEND_PROCESS.value

    @property
    def holding(self) -> bool:
        return bool(self.records)

    def suspended(self) -> list[SuspendedProcess]:
        return sorted(self.records.values(), key=lambda record: record.since)

    def is_let_go(self, pid: int, created: float) -> bool:
        return False

    def is_examined_elsewhere(self, record: SuspendedProcess) -> bool:
        return False

    def serves_a_drive(self, pid: int) -> bool:
        return False

    def handle_process_threat(self, verdict: ProcessVerdict) -> list[ActionResult]:
        if verdict.pid in self.records:
            assert self.records[verdict.pid].companion, "dwa razy ten sam"
            return [ActionResult(ActionKind.REPORT, f"pid:{verdict.pid}", True)]
        self.orders += 1
        self.records[verdict.pid] = SuspendedProcess(
            pid=verdict.pid, created=1.0, name=verdict.process, since=self.now, presumed=True,
        )
        for pid in self.culprits if verdict.pid == self.starter else ():
            if self._is_running(pid):
                self.records[pid] = SuspendedProcess(
                    pid=pid, created=1.0, name=f"program{pid}", since=self.now, presumed=True,
                    companion=True,
                )
        return [ActionResult(ActionKind.SUSPEND_PROCESS, f"pid:{verdict.pid}", True)]

    def release(self, pid: int, why: str) -> ActionResult:
        since = self.records.pop(pid).since
        self.convicted.pop(pid, None)        # that was a mistake, then
        if pid not in self.culprits and pid != self.helper:
            self.stood.append(self.now - since)
        self.sharing = {who: whose for who, whose in self.sharing.items() if whose != pid}
        self.orders += 1
        return ActionResult(ActionKind.RESUME_PROCESS, f"pid:{pid}", True, why)

    def share_fate(self, pid: int, helpers) -> None:
        for helper in helpers:
            del self.records[helper]
            self.sharing[helper] = pid

    def confirm(
        self, pid: int, *, ask: bool = False, beyond_doubt: bool = True, evidence=None
    ) -> list[ActionResult]:
        self.records[pid].presumed, self.records[pid].proven = False, beyond_doubt
        self.convicted.setdefault(pid, self.now)
        self.ever_convicted.add(pid)
        if not self.left:
            self.coincidences.add(pid)
        if beyond_doubt and self.kills and not ask:
            self.end(pid)
        return [ActionResult(ActionKind.SUSPEND_PROCESS, f"pid:{pid}", True)]

    def end(self, pid: int) -> None:
        del self.records[pid]
        self.ended |= {pid, *(who for who, whose in self.sharing.items() if whose == pid)}

    def reconsider(self, pid: int, why: str) -> None:
        self.records[pid].presumed, self.records[pid].proven = True, False
        self.convicted.pop(pid, None)
        self.orders += 1

    def enforce(self) -> None:
        for record in self.suspended():
            if record.woken >= 5 and record.proven:
                self.end(record.pid)


def investigate(world: World, monkeypatch, seconds: float = 25.0) -> Trial:
    """The part of the monitor that matters here, for some simulated time."""
    monkeypatch.setattr(module.time, "time", lambda: world.now)
    monkeypatch.setattr(
        module, "describe_process", lambda pid: next(p for p in world.people if p.pid == pid)
    )
    trial = Trial(
        world, world, world,
        known_until=lambda: min([world.now, *(item[2] for item in world.on_the_way)]),
    )
    until = world.now + seconds
    while world.now < until:
        world.pass_time(STEP)
        for path, when, by in world.news():
            trial.harm(path, when, by, seen=by is not None and world.dice.random() < 0.5)
            if by is None or by in world.ended:
                world.unexplained += 1
            else:
                world.charged[by] = world.charged.get(by, 0) + 1
        world.enforce()
        trial.review(world.now)
        for pid, count in list(world.charged.items()):
            if count >= ALARM and pid not in world.records and pid not in world.ended:
                if trial.in_progress:
                    if not trial.should_join(pid):
                        continue
                elif trial.explained(world.now):
                    continue
                trial.charge(world.verdict_for(pid))
                world.handle_process_threat(world.verdict_for(pid))
        if world.unexplained >= ALARM and not trial.in_progress and not trial.explained(world.now):
            trial.accuse_next(world.now)
    return trial


class Office:
    """One of several Aegis at work in the same world: the window, say, and a terminal.

    The list of those suspended is shared.  What it knows and when, and what it makes of
    that, is its own.
    """

    def __init__(self, world: World, number: int) -> None:
        self.world, self.me = world, (number, 1.0)
        self.charged: dict[int, int] = {}
        self.unexplained = 0
        self.heard = 0
        self.on_the_way: list[tuple[float, str, float, int | None]] = []
        self.delay = world.dice.choice([0.1, 0.2, 0.4])
        self.trial = Trial(self, self, self, known_until=lambda: min(
            [world.now, *(item[2] for item in self.on_the_way)]
        ))

    def __getattr__(self, name: str) -> Any:
        return getattr(self.world, name)

    adopt, disown, suspected_of_ruin = World.adopt, World.disown, World.suspected_of_ruin

    def handle_process_threat(self, verdict: ProcessVerdict) -> list[ActionResult]:
        if any(
            self.is_examined_elsewhere(record) and record.presumed
            and self.world.now - record.since < 0.5 for record in self.world.records.values()
        ):
            return [ActionResult(ActionKind.REPORT, f"pid:{verdict.pid}", True)]
        before = set(self.world.records)
        results = self.world.handle_process_threat(verdict)
        for pid in self.world.records.keys() - before:
            self.world.records[pid].examiner = self.me
        return results

    def is_examined_elsewhere(self, record: SuspendedProcess) -> bool:
        return record.examiner not in (None, self.me)

    def goes_on(self) -> None:
        """What the monitor does each time it comes round."""
        world, dice = self.world, self.world.dice
        for number, (when, pid) in enumerate(world.lost[self.heard :], start=self.heard):
            self.on_the_way.append((
                when + self.delay + dice.uniform(0.0, 0.1), f"/dom/{number}", when,
                pid if dice.random() < world.named else None,
            ))
        self.heard = len(world.lost)
        ready = sorted(item for item in self.on_the_way if item[0] <= world.now)
        self.on_the_way = [item for item in self.on_the_way if item[0] > world.now]
        for _then, path, when, by in ready:
            self.trial.harm(path, when, by, seen=by is not None and dice.random() < 0.5)
            if by is None or by in world.ended:
                self.unexplained += 1
            else:
                self.charged[by] = self.charged.get(by, 0) + 1
        self.trial.review(world.now)
        for pid, count in list(self.charged.items()):
            if count < ALARM or pid in world.records or pid in world.ended:
                continue
            if self.trial.in_progress:
                if not self.trial.should_join(pid):
                    continue
            elif self.trial.explained(world.now):
                continue
            self.trial.charge(world.verdict_for(pid))
            self.handle_process_threat(world.verdict_for(pid))
        if (
            self.unexplained >= ALARM and not self.trial.in_progress
            and not self.trial.explained(world.now)
        ):
            self.trial.accuse_next(world.now)


@pytest.fixture()
def investigations(monkeypatch):
    """Runs one for every seed and hands over the worlds as they were in the end."""

    def run(seeds, seconds: float = 25.0, **given: Any) -> list[World]:
        worlds = []
        for seed in seeds:
            worlds.append(world := World(seed, **given))
            world.story = f"śledztwo {seed}: sprawcy {world.culprits}, {given}"
            investigate(world, monkeypatch, seconds)
        return worlds

    return run


def caught(world: World) -> bool:
    return world.convicted.keys() | world.ended | world.sharing.keys() >= world.culprits


def wronged(world: World) -> set[int]:
    """Innocent programs found guilty while the attack was still going on.

    That it ended by itself at the very moment somebody was suspended is a
    coincidence nobody can see through.
    """
    accused = world.convicted.keys() | world.ended
    return accused - world.culprits - world.coincidences - {world.helper}


@pytest.mark.parametrize("part", range(4))
def test_no_innocent_program_is_ever_found_guilty(investigations, part):
    """One culprit, everything else left to chance."""
    worlds = investigations(range(part * 400, part * 400 + 400), culprits=1)
    for world in worlds:
        assert not wronged(world), world.story
        assert world.orders <= 60, f"w kółko wstrzymywani i wznawiani; {world.story}"
    could = [world for world in worlds if world.left]
    assert sum(map(caught, could)) >= 0.97 * len(could)
    stood = sorted(time for world in worlds for time in world.stood)
    assert stood[len(stood) // 2] <= 0.6 and stood[int(len(stood) * 0.95)] <= 6.0


def test_two_attackers_at_once(investigations):
    """Whoever is let go, it starts again.  Convicting everybody in sight would be easy."""
    worlds = investigations(range(600), culprits=2, left=100_000, woken="nobody")
    assert sum(1 for world in worlds if wronged(world)) <= 3
    assert sum(map(caught, worlds)) >= 0.95 * len(worlds)


def test_a_second_attacker_does_not_set_the_first_one_free(investigations):
    """It goes on although the one found guilty stands still.  Was that a mistake, then?
    Not if whoever goes on has only just been started: that makes two of them."""
    worlds = investigations(
        range(200), seconds=60.0, culprits=2, left=100_000, woken="nobody", second_after=8.0
    )
    assert not [world.story for world in worlds if wronged(world)]
    assert sum(map(caught, worlds)) >= 0.99 * len(worlds)
    assert not [(world.story, world.relapses) for world in worlds if world.relapses]


def test_two_aegis_are_no_worse_than_one(investigations, monkeypatch):
    """The window and a terminal guard the same folder.  They used to undo what the other had
    done, and let the culprit go up to four times."""
    outcome = {}
    for offices in (1, 2):
        lost, wrong, free = [], [], []
        for seed in range(250):
            world = World(seed, culprits=1, left=100_000, woken="nobody", burst=None)
            world.story = f"{offices} x Aegis, śledztwo {seed}: sprawca {world.culprits}"
            monkeypatch.setattr(module.time, "time", lambda: world.now)
            monkeypatch.setattr(
                module, "describe_process",
                lambda pid: next(p for p in world.people if p.pid == pid),
            )
            at_work = [Office(world, number) for number in range(offices)]
            for _ in range(200):
                world.pass_time(STEP)
                for office in at_work:
                    office.goes_on()
            lost.append(len(world.lost))
            wrong += [world.story] if wronged(world) else []
            free += [] if caught(world) else [world.story]
        outcome[offices] = sorted(lost)
        assert not wrong and len(free) <= 2, (wrong, free)
    one, two = outcome[1], outcome[2]
    assert two[len(two) // 2] <= one[len(one) // 2] * 1.3 + 3
    assert two[int(len(two) * 0.95)] <= one[int(len(one) * 0.95)] * 1.5 + 5


def test_more_attackers_than_may_be_held_at_once(investigations):
    """All those standing still used to be cleared, because it went on without them, and
    from then on nobody was in the way of any of the seven."""
    worlds = [
        world for seed in range(80) if len(World(seed).people) >= 7
        for world in investigations([seed], culprits=7, left=100_000, pace=0.01, woken="nobody")
    ]
    assert len(worlds) >= 15 and not any(wronged(world) for world in worlds)
    lost = sorted(len(world.lost) for world in worlds)
    # 17,000 is what they manage if nobody stops them.
    assert lost[len(lost) // 2] <= 2_000 and lost[-1] <= 8_000


@pytest.mark.parametrize("woken", ["culprits", "all"])
def test_waking_them_up_does_not_help(investigations, woken):
    """They are held down.  And the one that is ended for it is the right one."""
    worlds = investigations(range(300), culprits=1, left=3000, woken=woken, kills=True)
    assert not [world.story for world in worlds if wronged(world)]
    assert sum(map(caught, worlds)) >= 0.99 * len(worlds)


@pytest.mark.parametrize("helper_is", ["alone", "boss", "culprit"])
def test_a_helper_who_is_found_out_confuses_nobody(investigations, helper_is):
    """He is stopped along with whoever he wakes up, and maybe with the culprit, whom he has
    started.  That it becomes quiet then must not be held against the one he woke up."""
    for woken in ("culprits", "all"):
        worlds = investigations(
            range(300), culprits=1, left=100_000, woken=woken, helper_is=helper_is
        )
        assert not [world.story for world in worlds if wronged(world)]
        assert sum(map(caught, worlds)) >= 0.97 * len(worlds), woken
        assert max(world.orders for world in worlds) <= 60


@pytest.mark.parametrize("named", [0.0, 0.3])
def test_whoever_started_the_culprit_is_not_blamed(investigations, named):
    """He is suspected first, and whatever he has started is stopped along with him."""
    worlds = investigations(
        range(400), culprits=1, left=100_000, woken="nobody", named=named, started_by_another=True
    )
    assert not [world.story for world in worlds if wronged(world)]
    assert sum(map(caught, worlds)) >= 0.97 * len(worlds)


def test_it_became_quiet_when_he_was_first_stopped(investigations):
    """And not when he was stopped for good, once it was known who kept waking him up.  The
    one who had gone unnoticed all the while used to look more suspicious than that."""
    for seeds in (range(2000, 2100), range(2250, 2350), range(2650, 2750)):
        worlds = investigations(
            seeds, culprits=1, left=100_000, burst="any", pace=0.01, woken="all",
            helper_is="boss",
        )
        assert not [world.story for world in worlds if wronged(world)]


def test_nobody_is_killed_because_an_attack_paused(investigations):
    """With programs being ended without asking there is no going back.  An attack that
    works in bursts looks as if it had been stopped, whoever has just been suspended."""
    worlds = investigations(
        range(300), culprits=1, left=100_000, burst=(40, 4.0), pace=0.01, woken="nobody", kills=True
    )
    assert not [world.story for world in worlds if world.ended - world.culprits]
    assert sum(map(caught, worlds)) >= 0.95 * len(worlds)


def test_the_end_of_a_pause_is_no_proof(investigations):
    """It ends when it ends, and that may well be right after an innocent program was let
    go.  This used to be beyond doubt: once in 800 investigations, and four times here."""
    worlds = investigations(
        range(8500, 8920), culprits=1, left=100_000, burst="any", pace=0.01, woken="nobody",
        kills=True,
    )
    assert not [world.story for world in worlds if wronged(world)]
    assert sum(map(caught, worlds)) >= 0.9 * len(worlds)


def test_the_same_coincidence_does_not_happen_twice(investigations):
    """The pauses are as regular as the experiments, so it very well did.  The second one
    has to be different: longer than the pause that may have come to its end."""
    worlds = investigations(
        range(50, 350), culprits=1, left=100_000, burst="any", pace=0.01, woken="nobody",
        started_by_another=True,
    )
    assert not [world.story for world in worlds if wronged(world)]


def test_lookalikes(investigations):
    """Everybody writes exactly like the culprit; only the experiment can tell."""
    worlds = investigations(
        range(300), culprits=1, left=100_000, named=0.0, burst=None, alike=True, woken="nobody"
    )
    assert not [world.story for world in worlds if wronged(world) or not caught(world)]


def test_working_in_bursts_does_not_help(investigations):
    """Always suspended in a pause, when it is quiet anyway.  It takes longer to be sure
    then, but not many more documents."""
    worlds = investigations(
        range(300), seconds=60.0, culprits=1, left=100_000, burst=(25, 2.5), pace=0.01,
        woken="nobody",
    )
    assert not [world.story for world in worlds if wronged(world)]
    assert sum(map(caught, worlds)) >= 0.98 * len(worlds)
    lost = sorted(len(world.lost) for world in worlds)
    assert lost[len(lost) // 2] <= 50 and lost[int(len(lost) * 0.95)] <= 110


def test_an_attack_that_is_over_is_not_put_down_to_anybody(investigations):
    """There were only so many documents, and nobody was suspended in time."""
    worlds = investigations(
        range(400), culprits=1, left=30, pace=0.01, burst=None, named=0.0, delay=0.4,
        woken="nobody",
    )
    assert not any(world.left for world in worlds)
    assert sum(1 for w in worlds if w.convicted.keys() - w.culprits) <= 0.02 * len(worlds)


@pytest.mark.parametrize("left, delay", [(30, 0.1), (30, 0.4), (45, 0.2), (60, 0.2), (90, 0.4)])
def test_the_culprit_was_done_and_gone(investigations, left, delay):
    """There was nothing left to destroy, so he ended.  In a small folder that happens before
    anybody has been stopped for it, or just then - and everybody else is innocent."""
    worlds = investigations(
        range(120), seconds=12.0, culprits=1, left=left, pace=0.01, burst=None, named=0.0,
        delay=delay, woken="nobody", ends=True,
    )
    for world in worlds:
        assert not world.convicted.keys() - world.culprits, world.story
        assert not world.records.keys() - world.culprits, world.story


def test_nobody_is_left_standing(investigations):
    """Whatever comes of it, an investigation comes to an end."""
    for world in investigations(range(300), seconds=90.0, left=300):
        on_trial = [pid for pid, record in world.records.items() if record.presumed]
        assert not on_trial, f"{world.story}: nadal na próbie {on_trial}"
