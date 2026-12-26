"""Responder: does it act, and does it refuse to shoot itself in the foot?"""

from __future__ import annotations

import contextlib
import os
import pty
import shutil
import signal
import subprocess
import sys
import threading
import time
from types import SimpleNamespace

import pytest

from aegis.events import EventType
from aegis.models import (
    SCORE_BEHAVIOR_STRONG,
    SCORE_HASH_MATCH,
    ActionKind,
    ActionResult,
    Detection,
    DetectionLayer,
    FileVerdict,
    ProcessVerdict,
    Severity,
)
from aegis.engine.verdict import apply_to_file_verdict, apply_to_process_verdict
from aegis.core import helpers
from aegis.realtime import drives
from aegis.realtime.attribution import boot_id, describe_process, is_kernel_thread
from aegis.realtime.programs import file_of
from aegis.realtime.responder import HAVE_PSUTIL, Responder
from conftest import process_state


# --------------------------------------------------------------------------
# Lightweight stand-ins for Agent A's modules
# --------------------------------------------------------------------------
class FakeQuarantine:
    """Records calls and really moves the file, like the contract's vault."""

    def __init__(self, config, fail: bool = False) -> None:
        self.config = config
        self.calls: list[tuple[str, str]] = []
        self.fail = fail
        self._counter = 0

    def quarantine(self, path, verdict=None, threat_name="") -> ActionResult:
        self.calls.append((str(path), threat_name))
        if self.fail:
            raise OSError("skarbiec niedostępny")
        self._counter += 1
        entry_id = f"entry{self._counter}"
        self.config.quarantine_dir.mkdir(parents=True, exist_ok=True)
        target = self.config.quarantine_dir / f"{entry_id}.bin"
        try:
            shutil.move(str(path), str(target))
        except OSError as exc:
            return ActionResult(
                kind=ActionKind.QUARANTINE, target=str(path), ok=False, detail=str(exc)
            )
        return ActionResult(
            kind=ActionKind.QUARANTINE,
            target=str(path),
            ok=True,
            detail=f"entry_id={entry_id}",
        )


class FakeScanner:
    """Flags every path listed in ``bad`` as a signature hit."""

    def __init__(self, bad: set[str] | None = None) -> None:
        self.bad = {str(p) for p in (bad or set())}
        self.scanned: list[str] = []

    def scan_file(self, path, *, data=None) -> FileVerdict:
        self.scanned.append(str(path))
        verdict = FileVerdict(path=str(path), size=os.path.getsize(path) if os.path.exists(path) else 0)
        if str(path) in self.bad:
            verdict.detections.append(
                Detection(
                    layer=DetectionLayer.SIGNATURE,
                    rule="sha256_match",
                    threat_name="Sim.Ransom.Payload",
                    score=SCORE_HASH_MATCH,
                )
            )
        return apply_to_file_verdict(verdict)


def file_threat(path, *, severity_score: float = SCORE_HASH_MATCH) -> FileVerdict:
    verdict = FileVerdict(path=str(path), size=68)
    verdict.detections.append(
        Detection(
            layer=DetectionLayer.SIGNATURE,
            rule="sha256_match",
            threat_name="Sim.Eicar.Test",
            score=severity_score,
        )
    )
    return apply_to_file_verdict(verdict)


def process_threat(pid: int | None, *, touched: list[str] | None = None) -> ProcessVerdict:
    info = describe_process(pid) if pid else None
    verdict = ProcessVerdict(
        pid=pid, process="locker.bin", cmdline="./locker.bin",
        created=info.created if info else 0.0,
    )
    for rule in ("mass_file_modify", "encrypt_in_place", "mass_rename_extension"):
        verdict.detections.append(
            Detection(
                layer=DetectionLayer.BEHAVIOR,
                rule=rule,
                threat_name=f"Behav.{rule}",
                score=SCORE_BEHAVIOR_STRONG,
                pid=pid,
            )
        )
    verdict.touched_paths = list(touched or [])
    return apply_to_process_verdict(verdict)


@pytest.fixture()
def spawn():
    """Spawn throwaway child processes and guarantee they are reaped."""
    children: list[subprocess.Popen] = []

    def _spawn(args=("sleep", "30")) -> subprocess.Popen:
        proc = subprocess.Popen(list(args))
        children.append(proc)
        return proc

    yield _spawn

    for proc in children:
        try:
            proc.kill()
        except OSError:
            pass
        try:
            proc.wait(timeout=5)
        except Exception:  # noqa: BLE001
            pass


def alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


# --------------------------------------------------------------------------
# Files
# --------------------------------------------------------------------------
def test_quarantine_is_the_default_file_action(config, bus, tmp_path):
    sample = tmp_path / "watched" / "evil.bin"
    sample.write_bytes(b"X5O!P%@AP")
    vault = FakeQuarantine(config)
    responder = Responder(config, bus, vault)

    results = responder.handle_file_threat(file_threat(sample))

    assert [r.kind for r in results] == [ActionKind.QUARANTINE]
    assert results[0].ok
    assert "entry_id=" in results[0].detail
    assert vault.calls == [(str(sample), "Sim.Eicar.Test")]
    assert not sample.exists()
    actions = bus.history(types={EventType.ACTION_TAKEN})
    assert actions and actions[-1].payload["action"] == "quarantine"


def test_file_threat_below_min_severity_is_only_reported(config, bus, tmp_path):
    sample = tmp_path / "watched" / "maybe.bin"
    sample.write_bytes(b"data")
    config.realtime_min_severity = "high"
    vault = FakeQuarantine(config)
    responder = Responder(config, bus, vault)

    # 12 points of heuristic evidence -> LOW, far under the HIGH floor.
    verdict = file_threat(sample, severity_score=20.0)
    assert verdict.severity is Severity.LOW
    results = responder.handle_file_threat(verdict)

    assert [r.kind for r in results] == [ActionKind.REPORT]
    assert vault.calls == []
    assert sample.exists()


def test_delete_action_removes_the_file(config, bus, tmp_path):
    sample = tmp_path / "watched" / "evil.bin"
    sample.write_bytes(b"evil")
    config.realtime_action = ActionKind.DELETE
    responder = Responder(config, bus, FakeQuarantine(config))

    results = responder.handle_file_threat(file_threat(sample))

    assert results[0].kind is ActionKind.DELETE and results[0].ok
    assert not sample.exists()


def test_report_action_leaves_the_file_alone(config, bus, tmp_path):
    sample = tmp_path / "watched" / "evil.bin"
    sample.write_bytes(b"evil")
    config.realtime_action = ActionKind.REPORT
    vault = FakeQuarantine(config)
    responder = Responder(config, bus, vault)

    results = responder.handle_file_threat(file_threat(sample))

    assert results[0].kind is ActionKind.REPORT and results[0].ok
    assert vault.calls == []
    assert sample.exists()


def test_dry_run_never_touches_the_file(config, bus, tmp_path):
    sample = tmp_path / "watched" / "evil.bin"
    sample.write_bytes(b"evil")
    vault = FakeQuarantine(config)
    responder = Responder(config, bus, vault, dry_run=True)

    results = responder.handle_file_threat(file_threat(sample))

    assert results[0].ok and "[próba]" in results[0].detail
    assert vault.calls == []
    assert sample.exists()

    # Per-call override works too, in both directions.
    assert "[próba]" in responder.handle_file_threat(
        file_threat(sample), dry_run=True
    )[0].detail
    responder.dry_run = False
    config.realtime_action = ActionKind.DELETE
    assert responder.handle_file_threat(file_threat(sample))[0].ok
    assert not sample.exists()


def test_clean_verdict_triggers_no_action(config, bus, tmp_path):
    sample = tmp_path / "watched" / "ok.txt"
    sample.write_text("nic ciekawego", encoding="utf-8")
    responder = Responder(config, bus, FakeQuarantine(config))
    assert responder.handle_file_threat(FileVerdict(path=str(sample))) == []


def test_threat_inside_our_own_data_dir_is_refused(config, bus):
    internal = config.quarantine_dir / "entry1.bin"
    internal.write_bytes(b"zaciemniony")
    vault = FakeQuarantine(config)
    responder = Responder(config, bus, vault)

    results = responder.handle_file_threat(file_threat(internal))

    assert results[0].kind is ActionKind.REPORT
    assert not results[0].ok
    assert vault.calls == []
    assert internal.exists()


def test_quarantine_failure_is_reported_not_raised(config, bus, tmp_path):
    sample = tmp_path / "watched" / "evil.bin"
    sample.write_bytes(b"evil")
    responder = Responder(config, bus, FakeQuarantine(config, fail=True))

    results = responder.handle_file_threat(file_threat(sample))

    assert results[0].kind is ActionKind.QUARANTINE
    assert not results[0].ok
    assert "skarbiec" in results[0].detail
    assert sample.exists()


def test_missing_quarantine_module_degrades_to_report(config, bus, tmp_path):
    sample = tmp_path / "watched" / "evil.bin"
    sample.write_bytes(b"evil")
    responder = Responder(config, bus, None)  # type: ignore[arg-type]
    results = responder.handle_file_threat(file_threat(sample))
    assert results[0].kind is ActionKind.REPORT and not results[0].ok
    assert sample.exists()


# --------------------------------------------------------------------------
# Self-protection: the rules that keep the antivirus alive
# --------------------------------------------------------------------------
def test_kill_process_tree_refuses_init(config, bus):
    responder = Responder(config, bus, FakeQuarantine(config))
    result = responder.kill_process_tree(1)
    assert isinstance(result, ActionResult)
    assert result.kind is ActionKind.KILL_PROCESS
    assert not result.ok
    assert "PID 1" in result.detail
    assert alive(1)


def test_kill_process_tree_refuses_own_process(config, bus):
    responder = Responder(config, bus, FakeQuarantine(config))
    result = responder.kill_process_tree(os.getpid())
    assert not result.ok
    assert "własny proces" in result.detail
    assert alive(os.getpid())


def test_kill_process_tree_refuses_its_own_parent(config, bus):
    responder = Responder(config, bus, FakeQuarantine(config))
    result = responder.kill_process_tree(os.getppid())
    assert not result.ok
    assert "przodkiem" in result.detail
    assert alive(os.getppid())


def test_kill_process_tree_refuses_every_ancestor(config, bus):
    """Walk the whole chain up from the test process; none may be killable."""
    responder = Responder(config, bus, FakeQuarantine(config))
    ancestors = responder._own_ancestors()          # noqa: SLF001
    assert ancestors, "nie udało się ustalić przodków procesu testowego"
    for pid in ancestors:
        result = responder.kill_process_tree(pid)
        assert not result.ok, f"zgodzono się zabić przodka {pid}"
        assert alive(pid) or pid == 1


@pytest.mark.parametrize("pid", [0, -1, -4242])
def test_kill_process_tree_refuses_nonsense_pids(config, bus, pid):
    responder = Responder(config, bus, FakeQuarantine(config))
    result = responder.kill_process_tree(pid)
    assert not result.ok
    assert "odmowa" in result.detail


def test_kill_process_tree_reports_a_missing_process(config, bus):
    responder = Responder(config, bus, FakeQuarantine(config))
    result = responder.kill_process_tree(4_000_000)
    assert not result.ok
    assert "nie istnieje" in result.detail


def test_kill_refusal_is_published(config, bus):
    responder = Responder(config, bus, FakeQuarantine(config))
    responder.kill_process_tree(1)
    actions = bus.history(types={EventType.ACTION_TAKEN})
    assert len(actions) == 1
    assert actions[0].payload["ok"] is False
    assert actions[0].level == "warning"


# --------------------------------------------------------------------------
# Real termination
# --------------------------------------------------------------------------
def test_dry_run_kill_leaves_the_process_running(config, bus, spawn):
    proc = spawn()
    responder = Responder(config, bus, FakeQuarantine(config))
    result = responder.kill_process_tree(proc.pid, dry_run=True)
    assert result.ok
    assert "[próba]" in result.detail
    assert alive(proc.pid)


def test_kill_process_tree_kills_the_whole_tree(config, bus, spawn):
    # A shell that forks a child and waits: two pids, one tree.
    parent = spawn(("sh", "-c", "sleep 30 & sleep 30"))
    deadline = time.monotonic() + 5.0
    children: list[int] = []
    while time.monotonic() < deadline and not children:
        children = _children_of(parent.pid)
    assert children, "proces potomny nie wystartował"

    responder = Responder(config, bus, FakeQuarantine(config))
    result = responder.kill_process_tree(parent.pid)

    assert result.ok, result.detail
    parent.wait(timeout=5)
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline and any(alive(pid) for pid in children):
        pass
    assert not any(alive(pid) for pid in children), "potomek przeżył zabicie drzewa"


def _children_of(pid: int) -> list[int]:
    out: list[int] = []
    try:
        entries = [int(name) for name in os.listdir("/proc") if name.isdigit()]
    except OSError:  # pragma: no cover - non-Linux
        return out
    for candidate in entries:
        try:
            with open(f"/proc/{candidate}/stat", "rb") as fh:
                raw = fh.read()
            tail = raw[raw.rindex(b")") + 2 :].split()
            if int(tail[1]) == pid:
                out.append(candidate)
        except (OSError, ValueError, IndexError):
            continue
    return out


# --------------------------------------------------------------------------
# Processes
# --------------------------------------------------------------------------
def state(pid: int) -> str:
    """One-letter process state from /proc: T is stopped, S sleeping, Z dead."""
    with open(f"/proc/{pid}/stat", encoding="utf-8") as fh:
        return fh.read().rsplit(")", 1)[1].split()[0]


needs_proc = pytest.mark.skipif(not os.path.isdir("/proc/self"), reason="wymaga /proc")

#: Does something every other millisecond, and says how much it has got done.
BUSY = """
import sys, time
done = 0
while True:
    done += 1
    with open(sys.argv[1], 'w') as fh:
        fh.write('%09d' % done)
    time.sleep(0.002)
"""
#: Tells somebody else to go on, over and over again.
WAKER = """
import os, signal, sys, time
pid, pause = int(sys.argv[1]), float(sys.argv[2])
while True:
    os.kill(pid, signal.SIGCONT)
    if pause:
        time.sleep(pause)
"""


@pytest.fixture(params=[True, False], ids=["psutil", "bez-psutil"])
def with_and_without_psutil(request, monkeypatch):
    if request.param and not HAVE_PSUTIL:
        pytest.skip("brak psutil")
    monkeypatch.setattr("aegis.realtime.responder.HAVE_PSUTIL", request.param)


@needs_proc
def test_default_reaction_can_be_undone(config, bus, spawn, with_and_without_psutil):
    """The default has to stop the damage *and* be harmless if it was wrong."""
    proc = spawn(("sh", "-c", "sleep 30 & wait"))
    deadline = time.monotonic() + 5
    while not (children := _children_of(proc.pid)) and time.monotonic() < deadline:
        time.sleep(0.01)
    assert config.behavior_action is ActionKind.SUSPEND_PROCESS
    responder = Responder(config, bus, FakeQuarantine(config))

    results = responder.handle_process_threat(process_threat(proc.pid))
    assert [(r.kind, r.ok) for r in results] == [(ActionKind.SUSPEND_PROCESS, True)]
    assert all(settled(p, "T") for p in (proc.pid, *children)), "drzewo ma stać w całości"
    waiting = responder.suspended()
    assert [w.pid for w in waiting] == [proc.pid]
    assert waiting[0].reasons and waiting[0].threat_name

    assert responder.resume_process(proc.pid).ok
    assert "T" not in {state(p) for p in (proc.pid, *children)}
    assert responder.suspended() == []

    # The user has spoken: the same process is not stopped again.
    again = responder.handle_process_threat(process_threat(proc.pid))
    assert again[0].kind is ActionKind.REPORT and "dopuszczony" in again[0].detail
    assert state(proc.pid) != "T"


@needs_proc
def test_ending_a_suspended_process_puts_its_program_away(config, bus, spawn, tmp_path):
    """Otherwise the same program could simply be started again."""
    import shutil

    program = tmp_path / "pobrane" / "locker"
    program.parent.mkdir()
    shutil.copy(shutil.which("sleep"), program)
    proc = spawn((str(program), "30"))
    vault = FakeQuarantine(config)
    responder = Responder(config, bus, vault)
    verdict = process_threat(proc.pid)
    verdict.program = str(program)
    responder.handle_process_threat(verdict)
    assert vault.calls == [], "dopóki użytkownik nie zdecyduje, plik zostaje"

    results = responder.end_suspended(proc.pid)
    assert [(r.kind, r.ok) for r in results] == [
        (ActionKind.KILL_PROCESS, True), (ActionKind.QUARANTINE, True)
    ]
    proc.wait(timeout=5)
    assert not alive(proc.pid) and not program.exists()
    assert responder.suspended() == []


@needs_proc
def test_programs_of_the_system_are_never_put_away(config, bus, spawn):
    """``bash skrypt.sh``: stop the process, but bash itself is not the culprit."""
    import shutil

    proc = spawn()
    vault = FakeQuarantine(config)
    config.behavior_action = ActionKind.KILL_PROCESS
    verdict = process_threat(proc.pid)
    verdict.program = os.path.realpath(shutil.which("sleep"))
    results = Responder(config, bus, vault).handle_process_threat(verdict)
    assert [(r.kind, r.ok) for r in results] == [(ActionKind.KILL_PROCESS, True)]
    assert vault.calls == [] and os.path.exists(verdict.program)


@needs_proc
def test_suspended_processes_survive_a_restart_of_the_product(config, bus, spawn):
    """A frozen program with no trace of why would be worse than the alarm."""
    proc = spawn()
    Responder(config, bus, FakeQuarantine(config)).handle_process_threat(process_threat(proc.pid))
    later = Responder(config, bus, FakeQuarantine(config))
    assert [w.pid for w in later.suspended()] == [proc.pid]
    assert later.resume_process(proc.pid).ok
    assert Responder(config, bus, FakeQuarantine(config)).suspended() == []


def settled(pid: int, wanted: str, timeout: float = 3.0) -> bool:
    """Has the process reached one of the *wanted* states?"""
    deadline = time.monotonic() + timeout
    while state(pid) not in wanted and time.monotonic() < deadline:
        time.sleep(0.005)
    return state(pid) in wanted


@needs_proc
def test_closing_the_terminal_does_not_let_a_suspended_program_go(config, bus):
    """The kernel tells stopped jobs to go on when their terminal goes away.

    130 documents were still there when a real test closed the terminal of a program
    "that stands still and will do nothing more", and then none.
    """
    job = "import signal, time; signal.signal(signal.SIGHUP, signal.SIG_IGN); time.sleep(60)"
    terminal = subprocess.Popen(
        [sys.executable, "-c",
         "import subprocess, sys, time\n"
         # As a shell does it: every job in a process group of its own.
         f"job = subprocess.Popen([sys.executable, '-c', {job!r}], preexec_fn=__import__('os').setpgrp)\n"
         "print(job.pid, flush=True); time.sleep(60)"],
        stdout=subprocess.PIPE, text=True, start_new_session=True,
    )
    pid = int(terminal.stdout.readline())
    try:
        time.sleep(0.3)                      # until it ignores the hang-up
        responder = Responder(config, bus, FakeQuarantine(config))
        assert responder.handle_process_threat(process_threat(pid))[0].ok
        assert settled(pid, "T")
        terminal.kill()
        terminal.wait(5)
        assert settled(pid, "SR"), "jądro miało go obudzić"

        assert [w.pid for w in responder.suspended()] == [pid]
        assert settled(pid, "T"), "miał zostać zatrzymany ponownie"
        assert any("terminala" in event.message for event in bus.history())
        # Said once, and not at every look.
        said = len(bus.history())
        assert responder.suspended() and len(bus.history()) == said
    finally:
        terminal.stdout.close()
        os.kill(pid, signal.SIGKILL)


@needs_proc
def test_a_program_that_keeps_being_woken_up_is_ended(config, bus, spawn):
    """Suspending does not hold it, and there is no time to wait for the user."""
    proc = spawn()
    responder = Responder(config, bus, FakeQuarantine(config))
    responder.handle_process_threat(process_threat(proc.pid))
    results: list[ActionResult] = []
    for times in range(1, 12):
        assert settled(proc.pid, "T")
        os.kill(proc.pid, signal.SIGCONT)    # by us, and we cannot be stopped for it
        time.sleep(0.02)
        results += responder.enforce()
        if results:
            break
    assert times >= 5, "kilka razy to jeszcze nie upór"
    assert [(r.kind, r.ok) for r in results] == [(ActionKind.KILL_PROCESS, True)]
    assert responder.suspended() == []


@needs_proc
def test_nobody_is_ended_on_mere_suspicion(config, bus, spawn):
    """However often it is woken up: a helper of the culprit may simply wake everybody."""
    proc = spawn()
    config.behavior_action = ActionKind.KILL_PROCESS.value
    responder = Responder(config, bus, FakeQuarantine(config))
    verdict = process_threat(proc.pid)
    verdict.circumstantial = True
    responder.handle_process_threat(verdict)

    def wake_up(times: int) -> None:
        for _ in range(times):
            os.kill(proc.pid, signal.SIGCONT)
            time.sleep(0.02)
            assert responder.enforce() == []

    wake_up(12)
    assert settled(proc.pid, "T") and alive(proc.pid)
    assert responder.suspended()[0].presumed and responder.suspended()[0].woken > 5
    asked = [e for e in bus.history() if "Najlepiej zdecyduj" in e.message]
    assert len(asked) == 1, "raz, a nie za każdym razem"

    # Found guilty because it became quiet: still not certain enough.
    responder.confirm(proc.pid, beyond_doubt=False)
    wake_up(6)
    assert alive(proc.pid)
    assert [r.kind for r in responder.confirm(proc.pid)] == [ActionKind.KILL_PROCESS]


@needs_proc
def test_whoever_wakes_it_up_shares_its_fate(config, bus, spawn, tmp_path):
    """Stopping it again ten times a second changes nothing if somebody wakes it up a
    thousand times: it simply goes on.  So the other one has to stop as well."""
    counter = tmp_path / "licznik"
    proc = spawn((sys.executable, "-c", BUSY, str(counter)))
    waker = spawn((sys.executable, "-c", WAKER, str(proc.pid), "0"))
    responder = Responder(config, bus, FakeQuarantine(config))
    time.sleep(0.2)
    responder.handle_process_threat(process_threat(proc.pid))
    deadline = time.monotonic() + 8
    while waker.pid not in responder.suspended()[0].tree and time.monotonic() < deadline:
        time.sleep(0.1)
    record = responder.suspended()[0]
    assert record.pid == proc.pid and not record.presumed
    assert settled(waker.pid, "T") and settled(proc.pid, "T")
    before = counter.read_text()
    time.sleep(0.4)
    assert counter.read_text() == before and responder.suspended()[0].since == record.since
    assert any("uporczywie wznawiał program" in event.message for event in bus.history())

    # Both go on if the user says so, and both are ended otherwise.
    assert responder.resume_process(proc.pid).ok
    deadline = time.monotonic() + 5
    while counter.read_text() in ("", before) and time.monotonic() < deadline:
        time.sleep(0.01)
    assert counter.read_text() != before and state(waker.pid) != "T"


#: Starts somebody else first.
WAKER_WITH_A_CHILD = "import subprocess; subprocess.Popen(['sleep', '60'])\n" + WAKER


@needs_proc
def test_whoever_wakes_a_suspect_becomes_one(config, bus, spawn):
    """Nothing has been proven yet, against either of them.  If they were taken for one,
    nobody could say any more whose standing still made a difference."""
    proc = spawn()
    waker = spawn((sys.executable, "-c", WAKER_WITH_A_CHILD, str(proc.pid), "0.002"))
    responder = Responder(config, bus, FakeQuarantine(config))
    verdict = process_threat(proc.pid)
    verdict.circumstantial = True
    time.sleep(0.2)
    responder.handle_process_threat(verdict)
    deadline = time.monotonic() + 8
    while len(responder.suspended()) < 3 and time.monotonic() < deadline:
        time.sleep(0.1)
    (child,) = _children_of(waker.pid)
    records = {record.pid: record for record in responder.suspended()}
    assert records.keys() == {proc.pid, waker.pid, child}
    assert all(r.presumed and list(r.tree) == [r.pid] for r in records.values())
    assert all(settled(pid, "T") for pid in records)
    woken = {pid for pid, _created in records[waker.pid].wakes}
    assert woken == {proc.pid, child}, "swojego też by obudził"
    assert "uporczywie wznawiał" in records[waker.pid].reasons[0]
    assert "uruchomił go" in records[child].reasons[0]

    # Another Aegis knows as much, and once it is clear that they belong together, they do.
    other = Responder(config, bus, FakeQuarantine(config))
    assert {r.pid: r.wakes for r in other.suspended()} == {r.pid: r.wakes for r in records.values()}
    responder.share_fate(proc.pid, [waker.pid])
    assert {r.pid: set(r.tree) for r in responder.suspended()} == {
        proc.pid: {proc.pid, waker.pid}, child: {child},
    }
    responder.confirm(proc.pid)
    assert responder.end_suspended(proc.pid)[0].ok
    assert process_state(waker.pid) in ("", "Z")


@needs_proc
def test_whoever_wakes_a_culprit_as_well_is_no_mere_suspect(config, bus, spawn, monkeypatch):
    """The helper of an attack wakes whoever he can: the culprit, and somebody on trial."""
    culprit, suspect, helper = spawn(), spawn(), spawn()
    responder = Responder(config, bus, FakeQuarantine(config))
    doubtful = process_threat(suspect.pid)
    doubtful.circumstantial = True
    responder.handle_process_threat(doubtful)
    responder.handle_process_threat(process_threat(culprit.pid))
    asked = []
    monkeypatch.setattr(
        "aegis.realtime.responder.find_waker", lambda pid, spare: asked.append(pid) or helper.pid
    )
    for record in responder.suspended():
        record.woken, record.woken_at = 3, time.time()
    responder._stop_the_waker()                                      # noqa: SLF001
    assert asked == [culprit.pid]
    trees = {record.pid: set(record.tree) for record in responder.suspended()}
    assert trees == {culprit.pid: {culprit.pid, helper.pid}, suspect.pid: {suspect.pid}}


@needs_proc
def test_a_suspect_and_what_he_started_stand_for_themselves(config, bus, spawn):
    """As long as both are taken for one, there is no telling which of them it is."""
    boss = spawn(("sh", "-c", "sleep 61 & sleep 62 & wait"))
    deadline = time.monotonic() + 5
    while len(children := _children_of(boss.pid)) < 2 and time.monotonic() < deadline:
        time.sleep(0.01)
    responder = Responder(config, bus, FakeQuarantine(config))
    responder.set_members(lambda pid: sorted(children) if pid in children else [pid])
    verdict = process_threat(boss.pid)
    verdict.circumstantial = True
    said = responder.handle_process_threat(verdict)[0].detail
    assert "sleep" in said, "wiadomo, kto jeszcze stoi"
    first, second = responder.suspended()
    assert (first.pid, set(first.tree)) == (boss.pid, {boss.pid}) and not first.companion
    assert (second.pid, set(second.tree)) == (min(children), set(children)) and second.companion
    assert first.presumed and second.presumed
    assert all(settled(pid, "T") for pid in (boss.pid, *children))

    # Being woken up changes nothing about who belongs to whom.
    os.kill(boss.pid, signal.SIGCONT)
    deadline = time.monotonic() + 5
    while responder.suspended()[0].woken == 0 and time.monotonic() < deadline:
        time.sleep(0.02)
    assert {r.pid: set(r.tree) for r in responder.suspended()} == {
        boss.pid: {boss.pid}, min(children): set(children),
    }
    # The one is let go, and the other one is not.
    assert responder.release(boss.pid, "test").ok
    assert process_state(boss.pid) != "T" and all(settled(pid, "T") for pid in children)

    # Known for what it is, a program is stopped with all it has started.
    other = Responder(config, bus, FakeQuarantine(config))
    other.set_members(lambda pid: [pid])
    assert other.release(min(children), "test").ok
    other.handle_process_threat(process_threat(boss.pid))
    assert [set(record.tree) for record in other.suspended()] == [{boss.pid, *children}]


@needs_proc
def test_being_woken_up_does_not_look_like_innocence(config, bus, spawn):
    """Files lost while a suspect was up and running again are no alibi for it."""
    proc = spawn()
    responder = Responder(config, bus, FakeQuarantine(config))
    responder.handle_process_threat(process_threat(proc.pid))
    first = responder.suspended()[0].since
    assert settled(proc.pid, "T")
    os.kill(proc.pid, signal.SIGCONT)
    lost_at = time.time()
    assert first <= lost_at <= responder.suspended()[0].since


KEEPER = """
import sys
from aegis.config import Config
from aegis.realtime.responder import Responder
keeper = Responder(Config(data_dir=sys.argv[1]), None, None)
print("ready", flush=True)
while True:
    keeper.suspended()
"""


@needs_proc
def test_another_aegis_may_let_it_go(config, bus, spawn):
    """The window resumes what the terminal is holding.  Whoever is slower to hear of
    it must not stop the program again, least of all with nobody left who knows."""
    window = Responder(config, bus, FakeQuarantine(config))
    keeper = subprocess.Popen(
        [sys.executable, "-c", KEEPER, str(config.data_dir)], stdout=subprocess.PIPE,
        cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    )
    try:
        assert keeper.stdout.readline() == b"ready\n"
        for _ in range(40):
            proc = spawn()
            assert window.handle_process_threat(process_threat(proc.pid))[0].ok
            assert settled(proc.pid, "T")
            time.sleep(0.005)                # for the other one to take notice
            assert window.release(proc.pid, "test").ok
            time.sleep(0.01)
            assert state(proc.pid) != "T", "wstrzymany na zawsze i nikt o tym nie wie"
        # The other one really is looking.
        proc = spawn()
        window.handle_process_threat(process_threat(proc.pid))
        assert settled(proc.pid, "T")
        time.sleep(0.05)
        os.kill(proc.pid, signal.SIGCONT)
        assert settled(proc.pid, "T")
    finally:
        keeper.kill()
        keeper.wait(5)
        keeper.stdout.close()


def test_nobody_is_forgotten_because_another_aegis_decides_at_the_same_time(
    config, bus, spawn, monkeypatch
):
    """Ending a program can take a second.  Whoever was suspended in that second by the
    other one used to disappear from the list of both, and stayed frozen for good."""
    window, terminal = (Responder(config, bus, FakeQuarantine(config)) for _ in range(2))
    ended, meanwhile = spawn(), spawn()
    window.handle_process_threat(process_threat(ended.pid))
    take_your_time = window._kill_tree                               # noqa: SLF001

    def kill(*args, **options):
        result = take_your_time(*args, **options)
        assert terminal.handle_process_threat(process_threat(meanwhile.pid))[0].ok
        return result

    monkeypatch.setattr(window, "_kill_tree", kill)
    assert window.end_suspended(ended.pid)[0].ok
    for aegis in (window, terminal, Responder(config, bus, None)):
        assert [record.pid for record in aegis.suspended()] == [meanwhile.pid]
    # And the other way round: what was decided meanwhile is not undone.
    assert terminal.resume_process(meanwhile.pid).ok
    assert window.suspended() == [] and terminal.suspended() == []


@needs_proc
def test_it_is_on_record_before_it_stands_still(config, bus, spawn, monkeypatch):
    """Aegis may be ended at any moment, and somebody has to know about it then."""
    proc = spawn()
    responder = Responder(config, bus, None)
    freeze, seen = responder._freeze, []                             # noqa: SLF001

    def and_look(pid: int):
        seen.append([r.pid for r in Responder(config, bus, None).suspended()])
        return freeze(pid)

    monkeypatch.setattr(responder, "_freeze", and_look)
    responder.handle_process_threat(process_threat(proc.pid))
    assert seen[0] == [proc.pid]


@needs_proc
def test_who_is_left_of_a_program_is_not_forgotten(config, bus):
    """Its first process may be ended by the user, who takes it for hung, or by a helper
    of the attack.  The others used to stay frozen, without anybody knowing."""
    proc = subprocess.Popen(["sh", "-c", "sleep 30 & sleep 30 & wait"])
    try:
        deadline = time.monotonic() + 5
        while len(children := _children_of(proc.pid)) < 2 and time.monotonic() < deadline:
            time.sleep(0.01)
        responder = Responder(config, bus, FakeQuarantine(config))
        responder.handle_process_threat(process_threat(proc.pid))
        assert len(responder.suspended()[0].tree) == 3
        proc.kill()
        proc.wait(5)

        waiting = responder.suspended()
        assert [record.pid in children for record in waiting] == [True], "jeden wpis"
        assert set(waiting[0].tree) == set(children) and waiting[0].is_known_as(proc.pid)
        assert all(settled(pid, "T") for pid in children)
        # Also after a restart, and under the number the user has seen before.
        fresh = Responder(config, bus, FakeQuarantine(config))
        assert fresh.resume_process(proc.pid).ok
        assert "T" not in {state(pid) for pid in children} and responder.suspended() == []
    finally:
        for pid in children:
            os.kill(pid, signal.SIGKILL)


@needs_proc
def test_everybody_who_belongs_to_a_program_is_stopped(config, bus, spawn):
    """Copies of it have nothing to do with each other as far as the system knows, and
    more of them may be started while it stands still."""
    crew = [spawn() for _ in range(3)]
    responder = Responder(config, bus, FakeQuarantine(config))
    known = [crew[0].pid, crew[1].pid]
    responder.set_members(lambda pid: list(known) if pid in known else [pid])
    responder.handle_process_threat(process_threat(crew[0].pid))
    assert settled(crew[0].pid, "T") and settled(crew[1].pid, "T") and state(crew[2].pid) == "S"
    first = responder.suspended()[0].since

    known.append(crew[2].pid)
    record = responder.suspended()[0]
    assert settled(crew[2].pid, "T") and set(record.tree) == {p.pid for p in crew}
    assert record.since > first, "do tej chwili ktoś z nich działał"
    assert record.woken == 0, "nikt go nie budził"
    assert responder.end_suspended(crew[1].pid)[0].ok is False, "znany jest pod innym numerem"
    assert responder.end_suspended(crew[0].pid)[0].ok
    assert {process_state(p.pid) for p in crew} <= {"", "Z"}


@pytest.fixture()
def culprit(spawn, tmp_path):
    """A program with a file of its own, found guilty but not decided about."""
    program = tmp_path / "zly.py"
    program.write_text("import time; time.sleep(60)\n")
    process = spawn((sys.executable, str(program)))
    verdict = process_threat(process.pid)
    verdict.program = str(program)
    return process, program, verdict


@needs_proc
@pytest.mark.parametrize("how", ["sam", "restart", "aegis-nie-dzialal"])
def test_a_culprit_that_has_ended_may_be_started_again(config, bus, culprit, how):
    """The user puts the decision off and turns the computer off.  Nobody ever heard of the
    program again, although its file was still there."""
    process, program, verdict = culprit
    vault = FakeQuarantine(config)
    responder = Responder(config, bus, vault)
    responder.handle_process_threat(verdict)
    assert responder.left_behind() == []
    process.kill()
    process.wait(5)
    if how == "restart":
        path = config.data_dir / "suspended.json"
        path.write_text(path.read_text().replace(boot_id(), "poprzednie"))
    if how != "sam":
        responder = Responder(config, bus, vault)
    for _ in range(3):
        assert responder.suspended() == []
    said = [e.message for e in bus.history() if "zanim zapadła decyzja" in e.message]
    assert len(said) == 1 and str(program) in said[0]
    assert [record.program for record in responder.left_behind()] == [str(program)]

    # Anybody may decide, also in the terminal.
    results = Responder(config, bus, vault).end_suspended(process.pid)
    assert [(r.kind, r.ok) for r in results] == [
        (ActionKind.KILL_PROCESS, True), (ActionKind.QUARANTINE, True)
    ]
    assert not program.exists() and responder.left_behind() == []
    assert not responder.end_suspended(process.pid)[0].ok


@needs_proc
def test_nothing_is_left_behind_that_somebody_has_decided_about(config, bus, culprit):
    process, program, verdict = culprit
    window, terminal = (Responder(config, bus, FakeQuarantine(config)) for _ in range(2))
    window.handle_process_threat(verdict)
    # The window looks while the terminal is at it: the process has gone, the file not yet.
    real = terminal._kill_tree                                       # noqa: SLF001

    def looking(*args, **kwargs):
        result = real(*args, **kwargs)
        process.wait(5)
        assert window.suspended() == [] and window.left_behind() == []
        return result

    terminal._kill_tree = looking                                    # type: ignore[method-assign]
    assert all(result.ok for result in terminal.end_suspended(process.pid))
    assert window.left_behind() == []
    assert not any("zanim zapadła decyzja" in event.message for event in bus.history())


@needs_proc
@pytest.mark.parametrize("why", ["ufa", "plik-usunieto", "tylko-poszlaki"])
def test_what_is_left_behind_is_not_brought_up_for_ever(config, bus, culprit, why):
    process, program, verdict = culprit
    verdict.circumstantial = why == "tylko-poszlaki"
    responder = Responder(config, bus, FakeQuarantine(config))
    responder.handle_process_threat(verdict)
    process.kill()
    process.wait(5)
    assert responder.suspended() == []
    assert len(responder.left_behind()) == (why != "tylko-poszlaki")
    if why == "ufa":
        assert responder.resume_process(process.pid).ok and program.exists()
    elif why == "plik-usunieto":
        program.unlink()
    assert responder.left_behind() == []
    assert Responder(config, bus, FakeQuarantine(config)).left_behind() == []


@needs_proc
def test_every_copy_of_the_program_is_put_away(config, bus, spawn, tmp_path):
    """Any of them could simply be started again.  One used to be taken for all."""
    original, copy, launcher, other = (tmp_path / f"{n}.py" for n in ("a", "b", "c", "d"))
    for path in (original, copy, launcher):
        path.write_text("import time; time.sleep(60)\n")
    other.write_text("print('kopia zapasowa')\n")
    crew = [spawn((sys.executable, str(path))) for path in (original, copy)]
    vault = FakeQuarantine(config)
    responder = Responder(config, bus, vault)
    numbers = [process.pid for process in crew]
    responder.set_members(
        lambda pid: numbers if pid in numbers else [pid],
        lambda pid: [str(original), str(launcher), str(other)],      # run from there before
    )
    verdict = process_threat(crew[0].pid)
    verdict.program = str(original)
    responder.handle_process_threat(verdict)
    original.unlink()                        # some delete themselves
    # From the terminal, where nobody has been watching.
    results = Responder(config, bus, vault).end_suspended(crew[0].pid)
    assert [r.kind for r in results][0] is ActionKind.KILL_PROCESS and all(r.ok for r in results)
    assert sorted(path for path, _threat in vault.calls) == [str(copy), str(launcher)]
    assert other.exists()


def eventually(what, within: float = 5.0) -> None:
    end = time.monotonic() + within
    while not what():
        assert time.monotonic() < end, "nie doczekano się"
        time.sleep(0.01)


@pytest.fixture()
def terminal(tmp_path):
    """An interactive shell in a terminal of its own, and somebody typing."""
    pid, screen = pty.fork()
    if pid == 0:
        os.execvp("bash", ["bash", "--norc", "--noprofile", "-i"])
    shown = []

    def read_along() -> None:
        with contextlib.suppress(OSError):
            while data := os.read(screen, 4096):
                shown.append(data)

    threading.Thread(target=read_along, daemon=True).start()

    class Terminal:
        shell = pid

        @staticmethod
        def types(line: str) -> None:
            os.write(screen, line.encode() + b"\n")

        @staticmethod
        def job(word: str) -> int:
            """The number of the one that was started with that."""
            found: list[int] = []

            def there() -> bool:
                found[:] = [
                    other for other in _children_of(pid)
                    if (who := describe_process(other)) and word in who.argv
                ]
                return bool(found)

            eventually(there)
            return found[0]

        @staticmethod
        def foreground() -> int:
            return os.tcgetpgrp(screen)

        @staticmethod
        def text() -> str:
            return b"".join(shown).decode(errors="replace")

    yield Terminal()
    for other in [*(_children_of(pid) if process_state(pid) not in ("", "Z") else ()), pid]:
        with contextlib.suppress(OSError):
            os.kill(other, signal.SIGKILL)
    with contextlib.suppress(ChildProcessError):         # ending it has collected it as well
        os.waitpid(pid, 0)
    os.close(screen)


def presumably(pid: int) -> ProcessVerdict:
    verdict = process_threat(pid)
    verdict.circumstantial = True
    return verdict


@needs_proc
@pytest.mark.parametrize("found", ["w śledztwie", "na gorącym uczynku"])
def test_ending_a_terminal_leaves_the_other_jobs_alone(config, bus, terminal, found):
    """Something bad was pasted into it.  The editor started from there was ended along
    with it, although it had been cleared by name."""
    terminal.types("sleep 91 &")
    editor = terminal.job("91")
    responder = Responder(config, bus, FakeQuarantine(config))
    if found == "w śledztwie":
        responder.handle_process_threat(presumably(terminal.shell))
        assert {record.pid for record in responder.suspended()} == {terminal.shell, editor}
        responder.release(editor, "sam niczego nie zapisał")
        responder.confirm(terminal.shell)
    else:
        responder.handle_process_threat(process_threat(terminal.shell))
    assert [record.pid for record in responder.suspended()] == [terminal.shell]
    eventually(lambda: state(editor) == "S")
    # Decided in the window or in another terminal, all the same.
    kill, *_ = Responder(config, bus, FakeQuarantine(config)).end_suspended(terminal.shell)
    assert kill.ok and process_state(terminal.shell) in ("", "Z")
    assert process_state(editor) == "S"
    os.kill(editor, signal.SIGKILL)


@needs_proc
def test_whoever_stood_still_before_does_so_afterwards(config, bus, terminal):
    """Ctrl+Z was the user's decision, and has nothing to do with any of this."""
    terminal.types("sleep 92 &")
    paused = terminal.job("92")
    os.kill(paused, signal.SIGSTOP)
    eventually(lambda: state(paused) == "T")
    terminal.types("sleep 93 &")
    working = terminal.job("93")
    responder = Responder(config, bus, FakeQuarantine(config))
    responder.handle_process_threat(presumably(terminal.shell))
    for pid in (paused, working, terminal.shell):
        assert responder.release(pid, "to nie on").ok
    eventually(lambda: state(working) == "S" and state(terminal.shell) == "S")
    assert state(paused) == "T"


@needs_proc
@pytest.mark.parametrize("guilty", [False, True], ids=["niewinny", "winny"])
def test_the_shell_does_not_notice_that_its_job_stands_still(config, bus, terminal, guilty):
    """It takes the terminal back at once, and waking the job does not undo that.  The next
    time it wants to ask the user something, it stops by itself, and nobody knows why."""
    terminal.types("sleep 94")
    job = terminal.job("94")
    eventually(lambda: terminal.foreground() == job)
    responder = Responder(config, bus, FakeQuarantine(config))
    responder.handle_process_threat(presumably(job))
    assert [record.pid for record in responder.suspended()] == [job]
    eventually(lambda: state(job) == "T" and state(terminal.shell) == "T")
    time.sleep(0.1)
    if guilty:
        responder.confirm(job, beyond_doubt=False)
        # Now it may know, and the user can go on working there.
        eventually(lambda: terminal.foreground() == terminal.shell and "Stopped" in terminal.text())
        assert state(job) == "T"
    else:
        # Somebody else may have to clean up, should we be ended in the middle of this.
        assert Responder(config, bus, FakeQuarantine(config)).release(job, "to nie on").ok
        eventually(lambda: state(job) == "S" and state(terminal.shell) == "S")
        time.sleep(0.1)
        assert terminal.foreground() == job and "Stopped" not in terminal.text()


@needs_proc
def test_typing_fg_ends_nobody(config, bus, spawn, monkeypatch):
    """In the default mode the user is asked first.  Five times ``fg`` for a program of
    one's own, and it was gone, and its file as well."""
    monkeypatch.setattr("aegis.realtime.responder._FASTER_THAN_TYPED", 0.02)
    process = spawn(("sleep", "60"))
    responder = Responder(config, bus, FakeQuarantine(config))
    responder.handle_process_threat(process_threat(process.pid))
    time.sleep(0.05)
    for _ in range(7):
        os.kill(process.pid, signal.SIGCONT)
        time.sleep(0.03)
        assert responder.enforce() == []
    assert state(process.pid) == "T" and responder.suspended()[0].woken >= 5
    said = [e.message for e in bus.history(types={EventType.LOG}) if "wciąż wznawia" in e.message]
    assert len(said) == 1 and "zdecyduj w Aegis" in said[0]
    # Who wants dangerous programs ended without being asked gets just that.
    config.behavior_action = ActionKind.KILL_PROCESS.value
    results = responder.enforce()
    assert [r.kind for r in results][:1] == [ActionKind.KILL_PROCESS]


@needs_proc
def test_the_tools_of_a_culprit_go_along_with_it(config, bus, spawn, tmp_path):
    """The loop was put away, and what had encrypted the files stayed where it was."""
    loop, tool, editor = tmp_path / "petla.sh", tmp_path / "szyfruj.py", tmp_path / "edytor.py"
    for path in (tool, editor):
        path.write_text(f"# {path.name}\nimport time; time.sleep(60)\n")
    loop.write_text(f"{sys.executable} {editor} &\n{sys.executable} {tool}\nsleep 1\n")
    process = spawn(("sh", str(loop)))
    end = time.monotonic() + 5
    while len(children := _children_of(process.pid)) < 2:
        assert time.monotonic() < end
        time.sleep(0.01)
    vault = FakeQuarantine(config)
    responder = Responder(config, bus, vault)
    responder.set_members(lambda pid: [process.pid] if pid == process.pid else [pid])
    responder.set_tools(lambda pid: [str(tool)] if pid == process.pid else [])
    verdict = process_threat(process.pid)
    verdict.program = str(loop)
    responder.handle_process_threat(verdict)
    [record] = responder.suspended()
    assert set(record.tools) == {str(tool)} and set(record.tree) >= {process.pid, *children}
    # Decided in the terminal, where nobody has been watching.
    Responder(config, bus, vault).end_suspended(process.pid)
    assert sorted(path for path, _threat in vault.calls) == [str(loop), str(tool)]
    assert editor.exists(), "to, co uruchomił przy okazji, może być czymkolwiek"


@needs_proc
def test_a_tool_that_has_been_replaced_meanwhile_is_left_alone(config, bus, spawn, tmp_path):
    tool = tmp_path / "szyfruj.py"
    tool.write_text("zly\n")
    process = spawn(("sleep", "30"))
    vault = FakeQuarantine(config)
    responder = Responder(config, bus, vault)
    responder.set_tools(lambda pid: [str(tool)])
    responder.handle_process_threat(process_threat(process.pid))
    tool.write_text("dobry\n")
    responder.end_suspended(process.pid)
    assert vault.calls == [] and tool.exists()


@needs_proc
def test_a_script_that_cannot_be_found_is_mentioned(config, bus, spawn, tmp_path):
    """Not a word about it would mean that there is nothing left to worry about."""
    script = tmp_path / "zly.py"
    script.write_text("import os, time\nos.unlink(__file__)\ntime.sleep(60)\n")
    process = spawn((sys.executable, str(script)))
    end = time.monotonic() + 5
    while script.exists():
        assert time.monotonic() < end
        time.sleep(0.01)
    responder = Responder(config, bus, FakeQuarantine(config))
    responder.handle_process_threat(process_threat(process.pid))
    kill, remark = responder.end_suspended(process.pid)
    assert kill.ok and not remark.ok and remark.target == str(script)
    assert "nie znaleziono tego pliku" in remark.detail


def test_the_program_is_looked_for_next_to_where_it_was_run_from(config, bus, tmp_path):
    """Whoever has started the others may be over in no time."""
    program, unseen, same_size, link = (tmp_path / n for n in ("a.py", "b.txt", "c.py", "d.py"))
    program.write_text("import zly\n")
    unseen.write_text("import zly\n")
    same_size.write_text("import moj\n")
    link.symlink_to(same_size)
    (tmp_path / "pod").mkdir()
    (tmp_path / "pod" / "e.py").write_text("import zly\n")
    vault = FakeQuarantine(config)
    Responder(config, bus, vault)._quarantine_program(               # noqa: SLF001
        str(program), "Test", Severity.HIGH, 90.0, dry=False
    )
    assert sorted(path for path, _threat in vault.calls) == [str(program), str(unseen)]


@needs_proc
def test_somebody_who_cannot_be_stopped_does_not_keep_the_trial_going(config, bus, spawn):
    """Aegis itself, for instance, if it was started by the same script."""
    proc = spawn()
    responder = Responder(config, bus, FakeQuarantine(config))
    responder.set_members(lambda pid: [pid, os.getpid(), os.getppid()])
    responder.handle_process_threat(process_threat(proc.pid))
    since = responder.suspended()[0].since
    time.sleep(0.05)
    assert responder.suspended()[0].since == since


@needs_proc
def test_the_record_is_void_once_the_system_was_restarted(config, bus, spawn, monkeypatch):
    """Then the number may belong to anybody, who must not be frozen for that."""
    proc = spawn()
    Responder(config, bus, None).handle_process_threat(process_threat(proc.pid))
    assert Responder(config, bus, None).suspended()
    monkeypatch.setattr("aegis.realtime.responder.boot_id", lambda: "inne uruchomienie")
    os.kill(proc.pid, signal.SIGCONT)
    assert Responder(config, bus, None).suspended() == [] and settled(proc.pid, "S")


@needs_proc
def test_names_of_files_need_not_be_text(config, bus, spawn):
    proc = spawn()
    verdict = process_threat(proc.pid)
    verdict.program = os.fsdecode(b"/dom/Zdj\xeacia/robak.py")
    verdict.cmdline = f"python3 {verdict.program}"
    Responder(config, bus, None).handle_process_threat(verdict)
    record = Responder(config, bus, None).suspended()[0]
    assert (record.program, record.cmdline) == (verdict.program, verdict.cmdline)


@pytest.mark.parametrize(
    "content",
    ["", "null", "[]", '{"boot": 1}', '{"suspended": null, "cleared": 3}',
     '{"suspended": [{"pid": "x", "created": null}], "cleared": []}',
     '{"suspended": [{"pid": 5, "created": 1.0, "tree": 7}], "cleared": []}'],
)
def test_a_damaged_record_does_not_stop_the_protection(config, bus, content):

    content = content.replace('{"suspended"', f'{{"boot": "{boot_id()}", "suspended"')
    (config.data_dir / "suspended.json").write_text(content)
    assert Responder(config, bus, None).suspended() == []


@needs_proc
def test_a_stop_that_is_still_on_its_way_is_not_a_wake_up(monkeypatch, tmp_path):
    """A program waiting for a slow disk stops only once it has got its data."""
    import builtins

    real = open
    status = {"State": "D (disk sleep)", "SigPnd": "0", "ShdPnd": f"{1 << (signal.SIGSTOP - 1):016x}"}
    fake = tmp_path / "status"

    def opened(path, *args, **kwargs):
        return real(fake if path == "/proc/4242/status" else path, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", opened)
    fake.write_text("".join(f"{k}:\t{v}\n" for k, v in status.items()))
    assert Responder._is_stopped(4242)                               # noqa: SLF001
    fake.write_text("".join(f"{k}:\t{v}\n" for k, v in {**status, "ShdPnd": "0"}.items()))
    assert not Responder._is_stopped(4242)                           # noqa: SLF001

    # Read halfway through stopping: not in that state yet, and the order is gone.
    halfway = iter([False, True])
    monkeypatch.setattr(
        Responder, "_stopped_or_ordered_to", staticmethod(lambda pid: next(halfway))
    )
    assert Responder._is_stopped(4242)                               # noqa: SLF001


@needs_proc
@pytest.mark.parametrize("action", [ActionKind.SUSPEND_PROCESS, ActionKind.KILL_PROCESS])
def test_a_recycled_pid_is_left_alone(config, bus, spawn, action):
    """The evidence is about a process that is gone; its number lives on."""
    proc = spawn()
    config.behavior_action = action
    verdict = process_threat(proc.pid)
    verdict.created -= 60
    results = Responder(config, bus, FakeQuarantine(config)).handle_process_threat(verdict)
    assert not results[0].ok and "innego procesu" in results[0].detail
    assert state(proc.pid) not in "TZ"


@needs_proc
def test_automatic_reaction_needs_a_confirmed_identity(config, bus, spawn):
    proc = spawn()
    verdict = process_threat(proc.pid)
    verdict.created = 0.0
    results = Responder(config, bus, FakeQuarantine(config)).handle_process_threat(verdict)
    assert not results[0].ok
    assert state(proc.pid) not in "TZ"


@needs_proc
def test_a_thread_number_does_not_get_around_self_protection(config, bus):
    """On Linux every thread has a number of its own that signals accept."""
    ready, done = threading.Event(), threading.Event()
    numbers = []

    def idle():
        numbers.append(threading.get_native_id())
        ready.set()
        done.wait(10)

    thread = threading.Thread(target=idle, daemon=True)
    thread.start()
    assert ready.wait(5)
    try:
        assert numbers[0] != os.getpid()
        result = Responder(config, bus, FakeQuarantine(config)).kill_process_tree(numbers[0])
        assert not result.ok and "własny proces" in result.detail
    finally:
        done.set()
        thread.join(5)


@needs_proc
def test_protected_names_only_protect_system_programs(config, bus, spawn, tmp_path):
    """Calling itself ``lsass`` must not make malware untouchable."""
    import shutil

    impostor = tmp_path / "systemd"
    shutil.copy(shutil.which("sleep"), impostor)
    responder = Responder(config, bus, FakeQuarantine(config))
    assert responder.kill_process_tree(spawn((str(impostor), "30")).pid).ok


@needs_proc
@pytest.mark.parametrize("line", ["#!/bin/sh", "#!" + sys.executable], ids=["powloka", "python"])
def test_a_script_is_not_protected_by_its_name_either(config, bus, spawn, tmp_path, line):
    """The system calls it by its file, and its executable is an installed interpreter."""
    impostor = tmp_path / "pipewire"
    impostor.write_text(
        f"{line}\n" + ("sleep 30; true\n" if "sh" in line else "import time; time.sleep(30)\n")
    )
    impostor.chmod(0o755)
    responder = Responder(config, bus, FakeQuarantine(config))
    process = spawn((str(impostor),))
    end = time.monotonic() + 5
    while responder._process_name(process.pid) != "pipewire":        # noqa: SLF001
        assert time.monotonic() < end
        time.sleep(0.01)
    assert responder.kill_process_tree(process.pid).ok


#: Nobody may look into it, and it says that it is somebody else.
IN_DISGUISE = (
    "import ctypes, sys, time; libc = ctypes.CDLL(None); libc.prctl(4, 0); "
    "libc.prctl(15, sys.argv[1].encode()); print(flush=True); time.sleep(60)"
)


def in_disguise(claim: str, name: str) -> subprocess.Popen:
    """A program that nobody may look into, and what it says about itself."""
    # Some builds of Python find the rest of themselves by the name they were started under.
    home = {**os.environ, "PYTHONHOME": f"{sys.base_prefix}:{sys.base_exec_prefix}"}
    return subprocess.Popen(
        [claim, "-c", IN_DISGUISE, name], executable=sys.executable, stdout=subprocess.PIPE,
        env=home,
    )


@needs_proc
@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() == 0, reason="root zagląda wszędzie")
@pytest.mark.parametrize("name", ["systemd", "sshd", "gnome-shell"])
def test_one_that_nobody_may_look_into_has_to_prove_it(config, bus, name):
    """It used to be enough that nobody could see who it was."""
    responder = Responder(config, bus, FakeQuarantine(config))
    process = in_disguise(f"/usr/bin/{name}", name)
    try:
        process.stdout.readline()
        assert responder._process_name(process.pid) == name          # noqa: SLF001
        verdict = process_threat(process.pid)
        assert responder.handle_process_threat(verdict)[0].ok
        record = responder.suspended()[0]
        assert record.closed and any("nie pozwala sprawdzić" in reason for reason in record.reasons)
        # And there is no saying which file to put away, so that is what it has to say.
        ended, said = responder.end_suspended(process.pid)
        assert ended.ok and process_state(process.pid) in ("", "Z")
        assert not said.ok and said.target == name and "nie wiadomo, z którego pliku" in said.detail
    finally:
        process.kill()
        process.wait(5)
        process.stdout.close()


@needs_proc
def test_what_aegis_has_started_goes_on(config, bus, spawn):
    """Should it be taken for a part of the culprit by whatever mistake."""
    boss = spawn(("sh", "-c", "sleep 30 & sleep 31 & wait"))
    deadline = time.monotonic() + 5
    while len(children := _children_of(boss.pid)) < 2 and time.monotonic() < deadline:
        time.sleep(0.01)
    ours, other = children
    process = SimpleNamespace(pid=ours, wait=lambda: None)
    helpers.adopt(process)
    try:
        responder = Responder(config, bus, FakeQuarantine(config))
        assert responder.handle_process_threat(process_threat(boss.pid))[0].ok
        assert [responder._is_stopped(p) for p in (boss.pid, other, ours)] == [True, True, False]
    finally:
        helpers.part_with(process)
        for pid in (ours, other):
            os.kill(pid, 9)


# --------------------------------------------------------------------------
# whoever serves a drive
# --------------------------------------------------------------------------
@needs_proc
def test_whoever_serves_a_drive_goes_on(config, bus, spawn, monkeypatch):
    """Everybody who touches that drive waits for him: Aegis as well, for whom he used to
    wait in turn.  And if he stops, so do those he has started to do their part."""
    boss = spawn(("sh", "-c", "sh -c 'sleep 30 & sleep 31' & sleep 32"))
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        children = _children_of(boss.pid)
        server = next((child for child in children if len(_children_of(child)) == 2), None)
        if server is not None and len(children) == 2:
            break
        time.sleep(0.01)
    other = next(child for child in children if child != server)
    helpers = _children_of(server)
    monkeypatch.setattr(drives, "drives_of", lambda pid: ["/chmura"] if pid == server else None)
    responder = Responder(config, bus, FakeQuarantine(config))
    try:
        assert responder.handle_process_threat(process_threat(boss.pid))[0].ok
        assert responder._is_stopped(boss.pid) and responder._is_stopped(other)     # noqa: SLF001
        assert not any(responder._is_stopped(pid) for pid in (server, *helpers))    # noqa: SLF001
        # Nor is it a reason to stop anybody again, because somebody is still running.
        responder.suspended()[0].since -= 5.0
        assert not responder.suspended()[0].woken
        assert not any(responder._is_stopped(pid) for pid in (server, *helpers))    # noqa: SLF001
    finally:
        for pid in (*helpers, server, other):
            os.kill(pid, 9)


@needs_proc
def test_an_appimage_is_put_away_as_a_whole(config, bus, spawn, monkeypatch, tmp_path):
    """What it runs is on a drive of its own that nobody can delete anything from, and that is
    gone a moment later.  The file that the user has downloaded used to stay where it was."""
    (tmp_path / ".mount_zlyAbC123").mkdir()
    inside, tool = (tmp_path / ".mount_zlyAbC123" / name for name in ("zly.py", "szyfr.py"))
    for path in (inside, tool):
        path.write_text(f"import time; time.sleep(60)  # {path.name}")
    image = tmp_path / "zly.AppImage"
    image.write_bytes(b"\x7fELF----AI\x02")
    monkeypatch.setattr(drives, "image_of", lambda path: (
        str(image) if path.startswith(str(inside.parent)) else None
    ))
    asked, server = [], spawn()
    monkeypatch.setattr(drives, "servers_of", lambda path: asked.append(path) or [server.pid])
    program = spawn((sys.executable, str(inside)))
    quarantine = FakeQuarantine(config)
    responder = Responder(config, bus, quarantine)
    responder._tools = lambda pid: [str(tool)]                    # noqa: SLF001
    verdict = process_threat(program.pid)
    verdict.program = file_of(describe_process(program.pid))
    assert responder.handle_process_threat(verdict)[0].ok
    record = responder.suspended()[0]
    assert record.label == "zly.AppImage" and record.copies == [] and record.tools == {}
    assert responder.end_suspended(program.pid)[0].ok
    assert asked == [str(image)] and process_state(server.pid) in ("", "Z")
    assert [path for path, _threat in quarantine.calls] == [str(image)]


@needs_proc
@pytest.mark.parametrize("where, proven, stopped", [
    ("{watched}", False, False), ("/chmura", False, False),      # no experiment tells anything
    ("{watched}", True, False), ("{watched}/w/srodku", True, False), ("/", True, False),
    ("/chmura", True, True), ("", True, True),                   # nobody here has to go there
])
def test_can_he_be_stopped_himself(config, bus, spawn, monkeypatch, where, proven, stopped):
    where = where.format(watched=config.realtime_paths[0])
    program = spawn()
    monkeypatch.setattr(drives, "drives_of", lambda pid: [where] if where else [])
    responder = Responder(config, bus, FakeQuarantine(config))
    said = []
    bus.subscribe(said.append)
    verdict = process_threat(program.pid)
    verdict.circumstantial = not proven
    result = responder.handle_process_threat(verdict)[0]
    assert result.ok is stopped is responder._is_stopped(program.pid)               # noqa: SLF001
    if not stopped:
        # He has been found out, though, and the user can do what Aegis cannot.
        assert said[-1].payload["culprit"] and f"kill {program.pid}" in said[-1].message
        assert f"obsługuje dysk {where}," in said[-1].message
        assert not responder.suspended()


@needs_proc
@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() == 0, reason="root zagląda wszędzie")
@pytest.mark.parametrize("unseen, serving, proven, stopped", [
    (["/zdjecia", "{watched}"], "{watched}", False, False),
    (["/zdjecia", "{watched}"], "{watched}", True, False),       # Aegis has to go there
    (["/zdjecia", "{watched}"], None, False, True),              # it is somebody else
    ([], "{watched}", False, True),                              # nobody else is wanted
])
def test_he_may_be_serving_a_drive_in_secret(
    config, bus, monkeypatch, unseen, serving, proven, stopped
):
    watched = config.realtime_paths[0]
    serving = serving and serving.format(watched=watched)
    ways, tried, found, said = [], [], [], []
    monkeypatch.setattr(drives, "served_unseen", lambda folders: (
        ways.append(folders) or [drive.format(watched=watched) for drive in unseen]
    ))

    def stands_still_with(pid: int, drive: str) -> bool:
        tried.append((pid, drive))
        found.extend([drive] if drive == serving else [])
        return drive == serving

    monkeypatch.setattr(drives, "stands_still_with", stands_still_with)
    monkeypatch.setattr(drives, "drives_of", lambda pid: found or None)
    bus.subscribe(said.append)
    responder = Responder(config, bus, FakeQuarantine(config))
    process = in_disguise("tajny", "tajny")
    try:
        process.stdout.readline()
        verdict = process_threat(process.pid)
        verdict.circumstantial = not proven
        result = responder.handle_process_threat(verdict)[0]
        assert result.ok is stopped is responder._is_stopped(process.pid)          # noqa: SLF001
        assert ways[0] == [watched, config.data_dir]
        assert tried == [(process.pid, drive.format(watched=watched)) for drive in unseen]
        if not stopped:
            assert f"obsługuje dysk {serving}," in said[-1].message
            assert f"kill {process.pid}" in said[-1].message and said[-1].payload["culprit"]
    finally:
        process.kill()
        process.wait(5)
        process.stdout.close()


@needs_proc
def test_protected_descendants_are_spared(config, bus, spawn, monkeypatch):
    proc = spawn(("sh", "-c", "sleep 30 & sleep 31"))
    deadline = time.monotonic() + 5
    while len(children := _children_of(proc.pid)) < 2 and time.monotonic() < deadline:
        time.sleep(0.01)
    responder = Responder(config, bus, FakeQuarantine(config))
    genuine = responder._is_protected                      # noqa: SLF001
    monkeypatch.setattr(responder, "_is_protected", lambda p: p == children[0] or genuine(p))
    responder.kill_process_tree(proc.pid)
    assert state(children[0]) not in "ZT"
    os.kill(children[0], 9)


def test_static_hints_alone_never_move_a_file(config, bus, tmp_path):
    """The documentation promises it; MEDIUM is reachable with hints only."""
    sample = tmp_path / "watched" / "instalator.exe"
    sample.write_bytes(b"spakowany")
    vault = FakeQuarantine(config)
    verdict = file_threat(sample)
    for detection in verdict.detections:
        detection.layer = DetectionLayer.HEURISTIC
    verdict.severity = Severity.MEDIUM
    for action in (ActionKind.QUARANTINE, ActionKind.DELETE):
        config.realtime_action = action
        results = Responder(config, bus, vault).handle_file_threat(verdict)
        assert [r.kind for r in results] == [ActionKind.REPORT]
    assert sample.exists() and vault.calls == []


def test_deleting_through_a_link_removes_the_content(config, bus, tmp_path):
    sample, link = tmp_path / "zly.bin", tmp_path / "skrot"
    sample.write_bytes(b"zly")
    link.symlink_to(sample)
    config.realtime_action = ActionKind.DELETE
    assert Responder(config, bus, FakeQuarantine(config)).handle_file_threat(file_threat(link))[0].ok
    assert not sample.exists()


def test_process_threat_below_threshold_is_only_reported(config, bus):
    responder = Responder(config, bus, FakeQuarantine(config))
    assert responder.process_min_severity is Severity.HIGH

    verdict = ProcessVerdict(pid=1234)
    verdict.detections.append(
        Detection(
            layer=DetectionLayer.BEHAVIOR,
            rule="exec_from_temp",
            threat_name="Behav.ExecFromTemp",
            score=30.0,
        )
    )
    apply_to_process_verdict(verdict)
    assert verdict.severity is Severity.LOW

    results = responder.handle_process_threat(verdict)
    assert [r.kind for r in results] == [ActionKind.REPORT]
    assert "od poziomu: wysoki" in results[0].detail


def test_kill_action_stops_the_process_and_quarantines_its_payload(config, bus, spawn, tmp_path):
    proc = spawn()
    payload = tmp_path / "watched" / "payload.bin"
    payload.write_bytes(b"malicious")
    innocent = tmp_path / "watched" / "notes.txt"
    innocent.write_text("moje notatki", encoding="utf-8")

    config.behavior_action = ActionKind.KILL_PROCESS
    vault = FakeQuarantine(config)
    scanner = FakeScanner(bad={str(payload)})
    responder = Responder(config, bus, vault, scanner=scanner)

    results = responder.handle_process_threat(
        process_threat(proc.pid, touched=[str(payload), str(innocent)])
    )

    kinds = [r.kind for r in results]
    assert ActionKind.KILL_PROCESS in kinds
    assert ActionKind.QUARANTINE in kinds
    proc.wait(timeout=5)
    assert not alive(proc.pid)
    # Only the file that still scans dirty is taken away.
    assert vault.calls == [(str(payload), "Sim.Ransom.Payload")]
    assert not payload.exists()
    assert innocent.exists()


def test_kill_action_without_a_scanner_quarantines_nothing(config, bus, spawn, tmp_path):
    """Without verification, the user's documents stay where they are."""
    proc = spawn()
    doc = tmp_path / "watched" / "praca.docx"
    doc.write_bytes(b"x" * 100)
    config.behavior_action = ActionKind.KILL_PROCESS
    vault = FakeQuarantine(config)
    responder = Responder(config, bus, vault)

    results = responder.handle_process_threat(process_threat(proc.pid, touched=[str(doc)]))

    assert [r.kind for r in results] == [ActionKind.KILL_PROCESS]
    proc.wait(timeout=5)
    assert vault.calls == []
    assert doc.exists()


def test_kill_action_on_unattributed_events_reports_instead(config, bus):
    config.behavior_action = ActionKind.KILL_PROCESS
    responder = Responder(config, bus, FakeQuarantine(config))
    results = responder.handle_process_threat(process_threat(None))
    assert [r.kind for r in results] == [ActionKind.REPORT]
    assert not results[0].ok
    assert "który proces" in results[0].detail


def test_quarantine_action_on_a_process_verdict(config, bus, tmp_path):
    payload = tmp_path / "watched" / "dropper.bin"
    payload.write_bytes(b"dropper")
    config.behavior_action = ActionKind.QUARANTINE
    vault = FakeQuarantine(config)
    responder = Responder(config, bus, vault, scanner=FakeScanner(bad={str(payload)}))

    results = responder.handle_process_threat(process_threat(None, touched=[str(payload)]))

    assert [r.kind for r in results] == [ActionKind.QUARANTINE]
    assert not payload.exists()


def test_clean_process_verdict_triggers_no_action(config, bus):
    responder = Responder(config, bus, FakeQuarantine(config))
    assert responder.handle_process_threat(ProcessVerdict(pid=5)) == []


def test_set_scanner_and_stats(config, bus, tmp_path):
    sample = tmp_path / "watched" / "evil.bin"
    sample.write_bytes(b"evil")
    responder = Responder(config, bus, FakeQuarantine(config))
    assert responder.scanner is None
    scanner = FakeScanner()
    responder.set_scanner(scanner)
    assert responder.scanner is scanner
    responder.set_scanner(None)          # must not clear an existing scanner
    assert responder.scanner is scanner

    responder.handle_file_threat(file_threat(sample))
    assert responder.stats()["quarantine_ok"] == 1


@pytest.mark.skipif(not HAVE_PSUTIL, reason="psutil nie jest dostępny")
def test_psutil_backend_is_the_one_in_use():
    """Documents which backend this run exercised."""
    assert HAVE_PSUTIL is True


# --------------------------------------------------------------------------
# The psutil-free fallback path (psutil is installed here, so force it off)
# --------------------------------------------------------------------------
def test_self_protection_without_psutil(config, bus, monkeypatch):
    monkeypatch.setattr("aegis.realtime.responder.HAVE_PSUTIL", False)
    responder = Responder(config, bus, FakeQuarantine(config))

    ancestors = responder._own_ancestors()           # noqa: SLF001
    assert os.getppid() in ancestors
    assert 1 in ancestors
    assert not responder.kill_process_tree(1).ok
    assert not responder.kill_process_tree(os.getpid()).ok
    assert not responder.kill_process_tree(os.getppid()).ok
    assert not responder.kill_process_tree(4_000_000).ok


def test_os_kill_fallback_terminates_the_tree(config, bus, monkeypatch, spawn):
    monkeypatch.setattr("aegis.realtime.responder.HAVE_PSUTIL", False)
    parent = spawn(("sh", "-c", "sleep 30 & sleep 30"))
    deadline = time.monotonic() + 5.0
    children: list[int] = []
    while time.monotonic() < deadline and not children:
        children = _children_of(parent.pid)
    assert children

    responder = Responder(config, bus, FakeQuarantine(config))
    result = responder.kill_process_tree(parent.pid)

    assert result.ok, result.detail
    parent.wait(timeout=5)
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline and any(alive(pid) for pid in children):
        time.sleep(0.02)
    assert not any(alive(pid) for pid in children)


@pytest.mark.skipif(not is_kernel_thread(2), reason="wymaga widocznych wątków jądra")
def test_kernel_threads_are_not_programs(config, bus):
    """They ignore signals, so "suspending" one would only pretend to help."""
    result = Responder(config, bus, None).kill_process_tree(2)
    assert not result.ok and "jądra" in result.detail
