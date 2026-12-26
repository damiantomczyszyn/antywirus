"""What becomes of those who are suspended when Aegis is killed."""

from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from aegis.core.helpers import is_helper
from aegis.realtime import lifeline as module
from aegis.realtime.lifeline import Lifeline
from aegis.realtime.responder import Responder
from conftest import process_state
from test_realtime_attribution import wait
from test_realtime_responder import _children_of

pytestmark = pytest.mark.skipif(not os.path.isdir("/proc/self"), reason="wymaga /proc")
ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture()
def programs():
    """Three ordinary ones, each of them stopped."""
    started = [subprocess.Popen(["sleep", "60"]) for _ in range(3)]
    for program in started:
        program.send_signal(19)
    assert wait(lambda: states(started) == "TTT")
    yield started
    for program in started:
        program.kill()
        program.wait(5)


@pytest.fixture()
def line():
    lifeline = Lifeline()
    yield lifeline
    lifeline._part_with_it()                 # noqa: SLF001


def states(programs) -> str:
    return "".join(process_state(program.pid) for program in programs)


def test_only_those_it_was_told_about_last_go_on(programs, line):
    first, second, third = (program.pid for program in programs)
    line.hold([first, second])
    shell = line._shell                      # noqa: SLF001
    line.hold(iter([second, third]))
    line.hold([second, third])
    assert line._shell is shell and states(programs) == "TTT"
    shell.stdin.close()                      # Aegis is no more
    assert wait(lambda: states(programs) == "TSS")
    programs[1].send_signal(19)              # by somebody who has not noticed yet
    assert wait(lambda: states(programs) == "TSS") and shell.wait(5) == 0


def test_it_is_only_there_while_somebody_is_examined(programs, line):
    line.hold([])
    assert line._shell is None               # noqa: SLF001
    line.hold([programs[0].pid])
    shell = line._shell                      # noqa: SLF001
    line.hold([])
    assert shell.poll() == 0 and states(programs) == "TTT"
    # Somebody has put an end to it.  The next word goes to another one.
    line.hold([programs[1].pid])
    line._shell.kill()                       # noqa: SLF001
    line._shell.wait(5)                      # noqa: SLF001
    line.hold([programs[1].pid])
    line._shell.stdin.close()                # noqa: SLF001
    assert wait(lambda: states(programs) == "TST")


def test_aegis_does_not_take_it_for_somebody_else(programs, line):
    line.hold([programs[0].pid])
    shell = line._shell.pid                  # noqa: SLF001
    assert is_helper(shell)
    line.hold([])
    assert not is_helper(shell) and process_state(shell) == ""


def test_without_a_shell_nothing_else_is_different(programs, line, monkeypatch):
    def fails(*_args, **_options):
        raise FileNotFoundError("/bin/sh")

    monkeypatch.setattr(module.subprocess, "Popen", fails)
    line.hold([programs[0].pid])
    line.hold([])
    assert states(programs) == "TTT"


#: Suspends one program as a suspect and one as the culprit, and then goes on forever.
AEGIS = """
import sys, time
from aegis.config import Config
from aegis.events import EventBus
from aegis.realtime.responder import Responder
from test_realtime_responder import process_threat
config = Config(data_dir=sys.argv[1])
config.behavior_action = "suspend_process"
responder = Responder(config, EventBus(), None)
for pid, presumed in zip(sys.argv[2:], (True, False)):
    verdict = process_threat(int(pid))
    verdict.circumstantial = presumed
    assert responder.handle_process_threat(verdict)[0].ok
print(flush=True)
time.sleep(60)
"""


def test_nobody_is_left_standing_on_mere_suspicion(config, bus, tmp_path):
    suspect = subprocess.Popen(["sh", "-c", "sleep 60 & wait"])
    culprit = subprocess.Popen(["sleep", "60"])
    aegis = None
    try:
        assert wait(lambda: _children_of(suspect.pid))
        everybody = [suspect.pid, *_children_of(suspect.pid)]
        aegis = subprocess.Popen(
            [sys.executable, "-c", AEGIS, str(config.data_dir), str(suspect.pid), str(culprit.pid)],
            env={**os.environ, "PYTHONPATH": os.pathsep.join([str(ROOT), str(ROOT / "tests")])},
            stdout=subprocess.PIPE,
        )
        assert aegis.stdout.readline() == b"\n"
        assert [process_state(pid) for pid in (*everybody, culprit.pid)] == ["T"] * 3
        aegis.kill()
        aegis.wait(5)
        assert wait(lambda: [process_state(pid) for pid in everybody] == ["S"] * 2)
        assert process_state(culprit.pid) == "T"
        # Nobody stops him again, and the user learns why.  The culprit is still waiting.
        said = []
        bus.subscribe(said.append)
        responder = Responder(config, bus, None)
        for _ in range(2):
            assert [record.pid for record in responder.suspended()] == [culprit.pid]
            time.sleep(0.6)
        assert [process_state(pid) for pid in everybody] == ["S"] * 2
        assert len(said) == 1 and "gdy sprawdzał: sh -c …, sleep." in said[0].message
        assert not responder.is_let_go(suspect.pid, 0.0), "nikt za niego nie poręczył"
    finally:
        for process in (aegis, suspect, culprit):
            if process is not None:
                for pid in _children_of(process.pid):
                    os.kill(pid, 9)
                process.kill()
                process.wait(5)
                if process.stdout:
                    process.stdout.close()

