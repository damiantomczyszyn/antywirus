"""Aegis against the simulator, both as real programs - the demonstration from the README.

Skipped on the branch that holds only the antivirus.
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from aegis.realtime.procmon import ProcessMonitor
from test_realtime_attacks import Stack, contents

SIMULATOR = Path(__file__).resolve().parents[2] / "malware-sim"

pytestmark = [
    pytest.mark.skipif(not SIMULATOR.is_dir(), reason="brak symulatora w tym drzewie"),
    pytest.mark.skipif(not os.path.exists("/proc/self/io"), reason="wymaga /proc/<pid>/io"),
]


@pytest.fixture()
def lab(config, bus, tmp_path, monkeypatch):
    """A sandbox of the simulator, protected by Aegis with its default settings."""
    monkeypatch.setenv("AEGIS_SIM_SANDBOX_ROOT", str(tmp_path / "lab"))
    folder = tmp_path / "lab" / "sbx"
    simulate("prepare", folder, "--count", "60")
    config.realtime_paths = [str(folder)]
    stack = Stack(config, bus, folder)
    stack.monitor.start([str(folder)])
    yield stack
    for record in stack.responder.suspended():
        stack.responder.end_suspended(record.pid)
    stack.monitor.stop()
    stack.db.close()


def command(*arguments: str) -> list[str]:
    return [sys.executable, "-m", "simulator", *arguments]


def simulate(what: str, folder: Path, *options: str) -> str:
    done = subprocess.run(
        command(what, "--sandbox", str(folder), *options), cwd=SIMULATOR,
        capture_output=True, text=True, encoding="utf-8", timeout=60,
    )
    assert done.returncode == 0, done.stdout + done.stderr
    return done.stdout


def test_ransomware_is_stopped_ended_and_undone(lab):
    before = contents(lab.folder / "dokumenty")
    attack = subprocess.Popen(
        command("run", "ransomware", "--confirm", "--sandbox", str(lab.folder)), cwd=SIMULATOR,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8",
    )
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        waiting = lab.responder.suspended()
        if waiting and not waiting[0].presumed:
            break
        time.sleep(0.05)
    assert [Path(r.program).name for r in waiting] == ["atrapa_ransomware.py"]
    survived = before.keys() & contents(lab.folder / "dokumenty").keys()
    assert len(survived) >= 30, f"ocalało {len(survived)} z 60 dokumentów"

    results = lab.responder.end_suspended(waiting[0].pid)
    assert all(result.ok for result in results) and len(results) == 2
    said, _ = attack.communicate(timeout=10)
    assert attack.returncode == 0
    assert "ANTYWIRUS WSTRZYMAŁ ATRAPĘ" in said and "ANTYWIRUS ZAKOŃCZYŁ ATRAPĘ" in said
    assert (SIMULATOR / "simulator" / "__main__.py").is_file(), "repozytorium ma być nietknięte"

    lab.monitor.stop()
    assert "niezgodne sumy kontrolne: 0" in simulate("restore", lab.folder)
    assert before.keys() <= contents(lab.folder / "dokumenty").keys()


def test_control_group_is_left_alone(lab):
    simulate("run", lab.folder, "benign", "--confirm")
    time.sleep(1.0)
    assert lab.ever_suspended == [] and lab.quarantine.list() == []


def test_beaconing_is_recognised(lab, config, bus):
    monitor = ProcessMonitor(config, bus, lab.behavior, lab.db)
    monitor.start()
    try:
        # Quicker than the demonstration, but still at a steady pace.
        simulate(
            "run", lab.folder, "c2-beacon", "--confirm", "--rate", "0.9", "--count", "7",
            "--port", "18473",
        )
        time.sleep(0.5)
    finally:
        monitor.stop()
    alerts = [event for event in bus.history() if event.payload.get("rule") == "beacon_pattern"]
    assert alerts, "regularne połączenia nie zostały zauważone"
