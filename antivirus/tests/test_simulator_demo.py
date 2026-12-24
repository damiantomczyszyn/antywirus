"""Aegis against the simulator, both as real programs - the demonstration from the README.

Skipped on the branch that holds only the antivirus.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from aegis.core.heuristics import HEURISTIC_RULES
from aegis.core.scanner import Scanner
from aegis.core.signatures import SignatureDB
from aegis.intel.baseline import ensure_baseline
from aegis.models import ActionKind, Severity
from aegis.realtime.behavior import BEHAVIOR_RULES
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


# --------------------------------------------------------------------------
# What the simulator says about this antivirus
# --------------------------------------------------------------------------
def promises() -> dict[str, set[str]]:
    said = subprocess.run(
        [sys.executable, "-c",
         "import json; from simulator.payloads import PAYLOAD_IDS, spec_for\n"
         "print(json.dumps({i: spec_for(i).targets for i in PAYLOAD_IDS}))"],
        cwd=SIMULATOR, capture_output=True, text=True, check=True, timeout=30,
    ).stdout
    return {payload: set(rules) for payload, rules in json.loads(said).items()}


BEHAVIOR = {rule["id"] for rule in BEHAVIOR_RULES}
STATIC = {rule["id"] for rule in HEURISTIC_RULES} | {"hash_match", "pattern_match"}
FOLDERS = {
    "eicar_dropper": "podrzuty", "fake_ransomware": "dokumenty", "fake_beacon": "siec",
    "fake_persistence": "fake-autostart", "fake_exfil": "staging", "fake_dropper": "rozsiew",
    "heuristic_samples": "heurystyki", "benign_control": "czyste",
}


def test_what_is_announced_is_found_on_the_disk(config, bus, tmp_path, monkeypatch):
    """The simulator used to announce rules that Aegis never had."""
    promised = promises()
    assert promised.keys() == FOLDERS.keys()
    assert set().union(*promised.values()) <= BEHAVIOR | STATIC, "nie ma takich reguł"

    monkeypatch.setenv("AEGIS_SIM_SANDBOX_ROOT", str(tmp_path / "lab"))
    folder = tmp_path / "lab" / "sbx"
    simulate("run", folder, "full-demo", "--confirm", "--count", "6", "--rate", "0", "--port", "18474")
    db = SignatureDB(None)
    ensure_baseline(db)
    scanner = Scanner(db, config, bus)
    for payload, name in FOLDERS.items():
        verdicts = scanner.scan_paths([folder / name]).verdicts
        assert verdicts, f"{payload} niczego nie zostawił w {name}"
        fired = {d.rule for v in verdicts if v.is_threat for d in v.detections}
        assert promised[payload] & STATIC <= fired, payload
        if payload == "benign_control":
            assert fired == set(), "grupa kontrolna ma być czysta"
        if payload == "heuristic_samples":
            harmless = {Path(v.path).name for v in verdicts if not v.is_threat}
            assert harmless == {"entropia.bin", "kopie_w_tle.txt"}
    db.close()


@pytest.mark.parametrize("scenario, payload", [
    ("persistence", "fake_persistence"), ("propagation", "fake_dropper"),
    ("ransomware", "fake_ransomware"),
])
def test_what_is_announced_is_noticed_as_it_happens(lab, config, scenario, payload):
    """With nobody stopping it, or the ransom notes would never get written."""
    config.behavior_action = ActionKind.REPORT
    simulate("run", lab.folder, scenario, "--confirm", "--rate", "40")
    expected = promises()[payload] & BEHAVIOR
    assert expected
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        found = {
            d.rule for v in lab.behavior.verdicts(min_severity=Severity.CLEAN) for d in v.detections
        }
        if expected <= found:
            break
        time.sleep(0.1)
    assert expected <= found
    assert lab.ever_suspended == []
