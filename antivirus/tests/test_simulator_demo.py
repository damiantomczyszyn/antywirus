"""Aegis against the simulator, both as real programs - the demonstration from the README.

Skipped on the branch that holds only the antivirus.
"""

from __future__ import annotations

import json
import os
import py_compile
import re
import select
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

from aegis.core.heuristics import HEURISTIC_RULES
from aegis.core.scanner import Scanner
from aegis.core.signatures import SignatureDB
from aegis.engine.verdict import explain
from aegis.events import EventType
from aegis.intel.baseline import ensure_baseline
from aegis.models import ActionKind, BehaviorKind, Severity
from aegis.realtime import filetypes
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


def free_port() -> str:
    """Of one's own, because somebody else may be running these tests at the same time."""
    with socket.create_server(("127.0.0.1", 0)) as probe:
        return str(probe.getsockname()[1])


class Terminal:
    """A shell that somebody types into, and that whatever it runs is booked on."""

    def __init__(self, folder: Path) -> None:
        self.shell = subprocess.Popen(
            ["bash"], cwd=folder, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )

    def enter(self, line: str) -> None:
        self.shell.stdin.write(f"{line}\necho koniec: $?\n".encode())
        self.shell.stdin.flush()

    def read(self, limit: float = 20.0) -> tuple[int, str]:
        """What the oldest command nobody has read about yet has said, and how it ended."""
        said, deadline = "", time.monotonic() + limit
        while time.monotonic() < deadline:
            if select.select([self.shell.stdout], [], [], 0.1)[0]:
                said += os.read(self.shell.stdout.fileno(), 65536).decode()
            if end := re.search(r"^koniec: (\d+)\n", said, re.M):
                return int(end[1]), said[: end.start()]
        pytest.fail(f"terminal nie odpowiada od {limit} s: {said}")

    def type(self, line: str) -> tuple[int, str]:
        self.enter(line)
        return self.read()

    def close(self) -> None:
        self.shell.kill()
        self.shell.communicate()


@pytest.fixture()
def terminal():
    """Opens one after another; at the end of the test all of them are closed."""
    opened: list[Terminal] = []

    def open_one(folder: Path) -> Terminal:
        opened.append(Terminal(folder))
        return opened[-1]

    yield open_one
    for each in opened:
        each.close()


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


def test_the_demonstration_can_be_played_again_and_again(lab, bus, terminal, monkeypatch):
    """With protection on all the time.  Documents that were laid out anew used to pass for
    ones that somebody had just ruined, and as often as not the shell was suspended for it."""
    monkeypatch.setattr("aegis.realtime.watcher._ROOT_CHECK_SEC", 0.2)
    first, third = terminal(SIMULATOR), terminal(SIMULATOR)
    simulator, sandbox = f"{sys.executable} -m simulator", f"--sandbox {lab.folder}"

    def settled() -> bool:
        """Has Aegis noticed whether the folder is there, and looked at all that is in it?"""
        state = lab.monitor.status()
        there = lab.folder.is_dir() and not state["missing"]
        gone = not lab.folder.exists() and state["missing"]
        return bool(there or gone) and not state["pending"] and not state["catching_up"]

    def wait_for_aegis() -> None:
        quiet, deadline = 0, time.monotonic() + 10
        while quiet < 8 and time.monotonic() < deadline:
            quiet = quiet + 1 if settled() else 0
            time.sleep(0.05)
        assert quiet == 8, "Aegis nadal zajęty"

    def alarms() -> list[str]:
        return [
            event.message for event in bus.history(types={EventType.BEHAVIOR_ALERT})
            if event.payload["rule"] == "encrypt_in_place"
        ]

    def play(*steps: str) -> None:
        wait_for_aegis()
        before = alarms()
        for what in steps:
            code, said = first.type(f"{simulator} {what} {sandbox}")
            assert code == 0, said
            wait_for_aegis()
            assert alarms() == before, f"po {what} alarm, choć nikt niczego nie zniszczył"
            innocent = [said for said in lab.ever_suspended if "atrapa_ransomware.py" not in said]
            assert innocent == [], f"po {what} wstrzymano kogoś niewinnego"

    play("prepare", "clean --confirm", "prepare")
    third.enter(f"{simulator} run ransomware --confirm {sandbox}")
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline and not (
        waiting := [record for record in lab.responder.suspended() if not record.presumed]
    ):
        time.sleep(0.05)
    assert [Path(record.program).name for record in waiting] == ["atrapa_ransomware.py"]
    lab.responder.end_suspended(waiting[0].pid)
    code, said = third.read()
    assert code == 0 and "ZAKOŃCZYŁ ATRAPĘ" in said, said
    play("restore", "clean --confirm", "prepare")


def test_every_decoy_is_a_document_to_aegis_too(lab):
    documents = [path for path in (lab.folder / "dokumenty").rglob("*") if path.is_file()]
    assert len(documents) == 60
    for path in documents:
        data = path.read_bytes()
        assert filetypes.content_fits_name(path.name, data), path.name
        assert not filetypes.falls_apart(data), f"{path.name} wygląda na zniszczony"
        assert filetypes.expected_end(data) in data[-1024:], path.name
        assert filetypes.encoded_noise(data) == 0.0 and not filetypes.is_wiped(data), path.name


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
            "--port", free_port(),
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


@pytest.fixture(scope="module")
def full_demo(tmp_path_factory):
    """The sandbox after all payloads, with nobody to stop them, and what the simulator said."""
    root = tmp_path_factory.mktemp("lab")
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("AEGIS_SIM_SANDBOX_ROOT", str(root))
        said = simulate(
            "run", root / "sbx", "full-demo", "--confirm", "--count", "6", "--rate", "0",
            "--port", free_port(),
        )
    return root / "sbx", said


@pytest.fixture()
def scanner(config, bus):
    db = SignatureDB(None)
    ensure_baseline(db)
    yield Scanner(db, config, bus)
    db.close()


def test_what_is_announced_is_found_on_the_disk(scanner, full_demo):
    """The simulator used to announce rules that Aegis never had."""
    promised, (folder, _said) = promises(), full_demo
    assert promised.keys() == FOLDERS.keys()
    assert set().union(*promised.values()) <= BEHAVIOR | STATIC, "nie ma takich reguł"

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
        if payload == "fake_ransomware":     # noise says nothing; that it was a document would
            assert {Path(v.path).name for v in verdicts if v.is_threat} == {"PRZECZYTAJ_MNIE.txt"}


def test_a_report_can_be_compared_with_what_was_noticed(full_demo):
    report = json.loads((full_demo[0] / "aegis-sim-report.json").read_text(encoding="utf-8"))
    kinds = {act["kind"] for run in report["przebiegi"] for act in run["wynik"]["dzialania"]}
    assert kinds - {kind.value for kind in BehaviorKind} == {"file_read"}, "tego Aegis nie widzi"


def test_nothing_but_the_samples_is_taken_for_a_threat(scanner, full_demo, tmp_path):
    """Not what the simulator tells and writes down about them, nor the simulator itself."""
    folder, said = full_demo
    kept = tmp_path / "do-sprawozdania"
    kept.mkdir()
    for path in folder.iterdir():            # the report, the ledger, the stand-in
        if path.is_file() and path.name not in ("PRZECZYTAJ_MNIE.txt", "fake-registry.json"):
            (kept / path.name).write_bytes(path.read_bytes())
    assert {"aegis-sim-report.json", "atrapa_full-demo.py"} <= {path.name for path in kept.iterdir()}
    texts = {"przebieg": said}
    for name, arguments in {
        "lista": ["list"], "stan": ["status"], "proba": ["run", "full-demo", "--dry-run"],
    }.items():
        texts[name] = subprocess.run(
            command(*arguments), cwd=SIMULATOR, capture_output=True, check=True, timeout=30,
        ).stdout.decode()
    for name, text in texts.items():         # without an extension it might be a program
        (kept / name).write_text(text, encoding="utf-8")
        (kept / f"{name}.txt").write_text(text, encoding="utf-8")
    for source in (SIMULATOR / "simulator").rglob("*.py"):
        name = "-".join(source.relative_to(SIMULATOR).with_suffix("").parts)
        (kept / f"{name}.py").write_bytes(source.read_bytes())
        py_compile.compile(str(source), cfile=str(kept / f"{name}.pyc"), doraise=True)

    found = [v for v in scanner.scan_paths([kept]).verdicts if v.is_threat]
    assert not found, "\n".join(f"{v.path}: {explain(v.detections)}" for v in found)


@pytest.mark.parametrize("scenario, payload, options", [
    ("persistence", "fake_persistence", []), ("propagation", "fake_dropper", []),
    ("ransomware", "fake_ransomware", ["--rate", "40"]),         # or it takes four seconds
], ids=["persistence", "propagation", "ransomware"])
def test_what_is_announced_is_noticed_as_it_happens(lab, config, scenario, payload, options):
    """With nobody stopping it, or the ransom notes would never get written."""
    config.behavior_action = ActionKind.REPORT
    simulate("run", lab.folder, scenario, "--confirm", *options)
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
