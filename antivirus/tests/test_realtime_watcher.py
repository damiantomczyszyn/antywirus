"""Realtime monitor: both backends, on a real temporary filesystem.

The polling backend is fully synchronous - ``drain_once()`` takes a fresh
snapshot itself, so those tests never wait for anything.  The watchdog backend
depends on the kernel delivering an inotify event, which is the one thing a
test cannot make happen on demand; :func:`drain_until` therefore retries
``drain_once()`` until a *stated condition* holds and fails loudly on timeout.
That is a bounded wait on a predicate, not a sleep-and-hope.
"""

from __future__ import annotations

import hashlib
import math
import os
import random
import threading
import time
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from aegis.config import Config
from aegis.events import EventType
from aegis.models import (
    SCORE_HASH_MATCH,
    ActionKind,
    ActionResult,
    BehaviorEvent,
    BehaviorKind,
    Detection,
    DetectionLayer,
    FileVerdict,
    Indicator,
    IndicatorKind,
    Severity,
    ProcessVerdict,
)
from aegis.engine.verdict import apply_to_file_verdict
from aegis.realtime import watcher
from aegis.realtime.attribution import (
    ProcessInfo, WriterTracker, describe_process, wall_clock,
)
from aegis.realtime.behavior import BehaviorEngine
from aegis.realtime.responder import Responder
from aegis.realtime.rounds import News, stamp_of
from aegis.realtime.watcher import (
    _BATCH,
    ENTROPY_PREFIX_BYTES,
    HAVE_WATCHDOG,
    RealtimeMonitor,
)

EICAR = "".join((
    r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR",         # in two pieces, also once compiled,
    r"-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",       # or every antivirus would take this away
)).encode()

TEXT = "Szanowni Państwo, przesyłam umowę najmu lokalu. ".encode() * 60

BACKENDS = ["polling"] + (["watchdog"] if HAVE_WATCHDOG else [])

#: Linux never gives out a higher process number than four million and some.
NOBODY = 2**22 + 1


# --------------------------------------------------------------------------
# Fakes for the modules Agent A owns
# --------------------------------------------------------------------------
class FakeScanner:
    """Flags anything containing the EICAR string; records every call."""

    def __init__(self, *, severity_score: float = SCORE_HASH_MATCH, boom: bool = False) -> None:
        self.scanned: list[str] = []
        self.severity_score = severity_score
        self.boom = boom

    def scan_file(self, path, *, data=None) -> FileVerdict:
        self.scanned.append(str(path))
        if self.boom:
            raise RuntimeError("skaner się wywrócił")
        if data is None:
            try:
                with open(path, "rb") as fh:
                    data = fh.read(1 << 20)
            except OSError:
                data = b""
        verdict = FileVerdict(path=str(path), size=len(data))
        if EICAR in data:
            verdict.sha256 = hashlib.sha256(data).hexdigest()
            verdict.detections.append(
                Detection(
                    layer=DetectionLayer.SIGNATURE,
                    rule="sha256_match",
                    threat_name="Sim.Eicar.Test",
                    score=self.severity_score,
                    path=str(path),
                )
            )
        return apply_to_file_verdict(verdict)


class FakeQuarantine:
    """Moves the file into the vault, exactly like the real one does."""

    def __init__(self, config) -> None:
        self.config = config
        self.calls: list[str] = []
        self._counter = 0

    def quarantine(self, path, verdict=None, threat_name="") -> ActionResult:
        self.calls.append(str(path))
        self._counter += 1
        entry_id = f"entry{self._counter}"
        self.config.quarantine_dir.mkdir(parents=True, exist_ok=True)
        target = self.config.quarantine_dir / f"{entry_id}.bin"
        try:
            os.replace(str(path), str(target))
        except OSError as exc:
            return ActionResult(
                kind=ActionKind.QUARANTINE, target=str(path), ok=False, detail=str(exc)
            )
        return ActionResult(
            kind=ActionKind.QUARANTINE, target=str(path), ok=True, detail=f"entry_id={entry_id}"
        )

    def list(self):
        return []


# --------------------------------------------------------------------------
# Harness
# --------------------------------------------------------------------------
class Harness:
    def __init__(self, config, bus, backend: str, **kwargs) -> None:
        self.config = config
        self.bus = bus
        self.watched = config.realtime_paths[0]
        self.scanner = kwargs.pop("scanner", None) or FakeScanner()
        self.quarantine = FakeQuarantine(config)
        self.behavior = BehaviorEngine(config, bus)
        self.responder = Responder(config, bus, self.quarantine)
        self.monitor = RealtimeMonitor(
            self.scanner,
            config,
            bus,
            self.quarantine,
            self.behavior,
            self.responder,
            backend=backend,
            # What other programs on this machine are doing is none of our business.
            tracker=kwargs.pop("tracker", None) or WriterTracker(backend="none"),
            **kwargs,
        )

    def write(self, name: str, data: bytes) -> str:
        path = os.path.join(self.watched, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(data)
        return path

    def stop(self) -> None:
        self.monitor.stop(timeout=5)


@pytest.fixture(params=BACKENDS)
def harness(request, config, bus):
    h = Harness(config, bus, request.param)
    yield h
    h.stop()


def drain_until(monitor, predicate, timeout: float = 10.0) -> int:
    """Drain until *predicate* holds; fail the test if it never does."""
    deadline = time.monotonic() + timeout
    total = 0
    while True:
        total += monitor.drain_once()
        if predicate():
            return total
        if time.monotonic() > deadline:
            pytest.fail(f"warunek nie został spełniony w ciągu {timeout} s")
        time.sleep(0.02)


# --------------------------------------------------------------------------
# Backend selection
# --------------------------------------------------------------------------
def test_default_backend_prefers_watchdog_when_available(config, bus):
    monitor = RealtimeMonitor(FakeScanner(), config, bus)
    assert monitor.backend == ("watchdog" if HAVE_WATCHDOG else "polling")


def test_backend_can_be_forced_to_polling(config, bus):
    monitor = RealtimeMonitor(FakeScanner(), config, bus, backend="polling")
    assert monitor.backend == "polling"


def test_unknown_backend_name_falls_back_to_the_default(config, bus):
    monitor = RealtimeMonitor(FakeScanner(), config, bus, backend="inotify-deluxe")
    assert monitor.backend in ("watchdog", "polling")


def test_watchdog_request_without_the_package_degrades(config, bus, monkeypatch):
    monkeypatch.setattr("aegis.realtime.watcher.HAVE_WATCHDOG", False)
    monitor = RealtimeMonitor(FakeScanner(), config, bus, backend="watchdog")
    assert monitor.backend == "polling"


# --------------------------------------------------------------------------
# The hybrid dual path
# --------------------------------------------------------------------------
def test_new_threat_is_scanned_and_quarantined(harness):
    monitor = harness.monitor
    monitor.start(background=False)
    path = harness.write("evil.com", EICAR)

    drain_until(monitor, lambda: path in harness.scanner.scanned)

    status = monitor.status()
    assert status["backend"] == monitor.backend
    assert status["scanned"] >= 1
    assert status["threats"] == 1
    assert status["actions"] >= 1
    assert harness.quarantine.calls == [path]
    assert not os.path.exists(path)
    threats = harness.bus.history(types={EventType.ACTION_TAKEN})
    assert threats and threats[-1].payload["action"] == "quarantine"


def test_every_change_also_becomes_a_behaviour_event(harness):
    """The second half of hybrid analysis: the same change feeds the rules."""
    monitor = harness.monitor
    monitor.start(background=False)
    path = harness.write("notes.txt", b"zwykly tekst" * 40)

    drain_until(monitor, lambda: path in harness.scanner.scanned)

    state = harness.behavior._actors.get(None)          # noqa: SLF001
    assert state is not None, "zdarzenie nie dotarło do silnika behawioralnego"
    assert any(p == path for _, p in state.writes)
    verdict = harness.behavior.verdict_for(None)
    assert path in verdict.touched_paths


def test_entropy_is_computed_from_a_bounded_prefix(harness):
    monitor = harness.monitor
    monitor.start(background=False)
    big = os.urandom(ENTROPY_PREFIX_BYTES * 3)
    path = harness.write("big.bin", big)

    drain_until(monitor, lambda: path in harness.scanner.scanned)

    state = harness.behavior._actors[None]             # noqa: SLF001
    assert any(p == path for _, p in state.writes)
    # A 192 KiB file was reported at full size, but only the prefix was read:
    # the content hash is only attached when the whole file fitted in it.
    event_sizes = [sz for sz, _ in [harness.behavior._path_info[path]]]  # noqa: SLF001
    assert event_sizes == [len(big)]


def test_deleted_file_becomes_a_delete_event(harness):
    monitor = harness.monitor
    monitor.start(background=False)
    path = harness.write("temp.txt", b"abc")
    drain_until(monitor, lambda: path in harness.scanner.scanned)
    os.remove(path)

    drain_until(monitor, lambda: monitor.status()["deleted"] >= 1)

    state = harness.behavior._actors[None]             # noqa: SLF001
    assert any(p == path for _, p in state.deletes)


def test_rename_is_passed_through_as_a_rename(config, bus, tmp_path):
    """Submitted directly, because only the watchdog backend sees real moves."""
    harness = Harness(config, bus, "polling")
    try:
        old = harness.write("before.txt", b"abc")
        new = os.path.join(harness.watched, "after.locked")
        os.replace(old, new)
        harness.monitor.submit(new, BehaviorKind.FILE_RENAME, old_path=old)
        assert harness.monitor.drain_once() == 1
        state = harness.behavior._actors[None]          # noqa: SLF001
        assert [extension for _when, extension in state.renames.values()] == [".locked"]
    finally:
        harness.stop()


# --------------------------------------------------------------------------
# The loop breaker
# --------------------------------------------------------------------------
def test_quarantining_a_file_does_not_retrigger_a_scan(tmp_path, bus):
    """The vault lives *inside* the watched tree - the classic feedback loop."""
    watched = tmp_path / "watched"
    watched.mkdir()
    config = Config(data_dir=watched / ".aegis")       # vault inside the watched tree!
    config.realtime_paths = [str(watched)]
    config.ensure_dirs()
    assert config.is_internal(config.quarantine_dir)

    harness = Harness(config, bus, "polling")
    monitor = harness.monitor
    try:
        monitor.start(background=False)
        path = harness.write("evil.com", EICAR)
        assert monitor.drain_once() == 1
        assert harness.quarantine.calls == [path]

        vault_files = list(config.quarantine_dir.iterdir())
        assert vault_files, "atrapa kwarantanny nie przeniosła pliku do skarbca"

        # The original path vanished, which is one legitimate FILE_DELETE
        # observation - and then nothing, for ever.
        assert monitor.drain_once() <= 1
        for _ in range(5):
            assert monitor.drain_once() == 0

        internal_scans = [p for p in harness.scanner.scanned if config.is_internal(p)]
        assert internal_scans == [], f"zeskanowano własny skarbiec: {internal_scans}"
        assert harness.scanner.scanned == [path]
        assert harness.quarantine.calls == [path]
        assert monitor.status()["pending"] == 0

        # And the enqueue guard counts a direct attempt, too.
        internal = str(vault_files[0])
        assert monitor.submit(internal, BehaviorKind.FILE_CREATE) is False
        assert monitor.status()["skipped_internal"] >= 1
        assert monitor.drain_once() == 0
        assert harness.scanner.scanned == [path]
    finally:
        harness.stop()


def test_start_skips_a_watched_path_inside_our_own_data_dir(config, bus):
    monitor = RealtimeMonitor(FakeScanner(), config, bus, backend="polling")
    monitor.start([str(config.quarantine_dir)])
    assert not monitor.is_running
    assert monitor.paths == []
    logs = [e.message for e in bus.history(types={EventType.LOG})]
    assert any("Aegis" in message for message in logs)


def test_start_without_any_usable_path_does_not_run(config, bus, tmp_path):
    """Nothing to wait for, either: the user has named a file."""
    (tmp_path / "plik.txt").write_text("to nie katalog")
    monitor = RealtimeMonitor(FakeScanner(), config, bus, backend="polling")
    monitor.start([str(tmp_path / "plik.txt"), str(config.quarantine_dir)])
    assert not monitor.is_running and monitor.paths == []
    assert not bus.history(types={EventType.REALTIME_STARTED})
    logs = [e.message for e in bus.history(types={EventType.LOG})]
    assert any("plik.txt" in message and "nie jest katalog" in message for message in logs)


def test_a_protected_folder_counts_whatever_it_is_called(config, bus):
    """Leaving out folders of some name is about what is met on the way, not about one that
    somebody has chosen to protect - also if it lies in another one."""
    inner = Path(config.realtime_paths[0]) / "cache"
    inner.mkdir()
    config.excluded_names = ["cache"]
    harness = Harness(config, bus, "polling")
    try:
        harness.monitor.start([*config.realtime_paths, str(inner)], background=False)
        for path, wanted in (
            (inner / "a.txt", True), (inner / "dalej" / "b.txt", True),
            (inner / "cache" / "c.txt", False), (inner.parent / "inne" / "cache" / "d.txt", False),
            (inner.parent / "e.txt", True), (inner.parent / "inne" / "f.txt", True),
        ):
            assert harness.monitor.submit(str(path), BehaviorKind.FILE_CREATE) is wanted, path
    finally:
        harness.stop()


def test_a_folder_excluded_meanwhile_is_left_alone(harness, monkeypatch):
    monkeypatch.setattr("aegis.realtime.watcher._RULES_SEC", 0.0)
    monitor = harness.monitor
    monitor.start(background=False)
    path = harness.write("praca/szkic.txt", b"a")
    assert monitor.submit(path, BehaviorKind.FILE_CREATE) is True
    harness.config.excluded_paths.append(os.path.dirname(path))
    assert monitor.submit(path, BehaviorKind.FILE_MODIFY) is False
    harness.config.excluded_paths.clear()
    assert monitor.submit(path, BehaviorKind.FILE_MODIFY) is True


def test_excluded_directory_names_are_skipped(harness):
    monitor = harness.monitor
    harness.config.excluded_names = ["__pycache__"]
    monitor.start(background=False)
    path = harness.write("__pycache__/mod.pyc", b"skompilowane")
    assert monitor.submit(path, BehaviorKind.FILE_CREATE) is False
    assert monitor.status()["skipped_excluded"] >= 1
    monitor.drain_once()
    assert path not in harness.scanner.scanned


# --------------------------------------------------------------------------
# Debounce, coalescing, queue bounds
# --------------------------------------------------------------------------
def test_repeated_writes_are_coalesced_into_one_scan(config, bus):
    harness = Harness(config, bus, "polling")
    monitor = harness.monitor
    try:
        path = harness.write("doc.txt", b"wersja 1")
        for i in range(5):
            with open(path, "wb") as fh:
                fh.write(f"wersja {i}".encode())
            monitor.submit(path, BehaviorKind.FILE_MODIFY)
        status = monitor.status()
        assert status["events"] == 5
        assert status["coalesced"] == 4
        assert status["pending"] == 1
        assert monitor.drain_once() == 1
        assert harness.scanner.scanned == [path]
    finally:
        harness.stop()


def test_an_unchanged_file_is_not_rescanned_within_the_debounce_window(config, bus):
    config.realtime_debounce_ms = 60_000      # one minute: the test cannot outrun it
    harness = Harness(config, bus, "polling")
    monitor = harness.monitor
    try:
        path = harness.write("doc.txt", b"tresc")
        monitor.submit(path, BehaviorKind.FILE_MODIFY)
        assert monitor.drain_once() == 1
        monitor.submit(path, BehaviorKind.FILE_MODIFY)
        assert monitor.drain_once() == 0
        assert monitor.status()["debounced"] == 1
        assert harness.scanner.scanned == [path]
    finally:
        harness.stop()


def test_non_forced_drain_respects_the_debounce_window(config, bus):
    config.realtime_debounce_ms = 60_000
    harness = Harness(config, bus, "polling")
    monitor = harness.monitor
    try:
        path = harness.write("doc.txt", b"tresc")
        monitor.submit(path, BehaviorKind.FILE_MODIFY)
        assert monitor.drain_once(force=False) == 0    # too early
        assert monitor.status()["pending"] == 1
        assert monitor.drain_once() == 1               # forced: processed now
    finally:
        harness.stop()


def test_queue_overflow_drops_instead_of_growing(config, bus):
    config.realtime_queue_size = 4            # extra, additive config knob
    harness = Harness(config, bus, "polling")
    monitor = harness.monitor
    try:
        for i in range(40):
            monitor.submit(os.path.join(harness.watched, f"f{i}.bin"), BehaviorKind.FILE_CREATE)
        status = monitor.status()
        assert status["pending"] == 4
        assert status["dropped"] == 36
        assert status["events"] == 40
    finally:
        harness.stop()


# --------------------------------------------------------------------------
# Response gating and robustness
# --------------------------------------------------------------------------
def test_threat_below_min_severity_is_not_quarantined(config, bus):
    harness = Harness(config, bus, "polling", scanner=FakeScanner(severity_score=20.0))
    monitor = harness.monitor
    try:
        monitor.start(background=False)
        path = harness.write("evil.com", EICAR)
        assert monitor.drain_once() == 1
        assert monitor.status()["threats"] == 1
        assert harness.quarantine.calls == []
        assert os.path.exists(path)
    finally:
        harness.stop()


def warnings(bus) -> list[str]:
    return [event.message for event in bus.history() if event.level == "warning"]


def test_oversized_files_are_not_scanned_but_still_observed(config, bus):
    config.max_file_size = 16
    harness = Harness(config, bus, "polling")
    monitor = harness.monitor
    try:
        monitor.start(background=False)
        path = harness.write("huge.bin", b"x" * 1024)
        assert monitor.drain_once() == 1
        assert harness.scanner.scanned == []
        assert monitor.status()["skipped_large"] == 1
        state = harness.behavior._actors[None]         # noqa: SLF001
        assert any(p == path for _, p in state.writes)
        # A film that is being downloaded changes all the time.  Once is enough.
        harness.write("huge.bin", b"y" * 2048)
        assert monitor.drain_once() == 1
        assert [text for text in warnings(bus) if path in text] == [
            f"Nie sprawdzono pliku {path}: jest większy niż limit w ustawieniach (0 MB)."
        ]
    finally:
        harness.stop()


def test_what_was_only_looked_at_in_part_is_said(config, bus):
    """An archive with a password, say."""

    class Partly(FakeScanner):
        def scan_file(self, path, *, data=None):
            verdict = super().scan_file(path, data=data)
            verdict.incomplete = "archiwum z hasłem"
            return verdict

    harness = Harness(config, bus, "polling", scanner=Partly())
    try:
        harness.monitor.start(background=False)
        path = harness.write("tajne.zip", b"PK")
        harness.monitor.drain_once()
        assert warnings(bus) == [f"Plik {path} sprawdzono tylko częściowo: archiwum z hasłem."]
    finally:
        harness.stop()


class Patient(FakeScanner):
    """Takes its time with everything called wielki."""

    def __init__(self) -> None:
        super().__init__()
        self.begun, self.enough = threading.Event(), threading.Event()

    def scan_file(self, path, *, data=None):
        if "wielki" in str(path):
            self.begun.set()
            self.enough.wait(10)
        return super().scan_file(path, data=data)


def test_everything_else_goes_on_while_a_file_is_checked(config, bus):
    harness = Harness(config, bus, "polling", scanner=Patient())
    monitor, scanner = harness.monitor, harness.scanner
    try:
        monitor.start()
        harness.write("wielki.zip", b"PK\x03\x04" + b"x" * 5000)
        assert scanner.begun.wait(5)
        virus = harness.write("wirus.txt", EICAR)
        end = time.monotonic() + 5
        while virus not in harness.quarantine.calls:
            assert time.monotonic() < end, scanner.scanned
            time.sleep(0.01)
        assert not any("wielki" in path for path in scanner.scanned)
        # We have taken it away ourselves, on the side.  Nobody has deleted anything.
        seen = monitor.status()["processed"]
        harness.write("inny.txt", b"x")
        while monitor.status()["processed"] == seen:
            assert time.monotonic() < end
            time.sleep(0.01)
        assert monitor.status()["deleted"] == 0
        for name in ("wielki2.zip", "wielki3.zip"):
            harness.write(name, b"PK\x03\x04" + b"x" * 5000)
        while monitor.status()["unchecked"] < 2:
            assert time.monotonic() < end
            time.sleep(0.01)
    finally:
        threading.Timer(0.2, scanner.enough.set).start()
        harness.stop()
    assert "Nie zdążono sprawdzić 2 plików, bo ochrona została wyłączona." in warnings(bus)


@pytest.mark.parametrize("room", [2048, 100], ids=["", "queue-is-full"])
def test_whoever_switches_protection_off_does_not_wait_for_an_archive(
    config, bus, monkeypatch, room
):
    """Thousands of files that are being unpacked are left as they are, and that is said."""
    harness = Harness(config, bus, "polling")
    monitor, files = harness.monitor, 400
    monkeypatch.setattr(monitor, "_max_pending", room)
    examine, begun = monitor._examine, threading.Event()

    def take_time(*args):
        begun.set()
        time.sleep(0.01)
        return examine(*args)

    monkeypatch.setattr(monitor, "_examine", take_time)
    monitor.start()
    for number in range(files):
        harness.write(f"paczka/{number}.js", b"x")
    assert begun.wait(5)
    monitor.stop()
    said = [int(text.split()[3]) for text in warnings(bus) if text.startswith("Nie zd\u0105\u017cono")]
    assert said == [files - len(harness.scanner.scanned)] and said[0] > files / 2


@pytest.mark.parametrize("closed", [False, True], ids=["", "database-is-closed"])
def test_a_verdict_that_comes_too_late_changes_nothing(config, bus, closed):
    """Protection has been switched off, so nothing is taken away any more."""
    harness = Harness(config, bus, "polling", scanner=Patient())
    harness.scanner.boom = closed
    harness.monitor.start()
    path = harness.write("wielki.txt", EICAR)
    assert harness.scanner.begun.wait(5)
    threading.Timer(0.2, harness.scanner.enough.set).start()
    harness.stop()
    end = time.monotonic() + 5
    while path not in harness.scanner.scanned:
        assert time.monotonic() < end
        time.sleep(0.01)
    time.sleep(0.05)
    assert harness.quarantine.calls == [] and os.path.exists(path)
    assert not any("nie powiodło się" in event.message for event in bus.history())


def test_a_crashing_scanner_does_not_stop_the_monitor(config, bus):
    harness = Harness(config, bus, "polling", scanner=FakeScanner(boom=True))
    monitor = harness.monitor
    try:
        monitor.start(background=False)
        harness.write("whatever.bin", b"abc")
        assert monitor.drain_once() == 1
        assert monitor.status()["errors"] >= 1
        harness.write("another.bin", b"def")
        assert monitor.drain_once() == 1
    finally:
        harness.stop()


def test_monitor_without_behaviour_or_responder_still_scans(config, bus):
    scanner = FakeScanner()
    monitor = RealtimeMonitor(scanner, config, bus, backend="polling")
    try:
        monitor.start(background=False)
        path = os.path.join(config.realtime_paths[0], "evil.com")
        with open(path, "wb") as fh:
            fh.write(EICAR)
        assert monitor.drain_once() == 1
        assert scanner.scanned == [path]
        assert monitor.status()["threats"] == 1
        logs = [e.message for e in bus.history(types={EventType.LOG})]
        assert any("brak modułu reakcji" in m for m in logs)
    finally:
        monitor.stop(timeout=5)


def test_lifecycle_is_idempotent(harness):
    monitor = harness.monitor
    monitor.start()                      # with the background drain thread
    assert monitor.is_running
    monitor.start(background=False)
    assert monitor.is_running
    monitor.stop(timeout=5)
    assert not monitor.is_running
    monitor.stop(timeout=5)
    assert not monitor.is_running
    assert harness.bus.history(types={EventType.REALTIME_STARTED})
    assert harness.bus.history(types={EventType.REALTIME_STOPPED})


def test_status_reports_the_contract_fields(harness):
    harness.monitor.start()
    status = harness.monitor.status()
    for field in ("backend", "paths", "events", "scanned", "threats", "actions"):
        assert field in status, field
    assert status["paths"] == [os.path.abspath(harness.watched)]


# --------------------------------------------------------------------------
# A whole ransomware wave, on a real directory
# --------------------------------------------------------------------------
def test_simulated_ransomware_wave_escalates_to_a_process_action(config, bus):
    """40 documents rewritten with ciphertext, renamed, plus ransom notes."""
    harness = Harness(config, bus, "polling")
    monitor = harness.monitor
    try:
        monitor.start(background=False)
        victims = [harness.write(f"docs/raport{i}.txt", b"A" * 20_000) for i in range(40)]
        monitor.drain_once()                   # baseline: the documents are known

        for path in victims:
            with open(path, "wb") as fh:
                fh.write(os.urandom(20_480))   # ciphertext, same size
        monitor.drain_once()
        for path in victims:
            os.replace(path, path + ".locked")
        monitor.drain_once()
        for directory in ("docs", "docs/b", "docs/c"):
            harness.write(
                f"{directory}/HOW_TO_DECRYPT.txt",
                "Wszystkie Twoje pliki zostały zaszyfrowane. "
                "Zapłać okup w bitcoin, aby otrzymać klucz prywatny.".encode(),
            )
        monitor.drain_once()

        verdict = harness.behavior.verdict_for(None)
        assert verdict is not None
        fired = {d.rule for d in verdict.detections}
        assert "mass_file_modify" in fired
        assert "encrypt_in_place" in fired
        assert "ransom_note" in fired
        assert verdict.severity in (Severity.HIGH, Severity.CRITICAL), verdict.score

        # The default behaviour action is REPORT, so nothing was killed, but the
        # responder was handed the verdict and said so on the bus.
        actions = [
            e
            for e in bus.history(types={EventType.ACTION_TAKEN})
            if e.payload.get("pid") is None and e.payload.get("action") == "report"
        ]
        assert actions, "reakcja na zachowanie procesu nie została zgłoszona"
        assert any("Behav." in (e.payload.get("threat_name") or "") for e in actions)
    finally:
        harness.stop()


def test_a_benign_bulk_write_wave_does_not_reach_the_action_threshold(config, bus):
    """The same monitor, the same volume, innocent content: no process action."""
    harness = Harness(config, bus, "polling")
    monitor = harness.monitor
    try:
        monitor.start(background=False)
        for i in range(120):
            harness.write(f"build/obj{i}.o", b"ELF-ish object file\n" * 50)
        monitor.drain_once()

        verdict = harness.behavior.verdict_for(None)
        score = verdict.score if verdict else 0.0
        assert score < 70.0, f"niewinna lawina zapisów dobiła do {score}"
        if verdict:
            assert "encrypt_in_place" not in {d.rule for d in verdict.detections}
            assert "ransom_note" not in {d.rule for d in verdict.detections}
        kills = [
            e
            for e in bus.history(types={EventType.ACTION_TAKEN})
            if e.payload.get("action") == "kill_process"
        ]
        assert kills == []
    finally:
        harness.stop()


def test_process_evidence_alone_still_reaches_the_responder(config, bus):
    """No file changed: the evidence came from the process monitor."""
    harness = Harness(config, bus, "polling")
    monitor = harness.monitor
    try:
        monitor.start(background=False)
        assert monitor.drain_once() == 0

        # What ProcessMonitor would feed in: a shadow-copy destruction command,
        # plus that actor's own write burst.
        harness.behavior.observe(
            BehaviorEvent(
                kind=BehaviorKind.PROCESS_START,
                pid=NOBODY,
                process="cmd.exe",
                cmdline="vssadmin delete shadows /all /quiet",
            )
        )
        for i in range(40):
            harness.behavior.observe(
                BehaviorEvent(
                    kind=BehaviorKind.FILE_MODIFY,
                    path=f"/home/u/docs/f{i}.dat",
                    pid=NOBODY,
                    process="cmd.exe",
                    size=4_096,
                    entropy=5.0,
                )
            )
        verdict = harness.behavior.verdict_for(NOBODY)
        assert verdict.severity in (Severity.HIGH, Severity.CRITICAL), verdict.score

        assert monitor.drain_once() == 0          # still zero files
        actions = [
            e
            for e in bus.history(types={EventType.ACTION_TAKEN})
            if e.payload.get("pid") == NOBODY
        ]
        assert actions, "werdykt procesowy nie dotarł do modułu reakcji"
        # There is no such process: nobody can confirm who that is now, so nothing is touched.
        assert actions[0].payload["ok"] is False
        assert "ten sam proces" in actions[0].payload["detail"]
        assert monitor.status()["actions"] >= 1
    finally:
        harness.stop()


# --------------------------------------------------------------------------
# Who did it
# --------------------------------------------------------------------------
class FakeTracker:
    """Answers with whatever the test has decided."""

    backend = "fake"
    seen_with: frozenset[str] = frozenset()

    def __init__(self) -> None:
        self.by_name: dict[str, ProcessInfo] = {}
        self.busy: ProcessInfo | None = None

    def authors(self, changes, topic=""):
        named = ((c.path, self.by_name.get(os.path.basename(c.path), self.busy)) for c in changes)
        return {path: info for path, info in named if info is not None}

    def guess(self, exclude=(), topic=""):
        return None

    def busy_author(self, since):
        return self.busy

    def watch(self, roots): ...
    def start(self): ...
    def stop(self, timeout=2.0): ...
    def poke(self): ...
    def look(self, now=None): ...
    def info(self, pid): return None
    def joined(self): return []
    def members(self, pid): return [pid]


class Listening(FakeTracker):
    """Only takes down what it is asked."""

    def __init__(self) -> None:
        super().__init__()
        self.asked: list = []

    def authors(self, changes, topic=""):
        self.asked += changes
        return {}


def test_who_wrote_a_file_is_a_question_about_the_moment_it_was_written(config, bus):
    """With many files it can take half a minute until a change is found.  Whoever writes
    a lot by then may not even have been running when it was made."""
    tracker = Listening()
    harness, asked = Harness(config, bus, "polling", tracker=tracker), tracker.asked
    try:
        path = harness.write("umowa.docx", os.urandom(3000))
        harness.monitor.start(background=False)
        now = time.time()
        harness.monitor.submit(path, BehaviorKind.FILE_MODIFY, changed=now - 30)
        assert harness.monitor.drain_once() == 1
        assert [round(now - change.end) for change in asked] == [30]
        # Not if somebody has given it a date from the future.
        asked.clear()
        harness.write("umowa.docx", os.urandom(4000))
        harness.monitor.submit(path, BehaviorKind.FILE_MODIFY, changed=now + 3000)
        assert drain_until(harness.monitor, lambda: asked) == 1
        assert abs(asked[0].end - now) < 5
    finally:
        harness.stop()


def test_and_not_about_the_moment_there_was_room_for_it(config, bus, monkeypatch):
    """The same goes for what did not fit into the queue."""
    config.realtime_queue_size = 6
    tracker = Listening()
    harness = Harness(config, bus, "polling", tracker=tracker)
    harness.monitor._poll_filesystem = lambda *_: 0                  # noqa: SLF001
    real = time.time
    began = real()
    for number in range(30):
        path = harness.write(f"p{number}.txt", TEXT)
        harness.monitor.submit(path, BehaviorKind.FILE_CREATE)
    monkeypatch.setattr(time, "time", lambda: real() + 60)
    assert harness.monitor.status()["catching_up"] == 24
    for _ in range(30):
        harness.monitor.drain_once()
    assert len(tracker.asked) == 30
    assert all(began - 1 < change.end < real() + 1 for change in tracker.asked)


def test_nor_about_the_moment_it_got_another_name(config, bus, monkeypatch):
    """It has been renamed before there was any room for it, and there still is none."""
    config.realtime_queue_size = 2
    queue = Queue(config, bus, documents=1, tracker=(tracker := Listening()))
    real = time.time
    began = real()
    try:
        queue.unpack(6)
        path, renamed = (os.path.join(queue.watched, name) for name in ("nowe/plik5.txt", "a.txt"))
        monkeypatch.setattr(time, "time", lambda: real() + 60)
        os.rename(path, renamed)
        queue.monitor.submit(renamed, BehaviorKind.FILE_RENAME, old_path=path)
        assert queue.monitor.status()["catching_up"] == 4
        queue.go_on()
        assert len(tracker.asked) == 6
        assert all(began - 1 < change.end < real() + 1 for change in tracker.asked)
        assert {change.written for change in tracker.asked} == {len(TEXT)}
    finally:
        queue.stop()


def test_another_name_does_not_hide_that_there_is_something_else_in_it(config, bus):
    """Somebody has written to a file and put its date back.  There was no room for that, and
    when there is, the file is called something else, as if that were all."""
    config.realtime_queue_size = 1
    queue = Queue(config, bus, documents=8, tracker=(tracker := Listening()))
    monitor = queue.monitor
    try:
        path = queue.write("notatka.txt", b"x" * len(EICAR))
        monitor.submit(path, BehaviorKind.FILE_CREATE)
        queue.go_on()
        assert monitor.status()["scanned"] == 1
        for other in queue.documents:
            monitor.submit(other, BehaviorKind.FILE_MODIFY)
        before = os.stat(path)
        queue.write("notatka.txt", EICAR)
        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
        monitor.submit(path, BehaviorKind.FILE_MODIFY)
        monitor.drain_once()
        renamed = os.path.join(queue.watched, "lista.txt")
        os.rename(path, renamed)
        tracker.asked.clear()
        assert monitor.submit(renamed, BehaviorKind.FILE_RENAME, old_path=path), "jest miejsce"
        queue.go_on()
        assert monitor.status()["threats"] == 1
        assert not os.path.exists(renamed)
        [written] = [change.written for change in tracker.asked if change.path == renamed]
        assert written == len(EICAR)
    finally:
        queue.stop()


@pytest.mark.skipif(not HAVE_WATCHDOG, reason="brak pakietu watchdog")
def test_quiet_means_little_while_the_kernel_leaves_something_out(config, bus, monkeypatch):
    """Whoever is suspended when documents stop being destroyed is held to be the culprit.
    So if we only hear of that by comparing everything, it takes as long to know."""
    monkeypatch.setattr("aegis.realtime.rounds._TOLD_SEC", 0.0)
    harness = Harness(config, bus, "watchdog")
    monitor = harness.monitor
    try:
        paths = [harness.write(f"umowa{number}.txt", b"czynsz " * 500) for number in range(6)]
        elsewhere = os.path.dirname(harness.watched)
        links = [os.path.join(elsewhere, os.path.basename(path)) for path in paths]
        for path, link in zip(paths, links):
            os.link(path, link)
        monitor.start(background=False)
        assert time.time() - monitor._known_until() < 5                   # noqa: SLF001
        for link in links:
            with open(link, "wb") as fh:
                fh.write(random.Random(link).randbytes(3000))
        monitor._patrol.step(math.inf)                                    # noqa: SLF001
        compared = time.time()
        assert monitor.drain_once() == 6
        assert len(harness.behavior.lost_files(None)) == 6
        time.sleep(0.1)
        assert monitor._known_until() <= compared                         # noqa: SLF001
        monitor._patrol.step(math.inf)                                    # noqa: SLF001
        assert monitor._known_until() > compared                          # noqa: SLF001
    finally:
        harness.stop()


@pytest.mark.skipif(not HAVE_WATCHDOG, reason="brak pakietu watchdog")
def test_who_was_ahead_of_the_news_cannot_say_that_there_are_none(config, bus, monkeypatch):
    """They were only late, so there is no need to compare everything before it counts as quiet.
    An innocent program stood still for a minute because of that."""
    monkeypatch.setattr("aegis.realtime.rounds._TOLD_SEC", 0.0)
    harness = Harness(config, bus, "watchdog")
    monitor, elsewhere = harness.monitor, os.path.dirname(harness.watched)

    def ruin(name: str) -> None:
        with open(os.path.join(elsewhere, name), "wb") as fh:
            fh.write(random.Random(name).randbytes(3000))

    try:
        for name in ("umowa1.txt", "umowa2.txt", "umowa3.txt"):
            os.link(harness.write(name, b"czynsz " * 500), os.path.join(elsewhere, name))
        monitor.start(background=False)
        patrol = monitor._patrol                                          # noqa: SLF001
        patrol.step(math.inf)
        ruin("umowa1.txt")
        patrol.go_ahead()
        patrol.step(math.inf)
        assert patrol.is_ahead
        # Every so often it is after something else, and that may be just when somebody has a
        # look at what it has found.
        monkeypatch.setattr(patrol, "_aside_at", -math.inf)
        patrol.step(0.0)
        assert not patrol.is_ahead
        assert monitor.drain_once() == 1
        assert not patrol.in_a_hurry and time.time() - monitor._known_until() < 1     # noqa: SLF001
        # But when they are not late, and it finds something all the same?
        monkeypatch.setattr(patrol, "_late_until", -math.inf)
        for name, comes_in in (("umowa2.txt", True), ("umowa3.txt", False)):
            ruin(name)
            patrol.look_now()
            patrol.step(math.inf)
            if comes_in:                                 # after all
                monitor.submit(os.path.join(harness.watched, name), BehaviorKind.FILE_MODIFY)
            assert monitor.drain_once() == 1
            assert patrol.in_a_hurry is not comes_in
    finally:
        harness.stop()


def test_changes_by_nobody_known_are_not_put_down_to_a_bystander(config, bus):
    """The author of one file used to inherit everything unattributed around it -
    that is how a film being downloaded got suspended for somebody's encryption."""
    tracker = FakeTracker()
    tracker.by_name["film.part"] = ProcessInfo(os.getppid(), "pobieranie", created=1.0)
    harness = Harness(config, bus, "polling", tracker=tracker)
    try:
        harness.monitor.start(background=False)
        for number in range(12):
            harness.write(f"umowa{number}.docx", os.urandom(3000))
        harness.write("film.part", os.urandom(3000))
        assert harness.monitor.drain_once() == 13
        actors = harness.behavior._actors                            # noqa: SLF001
        assert len(actors[os.getppid()].writes) == 1
        assert len(actors[None].writes) == 12

        # Once somebody is found going through the files, the start was theirs too.
        tracker.busy = ProcessInfo(1, "sprawca", created=1.0)
        harness.write("umowa99.docx", os.urandom(3000))
        assert harness.monitor.drain_once() == 1
        assert len(actors[1].writes) == 13 and not actors[None].writes
        assert len(actors[os.getppid()].writes) == 1
    finally:
        harness.stop()


def test_what_did_not_fit_is_looked_at_however_long_that_takes(config, bus, monkeypatch):
    """Catching up with thousands of changes takes far longer than making them."""
    config.realtime_queue_size = 6
    clock = SimpleNamespace(late=0.0, time=lambda: time.time() + clock.late,
                            monotonic=time.monotonic)
    monkeypatch.setattr("aegis.realtime.watcher.time", clock)
    monkeypatch.setattr("aegis.realtime.watcher._MAX_FILE_STATE", 8)      # it forgets, too
    harness = Harness(config, bus, "polling")
    names = {f"p{number}.txt" for number in range(40)}
    for name in sorted(names):
        harness.monitor.submit(harness.write(name, b"tresc"), BehaviorKind.FILE_CREATE)
    for _ in range(30):
        harness.monitor.drain_once()
        clock.late += 10
    assert sorted(map(os.path.basename, harness.scanner.scanned)) == sorted(names)
    assert harness.monitor.status()["catching_up"] == 0


def test_catching_up_does_not_mean_starting_all_over(config, bus, monkeypatch):
    """With so many files nobody remembers which ones have been checked.  So every time that
    something did not fit, whole folders were gone through and checked once more, and until
    that was done nobody saw what happened to the documents."""
    config.realtime_queue_size = 6
    monkeypatch.setattr("aegis.realtime.watcher._MAX_FILE_STATE", 8)
    harness = Harness(config, bus, "polling")
    harness.monitor._poll_filesystem = lambda *_: 0                  # noqa: SLF001
    names = [f"p{number}.txt" for number in range(100)]
    asked, real = [], os.scandir
    monkeypatch.setattr(os, "scandir", lambda path=".": asked.append(path) or real(path))
    for number, name in enumerate(names):
        harness.monitor.submit(harness.write(name, b"tresc"), BehaviorKind.FILE_CREATE)
        if number % 10 == 9:
            harness.monitor.drain_once()
    for _ in range(100):
        harness.monitor.drain_once()
    assert harness.monitor.status()["catching_up"] == 0
    assert sorted(map(os.path.basename, harness.scanner.scanned)) == sorted(names)
    assert asked == []


def test_what_has_come_and_gone_meanwhile_is_not_waited_for(config, bus):
    config.realtime_queue_size = 6
    harness = Harness(config, bus, "polling")
    harness.monitor._poll_filesystem = lambda *_: 0                  # noqa: SLF001
    paths = [harness.write(f"p{number}.tmp", b"tresc") for number in range(40)]
    for kind in (BehaviorKind.FILE_CREATE, BehaviorKind.FILE_DELETE):
        for path in paths:
            harness.monitor.submit(path, kind)
    assert harness.monitor.status()["catching_up"] == 0
    assert harness.monitor.status()["pending"] == 0


def test_nobody_claims_to_have_checked_what_was_too_much(config, bus, monkeypatch):
    """There is an end to it at some point, but not in silence."""
    config.realtime_queue_size = 6
    monkeypatch.setattr("aegis.realtime.watcher._MOST_PUT_OFF", 10)
    harness = Harness(config, bus, "polling")
    documents = [harness.write(f"umowa{number}.txt", TEXT) for number in range(60)]
    harness.monitor.start(background=False)
    harness.monitor._poll_filesystem = lambda *_: 0                  # noqa: SLF001
    for number in range(40):
        path = harness.write(f"p{number}.txt", b"tresc")
        harness.monitor.submit(path, BehaviorKind.FILE_CREATE)
    for path in documents:                       # these are known, and never given up
        harness.monitor.submit(path, BehaviorKind.FILE_MODIFY)
    status = harness.monitor.status()
    assert status["unchecked"] == 40 - 6 - 10
    for _ in range(40):
        harness.monitor.drain_once()
    assert len(set(harness.scanner.scanned)) == 60 + 6 + 10
    assert len([text for text in warnings(bus) if "Przeskanuj" in text]) == 1


# --------------------------------------------------------------------------
# What is looked at first
# --------------------------------------------------------------------------
def some_text(number: int) -> bytes:
    """Documents are not all equally long, nor is each of them just a little longer than the
    last one.  Otherwise there is no telling whose copy it is that is longer still."""
    return TEXT + b"." * random.Random(number).randrange(10_000)


def noise_for(document: str | os.PathLike, number: int) -> bytes:
    """What encrypting it would leave: the same length, and a key and a checksum."""
    return random.Random(number).randbytes(os.path.getsize(document) + 28)


class Queue(Harness):
    """A monitor that is told about everything by hand, and notes what it has done when."""

    def __init__(self, config, bus, documents: int, **kwargs) -> None:
        super().__init__(config, bus, "polling", **kwargs)
        self.documents = [
            self.write(f"umowa{number}.txt", some_text(number)) for number in range(documents)
        ]
        self.monitor.start(background=False)
        self.monitor._poll_filesystem = lambda *_: 0                 # noqa: SLF001
        #: What was known to be lost each time that anybody asked about the culprits,
        self.lost: list[int] = []
        #: and how many files had been examined by then.
        self.examined: list[int] = []
        self.between: list = []                      # things to do at that moment
        real, count = self.monitor._examine, []                      # noqa: SLF001
        self.monitor._examine = (                                    # noqa: SLF001
            lambda *args: count.append(args[0].path) or real(*args)
        )

        def ask() -> None:
            self.lost.append(len(self.behavior.lost_files(None)))
            self.examined.append(len(count))
            if self.between:
                self.between.pop(0)()

        self.monitor._check_process_threats = ask                    # noqa: SLF001

    def unpack(self, count: int, folder: str = "nowe") -> None:
        for number in range(count):
            path = self.write(f"{folder}/plik{number}.txt", TEXT)
            self.monitor.submit(path, BehaviorKind.FILE_CREATE)

    def encrypt(self, number: int, folder: str = "") -> None:
        """A copy of this document is written, under a name that has nothing to do with it."""
        content = noise_for(self.documents[number], number)
        self.monitor.submit(
            self.write(f"{folder}{number:04d}", content), BehaviorKind.FILE_CREATE
        )

    def delete(self, number: int) -> None:
        os.remove(self.documents[number])
        self.monitor.submit(self.documents[number], BehaviorKind.FILE_DELETE)

    def go_on(self) -> None:
        """Until everything has been looked at, or nothing moves any more."""
        for _ in range(100):
            self.monitor.drain_once()
            status = self.monitor.status()
            if not status["pending"] and not status["catching_up"]:
                return
        raise AssertionError(f"utknęło: {status}")

    def ruin(self, paths) -> None:
        for number, path in enumerate(paths):
            with open(path, "wb") as handle:
                # (Always the same.  One in thousands happens to look like the start of a song.)
                handle.write(random.Random(number).randbytes(3000))
            self.monitor.submit(path, BehaviorKind.FILE_MODIFY)


def test_changes_of_documents_come_before_new_files(config, bus):
    """They waited behind thousands of files that had just been unpacked, and by the time
    anybody looked at them all the others were gone, too."""
    queue = Queue(config, bus, documents=10)
    try:
        queue.unpack(300)
        queue.ruin(queue.documents)
        queue.monitor.drain_once()
        assert queue.lost[0] == 10 and queue.examined[0] <= _BATCH
        assert queue.examined[-1] == 310
    finally:
        queue.stop()


def test_so_do_those_that_come_in_while_new_files_are_gone_through(config, bus):
    queue = Queue(config, bus, documents=10)
    try:
        queue.unpack(300)
        queue.between.append(lambda: queue.ruin(queue.documents))
        queue.monitor.drain_once()
        assert queue.lost[:2] == [0, 10] and queue.examined[1] <= 2 * _BATCH
    finally:
        queue.stop()


@pytest.mark.parametrize("copies", [False, True], ids=["in-place", "copies-called-otherwise"])
def test_without_notifications_somebody_has_a_look_in_between(config, bus, copies, monkeypatch):
    """Whoever goes through thousands of new files does not see what happens to the documents
    meanwhile.  With nobody to say so, that was found out when all of it was over."""
    config.realtime_debounce_ms = 0
    harness, new = Harness(config, bus, "polling"), 1500
    documents = [
        Path(harness.write(f"umowa{number}.txt", some_text(number))) for number in range(10)
    ]
    examined, known, read, ahead = [], [], [], set()
    try:
        harness.monitor.start(background=False)
        for number in range(new):
            harness.write(f"nowe/{number // 20}/plik{number}.txt", TEXT)
        rounds, real = harness.monitor._rounds, harness.monitor._examine     # noqa: SLF001
        look_ahead, look_into = rounds.look_ahead, rounds._read      # noqa: SLF001
        monkeypatch.setattr(
            harness.monitor, "_examine", lambda *args: examined.append(args[0].path) or real(*args)
        )
        monkeypatch.setattr(rounds, "_read", lambda path: read.append(path) or look_into(path))

        def looking_ahead(*args):
            read.clear()
            news = look_ahead(*args)
            ahead.update(read)
            return news

        monkeypatch.setattr(rounds, "look_ahead", looking_ahead)

        def meanwhile() -> None:
            if not known:
                for number, path in enumerate(documents):
                    noise = noise_for(path, number)
                    (path.with_name(f"{number:04}") if copies else path).write_bytes(noise)
                    if copies:
                        path.unlink()
            known.append((len(examined), len(harness.behavior.lost_files(None))))

        monkeypatch.setattr(harness.monitor, "_check_process_threats", meanwhile)
        harness.monitor.drain_once(force=False)
        assert next((seen for seen, lost in known if lost == 10), math.inf) < new * 2 / 3
        assert ahead == {harness.watched}, "w nowych folderach nie ma jeszcze nic do stracenia"
    finally:
        harness.stop()


def test_going_through_the_folders_is_urgent_while_documents_are_lost(config, bus):
    """Else it must not take more than its share.  There may be hundreds of thousands of files."""
    harness = Harness(config, bus, "polling")
    monitor = harness.monitor
    try:
        monitor.start(background=False)
        rounds, usually = monitor._rounds, monitor._pause()          # noqa: SLF001
        modest, monitor._alarm_until = rounds.share, time.monotonic() + 60   # noqa: SLF001
        monitor.drain_once()
        assert rounds.share > modest * 4 and monitor._pause() < usually      # noqa: SLF001
        monitor._alarm_until = 0.0                                   # noqa: SLF001
        monitor.drain_once()
        assert rounds.share == modest <= 0.1
    finally:
        harness.stop()


def test_new_files_do_not_wait_for_ever(config, bus):
    """However many documents are changed.  A virus may be among the new files."""
    queue = Queue(config, bus, documents=4 * _BATCH)
    try:
        virus, found = queue.write("wirus.txt", EICAR), []
        queue.monitor.submit(virus, BehaviorKind.FILE_CREATE)
        queue.ruin(queue.documents)
        queue.between += [lambda: found.append(virus in queue.scanner.scanned)] * 4
        queue.monitor.drain_once()
        assert found == [False, True, True, True], "sprawdzono go zaraz po pierwszej turze"
    finally:
        queue.stop()


def test_no_change_of_a_document_is_dropped_for_the_sake_of_new_files(config, bus):
    """Once the queue was full nothing else got in, and it was left to chance when anybody
    would come across the documents again."""
    config.realtime_queue_size = 10
    queue = Queue(config, bus, documents=20)
    try:
        queue.unpack(50)
        assert queue.monitor.status()["dropped"] == 40
        queue.ruin(queue.documents)
        assert queue.monitor.status()["dropped"] == 40
        queue.monitor.drain_once()
        assert queue.lost[0] == 20
        for _ in range(20):
            queue.monitor.drain_once()
        assert len(set(queue.scanner.scanned)) == 70, "a i o nowych nikt nie zapomniał"
    finally:
        queue.stop()


def test_a_copy_is_looked_at_before_the_original_is_missed(config, bus):
    """Whoever encrypts copies and deletes the originals is only found out if the files of
    noise were there first.  So deletions keep their place among the new files."""
    queue = Queue(config, bus, documents=2 * _BATCH)
    try:
        for number, path in enumerate(queue.documents):
            copy = queue.write(f"inny/{number:04d}", noise_for(path, number))
            queue.monitor.submit(copy, BehaviorKind.FILE_CREATE)
            os.remove(path)
            queue.monitor.submit(path, BehaviorKind.FILE_DELETE)
        queue.monitor.drain_once()
        assert queue.lost[-1] == 2 * _BATCH
    finally:
        queue.stop()


def copied_first(document: str, noise: bytes) -> list[tuple[str, BehaviorKind]]:
    copy = document + ".locked"
    with open(copy, "wb") as handle:
        handle.write(noise)
    os.remove(document)
    return [(copy, BehaviorKind.FILE_CREATE), (document, BehaviorKind.FILE_DELETE)]


def deleted_first(document: str, noise: bytes) -> list[tuple[str, BehaviorKind]]:
    return copied_first(document, noise)[::-1]


@pytest.mark.parametrize("how", [copied_first, deleted_first])
def test_an_encrypted_copy_next_to_its_document_does_not_wait_either(config, bus, how):
    """That is how most of those who encrypt documents go about it, and it is no less urgent
    than doing it in place.  It does not matter then which of the two is looked at first."""
    queue = Queue(config, bus, documents=10)
    try:
        queue.unpack(300)
        for number, path in enumerate(queue.documents):
            for changed, kind in how(path, noise_for(path, number)):
                queue.monitor.submit(changed, kind)
        queue.monitor.drain_once()
        assert queue.lost[0] == 10 and queue.examined[0] <= _BATCH
        assert queue.lost[-1] == 10 and queue.examined[-1] == 320
    finally:
        queue.stop()


def test_not_even_these_come_before_what_is_changed_in_place(config, bus):
    """Building a web site leaves thousands of files that are called after another."""
    queue = Queue(config, bus, documents=200)
    try:
        for path in queue.documents[:190]:
            queue.monitor.submit(queue.write(path + ".map", TEXT), BehaviorKind.FILE_CREATE)
        queue.ruin(queue.documents[190:])
        queue.monitor.drain_once()
        assert queue.lost[0] == 10
    finally:
        queue.stop()


def test_nor_is_there_too_little_room_for_it(config, bus):
    config.realtime_queue_size = 20
    queue = Queue(config, bus, documents=10)
    try:
        queue.unpack(100)
        for number, path in enumerate(queue.documents):
            for changed, kind in copied_first(path, noise_for(path, number)):
                queue.monitor.submit(changed, kind)
        queue.monitor.drain_once()
        assert queue.lost[0] == 10
    finally:
        queue.stop()


@pytest.mark.parametrize("folder", ["", "skrytka/"])
@pytest.mark.parametrize("room", [20, 2048], ids=["full", "only-long"])
def test_what_may_be_left_of_a_document_is_looked_at_together_with_its_end(
    config, bus, folder, room
):
    """There was no room for the copies, so the documents were found to be gone long before
    anybody looked at the noise in their place - and nobody saw what the one had to do with
    the other.  All of them were lost without a word."""
    config.realtime_queue_size = room
    queue = Queue(config, bus, documents=10)
    try:
        queue.unpack(600)
        for number in range(10):
            queue.unpack(3, f"dalej{number}")
            queue.encrypt(number, folder)
            queue.delete(number)
        queue.monitor.drain_once()
        soon = next(seen for seen, lost in zip(queue.examined, queue.lost) if lost == 10)
        assert soon <= 200, "a nie dopiero po wszystkich nowych plikach"
        queue.go_on()
        assert queue.lost[-1] == 10
    finally:
        queue.stop()


@pytest.mark.parametrize("folder", ["", "skrytka/"])
@pytest.mark.parametrize("room", [20, 2048], ids=["full", "only-long"])
def test_a_document_that_is_gone_is_not_forgotten_until_all_that_came_before_is_seen(
    config, bus, folder, room
):
    """Some encrypt everything first, and delete the originals in the end."""
    config.realtime_queue_size = room
    queue = Queue(config, bus, documents=10)
    try:
        queue.unpack(100)
        for number in range(10):
            queue.encrypt(number, folder)
        queue.unpack(600, "dalej")
        for number in range(10):
            queue.delete(number)
        queue.go_on()
        assert queue.lost[-1] == 10
    finally:
        queue.stop()


def test_nor_does_its_end_wait_behind_more_and_more_copies(config, bus):
    """Neither means anything without the other, and whoever is at it goes on making copies.
    They took up all the places, and that the documents were gone was the last thing to be
    looked at."""
    queue = Queue(config, bus, documents=4 * _BATCH)
    try:
        queue.unpack(300)
        for number in range(4 * _BATCH):
            queue.encrypt(number)
            queue.delete(number)
        queue.monitor.drain_once()
        assert queue.lost[0] == 0, "szum w ich miejscu dopiero co się znalazł"
        assert queue.lost[1] >= 10 and queue.lost[-1] == 4 * _BATCH
    finally:
        queue.stop()


def test_a_copy_that_was_recognised_does_not_wait_for_a_search(config, bus, monkeypatch):
    """The document itself may only have been put away, and it takes a while to find out."""
    queue, news, seen = Queue(config, bus, documents=10), News(), []
    real = queue.monitor._examine                                    # noqa: SLF001
    monkeypatch.setattr(
        queue.monitor, "_examine", lambda item, *args: seen.append(item.path) or real(item, *args)
    )

    def search(paths: list[str]) -> list[str]:
        """Somebody else goes on meanwhile."""
        queue.monitor.drain_once()
        assert set(news.replaced.values()) <= set(seen[:_BATCH]), "a nie po wszystkich nowych"
        return paths

    try:
        queue.unpack(300)
        for number, path in enumerate(queue.documents):
            stamp = stamp_of(os.stat(path))
            copy = queue.write(f"{number:04d}", noise_for(path, number))
            os.remove(path)
            news.missing[path], news.replaced[path] = stamp, copy
            news.new.append((copy, stamp_of(os.stat(copy))))
        queue.monitor.submit(news.new[0][0], BehaviorKind.FILE_CREATE)       # among the others
        queue.monitor._take_in(news, SimpleNamespace(gone_for_good=search))  # noqa: SLF001
        queue.monitor.drain_once()
        assert queue.lost[-1] == 10
    finally:
        queue.stop()


def test_when_a_document_was_last_there_is_known_until_its_turn_comes(config, bus):
    """Whoever has deleted it may have been stopped in the meantime."""
    config.realtime_queue_size = 2
    queue = Queue(config, bus, documents=30)
    told, then = {}, time.time() - 5
    try:
        real = queue.behavior.observe
        queue.behavior.observe = lambda event: told.__setitem__(
            event.path, event.extra.get("touched")
        ) or real(event)
        for path in queue.documents:
            os.remove(path)
            queue.monitor.submit(path, BehaviorKind.FILE_DELETE, since=then)
        assert queue.monitor._put_off[0], "nie wszystkie się zmieściły"     # noqa: SLF001
        queue.go_on()
        assert told == dict.fromkeys(queue.documents, then)
    finally:
        queue.stop()


@pytest.mark.parametrize("room", [20, 2048], ids=["full", "only-long"])
def test_nothing_is_held_up_by_deleting_a_lot_meanwhile(config, bus, room):
    """Not even if that is more than there is room for."""
    config.realtime_queue_size = room
    queue = Queue(config, bus, documents=300)
    try:
        queue.unpack(200)
        for number in range(300):
            queue.delete(number)
        queue.unpack(200, "dalej")
        queue.go_on()
        assert queue.lost[-1] == 0
        assert queue.monitor.status()["deleted"] == 300
    finally:
        queue.stop()


def test_nobody_stands_still_until_it_is_clear_what_became_of_a_document(config, bus):
    """A program on trial is let go of once everything that happened meanwhile has been
    looked at.  That something is gone is no reason to wait for tens of thousands of files."""
    config.realtime_queue_size = 20
    queue = Queue(config, bus, documents=1)
    try:
        queue.unpack(600)
        queue.delete(0)
        moment, known = time.time(), []
        time.sleep(0.1)
        queue.monitor._backend = "watchdog"                          # noqa: SLF001
        queue.monitor._check_process_threats = (                     # noqa: SLF001
            lambda: known.append(queue.monitor._known_until())       # noqa: SLF001
        )
        queue.monitor.drain_once()
        assert queue.monitor.status()["deleted"] == 0, "czeka, co z niego zostało"
        assert max(known) > moment
    finally:
        queue.stop()


def test_a_document_written_anew_while_it_is_missed(config, bus):
    config.realtime_queue_size = 20
    queue = Queue(config, bus, documents=2)
    try:
        queue.unpack(600)
        for number, content in enumerate((TEXT + b"poprawka", random.Random(1).randbytes(3000))):
            queue.delete(number)
            path = queue.write(os.path.basename(queue.documents[number]), content)
            queue.monitor.submit(path, BehaviorKind.FILE_CREATE)
        queue.monitor.drain_once()
        assert queue.behavior.lost_files(None) == [queue.documents[1]]
        queue.go_on()
        assert queue.behavior.lost_files(None) == [queue.documents[1]]
    finally:
        queue.stop()


def test_the_culprit_is_dealt_with_before_the_files_are_scanned(config, bus, monkeypatch):
    """Scanning dozens of big files takes longer than encrypting them."""
    harness = Harness(config, bus, "polling")
    order: list[str] = []
    try:
        harness.monitor.start(background=False)
        monkeypatch.setattr(harness.monitor, "_check_process_threats", lambda: order.append("sąd"))
        scan = harness.scanner.scan_file
        monkeypatch.setattr(
            harness.scanner, "scan_file", lambda *a, **k: order.append("skan") or scan(*a, **k)
        )
        for number in range(3):
            harness.write(f"plik{number}.txt", b"tresc")
        harness.monitor.drain_once()
        assert order == ["sąd", "skan", "skan", "skan"]
    finally:
        harness.stop()


def test_who_changed_a_file_is_asked_before_it_is_clear_what_became_of_it(config, bus):
    """A document of nothing but zeros may be one that somebody is about to write.  The
    author is told by how much was written at that moment, together with the other files,
    so by the time that is settled it would be too late to ask."""
    asked: list[list[str]] = []

    class Listener(FakeTracker):
        def authors(self, changes, topic=""):
            if topic:
                asked.append(sorted(os.path.basename(change.path) for change in changes))
            return super().authors(changes, topic)

    config.realtime_debounce_ms = 1
    tracker = Listener()
    tracker.by_name["wyzerowany.pdf"] = ProcessInfo(1, "sprawca", created=1.0)
    harness = Harness(config, bus, "polling", tracker=tracker)
    try:
        for name in ("wyzerowany.pdf", "zaszyfrowany.pdf"):
            harness.write(name, b"%PDF-1.7 umowa najmu" * 200)
        harness.monitor.start(background=False)
        harness.write("wyzerowany.pdf", bytes(4000))
        harness.write("zaszyfrowany.pdf", bytes(range(256)) * 16)
        time.sleep(0.02)
        harness.monitor.drain_once(force=False)
        assert asked == [["wyzerowany.pdf", "zaszyfrowany.pdf"]]
        assert not harness.behavior.lost_files(1), "może ktoś go właśnie zapisuje"
        deadline = time.monotonic() + 5
        while not harness.behavior.lost_files(1) and time.monotonic() < deadline:
            time.sleep(0.02)
            harness.monitor.drain_once(force=False)
        assert list(map(os.path.basename, harness.behavior.lost_files(1))) == ["wyzerowany.pdf"]
        assert len(asked) == 1, "pytanie o to samo później dałoby inną odpowiedź"
    finally:
        harness.stop()


# --------------------------------------------------------------------------
# Integration with the real static engine, when Agent A's modules exist
# --------------------------------------------------------------------------
def test_integration_with_the_real_scanner(config, bus):
    signatures = pytest.importorskip("aegis.core.signatures")
    scanner_mod = pytest.importorskip("aegis.core.scanner")
    quarantine_mod = pytest.importorskip("aegis.core.quarantine")

    db = signatures.SignatureDB(None, bus)
    db.add(
        Indicator(
            kind=IndicatorKind.SHA256,
            value=hashlib.sha256(EICAR).hexdigest(),
            name="Sim.Eicar.Test",
            severity=Severity.CRITICAL,
            source="test",
        )
    )
    scanner = scanner_mod.Scanner(db, config, bus)
    vault = quarantine_mod.Quarantine(config, bus)
    behavior = BehaviorEngine(config, bus, db)
    responder = Responder(config, bus, vault)
    monitor = RealtimeMonitor(
        scanner, config, bus, vault, behavior, responder, backend="polling"
    )
    try:
        monitor.start(background=False)
        path = os.path.join(config.realtime_paths[0], "eicar.com")
        with open(path, "wb") as fh:
            fh.write(EICAR)

        assert monitor.drain_once() == 1
        status = monitor.status()
        assert status["threats"] == 1
        assert status["actions"] >= 1
        entries = vault.list()
        assert len(entries) == 1
        assert entries[0].original_path == path
        assert not os.path.exists(path)
        # And the behaviour layer saw the same change.
        assert behavior.verdict_for(None) is not None
    finally:
        monitor.stop(timeout=5)
        db.close()


def photo(length: int) -> bytes:
    """What a camera writes.  In there, 0xFF is only followed by certain bytes."""
    return (
        b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
        b"\xff\xda\x00\x08\x01\x01\x00\x00?\x00"
        + os.urandom(length).replace(b"\xff", b"\xfe") + b"\xff\xd9"
    )


def test_what_waits_for_its_turn_is_not_known_yet(harness, monkeypatch):
    """Hundreds of files are examined in batches, with a look at the suspects after each.
    One that stands still seems to be the right one if nothing is lost meanwhile - and what
    had been lost in spite of that was only waiting to be examined."""
    monitor, count = harness.monitor, watcher._BATCH * 2 + 1                # noqa: SLF001
    monitor.start(background=False)
    for number in range(count):
        harness.write(f"{number}.txt", b"Notatka")
    deadline = time.monotonic() + 8
    while monitor.status()["pending"] < count:
        assert time.monotonic() < deadline, "zdarzenia nie dotarły"
        monitor._poll_filesystem() if monitor.backend == "polling" else time.sleep(0.005)   # noqa: SLF001
    monkeypatch.setattr(monitor, "submit", lambda *_, **__: False)   # the rest about these files
    for item in monitor._pending.values():                                  # noqa: SLF001
        item.last_ts -= 10                       # so long has it been waiting
    known: list[float] = []
    monkeypatch.setattr(
        monitor, "_check_process_threats", lambda: known.append(monitor._known_until()),    # noqa: SLF001
    )
    began = time.time()
    monitor.drain_once()
    assert [began - moment > 5 for moment in known] == [True, True, False]


def test_putting_a_document_right_is_no_harm(config, bus, monkeypatch):
    """A program saving photos wrote over some that had just been encrypted.  Each of them
    was held against it once more, so it was found guilty when the culprit was long gone."""
    tracker = FakeTracker()
    tracker.busy = ProcessInfo(os.getppid(), "album", created=1.0)
    harness = Harness(config, bus, "polling", tracker=tracker)
    harm: list[str] = []
    try:
        path = harness.write("IMG_1.jpg", photo(3000))
        harness.monitor.start(background=False)
        monkeypatch.setattr(
            harness.monitor._trial, "harm", lambda path, *_, **__: harm.append(path)       # noqa: SLF001
        )
        harness.write("IMG_1.jpg", os.urandom(3000))
        harness.monitor.drain_once()
        assert harm == [path] and harness.behavior.spoiled(path, os.getppid())
        for size in (3100, 3200):
            harness.write("IMG_1.jpg", photo(size))
            harness.monitor.drain_once()
        assert harm == [path]
    finally:
        harness.stop()


@pytest.fixture(params=BACKENDS)
def backed_up(request, config, bus, monkeypatch):
    """Eight documents, a program that makes encrypted copies of them, and what the trial
    has been told: which document was lost, and when."""
    tracker = FakeTracker()
    tracker.busy = ProcessInfo(os.getppid(), "kopia", created=1.0)
    harness = Harness(config, bus, request.param, tracker=tracker)
    harness.harm = []
    monkeypatch.setattr(
        harness.monitor._trial, "harm",                              # noqa: SLF001
        lambda path, when, by, *, seen=False: harness.harm.append((os.path.basename(path), when, by)),
    )
    for number in range(8):
        harness.write(f"umowa{number}.txt", (b"umowa najmu lokalu " * 500)[: 3004 + 777 * number])
    harness.monitor.start(background=False)

    def look(last: str) -> None:
        """Until the news that comes last has been dealt with."""
        path = harness.write(last, b"tekst")
        drain_until(harness.monitor, lambda: path in harness.scanner.scanned)

    harness.look = look
    for number in range(8):
        harness.write(f"{number:016x}", os.urandom(3004 + 777 * number + 28))
    look("1.txt")
    yield harness
    harness.stop()


def test_encrypted_copies_are_no_harm(backed_up):
    """Each new file of noise was held against whoever was on trial, as if a document had
    been destroyed.  So a backup program was found guilty of having done its job."""
    assert backed_up.harm == []
    for number in range(3):                              # somebody tidies up
        os.unlink(os.path.join(backed_up.watched, f"umowa{number}.txt"))
    backed_up.look("2.txt")
    assert backed_up.harm == [], "pozostałe pięć nadal ma swoje oryginały"
    assert backed_up.behavior.lost_files(os.getppid()) == []


def test_the_trial_hears_of_it_when_only_the_copies_are_left(backed_up):
    before = time.time()
    for number in range(8):
        os.unlink(os.path.join(backed_up.watched, f"umowa{number}.txt"))
    after = time.time()
    backed_up.look("2.txt")
    assert sorted(name for name, _when, _by in backed_up.harm) == [
        f"umowa{number}.txt" for number in range(8)
    ], "każdy raz"
    # Whoever was suspended after that may have done it, so it must not seem any later.
    assert all(before - 5 < when <= after for _name, when, _by in backed_up.harm)
    backed_up.look("3.txt")
    assert len(backed_up.harm) == 8


@pytest.mark.parametrize("backend", BACKENDS)
def test_the_trial_hears_of_photos_that_are_all_the_same_now(config, bus, monkeypatch, backend):
    """There is nothing wrong with any of them, so it takes a few to tell."""
    tracker = FakeTracker()
    tracker.busy = ProcessInfo(os.getppid(), "podmiana", created=1.0)
    harness, harm = Harness(config, bus, backend, tracker=tracker), []
    monkeypatch.setattr(
        harness.monitor._trial, "harm",                                  # noqa: SLF001
        lambda path, when, by, *, seen=False: harm.append((os.path.basename(path), when, by)),
    )
    for number in range(8):
        harness.write(f"IMG_{number}.jpg", photo(1000 + 100 * number))
    kitten = photo(2500)
    try:
        harness.monitor.start(background=False)
        for number in range(8):
            if number == 4:
                time.sleep(0.05)
                late = time.time() - 0.02
            path = harness.write(f"IMG_{number}.jpg", kitten)
            drain_until(harness.monitor, lambda: path in harness.scanner.scanned)
            assert len(harm) == (number + 1 if number >= 4 else 0)
            assert harness.behavior.spoiled(path, os.getppid()) is (number >= 4)
        assert sorted(name for name, *_ in harm) == [f"IMG_{number}.jpg" for number in range(8)]
        assert all(when < late for _name, when, _by in harm[:4]), "wtedy, a nie gdy to zauważono"
        assert {by for *_, by in harm} == {os.getppid()}
    finally:
        harness.stop()


def test_protection_goes_on_whatever_goes_wrong(config, bus, monkeypatch):
    """One exception while keeping an eye on a suspended program used to end it for good."""
    harness = Harness(config, bus, "polling")
    asked = threading.Event()

    def trouble() -> list:
        asked.set()
        raise RuntimeError("coś poszło nie tak")

    try:
        monkeypatch.setattr(Responder, "holding", True)
        monkeypatch.setattr(harness.responder, "enforce", trouble)
        harness.monitor.start()
        assert asked.wait(5)
        time.sleep(0.3)
        assert harness.monitor.is_running
        assert any("coś poszło nie tak" in event.message for event in bus.history())
    finally:
        monkeypatch.undo()
        harness.stop()


def test_a_clock_put_back_does_not_hold_anything_up(config, bus, monkeypatch):
    """What was seen before lies in the future then.  Files stayed unexamined for as long."""
    wall, ahead = time.time, [7200.0]
    monkeypatch.setattr(time, "time", lambda: wall() + ahead[0])
    harness = Harness(config, bus, "polling")
    try:
        harness.monitor.start(background=False)
        harness.write("stary.txt", b"tekst")
        harness.monitor._poll_filesystem()                           # noqa: SLF001
        assert harness.monitor.status()["pending"] == 1
        ahead[0] = 0.0
        harness.monitor._mind_the_clock()                            # noqa: SLF001
        time.sleep(harness.config.realtime_debounce_ms / 1000 + 0.1)
        assert harness.monitor.drain_once(force=False) == 1
        assert any("cofnięty" in event.message for event in bus.history())
        # Putting it forward, or waking up from sleep, needs nothing of the kind.
        ahead[0] = 7200.0
        before = len(bus.history())
        harness.monitor._mind_the_clock()                            # noqa: SLF001
        assert len(bus.history()) == before
    finally:
        harness.stop()


@pytest.mark.skipif(not os.path.isdir("/proc/self"), reason="wymaga /proc")
def test_nobody_is_judged_by_what_happened_before_he_was_there(config, bus):
    """The number may have belonged to somebody else then."""
    me = describe_process(os.getpid())
    tracker = FakeTracker()
    tracker.info = lambda pid: me                                    # type: ignore[method-assign]
    harness = Harness(config, bus, "polling", tracker=tracker)
    for since_start, counts in ((-100.0, False), (5.0, True)):
        verdict = ProcessVerdict(pid=me.pid, first_seen=wall_clock(me.created) + since_start)
        harness.monitor._add_static_evidence(verdict)                # noqa: SLF001
        assert (verdict.created == me.created) is counts


@pytest.mark.skipif(not os.path.isdir("/proc/self"), reason="wymaga /proc")
def test_a_program_is_judged_by_the_file_it_runs_now(config, bus):
    """The first look may have come before it was loaded, or before it had itself replaced by
    another one.  Once its file has been deleted, the last one that is known still counts."""
    me = describe_process(os.getpid())
    tracker, scanner = FakeTracker(), FakeScanner()
    harness = Harness(config, bus, "polling", tracker=tracker, scanner=scanner)
    start, evil = (harness.write(name, b"import this") for name in ("start.py", "zly.py"))
    seen = []
    for words in ((), (start,), (evil,), (evil + "-nie ma go",), (evil,)):
        info = replace(me, argv=("python3", *words) if words else ())
        tracker.info = lambda pid, info=info: info                   # type: ignore[method-assign]
        verdict = ProcessVerdict(pid=me.pid, first_seen=time.time())
        harness.monitor._add_static_evidence(verdict)                # noqa: SLF001
        seen.append(verdict.program)
    assert seen == [None, start, evil, evil, evil] and scanner.scanned == [start, evil]


def test_a_huge_folder_does_not_leave_the_next_one_unprotected(config, bus, tmp_path, monkeypatch):
    """Without watchdog nobody looked at anything beyond the first 50,000 files, so an attack
    in the second folder on the list went unnoticed, and the window was green."""
    monkeypatch.setattr("aegis.realtime.watcher.MOST_FILES", 40)
    downloads, documents = tmp_path / "Pobrane", tmp_path / "Dokumenty"
    for number in range(100):
        path = downloads / f"{number // 10}" / f"{number}.txt"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("treść")
    documents.mkdir()
    (documents / "umowa.txt").write_bytes(TEXT)
    config.realtime_paths = [str(downloads), str(documents)]
    harness = Harness(config, bus, "polling", tracker=FakeTracker())
    monitor = harness.monitor
    monitor.start(background=False)
    try:
        for number in range(4):
            (documents / "umowa.txt").write_bytes(os.urandom(4000 + number))
            (downloads / f"nowy-{number}.txt").write_text("treść")
            monitor.drain_once()
        assert harness.scanner.scanned.count(str(documents / "umowa.txt")) == 4
        assert str(downloads / "nowy-3.txt") in harness.scanner.scanned
        assert monitor.status()["uncovered"] == [str(downloads)]
        said = [event.message for event in bus.history(limit=None) if "za dużo" in event.message]
        assert len(said) == 1 and str(downloads) in said[0]
    finally:
        monitor.stop()


def test_rounds_come_faster_while_documents_are_being_destroyed(config, bus, monkeypatch):
    """Without news from the kernel each round comes too late for some of them."""
    harness = Harness(config, bus, "polling", tracker=FakeTracker())
    monitor = harness.monitor
    monitor.start(background=False)
    try:
        assert 0.4 < monitor._pause() <= 0.5                         # noqa: SLF001
        harness.write("umowa.docx", b"PK\x03\x04" + bytes(4000))
        monitor.drain_once(force=True)
        assert 0.4 < monitor._pause() <= 0.5                         # noqa: SLF001
        time.sleep(0.02)
        harness.write("umowa.docx", os.urandom(4000))
        monitor.drain_once(force=True)
        assert monitor._pause() < 0.2                                # noqa: SLF001
    finally:
        monitor.stop()
