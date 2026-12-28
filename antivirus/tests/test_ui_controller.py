"""Headless tests for the UI logic (``aegis.gui.controller``).

The controller imports no GUI toolkit, so everything below runs on a machine
without Tkinter - which is the whole point of the controller/view split.
Nothing here touches the network or the real ``~/.aegis``: the ``config``
fixture is rooted in ``tmp_path``.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import threading
import time
import urllib.error
from pathlib import Path

import pytest

from aegis.config import Config
from aegis.events import EventType
from aegis.gui import controller as controller_mod
from aegis.gui.controller import AegisController, _FallbackToken, detection_from_dict
from aegis.models import (
    ActionKind,
    BehaviorEvent,
    BehaviorKind,
    Detection,
    DetectionLayer,
    FileVerdict,
    Severity,
)
from aegis.realtime.attribution import boot_id, describe_process
from conftest import process_state
from test_core_signatures import spoil_an_index_page

pytestmark = pytest.mark.filterwarnings("ignore::ResourceWarning")


# --------------------------------------------------------------------------
# Fixtures
# --------------------------------------------------------------------------
@pytest.fixture()
def ctrl(config, bus):
    controller = AegisController(config, bus)
    try:
        yield controller
    finally:
        controller.shutdown()


@pytest.fixture()
def degraded(config, bus, monkeypatch):
    """A controller whose every engine subsystem failed to import."""
    monkeypatch.setattr(controller_mod, "_import_module", lambda relative: None)
    controller = AegisController(config, bus)
    try:
        yield controller
    finally:
        controller.shutdown()


@pytest.fixture()
def samples(tmp_path, eicar_bytes) -> Path:
    target = tmp_path / "probki"
    target.mkdir()
    (target / "czysty.txt").write_bytes(b"zwyczajna notatka tekstowa\n")
    (target / "eicar.com").write_bytes(eicar_bytes)
    return target


def _needs_scanner(controller: AegisController) -> None:
    if controller.scanner is None:
        pytest.skip("aegis.core.scanner jest niedostępny w tym drzewie")


def _needs_quarantine(controller: AegisController) -> None:
    if controller.quarantine is None:
        pytest.skip("aegis.core.quarantine jest niedostępna w tym drzewie")


def _verdict(path: str) -> FileVerdict:
    verdict = FileVerdict(
        path=path,
        size=68,
        sha256="f" * 64,
        detections=[
            Detection(
                layer=DetectionLayer.SIGNATURE,
                rule="sha256_match",
                threat_name="Sim.Eicar.Test",
                score=100.0,
                detail="dopasowanie skrótu",
            ),
            Detection(
                layer=DetectionLayer.HEURISTIC,
                rule="double_extension",
                threat_name="Heur.PodwojneRozszerzenie",
                score=12.0,
                confidence=0.5,
            ),
        ],
    )
    from aegis.engine.verdict import apply_to_file_verdict

    return apply_to_file_verdict(verdict)


# --------------------------------------------------------------------------
# Construction and dashboard
# --------------------------------------------------------------------------
def test_controller_exposes_contract_attributes(ctrl):
    for name in (
        "config", "bus", "db", "scanner", "quarantine", "behavior",
        "responder", "monitor", "updater",
    ):
        assert hasattr(ctrl, name), name


def test_controller_never_writes_outside_data_dir(ctrl, config):
    assert config.data_dir.is_dir()
    assert config.quarantine_dir.is_dir()
    assert str(config.data_dir).startswith(str(config.data_dir.parent))


def test_dashboard_has_the_documented_shape(ctrl):
    data = ctrl.dashboard()
    for key in (
        "status", "status_label", "status_reasons", "db_version", "db_indicators",
        "db_last_update", "counts", "last_scan", "scan", "realtime", "behavior",
        "degraded", "missing", "subsystems", "version",
    ):
        assert key in data, key
    assert data["status"] in ("protected", "warning", "threat")
    assert data["status_label"] in ("Chroniony", "Uwaga", "Zagrożenie")
    assert data["last_scan"] is None
    assert set(data["counts"]) >= {"scanned", "threats", "quarantined"}
    # the dict must survive a JSON round trip: the GUI and the CLI share it
    assert json.loads(json.dumps(data, default=str))


def test_dashboard_warns_when_realtime_is_off(ctrl):
    data = ctrl.dashboard()
    assert data["status"] == "warning"
    assert any("czasie rzeczywistym" in reason for reason in data["status_reasons"])


def test_dashboard_turns_red_on_an_unhandled_threat(ctrl, samples):
    ctrl.bus.publish(
        EventType.THREAT_FOUND, "zagrożenie", verdict=_verdict(str(samples / "eicar.com"))
    )
    data = ctrl.dashboard()
    assert data["status"] == "threat"
    assert data["status_label"] == "Zagrożenie"
    assert data["counts"]["outstanding"] == 1


def test_a_threat_that_was_only_reported_is_still_there(ctrl, config, samples):
    """With "tylko zgłoś" the window was green again at once, the virus still in place."""
    _needs_scanner(ctrl)
    config.realtime_action = ActionKind.REPORT
    verdict = ctrl.scanner.scan_file(str(samples / "eicar.com"))
    ctrl.responder.handle_file_threat(verdict)
    assert ctrl.dashboard()["counts"]["outstanding"] == 1
    assert ctrl.dashboard()["status"] == "threat"
    # Not so what is merely built in a suspicious way: that is no reason for an alarm.
    ctrl.quarantine_path(str(samples / "eicar.com"))
    hinted = _verdict("/dom/instalator.exe")
    del hinted.detections[0]
    hinted.severity = Severity.MEDIUM
    ctrl.bus.publish(EventType.THREAT_FOUND, "", verdict=hinted.to_dict(), job=False)
    assert ctrl.dashboard()["counts"]["outstanding"] == 0


@pytest.mark.parametrize("found_by", ["ochrona", "wcześniejsze skanowanie"])
def test_an_unhandled_threat_can_be_found_and_dealt_with(ctrl, config, samples, found_by):
    """"Nieobsłużone zagrożenia: 1. Przenieś je do kwarantanny lub usuń" - but which?  The
    results were empty: protection does not write there, and the next scan clears them."""
    _needs_scanner(ctrl)
    _needs_quarantine(ctrl)
    virus = str(samples / "eicar.com")
    if found_by == "ochrona":
        config.realtime_action = ActionKind.REPORT
        verdict = ctrl.scanner.scan_file(virus)
        ctrl.responder.handle_file_threat(verdict)
    else:
        for path in (virus, str(samples / "czysty.txt")):
            assert ctrl.start_scan([path]) and ctrl.wait_for_scan(30)
    assert "Nieobsłużone zagrożenia (1): eicar.com." in news(ctrl)
    [row] = ctrl.dashboard()["unhandled"]
    assert row["path"] == virus and "EICAR" in row["threat"].upper()
    assert "sygnatura" in ctrl.explain_path(virus).lower(), "wiadomo też dlaczego"
    assert ctrl.quarantine_path(virus).ok
    [entry] = ctrl.quarantine_items()
    assert entry.threat_name and ctrl.whereabouts(virus) == "w kwarantannie"
    assert ctrl.dashboard()["unhandled"] == [] and "Nieobsłużone" not in news(ctrl)


def test_a_file_is_explained_by_what_has_been_found_last(ctrl, samples):
    """It had been repaired and was in the list as clean, but the details still said that it
    was dangerous.  Nor could a file be deleted if another one had had its name before."""
    _needs_scanner(ctrl)
    path = samples / "eicar.com"
    genuine = path.read_bytes()
    assert ctrl.start_scan([str(path)]) and ctrl.wait_for_scan(30)
    path.write_text("nic")
    assert ctrl.start_scan([str(path)]) and ctrl.wait_for_scan(30)
    assert "Nic podejrzanego nie znaleziono" in ctrl.explain_path(str(path))

    for content in genuine, b"MZ" + bytes(range(256)) + genuine:       # as protection does it
        path.write_bytes(content)
        verdict = ctrl.scanner.scan_file(str(path))
        assert verdict.is_threat and verdict.sha256 in ctrl.explain_path(str(path))
    assert ctrl.delete_path(str(path)).ok and not path.exists()


def test_only_the_first_unhandled_threats_are_named(ctrl, tmp_path):
    for number in range(controller_mod.MAX_UNHANDLED + 20):
        path = tmp_path / f"{number:03}.exe"
        path.touch()
        ctrl.bus.publish(EventType.THREAT_FOUND, "", verdict=_verdict(str(path)))
    total = controller_mod.MAX_UNHANDLED + 20
    said = f"Nieobsłużone zagrożenia ({total}): 000.exe, 001.exe, 002.exe i jeszcze {total - 3}."
    assert said in news(ctrl)
    assert len(ctrl.dashboard()["unhandled"]) == controller_mod.MAX_UNHANDLED
    # The user takes them away with a file manager, beginning at the end.
    for number in range(100, total):
        (tmp_path / f"{number:03}.exe").unlink()
    for _ in range(5):
        left = ctrl.dashboard()["counts"]["outstanding"]
    assert left == 100


def test_what_has_been_excluded_is_no_threat_any_more(ctrl, samples):
    """In the settings, say, or by another Aegis."""
    ctrl.bus.publish(EventType.THREAT_FOUND, "", verdict=_verdict(str(samples / "eicar.com")))
    assert ctrl.dashboard()["status"] == "threat"
    assert ctrl.apply_settings({"excluded_paths": str(samples)}) == (True, [])
    assert ctrl.dashboard()["status"] != "threat"


def test_what_protection_is_dealing_with_is_not_left_to_the_user(ctrl, samples, monkeypatch):
    """The whole window would change for a moment, again and again during an attack."""
    virus = str(samples / "eicar.com")

    def find() -> None:
        ctrl.bus.publish(EventType.THREAT_FOUND, "", verdict=_verdict(virus), job=False)

    find()
    assert ctrl.dashboard()["unhandled"] == []
    ctrl.bus.publish(EventType.ACTION_TAKEN, "", kind="quarantine", target=virus, ok=False)
    assert [row["path"] for row in ctrl.dashboard()["unhandled"]] == [virus], "nie udało się"
    ctrl.bus.publish(EventType.ACTION_TAKEN, "", kind="quarantine", target=virus, ok=True)
    assert ctrl.dashboard()["unhandled"] == []
    # Nobody has said what came of it.
    monkeypatch.setattr(controller_mod, "_IN_HAND_SEC", 0.0)
    find()
    assert [row["path"] for row in ctrl.dashboard()["unhandled"]] == [virus]


@pytest.mark.parametrize(
    "outcome, waits",
    [({}, False), ({"severity": "low", "threat_name": "Heur"}, False),
     ({"incomplete": "przerwano sprawdzanie"}, True)],
    ids=["czysty", "podejrzany", "nie-sprawdzony-do-końca"],
)
def test_a_threat_is_over_when_the_file_has_been_checked_again(ctrl, samples, outcome, waits):
    virus = str(samples / "eicar.com")
    ctrl.bus.publish(EventType.THREAT_FOUND, "", verdict=_verdict(virus))
    assert len(ctrl.dashboard()["unhandled"]) == 1
    ctrl.bus.publish(
        EventType.SCAN_FILE_DONE, "", path=virus, **{"severity": "clean", **outcome}, job=False
    )
    assert bool(ctrl.dashboard()["unhandled"]) is waits


def test_what_is_dealt_with_during_a_scan_stays_so(ctrl, samples):
    """At the end of the scan all its findings are gone through once more."""
    from aegis.core.scanner import ScanResult
    from aegis.models import ScanStats

    taken, ignored = str(samples / "eicar.com"), str(samples / "czysty.txt")
    verdicts = [_verdict(taken), _verdict(ignored)]
    for verdict in verdicts:
        ctrl.bus.publish(EventType.THREAT_FOUND, "zagrożenie", verdict=verdict)
    ctrl.quarantine_path(taken)
    ctrl.ignore_path(ignored)
    ctrl._finish_scan(ScanResult(verdicts, ScanStats(files_scanned=2)), _FallbackToken())
    assert {row["path"]: row["result"] for row in ctrl.scan_rows()} == {
        taken: "w kwarantannie", ignored: "ignorowany"
    }
    assert ctrl.dashboard()["counts"]["outstanding"] == 0


def test_a_change_to_one_row_does_not_draw_all_the_others_again(ctrl):
    for number in range(20):
        ctrl.bus.publish(EventType.THREAT_FOUND, "", verdict=_verdict(f"/dom/{number}"))
    assert len(ctrl.take_new_rows()) == 20
    ctrl.bus.publish(EventType.ACTION_TAKEN, "", kind="quarantine", target="/dom/3", ok=True)
    ctrl.bus.publish(EventType.THREAT_FOUND, "", verdict=_verdict("/dom/nowy"))
    assert [row["path"] for row in ctrl.take_new_rows()] == ["/dom/3", "/dom/nowy"]
    ctrl.bus.publish(EventType.THREAT_FOUND, "", verdict=_verdict("/dom/7"))
    assert ctrl.take_new_rows() == [], "nic się nie zmieniło"


def test_polish_status_labels_have_diacritics(ctrl):
    assert controller_mod.STATUS_LABELS_PL["threat"] == "Zagrożenie"
    assert controller_mod.SEVERITY_LABELS_PL[Severity.MEDIUM] == "średni"


# --------------------------------------------------------------------------
# Degraded mode - the UI must survive missing subsystems
# --------------------------------------------------------------------------
def test_degraded_controller_still_constructs(degraded):
    assert degraded.degraded is True
    assert set(degraded.missing_subsystems()) == {
        "db", "scanner", "quarantine", "behavior", "responder", "monitor",
        "procmon", "updater",
    }
    data = degraded.dashboard()
    assert data["status"] == "warning"
    assert any("Tryb ograniczony" in reason for reason in data["status_reasons"])


def test_degraded_operations_fail_softly_in_polish(degraded, tmp_path):
    assert degraded.start_scan([str(tmp_path)]) is False
    assert degraded.update_database() is False
    assert degraded.set_realtime(True) is False
    assert degraded.quarantine_items() == []
    assert degraded.feeds() == []
    assert degraded.behavior_rules() == []
    assert degraded.purge_quarantine() == 0
    assert degraded.rescan_quarantine_entry("x") is None

    restore = degraded.restore("brak")
    assert restore.ok is False and "brak modułu" in restore.detail
    delete = degraded.delete("brak")
    assert delete.ok is False
    quarantine = degraded.quarantine_path(str(tmp_path / "x"))
    assert quarantine.ok is False

    warnings = [e for e in degraded.bus.history(limit=None) if e.level == "warning"]
    assert warnings, "każda nieudana operacja musi zostawić ostrzeżenie na szynie"
    assert all(isinstance(e.message, str) and e.message for e in warnings)


def test_degraded_controller_shuts_down_cleanly(degraded):
    degraded.shutdown()
    degraded.shutdown()
    assert degraded.start_scan(["/tmp"]) is False


# --------------------------------------------------------------------------
# Scanning
# --------------------------------------------------------------------------
def test_start_scan_rejects_an_empty_path_list(ctrl):
    assert ctrl.start_scan([]) is False
    assert ctrl.start_scan(["  "]) is False
    assert any("Nie wskazano" in e.message for e in ctrl.bus.history(limit=None))


def test_scan_finds_eicar_and_fills_the_table(ctrl, samples):
    _needs_scanner(ctrl)
    assert ctrl.start_scan([str(samples)]) is True
    assert ctrl.wait_for_scan(60) is True
    assert ctrl.scan_running is False

    result = ctrl.last_scan()
    assert result is not None
    threats = [v for v in result.verdicts if v.is_threat]
    assert len(threats) == 1
    assert threats[0].path.endswith("eicar.com")
    assert threats[0].severity is Severity.CRITICAL

    rows = {row["path"]: row for row in ctrl.scan_rows()}
    assert len(rows) == 2
    threat_row = rows[threats[0].path]
    assert threat_row["result"] == "zagrożenie"
    assert threat_row["severity_label"] == "krytyczny"
    assert "sygnatura" in threat_row["layers"]

    progress = ctrl.scan_progress()
    assert progress["running"] is False
    assert progress["done"] >= 2
    assert progress["threats"] == 1
    assert progress["finished_at"] is not None


def test_only_one_scan_runs_at_a_time(ctrl, tmp_path):
    _needs_scanner(ctrl)
    big = tmp_path / "duzo"
    big.mkdir()
    for index in range(400):
        (big / f"plik{index}.bin").write_bytes(bytes(2048))
    assert ctrl.start_scan([str(big)]) is True
    second = ctrl.start_scan([str(big)])
    ctrl.cancel_scan()
    assert ctrl.wait_for_scan(60) is True
    if second:  # the first scan may have finished before the second call
        pytest.skip("pierwsze skanowanie zakończyło się zbyt szybko")
    assert any("już trwa" in e.message for e in ctrl.bus.history(limit=None))


def test_cancel_scan_is_safe_when_idle(ctrl):
    ctrl.cancel_scan()
    ctrl.cancel_scan()
    assert ctrl.scan_running is False


def test_cancel_stops_a_running_scan(ctrl, tmp_path):
    _needs_scanner(ctrl)
    big = tmp_path / "duzo"
    big.mkdir()
    for index in range(600):
        (big / f"plik{index}.bin").write_bytes(bytes(4096))
    assert ctrl.start_scan([str(big)]) is True
    ctrl.cancel_scan()
    assert ctrl.wait_for_scan(60) is True
    assert ctrl.scan_running is False


def test_take_new_rows_only_returns_fresh_rows(ctrl, samples):
    verdict = _verdict(str(samples / "eicar.com"))
    ctrl.bus.publish(EventType.SCAN_FILE_DONE, "plik", verdict=verdict)
    first = ctrl.take_new_rows()
    assert len(first) == 1
    assert ctrl.take_new_rows() == []
    ctrl.bus.publish(EventType.SCAN_FILE_DONE, "plik", path=str(samples / "czysty.txt"))
    assert len(ctrl.take_new_rows()) == 1


def test_rows_survive_payloads_without_a_verdict(ctrl, samples):
    ctrl.bus.publish(EventType.SCAN_FILE_DONE, "plik", path=str(samples / "czysty.txt"))
    ctrl.bus.publish(EventType.SCAN_FILE_DONE, "nic ciekawego")
    ctrl.bus.publish(
        EventType.THREAT_FOUND,
        "zagrożenie",
        verdict=_verdict(str(samples / "eicar.com")).to_dict(),
    )
    rows = {row["path"]: row for row in ctrl.scan_rows()}
    assert len(rows) == 2
    threat = rows[str(samples / "eicar.com")]
    assert threat["threat"] == "Sim.Eicar.Test"
    assert threat["severity"] == "critical"


def test_explain_path_shows_every_layer(ctrl, samples):
    path = str(samples / "eicar.com")
    ctrl.bus.publish(EventType.THREAT_FOUND, "zagrożenie", verdict=_verdict(path))
    text = ctrl.explain_path(path)
    assert "Analiza hybrydowa" in text
    assert "[sygnatura]" in text and "[heurystyka]" in text
    assert "WYNIK" in text
    assert ctrl.explain_path("/nie/ma/takiego") .startswith("Brak szczegółów")


def test_a_clean_file_is_shown_without_the_name_of_a_threat(ctrl, tmp_path):
    """git and bash mention crontab.  The table called that a threat, and the details said
    in the same breath that there was nothing to be found in them."""
    _needs_scanner(ctrl)
    mentions, plain = tmp_path / "narzedzie.sh", tmp_path / "zwykly.sh"
    mentions.write_text("#!/bin/sh\ncrontab -l > kopia\n", encoding="utf-8")
    plain.write_text("#!/bin/sh\necho kopia\n", encoding="utf-8")
    ctrl.start_scan([str(tmp_path)])
    assert ctrl.wait_for_scan(60)
    rows = {row["name"]: row for row in ctrl.scan_rows()}
    hinted, clean = rows["narzedzie.sh"], rows["zwykly.sh"]
    assert hinted["score"] > 0 and not hinted["is_threat"]
    assert (hinted["threat"], hinted["layers"], hinted["result"]) == ("-", "-", "czysty")
    text = ctrl.explain_path(str(mentions))
    assert "Nic podejrzanego" not in text
    assert "za mało, żeby uznać go za podejrzany" in text and "crontab -" in text
    assert clean["score"] == 0 and "Nic podejrzanego" in ctrl.explain_path(str(plain))


def test_quick_and_full_scan_paths(ctrl, config):
    quick = ctrl.quick_scan_paths()
    assert quick == [p for p in config.realtime_paths if Path(p).is_dir()]
    assert ctrl.full_scan_paths(), "pełne skanowanie musi mieć choć jeden korzeń"


def test_estimate_total_is_bounded_by_its_budget(ctrl, tmp_path):
    deep = tmp_path / "glebokie"
    deep.mkdir()
    for index in range(50):
        (deep / f"p{index}").write_bytes(b"x")
    total, truncated = ctrl._estimate_total([str(deep)], True, _FallbackToken())
    assert total == 50
    assert truncated is False
    total, truncated = ctrl._estimate_total([str(deep)], True, _FallbackToken(), cap=10)
    assert truncated is True


@pytest.mark.parametrize("many", [True, False], ids=["nie-do-policzenia", "policzone"])
def test_a_scan_only_names_a_total_that_it_knows(ctrl, tmp_path, monkeypatch, many):
    """A big scan was at "41770/40000" and had a full bar for most of the time."""
    _needs_scanner(ctrl)
    folder = tmp_path / "duzo"
    folder.mkdir()
    for index in range(30):
        (folder / f"{index}.txt").write_text("nic")
    count, scan = ctrl._estimate_total, ctrl.scanner.scan_paths
    on_the_way = []
    monkeypatch.setattr(
        ctrl, "_estimate_total", lambda *args: count(*args, cap=10 if many else 40_000)
    )
    monkeypatch.setattr(
        ctrl.scanner, "scan_paths",
        lambda *args, **more: (on_the_way.append(ctrl.scan_progress()), scan(*args, **more))[1],
    )
    assert ctrl.start_scan([str(folder)]) and ctrl.wait_for_scan(20)
    assert on_the_way[0]["total"] == (None if many else 30)
    progress = ctrl.scan_progress()
    assert (progress["done"], progress["percent"]) == (30, 100.0)


def test_files_that_have_come_since_they_were_counted(ctrl, bus):
    ctrl._progress.update(running=True, total=2)                     # noqa: SLF001
    for number in range(3):
        assert ctrl.scan_progress()["total"] == 2
        bus.publish(EventType.SCAN_FILE_DONE, path=f"/dom/{number}", job=True)
    assert ctrl.scan_progress()["total"] is None, "3/2"


def test_a_scan_that_was_broken_off_has_no_full_bar(ctrl, tmp_path, monkeypatch):
    _needs_scanner(ctrl)
    for index in range(4):
        (tmp_path / f"{index}.txt").write_text("nic")
    monkeypatch.setattr(ctrl, "_estimate_total", lambda paths, recursive, token: (
        token.cancel(), (None, True))[1])
    assert ctrl.start_scan([str(tmp_path)]) and ctrl.wait_for_scan(20)
    assert ctrl.scan_progress()["cancelled"] and ctrl.scan_progress()["percent"] == 0.0


@pytest.mark.parametrize(
    "files, said", [(1, "przeskanowano 1 plik,"), (3, "przeskanowano 3 pliki,"),
                    (5, "przeskanowano 5 plików,")],
)
def test_the_log_counts_files_in_proper_polish(ctrl, tmp_path, files, said):
    _needs_scanner(ctrl)
    folder = tmp_path / "pliki"
    folder.mkdir()
    for index in range(files):
        (folder / f"{index}.txt").write_text("nic")
    assert ctrl.start_scan([str(folder)]) and ctrl.wait_for_scan(20)
    assert said in ctrl.log_history()[-1].message


# --------------------------------------------------------------------------
# Actions / quarantine
# --------------------------------------------------------------------------
def test_quarantine_round_trip(ctrl, samples):
    _needs_quarantine(ctrl)
    _needs_scanner(ctrl)
    target = samples / "eicar.com"
    ctrl.start_scan([str(samples)])
    ctrl.wait_for_scan(60)

    action = ctrl.quarantine_path(str(target))
    assert action.ok is True
    assert action.kind is ActionKind.QUARANTINE
    assert not target.exists()

    items = ctrl.quarantine_items()
    assert len(items) == 1
    entry = items[0]
    rows = ctrl.quarantine_rows()
    assert rows[0]["entry_id"] == entry.entry_id
    assert rows[0]["severity_label"] in ("krytyczny", "wysoki")
    assert "Zagrożenie" in ctrl.explain_quarantine_entry(entry.entry_id)

    verdict = ctrl.rescan_quarantine_entry(entry.entry_id)
    assert verdict is None or verdict.is_threat

    restored = ctrl.restore(entry.entry_id)
    assert restored.ok is True
    assert target.exists()
    assert ctrl.quarantine_items() == []

    ctrl.quarantine_path(str(target))
    entry_id = ctrl.quarantine_items()[0].entry_id
    assert ctrl.delete(entry_id).ok is True
    assert ctrl.quarantine_items() == []


def test_another_look_into_quarantine_finds_nothing_new(ctrl, samples):
    """The sample is known by the path it had.  There may be another file there by now, and
    the window turned red because of it."""
    _needs_quarantine(ctrl)
    _needs_scanner(ctrl)
    virus = samples / "eicar.com"
    assert ctrl.quarantine_path(str(virus)).ok
    virus.write_text("nowy plik o tej samej nazwie")
    before = ctrl.dashboard()["counts"]
    [entry] = ctrl.quarantine_items()
    assert ctrl.rescan_quarantine_entry(entry.entry_id).is_threat
    after = ctrl.dashboard()
    assert after["counts"] == before and after["unhandled"] == []
    assert "Ponowna analiza" in ctrl.log_history()[-1].message
    assert not any("Zagrożenie (" in event.message for event in ctrl.log_history())


def test_purge_quarantine_empties_the_vault(ctrl, samples):
    _needs_quarantine(ctrl)
    ctrl.quarantine_path(str(samples / "eicar.com"))
    ctrl.quarantine_path(str(samples / "czysty.txt"))
    assert len(ctrl.quarantine_items()) == 2
    assert ctrl.purge_quarantine() == 2
    assert ctrl.quarantine_items() == []


def test_delete_and_ignore_paths(ctrl, samples):
    target = samples / "czysty.txt"
    assert ctrl.ignore_path(str(target)).ok is True
    assert str(target) in ctrl.config.excluded_paths
    assert ctrl.ignore_path(str(target)).ok is True  # idempotent
    assert ctrl.config.excluded_paths.count(str(target)) == 1

    assert ctrl.delete_path(str(target)).ok is True
    assert not target.exists()
    failed = ctrl.delete_path(str(target))
    assert failed.ok is False
    assert "Nie można usunąć" in failed.detail


@pytest.mark.parametrize("responder", ["brak", "zepsuty"])
def test_hints_alone_move_no_file_even_without_the_responder(ctrl, samples, monkeypatch, responder):
    """That promise is part of its job, but the vault works without it."""
    _needs_quarantine(ctrl)
    if responder == "brak":
        ctrl.responder = None
    else:
        monkeypatch.setattr(
            ctrl.responder, "handle_file_threat", lambda *a, **k: (_ for _ in ()).throw(OSError("x"))
        )
    known, hinted = _verdict(str(samples / "eicar.com")), _verdict(str(samples / "czysty.txt"))
    del hinted.detections[0]                 # leaves the heuristic
    done = ctrl.handle_threats([known, hinted])
    assert [(result.kind, result.ok) for result in done] == [
        (ActionKind.QUARANTINE, True), (ActionKind.REPORT, True)
    ]
    assert "pozostaje na miejscu" in done[1].detail
    assert [path.name for path in samples.iterdir()] == ["czysty.txt"]


@pytest.mark.skipif(sys.platform in ("win32", "darwin"), reason="nazwy są tam zawsze w Unicode")
def test_a_file_whose_name_is_not_utf8_can_be_ignored(ctrl, config, samples, capfd):
    target = os.fsdecode(os.fsencode(samples) + "/zdjęcie.jpg".encode("iso-8859-2"))
    Path(target).write_bytes(b"wakacje")
    assert ctrl.ignore_path(target).ok
    assert Config.load(config.config_path).excluded_paths == [target]
    # The log on disk cannot hold such a name as it is, but it has to be told apart.
    exported = config.data_dir.parent / "dziennik.log"
    assert ctrl.export_log(str(exported))
    for log in (config.log_path, exported):
        assert r"zdj\udceacie.jpg" in log.read_text(encoding="utf-8")
    assert "Traceback" not in capfd.readouterr().err


def test_actions_publish_action_taken(ctrl, samples):
    ctrl.ignore_path(str(samples / "czysty.txt"))
    kinds = [
        e.payload.get("kind")
        for e in ctrl.bus.history(limit=None)
        if e.type is EventType.ACTION_TAKEN
    ]
    assert ActionKind.NONE.value in kinds


# --------------------------------------------------------------------------
# Realtime
# --------------------------------------------------------------------------
def test_set_realtime_is_idempotent(ctrl):
    if ctrl.monitor is None:
        pytest.skip("aegis.realtime.watcher jest niedostępny")
    assert ctrl.set_realtime(True) is True
    assert ctrl.set_realtime(True) is True
    assert ctrl.realtime_running is True
    assert ctrl.set_realtime(False) is True
    assert ctrl.set_realtime(False) is True
    assert ctrl.realtime_running is False


def test_switching_protection_off_for_good(ctrl, config):
    """Stopping when the program closes is not the same as the user's decision."""
    ctrl.set_realtime(True)
    ctrl.set_realtime(False)
    assert config.realtime_enabled is True
    ctrl.set_realtime(False, remember=True)
    assert Config.load(config.config_path).realtime_enabled is False


@pytest.mark.parametrize("folders", [[], ["dane"]], ids=["zadnego", "wlasne-dane"])
def test_protection_that_cannot_run_does_not_pretend_to(ctrl, config, folders):
    """It returned True, and the process monitor announced that it had been started."""
    config.realtime_paths = [str(config.data_dir) for _ in folders]
    assert ctrl.set_realtime(True, remember=True) is False
    assert ctrl.realtime_running is False and ctrl.procmon_status()["running"] is False
    assert list(config.data_dir.glob("realtime*.json")) == []
    said = [event for event in ctrl.bus.history(limit=None) if "uruchomiony" in event.message
            or event.type is EventType.REALTIME_STARTED]
    assert said == []
    assert ctrl.dashboard()["status"] == "warning"


def test_a_folder_that_is_not_guarded_completely_is_mentioned(ctrl, config, monkeypatch):
    """Without watchdog there is a limit.  It was reached in silence, and the window said that
    all modules were working properly."""
    monkeypatch.setattr(ctrl.monitor, "_start_watching", lambda: False)
    monkeypatch.setattr("aegis.realtime.watcher.MOST_FILES", 5)
    folder = Path(config.realtime_paths[0])
    for number in range(20):
        (folder / f"{number}").mkdir()
        (folder / f"{number}" / "umowa.txt").write_text("treść")
    ctrl.set_realtime(True)
    assert ctrl.monitor.status()["backend"] == "polling"
    board = ctrl.dashboard()
    assert board["status"] == "warning"
    assert [line for line in board["status_reasons"] if str(folder) in line]


def test_replacing_the_only_folder_leaves_protection_on(ctrl, config, tmp_path, eicar_bytes):
    """Removing it ends protection, for want of anything to guard.  Nobody asked for that,
    so with the next folder it has to be back."""
    config.realtime_debounce_ms = 50
    other = tmp_path / "inny"
    other.mkdir()
    ctrl.set_realtime(True, remember=True)
    ctrl.remove_realtime_path(config.realtime_paths[0])
    assert ctrl.realtime_running is False
    ctrl.add_realtime_path(str(other))
    assert ctrl.realtime_running is True
    (other / "zly.com").write_bytes(eicar_bytes)
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline and (other / "zly.com").exists():
        time.sleep(0.05)
    assert not (other / "zly.com").exists()


def test_a_new_folder_does_not_switch_on_what_the_user_has_switched_off(ctrl, tmp_path):
    ctrl.set_realtime(True, remember=True)
    ctrl.set_realtime(False, remember=True)
    (tmp_path / "inny").mkdir()
    assert ctrl.add_realtime_path(str(tmp_path / "inny"))
    assert ctrl.realtime_running is False


def test_realtime_status_is_renderable_either_way(ctrl):
    status = ctrl.realtime_status()
    for key in ("available", "running", "enabled", "backend", "paths", "action_label"):
        assert key in status


def test_realtime_paths_can_be_added_and_removed(ctrl, tmp_path):
    extra = tmp_path / "dodatkowy"
    extra.mkdir()
    assert ctrl.add_realtime_path(str(extra)) is True
    assert str(extra) in ctrl.config.realtime_paths
    assert ctrl.add_realtime_path(str(extra)) is False
    assert ctrl.add_realtime_path(str(tmp_path / "nie-ma")) is False
    assert ctrl.remove_realtime_path(str(extra)) is True
    assert str(extra) not in ctrl.config.realtime_paths
    assert ctrl.remove_realtime_path(str(extra)) is False


def test_behavior_alerts_are_buffered_and_bounded(ctrl):
    for index in range(ctrl.MAX_ALERTS + 120):
        ctrl.bus.publish(
            EventType.BEHAVIOR_ALERT,
            f"Podejrzane zachowanie {index}",
            pid=index,
            process="test",
            rule="mass_encrypt",
        )
    alerts = ctrl.recent_alerts(10_000)
    assert len(alerts) == ctrl.MAX_ALERTS
    assert alerts[-1]["pid"] == ctrl.MAX_ALERTS + 119
    assert ctrl.dashboard()["counts"]["behavior_alerts"] == ctrl.MAX_ALERTS + 120


def test_behavior_rules_are_dictionaries(ctrl):
    rules = ctrl.behavior_rules()
    if not rules:
        pytest.skip("aegis.realtime.behavior jest niedostępny")
    assert all(isinstance(rule, dict) for rule in rules)
    assert all("id" in rule for rule in rules)


# --------------------------------------------------------------------------
# Database / feeds
# --------------------------------------------------------------------------
def test_db_stats_always_has_the_render_keys(ctrl):
    stats = ctrl.db_stats()
    for key in ("total", "by_kind", "by_source", "version"):
        assert key in stats
    assert ctrl.db_stats() is not None  # cached branch


def test_feed_rows_are_render_ready(ctrl):
    feeds = ctrl.feeds()
    if not feeds:
        pytest.skip("aegis.intel.feeds jest niedostępny")
    for feed in feeds:
        for key in ("id", "name", "enabled", "status", "indicators", "last_update_text"):
            assert key in feed


def test_feed_enable_flag_follows_config(ctrl):
    ctrl.set_feed_enabled("nowy_feed", True)
    assert "nowy_feed" in ctrl.config.feeds_enabled
    ctrl.set_feed_enabled("nowy_feed", False)
    assert "nowy_feed" not in ctrl.config.feeds_enabled


FEODO = json.dumps(
    [
        {"ip_address": f"45.10.0.{n}", "port": 443, "malware": "QakBot", "status": "online"}
        for n in (1, 2)
    ]
).encode()


@pytest.fixture()
def published(monkeypatch) -> dict[str, bytes]:
    """What the sources have to offer, without a network: ``{feed id: list}``."""
    from aegis.intel import baseline, feeds

    pages = {
        "github_curated": baseline.baseline_path().read_bytes(),
        "feodo_ipblocklist": FEODO,
        "feodo_aggressive": b"45.10.0.1\n45.99.0.1\n45.99.0.2\n",
    }

    def fetch(url, **kwargs):
        feed_id = next(i for i in pages if feeds.AVAILABLE_FEEDS[i].url.split("{key}")[0] in url)
        return pages[feed_id], {"status": "200"}

    monkeypatch.setattr(feeds, "fetch", fetch)
    return pages


def updated(controller: AegisController, **kwargs) -> dict[str, dict]:
    """Run an update to its end; the table of sources afterwards, by id."""
    assert controller.update_database(**kwargs) and controller.wait_for_update(30)
    return {row["id"]: row for row in controller.feeds()}


def test_sources_show_what_they_have_in_the_database(ctrl, published):
    """An empty answer withdraws nothing, but the table said 0 all the same."""
    ctrl.set_feed_enabled("feodo_aggressive", True)
    rows = updated(ctrl)
    shipped = rows["builtin"]["indicators"]
    assert (rows["github_curated"]["indicators"], rows["feodo_ipblocklist"]["indicators"]) == (shipped, 2)
    assert rows["feodo_aggressive"]["indicators"] == 3
    # Listed twice, counted once.
    assert ctrl.dashboard()["db_indicators"] == ctrl.db_stats()["total"] == shipped + 4

    published["feodo_ipblocklist"] = b"[]"
    assert updated(ctrl)["feodo_ipblocklist"]["indicators"] == 2
    assert ctrl.db.lookup_network(ip="45.10.0.2")


def switch(controller: AegisController, feed_id: str, on: bool) -> dict:
    """Switch a source, and wait until everything that entails is done."""
    controller.set_feed_enabled(feed_id, on)
    for task in list(controller._tasks):                               # noqa: SLF001
        task.join(10)
    controller._db_stats_cache = None                                  # noqa: SLF001
    return next(row for row in controller.feeds() if row["id"] == feed_id)


def told(controller: AegisController) -> str:
    return "\n".join(event.message for event in controller.log_history())


def test_a_list_switched_off_no_longer_raises_alarms(ctrl, config, published):
    """Whoever got false alarms from the aggressive list, as its description warns, and
    switched it off kept getting them, from addresses nobody updated any more."""
    ctrl.set_feed_enabled("feodo_aggressive", True)
    updated(ctrl)
    assert ctrl.db.lookup_network(ip="45.99.0.1")

    row = switch(ctrl, "feodo_aggressive", False)
    assert ctrl.db.lookup_network(ip="45.99.0.1") is None
    assert ctrl.db.lookup_network(ip="45.10.0.1").source == "feodo_ipblocklist"
    assert (row["status"], row["indicators"], row["last_update"]) == ("wyłączone", 0, None)
    assert "nie podaje nikt inny: 2" in told(ctrl)
    assert "feodo_aggressive" not in Config.load(config.config_path).feeds_enabled
    updated(ctrl)
    assert ctrl.db.lookup_network(ip="45.99.0.1") is None

    assert switch(ctrl, "feodo_aggressive", True)["status"] == "jeszcze nie pobrane"
    assert updated(ctrl)["feodo_aggressive"]["indicators"] == 3


def test_collected_hashes_outlive_their_source(ctrl, config, published):
    """MalwareBazaar lists 48 hours.  A click on the wrong row must not cost the hashes of
    a whole year, so they stay until somebody says that they are to go."""
    published["malwarebazaar_recent"] = f'"2026-12-24","{"ab" * 32}","","","r","x","exe"\n'.encode()
    config.abuse_ch_key = "k"
    ctrl.set_feed_enabled("malwarebazaar_recent", True)
    updated(ctrl)

    row = switch(ctrl, "malwarebazaar_recent", False)
    assert ctrl.db.lookup_hash(sha256="ab" * 32)
    assert row["indicators"] == 1 and "wskaźniki zostały" in row["status"]
    assert "db remove malwarebazaar_recent" in told(ctrl)
    updated(ctrl)
    assert ctrl.db.lookup_hash(sha256="ab" * 32)

    assert ctrl.remove_source("malwarebazaar_recent") == 1
    assert ctrl.db.lookup_hash(sha256="ab" * 32) is None
    assert ctrl.remove_source("malwarebazaar_recent") is None, "nie ma już czego usuwać"
    assert "malwarebazaar_recent" in told(ctrl).splitlines()[-1]


@pytest.mark.parametrize("feed_id", ["feodo_aggressive", "malwarebazaar_recent"])
def test_a_source_switched_off_while_it_downloads_stays_off(ctrl, config, monkeypatch, feed_id):
    from aegis.intel import feeds

    pages = {"feodo_aggressive": b"45.99.0.1\n", "malwarebazaar_recent": f'"x","{"ab" * 32}"\n'.encode()}
    downloading, go_on = threading.Event(), threading.Event()

    def slow(url, **kwargs):
        downloading.set()
        assert go_on.wait(10)
        return pages[feed_id], {"status": "200"}

    monkeypatch.setattr(feeds, "fetch", slow)
    config.abuse_ch_key = "k"
    config.feeds_enabled = [feed_id, "github_curated"]
    assert ctrl.update_database() and downloading.wait(10)
    config.feeds_enabled.remove("github_curated")
    switch(ctrl, feed_id, False)
    go_on.set()
    assert ctrl.wait_for_update(10)
    assert ctrl.db.count_of(feed_id) == 0
    assert [r.feed_id for r in ctrl.last_update_results()] == [feed_id], "drugie też już wyłączone"
    assert ctrl.last_update_results()[0].ok


def test_what_an_earlier_version_left_behind_goes_as_well(ctrl, config, published):
    """There, a source switched off kept its rows for ever."""
    ctrl.set_feed_enabled("feodo_aggressive", True)
    updated(ctrl)
    config.feeds_enabled.remove("feodo_aggressive")       # all that used to happen
    assert ctrl.db.lookup_network(ip="45.99.0.1")
    updated(ctrl)
    assert ctrl.db.lookup_network(ip="45.99.0.1") is None
    assert ctrl.db.lookup_network(ip="45.10.0.1")


def test_a_source_asked_for_by_name_need_not_be_switched_on(ctrl, published):
    """``aegis update --feed feodo_aggressive``: once, or every day from cron."""
    updated(ctrl, feed_ids=["feodo_aggressive"])
    assert ctrl.db.lookup_network(ip="45.99.0.1")
    row = updated(ctrl)["feodo_aggressive"]
    assert ctrl.db.lookup_network(ip="45.99.0.1"), "zwykła aktualizacja ma to uszanować"
    assert row["indicators"] == 3 and "wskaźniki zostały" in row["status"]


# --------------------------------------------------------------------------
# Sources are switched in one process, and another one does the updating
# --------------------------------------------------------------------------
URLHAUS = b'"1","2026-12-24","http://zly.example/a.exe","online","","malware_download","exe"\n'


@pytest.fixture()
def service(config, published):
    """``aegis realtime``, running since before the window was opened."""
    published["urlhaus_online"] = URLHAUS
    config.save()
    with AegisController(Config.load(config.config_path)) as controller:
        updated(controller)
        yield controller


def test_a_list_switched_on_in_the_window_survives_the_next_update_elsewhere(ctrl, service):
    """The other process went by the settings of the day it had been started, and took 90,000
    addresses for a list that was switched off."""
    ctrl.config.abuse_ch_key = "k"
    ctrl.set_feed_enabled("urlhaus_online", True)
    updated(ctrl)
    assert ctrl.db.lookup_network(url="http://zly.example/a.exe")

    row = updated(service)["urlhaus_online"]
    assert service.db.lookup_network(url="http://zly.example/a.exe")
    assert (row["enabled"], row["status"], row["indicators"]) == (True, "aktualne", 2)
    assert "jest wyłączone" not in told(service)


def test_a_list_switched_off_in_the_window_does_not_come_back(ctrl, service):
    """Whoever has got rid of the false alarms of a list had them again on the next day."""
    ctrl.set_feed_enabled("feodo_aggressive", True)
    assert updated(service)["feodo_aggressive"]["indicators"] == 3
    switch(ctrl, "feodo_aggressive", False)
    updated(service)
    assert service.db.lookup_network(ip="45.99.0.1") is None
    assert not ctrl.db.count_of("feodo_aggressive")


def test_a_key_entered_in_the_window_is_used_by_whoever_updates(ctrl, service, published):
    """The process without a key used up the daily update, and the window claimed that the
    source needs one."""
    ctrl.set_feed_enabled("urlhaus_online", True)
    assert ctrl.apply_settings({"abuse_ch_key": "k"})[0] and ctrl.save_config()
    published["urlhaus_online"] = URLHAUS.replace(b"a.exe", b"b.exe")
    assert updated(service)["urlhaus_online"]["status"] == "aktualne"
    assert ctrl.db.lookup_network(url="http://zly.example/b.exe")
    assert not next(row for row in ctrl.feeds() if row["id"] == "urlhaus_online")["last_error"]


@pytest.mark.parametrize("told_when", ["at the start", "meanwhile"])
@pytest.mark.parametrize(
    "slip",
    ["comma", "no such setting", "a word instead of a list", "file gone", "a folder in its place"],
)
def test_no_list_is_deleted_on_the_strength_of_defaults(ctrl, service, config, slip, told_when):
    """One comma too many in config.json, and the next update deleted what the default
    settings know nothing about."""
    ctrl.config.abuse_ch_key = "k"
    ctrl.set_feed_enabled("urlhaus_online", True)
    updated(ctrl)
    assert service.db.lookup_network(url="http://zly.example/a.exe")
    settings = json.loads(config.config_path.read_text(encoding="utf-8"))
    config.config_path.unlink()
    if slip == "comma":
        config.config_path.write_text(json.dumps(settings)[:-1] + ",}", encoding="utf-8")
    elif slip == "no such setting":
        del settings["feeds_enabled"]
        config.config_path.write_text(json.dumps(settings), encoding="utf-8")
    elif slip == "a word instead of a list":
        settings["feeds_enabled"] = "urlhaus_online"
        config.config_path.write_text(json.dumps(settings), encoding="utf-8")
    elif slip == "a folder in its place":
        config.config_path.mkdir()

    if told_when == "meanwhile":
        updated(service)
    else:
        with AegisController(Config.load(config.config_path)) as later:
            updated(later)
    assert service.db.lookup_network(url="http://zly.example/a.exe")

    if slip == "comma":                      # put right, it says what the user wants
        settings["feeds_enabled"].remove("urlhaus_online")
        config.config_path.write_text(json.dumps(settings), encoding="utf-8")
        updated(service)
        assert service.db.lookup_network(url="http://zly.example/a.exe") is None
        assert "„URLhaus" in told(service) and "jest wyłączone" in told(service)


@pytest.mark.parametrize("slip", ["comma", "a word instead of a list"])
def test_defaults_written_down_in_passing_are_no_decision(ctrl, config, published, slip):
    """The settings cannot be read, so the defaults apply.  Saving anything at all, a restored
    file for instance, turned them into what the user wants: URLhaus off, and its list gone."""
    published["urlhaus_online"] = URLHAUS
    config.abuse_ch_key = "k"
    ctrl.set_feed_enabled("urlhaus_online", True)
    updated(ctrl)
    settings = json.loads(config.config_path.read_text(encoding="utf-8"))
    if slip == "comma":
        config.config_path.write_text(json.dumps(settings)[:-1] + ",}", encoding="utf-8")
    else:
        settings["feeds_enabled"] = "urlhaus_online"
        config.config_path.write_text(json.dumps(settings), encoding="utf-8")

    with AegisController(Config.load(config.config_path)) as window:
        assert window.apply_settings({"theme": "light"})[0] and window.save_config()
    with AegisController(Config.load(config.config_path)) as later:
        assert later.config.theme == "light"
        row = updated(later)["urlhaus_online"]
        assert later.db.lookup_network(url="http://zly.example/a.exe")
        assert (row["enabled"], row["indicators"]) == (False, 2)
        later.set_feed_enabled("feodo_aggressive", True)     # this is one, made in the table
        updated(later)
        assert later.db.lookup_network(url="http://zly.example/a.exe") is None


def test_the_built_in_rows_cannot_be_removed(ctrl, published):
    shipped = ctrl.db.count_of("builtin")
    switch(ctrl, "builtin", False)
    updated(ctrl)
    assert ctrl.remove_source("builtin") is None
    assert "częścią programu" in told(ctrl).splitlines()[-1]
    assert ctrl.db.count_of("builtin") == shipped > 0


def test_a_damaged_database_does_not_switch_off_protection(
    config, bus, published, eicar_bytes, monkeypatch
):
    """Nothing worked any more, except for the advice to look into the log."""
    from aegis.intel import feeds

    with AegisController(config, bus) as before:
        updated(before)
        assert before.db_last_update()
    config.db_path.write_bytes(b"to nie jest baza" * 500)

    asked, serve = [], feeds.fetch
    monkeypatch.setattr(feeds, "fetch", lambda url, **kw: asked.append(kw) or serve(url, **kw))
    with AegisController(config, bus) as after:
        assert not after.missing_subsystems()
        assert after.scanner.scan_bytes(eicar_bytes).is_threat
        aside = str(config.data_dir / "signatures.uszkodzona.db")
        assert any(aside in reason for reason in after.dashboard()["status_reasons"])
        after.notices_seen()
        # With 18 rows in it, it must not pass for up to date for another day.
        assert after.db_last_update() is None and after.update_if_due() is True
        assert after.wait_for_update(30)
        assert after.db.lookup_network(ip="45.10.0.1") and len(asked) == 2
        assert not any(request["etag"] or request["last_modified"] for request in asked)
    with AegisController(config) as later:
        assert not any(aside in reason for reason in later.dashboard()["status_reasons"])
        assert later.db_last_update()


def test_lists_out_of_a_damaged_database_are_there_but_have_no_date(config, bus, published):
    """Everything has been taken over, it said, and below that it had never been updated."""
    with AegisController(config, bus) as before:
        updated(before)
    spoil_an_index_page(config.db_path)
    with AegisController(config, bus) as after:
        page = after.dashboard()
        said = "\n".join(page["status_reasons"])
        assert "Udało się przenieść wszystko" in said and after.db.lookup_network(ip="45.10.0.1")
        assert "Nie wiadomo, z kiedy są listy w bazie: " in said and "Feodo Tracker" in said
        assert "nie była jeszcze aktualizowana" not in said and "nie pobrano" not in said
        row = next(row for row in after.feeds() if row["id"] == "feodo_ipblocklist")
        assert page["db_last_update_text"] == row["last_update_text"] == "nieznana"
        row = updated(after)["feodo_ipblocklist"]
        page = after.dashboard()
        assert "Nie wiadomo" not in "\n".join(page["status_reasons"])
        assert page["db_last_update_text"] == row["last_update_text"] > "2"


def test_a_database_out_of_reach_is_named(config, bus):
    config.db_path.mkdir()                                  # no file, so nothing to put aside
    with AegisController(config, bus) as controller:
        assert "db" in controller.missing_subsystems()
        assert any(str(config.db_path) in reason for reason in controller.dashboard()["status_reasons"])
    assert config.db_path.is_dir()


def test_update_database_runs_on_a_thread_without_network(ctrl, monkeypatch):
    if ctrl.updater is None:
        pytest.skip("aegis.intel.feeds jest niedostępny")
    from aegis.models import FeedResult

    seen: dict[str, object] = {}

    def fake_update(feed_ids=None, *, force=False):
        seen["feed_ids"] = feed_ids
        seen["force"] = force
        seen["thread"] = threading.current_thread().name
        return [FeedResult(feed_id="builtin", ok=True, added=3, updated=1)]

    monkeypatch.setattr(ctrl.updater, "update", fake_update)
    assert ctrl.update_database(["builtin"], force=True) is True
    assert ctrl.wait_for_update(30) is True
    assert seen["feed_ids"] == ["builtin"]
    assert seen["force"] is True
    assert seen["thread"] != threading.main_thread().name
    results = ctrl.last_update_results()
    assert len(results) == 1 and results[0].added == 3
    assert any("Aktualizacja bazy zakończona" in e.message for e in ctrl.bus.history(limit=None))


def test_update_database_refuses_a_second_run(ctrl, monkeypatch):
    if ctrl.updater is None:
        pytest.skip("aegis.intel.feeds jest niedostępny")
    gate = threading.Event()

    def slow_update(feed_ids=None, *, force=False):
        gate.wait(10)
        return []

    monkeypatch.setattr(ctrl.updater, "update", slow_update)
    assert ctrl.update_database() is True
    assert ctrl.update_database() is False
    gate.set()
    assert ctrl.wait_for_update(30) is True


def test_database_export_import_round_trip(ctrl, tmp_path):
    if ctrl.db is None:
        pytest.skip("aegis.core.signatures jest niedostępna")
    target = tmp_path / "wskazniki.json"
    exported = ctrl.export_database(str(target))
    assert target.is_file() and exported == ctrl.db_stats()["total"] == 18
    assert "Wyeksportowano 18 wskaźników do" in ctrl.log_history(1)[-1].message
    assert ctrl.import_database(str(target)) == (0, 0, 0)


def test_an_imported_list_outlives_the_program(config, bus, tmp_path):
    """The command reported a new indicator, and the next one no longer knew it."""
    probe = tmp_path / "probka.bin"
    probe.write_bytes(b"moja wlasna probka")
    rows = [
        {"kind": "md5", "value": hashlib.md5(probe.read_bytes()).hexdigest(), "name": "Moj.Wirus"},
        {"kind": "ipv4", "value": "192.168.1.1", "name": "Moj.Router"},
    ]
    (tmp_path / "moje.json").write_text(json.dumps(rows), encoding="utf-8")
    with AegisController(config, bus) as first:
        assert first.import_database(str(tmp_path / "moje.json")) == (1, 0, 1)
    assert any("Pominięto 1" in event.message for event in bus.history(limit=None))
    with AegisController(config) as second:
        assert second.scanner.scan_file(probe).threat_name == "Moj.Wirus"
        assert second.db_stats()["by_source"]["import"] == 1


@pytest.mark.parametrize("command", ["import_database", "export_database"])
def test_a_failed_import_or_export_is_told_apart_from_an_empty_one(ctrl, tmp_path, command):
    (tmp_path / "zly.json").write_text("<html>404</html>")
    target = tmp_path / ("zly.json" if command == "import_database" else "zly.json/kopia.json")
    assert getattr(ctrl, command)(str(target)) is None
    told = ctrl.log_history(1, min_level="warning")[-1].message
    assert "nie udał" in told and str(target) in told
    ctrl.db.close()
    assert getattr(ctrl, command)(str(tmp_path / "x.json")) is None


# --------------------------------------------------------------------------
# Settings
# --------------------------------------------------------------------------
def test_form_values_mirror_the_config(ctrl):
    values = ctrl.form_values()
    assert values["scan_threads"] == str(ctrl.config.scan_threads)
    assert values["max_file_size"] == str(ctrl.config.max_file_size // (1024 * 1024))
    assert values["scan_archives"] is ctrl.config.scan_archives
    assert values["realtime_action"] == ctrl.config.realtime_action.value


def test_apply_settings_coerces_and_validates(ctrl):
    ok, errors = ctrl.apply_settings(
        {
            "scan_threads": "8",
            "max_file_size": "32",
            "behavior_entropy_threshold": "7,5",
            "scan_archives": False,
            "excluded_paths": "/tmp/a\n\n/tmp/b\n",
            "realtime_action": "delete",
            "theme": "light",
        }
    )
    assert (ok, errors) == (True, [])
    assert ctrl.config.scan_threads == 8
    assert ctrl.config.max_file_size == 32 * 1024 * 1024
    assert ctrl.config.behavior_entropy_threshold == pytest.approx(7.5)
    assert ctrl.config.scan_archives is False
    assert ctrl.config.excluded_paths == ["/tmp/a", "/tmp/b"]
    assert ctrl.config.realtime_action is ActionKind.DELETE


def test_apply_settings_rejects_bad_values_without_changing_config(ctrl):
    before = ctrl.config.scan_threads
    ok, errors = ctrl.apply_settings({"scan_threads": "0", "max_file_size": "nie liczba"})
    assert ok is False
    assert len(errors) == 2
    assert all(isinstance(message, str) for message in errors)
    assert ctrl.config.scan_threads == before
    ok, errors = ctrl.apply_settings({"theme": "tęczowy"})
    assert ok is False and "nieznana wartość" in errors[0]


@pytest.mark.parametrize(
    "key, typed",
    [
        ("behavior_entropy_threshold", "nan"), ("behavior_entropy_threshold", "inf"),
        ("max_file_size", "1e999"), ("max_file_size", "nan"), ("max_file_size", "-inf"),
        ("update_interval_hours", "1e999"),
    ],
)
def test_what_only_looks_like_a_number_is_refused(ctrl, key, typed):
    """With "nan" as the threshold nothing counts as noise any more, so encryption would
    go unnoticed.  "1e999" raised an exception, and the button did nothing."""
    before = getattr(ctrl.config, key)
    ok, errors = ctrl.apply_settings({key: typed})
    assert ok is False and len(errors) == 1
    assert getattr(ctrl.config, key) == before


@pytest.mark.parametrize("whole_form", [True, False], ids=["formularz", "pole"])
@pytest.mark.parametrize(
    "key, typed, reason",
    [
        ("trusted_files", "sekret.exe", "Zaufane pliki: skrót SHA-256 to 64 cyfry"),
        ("trusted_files", "g" * 64, "„" + "g" * 64 + "”"),
        ("trusted_files", "a" * 63, "„" + "a" * 63 + "”"),
        ("excluded_paths", "Pobrane", "Wykluczone ścieżki: podaj pełną ścieżkę"),
        ("excluded_paths", "./gry\nraz dwa\na\nb\nc", "„./gry”, „raz dwa”, „a”, „b” i jeszcze 1"),
    ],
)
def test_nonsense_in_a_list_is_not_said_to_be_saved(ctrl, config, key, typed, reason, whole_form):
    """"Zapisano.", and nothing was trusted or excluded.  A path that is not complete means
    another place to every process."""
    good = {"trusted_files": "b" * 64, "excluded_paths": "/dom/gry"}[key]
    shown = ctrl.form_values() if whole_form else None
    ok, errors = ctrl.apply_settings({**(shown or {}), key: f"{good}\n{typed}"}, shown=shown)
    assert ok is False and len(errors) == 1 and reason in errors[0]
    assert good not in errors[0] and getattr(config, key) == []


@pytest.mark.parametrize("path", ["~", "~/Pobrane", "/dom/raz dwa"])
def test_a_complete_path_can_be_excluded(ctrl, config, path):
    assert ctrl.apply_settings({"excluded_paths": path}) == (True, [])
    assert config.excluded_paths == [path]


def test_a_checksum_counts_however_it_is_written(ctrl, config):
    """Some programs print it in capital letters.  It was accepted, and had no effect."""
    shown = ctrl.form_values()
    typed = f"{'AB' * 32}\n{'ab' * 32}\n{'CD' * 32}"
    assert ctrl.apply_settings({**shown, "trusted_files": typed}, shown=shown) == (True, [])
    assert config.trusted_files == ["ab" * 32, "cd" * 32] and config.is_trusted("cd" * 32)


def test_what_has_been_on_the_list_before_does_not_stand_in_the_way(ctrl, config):
    """A file that "Ignoruj" has put there may be called anything, even with a line break.  And
    an older version has let everything through."""
    config.excluded_paths = ["/dom/dwa\nwiersze"]
    config.trusted_files = ["bzdura", "EF" * 32]
    shown = ctrl.form_values()
    form = {
        **shown, "excluded_paths": shown["excluded_paths"] + "\n/dom/nowe",
        "trusted_files": shown["trusted_files"] + "\n" + "a" * 64,
    }
    assert ctrl.apply_settings(form, shown=shown) == (True, [])
    assert config.excluded_paths == ["/dom/dwa\nwiersze", "/dom/nowe"]
    assert set(config.trusted_files) == {"bzdura", "ef" * 32, "a" * 64}


def test_only_what_was_edited_in_the_form_is_applied(ctrl, config):
    """The rest may have changed since the form was filled in: restoring a file adds to the
    trusted ones, "Ignoruj" to the exclusions.  Saving a new colour undid both."""
    config.max_file_size = 1_500_000                                 # "1" in the form
    shown = ctrl.form_values()
    config.trusted_files.append("a" * 64)
    config.excluded_paths.append("/x/projekt")
    ok, errors = ctrl.apply_settings({**shown, "theme": "light"}, shown=shown)
    assert (ok, errors, config.theme) == (True, [], "light")
    assert config.trusted_files == ["a" * 64] and config.excluded_paths == ["/x/projekt"]
    assert config.max_file_size == 1_500_000, "zaokrąglenie w formularzu to nie zmiana"


def test_editing_a_list_keeps_what_has_been_added_meanwhile(ctrl, config):
    config.excluded_paths = ["/stare", "/zostaje", "/ze spacja ", "/z\nwierszem"]
    shown = ctrl.form_values()
    config.excluded_paths.append("/dodane-przez-ignoruj")
    typed = "/zostaje\n/nowe\n\n/nowe\n"
    ctrl.apply_settings({**shown, "excluded_paths": typed}, shown=shown)
    assert config.excluded_paths == ["/zostaje", "/dodane-przez-ignoruj", "/nowe"]


def test_saved_settings_are_there_the_next_time(ctrl, config):
    ctrl.apply_settings({"scan_threads": "11"})
    assert ctrl.save_config() is True
    assert Config.load(config.config_path).scan_threads == 11


def test_defaults_are_only_a_proposal(ctrl, config):
    """Nothing applies before it is saved - and what the user vouches for, or has got from
    abuse.ch, is no mere preference."""
    ctrl.apply_settings({"scan_threads": "11", "trusted_files": "b" * 64, "abuse_ch_key": "k"})
    proposed = ctrl.default_form_values()
    assert proposed["scan_threads"] == str(Config().scan_threads)
    assert (proposed["trusted_files"], proposed["abuse_ch_key"]) == ("b" * 64, "k")
    assert config.scan_threads == 11


def test_the_form_changes_only_the_lines_the_user_has_changed(ctrl, config):
    """Saving anything used to erase whatever had been decided since the form was filled."""
    config.trusted_files += ["a" * 64, "b" * 64]
    config.excluded_paths += ["/dom/stare", "/dom/ze spacją "]
    assert ctrl.save_config()
    shown = ctrl.form_values()
    form = dict(shown)

    terminal = Config.load(config.config_path)          # another process, meanwhile
    terminal.trusted_files += ["c" * 64]
    terminal.trusted_files.remove("b" * 64)
    terminal.excluded_paths += ["/dom/z terminala"]
    terminal.save()
    ctrl.ignore_path("/dom/zignorowane")                # and this one

    form["excluded_paths"] = form["excluded_paths"].replace("/dom/stare", "/dom/nowe")
    assert ctrl.apply_settings(form, shown=shown) == (True, [])
    assert ctrl.save_config()
    saved = Config.load(config.config_path)
    assert saved.trusted_files == ["a" * 64, "c" * 64]
    assert set(saved.excluded_paths) == {
        "/dom/nowe", "/dom/ze spacją ", "/dom/z terminala", "/dom/zignorowane"
    }
    assert "/dom/z terminala" in ctrl.form_values()["excluded_paths"]


# --------------------------------------------------------------------------
# Log helpers
# --------------------------------------------------------------------------
def test_log_history_filters_by_level(ctrl):
    ctrl.bus.publish(EventType.LOG, "informacja", level="info")
    ctrl.bus.publish(EventType.LOG, "ostrzeżenie", level="warning")
    ctrl.bus.publish(EventType.LOG, "błąd", level="error")
    messages = [e.message for e in ctrl.log_history(min_level="warning")]
    assert "ostrzeżenie" in messages and "błąd" in messages
    assert "informacja" not in messages
    assert "błąd" in [e.message for e in ctrl.log_history(min_level="error")]


def test_export_log_writes_a_readable_file(ctrl, tmp_path):
    ctrl.bus.publish(EventType.LOG, "zdarzenie do zapisu", level="info")
    target = tmp_path / "dziennik.log"
    assert ctrl.export_log(str(target)) is True
    content = target.read_text(encoding="utf-8")
    assert "zdarzenie do zapisu" in content
    assert ctrl.export_log(str(tmp_path / "brak" / "x.log")) is False


def test_detection_from_dict_round_trip():
    original = Detection(
        layer=DetectionLayer.BEHAVIOR,
        rule="mass_encrypt",
        threat_name="Behav.MasoweSzyfrowanie",
        score=55.0,
        confidence=0.9,
        detail="30 plików w 5 s",
        pid=4242,
    )
    rebuilt = detection_from_dict(original.to_dict())
    assert rebuilt is not None
    assert rebuilt.layer is DetectionLayer.BEHAVIOR
    assert rebuilt.threat_name == original.threat_name
    assert rebuilt.weighted == pytest.approx(original.weighted)
    assert detection_from_dict({"layer": "nonsens"}) is None
    assert detection_from_dict("nie dict") is None


# --------------------------------------------------------------------------
# Threading / robustness
# --------------------------------------------------------------------------
def test_rows_buffer_is_bounded(ctrl):
    for index in range(ctrl.MAX_ROWS + 50):
        ctrl.bus.publish(EventType.SCAN_FILE_DONE, "plik", path=f"/tmp/p{index}")
    assert len(ctrl.scan_rows()) == ctrl.MAX_ROWS


def test_dashboard_is_safe_while_a_scan_runs(ctrl, tmp_path):
    _needs_scanner(ctrl)
    big = tmp_path / "duzo"
    big.mkdir()
    for index in range(300):
        (big / f"plik{index}.bin").write_bytes(bytes(1024))

    failures: list[BaseException] = []

    def poll() -> None:
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            try:
                ctrl.dashboard()
                ctrl.scan_progress()
                ctrl.take_new_rows()
                ctrl.quarantine_items()
            except BaseException as exc:  # noqa: BLE001
                failures.append(exc)
                return

    ctrl.start_scan([str(big)])
    pollers = [threading.Thread(target=poll) for _ in range(4)]
    for thread in pollers:
        thread.start()
    assert ctrl.wait_for_scan(60) is True
    for thread in pollers:
        thread.join(10)
    assert failures == []


def test_run_background_reports_failures_on_the_bus(ctrl):
    def boom() -> None:
        raise RuntimeError("awaria testowa")

    assert ctrl.run_background(boom, label="test") is True
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if any("awaria testowa" in e.message for e in ctrl.bus.history(limit=None)):
            break
    assert any("awaria testowa" in e.message for e in ctrl.bus.history(limit=None))


def test_a_crashing_bus_subscriber_cannot_break_bookkeeping(ctrl):
    ctrl.bus.subscribe(lambda event: (_ for _ in ()).throw(RuntimeError("zły abonent")))
    ctrl.bus.publish(EventType.SCAN_FILE_DONE, "plik", path="/tmp/x")
    assert ctrl.dashboard()["counts"]["scanned"] >= 1


def test_shutdown_is_idempotent_and_stops_everything(ctrl, tmp_path):
    ctrl.shutdown()
    ctrl.shutdown()
    assert ctrl.scan_running is False
    assert ctrl.start_scan([str(tmp_path)]) is False
    assert ctrl.update_database() in (False,)
    assert ctrl.run_background(lambda: None) is False


def test_protection_does_not_start_after_the_end(ctrl):
    """The window starts it in the background, and may be closed at that very moment."""
    ctrl.shutdown()
    assert ctrl.set_realtime(True) is False
    assert ctrl.realtime_running is False


def test_controller_works_as_a_context_manager(config, bus):
    with AegisController(config, bus) as controller:
        assert controller.dashboard()["status"] in ("protected", "warning", "threat")
    assert controller.scan_running is False


# --------------------------------------------------------------------------
# Files given back
# --------------------------------------------------------------------------
@pytest.mark.parametrize("trust", [True, False], ids=["zaufany", "bez-zaufania"])
def test_a_restored_file_meets_realtime_protection(ctrl, config, eicar_bytes, trust):
    """It used to be taken away again a second after the user had got it back."""
    _needs_quarantine(ctrl)
    config.realtime_debounce_ms = 50
    target = Path(config.realtime_paths[0]) / "moje.com"
    target.write_bytes(eicar_bytes)
    entry = ctrl.quarantine_path(str(target)) and ctrl.quarantine_items()[0]
    assert ctrl.set_realtime(True)
    assert ctrl.restore(entry.entry_id, trust=trust).ok
    deadline = time.monotonic() + (1.5 if trust else 8.0)
    while time.monotonic() < deadline and target.exists():
        time.sleep(0.05)
    assert target.exists() is trust
    assert Config.load(config.config_path).trusted_files == ([entry.sha256] if trust else [])


def test_a_failed_restore_leaves_no_trust_behind(ctrl, config, samples, monkeypatch):
    _needs_quarantine(ctrl)
    ctrl.quarantine_path(str(samples / "eicar.com"))
    entry = ctrl.quarantine_items()[0]
    monkeypatch.setattr(
        ctrl.quarantine, "restore", lambda _id: (_ for _ in ()).throw(OSError("dysk pełny"))
    )
    result = ctrl.restore(entry.entry_id)
    assert not result.ok and "dysk pełny" in result.detail
    assert config.trusted_files == []
    assert Config.load(config.config_path).trusted_files == []


def test_trust_is_written_down_before_the_file_is_back(ctrl, config, samples, monkeypatch):
    """Protection in another process would otherwise be faster."""
    _needs_quarantine(ctrl)
    ctrl.quarantine_path(str(samples / "eicar.com"))
    entry = ctrl.quarantine_items()[0]
    genuine, known = ctrl.quarantine.restore, []

    def restore(entry_id):
        known.extend(Config.load(config.config_path).trusted_files)
        return genuine(entry_id)

    monkeypatch.setattr(ctrl.quarantine, "restore", restore)
    assert ctrl.restore(entry.entry_id).ok
    assert known == [entry.sha256] == Config.load(config.config_path).trusted_files


# --------------------------------------------------------------------------
# More than one Aegis at a time
# --------------------------------------------------------------------------
@pytest.fixture()
def keep_watch(config):
    """Start realtime protection in a process of its own, as from a terminal."""
    started = []

    def start(*folders: str) -> subprocess.Popen:
        process = subprocess.Popen(
            [sys.executable, "-m", "aegis", "--data-dir", str(config.data_dir), "realtime",
             "--paths", *(folders or config.realtime_paths), "--duration", "60"],
            cwd=Path(__file__).resolve().parents[1], stdout=subprocess.PIPE, encoding="utf-8",
        )
        started.append(process)
        assert any("Ctrl+C" in line for line in process.stdout), "ochrona nie wystartowała"
        return process

    yield start
    for process in started:
        process.kill()
        process.wait(5)
        process.stdout.close()


@pytest.fixture()
def keeper(keep_watch):
    return keep_watch()


needs_proc = pytest.mark.skipif(not Path("/proc/self/stat").exists(), reason="wymaga /proc")


@needs_proc
def test_protection_running_elsewhere_counts(ctrl, config, keeper):
    """The window called the computer unprotected while the terminal guarded it."""
    assert ctrl.guarded_by() == keeper.pid
    assert ctrl.realtime_status()["guarded_by"] == keeper.pid
    assert "wyłączona" not in str(ctrl.dashboard())

    # Killed, it cannot tidy up after itself.  Its number proves nothing any more.
    [mark] = config.data_dir.glob("realtime*.json")
    said = json.loads(mark.read_text())
    keeper.kill()
    keeper.wait(5)
    assert ctrl.guarded_by() is None
    parent = {**said, "pid": os.getppid(), "created": describe_process(os.getppid()).created}
    mark.write_text(json.dumps(parent))
    assert ctrl.guarded_by() == os.getppid()
    for wrong in ({"created": parent["created"] + 3600}, {"boot": "poprzednie"}):
        mark.write_text(json.dumps({**parent, **wrong}))
        assert ctrl.guarded_by() is None, "cudzy proces o tym samym numerze to nie Aegis"
    mark.write_text("nie json")
    assert ctrl.guarded_by() is None


@needs_proc
def test_ending_one_protection_does_not_hide_the_other(ctrl, config, keep_watch):
    """They shared one mark.  ``aegis realtime``, started and ended beside the window, took
    it away, and "aegis status" called the computer unprotected although the window went on."""
    first, second = keep_watch(), keep_watch()
    assert ctrl.guarded_by() in (first.pid, second.pid)
    second.terminate()
    assert second.wait(10) == 0
    assert ctrl.guarded_by() == first.pid
    first.terminate()
    assert first.wait(10) == 0
    assert ctrl.guarded_by() is None
    assert list(config.data_dir.glob("realtime*.json")) == [], "znaczniki mają po sobie znikać"


@needs_proc
def test_protection_of_one_folder_does_not_guard_the_others(ctrl, config, keep_watch, tmp_path):
    """With ``aegis realtime --paths laboratorium`` in a terminal the window turned green:
    "Wszystkie moduły ochrony działają poprawnie", and nobody guarded the documents."""
    documents, laboratory = config.realtime_paths[0], tmp_path / "laboratorium"
    laboratory.mkdir()
    keeper = keep_watch(str(laboratory))
    assert ctrl.realtime_status()["state"].startswith("wyłączona")
    data = ctrl.dashboard()
    assert data["status"] == "warning"
    assert (
        "Ochrona w czasie rzeczywistym jest wyłączona. "
        f"Proces {keeper.pid} pilnuje tylko: {laboratory}."
    ) in data["status_reasons"]
    # As soon as somebody looks after them as well there is nothing to complain about.
    keep_watch(documents)
    assert ctrl.realtime_status()["unguarded"] == []
    assert "włączona" in ctrl.realtime_status()["state"] and "pilnuje" not in news(ctrl)


@pytest.fixture()
def guard(config):
    """The mark of another Aegis - our parent process, which is there for certain."""
    def leave(folders: list[str] | None, **more) -> int:
        parent = describe_process(os.getppid())
        said = {"pid": parent.pid, "created": parent.created, "boot": boot_id(), **more}
        if folders is not None:
            said["paths"] = folders
        mark = config.data_dir / f"realtime-{parent.pid}.json"
        mark.write_text(json.dumps(said), encoding="utf-8")
        return parent.pid

    return leave


@needs_proc
@pytest.mark.parametrize(
    "folder, covers",
    [
        (None, True), ("watched", True), (".", True), ("skrot", True), ("watched/", True),
        ("watched-stare", False), ("watched/w-srodku", False), ("inny", False),
    ],
    ids=["starsza-wersja", "ten-sam", "nadrzędny", "dowiązanie", "ukośnik", "podobna-nazwa",
         "tylko-część", "inny"],
)
def test_a_folder_is_guarded_if_somebody_guards_all_of_it(
    ctrl, config, guard, tmp_path, folder, covers
):
    (tmp_path / "skrot").symlink_to(tmp_path / "watched")
    for name in ("watched-stare", "watched/w-srodku", "inny"):
        (tmp_path / name).mkdir()
    pid = guard(folder if folder is None else [os.path.join(tmp_path, folder)])
    assert ("Ochrona w czasie rzeczywistym jest wyłączona" in news(ctrl)) is not covers
    assert ctrl.realtime_status()["state"] == (
        f"włączona (w procesie {pid})" if covers else "wyłączona dla katalogów z ustawień"
    )


@needs_proc
def test_what_nobody_guards_is_said_by_name(ctrl, config, guard, tmp_path):
    documents, pictures = config.realtime_paths[0], str(tmp_path / "Obrazy")
    os.mkdir(pictures)
    config.realtime_paths.append(pictures)
    pid = guard([documents])
    assert ctrl.realtime_status()["state"] == f"włączona częściowo (w procesie {pid})"
    assert f"Nikt nie pilnuje: {pictures}. Proces {pid} pilnuje tylko: {documents}." in news(ctrl)
    # A part of a guarded folder may be left out because of its name.
    config.excluded_names.append("Obrazy")
    guard([str(tmp_path)])
    assert ctrl.realtime_status()["unguarded"] == [pictures]
    config.excluded_names.remove("Obrazy")
    assert ctrl.realtime_status()["unguarded"] == []
    # Our own protection does not guard more than it has been told to, either.
    guard([str(tmp_path / "inny")])
    config.realtime_paths.remove(pictures)
    assert ctrl.set_realtime(True)
    config.realtime_paths.append(pictures)
    assert ctrl.realtime_status()["state"] == "włączona częściowo"
    assert f"Nikt nie pilnuje: {pictures}." in news(ctrl)


@needs_proc
def test_a_folder_that_somebody_else_waits_for_is_named(ctrl, config, guard):
    """One that does not exist is not guarded, whoever would do so."""
    documents = config.realtime_paths[0]
    guard([documents], missing=[documents, "/gdzie/indziej"])
    assert f"Nie istnieje pilnowany katalog: {documents}." in news(ctrl)


@needs_proc
def test_a_folder_too_big_for_somebody_else_is_named(ctrl, config, guard):
    """The one who guards it cannot keep track of all the files in it."""
    documents = config.realtime_paths[0]
    guard([documents], uncovered=[documents, "/gdzie/indziej"])
    said = news(ctrl)
    assert f"Jest za dużo plików, żeby pilnować wszystkich, w katalogu: {documents}." in said
    assert said.startswith("UWAGA")


@needs_proc
def test_how_somebody_else_notices_changes_is_his_word(ctrl, config, guard):
    """``aegis status`` spoke of watchdog while the running protection had none."""
    ours = ctrl.realtime_status()["backend"]
    guard(config.realtime_paths, backend="inny")
    assert ctrl.realtime_status()["backend"] == "inny"
    guard(config.realtime_paths)             # an older version, which does not say
    assert ctrl.realtime_status()["backend"] == ours


@needs_proc
def test_what_protection_elsewhere_has_left_alone_is_shown_here(
    ctrl, config, keep_watch, eicar_bytes
):
    """The terminal reported it, as it had been told to.  The window stayed green, and
    `aegis status` knew that there was a threat, but not where."""
    _needs_quarantine(ctrl)
    virus = Path(config.realtime_paths[0]) / "moje.com"
    config.realtime_action = ActionKind.REPORT
    config.save()
    keep_watch()
    virus.write_bytes(eicar_bytes)
    end = time.monotonic() + 10
    while not (rows := ctrl.dashboard()["unhandled"]):
        assert time.monotonic() < end, news(ctrl)
        time.sleep(0.05)
    assert [(row["path"], row["name"]) for row in rows] == [(str(virus), "moje.com")]
    assert news(ctrl).startswith("ZAGROŻENIE: Nieobsłużone zagrożenia (1): moje.com.")
    assert ctrl.is_unhandled(str(virus)) and not ctrl.is_unhandled(str(virus) + "x")
    # Here as well it is known why, and what it is called when it is put away.
    assert "sygnatura" in ctrl.explain_path(str(virus)).lower()
    assert ctrl.quarantine_path(str(virus)).ok
    assert "EICAR" in ctrl.quarantine_items()[0].threat_name.upper()
    assert ctrl.dashboard()["unhandled"] == [] and "Nieobsłużone" not in news(ctrl)
    assert ctrl.whereabouts(str(virus)) == "w kwarantannie"


@needs_proc
def test_the_word_of_another_process_is_not_the_last(ctrl, config, guard, samples, eicar_bytes):
    """What has been decided or found out here since then counts, even if it does not know."""
    _needs_scanner(ctrl)
    folder = Path(config.realtime_paths[0])
    names = ("zostaje", "zniknal", "wykluczony", "naprawiony", "znany-tutaj")
    for name in names:
        (folder / name).write_bytes(eicar_bytes)
    found = [
        ctrl.scanner.scan_bytes(eicar_bytes, str(folder / name), announce=False) for name in names
    ]
    told = [{"found_at": 5.0, "verdict": verdict.to_dict()} for verdict in found]
    guard([str(folder)], unhandled=[*told, told[0], {"found_at": 1.0}, "nie wiadomo co", None])
    assert len(ctrl.dashboard()["unhandled"]) == len(names)

    (folder / "zniknal").unlink()
    ctrl.ignore_path(str(folder / "wykluczony"))
    (folder / "naprawiony").write_text("nic")
    for name in "naprawiony", "znany-tutaj":
        assert ctrl.start_scan([str(folder / name)]) and ctrl.wait_for_scan(30)
    left = [row["name"] for row in ctrl.dashboard()["unhandled"]]
    assert sorted(left) == ["znany-tutaj", "zostaje"], "każdy raz, i tylko te"
    guard([str(folder)])                               # an older version says nothing about it
    assert [row["name"] for row in ctrl.dashboard()["unhandled"]] == ["znany-tutaj"]


@needs_proc
@pytest.mark.parametrize("found_by", ["okno", "terminal"])
def test_a_copy_of_what_the_user_trusts_is_no_threat_any_more(
    ctrl, guard, samples, eicar_bytes, found_by
):
    """He knew the program and took it out of quarantine again.  Yet the window went on
    demanding a decision about the other copy of it, which had been found as well."""
    _needs_scanner(ctrl)
    _needs_quarantine(ctrl)
    program, copy = samples / "eicar.com", samples / "kopia.com"
    copy.write_bytes(eicar_bytes)
    if found_by == "okno":
        assert ctrl.start_scan([str(samples)]) and ctrl.wait_for_scan(30)
    else:
        guard([str(samples)], unhandled=[
            {
                "found_at": 5.0,
                "verdict": ctrl.scanner.scan_bytes(eicar_bytes, str(path), announce=False).to_dict(),
            }
            for path in (program, copy)
        ])
    assert len(ctrl.dashboard()["unhandled"]) == 2
    assert ctrl.quarantine_path(str(program)).ok
    assert [row["name"] for row in ctrl.dashboard()["unhandled"]] == ["kopia.com"]
    assert ctrl.restore(ctrl.quarantine_items()[0].entry_id).ok and program.exists()
    assert ctrl.dashboard()["unhandled"] == []


@needs_proc
def test_the_mark_of_protection_is_never_half_written(ctrl, config):
    """Whoever reads it at that moment would say that nobody is keeping watch."""
    assert ctrl.set_realtime(True)
    [mark] = config.data_dir.glob("realtime-*.json")
    ready, broken = threading.Event(), []

    def read() -> None:
        while not ready.is_set():
            try:
                json.loads(mark.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                broken.append(exc)

    reader = threading.Thread(target=read)
    reader.start()
    for number in range(300):
        ctrl._counts["scanned"] = number                               # noqa: SLF001
        ctrl._mark_running(True)                                       # noqa: SLF001
    ready.set()
    reader.join()
    assert not broken
    ctrl.set_realtime(False)
    assert list(config.data_dir.glob("*realtime-*")) == []


@needs_proc
def test_protection_running_elsewhere_honours_a_decision_made_here(
    ctrl, config, keeper, eicar_bytes
):
    """It took a restored file away again within a second, every time."""
    _needs_quarantine(ctrl)
    target = Path(config.realtime_paths[0]) / "moje.com"

    def taken_away(within: float) -> bool:
        deadline = time.monotonic() + within
        while time.monotonic() < deadline and target.exists():
            time.sleep(0.02)
        return not target.exists()

    target.write_bytes(eicar_bytes)
    assert taken_away(within=10)
    assert ctrl.restore(ctrl.quarantine.list()[0].entry_id).ok
    assert not taken_away(within=1.5)

    form = ctrl.form_values()
    assert ctrl.apply_settings({**form, "trusted_files": ""}, shown=form)[0] and ctrl.save_config()
    target.write_bytes(eicar_bytes)
    assert taken_away(within=10), "zaufanie cofnięto, więc plik jest znów szkodliwy"


# --------------------------------------------------------------------------
# Keeping the database fresh
# --------------------------------------------------------------------------
def later(controller: AegisController, hours: float) -> None:
    """As if everything known about the sources had happened *hours* earlier."""
    path = controller.config.feed_state_path
    if not path.exists():
        return
    state = json.loads(path.read_text(encoding="utf-8"))
    for entry in state["feeds"].values():
        for key in ("last_success", "last_attempt"):
            if entry.get(key):
                entry[key] -= hours * 3600
    path.write_text(json.dumps(state), encoding="utf-8")


@pytest.fixture()
def asked(monkeypatch, published) -> list[str]:
    """What is downloaded, one after the other.  ``None`` as a page stands for a failure."""
    from aegis.intel import feeds

    serve, seen = feeds.fetch, []

    def fetch(url, **kwargs):
        feed_id = next(i for i in published if feeds.AVAILABLE_FEEDS[i].url.split("{key}")[0] in url)
        seen.append(feed_id)
        if published[feed_id] is None:
            raise urllib.error.HTTPError(url, 503, "Service Unavailable", None, None)
        if published[feed_id] == b"403":
            raise urllib.error.HTTPError(url, 403, "Forbidden", None, None)
        return serve(url, **kwargs)

    monkeypatch.setattr(feeds, "fetch", fetch)
    return seen


def updates_itself(controller: AegisController) -> bool:
    """What the window and ``aegis realtime`` do every ten minutes."""
    started = controller.update_if_due()
    assert controller.wait_for_update(30)
    return started


@pytest.mark.parametrize(
    "age_hours, enabled, expected",
    [(None, True, True), (25, True, True), (22, True, False), (None, False, False)],
    ids=["nigdy", "stara", "świeża", "wyłączone"],
)
def test_the_database_updates_itself_when_due(ctrl, config, asked, published, age_hours, enabled,
                                              expected):
    config.auto_update_on_start = enabled
    config.update_interval_hours = 24.0
    if age_hours is not None:
        updated(ctrl)
        later(ctrl, age_hours)
    published.update(github_curated=None, feodo_ipblocklist=None)
    asked.clear()
    assert updates_itself(ctrl) is expected
    assert asked == (["github_curated", "feodo_ipblocklist"] if expected else [])
    # Without a connection the date stays old.  That is no reason to try every few minutes.
    assert updates_itself(ctrl) is False
    later(ctrl, 0.9)
    assert updates_itself(ctrl) is False
    later(ctrl, 0.2)
    assert updates_itself(ctrl) is expected


def test_one_source_does_not_stand_for_the_others(ctrl, config, published, asked):
    """``aegis update --feed feodo_aggressive`` every day from cron, and the window never
    updated anything else: all that was switched on got two weeks old, and "today" was what
    the main page said."""
    assert updates_itself(ctrl)
    first = ctrl.db_last_update()
    later(ctrl, 25)
    with AegisController(Config(data_dir=config.data_dir)) as cron:
        updated(cron, feed_ids=["feodo_aggressive"])
    assert ctrl.db_last_update() == pytest.approx(first - 25 * 3600, abs=5)
    asked.clear()
    assert updates_itself(ctrl)
    assert asked == ["github_curated", "feodo_ipblocklist"]
    assert ctrl.db_last_update() == pytest.approx(time.time(), abs=60)


def test_rows_that_come_with_the_product_are_no_update(ctrl, published, asked):
    """No connection, and then "Aktualizuj wybrane" on the built-in rows: the last update was
    just now, and for a day nobody tried again."""
    published.update(github_curated=None, feodo_ipblocklist=None)
    assert updates_itself(ctrl) and ctrl.db_last_update() is None
    updated(ctrl, feed_ids=["builtin"])
    assert ctrl.db_last_update() is None
    assert any("nie była jeszcze" in reason for reason in ctrl.dashboard()["status_reasons"])
    later(ctrl, 1.1)
    assert updates_itself(ctrl)


def test_a_source_that_failed_is_tried_again_soon(ctrl, config, published, asked):
    """Out of order for a minute, it was asked again a day later."""
    page, published["feodo_ipblocklist"] = published["feodo_ipblocklist"], None
    assert updates_itself(ctrl)
    published["feodo_ipblocklist"] = page
    asked.clear()
    assert updates_itself(ctrl) is False
    later(ctrl, 1.1)
    assert updates_itself(ctrl) and asked == ["feodo_ipblocklist"], "i tylko o nie"
    assert updates_itself(ctrl) is False
    later(ctrl, 23)                          # now the others are due, and this one is not
    asked.clear()
    assert updates_itself(ctrl) and asked == ["github_curated"]


@pytest.fixture()
def main_page(ctrl, monkeypatch):
    """What the main page says, as if protection were running: its colour, and the text."""
    status = {**ctrl.realtime_status(), "running": True, "unguarded": []}
    monkeypatch.setattr(ctrl, "realtime_status", lambda: status)

    def look() -> tuple[str, str]:
        data = ctrl.dashboard()
        return data["status"], "\n".join(data["status_reasons"])

    return look


#: What the sources behind a key have to offer.
KEY_PAGES = {
    "malwarebazaar_recent": f'"2026-12-24","{"ab" * 32}","","","r","x","exe"\n'.encode(),
    "urlhaus_online": URLHAUS,
    "threatfox_recent":
        b'"2026-12-24","1","zla.example","domain","botnet_cc","win.x","","X","","100"\n',
}
WITH_A_KEY = list(KEY_PAGES)


@pytest.fixture()
def with_key(ctrl, config, published):
    """The three sources that need a key are switched on, and have something to offer."""
    published.update(KEY_PAGES)
    config.abuse_ch_key = "k"
    config.feeds_enabled += WITH_A_KEY
    config.save()


def test_sources_that_have_failed_for_a_month_are_named(ctrl, published, asked, with_key, main_page):
    """The key was refused from the second day on.  99.99% of the database were a month old,
    and the main page said that everything worked as it should."""
    assert updates_itself(ctrl)
    assert main_page() == ("protected", "Wszystkie moduły ochrony działają poprawnie.")
    published.update(dict.fromkeys(WITH_A_KEY, b"403"))
    for _day in range(30):
        later(ctrl, 24.5)
        assert updates_itself(ctrl)
    status, said = main_page()
    assert status == "warning" and "Wszystkie moduły" not in said
    assert "MalwareBazaar, URLhaus, ThreatFox" in said and "30 dni" in said
    assert "klucz" in said and "403" in said
    assert "GitHub" not in said and "Feodo" not in said, "te działają"


def test_a_failure_of_today_is_mentioned_without_an_alarm(ctrl, published, asked, main_page):
    """The list of yesterday is still good, and the next attempt will follow in an hour."""
    updates_itself(ctrl)
    published["feodo_ipblocklist"] = None
    later(ctrl, 25)
    updates_itself(ctrl)
    status, said = main_page()
    assert status == "protected" and "Wszystkie moduły" in said
    assert "Feodo Tracker" in said and "503" in said and "GitHub" not in said
    later(ctrl, 25)
    updates_itself(ctrl)
    status, said = main_page()
    assert status == "warning" and "Feodo Tracker" in said and "503" in said and "2 dni" in said


def test_a_source_that_never_arrived_is_named(ctrl, published, asked, with_key, main_page):
    published["urlhaus_online"] = b"403"
    updates_itself(ctrl)
    status, said = main_page()
    assert status == "warning" and "URLhaus" in said and "klucz" in said
    assert "MalwareBazaar" not in said and "nie była jeszcze aktualizowana" not in said


def test_without_a_connection_the_reason_is_given(ctrl, published, main_page, monkeypatch):
    from aegis.intel import feeds

    def offline(url, **kwargs):
        raise urllib.error.URLError(OSError(-3, "Temporary failure in name resolution"))

    monkeypatch.setattr(feeds, "fetch", offline)
    assert updates_itself(ctrl)
    status, said = main_page()
    assert status == "warning" and said.count("\n") == 0
    assert "nie była jeszcze aktualizowana" in said and "brak połączenia" in said


def test_a_key_that_only_another_process_has(ctrl, config, published, main_page, monkeypatch):
    """cron has the key in its environment, and the window has none.  The list is up to date
    all the same, and trying it here must not make it look like a failure there."""
    published["urlhaus_online"] = URLHAUS
    ctrl.set_feed_enabled("urlhaus_online", True)
    row = updated(ctrl)["urlhaus_online"]
    status, said = main_page()
    assert row["status"] == "wymaga klucza"
    assert status == "warning" and "URLhaus" in said and "klucza" in said

    monkeypatch.setenv("AEGIS_ABUSE_CH_KEY", "k")
    with AegisController(Config.load(config.config_path)) as cron:
        updated(cron)
    monkeypatch.delenv("AEGIS_ABUSE_CH_KEY")
    row = updated(ctrl)["urlhaus_online"]
    assert (row["status"], row["indicators"], row["last_error"]) == ("aktualne", 2, "")
    assert main_page()[0] == "protected"
    later(ctrl, 25)
    assert updates_itself(ctrl)
    assert "urlhaus_online" not in [result.feed_id for result in ctrl.last_update_results()]


@pytest.mark.parametrize("feeds", [["builtin"], []])
def test_whoever_wants_no_list_from_outside_is_not_nagged(ctrl, config, asked, main_page, feeds):
    config.feeds_enabled = feeds
    updated(ctrl)
    assert main_page() == ("protected", "Wszystkie moduły ochrony działają poprawnie.")
    assert asked == []


# --------------------------------------------------------------------------
# A key, and what it opens
# --------------------------------------------------------------------------
def enter_key(controller: AegisController, key: str) -> str:
    """Type it into the settings and save them; what the window has to say about it."""
    former = controller.form_values()["abuse_ch_key"]
    assert controller.apply_settings({"abuse_ch_key": key})[0] and controller.save_config()
    said = controller.put_key_to_use(former)
    assert controller.wait_for_update(30)
    return said


def opened(controller: AegisController) -> list[str]:
    """Those of the three that are switched on, also after the next start."""
    saved = Config.load(controller.config.config_path).feeds_enabled
    return [feed_id for feed_id in WITH_A_KEY if feed_id in saved]


def test_what_was_switched_off_in_spite_of_a_key_stays_off(ctrl, published, asked):
    """A key switches on the sources that have been waiting for it, but nobody wants the false
    alarms back that he got rid of last year."""
    published.update(KEY_PAGES)
    # Tried without a key, and given up: that is no decision against it.
    ctrl.set_feed_enabled("threatfox_recent", True)
    ctrl.set_feed_enabled("threatfox_recent", False)
    said = enter_key(ctrl, "k")
    assert opened(ctrl) == asked == WITH_A_KEY and "ThreatFox" in said

    switch(ctrl, "urlhaus_online", False)
    enter_key(ctrl, "")
    said = enter_key(ctrl, "k2")
    assert opened(ctrl) == ["malwarebazaar_recent", "threatfox_recent"] and "URLhaus" not in said

    switch(ctrl, "urlhaus_online", True)                 # he has thought better of it
    ctrl.config.decide("feeds_enabled", drop=WITH_A_KEY)
    enter_key(ctrl, "")
    enter_key(ctrl, "k3")
    assert opened(ctrl) == WITH_A_KEY


def test_a_new_key_is_tried_at_once(ctrl, published, asked, with_key):
    """The old one was refused.  Whoever has corrected it wants to see whether it works, and
    not in an hour.  What is switched off is none of its business."""
    switch(ctrl, "malwarebazaar_recent", False)
    published.update(dict.fromkeys(WITH_A_KEY, b"403"))
    updates_itself(ctrl)
    published.update(KEY_PAGES)
    asked.clear()
    said = enter_key(ctrl, "poprawiony")
    assert asked == ["urlhaus_online", "threatfox_recent"]
    assert "URLhaus, ThreatFox" in said and "MalwareBazaar" not in said
    asked.clear()
    assert enter_key(ctrl, "poprawiony") == enter_key(ctrl, "") == "" and asked == []


def test_a_source_switched_on_during_an_update_has_its_turn_afterwards(ctrl, monkeypatch, published):
    from aegis.intel import feeds

    serve, seen = feeds.fetch, []
    downloading, go_on = threading.Event(), threading.Event()

    def slow(url, **kwargs):
        seen.append(url)
        downloading.set()
        assert go_on.wait(10)
        return serve(url, **kwargs)

    monkeypatch.setattr(feeds, "fetch", slow)
    assert ctrl.update_database(["github_curated"]) and downloading.wait(10)
    for feed_id in ("feodo_aggressive", "feodo_ipblocklist", "feodo_aggressive", "urlhaus_online"):
        ctrl.set_feed_enabled(feed_id, True)
        ctrl.fetch_soon([feed_id])
    go_on.set()
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline and not (
        ctrl.db.count_of("feodo_aggressive") and ctrl.db.count_of("feodo_ipblocklist")
    ):
        time.sleep(0.02)
    assert ctrl.wait_for_update(10)
    assert (ctrl.db.count_of("feodo_aggressive"), ctrl.db.count_of("feodo_ipblocklist")) == (3, 2)
    assert len(seen) == 3, "każde raz, a to, które wymaga klucza, wcale"


def test_a_key_without_its_sources_is_mentioned(ctrl, config, published, main_page, monkeypatch):
    """The key was in the environment, where the README says it may be, and the sources it is
    for were off.  The main page only said that everything worked as it should."""
    published.update(KEY_PAGES)
    updated(ctrl)
    assert "klucz" not in main_page()[1]
    monkeypatch.setenv("AEGIS_ABUSE_CH_KEY", "k")
    status, said = main_page()
    assert status == "protected" and "MalwareBazaar, URLhaus, ThreatFox" in said and "klucz" in said

    ctrl.set_feed_enabled("urlhaus_online", True)        # he knows how, so he has chosen
    updated(ctrl)
    assert "klucz" not in main_page()[1]
    for feed_id in WITH_A_KEY:
        switch(ctrl, feed_id, False)                     # and this has been decided as well
    assert "klucz" not in main_page()[1]


@pytest.mark.parametrize("restarted", [False, True])
def test_an_update_from_the_future_does_not_count(config, bus, published, restarted):
    """The clock was five years ahead and has been put right: no automatic update, no
    warning, and "up to date" for five years to come."""
    ahead = 5 * 365 * 86400
    controller = AegisController(config, bus)
    try:
        assert controller.update_if_due() and controller.wait_for_update(30)
        assert controller.db_last_update() and controller.update_if_due() is False
        state = json.loads(config.feed_state_path.read_text())
        for entry in state["feeds"].values():
            entry.update({key: entry[key] + ahead for key in ("last_success", "last_attempt")})
        config.feed_state_path.write_text(json.dumps(state))
        if restarted:
            controller.shutdown()
            controller = AegisController(config, bus)

        assert controller.db_last_update() is None
        row = next(row for row in controller.feeds() if row["id"] == "feodo_ipblocklist")
        assert (row["status"], row["indicators"], row["last_update"]) == ("nieaktualne", 2, None)
        assert any("Nie wiadomo, z kiedy" in reason for reason in controller.dashboard()["status_reasons"])
        assert controller.update_if_due() is True and controller.wait_for_update(30)
        assert abs(controller.db_last_update() - time.time()) < 60
        assert controller.update_if_due() is False
        row = next(row for row in controller.feeds() if row["id"] == "feodo_ipblocklist")
        assert row["status"] == "aktualne"
    finally:
        controller.shutdown()


# --------------------------------------------------------------------------
# Programs waiting for a decision
# --------------------------------------------------------------------------
@pytest.mark.parametrize("on_trial", [False, True])
def test_the_user_is_told_why_a_program_was_stopped(ctrl, monkeypatch, on_trial):
    from aegis.realtime.responder import SuspendedProcess

    record = SuspendedProcess(
        pid=4321, created=1.0, name="python3", cmdline="python3 /dom/zly.py",
        program="/dom/zly.py", threat_name="Behav.EncryptInPlace", score=85.0,
        reasons=["17 dokumentów zamienionych w szum"], presumed=on_trial,
    )
    monkeypatch.setattr(ctrl.responder, "suspended", lambda: [record])
    lost = {f"/dom/umowa{number}.pdf.locked" for number in range(12)}
    monkeypatch.setattr(ctrl.behavior, "lost_files", lambda pid: lost)
    row = ctrl.suspended_rows()[0]
    said = ctrl.explain_suspended(row)
    # The script and not the interpreter, which would say nothing.
    assert row["name"] == "zly.py" and "Program: /dom/zly.py" in said
    assert "szyfrowanie plików" in said and "17 dokumentów zamienionych w szum" in said
    assert "Zniszczone pliki (12)" in said and "i jeszcze 4" in said
    assert ("poszlaki" in said) is on_trial
    assert row["state"] == ("sprawdzany" if on_trial else "czeka na decyzję")


@pytest.fixture()
def about_to_end(ctrl, config, program):
    """With "zakończ od razu", and found guilty, as far as that can be said by now."""
    config.behavior_action = ActionKind.KILL_PROCESS
    config.save()
    culprit = program()
    destroy(ctrl, culprit, BILLS)
    verdict = ctrl.behavior.verdict_for(culprit.pid)
    verdict.program, verdict.circumstantial = str(culprit.script), True
    assert ctrl.responder.handle_process_threat(verdict)[0].ok
    ctrl.responder.confirm(culprit.pid, beyond_doubt=False)            # as the trial does
    return culprit


@needs_proc
def test_the_user_is_told_when_a_program_will_be_ended(ctrl, about_to_end, capsys):
    """"Program stoi i nic już nie zrobi", it said, and a minute later the program was gone
    and its file with it.  In the window, on the dashboard and in the terminal alike."""
    from aegis import cli

    now = time.time()
    [row] = ctrl.suspended_rows()
    assert row["ends"] in {
        time.strftime("%H:%M:%S", time.localtime(now + after)) for after in range(50, 62)
    }
    assert row["state"] == f"zakończę o {row['ends']}"
    assert f"O {row['ends']} zakończę go sam" in news(ctrl)
    assert f"o {row['ends']} zakończę go sam" in ctrl.advise_suspended(row)
    assert ctrl.choices(row)["later"] == "Nie kończ — zdecyduję później"
    assert cli.main(["--data-dir", str(ctrl.config.data_dir), "suspended", "list"]) == 1
    said = capsys.readouterr().out
    assert row["ends"] in said and "sam zakończy" in said


@needs_proc
@pytest.mark.parametrize("why", ["wyłączona", "zabita", "inne-ustawienie", "po-czasie"])
def test_nobody_is_said_to_be_ended_with_nobody_there_to_do_it(ctrl, config, about_to_end, why):
    """Whoever has found it guilty wants to end it.  Then he has to be there, too."""
    record = ctrl.responder._suspended[about_to_end.pid]               # noqa: SLF001
    assert ctrl.set_realtime(True)
    assert "zakończę o" in ctrl.suspended_rows()[0]["state"]
    if why == "wyłączona":
        ctrl.set_realtime(False)
        assert "poczeka na decyzję" in told(ctrl)
    elif why == "zabita":
        record.examiner = (2**22 + 7, 1.0)   # and this is the next one that was started
    elif why == "inne-ustawienie":
        config.behavior_action = ActionKind.SUSPEND_PROCESS
    else:
        record.ends_at -= 100
    assert ctrl.suspended_rows()[0]["state"] == "czeka na decyzję"
    # And what the user has been told holds, although protection comes back.
    if why == "wyłączona":
        assert ctrl.set_realtime(True)
        assert ctrl.suspended_rows()[0]["state"] == "czeka na decyzję"
        ctrl.responder.confirm(about_to_end.pid)                       # a minute later
        assert about_to_end.poll() is None and about_to_end.script.exists()


@needs_proc
def test_a_program_the_user_was_asked_about_is_not_ended_without_a_warning(
    ctrl, config, about_to_end
):
    """The settings may be changed while the question is on the screen."""
    responder = ctrl.responder
    config.behavior_action = ActionKind.SUSPEND_PROCESS
    responder.reconsider(about_to_end.pid, "pliki niszczą się dalej")
    responder.confirm(about_to_end.pid, beyond_doubt=False)
    config.behavior_action = ActionKind.KILL_PROCESS
    responder.confirm(about_to_end.pid)
    assert about_to_end.poll() is None and about_to_end.script.exists()


@needs_proc
def test_whoever_comes_too_late_learns_what_was_decided(ctrl, about_to_end):
    """"program 19496 nie czeka na decyzję" was all there was to learn."""
    [row] = ctrl.suspended_rows()
    ctrl.responder.confirm(about_to_end.pid)                           # when the minute is over
    assert about_to_end.wait(5) is not None and not about_to_end.script.exists()
    for late in (
        ctrl.resume_suspended(about_to_end.pid).describe(),
        ctrl.end_suspended(about_to_end.pid)[0].describe(),
        ctrl.postpone(about_to_end.pid), ctrl.answered(row)["text"],
    ):
        assert "zakończono go o" in late and "w kwarantannie" in late
    assert "„zly.py” został zakończony" in ctrl.answered(row)["title"]
    assert "nie czeka na decyzję" in ctrl.resume_suspended(2**22 + 7).detail


@pytest.fixture()
def program(tmp_path):
    """Programs of the user, each a script of its own that waits until it is ended."""
    started = []

    def start(name: str = "zly.py", command: list[str] | None = None) -> subprocess.Popen:
        script = tmp_path / name
        if command is None and not script.exists():
            script.write_text(f"# {name}\nimport time\nprint(flush=True)\ntime.sleep(60)\n")
        process = subprocess.Popen(command or [sys.executable, str(script)], stdout=subprocess.PIPE)
        process.script = script
        started.append(process)
        if command is None:
            process.stdout.readline()                  # it is Python by now, and not our copy
        for _ in range(2000):                          # a name comes first, and then the arguments
            if getattr(describe_process(process.pid), "argv", True):
                break
            time.sleep(0.001)
        return process

    yield start
    for process in started:
        process.kill()
        process.wait(5)
        process.stdout.close()


def destroy(controller: AegisController, by: subprocess.Popen | None, names) -> list[str]:
    """Let the controller see documents being turned into noise, by *by* or by nobody knows whom."""
    info = controller.monitor._tracker.info(by.pid) if by else None    # noqa: SLF001
    if info is not None:
        controller.monitor._tracker._people[by.pid] = info             # noqa: SLF001
    paths = [f"/dom/{name}" for name in names]
    for path in paths:
        controller.behavior.observe(BehaviorEvent(
            BehaviorKind.FILE_MODIFY, path=path, size=5000, entropy=7.95,
            pid=info.pid if info else None, process=info.name if info else "",
            extra={"fits_name": False, "create_time": info.created if info else 0.0},
        ))
    return paths


BILLS = [f"faktura{number:02}.pdf" for number in range(23)]


def names_in(text: str) -> set[str]:
    return {name for name in BILLS if name in text}


@needs_proc
def test_the_destroyed_files_can_be_named_wherever_the_decision_is_made(
    ctrl, config, program, capsys
):
    """Encrypted in place they keep their names, so nobody could tell what to restore from a
    backup.  Only the window that had been watching knew, for as long as it was open, and
    wrote it down if the program was ended right there."""
    from aegis import cli

    culprit = program()
    lost = destroy(ctrl, culprit, BILLS)
    verdict = ctrl.behavior.verdict_for(culprit.pid)
    verdict.program, verdict.circumstantial = str(culprit.script), True
    assert ctrl.responder.handle_process_threat(verdict)[0].ok
    assert names_in(told(ctrl)) == set(), "może to wcale nie on"
    ctrl.responder.confirm(culprit.pid, beyond_doubt=False)            # as the trial does
    assert names_in(told(ctrl)) == set(BILLS)
    said = told(ctrl).count(BILLS[0])
    look_around(ctrl)
    assert told(ctrl).count(BILLS[0]) == said == 1, "raz, a nie przy każdym spojrzeniu"

    # In a terminal, in the window after the next start.
    with AegisController(Config(data_dir=config.data_dir)) as later:
        row = later.suspended_rows()[0]
        said = later.explain_suspended(row)
        assert "Zniszczone pliki (23)" in said and "i jeszcze 15" in said
        assert str(config.log_path) in said
    assert names_in(config.log_path.read_text(encoding="utf-8")) == set(BILLS)
    assert cli.main(["--data-dir", str(config.data_dir), "suspended", "list"]) == cli.EXIT_THREATS
    out = capsys.readouterr().out
    assert len(names_in(out)) == 8 and "i jeszcze 15" in out and str(config.log_path) in out
    assert cli.main(["--data-dir", str(config.data_dir), "suspended", "list", "--json"]) == 1
    [row] = json.loads(capsys.readouterr().out)
    assert (sorted(row["lost"]), row["lost_in_all"]) == (sorted(lost), 23)

    # And whatever becomes known only now is not forgotten either.
    destroy(ctrl, culprit, ["umowa.docx"])
    look_around(ctrl)
    assert "umowa.docx" in told(ctrl).splitlines()[-1] and told(ctrl).count(BILLS[0]) == 1


@needs_proc
def test_the_destroyed_files_are_named_if_aegis_ends_the_program_by_itself(ctrl, config, program):
    config.behavior_action = ActionKind.KILL_PROCESS
    culprit = program()
    destroy(ctrl, culprit, BILLS)
    verdict = ctrl.behavior.verdict_for(culprit.pid)
    verdict.program = str(culprit.script)
    ctrl.monitor._note_results(ctrl.responder.handle_process_threat(verdict))  # noqa: SLF001
    assert culprit.wait(5) is not None and not culprit.script.exists()
    assert names_in(told(ctrl)) == set(BILLS)


def test_the_destroyed_files_are_named_even_if_nobody_knows_who_it_was(ctrl):
    destroy(ctrl, None, BILLS)
    look_around(ctrl)
    assert names_in(told(ctrl)) == set(BILLS) and "sprawca nieznany" in told(ctrl)
    before = len(ctrl.log_history())
    look_around(ctrl)
    assert len(ctrl.log_history()) == before


@needs_proc
def test_the_destroyed_files_are_named_whenever_there_is_an_alarm_about_them(ctrl, program):
    """"4 dokumenty zamienione w szum", and that is not enough to stop anybody.  Which ones?"""
    destroy(ctrl, program("notatnik.py"), BILLS[:4])
    destroy(ctrl, None, BILLS[4:9])
    look_around(ctrl)
    assert names_in(told(ctrl)) == set(BILLS[:9]) and "program notatnik.py" in told(ctrl)
    assert ctrl.suspended_rows() == [] and "notatnik.py" not in news(ctrl)


def test_nothing_is_concluded_while_news_is_still_waiting(ctrl, config):
    """While files are being scanned nobody looks at what else has been changed.  Of twelve
    documents eight were listed, and the other four turned up a moment later."""
    monitor = ctrl.monitor
    destroy(ctrl, None, BILLS)
    monitor._alarm_until = time.monotonic() + 3.0 - 1.5       # noqa: SLF001 - 1.5 s ago
    monitor.submit(os.path.join(config.realtime_paths[0], "umowa.pdf"), BehaviorKind.FILE_MODIFY)
    [waiting] = monitor._pending.values()                              # noqa: SLF001
    waiting.last_ts -= 1.4
    look_around(ctrl)
    assert names_in(told(ctrl)) == set()
    waiting.last_ts += 1.4                   # it has been changed only now, by somebody else
    look_around(ctrl)
    assert names_in(told(ctrl)) == set(BILLS)


@needs_proc
def test_the_list_of_destroyed_files_does_not_grow_without_limit(ctrl, config, program):
    """``suspended.json`` is read and written all the time.  The log has room for all."""
    culprit = program()
    many = [f"plik{number:04}.pdf" for number in range(1200)]
    destroy(ctrl, culprit, many)
    verdict = ctrl.behavior.verdict_for(culprit.pid)
    assert ctrl.responder.handle_process_threat(verdict)[0].ok
    look_around(ctrl)
    [row] = AegisController(Config(data_dir=config.data_dir)).suspended_rows()
    assert row["lost_in_all"] == 1200 and len(row["lost"]) == 500
    log = [line for line in told(ctrl).splitlines() if "Zniszczone pliki" in line]
    assert sum(line.count(".pdf") for line in log) == 1200
    assert max(map(len, log)) < 10_000, "okno ma to jeszcze narysować"


# --------------------------------------------------------------------------
# Whoever was over before anybody could stop him
# --------------------------------------------------------------------------
@pytest.fixture()
def got_away(ctrl, program):
    """``got_away()``: a program destroys 12 documents in no time and ends by itself."""
    def run(
        name: str = "zly.py", command: list[str] | None = None, bills: list[str] = BILLS[:12],
        seen_by: tuple[AegisController, ...] = (ctrl,), leaves=lambda process: None,
    ) -> subprocess.Popen:
        process = program(name, command)
        for controller in seen_by:
            destroy(controller, process, bills)
        leaves(process)
        process.kill()
        process.wait(5)
        look_around(*seen_by)
        return process

    return run


def look_around(*controllers: AegisController) -> None:
    """What the thread of realtime protection does all the time."""
    for controller in controllers:
        # Without watchdog nothing counts as known until the folders have been gone through.
        if controller.monitor._backend == "polling":                   # noqa: SLF001
            controller.monitor._poll_filesystem()                      # noqa: SLF001
        controller.monitor._check_process_threats()                    # noqa: SLF001


def news(controller: AegisController) -> str:
    data = controller.dashboard()
    return f"{data['status_label'].upper()}: " + " | ".join(data["status_reasons"])


@needs_proc
@pytest.mark.parametrize("reaction", ["suspend_process", "kill_process", "report"])
def test_a_culprit_that_has_ended_by_itself_is_news(ctrl, config, got_away, reaction):
    """The window was green: everything works as it should.  The log knew who had done it."""
    config.behavior_action = ActionKind(reaction)
    culprit = got_away()
    said = news(ctrl)
    assert said.startswith("ZAGROŻENIE") and "zly.py" in said and "12 dokumentów" in said
    assert "już nie działa" in said and "Działa niebezpieczny" not in said
    assert "prawdopodobnie" in said, "nikt go nie sprawdził, są tylko liczby"
    assert ctrl.dashboard()["counts"]["threats"] == 1

    [row] = ctrl.suspended_rows()
    assert (row["name"], row["running"], row["program"]) == ("zly.py", False, str(culprit.script))
    assert culprit.script.exists(), "o pliku decyduje użytkownik, cokolwiek mówią ustawienia"
    text = ctrl.explain_suspended(row)
    assert "Zniszczone pliki (12)" in text and "wstrzymany o" not in text
    assert ctrl.end_suspended(culprit.pid)[0].ok
    assert not culprit.script.exists() and ctrl.quarantine_items()
    for _ in range(2):                       # neither at once nor at the next look
        assert ctrl.suspended_rows() == [] and "zly.py" not in news(ctrl)
        look_around(ctrl)


#: Why nobody has stopped it, and how to get there.
NOT_STOPPED = {"ustawienia": "zgodnie z ustawieniami", "przodek": "jest przodkiem procesu Aegis"}


@pytest.fixture()
def at_large(ctrl, config, program, monkeypatch):
    """``at_large(why)``: a program destroys 23 documents, and nobody is there to stop it."""
    def run(why: str = "ustawienia") -> subprocess.Popen:
        process = program()
        if why == "ustawienia":
            config.behavior_action = ActionKind.REPORT
        else:                                # the shell that Aegis has been started from
            monkeypatch.setattr(ctrl.responder, "_own_ancestors", lambda: {process.pid})
        destroy(ctrl, process, BILLS)
        ctrl.behavior.adopt(ctrl.monitor._tracker.info(process.pid))   # noqa: SLF001
        assert f"Działa niebezpieczny program zly.py (PID {process.pid})" in news(ctrl)
        look_around(ctrl)
        return process

    return run


@needs_proc
@pytest.mark.parametrize("why", NOT_STOPPED)
def test_a_culprit_that_goes_on_is_not_forgotten_before_it_is_decided(
    ctrl, config, monkeypatch, capsys, at_large, why
):
    """All of 60 documents destroyed, and the program was only to be reported.  Ten minutes
    later all was well again, while it was still running."""
    from aegis import cli

    culprit = at_large(why)
    assert names_in(told(ctrl)) == set(BILLS), "spisane, choć nikogo nie zatrzymano"
    monkeypatch.setattr("aegis.realtime.behavior.EVIDENCE_TTL", 0.0)
    look_around(ctrl)
    with AegisController(Config(data_dir=config.data_dir)) as later:
        for one in (ctrl, later):
            assert (
                "zly.py prawdopodobnie zniszczył 23 dokumenty i nadal działa "
                f"(PID {culprit.pid}). Zdecyduj" in news(one)
            )
            [row] = one.suspended_rows()
            assert NOT_STOPPED[why] in one.advise_suspended(row) and row["state"] == "nadal działa"
            assert "nadal działa" in one.choices(row)["title"] and one.choices(row)["end"]
            assert "już się skończył" not in one.explain_suspended(row)
    assert cli.main(["--data-dir", str(config.data_dir), "suspended"]) == cli.EXIT_THREATS
    out = capsys.readouterr().out
    assert f"Nie zatrzymano go: {'zgodnie' if why == 'ustawienia' else 'PID'}" in out
    assert "już nie działa" not in out and ctrl.dashboard()["counts"]["threats"] == 1

    culprit.kill()                           # by itself, or by the user in a terminal
    culprit.wait(5)
    look_around(ctrl)
    assert "zly.py prawdopodobnie zniszczył 23 dokumenty i już nie działa" in news(ctrl)
    [row] = ctrl.suspended_rows()
    assert row["lost_in_all"] == 23 and told(ctrl).count(BILLS[0]) == 1


@needs_proc
@pytest.mark.parametrize("decision", ["koniec", "zostaje"])
def test_it_is_the_user_who_ends_what_was_only_reported(ctrl, at_large, decision):
    culprit = at_large()
    if decision == "koniec":
        assert all(result.ok for result in ctrl.end_suspended(culprit.pid))
        assert culprit.wait(5) is not None and not culprit.script.exists()
    else:
        assert ctrl.resume_suspended(culprit.pid).ok
        destroy(ctrl, culprit, ["umowa.docx"])                         # what he has it for
        assert culprit.poll() is None and culprit.script.exists()
    for _ in range(2):
        assert ctrl.suspended_rows() == [] and "zly.py" not in news(ctrl)
        look_around(ctrl)


@needs_proc
def test_one_that_must_not_be_ended_stays_on_the_list(ctrl, at_large):
    culprit = at_large("przodek")
    for _ in range(2):
        [refused] = ctrl.end_suspended(culprit.pid)
        assert not refused.ok and "przodkiem" in refused.detail and culprit.poll() is None
        assert culprit.script.exists(), "działa dalej, więc zabranie pliku niczego nie zmienia"
        [row] = ctrl.suspended_rows()
        assert row["pid"] == culprit.pid and row["lost_in_all"] == 23
        look_around(ctrl)


@needs_proc
def test_all_of_a_program_that_was_only_reported_is_ended(ctrl, tmp_path, at_large):
    """The first one takes the other along, and that it is gone by then is no failure."""
    (tmp_path / "zly.py").write_text(
        "import subprocess, sys, time\n"
        "if len(sys.argv) < 2: subprocess.Popen([sys.executable, __file__, 'pomocnik'], stdout=2)\n"
        "print(flush=True); time.sleep(60)\n"
    )
    culprit = at_large()
    for _ in range(500):
        [row] = ctrl.suspended_rows()
        if len(row["again"]) == 2:
            break
        time.sleep(0.01)
    assert culprit.pid in row["again"] and len(row["again"]) == 2
    results = ctrl.end_suspended(culprit.pid)
    assert all(result.ok for result in results), [result.detail for result in results]
    assert all(process_state(pid) in ("", "Z") for pid in row["again"])


@needs_proc
def test_whoever_only_passes_things_on_to_a_drive_is_not_the_culprit(
    ctrl, config, monkeypatch, program
):
    """Whoever encrypts what is on a drive in the cloud has the program write that serves the
    drive.  That one is not to blame, and still the documents are gone."""
    server = program("chmura.py")
    monkeypatch.setattr("aegis.realtime.drives.serves_a_drive", lambda pid: pid == server.pid)
    monkeypatch.setattr("aegis.realtime.drives.drives_of", lambda pid: ["/mnt/chmura"])

    def attack(bills: list[str]) -> None:
        destroy(ctrl, server, bills)
        ctrl.behavior.adopt(ctrl.monitor._tracker.info(server.pid))    # noqa: SLF001
        look_around(ctrl)

    attack(BILLS)
    assert "sprawca nieznany" in told(ctrl) and names_in(told(ctrl)) == set(BILLS)
    assert "go nie wstrzymano: obsługuje dysk /mnt/chmura" in told(ctrl)
    [row] = ctrl.suspended_rows()
    assert (row["pid"], row["lost_in_all"]) == (0, 23) and server.poll() is None
    assert ctrl.resume_suspended(0).ok
    for _ in range(3):                       # the evidence counts for ten minutes
        look_around(ctrl)
        assert ctrl.suspended_rows() == [] and "dokument" not in news(ctrl)
        assert "chmura.py" not in news(ctrl)
    attack([f"umowa{number}.pdf" for number in range(12)])
    [row] = ctrl.suspended_rows()
    assert (row["pid"], row["lost_in_all"]) == (0, 12)


@needs_proc
def test_it_can_be_told_after_the_next_start_and_only_until_it_is_decided(ctrl, config, got_away):
    culprit = got_away()
    with AegisController(Config(data_dir=config.data_dir)) as later:
        assert "zly.py prawdopodobnie zniszczył 12 dokumentów" in news(later)
        kept = later.resume_suspended(culprit.pid)
        assert kept.ok and "zostaje na miejscu" in kept.detail and culprit.script.exists()
        assert later.suspended_rows() == []
    look_around(ctrl)                        # who has been watching all the time
    assert ctrl.suspended_rows() == [] and "zly.py" not in news(ctrl)


@needs_proc
@pytest.mark.parametrize("how", ["polecenie", "usunął-się"])
def test_nobody_is_blamed_by_the_name_of_the_interpreter(ctrl, got_away, how):
    """There is no file to be put away, but the documents are gone all the same."""
    if how == "polecenie":
        command, name = [sys.executable, "-c", "import time; time.sleep(60)"], "-c …"
        culprit = got_away(command=command)
    else:
        culprit, name = got_away(leaves=lambda process: process.script.unlink()), "zly.py"
    said = news(ctrl)
    assert f"{name} prawdopodobnie zniszczył 12 dokumentów i już nie działa." in said
    [row] = ctrl.suspended_rows()
    assert name in row["name"] and not row["file_left"]
    assert ctrl.choices(row)["end"] == "" and "kopii zapasowej" in ctrl.advise_suspended(row)
    assert ctrl.resume_suspended(culprit.pid).ok, "przyjęto do wiadomości"
    look_around(ctrl)
    assert ctrl.suspended_rows() == [] and name not in news(ctrl)


@needs_proc
def test_a_browser_is_not_blamed_after_the_event(ctrl, got_away):
    """Numbers can fit anybody.  What is installed and has no business ruining files would
    have been put to the test, and there is no testing it any more."""
    installed = got_away(command=["/usr/bin/env", "sleep", "60"], leaves=lambda p: time.sleep(0.05))
    look_around(ctrl)
    [row] = ctrl.suspended_rows()
    assert row["pid"] == 0 and "sleep" not in str(row) + news(ctrl)
    assert "Nie udało się ustalić, który program zniszczył 12 dokumentów." in news(ctrl)
    assert "sprawca nieznany" in told(ctrl) and str(installed.pid) not in news(ctrl)


@needs_proc
@pytest.mark.parametrize("how", ["wznowiony", "zostawiony", "przywrócony"])
def test_somebody_the_user_vouches_for_is_no_news(ctrl, config, program, got_away, how):
    if how == "wznowiony":                   # and then he carries on and comes to his end
        culprit = program()
        destroy(ctrl, culprit, BILLS[:12])
        verdict = ctrl.behavior.verdict_for(culprit.pid)
        verdict.program = str(culprit.script)
        ctrl.responder.handle_process_threat(verdict)
        assert ctrl.resume_suspended(culprit.pid).ok
        for outcome in ctrl.responder._settled.values():               # noqa: SLF001
            outcome.when -= 3600                                       # an hour later
        ctrl.responder._save_suspended()                               # noqa: SLF001
        destroy(ctrl, culprit, BILLS[12:])
        culprit.kill()
        culprit.wait(5)
    else:
        culprit = got_away()
        if how == "zostawiony":
            assert ctrl.resume_suspended(culprit.pid).ok
        else:
            ctrl.end_suspended(culprit.pid)
            assert ctrl.restore(ctrl.quarantine_items()[0].entry_id).ok
        got_away()                           # the same one, on another day
    look_around(ctrl)
    assert ctrl.suspended_rows() == [] and "zly.py" not in news(ctrl)
    assert culprit.script.exists()


@needs_proc
@pytest.mark.parametrize("decided_by", [0, 1])
def test_what_two_of_us_have_seen_happens_only_once(ctrl, config, got_away, decided_by):
    """The window and ``aegis realtime`` guard the same folder, as they often do."""
    with AegisController(Config(data_dir=config.data_dir)) as terminal:
        both = (ctrl, terminal)
        culprit = got_away(seen_by=both)
        log = config.log_path.read_text(encoding="utf-8")
        assert log.count(BILLS[0]) == 1 and log.count("prawdopodobnie zniszczył") == 1
        for one in both:
            assert [row["lost_in_all"] for row in one.suspended_rows()] == [12]
        assert both[decided_by].end_suspended(culprit.pid)[0].ok
        look_around(*both)
        for one in both:
            assert one.suspended_rows() == [] and "zly.py" not in news(one)


@needs_proc
def test_whoever_was_ended_by_another_aegis_has_not_got_away(ctrl, config, program):
    """It is gone, and the evidence against it is still there.  That looks the same."""
    config.behavior_action = ActionKind.KILL_PROCESS
    culprit = program()
    with AegisController(Config(data_dir=config.data_dir)) as window:
        for one in (ctrl, window):
            destroy(one, culprit, BILLS[:12])
        verdict = ctrl.behavior.verdict_for(culprit.pid)
        verdict.program = str(culprit.script)
        assert ctrl.responder.handle_process_threat(verdict)[0].ok
        culprit.wait(5)
        look_around(window)
        assert window.suspended_rows() == [] and "zly.py" not in news(window)


# If nobody knows who it was, there is nobody to be stopped, but something to be known.
@pytest.mark.parametrize("told_by", ["okno", "terminal", "polecenie"])
def test_documents_destroyed_by_somebody_unknown_are_news_until_the_user_knows(
    ctrl, config, monkeypatch, capsys, told_by
):
    """Ten minutes later the evidence did not count any more, and all was well again.  Whoever
    had been away, or had started the window anew, never learned what had happened."""
    from aegis import cli

    said = "Nie udało się ustalić, który program zniszczył 23 dokumenty."
    destroy(ctrl, None, BILLS)
    assert "Ktoś niszczy pliki" in news(ctrl)
    look_around(ctrl)
    assert said in news(ctrl) and "Ktoś niszczy" not in news(ctrl), "to już przeszłość"
    monkeypatch.setattr("aegis.realtime.behavior.EVIDENCE_TTL", 0.0)
    look_around(ctrl)
    with AegisController(Config(data_dir=config.data_dir)) as later:
        for one in (ctrl, later):
            assert news(one).startswith("ZAGROŻENIE") and said in news(one)
            [row] = one.suspended_rows()
            assert one.choices(row)["keep"] == "Rozumiem" and not one.choices(row)["end"]
            text = one.explain_suspended(row)
            assert "Zniszczone pliki (23)" in text and len(names_in(text)) == 8
            assert "PID" not in text and "Polecenie" not in text and "pełne skanowanie" in text
        if told_by == "polecenie":
            command = ["--data-dir", str(config.data_dir), "suspended"]
            assert cli.main([*command, "list"]) == cli.EXIT_THREATS
            assert "suspended resume 0" in (listed := capsys.readouterr().out)
            assert "nieznany program" in listed and "Zniszczone pliki (23)" in listed
            assert "suspended end PID" not in listed, "nie ma kogo"
            assert cli.main([*command, "end", "0"]) == cli.EXIT_ERROR
            assert "nie udało się ustalić" in capsys.readouterr().err
            assert cli.main([*command, "resume", "0"]) == cli.EXIT_CLEAN
        else:
            assert (ctrl if told_by == "okno" else later).resume_suspended(0).ok
        look_around(ctrl)
        for one in (ctrl, later):
            assert one.suspended_rows() == [] and "dokument" not in news(one)


def test_whoever_knows_about_it_only_hears_what_is_new(ctrl, config):
    """All that within the ten minutes in which the evidence counts."""
    destroy(ctrl, None, BILLS)
    look_around(ctrl)
    with AegisController(Config(data_dir=config.data_dir)) as elsewhere:
        assert elsewhere.resume_suspended(0).ok
        assert not elsewhere.resume_suspended(0).ok, "już o tym wiadomo"
    look_around(ctrl)
    assert "pliki" not in news(ctrl) and "dokument" not in news(ctrl)
    destroy(ctrl, None, [f"umowa{number}.pdf" for number in range(12)])
    assert "Ktoś niszczy pliki" in news(ctrl)
    look_around(ctrl)
    assert "który program zniszczył 12 dokumentów." in news(ctrl)


@pytest.mark.parametrize("number", [23, 1200])
def test_two_of_us_do_not_count_the_same_documents_twice(ctrl, config, number):
    many = [f"plik{place:04}.pdf" for place in range(number)]
    with AegisController(Config(data_dir=config.data_dir)) as terminal:
        for one in (ctrl, terminal):
            destroy(one, None, many)
            look_around(one)
        log = config.log_path.read_text(encoding="utf-8")
        assert sum(line.count(".pdf") for line in log.splitlines()) == number
        for one in (ctrl, terminal):
            [row] = one.suspended_rows()
            assert (row["lost_in_all"], len(row["lost"])) == (number, min(number, 500))


@needs_proc
@pytest.mark.parametrize("reaction", ["suspend_process", "kill_process"])
def test_what_has_been_solved_is_no_riddle_any_more(ctrl, config, program, reaction):
    """With long pauses between the documents it takes a while until the culprit is found."""
    config.behavior_action = ActionKind(reaction)
    destroy(ctrl, None, BILLS[:12])
    look_around(ctrl)
    assert "Nie udało się ustalić" in news(ctrl)
    culprit = program()
    destroy(ctrl, culprit, BILLS[12:])
    ctrl.behavior.adopt(ctrl.monitor._tracker.info(culprit.pid))       # noqa: SLF001
    verdict = ctrl.behavior.verdict_for(culprit.pid)
    verdict.program = str(culprit.script)
    ctrl.monitor._note_results(ctrl.responder.handle_process_threat(verdict))  # noqa: SLF001
    look_around(ctrl)
    assert "Nie udało się ustalić" not in news(ctrl)
    assert [row["lost_in_all"] for row in ctrl.suspended_rows()] == (
        [23] if reaction == "suspend_process" else []
    )


@needs_proc
@pytest.mark.parametrize("decision", ["koniec", "zostaje"])
def test_a_program_that_is_running_again_is_not_said_to_be_over(ctrl, program, got_away, decision):
    before = got_away()
    now = program()
    [row] = ctrl.suspended_rows()
    assert row["again"] == [now.pid] and "już nie działa" not in str(row) + news(ctrl)
    assert f"zly.py prawdopodobnie zniszczył 12 dokumentów, a teraz znowu działa (PID {now.pid})" in (
        news(ctrl)
    )
    assert ctrl.responder.left_behind() == [] and str(now.pid) in ctrl.advise_suspended(row)
    if decision == "koniec":
        assert ctrl.end_suspended(before.pid)[0].ok
        assert now.wait(5) is not None and not now.script.exists()
    else:
        assert ctrl.resume_suspended(before.pid).ok
        assert now.poll() is None and now.script.exists()
        assert ctrl.responder.is_let_go(now.pid, describe_process(now.pid).created)
    assert ctrl.suspended_rows() == [] and "zly.py" not in news(ctrl)


@needs_proc
def test_a_program_run_again_and_again_is_one_entry(ctrl, got_away):
    first, second = got_away(), got_away(bills=BILLS[8:20])
    [row] = ctrl.suspended_rows()
    assert (row["pid"], row["lost_in_all"]) == (second.pid, 20), "cztery pliki dwa razy"
    assert "20 dokumentów" in news(ctrl) and news(ctrl).count("zly.py") == 1
    assert ctrl.end_suspended(first.pid)[0].ok, "pod tym numerem użytkownik widział go wcześniej"
    assert ctrl.suspended_rows() == [] and not first.script.exists()


@needs_proc
def test_a_copy_of_the_program_is_the_same_program(ctrl, config, tmp_path, got_away):
    """Wherever it was run from, also if that was seen by an Aegis that has ended since."""
    first = got_away()
    (tmp_path / "pod").mkdir()
    copy = tmp_path / "pod" / "inna-nazwa.py"
    copy.write_bytes(first.script.read_bytes())
    with AegisController(Config(data_dir=config.data_dir)) as later:
        second = got_away("pod/inna-nazwa.py", seen_by=(later,), bills=BILLS[12:])
        [row] = later.suspended_rows()
        assert (row["name"], row["lost_in_all"]) == ("inna-nazwa.py", 23)
        assert all(result.ok for result in later.end_suspended(second.pid))
        assert not first.script.exists() and not copy.exists()
        assert later.suspended_rows() == []


@needs_proc
def test_the_wrong_one_is_cleared_when_the_right_one_is_found(ctrl, program, got_away):
    """Whoever happened to write as much at that moment ended first, and was named."""
    culprit = program("prawdziwy.py")
    record = describe_process(culprit.pid)
    time.sleep(0.05)
    innocent = got_away("kopiuje-zdjecia.py")
    ctrl.responder._left_behind[0].since += 5                          # noqa: SLF001
    assert "kopiuje-zdjecia.py" in news(ctrl)
    # It goes on.  Found guilty, he is held responsible for everything before that, too.
    ctrl.behavior.disown(innocent.pid)
    destroy(ctrl, culprit, BILLS[12:])
    ctrl.behavior.adopt(record)
    verdict = ctrl.behavior.verdict_for(culprit.pid)
    verdict.program, verdict.circumstantial = str(culprit.script), True
    assert ctrl.responder.handle_process_threat(verdict)[0].ok
    ctrl.responder.confirm(culprit.pid, beyond_doubt=False)
    assert [row["name"] for row in ctrl.suspended_rows()] == ["prawdziwy.py"]
    assert "To jednak nie kopiuje-zdjecia.py" in told(ctrl) and innocent.script.exists()


def test_records_of_an_older_version_are_still_understood(config, bus, tmp_path):
    """It knew nothing about destroyed files and those who had got away."""
    from aegis.realtime.responder import Responder

    program = tmp_path / "zly.py"
    program.write_text("pass")
    old = {
        "pid": 4321, "created": 5.0, "name": "python3", "cmdline": "python3 zly.py",
        "program": str(program), "threat_name": "Behav.EncryptInPlace", "score": 85.0,
        "severity": "high", "reasons": ["12 dokumentów"], "since": 1.0, "tree": {"4321": 5.0},
        "presumed": False, "proven": False, "woken": 0, "woken_at": 0.0, "formerly": [],
        "wakes": [], "companion": False, "decided": False, "remarks": [], "content": "",
        "copies": [], "examiner": None,
    }
    (config.data_dir / "suspended.json").write_text(json.dumps(
        {"boot": boot_id(), "suspended": [], "left_behind": [old], "cleared": [[1, 2.0]]}
    ))
    [record] = Responder(config, bus, None).left_behind()
    assert (record.pid, record.lost, record.lost_in_all, record.is_certain) == (4321, [], 0, True)
