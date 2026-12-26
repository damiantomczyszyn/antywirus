"""Settings on disk: what is written, what can be read back, and by whom."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from aegis.config import Config
from aegis.core.scanner import Scanner
from aegis.core.signatures import SignatureDB
from aegis.models import ActionKind

ROOT = Path(__file__).resolve().parents[1]
GOOD, OTHER = "a" * 64, "b" * 64


# --------------------------------------------------------------------------
# Writing and reading
# --------------------------------------------------------------------------
def test_an_excluded_name_that_is_not_utf8_is_remembered(config, tmp_path) -> None:
    folder = os.fsdecode(os.fsencode(tmp_path) + "/ściągnięte".encode("iso-8859-2"))
    config.excluded_paths = [folder, str(tmp_path / "zażółć 🎄")]
    config.save()
    assert Config.load(config.config_path).excluded_paths == config.excluded_paths


@pytest.mark.parametrize("content", ["[]", "null", "17", '"tekst"', "{", ""])
def test_a_settings_file_without_settings_means_defaults(config, content) -> None:
    config.config_path.write_text(content)
    loaded = Config.load(config.config_path)
    loaded.data_dir = config.data_dir
    assert loaded == Config(data_dir=config.data_dir)


@pytest.mark.parametrize(
    "name, value",
    [
        ("trusted_files", None), ("excluded_names", None), ("max_file_size", None),
        ("max_file_size", -1), ("scan_threads", "x"), ("scan_threads", True),
        ("use_scan_cache", "false"), ("behavior_entropy_threshold", float("nan")),
        ("realtime_paths", "/dom"), ("feed_api_keys", []), ("realtime_action", "sandbox"),
        ("theme", 7), ("data_dir", None), ("update_interval_hours", 10**400),
    ],
)
def test_a_value_that_cannot_be_used_costs_nothing_but_itself(config, name, value) -> None:
    """One slip of the pen used to throw all settings away, or to break every scan."""
    config.excluded_paths = ["/dom/maszyny wirtualne"]
    config.behavior_action = ActionKind.REPORT
    config.archive_max_depth = 0
    config.save()
    saved = json.loads(config.config_path.read_text())
    config.config_path.write_text(json.dumps({**saved, name: value}))

    loaded = Config.load(config.config_path)
    assert loaded.excluded_paths == ["/dom/maszyny wirtualne"]
    assert loaded.behavior_action is ActionKind.REPORT and loaded.archive_max_depth == 0
    if name != "data_dir":
        assert getattr(loaded, name) == getattr(Config(data_dir=config.data_dir), name)


def test_only_what_is_wrong_in_a_list_is_left_out(config) -> None:
    config.config_path.write_text(json.dumps({"excluded_paths": ["/a", None, 5, "/b"]}))
    assert Config.load(config.config_path).excluded_paths == ["/a", "/b"]


FORMER = [
    "__pycache__", ".git", ".hg", ".svn", "node_modules", ".venv", "venv", ".mypy_cache",
    ".pytest_cache", ".ruff_cache", "site-packages", "/proc", "/sys", "/dev", "/run", "/snap",
]


def test_folders_nobody_has_excluded_are_not_left_out_any_more(config) -> None:
    """The former default stands in every settings file there is.  It was no decision."""
    config.config_path.write_text(json.dumps({"excluded_names": FORMER, "theme": "light"}))
    loaded = Config.load(config.config_path)
    assert loaded.excluded_names == [] and loaded.theme == "light"
    assert not loaded.is_excluded("/dom/projekt/venv/x.py", below="/dom")
    assert loaded.is_excluded("/proc/1/maps", below="/")
    loaded.save()
    assert json.loads(config.config_path.read_text())["excluded_names"] == []


@pytest.mark.parametrize("names", [[*FORMER, "build"], FORMER[:-1], ["node_modules"]])
def test_folders_somebody_has_excluded_still_are(config, names) -> None:
    config.config_path.write_text(json.dumps({"excluded_names": names}))
    loaded = Config.load(config.config_path)
    loaded.save()
    assert Config.load(config.config_path).excluded_names == names
    assert loaded.is_excluded("/dom/projekt/node_modules/x.js", below="/dom")


# --------------------------------------------------------------------------
# Several processes: each of them has a Config of its own
# --------------------------------------------------------------------------
@pytest.fixture()
def window(config) -> Config:
    config.save()
    return Config.load(config.config_path)


@pytest.fixture()
def terminal(window) -> Config:
    return Config.load(window.config_path)


def test_trust_given_in_one_process_counts_in_the_others(window, terminal, tmp_path, eicar_bytes):
    """A file restored in the terminal was taken away again by the window."""
    target = tmp_path / "moje.com"
    target.write_bytes(eicar_bytes)
    with SignatureDB(None) as db:
        guard = Scanner(db, window)
        verdict = guard.scan_file(target)
        assert verdict.is_threat and not verdict.trusted

        terminal.trusted_files.append(verdict.sha256)
        terminal.save()
        assert guard.scan_file(target).trusted
        assert guard.scan_file(target, data=eicar_bytes).trusted, "tak pyta ochrona"

        terminal.trusted_files.clear()                       # and it can be withdrawn
        terminal.save()
        assert guard.scan_file(target).is_threat


def test_an_exclusion_made_in_one_process_counts_in_the_others(window, terminal, tmp_path) -> None:
    folder, inside = str(tmp_path / "maszyny"), str(tmp_path / "maszyny" / "dysk.img")
    assert not window.is_excluded(inside)
    terminal.excluded_paths.append(folder)
    terminal.save()
    assert window.is_excluded(inside)
    assert folder in window.exclusions()[1]
    terminal.excluded_paths.remove(folder)
    terminal.save()
    assert not window.is_excluded(inside)


def test_saving_does_not_undo_what_another_process_has_saved(window, terminal) -> None:
    terminal.trusted_files.append(GOOD)
    terminal.excluded_paths.append("/dom/maszyny")
    terminal.realtime_paths.append("/dom/projekty")
    terminal.feed_api_keys["abuse.ch"] = "klucz"
    terminal.scan_threads = 7
    terminal.save()

    window.theme = "light"
    window.trusted_files.append(OTHER)
    window.realtime_paths.append("/dom/zdjecia")
    window.save()

    saved = Config.load(window.config_path)
    assert saved.theme == "light" and saved.scan_threads == 7
    assert set(saved.trusted_files) == {GOOD, OTHER}
    assert saved.excluded_paths == ["/dom/maszyny"]
    assert saved.realtime_paths[-2:] == ["/dom/projekty", "/dom/zdjecia"]
    assert saved.abuse_ch_key == "klucz"
    # Whoever has saved knows the settings as they are now, and the next time does not
    # take what somebody else has changed for a change of its own.
    assert (window.scan_threads, window.excluded_paths) == (7, ["/dom/maszyny"])
    assert set(window.trusted_files) == {GOOD, OTHER}
    window.save()
    assert Config.load(window.config_path) == saved


def test_a_setting_put_back_stays_as_it_was_put(window, terminal) -> None:
    window.scan_threads = 9
    window.trusted_files += [GOOD, OTHER]
    window.save()
    window.scan_threads = 4                                    # the default, on purpose
    window.trusted_files.remove(GOOD)
    window.save()
    saved = Config.load(window.config_path)
    assert (saved.scan_threads, saved.trusted_files) == (4, [OTHER])


def test_what_has_not_been_saved_yet_is_not_forgotten(window, terminal) -> None:
    """Hearing about somebody else's decision must not cost me mine."""
    window.trusted_files.append(GOOD)
    terminal.trusted_files.append(OTHER)
    terminal.save()
    window.is_excluded("/cokolwiek")
    assert set(window.trusted_files) == {GOOD, OTHER}
    window.save()
    assert set(Config.load(window.config_path).trusted_files) == {GOOD, OTHER}


def test_what_is_decided_about_sources_counts_in_all_processes(window, terminal) -> None:
    """A list switched on in the window was unknown to the ``aegis realtime`` next to it, which
    did all the updating - with the sources and keys of the day it had been started."""
    terminal.feeds_enabled.remove("github_curated")
    terminal.feeds_enabled.append("urlhaus_online")
    terminal.feeds_declined.append("threatfox_recent")
    terminal.abuse_ch_key = "klucz"
    terminal.auto_update_on_start = False
    terminal.update_interval_hours = 6.0
    terminal.scan_threads = 7
    terminal.save()
    window.refresh()
    assert window.feeds_enabled == ["builtin", "feodo_ipblocklist", "urlhaus_online"]
    assert (window.feeds_declined, window.abuse_ch_key) == (["threatfox_recent"], "klucz")
    assert (window.auto_update_on_start, window.update_interval_hours) == (False, 6.0)
    assert window.scan_threads == 4, "to obowiązuje od następnego uruchomienia"

    terminal.abuse_ch_key = ""                                 # and it can be withdrawn
    terminal.save()
    window.refresh()
    assert window.feed_api_keys == {}


def test_a_source_switched_here_and_another_one_there(window, terminal) -> None:
    window.feeds_enabled.append("urlhaus_online")              # not saved yet
    window.update_interval_hours = 12.0
    terminal.feeds_enabled += ["feodo_aggressive"]
    terminal.feeds_enabled.remove("github_curated")
    terminal.feed_api_keys["abuse.ch"] = "klucz"
    terminal.save()
    window.refresh()
    window.save()
    saved = Config.load(window.config_path)
    assert set(saved.feeds_enabled) == {
        "builtin", "feodo_ipblocklist", "feodo_aggressive", "urlhaus_online"
    }
    assert (saved.update_interval_hours, saved.abuse_ch_key) == (12.0, "klucz")


@pytest.mark.parametrize("trouble", ["brak pliku", "nie json", "katalog"])
def test_a_file_that_cannot_be_read_withdraws_nothing(window, trouble) -> None:
    window.trusted_files.append(GOOD)
    window.excluded_paths.append("/dom/maszyny")
    window.save()
    window.config_path.unlink()
    if trouble == "nie json":
        window.config_path.write_text("{uciete")
    elif trouble == "katalog":
        window.config_path.mkdir()
    assert window.is_excluded("/dom/maszyny/x")
    assert window.trusted_files == [GOOD]
    if trouble != "katalog":
        window.save()
        assert Config.load(window.config_path) == window
    if trouble == "nie json":
        assert "{uciete" in (window.data_dir / "config.json.broken").read_text()


def test_settings_of_a_newer_version_survive(window) -> None:
    saved = json.loads(window.config_path.read_text())
    window.config_path.write_text(json.dumps({**saved, "nowosc": {"a": 1}}))
    window.theme = "light"
    window.save()
    assert json.loads(window.config_path.read_text())["nowosc"] == {"a": 1}


def test_asking_costs_one_look_at_the_disk(window, monkeypatch) -> None:
    """The scanner asks for every single file."""
    looks: list[str] = []
    real_stat, real_open = os.stat, open

    def stat(path, *args, **kwargs):
        looks.append(f"stat {path}")
        return real_stat(path, *args, **kwargs)

    def opened(path, *args, **kwargs):
        looks.append(f"open {path}")
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(os, "stat", stat)
    monkeypatch.setattr("builtins.open", opened)
    for ask in (lambda: window.is_trusted(GOOD), lambda: window.is_excluded("/dom/x", "/dom")):
        ask()
        looks.clear()
        ask()
        assert len([look for look in looks if "config.json" in look]) == 1


DECIDE = """
import sys
sys.path.insert(0, sys.argv[1])
from aegis.config import Config
for number in range(15):
    config = Config.load(sys.argv[2])
    config.trusted_files.append(f"{sys.argv[3]}{number}")
    config.save()
"""


def test_processes_that_decide_at_the_same_time_are_all_heard(window) -> None:
    deciders = [
        subprocess.Popen([sys.executable, "-c", DECIDE, str(ROOT), str(window.config_path), name])
        for name in "abc"
    ]
    assert [decider.wait(60) for decider in deciders] == [0, 0, 0]
    expected = {f"{name}{number}" for name in "abc" for number in range(15)}
    assert set(Config.load(window.config_path).trusted_files) == expected
