"""Settings on disk: what is written, what can be read back, and by whom."""

from __future__ import annotations

import json
import os

import pytest

from aegis.config import Config
from aegis.models import ActionKind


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
        ("theme", 7), ("data_dir", None),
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
