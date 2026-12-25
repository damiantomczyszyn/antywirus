"""Settings on disk: what is written, what can be read back, and by whom."""

from __future__ import annotations

import os

from aegis.config import Config


# --------------------------------------------------------------------------
# Writing and reading
# --------------------------------------------------------------------------
def test_an_excluded_name_that_is_not_utf8_is_remembered(config, tmp_path) -> None:
    folder = os.fsdecode(os.fsencode(tmp_path) + "/ściągnięte".encode("iso-8859-2"))
    config.excluded_paths = [folder, str(tmp_path / "zażółć 🎄")]
    config.save()
    assert Config.load(config.config_path).excluded_paths == config.excluded_paths
