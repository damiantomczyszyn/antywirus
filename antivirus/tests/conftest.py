"""Make the ``aegis`` package importable without installing it, plus shared fixtures."""

from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pytest  # noqa: E402

from aegis.config import Config  # noqa: E402
from aegis.events import EventBus  # noqa: E402

EICAR = "".join((
    r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR",         # in two pieces, also once compiled,
    r"-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",       # or every antivirus would take this away
)).encode()


def process_state(pid: int) -> str:
    """``T`` stopped, ``Z`` over but not collected yet, "" gone, anything else running.

    Without psutil, or the tests could not run where the product claims to need nothing.
    """
    try:
        with open(f"/proc/{pid}/stat", encoding="utf-8", errors="replace") as handle:
            return handle.read().rsplit(")", 1)[1].split()[0]
    except (OSError, IndexError):
        if os.path.isdir("/proc/self"):
            return ""
    import psutil

    try:
        return {"stopped": "T", "zombie": "Z"}.get(psutil.Process(pid).status(), "S")
    except psutil.NoSuchProcess:
        return ""


@pytest.fixture(autouse=True)
def without_a_key(monkeypatch) -> None:
    """Whoever runs these tests may have one in the environment, where the README says it may be."""
    for name in list(os.environ):
        if name.startswith("AEGIS_") and name.endswith("_KEY"):
            monkeypatch.delenv(name)


@pytest.fixture()
def bus() -> EventBus:
    return EventBus()


@pytest.fixture()
def config(tmp_path) -> Config:
    """A Config rooted in a throwaway directory - never touches the real ~/.aegis."""
    cfg = Config(data_dir=tmp_path / "aegis-data")
    cfg.realtime_paths = [str(tmp_path / "watched")]
    (tmp_path / "watched").mkdir(parents=True, exist_ok=True)
    cfg.ensure_dirs()
    return cfg


@pytest.fixture()
def eicar_bytes() -> bytes:
    return EICAR
