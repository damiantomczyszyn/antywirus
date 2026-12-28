"""The antivirus as pip installs it."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PROJECT = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
PARTS = {
    path.relative_to(ROOT).as_posix()
    for path in (ROOT / "aegis").rglob("*") if path.is_file() and "__pycache__" not in path.parts
}
COMMANDS = dict(re.findall(r'^(aegis\S*) = "(\S+)"$', PROJECT, re.M))


def test_nothing_outside_of_the_folder_is_needed() -> None:
    """pip does not look there.  A mention of the README next to it was the end of
    ``pip install ./antivirus``."""
    assert ".." not in PROJECT
    assert COMMANDS.keys() == {"aegis", "aegis-gui"}


def test_every_part_of_the_program_is_named() -> None:
    """What is not in the list is left out without a word."""
    named = re.search(r"^packages = \[(.*?)\]", PROJECT, re.M | re.S)[1]
    folders = {part.rpartition("/")[0].replace("/", ".") for part in PARTS if part.endswith(".py")}
    assert set(re.findall(r'"([^"]+)"', named)) == folders
    others = {part for part in PARTS if not part.endswith(".py")}
    assert others == {"aegis/data/signatures_baseline.json"} and 'aegis = ["data/*.json"]' in PROJECT


@pytest.fixture(scope="module")
def installed(tmp_path_factory) -> Path:
    """The folder that would be put among the other packages."""
    pytest.importorskip("setuptools", reason="bez setuptools nie da się zbudować paczki")
    source, place = tmp_path_factory.mktemp("antivirus"), tmp_path_factory.mktemp("site-packages")
    source.with_name("README.md").write_text("Obok, jak w repozytorium.", encoding="utf-8")
    shutil.copy(ROOT / "pyproject.toml", source)
    shutil.copytree(ROOT / "aegis", source / "aegis", ignore=shutil.ignore_patterns("__pycache__"))
    done = subprocess.run(
        [sys.executable, "-c", "from setuptools import setup; setup()", "-q",
         "egg_info", "build_py", "--build-lib", str(place)],
        cwd=source, capture_output=True, text=True, timeout=60,
    )
    assert done.returncode == 0, done.stderr
    return place


def run(installed: Path, code: str, *arguments: object) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-c", code, *map(str, arguments)], cwd=installed.parent,
        env={**os.environ, "PYTHONPATH": str(installed), "PYTHONIOENCODING": "utf-8"},
        capture_output=True, text=True, encoding="utf-8", timeout=60,
    )


def test_an_installed_copy_is_complete(installed) -> None:
    there = {path.relative_to(installed).as_posix() for path in installed.rglob("*") if path.is_file()}
    assert there == PARTS


def test_both_commands_start(installed, tmp_path, eicar_bytes) -> None:
    (tmp_path / "e.com").write_bytes(eicar_bytes)
    for name, arguments, code, answer in (
        ("aegis", ("--data-dir", tmp_path / "dane", "scan", tmp_path / "e.com"), 1, "EICAR"),
        ("aegis-gui", ("--help",), 0, "--data-dir"),
    ):
        module, function = COMMANDS[name].split(":")
        done = run(installed, f"import sys; from {module} import {function}; sys.exit({function}())", *arguments)
        assert done.returncode == code and answer in done.stdout, done.stdout + done.stderr


def test_the_helper_processes_start_as_well(installed, tmp_path, eicar_bytes) -> None:
    """They are started as a file, which nobody imports and so nobody would miss."""
    (tmp_path / "e.com").write_bytes(eicar_bytes)
    code = (
        "import sys; from pathlib import Path\n"
        "from aegis.config import Config; from aegis.core.helpers import LAUNCHER, Helpers\n"
        "from aegis.core.signatures import SignatureDB\n"
        "config = Config(data_dir=Path(sys.argv[1])); config.ensure_dirs()\n"
        "SignatureDB(config.db_path).close(); helpers = Helpers(config, config.db_path)\n"
        "print(LAUNCHER, helpers.look_into(sys.argv[2]).threat_name); helpers.close()\n"
    )
    done = run(installed, code, tmp_path / "dane", tmp_path / "e.com")
    launcher = installed.resolve() / "aegis" / "core" / "_helper.py"
    assert done.stdout.split() == [str(launcher), "Sim.Eicar.TestFile"], done.stderr
