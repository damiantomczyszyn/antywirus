"""In what order are the documents from before looked at, and for how long?"""

from __future__ import annotations

import os
import threading
import time
from types import SimpleNamespace

import pytest

from aegis.realtime import before as module
from aegis.realtime.before import Before, is_elsewhere


def looked_at(before: Before, fine=lambda path: True, **how) -> list[str]:
    """Which files, in this order?"""
    seen: list[str] = []

    def is_fine(path: str) -> bool:
        seen.append(os.path.basename(path))
        return fine(path)

    before.go_through(is_fine, how.pop("stop", threading.Event()), gently=how.pop("gently", False))
    return seen


def test_the_latest_of_each_kind_comes_first(tmp_path):
    before = Before()
    before.note(str(tmp_path / "a"), [("stary.txt", 1.0), ("nowy.txt", 9.0), ("spis.json", 3.0)])
    before.note(str(tmp_path / "b"), [("umowa.docx", 5.0), ("umowa2.DOCX", 4.0), ("dane", 8.0)])
    assert looked_at(before) == ["nowy.txt", "umowa.docx", "spis.json", "umowa2.DOCX", "stary.txt"]


def test_where_one_is_bad_the_others_are_looked_at_next(tmp_path):
    before = Before()
    for name in ("a.json", "b.json", "c.json", "obok.txt"):
        (tmp_path / name).touch()
    before.note(str(tmp_path), [("a.json", 9.0), ("b.json", 2.0), ("c.json", 1.0), ("obok.txt", 3.0)])
    before.note(str(tmp_path / "gdzie indziej"), [("d.json", 8.0)])
    seen = looked_at(before, fine=lambda path: not path.endswith("a.json"))
    assert seen[0] == "a.json" and set(seen[1:3]) == {"b.json", "c.json"}
    assert sorted(seen[3:]) == ["d.json", "obok.txt"], "żaden dwa razy"


def test_also_those_there_was_no_room_for(tmp_path, monkeypatch):
    monkeypatch.setattr(module, "MOST", 3)
    before = Before()
    names = [f"{number}.txt" for number in range(20)]
    for name in names:
        (tmp_path / name).touch()
    before.note(str(tmp_path), [(name, float(number)) for number, name in enumerate(names)])
    assert looked_at(before) == ["19.txt", "18.txt", "17.txt"]
    before.note(str(tmp_path), [(name, float(number)) for number, name in enumerate(names)])
    assert sorted(looked_at(before, fine=lambda path: False)) == sorted(names)


def test_there_is_an_end_to_it(tmp_path, monkeypatch):
    """A slow drive would be busy for hours."""
    monkeypatch.setattr(module, "_MOST_WORK_SEC", 0.05)
    before = Before()
    before.note(str(tmp_path), [(f"{number}.txt", 1.0) for number in range(100)])

    def slowly(path: str) -> bool:
        time.sleep(0.01)
        return True

    assert 3 <= len(looked_at(before, slowly)) <= 6


def test_the_computer_is_there_for_others(tmp_path):
    before, pauses = Before(), []
    before.note(str(tmp_path), [(f"{number}.txt", 1.0) for number in range(5)])

    def slowly(path: str) -> bool:
        time.sleep(0.01)
        return True

    stop = SimpleNamespace(wait=lambda pause: pauses.append(pause) or len(pauses) == 3)
    assert len(looked_at(before, slowly, stop=stop, gently=True)) == 3, "ochrona wyłączona"
    assert all(pause >= 0.09 for pause in pauses)


@pytest.mark.parametrize("stat, elsewhere", [
    (SimpleNamespace(), False),
    (SimpleNamespace(st_file_attributes=0x20), False),
    (SimpleNamespace(st_file_attributes=0x400020), True),
    (SimpleNamespace(st_flags=0), False),
    (SimpleNamespace(st_flags=0x40000000), True),
], ids=["linux", "windows", "onedrive", "mac", "icloud"])
def test_what_is_in_the_cloud_only(stat, elsewhere):
    assert is_elsewhere(stat) is elsewhere
