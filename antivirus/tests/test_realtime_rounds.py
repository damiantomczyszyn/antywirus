"""Going through the folders without being told what has changed.

Nothing here waits: time only passes when a test says so.
"""

from __future__ import annotations

import os
import random
import shutil
import stat
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from aegis.realtime import patrol
from aegis.realtime import rounds as module
from aegis.realtime.rounds import News, Rounds


class Clock:
    """Time that is spent on purpose, as if on a slow disk."""

    def __init__(self) -> None:
        self.wall, self.steady = time.time() + 1.0, 100.0

    def time(self) -> float:
        return self.wall

    def monotonic(self) -> float:
        return self.steady

    def go_on(self, seconds: float) -> None:
        self.wall += seconds
        self.steady += seconds


@pytest.fixture()
def clock(monkeypatch) -> Clock:
    clock = Clock()
    monkeypatch.setattr(module, "time", clock)
    return clock


class Tree:
    """A folder with a few hundred documents, and somebody going through it."""

    def __init__(self, top: Path, clock: Clock, follow: bool = False, **settings) -> None:
        self.top, self.clock, self.follow = top, clock, follow
        self.read: list[str] = []            # folders that were read,
        self.slowness = 0.0                  # each of them this slowly,
        self.slow: dict[str, float] = {}     # unless it is one of these
        self.left_out: set[str] = set()
        self.rounds = Rounds(self._read, follow=follow, **settings)

    def _read(self, folder: str) -> tuple[list, list]:
        name = os.path.relpath(folder, self.top)
        self.read.append(name)
        self.clock.go_on(self.slow.get(name, self.slowness))
        entries = [entry for entry in os.scandir(folder) if entry.name not in self.left_out]
        return (
            [entry for entry in entries if entry.is_file(follow_symlinks=self.follow)],
            [entry.name for entry in entries if entry.is_dir(follow_symlinks=self.follow)],
        )

    def fill(self, *names: str, content: str = "treść") -> None:
        for name in names:
            path = self.top / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
            os.utime(path, (self.clock.time(),) * 2)

    def move(self, old: str, new: str) -> None:
        (self.top / new).parent.mkdir(parents=True, exist_ok=True)
        (self.top / old).rename(self.top / new)
        self.changed(old, new)

    def changed(self, *names: str) -> None:
        """Something has just come into the folders of these files, or gone."""
        for name in names:
            for folder in (self.top / name).parents[: len(Path(name).parts)]:
                os.utime(folder, (self.clock.time(),) * 2)

    def many(self, folders: int, files: int = 3) -> list[str]:
        names = [f"f{folder:03d}/d{file}.txt" for folder in range(folders) for file in range(files)]
        self.fill(*names)
        return names

    def order(self) -> list[str]:
        """The folders, one after the other as somebody else would go through them."""
        return [os.path.relpath(folder, self.top) for folder, _below, _files in os.walk(self.top)]

    def look(self, seconds: float | None = None) -> dict[str, list]:
        self.read.clear()
        news = self.rounds.look() if seconds is None else self.rounds.look(seconds)
        return self.plain(news)

    def plain(self, news: News) -> dict[str, list]:
        """What there is to say, with paths below the top."""

        def short(path: str) -> str:
            return os.path.relpath(path, self.top)

        said = {
            "folders": [(short(old), short(new)) for old, new in news.folders],
            "moved": [(short(old), short(new)) for old, new, _stamp in news.moved],
            "gone": sorted(map(short, news.gone)),
        }
        for kind in ("found", "new", "changed", "touched"):
            said[kind] = sorted(short(path) for path, _stamp in getattr(news, kind))
        return {kind: what for kind, what in said.items() if what}


@pytest.fixture()
def tree(tmp_path, clock) -> Tree:
    top = tmp_path / "pilnowany"
    top.mkdir()
    tree = Tree(top, clock)
    tree.rounds.add(str(top))
    return tree


# --------------------------------------------------------------------------
# What is different
# --------------------------------------------------------------------------
def test_what_was_there_before_is_no_news(tree):
    tree.fill("a.txt", "x/b.txt")
    news = tree.rounds.look()
    assert tree.plain(news) == {}
    a, b = ((tree.top / name).stat() for name in ("a.txt", "x/b.txt"))
    assert sorted((os.path.basename(folder), files) for folder, files in news.listed) == [
        ("pilnowany", {"a.txt": (a.st_size, a.st_mtime_ns)}),
        ("x", {"b.txt": (b.st_size, b.st_mtime_ns)}),
    ]
    assert tree.look() == {}


def test_each_kind_of_change_is_told_apart(tree):
    tree.fill("stary.txt", "x/usuniety.txt", "x/zmieniony.txt", "x/dotkniety.txt", "x/prawa.txt")
    tree.look()
    tree.fill("nowy.txt", "y/z/nowy.txt")
    tree.fill("x/zmieniony.txt", content="coś innego")
    (tree.top / "x/usuniety.txt").unlink()
    info = os.stat(tree.top / "x/dotkniety.txt")
    tree.fill("x/dotkniety.txt", content="7 bytes")      # as long as before
    os.utime(tree.top / "x/dotkniety.txt", ns=(info.st_atime_ns, info.st_mtime_ns))
    os.chmod(tree.top / "x/prawa.txt", 0o600)
    assert tree.look() == {
        "new": ["nowy.txt", "y/z/nowy.txt"], "changed": ["x/zmieniony.txt"],
        "gone": ["x/usuniety.txt"], "touched": ["x/dotkniety.txt"],
    }
    assert tree.look() == {}


def test_a_folder_that_is_gone_takes_everything_along(tree):
    tree.fill("x/a.txt", "x/y/b.txt", "zostaje.txt")
    tree.look()
    shutil.rmtree(tree.top / "x")
    assert tree.look() == {"gone": ["x/a.txt", "x/y/b.txt"]}
    assert tree.look() == {}


def test_what_cannot_be_read_right_now_is_not_gone(tree, monkeypatch):
    tree.fill("x/a.txt", "x/y/b.txt")
    tree.look()
    real = tree.rounds._read                                         # noqa: SLF001

    def refusing(folder: str):
        if folder.endswith("x"):
            raise PermissionError(13, "nie wolno")
        return real(folder)

    monkeypatch.setattr(tree.rounds, "_read", refusing)
    assert tree.look() == {}
    monkeypatch.undo()
    assert tree.look() == {}


def test_nor_is_a_file_nobody_may_ask_about(tree, monkeypatch):
    tree.fill("x/a.txt", "x/b.txt")
    tree.look()
    real = tree.rounds._read                                         # noqa: SLF001

    def refuse(**_how):
        raise PermissionError(13, "nie wolno")

    def locked(folder: str):
        files, folders = real(folder)
        return [SimpleNamespace(name=entry.name, stat=refuse) for entry in files], folders

    monkeypatch.setattr(tree.rounds, "_read", locked)
    assert tree.look() == {}
    monkeypatch.undo()
    assert tree.look() == {}


def test_a_folder_that_is_to_be_left_out_from_now_on_is_not_gone(tree):
    tree.fill("x/a.txt", "x/y/b.txt")
    tree.look()
    tree.left_out.add("x")
    assert tree.look() == {}


def test_moving_a_folder_changes_nothing_in_it(tree):
    tree.fill("x/a.txt", "x/y/b.txt", "z/c.txt")
    tree.look()
    (tree.top / "x").rename(tree.top / "z/nowy")
    tree.fill("z/nowy/y/dopisany.txt")
    assert tree.look() == {"folders": [("x", "z/nowy")], "new": ["z/nowy/y/dopisany.txt"]}
    assert tree.look() == {}


def test_nor_does_moving_a_file(tree):
    tree.fill("x/a.txt", "x/b.txt", "y/c.txt")
    tree.look()
    (tree.top / "x/a.txt").rename(tree.top / "y/przeniesiony.txt")
    (tree.top / "x/b.txt").rename(tree.top / "y/zmieniony.txt")
    tree.fill("y/zmieniony.txt", content="coś innego")
    assert tree.look() == {
        "moved": [("x/a.txt", "y/przeniesiony.txt")], "new": ["y/zmieniony.txt"],
        "gone": ["x/b.txt"],
    }


def test_another_folder_with_the_same_number_is_another_one(tree, monkeypatch):
    """Numbers are given out again as soon as they are free."""
    tree.fill("x/a.txt")
    tree.look()
    old = os.stat(tree.top / "x")
    shutil.rmtree(tree.top / "x")
    tree.clock.go_on(1)
    tree.fill("inny/b.txt")
    real, new = os.stat, os.stat(tree.top / "inny")

    def same_number(path, *args, **kwargs):
        info = real(path, *args, **kwargs)
        if info.st_ino != new.st_ino:
            return info
        return os.stat_result((info[0], old.st_ino, *info[2:]), {
            "st_mtime_ns": info.st_mtime_ns, "st_ctime_ns": info.st_ctime_ns,
        })

    monkeypatch.setattr(module.os, "stat", same_number)
    assert tree.look() == {"new": ["inny/b.txt"], "gone": ["x/a.txt"]}


def plug_in(monkeypatch, top: Path) -> int:
    """From now on everything in there that is called "dysk" is on another device.  Which?"""
    real, home = os.stat, top.stat().st_dev

    def on_a_drive(path, *args, **kwargs):
        info = real(path, *args, **kwargs)
        if "dysk" not in str(path):
            return info
        return os.stat_result((*info[:2], home + 1, *info[3:]), {
            "st_mtime_ns": info.st_mtime_ns, "st_ctime_ns": info.st_ctime_ns,
        })

    monkeypatch.setattr(module.os, "stat", on_a_drive)
    return home + 1


def test_what_is_on_a_drive_need_not_be_new(tree, monkeypatch):
    """It may have been there for years.  The folder it is plugged in at was empty."""
    tree.fill("a.txt")
    (tree.top / "dysk").mkdir()
    tree.look()
    plug_in(monkeypatch, tree.top)
    tree.fill("dysk/b.gpg", "dysk/x/c.gpg", "nowy.txt")
    news = tree.rounds.look()
    assert tree.plain(news) == {"found": ["dysk/b.gpg", "dysk/x/c.gpg"], "new": ["nowy.txt"]}
    assert [list(files) for _folder, files in news.listed] == [["b.gpg"], ["c.gpg"]]
    monkeypatch.undo()
    shutil.rmtree(tree.top / "dysk")
    (tree.top / "dysk").mkdir()
    monkeypatch.setattr(module, "time", tree.clock)
    assert tree.look() == {}, "wyjęty, a nie skasowany"


def test_what_is_on_a_network_drive_is_not_fetched(tree, monkeypatch):
    """It is not news just because the drive is.  A document that is lost there is a loss."""
    tree.fill("a.txt")
    (tree.top / "dysk").mkdir()
    tree.look()
    far = plug_in(monkeypatch, tree.top)
    monkeypatch.setattr(tree.rounds, "_far", lambda device: device == far)
    tree.fill("dysk/b.odt", "dysk/x/c.odt")
    news = tree.rounds.look()
    assert tree.plain(news) == {}
    assert sorted(list(files) for _folder, files in news.listed) == [["b.odt"], ["c.odt"]]
    tree.fill("dysk/x/c.odt", content="a to już tak")
    (tree.top / "dysk" / "b.odt").unlink()
    assert tree.look() == {"changed": ["dysk/x/c.odt"], "gone": ["dysk/b.odt"]}


def test_what_can_be_seen_in_other_folders_as_well_is_no_news(tree, monkeypatch):
    """Docker shows each container's files in a folder, put together from others."""
    tree.fill("a.txt")
    (tree.top / "dysk").mkdir()
    tree.look()
    view = plug_in(monkeypatch, tree.top)
    monkeypatch.setattr(tree.rounds, "_view", lambda device: device == view, raising=False)
    tree.fill("dysk/b.odt", "dysk/x/c.odt", "nowy dysk/d.odt")
    news = tree.rounds.look()
    assert tree.plain(news) == {}
    listed = sorted(list(files) for _folder, files in news.listed)
    assert listed == [["b.odt"], ["c.odt"], ["d.odt"]]
    tree.fill("dysk/x/c.odt", content="a to już tak")
    (tree.top / "dysk" / "b.odt").unlink()
    assert tree.look() == {"changed": ["dysk/x/c.odt"], "gone": ["dysk/b.odt"]}


def test_a_folder_that_was_out_of_reach_is_found_again(tree):
    tree.fill("a.txt", "x/b.txt", "y/c.txt")
    tree.look()
    tree.rounds.drop(str(tree.top))
    assert tree.look() == {"found": ["a.txt", "x/b.txt", "y/c.txt"]}
    (tree.top / "x" / "b.txt").unlink()
    tree.rounds.drop(str(tree.top / "x"))
    tree.rounds.drop(str(tree.top / "y"), look=False)
    tree.fill("x/z/inny.txt")
    assert tree.look(0.02) == {"found": ["x/z/inny.txt"]}, "tylko tam coś się podziało"


def test_a_folder_may_be_none_of_our_business_any_more(tree, tmp_path):
    """The kernel has got room for it."""
    other = Tree(tmp_path / "inny", tree.clock)
    other.fill("b.txt", "x/c.txt")
    tree.fill("a.txt")
    tree.rounds.add(str(other.top))
    tree.look()
    tree.rounds.remove(str(other.top))
    assert tree.rounds.roots == [str(tree.top)]
    shutil.rmtree(other.top)
    tree.fill("a.txt", content="zmieniony")
    assert tree.look() == {"changed": ["a.txt"]}


def test_changed_while_nobody_had_looked_yet(tmp_path, clock):
    """Going through everything for the first time takes a while, and protection is on."""
    top = tmp_path / "pilnowany"
    tree = Tree(top, clock, since=clock.time())
    tree.fill("stary.txt", "w-trakcie.txt")
    for name, seconds in (("stary.txt", -5), ("w-trakcie.txt", 5)):
        os.utime(top / name, (clock.time() + seconds,) * 2)
    tree.rounds.add(str(top))
    assert tree.look() == {"new": ["w-trakcie.txt"]}


# --------------------------------------------------------------------------
# With many files
# --------------------------------------------------------------------------
@pytest.fixture()
def big(tree) -> Tree:
    """Going through all of it takes a second."""
    tree.many(1000, files=1)
    tree.slowness = 0.001
    tree.look()
    tree.clock.go_on(1000)
    assert tree.look(0.1) == {}
    while tree.rounds.pause == 0:
        tree.look(0.1)
    return tree


def test_it_takes_a_tenth_of_the_time_at_most(big):
    """However many files there are, and however much happens."""
    began, spent = big.clock.steady, 0.0
    for step in range(500):
        started = big.clock.steady
        big.fill(f"f{step % 1000:03d}/d0.txt", content="x" * step)
        big.look(0.1)
        spent += big.clock.steady - started
        big.clock.go_on(max(0.05, big.rounds.pause))
    share = spent / (big.clock.steady - began)
    assert 0.05 < share <= 0.11


def test_new_files_are_noticed_long_before_everything_has_been_gone_through(big):
    big.fill("f150/nowy.txt", "f151/gleboko/nowy.txt")
    os.utime(big.top / "f150")               # by now it is long after the last look
    big.clock.go_on(big.rounds.pause + 1)
    assert big.look(0.1) == {"new": ["f150/nowy.txt", "f151/gleboko/nowy.txt"]}
    assert big.read[:3] == ["f150", "f151", "f151/gleboko"]
    assert len(big.read) < 100, "nie wszystkie tysiąc"


def test_whoever_goes_through_the_folders_is_followed(big):
    """The first ones are only come across by going through everything."""
    order, at = big.order(), 100
    big.fill(f"{order[at]}/d0.txt", content="zaszyfrowane")
    while f"{order[at]}/d0.txt" not in big.look(0.1).get("changed", []):
        big.clock.go_on(big.rounds.pause)
    waited = 0.0
    for step in range(1, 20):
        big.fill(f"{order[at + step]}/d0.txt", content="zaszyfrowane")
        started = big.clock.steady
        while f"{order[at + step]}/d0.txt" not in big.look(0.1).get("changed", []):
            big.clock.go_on(big.rounds.pause + 0.01)
        waited = max(waited, big.clock.steady - started)
    assert waited < 5, "a całość jest przeglądana co szesnaście"


def test_a_big_drive_does_not_hold_up_the_rest(big, monkeypatch):
    """To go through a stick full of photos takes a while.  The documents cannot wait."""
    (big.top / "dysk").mkdir()
    while not big.read:
        big.clock.go_on(big.rounds.pause)
        big.look(0.1)
    plug_in(monkeypatch, big.top)
    names = [f"dysk/{number:03d}/x.jpg" for number in range(700)]
    big.fill(*names)
    found, before = [], None
    while len(found) < len(names):
        big.clock.go_on(big.rounds.pause)
        started = big.clock.steady
        news = big.look(0.1)
        assert big.clock.steady - started < 0.3
        if "new" in news:
            before = len(found)
        elif not found and "found" in news:          # from now on they are busy with the drive
            big.fill("f500/nowy.txt")
        found += news.get("found", [])
    assert sorted(found) == names
    assert before is not None and before < 500


def test_a_small_folder_does_not_wait_for_a_big_one(big, tmp_path):
    """Whoever unpacks his whole archive into the one still has his documents in the other."""
    small = Tree(tmp_path / "dokumenty", big.clock)
    small.many(20)
    big.rounds.add(str(small.top))
    big.look()
    waited = 0.0
    for number in range(20):
        name = f"f{number:03d}/d1.txt"
        small.fill(name, content="zaszyfrowane")         # in its place, with nothing around it
        started = big.clock.steady
        while str(small.top / name) not in dict(big.rounds.look(0.1).changed):
            big.clock.go_on(big.rounds.pause + 0.01)
        waited = max(waited, big.clock.steady - started)
        big.clock.go_on(25)                              # by then it is not a busy folder
    assert waited < 2


def test_what_has_been_moved_between_two_looks_is_not_said_to_be_gone(big):
    """Nor is something deleted before the copy of it has been seen."""
    (big.top / "f010/d0.txt").rename(big.top / "f190/przeniesiony.txt")
    big.fill("f191/kopia.txt")
    (big.top / "f011/d0.txt").unlink()
    said: dict[str, list] = {}
    when: dict[str, int] = {}
    for turn in range(40):
        for kind, what in big.look(0.1).items():
            said.setdefault(kind, []).extend(what)
            when.setdefault(kind, turn)
        big.clock.go_on(big.rounds.pause + 0.01)
    assert said == {
        "moved": [("f010/d0.txt", "f190/przeniesiony.txt")], "new": ["f191/kopia.txt"],
        "gone": ["f011/d0.txt"],
    }
    assert when["new"] <= when["gone"]


def test_nor_is_what_is_moved_while_somebody_is_going_through_the_folders(tree):
    """Its new folder had been looked at already, and the old one had not."""
    files = {"a": "umowa.txt", "b": "faktura.txt"}
    tree.fill(*(f"{folder}/{name}" for folder, name in files.items()))
    assert tree.look() == {}
    read, moved = tree.rounds._read, []

    def moved_in_between(folder: str) -> tuple[list, list]:
        listed, first = read(folder), os.path.basename(folder)
        if first in files and not moved:
            other = "b" if first == "a" else "a"
            moved.append((f"{other}/{files[other]}", f"{first}/{files[other]}"))
            tree.move(*moved[0])
        return listed

    tree.fill("a/nowy.txt", "b/nowy.txt")
    tree.rounds._read = moved_in_between
    assert tree.look() == {"new": ["a/nowy.txt", "b/nowy.txt"]} and moved
    assert tree.look() == {"moved": moved}
    assert tree.look() == {}
    (tree.top / moved[0][1]).unlink()
    assert tree.look() == {"gone": [moved[0][1]]}


def test_a_file_that_went_where_nobody_looks_is_gone_in_the_end(tree):
    """There has to be an end to the search."""
    tree.fill("a/umowa.txt", "poza/x.txt")
    tree.left_out.add("poza")
    assert tree.look() == {}
    tree.move("a/umowa.txt", "poza/umowa.txt")
    assert tree.look() == {"gone": ["a/umowa.txt"]}


def test_one_huge_folder_does_not_hold_up_the_others(tree):
    tree.many(500, files=1)
    tree.fill("wielki/a.txt")
    tree.slowness = 0.001
    tree.look()
    tree.slow["wielki"] = 0.25
    looks, waited = 0, []
    began = tree.clock.steady
    for step in range(100):
        tree.fill(f"f050/n{step}.txt")
        since, noticed = tree.clock.steady, False
        while not noticed:
            tree.fill("wielki/a.txt", content="x" * step)
            (tree.top / "wielki" / f"n{tree.clock.steady}").touch()
            noticed = f"f050/n{step}.txt" in tree.look(0.1).get("new", [])
            looks += "wielki" in tree.read
            tree.clock.go_on(tree.rounds.pause + 0.05)
        waited.append(tree.clock.steady - since)
    assert max(waited) < 3
    assert 3 < looks and looks * 0.25 < 0.1 * (tree.clock.steady - began)


# --------------------------------------------------------------------------
# More than can be kept track of
# --------------------------------------------------------------------------
def test_a_huge_folder_is_not_at_the_expense_of_the_others(tmp_path, clock):
    """Folders further down the list were not looked at at all, and nobody was told."""
    trees = {}
    for name, folders in (("pobrane", 60), ("pulpit", 5), ("dokumenty", 20)):
        trees[name] = Tree(tmp_path / name, clock)
        trees[name].many(folders)
    rounds = Rounds(trees["pobrane"]._read, limit=150)               # noqa: SLF001
    for name in trees:
        rounds.add(str(tmp_path / name))
    rounds.look()
    assert rounds.uncovered == [str(tmp_path / "pobrane")]
    for name in ("pulpit/f004/d0.txt", "dokumenty/f019/d0.txt", "pobrane/nowy.txt"):
        (tmp_path / name).write_text("coś innego")
    news = rounds.look()
    assert sorted(path for path, _stamp in news.changed + news.new) == sorted(
        str(tmp_path / name)
        for name in ("pulpit/f004/d0.txt", "dokumenty/f019/d0.txt", "pobrane/nowy.txt")
    )
    assert not news.gone

    # Once there is room, what had been left aside is no news, either.
    for number in range(40):
        shutil.rmtree(tmp_path / f"pobrane/f{number:03d}")
    news = rounds.look()
    assert not news.new and len(news.gone) <= 120
    assert rounds.uncovered == []


def test_a_folder_inside_another_protected_one_is_looked_at_once(tree):
    tree.fill("x/a.txt", "x/y/b.txt")
    tree.rounds.add(str(tree.top / "x"))
    tree.look()
    assert sorted(tree.read) == [".", "x", "x/y"]


@pytest.mark.parametrize("files", [1, 600])
def test_links_that_lead_round_in_circles(tmp_path, clock, files):
    tree = Tree(tmp_path / "pilnowany", clock, follow=True)
    tree.many(files, files=1)
    tree.slowness = 0.001
    tree.rounds.add(str(tree.top))
    tree.look()
    assert tree.rounds.in_parts is (files > 1)
    for name, target in (("f000/w-kółko", ".."), ("a-skrót", "f000"), ("skrót", "nie-ma")):
        (tree.top / name).symlink_to(target)
    os.utime(tree.top / "f000")
    said = []
    for _ in range(20):
        clock.go_on(tree.rounds.pause + 1)
        said.append(tree.look(0.1))
    assert not any(said)
    # If that is the only way left, it is a folder like any other.
    (tree.top / "f000").rename(tmp_path / "gdzie-indziej")
    (tree.top / "a-skrót").unlink()
    (tree.top / "a-skrót").symlink_to(tmp_path / "gdzie-indziej")
    said.clear()
    for _ in range(20):
        clock.go_on(tree.rounds.pause + 1)
        if news := tree.look(0.1):
            said.append(news)
    assert said == [{"folders": [("f000", "a-skrót")]}]


def test_odd_dates_and_numbers_do_no_harm(tree, monkeypatch):
    tree.fill("a.txt", "b.txt")
    os.utime(tree.top / "a.txt", (0, -86400 * 365 * 10))             # before 1970
    real = module.stamp_of
    monkeypatch.setattr(
        module, "stamp_of", lambda info: real(os.stat_result(
            (info[0], 2**64 - 5, *info[2:]), {"st_mtime_ns": 2**65, "st_ctime_ns": -5}
        ))
    )
    tree.look()
    assert tree.look() == {}


# --------------------------------------------------------------------------
# Next to the news from the kernel
# --------------------------------------------------------------------------
class Notified(Tree):
    """Somebody is told of most changes, and looks at these files himself."""

    def __init__(self, top: Path, clock: Clock) -> None:
        super().__init__(top, clock, known=self._is_known)
        self.looked_at: set[str] = set()
        self.is_going_to: set[str] = set()

    def _is_known(self, path: str, stamp) -> bool | None:
        name = os.path.relpath(path, self.top)
        return None if name in self.is_going_to else name in self.looked_at

    def go_on(self, rounds: int = 1) -> list[dict[str, list]]:
        """What there is to say until everything has been compared so many times."""
        said, ends = [], self.rounds.known_until
        while rounds:
            self.clock.go_on(self.rounds.pause)
            if news := self.look(0.02):
                said.append(news)
            if self.rounds.known_until != ends:
                rounds, ends = rounds - 1, self.rounds.known_until
        return said


@pytest.fixture()
def notified(tmp_path, clock) -> Notified:
    top = tmp_path / "pilnowany"
    top.mkdir()
    tree = Notified(top, clock)
    tree.fill("a.txt", "b.txt", "x/c.txt", "x/d.txt")
    tree.rounds.add(str(top))
    tree.rounds.pace = 10.0
    assert tree.go_on() == []
    clock.go_on(100)
    return tree


def test_what_has_been_looked_at_already_is_no_news(notified):
    notified.fill("a.txt", "nowy.txt", "y/nowy.txt", content="zapisane przez kogoś")
    notified.looked_at |= {"a.txt", "nowy.txt", "y/nowy.txt"}
    notified.clock.go_on(5)
    assert notified.go_on() == []
    notified.looked_at.clear()
    assert notified.go_on() == [], "teraz tak ma być"
    notified.fill("a.txt", content="a tego nikt nie widział")
    notified.clock.go_on(5)
    assert notified.go_on() == [{"changed": ["a.txt"]}]


def test_what_somebody_is_about_to_look_at_is_left_to_him(notified):
    """There may be thousands of files waiting.  He may still not get to look at this one."""
    notified.rounds.pace = 60.0
    notified.fill("a.txt", "nowy.txt", "y/nowy.txt", content="zapisane przez kogoś")
    notified.is_going_to |= {"a.txt", "nowy.txt", "y/nowy.txt"}
    notified.clock.go_on(5)
    assert notified.go_on(3) == []
    notified.is_going_to.clear()
    started, news = notified.clock.steady, {}
    while sum(map(len, news.values())) < 3:
        notified.clock.go_on(notified.rounds.pause)
        for kind, names in notified.look(0.02).items():
            news.setdefault(kind, []).extend(names)
    assert news == {"changed": ["a.txt"], "new": ["nowy.txt", "y/nowy.txt"]}
    assert notified.clock.steady - started <= 21, "a nie dopiero przy następnym pełnym obchodzie"


def test_news_that_may_still_be_on_their_way_are_waited_for(notified):
    notified.fill("a.txt", "x/nowy.txt", content="przed chwilą")
    (notified.top / "b.txt").unlink()
    assert notified.look(0.02) == {}
    started = notified.clock.steady
    notified.clock.go_on(notified.rounds.pause)
    news = notified.look(0.02)
    assert (news.pop("changed"), news.pop("new")) == (["a.txt"], ["x/nowy.txt"])
    assert notified.clock.steady - started < 5, "a nie dopiero, gdy znów przyjdzie kolej na całość"
    assert [news, *notified.go_on()].count({"gone": ["b.txt"]}) == 1


def test_what_is_settled_in_a_small_folder_does_not_wait_for_a_huge_one(notified):
    """Twenty thousand files have just been unpacked, and most of them have yet to be checked."""
    notified.rounds.pace = 60.0
    notified.slow["wielki"] = 0.25
    names = [f"wielki/{number:03d}.txt" for number in range(20)]
    for name in ("a.txt", "b.txt", "x/c.txt", "x/d.txt"):
        notified.fill(name, *names, content=f"zapisane przez kogoś z {name}")
        notified.is_going_to |= {name, *names}
        notified.clock.go_on(5)
        for folder in ("wielki", os.path.dirname(name)):
            notified.rounds.visit(str(notified.top / folder))
        notified.look(0.02)
        notified.is_going_to.remove(name)
        started, looks, news = notified.clock.steady, 0, {}
        while not news:
            notified.clock.go_on(notified.rounds.pause)
            news = notified.look(0.02)
            looks += "wielki" in notified.read
        assert news == {"changed": [name]}
        assert notified.clock.steady - started < 6
        assert looks <= 1


def test_a_file_written_to_all_the_time_gets_its_turn(notified):
    """Or whoever ruins a document only had to touch it every now and then."""
    started, news = notified.clock.steady, {}
    while not news:
        notified.fill("a.txt", content="x" * int(notified.clock.steady))
        news = notified.look(0.02)
        notified.clock.go_on(min(1.0, notified.rounds.pause))
    assert news == {"changed": ["a.txt"]}
    assert notified.clock.steady - started < 60


def test_a_folder_is_visited_out_of_turn(notified):
    notified.look(0.02)
    notified.fill("x/c.txt", content="inaczej")
    notified.clock.go_on(5)
    assert notified.look(0.02) == {}, "na całość jeszcze nie pora"
    notified.rounds.visit(str(notified.top / "x"))
    assert notified.rounds.pause == 0
    assert notified.look(0.02) == {"changed": ["x/c.txt"]}
    assert notified.read == ["x"]


def test_network_drives_are_left_to_the_kernel(notified, monkeypatch):
    """To ask about every file there, over and over, is a lot of work for somebody else."""
    (notified.top / "dysk").mkdir()
    far = plug_in(monkeypatch, notified.top)
    monkeypatch.setattr(notified.rounds, "_far", lambda device: device == far)
    notified.fill("dysk/a.odt", "dysk/x/b.odt")
    notified.rounds.drop(str(notified.top / "dysk"))
    notified.go_on()
    notified.fill("dysk/x/b.odt", content="zmieniony")
    notified.clock.go_on(100)
    assert notified.look(0.02) == {} and "x" in notified.read and "dysk/x" not in notified.read
    assert notified.clock.time() - notified.rounds.known_until < 5, "a nikt na to nie czeka"
    notified.read.clear()
    assert notified.plain(notified.rounds.look_ahead()) == {}
    assert "x" in notified.read and "dysk/x" not in notified.read
    notified.rounds.visit(str(notified.top / "dysk" / "x"))
    assert notified.look(0.02) == {"changed": ["dysk/x/b.odt"]}


def test_late_news_are_not_waited_for(notified):
    """A big archive is being unpacked.  What becomes of the documents meanwhile is reported
    after all the files in it, and by then it would be over."""
    notified.fill("a.txt", "x/c.txt", "x/nowy.txt", "y/nowy.txt", content="przed chwilą")
    notified.is_going_to |= {"x/nowy.txt", "y/nowy.txt"}
    (notified.top / "b.txt").unlink()
    known, soon = notified.rounds.known_until, notified.rounds.pause
    notified.read.clear()
    news = notified.plain(notified.rounds.look_ahead())
    assert news == {"changed": ["a.txt", "x/c.txt"]}
    assert sorted(notified.read) == [".", "x"], "w nowym folderze nie ma jeszcze nic do stracenia"
    assert (notified.rounds.known_until, notified.rounds.pause) == (known, soon)
    # The rest is noticed as it always is, should there be no news about it after all.
    notified.is_going_to.clear()
    notified.rounds.begin_again()
    said: dict[str, list] = {}
    while "gone" not in said:
        for kind, names in notified.look(0.02).items():
            said.setdefault(kind, []).extend(names)
        notified.clock.go_on(notified.rounds.pause)
    assert said == {"new": ["x/nowy.txt", "y/nowy.txt"], "gone": ["b.txt"]}


@pytest.mark.parametrize("place", ["y/a.txt", "x/a.txt", "nowy/a.txt", "nowy/2026/01/a.txt", "a.old"])
def test_what_somebody_has_put_away_is_not_gone(notified, place):
    """He has encrypted his documents himself, and keeps the originals.  The kernel is going to
    say so, but its news are late."""
    notified.fill("y/z.txt")
    notified.go_on()
    notified.clock.go_on(100)
    notified.rounds.look_ahead()
    notified.clock.go_on(1)
    (notified.top / "b.txt").unlink()
    notified.move("a.txt", place)
    missing = [str(notified.top / name) for name in ("a.txt", "b.txt")]
    assert sorted(notified.rounds.look_ahead().missing) == missing
    assert notified.rounds.gone_for_good(missing) == missing[1:]
    # It is still missing, but nobody searches for it a second time.
    assert sorted(notified.rounds.look_ahead().missing) == missing
    notified.read.clear()
    assert notified.rounds.gone_for_good(missing[:1]) == [] == notified.read


def test_nor_if_it_is_still_waiting_where_it_is_now(notified):
    """The kernel has told of a new file already, but not yet of the old one, and there are
    thousands of others in line before it."""
    notified.fill("y/z.txt")
    notified.looked_at.add("y/z.txt")
    notified.go_on()
    notified.clock.go_on(100)
    notified.move("a.txt", "y/a.txt")
    notified.is_going_to.add("y/a.txt")
    said = [news for _ in range(8) for news in notified.go_on()]
    assert said == [{"moved": [("a.txt", "y/a.txt")]}]


def test_another_file_in_a_new_folder_is_not_the_one_that_is_gone(notified):
    """The number of a file that has been deleted is given to the next one."""
    (notified.top / "a.txt").unlink()
    notified.fill("y/a.txt")
    os.utime(notified.top / "y/a.txt", (1e9, 1e9))
    notified.changed("y/a.txt")
    missing = str(notified.top / "a.txt")
    assert list(notified.rounds.look_ahead().missing) == [missing]
    assert notified.rounds.gone_for_good([missing]) == [missing]


def test_nor_for_what_the_kernel_has_told_of(notified):
    notified.rounds._is_missed = lambda path: not path.endswith("a.txt")
    searched, search = [], notified.rounds._find
    notified.rounds._find = lambda paths: searched.extend(paths) or search(paths)
    for name in ("a.txt", "b.txt"):
        (notified.top / name).unlink()
        notified.changed(name)
        notified.clock.go_on(10)
        said = [news for _ in range(3) for news in notified.go_on()]
        assert said == ([] if name == "a.txt" else [{"gone": [name]}])
    assert searched == [str(notified.top / "b.txt")]


def test_nobody_searches_everything_for_it(notified, monkeypatch):
    """While a big archive is being unpacked there are thousands of new folders, and somebody
    is waiting to hear whether his document is gone."""
    unpacked = [f"paczka/{folder}/x.txt" for folder in range(300)]
    notified.fill(*unpacked)
    notified.changed(*unpacked)
    monkeypatch.setattr(module, "_MOST_SEARCHED", 50)
    notified.clock.go_on(5)
    notified.move("a.txt", "sejf/a.txt")
    paths = {name: str(notified.top / name) for name in ("a.txt", "b.txt")}
    assert list(notified.rounds.look_ahead().missing) == [paths["a.txt"]]
    notified.read.clear()
    assert notified.rounds.gone_for_good([paths["a.txt"]]) == []
    assert len(notified.read) < 5, "najpierw tam, gdzie coś zmieniło się na końcu"
    (notified.top / "b.txt").unlink()
    notified.changed("b.txt")
    notified.rounds.look_ahead()
    notified.read.clear()
    assert notified.rounds.gone_for_good([paths["b.txt"]]) == [paths["b.txt"]]
    assert len(notified.read) == 50


@pytest.mark.parametrize("seconds", [0.02, 0.0], ids=["in-time", "too-late-already"])
@pytest.mark.parametrize("rush", [False, True], ids=["", "unpacking"])
def test_a_search_does_not_take_longer_where_there_are_many_folders(
    notified, costly, monkeypatch, seconds, rush
):
    """Whoever puts something away does not go far, as a rule.  So that is where it begins,
    however late it is and whatever else is new."""
    monkeypatch.setattr(module, "_SEARCH_SEC", seconds)
    notified.fill("dom/umowy/a.txt", "dom/umowy/b.txt", "dom/kopie/c.txt")
    notified.changed("dom/umowy/a.txt", "dom/kopie/c.txt", *(names := costly(notified, 400, 1)))
    notified.clock.go_on(5)
    notified.rounds.look()
    costly.paid(notified.clock)
    notified.clock.go_on(5)
    notified.move("dom/umowy/a.txt", "dom/kopie/a.txt")
    (notified.top / "dom/umowy/b.txt").unlink()
    notified.changed("dom/umowy/b.txt")
    paths = [str(notified.top / name) for name in ("dom/umowy/a.txt", "dom/umowy/b.txt")]
    assert sorted(notified.rounds.look_ahead().missing) == paths
    if rush:
        notified.clock.go_on(0.5)
        notified.changed(*names)
    started = notified.clock.steady
    assert notified.rounds.gone_for_good(paths) == paths[1:]
    assert notified.clock.steady - started < 0.03, "żeby o wszystkie zapytać, trzeba 0,04 s"


def test_whoever_puts_files_away_has_one_place_for_them(notified, costly):
    """And that may be anywhere, among thousands of folders that have been there for ages."""
    names = [f"dom/{number}.txt" for number in range(9)]
    notified.fill(*names)
    notified.changed(*names, *costly(notified, 2000, 1))
    notified.clock.go_on(5)
    notified.rounds.look()
    costly.paid(notified.clock)

    def put_away(name: str, place: str) -> float:
        """How long does it take to find it there?"""
        notified.clock.go_on(5)
        notified.move(name, place)
        missing = str(notified.top / name)
        assert missing in notified.rounds.look_ahead().missing
        started = notified.clock.steady
        assert notified.rounds.gone_for_good([missing]) == []
        return notified.clock.steady - started

    assert put_away(names[0], "f1234/sejf/0.txt") > 0.1, "trzeba zapytać o wszystkie foldery"
    assert put_away(names[1], "f1234/sejf/1.txt") < 0.01, "a teraz już wiadomo, gdzie szukać"
    assert put_away(names[2], "f0777/2.txt") > 0.1
    for number in range(3, 9):
        place = "f0777" if number % 2 else "f1234/sejf"
        assert put_away(names[number], f"{place}/{number}.txt") < 0.01


def test_nobody_puts_his_files_away_into_the_depths_of_a_project(notified, costly, monkeypatch):
    """If there is not enough time to ask everywhere, that is where nobody asks."""
    monkeypatch.setattr(module, "_SEARCH_SEC", 0.05)
    depths = [f"projekt/{number // 20}/moduly/{number}/x.txt" for number in range(1000)]
    names = ["moje/dom/a.txt", "archiwum/2024/stare.txt", *depths]
    notified.fill(*names)
    notified.changed(*names)
    notified.clock.go_on(5)
    notified.rounds.look()
    costly.paid(notified.clock)
    notified.clock.go_on(5)
    notified.move("moje/dom/a.txt", "archiwum/2024/a.txt")
    missing = str(notified.top / "moje/dom/a.txt")
    assert missing in notified.rounds.look_ahead().missing
    assert notified.rounds.gone_for_good([missing]) == []


def test_where_several_are_nowhere_nobody_searches_everywhere_for_the_next_ones(notified, costly):
    """Somebody is deleting files this very moment, and more is lost while one searches."""
    files = [f"{folder}/{number}.txt" for folder in "yz" for number in range(9)]
    notified.fill(*files)
    notified.changed(*files, *costly(notified, 400, 1))
    notified.clock.go_on(5)
    notified.rounds.look()
    costly.paid(notified.clock)

    def missed(*names: str) -> bool:
        """They are gone.  Has everybody been asked for them?"""
        paths = [str(notified.top / name) for name in names]
        for path in paths:
            os.remove(path)
        notified.changed(*names)
        notified.clock.go_on(0.1)
        notified.rounds.look_ahead()
        started = notified.clock.steady
        assert notified.rounds.gone_for_good(paths) == paths
        return notified.clock.steady - started > 0.04

    assert missed("y/0.txt", "y/1.txt"), "te dwa jeszcze nic nie znaczą"
    assert missed("y/2.txt", "y/3.txt", "z/4.txt")
    assert not missed("y/5.txt", "z/6.txt")
    # It is still worth while to have a look next door,
    notified.move("y/7.txt", "sejf/7.txt")
    notified.rounds.look_ahead()
    assert notified.rounds.gone_for_good([str(notified.top / "y/7.txt")]) == []
    # and after a while everywhere.
    notified.clock.go_on(5)
    assert missed("y/8.txt")


@pytest.mark.parametrize("with_a_key", [
    lambda length: length + 28, lambda length: 16 + (length // 16 + 1) * 16,
], ids=["so-much-longer", "full-blocks"])
def test_copies_are_told_by_their_length_while_the_news_are_late(notified, with_a_key):
    """Whoever encrypts copies and deletes the rest can call them anything.  But each of them is
    as much longer than one that is gone as the others are."""
    top, lengths = notified.top, {f"x/{number}.odt": 900 + 331 * number for number in range(8)}
    for name, length in lengths.items():
        notified.fill(name, content="x" * length)
    notified.clock.go_on(5)
    assert notified.go_on() == [{"new": sorted(lengths)}]
    notified.clock.go_on(1000)
    notified.is_going_to |= {f"x/{name}" for name in ("rozpakowany", "inaczej", *"abcdefgh")}
    documents = list(lengths)

    def replace(copy: str) -> str:
        name = documents.pop(0)
        notified.fill(f"x/{copy}", content="?" * with_a_key(lengths[name]))
        (top / name).unlink()
        return name

    def told() -> tuple[dict[str, list], list[str]]:
        notified.clock.go_on(0.5)
        news = notified.rounds.look_ahead()
        assert news.replaced.keys() <= news.missing.keys()
        for path, copy in news.replaced.items():
            assert os.path.getsize(copy) == with_a_key(lengths[os.path.relpath(path, top)])
        return notified.plain(news), sorted(os.path.relpath(path, top) for path in news.replaced)

    lost = [replace("a")]
    os.rename(top / documents.pop(), top / "x/inaczej")
    assert told() == ({}, [])
    lost.append(replace("b"))
    assert told() == ({}, []), "dwa mogły się tak trafić"
    lost.append(replace("c"))
    notified.fill("x/rozpakowany", content="z paczki, i nic innego nie jest tak długie")
    assert told() == ({"new": ["x/a", "x/b", "x/c"]}, lost)
    lost.append(replace("d"))
    assert told() == ({"new": ["x/d"]}, lost), "o każdym pliku raz"
    # The kernel will tell of the rest.  If it does not, that will be noticed as well.
    notified.is_going_to.clear()
    said: dict[str, list] = {}
    for news in notified.go_on(2):
        for kind, names in news.items():
            said.setdefault(kind, []).extend(names)
    assert sorted(said.pop("gone")) == lost
    assert said == {"new": ["x/rozpakowany"], "moved": [("x/7.odt", "x/inaczej")]}


@pytest.mark.parametrize("length", [
    lambda dice: dice.randint(1, 9000), lambda dice: 512 * dice.randint(1, 60), lambda dice: 1440054,
], ids=["any", "full-sectors", "all-the-same"])
def test_what_has_nothing_to_do_with_each_other_is_not_taken_for_copies(length):
    """Somebody sorts his documents into another folder, while others arrive where they were."""
    dice = random.Random(1)

    def files(count: int) -> dict[str, tuple[int, int, int, int, int]]:
        return {f"{number}": (length(dice), 0, 0, 0, number) for number in range(count)}

    for count in (3, 5, 20, 64) * 25:
        gone, there = files(count), files(4 * count)
        assert module.copies(gone, there) == {}
        copied = list(gone.items())[: count * 2 // 3 + 1]
        there.update({f"kopia {name}": (stamp[0] + 44, *stamp[1:]) for name, stamp in copied})
        if len({stamp[0] for _name, stamp in copied}) > max(2, count * 2 // 3):
            found = module.copies(gone, there)
            assert len(found) >= len(copied)
            assert all(there[copy][0] == gone[name][0] + 44 for name, copy in found.items())


FOLDERS, FILES, QUESTION = 100, 40, 0.0001


@pytest.fixture()
def costly(monkeypatch):
    """Makes a tree with many files, where it is the questions that take time: so much for each,
    whether somebody asks for one file or goes through a whole folder."""
    monkeypatch.setattr(module, "_AT_A_GLANCE", 100)
    real = os.stat

    def grow(tree: Tree, folders: int = FOLDERS, files: int = FILES) -> list[str]:
        names = tree.many(folders, files)
        tree.slowness = max(files, 8) * QUESTION         # even if there is only one file in it
        if isinstance(tree, Notified):
            tree.looked_at |= set(names)
            tree.go_on(2)
            tree.looked_at.clear()
        return names

    def paid(clock: Clock) -> None:
        def stat(path, *args, **kwargs):
            clock.go_on(QUESTION)
            return real(path, *args, **kwargs)

        monkeypatch.setattr(module.os, "stat", stat)

    grow.paid = paid
    return grow


def met_after(tree: Tree, look, pause) -> tuple[float, set[str]]:
    """How long until somebody has noticed?  And what is it that he says?"""
    started = tree.clock.steady
    while tree.clock.steady - started < 60:
        tree.clock.go_on(max(0.001, pause()))
        if said := look():
            return tree.clock.steady - started, set(said)
    raise AssertionError("nie zauważono")


def ruined(tree: Tree, folder: int, content: str) -> set[str]:
    """Whoever is at work there is through with one folder, and about to go on with the next."""
    names = {f"f{folder:03d}/d{file}.txt" for file in range(FILES)}
    tree.fill(*names, content=content)
    return names


def test_whoever_ruins_files_is_met_long_before_all_of_them_have_been_looked_at(
    notified, costly
):
    """The news are late, and to go through 60,000 files takes nine seconds then."""
    costly(notified)
    costly.paid(notified.clock)
    waited = []
    for number in range(20):
        names = ruined(notified, number * 37 % FOLDERS, f"szum {number}")
        seconds, changed = met_after(
            notified, lambda: notified.plain(notified.rounds.look_ahead(0.02)).get("changed"),
            lambda: notified.rounds.pause_ahead,
        )
        waited.append(seconds)
        assert changed == names, "a wtedy już wszystkie naraz"
    everything = 2 * FOLDERS * FILES * QUESTION              # as much rest as work
    assert max(waited) < everything / 5


def test_nor_does_it_help_him_that_there_are_many_folders(notified, costly):
    """In a project they are thousands, with a file or two in each.  To go through all of them
    takes much longer than to ask for a few files from all over the place."""
    documents = {f"umowy/umowa{number}.txt" for number in range(40)}
    notified.fill(*documents)
    costly(notified, folders := 400, 1)
    costly.paid(notified.clock)
    waited = []
    for number in range(20):
        notified.fill(*documents, content=f"szum {number}")
        seconds, changed = met_after(
            notified, lambda: notified.plain(notified.rounds.look_ahead(0.02)).get("changed"),
            lambda: notified.rounds.pause_ahead,
        )
        waited.append(seconds)
        assert changed == documents
    everything = 2 * folders * 8 * QUESTION
    assert max(waited) < module._PACE_AHEAD + everything / 5


def test_copies_and_deletions_are_met_even_sooner(notified, costly):
    """The date of the folder gives them away."""
    costly(notified)
    costly.paid(notified.clock)
    for number in range(5):
        lost = notified.top / f"f{number * 17:03d}" / "d7.txt"
        lost.unlink()
        os.utime(lost.parent)
        seconds, _missing = met_after(
            notified, lambda: {str(lost)} & notified.rounds.look_ahead(0.02).missing.keys(),
            lambda: notified.rounds.pause_ahead,
        )
        assert seconds < 2 * FOLDERS * FILES * QUESTION / 5


def test_every_file_is_asked_for_all_the_same(notified, costly):
    """One that is changed all by itself is not met by chance, but in the end."""
    names = costly(notified)
    changed = names[:: len(names) // 25]
    notified.fill(*changed, content="zmieniony")
    assert notified.plain(notified.rounds.look_ahead()) == {"changed": sorted(changed)}


def test_not_everything_can_be_told_from_a_list(notified, costly, monkeypatch):
    """Windows only tells the number of a file, and how many names it has, when asked for it."""
    costly(notified)
    real = os.stat

    def asked(path, *args, **kwargs):
        info = real(path, *args, **kwargs)
        if stat.S_ISDIR(info.st_mode):
            return info
        return os.stat_result(
            (info.st_mode, info.st_ino + 1, info.st_dev, info.st_nlink + 1, *info[4:10]),
            {"st_mtime_ns": info.st_mtime_ns, "st_ctime_ns": info.st_ctime_ns},
        )

    monkeypatch.setattr(module.os, "stat", asked)
    notified.read.clear()
    assert notified.plain(notified.rounds.look_ahead()) == {}
    assert notified.read == [], "nic się nie zmieniło, więc nie ma czego porównywać"


def test_without_any_news_he_is_met_just_as_soon(tree, costly):
    """There is a tenth of one core for that, and to go through everything takes seconds."""
    costly(tree)
    tree.look()
    costly.paid(tree.clock)
    waited = []
    for number in range(20):
        started = tree.clock.steady
        while tree.clock.steady - started < 30 + number / 7:         # it is no busy folder any more
            tree.clock.go_on(max(0.001, tree.rounds.pause))
            assert tree.look(0.1) == {}
        names = ruined(tree, number * 37 % FOLDERS, f"szum {number}")
        seconds, changed = met_after(
            tree, lambda: tree.look(0.1).get("changed"), lambda: tree.rounds.pause
        )
        waited.append(seconds)
        assert changed == names
    assert tree.rounds.in_parts and max(waited) < tree.rounds.took * 10 / 3


@pytest.mark.parametrize("deletes", [False, True], ids=["in-place", "deleted"])
def test_nor_can_he_hide_among_thousands_of_folders(tree, costly, deletes):
    """It takes so long to ask all of them that it cannot be done often."""
    others = costly(tree, 3000, 2)
    names, a_second = [f"dom/{number // 50}/d{number}.txt" for number in range(300)], 100
    tree.fill(*names)
    if deletes:                              # one from each folder
        names, a_second = others[::2], 10
    tree.look()
    costly.paid(tree.clock)
    waited = []
    for attack in range(12):
        began, rested, done, news = tree.clock.steady, 0.0, 0, News()
        while (passed := tree.clock.steady - began) < 40 + attack / 3:       # not busy any more
            rest = max(0.001, tree.rounds.pause)
            tree.clock.go_on(rest)
            tree.look(0.1)
            rested += rest
        assert attack or rested > 0.9 * passed, "na to jest dziesiąta część rdzenia"
        began = tree.clock.steady
        while not (news.changed or news.missing or news.gone):
            tree.clock.go_on(max(0.001, tree.rounds.pause))
            while done < min((tree.clock.steady - began) * a_second, len(names)):
                if deletes:
                    (tree.top / (name := names.pop())).unlink()
                    tree.changed(name)
                else:
                    tree.fill(names[done], content=f"szum {attack}")
                done += 1
            news = tree.rounds.look(0.1)
        waited.append(tree.clock.steady - began)
    assert sum(waited) / len(waited) < 3.5, waited


def test_it_may_take_more_while_somebody_is_waiting_for_it(tree):
    """A program on trial stands still until everything has been compared, and it may well be
    innocent.  With 200,000 files that was more than a minute."""
    tree.many(500, files=1)
    tree.slowness = 0.001
    tree.look()

    def once() -> float:
        started, moment = tree.clock.steady, tree.clock.wall
        while tree.rounds.known_until <= moment:
            tree.clock.go_on(tree.rounds.pause)
            tree.look(0.1)
            assert tree.clock.steady - started < 60
        return tree.clock.steady - started

    assert once() > 5, "zwykle nie więcej niż dziesiąta część jednego rdzenia"
    tree.rounds.pace, tree.rounds.share = 0.15, 0.5
    assert once() < 2.5


def test_nor_are_thousands_of_new_files_if_there_are_no_news(tree):
    """Each of them has to be looked into, and that takes half a minute for a big archive."""
    tree.fill("a.txt", "x/b.txt", "x/c.txt", "x/d.txt")
    tree.slowness = 0.002
    tree.look()
    tree.clock.go_on(1)
    began, _names = tree.clock.steady, tree.many(50)
    assert len(tree.look()["new"]) == 150 and tree.rounds.in_parts
    tree.fill("x/b.txt", content="zmieniony")
    os.rename(tree.top / "x/c.txt", tree.top / "x/inaczej.txt")
    (tree.top / "x/d.txt").unlink()
    tree.fill("nowy/y/e.txt")
    tree.read.clear()
    news = tree.rounds.look_ahead(before=began)
    assert tree.plain(news) == {"changed": ["x/b.txt"], "moved": [("x/c.txt", "x/inaczej.txt")]}
    assert [os.path.basename(path) for path in news.missing] == ["d.txt"]
    assert sorted(tree.read) == [".", "x"], "w tym, co się rozpakowuje, nie ma nic do stracenia"
    # Nobody will tell us of the rest, so it must not be forgotten.
    assert tree.rounds.pause == 0
    assert tree.look(0.02) == {"new": ["nowy/y/e.txt"], "gone": ["x/d.txt"]}
    assert tree.look() == {}


def test_nor_is_a_folder_forgotten_that_there_was_no_room_to_watch(notified):
    """Next to the news from the kernel there may be folders that it says nothing about."""
    names = notified.many(1000, files=1)
    notified.slowness = 0.001
    notified.looked_at |= set(names)
    notified.go_on()
    began = notified.clock.steady
    notified.fill("x/nowy/y/e.txt")
    notified.rounds.look_ahead(before=began)
    said: dict[str, list] = {}
    while "new" not in said:
        notified.clock.go_on(max(notified.rounds.pause, 0.01))
        said = notified.look(0.02)
    assert said == {"new": ["x/nowy/y/e.txt"]}
    assert notified.clock.steady - began < 6, "a nie dopiero, gdy przyjdzie na niego kolej"


def test_nor_does_that_take_all_of_the_time(notified, costly):
    """Whoever takes down the news needs it just as much."""
    names = costly(notified)
    costly.paid(notified.clock)
    began, at_once, spent = notified.clock.steady, 0.0, 0.0
    longest, changed, noticed = 0.0, notified.clock.steady, True
    for _ in range(300):
        if noticed:
            changed, noticed = notified.clock.steady, False
            notified.fill("a.txt", content=f"zmieniony o {changed}")
        notified.clock.go_on(notified.rounds.pause_ahead)
        started = notified.clock.steady
        noticed = notified.plain(notified.rounds.look_ahead(0.02)) == {"changed": ["a.txt"]}
        at_once = max(at_once, notified.clock.steady - started)
        spent += notified.clock.steady - started
        longest = max(longest, notified.clock.steady - changed)
    assert at_once < 0.03 and longest < 2.5
    assert 0.3 < spent / (notified.clock.steady - began) <= 0.5
    # With next to nothing to look at there is no need to do that all the time.
    shutil.rmtree(notified.top / "x")
    for name in names:
        shutil.rmtree(notified.top / os.path.dirname(name), ignore_errors=True)
    notified.go_on(3)
    notified.rounds.look_ahead()
    assert notified.rounds.pause_ahead > 0.2
    notified.fill("a.txt", content="jeszcze raz")
    assert notified.plain(notified.rounds.look_ahead(0.02)) == {}, "jeszcze nie pora"


def test_everything_else_gets_its_turn_even_if_the_news_are_always_late(notified, monkeypatch):
    """A whole drive is being copied, which takes minutes.  Meanwhile another is plugged in."""
    clock, said = notified.clock, []
    monkeypatch.setattr(patrol, "time", clock)
    watch = patrol.Patrol(notified.rounds, lambda news, _rounds: said.append(news), None)

    def go_on(until) -> float:
        started = clock.steady
        while not any(kind in news for news in map(notified.plain, said) for kind in [until]):
            watch.go_ahead()
            watch.step(0.02)
            clock.go_on(0.25)
            assert clock.steady - started < 60, until
        said.clear()
        return clock.steady - started

    notified.fill("a.txt", content="przed chwilą")
    assert go_on("changed") < 1
    notified.fill("dysk/zdjecie.jpg")
    watch.visit(str(notified.top / "dysk"), module.FOUND)
    assert go_on("found") < 3
    (notified.top / "b.txt").unlink()
    assert go_on("gone") < 30


def test_comparing_everything_is_urgent_when_nobody_else_has_noticed(notified, monkeypatch):
    """Documents are lost and the kernel is silent, so whoever has been suspended for it stands
    still until we have been everywhere - and he may well be innocent."""
    notified.looked_at |= set(notified.many(500, files=1))
    notified.slowness = 0.001
    monkeypatch.setattr(patrol, "time", notified.clock)
    watch = patrol.Patrol(notified.rounds, lambda _news, _rounds: None, None)

    def once() -> float:
        started, moment = notified.clock.steady, notified.clock.wall
        while watch.known_until <= moment:
            watch.step(0.02)
            notified.clock.go_on(max(0.001, notified.rounds.pause))
        return notified.clock.steady - started

    once()
    assert once() > 30, "zwykle nie ma pośpiechu"
    watch.hurry()
    assert once() < 6


def test_comparing_everything_takes_its_time(notified):
    """It must not be in the way of those who look at what has been reported."""
    notified.many(500, files=1)
    notified.slowness = 0.001
    notified.looked_at |= {f"f{number:03d}/d0.txt" for number in range(500)}
    notified.go_on(2)
    began, at_once, spent = notified.clock.steady, 0.0, 0.0
    for _ in range(300):
        notified.clock.go_on(notified.rounds.pause)
        started = notified.clock.steady
        notified.look(0.02)
        at_once = max(at_once, notified.clock.steady - started)
        spent += notified.clock.steady - started
    assert at_once < 0.03
    assert spent / (notified.clock.steady - began) < 0.09
