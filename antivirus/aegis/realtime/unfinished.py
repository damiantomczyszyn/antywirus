"""Documents that somebody is in the middle of writing.

A program that brings a contract up to date over a slow line has thrown away the old one,
and does not have all of the new one yet.  The file itself looks just like a contract that
somebody has cut off.  But the program still has it open, and will complete it if it is
given the time, whereas whoever destroys documents goes on to the next one.

So what is *missing* from a file is held against it only when it has been closed, or when
nothing has been added for a long time.  What is *in* it is another matter: noise will not
turn into a contract, whoever is still at it, and there is no need to wait.

Only Linux says who has which file open.  Elsewhere nobody does, as far as we can tell.
"""

from __future__ import annotations

import os
import time
from collections.abc import Container
from dataclasses import dataclass
from typing import Any

__all__ = ["Unfinished"]

#: How long to wait for more.  A server that has to think, or a line that was cut and is
#: dialled again, needs that long.
PATIENCE_SEC = 60.0
#: Nobody writes to more documents than this at the same time ("curl -Z" stops at 50).
#: Whoever cuts them off by the hundred must not get away with leaving them open.
MOST_AT_ONCE = 50
#: Between two looks at whether they are still open.
_LOOK_SEC = 1.0
#: For so long the same list of open files will do.  It is only asked for files that have
#: been left alone for longer.
_LIST_SEC = 0.25

_Handle = tuple[str, str]               # a process, and its number for the open file


@dataclass(slots=True)
class _File:
    """One document that is not complete yet."""

    writer: _Handle
    stamp: Any                          # what it was like
    until: float                        # there has to be more by then
    looked: float                       # when, by a clock that nobody sets
    item: Any = None                    # what is to be looked at again


class Unfinished:
    """Keeps an eye on them, for one thread."""

    def __init__(self) -> None:
        self._files: dict[str, _File] = {}
        self._open: dict[str, list[_Handle]] = {}
        self._listed = self._looked = float("-inf")

    def may_be_completed(self, path: str, stamp: Any) -> bool:
        """Is somebody still writing to this file, which is like *stamp* now?"""
        now, file = time.monotonic(), self._files.get(path)
        writer = self._writer_of(path, file, now)
        if writer is None:
            self._files.pop(path, None)
            return False
        if file is None or file.stamp != stamp:
            file = self._files[path] = _File(writer, stamp, now + PATIENCE_SEC, now)
        self._mind_the_pause(file, writer, now)
        if now < file.until and len(self._files) <= MOST_AT_ONCE:
            return True
        del self._files[path]
        return False

    def put_off(self, path: str, item: Any) -> bool:
        """Keep *item* until there is something to say about the file.  False if it is not
        one of those being written."""
        file = self._files.get(path)
        if file is not None:
            file.item = item
        return file is not None

    def put_off_so_far(self) -> list[Any]:
        return [file.item for file in self._files.values() if file.item is not None]

    def due(self, news: Container[str]) -> list[Any]:
        """What was put off and has to be looked at now: there is *news* of it, it was
        closed, or it has been like that for too long."""
        now = time.monotonic()
        look = now - self._looked >= _LOOK_SEC
        if look:
            self._looked = now
        found = []
        for path, file in list(self._files.items()):
            if file.item is None:
                if look:                    # it was completed, or is gone
                    del self._files[path]
                continue
            if look:
                writer = self._writer_of(path, file, now)
                if writer is not None:
                    self._mind_the_pause(file, writer, now)
            if path in news or look and (writer is None or now >= file.until):
                found.append(file.item)
                file.item = None
        return found

    @staticmethod
    def _mind_the_pause(file: _File, writer: _Handle, now: float) -> None:
        """Whoever has been stopped cannot go on writing.  That time does not count."""
        if _is_standing_still(writer[0]):
            file.until += now - file.looked
        file.writer, file.looked = writer, now

    def _writer_of(self, path: str, file: _File | None, now: float) -> _Handle | None:
        """Somebody who has the file open for writing."""
        path = os.path.realpath(path)
        if file is not None and _writes(file.writer, path):
            return file.writer
        if now - self._listed >= _LIST_SEC:
            self._listed, self._open = now, _open_files()
        return next((one for one in self._open.get(path, ()) if _writes(one, path)), None)


def _open_files() -> dict[str, list[_Handle]]:
    """Who has which file open, as far as we may know."""
    found: dict[str, list[_Handle]] = {}
    try:
        processes = [name for name in os.listdir("/proc") if name.isdigit()]
    except OSError:
        return found
    for pid in processes:
        try:
            handles = os.listdir(f"/proc/{pid}/fd")
        except OSError:                      # it has ended, or is none of our business
            continue
        for handle in handles:
            try:
                path = os.readlink(f"/proc/{pid}/fd/{handle}")
            except OSError:
                continue
            if path.startswith("/"):
                found.setdefault(path, []).append((pid, handle))
    return found


def _writes(one: _Handle, path: str) -> bool:
    """Is that open file this one, and open for writing?"""
    pid, handle = one
    try:
        if os.readlink(f"/proc/{pid}/fd/{handle}") != path:
            return False
        with open(f"/proc/{pid}/fdinfo/{handle}", "rb") as fh:
            flags = next(line for line in fh if line.startswith(b"flags:"))
        return bool(int(flags.split()[1], 8) & (os.O_WRONLY | os.O_RDWR))
    except (OSError, ValueError, StopIteration, IndexError):
        return False


def _is_standing_still(pid: str) -> bool:
    """Has that process been stopped, by us or by somebody else?"""
    try:
        with open(f"/proc/{pid}/stat", "rb") as fh:
            return fh.read().rpartition(b")")[2].split()[0] in (b"T", b"t")
    except (OSError, IndexError):
        return False
