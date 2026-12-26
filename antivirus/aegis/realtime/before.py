"""Which documents were none already before protection began.

The register goes by names, since protection cannot wait until somebody has looked into a
hundred thousand files.  But some programs keep what they have encrypted in a ``.json`` or
a ``.txt``.  Whenever such a file was saved, a document seemed to have turned into noise,
and three of them made an alarm.  Nothing had been lost: it was noise all the time.

So once protection is running, somebody goes through the files at leisure.  The latest of
each kind in every folder come first, for that is what programs are at work on, and what is
true of one is usually true of its neighbours.  No conclusions are drawn from that, though:
each file is judged by itself, and only if nobody has touched it since protection began.
With an attack under way, half of a folder being noise does not make that normal.
"""

from __future__ import annotations

import os
import threading
import time
from collections.abc import Callable, Iterable

from .filetypes import claims_a_type

__all__ = ["Before"]

#: No more files than that are gone through, not counting the neighbours of a bad one, and
#: no more time than that is spent on it.  A look takes 0.03 ms, but 10 ms on a slow drive.
MOST = 20_000
_MOST_WORK_SEC = 60.0
#: After so much work the computer is left to others, for nine times as long as it took.
#: Hardly any at a time, since the kernel reports each look to us as well, and the news that
#: matter have to wait for their turn.
_STINT_SEC = 0.005
_PAUSE = 9.0

_ON_WINDOWS = 0x1000 | 0x40000 | 0x400000      # offline, recall on open, recall on access
_ON_A_MAC = 0x40000000                         # "dataless"


class Before:
    """The documents there are, in the order in which they should be looked at."""

    def __init__(self) -> None:
        self._files: list[tuple[int, float, str, str]] = []

    def __len__(self) -> int:
        return len(self._files)

    def note(self, folder: str, files: Iterable[tuple[str, float]]) -> None:
        """These are in *folder*, each with the time when it was last written to."""
        kinds: dict[str, list[tuple[float, str]]] = {}
        for name, when in files:
            if claims_a_type(name):
                kinds.setdefault(_kind(name), []).append((-when, name))
        for group in kinds.values():
            group.sort()
            self._files.extend(
                (place, when, folder, name) for place, (when, name) in enumerate(group)
            )
        if len(self._files) > 2 * MOST:
            self._put_in_order()

    def go_through(
        self, is_fine: Callable[[str], bool], stop: threading.Event, *, gently: bool = True
    ) -> None:
        """Ask about one after the other."""
        self._put_in_order()
        files, self._files = self._files, []
        worked, began = 0.0, time.perf_counter()
        done: set[str] = set()
        while files:
            *_order, folder, name = files.pop()
            path = os.path.join(folder, name)
            if path in done:
                continue
            done.add(path)
            if not is_fine(path):
                files += [
                    (0, 0.0, folder, other) for other in _names(folder)
                    if _kind(other) == _kind(name) and os.path.join(folder, other) not in done
                ]
            spent = time.perf_counter() - began
            if spent >= _STINT_SEC:
                worked += spent
                if gently and stop.wait(spent * _PAUSE) or worked >= _MOST_WORK_SEC:
                    return
                began = time.perf_counter()

    def _put_in_order(self) -> None:
        self._files.sort()
        del self._files[MOST:]
        self._files.reverse()                # so that the first one is taken from the end


def is_elsewhere(stat: os.stat_result) -> bool:
    """Is only the name here, and the content in somebody's cloud?  Reading would fetch it."""
    return bool(
        getattr(stat, "st_file_attributes", 0) & _ON_WINDOWS
        or getattr(stat, "st_flags", 0) & _ON_A_MAC
    )


def _kind(name: str) -> str:
    return os.path.splitext(name)[1].lower()


def _names(folder: str) -> list[str]:
    try:
        return os.listdir(folder)
    except OSError:
        return []
