"""If Aegis is killed, nobody is left standing still on mere suspicion.

Whoever is suspended as a suspect can only be cleared by the Aegis that is examining him.
When protection is switched off, he is let go.  But nobody asks before killing Aegis: be it
the user, or a system that has run out of memory.  So there is a shell that always knows
whom to let go.  All it does is wait for the next word from Aegis, and once Aegis is gone,
however that came about, the system tells it that there will be none.
"""

from __future__ import annotations

import subprocess
from collections.abc import Iterable

from ..core import helpers

__all__ = ["Lifeline"]

#: Twice, because somebody may still be holding them down (:mod:`aegis.realtime.grip`): it
#: takes him a moment, too, to notice that Aegis is gone.
_WAIT = (
    "trap '' HUP INT TERM; while read -r now; do who=$now; done; "
    'for again in 1 2; do [ -z "$who" ] || { kill -CONT $who; sleep 1; }; done'
)


class Lifeline:
    """Lets some processes go on as soon as this one is gone."""

    def __init__(self) -> None:
        self._shell: subprocess.Popen[bytes] | None = None
        self._told = ""

    def hold(self, pids: Iterable[int]) -> None:
        """Exactly these are to go on then, and in that order."""
        now = " ".join(map(str, pids))
        if now == self._told and (not now or self._is_there()):
            return
        self._told = now
        if now and not self._is_there():
            self._shell = self._start()
        if self._shell is None:
            return
        try:
            self._shell.stdin.write(f"{now}\n".encode())
            self._shell.stdin.flush()
        except OSError:
            pass                             # it has been ended just now
        if not now:                          # it is not needed any more
            self._part_with_it()

    def _is_there(self) -> bool:
        return self._shell is not None and self._shell.poll() is None

    def _start(self) -> subprocess.Popen[bytes] | None:
        self._part_with_it()
        try:
            # In a session of its own, or closing the terminal would put an end to it as well.
            shell = subprocess.Popen(
                ["/bin/sh", "-c", _WAIT, "aegis"], stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True,
            )
        except OSError:
            return None                      # no shell, as on Windows
        helpers.adopt(shell)
        return shell

    def _part_with_it(self) -> None:
        shell, self._shell = self._shell, None
        if shell is not None:
            try:
                shell.stdin.close()
            except OSError:
                pass
            helpers.part_with(shell)
