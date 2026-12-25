"""A lock that other Aegis processes respect as well.

The window, ``aegis realtime`` and a command in a terminal share a few small
files: which programs wait for a decision, what the user trusts.  Every one of
them reads such a file, changes it and writes it back.  Unless they take turns,
one of them writes back what another has just changed.
"""

from __future__ import annotations

import os
import threading
import time
from pathlib import Path
from types import TracebackType

try:  # pragma: no cover - one of the two, depending on the system
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None  # type: ignore[assignment]
    try:
        import msvcrt
    except ImportError:
        msvcrt = None  # type: ignore[assignment]

__all__ = ["SharedLock"]

_LOOK_AGAIN_SEC = 0.005


class SharedLock:
    """Reentrant within a process, exclusive between processes.

    Waiting for another process has a limit.  It may have been frozen while it held
    the lock, by Ctrl+Z for instance, and protection that hangs along with it would
    be worse than two changes getting in each other's way once.  For the same reason
    a place where nothing can be locked is no obstacle.
    """

    def __init__(self, path: str | os.PathLike[str], *, patience: float = 2.0) -> None:
        self._path = Path(path)
        self._patience = patience
        self._inside = threading.RLock()
        self._depth = 0
        self._fd: int | None = None

    @property
    def shared(self) -> bool:
        """Are other processes being kept out right now?"""
        return self._fd is not None

    def __enter__(self) -> "SharedLock":
        self._inside.acquire()
        self._depth += 1
        if self._depth == 1:
            try:
                self._fd = self._keep_others_out()
            except BaseException:            # Ctrl+C while waiting
                self._depth -= 1
                self._inside.release()
                raise
        return self

    def __exit__(
        self, kind: type[BaseException] | None, error: BaseException | None,
        where: TracebackType | None,
    ) -> None:
        self._depth -= 1
        if self._depth == 0 and self._fd is not None:
            fd, self._fd = self._fd, None
            os.close(fd)                     # lets go of the lock, too
        self._inside.release()

    def _keep_others_out(self) -> int | None:
        try:
            fd = os.open(self._path, os.O_RDWR | os.O_CREAT, 0o600)
        except OSError:
            return None
        try:
            deadline = time.monotonic() + self._patience
            while not self._taken(fd):
                if time.monotonic() >= deadline:
                    os.close(fd)
                    return None
                time.sleep(_LOOK_AGAIN_SEC)
            return fd
        except BaseException as exc:
            os.close(fd)
            if isinstance(exc, OSError):     # a file system without locks
                return None
            raise

    @staticmethod
    def _taken(fd: int) -> bool:
        """Try once.  False means somebody else has it at the moment."""
        try:
            if fcntl is not None:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            elif msvcrt is not None:  # pragma: no cover - Windows
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        except (BlockingIOError, PermissionError):
            return False
        return True
