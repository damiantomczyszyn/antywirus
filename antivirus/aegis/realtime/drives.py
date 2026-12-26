"""Drives that an ordinary program serves: ``rclone mount``, sshfs, Cryptomator, an AppImage.

Whoever reads or changes something on such a drive waits for that program to do it.  So it
writes what others have it write, as much as they do and at the same moment, and looks just
like the culprit.  But it cannot be put to the test.  When it stands still, so does everybody
who uses the drive: the culprit, which would speak against the wrong one, and Aegis itself,
waiting for somebody it has stopped and could not let go any more.

A few let nobody look into them.  Those are found out by stopping them for a moment, while
somebody else is ready to let them go on.
"""

from __future__ import annotations

import os
import re
import signal
import subprocess
import threading
import time
from collections.abc import Iterable, Sequence
from typing import NamedTuple

from ..core import helpers

__all__ = [
    "DEVICE", "drives_of", "found_out", "in_the_way", "served_unseen", "serves_a_drive",
    "stands_still_with",
]

#: Requests are fetched from here, and answered.  Everybody may open it, but only whoever
#: has mounted something with it has anything to serve.
DEVICE = "/dev/fuse"
#: Everything that is mounted, as Aegis sees it.
_TABLE = "/proc/self/mountinfo"

#: Since then the kernel certainly tells which drive an open device belongs to.
_TELLS_SINCE = (6, 18)

#: A drive that takes longer than that to answer does not tell anything by being silent.
_SLOWEST = 1.0
#: It has to stay silent for this long at least, and this many times longer than usual.
_SILENT_SEC = 0.2
_SILENT_TIMES = 4
#: Who was found out to serve which drive: by number and start time.
_found_out: dict[tuple[int, bytes], str] = {}


class _Mount(NamedTuple):
    number: int                              # of the device, as the kernel calls it
    user: int | None                         # who has mounted it
    where: str


def serves_a_drive(pid: int) -> bool:
    """Does somebody have to wait whenever this process stands still?"""
    return drives_of(pid) is not None


def drives_of(pid: int) -> list[str] | None:
    """Where the drives that this process serves are mounted, as far as that can be seen.

    ``None`` if it serves none, or lets nobody look into it and has not been found out.
    """
    if _found_out and (drive := _found_out.get((pid, _started(pid)))) is not None:
        return [drive]
    numbers = _connections(pid)
    if not numbers:
        return None
    mounts = _mounts()
    found = [mount.where for mount in mounts if mount.number in numbers]
    if found or numbers != {None}:
        return found
    if _kernel() >= _TELLS_SINCE:
        return None                          # opened, and nothing else
    try:
        user = os.stat(f"/proc/{pid}").st_uid
    except OSError:
        return None                          # it has just ended
    # One of these must be its own, if any.  Which one, older kernels do not tell.
    return [mount.where for mount in mounts if mount.user == user] or None


def in_the_way(drives: Sequence[str], folders: Iterable[str]) -> bool:
    """Does whoever goes through these folders come across one of the drives?"""
    ends = [os.path.join(drive, "") for drive in drives]
    return any(
        there.startswith(drive) or drive.startswith(there)
        for there in (os.path.join(os.path.realpath(folder), "") for folder in folders)
        for drive in ends
    )


def served_unseen(folders: Iterable[str]) -> list[str]:
    """Drives of ours on the way through these folders that nobody is seen to serve."""
    folders = list(folders)
    mounts = [
        mount for mount in _mounts()
        if mount.user == os.getuid() and in_the_way([mount.where], folders)
    ]
    if not mounts:
        return []
    known = {
        number for entry in os.listdir("/proc") if entry.isdigit()
        for number in _connections(int(entry))
    }
    if None in known and _kernel() < _TELLS_SINCE:
        return []                            # somebody does serve one, and it may be any of these
    return [mount.where for mount in mounts if mount.number not in known]


def stands_still_with(pid: int, drive: str) -> bool:
    """Does nobody answer for the *drive* any more when that process stands still?

    Then it is the one who serves it, which is remembered.  It takes a fraction of a second
    to find out.  Should all of Aegis come to wait for the drive meanwhile, there is a shell
    that lets the process go on.
    """
    who, usually = (pid, _started(pid)), _answers_after(drive, _SLOWEST)
    if usually is None or not who[1]:
        return False                         # there is no telling
    patience = max(_SILENT_SEC, usually * _SILENT_TIMES)
    rescue = subprocess.Popen(
        ["/bin/sh", "-c", f"sleep {patience + 1}; kill -CONT {pid}"],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    helpers.adopt(rescue)
    try:
        os.kill(pid, signal.SIGSTOP)
        time.sleep(0.02)                     # each of its threads has to get its turn first
        silent = _answers_after(drive, patience) is None and _started(pid) == who[1]
        os.kill(pid, signal.SIGCONT)
    except OSError:
        return False                         # it has ended
    finally:
        rescue.kill()
        helpers.part_with(rescue)
    # It may have been silent for reasons of its own.  Then it still is.
    if not silent or _answers_after(drive, _SLOWEST) is None:
        return False
    _found_out[who] = drive
    return True


def found_out() -> set[int]:
    """Those who let nobody look into them, but serve a drive all the same."""
    return {pid for pid, started in list(_found_out) if _started(pid) == started}


def _answers_after(drive: str, patience: float) -> float | None:
    """How long it takes until the drive answers, ``None`` if it is not that soon."""

    def ask() -> None:
        try:
            os.statvfs(drive)                # nobody but whoever serves it knows
        except OSError:
            pass

    began = time.monotonic()
    asking = threading.Thread(target=ask, daemon=True)
    asking.start()
    asking.join(patience)
    return None if asking.is_alive() else time.monotonic() - began


def _started(pid: int) -> bytes:
    """When the process was started, in the words of the kernel; empty if it has ended."""
    try:
        with open(f"/proc/{pid}/stat", "rb") as fh:
            return fh.read().rsplit(b")", 1)[1].split()[19]
    except (OSError, IndexError):
        return b""


def _connections(pid: int) -> set[int | None]:
    """One number for each drive the process answers for, ``None`` if it is not told."""
    found: set[int | None] = set()
    try:
        handles = os.listdir(f"/proc/{pid}/fd")
    except OSError:
        return found
    for handle in handles:
        try:
            if os.readlink(f"/proc/{pid}/fd/{handle}") != DEVICE:
                continue
            with open(f"/proc/{pid}/fdinfo/{handle}", encoding="ascii") as fh:
                told = [line.split()[1] for line in fh if line.startswith("fuse_connection:")]
            found.add(int(told[0]) if told else None)
        except (OSError, ValueError, IndexError):
            continue
    return found


def _mounts() -> list[_Mount]:
    """Every drive of this kind that Aegis can come across."""
    found = []
    try:
        with open(_TABLE, "rb") as fh:
            lines = fh.read().splitlines()
    except OSError:
        return found
    for line in lines:
        # 56 28 0:42 / /home/ala/Chmura rw,nosuid - fuse.rclone chmura: rw,user_id=1000,...
        try:
            fields = line.split()
            kind, _source, options = fields[fields.index(b"-") + 1 :]
            if not kind.startswith(b"fuse"):
                continue
            major, minor = map(int, fields[2].split(b":"))
            user = re.search(rb"(?:^|,)user_id=(\d+)", options)
        except (ValueError, IndexError):
            continue
        found.append(_Mount(
            major << 20 | minor, int(user[1]) if user else None, _unescaped(fields[4])
        ))
    return found


def _unescaped(path: bytes) -> str:
    """Spaces and the like are written as ``\\040`` there."""
    return os.fsdecode(re.sub(rb"\\([0-7]{3})", lambda found: bytes([int(found[1], 8)]), path))


def _kernel() -> tuple[int, ...]:
    if not hasattr(os, "uname"):
        return ()
    return tuple(int(part) for part in re.findall(r"\d+", os.uname().release)[:2])
