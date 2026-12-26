"""Drives that an ordinary program serves: ``rclone mount``, sshfs, Cryptomator, an AppImage.

Whoever reads or changes something on such a drive waits for that program to do it.  So it
writes what others have it write, as much as they do and at the same moment, and looks just
like the culprit.  But it cannot be put to the test.  When it stands still, so does everybody
who uses the drive: the culprit, which would speak against the wrong one, and Aegis itself,
waiting for somebody it has stopped and could not let go any more.
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterable, Sequence
from typing import NamedTuple

__all__ = ["DEVICE", "drives_of", "in_the_way", "serves_a_drive"]

#: Requests are fetched from here, and answered.  Everybody may open it, but only whoever
#: has mounted something with it has anything to serve.
DEVICE = "/dev/fuse"
#: Everything that is mounted, as Aegis sees it.
_TABLE = "/proc/self/mountinfo"

#: Since then the kernel certainly tells which drive an open device belongs to.
_TELLS_SINCE = (6, 18)


class _Mount(NamedTuple):
    number: int                              # of the device, as the kernel calls it
    user: int | None                         # who has mounted it
    where: str


def serves_a_drive(pid: int) -> bool:
    """Does somebody have to wait whenever this process stands still?"""
    return drives_of(pid) is not None


def drives_of(pid: int) -> list[str] | None:
    """Where the drives that this process serves are mounted, as far as that can be seen.

    ``None`` if it serves none, or lets nobody look into it.
    """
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
