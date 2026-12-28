"""What is mounted where.

The kernel tells what happens in a folder.  That a drive has been mounted there, so that there
is something else to be seen in it from now on, is not part of that.  But it keeps a list of
all mounts, and to look at that now and then costs next to nothing.

It also says which of them are far away.  The files on a USB stick can all be looked into as
soon as it is plugged in.  To do the same with somebody's OneDrive means to download it.  And
where nobody keeps track of what is done to a file, a program can hide that it was there.

This is only about Linux.  Elsewhere a drive that turns up inside a protected folder is
noticed when the folders are compared the next time.
"""

from __future__ import annotations

import os
import re
import threading
from dataclasses import dataclass

__all__ = ["Mount", "Mounts"]

_TABLE = "/proc/self/mountinfo"

#: What is in these is somewhere else.
_FAR = frozenset({
    "9p", "afs", "autofs", "beegfs", "ceph", "cifs", "coda", "davfs", "glusterfs", "lustre",
    "ncpfs", "nfs", "nfs4", "orangefs", "smb3", "smbfs",
})
#: These put together what is in other folders.  Docker does that for every container; for those
#: who live in one it is where all of their files are.
_VIEWS = frozenset({"aufs", "fuse.fuse-overlayfs", "overlay"})
#: So they are no drives, and neither is what stands for something that will be mounted as soon
#: as somebody asks for it.
_NO_DRIVES = _VIEWS | {"autofs"}
#: Most of what an ordinary program looks after (FUSE) is somewhere else, but not these.
_NEAR = _VIEWS | {
    "fuse.bindfs", "fuse.cryfs", "fuse.encfs", "fuse.exfat", "fuse.gocryptfs", "fuse.mergerfs",
    "fuse.ntfs-3g",
}


#: FAT has no room for the time when anything about a file was changed.  What is said there is
#: the date, and any program can set that.  (NTFS has, but from FUSE it goes by the same name as
#: exFAT.)
_NO_RECORD = frozenset({"exfat", "fuse.exfat", "fuseblk", "msdos", "vfat"})


@dataclass(frozen=True, slots=True)
class Mount:
    """Something that is mounted."""

    place: str
    #: Its number in the list, the device, and which part of it.
    what: tuple[str, str, str]
    far: bool


class Mounts:
    """The list of all mounts.  Can be asked by several threads."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._table = b""
        self._mounts: dict[str, Mount] = {}
        self._reported: dict[str, Mount] = {}
        self._devices: dict[int, bool] = {}                  # are they far away?
        self._views: set[int] = set()                        # devices as well
        self._no_record: set[int] = set()

    def is_far(self, device: int) -> bool:
        """Is what is on this device (``st_dev``) somewhere else?"""
        far = self._devices.get(device)
        if far is None:                      # it has only just been mounted, or it is a part
            with self._lock:                 # of another one: btrfs has numbers of its own
                self._read()
                far = self._devices.setdefault(device, False)
        return far

    def is_view(self, device: int) -> bool:
        """Is what is on this device to be found in other folders as well?"""
        self.is_far(device)                  # it may have only just been mounted
        return device in self._views

    def keeps_track(self, device: int) -> bool:
        """Does ctime tell that something was done to a file there, whatever its date says?"""
        self.is_far(device)                  # it may have only just been mounted
        return os.name == "posix" and device not in self._no_record    # or when it was made

    def far_places(self) -> list[str]:
        """Where the drives are mounted that are somewhere else."""
        return [mount.place for mount in self._mounts.values() if mount.far]

    def changes(self) -> tuple[list[Mount], list[Mount]]:
        """What has been mounted since the last time, and what is not there any more."""
        with self._lock:
            self._read()
            before, now = self._reported, self._mounts
            if before is now:
                return [], []
            self._reported = now
            return (
                [mount for place, mount in now.items() if before.get(place) != mount],
                [mount for place, mount in before.items() if now.get(place) != mount],
            )

    def _read(self) -> None:
        try:
            with open(_TABLE, "rb") as handle:
                table = handle.read()
        except OSError:                      # not Linux, or nobody may know
            return
        if table == self._table:
            return
        mounts: dict[str, Mount] = {}
        devices: dict[int, bool] = {}
        views: set[int] = set()
        no_record: set[int] = set()
        for line in os.fsdecode(table).split("\n"):
            about, _, source = line.partition(" - ")
            try:
                number, _above, device, part, place = about.split(" ")[:5]
                major, minor = map(int, device.split(":"))
            except ValueError:
                continue
            kind = source.split(" ")[0]
            far = kind in _FAR or (kind.split(".")[0] == "fuse" and kind not in _NEAR)
            devices[os.makedev(major, minor)] = far
            if kind in _VIEWS:
                views.add(os.makedev(major, minor))
            if kind in _NO_RECORD or (far and kind.startswith("fuse")):
                no_record.add(os.makedev(major, minor))
            if kind not in _NO_DRIVES:
                place = re.sub(r"\\([0-7]{3})", lambda code: chr(int(code[1], 8)), place)
                mounts[place] = Mount(place, (number, device, part), far)
        self._table, self._mounts, self._devices = table, mounts, devices
        self._views, self._no_record = views, no_record
