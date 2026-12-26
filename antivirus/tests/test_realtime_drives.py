"""Drives that an ordinary program serves, and what that means for whoever looks for a culprit."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys

import pytest

from aegis.realtime import drives

pytestmark = pytest.mark.skipif(
    not os.path.exists("/proc/self/mountinfo"), reason="wymaga /proc/<pid>/mountinfo"
)

#: ext4 on the whole disk, two drives of user 1000, the first of them to be seen at two
#: places, and one of user 1001; on a device of its own, as ntfs-3g has it.
MOUNTED = rb"""24 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
56 24 0:42 / /home/ala/Moja\040chmura rw,nosuid shared:7 - fuse.rclone chmura: rw,user_id=1000,group_id=1000
57 24 0:42 /praca /home/ala/Praca rw,nosuid - fuse.rclone chmura: rw,user_id=1000,group_id=1000
58 24 0:43 / /run/user/1000/doc rw,nosuid - fuse.portal portal rw,user_id=1000,group_id=1000
59 24 8:17 / /media/ola/pendrive rw - fuseblk /dev/sdb1 rw,allow_other,user_id=1001,group_id=0
60 24 0:44 / /sys/fs/fuse/connections rw - fusectl fusectl rw
to nie jest wiersz tabeli
"""


@pytest.fixture()
def device(tmp_path, monkeypatch):
    """Something to hold open, and a table of what is mounted."""
    (tmp_path / "mountinfo").write_bytes(MOUNTED)
    monkeypatch.setattr(drives, "_TABLE", str(tmp_path / "mountinfo"))
    handle = tmp_path / "fuse"
    handle.write_text("")
    monkeypatch.setattr(drives, "DEVICE", str(handle))
    with open(handle):
        yield handle


@pytest.mark.parametrize("number, where", [
    (42, ["/home/ala/Moja chmura", "/home/ala/Praca"]),
    (43, ["/run/user/1000/doc"]),
    (8 << 20 | 17, ["/media/ola/pendrive"]),
    (99, []),                                # it is there, but not for us to see
])
def test_which_drives_a_program_serves(device, monkeypatch, number, where):
    monkeypatch.setattr(drives, "_connections", lambda pid: {number})
    assert drives.drives_of(os.getpid()) == where and drives.serves_a_drive(os.getpid())


@pytest.mark.parametrize("user, where", [
    (1000, ["/home/ala/Moja chmura", "/home/ala/Praca", "/run/user/1000/doc"]),
    (1002, None),                            # he has mounted nothing
])
def test_older_kernels_do_not_tell_which(device, monkeypatch, user, where):
    """They only say that the device is open.  So it could be any drive of that user."""
    monkeypatch.setattr(drives, "_kernel", lambda: (6, 8))
    genuine = os.stat
    monkeypatch.setattr(drives.os, "stat", lambda path, **how: (
        os.stat_result([0, 0, 0, 0, user, *[0] * 5])
        if str(path).startswith("/proc/") else genuine(path, **how)
    ))
    assert drives.drives_of(os.getpid()) == where


def test_having_opened_the_device_is_nothing(device, monkeypatch):
    """Everybody may do that.  He does not have to be spared for it."""
    monkeypatch.setattr(drives, "_kernel", lambda: (6, 18))
    assert drives._connections(os.getpid()) == {None}
    assert drives.drives_of(os.getpid()) is None and not drives.serves_a_drive(os.getpid())
    # Nor does anybody else serve one: this process has started another without passing it on.
    assert drives.drives_of(os.getppid()) is None and drives.drives_of(2**22 + 1) is None


@pytest.mark.parametrize("folder, there", [
    ("/home/ala/Moja chmura", True), ("/home/ala/Moja chmura/umowy", True),    # on it
    ("/home/ala", True), ("/", True),                                           # above it
    ("/home/ala/Moja", False), ("/home/ala/Moja chmura 2", False), ("/srv", False),
])
def test_does_the_way_lead_through_it(folder, there):
    found = ["/run/user/1000/doc", "/home/ala/Moja chmura"]
    assert drives.in_the_way(found, [folder]) is there
    assert not drives.in_the_way([], [folder]) and not drives.in_the_way(found, [])


MOUNT = """
import ctypes, os, sys
from aegis.realtime import drives
try:
    device = os.open("/dev/fuse", os.O_RDWR)
except OSError:
    sys.exit(77)
libc = ctypes.CDLL(None, use_errno=True)
options = f"fd={device},rootmode=40000,user_id={os.getuid()},group_id={os.getgid()}"
if libc.mount(b"dysk", os.fsencode(sys.argv[1]), b"fuse.dysk", 6, options.encode()):
    sys.exit(77)
print(drives.drives_of(os.getpid()) == [sys.argv[1]])
"""


@pytest.mark.skipif(shutil.which("unshare") is None, reason="wymaga unshare")
def test_a_real_one(tmp_path):
    """In a world of its own, where nobody else gets to see it."""
    where = tmp_path / "Moja chmura"
    where.mkdir()
    said = subprocess.run(
        ["unshare", "-Urm", sys.executable, "-c", MOUNT, str(where)],
        capture_output=True, text=True, timeout=30,
        env={**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)},
    )
    if said.returncode == 77 or said.stderr.startswith("unshare:"):
        pytest.skip("tu nie wolno podłączyć dysku")
    assert said.stdout.strip() == "True", said.stderr
