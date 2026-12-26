"""Drives that an ordinary program serves, and what that means for whoever looks for a culprit."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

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


@pytest.mark.parametrize("kernel, serving, unseen", [
    ((6, 18), {7: {42}, 8: {43}}, []),                           # everybody is known
    ((6, 18), {8: {43}, 9: {None}}, ["/home/ala/Moja chmura", "/home/ala/Praca"]),
    ((6, 8), {9: {None}}, []),                                   # that may be the one
    ((6, 8), {}, ["/home/ala/Moja chmura", "/home/ala/Praca", "/run/user/1000/doc"]),
])
def test_a_drive_may_be_served_by_one_who_lets_nobody_look(
    device, monkeypatch, kernel, serving, unseen
):
    monkeypatch.setattr(drives.os, "getuid", lambda: 1000)
    monkeypatch.setattr(drives.os, "listdir", lambda path: ["self", *map(str, serving), "10"])
    monkeypatch.setattr(drives, "_connections", lambda pid: serving.get(pid, set()))
    monkeypatch.setattr(drives, "_kernel", lambda: kernel)
    assert drives.served_unseen(iter(["/"])) == unseen
    # It does not matter who serves one that nobody has to go through, or that of others.
    assert drives.served_unseen(["/home/ala/Praca/umowy"]) == unseen[1:2]
    assert drives.served_unseen(["/srv"]) == drives.served_unseen(["/media/ola/pendrive"]) == []


@pytest.fixture()
def programs():
    """Three that do nothing at all."""
    started = [subprocess.Popen(["sleep", "30"]) for _ in range(3)]
    yield started
    for program in started:
        program.kill()
        program.wait(5)


def stands(program: subprocess.Popen) -> bool:
    with open(f"/proc/{program.pid}/stat", encoding="ascii") as fh:
        return fh.read().rsplit(") ", 1)[1][0] == "T"


def test_stopping_it_for_a_moment_tells(programs, monkeypatch):
    """The drive has nothing to say as long as the first of them stands still."""
    server, other, ended = programs
    ended.kill()
    ended.wait(5)
    monkeypatch.setattr(drives, "_found_out", {})
    asked = []

    def statvfs(where: str) -> None:
        asked.append(where)
        while stands(server):
            time.sleep(0.005)

    monkeypatch.setattr(drives.os, "statvfs", statvfs)
    assert not drives.stands_still_with(other.pid, "/sejf") and drives._found_out == {}
    assert not drives.stands_still_with(ended.pid, "/sejf")
    assert drives.stands_still_with(server.pid, "/sejf") and set(asked) == {"/sejf"}
    assert not stands(server) and not stands(other)
    assert drives.drives_of(server.pid) == ["/sejf"] and drives.drives_of(other.pid) is None
    assert drives.found_out() == {server.pid}
    # Somebody else may get the same number one day.
    monkeypatch.setattr(drives, "_started", lambda pid: b"12345")
    assert drives.drives_of(server.pid) is None and drives.found_out() == set()


@pytest.mark.parametrize("answers", [
    [],                                      # never: one cannot tell anything by that
    [True],                                  # it falls silent just then, all by itself
])
def test_a_drive_may_be_silent_for_reasons_of_its_own(programs, monkeypatch, answers):
    monkeypatch.setattr(drives, "_found_out", {})
    monkeypatch.setattr(drives, "_SLOWEST", 0.1)
    over = threading.Event()
    monkeypatch.setattr(
        drives.os, "statvfs", lambda where: answers.pop() if answers else over.wait(10)
    )
    try:
        assert not drives.stands_still_with(programs[0].pid, "/sejf")
        assert drives._found_out == {} and not stands(programs[0])
    finally:
        over.set()


def test_nobody_is_left_standing_if_aegis_has_to_wait_for_him(programs, monkeypatch):
    """Some calls make all of Python wait.  Then nobody else could let him go on, either."""
    server, *_ = programs
    monkeypatch.setattr(drives, "_found_out", {})
    calls = []

    def answers_after(where: str, patience: float) -> float | None:
        calls.append(stands(server))
        if not calls[-1]:
            return 0.0
        while stands(server):
            time.sleep(0.005)
        return None

    monkeypatch.setattr(drives, "_answers_after", answers_after)
    began = time.monotonic()
    assert drives.stands_still_with(server.pid, "/sejf") and calls == [False, True, False]
    assert 1.0 < time.monotonic() - began < 8.0


@pytest.fixture()
def images(tmp_path, monkeypatch):
    """Two AppImages that are running, and somebody who serves a drive without being one."""
    monkeypatch.setattr(drives, "_images", {})
    code = Path(os.path.realpath(sys.executable)).read_bytes()
    env = {
        **os.environ, "PYTHONHOME": sys.base_prefix,
        "LD_LIBRARY_PATH": os.path.join(sys.base_prefix, "lib"),
    }
    serving, started = {}, []
    for name, mark, drive in (
        ("edytor.AppImage", b"AI\x02", "/tmp/.mount_edytorAbC123"),
        ("zly.AppImage", b"AI\x02", "/tmp/.mount_zlyXyZ789"),
        ("rclone", b"\0\0\0", "/tmp/.mount_chmura"),
    ):
        image = tmp_path / name
        image.write_bytes(code[:8] + mark + code[11:])
        image.chmod(0o755)
        started.append(subprocess.Popen([image, "-S", "-c", "input()"], stdin=subprocess.PIPE, env=env))
        serving[started[-1].pid] = [drive]
    assert not any(program.poll() for program in started)
    monkeypatch.setattr(drives, "drives_of", serving.get)
    yield serving
    for program in started:
        program.communicate()


@pytest.mark.skipif(sys.platform != "linux", reason="AppImage jest tylko na Linuksie")
def test_an_appimage_is_what_it_was_started_from(images, tmp_path, monkeypatch):
    evil = str(tmp_path / "zly.AppImage")
    assert drives.image_of("/tmp/.mount_zlyXyZ789/usr/bin/zly") == evil
    assert drives.image_of("/tmp/.mount_edytorAbC123/AppRun") == str(tmp_path / "edytor.AppImage")
    # Whatever the user keeps on a drive of his is not a part of whoever serves it.
    assert drives.image_of("/tmp/.mount_chmura/zly.py") is None
    assert drives.image_of("/home/ala/Chmura/zly.py") is None
    assert drives.image_of("/tmp/.mount_nikt/zly.py") is None
    assert drives.servers_of(evil) == [
        pid for pid, served in images.items() if served == ["/tmp/.mount_zlyXyZ789"]
    ]
    assert drives.servers_of(str(tmp_path / "rclone")) == drives.servers_of("") == []
    # Nobody can be asked any more once it has ended.
    images.clear()
    assert drives.image_of("/tmp/.mount_zlyXyZ789/usr/bin/inny") == evil
    assert drives.image_of("/tmp/.mount_innyQwE456/usr/bin/inny") is None


@pytest.mark.skipif(sys.platform != "linux", reason="AppImage jest tylko na Linuksie")
@pytest.mark.parametrize("source, expected", [("zly.AppImage", "zly.AppImage"), ("dysk", None)])
def test_older_kernels_do_not_tell_whose_drive_it_is(images, tmp_path, monkeypatch, source, expected):
    """Better to put away nothing than what is innocent."""
    drive = "/tmp/.mount_zlyXyZ789"
    monkeypatch.setattr(drives, "drives_of", lambda pid: [drive] if pid in images else None)
    monkeypatch.setattr(drives, "_mounts", lambda: [
        drives._Mount(44, 1000, "/tmp/.mount_edytorAbC123", "edytor.AppImage"),
        drives._Mount(45, 1000, drive, source),
    ])
    assert drives.image_of(drive + "/AppRun") == (expected and str(tmp_path / expected))


MOUNT = """
import ctypes, os, struct, subprocess, sys
from aegis.realtime import drives
where, server = sys.argv[1:]
try:
    device = os.open("/dev/fuse", os.O_RDWR)
except OSError:
    sys.exit(77)
libc = ctypes.CDLL(None, use_errno=True)
options = f"fd={device},rootmode=40000,user_id={os.getuid()},group_id={os.getgid()}"
if libc.mount(b"dysk", os.fsencode(where), b"fuse.dysk", 6, options.encode()):
    sys.exit(77)
print(drives.drives_of(os.getpid()) == [where])
# Now somebody else does it, and does not let anybody look.
serving = subprocess.Popen([sys.executable, "-c", server, str(device)], pass_fds=[device])
other = subprocess.Popen(["sleep", "30"])
os.close(device)
drives._connections = lambda pid: set()
print(drives.served_unseen([where]) == [where])
print([drives.stands_still_with(one.pid, where) for one in (other, serving)] == [False, True])
print([drives.drives_of(one.pid) for one in (other, serving)] == [None, [where]])
os.statvfs(where)
for one in (other, serving):
    one.kill()
"""

#: Answers what it is asked first, and how much room there is, and nothing else.
SERVER = """
import os, struct, sys
device = int(sys.argv[1])
while True:
    size, what, number = struct.unpack_from("<IIQ", os.read(device, 1 << 17))
    answer = struct.pack("<IIII48x", 7, 31, 1 << 17, 0) if what == 26 else bytes(80)
    known = what in (17, 26)
    answer = answer if known else b""
    os.write(device, struct.pack("<IiQ", 16 + len(answer), 0 if known else -38, number) + answer)
"""


@pytest.mark.skipif(shutil.which("unshare") is None, reason="wymaga unshare")
def test_a_real_one(tmp_path):
    """In a world of its own, where nobody else gets to see it."""
    where = tmp_path / "Moja chmura"
    where.mkdir()
    said = subprocess.run(
        ["unshare", "-Urm", sys.executable, "-c", MOUNT, str(where), SERVER],
        capture_output=True, text=True, timeout=30,
        env={**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)},
    )
    if said.returncode == 77 or said.stderr.startswith("unshare:"):
        pytest.skip("tu nie wolno podłączyć dysku")
    assert said.stdout.split() == ["True"] * 4, said.stderr
