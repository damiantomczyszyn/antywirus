"""What is mounted where, according to the kernel's list."""

from __future__ import annotations

import os

import pytest

from aegis.realtime.mounts import Mounts

pytestmark = pytest.mark.skipif(not hasattr(os, "makedev"), reason="w Windows nie ma takiej listy")

ROOT = "28 1 254:0 / / rw,relatime shared:1 - ext4 /dev/vda rw\n"
STICK = "90 28 8:17 / /media/jan/Nowy\\040dysk rw,nosuid shared:44 - vfat /dev/sdb1 rw\n"
SHARE = "91 28 0:55 / /home/jan/NAS rw,relatime - cifs //nas/dom rw,vers=3.1.1\n"
CLOUD = "92 28 0:56 / /home/jan/OneDrive rw,nosuid - fuse.rclone onedrive: rw\n"
SAFE = "93 28 0:57 / /home/jan/Sejf rw,nosuid - fuse.gocryptfs /home/jan/.sejf rw\n"
NTFS = "94 28 8:33 / /media/jan/WINDOWS rw,nosuid - fuseblk /dev/sdc1 rw\n"


@pytest.fixture()
def table(tmp_path, monkeypatch):
    path = tmp_path / "mountinfo"
    path.write_text(ROOT)
    monkeypatch.setattr("aegis.realtime.mounts._TABLE", str(path))
    return path


def places(mounts: Mounts) -> tuple[list[str], list[str]]:
    came, gone = mounts.changes()
    return [mount.place for mount in came], [mount.place for mount in gone]


def test_drives_come_and_go(table):
    mounts = Mounts()
    assert places(mounts) == (["/"], [])
    assert places(mounts) == ([], [])
    table.write_text(ROOT + STICK + NTFS)
    assert places(mounts) == (["/media/jan/Nowy dysk", "/media/jan/WINDOWS"], [])
    table.write_text(ROOT + STICK.replace("90 28 8:17", "97 28 8:49") + NTFS)
    assert places(mounts) == (["/media/jan/Nowy dysk"], ["/media/jan/Nowy dysk"]), "inny pendrive"
    table.write_text(ROOT)
    assert places(mounts) == ([], ["/media/jan/Nowy dysk", "/media/jan/WINDOWS"])


def test_some_of_them_are_somewhere_else(table):
    table.write_text(ROOT + STICK + SHARE + CLOUD + SAFE + NTFS)
    mounts = Mounts()
    far = {mount.place for mount in mounts.changes()[0] if mount.far}
    assert far == {"/home/jan/NAS", "/home/jan/OneDrive"} == set(mounts.far_places())
    assert [mounts.is_far(os.makedev(*which)) for which in (
        (0, 55), (0, 56), (0, 57), (8, 17), (8, 33), (254, 0), (0, 99),
    )] == [True, True, False, False, False, False, False]


def test_not_everywhere_is_there_a_record_of_changes(table):
    """On a USB stick whoever puts the date of a file back has never been there."""
    table.write_text(ROOT + STICK + SHARE + CLOUD + SAFE + NTFS)
    mounts = Mounts()
    assert [mounts.keeps_track(os.makedev(*which)) for which in (
        (254, 0), (8, 17), (0, 55), (0, 56), (0, 57), (8, 33), (0, 99),
    )] == [True, False, True, False, True, False, True]
    table.write_text(ROOT + STICK.replace("vfat", "btrfs"))
    mounts.changes()
    assert mounts.keeps_track(os.makedev(8, 17)), "to już inny pendrive"


def test_a_drive_is_known_as_soon_as_somebody_comes_across_it(table):
    """Whoever goes through the folders may get there before we have looked again."""
    mounts = Mounts()
    mounts.changes()
    table.write_text(ROOT + SHARE)
    assert mounts.is_far(os.makedev(0, 55))
    assert places(mounts) == (["/home/jan/NAS"], []), "a i tak trzeba o nim powiedzieć"


def test_not_everything_in_the_list_is_a_drive(table):
    """One of these only waits for somebody to ask, the other shows what is in other folders."""
    table.write_text(
        ROOT + "95 28 0:60 / /home/jan/praca rw - autofs /etc/auto.praca rw\n"
        "96 28 0:61 / /var/lib/docker/overlay2/ab/merged rw - overlay overlay rw\nbzdury\n"
    )
    mounts = Mounts()
    assert places(mounts) == (["/"], [])
    assert [mounts.is_view(os.makedev(*which)) for which in ((0, 60), (0, 61), (254, 0))] == [
        False, True, False,
    ]
    assert mounts.is_far(os.makedev(0, 60))


@pytest.mark.parametrize("kind", ["overlay", "fuse.fuse-overlayfs"])
def test_a_container_is_not_far_away(table, kind):
    """All of its files are on one of these, and so are those of a system started from a stick."""
    table.write_text(f"86 83 0:43 / / rw,relatime - {kind} overlay rw,lowerdir=/a,upperdir=/b\n")
    mounts = Mounts()
    assert mounts.is_view(os.makedev(0, 43)) and not mounts.is_far(os.makedev(0, 43))
    assert places(mounts) == ([], []) and mounts.far_places() == []


def test_without_such_a_list_nothing_is_said(tmp_path, monkeypatch):
    monkeypatch.setattr("aegis.realtime.mounts._TABLE", str(tmp_path / "nie-ma"))
    mounts = Mounts()
    assert places(mounts) == ([], []) and not mounts.is_far(1)
