"""Tests for aegis.core.quarantine (the obfuscated vault)."""

from __future__ import annotations

import contextlib
import errno
import hashlib
import io
import json
import os
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tarfile
import threading
import time
import tracemalloc

import pytest

from aegis.core import quarantine as module
from aegis.core.quarantine import ENTRY_SUFFIX, META_SUFFIX, Quarantine, delete_file
from aegis.core.scanner import Scanner
from aegis.core.signatures import SignatureDB
from aegis.intel.baseline import ensure_baseline
from aegis.models import ActionKind, FileVerdict, Severity


@pytest.fixture()
def vault(config, bus) -> Quarantine:
    return Quarantine(config, bus)


@pytest.fixture()
def victim(tmp_path, eicar_bytes) -> os.PathLike:
    target = tmp_path / "zarazone" / "eicar.com"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(eicar_bytes)
    target.chmod(0o644)
    return target


def quarantine_one(vault: Quarantine, path) -> str:
    result = vault.quarantine(path, threat_name="Sim.Eicar.TestFile")
    assert result.ok, result.detail
    return result.detail


# --------------------------------------------------------------------------
# happy path
# --------------------------------------------------------------------------
def test_quarantine_moves_and_obfuscates(vault: Quarantine, victim, eicar_bytes, config) -> None:
    result = vault.quarantine(victim, threat_name="Sim.Eicar.TestFile")

    assert result.ok is True
    assert result.kind is ActionKind.QUARANTINE
    assert result.target == str(victim)
    entry_id = result.detail
    assert entry_id and vault.get(entry_id) is not None
    assert not os.path.exists(victim), "oryginał musi zniknąć z dysku użytkownika"

    stored = config.quarantine_dir / f"{entry_id}{ENTRY_SUFFIX}"
    assert stored.is_file()
    raw = stored.read_bytes()
    assert len(raw) == len(eicar_bytes)
    assert raw != eicar_bytes
    assert eicar_bytes not in raw, "próbka nie może leżeć w skarbcu w czystej postaci"
    assert stat.S_IMODE(stored.stat().st_mode) == 0o600


def test_entry_metadata(vault: Quarantine, victim, eicar_bytes) -> None:
    import hashlib

    verdict = FileVerdict(
        path=str(victim),
        size=len(eicar_bytes),
        sha256=hashlib.sha256(eicar_bytes).hexdigest(),
        severity=Severity.CRITICAL,
    )
    entry_id = vault.quarantine(victim, verdict=verdict, threat_name="Sim.Eicar.TestFile").detail
    entry = vault.get(entry_id)
    assert entry is not None
    assert entry.original_path == str(victim)
    assert entry.size == len(eicar_bytes)
    assert entry.sha256 == hashlib.sha256(eicar_bytes).hexdigest()
    assert entry.threat_name == "Sim.Eicar.TestFile"
    assert entry.severity is Severity.CRITICAL
    assert entry.original_mode == 0o644
    assert entry.vault_name.endswith(ENTRY_SUFFIX)


def test_threat_name_falls_back_to_the_verdict(vault: Quarantine, victim) -> None:
    from aegis.models import Detection, DetectionLayer

    verdict = FileVerdict(path=str(victim), severity=Severity.HIGH)
    verdict.detections = [
        Detection(
            layer=DetectionLayer.SIGNATURE,
            rule="hash_match",
            threat_name="Sim.Family.FromVerdict",
            score=100.0,
        )
    ]
    entry_id = vault.quarantine(victim, verdict=verdict).detail
    assert vault.get(entry_id).threat_name == "Sim.Family.FromVerdict"


def test_read_payload_roundtrip(vault: Quarantine, victim, eicar_bytes) -> None:
    entry_id = quarantine_one(vault, victim)
    assert vault.read_payload(entry_id) == eicar_bytes


@pytest.mark.parametrize("size", [0, 1, 63, 64, 65, 4096, 1024 * 1024 + 7])
def test_read_payload_roundtrip_across_keystream_blocks(
    vault: Quarantine, tmp_path, size: int
) -> None:
    """A chunk/keystream alignment bug only shows up at odd sizes."""
    payload = os.urandom(size)
    target = tmp_path / f"blob-{size}.bin"
    target.write_bytes(payload)
    entry_id = quarantine_one(vault, target)
    assert vault.read_payload(entry_id) == payload


@pytest.mark.parametrize("linked", [True, False], ids=["dowiązanie", "druga-kopia"])
def test_a_file_that_would_not_fit_into_memory_comes_back(vault, tmp_path, monkeypatch, linked) -> None:
    """It used to take twice its size, so a big one could be put away but not be restored."""
    target, part = tmp_path / "obraz.iso", os.urandom(1 << 20)
    with open(target, "wb") as fh:
        fh.writelines(part[at:] + part[:at] for at in range(24))
    before = hashlib.sha256(target.read_bytes()).hexdigest()
    if not linked:
        monkeypatch.setattr(module.os, "link", lambda *_a, **_k: (_ for _ in ()).throw(OSError("FAT")))
    tracemalloc.start()
    try:
        entry_id = quarantine_one(vault, target)
        assert not target.exists() and vault.restore(entry_id).ok
        assert tracemalloc.get_traced_memory()[1] < 8 << 20
    finally:
        tracemalloc.stop()
    assert hashlib.sha256(target.read_bytes()).hexdigest() == before
    assert os.listdir(tmp_path) and not list(tmp_path.glob(".restore-*"))


def test_what_the_user_puts_away_unasked_is_not_called_a_threat(vault, tmp_path) -> None:
    """It was listed as "Nieznane.Zagrozenie", level high, although nobody had found anything."""
    target = tmp_path / "notatka.txt"
    for verdict in (None, FileVerdict(path=str(target))):
        target.write_text("zwykła notatka")
        entry = vault.get(vault.quarantine(target, verdict=verdict).detail)
        assert (entry.threat_name, entry.severity) == ("przeniesiony ręcznie", Severity.CLEAN)
    target.write_text("ktoś inny już go ocenił")
    entry = vault.get(vault.quarantine(target, threat_name="Behav.EncryptInPlace").detail)
    assert entry.severity is Severity.HIGH


def test_identical_files_get_different_vault_bytes(vault: Quarantine, tmp_path) -> None:
    """Per-entry keys: two copies of one sample must not look identical."""
    payload = b"IDENTYCZNA-TRESC" * 100
    first = tmp_path / "a.bin"
    second = tmp_path / "b.bin"
    first.write_bytes(payload)
    second.write_bytes(payload)
    id_a = quarantine_one(vault, first)
    id_b = quarantine_one(vault, second)
    raw_a = (vault.vault_dir / vault.get(id_a).vault_name).read_bytes()
    raw_b = (vault.vault_dir / vault.get(id_b).vault_name).read_bytes()
    assert raw_a != raw_b
    assert vault.read_payload(id_a) == vault.read_payload(id_b) == payload


def test_every_entry_has_its_own_key(vault: Quarantine, tmp_path) -> None:
    """One shared key meant one failed read could make every entry unreadable."""
    ids = []
    for name in "ab":
        target = tmp_path / name
        target.write_bytes(b"ta sama tresc" * 10)
        ids.append(quarantine_one(vault, target))
    keys = {json.loads((vault.vault_dir / f"{i}{META_SUFFIX}").read_text())["key"] for i in ids}
    assert len(keys) == 2
    assert {p.name for p in vault.vault_dir.iterdir()} == {
        f"{i}{suffix}" for i in ids for suffix in (ENTRY_SUFFIX, META_SUFFIX)
    }


# --------------------------------------------------------------------------
# descriptions on disk
# --------------------------------------------------------------------------
def test_description_is_written_atomically_and_privately(vault: Quarantine, victim) -> None:
    entry_id = quarantine_one(vault, victim)
    meta = vault.vault_dir / f"{entry_id}{META_SUFFIX}"
    assert stat.S_IMODE(meta.stat().st_mode) == 0o600
    assert json.loads(meta.read_text(encoding="utf-8"))["entry"]["entry_id"] == entry_id
    assert not list(vault.vault_dir.glob(".*")), "plik tymczasowy nie został posprzątany"


def test_entries_are_visible_to_a_fresh_instance(config, bus, victim) -> None:
    entry_id = quarantine_one(Quarantine(config, bus), victim)
    reopened = Quarantine(config, bus)
    assert [e.entry_id for e in reopened.list()] == [entry_id]
    assert reopened.get(entry_id).threat_name == "Sim.Eicar.TestFile"


def test_two_processes_do_not_lose_each_others_entries(config, tmp_path) -> None:
    """The window and ``aegis realtime`` are routinely open at the same time.

    Both used to rewrite one index from their own memory, so whoever saved last
    erased the other's entries and left those files orphaned in the vault.
    """
    window, terminal = Quarantine(config), Quarantine(config)
    assert window.list() == []
    names = {}
    for vault, name in ((terminal, "a.bin"), (window, "b.bin"), (terminal, "c.bin")):
        target = tmp_path / name
        target.write_bytes(name.encode() * 20)
        names[quarantine_one(vault, target)] = name
    for vault in (window, terminal, Quarantine(config)):
        assert {e.entry_id for e in vault.list()} == set(names)

    gone = next(iter(names))
    assert terminal.delete(gone).ok
    assert window.get(gone) is None


def test_damaged_description_affects_only_its_own_entry(config, bus, tmp_path) -> None:
    vault = Quarantine(config, bus)
    ids = []
    for name in "abc":
        (tmp_path / name).write_bytes(name.encode() * 50)
        ids.append(quarantine_one(vault, tmp_path / name))
    (vault.vault_dir / f"{ids[1]}{META_SUFFIX}").write_text("{uciety", encoding="utf-8")

    reopened = Quarantine(config, bus)
    assert {e.entry_id for e in reopened.list()} == {ids[0], ids[2]}
    assert (vault.vault_dir / f"{ids[1]}{ENTRY_SUFFIX}").is_file(), "zawartość musi zostać"
    reopened.list()
    warnings = [e for e in bus.history() if e.level == "error" and ids[1] in e.message]
    assert len(warnings) == 1, "o uszkodzonym wpisie trzeba powiedzieć, ale tylko raz"


def _legacy_vault(config, files: dict[str, bytes]) -> bytes:
    """Lay out a vault the way version 1.0 did."""
    import hashlib

    key = b"K" * 32
    rows = []
    (config.quarantine_dir / "vault.key").write_bytes(key)
    for number, (path, content) in enumerate(files.items()):
        entry_id = f"{number:016x}"
        own = hashlib.blake2b(entry_id.encode(), key=key, digest_size=32).digest()
        (config.quarantine_dir / f"{entry_id}{ENTRY_SUFFIX}").write_bytes(
            module._xor_at(own, 0, content)
        )
        rows.append(
            {
                "entry_id": entry_id, "original_path": path, "size": len(content),
                "vault_name": f"{entry_id}{ENTRY_SUFFIX}", "threat_name": "Stare",
                "sha256": hashlib.sha256(content).hexdigest(), "original_mode": 0o640,
            }
        )
    config.quarantine_index.write_text(json.dumps({"entries": rows}), encoding="utf-8")
    return key


def test_vault_from_version_1_is_converted(config, tmp_path) -> None:
    files = {str(tmp_path / "jeden.doc"): b"pierwszy" * 9, str(tmp_path / "dwa.doc"): b"drugi" * 9}
    _legacy_vault(config, files)
    vault = Quarantine(config)
    assert {e.original_path for e in vault.list()} == set(files)
    assert not config.quarantine_index.exists()
    for entry in Quarantine(config).list():
        assert vault.restore(entry.entry_id).ok
        assert open(entry.original_path, "rb").read() == files[entry.original_path]


@pytest.mark.parametrize("damage", ["indeks", "klucz"])
def test_unreadable_version_1_vault_is_left_alone(config, bus, tmp_path, damage) -> None:
    """It used to be replaced by an empty one on the next write."""
    _legacy_vault(config, {str(tmp_path / "stary.doc"): b"stare dane"})
    victim = config.quarantine_index if damage == "indeks" else config.quarantine_dir / "vault.key"
    if damage == "indeks":
        victim.write_text("{to nie jest json", encoding="utf-8")
    else:
        victim.unlink()
        victim.mkdir()                # reading it fails, but not with "not found"
    before = {p.name for p in config.quarantine_dir.iterdir()}

    vault = Quarantine(config, bus)
    assert vault.list() == []
    (tmp_path / "nowy.bin").write_bytes(b"nowe")
    quarantine_one(vault, tmp_path / "nowy.bin")
    assert len(vault.list()) == 1
    assert before <= {p.name for p in config.quarantine_dir.iterdir()}
    assert sum("poprzedniej wersji" in e.message for e in bus.history()) == 1


def test_list_is_newest_first(vault: Quarantine, tmp_path) -> None:
    ids = []
    for index in range(3):
        target = tmp_path / f"s{index}.bin"
        target.write_bytes(b"x" * (index + 1))
        ids.append(quarantine_one(vault, target))
    assert [e.entry_id for e in vault.list()] == list(reversed(ids))
    assert len(vault) == 3


# --------------------------------------------------------------------------
# names that are not valid UTF-8
# --------------------------------------------------------------------------
@pytest.mark.skipif(sys.platform in ("win32", "darwin"), reason="nazwy są tam zawsze w Unicode")
def test_a_name_that_is_not_utf8_survives_the_vault(config, tmp_path, eicar_bytes) -> None:
    """Such a file was recognised as a threat, and then left where it was."""
    folder = os.fsencode(tmp_path) + "/ściągnięte".encode("iso-8859-2")
    os.mkdir(folder)
    name = "zażółć.com".encode("iso-8859-2")
    with open(folder + b"/" + name, "wb") as fh:
        fh.write(eicar_bytes)
    path = os.fsdecode(folder + b"/" + name)

    entry_id = quarantine_one(Quarantine(config), path)
    assert os.listdir(folder) == []
    later = Quarantine(config)                       # reads what the first one has written
    assert [e.original_path for e in later.list()] == [path]
    assert later.restore(entry_id).ok
    assert os.listdir(folder) == [name], "ta sama nazwa, co do bajtu"


@pytest.mark.skipif(sys.platform in ("win32", "darwin"), reason="nazwy są tam zawsze w Unicode")
def test_an_archive_with_such_a_name_inside_can_be_quarantined(
    vault, config, tmp_path, eicar_bytes
) -> None:
    """Whoever packs the archive chooses the names in it."""
    target = tmp_path / "faktury.tar.gz"
    member = tarfile.TarInfo(os.fsdecode("wrześniowa.com".encode("iso-8859-2")))
    member.size = len(eicar_bytes)
    with tarfile.open(target, "w:gz") as archive:
        archive.addfile(member, io.BytesIO(eicar_bytes))
    with SignatureDB(None) as db:
        ensure_baseline(db)
        verdict = Scanner(db, config).scan_file(target)
    assert verdict.severity is Severity.CRITICAL

    entry_id = vault.quarantine(target, verdict).detail
    assert not target.exists()
    assert member.name in str(Quarantine(config).get(entry_id).detections[0]["detail"])


def test_descriptions_written_without_escapes_can_still_be_read(config, tmp_path) -> None:
    target = tmp_path / "zażółć gęślą 🎄.bin"
    target.write_bytes(b"stary wpis")
    entry_id = quarantine_one(Quarantine(config), target)
    meta = config.quarantine_dir / f"{entry_id}{META_SUFFIX}"
    meta.write_text(json.dumps(json.loads(meta.read_text()), ensure_ascii=False), encoding="utf-8")
    assert Quarantine(config).restore(entry_id).ok
    assert target.read_bytes() == b"stary wpis"


# --------------------------------------------------------------------------
# restore
# --------------------------------------------------------------------------
def test_restore_puts_the_file_back(vault: Quarantine, victim, eicar_bytes) -> None:
    entry_id = quarantine_one(vault, victim)
    result = vault.restore(entry_id)
    assert result.ok is True
    assert result.kind is ActionKind.RESTORE
    assert result.target == str(victim)
    assert os.path.exists(victim)
    assert open(victim, "rb").read() == eicar_bytes
    assert stat.S_IMODE(os.stat(victim).st_mode) == 0o644
    assert vault.list() == []
    assert not (vault.vault_dir / f"{entry_id}{ENTRY_SUFFIX}").exists()


def test_restore_refuses_to_overwrite(vault: Quarantine, victim) -> None:
    entry_id = quarantine_one(vault, victim)
    with open(victim, "wb") as fh:
        fh.write(b"nowa tresc uzytkownika")
    result = vault.restore(entry_id)
    assert result.ok is False
    assert "istnieje" in result.detail
    assert open(victim, "rb").read() == b"nowa tresc uzytkownika"
    assert vault.get(entry_id) is not None, "wpis musi zostać w kwarantannie"


def test_restore_recreates_missing_parent_directories(vault: Quarantine, victim, eicar_bytes) -> None:
    entry_id = quarantine_one(vault, victim)
    os.rmdir(os.path.dirname(victim))
    assert not os.path.isdir(os.path.dirname(victim))
    assert vault.restore(entry_id).ok is True
    assert open(victim, "rb").read() == eicar_bytes


def test_restore_unknown_entry(vault: Quarantine) -> None:
    result = vault.restore("nie-ma-takiego")
    assert result.ok is False
    assert result.kind is ActionKind.RESTORE


def test_restore_reports_a_missing_vault_file(vault: Quarantine, victim) -> None:
    entry_id = quarantine_one(vault, victim)
    (vault.vault_dir / vault.get(entry_id).vault_name).unlink()
    result = vault.restore(entry_id)
    assert result.ok is False
    assert not os.path.exists(victim)


def test_restore_works_without_hard_links(vault, victim, eicar_bytes, monkeypatch) -> None:
    """FAT drives and some network shares do not support them."""
    with contextlib.suppress(AttributeError, OSError):          # only root may give files away
        os.chown(victim, 54321, 54321)
    owner = os.stat(victim).st_uid
    entry_id = quarantine_one(vault, victim)
    calls: list[int] = []

    def no_links(*_args, **_kwargs):
        calls.append(1)
        raise OSError(errno.EPERM, "Operation not permitted")

    monkeypatch.setattr(module.os, "link", no_links)
    assert vault.restore(entry_id).ok is True
    assert calls, "test nie wymusił ścieżki awaryjnej"
    assert open(victim, "rb").read() == eicar_bytes
    assert stat.S_IMODE(os.stat(victim).st_mode) == 0o644
    assert os.stat(victim).st_uid == owner
    assert os.listdir(os.path.dirname(victim)) == ["eicar.com"]


@pytest.mark.parametrize("hard_links", [True, False])
def test_restore_never_replaces_a_file_that_just_appeared(
    vault, victim, monkeypatch, hard_links
) -> None:
    """Checking first and writing later left a gap in which work could be lost."""
    entry_id = quarantine_one(vault, victim)
    genuine = vault._content

    def user_saves_meanwhile(record):
        yield from genuine(record)
        monkeypatch.setattr(module.os.path, "lexists", lambda _path: False)
        with open(victim, "wb") as fh:
            fh.write(b"nowa praca")

    monkeypatch.setattr(vault, "_content", user_saves_meanwhile)
    if not hard_links:
        monkeypatch.setattr(
            module.os, "link", lambda *_, **__: (_ for _ in ()).throw(OSError(errno.EPERM, "nie"))
        )
    result = vault.restore(entry_id)
    assert result.ok is False
    assert open(victim, "rb").read() == b"nowa praca"
    assert vault.get(entry_id) is not None
    assert os.listdir(os.path.dirname(victim)) == ["eicar.com"]


def test_failed_restore_leaves_no_live_copy_behind(vault, victim, monkeypatch) -> None:
    entry_id = quarantine_one(vault, victim)
    monkeypatch.setattr(
        module, "_place_new", lambda *_: (_ for _ in ()).throw(OSError(errno.ENOSPC, "brak miejsca"))
    )
    assert vault.restore(entry_id).ok is False
    assert os.listdir(os.path.dirname(victim)) == []
    assert vault.get(entry_id) is not None


def test_restore_refuses_damaged_content(vault, victim) -> None:
    """The vault holds the only copy, so garbage must not count as a success."""
    entry_id = quarantine_one(vault, victim)
    stored = vault.vault_dir / f"{entry_id}{ENTRY_SUFFIX}"
    content = stored.read_bytes()
    stored.write_bytes(bytes([content[0] ^ 0xFF]) + content[1:])      # the key is random, so a
    result = vault.restore(entry_id)                                  # zero may be there anyway
    assert result.ok is False
    assert not os.path.exists(victim)
    assert stored.is_file() and vault.get(entry_id) is not None


def test_restore_brings_back_the_modification_time(vault, victim) -> None:
    os.utime(victim, ns=(10**18, 10**18))
    assert vault.restore(quarantine_one(vault, victim)).ok
    assert os.stat(victim).st_mtime_ns == 10**18


# --------------------------------------------------------------------------
# who may do what with a restored file
# --------------------------------------------------------------------------
ACL, DEFAULT_ACL = "system.posix_acl_access", "system.posix_acl_default"
has_modes = pytest.mark.skipif(os.name == "nt", reason="nie ma tam takich praw")


def access_list(**rights: int) -> bytes:
    """As Linux keeps it: for the owner, one more person, the group, the most of these, others."""
    kinds = {"user": 1, "friend": 2, "group": 4, "mask": 16, "other": 32}
    return struct.pack("<L", 2) + b"".join(
        struct.pack("<HHL", kinds[who], what, os.geteuid() if who == "friend" else 0xFFFFFFFF)
        for who, what in rights.items()
    )


def attach(path, name: str, value: bytes) -> None:
    try:
        os.setxattr(path, name, value)
    except (AttributeError, OSError) as exc:
        pytest.skip(f"system plików nie ma takich atrybutów: {exc}")


def described(path) -> tuple[int, dict[str, bytes]]:
    names = os.listxattr(path) if hasattr(os, "listxattr") else []
    return stat.S_IMODE(os.stat(path).st_mode), {name: os.getxattr(path, name) for name in names}


def refuse(number: int, when=lambda *_: True):
    """In place of a function of ``os`` that is not allowed or not there."""
    def instead(*arguments, **_kwargs):
        if when(*arguments):
            raise OSError(number, os.strerror(number))

    return instead


def rewrite(vault: Quarantine, entry_id: str, change) -> Quarantine:
    """Alter a description, and a vault that has not read it yet."""
    meta = vault.vault_dir / f"{entry_id}{META_SUFFIX}"
    saved = json.loads(meta.read_text(encoding="utf-8"))
    change(saved)
    meta.write_text(json.dumps(saved), encoding="utf-8")
    return Quarantine(vault.config)


@pytest.mark.parametrize("links", [True, False], ids=["dowiązania", "bez-dowiązań"])
@pytest.mark.parametrize("rights", [
    {"user": 6, "friend": 6, "group": 0, "mask": 6, "other": 0},
    {"user": 4, "friend": 4, "group": 0, "mask": 4, "other": 4},   # no attributes after this
], ids=["0660", "0444"])
def test_a_file_that_was_shared_is_shared_again(vault, victim, monkeypatch, links, rights) -> None:
    """The other person was locked out, and the group, which had no rights, could write to it."""
    attach(victim, "user.xdg.origin.url", b"https://example.org/\xff\x00")
    attach(victim, ACL, access_list(**rights))
    before = described(victim)
    assert before[1].keys() == {"user.xdg.origin.url", ACL}
    if not links:
        monkeypatch.setattr(module.os, "link", refuse(errno.EPERM))
    result = vault.restore(quarantine_one(vault, victim))
    assert (result.ok, result.note) == (True, "") and described(victim) == before


@pytest.mark.parametrize("rights, after", [
    ({"user": 6, "friend": 6, "group": 0, "mask": 6, "other": 0}, 0o600),
    ({"user": 6, "friend": 0, "group": 4, "mask": 4, "other": 4}, 0o600),
    ({"user": 7, "friend": 7, "group": 5, "mask": 7, "other": 5}, 0o755),
], ids=["dla-jednej-osoby", "prócz-jednej-osoby", "dla-wszystkich"])
def test_a_lost_access_list_opens_the_file_to_nobody(
    vault, victim, monkeypatch, rights, after
) -> None:
    """The bits of the group stand for the most that is in the list, and so they came back."""
    attach(victim, "user.a", b"1")
    attach(victim, ACL, access_list(**rights))
    entry_id, genuine = quarantine_one(vault, victim), os.setxattr

    def only_ordinary_ones(path, name, value) -> None:
        refuse(errno.EOPNOTSUPP)() if name == ACL else genuine(path, name, value)

    monkeypatch.setattr(module.os, "setxattr", only_ordinary_ones)
    result = vault.restore(entry_id)
    assert result.ok and "ACL" in result.describe() and "mniej praw" in result.note
    assert described(victim) == (after, {"user.a": b"1"})


def test_attributes_that_do_not_come_back_are_named(vault, victim, monkeypatch) -> None:
    for name in ("user.a", "user.\x1b[2J", "user.b", "user.c", "user.d", "user.e"):
        attach(victim, name, b"1")
    entry_id = quarantine_one(vault, victim)
    monkeypatch.setattr(module.os, "setxattr", refuse(errno.EOPNOTSUPP))
    result = vault.restore(entry_id)
    assert result.ok and "user.a" in result.note and "i innych" in result.note
    assert result.note.isprintable() and "praw" not in result.note
    assert described(victim) == (0o644, {})


def test_nobody_gets_rights_from_the_folder_the_file_did_not_give(vault, victim) -> None:
    """New files in a shared folder inherit its access list.  This one is not new."""
    attach(victim.parent, DEFAULT_ACL, access_list(user=7, friend=7, group=7, mask=7, other=0))
    victim.chmod(0o640)
    assert vault.restore(quarantine_one(vault, victim)).ok
    assert described(victim) == (0o640, {})


@has_modes
@pytest.mark.parametrize("before, after", [
    (0o664, 0o644), (0o640, 0o600), (0o604, 0o600), (0o4755, 0o755), (0o600, 0o600),
], ids=oct)
def test_another_group_does_not_get_the_rights_of_the_former(
    vault, victim, monkeypatch, before, after
) -> None:
    """Who is not a member any more cannot give the file back to the group.  On some systems
    all users share the one that it belongs to then."""
    victim.chmod(before)
    entry_id = quarantine_one(vault, victim)
    vault = rewrite(vault, entry_id, lambda saved: saved.update(owner=[saved["owner"][0], 54321]))
    monkeypatch.setattr(module.os, "chown", refuse(errno.EPERM))
    result = vault.restore(entry_id)
    assert result.ok and "grupy" in result.note and "właściciela" not in result.note
    assert ("mniej praw" in result.note) == (before != after)
    assert stat.S_IMODE(victim.stat().st_mode) == after


@has_modes
@pytest.mark.parametrize("before, after", [(0o664, 0o664), (0o4775, 0o775)], ids=oct)
def test_a_new_owner_is_no_reason_to_shut_out_the_group(
    vault, victim, monkeypatch, before, after
) -> None:
    """In a folder that people share, whoever restores a file is not always the one it was
    of.  But a program must not run with the rights of a new owner instead of the old one's."""
    victim.chmod(before)
    entry_id = quarantine_one(vault, victim)
    vault = rewrite(vault, entry_id, lambda saved: saved.update(owner=[54321, saved["owner"][1]]))
    monkeypatch.setattr(module.os, "chown", refuse(errno.EPERM, lambda _file, user, _group: user != -1))
    result = vault.restore(entry_id)
    assert result.ok and "właściciela" in result.note and "grupy" not in result.note
    assert stat.S_IMODE(victim.stat().st_mode) == after


@has_modes
@pytest.mark.parametrize("links", [True, False], ids=["dowiązania", "bez-dowiązań"])
@pytest.mark.parametrize("mode", [0o000, 0o200, 0o1600, 0o6755], ids=oct)
def test_unusual_rights_come_back_as_they_were(vault, victim, monkeypatch, mode, links) -> None:
    """Also those with which only root can have taken the file away."""
    entry_id = quarantine_one(vault, victim)
    vault = rewrite(vault, entry_id, lambda saved: saved["entry"].update(original_mode=mode))
    if not links:
        monkeypatch.setattr(module.os, "link", refuse(errno.EPERM))
    result = vault.restore(entry_id)
    assert (result.ok, result.note) == (True, ""), result.detail
    assert stat.S_IMODE(victim.stat().st_mode) == mode


@has_modes
@pytest.mark.parametrize("holding", [True, False], ids=["Linux", "macOS"])
def test_a_private_folder_is_private_again(vault, tmp_path, eicar_bytes, monkeypatch, holding) -> None:
    """When it had to be made anew, everybody could look into it."""
    monkeypatch.setattr(module, "_CAN_HOLD", holding and module._CAN_HOLD)
    modes = {"tajne": 0o700, "tajne/a": 0o750, "tajne/a/b": 0o500}
    target = tmp_path / "tajne" / "a" / "b" / "e.com"
    target.parent.mkdir(parents=True)
    target.write_bytes(eicar_bytes)
    for name, mode in modes.items():
        (tmp_path / name).chmod(mode | 0o200)                  # or it could not be taken away
    entry_id = quarantine_one(vault, target)
    vault = rewrite(vault, entry_id, lambda saved: saved["folders"][-1].update(mode=modes["tajne/a/b"]))
    shutil.rmtree(tmp_path / "tajne")
    seen, genuine = [], module._place_new

    def look(*arguments) -> None:
        seen.extend(stat.S_IMODE((tmp_path / name).stat().st_mode) & 0o077 for name in modes)
        genuine(*arguments)

    monkeypatch.setattr(module, "_place_new", look)
    result = vault.restore(entry_id)
    assert (result.ok, result.note) == (True, "") and target.read_bytes() == eicar_bytes
    assert seen == [0, 0, 0], "dopóki nie jest gotowe, nikt inny nie może tam zajrzeć"
    assert {name: stat.S_IMODE((tmp_path / name).stat().st_mode) for name in modes} == modes
    target.parent.chmod(0o700)


def test_a_shared_folder_is_shared_again(vault, victim) -> None:
    both = access_list(user=7, friend=7, group=0, mask=7, other=0)
    attach(victim.parent, DEFAULT_ACL, both)
    attach(victim.parent, ACL, both)
    entry_id, before = quarantine_one(vault, victim), described(victim.parent)
    victim.parent.rmdir()
    result = vault.restore(entry_id)
    assert (result.ok, result.note) == (True, "") and described(victim.parent) == before


@has_modes
def test_a_folder_that_cannot_be_the_same_is_mentioned(vault, victim, monkeypatch) -> None:
    victim.parent.chmod(0o770)
    entry_id = quarantine_one(vault, victim)
    vault = rewrite(vault, entry_id, lambda saved: saved["folders"][-1].update(owner=[54321, 54321]))
    victim.parent.rmdir()
    monkeypatch.setattr(module.os, "chown", refuse(errno.EPERM))
    result = vault.restore(entry_id)
    assert result.ok and str(victim.parent) in result.note and "mniej praw" in result.note
    assert stat.S_IMODE(victim.parent.stat().st_mode) == 0o700


@pytest.mark.skipif(not module._CAN_HOLD, reason="system nie pozwala trzymać folderu")
def test_a_folder_put_in_place_of_the_new_one_keeps_its_rights(vault, victim, monkeypatch) -> None:
    """Whoever owns the folder above can do that.  Aegis run by root would give it away."""
    entry_id, genuine = quarantine_one(vault, victim), os.mkdir
    vault = rewrite(vault, entry_id, lambda saved: saved["folders"][-1].update(mode=0o777))
    victim.parent.rmdir()
    private = victim.parent.with_name("cudze")
    private.mkdir(0o700)
    (private / "klucz").write_text("tajne")

    def swapped(name, *arguments, **keywords) -> None:
        genuine(name, *arguments, **keywords)
        if name == victim.parent.name:
            victim.parent.rmdir()
            private.rename(victim.parent)

    monkeypatch.setattr(module.os, "mkdir", swapped)
    assert vault.restore(entry_id).ok
    assert (victim.parent / "klucz").exists()
    assert stat.S_IMODE(victim.parent.stat().st_mode) == 0o700


def test_entries_without_these_details_are_restored_all_the_same(vault, victim) -> None:
    """Those of the version before."""
    entry_id = quarantine_one(vault, victim)

    def as_before(saved) -> None:
        for name in ("mode", "attributes", "folders"):
            del saved[name]

    vault = rewrite(vault, entry_id, as_before)
    victim.parent.rmdir()
    result = vault.restore(entry_id)
    assert (result.ok, result.note) == (True, "") and described(victim)[0] == 0o644


@pytest.mark.parametrize("damage", [{"attributes": [1]}, {"folders": "abc"}, {"owner": 7}])
def test_damaged_details_affect_only_their_own_entry(vault, victim, tmp_path, damage) -> None:
    other = tmp_path / "drugi.bin"
    other.write_bytes(b"x")
    entry_id, sound = quarantine_one(vault, victim), quarantine_one(vault, other)
    vault = rewrite(vault, entry_id, lambda saved: saved.update(damage))
    assert [entry.entry_id for entry in vault.list()] == [sound]


def test_a_system_without_attributes_is_no_obstacle(vault, victim, monkeypatch) -> None:
    for name in ("listxattr", "getxattr", "setxattr", "removexattr"):
        monkeypatch.delattr(module.os, name, raising=False)
    result = vault.restore(quarantine_one(vault, victim))
    assert (result.ok, result.note) == (True, "") and victim.exists()


# --------------------------------------------------------------------------
# runs that were interrupted
# --------------------------------------------------------------------------
def test_what_an_interrupted_run_has_left_is_removed(config, victim, monkeypatch) -> None:
    """Twenty of them took up 174 MB, and neither the list nor "purge" knew about them."""
    entry_id = quarantine_one(Quarantine(config), victim)
    vault, home = config.quarantine_dir, victim.parent
    left = [
        vault / ".q-0123456789abcdef.tmp", vault / ".q-ab_1x9.tmp", vault / ".meta-ab_1x9.tmp",
        home / ".restore-0123456789abcdef",
    ]
    others = [
        vault / "moje.tmp", vault / ".q-notatki", vault / f"0123456789abcdef{ENTRY_SUFFIX}",
        # Anybody may call a file that in a folder that is not ours.
        home / ".restore-moje", home / ".q-moje.tmp", home / ".meta-moje.tmp",
    ]
    for path in (*left, *others):
        path.write_bytes(b"x" * 100)
    vault = Quarantine(config)
    assert len(vault) == 1 and all(path.exists() for path in left)      # it may still go on
    monkeypatch.setattr(module, "_ABANDONED", -1.0)
    assert vault.restore(entry_id).ok
    assert [path.name for path in left if path.exists()] == []
    assert [path.name for path in others if not path.exists()] == []


def kill_in_the_middle(config, action: str, what: object, function: str, call: int = 1) -> None:
    """Of what?  Of the *call*-th use of ``os.<function>`` by another process."""
    killed = subprocess.run([sys.executable, "-c", (
        "import os, signal, sys; from pathlib import Path; from aegis.config import Config\n"
        "from aegis.core.quarantine import Quarantine\n"
        "home, action, what, name, left = *sys.argv[1:5], [int(sys.argv[5])]\n"
        "genuine = getattr(os, name)\n"
        "def deadly(*arguments, **keywords):\n"
        "    left[0] -= 1\n"
        "    return genuine(*arguments, **keywords) if left[0] else os.kill(os.getpid(), signal.SIGKILL)\n"
        "setattr(os, name, deadly); getattr(Quarantine(Config(data_dir=Path(home))), action)(what)\n"
    ), str(config.data_dir), action, str(what), function, str(call)], timeout=30)
    assert killed.returncode == -signal.SIGKILL


@pytest.mark.skipif(not hasattr(signal, "SIGKILL"), reason="wymaga SIGKILL")
@pytest.mark.parametrize("function, call", [("fsync", 1), ("fsync", 2), ("replace", 1), ("unlink", 1)])
def test_whoever_is_killed_loses_nothing_and_leaves_nothing_for_good(
    config, victim, eicar_bytes, monkeypatch, function, call
) -> None:
    kill_in_the_middle(config, "quarantine", victim, function, call)
    assert victim.read_bytes() == eicar_bytes
    monkeypatch.setattr(module, "_ABANDONED", -1.0)
    vault = Quarantine(config)
    listed = 1 if function == "unlink" else 0                  # in both places, which shows
    assert len(vault) == listed and len(list(vault.vault_dir.iterdir())) == 2 * listed


@pytest.mark.skipif(not hasattr(signal, "SIGKILL"), reason="wymaga SIGKILL")
@pytest.mark.parametrize("function", ["fsync", "link"])
def test_a_restore_that_was_killed_is_simply_repeated(config, victim, eicar_bytes, function) -> None:
    """Nobody waits for an hour with that, and nobody would ever look for the first copy."""
    entry_id = quarantine_one(Quarantine(config), victim)
    kill_in_the_middle(config, "restore", entry_id, function)
    assert not victim.exists() and len(list(victim.parent.iterdir())) == 1
    assert Quarantine(config).restore(entry_id).ok
    assert list(victim.parent.iterdir()) == [victim] and victim.read_bytes() == eicar_bytes


@pytest.mark.parametrize("too_late", [False, True], ids=["przed", "po"])
def test_whoever_loses_the_unfinished_copy_still_has_the_file(
    vault, victim, eicar_bytes, monkeypatch, too_late
) -> None:
    """Somebody else restores the same file, takes our copy for a leftover, and is killed."""
    entry_id = quarantine_one(vault, victim)
    genuine = os.link

    def link(*arguments, **keywords):
        if too_late:
            genuine(*arguments, **keywords)
        for copy in victim.parent.glob(".restore-*"):
            copy.unlink()
        if not too_late:
            genuine(*arguments, **keywords)

    monkeypatch.setattr(os, "link", link)
    result = vault.restore(entry_id)
    assert result.ok and not result.note, result.detail
    assert victim.read_bytes() == eicar_bytes and vault.list() == []


def test_who_takes_too_long_loses_no_file(vault, victim, monkeypatch) -> None:
    """A computer may sleep for a night in the middle, and another window wake up first."""
    genuine = vault._store

    def slowly(*arguments):
        stored = genuine(*arguments)
        monkeypatch.setattr(module, "_ABANDONED", -1.0)
        assert Quarantine(vault.config).list() == []
        return stored

    monkeypatch.setattr(vault, "_store", slowly)
    assert vault.quarantine(victim).ok is False
    assert victim.exists() and vault.list() == [] and list(vault.vault_dir.iterdir()) == []


def test_restore_rejects_a_target_inside_the_product(config, victim) -> None:
    entry_id = quarantine_one(Quarantine(config), victim)
    meta = config.quarantine_dir / f"{entry_id}{META_SUFFIX}"
    data = json.loads(meta.read_text(encoding="utf-8"))
    data["entry"]["original_path"] = str(config.data_dir / "signatures.db")
    data["entry"]["vault_name"] = "../../etc/passwd"
    meta.write_text(json.dumps(data), encoding="utf-8")
    assert Quarantine(config).restore(entry_id).ok is False
    assert not (config.data_dir / "signatures.db").exists()


# --------------------------------------------------------------------------
# delete / purge
# --------------------------------------------------------------------------
def test_delete(vault: Quarantine, victim) -> None:
    entry_id = quarantine_one(vault, victim)
    result = vault.delete(entry_id)
    assert result.ok is True
    assert result.kind is ActionKind.DELETE
    assert vault.get(entry_id) is None
    assert not (vault.vault_dir / f"{entry_id}{ENTRY_SUFFIX}").exists()
    assert vault.delete(entry_id).ok is False


def test_delete_tolerates_a_missing_vault_file(vault: Quarantine, victim) -> None:
    entry_id = quarantine_one(vault, victim)
    (vault.vault_dir / vault.get(entry_id).vault_name).unlink()
    assert vault.delete(entry_id).ok is True


def test_purge_all(vault: Quarantine, tmp_path) -> None:
    for index in range(4):
        target = tmp_path / f"p{index}.bin"
        target.write_bytes(b"y" * (index + 1))
        quarantine_one(vault, target)
    assert vault.purge_all() == 4
    assert vault.list() == []
    assert vault.purge_all() == 0
    assert not list(vault.vault_dir.glob(f"*{ENTRY_SUFFIX}"))


def test_read_payload_unknown_entry_raises(vault: Quarantine) -> None:
    with pytest.raises(KeyError):
        vault.read_payload("brak")


# --------------------------------------------------------------------------
# refusals
# --------------------------------------------------------------------------
def test_quarantine_missing_file(vault: Quarantine, tmp_path) -> None:
    result = vault.quarantine(tmp_path / "nie-ma.exe")
    assert result.ok is False
    assert result.kind is ActionKind.QUARANTINE
    assert vault.list() == []


def test_quarantine_directory_is_refused(vault: Quarantine, tmp_path) -> None:
    folder = tmp_path / "katalog"
    folder.mkdir()
    result = vault.quarantine(folder)
    assert result.ok is False
    assert folder.is_dir()


def test_quarantine_refuses_its_own_data(vault: Quarantine, config) -> None:
    """Otherwise the product eats its own vault and database."""
    internal = config.data_dir / "signatures.db"
    internal.write_bytes(b"udaje baze")
    result = vault.quarantine(internal)
    assert result.ok is False
    assert internal.is_file()


def test_quarantining_a_link_moves_what_it_points_to(vault, victim, tmp_path) -> None:
    """Moving just the link reported success and left the payload in place."""
    link = tmp_path / "skrot.exe"
    link.symlink_to(victim)
    result = vault.quarantine(link)
    assert result.ok and result.target == str(victim)
    assert not os.path.exists(victim)


def test_dangling_link_is_reported(vault, tmp_path) -> None:
    link = tmp_path / "donikad"
    link.symlink_to(tmp_path / "nie-ma")
    assert vault.quarantine(link).ok is False


@pytest.mark.skipif(not os.path.isdir("/proc/self/fd"), reason="wymaga /proc")
@pytest.mark.parametrize("why", [errno.EIO, errno.EACCES])
def test_unreadable_source_does_not_leak_descriptors(vault, victim, monkeypatch, why) -> None:
    import builtins

    genuine = builtins.open

    def refuse(path, *args, **kwargs):
        if str(path) == str(victim):
            raise OSError(why, os.strerror(why))
        return genuine(path, *args, **kwargs)

    def not_yours(*_args):
        raise PermissionError(errno.EPERM, "Operation not permitted")

    monkeypatch.setattr(builtins, "open", refuse)
    monkeypatch.setattr(module.os, "chmod", not_yours)
    before = len(os.listdir("/proc/self/fd"))
    for _ in range(20):
        assert vault.quarantine(victim).ok is False
    assert len(os.listdir("/proc/self/fd")) <= before + 1
    assert list(vault.vault_dir.iterdir()) == []


def test_failure_to_describe_the_entry_keeps_the_original(vault, victim, monkeypatch) -> None:
    """A full disk must not cost the user the file."""
    monkeypatch.setattr(
        vault, "_write_meta", lambda _record: (_ for _ in ()).throw(OSError(errno.ENOSPC, "pełny"))
    )
    result = vault.quarantine(victim)
    assert result.ok is False and "nietknięty" in result.detail
    assert os.path.exists(victim)
    assert list(vault.vault_dir.iterdir()) == []


def test_checksum_describes_what_was_stored(vault, victim) -> None:
    """Nobody has to have scanned the file: it may be that of a program that was stopped."""
    unread = FileVerdict(path=str(victim), severity=Severity.HIGH)
    entry_id = vault.quarantine(victim, unread).detail
    assert vault.get(entry_id).sha256 == hashlib.sha256(vault.read_payload(entry_id)).hexdigest()
    assert vault.restore(entry_id).ok


def test_failure_to_remove_the_original_rolls_back(vault, victim, monkeypatch) -> None:
    """A file must never be both live on disk and inside the vault."""
    real_unlink = os.unlink

    def fail_unlink(path, *args, **kwargs):
        # Only the original is write-protected, as it would be on a read-only
        # mount; the rollback of the vault copy must still succeed.
        if os.path.basename(path) == victim.name:
            raise OSError(errno.EACCES, "Permission denied")
        return real_unlink(path, *args, **kwargs)

    monkeypatch.setattr(module.os, "unlink", fail_unlink)
    result = vault.quarantine(victim)
    assert result.ok is False
    assert os.path.exists(victim)
    assert vault.list() == []
    assert not list(vault.vault_dir.glob(f"*{ENTRY_SUFFIX}")), "skarbiec musi być posprzątany"


# --------------------------------------------------------------------------
# somebody saves the file while it is being taken away
# --------------------------------------------------------------------------
def meanwhile(vault, monkeypatch, action, times: int = 1) -> None:
    """Have *action* happen between the copy to the vault and the end of the original."""
    describe, left = vault._write_meta, [times]

    def busy(*arguments):
        describe(*arguments)
        if left[0]:
            left[0] -= 1
            action()

    monkeypatch.setattr(vault, "_write_meta", busy)


def test_a_new_version_saved_meanwhile_is_left_alone(vault, victim, monkeypatch) -> None:
    """Most programs write a new file and put it in the place of the old one.  It was
    deleted, unseen, and existed nowhere any more."""
    def save() -> None:
        fresh = victim.with_name("nowy.tmp")
        fresh.write_bytes(b"nowa, dobra wersja")
        os.replace(fresh, victim)

    meanwhile(vault, monkeypatch, save)
    result = vault.quarantine(victim)
    assert result.ok is False and "na nowo" in result.detail
    assert victim.read_bytes() == b"nowa, dobra wersja"
    assert vault.list() == [] and list(vault.vault_dir.iterdir()) == []


def test_what_is_written_into_the_file_meanwhile_is_not_lost(vault, victim, monkeypatch) -> None:
    meanwhile(vault, monkeypatch, lambda: victim.write_bytes(b"dopisane w ostatniej chwili"))
    entry_id = quarantine_one(vault, victim)
    assert not victim.exists()
    assert vault.read_payload(entry_id) == b"dopisane w ostatniej chwili"
    assert len(vault.list()) == 1 and len(list(vault.vault_dir.iterdir())) == 2
    assert vault.restore(entry_id).ok


def test_a_file_that_never_stops_changing_is_taken_nevertheless(vault, victim, monkeypatch) -> None:
    """Or writing to itself would be all a threat has to do."""
    def write() -> None:
        with open(victim, "ab") as fh:
            fh.write(b".")

    meanwhile(vault, monkeypatch, write, times=10**6)
    monkeypatch.setattr(module, "_PATIENCE", 0.2)
    started = time.monotonic()
    quarantine_one(vault, victim)
    assert not victim.exists() and time.monotonic() - started < 5


# --------------------------------------------------------------------------
# the file has changed since it was scanned
# --------------------------------------------------------------------------
@pytest.fixture()
def scanner(config, bus):
    config.use_scan_cache = False
    with SignatureDB(None) as db:
        ensure_baseline(db)
        yield Scanner(db, config, bus)


@pytest.fixture()
def judging(config, bus, scanner) -> Quarantine:
    """A vault that can have a file scanned again."""
    return Quarantine(config, bus, scanner)


SOUND = "Umowa z kopii zapasowej, zdrowa.\n".encode()


@pytest.mark.parametrize("content", [SOUND, b"", b"wget -q; chmod +x a # WScript.Shell"])
def test_a_file_repaired_since_the_scan_stays(judging, scanner, victim, bus, content) -> None:
    """It was taken for what it had been, up to hours before, and the sound version lay in
    quarantine under the name of the virus."""
    verdict = scanner.scan_file(victim)
    victim.write_bytes(content)
    result = judging.quarantine(victim, verdict)
    assert result.ok and result.kind is ActionKind.REPORT, "nic się nie nie udało"
    assert "zmienił się" in result.note and result.note in result.describe()
    assert victim.read_bytes() == content
    assert judging.list() == [] and list(judging.vault_dir.iterdir()) == []


def test_another_threat_is_taken_under_its_own_name(judging, scanner, victim) -> None:
    verdict = scanner.scan_file(victim)
    other = b"-".join((b"AEGIS-SIM", b"RANSOM-NOTE"))
    victim.write_bytes(other)
    entry = judging.get(judging.quarantine(victim, verdict).detail)
    assert not victim.exists() and judging.read_payload(entry.entry_id) == other
    assert entry.threat_name == "Sim.Ransom.Marker"
    assert [d["threat_name"] for d in entry.detections] == ["Sim.Ransom.Marker"]
    assert entry.sha256 == hashlib.sha256(other).hexdigest()


def test_what_the_user_has_vouched_for_meanwhile_stays(judging, scanner, config, victim) -> None:
    verdict = scanner.scan_file(victim)
    victim.write_bytes(victim.read_bytes() + b" moje")
    config.trusted_files.append(hashlib.sha256(victim.read_bytes()).hexdigest())
    assert judging.quarantine(victim, verdict).kind is ActionKind.REPORT and victim.exists()


@pytest.mark.parametrize("trouble", ["bez skanera", "za duży"])
def test_what_cannot_be_judged_again_is_not_taken(vault, judging, scanner, victim, trouble) -> None:
    verdict = scanner.scan_file(victim)
    victim.write_bytes(b"nowa tresc" * 100)
    if trouble == "za duży":
        vault, judging.config.max_file_size = judging, 500
    result = vault.quarantine(victim, verdict)
    assert result.ok is False and "zmienił się" in result.detail
    assert victim.exists() and list(vault.vault_dir.iterdir()) == []


def test_a_scanned_file_that_never_stops_changing_is_taken(
    judging, scanner, victim, monkeypatch
) -> None:
    """Every version is judged anew, but not until all eternity."""
    verdict = scanner.scan_file(victim)

    def write() -> None:
        with open(victim, "ab") as fh:
            fh.write(b".")

    write()
    meanwhile(judging, monkeypatch, write, times=10**6)
    monkeypatch.setattr(module, "_PATIENCE", 0.2)
    started = time.monotonic()
    entry = judging.get(judging.quarantine(victim, verdict).detail)
    assert not victim.exists() and time.monotonic() - started < 5
    assert entry.severity is not Severity.CLEAN and entry.detections


def test_the_vault_can_be_looked_at_while_a_file_is_scanned_again(
    judging, scanner, victim, tmp_path, monkeypatch
) -> None:
    """A big archive takes many seconds, and the window would stand still all that time."""
    (tmp_path / "x").write_bytes(b"x")
    entry_id = quarantine_one(judging, tmp_path / "x")
    verdict, genuine = scanner.scan_file(victim), scanner.scan_file
    victim.write_bytes(SOUND)
    seen = []

    def slow(path, *, data=None):
        looking = threading.Thread(target=lambda: seen.append(judging.list()))
        looking.start()
        looking.join(5)
        return genuine(path, data=data)

    monkeypatch.setattr(scanner, "scan_file", slow)
    judging.quarantine(victim, verdict)
    assert [[entry.entry_id for entry in entries] for entries in seen] == [[entry_id]]


def test_other_names_of_the_same_file_are_mentioned(vault, victim, tmp_path) -> None:
    """With a hard link the file is still there, under the other name."""
    other = tmp_path / "kopia.com"
    os.link(victim, other)
    result = vault.quarantine(victim, threat_name="Sim.Eicar")
    assert result.ok and vault.get(result.detail) is not None
    assert "pod 1 inną nazwą" in result.describe() and "pod 1 inną nazwą" in str(result.to_dict())
    last = vault.quarantine(other, threat_name="Sim.Eicar")
    assert last.describe("Sim.Eicar") == f"Przeniesiono do kwarantanny: {other} (Sim.Eicar)"


# --------------------------------------------------------------------------
# folders that were replaced by links
# --------------------------------------------------------------------------
@pytest.fixture()
def link_by_somebody_else(monkeypatch):
    """Makes a link that belongs neither to us nor to the system."""
    def make(link, target) -> None:
        link.symlink_to(target)
        if os.geteuid() != 0:
            monkeypatch.setattr(module.os, "geteuid", lambda: 54321)
            return
        try:
            os.lchown(link, 54321, 54321)
        except OSError as exc:            # "root" in a container that an ordinary user has started
            pytest.skip(f"nie ma tu nikogo innego: {exc}")

    if not hasattr(os, "geteuid"):
        pytest.skip("wymaga właścicieli plików")
    return make


@pytest.mark.parametrize("described_by", ["tę wersję", "poprzednią"])
def test_restore_is_not_led_elsewhere(
    vault, config, victim, tmp_path, link_by_somebody_else, described_by
) -> None:
    """Run by root, it let a user put a file of their own into any folder."""
    entry_id = quarantine_one(vault, victim)
    if described_by == "poprzednią":
        meta = config.quarantine_dir / f"{entry_id}{META_SUFFIX}"
        saved = json.loads(meta.read_text())
        saved.pop("folder", None)
        meta.write_text(json.dumps(saved))
        vault = Quarantine(config)
    elsewhere = tmp_path / "cron.d"
    elsewhere.mkdir()
    victim.parent.rmdir()
    link_by_somebody_else(victim.parent, elsewhere)

    result = vault.restore(entry_id)
    assert result.ok is False and str(elsewhere) in result.detail
    assert list(elsewhere.iterdir()) == []
    victim.parent.unlink()
    assert vault.restore(entry_id).ok, "a bez dowiązania plik wraca"
    assert victim.exists()


@pytest.mark.skipif(not module._CAN_HOLD, reason="system nie pozwala trzymać folderu")
@pytest.mark.parametrize("restoring", [True, False], ids=["przywracanie", "kwarantanna"])
def test_a_folder_swapped_at_the_last_moment_is_not_followed(
    vault, victim, tmp_path, monkeypatch, restoring
) -> None:
    """Whoever owns a folder above can do that at any time, also after it was checked."""
    entry_id = quarantine_one(vault, victim) if restoring else ""
    elsewhere, aside = tmp_path / "gdzie-indziej", tmp_path / "na-bok"
    elsewhere.mkdir()
    if not restoring:
        (elsewhere / victim.name).write_bytes(b"cudzy")
    genuine = module._resolve

    def and_then_swapped(path):
        found = genuine(path)
        victim.parent.rename(aside)
        victim.parent.symlink_to(elsewhere)
        return found

    monkeypatch.setattr(module, "_resolve", and_then_swapped)
    before = {path.name for path in elsewhere.iterdir()}
    result = vault.restore(entry_id) if restoring else vault.quarantine(victim)
    assert result.ok is False
    assert {path.name for path in elsewhere.iterdir()} == before


def test_links_that_were_there_all_along_are_no_obstacle(
    vault, tmp_path, eicar_bytes, link_by_somebody_else
) -> None:
    """A home on another disk, a folder kept in the cloud."""
    real = tmp_path / "dysk" / "ja"
    (real / "Pobrane").mkdir(parents=True)
    link_by_somebody_else(tmp_path / "home", tmp_path / "dysk")
    known_as = tmp_path / "home" / "ja" / "Pobrane" / "e.com"
    known_as.write_bytes(eicar_bytes)
    if (owner := os.lstat(tmp_path / "home")[4:6]) != os.lstat(known_as)[4:6]:
        os.lchown(real / "Pobrane" / "e.com", *owner)
    entry_id = quarantine_one(vault, known_as)
    assert vault.get(entry_id).original_path == str(known_as)
    (real / "Pobrane").rmdir()
    assert vault.restore(entry_id).ok
    assert (real / "Pobrane" / "e.com").read_bytes() == eicar_bytes


def test_a_folder_that_was_moved_may_be_replaced_by_a_link_of_ones_own(
    vault, victim, tmp_path, eicar_bytes
) -> None:
    """The usual way to make room on a full disk."""
    entry_id = quarantine_one(vault, victim)
    bigger = tmp_path / "wiekszy-dysk"
    victim.parent.rename(bigger)
    victim.parent.symlink_to(bigger)
    assert vault.restore(entry_id).ok
    assert (bigger / victim.name).read_bytes() == eicar_bytes


@pytest.mark.skipif(not hasattr(os, "O_PATH") or os.geteuid() == 0, reason="root czyta wszystko")
def test_a_program_that_nobody_may_read_is_put_away(vault: Quarantine, victim, eicar_bytes) -> None:
    """It can be run all the same, so that is one way of not being looked into."""
    os.chmod(victim, 0o111)
    entry_id = quarantine_one(vault, victim)
    assert not os.path.exists(victim) and vault.get(entry_id).original_mode == 0o111
    assert vault.restore(entry_id).ok
    assert stat.S_IMODE(os.stat(victim).st_mode) == 0o111
    os.chmod(victim, 0o400)
    assert victim.read_bytes() == eicar_bytes

    # If that is as far as it gets, it is as it was.
    os.chmod(victim, 0o000)
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(module.os, "chmod", lambda *_args: (_ for _ in ()).throw(OSError(1, "nie")))
        result = vault.quarantine(victim, threat_name="Sim.Eicar.TestFile")
    assert not result.ok and "Nie można odczytać pliku" in result.detail
    assert stat.S_IMODE(os.stat(victim).st_mode) == 0o000


@pytest.mark.skipif(getattr(os, "geteuid", lambda: 1)() != 0, reason="tylko root ma cudze pliki")
def test_quarantine_is_not_led_elsewhere(vault, victim, tmp_path, link_by_somebody_else) -> None:
    """Between a scan and the quarantine there may be minutes."""
    elsewhere = tmp_path / "etc"
    elsewhere.mkdir()
    (elsewhere / victim.name).write_bytes(b"plik systemowy")
    victim.unlink()
    victim.parent.rmdir()
    link_by_somebody_else(victim.parent, elsewhere)
    for path in (victim, tmp_path / "wprost"):
        if path != victim:
            link_by_somebody_else(path, elsewhere / victim.name)
        assert vault.quarantine(path).ok is False
        assert (elsewhere / victim.name).read_bytes() == b"plik systemowy"
    assert vault.list() == []


@pytest.mark.skipif(not os.path.isdir("/proc/self/root"), reason="wymaga /proc")
def test_a_file_in_another_container_is_not_mistaken_for_one_here(
    vault, victim, monkeypatch
) -> None:
    """``/proc/PID/root/home/ja/x`` says that it leads to /home/ja/x."""
    known_as, genuine = f"/proc/{os.getpid()}/root{victim}", os.stat
    theirs = victim.with_name("ich.com")
    theirs.write_bytes(b"co innego pod ta sama nazwa")
    monkeypatch.setattr(
        module.os, "stat",
        lambda path, *args, **kwargs: genuine(
            theirs if str(path) == known_as else path, *args, **kwargs
        ),
    )
    assert vault.quarantine(known_as).ok is False
    assert victim.exists() and theirs.exists()
    monkeypatch.undo()
    assert vault.quarantine(known_as).ok, "a ten jest naprawdę nasz"


# --------------------------------------------------------------------------
# events and stats
# --------------------------------------------------------------------------
def test_events_are_published(vault: Quarantine, victim, bus) -> None:
    """The vault says that it has changed.  What was done and why is announced by
    whoever asked for it - once, not twice."""
    entry_id = quarantine_one(vault, victim)
    vault.restore(entry_id)
    events = bus.history()
    assert [event.type.value for event in events] == ["quarantine_changed"] * 2
    assert [event.payload["entry_id"] for event in events] == [entry_id] * 2
    assert [event.payload["count"] for event in events] == [1, 0]
    assert victim.name in events[0].message


def test_stats(vault: Quarantine, victim, eicar_bytes) -> None:
    assert vault.stats()["count"] == 0
    quarantine_one(vault, victim)
    stats = vault.stats()
    assert stats["count"] == 1
    assert stats["bytes"] == len(eicar_bytes)
    assert stats["newest"] is not None
    assert sum(stats["by_severity"].values()) == 1


def test_quarantine_without_a_bus_works(config, victim) -> None:
    assert Quarantine(config).quarantine(victim).ok is True


# --------------------------------------------------------------------------
# Deleting for good
# --------------------------------------------------------------------------
def test_deleting_removes_what_a_link_leads_to(tmp_path):
    target, link = tmp_path / "wirus.com", tmp_path / "skrot"
    target.write_bytes(b"zly")
    link.symlink_to(target)
    assert delete_file(link) is None
    assert not target.exists()
    assert delete_file(link), "nie ma już czego usuwać"


def test_what_has_changed_since_is_not_deleted(tmp_path):
    """There is no way back.  The new version may be the user's own work."""
    target = tmp_path / "raport.docm"
    target.write_bytes(b"zly")
    known = hashlib.sha256(b"zly").hexdigest()
    target.write_bytes(b"nowa wersja")
    assert "zmienił się" in delete_file(target, known) and target.read_bytes() == b"nowa wersja"
    target.write_bytes(b"zly")
    assert delete_file(target, known) is None and not target.exists()


def test_a_folder_is_not_deleted(tmp_path):
    assert "folder" in delete_file(tmp_path) and tmp_path.is_dir()


def test_nobody_leads_us_to_a_file_that_is_none_of_theirs(tmp_path, monkeypatch):
    """Somebody makes a folder with a virus in it and swaps it for a link to another one.
    Aegis run by root used to delete whatever had the same name there."""
    target = tmp_path / "passwd"
    target.write_bytes(b"root:x:0:0")
    real = module._resolve
    monkeypatch.setattr(module, "_resolve", lambda path: (real(path)[0], {os.geteuid() + 1}))
    assert "dowiązanie" in delete_file(target) and target.exists()
