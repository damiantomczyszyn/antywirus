"""The quarantine vault.

A quarantined sample is moved out of the user's tree into
``config.quarantine_dir`` and **obfuscated** on the way in.

Why obfuscate at all
--------------------
Three practical reasons, none of them secrecy:

1. a quarantined binary must not be runnable by a double-click;
2. the bytes must not trip *another* scanner on the machine (or a cloud backup
   agent), which would delete Aegis' vault from under it;
3. the original bytes must come back exactly for restore and re-scanning.

The payload is XOR-ed with a BLAKE2b keystream.  **This is not encryption**: the
key is stored right next to the data.  It is a speed bump against accidental
execution, nothing more, and it is not advertised as protection anywhere.

On disk
-------
Every entry is two files that nothing else shares::

    <entry id>.aegis-quarantine     the obfuscated content
    <entry id>.json                 where it came from, why, and its key

Until both are complete they have other names, see :data:`_UNFINISHED`.

There is deliberately no common index and no common key.  The window, ``aegis
realtime`` and a manual scan can all quarantine at the same moment; with one
shared index file they overwrote each other's entries, and with one shared key a
single failed read was enough to make every stored file unrecoverable.  Now one
entry can be damaged without touching the others, and an entry exists exactly
when its description file does.

Vaults written by version 1.0 (one ``index.json`` and one ``vault.key``) are
converted on first use; see :meth:`Quarantine._migrate`.
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
import re
import secrets
import stat
import struct
import tempfile
import threading
import time
from collections.abc import Callable, Iterable, Iterator, Sequence
from contextlib import contextmanager, suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO, TYPE_CHECKING, Any

from ..config import Config, is_own_program
from ..engine.verdict import count_pl
from ..events import EventBus, EventType
from ..models import (
    ActionKind,
    ActionResult,
    DetectionLayer,
    FileVerdict,
    QuarantineEntry,
    Severity,
)

if TYPE_CHECKING:
    from .scanner import Scanner

__all__ = ["delete_file", "ENTRY_SUFFIX", "META_SUFFIX", "Quarantine"]

ENTRY_SUFFIX = ".aegis-quarantine"
META_SUFFIX = ".json"

_FORMAT = 2
_LEGACY_KEY_NAME = "vault.key"
_META_NAME = re.compile(r"([0-9a-f]{16})\.json")

#: Whatever has such a name in the vault is part of a copy, or all of one that is about to
#: get its real name: content and description.
_UNFINISHED = re.compile(r"\.(?:q|meta)-\w+\.tmp")
#: The same where a file is restored to.  Other names in there are none of our business.
_COMING_BACK = re.compile(r"\.restore-[0-9a-f]{16}(?:-[0-9a-f]{8})?")

_KEYSTREAM_BLOCK = 64          # BLAKE2b digest size used per keystream block
_CHUNK = 1 << 20               # obfuscate 1 MiB at a time

#: How long to wait for somebody who is writing to the file, and between two looks.
_PATIENCE = 1.0
_PAUSE = 0.05

#: Stands for the name of a threat where the user has put a file away without there being one.
_BY_HAND = "przeniesiony ręcznie"

#: Nobody has touched it for this many seconds, so whoever was at it has been killed.
_ABANDONED = 3600.0

#: Linux keeps the lists of who may do what among the attributes of a file.  The second is
#: that of a folder, for everything that is created in it.
_ACCESS_LIST = "system.posix_acl_access"
_DEFAULT_LIST = "system.posix_acl_default"

#: More than this many bytes of attributes are not kept.  They are tags and addresses.
_MOST_ATTRIBUTES = 1 << 20

#: Why a file of our own is neither put away nor deleted.
_OURS = (
    "to plik samego Aegis, bez którego program przestałby działać. Jeśli ktoś go zmienił, "
    "zainstaluj Aegis od nowa"
)


def _keystream(key: bytes, length: int, start_block: int = 0) -> bytes:
    """Deterministic pseudo-random byte stream derived from *key*."""
    out = bytearray()
    block = start_block
    while len(out) < length:
        out += hashlib.blake2b(
            block.to_bytes(8, "little"), key=key, digest_size=_KEYSTREAM_BLOCK
        ).digest()
        block += 1
    return bytes(out[:length])


def _xor(data: bytes, stream: bytes) -> bytes:
    """XOR two equal-length buffers (big-int trick: C speed, no per-byte loop)."""
    size = len(data)
    if size == 0:
        return b""
    return (
        int.from_bytes(data, "big") ^ int.from_bytes(stream[:size], "big")
    ).to_bytes(size, "big")


def _xor_at(key: bytes, offset: int, data: bytes) -> bytes:
    """Obfuscate/deobfuscate *data* that lives at absolute *offset*.

    Keying on the absolute offset (instead of on a chunk counter) keeps the
    transform independent of how the file happens to be chunked, so a short
    read can never desynchronise the keystream.  The operation is its own
    inverse.
    """
    if not data:
        return b""
    start_block, skip = divmod(offset, _KEYSTREAM_BLOCK)
    stream = _keystream(key, skip + len(data), start_block)[skip:]
    return _xor(data, stream)


def _revealed(payload: Path, key: bytes) -> Iterator[bytes]:
    """What a file in the vault holds, piece by piece."""
    offset = 0
    with open(payload, "rb") as fh:
        while chunk := fh.read(_CHUNK):
            yield _xor_at(key, offset, chunk)
            offset += len(chunk)


# --------------------------------------------------------------------------
# Files in folders that may belong to somebody else
# --------------------------------------------------------------------------
class _Refused(Exception):
    """Why something is not done, in words meant for the user."""


class _Unsettled(Exception):
    """Somebody has just written to the file that is being taken away."""


class _Harmless(Exception):
    """Why a file is not taken away after all, in words meant for the user."""


def _reason(exc: Exception) -> str:
    return getattr(exc, "strerror", None) or str(exc)


@contextmanager
def _saying(what: str) -> Iterator[None]:
    """Tell the user what did not work, and why in place of the braces."""
    try:
        yield
    except (OSError, ValueError, TypeError) as exc:
        raise _Refused(what.format(_reason(exc))) from exc


#: Can a folder be held on to here?  Without O_PATH that takes the right to list it.
_CAN_HOLD = (
    {os.open, os.mkdir, os.stat, os.link, os.unlink} <= os.supports_dir_fd
    and hasattr(os, "O_NOFOLLOW")
    and (hasattr(os, "O_PATH") or os.geteuid() == 0)
)


def _resolve(path: str | os.PathLike[str]) -> tuple[str, set[int]]:
    """Where *path* leads, and who, apart from the system and us, made links on the way.

    Both in one go, as the links may be different ones by the time of a second look.
    """
    start = os.fspath(Path(path).absolute())
    if os.name == "nt":  # pragma: no cover - ownership means something else there
        return os.path.realpath(start), set()
    at, rest = "/", start.split("/")[::-1]
    makers: list[int] = []
    while rest:
        part = rest.pop()
        if part in ("", "."):
            continue
        if part == "..":
            at = os.path.dirname(at)
            continue
        step = os.path.join(at, part)
        try:
            info = os.lstat(step)
            target = os.readlink(step) if stat.S_ISLNK(info.st_mode) else None
        except OSError:
            target = None                        # nothing there, so nothing to follow
        if target is None:
            at = step
            continue
        makers.append(info.st_uid)
        if len(makers) > 40:
            raise OSError(errno.ELOOP, os.strerror(errno.ELOOP))
        rest += target.split("/")[::-1]
        if target.startswith("/"):
            at = "/"
    return at, set(makers) - {0, os.geteuid()}


# --------------------------------------------------------------------------
# Whose something is, and who may do what with it
# --------------------------------------------------------------------------
@dataclass(slots=True)
class _Rights:
    """All there is about a file or folder apart from its content and its dates."""

    mode: int
    owner: tuple[int, int] | None = None
    #: Known on Linux only.  None is for one that could not be kept.
    attributes: dict[str, bytes | None] = field(default_factory=dict)

    @classmethod
    def of(cls, file: int | str) -> _Rights:
        info = os.stat(file)
        found: dict[str, bytes | None] = {}
        room = _MOST_ATTRIBUTES
        for name in _attribute_names(file):
            try:
                value: bytes | None = os.getxattr(file, name)
            except OSError:
                value = None
            if value is not None and (room := room - len(value)) < 0:
                value = None
            found[name] = value
        owner = (info.st_uid, info.st_gid) if hasattr(os, "chown") else None
        return cls(stat.S_IMODE(info.st_mode), owner, found)

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "owner": self.owner,
            "attributes": {
                name: None if value is None else value.hex()
                for name, value in self.attributes.items()
            },
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> _Rights:
        owner = data.get("owner")
        return cls(
            int(data["mode"]),
            (int(owner[0]), int(owner[1])) if owner else None,
            {
                name: None if value is None else bytes.fromhex(value)
                for name, value in (data.get("attributes") or {}).items()
            },
        )

    def _least(self) -> int:
        """The mode, with no more for anybody but the owner than each of them had before.

        Once the group or the access list is lost, nobody can tell any more who was meant.
        With such a list the bits of the group even stand for the most that is in it.
        """
        rights = self.mode >> 3 & self.mode & 0o7
        if _ACCESS_LIST in self.attributes:
            try:
                for kind, allowed, _who in struct.iter_unpack("<HHL", self.attributes[_ACCESS_LIST][4:]):
                    if kind in (0x02, 0x04, 0x08):           # somebody, the group, another one
                        rights &= allowed
            except (TypeError, struct.error):                # what was in it is not known either
                rights = 0
        return self.mode & (stat.S_ISVTX | 0o700) | rights << 3 | rights

    def give_to(self, file: int | str) -> str:
        """Make a new file or folder what the former one was, and say what did not work.

        *file* is open wherever possible.  Under its name there may be another one by now,
        and root would give that away.  Until the end nobody else can do anything with it:
        the mode comes last, and the access list after all other attributes, because what is
        read-only does not take any.
        """
        lost, known = [], True                               # do we still know who was meant?
        mode = self.mode
        if self.owner is not None:
            for owner in (self.owner, (-1, self.owner[1])):
                with suppress(OSError):                      # only root may give files away
                    os.chown(file, *owner)
                    break
            now = os.stat(file)
            if now.st_uid != self.owner[0]:
                lost.append("właściciela")
                mode &= ~stat.S_ISUID
            if now.st_gid != self.owner[1]:
                lost.append("grupy")
                known = False
        missing = []
        for name in sorted(self.attributes, key=lambda name: name == _ACCESS_LIST):
            try:
                if (value := self.attributes[name]) is None:
                    raise OSError(errno.ENODATA, os.strerror(errno.ENODATA))
                os.setxattr(file, name, value)
            except (AttributeError, OSError):
                if name == _ACCESS_LIST:
                    lost.append("listy dostępu (ACL)")
                    known = False
                elif name != "security.selinux":             # the system has put one there itself
                    missing.append(name)
        for name in _attribute_names(file):
            if name in (_ACCESS_LIST, _DEFAULT_LIST) and name not in self.attributes:
                try:
                    os.removexattr(file, name)               # inherited from the folder
                except OSError:
                    known = False
        if missing:
            names = [name if name.isprintable() else ascii(name) for name in missing[:5]]
            lost.append(f"atrybutów {', '.join(names)}{' i innych' if missing[5:] else ''}")
        if not known:
            mode = self._least()
        if stat.S_IMODE(os.stat(file).st_mode) != mode:      # or some servers drop the list
            os.chmod(file, mode)
        said = f"Nie udało się odtworzyć: {', '.join(lost)}." if lost else ""
        if mode != self.mode:
            said = f"{said} Inni mają teraz mniej praw niż przedtem.".lstrip()
        return said


def _attribute_names(file: int | str) -> list[str]:
    try:
        return os.listxattr(file)
    except (AttributeError, OSError):                        # not on Linux, or not on this disk
        return []


def _way_to(folder: str) -> list[str]:
    """All folders one passes on the way to *folder*, from the top on, and itself."""
    return [str(place) for place in (*reversed(Path(folder).parents), Path(folder))][1:]


def _rights_on_the_way(folder: str) -> list[_Rights]:
    """Those of all in :func:`_way_to`, for when some of them have to be made again."""
    found = []
    try:
        for place in _way_to(folder):
            rights = _Rights.of(place)
            for name in rights.attributes.keys() - {_ACCESS_LIST, _DEFAULT_LIST}:
                del rights.attributes[name]
            found.append(rights)
    except OSError:                                          # unknown from there on
        pass
    return found


@contextmanager
def _held(
    folder: str, *, create: Sequence[_Rights] | None = None, notes: list[str] | None = None
) -> Iterator[int | None]:
    """Hold on to a folder itself rather than to its name.

    Whoever may write to one of the folders above can put a link in its place at any
    moment, also between a check and what follows it.  Aegis run by root would then
    create or delete a file wherever that somebody wants.  So the way there is taken
    step by step, and a link on it is an error; *folder* comes from :func:`_resolve`.
    None where the system has nothing of the kind.

    With *create* folders that are missing are made.  It says what the former ones were
    like, see :func:`_rights_on_the_way`.  The new ones are closed to everybody else until
    all is in its place; what does not come back then is added to *notes*.
    """
    made: list[tuple[int | str, str, _Rights]] = []
    at = None
    try:
        if _CAN_HOLD:
            flags = getattr(os, "O_PATH", os.O_RDONLY) | os.O_DIRECTORY | os.O_NOFOLLOW
            at = os.open("/", flags)
            for depth, place in enumerate(_way_to(folder)):
                part, new = os.path.basename(place), False
                try:
                    inner = os.open(part, flags, dir_fd=at)
                except FileNotFoundError:
                    if create is None:
                        raise
                    new = _make_folder(part, at, private=depth < len(create))
                    inner = os.open(part, flags, dir_fd=at)
                os.close(at)
                at = inner
                if new and depth < len(create):
                    file = os.open(".", os.O_RDONLY | os.O_DIRECTORY, dir_fd=at)
                    made.append((file, place, create[depth]))
                    if os.listdir(file):                     # swapped for one that is not new
                        os.close(made.pop()[0])
        elif create is not None:                             # Windows, and macOS without root
            for depth, place in enumerate(_way_to(folder)):
                if (
                    not os.path.isdir(place)
                    and _make_folder(place, None, private=depth < len(create))
                    and depth < len(create)
                ):
                    made.append((place, place, create[depth]))
        yield at
    finally:
        if at is not None:
            os.close(at)
        for file, place, rights in reversed(made):
            try:
                said = rights.give_to(file)
            except OSError as exc:
                said = f"Nie udało się odtworzyć jego praw: {_reason(exc)}."
            if said and notes is not None:
                notes.append(f"Folder {place} trzeba było założyć na nowo. {said}")
            if isinstance(file, int):
                os.close(file)


def _make_folder(name: str, at: int | None, *, private: bool) -> bool:
    try:
        os.mkdir(name, 0o700 if private else 0o777, dir_fd=at)
    except FileExistsError:                                  # somebody was faster
        return False
    return True


def _name(path: str | os.PathLike[str], at: int | None) -> str:
    """What to call a file for the system: just its name, once its folder is held."""
    return os.fspath(path) if at is None else os.path.basename(path)


def _open(path: str | os.PathLike[str], mode: str, at: int | None) -> IO[bytes]:
    """``open()`` in a folder that is held, neither through a link nor waiting for a pipe."""
    extra = 0 if at is None else os.O_NOFOLLOW | os.O_NONBLOCK

    def opener(_path: str, flags: int) -> int:
        return os.open(_name(path, at), flags | extra, 0o600, dir_fd=at)

    return open(path, mode, opener=opener)


def _open_to_read(path: str | os.PathLike[str], at: int | None) -> IO[bytes]:
    """The same for one that is to be put away, even if its rights say that nobody may read it.

    A program that can be run but not read is as dangerous as any other.  Whoever owns it may
    change that, so it is changed, for just a moment.
    """
    try:
        return _open(path, "rb", at)
    except PermissionError as refused:
        if not hasattr(os, "O_PATH"):  # pragma: no cover - Linux only
            raise
        held = os.open(_name(path, at), os.O_PATH | os.O_NOFOLLOW, dir_fd=at)
        try:
            info, itself = os.fstat(held), f"/proc/self/fd/{held}"
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid():
                raise refused
            mode = stat.S_IMODE(info.st_mode)
            os.chmod(itself, mode | stat.S_IRUSR)
            try:
                return open(itself, "rb")
            finally:
                os.chmod(itself, mode)
        except OSError:
            raise refused from None
        finally:
            os.close(held)


def _place_new(
    src: str, dst: str, at: int | None, write: Callable[[IO[bytes]], None]
) -> None:
    """Move *src* to *dst* without ever replacing an existing file.

    Raises :class:`FileExistsError` if *dst* exists - including when it appeared
    a moment ago, which a separate ``exists()`` check could never rule out.  Where only a
    second file can be made, *write* does the same with it as with the first.
    """
    if os.name == "nt":  # pragma: no cover - rename refuses to overwrite there
        os.rename(src, dst)
        return
    try:
        if at is None:
            os.link(src, dst)
        else:
            os.link(
                _name(src, at), _name(dst, at), src_dir_fd=at, dst_dir_fd=at, follow_symlinks=False
            )
    except FileExistsError:
        raise
    except OSError:
        # No hard links here (FAT, some network shares), or somebody took *src* for a
        # leftover: create exclusively.
        with _open(dst, "xb", at) as out:
            try:
                write(out)
            except OSError:
                _remove(dst, at)
                raise
    with suppress(FileNotFoundError):
        os.unlink(_name(src, at), dir_fd=at)


def delete_file(path: str | os.PathLike[str], sha256: str = "") -> str | None:
    """Delete for good what *path* leads to.  Returns why not, if that is not possible.

    There is no way back, so with *sha256* only if that is still what is in the file.  As for
    the rest, the same goes as for the vault: nobody can lead us to a file that is none of
    theirs, neither by a link nor by swapping a folder for one.
    """
    try:
        with _saying("{}"):
            real, makers = _resolve(path)
            if is_own_program(real):
                raise _Refused(_OURS)
            with _held(os.path.dirname(real)) as at:
                info = os.stat(_name(real, at), dir_fd=at, follow_symlinks=False)
                if stat.S_ISDIR(info.st_mode):
                    raise _Refused("to folder, a nie plik")
                if makers - {info.st_uid}:
                    raise _Refused(
                        f"ścieżka prowadzi przez dowiązanie do {real}, a założył je ktoś inny niż "
                        "właściciel tego pliku"
                    )
                if sha256 and stat.S_ISREG(info.st_mode):
                    with _open(real, "rb", at) as handle:
                        digest = hashlib.sha256()
                        while chunk := handle.read(_CHUNK):
                            digest.update(chunk)
                    if digest.hexdigest() != sha256:
                        raise _Refused(
                            "plik zmienił się od czasu, gdy był sprawdzany - przeskanuj go ponownie"
                        )
                os.unlink(_name(real, at), dir_fd=at)
    except _Refused as exc:
        return str(exc)
    return None


def _remove(path: str | os.PathLike[str], at: int | None = None) -> None:
    try:
        os.unlink(_name(path, at), dir_fd=at)
    except OSError:
        pass


def _clear_away(
    folder: str | os.PathLike[str], leftovers: Iterable[str], at: int | None = None, own: str = ""
) -> None:
    """Remove what an interrupted run has left unfinished in *folder*.

    The original is where it was, in the vault or outside of it, or else this would have its
    real name.  And if somebody is still at it after all, the worst is that they fail.  So
    those that begin with *own* need not be old: we are about to do the same once more.
    """
    for name in leftovers:
        path = os.path.join(folder, name)
        with suppress(OSError):
            info = os.stat(_name(path, at), dir_fd=at, follow_symlinks=False)
            # The other date is the original's.
            if own and name.startswith(own) or time.time() - info.st_ctime > _ABANDONED:
                _remove(path, at)


@dataclass(slots=True)
class _Record:
    """One vault entry plus what is needed to undo it faithfully."""

    entry: QuarantineEntry
    key: bytes
    rights: _Rights
    mtime_ns: int | None = None
    #: The folder it came from, with all links followed.  ``entry.original_path`` is the
    #: name the user knows; entries of older versions have nothing but that.
    folder: str | None = None
    folders: list[_Rights] = field(default_factory=list)     # see _rights_on_the_way()


def _is_certain(verdict: FileVerdict) -> bool:
    """Is there more against the file than hints in the way it is built?"""
    return any(found.layer is not DetectionLayer.HEURISTIC for found in verdict.detections)


@dataclass(slots=True)
class _Suspect:
    """A file that is to be taken away."""

    known_as: Path                  # what the user calls it
    real: Path                      # where it is, with all links followed
    makers: set[int]                # whose links those are, see _resolve()
    verdict: FileVerdict | None     # a new one, if the file has changed since
    threat_name: str


class Quarantine:
    """Vault manager.  Safe across threads and across processes.

    With a *scanner* it can judge a file again that has changed since it was scanned.
    """

    def __init__(
        self, config: Config, bus: EventBus | None = None, scanner: Scanner | None = None
    ) -> None:
        self.config = config
        self.scanner = scanner
        self._bus = bus
        self._lock = threading.RLock()
        # One file at a time.  Not the lock above, which whoever shows what is in here needs:
        # scanning a file again may take long.
        self._taking = threading.RLock()
        # Mirror of the vault directory.  Description files never change once
        # written, so it is refreshed by comparing names only.
        self._records: dict[str, _Record] = {}
        self._unreadable: set[str] = set()
        self._migration_failed = False

    # ------------------------------------------------------------------
    # plumbing
    # ------------------------------------------------------------------
    @property
    def vault_dir(self) -> Path:
        return self.config.quarantine_dir

    @property
    def notice(self) -> str:
        """Why nobody can say what is in here, if that is so.  It is not the same as nothing."""
        try:
            os.scandir(self.vault_dir).close()
        except FileNotFoundError:
            pass                                 # nothing has ever been put away
        except OSError as exc:
            return f"Nie można otworzyć kwarantanny ({self.vault_dir}): {_reason(exc)}."
        return ""

    def _publish(self, kind: EventType, message: str, level: str = "info", **payload: Any) -> None:
        if self._bus is not None:
            self._bus.publish(kind, message, level=level, **payload)

    def _ensure_vault(self) -> None:
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        try:
            self.vault_dir.chmod(0o700)
        except OSError:  # pragma: no cover - exotic filesystems
            pass

    def _payload_path(self, entry_id: str) -> Path:
        # Derived from the id, never taken from the description file, so an
        # edited description cannot point outside the vault.
        return self.vault_dir / f"{entry_id}{ENTRY_SUFFIX}"

    def _meta_path(self, entry_id: str) -> Path:
        return self.vault_dir / f"{entry_id}{META_SUFFIX}"

    # ------------------------------------------------------------------
    # descriptions on disk
    # ------------------------------------------------------------------
    def _refresh(self) -> dict[str, _Record]:
        """Bring the mirror in line with the directory and return it."""
        if self.config.quarantine_index.exists():
            self._migrate()
        try:
            names = os.listdir(self.vault_dir)
        except OSError:
            names = []
        present = {m.group(1) for m in map(_META_NAME.fullmatch, names) if m}
        _clear_away(self.vault_dir, filter(_UNFINISHED.fullmatch, names))
        for entry_id in self._records.keys() - present:
            del self._records[entry_id]
        self._unreadable &= present
        for entry_id in present - self._records.keys() - self._unreadable:
            try:
                self._records[entry_id] = self._read_meta(entry_id)
            except FileNotFoundError:
                continue                     # removed by another process just now
            except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
                self._unreadable.add(entry_id)
                self._publish(
                    EventType.LOG,
                    f"Nie można odczytać opisu {self._meta_path(entry_id)}: {_reason(exc)}. "
                    "Plik pozostaje w kwarantannie, ale nie da się go stąd przywrócić.",
                    level="error",
                )
        return self._records

    def _read_meta(self, entry_id: str) -> _Record:
        raw = json.loads(self._meta_path(entry_id).read_text(encoding="utf-8"))
        entry = QuarantineEntry.from_dict(raw["entry"])
        if entry.entry_id != entry_id:
            raise ValueError("opis należy do innego wpisu")
        folder = raw.get("folder")
        mode = 0o600 if entry.original_mode is None else entry.original_mode
        return _Record(
            entry=entry,
            key=bytes.fromhex(raw["key"]),
            rights=_Rights.from_dict({**raw, "mode": mode}),
            mtime_ns=raw.get("mtime_ns"),
            folder=folder if isinstance(folder, str) else None,
            folders=[_Rights.from_dict(rights) for rights in raw.get("folders") or ()],
        )

    def _write_meta(self, record: _Record, content: Path | None = None) -> None:
        """Write one description atomically, readable by the owner only.

        With escapes, because the name of the file, or of something in the archive,
        need not be valid UTF-8.  They come back as exactly the same bytes.

        *content* gets its real name in the same moment.  One without the other would be of
        no use to anybody, and nobody would know that it is there.
        """
        payload = json.dumps(
            {
                "format": _FORMAT,
                "entry": record.entry.to_dict(),
                "key": record.key.hex(),
                "mtime_ns": record.mtime_ns,
                **record.rights.to_dict(),
                "folder": record.folder,
                "folders": [rights.to_dict() for rights in record.folders],
            },
            indent=1,
        )
        fd, tmp = tempfile.mkstemp(dir=str(self.vault_dir), prefix=".meta-", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(payload)
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(tmp, 0o600)
            if content is not None:
                os.replace(content, self._payload_path(record.entry.entry_id))
            os.replace(tmp, self._meta_path(record.entry.entry_id))
        finally:
            _remove(Path(tmp))

    def _migrate(self) -> None:
        """Convert a version 1.0 vault: one description file per old index row.

        The content files stay as they are; each row only needs the key that was
        derived from the shared one.  If anything is unreadable the old files are
        left exactly where they were, so a later attempt can still succeed.
        """
        index = self.config.quarantine_index
        try:
            raw = json.loads(index.read_text(encoding="utf-8"))
            rows = raw.get("entries", []) if isinstance(raw, dict) else raw
            shared = (self.vault_dir / _LEGACY_KEY_NAME).read_bytes() if rows else b"\0"
            for row in rows:
                try:
                    entry = QuarantineEntry.from_dict(row)
                except (KeyError, TypeError, ValueError):
                    continue
                if not _META_NAME.fullmatch(f"{entry.entry_id}{META_SUFFIX}"):
                    continue
                key = hashlib.blake2b(
                    entry.entry_id.encode("utf-8"), key=shared, digest_size=32
                ).digest()
                if not self._meta_path(entry.entry_id).exists():
                    self._write_meta(_Record(entry, key, _Rights(entry.original_mode or 0o600)))
            os.replace(index, index.with_name("index.v1.json"))
        except FileNotFoundError:
            pass
        except (OSError, ValueError, TypeError, AttributeError) as exc:
            if not self._migration_failed:      # say it once, retry silently
                self._migration_failed = True
                self._publish(
                    EventType.LOG,
                    f"Nie można wczytać kwarantanny z poprzedniej wersji ({index}): "
                    f"{_reason(exc)}. Pliki pozostają na miejscu.",
                    level="error",
                )

    # ------------------------------------------------------------------
    # public API
    # ------------------------------------------------------------------
    def quarantine(
        self,
        path: str | os.PathLike[str],
        verdict: FileVerdict | None = None,
        threat_name: str = "",
    ) -> ActionResult:
        """Move *path* into the vault.  ``ActionResult.detail`` holds the entry id.

        Only what has been judged is taken.  Between a scan and this there may be hours, and
        the user may have put a sound version in place.  So if the content is not the one
        that *verdict* is about, it is scanned again; if it is harmless by now, it stays, and
        the result is a mere report.
        """
        source = Path(path)
        name = threat_name or (verdict.threat_name if verdict else "") or _BY_HAND
        with self._taking:
            try:
                with _saying("Nie można odczytać pliku: {}"):
                    real, makers = _resolve(source)
                    # The dangerous content is in the file a link points to; moving
                    # just the link would report success and leave that file live.
                    info, same = os.stat(source), os.stat(real)
                    if source.is_symlink():
                        source = Path(real)
                if not stat.S_ISREG(info.st_mode):
                    raise _Refused("Obiekt nie jest zwykłym plikiem - pomijam.")
                if not os.path.samestat(info, same):
                    # /proc/PID/root says that it leads to "/", but means another one.
                    raise _Refused("Nie udało się ustalić, gdzie naprawdę leży ten plik.")
                if self.config.is_internal(real):
                    raise _Refused("Plik należy do danych roboczych Aegis - nie poddaję kwarantannie.")
                if is_own_program(real):
                    raise _Refused(f"Plik zostaje na miejscu: {_OURS}.")
                suspect = _Suspect(source, Path(real), makers, verdict, name)
                entry_id, others = self._take_when_settled(suspect)
            except _Refused as exc:
                return ActionResult(
                    kind=ActionKind.QUARANTINE, target=str(source), ok=False, detail=str(exc)
                )
            except _Harmless as exc:
                return ActionResult(
                    kind=ActionKind.REPORT, target=str(source), ok=True, note=str(exc)
                )
        name, count = suspect.threat_name, len(self)

        self._changed(
            count, f"Do kwarantanny trafił plik {source.name} ({name}).",
            path=str(source), entry_id=entry_id, threat_name=name,
        )
        note = ""
        if others:
            names = count_pl(others, "inną nazwą", "innymi nazwami", "innymi nazwami")
            note = f"Ten sam plik jest nadal na dysku pod {names} (twarde dowiązanie)."
        return ActionResult(
            kind=ActionKind.QUARANTINE, target=str(source.absolute()), ok=True, detail=entry_id,
            note=note,
        )

    def _take_when_settled(self, suspect: _Suspect) -> tuple[str, int]:
        """:meth:`_take`, once more for as long as somebody keeps writing to the file.

        But not forever, or writing to itself would be all a threat has to do.
        """
        until = time.monotonic() + _PATIENCE
        with _saying("Nie można odczytać pliku: {}"), _held(str(suspect.real.parent)) as at:
            while True:
                insist = time.monotonic() >= until
                try:
                    return self._take(suspect, at, insist=insist)
                except _Unsettled:
                    time.sleep(_PAUSE)

    def _take(self, suspect: _Suspect, at: int | None, *, insist: bool) -> tuple[str, int]:
        """Store a file, describe it and only then remove the original.

        The other way round, a full disk loses the user's file: the original is gone and
        nothing says what the blob in the vault is.  The price is a moment in which the
        file is both live and listed, which at least shows.

        Returns the entry id and the number of other names the file has.
        """
        real = suspect.real
        entry_id, key = secrets.token_hex(8), secrets.token_bytes(32)
        payload = self._payload_path(entry_id)
        unfinished = self.vault_dir / f".q-{entry_id}.tmp"
        try:
            with _saying("Nie można odczytać pliku: {}"):
                src = _open_to_read(real, at)
            with src:
                info = os.fstat(src.fileno())
                if not stat.S_ISREG(info.st_mode):
                    raise _Refused("Obiekt nie jest zwykłym plikiem - pomijam.")
                if suspect.makers - {info.st_uid}:
                    # Found in somebody's own folder, which they have since swapped for a
                    # link to where a file of the same name is none of theirs.
                    raise _Refused(
                        f"Ścieżka prowadzi przez dowiązanie do {real}, a założył je ktoś inny "
                        "niż właściciel tego pliku - nie ruszam go."
                    )
                with _saying("Zapis do skarbca nie udał się: {}"):
                    self._ensure_vault()
                    digest, size = self._store(src, unfinished, key)
                if suspect.verdict is not None and suspect.verdict.sha256 not in ("", digest):
                    self._judge_again(suspect, unfinished, key, size)
                verdict = suspect.verdict
                record = _Record(
                    entry=QuarantineEntry(
                        entry_id=entry_id,
                        original_path=str(suspect.known_as.absolute()),
                        vault_name=payload.name,
                        size=size,
                        # Of the bytes actually stored: the file may have changed
                        # since it was scanned, and restore() relies on this.
                        sha256=digest,
                        threat_name=suspect.threat_name,
                        severity=(
                            verdict.severity if verdict
                            else Severity.CLEAN if suspect.threat_name == _BY_HAND
                            else Severity.HIGH
                        ),
                        quarantined_at=time.time(),
                        detections=[d.to_dict() for d in verdict.detections] if verdict else [],
                        original_mode=stat.S_IMODE(info.st_mode),
                    ),
                    key=key,
                    rights=_Rights.of(src.fileno()),
                    mtime_ns=info.st_mtime_ns,
                    folder=str(real.parent),
                    folders=_rights_on_the_way(str(real.parent)),
                )
            with self._lock:                      # nobody empties the vault in between
                with _saying(
                    "Nie udało się zapisać opisu kwarantanny ({}); oryginał pozostawiony nietknięty."
                ):
                    self._write_meta(record, unfinished)
                # Is what we are about to delete still what we have stored?
                with _saying("Nie można usunąć oryginału: {}"):
                    now = os.stat(_name(real, at), dir_fd=at, follow_symlinks=False)
                if (now.st_size, now.st_mtime_ns, now.st_ctime_ns) != (
                    info.st_size, info.st_mtime_ns, info.st_ctime_ns
                ):
                    if not os.path.samestat(now, info):
                        raise _Refused(
                            "W trakcie przenoszenia ktoś zapisał ten plik na nowo. Nowa wersja "
                            "została na miejscu - przeskanuj ją."
                        )
                    if not insist:
                        raise _Unsettled
                with _saying("Nie można usunąć oryginału: {}"):
                    os.unlink(_name(real, at), dir_fd=at)
        except Exception:
            _remove(self._meta_path(entry_id))
            _remove(payload)
            raise
        finally:
            _remove(unfinished)                   # there still, if the user has had enough
        return entry_id, now.st_nlink - 1

    def _judge_again(self, suspect: _Suspect, payload: Path, key: bytes, size: int) -> None:
        """What was stored is not what the verdict is about, so have it scanned.

        The copy, that is: the file may be changing at this very moment.
        """
        stays = "Plik zmienił się od czasu, gdy był sprawdzany"
        if self.scanner is None:
            raise _Refused(f"{stays} - przeskanuj go ponownie.")
        if size > int(self.config.max_file_size):
            raise _Refused(f"{stays}, i jest teraz za duży, żeby zrobić to ponownie.")
        old = suspect.verdict
        try:
            new = self.scanner.scan_file(old.path, data=b"".join(_revealed(payload, key)))
        except Exception as exc:  # noqa: BLE001 - then nothing is known about it
            raise _Refused(f"{stays}, a teraz to się nie udało: {_reason(exc)}.") from exc
        if not new.is_threat:
            raise _Harmless(f"{stays}. Nie ma w nim teraz zagrożenia, więc zostaje na miejscu.")
        if _is_certain(old) and not _is_certain(new):
            raise _Harmless(f"{stays}. Teraz są przeciw niemu same poszlaki, więc zostaje na miejscu.")
        suspect.verdict, suspect.threat_name = new, new.threat_name

    @staticmethod
    def _store(src: IO[bytes], payload: Path, key: bytes) -> tuple[str, int]:
        """Copy *src* into the vault, obfuscated.  ``(sha256, size)`` of the original."""
        digest = hashlib.sha256()
        size = 0
        with _open(payload, "xb", None) as dst:              # readable by the owner only
            while chunk := src.read(_CHUNK):
                digest.update(chunk)
                dst.write(_xor_at(key, size, chunk))
                size += len(chunk)
            dst.flush()
            os.fsync(dst.fileno())
        return digest.hexdigest(), size

    def restore(self, entry_id: str) -> ActionResult:
        """Put a quarantined file back where it came from.

        Refuses when something already exists at the original path - silently
        overwriting a file the user created in the meantime would be worse than
        the malware - and when the stored content is damaged, because the copy in
        the vault is the only one and is removed after a successful restore.
        """
        with self._lock:
            record = self._refresh().get(entry_id)
            target = record.entry.original_path if record else entry_id

            def failed(detail: str) -> ActionResult:
                return ActionResult(
                    kind=ActionKind.RESTORE, target=target, ok=False, detail=detail
                )

            if record is None:
                return failed(self.notice or "Nie ma takiego wpisu w kwarantannie.")
            entry = record.entry
            destination = Path(entry.original_path)
            if not destination.is_absolute() or self.config.is_internal(destination):
                return failed("Zapisana ścieżka docelowa jest nieprawidłowa.")
            digest = hashlib.sha256()
            try:
                for chunk in self._content(record):
                    digest.update(chunk)
            except OSError as exc:
                return failed(f"Nie można odczytać pliku ze skarbca: {_reason(exc)}")
            if digest.hexdigest() != entry.sha256:
                return failed(
                    "Zawartość w skarbcu nie zgadza się z zapisaną sumą kontrolną - "
                    "kopia pozostaje w kwarantannie."
                )
            exists = "W miejscu docelowym już istnieje plik - przywrócenie przerwane."
            if os.path.lexists(destination):
                return failed(exists)
            try:
                folder, makers = _resolve(destination.parent)
                if makers and folder != record.folder:
                    return failed(
                        f"Folder, z którego pochodzi ten plik, zastąpiono dowiązaniem do {folder}. "
                        "Plik pozostaje w kwarantannie - usuń dowiązanie i spróbuj ponownie."
                    )
                note = self._put_back(folder, destination.name, record)
            except FileExistsError:
                return failed(exists)
            except OSError as exc:
                return failed(f"Zapis pliku nie udał się: {_reason(exc)}")
            _remove(self._payload_path(entry_id))
            _remove(self._meta_path(entry_id))
            count = len(self._refresh())

        self._changed(
            count, f"Z kwarantanny wrócił plik {entry.original_path}.",
            path=entry.original_path, entry_id=entry_id,
        )
        return ActionResult(
            kind=ActionKind.RESTORE, target=entry.original_path, ok=True, detail=entry_id,
            note=note,
        )

    def _put_back(self, folder: str, name: str, record: _Record) -> str:
        """Returns what is not as it was, in words meant for the user."""
        own = f".restore-{record.entry.entry_id}-"
        tmp = os.path.join(folder, own + secrets.token_hex(4))
        of_file, of_folders = "", []

        def finish(file: int | str) -> None:
            nonlocal of_file
            of_file = record.rights.give_to(file)
            if record.mtime_ns is not None:
                os.utime(file, ns=(record.mtime_ns, record.mtime_ns))

        def write(handle: IO[bytes]) -> None:
            handle.writelines(self._content(record))
            handle.flush()
            os.fsync(handle.fileno())
            if os.utime in os.supports_fd:
                finish(handle.fileno())

        former = record.folders if folder == record.folder else ()
        with _held(folder, create=former, notes=of_folders) as at:
            with suppress(OSError):
                _clear_away(folder, filter(_COMING_BACK.fullmatch, os.listdir(folder)), at, own)
            try:
                with _open(tmp, "xb", at) as fh:
                    write(fh)
                if os.utime not in os.supports_fd:  # pragma: no cover - Windows
                    finish(tmp)
                _place_new(tmp, os.path.join(folder, name), at, write)
            finally:
                _remove(tmp, at)              # never leave the sample lying around
        return " ".join(filter(None, [of_file, *of_folders]))

    def delete(self, entry_id: str) -> ActionResult:
        """Destroy a quarantined sample for good."""
        with self._lock:
            record = self._refresh().get(entry_id)
            if record is None:
                return ActionResult(
                    kind=ActionKind.DELETE,
                    target=entry_id,
                    ok=False,
                    detail=self.notice or "Nie ma takiego wpisu w kwarantannie.",
                )
            path = record.entry.original_path
            try:
                self._destroy(entry_id)
            except OSError as exc:
                return ActionResult(
                    kind=ActionKind.DELETE,
                    target=path,
                    ok=False,
                    detail=f"Nie można usunąć pliku ze skarbca: {_reason(exc)}",
                )
            count = len(self._refresh())

        self._changed(count, f"Z kwarantanny usunięto {path}.", path=path, entry_id=entry_id)
        return ActionResult(kind=ActionKind.DELETE, target=path, ok=True, detail=entry_id)

    def _destroy(self, entry_id: str) -> None:
        # Content first: if this is interrupted, the entry stays visible and can
        # be deleted again, instead of leaving an anonymous blob behind.
        for path in (self._payload_path(entry_id), self._meta_path(entry_id)):
            try:
                os.unlink(path)
            except FileNotFoundError:
                pass

    def purge_all(self) -> int:
        """Delete every entry.  Returns how many were removed."""
        removed = 0
        with self._lock:
            for entry_id in list(self._refresh()):
                try:
                    self._destroy(entry_id)
                    removed += 1
                except OSError:
                    continue
            count = len(self._refresh())
        if removed:
            self._changed(count, f"Wyczyszczono kwarantannę ({removed}).", removed=removed)
        return removed

    def _changed(self, count: int, message: str, **payload: Any) -> None:
        """What was done and why is announced by whoever asked for it."""
        self._publish(EventType.QUARANTINE_CHANGED, message, count=count, **payload)

    def list(self) -> list[QuarantineEntry]:
        """Entries, newest first - including those other processes added."""
        with self._lock:
            entries = [record.entry for record in self._refresh().values()]
        return sorted(entries, key=lambda e: e.quarantined_at, reverse=True)

    def get(self, entry_id: str) -> QuarantineEntry | None:
        with self._lock:
            record = self._refresh().get(entry_id)
        return record.entry if record else None

    def read_payload(self, entry_id: str) -> bytes:
        """De-obfuscated original bytes - used to re-scan a quarantined sample.

        Raises :class:`KeyError` for an unknown id and :class:`OSError` if the
        vault file has disappeared.
        """
        with self._lock:
            record = self._refresh().get(entry_id)
            if record is None:
                raise KeyError(entry_id)
            return b"".join(self._content(record))

    def _content(self, record: _Record) -> Iterator[bytes]:
        """What has been put away, piece by piece: all at once it may not fit into memory."""
        return _revealed(self._payload_path(record.entry.entry_id), record.key)

    def stats(self) -> dict[str, Any]:
        """Summary for the dashboard."""
        entries = self.list()
        return {
            "count": len(entries),
            "bytes": sum(e.size for e in entries),
            "newest": entries[0].quarantined_at if entries else None,
            "by_severity": {
                sev.value: sum(1 for e in entries if e.severity is sev) for sev in Severity
            },
        }

    def __len__(self) -> int:
        with self._lock:
            return len(self._refresh())
