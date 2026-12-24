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

import hashlib
import json
import os
import re
import secrets
import shutil
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..config import Config
from ..events import EventBus, EventType
from ..models import ActionKind, ActionResult, FileVerdict, QuarantineEntry, Severity

__all__ = ["Quarantine", "ENTRY_SUFFIX", "META_SUFFIX"]

ENTRY_SUFFIX = ".aegis-quarantine"
META_SUFFIX = ".json"

_FORMAT = 2
_LEGACY_KEY_NAME = "vault.key"
_META_NAME = re.compile(r"([0-9a-f]{16})\.json")

_KEYSTREAM_BLOCK = 64          # BLAKE2b digest size used per keystream block
_CHUNK = 1 << 20               # obfuscate 1 MiB at a time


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


def _place_new(src: Path, dst: Path) -> None:
    """Move *src* to *dst* without ever replacing an existing file.

    Raises :class:`FileExistsError` if *dst* exists - including when it appeared
    a moment ago, which a separate ``exists()`` check could never rule out.
    """
    if os.name == "nt":  # pragma: no cover - rename refuses to overwrite there
        os.rename(src, dst)
        return
    try:
        os.link(src, dst)
    except FileExistsError:
        raise
    except OSError:
        # No hard links here (FAT, some network shares): create exclusively.
        with open(src, "rb") as data, open(dst, "xb") as out:
            try:
                shutil.copyfileobj(data, out, _CHUNK)
            except OSError:
                _remove(dst)
                raise
        shutil.copystat(src, dst)
    os.unlink(src)


def _remove(path: Path) -> None:
    try:
        os.unlink(path)
    except OSError:
        pass


def _reason(exc: Exception) -> str:
    return getattr(exc, "strerror", None) or str(exc)


@dataclass(slots=True)
class _Record:
    """One vault entry plus what is needed to undo it faithfully."""

    entry: QuarantineEntry
    key: bytes
    mtime_ns: int | None = None
    owner: tuple[int, int] | None = None


class Quarantine:
    """Vault manager.  Safe across threads and across processes."""

    def __init__(self, config: Config, bus: EventBus | None = None) -> None:
        self.config = config
        self._bus = bus
        self._lock = threading.RLock()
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
        for entry_id in self._records.keys() - present:
            del self._records[entry_id]
        self._unreadable &= present
        for entry_id in present - self._records.keys() - self._unreadable:
            try:
                self._records[entry_id] = self._read_meta(entry_id)
            except FileNotFoundError:
                continue                     # removed by another process just now
            except (OSError, ValueError, KeyError, TypeError) as exc:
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
        owner = raw.get("owner")
        return _Record(
            entry=entry,
            key=bytes.fromhex(raw["key"]),
            mtime_ns=raw.get("mtime_ns"),
            owner=(int(owner[0]), int(owner[1])) if owner else None,
        )

    def _write_meta(self, record: _Record) -> None:
        """Write one description atomically, readable by the owner only."""
        payload = json.dumps(
            {
                "format": _FORMAT,
                "entry": record.entry.to_dict(),
                "key": record.key.hex(),
                "mtime_ns": record.mtime_ns,
                "owner": list(record.owner) if record.owner else None,
            },
            ensure_ascii=False,
            indent=1,
        )
        fd, tmp = tempfile.mkstemp(dir=str(self.vault_dir), prefix=".meta-", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(payload)
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(tmp, 0o600)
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
                    self._write_meta(_Record(entry=entry, key=key))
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
        """Move *path* into the vault.  ``ActionResult.detail`` holds the entry id."""
        source = Path(path)

        def failed(detail: str) -> ActionResult:
            return ActionResult(
                kind=ActionKind.QUARANTINE, target=str(source), ok=False, detail=detail
            )

        with self._lock:
            try:
                # The dangerous content is in the file a link points to; moving
                # just the link would report success and leave that file live.
                if source.is_symlink():
                    source = source.resolve(strict=True)
                info = source.stat()
            except (OSError, RuntimeError) as exc:
                return failed(f"Nie można odczytać pliku: {_reason(exc)}")
            if not source.is_file():
                return failed("Obiekt nie jest zwykłym plikiem - pomijam.")
            if self.config.is_internal(source):
                return failed("Plik należy do danych roboczych Aegis - nie poddaję kwarantannie.")

            entry_id = secrets.token_hex(8)
            key = secrets.token_bytes(32)
            payload = self._payload_path(entry_id)
            try:
                self._ensure_vault()
                digest, size = self._store(source, payload, key)
            except OSError as exc:
                return failed(f"Zapis do skarbca nie udał się: {_reason(exc)}")

            name = threat_name or (verdict.threat_name if verdict else "") or "Nieznane.Zagrozenie"
            record = _Record(
                entry=QuarantineEntry(
                    entry_id=entry_id,
                    original_path=str(source.absolute()),
                    vault_name=payload.name,
                    size=size,
                    # Of the bytes actually stored: the file may have changed
                    # since it was scanned, and restore() relies on this.
                    sha256=digest,
                    threat_name=name,
                    severity=verdict.severity if verdict else Severity.HIGH,
                    quarantined_at=time.time(),
                    detections=[d.to_dict() for d in verdict.detections] if verdict else [],
                    original_mode=info.st_mode & 0o7777,
                ),
                key=key,
                mtime_ns=info.st_mtime_ns,
                owner=(info.st_uid, info.st_gid) if hasattr(os, "chown") else None,
            )

            # Describe the entry BEFORE removing the original.  The other way
            # round, a full disk loses the user's file: the original is gone and
            # nothing says what the blob in the vault is.  The price is a moment
            # in which the file is both live and listed, which at least shows.
            try:
                self._write_meta(record)
            except (OSError, ValueError, TypeError) as exc:
                _remove(payload)
                return failed(
                    f"Nie udało się zapisać opisu kwarantanny ({_reason(exc)}); "
                    "oryginał pozostawiony nietknięty."
                )
            try:
                os.unlink(source)
            except OSError as exc:
                _remove(self._meta_path(entry_id))
                _remove(payload)
                return failed(f"Nie można usunąć oryginału: {_reason(exc)}")
            count = len(self._refresh())

        self._publish(
            EventType.ACTION_TAKEN,
            f"Plik przeniesiony do kwarantanny: {source.name} ({name})",
            level="warning",
            action=ActionKind.QUARANTINE.value,
            path=str(source),
            entry_id=entry_id,
            threat_name=name,
        )
        self._changed(count)
        return ActionResult(
            kind=ActionKind.QUARANTINE, target=str(source.absolute()), ok=True, detail=entry_id
        )

    def _store(self, source: Path, payload: Path, key: bytes) -> tuple[str, int]:
        """Copy *source* into the vault, obfuscated.  ``(sha256, size)`` of the original."""
        digest = hashlib.sha256()
        size = 0
        with open(source, "rb") as src:
            fd, tmp = tempfile.mkstemp(dir=str(self.vault_dir), prefix=".q-", suffix=".tmp")
            try:
                with os.fdopen(fd, "wb") as dst:
                    while chunk := src.read(_CHUNK):
                        digest.update(chunk)
                        dst.write(_xor_at(key, size, chunk))
                        size += len(chunk)
                    dst.flush()
                    os.fsync(dst.fileno())
                os.chmod(tmp, 0o600)
                os.replace(tmp, payload)
            finally:
                _remove(Path(tmp))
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
                return failed("Nie ma takiego wpisu w kwarantannie.")
            entry = record.entry
            destination = Path(entry.original_path)
            if not destination.is_absolute() or self.config.is_internal(destination):
                return failed("Zapisana ścieżka docelowa jest nieprawidłowa.")
            try:
                payload = self.read_payload(entry_id)
            except (OSError, KeyError) as exc:
                return failed(f"Nie można odczytać pliku ze skarbca: {_reason(exc)}")
            if hashlib.sha256(payload).hexdigest() != entry.sha256:
                return failed(
                    "Zawartość w skarbcu nie zgadza się z zapisaną sumą kontrolną - "
                    "kopia pozostaje w kwarantannie."
                )
            exists = "W miejscu docelowym już istnieje plik - przywrócenie przerwane."
            if os.path.lexists(destination):
                return failed(exists)
            tmp: Path | None = None
            try:
                destination.parent.mkdir(parents=True, exist_ok=True)
                fd, name = tempfile.mkstemp(dir=str(destination.parent), prefix=".restore-")
                tmp = Path(name)
                with os.fdopen(fd, "wb") as fh:
                    fh.write(payload)
                    fh.flush()
                    os.fsync(fh.fileno())
                self._restore_attributes(tmp, record)
                _place_new(tmp, destination)
            except FileExistsError:
                return failed(exists)
            except OSError as exc:
                return failed(f"Zapis pliku nie udał się: {_reason(exc)}")
            finally:
                if tmp is not None:
                    _remove(tmp)      # never leave the sample lying around
            _remove(self._payload_path(entry_id))
            _remove(self._meta_path(entry_id))
            count = len(self._refresh())

        self._publish(
            EventType.ACTION_TAKEN,
            f"Plik przywrócony z kwarantanny: {entry.original_path}",
            action=ActionKind.RESTORE.value,
            path=entry.original_path,
            entry_id=entry_id,
        )
        self._changed(count)
        return ActionResult(
            kind=ActionKind.RESTORE, target=entry.original_path, ok=True, detail=entry_id
        )

    @staticmethod
    def _restore_attributes(path: Path, record: _Record) -> None:
        """Give a restored file its owner, mode and date back, as far as allowed."""
        if record.owner is not None:
            try:
                os.chown(path, *record.owner)
            except OSError:
                pass                      # only root may give files away
        os.chmod(path, record.entry.original_mode or 0o600)
        if record.mtime_ns is not None:
            os.utime(path, ns=(record.mtime_ns, record.mtime_ns))

    def delete(self, entry_id: str) -> ActionResult:
        """Destroy a quarantined sample for good."""
        with self._lock:
            record = self._refresh().get(entry_id)
            if record is None:
                return ActionResult(
                    kind=ActionKind.DELETE,
                    target=entry_id,
                    ok=False,
                    detail="Nie ma takiego wpisu w kwarantannie.",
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

        self._publish(
            EventType.ACTION_TAKEN,
            f"Usunięto z kwarantanny: {path}",
            action=ActionKind.DELETE.value,
            path=path,
            entry_id=entry_id,
        )
        self._changed(count)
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

    def _changed(self, count: int, message: str = "", **payload: Any) -> None:
        self._publish(
            EventType.QUARANTINE_CHANGED,
            message or "Zawartość kwarantanny się zmieniła.",
            count=count,
            **payload,
        )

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
            out = bytearray()
            with open(self._payload_path(entry_id), "rb") as fh:
                while chunk := fh.read(_CHUNK):
                    out += _xor_at(record.key, len(out), chunk)
            return bytes(out)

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
