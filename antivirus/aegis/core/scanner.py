"""The scan pipeline.

For every file:

``stat`` -> skip checks -> read -> hashes -> known-bad hash lookup ->
byte-pattern match -> listed addresses, in scripts and programs -> heuristics ->
archive members (recursively) -> :func:`aegis.engine.verdict.apply_to_file_verdict`.

Hashes, byte patterns, addresses and archive members always cover the whole file,
whatever its size (up to ``config.max_file_size``).  Only the heuristics work on a
window of :data:`ANALYSIS_LIMIT` bytes.  When something could not be examined - an
encrypted member, a limit reached, a scan stopped half way - the verdict says so
in ``FileVerdict.incomplete`` instead of passing for a clean bill of health.

:meth:`Scanner.iter_scan` is a generator so the GUI can stream verdicts into a
table while the walk is still running; :meth:`Scanner.scan_paths` is the
collecting wrapper.  Directory walks are spread over a
:class:`~concurrent.futures.ThreadPoolExecutor` (``config.scan_threads``).  Most of
the work holds the interpreter's lock, so that threads alone gain nothing and leave
everybody else in the process waiting.  What they hand on to :mod:`aegis.core.helpers`
really is done at the same time.

Results arrive in completion order, *not* in walk order: never rely on the
sequence of :meth:`iter_scan`.
"""

from __future__ import annotations

import functools
import io
import json
import os
import stat as stat_module
import tempfile
import threading
import time
from collections.abc import Callable, Iterable, Iterator, Sequence
from concurrent import futures
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..config import Config, is_own_program
from ..engine.verdict import (
    SEVERITY_LABELS_PL, apply_to_file_verdict, count_pl, fuse, reason_pl,
)
from ..events import EventBus, EventType
from ..models import (
    SCORE_PATTERN_MATCH,
    Detection,
    DetectionLayer,
    FileVerdict,
    Indicator,
    ScanStats,
    Severity,
)
from . import archives, heuristics
from .hashing import FileHashes, hash_bytes, hash_file
from .helpers import Helpers
from .signatures import SignatureDB

__all__ = ["CancellationToken", "ScanResult", "Scanner"]

#: Most of a file held in memory at once, and all the heuristics get to see.
#: Bigger files are hashed and matched in a stream, and their archive members
#: read straight from disk, so nothing past this point goes unexamined.
ANALYSIS_LIMIT = 24 * 1024 * 1024

#: At most ~20 progress events per second, whatever the disk does.
PROGRESS_INTERVAL = 0.05

#: Upper bound on cached verdicts, in memory and on disk.
CACHE_MAX_ENTRIES = 20_000

#: Part of the cache key.  Raise it whenever a change to the engine could turn
#: a stored "clean" into something else.
CACHE_REVISION = 6

# Reasons stored in ``FileVerdict.skipped``.  They are shown verbatim in the
# GUI and the CLI report, hence Polish.
_SKIP_SYMLINK = "link symboliczny"
_SKIP_INTERNAL = "dane robocze Aegis"
_SKIP_EXCLUDED = "wykluczony ze skanowania"
_SKIP_FOLDER = "folder wykluczony ze skanowania"
_SKIP_TOO_BIG = "plik zbyt duży"
_SKIP_NOT_FILE = "nie jest zwykłym plikiem"
_SKIP_KERNEL = "widok jądra systemu"
_SKIP_ERROR = "błąd odczytu"
_KEEP_SKIPPED = 1000

# What to say to somebody who has asked for just that.
_NOTHING_IN_KERNEL = "To nie są pliki, tylko widok jądra systemu - nie ma tu czego skanować"
_NOTHING_IN_DEVICE = (
    "To urządzenie, a nie plik. Jeśli to dysk, wskaż katalog, w którym jest zamontowany"
)


class CancellationToken:
    """Cooperative cancellation shared between the GUI and a scan thread."""

    __slots__ = ("_event", "_acts")

    def __init__(self) -> None:
        self._event = threading.Event()
        self._acts: list[Callable[[], None]] = []

    def cancel(self) -> None:
        self._event.set()
        for act in list(self._acts):
            act()

    def on_cancel(self, act: Callable[[], None]) -> None:
        """For whoever cannot keep asking, because it waits for somebody else."""
        self._acts.append(act)
        if self.cancelled:
            act()

    def forget(self, act: Callable[[], None]) -> None:
        self._acts.remove(act)

    def reset(self) -> None:
        self._event.clear()

    @property
    def cancelled(self) -> bool:
        return self._event.is_set()

    def wait(self, timeout: float | None = None) -> bool:
        return self._event.wait(timeout)

    def __bool__(self) -> bool:  # pragma: no cover - avoids "if token" surprises
        return True


@dataclass(slots=True)
class ScanResult:
    """Everything one finished scan job produced."""

    verdicts: list[FileVerdict]
    stats: ScanStats
    cancelled: bool = False

    @property
    def threats(self) -> list[FileVerdict]:
        return [v for v in self.verdicts if v.is_threat]

    @property
    def left_out(self) -> list[FileVerdict]:
        """What nobody has looked at because the settings say so."""
        return [v for v in self.verdicts if v.skipped in (_SKIP_EXCLUDED, _SKIP_FOLDER)]

    @property
    def too_big(self) -> list[FileVerdict]:
        """What nobody has looked at because of its size."""
        return [v for v in self.verdicts if v.skipped == _SKIP_TOO_BIG]

    def to_dict(self) -> dict[str, Any]:
        return {
            "stats": self.stats.to_dict(),
            "cancelled": self.cancelled,
            "threats": [v.to_dict() for v in self.threats],
            "count": len(self.verdicts),
        }


@dataclass(slots=True)
class _Walked:
    path: Path
    skipped: str | None = None
    stat_result: os.stat_result | None = None
    error: str | None = None


#: File systems that look like files, while in truth the kernel is answering.  There is
#: nothing in them that could be infected, and reading some of it never ends.
_KERNEL_FILE_SYSTEMS = frozenset(
    {
        b"proc", b"sysfs", b"cgroup", b"cgroup2", b"debugfs", b"tracefs", b"securityfs",
        b"configfs", b"pstore", b"bpf", b"efivarfs", b"fusectl", b"binfmt_misc", b"nsfs",
        b"selinuxfs", b"smackfs", b"rpc_pipefs", b"nfsd",
    }
)


@functools.lru_cache(maxsize=1)
def _kernel_devices() -> frozenset[int]:
    """Device numbers of those, wherever they are mounted.  A chroot has its own /proc."""
    found: set[int] = set()
    try:
        with open("/proc/self/mountinfo", "rb") as fh:
            for line in fh:
                mount, _, system = line.partition(b" - ")
                if system.split()[0] in _KERNEL_FILE_SYSTEMS:
                    major, minor = mount.split()[2].split(b":")
                    found.add(os.makedev(int(major), int(minor)))
    except (OSError, ValueError, IndexError):
        pass                                     # not Linux
    return frozenset(found)


class Scanner:
    """Static scanning engine."""

    def __init__(
        self, db: SignatureDB, config: Config, bus: EventBus | None = None, *,
        helpers: Helpers | None = None,
    ) -> None:
        self.db = db
        self.config = config
        #: Who does the hard part, if whoever scans has something more urgent to do.
        self.helpers = helpers
        self._bus = bus
        self._cache_lock = threading.RLock()
        self._cache: dict[str, dict[str, Any]] | None = None
        self._cache_stamp = ""        # what the entries in memory were made with
        self._cache_dirty = False
        self._progress_lock = threading.Lock()
        self._last_progress = 0.0

    # ------------------------------------------------------------------
    # events
    # ------------------------------------------------------------------
    def _publish(self, kind: EventType, message: str = "", level: str = "info", **payload: Any) -> None:
        if self._bus is not None:
            self._bus.publish(kind, message, level=level, **payload)

    def _maybe_progress(self, stats: ScanStats, current: str, force: bool = False) -> None:
        if self._bus is None:
            return
        now = time.monotonic()
        with self._progress_lock:
            if not force and now - self._last_progress < PROGRESS_INTERVAL:
                return
            self._last_progress = now
        self._publish(
            EventType.SCAN_PROGRESS,
            f"Przeskanowano {count_pl(stats.files_scanned, 'plik', 'pliki', 'plików')}, "
            f"zagrożeń: {stats.threats_found}",
            current=current,
            files_scanned=stats.files_scanned,
            files_skipped=stats.files_skipped,
            threats_found=stats.threats_found,
            bytes_scanned=stats.bytes_scanned,
        )

    # ------------------------------------------------------------------
    # single file
    # ------------------------------------------------------------------
    def scan_file(self, path: str | os.PathLike[str], *, data: bytes | None = None) -> FileVerdict:
        """Analyse one file.  Never raises: problems land in the verdict."""
        return self._scan_one(path, data=data, token=None)

    def _scan_one(
        self,
        path: str | os.PathLike[str],
        *,
        data: bytes | None = None,
        token: CancellationToken | None = None,
    ) -> FileVerdict:
        """:meth:`scan_file` plus the cancellation token of the running job.

        The public signature is fixed by the integration contract, but archive
        recursion has to be able to stop between members, so the token travels
        on this private path instead.
        """
        started = time.perf_counter()
        path_obj = Path(path)
        stat_result: os.stat_result | None = None
        # Taken before reading: a verdict reached with yesterday's database must
        # not be filed under the version that arrived while it was being made.
        stamp = self._current_stamp()

        if data is None:
            decision = self._pre_check(path_obj)
            stat_result = decision.stat_result
            if decision.skipped:
                verdict = FileVerdict(path=str(path_obj))
                verdict.skipped = decision.skipped
                verdict.error = decision.error
                verdict.size = stat_result.st_size if stat_result else 0
                verdict.duration_ms = (time.perf_counter() - started) * 1000
                return verdict

            cached = self._cache_get(str(path_obj), stat_result)
            if cached is not None and not self._vouched_for_since(cached):
                if self.config.is_trusted(cached.sha256):
                    cached.detections, cached.trusted = [], True
                    apply_to_file_verdict(cached)
                cached.duration_ms = (time.perf_counter() - started) * 1000
                self._announce(cached, cached_hit=True, job=token is not None)
                return cached

        verdict = (
            self.helpers.look_into(str(path_obj), data, token) if self.helpers is not None
            else None
        ) or self._look_into(path_obj, stat_result, data, token)
        verdict.duration_ms = (time.perf_counter() - started) * 1000
        if verdict.skipped:
            if verdict.error:
                self._publish(
                    EventType.LOG,
                    f"Pomijam {path_obj}: {verdict.error}",
                    level="warning",
                    path=str(path_obj),
                )
            return verdict

        # A cancelled scan leaves archive members unread.  Remembering that as
        # the file's verdict would hide whatever they contain from every later
        # scan, so only a finished analysis is stored.
        # Nor is trust, be it in the file or in something packed in it: it can be withdrawn.
        interrupted = (
            token is not None and token.cancelled or verdict.incomplete == archives.NOTE_INTERRUPTED
        )
        if stat_result is not None and not (
            interrupted or verdict.trusted or verdict.let_through
        ):
            self._cache_put(str(path_obj), stat_result, verdict, stamp)
        self._announce(verdict, job=token is not None)
        return verdict

    def _look_into(
        self, path: Path, stat_result: os.stat_result | None, data: bytes | None,
        token: CancellationToken | None,
    ) -> FileVerdict:
        """The hard part: everything that takes time and says nothing to anybody."""
        verdict = FileVerdict(path=str(path))
        source: Path | None = None
        if data is None:
            assert stat_result is not None
            try:
                data, hashes = self._read_and_hash(path, stat_result)
            except OSError as exc:
                verdict.error = f"Nie można odczytać pliku: {reason_pl(exc)}"
                verdict.skipped = _SKIP_ERROR
                return verdict
            if hashes.size > len(data):
                source = path                 # `data` is only the beginning
        else:
            data = bytes(data)
            hashes = hash_bytes(data)

        verdict.size = hashes.size
        verdict.sha256 = hashes.sha256
        verdict.md5 = hashes.md5
        verdict.trusted = self.config.is_trusted(hashes.sha256)
        let_through: list[bytes] = []
        if not verdict.trusted:
            self._analyse(
                verdict, data=data, hashes=hashes, source=source, token=token,
                let_through=let_through,
            )
        verdict.let_through = bool(let_through)
        return verdict

    def scan_bytes(
        self, data: bytes, name: str = "<memory>", *, announce: bool = True
    ) -> FileVerdict:
        """Analyse an in-memory blob (realtime hooks, archive re-checks, tests).

        Without *announce* if there is no file to be found under that *name*.
        """
        started = time.perf_counter()
        payload = bytes(data)
        hashes = hash_bytes(payload)
        verdict = FileVerdict(
            path=name, size=hashes.size, sha256=hashes.sha256, md5=hashes.md5
        )
        self._analyse(verdict, data=payload, hashes=hashes)
        verdict.duration_ms = (time.perf_counter() - started) * 1000
        if announce:
            self._announce(verdict)
        return verdict

    def _vouched_for_since(self, cached: FileVerdict) -> bool:
        """Might what was found in an archive count as harmless by now?  Then look again."""
        return bool(self.config.trusted_files) and any(
            detection.detail.startswith(_IN_ARCHIVE) for detection in cached.detections
        )

    def _safe_scan_file(self, path: Path, token: CancellationToken | None = None) -> FileVerdict:
        """Pool entry point: an unexpected bug must not abort the whole scan."""
        try:
            return self._scan_one(path, token=token)
        except Exception as exc:  # noqa: BLE001
            return FileVerdict(
                path=str(path),
                error=f"Błąd wewnętrzny skanera: {type(exc).__name__}: {exc}",
                skipped=_SKIP_ERROR,
            )

    def _announce(
        self, verdict: FileVerdict, cached_hit: bool = False, *, job: bool = False
    ) -> None:
        """Tell the bus.  *job* sets a scan somebody asked for apart from single
        files looked at in the background."""
        if self._bus is None:
            return
        self._publish(
            EventType.SCAN_FILE_DONE,
            verdict.path,
            level="warning" if verdict.is_threat else "info",
            path=verdict.path,
            severity=verdict.severity.value,
            score=verdict.score,
            threat_name=verdict.threat_name,
            # What was not enough to call it a threat.  Nobody else hears of that.
            hints=[] if verdict.is_threat else [d.to_dict() for d in verdict.detections],
            incomplete=verdict.incomplete,
            trusted=verdict.trusted,
            size=verdict.size,
            cached=cached_hit,
            job=job,
        )
        if verdict.is_threat:
            self._publish(
                EventType.THREAT_FOUND,
                f"Zagrożenie ({SEVERITY_LABELS_PL[verdict.severity]}): "
                f"{verdict.threat_name} - {verdict.path}",
                level="error" if verdict.severity is Severity.CRITICAL else "warning",
                path=verdict.path,
                severity=verdict.severity.value,
                score=verdict.score,
                threat_name=verdict.threat_name,
                verdict=verdict.to_dict(),
                job=job,
            )

    # ------------------------------------------------------------------
    # skip rules
    # ------------------------------------------------------------------
    def _pre_check(self, path: Path) -> _Walked:
        try:
            lstat = path.lstat()
        except OSError as exc:
            return _Walked(
                path,
                skipped=_SKIP_ERROR,
                error=f"Nie można odczytać metadanych: {reason_pl(exc)}",
            )

        if stat_module.S_ISLNK(lstat.st_mode):
            if not self.config.follow_symlinks:
                return _Walked(path, skipped=_SKIP_SYMLINK, stat_result=lstat)
            try:
                lstat = path.stat()
            except OSError as exc:
                return _Walked(
                    path,
                    skipped=_SKIP_ERROR,
                    error=f"Zepsuty link symboliczny: {reason_pl(exc)}",
                )

        if lstat.st_dev in _kernel_devices():
            return _Walked(path, skipped=_SKIP_KERNEL, stat_result=lstat)
        if not stat_module.S_ISREG(lstat.st_mode):
            return _Walked(path, skipped=_SKIP_NOT_FILE, stat_result=lstat)
        if self.config.is_internal(path):
            return _Walked(path, skipped=_SKIP_INTERNAL, stat_result=lstat)
        if self.config.is_excluded(path, below=str(path.parent)):
            return _Walked(path, skipped=_SKIP_EXCLUDED, stat_result=lstat)
        if lstat.st_size > self.config.max_file_size:
            return _Walked(path, skipped=_SKIP_TOO_BIG, stat_result=lstat)
        return _Walked(path, stat_result=lstat)

    # ------------------------------------------------------------------
    # reading
    # ------------------------------------------------------------------
    def _read_and_hash(self, path: Path, stat_result: os.stat_result) -> tuple[bytes, FileHashes]:
        """Return ``(analysis window, hashes of the whole file)``."""
        size = stat_result.st_size
        if size > ANALYSIS_LIMIT:
            # Two passes, but the hash must cover every byte while the analysis
            # window stays bounded.
            hashes = hash_file(path, self.config.hash_chunk_size or 1 << 20)
            with open(path, "rb") as fh:
                data = fh.read(ANALYSIS_LIMIT)
            return data, hashes
        with open(path, "rb") as fh:
            data = fh.read(size + 1 if size else ANALYSIS_LIMIT)
        return data, hash_bytes(data)

    # ------------------------------------------------------------------
    # analysis
    # ------------------------------------------------------------------
    def _analyse(
        self,
        verdict: FileVerdict,
        *,
        data: bytes,
        hashes: FileHashes,
        source: Path | None = None,
        token: CancellationToken | None = None,
        let_through: list[bytes] | None = None,
    ) -> None:
        """Run every static layer over one blob and fill in *verdict*.

        ``verdict.path`` is what findings are attributed to: a real path for a
        file on disk, ``"<memory>"`` for a buffer.  *source* is set when *data*
        holds only the beginning of a file too big to keep in memory; the layers
        that must see everything then read it from disk.  *let_through* receives what
        was found in an archive and has been vouched for by the user.
        """
        label = verdict.path
        let_through = [] if let_through is None else let_through
        in_members: list[Detection] = []
        if self.config.scan_archives:
            budget = archives.ArchiveBudget(
                members_left=max(0, self.config.archive_max_members),
                bytes_left=max(0, self.config.archive_max_uncompressed),
            )
            in_members = _summarise_members(
                self._scan_archive(
                    content=source if source is not None else data,
                    name=os.path.basename(label),
                    outer_path=label,
                    depth=0,
                    budget=budget,
                    token=token,
                    prefix="",
                    let_through=let_through,
                )
            )
            verdict.incomplete = "; ".join(sorted(budget.notes)) or None
        window, whole = data, source
        if let_through:
            data, source = _without(let_through, data, source)
            window = data if whole is None else data[:ANALYSIS_LIMIT]
        detections = self._signature_detections(data, hashes, label, source, name=label)
        detections.extend(self._address_detections(data, label, source, name=label))
        hints = heuristics.analyze(label, window, config=self.config, source=whole)
        if hints and not is_own_program(label):
            detections.extend(hints)
        verdict.detections = detections + in_members
        apply_to_file_verdict(verdict)

    def _signature_detections(
        self,
        data: bytes,
        hashes: FileHashes,
        path: str | None,
        source: Path | None = None,
        *,
        name: str = "",
    ) -> list[Detection]:
        out: list[Detection] = []
        known = self.db.lookup_hash(sha256=hashes.sha256, sha1=hashes.sha1, md5=hashes.md5)
        if known is not None:
            out.append(
                Detection(
                    layer=DetectionLayer.SIGNATURE,
                    rule="hash_match",
                    threat_name=known.name,
                    score=known.base_score,
                    confidence=1.0,
                    detail=f"Dokładne trafienie {known.kind.value} w bazie sygnatur "
                    f"(źródło: {known.source}).",
                    path=path,
                    indicator=known,
                )
            )
        for indicator, offset in self._match_patterns(data, source):
            if "runnable" in indicator.tags and not heuristics.looks_runnable(name, data):
                continue
            out.append(self._pattern_detection(indicator, offset, path))
        return out

    def _address_detections(
        self, data: bytes, path: str | None, source: Path | None = None, *, name: str
    ) -> list[Detection]:
        """Listed addresses in something that can be run, and will fetch what is there."""
        if not _may_fetch(name, data):
            return []
        return [
            Detection(
                layer=DetectionLayer.INTEL,
                rule="listed_address",
                threat_name=known.name,
                score=known.base_score,
                detail=f"Zawiera adres z listy zagrożeń: {address} (źródło: {known.source}).",
                path=path,
                indicator=known,
            )
            for address, known in self.db.listed_addresses(_blocks(data, source))
        ]

    def _match_patterns(self, data: bytes, source: Path | None) -> list[tuple[Indicator, int]]:
        if source is None:
            # The stream variant needs far less memory for a big buffer.
            if len(data) > ANALYSIS_LIMIT:
                return self.db.match_stream(io.BytesIO(data))
            return self.db.match_bytes(data)
        try:
            with open(source, "rb") as fh:
                return self.db.match_stream(fh)
        except OSError:
            return self.db.match_bytes(data)      # gone meanwhile: use what was read

    @staticmethod
    def _pattern_detection(indicator: Indicator, offset: int, path: str | None) -> Detection:
        return Detection(
            layer=DetectionLayer.SIGNATURE,
            rule="pattern_match",
            threat_name=indicator.name,
            score=min(indicator.base_score, SCORE_PATTERN_MATCH),
            confidence=0.95,
            detail=f"Wzorzec bajtowy dopasowany na pozycji {offset} (0x{offset:x}), "
            f"źródło: {indicator.source}.",
            path=path,
            indicator=indicator,
        )

    # ------------------------------------------------------------------
    # archives
    # ------------------------------------------------------------------
    def _scan_archive(
        self,
        *,
        content: bytes | Path,
        name: str,
        outer_path: str | None,
        depth: int,
        budget: archives.ArchiveBudget,
        token: CancellationToken | None,
        prefix: str,
        let_through: list[bytes],
    ) -> Iterator[list[Detection]]:
        """Scan the members of an archive, yielding the findings of each one.

        A member's findings are attributed to the *outer* file (that is the
        thing on disk the user can act on); the member name goes into
        ``Detection.detail``.

        What the user has vouched for is harmless in an archive as well, or every new
        backup of it would be put away.  Its content is added to *let_through*, since it
        may also be seen in the archive as a whole.
        """
        if archives.archive_kind(content, name) is None:
            return
        if depth >= max(0, self.config.archive_max_depth):
            budget.notes.add(archives.NOTE_DEPTH)
            return

        members = archives.iter_members(
            content,
            budget,
            member_cap=self.config.max_file_size,
            name=name,
            cancelled=lambda: token is not None and token.cancelled,
        )
        for member, payload in members:
            if not payload:
                continue
            label = f"{prefix}{member}"
            hashes = hash_bytes(payload)
            if self.config.is_trusted(hashes.sha256):
                let_through.append(payload)
                continue
            before = len(let_through)
            nested = list(
                self._scan_archive(
                    content=payload,
                    name=member,
                    outer_path=outer_path,
                    depth=depth + 1,
                    budget=budget,
                    token=token,
                    prefix=f"{label}!/",
                    let_through=let_through,
                )
            )
            if len(let_through) > before:
                payload, _ = _without(let_through[before:], payload)
            found = self._signature_detections(payload, hashes, outer_path, name=member)
            found.extend(self._address_detections(payload, outer_path, name=member))
            found.extend(
                heuristics.analyze(label, payload[:ANALYSIS_LIMIT], config=self.config)
            )
            for detection in found:
                detection.path = outer_path
                detection.detail = f"{_IN_ARCHIVE}{label}] {detection.detail}".strip()
            if found:
                yield found
            yield from nested

    # ------------------------------------------------------------------
    # walking
    # ------------------------------------------------------------------
    def _walk(
        self,
        paths: Iterable[str | os.PathLike[str]],
        recursive: bool,
        token: CancellationToken | None,
    ) -> Iterator[Path | FileVerdict]:
        """The files to look at, and a verdict on whatever cannot be gone through.

        A place asked for by name is not passed over without a word.
        """
        for raw in paths:
            if token is not None and token.cancelled:
                return
            root = Path(raw)
            try:
                info = os.stat(root)
            except (OSError, ValueError):
                yield root                       # what is wrong with it will show
                continue
            is_dir = stat_module.S_ISDIR(info.st_mode)
            if stat_module.S_ISCHR(info.st_mode) or stat_module.S_ISBLK(info.st_mode):
                yield FileVerdict(str(root), skipped=_SKIP_NOT_FILE, error=_NOTHING_IN_DEVICE)
            elif not is_dir and root.is_symlink():
                yield root
            elif info.st_dev in _kernel_devices():
                yield FileVerdict(str(root), skipped=_SKIP_KERNEL, error=_NOTHING_IN_KERNEL)
            elif not is_dir:
                yield root
            elif self.config.is_internal(root):
                yield FileVerdict(str(root), skipped=_SKIP_INTERNAL)
            elif self.config.is_excluded(root, below=str(root)):
                yield FileVerdict(str(root), skipped=_SKIP_EXCLUDED)
            else:
                yield from self._walk_dir(root, recursive, token)

    def _walk_dir(
        self, root: Path, recursive: bool, token: CancellationToken | None
    ) -> Iterator[Path | FileVerdict]:
        stack: list[Path] = [root]
        visited: set[tuple[int, int]] = set()
        while stack:
            if token is not None and token.cancelled:
                return
            current = stack.pop()
            entries: list[os.DirEntry[str]] = []
            try:
                info = os.stat(current)
                if info.st_dev in _kernel_devices():
                    continue
                if self.config.follow_symlinks:
                    # A link back to a parent directory would otherwise be walked
                    # again and again until the path gets too long.
                    if (info.st_dev, info.st_ino) in visited:
                        continue
                    visited.add((info.st_dev, info.st_ino))
                with os.scandir(current) as scan:
                    entries.extend(scan)
            except OSError as exc:
                if current is root or not isinstance(exc, FileNotFoundError):    # not just gone
                    yield self._unopened(current, exc)
            for entry in entries:
                if token is not None and token.cancelled:
                    return
                child = Path(entry.path)
                try:
                    entry_is_dir = entry.is_dir(follow_symlinks=self.config.follow_symlinks)
                except OSError:
                    entry_is_dir = False         # what is wrong with it will show
                if not entry_is_dir:
                    yield child
                elif not recursive:
                    continue
                elif self.config.is_excluded(child, below=str(current)):
                    stack.extend(map(Path, self.config.mount_points(child)))
                    if not self.config.is_system_place(child):
                        yield FileVerdict(str(child), skipped=_SKIP_FOLDER)
                elif not self.config.is_internal(child):
                    stack.append(child)

    def _unopened(self, folder: Path, exc: OSError) -> FileVerdict:
        """Nobody knows what is in there, which is not the same as nothing."""
        error = f"Nie można otworzyć katalogu: {reason_pl(exc)}"
        self._publish(
            EventType.LOG, f"Pomijam {folder}: {error}", level="warning", path=str(folder)
        )
        return FileVerdict(str(folder), skipped=_SKIP_ERROR, error=error)

    # ------------------------------------------------------------------
    # jobs
    # ------------------------------------------------------------------
    def iter_scan(
        self,
        paths: Sequence[str | os.PathLike[str]] | str | os.PathLike[str],
        *,
        token: CancellationToken | None = None,
        recursive: bool = True,
    ) -> Iterator[FileVerdict]:
        """Stream verdicts as they are produced (completion order)."""
        stats = ScanStats()
        yield from self._run(paths, token=token, recursive=recursive, stats=stats, sink=None)

    def scan_paths(
        self,
        paths: Sequence[str | os.PathLike[str]] | str | os.PathLike[str],
        *,
        token: CancellationToken | None = None,
        recursive: bool = True,
        keep_clean: bool = True,
    ) -> ScanResult:
        """Scan everything under *paths* and collect the result.

        With ``keep_clean=False`` files with nothing to report are only counted.  A
        whole system has a million of them, and all their verdicts would otherwise
        be held in memory.
        """
        stats = ScanStats()
        sink: dict[str, Any] = {"cancelled": False}
        verdicts: list[FileVerdict] = []
        for verdict in self._run(paths, token=token, recursive=recursive, stats=stats, sink=sink):
            if (
                keep_clean or verdict.is_threat or verdict.incomplete or verdict.error
                or verdict.trusted or verdict.skipped in (_SKIP_TOO_BIG, _SKIP_FOLDER)
                # Links, sockets and exclusions: worth a mention, not a million.
                or (verdict.skipped and len(verdicts) < _KEEP_SKIPPED)
            ):
                verdicts.append(verdict)
        return ScanResult(verdicts=verdicts, stats=stats, cancelled=bool(sink["cancelled"]))

    def _run(
        self,
        paths: Sequence[str | os.PathLike[str]] | str | os.PathLike[str],
        *,
        token: CancellationToken | None,
        recursive: bool,
        stats: ScanStats,
        sink: dict[str, Any] | None,
    ) -> Iterator[FileVerdict]:
        if isinstance(paths, (str, os.PathLike)):
            targets: list[str | os.PathLike[str]] = [paths]
        else:
            targets = list(paths)
        token = token if token is not None else CancellationToken()
        _kernel_devices.cache_clear()            # something may have been mounted since

        self._publish(
            EventType.SCAN_STARTED,
            "Rozpoczęto skanowanie: " + ", ".join(str(p) for p in targets[:4]),
            paths=[str(p) for p in targets],
            recursive=recursive,
            db_version=self.db.version(),
        )
        cancelled = False
        try:
            walker = self._walk(targets, recursive, token)
            threads = max(1, int(self.config.scan_threads or 1))
            if threads == 1:
                for found in walker:
                    if token is not None and token.cancelled:
                        cancelled = True
                        break
                    verdict = (
                        found if isinstance(found, FileVerdict)
                        else self._safe_scan_file(found, token)
                    )
                    self._account(stats, verdict)
                    self._maybe_progress(stats, verdict.path)
                    yield verdict
            else:
                yield from self._run_pool(walker, token, stats, threads)
                cancelled = token is not None and token.cancelled
        finally:
            if token is not None and token.cancelled:
                cancelled = True
            stats.finished_at = time.time()
            if sink is not None:
                sink["cancelled"] = cancelled
            self._cache_save()
            if cancelled:
                self._publish(
                    EventType.SCAN_CANCELLED,
                    "Skanowanie przerwane po "
                    f"{count_pl(stats.files_scanned, 'pliku', 'plikach', 'plikach')}.",
                    level="warning",
                    **stats.to_dict(),
                )
            else:
                self._publish(
                    EventType.SCAN_FINISHED,
                    "Skanowanie zakończone: "
                    f"{count_pl(stats.files_scanned, 'plik', 'pliki', 'plików')}, "
                    f"znalezisk: {stats.threats_found}, czas: {stats.duration:.1f} s",
                    level="warning" if stats.threats_found else "success",
                    **stats.to_dict(),
                )

    def _run_pool(
        self,
        walker: Iterator[Path | FileVerdict],
        token: CancellationToken | None,
        stats: ScanStats,
        threads: int,
    ) -> Iterator[FileVerdict]:
        window = max(threads * 4, threads + 2)
        pending: set[Future[FileVerdict]] = set()
        exhausted = False
        with ThreadPoolExecutor(max_workers=threads, thread_name_prefix="aegis-scan") as pool:
            try:
                while True:
                    while not exhausted and len(pending) < window:
                        if token is not None and token.cancelled:
                            exhausted = True
                            break
                        try:
                            found = next(walker)
                        except StopIteration:
                            exhausted = True
                            break
                        if isinstance(found, FileVerdict):
                            self._account(stats, found)
                            yield found
                        else:
                            pending.add(pool.submit(self._safe_scan_file, found, token))
                    if not pending:
                        break
                    done, pending = futures.wait(
                        pending, return_when=futures.FIRST_COMPLETED
                    )
                    for future in done:
                        verdict = future.result()
                        self._account(stats, verdict)
                        self._maybe_progress(stats, verdict.path)
                        yield verdict
                    if token is not None and token.cancelled:
                        break
            finally:
                for future in pending:
                    future.cancel()

    @staticmethod
    def _account(stats: ScanStats, verdict: FileVerdict) -> None:
        if verdict.skipped:
            stats.files_skipped += 1
            if verdict.error:
                stats.errors += 1
        elif verdict.error:
            stats.errors += 1
        else:
            stats.files_scanned += 1
            stats.bytes_scanned += verdict.size
            if verdict.incomplete:
                stats.files_incomplete += 1
        if verdict.is_threat:
            stats.threats_found += 1

    # ------------------------------------------------------------------
    # result cache
    # ------------------------------------------------------------------
    def _cache_enabled(self) -> bool:
        return bool(self.config.use_scan_cache)

    def _current_stamp(self) -> str:
        """Everything a verdict depends on besides the file itself.

        Stored verdicts are only valid while this stays the same: a new
        signature, an archive limit raised in the settings or an engine upgrade
        can each turn yesterday's "clean" into a detection.
        """
        if not self._cache_enabled():
            return ""
        cfg = self.config
        settings = (
            cfg.scan_archives, cfg.archive_max_depth, cfg.archive_max_members,
            cfg.archive_max_uncompressed, cfg.max_file_size,
        )
        return f"{CACHE_REVISION}|{self.db.version()}|{settings}"

    def _cache_entries(self) -> dict[str, dict[str, Any]]:
        """Verdicts made under the current stamp, loading them on first use."""
        stamp = self._current_stamp()
        if self._cache is not None and self._cache_stamp == stamp:
            return self._cache
        entries: dict[str, dict[str, Any]] = {}
        if self._cache is None:
            try:
                raw = json.loads(self.config.cache_path.read_text(encoding="utf-8"))
                stored = raw.get("entries") if isinstance(raw, dict) else None
                if isinstance(stored, dict) and raw.get("stamp") == stamp:
                    entries = stored
            except (OSError, ValueError, TypeError, RecursionError):
                pass
        self._cache = entries
        self._cache_stamp = stamp
        self._cache_dirty = False
        return entries

    def _cache_get(self, path: str, stat_result: os.stat_result | None) -> FileVerdict | None:
        if not self._cache_enabled() or stat_result is None or not _would_show(stat_result):
            return None
        with self._cache_lock:
            record = self._cache_entries().get(path)
            try:
                if not record or record["file"] != _fingerprint(stat_result):
                    return None
                return _verdict_from_cache(path, record)
            except (KeyError, TypeError, ValueError, AttributeError):
                return None               # not something we have written

    def _cache_put(
        self, path: str, stat_result: os.stat_result, verdict: FileVerdict, stamp: str
    ) -> None:
        if not self._cache_enabled() or not verdict.was_checked or not _would_show(stat_result):
            return
        with self._cache_lock:
            entries = self._cache_entries()
            if self._cache_stamp != stamp:
                return
            entries.pop(path, None)       # re-insert at the end: newest last
            entries[path] = {
                "file": _fingerprint(stat_result),
                "verdict": verdict.to_dict(),
            }
            # Realtime protection adds entries for as long as it runs.
            while len(entries) > CACHE_MAX_ENTRIES:
                del entries[next(iter(entries))]
            self._cache_dirty = True

    def _cache_save(self) -> None:
        """Spare the next scan some work, if possible.

        Called when a scan is over and has its results, which must not be lost over
        a full disk, a read-only data directory or anything else that happens here.
        """
        if not self._cache_enabled():
            return
        with self._cache_lock:
            if not self._cache_dirty or self._cache is None:
                return
            self._cache_dirty = False
            try:
                # With escapes, because a file name need not be valid UTF-8.
                payload = json.dumps(
                    {
                        "stamp": self._cache_stamp,
                        "saved_at": time.time(),
                        "entries": self._cache,
                    }
                )
                target = self.config.cache_path
                target.parent.mkdir(parents=True, exist_ok=True)
                fd, tmp = tempfile.mkstemp(dir=str(target.parent), prefix=".cache-", suffix=".tmp")
                try:
                    with os.fdopen(fd, "w", encoding="utf-8") as fh:
                        fh.write(payload)
                    os.replace(tmp, target)
                finally:
                    if os.path.exists(tmp):
                        os.unlink(tmp)
            except Exception:  # noqa: BLE001
                pass

    def clear_cache(self) -> None:
        """Forget cached verdicts (used after a database update)."""
        with self._cache_lock:
            self._cache = {}
            self._cache_dirty = True
            try:
                self.config.cache_path.unlink()
            except OSError:
                pass
            self._cache_dirty = False


#: First bytes of programs for Windows, Linux and macOS, and of scripts.
_PROGRAM_BEGINS = (
    b"MZ", b"#!", b"<?php", b"\x7fELF", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe"
)

#: Names under which a file is run although its first bytes do not say so: by a double click,
#: by its interpreter, while a package is being installed, or by every terminal that opens.
_SCRIPT_NAMES = (
    ".bat", ".cmd", ".hta", ".lnk", ".msi", ".ps1", ".psm1", ".vbe", ".vbs", ".wsf", ".wsh",
    ".js", ".jse", ".cjs", ".mjs", ".php", ".phtml", ".pl", ".pm", ".rb", "rakefile",
    ".py", ".pyc", ".pyw", ".pth", ".sh", ".bash", ".zsh", ".command", ".desktop", ".service",
    ".mk", "makefile", "pkgbuild",
    ".bashrc", ".bash_profile", ".profile", ".xprofile", ".zshenv", ".zprofile", ".zshrc",
)


def _may_fetch(name: str, data: bytes) -> bool:
    """Is this a program or a script - and not merely something that might be one?

    :func:`heuristics.looks_runnable` gives a file without an extension the benefit of
    the doubt, and one called ``jan@example.com``, too.  Here that would send mailboxes,
    the history of a browser and lists of addresses to quarantine, for what they mention.
    """
    return data.startswith(_PROGRAM_BEGINS) or name.lower().endswith(_SCRIPT_NAMES)


def _blocks(data: bytes, source: Path | None) -> Iterator[bytes]:
    """The whole of a file, of which *data* is only the beginning if there is a *source*."""
    yield data
    if source is None:
        return
    try:
        with open(source, "rb") as fh:
            fh.seek(len(data))
            while block := fh.read(ANALYSIS_LIMIT):
                yield block
    except OSError:
        return                                    # gone meanwhile: use what was read


#: Less than this cannot be told from what is there by chance.
_LEAST_VOUCHED = 16


def _without(
    vouched: Iterable[bytes], data: bytes, source: Path | None = None
) -> tuple[bytes, Path | None]:
    """An archive, *data* and *source* as above, with zeros where a trusted file is stored.

    What does not get any smaller is not compressed, and in a tar nothing is.  So the bytes
    of such a file would be found in the archive after all.
    """
    if source is not None:
        try:
            data, source = source.read_bytes(), None
        except (OSError, MemoryError):
            return data, source
    for content in set(vouched):
        if len(content) >= _LEAST_VOUCHED:
            data = data.replace(content, bytes(len(content)))
    return data, source


#: How a finding begins that is about something in an archive.
_IN_ARCHIVE = "[w archiwum: "

#: Most signature hits kept for one archive.  They saturate the score long
#: before this; the rest would only bloat the report.
_MAX_MEMBER_HITS = 25


def _summarise_members(groups: Iterable[list[Detection]]) -> list[Detection]:
    """Merge the findings of many archive members into evidence for one file.

    Signature hits count wherever they are.  Heuristic hints only add up when
    they concern the *same* member: one odd string in each of forty source files
    says nothing about any of them, yet summed they would push an ordinary code
    archive over the threshold.  So only the most suspicious member is kept.
    """
    certain: list[Detection] = []
    worst: list[Detection] = []
    worst_score = 0.0
    for found in groups:
        hints = [d for d in found if d.layer is DetectionLayer.HEURISTIC]
        for detection in found:
            if detection.layer is not DetectionLayer.HEURISTIC and len(certain) < _MAX_MEMBER_HITS:
                certain.append(detection)
        score, _severity = fuse(hints)
        if score > worst_score:
            worst, worst_score = hints, score
    return certain + worst


# --------------------------------------------------------------------------
# cache (de)serialisation
# --------------------------------------------------------------------------
def _fingerprint(stat_result: os.stat_result) -> list[int]:
    """Identity of a file's content, as far as ``stat`` can tell.

    ``mtime`` alone is not enough: resetting it after changing a file is routine
    for malware.  ``ctime`` moves with every write and cannot be set back from
    user space (on Windows it is the creation time, which does no harm here).
    """
    return [
        stat_result.st_size, stat_result.st_mtime_ns, stat_result.st_ctime_ns, stat_result.st_ino
    ]


def _would_show(stat_result: os.stat_result) -> bool:
    """Would ``stat`` tell if somebody had changed the file and put its date back?

    FAT, and with it most USB sticks, has no room for ``ctime``.  What is given out as that is
    the date of the file, which any program can set.  Such dates are round, and those on other
    drives hardly ever are.  To look at a file once more than necessary does no harm.
    """
    changed = stat_result.st_ctime_ns
    return changed != stat_result.st_mtime_ns or changed % 1_000_000 != 0


def _verdict_from_cache(path: str, record: dict[str, Any]) -> FileVerdict:
    """Rebuild a verdict stored by :meth:`Scanner._cache_put`.

    Deserialisation lives in the model (``FileVerdict.from_dict``), not here -
    and the score is recomputed from the detections rather than trusted, so a
    cache written before a fusion change cannot resurrect a stale severity.
    """
    verdict = FileVerdict.from_dict(record["verdict"])
    verdict.path = path
    verdict.duration_ms = 0.0
    return apply_to_file_verdict(verdict)
