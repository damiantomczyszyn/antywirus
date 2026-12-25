"""The virus database: an SQLite-backed store of indicators of compromise.

Design constraints that shaped this module
------------------------------------------
* **Threat feeds are big.**  A single MalwareBazaar pull is 100k+ rows, so
  :meth:`SignatureDB.add_many` is one transaction with ``executemany`` and an
  ``ON CONFLICT`` upsert.  Row-at-a-time inserts turned a 3 second update into
  minutes.
* **The realtime monitor queries from worker threads.**  The connection is
  opened with ``check_same_thread=False`` and every statement runs under a
  :class:`threading.RLock`, which is what SQLite needs to stay consistent.
* **Byte patterns must be fast.**  ``PATTERN`` indicators are compiled once into
  a handful of big alternation regexes and cached; the cache is invalidated by
  any mutation.
* **Several processes share one file.**  The window, ``aegis realtime`` and a
  scheduled ``aegis update`` can all be open at once, so cached state is checked
  against ``PRAGMA data_version`` before use.  Without that a running window
  would go on matching yesterday's patterns until it was restarted.
* **Lists overlap.**  What an indicator is called, how bad it is and whether it is
  still listed is for each source to say, so there is one row per indicator *and
  source*.  When one of them withdraws it, it stays for as long as another lists it.
  Whoever asks gets a single answer (:func:`_best`), and in the numbers shown to the
  user it is one indicator, however many sources know it.
* **Files get damaged.**  Everything in this one can be had again, from the program
  itself and from the next update, whereas an antivirus without its database is of no
  use to anybody.  So a damaged file is put aside and a new one begun, whether that is
  noticed on opening it or months later (:meth:`SignatureDB._start_over`).

A ``PATTERN`` may carry modifiers in its tags.  ``nocase`` ignores ASCII case
(Windows commands are case-insensitive, so any capitalisation has to match) and
``wide`` also matches the UTF-16LE spelling, which is how PowerShell saves
scripts by default.  ``runnable`` is honoured by the scanner: such a pattern
only counts in a file that can be executed.

``path=None`` opens an in-memory database - used by the test suite and by
anything that just needs a scratch store.
"""

from __future__ import annotations

import functools
import ipaddress
import json
import os
import re
import sqlite3
import threading
import time
import uuid
from collections.abc import Callable, Iterable, Iterator, Sequence
from contextlib import contextmanager, suppress
from dataclasses import replace
from itertools import groupby
from operator import itemgetter
from pathlib import Path
from typing import Any, BinaryIO, TextIO

from ..events import EventBus, EventType
from ..locking import SharedLock
from ..models import (
    HASH_KINDS,
    NETWORK_KINDS,
    SEVERITY_ORDER,
    Indicator,
    IndicatorKind,
    Severity,
)
from .addresses import (
    MAX_PLACES,
    addresses_in,
    is_named_everywhere,
    is_number,
    is_shared_host,
    is_somebodys_host,
    normalise_host,
    normalise_url,
)
from .hashing import hash_bytes

__all__ = [
    "SignatureDB",
    "acceptable",
    "compile_pattern",
    "respelled",
    "pattern_literal",
    "PatternError",
    "PATTERN_CHUNK",
    "MIN_PATTERN_SPECIFICITY",
]

#: Patterns per compiled regex.  Big alternations are fast to run but slow to
#: compile, so they are chunked.
PATTERN_CHUNK = 200

#: Safety valve: at most this many regex hits are inspected per chunk, so a
#: pathological one-byte pattern over a 64 MiB file cannot stall a scan.
_MAX_MATCH_ITERATIONS = 4096

#: How many prefilter hits per chunk get fully identified (every remaining
#: pattern probed at that offset).  Real samples trip a handful of patterns, so
#: this is generous; it only exists so a pattern that matches everywhere cannot
#: turn into quadratic work.
_MAX_SHADOW_PROBES = 64

#: Minimum "specificity" of a byte pattern - see :func:`compile_pattern`.
MIN_PATTERN_SPECIFICITY = 2

#: Window used by :meth:`SignatureDB.match_stream`.
_STREAM_WINDOW = 8 << 20

#: Rows fetched at a time when going through all of them.
_BATCH = 1000

#: Seconds to wait for another process to finish writing.  A 100k-row feed
#: import holds the write lock for about a second.
_BUSY_TIMEOUT = 15.0

#: Rows shipped with the product.  A feed may not rename or downgrade one of these,
#: nor take off the tags that keep a pattern away from documents, so where there is
#: such a row it answers, whatever anybody else says.
_BUILTIN = "builtin"

#: Source of imported rows that name none.
_BY_HAND = "import"

_INDICATORS = """
CREATE TABLE indicators (
    kind        TEXT NOT NULL,
    value       TEXT NOT NULL,
    name        TEXT NOT NULL DEFAULT 'Unnamed.Threat',
    severity    TEXT NOT NULL DEFAULT 'high',
    source      TEXT NOT NULL DEFAULT 'builtin',
    tags        TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    added_at    REAL NOT NULL DEFAULT 0,
    PRIMARY KEY (kind, value, source)
)
"""
_META = "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)"

_COLUMNS = "kind, value, name, severity, source, tags, description, added_at"

_LOOKUP = f"SELECT {_COLUMNS} FROM indicators WHERE kind=? AND value=? ORDER BY source"

#: The tables, and the least each of them must have to be ours.
_TABLES = {"indicators": set(_COLUMNS.split(", ")), "meta": {"key", "value"}}

#: What a source may change its mind about.
_CONTENT = ("name", "severity", "tags", "description")

_ON_CONFLICT = "ON CONFLICT(kind, value, source) DO UPDATE SET " + ", ".join(
    f"{column}=excluded.{column}" for column in (*_CONTENT, "added_at")
)

#: What sources write when all they know about a threat is that it is one.
_NO_FAMILY = frozenset(
    {"c2", "download", "ioc", "malware", "malwareurl", "sample", "threat", "unknown"}
)


def _differs(old: str, new: str) -> str:
    """SQL: do these two rows about the same thing say something different?"""
    return " OR ".join(f"{old}.{column} IS NOT {new}.{column}" for column in _CONTENT)


def _not_shipped(row: str) -> str:
    """SQL: *row* counts, because the product has no row of its own that outranks it."""
    return (
        f"({row}.source = '{_BUILTIN}' OR ({row}.kind, {row}.value) NOT IN "
        f"(SELECT kind, value FROM indicators WHERE source = '{_BUILTIN}'))"
    )


#: The digests of no bytes at all, and no digest.
_NOTHING = frozenset(("", hash_bytes(b"").sha256, hash_bytes(b"").sha1, hash_bytes(b"").md5))

_DIGEST_LENGTH = {IndicatorKind.SHA256: 64, IndicatorKind.SHA1: 40, IndicatorKind.MD5: 32}

#: Tag of a digest that is not one of a file, but of a server's certificate, say.
_NO_FILE = "not-a-file-hash"


def respelled(indicator: Indicator) -> Indicator:
    """An address the way it will be looked up, however somebody has written it down."""
    if indicator.kind not in NETWORK_KINDS:
        return indicator
    if indicator.kind is IndicatorKind.IPV4:
        # A port may go, but "93.184.215.0/24" must not become its first address.
        value = normalise_host(indicator.value)
    else:
        url, host = normalise_url(indicator.value)
        value = url if indicator.kind is IndicatorKind.URL else host
    return indicator if value == indicator.value else replace(indicator, value=value)


def acceptable(indicator: Indicator) -> bool:
    """Leave out what would do more harm than good, whoever publishes it.

    Everything from outside has to pass here, downloaded or imported by hand.
    """
    if indicator.is_too_generic or not indicator.value:
        return False
    if indicator.kind in HASH_KINDS:
        # Listed by mistake now and then, and half of all source trees would be
        # infected: __init__.py, .gitkeep and every other empty file.
        if indicator.value in _NOTHING:
            return False
        return bool(
            re.fullmatch(rf"[0-9a-f]{{{_DIGEST_LENGTH[indicator.kind]}}}", indicator.value)
        )
    if indicator.kind is IndicatorKind.IPV4:
        try:
            address = ipaddress.ip_address(indicator.value)
        except ValueError:
            return False
        # A router at 192.168.1.1 or this very computer is nobody's C2 server.
        return address.is_global and not address.is_multicast
    if indicator.kind is IndicatorKind.DOMAIN:
        host = indicator.value
        return is_somebodys_host(host) and not (is_shared_host(host) or is_named_everywhere(host))
    if indicator.kind is IndicatorKind.URL:
        # Without a path it names a site, not something to fetch.  Most sites on these
        # lists have been broken into, and the programs of their owners name them, too.
        netloc, _, path = indicator.value.partition("://")[2].partition("/")
        host = normalise_host(netloc)
        return (
            is_somebodys_host(host) and not is_named_everywhere(host)
            and (bool(path) or is_number(host))
        )
    return True


class PatternError(ValueError):
    """Raised for a ``PATTERN`` value that cannot be compiled."""


class _PatternChunk:
    """A prefilter regex for a group of patterns, plus how to identify its hits.

    The prefilter contains **no capture groups on purpose**.  A group (or a
    lookahead) inside a branch makes CPython give up on its first-byte
    prefilter and fall back to trying every alternative at every offset: with
    200 patterns that is a 20 *second* scan of one megabyte instead of half a
    millisecond.  Measured, not guessed - see
    ``test_match_bytes_stays_fast_with_many_patterns``.

    Which pattern matched is therefore worked out after the fact: from the
    matched bytes for wildcard-free patterns (a dict lookup), or by probing the
    few remaining patterns at that offset.
    """

    __slots__ = (
        "regex", "indicators", "sources", "literals", "literal_map", "folded", "_singles"
    )

    def __init__(
        self,
        regex: "re.Pattern[bytes]",
        indicators: list[Indicator],
        sources: list[bytes],
        literals: list[bytes | None],
        folded: bool = False,
    ) -> None:
        self.regex = regex
        self.indicators = indicators
        self.sources = sources
        self.literals = literals
        self.folded = folded          # match against ASCII-lowercased data
        self.literal_map: dict[bytes, int] = {
            literal: index for index, literal in enumerate(literals) if literal
        }
        self._singles: dict[int, "re.Pattern[bytes] | None"] = {}

    def single(self, index: int) -> "re.Pattern[bytes] | None":
        """Regex for one member pattern, compiled on first use.

        Only needed once something already matched, which is rare, so clean
        files never pay for it.
        """
        if index not in self._singles:
            try:
                self._singles[index] = re.compile(self.sources[index], re.DOTALL)
            except re.error:  # pragma: no cover
                self._singles[index] = None
        return self._singles[index]

    def probe(
        self, data: bytes, offset: int, candidates: Iterable[int], skip: int | None
    ) -> list[int]:
        """Which of *candidates* also match at *offset*.

        The prefilter reports one alternative per offset, so without this a
        pattern sharing a prefix with a longer one would stay invisible.
        """
        found: list[int] = []
        for index in sorted(candidates):
            if index == skip:
                continue
            literal = self.literals[index]
            if literal is not None:
                if data.startswith(literal, offset):
                    found.append(index)
                continue
            single = self.single(index)
            if single is not None and single.match(data, offset):
                found.append(index)
        return found


def _escape_byte(value: int) -> bytes:
    return b"\\x%02x" % value


def compile_pattern(value: str) -> bytes:
    """Translate a hex indicator value into a byte-regex source.

    ``??`` matches any byte and a single ``?`` matches any nibble, so
    ``"4d5a????0003"`` is "MZ, two arbitrary bytes, 0x00 0x03" and ``"4?5a"``
    is "any byte 0x40..0x4f followed by 0x5a".

    Patterns that are too generic to be useful are rejected rather than
    silently turned into a disaster: every literal byte is worth 2 points, every
    nibble-wildcard byte 1 point, ``??`` nothing, and at least
    :data:`MIN_PATTERN_SPECIFICITY` points are required.  ``"????"`` (matches
    every file) and ``"?f"`` (matches one byte in sixteen) therefore raise.
    """
    text = re.sub(r"[\s:_-]", "", value).lower()
    if not text:
        raise PatternError("pusty wzorzec")
    if len(text) % 2:
        raise PatternError(f"nieparzysta liczba znaków hex: {value!r}")
    if not re.fullmatch(r"[0-9a-f?]+", text):
        raise PatternError(f"niedozwolone znaki we wzorcu: {value!r}")

    out: list[bytes] = []
    specificity = 0
    for i in range(0, len(text), 2):
        hi, lo = text[i], text[i + 1]
        if hi == "?" and lo == "?":
            out.append(b".")
        elif hi == "?":
            low = int(lo, 16)
            specificity += 1
            out.append(b"[" + b"".join(_escape_byte((h << 4) | low) for h in range(16)) + b"]")
        elif lo == "?":
            high = int(hi, 16) << 4
            specificity += 1
            out.append(b"[" + _escape_byte(high) + b"-" + _escape_byte(high | 0x0F) + b"]")
        else:
            specificity += 2
            out.append(_escape_byte(int(text[i : i + 2], 16)))
    if specificity < MIN_PATTERN_SPECIFICITY:
        raise PatternError(f"wzorzec zbyt ogólny: {value!r}")
    return b"".join(out)


def pattern_literal(value: str) -> bytes | None:
    """Raw bytes of a wildcard-free pattern, else ``None``.

    Used to identify which alternative of a prefilter regex matched without
    paying for capture groups.
    """
    text = re.sub(r"[\s:_-]", "", value).lower()
    if not text or "?" in text or len(text) % 2:
        return None
    try:
        return bytes.fromhex(text)
    except ValueError:
        return None


def _spellings(ind: Indicator) -> list[tuple[bytes, bytes | None, bool]]:
    """``(regex source, literal, folded)`` for every spelling of one pattern.

    Modifiers only make sense for plain text, so a pattern with wildcards is
    always matched exactly as written.
    """
    exact = (compile_pattern(ind.value), pattern_literal(ind.value), False)
    literal = exact[1]
    if literal is None:
        return [exact]
    folded = "nocase" in ind.tags
    texts = [literal.lower() if folded else literal]
    if "wide" in ind.tags:
        texts.append(b"".join(bytes((byte, 0)) for byte in texts[0]))
    return [(b"".join(_escape_byte(b) for b in text), text, folded) for text in texts]


def _names_a_family(name: str) -> bool:
    """``Feodo.QakBot`` says what it is, ``Feodo.C2`` only who says so."""
    words = name.lower().split(".")
    return not _NO_FAMILY.issuperset(words[1:] or words)


def _severity(text: str) -> Severity:
    try:
        return Severity(text)
    except ValueError:                    # nobody can tell any more, but it had a reason
        return Severity.HIGH


def _best(rows: Sequence[Sequence[Any]]) -> Sequence[Any]:
    """Of what several sources say about one indicator, the row to go by.

    The product's own if there is one, else the gravest, and of those one that names a
    family.  *rows* are sorted by source, so the answer is always the same.
    """
    return max(
        rows,
        key=lambda row: (
            row[4] == _BUILTIN, SEVERITY_ORDER[_severity(row[3])], _names_a_family(row[2])
        ),
    )


def _row_to_indicator(row: Sequence[Any]) -> Indicator:
    tags = tuple(t for t in str(row[5] or "").split(",") if t)
    return Indicator(
        kind=IndicatorKind(row[0]),
        value=row[1],
        name=row[2],
        severity=_severity(row[3]),
        source=row[4],
        tags=tags,
        description=row[6] or "",
        added_at=float(row[7] or 0.0),
    )


def _indicator_to_row(ind: Indicator, source: str | None = None) -> tuple[Any, ...]:
    return (
        ind.kind.value,
        ind.value,
        ind.name,
        ind.severity.value,
        ind.source if source is None else source,
        ",".join(ind.tags),
        ind.description,
        ind.added_at or time.time(),
    )


def _is_damaged(trouble: Exception) -> bool:
    """Is it the file as such that is wrong?

    A database that is locked, out of reach or on a full disk is an
    ``OperationalError``.  Whoever waits, or makes room, has it back as it was.
    """
    if isinstance(trouble, UnicodeDecodeError):   # in a message of SQLite's, quoting the file
        return True
    code = getattr(trouble, "sqlite_errorcode", None)          # since Python 3.11
    if code is not None:
        return code & 0xFF in (11, 26)                         # SQLITE_CORRUPT, SQLITE_NOTADB
    return type(trouble) is sqlite3.DatabaseError


def _decode_anything(raw: bytes) -> str:
    return raw.decode("utf-8", "replace")


def _file_id(path: Path) -> tuple[int, int] | None:
    """Which file stands under that name right now."""
    try:
        info = os.stat(path)
    except OSError:
        return None
    return info.st_dev, info.st_ino


def _on_sound_data(method: Callable[..., Any]) -> Callable[..., Any]:
    """Should the database turn out to be damaged, do it again with a new one."""

    @functools.wraps(method)
    def careful(self: "SignatureDB", *args: Any, **kwargs: Any) -> Any:
        conn = self._conn
        try:
            return method(self, *args, **kwargs)
        except sqlite3.DatabaseError as trouble:
            self._remedy(conn, trouble)
        return method(self, *args, **kwargs)

    return careful


class SignatureDB:
    """Thread-safe indicator store.

    Lifetime: construct, use, :meth:`close`.  All methods are safe to call from
    several threads at once.
    """

    def __init__(self, path: Path | str | None = None, bus: EventBus | None = None) -> None:
        self._bus = bus
        self._lock = threading.RLock()
        self._closed = False
        self._pattern_span = 0        # bytes covered by the longest pattern
        self._shipped: list[tuple[Any, ...]] = []     # what the product brings along
        #: What the user has to know about the file itself, if anything.
        self.notice = ""
        #: Where a damaged database has gone, if there was one.
        self.set_aside: Path | None = None
        self._conn: sqlite3.Connection = None  # type: ignore[assignment]

        self.path: Path | None = None if path is None else Path(path)
        if self.path is not None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            self._open()
        except (sqlite3.DatabaseError, UnicodeDecodeError) as trouble:
            self._start_over(trouble)
        count = len(self)
        self._publish(
            EventType.DB_LOADED,
            f"Baza sygnatur gotowa: {count} wskaźników (wersja {self.version()})",
            count=count,
            version=self.version(),
            path=str(self.path) if self.path else ":memory:",
        )

    # ------------------------------------------------------------------
    # internals
    # ------------------------------------------------------------------
    def _open(self) -> None:
        self._file = _file_id(self.path) if self.path is not None else None
        self._pattern_cache: list[_PatternChunk] | None = None
        self._conn = sqlite3.connect(
            str(self.path) if self.path is not None else ":memory:",
            check_same_thread=False, isolation_level=None, timeout=_BUSY_TIMEOUT,
        )
        self._conn.text_factory = _decode_anything
        self._conn.execute("PRAGMA foreign_keys=ON")
        for pragma in ("PRAGMA journal_mode=WAL", "PRAGMA synchronous=NORMAL"):
            try:
                self._conn.execute(pragma)
            except sqlite3.DatabaseError:  # pragma: no cover - exotic filesystems
                pass
        self._up_to_date = False      # have the tables their present form?
        try:
            self._prepare()
        except sqlite3.OperationalError as exc:
            if not self._key():
                raise
            # No room to rebuild it, no right to, or somebody else is writing.  For
            # looking things up the former tables do as well; the next change tries again.
            self._tell(
                f"Nie udało się przebudować bazy sygnatur do nowej postaci ({exc}). "
                "Wykrywanie działa, ale dopóki się to nie uda, baza nie będzie aktualizowana."
            )
        self._data_version = self._read_data_version()
        self._revision = self._read_revision()
        #: Tells this database from any other that has stood, or will stand, in its
        #: place.  Empty for one begun by a version that did not make the difference.
        self.identity = self._read_meta("identity") or ""
        if self.path is not None:
            self._file = _file_id(self.path)
        self._conn.text_factory = str                 # much faster, but see _remedy()

    def _start_over(self, trouble: Exception) -> None:
        """Put a damaged database aside and begin a new one in its place.

        Raises *trouble*, along with the name of the file, if the content is not what
        is wrong with it, or if it cannot be replaced.
        """
        if self.path is None:
            raise trouble
        if self._conn is not None:
            self._conn.close()
        if not _is_damaged(trouble):
            raise type(trouble)(f"{self.path}: {trouble}") from trouble
        aside = self.path.with_name(f"{self.path.stem}.uszkodzona{self.path.suffix}")
        try:
            with SharedLock(f"{self.path}.lock"):
                # Another Aegis may have noticed as well.  Then what is there by now is
                # its new database, and moving that would leave it without one.
                if _file_id(self.path) == self._file:
                    # The journal first: SQLite would apply it to the new database.
                    for part in ("-wal", "-shm", ""):
                        Path(f"{aside}{part}").unlink(missing_ok=True)
                        if os.path.exists(f"{self.path}{part}"):
                            os.replace(f"{self.path}{part}", f"{aside}{part}")
                self._open()
        except (OSError, sqlite3.DatabaseError) as exc:
            # On Windows, for as long as another program has it open.  Until then the
            # part that can be read is better than nothing.
            with suppress(sqlite3.DatabaseError):
                self._open()
            raise sqlite3.DatabaseError(
                f"{self.path}: {trouble}; nie udało się zacząć nowej bazy: "
                f"{getattr(exc, 'strerror', None) or exc}"
            ) from exc
        self.set_aside = aside
        if self._shipped:
            # Not to be tried again: a disk that spoils everything would keep us at it.
            SignatureDB._store.__wrapped__(self, self._shipped, _BUILTIN)
        self._tell(
            f"Baza sygnatur była uszkodzona, więc odłożono ją do pliku {aside} i zaczęto nową, "
            "na razie tylko ze wskaźnikami wbudowanymi. Resztę przywróci aktualizacja, "
            "a własne listy trzeba zaimportować ponownie."
        )

    def _remedy(self, conn: sqlite3.Connection, trouble: sqlite3.DatabaseError) -> None:
        """Do something about *trouble* with *conn*, so that a second attempt makes sense.

        Raises *trouble* again if there is nothing to be done.
        """
        if "decode to UTF-8" in str(trouble):
            # A flipped bit in one text must not make every row around it unreadable.
            conn.text_factory = _decode_anything
        elif _is_damaged(trouble):
            with self._lock:
                if self._conn is conn:             # otherwise another thread was faster
                    self._start_over(trouble)
        else:
            raise trouble

    def _tell(self, notice: str) -> None:
        self.notice = notice
        self._publish(EventType.LOG, notice, level="warning")

    def _key(self) -> list[str]:
        """Columns of the primary key; none while there is no table."""
        table = self._conn.execute("PRAGMA table_info(indicators)").fetchall()
        return [column[1] for column in table if column[5]]

    def _prepare(self) -> None:
        """Create the tables, or rebuild those of the previous version.

        There an indicator belonged to the one source that had listed it last, and
        went when that source withdrew it.  The rebuilding is a single transaction: it
        either happens as a whole or, whatever interrupts it, not at all.
        """
        found = {row[0] for row in self._conn.execute("SELECT name FROM sqlite_master")}
        for table, columns in _TABLES.items():
            present = self._conn.execute(f"PRAGMA table_info({table})").fetchall()
            if found and not columns <= {column[1] for column in present}:
                raise sqlite3.DatabaseError(f"brakuje tabeli {table} albo jej kolumn")
        if "source" not in self._key():
            with self._transaction() as run:
                former = self._key()              # another Aegis may have been faster
                if "source" not in former:
                    if former:
                        run("ALTER TABLE indicators RENAME TO former_indicators")
                    run(_INDICATORS)
                    if former:
                        run(
                            f"INSERT INTO indicators ({_COLUMNS}) SELECT {_COLUMNS} "
                            "FROM former_indicators ORDER BY kind, value"
                        )
                        run("DROP TABLE former_indicators")
                    run("CREATE INDEX idx_indicators_source ON indicators(source)")
                    run(_META)
                    if not former:
                        run("INSERT INTO meta VALUES('identity', ?)", (uuid.uuid4().hex,))
        self._up_to_date = True
        self.notice = ""

    def _publish(self, kind: EventType, message: str, **payload: Any) -> None:
        if self._bus is not None:
            self._bus.publish(kind, message, **payload)

    def _read_meta(self, key: str) -> str | None:
        row = self._conn.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return str(row[0]) if row else None

    def _read_revision(self) -> int:
        try:
            return int(self._read_meta("revision") or 0)
        except ValueError:  # pragma: no cover - corrupted meta
            return 0

    def _read_data_version(self) -> int:
        """SQLite's marker for commits made by *other* connections."""
        return int(self._conn.execute("PRAGMA data_version").fetchone()[0])

    def _sync(self) -> None:
        """Drop cached state when another connection or process has written."""
        marker = self._read_data_version()
        if marker != self._data_version:
            self._data_version = marker
            self._revision = self._read_revision()
            self._pattern_cache = None

    def _bump(self) -> None:
        """Record a mutation: invalidate caches and move the version forward.

        Counts on from the stored value, not from memory: another process may
        have moved it, and two different states sharing one version string
        would defeat the scanner's result cache.
        """
        self._revision = self._read_revision() + 1
        self._conn.execute(
            "INSERT INTO meta(key, value) VALUES('revision', ?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (str(self._revision),),
        )
        self._conn.execute(
            "INSERT INTO meta(key, value) VALUES('changed_at', ?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (repr(time.time()),),
        )
        self._pattern_cache = None

    @contextmanager
    def _transaction(self) -> Iterator[Callable[..., sqlite3.Cursor]]:
        """All or nothing.  Hands out :meth:`sqlite3.Connection.execute`."""
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            yield self._conn.execute
            self._conn.execute("COMMIT")
        except BaseException:
            # After some errors, a full disk for one, SQLite has done it already.
            if self._conn.in_transaction:
                self._conn.execute("ROLLBACK")
            raise

    @contextmanager
    def _write(self) -> Iterator[Callable[..., sqlite3.Cursor]]:
        """One write transaction, rolled back as a whole on any error."""
        with self._lock:
            self._check_open()
            if not self._up_to_date:
                self._prepare()
            try:
                with self._transaction() as run:
                    yield run
            except BaseException:
                self._pattern_cache = None
                self._revision = self._read_revision()
                raise

    def _check_open(self) -> None:
        if self._closed:
            raise sqlite3.ProgrammingError("SignatureDB jest zamknięta")

    # ------------------------------------------------------------------
    # writing
    # ------------------------------------------------------------------
    @_on_sound_data
    def add(self, indicator: Indicator) -> bool:
        """Insert or update one row.  Returns ``True`` if nobody listed it before."""
        with self._write() as run:
            known = run(
                "SELECT 1 FROM indicators WHERE kind=? AND value=?",
                (indicator.kind.value, indicator.value),
            ).fetchone()
            run(
                f"INSERT INTO indicators ({_COLUMNS}) VALUES (?,?,?,?,?,?,?,?) {_ON_CONFLICT}",
                _indicator_to_row(indicator),
            )
            self._bump()
            return known is None

    def add_many(self, indicators: Iterable[Indicator]) -> tuple[int, int]:
        """Bulk upsert in a single transaction.  Returns ``(added, updated)``.

        ``added`` counts indicators nobody listed before, ``updated`` those that were
        known and about which something new is on record.  Re-importing an unchanged feed
        therefore reports ``(0, 0)`` instead of pretending to have done work.  What a
        feed says about something the product knows itself is recorded, but does not
        count: nothing changes for whoever asks.
        """
        return self._merge(indicators)[:2]

    def sync_source(self, source: str, indicators: Iterable[Indicator]) -> tuple[int, int, int]:
        """Make the rows of *source* exactly *indicators*: ``(added, updated, removed)``.

        For lists that describe the present.  An address dropped by its publisher
        has been cleaned up or given to somebody else, and must stop raising
        alarms here as well - unless another source still lists it.  Such an indicator
        counts as updated; ``removed`` are those that nobody lists any more.
        """
        return self._merge(indicators, replacing=source)

    def _merge(
        self, indicators: Iterable[Indicator], replacing: str | None = None
    ) -> tuple[int, int, int]:
        # Deduplicate inside the batch - feeds happily list the same hash twice
        # and SQLite would otherwise abort the whole executemany.
        deduped: dict[tuple[str, str, str], tuple[Any, ...]] = {}
        for ind in indicators:
            row = _indicator_to_row(ind, replacing)
            deduped[row[0], row[1], row[4]] = row
        if not deduped and replacing is None:
            return (0, 0, 0)
        rows = list(deduped.values())
        if replacing == _BUILTIN:
            self._shipped = rows
        return self._store(rows, replacing)

    @_on_sound_data
    def _store(
        self, rows: Sequence[tuple[Any, ...]], replacing: str | None
    ) -> tuple[int, int, int]:
        with self._write() as run:
            run("DROP TABLE IF EXISTS temp.incoming")
            run("DROP TABLE IF EXISTS temp.touched")
            run(
                "CREATE TEMP TABLE incoming ("
                "kind TEXT, value TEXT, name TEXT, severity TEXT, source TEXT, "
                "tags TEXT, description TEXT, added_at REAL, PRIMARY KEY(kind, value, source))"
            )
            self._conn.executemany(
                f"INSERT INTO temp.incoming ({_COLUMNS}) VALUES (?,?,?,?,?,?,?,?)", rows
            )
            # Every indicator something changes about, and whether it was known before.
            run(
                "CREATE TEMP TABLE touched "
                "(kind TEXT, value TEXT, known INTEGER, PRIMARY KEY(kind, value))"
            )
            run(
                "INSERT OR IGNORE INTO temp.touched SELECT i.kind, i.value, EXISTS ("
                "SELECT 1 FROM indicators a WHERE a.kind=i.kind AND a.value=i.value) "
                "FROM temp.incoming i LEFT JOIN indicators x "
                "ON x.kind=i.kind AND x.value=i.value AND x.source=i.source "
                f"WHERE (x.value IS NULL OR {_differs('x', 'i')}) AND {_not_shipped('i')}"
            )
            withdrawn = (
                "FROM indicators WHERE source=? AND NOT EXISTS ("
                "SELECT 1 FROM temp.incoming i "
                "WHERE i.kind=indicators.kind AND i.value=indicators.value)"
            )
            if replacing is not None:
                run(
                    f"INSERT OR IGNORE INTO temp.touched SELECT kind, value, 1 {withdrawn} "
                    f"AND {_not_shipped('indicators')}",
                    (replacing,),
                )
                run(f"DELETE {withdrawn}", (replacing,))
            run(
                f"INSERT INTO indicators ({_COLUMNS}) SELECT {_COLUMNS} FROM temp.incoming "
                f"WHERE true {_ON_CONFLICT} WHERE {_differs('indicators', 'excluded')}"
            )
            touched, known, left = run(
                "SELECT COUNT(*), TOTAL(known), TOTAL(EXISTS ("
                "SELECT 1 FROM indicators x WHERE x.kind=t.kind AND x.value=t.value)) "
                "FROM temp.touched t"
            ).fetchone()
            run("DROP TABLE temp.incoming")
            run("DROP TABLE temp.touched")
            if touched:
                self._bump()
        added, removed = int(touched - known), int(touched - left)
        return (added, touched - added - removed, removed)

    @_on_sound_data
    def remove(self, kind: IndicatorKind, value: str) -> bool:
        """Delete one indicator, whoever lists it.  ``True`` if there was one."""
        probe = Indicator(kind=kind, value=value)  # reuse value normalisation
        with self._write() as run:
            gone = run(
                "DELETE FROM indicators WHERE kind=? AND value=?",
                (probe.kind.value, probe.value),
            ).rowcount
            if gone:
                self._bump()
            return bool(gone)

    def clear_source(self, source: str) -> int:
        """Drop everything *source* has provided.

        Returns how many indicators are gone for good, because no other source lists them.
        """
        return self._merge((), replacing=source)[2]

    # ------------------------------------------------------------------
    # reading
    # ------------------------------------------------------------------
    def lookup_hash(
        self,
        *,
        sha256: str | None = None,
        sha1: str | None = None,
        md5: str | None = None,
    ) -> Indicator | None:
        """Find a known-bad hash.  Strongest digest wins when several match.

        An empty file is never one, even if a row that says so was stored long ago.
        """
        with self._lock:
            self._check_open()
            for kind, digest in (("sha256", sha256), ("sha1", sha1), ("md5", md5)):
                digest = digest.strip().lower() if digest else ""
                if digest in _NOTHING:
                    continue
                found = self._lookup_one(kind, digest)
                if found is not None:
                    return found
        return None

    def lookup_network(
        self,
        *,
        host: str | None = None,
        url: str | None = None,
        ip: str | None = None,
    ) -> Indicator | None:
        """Find a blocklisted URL, domain (or any parent domain) or IPv4."""
        with self._lock:
            self._check_open()
            if url:
                for candidate in _url_variants(url):
                    found = self._lookup_one("url", candidate)
                    if found:
                        return found
                host = host or _host_of(url)
            if host:
                for candidate in _domain_parents(host):
                    found = self._lookup_one("domain", candidate)
                    if found:
                        return found
                if _looks_like_ipv4(host) and not ip:
                    ip = host
            if ip:
                found = self._lookup_one("ipv4", ip.strip().lower())
                if found:
                    return found
        return None

    def listed_addresses(
        self, blocks: Iterable[bytes], *, hosts: bool = False, limit: int = 8
    ) -> list[tuple[str, Indicator]]:
        """Listed http(s) addresses in a program, a script or a command.

        Returns at most *limit* pairs of an address and its entry.  Only the very
        address counts, not its host, which may be a school whose page was broken into
        once.  With *hosts* a listed host will do, as it does for a connection.

        Nothing is found in what names more than :data:`MAX_PLACES` hosts.  Programs
        fetch things from a few places; that one keeps a list of them, maybe the very
        list we are using.
        """
        if not hosts and not self._has("url"):
            return []                                    # as with the default sources
        found: dict[tuple[str, str], tuple[str, Indicator]] = {}
        places: set[str] = set()
        seen: set[str] = set()
        for readings in addresses_in(blocks):
            address, host = readings[0]
            places.add(host)
            if len(places) > MAX_PLACES:
                return []
            if address in seen or len(found) >= limit:
                continue
            seen.add(address)
            hit = self._listed(readings)
            if hit is None and hosts:
                known = self.lookup_network(host=host)
                hit = (address, known) if known is not None else None
            if hit is not None and acceptable(hit[1]):     # it may be from before that filter
                found.setdefault(hit[1].key, hit)
        return list(found.values())

    def _listed(self, readings: Sequence[tuple[str, str]]) -> tuple[str, Indicator] | None:
        with self._lock:
            self._check_open()
            for address, _host in readings:
                known = self._lookup_one("url", address)
                if known is not None:
                    return address, known
        return None

    @_on_sound_data
    def _has(self, kind: str) -> bool:
        with self._lock:
            self._check_open()
            return self._conn.execute(
                "SELECT 1 FROM indicators WHERE kind=? LIMIT 1", (kind,)
            ).fetchone() is not None

    def _lookup_one(self, kind: str, value: str) -> Indicator | None:
        """The caller holds the lock.  This runs for every file and every connection."""
        if not value:
            return None
        try:
            rows = self._conn.execute(_LOOKUP, (kind, value)).fetchall()
        except sqlite3.DatabaseError as trouble:
            self._remedy(self._conn, trouble)
            rows = self._conn.execute(_LOOKUP, (kind, value)).fetchall()
        if rows:
            # Saved to a file, a certificate has the very digest it is listed with.
            rows = [row for row in rows if _NO_FILE not in str(row[5])]
        if not rows:
            return None
        return _row_to_indicator(rows[0] if len(rows) == 1 else _best(rows))

    def iter_indicators(self, kind: IndicatorKind | None = None) -> Iterator[Indicator]:
        """Stream indicators out of the database, each of them once."""
        for _indicator, rows in groupby(self._rows(kind), key=itemgetter(0, 1)):
            yield _row_to_indicator(_best(list(rows)))

    def _rows(self, kind: IndicatorKind | None = None) -> Iterator[tuple[Any, ...]]:
        """What every source says, sorted by kind, value and source, in batches.

        The lock is released between batches so a 400k-row export does not
        block the realtime monitor for the whole walk.  A batch starts after the last
        row seen rather than at a count: an update in between must not make us skip any.
        """
        kinds = sorted(IndicatorKind, key=str) if kind is None else [IndicatorKind(kind)]
        for each in kinds:
            last = ("", "")
            while True:
                rows = self._rows_after(each.value, last)
                yield from rows
                if len(rows) < _BATCH:
                    break
                last = (rows[-1][1], rows[-1][4])

    def _rows_after(self, kind: str, last: tuple[str, str]) -> list[tuple[Any, ...]]:
        with self._lock:
            self._check_open()
            conn = self._conn
            try:
                return conn.execute(
                    f"SELECT {_COLUMNS} FROM indicators "
                    "WHERE kind = ? AND (value, source) > (?, ?) ORDER BY value, source LIMIT ?",
                    (kind, *last, _BATCH),
                ).fetchall()
            except sqlite3.DatabaseError as trouble:
                self._remedy(conn, trouble)
                if self._conn is not conn:
                    # No use going on with a new database: half of the rows would pass
                    # for all of them, and replace a former copy that was complete.
                    raise
                return self._rows_after(kind, last)

    # ------------------------------------------------------------------
    # pattern matching
    # ------------------------------------------------------------------
    @_on_sound_data
    def _compiled_patterns(self) -> list[_PatternChunk]:
        """The compiled pattern set, rebuilt whenever the database has moved."""
        while True:
            with self._lock:
                self._check_open()
                self._sync()
                if self._pattern_cache is not None:
                    return self._pattern_cache
                revision = self._revision
            compiled, span = self._compile_patterns()
            with self._lock:
                self._check_open()
                self._sync()
                # Reading and compiling happen without the lock, so an update
                # may have landed meanwhile.  Caching the older set then would
                # leave the new pattern unmatched until the next change.
                if self._revision == revision:
                    self._pattern_cache = compiled
                    self._pattern_span = span
                    return compiled

    def _compile_patterns(self) -> tuple[list[_PatternChunk], int]:
        """Compile every ``PATTERN`` into chunked alternations, plus the longest span."""
        items: list[tuple[bytes, bytes | None, bool, Indicator]] = []
        for ind in self.iter_indicators(IndicatorKind.PATTERN):
            try:
                spellings = _spellings(ind)
            except PatternError:
                continue  # a malformed feed row must not break scanning
            items.extend((*spelling, ind) for spelling in spellings)

        def covers(item: tuple[bytes, bytes | None, bool, Indicator]) -> int:
            """Bytes of input one pattern spans."""
            return len(item[1]) if item[1] is not None else len(item[3].value) // 2

        # Longest first: the most specific pattern should win at a given offset.
        items.sort(key=covers, reverse=True)
        span = covers(items[0]) if items else 0

        # A pattern starting with "??" compiles to a leading ".", which defeats
        # the first-byte prefilter, so those live in their own chunks and cannot
        # slow the (overwhelming) majority down.
        groups = (
            [it for it in items if not it[2] and not it[0].startswith(b".")],
            [it for it in items if not it[2] and it[0].startswith(b".")],
            [it for it in items if it[2]],
        )

        compiled: list[_PatternChunk] = []
        for group in groups:
            for start in range(0, len(group), PATTERN_CHUNK):
                chunk = group[start : start + PATTERN_CHUNK]
                source = b"(?:" + b"|".join(b"(?:" + it[0] + b")" for it in chunk) + b")"
                folded = chunk[0][2]
                try:
                    regex = re.compile(source, re.DOTALL)
                except re.error:  # pragma: no cover - one regex per pattern instead
                    for src, lit, _, ind in chunk:
                        try:
                            single = re.compile(src, re.DOTALL)
                        except re.error:
                            continue
                        compiled.append(_PatternChunk(single, [ind], [src], [lit], folded))
                    continue
                compiled.append(
                    _PatternChunk(
                        regex,
                        [it[3] for it in chunk],
                        [it[0] for it in chunk],
                        [it[1] for it in chunk],
                        folded,
                    )
                )
        return compiled, span

    def match_bytes(self, data: bytes, limit: int = 8) -> list[tuple[Indicator, int]]:
        """Scan *data* for ``PATTERN`` indicators.

        Returns ``(indicator, offset)`` pairs, at most *limit* of them and at
        most one per indicator (the first offset), so a pattern that occurs
        10 000 times reports once instead of flooding the verdict.
        """
        if limit <= 0 or not data:
            return []
        hits: list[tuple[Indicator, int]] = []
        seen: set[tuple[str, str]] = set()

        def record(indicator: Indicator, offset: int) -> bool:
            """Append a hit; return True once *limit* is reached."""
            if indicator.key in seen:
                return False
            seen.add(indicator.key)
            hits.append((indicator, offset))
            return len(hits) >= limit

        original = data
        lowered: bytes | None = None
        for chunk in self._compiled_patterns():
            if chunk.folded:
                if lowered is None:
                    lowered = original.lower()
                data = lowered
            else:
                data = original
            remaining = set(range(len(chunk.indicators)))
            probes_left = _MAX_SHADOW_PROBES
            position = 0
            for _ in range(_MAX_MATCH_ITERATIONS):
                match = chunk.regex.search(data, position)
                if match is None:
                    break
                offset = match.start()
                # Continue one byte further, not past the match, so patterns
                # overlapping this one are still found.
                position = offset + 1

                here: list[int] = []
                index = chunk.literal_map.get(match.group(0))
                if index is not None and index in remaining:
                    here.append(index)
                if remaining and probes_left > 0:
                    probes_left -= 1
                    here.extend(chunk.probe(data, offset, remaining, skip=index))
                elif index is None:
                    # Out of probe budget and the hit is a wildcard pattern:
                    # identify it with a single probe of the wildcard patterns.
                    here.extend(
                        chunk.probe(
                            data,
                            offset,
                            [i for i in remaining if chunk.literals[i] is None],
                            skip=None,
                        )[:1]
                    )
                for found in here:
                    remaining.discard(found)
                    if record(chunk.indicators[found], offset):
                        return hits
                if not remaining:
                    break
        return hits

    def match_stream(self, stream: BinaryIO, limit: int = 8) -> list[tuple[Indicator, int]]:
        """:meth:`match_bytes` for content too big to hold in memory at once.

        Consecutive windows overlap by one byte less than the longest pattern,
        so a match straddling a boundary is seen whole in the next window.
        Offsets are relative to where *stream* was positioned.
        """
        hits: list[tuple[Indicator, int]] = []
        seen: set[tuple[str, str]] = set()
        self._compiled_patterns()
        overlap = max(0, self._pattern_span - 1)
        window = max(_STREAM_WINDOW, overlap * 2)
        tail = b""
        base = 0                       # stream offset of tail[0]
        while len(hits) < limit:
            block = stream.read(window)
            if not block:
                break
            data = tail + block
            for indicator, offset in self.match_bytes(data, limit=limit + len(seen)):
                if indicator.key not in seen and len(hits) < limit:
                    seen.add(indicator.key)
                    hits.append((indicator, base + offset))
            tail = data[-overlap:] if overlap else b""
            base += len(data) - len(tail)
        return hits

    # ------------------------------------------------------------------
    # bookkeeping
    # ------------------------------------------------------------------
    @_on_sound_data
    def count_of(self, source: str) -> int:
        """How many indicators *source* lists, whoever else may list them."""
        with self._lock:
            self._check_open()
            return int(
                self._conn.execute(
                    "SELECT COUNT(*) FROM indicators WHERE source=?", (source,)
                ).fetchone()[0]
            )

    @_on_sound_data
    def stats(self) -> dict[str, Any]:
        """Counters for the GUI dashboard.

        What two sources list is one indicator in ``total`` and ``by_kind``, and one for
        each of them in ``by_source``.
        """
        with self._lock:
            self._check_open()
            by_kind = {
                str(k): int(c)
                for k, c in self._conn.execute(
                    "SELECT kind, COUNT(DISTINCT value) FROM indicators "
                    "GROUP BY kind ORDER BY kind"
                )
            }
            by_source = {
                str(s): int(c)
                for s, c in self._conn.execute(
                    "SELECT source, COUNT(*) FROM indicators GROUP BY source "
                    "ORDER BY COUNT(*) DESC"
                )
            }
            return {
                "total": sum(by_kind.values()),
                "by_kind": by_kind,
                "by_source": by_source,
                "version": self.version(),
                "path": str(self.path) if self.path else ":memory:",
            }

    @_on_sound_data
    def version(self) -> str:
        """Database version string, e.g. ``"2026.11.14.1532.7"``.

        Timestamp of the last mutation plus a revision counter.  The counter is
        what makes the string change even for two edits in the same minute,
        which the scanner's result cache relies on to invalidate itself.
        """
        with self._lock:
            self._check_open()
            self._sync()
            stored = self._read_meta("changed_at")
            changed_at: float | None = None
            if stored:
                try:
                    changed_at = float(stored)
                except ValueError:  # pragma: no cover
                    changed_at = None
            if changed_at is None:
                return f"0000.00.00.0000.{self._revision}"
            stamp = time.strftime("%Y.%m.%d.%H%M", time.localtime(changed_at))
            return f"{stamp}.{self._revision}"

    @_on_sound_data
    def revision(self) -> int:
        """Monotonic mutation counter behind :meth:`version`."""
        with self._lock:
            if not self._closed:
                self._sync()
            return self._revision

    # ------------------------------------------------------------------
    # import / export
    # ------------------------------------------------------------------
    def export_json(self, path: str | os.PathLike[str]) -> int:
        """Write everything to *path* as JSON.  Returns the number of indicators.

        One that several sources list appears once for each of them.  Until the new copy
        is complete, a former one stays as it is.  What is no ordinary file, a pipe for
        instance, is written to directly: it must not be replaced by one.
        """
        target = Path(os.path.realpath(path))         # a link stays a link
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.exists() and not target.is_file():
            with open(target, "w", encoding="ascii") as out:
                return self._dump(out)
        tmp = target.with_name(f".aegis-{uuid.uuid4().hex[:12]}.tmp")
        try:
            with open(tmp, "x", encoding="ascii") as out:
                count = self._dump(out)
            os.replace(tmp, target)
        finally:
            tmp.unlink(missing_ok=True)
        return count

    def _dump(self, out: TextIO) -> int:
        """Row by row, as 400,000 of them would take up a gigabyte at once."""
        head = {"version": self.version(), "exported_at": time.time()}
        out.write(json.dumps(head)[:-1] + ', "indicators": [')
        count, before = 0, None
        for row in self._rows():
            out.write(",\n" if before else "\n")
            out.write(json.dumps(_row_to_indicator(row).to_dict()))
            count += row[:2] != before
            before = row[:2]
        out.write("\n]}\n")
        return count

    @_on_sound_data
    def import_json(self, path: str | os.PathLike[str]) -> tuple[int, int, int]:
        """Load indicators written by :meth:`export_json`, or by hand.

        Returns ``(added, updated, left out)``.  Left out are malformed rows and those
        that are not :func:`acceptable`.  Raises :class:`ValueError`, with a reason for
        the user, if there is nothing of use in the file.

        A row that does not say where it is from, or claims to come with the product,
        gets a source of its own.  What really does come with the product is replaced at
        every start, and the user's own rows would be gone by then.
        """
        try:
            raw = json.loads(Path(path).read_bytes())
        except UnicodeDecodeError as exc:
            raise ValueError("plik nie jest zapisany w UTF-8") from exc
        except json.JSONDecodeError as exc:
            raise ValueError(
                f"to nie jest poprawny JSON (wiersz {exc.lineno}, znak {exc.colno})"
            ) from exc
        except RecursionError as exc:
            raise ValueError("to nie jest poprawny JSON") from exc
        rows = raw.get("indicators") if isinstance(raw, dict) else raw
        if not isinstance(rows, list):
            raise ValueError("w pliku nie ma listy wskaźników")

        with self._lock:
            self._check_open()
            shipped = set(
                self._conn.execute("SELECT kind, value FROM indicators WHERE source=?", (_BUILTIN,))
            )
        wanted: list[Indicator] = []
        left_out = 0
        for item in rows:
            try:
                indicator = respelled(Indicator.from_dict(item))
            except (KeyError, TypeError, ValueError):
                left_out += 1  # one bad row must not abort the import
                continue
            if not acceptable(indicator):
                left_out += 1
            elif indicator.source not in ("", _BUILTIN):
                wanted.append(indicator)
            elif indicator.key not in shipped:
                wanted.append(replace(indicator, source=_BY_HAND))
        if rows and left_out == len(rows):
            raise ValueError(
                f"w pliku nie ma ani jednego wskaźnika, który można przyjąć (wierszy: {left_out})"
            )
        return (*self.add_many(wanted), left_out)

    # ------------------------------------------------------------------
    # lifecycle
    # ------------------------------------------------------------------
    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._pattern_cache = None
            try:
                self._conn.close()
            except sqlite3.Error:  # pragma: no cover
                pass

    @_on_sound_data
    def __len__(self) -> int:
        with self._lock:
            if self._closed:
                return 0
            return int(
                self._conn.execute(
                    "SELECT COUNT(*) FROM (SELECT DISTINCT kind, value FROM indicators)"
                ).fetchone()[0]
            )

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        where = str(self.path) if self.path else ":memory:"
        return f"<SignatureDB {where} rows={len(self)} version={self.version()}>"

    def __enter__(self) -> "SignatureDB":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


# --------------------------------------------------------------------------
# small helpers for network lookups
# --------------------------------------------------------------------------
_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


def _looks_like_ipv4(text: str) -> bool:
    text = text.strip()
    if not _IPV4_RE.match(text):
        return False
    return all(0 <= int(part) <= 255 for part in text.split("."))


def _host_of(url: str) -> str:
    rest = url.split("://", 1)[-1]
    rest = rest.split("/", 1)[0].split("?", 1)[0]
    if "@" in rest:
        rest = rest.rsplit("@", 1)[1]
    if rest.count(":") == 1:          # strip a :port, keep IPv6-ish text alone
        rest = rest.rsplit(":", 1)[0]
    return rest.strip().lower()


def _domain_parents(host: str) -> list[str]:
    """``a.b.evil.com`` -> itself, ``b.evil.com``, ``evil.com`` (never the TLD)."""
    host = host.strip().lower().rstrip(".")
    if not host:
        return []
    if _looks_like_ipv4(host):
        return [host]
    parts = host.split(".")
    return [".".join(parts[i:]) for i in range(0, max(1, len(parts) - 1))]


def _url_variants(url: str) -> Iterator[str]:
    """Spellings of *url* worth probing in the database, the likeliest first."""
    raw = url.strip()
    yield raw
    low = raw.lower()
    others = [normalise_url(raw)[0], low]
    if low.startswith(("http://", "https://")):
        others.append(low.partition("://")[2])
    others.append(low.rstrip("/") if low.endswith("/") else f"{low}/")
    for other in dict.fromkeys(others):
        if other != raw:
            yield other
