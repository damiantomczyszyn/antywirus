"""The virus database: an SQLite-backed store of indicators of compromise.

Design constraints that shaped this module
------------------------------------------
* **Threat feeds are big.**  A list may have 180,000 rows, of which a day later
  5% are different.  So what has changed is worked out first, and then only that is
  written, in a single transaction with ``executemany``.
* **Protection must not wait.**  It asks about every file and every connection, from
  several threads, and storing a big list takes seconds.  In WAL mode others can read
  what was there before all the while, so there is one connection that writes, under a
  lock, and as many as there are threads asking that only read (:class:`_Readers`).
* **Byte patterns must be fast.**  ``PATTERN`` indicators are compiled once into
  a handful of big alternation regexes and cached until the database changes.
* **Several processes share one file.**  The window, ``aegis realtime`` and a
  scheduled ``aegis update`` can all be open at once, so what is cached is only valid
  for the revision found in the file, and the file itself may have been replaced.
  Without that a running window would go on matching yesterday's patterns until it was
  restarted.
* **Lists overlap.**  What an indicator is called, how bad it is and whether it is
  still listed is for each source to say, so there is one row per indicator *and
  source*.  When one of them withdraws it, it stays for as long as another lists it.
  Whoever asks gets a single answer (:func:`_best`), and in the numbers shown to the
  user it is one indicator, however many sources know it.
* **Disks get full.**  Whatever is changed is on the disk twice for a while, in the
  journal and in the database, so before writing much we see whether there is room
  (:meth:`SignatureDB._claim`).  And as SQLite cannot open a file on a disk that is full,
  not even for reading, a copy in memory has to do then (:meth:`SignatureDB._make_do`).
* **Files get damaged.**  An antivirus without its database is of no use to anybody, so a
  damaged file is put aside and a new one begun, whether that is noticed on opening it or
  months later (:meth:`SignatureDB._start_over`).  Not everything can be had again from
  the next update: neither hashes collected day by day nor the user's own lists.  So
  whatever can still be read is taken over (:meth:`SignatureDB._rescue`).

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
import shutil
import sqlite3
import threading
import time
import uuid
from collections.abc import Callable, Iterable, Iterator, Sequence
from contextlib import closing, contextmanager, suppress
from dataclasses import dataclass, replace
from itertools import groupby, islice
from operator import itemgetter
from pathlib import Path
from typing import Any, BinaryIO, TextIO, TypeVar
from urllib.parse import quote_from_bytes

from ..engine.verdict import count_pl, reason_pl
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
    is_shared_suffix,
    is_somebodys_host,
    normalise_host,
    normalise_url,
)
from .hashing import hash_bytes

__all__ = [
    "SignatureDB",
    "NoRoomError",
    "DISK_FULL",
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

#: Rows of a damaged database taken over at a time.
_PORTION = 20_000

#: Row numbers from one attempt to the next to go on reading behind a bad page.  There are
#: some forty rows on a page.  The further away we get, the wider the steps may be.
_STRIDE = 8
_WIDER = 1024

#: More than there will ever be.
_LAST_ROW = 1 << 62

#: Seconds to wait for another process to finish writing.  A 100k-row feed
#: import holds the write lock for about a second.
_BUSY_TIMEOUT = 15.0

#: What the user is told when there is no room left at all, and how little counts as that.
DISK_FULL = (
    "Dysk jest pełny. Skanowanie i ochrona działają z bazą, która jest, ale dopóki nie zwolnisz "
    "miejsca, Aegis jej nie zaktualizuje ani nie przeniesie niczego do kwarantanny."
)
_NOTHING_LEFT = 1 << 20

#: And if the database is damaged as well.
_FULL_AND_DAMAGED = (
    "Baza sygnatur jest uszkodzona, a dysk pełny, więc nie ma gdzie zacząć nowej. Dopóki nie "
    "zwolnisz miejsca, Aegis zna tylko wskaźniki wbudowane i niczego nie przeniesie do kwarantanny."
)

#: Bytes to be left for everybody else after writing a lot.
_SPARE = 16 << 20

#: What a row takes up besides its text, and how much of a database is its main index.
#: Measured with 90,000 addresses and 180,000 hashes, laid out like the real lists.
_ROW_OVERHEAD = 64
_INDEX_SHARE = 0.4
_PAGE = 4096

#: SQLite begins at the front of the journal again once it has got to this size, so it is
#: only bigger after a big list.
_BIG_JOURNAL = 4 << 20

#: Seconds between two looks whether there is room again.
_LOOK_AGAIN = 5.0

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

#: What a source may change its mind about, and where that is found in a row.
_CONTENT = ("name", "severity", "tags", "description")
_said = itemgetter(4, 2, 3, 5, 6)                       # by whom, and what

_SAID = f"SELECT source, {', '.join(_CONTENT)} FROM indicators WHERE kind=? AND value=?"

_UPSERT = (
    f"INSERT INTO indicators ({_COLUMNS}) VALUES (?,?,?,?,?,?,?,?) "
    "ON CONFLICT(kind, value, source) DO UPDATE SET "
    + ", ".join(f"{column}=excluded.{column}" for column in (*_CONTENT, "added_at"))
)

_T = TypeVar("_T")

#: What sources write when all they know about a threat is that it is one.
_NO_FAMILY = frozenset(
    {"c2", "download", "ioc", "malware", "malwareurl", "sample", "threat", "unknown"}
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


def _is_everybodys(indicator: Indicator) -> bool:
    """An address that so many programs have to do with, and for good reasons, that it says
    nothing about any of them."""
    host = indicator.value
    if indicator.kind is IndicatorKind.DOMAIN:
        return is_shared_host(host) or is_shared_suffix(host) or is_named_everywhere(host)
    if indicator.kind is IndicatorKind.URL:
        host = _host_of(host)
    return indicator.kind in NETWORK_KINDS and is_named_everywhere(host)


def acceptable(indicator: Indicator) -> bool:
    """Leave out what would do more harm than good, whoever publishes it.

    Everything from outside has to pass here, downloaded or imported by hand.
    """
    if indicator.is_too_generic or not indicator.value or _is_everybodys(indicator):
        return False
    try:
        "".join(
            (indicator.value, indicator.name, indicator.description, *indicator.tags)
        ).encode("utf-8")
    except UnicodeEncodeError:             # half a character: the whole list would not be stored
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
        return is_somebodys_host(indicator.value)
    if indicator.kind is IndicatorKind.URL:
        # Without a path it names a site, not something to fetch.  Most sites on these
        # lists have been broken into, and the programs of their owners name them, too.
        netloc, _, path = indicator.value.partition("://")[2].partition("/")
        host = normalise_host(netloc)
        return is_somebodys_host(host) and (bool(path) or is_number(host))
    try:
        compile_pattern(indicator.value)
    except PatternError:                   # it would never be found, and nobody would know why
        return False
    return True


class PatternError(ValueError):
    """Raised for a ``PATTERN`` value that cannot be compiled."""


class NoRoomError(sqlite3.OperationalError):
    """The disk is full, or would be if we went ahead.  Says so in words for the user."""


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
            row[4] == _BUILTIN, SEVERITY_ORDER[_severity(row[3])], _names_a_family(_text(row[2]))
        ),
    )


def _text(cell: Any) -> str:
    """A single wrong bit can make something else of a text.  The rest of the row is still good
    for something."""
    return _decode_anything(cell) if isinstance(cell, bytes) else str(cell or "")


def _row_to_indicator(row: Sequence[Any]) -> Indicator:
    kind, value, name, severity, source, tags, description = map(_text, row[:7])
    try:
        added_at = float(row[7] or 0.0)
    except (TypeError, ValueError):
        added_at = 0.0
    return Indicator(
        kind=IndicatorKind(kind),
        value=value,
        name=name,
        severity=_severity(severity),
        source=source,
        tags=tuple(tag for tag in tags.split(",") if tag),
        description=description,
        added_at=added_at,
    )


def _made_out(row: Sequence[Any] | None) -> tuple[Any, ...] | None:
    """*row* of a damaged database, unless nonsense has become of it."""
    if row is None:
        return None
    try:
        indicator = _row_to_indicator(row)
    except ValueError:                            # there is no such kind
        return None
    if "\ufffd" in indicator.value + indicator.source or not acceptable(indicator):
        return None
    return _indicator_to_row(indicator)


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
    ``OperationalError``.  Whoever waits, or makes room, has it back as it was.  A format that
    SQLite has never had is one, too, but nobody can wait for that.
    """
    if isinstance(trouble, UnicodeDecodeError):   # in a message of SQLite's, quoting the file
        return True
    if "unsupported file format" in str(trouble):
        return True
    code = getattr(trouble, "sqlite_errorcode", None)          # since Python 3.11
    if code is not None:
        return code & 0xFF in (11, 26)                         # SQLITE_CORRUPT, SQLITE_NOTADB
    return type(trouble) is sqlite3.DatabaseError


def _is_for_reading_only(path: Path) -> bool:
    """Does the file say that it is in a format that only a later SQLite may write?

    There is none yet.  This one would answer every question, and refuse every change as if
    we had no right to it.
    """
    try:
        with open(path, "rb") as fh:
            head = fh.read(19)
        return head[:16] == b"SQLite format 3\0" and head[18:] > b"\x02"
    except OSError:
        return False


def _decode_anything(raw: bytes) -> str:
    return raw.decode("utf-8", "replace")


def _file_id(path: Path) -> tuple[int, int] | None:
    """Which file stands under that name right now."""
    try:
        info = os.stat(path)
    except OSError:
        return None
    return info.st_dev, info.st_ino


def _only_reading(path: Path, *, alone: bool = False) -> sqlite3.Connection:
    """A connection that writes nothing, and creates nothing if the file has gone.

    That can only be said in the form of an address.  With *alone*, nothing next to the file
    is needed either, but then neither is a journal looked at.
    """
    place = os.fsencode(path.absolute().as_posix())
    if not place.startswith(b"/"):                          # C:/Users/...
        place = b"/" + place
    return sqlite3.connect(
        f"file://{quote_from_bytes(place, safe='/:')}?mode=ro{'&immutable=1' if alone else ''}",
        uri=True, check_same_thread=False, isolation_level=None, timeout=_BUSY_TIMEOUT,
    )


def _legible(path: Path) -> Iterator[Sequence[Any] | None]:
    """The rows that can still be read in a damaged database, and ``None`` for every place
    where there may have been others."""
    journal = Path(f"{path}-wal")
    alone = not journal.is_file() or not journal.stat().st_size
    try:
        with closing(_only_reading(path, alone=alone)) as conn:
            conn.text_factory = _decode_anything
            conn.execute("PRAGMA writable_schema=ON")    # or one cut in half is refused altogether
            tables = conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            for (name,) in tables:
                table = '"' + name.replace('"', '""') + '"'
                # Told by how many columns it has, as a name may be what is damaged.
                columns = conn.execute(f"PRAGMA table_info({table})").fetchall()
                if len(columns) == len(_COLUMNS.split(",")):
                    yield from _legible_rows(conn, table)
                    return
    except sqlite3.DatabaseError:
        pass
    yield None


def _legible_rows(conn: sqlite3.Connection, table: str) -> Iterator[Sequence[Any] | None]:
    """By row number and without the indexes, so that a bad page costs no more than what is
    on it."""
    at = 0                                               # we have been this far
    while True:
        try:
            for row in _in_turn(conn, table, at + 1, _LAST_ROW):
                at = max(at, row[0])
                yield row[1:]
            return
        except sqlite3.DatabaseError:
            yield None
        behind = _next_legible(conn, table, at)
        if behind is None:                               # it was the end that is bad
            return
        with suppress(sqlite3.DatabaseError):            # and from there back to the bad page
            for row in _in_turn(conn, table, at + 1, behind - 1, "DESC"):
                yield row[1:]
        at = behind - 1


def _in_turn(
    conn: sqlite3.Connection, table: str, low: int, high: int, order: str = "ASC"
) -> Iterator[Sequence[Any]]:
    """Rows *low* to *high* with their numbers, as far as they can be read."""
    # With our own names for the columns: Python insists on reading them, and theirs may be what
    # is damaged.
    question = (
        f"WITH found(at, {_COLUMNS}) AS (SELECT rowid, * FROM {table} NOT INDEXED) "
        f"SELECT * FROM found WHERE at BETWEEN ? AND ? ORDER BY at {order}"
    )
    try:
        for row in conn.execute(question, (low, high)):
            if order == "ASC":
                low = max(low, row[0] + 1)
            else:
                high = min(high, row[0] - 1)
            yield row
    except sqlite3.DatabaseError:
        # Python is always one row ahead, and if that fails, the one it had is lost, too.
        yield from conn.execute(f"{question} LIMIT 1", (low, high)).fetchall()
        raise


def _next_legible(conn: sqlite3.Connection, table: str, bad: int) -> int | None:
    """Where something can be read again after row *bad*, or up to :data:`_STRIDE` later.

    It may be on the next page or a hundred thousand rows away, and most of the numbers in
    between may be those of rows deleted long ago.  So the steps get longer, and once there
    is something, we go back and look more closely.
    """
    question = f"SELECT 1 FROM {table} NOT INDEXED WHERE rowid >= ? ORDER BY rowid LIMIT 1"
    while True:
        at = bad
        while True:
            step = _STRIDE + (at - bad) // _WIDER
            if at + step > _LAST_ROW:
                return None
            with suppress(sqlite3.DatabaseError):
                conn.execute(question, (at + step,)).fetchall()
                break
            at += step
        if step == _STRIDE:
            return at + step
        bad = at


def _move(database: Path, place: Path) -> None:
    """Along with its journal.  That goes first: SQLite would apply it to whatever it finds
    under the former name."""
    for part in ("-wal", "-shm", ""):
        Path(f"{place}{part}").unlink(missing_ok=True)
        if os.path.exists(f"{database}{part}"):
            os.replace(f"{database}{part}", f"{place}{part}")


class _Readers:
    """Connections that only look things up, each of them lent to one thread at a time."""

    def __init__(self, path: Path) -> None:
        self._path = path
        self.text_factory: Callable[[bytes], str] = str
        #: Taken from and returned to without a lock, as either is a single step.
        self._idle: list[sqlite3.Connection] = []
        self._count = 0                                     # idle or not
        self._over = False
        self._fewer = threading.Condition()

    def lend(self) -> sqlite3.Connection | None:
        """None if there is none to be had any more, or no further file may be opened."""
        try:
            conn = self._idle.pop()
        except IndexError:
            with self._fewer:
                if self._over:
                    return None
                try:
                    conn = _only_reading(self._path)
                except sqlite3.Error:
                    return None
                self._count += 1
        conn.text_factory = self.text_factory
        return conn

    def take_back(self, conn: sqlite3.Connection) -> None:
        self._idle.append(conn)
        if self._over:                          # not before, or this one would be forgotten
            self._close_idle()

    def _close_idle(self) -> None:
        while True:
            try:
                conn = self._idle.pop()
            except IndexError:
                return
            conn.close()
            with self._fewer:
                self._count -= 1
                self._fewer.notify_all()

    def dismiss(self, patience: float = 1.0) -> None:
        """Close them all.  What is lent comes back in a moment, and it matters that it does:
        Windows does not move a file that is open, and whoever closes the database last
        tidies up behind everybody."""
        with self._fewer:
            self._over = True
        self._close_idle()
        with self._fewer:
            self._fewer.wait_for(lambda: not self._count, patience)


@dataclass(frozen=True)
class _Changes:
    """What is new in a list, compared to what is on record."""

    write: list[tuple[Any, ...]]               # rows that nobody has, or that say something else
    growth: int                                # bytes the new ones among them will take up
    gone: list[tuple[str, str]]                # what its source no longer lists
    counts: tuple[int, int, int]               # added, updated, removed


def _room_taken_by(row: Sequence[Any]) -> int:
    """In the table and in its two indexes, which repeat the key and the source."""
    texts = row[:7]
    return sum(map(len, texts)) + len(row[0]) + len(row[1]) + 2 * len(row[4]) + _ROW_OVERHEAD


def _on_sound_data(method: Callable[..., Any]) -> Callable[..., Any]:
    """Should the database turn out to be damaged, do it again with a new one.

    Twice, as the one that has just taken the place of ours may be damaged, too.
    """

    @functools.wraps(method)
    def careful(self: "SignatureDB", *args: Any, **kwargs: Any) -> Any:
        for _attempt in range(2):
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
        self._lock = threading.RLock()       # for the connection that writes
        self._readers: _Readers | None = None
        self._closed = False
        self._makeshift = False              # is it a copy in memory, for want of room?
        self._look_again = 0.0               # when to see whether there is room again
        self._opened = 0                     # how many files this has been by now
        self._revision = 0                   # of the database, when we last looked
        self._patterns: tuple[tuple[int, int], list[_PatternChunk]] | None = None
        self._pattern_span = 0               # bytes covered by the longest pattern
        self._shipped: list[tuple[Any, ...]] = []     # what the product brings along
        self._notice = ""
        self._aftermath = ""                 # what has become of a damaged database
        self._untold = False                 # and does the user know?
        self._rescuing = threading.Lock()
        #: Where a damaged database has gone, if there was one.
        self.set_aside: Path | None = None
        self._conn: sqlite3.Connection = None  # type: ignore[assignment]

        self.path: Path | None = None if path is None else Path(path)
        if self.path is not None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            self._open()
        except (sqlite3.DatabaseError, UnicodeDecodeError) as trouble:
            if self._is_full(trouble):
                self._make_do(trouble)
            else:
                self._start_over(trouble)
        self._rescue()                       # perhaps somebody was interrupted at it
        count = len(self)
        self._publish(
            EventType.DB_LOADED,
            f"Baza sygnatur gotowa: {count_pl(count, 'wskaźnik', 'wskaźniki', 'wskaźników')} "
            f"(wersja {self.version()})",
            count=count,
            version=self.version(),
            path=str(self.path) if self.path else ":memory:",
        )

    @property
    def notice(self) -> str:
        """What the user has to know about the file itself, if anything."""
        own = self._notice or (DISK_FULL if self._free() < _NOTHING_LEFT else "")
        return " ".join(filter(None, (self._aftermath, own)))

    def notice_seen(self) -> None:
        """The user has read it.

        What has become of a damaged database is kept in the new one until then: the first
        to find the damage may well be a job whose output nobody reads.  We go on saying it
        for as long as we run, but nobody else has to.
        """
        # The window says so all the time, and must not be kept waiting by somebody who writes.
        if not self._untold or not self._lock.acquire(blocking=False):
            return
        try:
            with suppress(sqlite3.Error), self._not_waiting():    # or it is told once more
                self._note("notice", None)
                self._untold = False
        finally:
            self._lock.release()

    # ------------------------------------------------------------------
    # internals
    # ------------------------------------------------------------------
    def _open(self, copy: sqlite3.Connection | None = None) -> None:
        """Open the file, or take *copy* in its place."""
        self._opened += 1
        self._makeshift = copy is not None
        self._file = _file_id(self.path) if self.path is not None else None
        self._conn = copy or sqlite3.connect(
            str(self.path) if self.path is not None else ":memory:",
            check_same_thread=False, isolation_level=None, timeout=_BUSY_TIMEOUT,
        )
        self._conn.text_factory = _decode_anything
        # There are no secrets in here that would have to be overwritten when a row goes.
        for pragma in (
            "PRAGMA journal_mode=WAL", "PRAGMA synchronous=NORMAL", "PRAGMA secure_delete=OFF"
        ):
            try:
                self._conn.execute(pragma)
            except sqlite3.DatabaseError:  # pragma: no cover - exotic filesystems
                pass
        self._up_to_date = False      # have the tables their present form?
        if self.path is not None and copy is None and _is_for_reading_only(self.path):
            raise sqlite3.DatabaseError("unsupported file format")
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
        self._revision = self._read_revision()
        #: Tells this database from any other that has stood, or will stand, in its
        #: place.  Empty for one begun by a version that did not make the difference.
        self.identity = self._read_meta("identity") or ""
        self._hear(self._read_meta("notice"))
        self._conn.text_factory = str                 # much faster, but see _remedy()
        if self.path is not None and copy is None:
            self._file = _file_id(self.path)
            if self._conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal":
                self._readers = _Readers(self.path)
            # Otherwise whoever writes keeps the others out, however many connections
            # there are, so there might as well be only one.

    def _shut(self) -> None:
        """Close the file.  Whoever asks from now on waits for the lock, which we hold."""
        readers, self._readers = self._readers, None
        if readers is not None:
            readers.dismiss()
        if self._conn is not None:
            self._conn.close()

    def _follow(self) -> None:
        """Go on with the file that is there now, should it no longer be ours.

        Another Aegis may have put a damaged one aside and begun anew.  Ours would answer
        for a while yet, but whatever we wrote to it would be lost.
        """
        if self.path is None:
            return
        if self._makeshift:
            if time.monotonic() >= self._look_again:
                self._return_to_the_file()
        elif _file_id(self.path) not in (None, self._file):
            with self._lock:
                if not self._closed and _file_id(self.path) not in (None, self._file):
                    self._exchange()

    def _exchange(self) -> Exception | None:
        """Open the file anew, and only then let go of what we have (caller holds the lock).

        Returns what the matter is if that does not work.
        """
        conn, readers, makeshift = self._conn, self._readers, self._makeshift
        self._readers = None
        trouble = None
        try:
            self._open()
        except (sqlite3.DatabaseError, UnicodeDecodeError) as exc:
            trouble = exc
            conn, self._conn = self._conn, conn                 # better the old one than none
            readers, self._readers = None, readers
            self._makeshift = makeshift
        if readers is not None:
            readers.dismiss()
        conn.close()
        return trouble

    # -- room on the disk ----------------------------------------------
    def _free(self) -> int:
        """Bytes left on the disk; plenty if nobody can tell."""
        try:
            return shutil.disk_usage(self.path.parent).free if self.path is not None else 1 << 62
        except OSError:
            return 1 << 62

    def _is_full(self, trouble: Exception) -> bool:
        """Is it the disk?  SQLite may call it "disk I/O error" just as well."""
        return (
            isinstance(trouble, sqlite3.OperationalError) and not _is_damaged(trouble)
            and self._free() < _NOTHING_LEFT
        )

    def _claim(self, need: int) -> None:
        """Raise :class:`NoRoomError` unless *need* bytes can be written, and some are left."""
        free = self._free()
        if free < _NOTHING_LEFT:
            raise NoRoomError("dysk jest pełny")
        need += min(need, _SPARE)
        if free < need:
            raise NoRoomError(
                f"za mało miejsca na dysku, potrzeba ok. {need >> 20} MB, a wolne jest {free >> 20} MB"
            )

    def _needed_for(self, changes: _Changes) -> int:
        """Bytes that writing *changes* takes at its peak.

        Every page that is touched goes into the journal first: in the index one for each
        change, as hashes know no order, until all have had their turn; in the table those
        of the rows that go.  What is new goes into the journal and into the database,
        unless something else leaves room for it there.
        """
        used, unused = self._size()
        rows = self._conn.execute("SELECT COUNT(*) FROM indicators").fetchone()[0]
        leaving = len(changes.gone) * used // max(rows, 1)
        scattered = min(int(used * _INDEX_SHARE), _PAGE * (len(changes.write) + len(changes.gone)))
        growth = max(0, changes.growth - leaving - unused)
        return min(used, scattered + leaving) + changes.growth + growth

    def _size(self) -> tuple[int, int]:
        """Bytes in use in the file, and those that are left over from former rows."""
        pages, free, size = (
            int(self._conn.execute(f"PRAGMA {name}").fetchone()[0])
            for name in ("page_count", "freelist_count", "page_size")
        )
        return (pages - free) * size, free * size

    def _tidy(self) -> None:
        """Have the journal give back what it took: it keeps the size it once had."""
        if self.path is None or self._makeshift or self._conn.in_transaction:
            return
        with suppress(OSError, sqlite3.Error):
            if os.path.getsize(f"{self.path}-wal") <= _BIG_JOURNAL:
                return
            with self._not_waiting(1.0):                           # it can also wait
                self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()

    @contextmanager
    def _not_waiting(self, patience: float = 0.0) -> Iterator[None]:
        """Do not wait for other processes the way one has to with something important."""
        conn = self._conn
        conn.execute(f"PRAGMA busy_timeout={int(patience * 1000)}")
        try:
            yield
        finally:
            conn.execute(f"PRAGMA busy_timeout={int(_BUSY_TIMEOUT * 1000)}")

    def _make_do(self, trouble: Exception) -> None:
        """Go on with a copy in memory for as long as the disk is full.

        SQLite wants to have a few kilobytes next to the database even for reading it,
        unless it has the file all to itself.  So it does, for the moment that copying
        takes.  Just to declare the file unchangeable would do as well, but then nobody
        looks at the journal, and there may be a lot in it that found no room elsewhere.

        A damaged one stays where it is until there is room for another, and the copy empty.
        """
        self._shut()
        assert self.path is not None
        damaged = _is_damaged(trouble)
        copy = sqlite3.connect(":memory:", check_same_thread=False, isolation_level=None)
        try:
            if self.path.is_file() and not damaged:
                with closing(
                    sqlite3.connect(str(self.path), isolation_level=None, timeout=_BUSY_TIMEOUT)
                ) as there:
                    there.execute("PRAGMA locking_mode=EXCLUSIVE")
                    there.backup(copy)
            self._open(copy)
        except (sqlite3.DatabaseError, UnicodeDecodeError):
            copy.close()
            raise type(trouble)(f"{self.path}: {trouble}") from trouble
        self._look_again = time.monotonic() + _LOOK_AGAIN
        if damaged:
            self._tell(_FULL_AND_DAMAGED)
        else:
            self._publish(EventType.LOG, DISK_FULL, level="warning")

    def _return_to_the_file(self) -> None:
        """Is there room again?  Then the copy in memory has done its duty."""
        with self._lock:
            if self._closed or not self._makeshift:
                return
            self._look_again = time.monotonic() + _LOOK_AGAIN
            if self._free() < _NOTHING_LEFT:
                return
            trouble = self._exchange()
            if trouble is not None and _is_damaged(trouble):
                self._start_over(trouble)
            elif trouble is None and self._shipped:
                # The version of the program may be one that the file has not met yet.
                SignatureDB._store.__wrapped__(self, self._shipped, _BUILTIN)
        self._rescue()

    def _start_over(self, trouble: Exception) -> None:
        """Put a damaged database aside and begin a new one in its place.

        Raises *trouble*, along with the name of the file, if the content is not what
        is wrong with it, or if it cannot be replaced.
        """
        if self.path is None:
            raise trouble
        self._shut()
        if not _is_damaged(trouble):
            raise type(trouble)(f"{self.path}: {trouble}") from trouble
        if self._free() < _NOTHING_LEFT:
            self._make_do(trouble)
        else:
            self._replace(trouble)
        if self._shipped:
            # Not to be tried again: a disk that spoils everything would keep us at it.
            SignatureDB._store.__wrapped__(self, self._shipped, _BUILTIN)

    def _replace(self, trouble: Exception) -> None:
        assert self.path is not None
        aside, moved = self._aside(), False
        try:
            with SharedLock(f"{self.path}.lock"):
                # Another Aegis may have noticed as well.  Then what is there by now is
                # its new database, and moving that would leave it without one.
                if _file_id(self.path) == self._file:
                    _move(self.path, aside)
                    moved = True
                self._open()
                if moved:
                    self._note("rescue", "1")
        except (OSError, sqlite3.DatabaseError) as exc:
            # On Windows, for as long as another program has it open.  Until then the
            # part that can be read is better than nothing.
            self._shut()
            with suppress(OSError, sqlite3.DatabaseError):
                if moved:                # nobody would ever look for what is left in it
                    _move(aside, self.path)
                self._open()
            raise sqlite3.DatabaseError(
                f"{self.path}: {trouble}; nie udało się zacząć nowej bazy: "
                f"{reason_pl(exc)}"
            ) from exc
        self.set_aside = aside

    def _aside(self) -> Path:
        """Where a damaged database goes."""
        assert self.path is not None
        return self.path.with_name(f"{self.path.stem}.uszkodzona{self.path.suffix}")

    def _rescue(self) -> None:
        """Take over from the database put aside whatever can still be read.

        Not only what cannot be downloaded again: until the next update nobody would be
        protected by the rest.  That there is something to be done is on record in the new
        one, so if we are interrupted at it, or there is no room, it is left to the next one.
        Two at the same time do each other no harm.  Whoever asks for something meanwhile gets
        his answer from what is there already.
        """
        if self.path is None or self._makeshift or not self._rescuing.acquire(blocking=False):
            return
        try:
            if self._ask("SELECT 1 FROM meta WHERE key='rescue'"):
                self._take_over(self._aside())
        finally:
            self._rescuing.release()

    def _take_over(self, aside: Path) -> None:
        moved: set[int] = set()                     # an indicator may be on several lists
        whole = True
        trouble: Exception | None = None
        try:
            if aside.is_file():
                self._claim(os.path.getsize(aside))
            rows = _legible(aside)
            while portion := list(islice(rows, _PORTION)):
                found = [_made_out(row) for row in portion if row is None or row[4] != _BUILTIN]
                sound = [row for row in found if row is not None]
                whole = whole and len(sound) == len(found)
                SignatureDB._store.__wrapped__(self, sound, None)
                moved.update(hash(row[:2]) for row in sound)
        except Exception as exc:  # noqa: BLE001 - it must not cost us the new database, too
            trouble = exc
        told = f"Baza sygnatur była uszkodzona, więc odłożono ją do pliku {aside} i zaczęto nową. "
        number = count_pl(len(moved), "wskaźnik", "wskaźniki", "wskaźników")
        if trouble is not None:
            told += (
                "Tego, co da się z niej odczytać, nie udało się jeszcze przenieść "
                f"({trouble}). Aegis spróbuje znowu przy następnym uruchomieniu."
            )
        elif whole:
            told += (
                f"Udało się przenieść wszystko, co w niej było: {number}." if moved else
                "Były w niej tylko wskaźniki wbudowane, więc nic nie przepadło."
            )
        elif moved:
            told += (
                f"Udało się przenieść {number}. Listy z internetu uzupełni najbliższa aktualizacja. "
                "Skrótów zbieranych z dnia na dzień (MalwareBazaar, ClamAV) może trochę brakować, "
                "a własne listy najlepiej zaimportować ponownie."
            )
        else:
            told += (
                "Nie dało się z niej niczego odczytać. Listy z internetu pobierze najbliższa "
                "aktualizacja, ale skróty zbierane z dnia na dzień (MalwareBazaar, ClamAV) "
                "przepadły, a własne listy trzeba zaimportować ponownie."
            )
        # A folder can be called anything, but SQLite takes nothing that is no valid UTF-8.
        told = told.encode("utf-8", "backslashreplace").decode("utf-8")
        self._hear(told)
        with suppress(sqlite3.Error):
            self._note("notice", told)
            if trouble is None:
                self._note("rescue", None)
        self._publish(EventType.LOG, told, level="warning")

    def _remedy(self, conn: sqlite3.Connection, trouble: sqlite3.DatabaseError) -> None:
        """Do something about *trouble* with *conn*, so that a second attempt makes sense.

        Raises *trouble* again if there is nothing to be done.
        """
        if "decode to UTF-8" in str(trouble):
            # A flipped bit in one text must not make every row around it unreadable.
            conn.text_factory = _decode_anything
            if self._readers is not None:
                self._readers.text_factory = _decode_anything
        elif _is_damaged(trouble):
            with self._lock:
                if self._conn is conn:             # otherwise another thread was faster
                    self._start_over(trouble)
            self._rescue()
        else:
            raise trouble

    def _hear(self, told: str | None) -> None:
        """Somebody, maybe another process, has something to say about a damaged database."""
        if told:
            self._aftermath, self._untold = told, True

    def _tell(self, notice: str) -> None:
        self._notice = notice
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
            if found and not self._makeshift:
                self._claim(2 * self._size()[0])                 # in the journal and in the file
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
            self._tidy()
        self._up_to_date = True
        self._notice = ""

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

    def _bump(self) -> None:
        """Record a mutation: move the version forward, and thus invalidate caches.

        Counts on from the stored value, not from memory: another process may
        have moved it, and two different states sharing one version string
        would defeat the scanner's result cache.
        """
        self._set_meta("revision", str(self._read_revision() + 1))
        self._set_meta("changed_at", repr(time.time()))

    def _set_meta(self, key: str, value: str) -> None:
        self._conn.execute(
            "INSERT INTO meta(key, value) VALUES(?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, value),
        )

    def _note(self, key: str, value: str | None) -> None:
        """Leave a note for whoever opens the database next, or take it away again."""
        with self._lock:
            self._check_open()
            with self._transaction() as run:
                if value is None:
                    run("DELETE FROM meta WHERE key=?", (key,))
                else:
                    self._set_meta(key, value)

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
            self._get_ready()
            try:
                with self._transaction() as run:
                    yield run
            except sqlite3.OperationalError as trouble:
                if self._is_full(trouble):
                    raise NoRoomError("dysk jest pełny") from trouble
                raise
            finally:
                self._tidy()

    def _must_last(self) -> None:
        """Changes to a copy in memory would be gone along with the program."""
        if self._makeshift:
            raise NoRoomError("dysk jest pełny")

    def _get_ready(self) -> None:
        """Before writing: is it still the same file, and does it have the present form?"""
        self._check_open()
        if self._makeshift:
            self._return_to_the_file()
        self._follow()
        if not self._up_to_date:
            self._prepare()

    def _read(self, look: Callable[[sqlite3.Connection], _T]) -> _T:
        """Let *look* have a connection, without waiting for whoever is writing."""
        self._check_open()
        readers = self._readers
        conn = readers.lend() if readers is not None else None
        if readers is not None and conn is not None:
            try:
                return look(conn)
            finally:
                readers.take_back(conn)
        with self._lock:                   # there is only the one that writes, as in memory
            self._check_open()
            return look(self._conn)

    def _ask(self, question: str, *about: Any) -> list[tuple[Any, ...]]:
        """All rows that answer *question*.  This runs for every file and every connection."""
        writer = self._conn
        try:
            return self._read(lambda conn: conn.execute(question, about).fetchall())
        except sqlite3.DatabaseError as trouble:
            self._remedy(writer, trouble)
        return self._read(lambda conn: conn.execute(question, about).fetchall())

    def _state(self) -> tuple[int, int]:
        """What everything that is cached was made from: which file, and which revision."""
        self._follow()
        stored = self._ask("SELECT value FROM meta WHERE key='revision'")
        try:
            self._revision = int(stored[0][0]) if stored else 0
        except ValueError:  # pragma: no cover - corrupted meta
            self._revision = 0
        return self._opened, self._revision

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
            self._must_last()
            known = run(
                "SELECT 1 FROM indicators WHERE kind=? AND value=?",
                (indicator.kind.value, indicator.value),
            ).fetchone()
            run(_UPSERT, _indicator_to_row(indicator))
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
        with self._lock:
            self._get_ready()
            seen = self._changes_elsewhere()
            changes = self._compare(rows, replacing)
            if not changes.write and not changes.gone:
                return changes.counts              # as a rule at the start: no need to queue up
            if replacing != _BUILTIN:              # that comes along at every start anyway
                self._must_last()
                need = self._needed_for(changes)
                if need >= _NOTHING_LEFT:
                    self._claim(need)
            with self._write() as run:
                if self._changes_elsewhere() != seen:
                    changes = self._compare(rows, replacing)      # another process was faster
                if replacing is not None and not rows:
                    run("DELETE FROM indicators WHERE source=?", (replacing,))
                else:
                    self._conn.executemany(
                        "DELETE FROM indicators WHERE kind=? AND value=? AND source=?",
                        ((*key, replacing) for key in changes.gone),
                    )
                self._conn.executemany(_UPSERT, changes.write)
                if any(changes.counts):
                    self._bump()
        return changes.counts

    def _changes_elsewhere(self) -> tuple[int, int]:
        """Something that is no longer the same once somebody else has written."""
        return self._opened, self._conn.execute("PRAGMA data_version").fetchone()[0]

    def _compare(self, rows: Sequence[tuple[Any, ...]], replacing: str | None) -> _Changes:
        """Find out what there is to be written, and what that means for whoever asks.

        Nothing if it is about something the product knows itself: its own row answers.
        """
        ask = self._conn.execute
        shipped = set(ask("SELECT kind, value FROM indicators WHERE source=?", (_BUILTIN,)))
        write: list[tuple[Any, ...]] = []
        growth = 0
        known: dict[tuple[str, str], bool] = {}        # what changes: did anybody list it before?
        for row in rows:
            key = row[:2]
            on_record = ask(_SAID, key).fetchall()
            if _said(row) in on_record:
                continue
            write.append(row)
            if not any(said[0] == row[4] for said in on_record):
                growth += _room_taken_by(row)
            if row[4] == _BUILTIN or key not in shipped:
                known.setdefault(key, bool(on_record))
        added = len(known) - sum(known.values())
        updated = len(known) - added
        gone: list[tuple[str, str]] = []
        removed = 0
        if replacing is not None:
            wanted = {row[:2] for row in rows}
            mine = ask("SELECT kind, value FROM indicators WHERE source=?", (replacing,))
            gone = [key for key in mine if key not in wanted]
            for key in gone:
                if replacing != _BUILTIN and key in shipped:
                    continue
                if len(ask(_SAID, key).fetchall()) > 1:
                    updated += 1                             # somebody else still lists it
                else:
                    removed += 1
        return _Changes(write, growth, gone, (added, updated, removed))

    @_on_sound_data
    def remove(self, kind: IndicatorKind, value: str) -> bool:
        """Delete one indicator, whoever lists it.  ``True`` if there was one."""
        probe = Indicator(kind=kind, value=value)  # reuse value normalisation
        with self._write() as run:
            self._must_last()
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
        self._check_open()
        places: list[tuple[str, str]] = []
        if url:
            places += [("url", candidate) for candidate in _url_variants(url)]
            host = host or _host_of(url)
        if host:
            places += [("domain", candidate) for candidate in _domain_parents(host)]
            if _looks_like_ipv4(host) and not ip:
                ip = host
        if ip:
            places.append(("ipv4", ip.strip().lower()))
        for kind, value in places:
            found = self._lookup_one(kind, value)
            if found and not _is_everybodys(found):        # it may be from before that filter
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
        for address, _host in readings:
            known = self._lookup_one("url", address)
            if known is not None:
                return address, known
        return None

    def _has(self, kind: str) -> bool:
        return bool(self._ask("SELECT 1 FROM indicators WHERE kind=? LIMIT 1", kind))

    def _lookup_one(self, kind: str, value: str) -> Indicator | None:
        if not value:
            return None
        rows = self._ask(_LOOKUP, kind, value)
        if rows:
            # Saved to a file, a certificate has the very digest it is listed with.
            rows = [row for row in rows if _NO_FILE not in str(row[5])]
        if not rows:
            return None
        row = rows[0] if len(rows) == 1 else _best(rows)
        return _row_to_indicator((kind, value, *row[2:]))

    def iter_indicators(self, kind: IndicatorKind | None = None) -> Iterator[Indicator]:
        """Stream indicators out of the database, each of them once."""
        for _indicator, rows in groupby(self._rows(kind), key=itemgetter(0, 1)):
            yield _row_to_indicator(_best(list(rows)))

    def _rows(self, kind: IndicatorKind | None = None) -> Iterator[tuple[Any, ...]]:
        """What every source says, sorted by kind, value and source, in batches.

        Not in one go, or the journal could not be emptied for as long as an export takes.
        A batch starts after the last row seen rather than at a count: an update in between
        must not make us skip any.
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
        writer = self._conn
        try:
            rows = self._read(lambda conn: conn.execute(
                f"SELECT {_COLUMNS} FROM indicators "
                "WHERE kind = ? AND (value, source) > (?, ?) ORDER BY value, source LIMIT ?",
                (kind, *last, _BATCH),
            ).fetchall())
            if any(row[0] != kind for row in rows):         # which SQLite does not notice
                raise sqlite3.DatabaseError("database disk image is malformed")
            return rows
        except sqlite3.DatabaseError as trouble:
            self._remedy(writer, trouble)
            if self._conn is not writer:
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
            now = self._state()
            cached = self._patterns
            if cached is not None and cached[0] == now:
                return cached[1]
            compiled, span = self._compile_patterns()
            # An update may have landed meanwhile.  Caching the older set then would
            # leave the new pattern unmatched until the next change.
            if self._state() == now:
                self._patterns, self._pattern_span = (now, compiled), span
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
    def count_of(self, source: str) -> int:
        """How many indicators *source* lists, whoever else may list them."""
        return int(self._ask("SELECT COUNT(*) FROM indicators WHERE source=?", source)[0][0])

    @_on_sound_data
    def stats(self) -> dict[str, Any]:
        """Counters for the GUI dashboard.

        What two sources list is one indicator in ``total`` and ``by_kind``, and one for
        each of them in ``by_source``.
        """
        by_kind, by_source = self._read(self._count)
        return {
            "total": sum(by_kind.values()),
            "by_kind": by_kind,
            "by_source": by_source,
            "version": self.version(),
            "path": str(self.path) if self.path else ":memory:",
        }

    @staticmethod
    def _count(conn: sqlite3.Connection) -> tuple[dict[str, int], dict[str, int]]:
        conn.execute("BEGIN")             # both of the same moment, whoever writes in between
        try:
            by_kind = conn.execute(
                "SELECT kind, COUNT(DISTINCT value) FROM indicators GROUP BY kind ORDER BY kind"
            ).fetchall()
            by_source = conn.execute(
                "SELECT source, COUNT(*) FROM indicators GROUP BY source ORDER BY COUNT(*) DESC"
            ).fetchall()
        finally:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
        return dict(by_kind), dict(by_source)

    def version(self) -> str:
        """Database version string, e.g. ``"2026.11.14.1532.7"``.

        Timestamp of the last mutation plus a revision counter.  The counter is
        what makes the string change even for two edits in the same minute,
        which the scanner's result cache relies on to invalidate itself.
        """
        self._follow()
        known = dict(self._ask("SELECT key, value FROM meta"))
        self._hear(known.get("notice"))
        revision = known.get("revision", 0)
        try:
            changed_at = time.localtime(float(known["changed_at"]))
        except (KeyError, ValueError, OverflowError):
            return f"0000.00.00.0000.{revision}"
        return f"{time.strftime('%Y.%m.%d.%H%M', changed_at)}.{revision}"

    def revision(self) -> int:
        """Monotonic mutation counter behind :meth:`version`."""
        return self._revision if self._closed else self._state()[1]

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
        opened = self._opened
        out.write(json.dumps(head)[:-1] + ', "indicators": [')
        count, before = 0, None
        for row in self._rows():
            out.write(",\n" if before else "\n")
            out.write(json.dumps(_row_to_indicator(row).to_dict()))
            count += row[:2] != before
            before = row[:2]
        out.write("\n]}\n")
        if self._opened != opened:                   # half of one, and half of another
            raise sqlite3.OperationalError("baza została w tym czasie zastąpiona nową")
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

        shipped = set(self._ask("SELECT kind, value FROM indicators WHERE source=?", _BUILTIN))
        wanted: list[Indicator] = []
        left_out, misspelt = 0, False
        for item in rows:
            try:
                indicator = respelled(Indicator.from_dict(item))
            except (KeyError, TypeError, ValueError):
                left_out += 1  # one bad row must not abort the import
                continue
            if not acceptable(indicator):
                left_out += 1
                misspelt = misspelt or indicator.kind is IndicatorKind.PATTERN
            elif indicator.source not in ("", _BUILTIN):
                wanted.append(indicator)
            elif indicator.key not in shipped:
                wanted.append(replace(indicator, source=_BY_HAND))
        if rows and left_out == len(rows):
            raise ValueError(
                f"w pliku nie ma ani jednego wskaźnika, który można przyjąć (wierszy: {left_out})"
                + ("; wzorzec to co najmniej cztery bajty zapisane szesnastkowo, na przykład "
                   "4d5a9000" if misspelt else "")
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
            self._patterns = None
            with suppress(sqlite3.Error):
                self._shut()

    def __len__(self) -> int:
        if self._closed:
            return 0
        rows = self._ask("SELECT COUNT(*) FROM (SELECT DISTINCT kind, value FROM indicators)")
        return int(rows[0][0])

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
