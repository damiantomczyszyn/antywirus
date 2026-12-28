"""Tests for aegis.core.signatures (the virus database)."""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import sqlite3
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace

import pytest

from aegis.core import signatures
from aegis.core.signatures import NoRoomError, PatternError, SignatureDB, compile_pattern
from aegis.models import Indicator, IndicatorKind, Severity

SHA = "a" * 64
SHA_B = "b" * 64
MD5 = "c" * 32
SHA1 = "d" * 40


@pytest.fixture()
def db():
    database = SignatureDB(None)
    yield database
    database.close()


def ind(kind: IndicatorKind, value: str, **kwargs) -> Indicator:
    return Indicator(kind=kind, value=value, **kwargs)


# --------------------------------------------------------------------------
# storage
# --------------------------------------------------------------------------
def test_memory_database_starts_empty(db: SignatureDB) -> None:
    assert len(db) == 0
    assert db.stats()["total"] == 0
    assert db.path is None


def test_add_reports_new_versus_update(db: SignatureDB) -> None:
    item = ind(IndicatorKind.SHA256, SHA, name="Test.A")
    assert db.add(item) is True
    assert db.add(item) is False
    assert len(db) == 1


def test_values_are_normalised_for_lookup(db: SignatureDB) -> None:
    db.add(ind(IndicatorKind.SHA256, SHA.upper(), name="Test.Upper"))
    assert db.lookup_hash(sha256=SHA.upper()) is not None
    assert db.lookup_hash(sha256=SHA) is not None
    assert db.lookup_hash(sha256="  " + SHA + " ") is not None


def test_lookup_hash_prefers_sha256_then_sha1_then_md5(db: SignatureDB) -> None:
    db.add(ind(IndicatorKind.MD5, MD5, name="Weak.Md5"))
    db.add(ind(IndicatorKind.SHA256, SHA, name="Strong.Sha256"))
    found = db.lookup_hash(sha256=SHA, sha1=SHA1, md5=MD5)
    assert found is not None and found.name == "Strong.Sha256"
    only_md5 = db.lookup_hash(sha256=SHA_B, md5=MD5)
    assert only_md5 is not None and only_md5.name == "Weak.Md5"


def test_lookup_hash_miss_and_empty_arguments(db: SignatureDB) -> None:
    db.add(ind(IndicatorKind.SHA256, SHA))
    assert db.lookup_hash(sha256=SHA_B) is None
    assert db.lookup_hash() is None
    assert db.lookup_hash(sha256="", md5=None) is None


def test_indicator_metadata_survives_a_roundtrip(db: SignatureDB) -> None:
    db.add(
        ind(
            IndicatorKind.SHA256,
            SHA,
            name="Sim.Family.Variant",
            severity=Severity.CRITICAL,
            source="feed-x",
            tags=("ransom", "pl"),
            description="Opis zagrożenia",
            added_at=1234.5,
        )
    )
    found = db.lookup_hash(sha256=SHA)
    assert found is not None
    assert found.name == "Sim.Family.Variant"
    assert found.severity is Severity.CRITICAL
    assert found.source == "feed-x"
    assert found.tags == ("ransom", "pl")
    assert found.description == "Opis zagrożenia"
    assert found.added_at == 1234.5


def test_remove(db: SignatureDB) -> None:
    db.add(ind(IndicatorKind.SHA256, SHA))
    assert db.remove(IndicatorKind.SHA256, SHA.upper()) is True   # normalised
    assert db.remove(IndicatorKind.SHA256, SHA) is False
    assert len(db) == 0


def test_clear_source(db: SignatureDB) -> None:
    db.add_many(
        [ind(IndicatorKind.SHA256, f"{n:064x}", source="feed") for n in range(5)]
        + [ind(IndicatorKind.SHA256, SHA, source="builtin")]
    )
    assert db.clear_source("feed") == 5
    assert db.clear_source("feed") == 0
    assert len(db) == 1


# --------------------------------------------------------------------------
# bulk import
# --------------------------------------------------------------------------
def test_add_many_counts_added_and_updated_honestly(db: SignatureDB) -> None:
    batch = [ind(IndicatorKind.SHA256, f"{n:064x}", name=f"T{n}", added_at=1.0) for n in range(50)]
    assert db.add_many(batch) == (50, 0)
    # Re-importing an unchanged feed is a no-op, not 50 "updates".
    assert db.add_many(batch) == (0, 0)
    changed = [
        ind(IndicatorKind.SHA256, f"{n:064x}", name=f"T{n}-v2", added_at=1.0) for n in range(5)
    ]
    assert db.add_many(changed) == (0, 5)
    assert db.lookup_hash(sha256=f"{0:064x}").name == "T0-v2"
    assert len(db) == 50


def test_add_many_deduplicates_within_the_batch(db: SignatureDB) -> None:
    same = [ind(IndicatorKind.SHA256, SHA, name="first"), ind(IndicatorKind.SHA256, SHA, name="last")]
    assert db.add_many(same) == (1, 0)
    assert len(db) == 1
    assert db.lookup_hash(sha256=SHA).name == "last"


def test_add_many_empty_is_free(db: SignatureDB) -> None:
    before = db.version()
    assert db.add_many([]) == (0, 0)
    assert db.version() == before


def test_add_many_is_fast_enough_for_a_real_feed(db: SignatureDB) -> None:
    """A row-at-a-time implementation takes minutes here; one transaction seconds."""
    import time

    batch = [ind(IndicatorKind.SHA256, f"{n:064x}", source="feed") for n in range(20000)]
    started = time.perf_counter()
    added, updated = db.add_many(batch)
    elapsed = time.perf_counter() - started
    assert (added, updated) == (20000, 0)
    assert elapsed < 10.0, f"add_many(20k) took {elapsed:.1f}s"


# --------------------------------------------------------------------------
# several sources, one indicator
# --------------------------------------------------------------------------
ADDRESS = "45.10.0.1"


def listed(source: str, name: str = "Feodo.C2", severity: Severity = Severity.MEDIUM, **kwargs):
    return ind(IndicatorKind.IPV4, ADDRESS, name=name, severity=severity, source=source, **kwargs)


def test_a_withdrawal_leaves_alone_what_others_still_list(db: SignatureDB) -> None:
    """The source updated last used to take the row over, and then to delete it."""
    db.sync_source("feodo_ipblocklist", [listed("feodo_ipblocklist", "Feodo.QakBot", Severity.HIGH)])
    db.sync_source("feodo_aggressive", [listed("feodo_aggressive")])
    assert db.lookup_network(ip=ADDRESS).name == "Feodo.QakBot"

    assert db.sync_source("feodo_aggressive", []) == (0, 1, 0), "wskaźnik został, zmienił się wpis"
    found = db.lookup_network(ip=ADDRESS)
    assert found is not None and found.source == "feodo_ipblocklist"
    assert db.sync_source("feodo_ipblocklist", []) == (0, 0, 1)
    assert db.lookup_network(ip=ADDRESS) is None and len(db) == 0


LISTINGS = [
    # what two sources say about the same thing, the one that should answer first
    (("a", "Feodo.QakBot", Severity.MEDIUM), ("b", "Feodo.C2", Severity.MEDIUM)),
    (("a", "ThreatFox.Cobalt.Strike", Severity.HIGH), ("b", "URLhaus.malware.download", Severity.HIGH)),
    (("a", "Emotet", Severity.HIGH), ("b", "Unnamed.Threat", Severity.HIGH)),
    (("a", "Feodo.C2", Severity.HIGH), ("b", "Feodo.QakBot", Severity.MEDIUM)),
    (("a", "ThreatFox.IOC", Severity.CRITICAL), ("b", "ClamAV.Win.Trojan.X", Severity.LOW)),
    # what ships with the product keeps its name and its tags whatever a list says
    (("builtin", "Wbudowana", Severity.LOW), ("b", "Zmyslona.Groza", Severity.CRITICAL)),
    # nothing to choose between them, but the answer must not change from day to day
    (("a", "Pierwsza.Nazwa", Severity.HIGH), ("b", "Druga.Nazwa", Severity.HIGH)),
]


@pytest.mark.parametrize("first, second", LISTINGS)
@pytest.mark.parametrize("order", [1, -1])
def test_the_gravest_and_most_telling_listing_answers(db: SignatureDB, first, second, order) -> None:
    for source, name, severity in (first, second)[::order]:
        db.sync_source(source, [listed(source, name, severity)])
    assert db.lookup_network(ip=ADDRESS).source == first[0]
    assert [i.source for i in db.iter_indicators()] == [first[0]]


def test_files_and_patterns_are_judged_the_same_way(db: SignatureDB) -> None:
    text = Indicator.pattern_from_text("ZLY-NAPIS")
    for source, name, tags in (("a", "Lista.Sample", ()), ("builtin", "Nasza.Nazwa", ("runnable",))):
        db.sync_source(
            source,
            [ind(IndicatorKind.MD5, MD5, name=name), ind(IndicatorKind.PATTERN, text, name=name, tags=tags)],
        )
    assert db.lookup_hash(md5=MD5).name == "Nasza.Nazwa"
    # The tag keeps the pattern away from documents, so no feed may take it off.
    assert [(i.name, i.tags) for i, _ in db.match_bytes(b"..ZLY-NAPIS..")] == [
        ("Nasza.Nazwa", ("runnable",))
    ]


def test_two_listings_are_still_one_indicator(tmp_path, db: SignatureDB) -> None:
    both = [ind(IndicatorKind.SHA256, f"{n:064x}", source=s) for s in "ab" for n in range(1500)]
    assert db.add_many(both) == (1500, 0)
    assert db.add_many(both) == (0, 0)
    assert db.add(ind(IndicatorKind.SHA256, f"{7:064x}", source="c")) is False
    assert len(db) == 1500 == sum(1 for _ in db.iter_indicators())
    stats = db.stats()
    assert stats["total"] == 1500 and stats["by_kind"] == {"sha256": 1500}
    assert stats["by_source"] == {"a": 1500, "b": 1500, "c": 1}
    assert db.count_of("a") == 1500 and db.count_of("nie ma takiego") == 0

    # A copy keeps who said what, or a later withdrawal would hit the wrong one.
    assert db.export_json(tmp_path / "kopia.json") == 1500
    with SignatureDB(None) as copy:
        assert copy.import_json(tmp_path / "kopia.json") == (1500, 0, 0)
        assert copy.stats()["by_source"] == stats["by_source"]
        assert copy.clear_source("a") == 0 and len(copy) == 1500
        assert copy.clear_source("b") == 1499 and len(copy) == 1


def test_an_unchanged_list_writes_nothing(db: SignatureDB) -> None:
    rows = [listed("a", added_at=1.0), ind(IndicatorKind.MD5, MD5, source="a", added_at=1.0)]
    db.sync_source("a", rows)
    before = db.version(), db._conn.total_changes                      # noqa: SLF001
    assert db.sync_source("a", [listed("a", added_at=2.0), rows[1]]) == (0, 0, 0)
    assert (db.version(), db._conn.total_changes) == before            # noqa: SLF001
    assert db.lookup_network(ip=ADDRESS).added_at == 1.0, "od kiedy go znamy"


# --------------------------------------------------------------------------
# databases of the previous version
# --------------------------------------------------------------------------
#: Word for word what the version before sources became part of the key wrote.
FORMER_SCHEMA = """
CREATE TABLE indicators (
    kind        TEXT NOT NULL,
    value       TEXT NOT NULL,
    name        TEXT NOT NULL DEFAULT 'Unnamed.Threat',
    severity    TEXT NOT NULL DEFAULT 'high',
    source      TEXT NOT NULL DEFAULT 'builtin',
    tags        TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    added_at    REAL NOT NULL DEFAULT 0,
    PRIMARY KEY (kind, value)
);
CREATE INDEX idx_indicators_value  ON indicators(value);
CREATE INDEX idx_indicators_source ON indicators(source);
CREATE TABLE meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
INSERT INTO meta VALUES('revision', '41');
INSERT INTO meta VALUES('changed_at', '1798168952.4209445');
"""
FORMER_ROWS = [
    ("ipv4", ADDRESS, "Feodo.QakBot", "high", "feodo_ipblocklist", "c2,network", "Serwer C2", 12.5),
    ("sha256", SHA, "Zażółć.Gęślą", "critical", "moje", "", "", 1.0),
    ("pattern", Indicator.pattern_from_text("STARY-WZORZEC"), "Stary", "high", "x", "nocase", "", 1.0),
    *(("md5", f"{n:032x}", f"M{n}", "low", "malwarebazaar_recent", "", "opis " * 20, 1.0) for n in range(1200)),
]


def former_database(path: Path) -> Path:
    with sqlite3.connect(path) as conn:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.executescript(FORMER_SCHEMA)
        conn.executemany("INSERT INTO indicators VALUES (?,?,?,?,?,?,?,?)", FORMER_ROWS)
    conn.close()
    return path


def rows_in(path: Path) -> list[tuple]:
    conn = sqlite3.connect(path)
    try:
        return sorted(conn.execute("SELECT * FROM indicators"))
    finally:
        conn.close()


def key_of(path: Path) -> list[str]:
    conn = sqlite3.connect(path)
    try:
        return [row[1] for row in conn.execute("PRAGMA table_info(indicators)") if row[5]]
    finally:
        conn.close()


def test_a_former_database_is_converted_when_opened(tmp_path) -> None:
    path = former_database(tmp_path / "s.db")
    with SignatureDB(path) as db:
        assert len(db) == len(FORMER_ROWS)
        assert db.revision() == 41, "treść ta sama, więc pamięć podręczna skanera zostaje"
        assert db.lookup_hash(sha256=SHA).name == "Zażółć.Gęślą"
        assert [i.name for i, _ in db.match_bytes(b"..stary-wzorzec..")] == ["Stary"]
        db.sync_source("feodo_aggressive", [listed("feodo_aggressive")])
        db.sync_source("feodo_aggressive", [])
        assert db.lookup_network(ip=ADDRESS).tags == ("c2", "network")
    assert rows_in(path) == sorted(FORMER_ROWS) and key_of(path) == ["kind", "value", "source"]
    with SignatureDB(path) as db:                      # and only once
        assert len(db) == len(FORMER_ROWS)


#: Dies at the Nth statement of the conversion, as abruptly as in a power cut.  With so
#: little memory to work in, half-finished pages have reached the disk by then.
MORTAL = """
import os, sqlite3, sys
from aegis.core.signatures import SignatureDB
connect, left = sqlite3.connect, int(sys.argv[2])

class Mortal(sqlite3.Connection):
    def execute(self, sql, *args):
        global left
        left -= self.in_transaction
        if left < 0:
            os._exit(9)
        return super().execute(sql, *args)

def feeble(*args, **kwargs):
    conn = connect(*args, factory=Mortal, **kwargs)
    conn.execute("PRAGMA cache_size=1")
    return conn

sqlite3.connect = feeble
SignatureDB(sys.argv[1]).close()
"""


def test_an_interrupted_conversion_loses_nothing(tmp_path) -> None:
    path = former_database(tmp_path / "s.db")
    for step in range(50):
        child = subprocess.run(
            [sys.executable, "-c", MORTAL, str(path), str(step)],
            cwd=Path(__file__).resolve().parents[1], timeout=30,
        )
        assert rows_in(path) == sorted(FORMER_ROWS), f"po śmierci w kroku {step}"
        if child.returncode == 0:
            break
        assert child.returncode == 9 and key_of(path) in (["kind", "value"], ["kind", "value", "source"])
    assert step >= 5, "przebudowa ma kilka kroków i każdy trzeba przeżyć"
    assert key_of(path) == ["kind", "value", "source"]
    with SignatureDB(path) as db:
        assert len(db) == len(FORMER_ROWS)


@pytest.fixture()
def pinched(monkeypatch):
    """Databases opened from now on have no room to grow - until ``.clear()``."""
    connect, limits = sqlite3.connect, ["full"]

    def open_pinched(path, *args, **kwargs):
        conn = connect(path, *args, **kwargs)
        if limits:
            pages = conn.execute("PRAGMA page_count").fetchone()[0]
            conn.execute(f"PRAGMA max_page_count={pages}")
        return conn

    monkeypatch.setattr(signatures.sqlite3, "connect", open_pinched)
    return limits


def test_without_room_to_convert_detection_goes_on(tmp_path, bus, pinched) -> None:
    """Rebuilding takes as much space again.  Whoever has none still wants protection."""
    path = former_database(tmp_path / "s.db")
    with SignatureDB(path, bus) as db:
        assert db.lookup_network(ip=ADDRESS).name == "Feodo.QakBot"
        assert len(db) == len(FORMER_ROWS) == sum(1 for _ in db.iter_indicators())
        assert db.match_bytes(b"STARY-WZORZEC") and db.stats()["by_source"]["x"] == 1
        with pytest.raises(sqlite3.OperationalError, match="full"):
            db.add_many([listed("feodo_aggressive")])
        db._conn.execute("PRAGMA max_page_count=1000000")               # noqa: SLF001
        assert db.add_many([listed("feodo_aggressive")]) == (0, 1), "miejsce się znalazło"
    assert any("przebudować" in event.message for event in bus.history())
    assert key_of(path) == ["kind", "value", "source"] and len(rows_in(path)) == len(FORMER_ROWS) + 1


def test_while_somebody_else_writes_the_conversion_waits(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(signatures, "_BUSY_TIMEOUT", 0.05)
    path = former_database(tmp_path / "s.db")
    other = sqlite3.connect(path, isolation_level=None)
    other.execute("BEGIN IMMEDIATE")
    with SignatureDB(path) as db:
        assert db.lookup_network(ip=ADDRESS)
        other.execute("ROLLBACK")
        assert db.clear_source("moje") == 1
        # Another Aegis had the same idea at the same time.
        with SignatureDB(path) as second:
            assert len(second) == len(db) == len(FORMER_ROWS) - 1
    other.close()


# --------------------------------------------------------------------------
# damaged databases, and those that only look like it
# --------------------------------------------------------------------------
KNOWN = f"{450:032x}"


def database(path: Path) -> Path:
    from aegis.intel.baseline import ensure_baseline

    with SignatureDB(path) as db:
        ensure_baseline(db)
        db.add_many(
            [ind(IndicatorKind.MD5, f"{n:032x}", source="feed", description="opis " * 10) for n in range(900)]
        )
    return path


def garbage(path: Path) -> None:
    path.write_bytes(b"to nie jest baza danych" * 300)


def cut_in_half(path: Path) -> None:
    path.write_bytes(path.read_bytes()[: path.stat().st_size // 2])


def no_beginning(path: Path) -> None:
    path.write_bytes(bytes(4096) + path.read_bytes()[4096:])


def pages_of(path: Path) -> list[bytes]:
    raw = path.read_bytes()
    return [raw[at : at + 4096] for at in range(0, len(raw), 4096)]


def spoil_pages(path: Path, concerned: Callable[[bytes], bool]) -> None:
    pages = pages_of(path)
    spoiled = [b"\xa5" * 4096 if n and concerned(page) else page for n, page in enumerate(pages)]
    assert spoiled != pages
    path.write_bytes(b"".join(spoiled))


def spoiled_index(path: Path) -> None:
    spoil_pages(path, lambda page: page[0] in (0x02, 0x0A))


def spoiled_row(path: Path) -> None:
    """One page in the middle.  That goes unnoticed when the program starts."""
    spoil_pages(path, lambda page: page[0] == 0x0D and KNOWN.encode() in page)


def odd_column(path: Path) -> None:
    path.write_bytes(path.read_bytes().replace(b"description", b"descr\xffption", 1))


def odd_format(path: Path) -> None:
    """One wrong byte in the header, for which SQLite has a different kind of error."""
    raw = path.read_bytes()
    path.write_bytes(raw[:47] + b"\x24" + raw[48:])


def for_a_later_version(path: Path) -> None:
    """Another one, with which everything can be read and nothing written."""
    raw = path.read_bytes()
    path.write_bytes(raw[:18] + b"\x03" + raw[19:])


NOTHING_LEFT, NOT_ALL = "Nie dało się z niej niczego odczytać", "najlepiej zaimportować ponownie"
ALL_OF_IT = "wszystko, co w niej było: 900 wskaźników."


@pytest.mark.parametrize(
    "damage, least, most, said",
    [
        (garbage, 0, 0, NOTHING_LEFT),
        (no_beginning, 0, 0, NOTHING_LEFT),
        (cut_in_half, 100, 800, NOT_ALL),
        (spoiled_index, 900, 900, ALL_OF_IT),
        (odd_column, 900, 900, ALL_OF_IT),
        (odd_format, 0, 0, NOTHING_LEFT),
        (for_a_later_version, 900, 900, ALL_OF_IT),
    ],
)
def test_a_damaged_database_is_put_aside(tmp_path, bus, damage, least, most, said) -> None:
    """It used to switch off scanning, protection and updates until somebody had the idea
    to delete the file, whose name nobody told them."""
    path = database(tmp_path / "signatures.db")
    damage(path)
    wreck = path.read_bytes()
    with SignatureDB(path, bus) as db:
        assert db.set_aside == tmp_path / "signatures.uszkodzona.db"
        assert db.set_aside.read_bytes() == wreck
        assert least <= len(db) <= most and bool(db.lookup_hash(md5=f"{0:032x}")) == bool(least)
        assert db.add(ind(IndicatorKind.MD5, MD5))
        assert str(db.set_aside) in db.notice and said in db.notice
        warnings = [event.message for event in bus.history() if event.level == "warning"]
        assert warnings == [db.notice]
        db.notice_seen()
    with SignatureDB(path) as db:
        assert db.lookup_hash(md5=MD5) and not db.notice, "drugi raz nie ma o czym mówić"


@pytest.mark.parametrize("first", ["file", "walk", "list", "row"])
def test_damage_that_shows_later_is_dealt_with_on_the_spot(tmp_path, bus, first: str) -> None:
    from aegis.intel.baseline import SIM_MARKERS, ensure_baseline

    path = database(tmp_path / "s.db")
    spoiled_row(path)
    with SignatureDB(path, bus) as db:
        ensure_baseline(db)
        shipped, identity = db.count_of("builtin"), db.identity
        assert not db.set_aside and db.lookup_hash(md5="f" * 32) is None
        if first == "file":
            assert db.lookup_hash(md5=KNOWN) is None
        elif first == "walk":
            # Half of the rows must not pass for all of them.
            with pytest.raises(sqlite3.DatabaseError):
                list(db.iter_indicators())
            assert 850 < len(list(db.iter_indicators())) == len(db) < 900 + shipped
        elif first == "list":
            added, _updated, removed = db.sync_source("feed", [ind(IndicatorKind.MD5, KNOWN)])
            assert added == 1 and removed > 850, "co się dało, było już przeniesione"
            assert db.lookup_hash(md5=KNOWN).source == "feed"
        else:
            assert db.add(ind(IndicatorKind.MD5, KNOWN, source="feed")) is True
        assert db.match_bytes(next(iter(SIM_MARKERS)).encode()), "ochrona działa dalej"
        assert db.set_aside and db.identity != identity
        assert db.count_of("builtin") == shipped == 18
    assert sum("uszkodzona" in event.message for event in bus.history()) == 1


def test_a_replaced_database_is_not_put_aside_by_the_next_one(tmp_path) -> None:
    """The window and the terminal both have the damaged file open."""
    path = database(tmp_path / "s.db")
    spoiled_row(path)
    with SignatureDB(path) as window, SignatureDB(path) as terminal:
        assert window.lookup_hash(md5=KNOWN) is None
        window.add(ind(IndicatorKind.SHA256, SHA, source="moje"))
        wreck = window.set_aside.read_bytes()
        assert terminal.lookup_hash(md5=KNOWN) is None
        assert terminal.lookup_hash(sha256=SHA), "to baza, którą właśnie założyło okno"
        assert terminal.identity == window.identity and terminal.set_aside
        assert window.set_aside.read_bytes() == wreck


@pytest.mark.parametrize(
    "damage",
    ["ALTER TABLE indicators RENAME COLUMN description TO descriptiin", "DROP TABLE meta",
     "ALTER TABLE indicators RENAME TO indicatorr", "ALTER TABLE meta RENAME COLUMN value TO vblue"],
)
def test_tables_that_are_not_ours_count_as_damage(tmp_path, damage: str) -> None:
    """A single flipped bit is enough.  Every query failed from then on."""
    path = database(tmp_path / "s.db")
    with contextlib.closing(sqlite3.connect(path)) as conn, conn:
        conn.execute(damage)
    with SignatureDB(path) as db:
        assert db.set_aside and db.add(ind(IndicatorKind.MD5, MD5))


def test_one_unreadable_row_does_not_stop_the_others(tmp_path) -> None:
    """Neither the scan of files that have nothing to do with it, nor an export."""
    path = tmp_path / "s.db"
    text = Indicator.pattern_from_text("ZLY-NAPIS")
    with SignatureDB(path) as db:
        db.add_many([ind(IndicatorKind.PATTERN, text), ind(IndicatorKind.MD5, MD5, name="Zla.Nazwa"),
                     ind(IndicatorKind.URL, "http://zly.example/a"), ind(IndicatorKind.SHA256, SHA)])
        db.add(listed("a"))
        db.add(listed("b", severity=Severity.HIGH))
    with contextlib.closing(sqlite3.connect(path)) as conn, conn:
        conn.execute("UPDATE indicators SET value=CAST(x'68ff74' AS TEXT) WHERE kind='url'")
        conn.execute("UPDATE indicators SET name=CAST(x'5a6cff' AS TEXT), severity='hig(' WHERE kind='md5'")
        conn.execute("UPDATE indicators SET severity='x' WHERE source='a'")
    with SignatureDB(path) as db:
        assert db.match_bytes(b"ZLY-NAPIS") and db.lookup_hash(sha256=SHA)
        assert db.lookup_hash(md5=MD5).severity is Severity.HIGH
        assert db.lookup_network(ip=ADDRESS).severity is Severity.HIGH
        assert db.export_json(tmp_path / "kopia.json") == 5 == len(list(db.iter_indicators()))
        assert db.set_aside is None


@pytest.mark.skipif(os.name == "nt", reason="Windows nie przeniesie otwartego pliku")
def test_the_journal_of_a_damaged_database_goes_with_it(tmp_path) -> None:
    """SQLite would apply it to whatever it finds under that name."""
    path = database(tmp_path / "s.db")
    crashed = tmp_path / "crashed"
    crashed.mkdir()
    with SignatureDB(path) as db:
        db.add_many([ind(IndicatorKind.SHA256, f"{n:064x}", source="feed") for n in range(300)])
        for part in tmp_path.glob("s.db*"):
            (crashed / part.name).write_bytes(part.read_bytes())
    raw = (crashed / "s.db").read_bytes()
    (crashed / "s.db").write_bytes(raw[:4096] + b"\xa5" * (len(raw) - 4096))
    other = sqlite3.connect(crashed / "s.db")          # so that it is not merged on closing
    assert other.execute("SELECT COUNT(*) FROM sqlite_master").fetchone()[0]
    with SignatureDB(crashed / "s.db") as db:
        assert db.count_of("builtin") == 0 and db.lookup_hash(sha256=f"{299:064x}"), "z dziennika"
        assert db.add(ind(IndicatorKind.MD5, MD5))
        assert db._conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"     # noqa: SLF001
        assert (crashed / "s.uszkodzona.db-wal").stat().st_size > 0
    other.close()


def spoil_an_index_page(path: Path) -> None:
    """One page, and it is noticed on opening, but nothing that is in the table is lost."""
    first = next(page for page in pages_of(path) if page[0] in (0x02, 0x0A))
    spoil_pages(path, lambda page: page == first)


def everything_in(db: SignatureDB) -> set[tuple]:
    return set(db._rows())                                             # noqa: SLF001


@pytest.mark.parametrize("form", ["present", "former"])
def test_what_can_be_read_of_a_damaged_database_is_taken_over(tmp_path, form: str) -> None:
    """Hashes collected day by day cannot be downloaded again, nor can the user's own list."""
    path = tmp_path / "s.db"
    if form == "former":
        former_database(path)
        before = {(*row,) for row in FORMER_ROWS}
    else:
        with SignatureDB(path) as db:
            db.add_many([
                *many(600, "malwarebazaar_recent"), *many(5, "threatfox_recent"),
                ind(IndicatorKind.SHA256, SHA, name="Zażółć.Gęślą", severity=Severity.CRITICAL,
                    source="import", tags=("moje", "exe"), description="z poczty", added_at=12.5),
                listed("feodo_ipblocklist", added_at=3.0),
            ])
            before = everything_in(db)
            db.add(ind(IndicatorKind.PATTERN, NEEDLE, name="Dawny.Wbudowany"))
    spoil_an_index_page(path)
    with SignatureDB(path) as db:
        assert db.set_aside and everything_in(db) == before, "a wbudowane przychodzą z programem"
        assert db.lookup_hash(sha256=SHA).name == "Zażółć.Gęślą"
        number = "1203 wskaźniki" if form == "former" else "602 wskaźniki"
        assert f"Udało się przenieść wszystko, co w niej było: {number}." in db.notice
    left = {place.name for place in tmp_path.iterdir()}
    assert left == {"s.db", "s.db.lock", "s.uszkodzona.db"}


BAD_PAGES = [{0}, {5}, {-1}, {3, 5}, {3, 4, 5, 9}, {0, 7, -1}, {-3, -2, -1}]
MOST_PAGES = set(range(2, 40)) - {20}


@pytest.mark.parametrize(
    "bad, gap",
    [*((bad, gap) for bad in BAD_PAGES for gap in (0, 1_000_000)), (MOST_PAGES, 0), (MOST_PAGES, 1_000)],
)
def test_a_bad_page_costs_no_more_than_what_is_on_it(tmp_path, bad: set[int], gap: int) -> None:
    """Wherever it is, and also where most of the rows there used to be are long gone."""
    path = tmp_path / "s.db"
    with SignatureDB(path) as db:
        db._conn.executemany(                                          # noqa: SLF001
            "INSERT INTO indicators(rowid, kind, value, name, source, description, added_at) "
            "VALUES (?, 'md5', ?, 'X', 'malwarebazaar_recent', ?, 1.0)",
            ((n + 1 + n // 300 * gap, f"{n:032x}", "opis " * 10) for n in range(2000)),
        )
    pages = pages_of(path)
    on_page = {
        n: set(re.findall(rb"md5([0-9a-f]{32})X", page)) for n, page in enumerate(pages) if page[0] == 0x0D
    }
    in_turn = sorted((n for n, rows in on_page.items() if rows), key=lambda n: min(on_page[n]))
    assert len(in_turn) > 45 and sum(map(len, on_page.values())) == 2000
    spoiled = {in_turn[n] for n in bad}
    path.write_bytes(b"".join(b"\xa5" * 4096 if n in spoiled else page for n, page in enumerate(pages)))

    lost = {value.decode() for n in spoiled for value in on_page[n]}
    with SignatureDB(path) as db:
        with contextlib.suppress(sqlite3.DatabaseError):
            list(db.iter_indicators())
        left = {row.value for row in db.iter_indicators()}
        assert db.set_aside and left == {f"{n:032x}" for n in range(2000)} - lost
        assert NOT_ALL in db.notice and f"przenieść {len(left)} " in db.notice


def test_nonsense_is_not_taken_over(tmp_path) -> None:
    path = tmp_path / "s.db"
    with SignatureDB(path) as db:
        db.add_many(many(300, "malwarebazaar_recent"))
        db.add_many([ind(IndicatorKind.MD5, f"{n:032x}", source="import") for n in range(5)])
        for n, wrong in enumerate((
            "value = CAST(x'61ff' AS TEXT)", "value = x'0011'", "value = 'krótki'", "kind = 'md6'",
            "source = CAST(x'6dff' AS TEXT)",
        )):
            db._conn.execute(f"UPDATE indicators SET {wrong} WHERE value = ?", (f"{n:032x}",))   # noqa: SLF001
    spoil_an_index_page(path)
    with SignatureDB(path) as db:
        assert len(db) == 300 == len(list(db.iter_indicators())) and db.count_of("import") == 0
        assert NOT_ALL in db.notice


def test_a_database_with_nothing_of_its_own_is_no_loss(tmp_path) -> None:
    from aegis.intel.baseline import ensure_baseline

    path = tmp_path / "s.db"
    with SignatureDB(path) as db:
        ensure_baseline(db)
    spoil_an_index_page(path)
    with SignatureDB(path) as db:
        assert db.set_aside and "tylko wskaźniki wbudowane, więc nic nie przepadło" in db.notice


def test_what_has_not_been_taken_over_yet_is_left_to_the_next_one(tmp_path, monkeypatch) -> None:
    """Ended in the middle of it, or switched off."""
    monkeypatch.setattr(signatures, "_PORTION", 200)
    path = database(tmp_path / "s.db")
    spoil_an_index_page(path)
    genuine, turns = signatures._made_out, iter(range(500))            # noqa: SLF001

    def interrupted(row):
        if next(turns, None) is None:
            raise KeyboardInterrupt
        return genuine(row)

    monkeypatch.setattr(signatures, "_made_out", interrupted)
    with pytest.raises(KeyboardInterrupt):
        SignatureDB(path)
    monkeypatch.setattr(signatures, "_made_out", genuine)
    with SignatureDB(path) as db:
        assert db.set_aside is None and len(db) == 900
        assert ALL_OF_IT in db.notice
        db.clear_source("feed")
    with SignatureDB(path) as db:
        assert len(db) == 0, "i na tym koniec"


def test_trouble_with_what_is_left_does_not_cost_the_new_database(tmp_path, monkeypatch) -> None:
    """There can be anything in a damaged file.  The program would not start any more, neither
    this time nor the next."""
    path = database(tmp_path / "s.db")
    spoil_an_index_page(path)

    def surprised(aside: Path) -> None:
        raise RuntimeError("tego nikt nie przewidział")

    with monkeypatch.context() as patched:
        patched.setattr(signatures, "_legible", surprised)
        with SignatureDB(path) as db:
            assert db.set_aside and db.add(ind(IndicatorKind.MD5, MD5)) and db.lookup_hash(md5=MD5)
            assert "nie udało się jeszcze przenieść (tego nikt nie przewidział)" in db.notice
    with SignatureDB(path) as db:
        assert len(db) == 901 and ALL_OF_IT in db.notice


@pytest.mark.skipif(os.name == "nt", reason="Windows nie zna takich nazw")
def test_a_damaged_database_in_a_place_with_odd_letters(tmp_path) -> None:
    """Where it has gone is written down for the next one, and is no valid UTF-8."""
    path = database(tmp_path / os.fsdecode(b"\xb3\xb1cza") / "s.db")
    spoil_an_index_page(path)
    for _turn in range(2):
        with SignatureDB(path) as db:
            assert len(db) == 900 and ALL_OF_IT in db.notice
            assert "/\\udcb3\\udcb1cza/s.uszkodzona.db i zaczęto" in db.notice


def test_a_single_wrong_letter_does_not_put_an_end_to_everything(tmp_path) -> None:
    """What SQLite found was a "pattSrn".  Not one file was checked any more, nor could the
    database be exported, ever."""
    path, content = tmp_path / "s.db", b"IGLA-W-STOGU \xc0\xff\xee\x00\x11\xff"
    with SignatureDB(path) as db:
        db.add_many(
            [ind(IndicatorKind.PATTERN, value, source="import") for value in (NEEDLE, "c0ffee00??ff")]
        )
        found = db.match_bytes(content)
        assert len(found) == 2
    pages = pages_of(path)
    [concerned] = [n for n, page in enumerate(pages) if page[0] == 0x0A and b"pattern" in page]
    pages[concerned] = pages[concerned].replace(b"pattern", b"pattSrn", 1)
    damaged, copy = b"".join(pages), tmp_path / "kopia.json"
    path.write_bytes(damaged)
    with SignatureDB(path) as db:
        assert db.match_bytes(content) == found
        assert db.set_aside and "wszystko, co w niej było: 2 wskaźniki." in db.notice
    path.write_bytes(damaged)
    copy.write_text("dawna")
    with SignatureDB(path) as db:
        with pytest.raises(sqlite3.DatabaseError, match="malformed"):
            db.export_json(copy)
        assert copy.read_text() == "dawna" and db.set_aside
        assert db.export_json(copy) == 2, "ale za drugim razem"


@pytest.mark.parametrize(
    "wrong",
    ["name = CAST(name AS BLOB)", "tags = x'00ff'", "description = x'0011'", "added_at = 'wczoraj'"],
)
def test_a_cell_that_makes_no_sense_costs_no_more_than_itself(tmp_path, wrong: str) -> None:
    """A single wrong bit makes something else of a text, and every export failed."""
    path, name = tmp_path / "s.db", "Moje.Wlasne"
    with SignatureDB(path) as db:
        db.add_many([ind(IndicatorKind.SHA256, SHA, name=name, source=s) for s in ("feed", "import")])
        db._conn.execute(f"UPDATE indicators SET {wrong}")                             # noqa: SLF001
        assert db.lookup_hash(sha256=SHA).name == name
        assert db.export_json(tmp_path / "kopia.json") == 1
        assert [found.name for found in db.iter_indicators()] == [name]
    spoil_an_index_page(path)
    with SignatureDB(path) as db:
        assert db.set_aside and db.lookup_hash(sha256=SHA).name == name and db.count_of("import") == 1


def test_two_at_a_time_take_it_over_without_harm(tmp_path, monkeypatch) -> None:
    """A command in the terminal while the window is at it.  Neither says that there was nothing."""
    monkeypatch.setattr(signatures, "_PORTION", 200)
    path, legible, told = database(tmp_path / "s.db"), signatures._legible, []     # noqa: SLF001

    def slowly(aside):
        for n, row in enumerate(legible(aside)):
            if n == 450 and not told:
                told.append("")
                with SignatureDB(path) as terminal:
                    told[0] = terminal.notice
                    assert len(terminal) == 900
            yield row

    spoil_an_index_page(path)
    monkeypatch.setattr(signatures, "_legible", slowly)
    with SignatureDB(path) as window:
        assert len(window) == 900 and window.notice == told[0]
        assert "900 wskaźników" in window.notice


def test_without_room_for_it_what_can_be_read_stays_where_it_is(tmp_path, room) -> None:
    path = tmp_path / "s.db"
    with SignatureDB(path) as db:
        db.add_many(many(3_000, "malwarebazaar_recent"))
    spoil_an_index_page(path)
    room.free = 1100 << 10
    for _attempt in range(2):
        with SignatureDB(path) as db:
            assert len(db) == 0 and "za mało miejsca na dysku" in db.notice
            assert "przy następnym uruchomieniu" in db.notice and "przepadł" not in db.notice
            db.notice_seen()
    room.free = 1 << 30
    with SignatureDB(path) as db:
        assert len(db) == 3_000 and "3000 wskaźników" in db.notice


@pytest.mark.parametrize("found", ["on opening", "later"])
def test_a_damaged_database_on_a_full_disk_is_seen_to_when_there_is_room(
    tmp_path, bus, room, monkeypatch, found: str
) -> None:
    """There was no scanner and no protection until then, and afterwards everything was gone."""
    from aegis.intel.baseline import SIM_MARKERS, ensure_baseline

    monkeypatch.setattr(signatures, "_LOOK_AGAIN", 0.0)
    path = database(tmp_path / "s.db")
    (spoil_an_index_page if found == "on opening" else spoiled_row)(path)
    wreck = path.read_bytes()
    room.free = 0
    with SignatureDB(path, bus) as db:
        ensure_baseline(db)
        assert db.lookup_hash(md5=KNOWN) is None
        assert db.match_bytes(next(iter(SIM_MARKERS)).encode()) and db.count_of("builtin") == 18
        assert "uszkodzona, a dysk pełny" in db.notice and db.notice in [e.message for e in bus.history()]
        assert not list(tmp_path.glob("*uszkodzona*")) and path.read_bytes() == wreck
        with pytest.raises(NoRoomError):
            db.add(ind(IndicatorKind.MD5, MD5, source="moje"))
        room.free = 1 << 30
        assert db.add(ind(IndicatorKind.MD5, MD5, source="moje"))
        assert bool(db.lookup_hash(md5=KNOWN)) == (found == "on opening")
        assert len(db) > 880 and db.count_of("builtin") == 18 and "pełny" not in db.notice
        assert db.set_aside and str(db.set_aside) in db.notice
    with SignatureDB(path) as db:
        assert len(db) > 880 and db.lookup_hash(md5=MD5)


def test_if_no_new_database_can_be_begun_the_damaged_one_stays(tmp_path, monkeypatch) -> None:
    """Moved away for good, nobody would ever look again for what is left in it."""
    path = database(tmp_path / "s.db")
    spoil_an_index_page(path)
    wreck, genuine = path.read_bytes(), SignatureDB._prepare           # noqa: SLF001
    troubles = iter([None, sqlite3.OperationalError("database or disk is full")])

    def in_need_of_room(self):
        if trouble := next(troubles, None):
            raise trouble
        genuine(self)

    monkeypatch.setattr(SignatureDB, "_prepare", in_need_of_room)
    with pytest.raises(sqlite3.DatabaseError, match="full"):
        SignatureDB(path)
    assert path.exists() and path.read_bytes() == wreck
    with SignatureDB(path) as db:
        assert len(db) == 900 and db.set_aside.read_bytes() == wreck


def test_what_became_of_a_damaged_database_is_told_until_somebody_has_read_it(tmp_path) -> None:
    """The first to find out may be a job whose output nobody reads.  Only it knew."""
    path = database(tmp_path / "s.db")
    with SignatureDB(path) as window:
        assert window.version() and not window.notice
        spoil_an_index_page(path)
        with SignatureDB(path) as job:
            told = job.notice
            assert str(job.set_aside) in told
        if os.name != "nt":
            assert window.version() and window.notice == told, "okno dowiaduje się w trakcie pracy"
    with SignatureDB(path) as window, SignatureDB(path) as terminal:
        assert window.notice == terminal.notice == told
        window.notice_seen()
        assert window.version() and window.notice == told, "samo mówi o tym dalej"
        with SignatureDB(path) as later:
            assert later.version() and later.notice == ""
        terminal.notice_seen()
    with SignatureDB(path) as db:
        assert db.notice == "" and len(db) == 900


def test_that_it_has_been_read_is_not_waited_for(tmp_path) -> None:
    """The window says so in passing, and must not freeze because an update is being stored."""
    path = database(tmp_path / "s.db")
    spoil_an_index_page(path)
    with SignatureDB(path) as window, SignatureDB(path) as other:
        with other._write():                                           # noqa: SLF001
            begun = time.monotonic()
            window.notice_seen()
            assert time.monotonic() - begun < 1
        with SignatureDB(path) as later:
            assert later.notice, "nie udało się tego zapisać"
        window.notice_seen()
        with SignatureDB(path) as later:
            assert later.notice == ""


TROUBLES = {
    "database is locked": "somebody else is writing",
    "unable to open database file": "no right to",
    "attempt to write a readonly database": "nor to write",
    "database or disk is full": "no room",
    "disk I/O error": "a network drive that is gone",
}


@pytest.mark.parametrize("trouble", TROUBLES)
def test_a_database_out_of_reach_is_not_a_damaged_one(tmp_path, monkeypatch, trouble: str) -> None:
    path = database(tmp_path / "s.db")
    before = path.read_bytes()

    def refuse(self, *args):
        raise sqlite3.OperationalError(trouble)

    monkeypatch.setattr(SignatureDB, "_key", refuse)
    with pytest.raises(sqlite3.OperationalError, match=trouble) as failure:
        SignatureDB(path)
    assert str(path) in str(failure.value), "użytkownik ma wiedzieć, o który plik chodzi"
    monkeypatch.undo()
    assert path.read_bytes() == before and not list(tmp_path.glob("*uszkodzona*"))
    with SignatureDB(path) as db:
        monkeypatch.setattr(db, "_lookup_one", refuse)
        with pytest.raises(sqlite3.OperationalError):
            db.lookup_hash(md5=KNOWN)
        monkeypatch.undo()
        assert db.lookup_hash(md5=KNOWN) and db.set_aside is None


def test_a_locked_database_is_left_alone(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(signatures, "_BUSY_TIMEOUT", 0.05)
    path = database(tmp_path / "s.db")
    other = sqlite3.connect(path, isolation_level=None)
    other.execute("PRAGMA journal_mode=DELETE")
    other.execute("BEGIN EXCLUSIVE")
    with pytest.raises(sqlite3.OperationalError, match="locked"):
        SignatureDB(path)
    other.close()
    with SignatureDB(path) as db:
        assert db.lookup_hash(md5=KNOWN)


def test_an_export_from_a_damaged_database_does_not_replace_the_former_copy(tmp_path) -> None:
    """With what is left in the new one, the user would lose the last good copy as well."""
    path = database(tmp_path / "s.db")
    copy = tmp_path / "kopia.json"
    copy.write_text("dobra kopia sprzed tygodnia")
    spoiled_row(path)
    with SignatureDB(path) as db:
        with pytest.raises(sqlite3.DatabaseError):
            db.export_json(copy)
        assert copy.read_text() == "dobra kopia sprzed tygodnia"
        assert db.set_aside, "a baza już jest nowa"
        (tmp_path / "moje.json").write_text(json.dumps([GOOD]))
        assert db.import_json(tmp_path / "moje.json") == (1, 0, 0)


def refuse_to_move(*args: object) -> None:
    raise PermissionError(13, "Permission denied")


def test_a_damaged_file_that_cannot_be_moved_is_named(tmp_path, monkeypatch) -> None:
    """Windows does not rename what another program has open."""
    path = database(tmp_path / "s.db")
    garbage(path)
    monkeypatch.setattr(signatures.os, "replace", refuse_to_move)
    with pytest.raises(sqlite3.DatabaseError, match="not a database") as failure:
        SignatureDB(path)
    assert str(path) in str(failure.value)


def test_until_it_can_be_moved_the_sound_part_is_of_use(tmp_path, monkeypatch) -> None:
    path = database(tmp_path / "s.db")
    spoiled_row(path)
    with SignatureDB(path) as db:
        monkeypatch.setattr(signatures.os, "replace", refuse_to_move)
        with pytest.raises(sqlite3.DatabaseError, match="brak uprawnień"):
            db.lookup_hash(md5=KNOWN)
        assert db.lookup_hash(md5=f"{1:032x}") and not db.set_aside
        monkeypatch.undo()
        assert db.lookup_hash(md5=KNOWN) is None and db.set_aside


def test_without_room_for_a_new_database_the_file_is_named(tmp_path, monkeypatch) -> None:
    path = database(tmp_path / "s.db")
    garbage(path)
    genuine = SignatureDB._prepare                                     # noqa: SLF001

    def full(self):
        genuine(self)                                  # finds the damage, the first time
        raise sqlite3.OperationalError("database or disk is full")

    monkeypatch.setattr(SignatureDB, "_prepare", full)
    monkeypatch.setattr(SignatureDB, "_key", lambda self: [])
    with pytest.raises(sqlite3.DatabaseError, match="full") as failure:
        SignatureDB(path)
    assert str(path) in str(failure.value)


def test_a_disk_that_spoils_everything_is_not_tried_for_ever(tmp_path, monkeypatch) -> None:
    from aegis.intel.baseline import ensure_baseline

    with SignatureDB(database(tmp_path / "s.db")) as db:
        ensure_baseline(db)

        def spoiled(self):
            raise sqlite3.DatabaseError("database disk image is malformed")

        monkeypatch.setattr(SignatureDB, "_write", spoiled)
        with pytest.raises(sqlite3.DatabaseError, match="malformed"):
            db.add_many([ind(IndicatorKind.MD5, MD5)])


# --------------------------------------------------------------------------
# little room on the disk, or none
# --------------------------------------------------------------------------
#: Run by itself, because it takes away from the whole process the right to write a single
#: byte - or, where that is allowed, on a small disk of its own that is really full.
ON_A_FULL_DISK = """
import collections, os, resource, shutil, sqlite3, subprocess, sys
from aegis.core import signatures
from aegis.core.signatures import NoRoomError, SignatureDB
from aegis.intel.baseline import SIM_MARKERS, ensure_baseline
from aegis.models import Indicator, IndicatorKind

folder, way, journal = sys.argv[1:4]
path = folder + "/s.db"
if way == "real":
    os.makedirs(folder, exist_ok=True)
    subprocess.run(["mount", "-t", "tmpfs", "-o", "size=3m", "tmpfs", folder], check=True)

def rows(first, last):
    return [Indicator(IndicatorKind.MD5, f"{n:032x}", source="a", added_at=1.0) for n in range(first, last)]

if journal != "no database":
    with SignatureDB(path) as db:
        ensure_baseline(db)
        db.add_many(rows(0, 500))
if journal == "full":
    subprocess.run([sys.executable, "-c", sys.argv[4], path])
    os.unlink(path + "-shm")
    assert os.path.getsize(path + "-wal") > 0

genuine, limits = shutil.disk_usage, resource.getrlimit(resource.RLIMIT_FSIZE)
if way == "real":
    with open(folder + "/zapychacz", "wb", 0) as ballast:
        for size in (65536, 1):
            try:
                while True:
                    ballast.write(bytes(size))
            except OSError:
                pass
    assert genuine(folder).free == 0
else:
    Usage = collections.namedtuple("usage", "total used free")
    shutil.disk_usage = lambda place: Usage(3 << 20, 3 << 20, 0)
    resource.setrlimit(resource.RLIMIT_FSIZE, (0, limits[1]))

with SignatureDB(path) as db:
    known = "nowy" if journal == "full" else f"{7:032x}"
    ensure_baseline(db)                                        # nothing new, or for now only
    assert db.match_bytes(next(iter(SIM_MARKERS)).encode()), "wzorce"
    assert db.count_of("builtin") == 18 and db.version() and db.stats()["total"] == len(db)
    if journal != "no database":
        assert db.lookup_hash(md5=known), "baza, ktora jest"
        assert db.count_of("a") == (1 if journal == "full" else 500)
    assert "pe\u0142ny" in db.notice, db.notice
    before = sorted(os.listdir(folder))
    for change in (lambda: db.add_many(rows(900, 905)), lambda: db.add(rows(900, 901)[0]),
                   lambda: db.clear_source("a") if journal != "no database" else db.add(rows(1, 2)[0])):
        try:
            change()
        except NoRoomError as exc:
            assert "pe\u0142ny" in str(exc)
        else:
            raise AssertionError("zapis nie mogl sie udac")
    assert sorted(os.listdir(folder)) == before
    # A second program, a scan in the terminal say, while the first one goes on.
    if journal != "no database":
        with SignatureDB(path) as second:
            assert second.lookup_hash(md5=known) and second.count_of("builtin") == 18

    if way == "real":
        os.unlink(folder + "/zapychacz")
    else:
        shutil.disk_usage = genuine
        resource.setrlimit(resource.RLIMIT_FSIZE, limits)
    assert db.add_many(rows(900, 905)) == (5, 0), "miejsce sie znalazlo"
    assert db.notice == "" and db.lookup_hash(md5=f"{904:032x}") and db.count_of("builtin") == 18
with SignatureDB(path) as db:
    assert db.lookup_hash(md5=f"{904:032x}"), "zapisane naprawde"
    assert journal == "no database" or db.lookup_hash(md5=known)
    assert db._conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
print("dobrze")
"""


#: Changes the database and is gone before the journal can be merged into it.
KILLED = """
import os, sqlite3, sys
conn = sqlite3.connect(sys.argv[1], isolation_level=None)
conn.execute("PRAGMA wal_autocheckpoint=0")
conn.execute("DELETE FROM indicators WHERE source='a'")
conn.execute("INSERT INTO indicators(kind, value, source) VALUES('md5', 'nowy', 'a')")
os._exit(9)
"""


@pytest.mark.skipif(os.name == "nt", reason="wymaga systemu uniksowego")
@pytest.mark.parametrize("journal", ["empty", "full", "no database"])
@pytest.mark.parametrize("way", ["real", "imitated"])
def test_on_a_full_disk_detection_goes_on(tmp_path, way: str, journal: str) -> None:
    """SQLite cannot even read a database there, for want of 32 KB next to it.  So there was no
    scanner, no protection, and a message that sounded like a broken disk."""
    alone = ["unshare", "--map-root-user", "--mount"] if way == "real" else []
    if alone:
        try:
            subprocess.run([*alone, "true"], check=True, timeout=10, capture_output=True)
        except (OSError, subprocess.SubprocessError):
            pytest.skip("ten system nie pozwala utworzyć własnego, małego dysku")
    (tmp_path / "dysk").mkdir()
    child = subprocess.run(
        [*alone, sys.executable, "-c", ON_A_FULL_DISK, str(tmp_path / "dysk"), way, journal, KILLED],
        cwd=Path(__file__).resolve().parents[1], timeout=60, capture_output=True, text=True,
        env={**os.environ, "PYTHONIOENCODING": "utf-8"},
    )
    assert child.stdout.strip() == "dobrze", child.stderr


@pytest.fixture()
def room(monkeypatch):
    """``room.free`` bytes are left on the disk, as far as anybody can tell."""
    class Room:
        free = 1 << 40

    monkeypatch.setattr(
        signatures.shutil, "disk_usage", lambda place: SimpleNamespace(total=1 << 41, used=0, free=Room.free)
    )
    return Room


def many(number: int, source: str = "lista", first: int = 0) -> list[Indicator]:
    return [
        ind(IndicatorKind.SHA256, hashlib.sha256(b"%d" % n).hexdigest(), name="Lista.Rodzina",
            source=source, tags=("sample", source), description="Próbka z listy (exe)", added_at=1.0)
        for n in range(first, first + number)
    ]


def test_a_list_there_is_no_room_for_is_refused(tmp_path, room) -> None:
    """It used to fill the disk to the last byte, and with it the journal that should have
    been merged into the database.  Nothing on the computer could be saved any more."""
    with SignatureDB(tmp_path / "s.db") as db:
        db.add_many(many(200))
        room.free = 15 << 20
        with pytest.raises(NoRoomError, match="za mało miejsca na dysku.*wolne jest 15 MB"):
            db.sync_source("lista", many(30_000))
        assert len(db) == 200 and db.lookup_hash(sha256=many(1)[0].value), "zostało, co było"
        assert not db.notice, "to nie jest kłopot z samą bazą"
        assert db.sync_source("lista", many(300)) == (100, 0, 0), "na drobne zmiany miejsca starcza"
        room.free = 60 << 20
        assert db.sync_source("lista", many(30_000)) == (29_700, 0, 0)


@pytest.mark.parametrize(
    "before, after",
    [(0, many(20_000)), (20_000, many(20_000, first=50_000)), (20_000, many(20_000, first=1_000)),
     (20_000, []), (20_000, [*many(20_000), *many(2_000, first=70_000)])],
    ids=["first-list", "another-list", "next-day", "switched-off", "additions"],
)
def test_the_room_a_list_needs_is_known_beforehand(tmp_path, monkeypatch, before, after) -> None:
    """Neither too little, which would fill the disk, nor so much that nothing ever fits."""
    path, asked = tmp_path / "s.db", []
    genuine = SignatureDB._claim                                       # noqa: SLF001
    monkeypatch.setattr(SignatureDB, "_claim", lambda self, need: asked.append(need) or genuine(self, need))
    monkeypatch.setattr(SignatureDB, "_tidy", lambda self: None)
    with SignatureDB(path) as db:
        if before:
            db.sync_source("lista", many(before))
            db._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")        # noqa: SLF001
        size = path.stat().st_size
        asked.clear()
        db.sync_source("lista", after)
        took = Path(f"{path}-wal").stat().st_size + path.stat().st_size - size
    assert took <= asked[0] <= 3 * took, f"potrzebne {took >> 10} KB, oszacowane {asked[0] >> 10} KB"


def test_the_journal_gives_the_disk_back_what_it_took(tmp_path, monkeypatch) -> None:
    """It keeps the size it once had: 46 MB, for as long as the window was open."""
    monkeypatch.setattr(signatures, "_BIG_JOURNAL", 1 << 20)
    path = tmp_path / "s.db"
    with SignatureDB(path) as db, SignatureDB(path) as window:
        assert window.version()
        db.sync_source("lista", many(20_000))
        assert Path(f"{path}-wal").stat().st_size < 1 << 20
        assert window.lookup_hash(sha256=many(1)[0].value) and len(window) == 20_000
        # Nor may what could not be finished stay behind.
        pages = db._conn.execute("PRAGMA page_count").fetchone()[0]    # noqa: SLF001
        db._conn.execute(f"PRAGMA max_page_count={pages + 200}")       # noqa: SLF001
        with pytest.raises(sqlite3.OperationalError, match="full"):
            db.add_many(many(20_000, "inna", first=50_000))
        assert Path(f"{path}-wal").stat().st_size < 1 << 20 and len(window) == len(db) == 20_000


def test_a_disk_that_gets_full_meanwhile_is_no_secret(tmp_path, room) -> None:
    with SignatureDB(tmp_path / "s.db") as db:
        assert db.notice == ""
        room.free = 200 << 10
        assert "Dysk jest pełny" in db.notice
        with pytest.raises(NoRoomError, match="^dysk jest pełny$"):
            db.sync_source("lista", many(10_000))
        room.free = 200 << 20
        assert db.notice == "" and db.sync_source("lista", many(10_000)) == (10_000, 0, 0)


def test_without_enough_room_a_former_database_is_left_as_it_is(tmp_path, bus, room) -> None:
    """The mere start of a new version doubled the file, and filled the disk for good."""
    path = former_database(tmp_path / "s.db")
    with contextlib.closing(sqlite3.connect(path)) as conn, conn:
        conn.executemany(
            "INSERT INTO indicators VALUES ('md5', ?, 'X', 'high', 'x', '', ?, 1.0)",
            ((f"{n:032x}", "opis " * 200) for n in range(5000, 9000)),
        )
    before = path.stat().st_size
    room.free = 2 * before
    with SignatureDB(path, bus) as db:
        assert "za mało miejsca" in db.notice and path.stat().st_size == before
        assert key_of(path) == ["kind", "value"] and db.lookup_network(ip=ADDRESS)
        with pytest.raises(NoRoomError, match="za mało miejsca"):
            db.add_many([listed("feodo_aggressive")])
        room.free = 1 << 30
        assert db.add_many([listed("feodo_aggressive")]) == (0, 1) and not db.notice
    assert key_of(path) == ["kind", "value", "source"]


# --------------------------------------------------------------------------
# looking things up while somebody is writing
# --------------------------------------------------------------------------
NEEDLE = Indicator.pattern_from_text("IGLA-W-STOGU")


@pytest.fixture()
def stocked(tmp_path) -> Path:
    path = tmp_path / "signatures.db"
    with SignatureDB(path) as db:
        db.add_many([
            ind(IndicatorKind.SHA256, SHA, name="Znany.Plik", source="a"), listed("a"),
            ind(IndicatorKind.URL, "http://zly.example/x", source="a"),
            ind(IndicatorKind.PATTERN, NEEDLE, name="Igla", source="a"),
        ])
    return path


#: Everything protection and the window ask while they are at work.
QUESTIONS: dict[str, Callable[[SignatureDB], object]] = {
    "a file": lambda db: db.lookup_hash(sha256=SHA, sha1=SHA1, md5=MD5).name,
    "an unknown file": lambda db: db.lookup_hash(sha256=SHA_B, sha1=SHA1, md5=MD5),
    "a connection": lambda db: db.lookup_network(host=ADDRESS).source,
    "a command": lambda db: db.listed_addresses([b"curl http://zly.example/x"], hosts=True)[0][0],
    "patterns": lambda db: [i.name for i, _ in db.match_bytes(b"..IGLA-W-STOGU..")],
    "version": lambda db: db.version(),
    "revision": lambda db: db.revision(),
    "numbers": lambda db: (len(db), db.stats()["total"], db.count_of("a")),
    "all rows": lambda db: len(list(db.iter_indicators())),
}


def answers(db: SignatureDB) -> dict[str, object]:
    """What the database says, provided that it says so without waiting."""
    found: dict[str, object] = {}

    def ask() -> None:
        for about, question in QUESTIONS.items():
            found[about] = question(db)

    asking = threading.Thread(target=ask, daemon=True)
    asking.start()
    asking.join(5)
    missing = [about for about in QUESTIONS if about not in found]
    assert not asking.is_alive() and not missing, f"czeka na tego, kto pisze: {missing[0]}"
    return found


def test_lookups_do_not_wait_while_another_thread_stores_a_list(stocked) -> None:
    """Storing 180,000 rows takes three seconds.  Protection stood still for as long, and
    an attack that began then cost 200 to 300 documents instead of 34."""
    with SignatureDB(stocked) as db:
        before = answers(db)
        with db._write() as run:                                       # noqa: SLF001
            run("DELETE FROM indicators")
            assert answers(db) == before, "póki zapis trwa, obowiązuje to, co było"
        assert db.lookup_hash(sha256=SHA) is None and len(db) == 0, "a potem to, co jest"


def test_lookups_do_not_wait_while_another_process_stores_a_list(stocked) -> None:
    with SignatureDB(stocked) as db:
        before = answers(db)
        with contextlib.closing(sqlite3.connect(stocked, isolation_level=None)) as other:
            other.execute("BEGIN IMMEDIATE")
            other.execute("DELETE FROM indicators")
            assert answers(db) == before
            with SignatureDB(stocked) as started_meanwhile:
                assert answers(started_meanwhile) == before
            other.execute("ROLLBACK")


def test_starting_does_not_wait_for_whoever_is_writing(stocked, monkeypatch) -> None:
    """What the product brings along is compared at every start, and as a rule it is all
    there.  That is no reason to queue up behind somebody who is storing a list."""
    from aegis.intel.baseline import ensure_baseline

    with SignatureDB(stocked) as db:
        ensure_baseline(db)
    monkeypatch.setattr(signatures, "_BUSY_TIMEOUT", 0.05)
    with contextlib.closing(sqlite3.connect(stocked, isolation_level=None)) as other:
        other.execute("BEGIN IMMEDIATE")
        with SignatureDB(stocked) as db:
            assert ensure_baseline(db) == 0 and db.count_of("builtin") == 18


def test_whoever_asks_never_sees_half_of_a_change(tmp_path) -> None:
    """Many threads, a list that changes all the time, and every answer is a true one."""
    rows = [[ind(IndicatorKind.MD5, f"{n:032x}", name=f"Wersja.{turn}", source="a") for n in range(400)]
            for turn in range(2)]
    text = Indicator.pattern_from_text("STALY-WZORZEC")
    with SignatureDB(tmp_path / "s.db") as db:
        db.sync_source("a", rows[0])
        db.add(ind(IndicatorKind.PATTERN, text, source="b"))
        wrong: list[object] = []
        stop = threading.Event()

        def ask() -> None:
            try:
                while not stop.is_set():
                    stats = db.stats()
                    names = {db.lookup_hash(md5=f"{n:032x}").name for n in (0, 7, 399)}
                    if stats["total"] != 401 or stats["by_source"] != {"a": 400, "b": 1}:
                        wrong.append(stats)
                    if not names <= {"Wersja.0", "Wersja.1"} or not db.match_bytes(b"STALY-WZORZEC"):
                        wrong.append(names)
            except Exception as exc:  # noqa: BLE001
                wrong.append(exc)

        threads = [threading.Thread(target=ask) for _ in range(5)]
        for thread in threads:
            thread.start()
        versions = {db.version()}
        for turn in range(30):
            assert db.sync_source("a", rows[(turn + 1) % 2]) == (0, 400, 0)
            versions.add(db.version())
        stop.set()
        for thread in threads:
            thread.join(10)
        assert not wrong and len(versions) == 31


def test_closing_waits_for_nobody_and_leaves_nothing_behind(tmp_path) -> None:
    db = SignatureDB(tmp_path / "s.db")
    db.add_many([ind(IndicatorKind.MD5, f"{n:032x}") for n in range(3000)])
    ends: list[object] = []

    def ask() -> None:
        try:
            while True:
                len(db) and db.lookup_hash(md5=f"{5:032x}")
                list(db.iter_indicators())
        except Exception as exc:  # noqa: BLE001
            ends.append(exc)

    threads = [threading.Thread(target=ask) for _ in range(4)]
    for thread in threads:
        thread.start()
    db.close()
    for thread in threads:
        thread.join(10)
    assert [str(end) for end in ends] == ["SignatureDB jest zamknięta"] * 4
    assert [path.name for path in tmp_path.iterdir()] == ["s.db"], "dziennik został scalony"


@pytest.mark.skipif(os.name == "nt", reason="Windows nie zastąpi otwartego pliku")
@pytest.mark.parametrize("first", ["version", "patterns", "writing"])
def test_a_database_replaced_by_another_process_is_followed(tmp_path, first: str) -> None:
    """The terminal has put a damaged file aside and begun a new one.  The window went on
    with the old one, and wrote its updates to a file nobody would ever open again."""
    path = database(tmp_path / "s.db")
    with SignatureDB(path) as window:
        assert window.lookup_hash(md5=KNOWN) and not window.match_bytes(b"IGLA-W-STOGU")
        for part in tmp_path.glob("s.db*"):
            part.rename(tmp_path / part.name.replace("s.db", "s.uszkodzona.db"))
        with SignatureDB(path) as terminal:
            terminal.add(ind(IndicatorKind.PATTERN, NEEDLE, name="Igla"))
            if first == "version":
                assert window.version() == terminal.version()
            elif first == "patterns":
                assert window.match_bytes(b"IGLA-W-STOGU")
            assert window.add(ind(IndicatorKind.MD5, MD5)) is True
            assert terminal.lookup_hash(md5=MD5), "zapis trafił do nowej bazy"
            assert window.identity == terminal.identity and window.lookup_hash(md5=KNOWN) is None
            assert len(window) == len(terminal) == 2
    with SignatureDB(path) as db:
        assert len(db) == 2 and db._conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"    # noqa: SLF001


@pytest.mark.skipif(os.name == "nt", reason="Windows nie zastąpi otwartego pliku")
def test_the_old_database_is_better_than_a_new_one_that_is_of_no_use(stocked) -> None:
    with SignatureDB(stocked) as db:
        stocked.rename(stocked.with_name("dawna.db"))
        stocked.write_bytes(b"to nie jest baza danych" * 300)
        assert db.version() and db.lookup_hash(sha256=SHA) and db.match_bytes(b"IGLA-W-STOGU")
        assert db.add(ind(IndicatorKind.MD5, MD5)) and db.lookup_hash(md5=MD5)


@pytest.mark.skipif(os.name == "nt", reason="Windows nie usunie otwartego pliku")
def test_a_database_that_was_deleted_still_answers(stocked) -> None:
    with SignatureDB(stocked) as db:
        stocked.unlink()
        assert db.lookup_hash(sha256=SHA) and db.match_bytes(b"IGLA-W-STOGU") and db.version()
        assert not stocked.exists(), "zapytanie nie zakłada nowej, pustej bazy"


def test_a_place_with_odd_letters_is_fine(tmp_path) -> None:
    folder = tmp_path / os.fsdecode("ściągnięte #1 100%? a&b=c;".encode())
    if os.name != "nt":
        folder = folder / os.fsdecode(b"\xb3\xb1cza")              # not valid UTF-8
    with SignatureDB(folder / "s.db") as db:
        db.add(ind(IndicatorKind.MD5, MD5))
        with db._write():                                              # noqa: SLF001
            assert answers_about(db, MD5)
    assert [path.name for path in folder.iterdir()] == ["s.db"]


def answers_about(db: SignatureDB, md5: str) -> bool:
    found: list[object] = []
    asking = threading.Thread(target=lambda: found.append(db.lookup_hash(md5=md5)), daemon=True)
    asking.start()
    asking.join(5)
    return found != [] and found[0] is not None


# --------------------------------------------------------------------------
# iteration and stats
# --------------------------------------------------------------------------
def test_iter_indicators_filters_by_kind_and_pages(db: SignatureDB) -> None:
    db.add_many([ind(IndicatorKind.SHA256, f"{n:064x}") for n in range(2500)])
    db.add_many([ind(IndicatorKind.DOMAIN, f"evil{n}.example")for n in range(3)])
    assert sum(1 for _ in db.iter_indicators()) == 2503
    assert sum(1 for _ in db.iter_indicators(IndicatorKind.SHA256)) == 2500
    domains = list(db.iter_indicators(IndicatorKind.DOMAIN))
    assert len(domains) == 3
    assert all(d.kind is IndicatorKind.DOMAIN for d in domains)


def test_stats_groups_by_kind_and_source(db: SignatureDB) -> None:
    db.add_many(
        [
            ind(IndicatorKind.SHA256, SHA, source="builtin"),
            ind(IndicatorKind.MD5, MD5, source="feed"),
            ind(IndicatorKind.DOMAIN, "evil.example", source="feed"),
        ]
    )
    stats = db.stats()
    assert stats["total"] == 3
    assert stats["by_kind"] == {"domain": 1, "md5": 1, "sha256": 1}
    assert stats["by_source"] == {"feed": 2, "builtin": 1}
    assert stats["version"] == db.version()


def test_version_changes_on_mutation_only(db: SignatureDB) -> None:
    first = db.version()
    db.add(ind(IndicatorKind.SHA256, SHA))
    second = db.version()
    assert second != first
    db.add(ind(IndicatorKind.SHA256, SHA))          # same payload -> still a write
    db.remove(IndicatorKind.MD5, MD5)               # nothing removed
    third = db.version()
    assert db.revision() >= 2
    assert third != first


# --------------------------------------------------------------------------
# patterns
# --------------------------------------------------------------------------
def test_compile_pattern_wildcards() -> None:
    assert compile_pattern("4d5a") == rb"\x4d\x5a"
    assert compile_pattern("4d5a????0003") == rb"\x4d\x5a..\x00\x03"
    assert compile_pattern("4D 5A") == rb"\x4d\x5a"
    assert compile_pattern("4d:5a") == rb"\x4d\x5a"
    assert compile_pattern("4?5a") == rb"[\x40-\x4f]\x5a"
    assert b"\\x0f" in compile_pattern("?f?f")   # low-nibble class


@pytest.mark.parametrize("bad", ["", "4d5", "zz", "????", "??", "4d5azz", "?f", "4???"])
def test_compile_pattern_rejects_garbage(bad: str) -> None:
    with pytest.raises(PatternError):
        compile_pattern(bad)


def test_match_bytes_finds_pattern_with_offset(db: SignatureDB) -> None:
    db.add(ind(IndicatorKind.PATTERN, Indicator.pattern_from_text("AEGIS-MARK"), name="Sim.Mark"))
    data = b"\x00" * 17 + b"AEGIS-MARK" + b"\xff" * 5
    hits = db.match_bytes(data)
    assert len(hits) == 1
    indicator, offset = hits[0]
    assert indicator.name == "Sim.Mark"
    assert offset == 17


def test_match_bytes_wildcards_and_clean_data(db: SignatureDB) -> None:
    db.add(ind(IndicatorKind.PATTERN, "4d5a????0003", name="Sim.MzWild"))
    assert db.match_bytes(b"\x4d\x5a\xaa\xbb\x00\x03")
    assert db.match_bytes(b"\x4d\x5a\x11\x22\x00\x04") == []
    assert db.match_bytes(b"zwyczajny tekst") == []
    assert db.match_bytes(b"") == []


def test_match_bytes_respects_limit_and_reports_each_pattern_once(db: SignatureDB) -> None:
    db.add_many(
        [
            ind(IndicatorKind.PATTERN, Indicator.pattern_from_text(f"MARK{n}"), name=f"P{n}")
            for n in range(6)
        ]
    )
    data = b"".join(f"MARK{n}".encode() + b"...." for n in range(6)) * 3
    assert len(db.match_bytes(data, limit=3)) == 3
    assert len(db.match_bytes(data, limit=100)) == 6     # once per indicator, not per hit
    assert db.match_bytes(data, limit=0) == []


def test_match_bytes_finds_overlapping_patterns(db: SignatureDB) -> None:
    """A short generic pattern must not hide a longer, more specific one."""
    db.add_many(
        [
            ind(IndicatorKind.PATTERN, "4d5a", name="Short.MZ"),
            ind(IndicatorKind.PATTERN, "4d5a9000", name="Long.MZ"),
        ]
    )
    names = {i.name for i, _ in db.match_bytes(b"\x4d\x5a\x90\x00rest")}
    assert names == {"Short.MZ", "Long.MZ"}


def test_pattern_cache_is_invalidated_by_mutations(db: SignatureDB) -> None:
    data = b"xxx" + b"LATER-MARK" + b"yyy"
    assert db.match_bytes(data) == []                       # compiles an empty set
    db.add(ind(IndicatorKind.PATTERN, Indicator.pattern_from_text("LATER-MARK"), name="Late"))
    assert [i.name for i, _ in db.match_bytes(data)] == ["Late"]
    db.remove(IndicatorKind.PATTERN, Indicator.pattern_from_text("LATER-MARK"))
    assert db.match_bytes(data) == []


def test_pattern_added_while_compiling_is_not_lost(db: SignatureDB, monkeypatch) -> None:
    """The stale set was cached and the new pattern ignored until the next change."""
    late = ind(IndicatorKind.PATTERN, Indicator.pattern_from_text("SPOZNIONY"), name="Late")
    genuine = db.iter_indicators

    def update_lands_meanwhile(kind=None):
        yield from genuine(kind)
        monkeypatch.undo()
        db.add(late)

    monkeypatch.setattr(db, "iter_indicators", update_lands_meanwhile)
    db.match_bytes(b"cokolwiek")
    assert db.match_bytes(b"..SPOZNIONY..")


def test_update_by_another_process_is_noticed(tmp_path) -> None:
    """``aegis update`` in a terminal has to reach a window that is already open."""
    with SignatureDB(tmp_path / "s.db") as window, SignatureDB(tmp_path / "s.db") as terminal:
        assert window.match_bytes(b"..OBCY-WZORZEC..") == []
        versions = {window.version()}
        terminal.add(ind(IndicatorKind.PATTERN, Indicator.pattern_from_text("OBCY-WZORZEC")))
        versions.add(window.version())
        assert window.match_bytes(b"..OBCY-WZORZEC..")
        window.add(ind(IndicatorKind.SHA256, SHA))
        versions.add(terminal.version())
        assert len(versions) == 3, "każdy stan bazy musi mieć inną wersję"
        assert window.version() == terminal.version()


def test_feed_cannot_take_over_built_in_rows(db: SignatureDB) -> None:
    """Rolling such a feed back would have deleted the product's own signatures."""
    db.add(ind(IndicatorKind.SHA256, SHA, name="Wbudowana", source="builtin"))
    version = db.version()
    theirs = ind(IndicatorKind.SHA256, SHA, name="Podmieniona", source="feed", severity=Severity.LOW)
    assert db.add_many([theirs]) == (0, 0)
    assert db.version() == version, "nic się nie zmieniło, więc cache skanera ma zostać"
    db.add(theirs)
    db.clear_source("feed")
    assert db.lookup_hash(sha256=SHA).name == "Wbudowana"
    newer = ind(IndicatorKind.SHA256, SHA, name="Nowsza", source="builtin")
    assert db.add_many([newer]) == (0, 1)


def test_nocase_and_wide_patterns(db: SignatureDB) -> None:
    text = "vssadmin delete shadows"
    db.add(ind(IndicatorKind.PATTERN, Indicator.pattern_from_text(text), tags=("nocase", "wide")))
    db.add(ind(IndicatorKind.PATTERN, Indicator.pattern_from_text("ScIsLy"), name="Exact"))
    for spelling in (text, text.upper(), "VssAdmin Delete Shadows"):
        assert db.match_bytes(b"\x01" + spelling.encode())
        assert db.match_bytes(b"\x01" + spelling.encode("utf-16-le"))
    assert db.match_bytes(b"ScIsLy") and not db.match_bytes(b"scisly")


def imported(db: SignatureDB, tmp_path: Path, content: object) -> tuple[int, int, int]:
    raw = content if isinstance(content, bytes) else json.dumps(content).encode()
    (tmp_path / "x.json").write_bytes(raw)
    return db.import_json(tmp_path / "x.json")


GOOD = {"kind": "md5", "value": MD5, "name": "Moj.Wirus"}


def test_import_rejects_patterns_that_match_everything(tmp_path, db: SignatureDB) -> None:
    """One row like that would send the user's own files to quarantine."""
    rows = [{"kind": "pattern", "value": v} for v in ("00", "4d5a", "??00??", "4d5a????0003")]
    assert imported(db, tmp_path, rows) == (1, 0, 3)


@pytest.mark.parametrize("value", ["FAKTURA-2026-ABCDEF-BACKDOOR", "4d5a90000", "4d5a9000 zz 0004"])
def test_a_pattern_that_can_never_be_found_is_no_success(tmp_path, db: SignatureDB, value: str) -> None:
    """"1 new", it said about a line of plain text, and a file with that very line was clean."""
    row = {"kind": "pattern", "value": value}
    assert imported(db, tmp_path, [GOOD, row]) == (1, 0, 1)
    with pytest.raises(ValueError, match="szesnastkowo"):
        imported(db, tmp_path, [row])
    assert imported(db, tmp_path, [{**row, "value": Indicator.pattern_from_text(value)}]) == (1, 0, 0)
    assert db.match_bytes(f"to jest {value} w pliku".encode())


@pytest.mark.parametrize(
    "kind, value",
    [
        ("ipv4", "192.168.1.1"), ("ipv4", "127.0.0.1"), ("ipv4", "999.1.1.1"), ("ipv4", "224.0.0.1"),
        ("domain", "github.com"), ("domain", "www.dropbox.com"), ("domain", "localhost"),
        ("sha256", hashlib.sha256(b"").hexdigest()), ("sha1", hashlib.sha1(b"").hexdigest()),
        ("md5", hashlib.md5(b"").hexdigest()), ("md5", hashlib.md5(b"").hexdigest().upper()),
        ("md5", "a" * 31), ("sha256", MD5), ("sha1", "g" * 40), ("sha256", ""),
    ],
)
def test_import_leaves_out_what_would_do_more_harm_than_good(tmp_path, db, kind, value) -> None:
    """The router, GitHub, every empty file - and digests nothing can ever have."""
    row = {"kind": kind, "value": value, "source": "moje"}
    assert imported(db, tmp_path, [GOOD, row]) == (1, 0, 1)
    assert [i.value for i in db.iter_indicators()] == [MD5]


@pytest.mark.parametrize("digest", ["md5", "sha1", "sha256"])
def test_an_empty_file_is_never_a_known_threat(db: SignatureDB, digest: str) -> None:
    """Even if a row that says so was stored before anybody refused it."""
    value = hashlib.new(digest).hexdigest()
    db.add(ind(IndicatorKind(digest), value, name="Kazdy.Pusty.Plik"))
    assert db.lookup_hash(**{digest: value}) is None


@pytest.mark.parametrize(
    "row",
    [
        {"kind": "md5", "value": 123}, {"kind": "md5", "value": None}, {"kind": "md5"},
        {"value": MD5}, {"kind": 7, "value": MD5}, {"kind": "md5", "value": "d" * 32, "name": 5},
        {"kind": "md5", "value": "d" * 32, "name": ["x"]}, {"kind": "md5", "value": "d" * 32, "tags": [1]},
        {"kind": "md5", "value": "d" * 32, "tags": "abc"}, {"kind": "md5", "value": "d" * 32, "tags": 5},
        {"kind": "md5", "value": "d" * 32, "severity": "straszna"},
        {"kind": "md5", "value": "d" * 32, "description": {"pl": "x"}},
        {"kind": "md5", "value": "d" * 32, "source": 1},
        {"kind": "md5", "value": "d" * 32, "name": "\ud800"}, None, 42, "tekst", [], {},
    ],
)
def test_one_bad_row_does_not_spoil_an_import(tmp_path, db: SignatureDB, row: object) -> None:
    """The whole list used to be dropped, without a word why."""
    assert imported(db, tmp_path, [row, GOOD]) == (1, 0, 1)
    assert db.lookup_hash(md5=MD5).name == "Moj.Wirus"


def test_what_a_row_leaves_open_is_filled_in(tmp_path, db: SignatureDB) -> None:
    nothing = {key: None for key in ("name", "severity", "tags", "description", "added_at", "source")}
    odd = [{"kind": "md5", "value": f"{n:032x}", "added_at": time} for n, time in
           enumerate(["wczoraj", float("inf"), float("nan"), -1, 10**400])]
    assert imported(db, tmp_path, [{"kind": "md5", "value": MD5, **nothing}, *odd]) == (6, 0, 0)
    found = db.lookup_hash(md5=MD5)
    assert (found.name, found.severity, found.tags) == ("Unnamed.Threat", Severity.HIGH, ())
    assert all(0 < indicator.added_at < 1e11 for indicator in db.iter_indicators())


@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig", "utf-16"])
def test_files_from_windows_editors_can_be_imported(tmp_path, db: SignatureDB, encoding: str) -> None:
    text = json.dumps([{**GOOD, "name": "Żółw.Zły"}], ensure_ascii=False)
    assert imported(db, tmp_path, text.encode(encoding)) == (1, 0, 0)
    assert db.lookup_hash(md5=MD5).name == "Żółw.Zły"


@pytest.mark.parametrize(
    "content, reason",
    [
        (b"to nie json", "JSON"), (b"", "JSON"), (b"[" * 100_000, "JSON"),
        ('[{"name": "Żółw"}]'.encode("cp1250"), "UTF-8"),
        (b"7", "listy wskaźników"), (b"null", "listy wskaźników"), (b'{"theme": "dark"}', "listy wskaźników"),
        (b'{"indicators": 5}', "listy wskaźników"), (b"[1, 2]", "ani jednego"),
        (b'[{"kind": "ipv4", "value": "10.0.0.1"}]', "ani jednego"),
    ],
    ids=["text", "nothing", "nested", "cp1250", "number", "null", "settings", "no-list", "junk", "router"],
)
def test_an_import_that_brings_nothing_says_why(tmp_path, db, content: bytes, reason: str) -> None:
    with pytest.raises(ValueError, match=reason):
        imported(db, tmp_path, content)
    assert len(db) == 0


def test_an_empty_list_is_a_successful_import(tmp_path, db: SignatureDB) -> None:
    assert db.export_json(tmp_path / "pusta.json") == 0
    assert db.import_json(tmp_path / "pusta.json") == (0, 0, 0) == imported(db, tmp_path, [])


@pytest.mark.parametrize(
    "claim, source",
    [({}, "import"), ({"source": "builtin"}, "import"), ({"source": ""}, "import"), ({"source": "moje"}, "moje")],
)
def test_what_was_imported_by_hand_is_there_to_stay(tmp_path, db, claim: dict, source: str) -> None:
    """Rows without a source passed for the product's own, which are replaced at every
    start: "1 new", and gone by the next command."""
    from aegis.intel.baseline import ensure_baseline

    ensure_baseline(db)
    assert imported(db, tmp_path, [{**GOOD, **claim}]) == (1, 0, 0)
    ensure_baseline(db)
    found = db.lookup_hash(md5=MD5)
    assert found is not None and found.source == source, "po następnym uruchomieniu"
    assert imported(db, tmp_path, [{**GOOD, **claim}]) == (0, 0, 0)


def test_an_import_does_not_touch_what_the_product_ships(tmp_path, db: SignatureDB) -> None:
    """A copy made with another version has its own idea of the built-in rows."""
    from aegis.intel.baseline import builtin_indicators, ensure_baseline

    ensure_baseline(db)
    before = list(db.iter_indicators())
    copy = [{**i.to_dict(), "name": "Dawna.Nazwa", "tags": []} for i in builtin_indicators()]
    assert imported(db, tmp_path, [*copy, GOOD]) == (1, 0, 0)
    assert [i for i in db.iter_indicators() if i.source == "builtin"] == before
    assert db.stats()["by_source"] == {"builtin": len(before), "import": 1}


def test_malformed_pattern_rows_do_not_break_matching(db: SignatureDB) -> None:
    db.add(ind(IndicatorKind.PATTERN, "nonsense??", name="Broken"))
    db.add(ind(IndicatorKind.PATTERN, Indicator.pattern_from_text("GOOD"), name="Good"))
    assert [i.name for i, _ in db.match_bytes(b"--GOOD--")] == ["Good"]


def test_many_patterns_are_chunked_and_still_match(db: SignatureDB) -> None:
    from aegis.core.signatures import PATTERN_CHUNK

    count = PATTERN_CHUNK * 2 + 5
    db.add_many(
        [
            ind(IndicatorKind.PATTERN, Indicator.pattern_from_text(f"SIG{n:04d}X"), name=f"S{n}")
            for n in range(count)
        ]
    )
    for probe in (0, PATTERN_CHUNK, count - 1):
        hits = db.match_bytes(b"pad" + f"SIG{probe:04d}X".encode() + b"pad", limit=4)
        assert [i.name for i, _ in hits] == [f"S{probe}"]


def test_match_bytes_stays_fast_with_many_patterns(db: SignatureDB) -> None:
    """Performance regression guard.

    An early version wrapped every alternative in a capture group, which makes
    CPython drop its first-byte prefilter: the scan below took over three
    *minutes* instead of a fraction of a second.
    """
    import time

    db.add_many(
        [
            ind(IndicatorKind.PATTERN, Indicator.pattern_from_text(f"WZORZEC-{n:05d}-KONIEC"),
                name=f"W{n}")
            for n in range(500)
        ]
    )
    blob = os.urandom(1024 * 1024)
    db.match_bytes(blob)                      # pay the one-off compilation
    started = time.perf_counter()
    assert db.match_bytes(blob) == []
    elapsed = time.perf_counter() - started
    assert elapsed < 2.0, f"skan 1 MiB z 500 wzorcami zajął {elapsed:.2f}s"

    needle = b"x" * 5000 + b"WZORZEC-00499-KONIEC" + b"y" * 5000
    assert [i.name for i, _ in db.match_bytes(needle)] == ["W499"]


def test_wildcard_leading_pattern_still_matches(db: SignatureDB) -> None:
    """Patterns starting with ?? live in their own chunk - they must still work."""
    db.add_many(
        [ind(IndicatorKind.PATTERN, "????4a4b4c", name="Wild.Lead")]
        + [ind(IndicatorKind.PATTERN, Indicator.pattern_from_text(f"LIT{n:03d}"), name=f"L{n}")
           for n in range(20)]
    )
    hits = db.match_bytes(b"\x00\x11\x22JKL" + b"LIT007")
    assert {i.name for i, _ in hits} == {"Wild.Lead", "L7"}


def test_a_pattern_matching_everywhere_does_not_stall(db: SignatureDB) -> None:
    import time

    db.add(ind(IndicatorKind.PATTERN, "0000", name="Zeros"))
    db.add(ind(IndicatorKind.PATTERN, Indicator.pattern_from_text("IGLA"), name="Needle"))
    data = b"\x00" * (2 * 1024 * 1024) + b"IGLA"
    started = time.perf_counter()
    names = {i.name for i, _ in db.match_bytes(data, limit=8)}
    assert time.perf_counter() - started < 3.0
    assert "Zeros" in names


# --------------------------------------------------------------------------
# network indicators
# --------------------------------------------------------------------------
def test_lookup_network_domain_parents_and_urls(db: SignatureDB) -> None:
    db.add(ind(IndicatorKind.DOMAIN, "evil.example", name="Bad.Domain"))
    db.add(ind(IndicatorKind.URL, "http://host.example/payload.bin", name="Bad.Url"))
    db.add(ind(IndicatorKind.IPV4, "203.0.113.7", name="Bad.Ip"))

    assert db.lookup_network(host="evil.example").name == "Bad.Domain"
    assert db.lookup_network(host="a.b.evil.example").name == "Bad.Domain"
    assert db.lookup_network(url="https://deep.evil.example/x").name == "Bad.Domain"
    assert db.lookup_network(url="http://host.example/payload.bin").name == "Bad.Url"
    assert db.lookup_network(url="HTTP://HOST.EXAMPLE/payload.bin").name == "Bad.Url"
    assert db.lookup_network(ip="203.0.113.7").name == "Bad.Ip"
    assert db.lookup_network(host="203.0.113.7").name == "Bad.Ip"
    assert db.lookup_network(host="example") is None
    assert db.lookup_network(host="good.example") is None
    assert db.lookup_network() is None


def test_lookup_network_does_not_match_a_bare_tld(db: SignatureDB) -> None:
    db.add(ind(IndicatorKind.DOMAIN, "example", name="Tld"))
    assert db.lookup_network(host="innocent.example") is None


# --------------------------------------------------------------------------
# persistence, import/export, lifecycle
# --------------------------------------------------------------------------
def test_file_database_persists_across_reopen(tmp_path) -> None:
    path = tmp_path / "nested" / "signatures.db"
    first = SignatureDB(path)
    first.add(ind(IndicatorKind.SHA256, SHA, name="Persisted"))
    first.add(ind(IndicatorKind.PATTERN, Indicator.pattern_from_text("KEEP"), name="KeepPattern"))
    revision = first.revision()
    first.close()

    assert path.is_file()
    second = SignatureDB(path)
    try:
        assert len(second) == 2
        assert second.lookup_hash(sha256=SHA).name == "Persisted"
        assert [i.name for i, _ in second.match_bytes(b"..KEEP..")] == ["KeepPattern"]
        assert second.revision() == revision
    finally:
        second.close()


def test_export_import_roundtrip(tmp_path, db: SignatureDB) -> None:
    db.add_many(
        [
            ind(IndicatorKind.SHA256, SHA, name="A", tags=("x", "y")),
            ind(IndicatorKind.DOMAIN, "evil.example", name="B", severity=Severity.MEDIUM),
        ]
    )
    target = tmp_path / "out" / "export.json"
    assert db.export_json(target) == 2

    other = SignatureDB(None)
    try:
        assert other.import_json(target) == (2, 0, 0)
        assert other.lookup_hash(sha256=SHA).tags == ("x", "y")
        assert other.lookup_network(host="evil.example").severity is Severity.MEDIUM
        assert other.import_json(target) == (0, 0, 0)
    finally:
        other.close()


def test_a_copy_can_be_read_anywhere(tmp_path, db: SignatureDB) -> None:
    db.add(ind(IndicatorKind.MD5, MD5, name="Żółw.Zły", description="opis\u2028\x85"))
    db.export_json(tmp_path / "kopia.json")
    raw = (tmp_path / "kopia.json").read_bytes()
    assert raw.isascii() and json.loads(raw)["indicators"][0]["name"] == "Żółw.Zły"


def blocked_by_a_folder(tmp_path: Path) -> Path:
    (tmp_path / "kopia.json").mkdir()
    return tmp_path / "kopia.json"


def below_a_file(tmp_path: Path) -> Path:
    (tmp_path / "plik").write_text("x")
    return tmp_path / "plik" / "kopia.json"


@pytest.mark.parametrize("target", [blocked_by_a_folder, below_a_file])
def test_a_failed_export_leaves_nothing_behind(tmp_path, db: SignatureDB, target) -> None:
    path = target(tmp_path)
    before = sorted(tmp_path.rglob("*"))
    with pytest.raises(OSError):
        db.export_json(path)
    assert sorted(tmp_path.rglob("*")) == before


def test_an_export_interrupted_half_way_keeps_the_former_copy(tmp_path, db, monkeypatch) -> None:
    db.add_many([ind(IndicatorKind.SHA256, f"{n:064x}") for n in range(3)])
    (tmp_path / "kopia.json").write_text("poprzednia kopia")
    (tmp_path / "kopia.json.tmp").write_text("cudzy plik")
    genuine = db._rows                                                 # noqa: SLF001

    def breaks(*args):
        yield next(genuine(*args))
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(db, "_rows", breaks)
    with pytest.raises(sqlite3.OperationalError):
        db.export_json(tmp_path / "kopia.json")
    monkeypatch.undo()
    assert {p.name: p.read_text() for p in tmp_path.iterdir()} == {
        "kopia.json": "poprzednia kopia", "kopia.json.tmp": "cudzy plik",
    }
    assert db.export_json(tmp_path / "kopia.json") == 3
    assert (tmp_path / "kopia.json.tmp").read_text() == "cudzy plik"


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="wymaga systemu uniksowego")
def test_an_export_does_not_replace_what_is_no_ordinary_file(tmp_path, db: SignatureDB) -> None:
    """``db export /dev/stdout | gzip`` - and /dev/null has to stay what it is."""
    db.add(ind(IndicatorKind.MD5, MD5))
    pipe = tmp_path / "rura"
    os.mkfifo(pipe)
    received: list[bytes] = []
    reader = threading.Thread(target=lambda: received.append(pipe.read_bytes()), daemon=True)
    reader.start()
    assert db.export_json(pipe) == 1
    reader.join(5)
    assert pipe.is_fifo() and json.loads(received[0])["indicators"][0]["value"] == MD5
    link, real = tmp_path / "najnowsza.json", tmp_path / "kopia-1.json"
    real.write_text("stara")
    link.symlink_to(real)
    mask = os.umask(0o022)
    try:
        db.export_json(link)
    finally:
        os.umask(mask)
    assert link.is_symlink() and MD5 in real.read_text()
    assert real.stat().st_mode & 0o777 == 0o644, "kopię mógł dotąd czytać także inny użytkownik"


def test_import_json_tolerates_broken_rows(tmp_path, db: SignatureDB) -> None:
    broken = tmp_path / "broken.json"
    broken.write_text(
        '{"indicators": [{"kind": "sha256", "value": "' + SHA + '"}, {"kind": "???"}, 42]}',
        encoding="utf-8",
    )
    assert db.import_json(broken) == (1, 0, 2)


def test_close_is_idempotent_and_blocks_further_use(db: SignatureDB) -> None:
    db.add(ind(IndicatorKind.SHA256, SHA))
    db.close()
    db.close()
    assert len(db) == 0                       # a closed database reports nothing
    with pytest.raises(sqlite3.ProgrammingError):
        db.lookup_hash(sha256=SHA)


def test_context_manager(tmp_path) -> None:
    with SignatureDB(tmp_path / "ctx.db") as database:
        database.add(ind(IndicatorKind.SHA256, SHA))
        assert len(database) == 1
    with pytest.raises(sqlite3.ProgrammingError):
        database.add(ind(IndicatorKind.MD5, MD5))


def test_concurrent_access_from_worker_threads(tmp_path) -> None:
    """The realtime monitor queries from several threads; SQLite needs the lock."""
    database = SignatureDB(tmp_path / "threads.db")
    database.add_many([ind(IndicatorKind.SHA256, f"{n:064x}", source="seed") for n in range(200)])
    database.add(ind(IndicatorKind.PATTERN, Indicator.pattern_from_text("THREAD"), name="T"))
    errors: list[BaseException] = []
    stop = threading.Event()

    def reader() -> None:
        try:
            while not stop.is_set():
                assert database.lookup_hash(sha256=f"{7:064x}") is not None
                database.match_bytes(b"pad THREAD pad")
                database.stats()
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    def writer() -> None:
        try:
            for n in range(200, 400):
                database.add(ind(IndicatorKind.SHA256, f"{n:064x}", source="writer"))
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=reader) for _ in range(3)]
    threads.append(threading.Thread(target=writer))
    for thread in threads[:3]:
        thread.start()
    threads[3].start()
    threads[3].join(30)
    stop.set()
    for thread in threads[:3]:
        thread.join(30)
    database.close()
    assert not errors, errors


def test_bus_receives_db_loaded(bus) -> None:
    database = SignatureDB(None, bus)
    try:
        types = [event.type.value for event in bus.history()]
        assert "db_loaded" in types
    finally:
        database.close()
