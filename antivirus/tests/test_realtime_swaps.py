"""Which deleted documents is an encrypted copy all that is left of?

Nothing but names, lengths and times, so a thousand files take next to no time.  The
lengths are drawn from what ordinary folders hold, and the same ones every time.
"""

from __future__ import annotations

import io
import os
import random
import tarfile
import time

import pytest

from aegis.realtime.swaps import Swaps, that_holds_all

#: How long the encrypted copy of a file of that length is.
CIPHERS = {
    "strumieniowy": lambda length: length,
    "z-suma-kontrolna": lambda length: length + 28,
    "blokowy": lambda length: 16 + (length // 16 + 1) * 16,
    "z-kluczem-rsa": lambda length: length + 532,
    "w-kawalkach": lambda length: 200 + length + 16 * (length // 65536 + 1),
}


def lengths(count: int, seed: int = 0, usual: int = 8000, spread: float = 1.4) -> list[int]:
    """Half of them are longer than *usual*."""
    draw = random.Random(seed)
    return [int(usual * draw.lognormvariate(0, spread)) + 1 for _ in range(count)]


class Course:
    """A course of events, a hundredth of a second between one and the next."""

    def __init__(self) -> None:
        self.swaps, self.now = Swaps(), 1e6

    def copy(self, name: object, length: int) -> None:
        self.now += 0.01
        self.swaps.written(f"/kopie/{name}", self.now, self.now, self.now, length)

    def delete(self, name: object, length: int) -> None:
        self.now += 0.01
        self.swaps.deleted(f"/dokumenty/{name}", self.now, self.now, length)

    @property
    def lost(self) -> int:
        return len(self.swaps.lost())


# --------------------------------------------------------------------------
# Attacks
# --------------------------------------------------------------------------
def one_by_one(course, documents, cipher):
    for name, length in documents:
        course.copy(name, cipher(length))
        course.delete(name, length)
        yield


def deleted_first(course, documents, cipher):
    """Read into memory, deleted, and written elsewhere."""
    for name, length in documents:
        course.delete(name, length)
        course.copy(name, cipher(length))
        yield


def many_at_once(course, documents, cipher):
    for start in range(0, len(documents), 8):
        some = documents[start : start + 8]
        for name, length in some:
            course.copy(name, cipher(length))
        for name, length in reversed(some):
            course.delete(name, length)
            yield


def everything_copied_first(course, documents, cipher):
    for name, length in documents:
        course.copy(name, cipher(length))
    for name, length in random.Random(1).sample(documents, len(documents)):
        course.delete(name, length)
        yield


@pytest.mark.parametrize("cipher", CIPHERS.values(), ids=CIPHERS.keys())
@pytest.mark.parametrize(("attack", "soon"), [
    (one_by_one, 5), (deleted_first, 5), (many_at_once, 6), (everything_copied_first, 40),
], ids=["po-kolei", "najpierw-kasuje", "wiele-naraz", "dwie-fazy"])
def test_copies_under_other_names(attack, soon, cipher):
    course, noticed = Course(), None
    for count, _ in enumerate(attack(course, list(enumerate(lengths(100))), cipher), start=1):
        if noticed is None and course.lost:
            noticed = count
    assert noticed is not None and noticed <= soon
    assert course.lost == 100, "w końcu wiadomo o wszystkich"


@pytest.mark.parametrize("cipher", CIPHERS.values(), ids=CIPHERS.keys())
def test_documents_that_are_nearly_the_same(cipher):
    """Invoices out of one program differ by a few bytes, and so any two of them go together.
    What gives it away is that there is a copy for every single one."""
    draw = random.Random(3)
    course, documents = Course(), [(n, 6000 + draw.randrange(100)) for n in range(10)]
    for _ in everything_copied_first(course, documents, cipher):
        pass
    assert course.lost == 10


def test_a_journal_that_grows_by_the_same_every_day():
    """Then each copy is as much longer than one document as the next one is than another.
    The least that explains it is right, and a wrong start must not get in its way."""
    course = Course()
    for day in range(12):
        course.copy(day, 4000 + 321 * day + 28)
    for day in range(20, 32):                            # of these there never was a copy
        course.delete(day, 4000 + 321 * day)
    assert not course.lost
    for day in range(12):
        course.delete(day, 4000 + 321 * day)
    assert course.lost == 12


def test_an_attack_after_days_of_ordinary_work():
    """What was deleted long ago must not have a say any more."""
    course, draw = Course(), random.Random(4)
    for number, length in enumerate(lengths(1500, 5)):
        course.now += draw.expovariate(1 / 20)
        course.swaps.expire(course.now - 600, 4096)
        (course.copy if draw.random() < 0.5 else course.delete)(f"stare{number}", length)
        course.delete("co-chwila-od-nowa", 5000 + draw.randrange(40))
        assert course.swaps.back("/dokumenty/co-chwila-od-nowa")
        assert not course.lost
    for count, _ in enumerate(one_by_one(course, list(enumerate(lengths(20))), CIPHERS["blokowy"])):
        if course.lost:
            break
    assert count < 8


# --------------------------------------------------------------------------
# What only looks like one
# --------------------------------------------------------------------------
def test_the_originals_of_a_backup_are_still_there():
    """Somebody who has just made an encrypted backup deletes a few of the files in it."""
    course, documents = Course(), list(enumerate(lengths(100)))
    for name, length in documents:
        course.copy(name, length + 28)
    for name, length in documents[:30]:
        course.delete(name, length)
        assert not course.lost
    assert course.swaps.doubtful, "pasują do siebie, ale większość oryginałów została"
    for name, length in documents[30:]:
        course.delete(name, length)
    assert course.lost == 100, "teraz już nie"


def test_most_of_the_deleted_documents_were_not_copied():
    course, documents = Course(), list(enumerate(lengths(40)))
    for name, length in documents[:3]:
        course.copy(name, length + 28)
    for name, length in reversed(documents):
        course.delete(name, length)
    assert not course.lost


@pytest.mark.parametrize("cipher", [CIPHERS["z-suma-kontrolna"], CIPHERS["blokowy"]])
@pytest.mark.parametrize("mixed", [False, True], ids=["jedno-po-drugim", "na-przemian"])
def test_backups_of_other_files(cipher, mixed):
    """They come from a stick or a server while old documents are deleted here.  With short
    files, all of a similar length, many seem to belong together: more so if what encrypted
    them works in blocks."""
    suspected = 0
    for seed in range(60):
        course, draw = Course(), random.Random(seed)
        copies, documents = (lengths(30, 2 * seed + n, 3000, 0.6) for n in (1, 2))
        steps = [(course.copy, n, cipher(length)) for n, length in enumerate(copies)]
        steps += [(course.delete, n, length) for n, length in enumerate(documents)]
        if mixed:
            draw.shuffle(steps)
        for step, name, length in steps:
            step(name, length)
        suspected += course.lost > 0
    assert suspected == 0


def test_nothing_is_known_about_their_length():
    course = Course()
    for number in range(20):
        course.copy(number, 5000 + number)
        course.delete(number, 0)
    assert not course.lost and not course.swaps.doubtful


def test_what_was_made_only_to_be_encrypted():
    """A database is dumped into a file, and that is not needed any more afterwards."""
    course = Course()
    for number, length in enumerate(lengths(20)):
        course.now += 30
        course.swaps.written(f"/kopie/{number}", course.now, course.now - 0.5, course.now, length)
        course.swaps.deleted(
            f"/zrzuty/{number}.sql", course.now, course.now, length, written=course.now - 0.7,
        )
    assert not course.lost


# --------------------------------------------------------------------------
# Keeping account
# --------------------------------------------------------------------------
@pytest.fixture()
def attacked() -> Course:
    course = Course()
    for _ in one_by_one(course, list(enumerate(lengths(5))), CIPHERS["z-suma-kontrolna"]):
        pass
    assert course.lost == 5
    return course


def test_a_copy_may_get_another_name(attacked):
    attacked.swaps.renamed("/kopie/0", "/kopie/inna")
    assert "/kopie/inna" in attacked.swaps and "/kopie/0" not in attacked.swaps
    assert attacked.lost == 5
    assert attacked.swaps.forget("/kopie/inna") and attacked.lost == 4
    assert not attacked.swaps.forget("/kopie/0")


def test_a_document_that_is_back_is_not_lost(attacked):
    assert attacked.swaps.back("/dokumenty/1")
    assert "/dokumenty/1" not in attacked.swaps.lost()
    assert not attacked.swaps.back("/dokumenty/1"), "już go nie brakowało"
    attacked.delete(1, lengths(5)[1])
    assert attacked.lost == 5, "kopia nadal jest wszystkim, co po nim zostało"


def test_each_loss_is_told_once_and_when_it_happened(attacked):
    news = attacked.swaps.news()
    assert [path for path, _when, _seen in news] == [f"/dokumenty/{n}" for n in range(5)]
    assert [round(when - 1e6, 2) for _path, when, _seen in news] == [.02, .04, .06, .08, .10]
    assert attacked.swaps.news() == []
    attacked.delete("pozniej", 777)
    now = attacked.now
    attacked.swaps.written("/kopie/p", now + 1.5, now + 1.4, now + 1.4, 777 + 28, seen=True)
    assert attacked.swaps.news() == [("/dokumenty/pozniej", now + 1.4, True)], (
        "liczy się to, co było ostatnie: kopia albo kasowanie"
    )


def test_somebody_else_turns_out_to_have_done_it(attacked):
    rightful, since = Swaps(), 1e6 + 0.05
    moved = rightful.take_over(attacked.swaps, since)
    assert sorted(moved) == [f"/{where}/{n}" for where in ("dokumenty", "kopie") for n in (2, 3, 4)]
    assert set(rightful.lost()) == {f"/dokumenty/{n}" for n in (2, 3, 4)}
    assert not attacked.lost, "dwa to za mało"
    assert len(rightful.news()) == 3 and rightful.news() == []


def test_old_things_are_forgotten(attacked):
    attacked.swaps.expire(1e6 + 0.045, 4096)
    assert set(attacked.swaps.lost()) == {f"/dokumenty/{n}" for n in (2, 3, 4)}
    attacked.swaps.expire(0.0, 1)
    assert not attacked.lost and "/kopie/4" in attacked.swaps and "/kopie/3" not in attacked.swaps


def test_any_order_of_events():
    """Compared with a much simpler way of keeping count: what is there, and what is not."""
    for seed in range(150):
        draw, now = random.Random(seed), 1e6
        both = {Swaps(): (set(), set()), Swaps(): (set(), set())}
        size = dict(enumerate(lengths(8, seed)))
        for _step in range(80):
            now += draw.random()
            swaps = draw.choice(list(both))
            copies, gone = both[swaps]
            number, other = draw.sample(range(8), 2)
            document, copy, name = f"/d/{number}", f"/k/{number}", f"/k/{other}"
            step = draw.choice(["written", "deleted", "written", "deleted", "renamed", "forget",
                                "back", "take_over"])
            if step == "written":
                swaps.written(copy, now, now, now, size[number] + draw.choice([28, 28, 300]))
                copies.add(copy)
            elif step == "deleted":
                swaps.deleted(document, now, now, size[number])
                gone.add(document)
            elif step == "renamed":
                swaps.renamed(copy, name)
                if copy in copies:
                    copies.discard(copy)
                    copies.add(name)
            elif step == "forget":
                assert swaps.forget(copy) is (copy in copies)
                copies.discard(copy)
            elif step == "back":
                assert swaps.back(document) is (document in gone)
                gone.discard(document)
            else:
                source = next(one for one in both if one is not swaps)
                swaps.take_over(source, 0.0)
                for mine, theirs in zip(both[swaps], both[source]):
                    mine |= theirs
                    theirs.clear()
            for one, (there, missing) in both.items():
                assert {path for path in (f"/k/{n}" for n in range(8)) if path in one} == there
                assert set(one.lost()) <= missing and len(one.lost()) <= len(there)


# --------------------------------------------------------------------------
# One archive for everything
# --------------------------------------------------------------------------
def folder(count: int, seed: int = 0, usual: int = 60_000) -> dict[str, int]:
    return {
        f"/home/jan/Dokumenty/Różne sprawy/{number // 8}/zażalenie na bezczynność urzędu {number}.pdf": length
        for number, length in enumerate(lengths(count, seed, usual))
    }


def tar(documents: dict[str, int], kind: int, below: str = "/home/jan/") -> int:
    """How long an archive of them is."""
    target, folders = io.BytesIO(), set()
    with tarfile.open(fileobj=target, mode="w", format=kind) as archive:
        for path, length in documents.items():
            entry = tarfile.TarInfo(os.path.dirname(path).removeprefix(below))
            if entry.name not in folders:
                folders.add(entry.name)
                entry.type, entry.mtime = tarfile.DIRTYPE, 1.7e9 + 0.25
                archive.addfile(entry)
            entry = tarfile.TarInfo(path.removeprefix(below))
            entry.size, entry.mtime = length, 1.7e9 + 0.25
            archive.addfile(entry, io.BytesIO(bytes(length)))
    return len(target.getvalue())


@pytest.mark.parametrize("packed", [
    lambda documents: tar(documents, tarfile.GNU_FORMAT),
    lambda documents: tar(documents, tarfile.PAX_FORMAT),
    lambda documents: tar(documents, tarfile.GNU_FORMAT, below="/home/jan/Dokumenty/Różne sprawy/"),
    lambda documents: tar(documents, tarfile.PAX_FORMAT, below="/"),
    lambda documents: sum(documents.values()),
], ids=["gnu", "pax", "gnu-z-folderu", "pax-od-gory", "jeden-za-drugim"])
@pytest.mark.parametrize("count, usual", [(12, 300_000), (60, 60_000), (400, 10_000)])
def test_an_archive_of_everything(packed, count, usual):
    documents = folder(count, usual=usual)
    files = {"wszystko": packed(documents) + 32, "klucz": 512, "film": 900_000_000}
    assert that_holds_all(files, documents) == "wszystko"


def test_a_backup_of_something_else():
    """It may be just as long as what somebody deletes afterwards, but that is very rare."""
    draw, found = random.Random(3), 0
    for seed in range(600):
        documents = folder(draw.randint(10, 60), seed, draw.choice([8_000, 60_000, 500_000]))
        backups = {
            str(number): int(sum(documents.values()) * 10 ** draw.uniform(-1, 1))
            for number in range(draw.choice([1, 3, 40]))
        }
        found += that_holds_all(backups, documents) is not None
    assert found <= 6


def test_what_is_too_little_to_go_by():
    few, short, enough = folder(9, usual=300_000), folder(50, usual=400), folder(12, usual=300_000)
    for documents, sure in ((few, False), (short, False), (enough, True)):
        archive = tar(documents, tarfile.GNU_FORMAT)
        assert (that_holds_all({"wszystko": archive}, documents) is not None) is sure
        assert that_holds_all({"polowa": archive // 2}, documents) is None
        many = {str(number): archive + number * 997 for number in range(100)}
        assert that_holds_all(many, documents) is None, "tyle naraz to raczej kopia zapasowa"
    assert that_holds_all({}, enough) is None


def test_a_thousand_files_at_once():
    documents = list(enumerate(lengths(1000)))
    for attack in (one_by_one, everything_copied_first):
        course, started = Course(), time.perf_counter()
        for _ in attack(course, documents, CIPHERS["blokowy"]):
            course.lost
        assert course.lost == 1000
        assert time.perf_counter() - started < 1.5
