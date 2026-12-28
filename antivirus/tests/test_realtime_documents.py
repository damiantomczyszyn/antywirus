"""The register of documents: what there was before a change, as far as anybody knows.

Nothing here touches a disk.  Paths are made up, and the reports are given by hand.
"""

from __future__ import annotations

import os
import random
import time

import pytest

from aegis.realtime import documents as module
from aegis.realtime.documents import Documents


def at(*parts: str) -> str:
    return os.path.join(os.sep, "dom", *parts)


@pytest.fixture()
def register() -> Documents:
    """Protection is on, and everything that was there has been listed."""
    documents = Documents()
    documents.listed(at(), ["umowa.docx", "notatka.txt", "baza.sql.gpg", "bez_rozszerzenia"])
    documents.listed(at("faktury"), ["maj.pdf", "czerwiec.pdf"])
    documents.listed(at("faktury", "stare"), ["2019.pdf"])
    documents.all_listed()
    return documents


def test_only_files_that_promise_something_are_expected_to_keep_it(register):
    assert len(register) == 5
    assert at("umowa.docx") in register and at("faktury", "stare", "2019.pdf") in register
    # A backup that is noise by nature is not lost by being written again.
    assert at("baza.sql.gpg") not in register and at("bez_rozszerzenia") not in register
    assert not register.changed(at("baza.sql.gpg"))
    assert register.changed(at("umowa.docx"))


def test_a_new_file_is_a_document_once_it_has_been_seen_to_be_one(register):
    path = at("film.mkv")
    assert not register.created(path) and register.is_new(path)
    register.seen(path, False)                       # half of it has arrived
    assert not register.changed(path) and register.is_new(path)
    register.seen(path, True)
    assert register.changed(path) and not register.is_new(path)


def test_a_file_moved_over_a_document_is_not_a_new_one(register):
    """From outside the protected folder that is reported as a file being created."""
    assert register.created(at("umowa.docx"))
    assert not register.created(at("inna.docx"))


def test_noise_has_nothing_left_to_lose(register):
    register.seen(at("umowa.docx"), False)
    assert not register.changed(at("umowa.docx")) and not register.is_new(at("umowa.docx"))
    register.seen(at("umowa.docx"), True)            # somebody has restored it
    assert register.changed(at("umowa.docx"))


def test_names_change_and_the_document_stays(register):
    assert register.moved(at("umowa.docx"), at("umowa.docx.locked"))
    assert at("umowa.docx") not in register and at("umowa.docx.locked") in register
    # Saving by way of a temporary file: what counts is what it took the place of.
    register.created(at("x.tmp"))
    assert register.moved(at("x.tmp"), at("notatka.txt")) and at("notatka.txt") in register
    # A new file under another name is still a new file.
    register.created(at("y.tmp"))
    assert not register.moved(at("y.tmp"), at("y.sql.gpg")) and register.is_new(at("y.sql.gpg"))


def test_a_folder_takes_everything_along(register):
    register.created(at("faktury", "nowa.pdf"))
    register.folder_moved(at("faktury"), at("rok", "2026"))
    assert at("faktury", "maj.pdf") not in register
    assert at("rok", "2026", "maj.pdf") in register
    assert at("rok", "2026", "stare", "2019.pdf") in register
    assert register.is_new(at("rok", "2026", "nowa.pdf"))
    register.folder_moved(at("nie", "ma"), at("takiego"))


@pytest.mark.parametrize("whole_folder", [False, True])
def test_away_and_back_again(register, whole_folder):
    """Encrypting it somewhere else first makes no difference."""
    path = at("faktury", "stare", "2019.pdf")
    if whole_folder:
        register.folder_deleted(at("faktury"))
    else:
        assert register.deleted(path)
    assert path not in register and register.had(path)
    assert register.created(path) and path in register
    assert not register.created(at("faktury", "stare", "2020.pdf"))


def test_changes_in_a_folder_that_is_away_are_still_heard_of(register):
    """The kernel watches the folder, wherever it is, and its old name is used for that."""
    path = at("faktury", "maj.pdf")
    register.folder_deleted(at("faktury"))
    assert register.changed(path), "to nadal ten dokument, gdziekolwiek teraz jest"
    assert path not in register, "ale tutaj nikt go jeszcze nie widział"
    assert register.created(path)


def test_the_place_of_noise_is_not_worth_remembering(register):
    path = at("faktury", "maj.pdf")
    register.deleted(path)
    assert register.created(path)
    register.seen(path, False)                       # it came back as noise: one loss
    register.folder_deleted(at("faktury"))
    assert not register.created(path)                # and not another one


def test_places_are_forgotten_after_a_while(register, monkeypatch):
    register.deleted(at("umowa.docx"))
    register.folder_deleted(at("faktury"))
    later = time.monotonic() + module.REMEMBER_SEC + 1
    monkeypatch.setattr(module.time, "monotonic", lambda: later)
    assert not register.created(at("umowa.docx"))
    assert not register.created(at("faktury", "maj.pdf"))


def test_shortly_after_the_system_has_started(monkeypatch):
    """The clock used here begins at zero then."""
    monkeypatch.setattr(module.time, "monotonic", lambda: 5.0)
    documents = Documents()
    documents.listed(at(), ["umowa.docx"])
    documents.deleted(at("umowa.docx"))
    assert documents.created(at("umowa.docx")) and not documents.created(at("inna.docx"))


def test_a_folder_reported_as_if_it_were_a_file(register):
    """Windows does not say what it was that has been deleted."""
    assert not register.deleted(at("faktury"))
    assert at("faktury", "maj.pdf") not in register and register.had(at("faktury", "maj.pdf"))


def test_how_long_it_was_is_known_when_it_is_gone(register):
    """An encrypted copy is told by that, and then it is too late to find out."""
    register.listed(at("listy"), ["a.odt", "b.odt", "c.odt"], [4100, 5200])
    assert register.length(at("listy", "a.odt")) == 4100
    assert register.length(at("listy", "c.odt")) == 0 == register.length(at("nie", "ma.odt"))
    register.deleted(at("listy", "a.odt"))
    assert register.length(at("listy", "a.odt")) == 4100
    register.folder_deleted(at("listy"))
    assert register.length(at("listy", "b.odt")) == 5200
    assert at("listy", "b.odt") not in register


def test_the_length_goes_along_with_the_document(register):
    path, other = at("listy", "a.odt"), at("listy", "b.odt.bak")
    register.listed(at("listy"), ["a.odt"], [4100])
    register.changed(path)
    assert register.length(path) == 4100, "co jest w nim teraz, okaże się dopiero po sprawdzeniu"
    register.seen(path, True, 4700)
    register.moved(path, other)
    assert register.length(other) == 4700
    # A new file in its place is not that document, and has not been looked at yet.
    register.created(path)
    register.seen(path, True, 100)
    assert (register.length(path), register.length(other)) == (100, 4700)
    register.created(at("x.tmp"))
    register.moved(at("x.tmp"), other)
    assert register.length(other) == 4700, "to, co właśnie zastąpiono"


def test_what_was_never_what_its_name_says(register):
    """A table from a website, which is a web page.  It is a document like any other."""
    table = at("sprzedaz.xls")
    register.created(table)
    register.seen(table, True, 700, odd=True)
    assert table in register and not register.is_new(table)
    assert register.is_odd(table) and register.length(table) == 700
    assert not register.is_odd(at("umowa.docx")) and not register.is_odd(at("nieznany.xls"))
    # That goes along with it, and outlasts it for a while.
    register.moved(table, at("faktury", "maj.xls"))
    register.folder_moved(at("faktury"), at("rok"))
    assert register.is_odd(at("rok", "maj.xls")) and register.length(at("rok", "maj.xls")) == 700
    assert register.deleted(at("rok", "maj.xls")) and register.is_odd(at("rok", "maj.xls"))
    # Saved by a proper program, it is one that can be lost to a web page.
    register.seen(at("rok", "maj.xls"), True, 0)
    assert at("rok", "maj.xls") in register and not register.is_odd(at("rok", "maj.xls"))
    register.seen(at("rok", "maj.xls"), True, 0, odd=True)
    assert register.is_odd(at("rok", "maj.xls")) and register.length(at("rok", "maj.xls")) == 0


def test_a_list_made_late_only_fills_in_what_is_missing():
    documents = Documents()
    documents.changed(at("umowa.docx"))
    documents.changed(at("notatka.txt"))
    documents.seen(at("notatka.txt"), True, 77)
    documents.created(at("nowy.docx"))
    documents.listed(at(), ["umowa.docx", "notatka.txt", "nowy.docx"], [4100, 9999, 9999])
    assert documents.length(at("umowa.docx")) == 4100
    assert documents.length(at("notatka.txt")) == 77
    assert documents.is_new(at("nowy.docx")) and documents.length(at("nowy.docx")) == 0


def test_an_empty_document_is_a_document(register):
    register.listed(at("listy"), ["pusty.odt"], [0])
    assert at("listy", "pusty.odt") in register and register.changed(at("listy", "pusty.odt"))


def test_before_everything_has_been_listed():
    """Protection does not wait for that, so the kind of report has to do."""
    documents = Documents()
    assert documents.changed(at("umowa.docx")), "zmieniono coś, co już tam było"
    assert documents.deleted(at("notatka.txt")) and documents.moved(at("a.pdf"), at("a.pdf.x"))
    assert not documents.changed(at("baza.sql.gpg"))
    assert not documents.created(at("pobrane.docx"))
    # The list gets there later, and finds what has turned up meanwhile as well.
    documents.listed(at(), ["umowa.docx", "pobrane.docx", "zdjecie.jpg"])
    assert documents.is_new(at("pobrane.docx"))
    assert documents.created(at("zdjecie.jpg")), "tę część już spisano"
    documents.all_listed()
    assert not documents.changed(at("nieznany.docx"))


def test_a_hundred_thousand_files():
    documents = Documents()
    names = [f"dokument roboczy {number}.docx" for number in range(100)]
    lengths = [10_000 + number for number in range(100)]
    started = time.perf_counter()
    for number in range(1000):
        documents.listed(at(f"rok{number % 30}", f"projekt{number}"), names, lengths)
    documents.folder_moved(at("rok7"), at("rok1007"))
    assert time.perf_counter() - started < 1.5
    assert len(documents) == 100_000
    assert at("rok1007", "projekt7", names[5]) in documents


def test_any_order_of_events():
    """Compared with a much simpler way of keeping count: a set of paths."""
    draw = random.Random(20)
    for _round in range(60):
        register, truth, new = Documents(), set(), set()
        names = [at(folder, f"{n}.txt") for folder in ("a", "b", "c") for n in range(4)]
        for path in draw.sample(names, 6):
            register.listed(os.path.dirname(path), [os.path.basename(path)])
            truth.add(path)
        register.all_listed()
        gone: set[str] = set()
        for _step in range(40):
            path, other = draw.sample(names, 2)
            step = draw.choice(["created", "changed", "moved", "deleted", "seen", "folder"])
            if step == "created":
                was = path in truth | gone
                assert register.created(path) is was
                (truth if was else new).add(path)
            elif step == "changed":
                assert register.changed(path) is (path in truth | gone)
            elif step == "moved" and path in truth | new:
                was = path in truth or other in truth | gone
                assert register.moved(path, other) is was
                new.discard(other)
                truth.discard(path)
                (truth if was else new).add(other)
                new.discard(path)
            elif step == "deleted" and path in truth | new:
                assert register.deleted(path) is (path in truth)
                if path in truth:
                    gone.add(path)
                truth.discard(path)
                new.discard(path)
            elif step == "seen" and path in truth | new:
                fine = draw.random() < 0.6
                register.seen(path, fine)
                (truth.add if fine else truth.discard)(path)
                if fine:
                    new.discard(path)
                else:
                    gone.discard(path)
            elif step == "folder":
                inside = {p for p in truth | new if p.startswith(at("a", ""))}
                register.folder_moved(at("a"), at("d"))
                register.folder_moved(at("d"), at("a"))
                assert {p for p in inside if p in register} == inside & truth
            for known in names:
                assert (known in register) is (known in truth), step
                assert register.is_new(known) is (known in new and known not in truth), step
