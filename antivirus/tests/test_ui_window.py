"""The real window, driven the way a user would - wherever there is a display.

Skipped on a machine without Tk or without a screen.  To run it there anyway::

    xvfb-run python3 -m pytest tests/test_ui_window.py
"""

from __future__ import annotations

import errno
import gc
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from aegis.config import Config
from aegis.core.signatures import SignatureDB
from aegis.events import EventType
from aegis.gui import app as app_mod
from aegis.gui.controller import AegisController
from aegis.models import (
    ActionKind,
    Detection,
    DetectionLayer,
    FeedResult,
    FileVerdict,
    ProcessVerdict,
    QuarantineEntry,
    Severity,
)
from aegis.realtime.attribution import describe_process
from aegis.realtime.responder import Responder, SuspendedProcess
from conftest import EICAR
from test_core_signatures import database, spoil_an_index_page
from test_ui_controller import (  # noqa: F401 - published is a fixture
    BILLS, KEY_PAGES, WITH_A_KEY, destroy, look_around, published,
)

tk = pytest.importorskip("tkinter")


@pytest.fixture(scope="module", autouse=True)
def no_window_is_left_over():
    """The tests of other files have threads, too, and must not come across the last one."""
    yield
    gc.collect()


@pytest.fixture()
def window(config, bus, monkeypatch):
    """The window with a controller, without background work of its own."""
    config.realtime_enabled = False
    config.auto_update_on_start = False
    monkeypatch.setattr(app_mod, "POLL_MS", 10)              # not to wait for longer than needed
    # The windows of earlier tests, before a thread of this one comes across them: Tcl aborts
    # the process if they are cleared away anywhere but in the main thread.
    gc.collect()
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        pytest.skip(f"brak ekranu: {exc}")
    answers: list[str] = []
    for name in ("askyesno", "askyesnocancel", "showinfo", "showwarning", "showerror"):
        monkeypatch.setattr(
            app_mod.messagebox, name, lambda title, text="", _n=name: answers.append(text) or True
        )
    built = app_mod.AegisApp(AegisController(config, bus), root)
    built.answers = answers
    yield built
    if not built._closing:                                           # noqa: SLF001
        built.on_close()
    errors = built.ui_errors
    # A thread that has just finished may be the last to know the window.  It would have to
    # clear Tk's variables away then, and wait a second for each of them in vain.
    vars(built).clear()
    assert errors == [], "okno zgłosiło błędy"


def settle(window, until=lambda: True, timeout: float = 8.0) -> None:
    """Let the window work until *until* holds."""
    end = time.monotonic() + timeout
    while True:
        window.root.update()
        if until():
            return
        assert time.monotonic() < end, "okno nie doczekało się oczekiwanego stanu"
        time.sleep(0.02)


def rows(tree) -> list[tuple]:
    return [tree.item(item)["values"] for item in tree.get_children()]


def texts(widget) -> str:
    """Everything that can be read in a window, menus and buttons included."""
    found = []
    for child in widget.winfo_children():
        try:
            found.append(str(child.cget("text")))
        except tk.TclError:
            pass
        if child.winfo_class() == "Text":
            found.append(child.get("1.0", "end"))
        found.append(texts(child))
    return "\n".join(found)


def buttons(widget) -> dict[str, object]:
    out = {}
    for child in widget.winfo_children():
        if child.winfo_class() == "TButton":
            out[str(child.cget("text"))] = child
        out.update(buttons(child))
    return out


def everything_in(widget):
    for child in widget.winfo_children():
        if child.winfo_manager():            # else it is hidden on purpose
            yield child
            yield from everything_in(child)


def out_of_sight(area) -> list[str]:
    """What cannot be used in *area* because there is no room for it."""
    right, bottom = area.winfo_rootx() + area.winfo_width(), area.winfo_rooty() + area.winfo_height()
    missing = []
    for widget in everything_in(area):
        kind = widget.winfo_class()
        if kind not in ("TButton", "Treeview", "TCheckbutton", "TLabel"):
            continue
        name = f"{kind} {widget.cget('text') if kind != 'Treeview' else widget.cget('columns')}"
        if not widget.winfo_ismapped():
            missing.append(f"nie widać: {name}")
        elif (
            widget.winfo_rootx() + widget.winfo_width() > right
            or widget.winfo_rooty() + widget.winfo_height() > bottom
            or widget.winfo_height() < min(widget.winfo_reqheight(), 27 + 2 * 24)     # two rows
        ):
            missing.append(f"nie mieści się: {name}")
        elif kind == "TLabel" and widget.winfo_width() < widget.winfo_reqwidth():
            missing.append(f"ucięty tekst: {name}")
        elif kind == "Treeview":
            columns = sum(int(widget.column(c, "width")) for c in widget.cget("columns"))
            if columns > widget.winfo_width():
                missing.append(f"kolumny poza oknem: {name}")
    return missing


# --------------------------------------------------------------------------
def test_everything_can_be_reached_at_the_smallest_size(window):
    """The buttons below the results had gone: the table took all the room there was."""
    window.root.geometry("{}x{}".format(*window.root.minsize()))
    notes = window._feed_notes                                       # noqa: SLF001
    window.feeds_tree.selection_set(max(notes, key=lambda feed: len(notes[feed])))
    for tab in window.notebook.tabs():
        window.notebook.select(tab)
        settle(window)
        settle(window)                       # texts are broken once the width is known
        assert out_of_sight(window.root.nametowidget(tab)) == [], window.notebook.tab(tab, "text")
    details = window.show_details("Analiza", "/x", "wiersz\n" * 100)
    details.geometry("500x300")
    settle(window)
    settle(window)
    assert out_of_sight(details) == []


def test_every_tab_opens(window):
    for tab in window.notebook.tabs():
        window.notebook.select(tab)
        settle(window)
    assert [window.notebook.tab(t, "text") for t in window.notebook.tabs()] == [
        "Pulpit", "Skanowanie", "Kwarantanna", "Ochrona w czasie rzeczywistym",
        "Baza wirusów", "Dziennik", "Ustawienia",
    ]


@pytest.mark.parametrize("theme", ["dark", "light"])
def test_the_theme_setting_does_something(window, theme):
    """It used to be stored, and that was all."""
    window.controller.config.theme = theme
    window._apply_theme()                                            # noqa: SLF001
    settle(window)
    look = app_mod.THEMES[theme]
    assert window.root.cget("bg") == look["window"]
    assert window.log_text.cget("bg") == look["panel"]
    assert str(window.scan_tree.tag_configure("high", "foreground")) == look["tags"]["high"]


def test_settings_can_be_saved_as_they_are(window):
    """The form did not know the default reaction, so nothing could be saved."""
    window.on_save_settings()
    assert window.answers == [], "formularz odrzucił własne wartości domyślne"
    assert window.controller.config.config_path.is_file()


def field(window, key: str):
    return window._setting_widgets[key][1]                           # noqa: SLF001


def test_saving_the_settings_does_not_undo_what_was_done_meanwhile(window, tmp_path, eicar_bytes):
    """Restore a file, ignore another, change the colours: the first two were forgotten,
    and protection took the file away again."""
    controller = window.controller
    mine = tmp_path / "moje.com"
    mine.write_bytes(eicar_bytes)
    controller.quarantine_path(str(mine))
    window._refresh_quarantine()                                     # noqa: SLF001
    window.quarantine_tree.selection_set(window.quarantine_tree.get_children()[0])
    window.on_quarantine_restore()
    settle(window, lambda: controller.config.trusted_files and mine.exists())
    controller.ignore_path("/x/projekt")
    field(window, "theme").set("jasny")
    window.on_save_settings()
    saved = Config.load(controller.config.config_path)
    assert (len(saved.trusted_files), saved.excluded_paths) == (1, ["/x/projekt"])
    assert saved.theme == "light"


def test_the_form_follows_what_happens_elsewhere_unless_it_is_being_edited(window):
    controller, trusted = window.controller, field(window, "trusted_files")
    excluded = field(window, "excluded_paths")
    excluded.insert("1.0", "/wpisane\n")
    controller.config.trusted_files.append("a" * 64)
    controller.ignore_path("/x/projekt")
    window._tick_refresh()                                           # noqa: SLF001
    assert trusted.get("1.0", "end-1c") == "a" * 64
    assert excluded.get("1.0", "end-1c") == "/wpisane\n", "ktoś tu właśnie pisze"
    window.on_save_settings()
    assert controller.config.excluded_paths == ["/x/projekt", "/wpisane"]
    assert excluded.get("1.0", "end-1c") == "/x/projekt\n/wpisane"


def test_nothing_in_the_settings_applies_before_it_is_saved(window):
    """The tab said it did, and "Przywróć domyślne" really did - until the next start."""
    config = window.controller.config
    config.scan_threads = 11
    window._refresh_settings()                                       # noqa: SLF001
    window.on_reset_settings()
    settle(window)
    assert (field(window, "scan_threads").get(), config.scan_threads) == ("4", 11)
    window.on_save_settings()
    assert config.scan_threads == 4
    assert "od razu" not in texts(window.tab_settings)


def test_a_key_entered_in_the_settings_brings_in_what_it_opens(window, published):
    """It was saved, and that was all.  The sources it is for stayed off, and nobody said so."""
    published.update(KEY_PAGES)
    controller = window.controller
    field(window, "abuse_ch_key").set("k")
    window.on_save_settings()
    settle(window, lambda: all(controller.db.count_of(feed_id) for feed_id in WITH_A_KEY))
    settle(window, lambda: not controller.update_running)
    assert "MalwareBazaar, URLhaus, ThreatFox" in window.var_settings_hint.get()
    saved = Config.load(controller.config.config_path)
    assert set(WITH_A_KEY) < set(saved.feeds_enabled)
    # Somewhere else they are switched off again, and that is final.
    for feed_id in WITH_A_KEY:
        window.feeds_tree.selection_set(feed_id)
        window.on_feed_toggle()
    for key in ("", "k2"):
        field(window, "abuse_ch_key").set(key)
        window.on_save_settings()
    assert "wyłączone" in window.var_settings_hint.get()
    assert set(WITH_A_KEY).isdisjoint(controller.config.feeds_enabled)
    assert window.answers == []


def test_what_the_settings_say_about_a_key_fits_into_the_window(window, published):
    published.update(KEY_PAGES)
    window.root.geometry("{}x{}".format(*window.root.minsize()))
    window.notebook.select(window.tab_settings)
    field(window, "abuse_ch_key").set("k")
    window.on_save_settings()
    settle(window)
    settle(window)
    assert "URLhaus" in window.var_settings_hint.get()
    assert out_of_sight(window.tab_settings) == []


def test_a_source_switched_on_in_the_table_is_fetched_at_once(window, published):
    """It stayed "jeszcze nie pobrane" until the next daily update."""
    window.feeds_tree.selection_set("feodo_aggressive")
    window.on_feed_toggle()
    settle(window, lambda: window.feeds_tree.set("feodo_aggressive", "status") == "aktualne")
    assert window.controller.db.count_of("feodo_aggressive") == 3
    assert not window.controller.db.count_of("feodo_ipblocklist"), "o resztę nikt nie prosił"


def test_what_comes_with_the_product_cannot_be_switched_off(window):
    """The table and the status bar said it was, but it went on being used."""
    window._toggle_feed("builtin")                                   # noqa: SLF001
    assert len(window.answers) == 1 and "są częścią programu" in window.answers[0]
    assert window.feeds_tree.set("builtin", "enabled") == "✓"
    assert "builtin" in window.controller.config.feeds_enabled


@pytest.fixture()
def damaged(config) -> Path:
    spoil_an_index_page(database(config.db_path))
    return config.db_path


def test_what_became_of_a_damaged_database_is_told_on_the_main_page(damaged, window):
    """Until it has been in front.  Whoever has not seen it is told the next time as well."""
    def told_to_others() -> str:
        with SignatureDB(damaged) as another:
            return another.notice

    told = told_to_others()
    assert "signatures.uszkodzona.db" in told and "900 wskaźników" in told
    first = window.notebook.select()
    window.notebook.select(window.notebook.index("end") - 1)
    settle(window)
    window._refresh_dashboard()                                      # noqa: SLF001
    assert told in window.var_banner_detail.get() and told_to_others() == told
    window.notebook.select(first)
    settle(window, lambda: told_to_others() == "")
    window._refresh_dashboard()                                      # noqa: SLF001
    assert told in window.var_banner_detail.get()


def test_an_update_under_way_is_no_failure(window, monkeypatch):
    """Now that some start by themselves, a click on "Aktualizuj" can easily come too late."""
    from aegis.intel import feeds

    go_on = threading.Event()

    def slow(url, **kwargs):
        assert go_on.wait(10)
        raise OSError("koniec testu")

    monkeypatch.setattr(feeds, "fetch", slow)
    window.on_update_all()
    window.on_update_all()
    window.feeds_tree.selection_set("github_curated")
    window.on_update_selected()
    go_on.set()
    assert len(window.answers) == 2 and all("już trwa" in answer for answer in window.answers)
    settle(window, lambda: not window.controller.update_running)


def test_a_damaged_setting_is_not_an_error_every_second(window):
    """``config.json`` edited by hand: the form stays empty, but the log must not fill up."""
    window.controller.config.max_file_size = "duzo"
    window._refresh_all()                                            # noqa: SLF001
    for _ in range(3):
        window._tick_refresh()                                       # noqa: SLF001
    errors, window.ui_errors = window.ui_errors, []
    assert len(errors) == 1 and "refresh_settings" in errors[0]


def test_what_needs_attention_is_on_top_of_the_results(window, tmp_path, eicar_bytes):
    folder = tmp_path / "pliki"
    folder.mkdir()
    for number in range(30):
        (folder / f"a{number}.txt").write_text("zwykła notatka")
    (folder / "zly.com").write_bytes(eicar_bytes)
    (folder / "ucieta.zip").write_bytes(b"PK\x03\x04 to nie jest archiwum")
    os.symlink("/nie/ma", folder / "link")
    window._start_scan([str(folder)])                                # noqa: SLF001
    settle(window, lambda: len(rows(window.scan_tree)) == 33)
    table = [(row[0], row[1]) for row in rows(window.scan_tree)]
    assert table[0] == ("zly.com", "zagrożenie (100)")
    assert set(table[1:3]) == {("ucieta.zip", "sprawdzono częściowo"), ("link", "nie sprawdzono")}
    assert {result for _name, result in table[3:]} == {"czysty"}


def test_a_name_that_cannot_be_drawn_is_spelled_out(window, monkeypatch, bus):
    """For a name that is not valid UTF-8 Tk draws nothing at all: a threat without a name.
    Line breaks spill over, and a name turned around passes for another one."""
    name = os.fsdecode(b"\xb3\xf3d\n") + "\u202emoc.exe"
    spelled, path = "\\udcb3\\udcf3d\\x0a\\u202emoc.exe", f"/dom/{name}"
    controller = window.controller
    verdict = FileVerdict(path=path, score=100, severity=Severity.CRITICAL)
    controller._verdicts[path] = verdict                             # noqa: SLF001
    controller._remember_row(controller.row_from_verdict(verdict))   # noqa: SLF001
    entry = QuarantineEntry("id", path, "id.x", 1, "", "Zly", Severity.HIGH)
    monkeypatch.setattr(controller.quarantine, "list", lambda: [entry])
    monkeypatch.setattr(controller.quarantine, "get", lambda _id: entry)
    controller._quarantine_cache = None                              # noqa: SLF001
    held = SuspendedProcess(pid=4321, created=1.0, name=name, cmdline=path, program=path)
    monkeypatch.setattr(controller.responder, "suspended", lambda: [held])
    controller.config.realtime_paths = [path]
    bus.publish(EventType.BEHAVIOR_ALERT, f"szum w {path}", process=name, pid=1)
    window._refresh_all()                                            # noqa: SLF001
    settle(window, lambda: rows(window.scan_tree) and rows(window.alerts_tree))
    for tree in (
        window.scan_tree, window.quarantine_tree, window.suspended_tree, window.paths_tree,
        window.alerts_tree,
    ):
        assert spelled in " ".join(map(str, rows(tree)[0])), tree.cget("columns")
    assert window.scan_tree.get_children() == (path,), "przyciski działają na prawdziwej nazwie"
    window._status(path)                                             # noqa: SLF001
    assert window.var_status.get().endswith(spelled)
    assert spelled in window.var_banner_detail.get()
    assert spelled in texts(question(window))
    for said in (
        controller.explain_path(path), controller.explain_quarantine_entry("id"),
        controller.explain_suspended(controller.suspended_rows()[0]),
    ):
        assert spelled in said and name not in said
    assert controller.suspended_rows()[0]["program"] == path, "JSON ma podać nazwę co do bajtu"


def test_a_threat_is_shown_however_many_files_came_before(window):
    """The table stopped at 5000 rows, and dropped whatever came later."""
    controller = window.controller
    controller.MAX_ROWS = 50
    for number in range(200):
        controller._remember_row(                                    # noqa: SLF001
            controller.row_from_verdict(FileVerdict(path=f"/dom/{number}.txt"))
        )
    controller._remember_row(                                        # noqa: SLF001
        controller.row_from_verdict(
            FileVerdict(path="/dom/zly.exe", score=90, severity=Severity.HIGH)
        )
    )
    window._drain_rows()                                             # noqa: SLF001
    assert len(rows(window.scan_tree)) == 51
    assert rows(window.scan_tree)[0][0] == "zly.exe"


@pytest.fixture()
def scanned(window, tmp_path, eicar_bytes):
    """A finished scan with four threats, and a way to press a button for one of them."""
    folder = tmp_path / "zarazone"
    folder.mkdir()
    for number in range(4):
        (folder / f"{number}.com").write_bytes(eicar_bytes)
    window._start_scan([str(folder)])                                # noqa: SLF001
    settle(window, lambda: len(rows(window.scan_tree)) == 4 and not window.controller.scan_running)

    def press(button: str, name: str) -> None:
        window.scan_tree.selection_set(str(folder / name))
        buttons(window.tab_scan)[button].invoke()

    press.folder = folder                                            # type: ignore[attr-defined]
    return press


def results(window) -> dict[str, str]:
    return {str(row[0]): str(row[1]) for row in rows(window.scan_tree)}


def test_a_result_says_what_has_been_done_about_it(window, scanned):
    """It went on saying "zagrożenie (100)" about a file that was no longer there."""
    before = list(results(window))
    scanned("Kwarantanna", "0.com")
    scanned("Usuń", "1.com")
    scanned("Ignoruj", "2.com")
    expected = {
        "0.com": "w kwarantannie", "1.com": "usunięty", "2.com": "ignorowany",
        "3.com": "zagrożenie (100)",
    }
    settle(window, lambda: results(window) == expected)
    assert list(results(window)) == before, "wiersz ma zostać tam, gdzie użytkownik na niego patrzy"
    window._refresh_quarantine()                                     # noqa: SLF001
    window.quarantine_tree.selection_set(window.quarantine_tree.get_children()[0])
    window.on_quarantine_restore()
    settle(window, lambda: results(window)["0.com"] == "przywrócony")


def test_questions_are_answered_in_polish(window):
    """The buttons are Tk's own, and "Yes" and "No" stood below a question in Polish."""
    labels = [
        window.root.tk.eval(f'namespace eval ::tk {{::msgcat::mc "{label}"}}')
        for label in ("&Yes", "&No", "&Cancel")
    ]
    assert labels == ["&Tak", "&Nie", "&Anuluj"]


def test_the_log_that_could_not_be_saved_says_why(window, monkeypatch, tmp_path):
    monkeypatch.setattr(app_mod.filedialog, "asksaveasfilename", lambda **options: str(tmp_path))
    window.on_save_log()
    assert f"{tmp_path}: to katalog, a nie plik" in window.answers[0]


def test_no_more_is_promised_than_is_kept(window, scanned, monkeypatch):
    """"Nie będzie jej więcej zgłaszać", and the next time the program was run, it was stopped
    and asked about once more: for what it does, not for what is in the file."""
    scanned("Kwarantanna", "0.com")
    settle(window, lambda: window.controller.quarantine_items())
    window._refresh_quarantine()                                     # noqa: SLF001
    window.quarantine_tree.selection_set(window.quarantine_tree.get_children()[0])
    monkeypatch.setattr(app_mod.messagebox, "askyesno", lambda title, text: window.answers.append(text))
    window.on_quarantine_restore()
    [said] = window.answers
    assert "zaufan" in said and "zacznie niszczyć dokumenty" in said


def test_the_user_is_told_when_nothing_came_of_it(window, scanned, monkeypatch):
    """Only the log knew: "Przywróć" for a file that exists again simply did nothing."""
    controller = window.controller
    told = window.answers
    scanned("Kwarantanna", "0.com")
    settle(window, lambda: controller.quarantine_items())
    (scanned.folder / "0.com").write_text("nowy plik o tej samej nazwie")
    window._refresh_quarantine()                                     # noqa: SLF001
    window.quarantine_tree.selection_set(window.quarantine_tree.get_children()[0])
    window.on_quarantine_restore()
    settle(window, lambda: any("już istnieje plik" in text for text in told))

    (scanned.folder / "1.com").unlink()
    for button in ("Kwarantanna", "Usuń"):
        del told[:]
        scanned(button, "1.com")
        settle(window, lambda: any("1.com" in t and "nie ma takiego pliku" in t for t in told))

    own = str(controller.config.data_dir)
    for folders, reason in (([], "dodaj katalog"), ([own], "brak katalogów")):
        del told[:]
        controller.config.realtime_paths = folders
        window.var_realtime.set(True)
        window.on_toggle_realtime()
        settle(window, lambda: any(reason in text for text in told))

    del told[:]
    monkeypatch.setattr(controller, "resume_suspended", lambda pid: 1 / 0)
    monkeypatch.setattr(window, "_chosen_unhandled", lambda: None)   # 2.com is in the list, too
    monkeypatch.setattr(window, "_chosen_suspended", lambda: {"pid": 1, "name": "x"})
    window.on_suspended_resume()
    settle(window, lambda: any("ZeroDivisionError" in text for text in told))


@pytest.mark.parametrize(
    "button, dialog, method",
    [("Eksport bazy...", "asksaveasfilename", "export_database"),
     ("Import bazy...", "askopenfilename", "import_database")],
)
def test_the_user_is_told_why_the_database_could_not_be_copied(
    window, monkeypatch, button, dialog, method
):
    """``None`` stands for a failure, and the log says why."""
    controller = window.controller

    def failing(path):
        controller.bus.publish(EventType.LOG, f"{path}: brak miejsca na dysku", level="warning")

    monkeypatch.setattr(controller, method, failing)
    monkeypatch.setattr(app_mod.filedialog, dialog, lambda **options: "/dom/baza.json")
    buttons(window.tab_database)[button].invoke()
    settle(window, lambda: any("/dom/baza.json: brak miejsca" in text for text in window.answers))
    del window.answers[:]
    monkeypatch.setattr(controller, method, lambda path: 0)          # an empty one is none
    buttons(window.tab_database)[button].invoke()
    settle(window, lambda: "/dom/baza.json" in window.var_status.get())
    refresh(window)
    assert "/dom/baza.json" in window.var_status.get() and window.answers == []


def test_files_in_quarantine_can_be_told_apart(window, tmp_path, eicar_bytes):
    """Of a long path only the beginning fitted into the table, and that was always the same."""
    folder = tmp_path / ("Dokumenty z poprzedniego komputera " * 3).strip()
    folder.mkdir()
    for name in "faktura.com", "zdjęcie.com":
        (folder / name).write_bytes(eicar_bytes)
        assert window.controller.quarantine_path(str(folder / name)).ok
    window._refresh_quarantine()                                     # noqa: SLF001
    table = rows(window.quarantine_tree)
    assert {(row[0], row[-1]) for row in table} == {
        ("faktura.com", str(folder)), ("zdjęcie.com", str(folder)),
    }


def test_the_user_is_told_what_is_left_in_quarantine(window, tmp_path, monkeypatch):
    """"Kwarantanna wyczyszczona — usunięto 0 wpisów", and the virus was still there."""
    (tmp_path / "wirus.com").write_bytes(EICAR)
    vault = window.controller.quarantine
    assert vault.quarantine(tmp_path / "wirus.com").ok
    monkeypatch.setattr(window.controller, "_quarantine_cache", None)
    clear, delete = buttons(window.tab_quarantine)["Wyczyść wszystko"], vault._destroy  # noqa: SLF001

    def refused(entry_id):
        raise PermissionError(errno.EACCES, "Permission denied")

    monkeypatch.setattr(vault, "_destroy", refused)
    clear.invoke()
    settle(window, lambda: any("nadal tam jest 1" in text for text in window.answers))
    monkeypatch.setattr(vault, "_destroy", delete)
    del window.answers[:]
    clear.invoke()
    settle(window, lambda: "usunięto 1 wpis." in window.log_text.get("1.0", "end"))
    settle(window, lambda: not window._under_way)                    # noqa: SLF001
    assert len(window.answers) == 1, "tylko pytanie, czy na pewno"


def test_an_import_that_leaves_something_out_says_so(window, monkeypatch, tmp_path):
    """Two of the five rows were not taken over, and only the log knew."""
    own = tmp_path / "moje.json"
    monkeypatch.setattr(app_mod.filedialog, "askopenfilename", lambda **options: str(own))
    good = [{"kind": "md5", "value": f"{number:032x}"} for number in range(1, 5)]

    def bring_in(rows: list) -> list[str]:
        own.write_text(json.dumps(rows), encoding="utf-8")
        del window.answers[:]
        buttons(window.tab_database)["Import bazy..."].invoke()
        settle(window, lambda: not window._under_way)                # noqa: SLF001
        settle(window)
        return window.answers

    [said] = bring_in([*good[:3], {"kind": "domain", "value": "github.com"}, 7])
    assert "moje.json" in said and "nowych 3" in said and "Pominięto 2" in said
    assert bring_in(good) == [], "co się udało, nie wymaga okienka"
    assert f"Zaimportowano wskaźniki: {own}" in window.var_status.get()
    window._status_until = 0.0                                       # noqa: SLF001
    window._refresh_dashboard()                                      # noqa: SLF001
    assert "(22 wskaźniki)" in window.var_status.get()


def test_a_file_that_has_another_name_is_not_gone(window, tmp_path, eicar_bytes):
    """It worked, and yet the same file is still there.  Only the terminal used to say so."""
    for number in range(7):
        (tmp_path / f"wirus{number}.com").write_bytes(eicar_bytes)
        os.link(tmp_path / f"wirus{number}.com", tmp_path / f"kopia{number}.com")
    paths = [str(tmp_path / f"wirus{number}.com") for number in range(7)]
    window._carry_out(                                               # noqa: SLF001
        "kwarantanna", lambda: [window.controller.quarantine_path(path) for path in paths]
    )
    settle(window, lambda: window.answers)
    [said] = window.answers
    assert "wirus0.com" in said and "nadal na dysku pod 1 inną nazwą" in said
    assert "wirus5.com" not in said and "i jeszcze 2" in said


def test_a_double_click_is_no_failure(window, scanned, suspended):
    """The second one finds the work done, or under way.  That is nothing to complain about."""
    for _ in range(2):
        scanned("Kwarantanna", "0.com")
    settle(window, lambda: results(window)["0.com"] == "w kwarantannie")
    for button in ("Kwarantanna", "Usuń", "Ignoruj"):
        scanned(button, "0.com")
        assert "w kwarantannie" in window.var_status.get()
    assert window.controller.config.excluded_paths == []
    details = window.show_details("Analiza", str(scanned.folder / "0.com"), "")
    assert set(buttons(details)) == {"Zamknij"}
    refresh(window)
    window.suspended_tree.selection_set(window.suspended_tree.get_children()[0])
    settle(window)                                   # the others are files nobody has touched
    end = buttons(window.tab_dashboard)["Zakończ program"]
    for _ in range(2):
        end.invoke()
    settle(window, lambda: not window.controller.suspended_rows())
    end.invoke()
    quiet_since = time.monotonic()
    settle(window, lambda: time.monotonic() > quiet_since + 0.1)
    assert window.answers == [], "żadnego okienka"


@pytest.mark.parametrize("button", ["Kwarantanna", "Usuń"])
def test_a_second_click_just_when_the_work_is_done(window, scanned, monkeypatch, button):
    """The file was still in its place, and a moment later nothing was under way any more."""
    controller, go_on = window.controller, threading.Event()
    put_away, look = controller.quarantine_path, controller.whereabouts

    def look_and_wait(path):
        where = look(path)
        go_on.set()
        settle(window, lambda: not window._under_way)                # noqa: SLF001
        return where

    monkeypatch.setattr(
        controller, "quarantine_path", lambda path: go_on.wait(10) and put_away(path)
    )
    scanned("Kwarantanna", "0.com")
    monkeypatch.setattr(controller, "whereabouts", look_and_wait)
    scanned(button, "0.com")
    go_on.set()
    settle(window, lambda: not window._under_way)                    # noqa: SLF001
    settle(window, lambda: results(window)["0.com"] == "w kwarantannie")
    quiet_since = time.monotonic()
    settle(window, lambda: time.monotonic() > quiet_since + 0.1)
    assert window.answers == []


def test_a_file_is_put_away_once_from_its_details(window, scanned):
    """The button stayed as it was.  Whoever pressed it again was told that it had failed,
    and the file was in quarantine."""
    opened = {
        name: buttons(window.show_details("Analiza", str(scanned.folder / name), ""))["Kwarantanna"]
        for name in ("0.com", "1.com", "2.com")
    }
    for _ in range(2):
        opened["0.com"].invoke()
    settle(window, lambda: "disabled" in str(opened["0.com"].cget("state")))
    assert opened["0.com"].cget("text") == "W kwarantannie"
    assert "disabled" not in str(opened["1.com"].cget("state"))
    scanned("Usuń", "1.com")                                         # from the table behind it
    settle(window, lambda: opened["1.com"].cget("text") == "Usunięty")
    # Something else has got there first.
    (scanned.folder / "2.com").unlink()
    opened["2.com"].invoke()
    settle(window, lambda: any("2.com" in text for text in window.answers))
    assert len(window.answers) == 2, "pytanie o usunięcie 1.com i jedna wiadomość o 2.com"
    assert "disabled" not in str(opened["2.com"].cget("state")), "może się jeszcze udać"


def test_an_answer_stays_long_enough_to_be_read(window):
    """The line about the state of things took its place after half a second."""
    window._leave_alone("/dom/plik.exe")                             # noqa: SLF001
    refresh(window)
    assert "/dom/plik.exe" in window.var_status.get()
    window._status_until = 0.0                                       # noqa: SLF001
    refresh(window)
    assert window.var_status.get().startswith("Stan: ")


@pytest.fixture()
def sources(window, monkeypatch):
    """What becomes of an update, without a network."""
    results = [
        FeedResult("github_curated", ok=False, error="Błąd sieci"),
        FeedResult("feodo_ipblocklist", ok=True, added=5, updated=1),
    ]
    updater = window.controller.updater
    as_it_is = updater.available
    failed = {"github_curated": {"last_error": "Błąd sieci", "why": "brak połączenia z internetem"}}
    monkeypatch.setattr(updater, "update", lambda *a, **more: list(results))
    monkeypatch.setattr(
        updater, "available", lambda: [{**row, **failed.get(row["id"], {})} for row in as_it_is()]
    )
    window.feeds_tree.selection_set("github_curated")
    return results


@pytest.mark.parametrize("button", ["Aktualizuj wszystkie", "Aktualizuj wybrane"])
def test_whoever_asks_for_an_update_hears_what_came_of_it(window, sources, button):
    """Without a network a bar moved for a moment, and that was all."""
    ask = buttons(window.tab_database)[button]
    ask.invoke()
    settle(window, lambda: refresh(window) or window.answers)
    [said] = window.answers
    assert "Nie pobrano: GitHub (brak połączenia z internetem)." in said and "Feodo" not in said
    assert "nowych wskaźników: 5" in said, "to się udało"
    del window.answers[:]
    sources[0].ok = True
    ask.invoke()
    settle(window, lambda: refresh(window) or "zaktualizowana" in window.var_status.get())
    assert "nowych wskaźników: 5" in window.var_status.get()
    sources[1].added = sources[1].updated = 0
    ask.invoke()
    settle(window, lambda: refresh(window) or "nic nowego" in window.var_status.get())
    assert window.answers == []


def test_an_update_without_a_source_says_so(window, sources):
    del sources[:]
    window.controller.config.feeds_enabled = []
    window.on_update_all()
    settle(window, lambda: refresh(window) or window.answers)
    assert "Żadne źródło nie jest włączone" in window.answers[0]


def test_whoever_asks_while_an_update_is_running_is_told_about_that_one(
    window, sources, monkeypatch
):
    going = threading.Event()
    monkeypatch.setattr(
        window.controller.updater, "update", lambda *a, **more: going.wait(10) and list(sources)
    )
    window.controller.update_database()                              # by itself
    window._status_until = 0.0                                       # noqa: SLF001
    refresh(window)
    assert "trwa aktualizacja" in window.var_status.get()
    window.on_update_all()
    assert window.answers == ["Aktualizacja już trwa."]
    going.set()
    settle(window, lambda: refresh(window) or len(window.answers) == 2)
    assert "Nie pobrano" in window.answers[1]


def test_an_update_by_itself_interrupts_nobody(window, sources):
    window.controller.update_database()
    settle(window, lambda: not window.controller.update_running)
    refresh(window)
    assert window.answers == [], "nikt o nic nie pytał"


@pytest.mark.parametrize(
    "content, outcome", [(EICAR, "krytyczny"), (b"nic takiego", "czysty")], ids=["zły", "czysty"]
)
def test_the_result_of_another_look_is_shown(window, tmp_path, content, outcome):
    """Only the log had it."""
    sample = tmp_path / "próbka.com"
    sample.write_bytes(content)
    assert window.controller.quarantine_path(str(sample)).ok
    sample.write_text("nowy plik o tej samej nazwie")
    window._refresh_quarantine()                                     # noqa: SLF001
    window.quarantine_tree.selection_set(window.quarantine_tree.get_children())
    buttons(window.tab_quarantine)["Przeskanuj ponownie"].invoke()
    found: list = []
    settle(window, lambda: found.extend(
        w for w in window.root.winfo_children() if w.winfo_class() == "Toplevel") or found)
    said = texts(found[0])
    assert "Ponowna analiza: próbka.com" in said and f"Poziom: {outcome}" in said
    # It was about the one in quarantine.
    assert window.controller.verdict_for_path(str(sample)) is None


@pytest.mark.parametrize("clicks", [[True, False, True], [True, False, True, False]])
def test_the_last_click_on_the_protection_switch_counts(window, monkeypatch, clicks):
    """Switching takes a moment, and the clicks are carried out one after another."""
    state, one_at_a_time = [], threading.Lock()

    def slowly(enabled, *, remember=False):
        with one_at_a_time:
            time.sleep(0.02)
            state.append(enabled)
        return True

    with monkeypatch.context() as patch:
        patch.setattr(window.controller, "set_realtime", slowly)
        for wanted in clicks:
            window.var_realtime.set(wanted)
            window.on_toggle_realtime()
        workers = window.controller._tasks                           # noqa: SLF001
        settle(window, lambda: not any(worker.is_alive() for worker in workers))
    assert state[-1] is clicks[-1]


def test_a_flood_of_threats_does_not_freeze_the_window(window, monkeypatch):
    """Every single quarantined file had the whole vault read and the table drawn again.
    With a thousand of them the window stood still for seconds at a time."""
    controller = window.controller
    vault: list[QuarantineEntry] = []
    drawn: list[int] = []
    monkeypatch.setattr(controller.quarantine, "list", lambda: list(vault))
    insert = window.quarantine_tree.insert
    monkeypatch.setattr(
        window.quarantine_tree, "insert", lambda *a, **k: drawn.append(1) or insert(*a, **k)
    )
    settle(window)
    for number in range(60):
        vault.append(QuarantineEntry(f"id{number}", f"/dom/plik{number}", "x", 1, "", "Zly",
                                     quarantined_at=1000.0 + number))
        controller.bus.publish(EventType.QUARANTINE_CHANGED, "")
        controller.bus.publish(EventType.ACTION_TAKEN, "", kind="quarantine", target="x", ok=True)
    window._pump()                                                   # noqa: SLF001
    assert len(drawn) == 60, "każdy wiersz raz, a nie wszystkie przy każdym pliku"
    assert [row[0] for row in rows(window.quarantine_tree)] == [f"plik{n}" for n in range(59, -1, -1)]

    # Later ones find their place, and those that are gone leave it.
    del drawn[:]
    vault.append(QuarantineEntry("nowy", "/dom/nowy", "x", 1, "", "Zly", quarantined_at=2000.0))
    del vault[30]
    controller.bus.publish(EventType.QUARANTINE_CHANGED, "")
    window._pump()                                                   # noqa: SLF001
    assert len(drawn) == 1
    shown = [row[0] for row in rows(window.quarantine_tree)]
    assert shown == ["nowy", *(f"plik{n}" for n in range(59, -1, -1) if n != 30)]


def test_alerts_that_come_together_are_all_shown(window, bus):
    """The table repeated the last one as many times as there were."""
    for number in range(3):
        bus.publish(EventType.BEHAVIOR_ALERT, f"alert {number}", process="zly", pid=number)
    settle(window, lambda: len(rows(window.alerts_tree)) == 3)
    assert [row[3] for row in rows(window.alerts_tree)] == ["alert 2", "alert 1", "alert 0"]


def test_the_log_is_not_a_list_of_files(window, tmp_path):
    for number in range(20):
        (tmp_path / f"{number}.txt").write_text("nic")
    window._start_scan([str(tmp_path)])                              # noqa: SLF001
    settle(window, lambda: "Skanowanie zakończone" in window.log_text.get("1.0", "end"))
    log = window.log_text.get("1.0", "end")
    assert ".txt" not in log and log.count("Skanowanie zakończone") == 1


@pytest.mark.parametrize(
    "progress, shown",
    [
        ({"total": 200, "done": 50, "percent": 25.0}, "50/200 — zdjęcie.jpg"),
        ({"total": None, "done": 1}, "1 plik — zdjęcie.jpg"),
        ({"total": None, "done": 41_770}, "41770 plików — zdjęcie.jpg"),
        ({"total": 2, "done": 2, "running": False, "finished_at": 1.0, "threats": 1},
         "Skanowanie zakończone: 2 pliki, zagrożeń: 1."),
    ],
)
def test_what_is_said_about_a_running_scan(window, monkeypatch, progress, shown):
    known = {**window.controller.scan_progress(), "running": True, "current": "zdjęcie.jpg"}
    monkeypatch.setattr(window.controller, "scan_progress", lambda: {**known, **progress})
    window._refresh_progress()                                       # noqa: SLF001
    assert window.var_scan_current.get() == shown


def test_old_errors_are_found_in_the_log(window, bus):
    """Only the last two hundred entries were looked through, and of all the others nothing
    was left when the filter was taken away again."""
    bus.publish(EventType.LOG, "dawny błąd", level="error")
    for number in range(300):
        bus.publish(EventType.LOG, f"wpis {number}")
    settle(window, lambda: "wpis 299" in window.log_text.get("1.0", "end"))
    for choice, others in (("Tylko błędy", False), ("Wszystko", True)):
        window.var_log_filter.set(choice)
        window.on_log_filter()
        shown = window.log_text.get("1.0", "end")
        assert "dawny błąd" in shown and ("wpis 0" in shown) is others


# --------------------------------------------------------------------------
# The question everything leads up to
# --------------------------------------------------------------------------
@pytest.fixture()
def suspended(window):
    """A real program, suspended and waiting for the user's decision."""
    process = subprocess.Popen(["sleep", "60"])
    responder = window.controller.responder
    responder._freeze(process.pid)                                   # noqa: SLF001
    responder._suspended[process.pid] = SuspendedProcess(            # noqa: SLF001
        pid=process.pid, created=0.0, name="sleep", cmdline="sleep 60",
        threat_name="Behav.EncryptInPlace", score=85.0, reasons=["17 dokumentów zamienionych w szum"],
    )
    yield process
    process.kill()
    process.wait(5)


def question(window):
    found = [w for w in window.root.winfo_children() if w.winfo_class() == "Toplevel"]
    assert len(found) == 1, "jedno pytanie, nie zero i nie seria"
    return found[0]


@pytest.fixture()
def left_behind(window, tmp_path, monkeypatch):
    """A culprit that has ended by itself, and the file it can be started from again."""
    program = tmp_path / "zly.py"
    program.write_text("import time; time.sleep(60)\n")
    process = subprocess.Popen([sys.executable, str(program)])
    responder = window.controller.responder
    verdict = ProcessVerdict(
        pid=process.pid, created=describe_process(process.pid).created, score=90.0,
        severity=Severity.HIGH, program=str(program),
        detections=[Detection(DetectionLayer.BEHAVIOR, "encrypt_in_place", "Behav.EncryptInPlace", 90.0)],
    )
    # Its evidence outlives it as well.
    monkeypatch.setattr(window.controller.behavior, "verdicts", lambda now=None: [verdict])
    assert responder.handle_process_threat(verdict)[0].ok
    process.kill()
    process.wait(5)
    return program


@pytest.mark.parametrize("trusted", [False, True])
def test_the_user_is_asked_about_a_file_that_was_left(window, left_behind, trusted):
    """The window said that the program was running, and that it was not suspended."""
    window._refresh_dashboard()                                      # noqa: SLF001
    settle(window)
    asked = question(window)
    said = texts(asked)
    assert "Został plik programu „zly.py”" in said and "już nie działa" in said
    assert "PID" in said and "Działa niebezpieczny" not in window.var_banner_detail.get()
    assert "został jego plik: zly.py" in window.var_banner_detail.get()
    choice = {False: "Zabierz do kwarantanny", True: "Zostaw — znam ten program"}
    assert set(buttons(asked)) == {*choice.values(), "Zdecyduję później"}
    buttons(asked)[choice[trusted]].invoke()
    settle(window, lambda: not window.controller.suspended_rows())
    settle(window, lambda: left_behind.exists() is trusted)
    assert window.answers == [], "żadnego błędu"


@pytest.mark.parametrize("left", [True, False], ids=["z-plikiem", "bez-pliku"])
def test_the_user_is_told_about_a_program_that_got_away(window, tmp_path, left):
    """It had destroyed documents and ended by itself.  The window was green."""
    program = tmp_path / "zly.py"
    program.write_text("import time; print(flush=True); time.sleep(60)")
    process = subprocess.Popen([sys.executable, str(program)], stdout=subprocess.PIPE)
    process.stdout.readline()
    destroy(window.controller, process, BILLS[:12])
    if not left:
        program.unlink()
    process.kill()
    process.wait(5)
    process.stdout.close()
    look_around(window.controller)
    window._refresh_dashboard()                                      # noqa: SLF001
    settle(window)
    assert window.banner.cget("text") == "ZAGROŻENIE"
    assert "zly.py prawdopodobnie zniszczył 12 dokumentów" in window.var_banner_detail.get()
    asked = question(window)
    said, answers = texts(asked), buttons(asked)
    assert BILLS[0] in said and "tylko poszlaki" in said and "Zatrzymałem" not in said
    # What stands below the table says the same as the question.
    shown = {str(button.cget("text")) for button in (window.btn_end, window.btn_keep)}
    if left:
        assert shown == {"Zabierz do kwarantanny", "Zostaw — znam ten program"} < set(answers)
        answers["Zabierz do kwarantanny"].invoke()
    else:
        assert set(answers) == {"Rozumiem"} and window.btn_end.instate(["disabled"])
        answers["Rozumiem"].invoke()
    settle(window, lambda: not window.controller.suspended_rows())
    window._refresh_dashboard()                                      # noqa: SLF001
    assert "zly.py" not in window.var_banner_detail.get() and window.answers == []
    settle(window, lambda: not program.exists())


@pytest.mark.parametrize("where", ["pytanie", "lista"])
def test_the_user_is_told_about_documents_nobody_knows_who_destroyed(window, where):
    destroy(window.controller, None, BILLS[:12])
    look_around(window.controller)
    window._refresh_dashboard()                                      # noqa: SLF001
    settle(window)
    said, answers = texts(question(window)), buttons(question(window))
    assert "Nie wiadomo, kto zniszczył pliki" in said and "pełne skanowanie" in said
    assert BILLS[0] in said and set(answers) == {"Rozumiem"}
    [row] = rows(window.suspended_tree)
    assert row[0] == "nieznany program" and "nie wiadomo, kto to był" in row
    assert window.btn_end.instate(["disabled"]) and window.btn_keep.cget("text") == "Rozumiem"
    (answers["Rozumiem"] if where == "pytanie" else window.btn_keep).invoke()
    settle(window, lambda: "przyjęto do wiadomości" in window.var_status.get())
    assert "Nieznany program: " in window.var_status.get() and "PID" not in window.var_status.get()
    window._refresh_dashboard()                                      # noqa: SLF001
    settle(window)
    assert rows(window.suspended_tree) == [] and window.answers == []
    assert "dokument" not in window.var_banner_detail.get()
    assert not [w for w in window.root.winfo_children() if w.winfo_class() == "Toplevel"]


def test_closing_the_window_does_not_ask_about_what_has_ended(window, left_behind):
    """There is nothing to keep an eye on, and it will be there the next time."""
    window.on_close()
    assert window.answers == [] and left_behind.exists()


def test_the_user_is_asked_what_to_do(window, suspended):
    window._refresh_dashboard()                                      # noqa: SLF001
    settle(window)
    window._refresh_dashboard()                                      # noqa: SLF001
    asked = question(window)
    said = texts(asked)
    assert "Zatrzymałem program „sleep”" in said and "17 dokumentów" in said
    assert set(buttons(asked)) == {
        "Zakończ program", "Wznów — znam ten program", "Zdecyduję później"
    }
    assert window.banner.cget("text") == "ZAGROŻENIE"
    assert rows(window.suspended_tree)[0][0] == "sleep"


def refresh(window) -> None:
    window._refresh_dashboard()                                      # noqa: SLF001
    settle(window)


@pytest.mark.parametrize("decision", ["koniec", "wznowienie", "to-nie-on"])
def test_a_question_that_was_answered_elsewhere_says_so(window, config, suspended, decision):
    """In the terminal, or by Aegis itself.  "Program stoi i nic już nie zrobi", it said, while
    the program was destroying the rest or had been in quarantine for an hour."""
    refresh(window)
    asked = question(window)
    assert "Program stoi" in texts(asked)
    terminal = Responder(config, window.controller.bus, None)
    if decision == "koniec":
        assert terminal.end_suspended(suspended.pid)[0].ok
        expected = "został zakończony"
    elif decision == "wznowienie":
        assert terminal.resume_process(suspended.pid).ok
        expected = "został wznowiony"
    else:
        assert terminal.release(suspended.pid, "to nie on").ok
        expected = "to nie on niszczył pliki"
    refresh(window)
    said = texts(asked)
    assert expected in said and "sleep" in said and "Program stoi" not in said
    assert "17 dokumentów" in said, "co się stało, warto wiedzieć i potem"
    assert set(buttons(asked)) == {"Zamknij"}, "nie ma już o czym decydować"

    window.controller.responder._settled.clear()                     # noqa: SLF001 - later on
    refresh(window)
    assert texts(asked) == said, "co raz powiedziano, zostaje"
    buttons(asked)["Zamknij"].invoke()
    refresh(window)
    assert not asked.winfo_exists() and window.answers == []


def test_a_question_goes_away_with_the_decision_made_next_to_it(window, suspended):
    """With the buttons below the table, that is.  The user knows what he has just done."""
    refresh(window)
    buttons(window.tab_dashboard)["Wznów — znam ten program"].invoke()
    settle(window, lambda: not window.controller.suspended_rows())
    refresh(window)
    assert [w for w in window.root.winfo_children() if w.winfo_class() == "Toplevel"] == []


def test_a_question_follows_what_becomes_of_the_program(window, suspended, tmp_path):
    """A verdict can be taken back for a while, and a program may end before anybody has
    decided.  Then something else is to be decided about."""
    program = tmp_path / "zly.py"
    program.write_text("pass")
    responder = window.controller.responder
    responder._suspended[suspended.pid].program = str(program)       # noqa: SLF001
    refresh(window)
    asked = question(window)
    responder.reconsider(suspended.pid, "pliki niszczą się dalej")
    refresh(window)
    assert "zostanie wznowiony sam" in texts(asked) and "Program stoi" not in texts(asked)
    responder.confirm(suspended.pid, beyond_doubt=False)
    refresh(window)
    assert "Program stoi" in texts(asked)
    suspended.kill()
    suspended.wait(5)
    refresh(window)
    assert question(window) is asked, "jedno okno, a nie nowe za każdym razem"
    assert "Został plik programu" in texts(asked) and "Zabierz do kwarantanny" in buttons(asked)


def test_whoever_comes_back_is_asked_about_again(window, suspended):
    """Let go, because it seemed to be somebody else, and caught once more.  The question from
    before had been answered with "Zdecyduję później", or closed when it had become idle."""
    responder = window.controller.responder
    refresh(window)
    buttons(question(window))["Zdecyduję później"].invoke()
    record = responder._suspended[suspended.pid]                     # noqa: SLF001
    assert responder.release(suspended.pid, "to nie on").ok
    refresh(window)
    responder._suspended[suspended.pid] = record                     # noqa: SLF001
    responder._save_suspended()                                      # noqa: SLF001
    refresh(window)
    asked = question(window)
    assert "Program stoi" in texts(asked)
    # And a question that has become idle meanwhile is one again.
    assert responder.release(suspended.pid, "to nie on").ok
    refresh(window)
    assert set(buttons(asked)) == {"Zamknij"}
    responder._suspended[suspended.pid] = record                     # noqa: SLF001
    responder._save_suspended()                                      # noqa: SLF001
    refresh(window)
    assert question(window) is asked and "Zakończ program" in buttons(asked)


@pytest.fixture()
def about_to_end(window, suspended):
    """With "zakończ od razu", found guilty for the time being: a minute is left."""
    window.controller.config.behavior_action = ActionKind.KILL_PROCESS
    responder = window.controller.responder
    responder._suspended[suspended.pid].presumed = True              # noqa: SLF001
    responder.confirm(suspended.pid, beyond_doubt=False)
    return suspended


def test_the_user_is_told_when_the_program_will_be_ended(window, about_to_end):
    """The question offered "Zdecyduję później", and a minute later there was nothing left to
    decide: the program had been ended and its file taken away.  Only the log had said so."""
    refresh(window)
    asked, now = question(window), time.time()
    at = {time.strftime("%H:%M:%S", time.localtime(now + after)) for after in range(50, 62)}
    for said in (
        texts(asked), window.var_banner_detail.get(), str(rows(window.suspended_tree)[0]),
    ):
        assert any(moment in said for moment in at), said
    assert "Zdecyduję później" not in buttons(asked), "bo nie będzie już o czym"
    window.controller.responder.confirm(about_to_end.pid)            # when the minute is over
    assert about_to_end.wait(5) is not None
    refresh(window)
    assert "został zakończony" in texts(asked) and set(buttons(asked)) == {"Zamknij"}
    # Somebody may still ask for it, with a click made just before that or in the terminal.
    late = window.controller.resume_suspended(about_to_end.pid)
    assert not late.ok and "sleep" in late.detail and "zakończono" in late.detail


def test_the_user_may_take_his_time_after_all(window, about_to_end):
    refresh(window)
    buttons(question(window))["Nie kończ — zdecyduję później"].invoke()
    settle(window, lambda: window.controller.suspended_rows()[0]["state"] == "czeka na decyzję")
    window.controller.responder.confirm(about_to_end.pid)            # when the minute is over
    assert about_to_end.poll() is None and state(about_to_end) == "T"
    refresh(window)
    assert "Zdecyduj, co z nim zrobić" in window.var_banner_detail.get()
    buttons(window.tab_dashboard)["Co zrobił?"].invoke()
    settle(window)
    assert "Program stoi" in texts(question(window)), "do pytania można wrócić"
    window.controller.end_suspended(about_to_end.pid)
    window._carry_out("odłożenie decyzji", window.controller.postpone, about_to_end.pid)  # noqa: SLF001
    settle(window, lambda: any("zakończono" in said for said in window.answers))


def test_a_question_does_not_push_the_rest_out_of_the_window(window, suspended):
    window.root.geometry("{}x{}".format(*window.root.minsize()))
    window._refresh_dashboard()                                      # noqa: SLF001
    settle(window)
    settle(window)
    assert out_of_sight(window.tab_dashboard) == []


@pytest.fixture(params=["okno", "terminal"])
def reported(request, window, monkeypatch, tmp_path, eicar_bytes):
    """Files with a virus in them that have been found by protection, and only reported - by
    our own or by one that is running in a terminal."""
    controller, told = window.controller, []
    controller.config.realtime_action = ActionKind.REPORT
    monkeypatch.setattr(controller, "guards", lambda: [
        {"pid": 4321, "paths": None, "missing": [], "uncovered": [], "unhandled": told}
    ] if told else [])
    paths = [str(tmp_path / "watched" / name) for name in ("wirus.com", "drugi.com")]
    for number, path in enumerate(paths):
        Path(path).write_bytes(eicar_bytes)
        if request.param == "okno":
            controller.responder.handle_file_threat(controller.scanner.scan_file(path))
        else:
            verdict = controller.scanner.scan_bytes(eicar_bytes, path, announce=False)
            told.append({"found_at": float(number), "verdict": verdict.to_dict()})
    refresh(window)
    return paths


@pytest.mark.parametrize(
    "button, result",
    [("Do kwarantanny", "zabrany"), ("Usuń trwale", "usunięty"),
     ("Ignoruj — znam ten plik", "ignorowany")],
)
def test_an_unhandled_file_can_be_dealt_with_where_it_is_mentioned(
    window, reported, button, result
):
    """The dashboard told the user to do so, and there was nothing to do it with."""
    first, second = reported
    assert "wirus.com" in window.var_banner_detail.get()
    assert {row[-1] for row in rows(window.suspended_tree)} == set(reported)
    window.suspended_tree.selection_set(first)
    settle(window)
    for _ in range(2):                       # a double click is no failure, either
        buttons(window.tab_dashboard)[button].invoke()
        settle(window, lambda: not window._under_way)                # noqa: SLF001
        refresh(window)
    settle(window, lambda: [row[-1] for row in rows(window.suspended_tree)] == [second])
    assert os.path.exists(first) is (result == "ignorowany")
    assert (first in window.controller.config.excluded_paths) is (result == "ignorowany")
    assert len(window.controller.quarantine_items()) == (result == "zabrany")
    # Whoever clicks twice, or goes on clicking, has not decided about the next one.
    assert os.path.exists(second) and window.suspended_tree.selection() == ()
    assert window.controller.config.excluded_paths == ([first] if result == "ignorowany" else [])
    assert [text for text in window.answers if "Usunąć trwale" not in text] == []


def test_the_dashboard_explains_what_is_wrong_with_a_file(window, reported):
    window.suspended_tree.selection_set(reported[0])
    settle(window)
    buttons(window.tab_dashboard)["Szczegóły"].invoke()
    [details] = [child for child in window.root.winfo_children() if child.winfo_class() == "Toplevel"]
    assert "EICAR" in texts(details) and "wirus.com" in texts(details)


def test_programs_and_files_fit_into_the_smallest_window(window, suspended, reported):
    """One list for both, or there would be no room for the rest."""
    window.root.geometry("{}x{}".format(*window.root.minsize()))
    refresh(window)
    settle(window)
    assert [row[0] for row in rows(window.suspended_tree)] == ["sleep", "wirus.com", "drugi.com"]
    for chosen, there in (reported[0], "Do kwarantanny"), (None, "Zakończ program"):
        window.suspended_tree.selection_set(chosen or window.suspended_tree.get_children()[0])
        settle(window)
        settle(window)
        assert there in buttons(window.tab_dashboard)
        assert out_of_sight(window.tab_dashboard) == []


@pytest.mark.parametrize("decision", ["Zakończ program", "Wznów — znam ten program"])
def test_the_decision_is_carried_out(window, suspended, decision):
    window._refresh_dashboard()                                      # noqa: SLF001
    buttons(question(window))[decision].invoke()
    settle(window, lambda: not window.controller.suspended_rows())
    if decision.startswith("Zakończ"):
        assert suspended.wait(5) is not None
    else:
        assert suspended.poll() is None
        with open(f"/proc/{suspended.pid}/stat", encoding="ascii") as fh:
            assert fh.read().rsplit(")", 1)[1].split()[0] != "T"
    window._refresh_dashboard()                                      # noqa: SLF001
    assert window.banner.cget("text") != "ZAGROŻENIE"
    assert not window.suspended_box.winfo_ismapped()


def test_closing_does_not_forget_about_suspended_programs(window, suspended):
    window.on_close()
    assert "sleep" in window.answers[-1]
    assert suspended.wait(5) is not None, "odpowiedź brzmiała: zakończ"


def state(process) -> str:
    with open(f"/proc/{process.pid}/stat", encoding="ascii") as handle:
        return handle.read().rsplit(")", 1)[1].split()[0]


@pytest.fixture()
def suspect(window, suspended):
    """Another one, but this one is only being checked and may well be innocent."""
    process = subprocess.Popen(["sleep", "60"])
    responder = window.controller.responder
    responder._freeze(process.pid)                                   # noqa: SLF001
    responder._suspended[process.pid] = SuspendedProcess(            # noqa: SLF001
        pid=process.pid, created=0.0, name="porządny", presumed=True, since=time.time(),
    )
    yield process
    process.kill()
    process.wait(5)


@pytest.mark.parametrize("protection", [True, False], ids=["ochrona", "bez-ochrony"])
@pytest.mark.parametrize("answer", [True, False], ids=["zakończ", "zostaw"])
def test_closing_does_no_harm_to_a_mere_suspect(window, suspended, suspect, protection, answer,
                                                monkeypatch):
    """It was ended along with the culprit and its file taken away - or, if the answer was
    no and nobody was left to clear it, it stood still for good."""
    asked = []
    monkeypatch.setattr(
        app_mod.messagebox, "askyesnocancel", lambda title, text: asked.append(text) or answer
    )
    if protection:
        assert window.controller.set_realtime(True)
    window.on_close()
    assert len(asked) == 1 and "sleep" in asked[0] and "porządny" not in asked[0]
    assert suspect.poll() is None and state(suspect) != "T"
    assert (suspended.poll() is not None or state(suspended) == "Z") is answer


def test_whoever_stays_after_all_stays_protected(window, suspended, suspect, monkeypatch):
    """To learn what to ask about, protection has to come to its conclusions first."""
    monkeypatch.setattr(app_mod.messagebox, "askyesnocancel", lambda title, text: None)
    assert window.controller.set_realtime(True)
    window.on_close()
    settle(window, lambda: window.controller.realtime_running)
    assert not window._closing                                       # noqa: SLF001


def test_a_suspect_of_another_aegis_is_its_own_affair(window, suspect, suspended, monkeypatch):
    terminal = {"pid": 4321, "paths": ["/gdzie/indziej"], "missing": [], "uncovered": []}
    monkeypatch.setattr(window.controller, "guards", lambda: [terminal])
    monkeypatch.setattr(app_mod.messagebox, "askyesnocancel", lambda title, text: True)
    window.on_close()
    assert suspect.poll() is None and state(suspect) == "T", "ktoś go właśnie sprawdza"


def test_a_window_that_is_told_to_end_does_so_tidily(config, bus):
    """``kill``, a closed terminal, Ctrl+C.  Tk swallowed the last one now and then, and what
    remained was a window in which nothing happened any more."""
    pytest.importorskip("tkinter")
    config.auto_update_on_start = False
    config.save()
    suspect = subprocess.Popen(["sleep", "60"])
    aegis = subprocess.Popen(
        [sys.executable, "-m", "aegis", "--data-dir", str(config.data_dir), "gui"],
        cwd=Path(__file__).resolve().parents[1], stderr=subprocess.PIPE,
    )
    try:
        deadline = time.monotonic() + 15
        while not list(config.data_dir.glob("realtime-*.json")):
            if aegis.poll() == 2:
                pytest.skip("brak ekranu")
            assert time.monotonic() < deadline and aegis.poll() is None
            time.sleep(0.02)
        verdict = ProcessVerdict(
            pid=suspect.pid, created=describe_process(suspect.pid).created, score=90.0,
            severity=Severity.HIGH, circumstantial=True,
            detections=[Detection(DetectionLayer.BEHAVIOR, "mass_file_modify", "Test", 90.0)],
        )
        responder = Responder(config, bus, None)
        assert responder.handle_process_threat(verdict)[0].ok
        while state(suspect) != "T":
            assert time.monotonic() < deadline
            time.sleep(0.01)
        # Whoever wanted to find out about it has ended meanwhile.
        responder.suspended()[0].examiner = (2**22 + 7, 1.0)
        responder._save_suspended()                                  # noqa: SLF001
        aegis.terminate()
        assert aegis.wait(10) == 0
        assert aegis.stderr.read() == b""
        assert list(config.data_dir.glob("realtime-*.json")) == []
        assert state(suspect) != "T", "nikt go już nie sprawdzi, więc nie może tak stać"
    finally:
        for process in (aegis, suspect):
            process.kill()
            process.wait(5)
        aegis.stderr.close()


def test_protection_in_a_terminal_is_not_called_switched_off(window, monkeypatch):
    folders = window.controller.config.realtime_paths
    terminal = [{"pid": 4321, "paths": folders, "missing": [], "uncovered": []}]
    monkeypatch.setattr(window.controller, "guards", lambda: terminal)
    window._refresh_dashboard()                                      # noqa: SLF001
    for said in (window.var_realtime_detail.get(), window.var_status.get()):
        assert "włączona (w procesie 4321)" in said and "wyłączona" not in said


@pytest.mark.parametrize("where", ["tutaj", "w terminalu"])
def test_the_window_says_how_many_files_have_not_been_checked_yet(window, monkeypatch, where):
    """After an archive with thousands of them has been unpacked, that takes minutes.  A few
    are always there, and nothing to talk about."""
    controller, folders = window.controller, window.controller.config.realtime_paths
    says = {"paths": folders, "missing": [], "uncovered": [], "unchecked": 0}
    if where == "tutaj":
        monkeypatch.setattr(type(controller), "realtime_running", True)
        monkeypatch.setattr(controller.monitor, "status", lambda: dict(says))
    else:
        monkeypatch.setattr(controller, "guards", lambda: [{"pid": 4321, **says}])
    for number, said in ((0, False), (9, False), (3200, True)):
        says["unchecked"] = number
        refresh(window)
        assert ("niesprawdzone nowe pliki: 3200" in window.var_realtime_detail.get()) is said


def test_folders_that_nobody_guards_are_marked(window, monkeypatch, tmp_path):
    """They were listed as "Pilnowane katalogi" all the time."""
    documents, pictures = window.controller.config.realtime_paths[0], str(tmp_path / "Obrazy")
    window.controller.config.realtime_paths.append(pictures)
    terminal = {"pid": 4321, "paths": [documents], "missing": [], "uncovered": []}

    def shown() -> list[str]:
        window._refresh_realtime_status()                            # noqa: SLF001
        refresh(window)
        return [str(row[0]) for row in rows(window.paths_tree)]

    unprotected = "  — teraz nie jest chroniony"
    assert shown() == [documents + unprotected, pictures + unprotected]
    monkeypatch.setattr(window.controller, "guards", lambda: [terminal])
    window.paths_tree.selection_set(pictures)
    assert shown() == [documents, pictures + unprotected]
    assert window.paths_tree.selection() == (pictures,), "ktoś właśnie chce go usunąć z listy"
    assert "włączona częściowo (w procesie 4321)" in window.var_realtime_detail.get()
    assert f"Nikt nie pilnuje: {pictures}." in window.var_banner_detail.get()
    terminal.update(paths=[documents, pictures], missing=[pictures])
    assert shown() == [documents, pictures + "  — nie istnieje, więc nie jest chroniony"]
    terminal.update(missing=[], uncovered=[documents])
    assert shown() == [documents + "  — ma za dużo plików, żeby pilnować wszystkich", pictures]


def test_an_error_behind_a_button_gets_into_the_log(window, capfd):
    """Tk prints it on a terminal that nobody may be looking at, if there is one."""
    window.root.after(0, lambda: {}["brak"])
    settle(window, lambda: "KeyError" in window.log_text.get("1.0", "end"))
    assert window.ui_errors.pop().startswith("callback: KeyError") and not window.ui_errors
    assert "Traceback" in capfd.readouterr().err, "przyda się programiście"


def test_events_reach_the_window(window, bus):
    bus.publish(EventType.LOG, "zażółć gęślą jaźń", level="warning")
    settle(window, lambda: "zażółć gęślą jaźń" in window.log_text.get("1.0", "end"))
