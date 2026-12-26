"""Tkinter window for Aegis AV - widgets and wiring only.

This module is deliberately dumb.  Every decision ("is the user protected?",
"what does this verdict mean?", "is that setting valid?") lives in
:mod:`aegis.gui.controller`; here we only create widgets, push controller data
into them and forward clicks back.

Threading contract (Tk is not thread safe)
------------------------------------------
* Scans, database updates and per-row actions are started through the
  controller, which owns the worker threads.  Nothing in this file calls a
  blocking engine method - or ``time.sleep`` - on the main thread.
* Worker threads never touch a widget.  They publish :class:`aegis.events.Event`
  objects; the window drains the queue from :meth:`EventBus.listen` inside a
  ``root.after`` timer and processes at most :data:`MAX_EVENTS_PER_TICK` of
  them per tick, so an event flood degrades into a slight delay instead of a
  frozen UI.
* Closing the window cancels the timers, unsubscribes from the bus and calls
  :meth:`AegisController.shutdown`.

Tkinter itself is imported defensively: on a Linux box without ``python3-tk``
importing this module still succeeds and :func:`main` prints a Polish
explanation naming the fix instead of dumping an ``ImportError`` traceback.
"""

from __future__ import annotations

import argparse
import bisect
import os
import queue
import signal
import sys
import threading
import time
import traceback
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Sequence

from ..config import Config
from ..engine.verdict import count_pl, trouble_pl
from ..events import Event, EventType
from ..models import ActionResult
from .controller import ALWAYS_ON_PL, MANY_UNCHECKED, SIGNALS, AegisController, one_line

_TK_IMPORT_ERROR: Exception | None = None
try:  # pragma: no cover - exercised by whichever branch the host supports
    import tkinter as tk
    from tkinter import filedialog, messagebox, scrolledtext, ttk
except Exception as exc:  # noqa: BLE001 - a missing Tk must not break imports
    tk = None  # type: ignore[assignment]
    ttk = None  # type: ignore[assignment]
    filedialog = None  # type: ignore[assignment]
    messagebox = None  # type: ignore[assignment]
    scrolledtext = None  # type: ignore[assignment]
    _TK_IMPORT_ERROR = exc

__all__ = ["AegisApp", "main", "tkinter_available", "TK_MISSING_MESSAGE"]

TK_MISSING_MESSAGE = """\
Nie można uruchomić okna programu: w tym Pythonie brakuje biblioteki Tkinter.

Tkinter jest standardową częścią Pythona, ale w niektórych systemach
Linux trzeba go doinstalować osobno:

  Debian / Ubuntu / Mint   sudo apt install python3-tk
  Fedora / RHEL / Rocky    sudo dnf install python3-tkinter
  Arch / Manjaro           sudo pacman -S tk
  openSUSE                 sudo zypper install python3-tk
  Windows / macOS          zainstaluj Pythona z python.org (Tkinter jest w zestawie)

Do tego czasu cała funkcjonalność jest dostępna z wiersza poleceń:

  python3 -m aegis status
  python3 -m aegis scan ~/Pobrane --quarantine
  python3 -m aegis update
  python3 -m aegis --help
"""

NO_DISPLAY_MESSAGE = """\
Nie można otworzyć okna: brak dostępu do serwera graficznego.

Jeśli łączysz się przez SSH, włącz przekierowanie X11 (ssh -X) albo
uruchom program lokalnie.  W środowisku bez grafiki użyj wiersza poleceń:

  python3 -m aegis status
  python3 -m aegis scan ~/Pobrane
"""

# -- timings ---------------------------------------------------------------
POLL_MS = 100            # how often the event queue is drained
REFRESH_MS = 700         # how often the dashboard labels are refreshed
UPDATE_CHECK_MS = 600_000  # how often to see whether the database has got old
STATUS_SEC = 6.0         # how long an answer stays in the bar at the bottom
MAX_EVENTS_PER_TICK = 300  # bounded batch: a flood must not freeze the UI
MAX_LOG_LINES = 2000
MAX_ALERT_ROWS = 300

# -- palette ---------------------------------------------------------------
STATUS_COLORS: dict[str, str] = {
    "protected": "#1e8e3e",
    "warning": "#c77700",
    "threat": "#c5221f",
    "settled": "#4a5561",
}
#: Rows of the results that need attention, in this order; clean files follow.
ROW_ORDER = ("critical", "high", "medium", "low", "unchecked")

#: Everything that differs between the two looks.  ``tags`` colour table rows,
#: ``levels`` lines of the log.
THEMES: dict[str, dict[str, Any]] = {
    "light": {
        "window": "#eef0f3", "panel": "#ffffff", "text": "#1f2933", "muted": "#5b6672",
        "border": "#c3cad3", "button": "#e2e6eb", "active": "#d3d9e1", "select": "#2563c9",
        "tags": {
            "clean": "#1e7d38", "low": "#8a6d00", "medium": "#b25e00", "high": "#c5221f",
            "critical": "#8c1411", "unchecked": "#5b6672",
        },
        "levels": {
            "info": "#263238", "success": "#1e7d38", "warning": "#b25e00", "error": "#c5221f",
        },
    },
    "dark": {
        "window": "#1d2126", "panel": "#262b32", "text": "#e4e7eb", "muted": "#9aa5b1",
        "border": "#3b434d", "button": "#323941", "active": "#3f4853", "select": "#2f6fdb",
        "tags": {
            "clean": "#63c987", "low": "#dcc05a", "medium": "#f2a65a", "high": "#ff8078",
            "critical": "#ff5f56", "unchecked": "#9aa5b1",
        },
        "levels": {
            "info": "#e4e7eb", "success": "#63c987", "warning": "#f2a65a", "error": "#ff8078",
        },
    },
}
LEVEL_FILTERS: list[tuple[str, str]] = [
    ("Wszystko", ""),
    ("Ostrzeżenia i błędy", "warning"),
    ("Tylko błędy", "error"),
]

if sys.platform == "win32":  # pragma: no cover - platform dependent
    FONT = "Segoe UI"
elif sys.platform == "darwin":  # pragma: no cover - platform dependent
    FONT = "Helvetica Neue"
else:
    FONT = "DejaVu Sans"

FONT_BANNER = (FONT, 26, "bold")
FONT_H1 = (FONT, 14, "bold")
FONT_H2 = (FONT, 11, "bold")
FONT_BODY = (FONT, 10)
FONT_COUNTER = (FONT, 20, "bold")
FONT_MONO = ("Courier New" if sys.platform == "win32" else "monospace", 10)


def tkinter_available() -> bool:
    """``False`` on a box where ``import tkinter`` fails."""
    return tk is not None


def _identity(row: dict[str, Any]) -> tuple[int, float]:
    """Which program a row is about: numbers alone are given out again."""
    return row["pid"], row.get("created", 0.0)


def _cells(*values: Any) -> tuple[str, ...]:
    """One row of a table, whatever a file or a program in it is called."""
    return tuple(one_line(value) for value in values)


@dataclass
class _Question:
    """A window that asks about a program.  It has to be true for as long as it is open."""

    window: Any
    title: Any
    details: Any
    advice: Any                      # not a variable: Tcl minds which thread clears them away
    buttons: Any                     # the frame they are in
    row: dict[str, Any]              # the program, as last heard of
    said: Any = None                 # at the moment
    settled: bool = False            # there is nothing left to be asked


class AegisApp:
    """The main window: a notebook with seven tabs, in Polish."""

    def __init__(self, controller: AegisController | None = None, root: Any | None = None) -> None:
        if tk is None:  # pragma: no cover - guarded by main()
            raise RuntimeError(TK_MISSING_MESSAGE)
        self.controller = controller if controller is not None else AegisController()
        self.root = root if root is not None else tk.Tk()
        self.ui_errors: list[str] = []
        self.root.report_callback_exception = self._callback_failed
        self.told_to_leave = False                   # by a signal; see main()

        self._closing = False
        self._dashboard: dict[str, Any] = {}
        # One pending ``after`` id per repeating timer.  A plain list would grow
        # by one entry every 100 ms for as long as the window is open.
        self._after_ids: dict[str, Any] = {}
        self._progress_indeterminate = False
        self._update_progress_running = False
        self._log_lines = 0
        self._stale: dict[Callable[[], None], None] = {}         # to be drawn again, in order
        self._under_way: set[tuple[Any, ...]] = set()            # what the user has asked for
        self._protection_wanted = True               # by the last click on the switch
        self._failures: queue.SimpleQueue[tuple[str, str]] = queue.SimpleQueue()
        self._remarks: queue.SimpleQueue[tuple[str, list[str]]] = queue.SimpleQueue()
        self._answers: queue.SimpleQueue[Callable[[], Any]] = queue.SimpleQueue()
        self._status_until = 0.0                     # the bar at the bottom answers the user
        self._update_asked = False                   # and an answer is due when it is over
        self._details: list[tuple[Any, str]] = []    # buttons, and the files they put away
        self._choice_values: dict[str, dict[str, str]] = {}
        self._choice_labels: dict[str, dict[str, str]] = {}
        self._setting_widgets: dict[str, tuple[str, Any]] = {}
        self._settings_shown: dict[str, Any] = {}    # the form as it was filled in, unedited
        self._trees: list[Any] = []                  # repainted when the theme changes
        self._texts: list[Any] = []
        self._asked_about: set[tuple[int, float]] = set()
        self._questions: dict[tuple[int, float], _Question] = {}   # those on the screen
        self._decided_here: set[tuple[int, float]] = set()
        self._ranks: list[int] = []                  # of the rows on top of the results, in order
        self._row_ranks: dict[str, int] = {}
        self._suspended_shown: list[tuple[Any, ...]] | None = None
        self._unhandled_rows: dict[str, dict[str, Any]] = {}
        self._folders_shown: list[tuple[str, str]] | None = None
        self._suspended_rows: dict[str, dict[str, Any]] = {}     # by their place in the table

        self._event_token, self._events = self.controller.bus.listen(maxsize=8000)

        self._build_window()
        self._refresh_all()
        self._replay_history()
        self._schedule(POLL_MS, self._pump)
        self._schedule(REFRESH_MS, self._tick_refresh)
        self._schedule(3000, self._tick_update)

        if self.controller.config.realtime_enabled:
            self.controller.run_background(
                self.controller.set_realtime, True, label="ochrona w czasie rzeczywistym"
            )
        else:
            self.controller.run_background(
                self.controller.release_suspects, label="wznowienie sprawdzanych programów"
            )

    # ==================================================================
    # Infrastructure
    # ==================================================================
    def _schedule(self, delay: int, callback: Callable[[], None]) -> None:
        """(Re)arm one named timer.  Keyed so ids cannot accumulate."""
        if self._closing:
            return
        key = getattr(callback, "__name__", repr(callback))
        try:
            self._after_ids[key] = self.root.after(delay, callback)
        except Exception as exc:  # noqa: BLE001
            self._note_error("after", exc)

    def _note_error(self, where: str, exc: BaseException) -> None:
        """Record a UI level failure instead of letting Tk print a traceback."""
        message = f"{where}: {type(exc).__name__}: {exc}"
        self.ui_errors.append(message)
        try:
            self.controller.bus.publish(
                EventType.LOG, f"Błąd interfejsu ({message})", level="error"
            )
        except Exception:  # noqa: BLE001
            pass

    def _callback_failed(self, kind: Any, exc: BaseException, trace: Any) -> None:
        """A button that leads to an error must not look like one that does nothing."""
        if self._closing:
            return                                   # a box was open when the window went away
        self._note_error("callback", exc)
        traceback.print_exception(kind, exc, trace)

    def _guard(self, where: str, func: Callable[..., Any], *args: Any) -> Any:
        try:
            return func(*args)
        except Exception as exc:  # noqa: BLE001 - one bad widget call must not stop the loop
            self._note_error(where, exc)
            return None

    def _status(self, text: str) -> None:
        """Answer the user, and leave it there for long enough to be read."""
        self.var_status.set(one_line(text))
        self._status_until = time.monotonic() + STATUS_SEC

    def _carry_out(
        self, label: str, func: Callable[..., Any], *args: Any, again: bool = False
    ) -> None:
        """Do what the user has asked for off the UI thread, and tell them if it fails.

        What has worked shows in the window by itself.  A failed :class:`ActionResult`, a
        sentence that *func* returns, or a remark about something that did work does not; the
        worker must not touch a widget, so it is left for :meth:`_pump` to announce.  If
        there is something to look at, *func* returns a function that shows it.

        The same request while the first is under way is a double click, unless *again*
        says that it is meant.
        """
        request = (label, *args)
        if request in self._under_way and not again:
            return
        self._under_way.add(request)

        def work() -> None:
            try:
                outcome = func(*args)
            except Exception as exc:
                self._failures.put((label, trouble_pl(exc)))
                raise                                # the controller writes it down
            finally:
                self._under_way.discard(request)
            self._answers.put(lambda: self._no_longer_under_way(outcome))
            remarks = []
            for result in outcome if isinstance(outcome, list) else [outcome]:
                if isinstance(result, ActionResult):
                    if result.ok and result.note:
                        remarks.append(f"{one_line(result.target)}\n{one_line(result.note)}")
                    result = None if result.ok else result.describe()
                if isinstance(result, str):
                    self._failures.put((label, result))
                elif callable(result):
                    self._answers.put(result)
            if remarks:
                self._remarks.put((label, remarks))

        self.controller.run_background(work, label=label)

    def _no_longer_under_way(self, outcome: Any) -> None:
        """"Przenoszenie..." was right for as long as it took."""
        self._status_until = 0.0
        for result in outcome if isinstance(outcome, list) else [outcome]:
            if isinstance(result, ActionResult) and result.ok:
                self._status(result.describe())

    def _announce_answers(self) -> None:
        while not self._answers.empty():
            self._answers.get()()

    def _announce_remarks(self) -> None:
        while not self._remarks.empty():
            label, remarks = self._remarks.get()
            more = len(remarks) - 5                  # there may be hundreds
            text = "\n\n".join([*remarks[:5], *([f"...i jeszcze {more}"] if more > 0 else [])])
            self.root.after_idle(
                self._guard, "messagebox", messagebox.showwarning, f"Uwaga: {label}", text
            )

    def _announce_failures(self) -> None:
        while not self._failures.empty():
            label, text = self._failures.get()
            # Not from within the pump: it would stand still for as long as the box is open.
            self.root.after_idle(
                self._guard, "messagebox", messagebox.showerror, f"Nie udało się: {label}",
                one_line(text),
            )

    # ==================================================================
    # Window skeleton
    # ==================================================================
    def _build_window(self) -> None:
        self.root.title("Aegis AV — ochrona hybrydowa")
        self._guard("geometry", self.root.geometry, "1180x780")
        self._guard("minsize", self.root.minsize, 980, 640)
        self._guard("protocol", self.root.protocol, "WM_DELETE_WINDOW", self.on_close)

        # "Tak" and "Nie" below the questions, whatever language the system speaks.
        self._guard("language", self.root.tk.eval, "package require msgcat; ::msgcat::mclocale pl")

        self.style = ttk.Style(self.root)
        try:
            # The native themes of Windows and macOS ignore colours.
            self.style.theme_use("clam")
        except Exception as exc:  # noqa: BLE001 - only looks are at stake
            self._note_error("theme", exc)

        self.var_status = tk.StringVar(value="Gotowy.")
        self.status_bar = ttk.Label(
            self.root, textvariable=self.var_status, anchor="w", relief="sunken", padding=4
        )
        self.status_bar.pack(side="bottom", fill="x")

        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(side="top", fill="both", expand=True, padx=8, pady=8)

        self.tab_dashboard = ttk.Frame(self.notebook, padding=12)
        self.tab_scan = ttk.Frame(self.notebook, padding=12)
        self.tab_quarantine = ttk.Frame(self.notebook, padding=12)
        self.tab_realtime = ttk.Frame(self.notebook, padding=12)
        self.tab_database = ttk.Frame(self.notebook, padding=12)
        self.tab_log = ttk.Frame(self.notebook, padding=12)
        self.tab_settings = ttk.Frame(self.notebook, padding=12)

        self.notebook.add(self.tab_dashboard, text="Pulpit")
        self.notebook.add(self.tab_scan, text="Skanowanie")
        self.notebook.add(self.tab_quarantine, text="Kwarantanna")
        self.notebook.add(self.tab_realtime, text="Ochrona w czasie rzeczywistym")
        self.notebook.add(self.tab_database, text="Baza wirusów")
        self.notebook.add(self.tab_log, text="Dziennik")
        self.notebook.add(self.tab_settings, text="Ustawienia")

        self._build_dashboard_tab()
        self._build_scan_tab()
        self._build_quarantine_tab()
        self._build_realtime_tab()
        self._build_database_tab()
        self._build_log_tab()
        self._build_settings_tab()
        self._guard("theme", self._apply_theme)

    def _apply_theme(self) -> None:
        """Paint everything in the colours chosen in the settings."""
        look = THEMES.get(str(self.controller.config.theme), THEMES["dark"])
        window, panel, text = look["window"], look["panel"], look["text"]
        self.root.configure(bg=window)
        style = self.style
        style.configure(
            ".", background=window, foreground=text, fieldbackground=panel, troughcolor=panel,
            bordercolor=look["border"], lightcolor=window, darkcolor=window, insertcolor=text,
            selectbackground=look["select"], selectforeground="#ffffff", font=FONT_BODY,
        )
        style.map(".", foreground=[("disabled", look["muted"])])
        style.configure("TLabelframe.Label", foreground=text, font=FONT_H2)
        style.configure("TButton", background=look["button"], padding=(10, 5))
        style.map("TButton", background=[("active", look["active"]), ("disabled", window)])
        style.configure("Accent.TButton", background="#c5221f", foreground="#ffffff")
        style.map("Accent.TButton", background=[("disabled", window), ("active", "#a01b19")])
        style.configure("TNotebook.Tab", background=look["button"], padding=(12, 6))
        style.map(
            "TNotebook.Tab", background=[("selected", panel)],
            padding=[("selected", (12, 6))], lightcolor=[("selected", look["select"])],
        )
        style.map("TCheckbutton", background=[("active", window)])
        style.configure("TCheckbutton", indicatorbackground=panel, indicatorforeground=text)
        for field in ("TEntry", "TCombobox"):
            style.configure(field, fieldbackground=panel, background=look["button"], arrowcolor=text)
            style.map(field, fieldbackground=[("readonly", panel)], foreground=[("readonly", text)])
        style.configure("Treeview", background=panel, foreground=text, rowheight=24)
        style.map(
            "Treeview", background=[("selected", look["select"])],
            foreground=[("selected", "#ffffff")],
        )
        style.configure("Treeview.Heading", background=look["button"], padding=(6, 4))
        style.map("Treeview.Heading", background=[("active", look["active"])])
        style.configure("TProgressbar", background=look["select"])
        style.configure("TScrollbar", background=look["button"], arrowcolor=text)
        style.map(
            "TScrollbar", background=[("disabled", window), ("active", look["active"])],
            arrowcolor=[("disabled", look["muted"])],
        )
        # Drop-down lists are plain Tk and read the option database when created.
        for option, colour in (
            ("background", panel), ("foreground", text),
            ("selectBackground", look["select"]), ("selectForeground", "#ffffff"),
        ):
            self.root.option_add(f"*TCombobox*Listbox.{option}", colour)
        for tree in self._trees:
            for tag, colour in look["tags"].items():
                tree.tag_configure(tag, foreground=colour)
        self._texts = [widget for widget in self._texts if self._guard_exists(widget)]
        for widget in self._texts:
            self._paint_text(widget)

    def _guard_exists(self, widget: Any) -> bool:
        try:
            return bool(widget.winfo_exists())
        except Exception:  # noqa: BLE001 - its window has been closed
            return False

    def _paint_text(self, widget: Any) -> None:
        look = THEMES.get(str(self.controller.config.theme), THEMES["dark"])
        widget.configure(
            bg=look["panel"], fg=look["text"], insertbackground=look["text"],
            selectbackground=look["select"], relief="flat", highlightthickness=1,
            highlightbackground=look["border"],
        )
        for level, colour in look["levels"].items():
            widget.tag_configure(level, foreground=colour)
        widget.vbar.configure(
            bg=look["button"], troughcolor=look["panel"], activebackground=look["active"],
            highlightthickness=0, borderwidth=0,
        )

    def _place(self, window: Any, width: int, height: int) -> None:
        """Open a window over the middle of the main one."""
        x = self.root.winfo_rootx() + max(0, (self.root.winfo_width() - width) // 2)
        y = self.root.winfo_rooty() + max(0, (self.root.winfo_height() - height) // 3)
        window.geometry(f"{width}x{height}+{x}+{y}")

    def _text_box(self, parent: Any, **options: Any) -> Any:
        """A text area that follows the theme."""
        widget = scrolledtext.ScrolledText(parent, font=FONT_MONO, padx=8, pady=6, **options)
        self._texts.append(widget)
        self._paint_text(widget)
        return widget

    @staticmethod
    def _wrapped(parent: Any, **options: Any) -> Any:
        """A label that breaks its text to fit, however wide the window is."""
        label = ttk.Label(parent, justify="left", anchor="w", font=FONT_BODY, **options)
        label.bind("<Configure>", lambda event: label.configure(wraplength=max(1, event.width - 4)))
        return label

    def _make_tree(
        self,
        parent: Any,
        columns: Sequence[str],
        headings: Sequence[str],
        widths: Sequence[int],
        *,
        height: int = 12,
    ) -> Any:
        """A Treeview plus its scrollbar, packed into its own frame.

        It takes all the room there is, so whatever is to stay visible below it has to be
        packed first.  *widths* should add up to what fits into the smallest window; the
        columns grow with it, but they never shrink.
        """
        holder = ttk.Frame(parent)
        holder.pack(fill="both", expand=True)
        tree = ttk.Treeview(
            holder, columns=list(columns), show="headings", height=height, selectmode="browse"
        )
        for column, heading, width in zip(columns, headings, widths):
            tree.heading(column, text=heading)
            tree.column(column, width=width, anchor="w", stretch=True)
        bar = ttk.Scrollbar(holder, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=bar.set)
        bar.pack(side="right", fill="y")             # first, or a wide table pushes it out
        tree.pack(side="left", fill="both", expand=True)
        self._trees.append(tree)
        return tree

    @staticmethod
    def _clear_tree(tree: Any) -> None:
        children = tree.get_children()
        if children:
            tree.delete(*children)

    @staticmethod
    def _selected(tree: Any) -> str | None:
        selection = tree.selection()
        if not selection:
            return None
        first = selection[0] if isinstance(selection, (list, tuple)) else selection
        return str(first)

    # ==================================================================
    # Tab 1 - Pulpit
    # ==================================================================
    def _build_dashboard_tab(self) -> None:
        parent = self.tab_dashboard

        self.banner = tk.Label(
            parent,
            text="Sprawdzanie...",
            font=FONT_BANNER,
            bg=STATUS_COLORS["warning"],
            fg="#ffffff",
            padx=20,
            pady=18,
        )
        self.banner.pack(fill="x")

        self.var_banner_detail = tk.StringVar(value="")
        self.banner_detail = self._wrapped(parent, textvariable=self.var_banner_detail)
        self.banner_detail.pack(fill="x", pady=(8, 12))

        # Only there when there is something to decide.  Files that nothing has been done
        # about come after the programs: there is no room for a list of their own.
        self.suspended_box = ttk.LabelFrame(parent, text="Potrzebna Twoja decyzja", padding=10)
        self.suspended_tree = self._make_tree(
            self.suspended_box,
            ("name", "threat", "since", "state", "path"),
            ("Program lub plik", "Rozpoznanie", "Od", "Stan", "Położenie"),
            (175, 190, 155, 185, 175),
            height=3,
        )
        self.suspended_tree.bind("<Double-1>", self.on_suspended_details)
        self.suspended_tree.bind("<<TreeviewSelect>>", self.on_suspended_select)
        decisions = ttk.Frame(self.suspended_box)
        decisions.pack(fill="x", pady=(8, 0))
        self.btn_end = ttk.Button(
            decisions, text="Zakończ program", command=self.on_suspended_end, style="Accent.TButton"
        )
        self.btn_end.pack(side="left", padx=(0, 8))
        self.btn_keep = ttk.Button(
            decisions, text="Wznów — znam ten program", command=self.on_suspended_resume
        )
        self.btn_keep.pack(side="left", padx=(0, 8))
        self.btn_why = ttk.Button(decisions, text="Co zrobił?", command=self.on_suspended_details)
        self.btn_why.pack(side="left")
        self.btn_delete = ttk.Button(decisions, text="Usuń trwale", command=self.on_unhandled_delete)

        switch_box = ttk.LabelFrame(parent, text="Ochrona w czasie rzeczywistym", padding=10)
        switch_box.pack(fill="x")
        self.switch_box = switch_box
        self.var_realtime = tk.BooleanVar(value=False)
        self.chk_realtime = ttk.Checkbutton(
            switch_box,
            text="Włączona",
            variable=self.var_realtime,
            command=self.on_toggle_realtime,
        )
        self.chk_realtime.pack(side="left")
        self.var_realtime_detail = tk.StringVar(value="")
        self._wrapped(switch_box, textvariable=self.var_realtime_detail).pack(
            side="left", fill="x", expand=True, padx=16
        )

        db_box = ttk.LabelFrame(parent, text="Baza wirusów", padding=10)
        self.db_box = db_box
        self.var_db_version = tk.StringVar(value="-")
        self.var_db_count = tk.StringVar(value="-")
        self.var_db_updated = tk.StringVar(value="-")
        for column, (caption, variable) in enumerate(
            (
                ("Wersja bazy", self.var_db_version),
                ("Liczba wskaźników", self.var_db_count),
                ("Ostatnia aktualizacja", self.var_db_updated),
            )
        ):
            ttk.Label(db_box, text=caption, font=FONT_BODY).grid(
                row=0, column=column, sticky="w", padx=(0, 28)
            )
            ttk.Label(db_box, textvariable=variable, font=FONT_H2).grid(
                row=1, column=column, sticky="w", padx=(0, 28)
            )

        counters = ttk.LabelFrame(parent, text="Licznik tej sesji", padding=10)
        self.counters_box = counters
        self.var_count_scanned = tk.StringVar(value="0")
        self.var_count_threats = tk.StringVar(value="0")
        self.var_count_quarantined = tk.StringVar(value="0")
        for column, (caption, variable) in enumerate(
            (
                ("Przeskanowane pliki", self.var_count_scanned),
                ("Wykryte zagrożenia", self.var_count_threats),
                ("W kwarantannie", self.var_count_quarantined),
            )
        ):
            ttk.Label(counters, textvariable=variable, font=FONT_COUNTER).grid(
                row=0, column=column, sticky="w", padx=(0, 48)
            )
            ttk.Label(counters, text=caption, font=FONT_BODY).grid(
                row=1, column=column, sticky="w", padx=(0, 48)
            )

        actions = ttk.Frame(parent)
        actions.pack(fill="x", pady=(16, 0))
        self.scan_actions = actions
        self._arrange_dashboard(deciding=0)
        self.btn_quick = ttk.Button(
            actions, text="Szybkie skanowanie", command=self.on_quick_scan, width=24
        )
        self.btn_quick.pack(side="left", padx=(0, 10))
        self.btn_full = ttk.Button(
            actions, text="Pełne skanowanie", command=self.on_full_scan, width=24
        )
        self.btn_full.pack(side="left", padx=(0, 10))
        self.btn_update = ttk.Button(
            actions, text="Aktualizuj bazę", command=self.on_update_all, width=24
        )
        self.btn_update.pack(side="left")

    def _arrange_dashboard(self, *, deciding: int) -> None:
        """Make room for what waits for a decision: so many programs and files.

        The numbers give way: the status bar has the ones that matter, and there is no
        room for everything at once.
        """
        if deciding:
            self.db_box.pack_forget()
            self.counters_box.pack_forget()
            # All the room that is left, if there are more than fit into the smallest window.
            self.suspended_box.pack(
                fill="both", expand=deciding > 3, pady=(0, 12), before=self.switch_box
            )
        else:
            self.suspended_box.pack_forget()
            self.db_box.pack(fill="x", pady=12, before=self.scan_actions)
            self.counters_box.pack(fill="x", before=self.scan_actions)

    # ==================================================================
    # Tab 2 - Skanowanie
    # ==================================================================
    def _build_scan_tab(self) -> None:
        parent = self.tab_scan

        bar = ttk.Frame(parent)
        bar.pack(fill="x")
        ttk.Button(bar, text="Wybierz plik...", command=self.on_scan_file).pack(
            side="left", padx=(0, 8)
        )
        ttk.Button(bar, text="Wybierz folder...", command=self.on_scan_folder).pack(
            side="left", padx=(0, 8)
        )
        ttk.Button(bar, text="Szybkie skanowanie", command=self.on_quick_scan).pack(
            side="left", padx=(0, 8)
        )
        ttk.Button(bar, text="Pełne skanowanie", command=self.on_full_scan).pack(
            side="left", padx=(0, 8)
        )
        self.btn_cancel = ttk.Button(bar, text="Anuluj", command=self.on_cancel_scan)
        self.btn_cancel.pack(side="left", padx=(16, 0))

        progress_box = ttk.LabelFrame(parent, text="Postęp", padding=10)
        progress_box.pack(fill="x", pady=12)
        self.var_progress = tk.IntVar(value=0)
        self.scan_progress = ttk.Progressbar(
            progress_box, mode="determinate", maximum=100, variable=self.var_progress
        )
        self.scan_progress.pack(fill="x")
        self.var_scan_current = tk.StringVar(value="Bezczynny.")
        ttk.Label(
            progress_box, textvariable=self.var_scan_current, font=FONT_BODY, anchor="w"
        ).pack(fill="x", pady=(6, 0))

        title = ttk.Frame(parent)
        title.pack(fill="x", pady=(0, 4))
        ttk.Label(title, text="Wyniki", font=FONT_H2).pack(side="left")
        ttk.Label(
            title,
            text="Podwójne kliknięcie wiersza pokazuje, dlaczego plik został oznaczony.",
            font=FONT_BODY,
        ).pack(side="right")
        row_actions = ttk.Frame(parent)
        row_actions.pack(side="bottom", fill="x", pady=(10, 0))
        self.scan_tree = self._make_tree(
            parent,
            ("name", "result", "threat", "layers", "severity", "folder"),
            ("Plik", "Wynik", "Zagrożenie", "Warstwa", "Poziom", "Folder"),
            (170, 165, 170, 172, 78, 165),
            height=14,
        )
        self.scan_tree.bind("<Double-1>", self.on_scan_details)
        self.scan_tree.bind("<Return>", self.on_scan_details)

        ttk.Button(row_actions, text="Szczegóły", command=self.on_scan_details).pack(
            side="left", padx=(0, 8)
        )
        ttk.Button(row_actions, text="Kwarantanna", command=self.on_row_quarantine).pack(
            side="left", padx=(0, 8)
        )
        ttk.Button(row_actions, text="Usuń", command=self.on_row_delete).pack(
            side="left", padx=(0, 8)
        )
        ttk.Button(row_actions, text="Ignoruj", command=self.on_row_ignore).pack(side="left")

    # ==================================================================
    # Tab 3 - Kwarantanna
    # ==================================================================
    def _build_quarantine_tab(self) -> None:
        parent = self.tab_quarantine
        ttk.Label(
            parent,
            text="Pliki w skarbcu są zaciemnione i nie mogą zostać uruchomione.",
            font=FONT_BODY,
            anchor="w",
        ).pack(fill="x", pady=(0, 10))

        actions = ttk.Frame(parent)
        actions.pack(side="bottom", fill="x", pady=(10, 0))
        self.quarantine_tree = self._make_tree(
            parent,
            ("name", "threat", "severity", "date", "size", "folder"),
            ("Plik", "Zagrożenie", "Poziom", "Data", "Rozmiar", "Folder"),
            (210, 185, 85, 160, 85, 195),
            height=16,
        )
        self.quarantine_tree.bind("<Double-1>", self.on_quarantine_details)

        ttk.Button(actions, text="Przywróć", command=self.on_quarantine_restore).pack(
            side="left", padx=(0, 8)
        )
        ttk.Button(actions, text="Usuń trwale", command=self.on_quarantine_delete).pack(
            side="left", padx=(0, 8)
        )
        ttk.Button(actions, text="Przeskanuj ponownie", command=self.on_quarantine_rescan).pack(
            side="left", padx=(0, 8)
        )
        ttk.Button(actions, text="Szczegóły", command=self.on_quarantine_details).pack(
            side="left", padx=(0, 8)
        )
        ttk.Button(actions, text="Wyczyść wszystko", command=self.on_quarantine_purge).pack(
            side="right"
        )

    # ==================================================================
    # Tab 4 - Ochrona w czasie rzeczywistym
    # ==================================================================
    def _build_realtime_tab(self) -> None:
        parent = self.tab_realtime

        top = ttk.Frame(parent)
        top.pack(fill="x")
        self.var_realtime_tab = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            top,
            text="Ochrona w czasie rzeczywistym włączona",
            variable=self.var_realtime_tab,
            command=self.on_toggle_realtime_tab,
        ).pack(side="left")
        self.var_realtime_backend = tk.StringVar(value="")
        self._wrapped(top, textvariable=self.var_realtime_backend).pack(
            side="left", fill="x", expand=True, padx=16
        )

        self.var_behavior_status = tk.StringVar(value="")
        self._wrapped(parent, textvariable=self.var_behavior_status).pack(fill="x", pady=(8, 12))

        # The three tables share the room there is, so none is lost in a small window.
        paths_box = ttk.LabelFrame(parent, text="Pilnowane katalogi", padding=10)
        paths_box.pack(fill="both", expand=True)
        path_actions = ttk.Frame(paths_box)
        path_actions.pack(side="bottom", fill="x", pady=(8, 0))
        self.paths_tree = self._make_tree(
            paths_box, ("path",), ("Katalog",), (820,), height=2
        )
        ttk.Button(path_actions, text="Dodaj katalog...", command=self.on_add_path).pack(
            side="left", padx=(0, 8)
        )
        ttk.Button(path_actions, text="Usuń katalog", command=self.on_remove_path).pack(side="left")

        rules_box = ttk.LabelFrame(parent, text="Uzbrojone reguły behawioralne", padding=10)
        rules_box.pack(fill="both", expand=True, pady=12)
        self.rules_tree = self._make_tree(
            rules_box,
            ("rule", "name", "score", "description"),
            ("Reguła", "Nazwa", "Waga", "Opis"),
            (180, 220, 60, 410),
            height=2,
        )

        alerts_box = ttk.LabelFrame(parent, text="Alerty behawioralne (na żywo)", padding=10)
        alerts_box.pack(fill="both", expand=True)
        self.alerts_tree = self._make_tree(
            alerts_box,
            ("time", "process", "rule", "message"),
            ("Czas", "Proces", "Reguła", "Opis"),
            (165, 160, 160, 385),
            height=3,
        )

    # ==================================================================
    # Tab 5 - Baza wirusów
    # ==================================================================
    def _build_database_tab(self) -> None:
        parent = self.tab_database

        self.feeds_tree = self._make_tree(
            parent,
            ("enabled", "name", "status", "indicators", "updated", "source"),
            ("Włączone", "Nazwa", "Stan", "Wskaźniki", "Ostatnia aktualizacja", "Źródło"),
            (90, 235, 195, 95, 165, 140),
            height=8,
        )
        self.feeds_tree.bind("<Button-1>", self.on_feed_click)
        self.feeds_tree.bind("<space>", self.on_feed_toggle)
        self.feeds_tree.bind("<<TreeviewSelect>>", self.on_feed_select)
        self._feed_notes: dict[str, str] = {}
        self.var_feed_note = tk.StringVar(value="Zaznacz źródło, aby zobaczyć, co zawiera.")
        self._wrapped(parent, textvariable=self.var_feed_note).pack(fill="x", pady=(8, 0))

        actions = ttk.Frame(parent)
        actions.pack(fill="x", pady=(10, 0))
        ttk.Button(actions, text="Włącz / wyłącz źródło", command=self.on_feed_toggle).pack(
            side="left", padx=(0, 8)
        )
        ttk.Button(actions, text="Aktualizuj wybrane", command=self.on_update_selected).pack(
            side="left", padx=(0, 8)
        )
        ttk.Button(actions, text="Aktualizuj wszystkie", command=self.on_update_all).pack(
            side="left", padx=(0, 8)
        )
        ttk.Button(actions, text="Eksport bazy...", command=self.on_export_db).pack(
            side="left", padx=(0, 8)
        )
        ttk.Button(actions, text="Import bazy...", command=self.on_import_db).pack(side="left")

        self.update_progress = ttk.Progressbar(parent, mode="determinate", maximum=100)
        self.update_progress.pack(fill="x", pady=(10, 0))
        self.var_db_summary = tk.StringVar(value="")
        self._wrapped(parent, textvariable=self.var_db_summary).pack(fill="x", pady=(6, 12))

        stats = ttk.Frame(parent)
        stats.pack(fill="both", expand=True)
        kinds = ttk.LabelFrame(stats, text="Wskaźniki według rodzaju", padding=8)
        kinds.pack(side="left", fill="both", expand=True, padx=(0, 8))
        self.kinds_tree = self._make_tree(
            kinds, ("kind", "count"), ("Rodzaj", "Liczba"), (220, 110), height=3
        )
        sources = ttk.LabelFrame(stats, text="Wskaźniki według źródła", padding=8)
        sources.pack(side="left", fill="both", expand=True)
        self.sources_tree = self._make_tree(
            sources, ("source", "count"), ("Źródło", "Liczba"), (220, 110), height=3
        )

    # ==================================================================
    # Tab 6 - Dziennik
    # ==================================================================
    def _build_log_tab(self) -> None:
        parent = self.tab_log

        bar = ttk.Frame(parent)
        bar.pack(fill="x")
        ttk.Label(bar, text="Filtr:", font=FONT_BODY).pack(side="left", padx=(0, 6))
        self.var_log_filter = tk.StringVar(value=LEVEL_FILTERS[0][0])
        self.cmb_log_filter = ttk.Combobox(
            bar,
            textvariable=self.var_log_filter,
            values=[label for label, _ in LEVEL_FILTERS],
            state="readonly",
            width=24,
        )
        self.cmb_log_filter.pack(side="left")
        self.cmb_log_filter.bind("<<ComboboxSelected>>", self.on_log_filter)
        ttk.Button(bar, text="Zapisz do pliku...", command=self.on_save_log).pack(
            side="right", padx=(8, 0)
        )
        ttk.Button(bar, text="Wyczyść widok", command=self.on_clear_log).pack(side="right")

        self.log_text = self._text_box(parent, wrap="word", height=26)
        self.log_text.pack(fill="both", expand=True, pady=(10, 0))
        self.log_text.configure(state="disabled")

    # ==================================================================
    # Tab 7 - Ustawienia
    # ==================================================================
    def _build_settings_tab(self) -> None:
        parent = self.tab_settings
        ttk.Label(
            parent,
            text="Zmiany zaczną obowiązywać po naciśnięciu „Zapisz”.",
            font=FONT_BODY,
            anchor="w",
        ).pack(fill="x", pady=(0, 10))

        grid = ttk.Frame(parent)
        grid.pack(fill="x")
        simple = [f for f in self.controller.settings_fields() if f["kind"] != "list"]
        lists = [f for f in self.controller.settings_fields() if f["kind"] == "list"]

        for index, field in enumerate(simple):
            row, column = divmod(index, 2)
            base = column * 3
            ttk.Label(grid, text=field["label"], font=FONT_BODY).grid(
                row=row, column=base, sticky="w", padx=(0, 8), pady=4
            )
            widget = self._build_setting_widget(grid, field)
            widget.grid(row=row, column=base + 1, sticky="w", padx=(0, 28), pady=4)

        buttons = ttk.Frame(parent)
        buttons.pack(side="bottom", fill="x", pady=(12, 0))
        holder = ttk.Frame(parent)
        holder.pack(fill="both", expand=True, pady=10)
        for index, field in enumerate(lists):
            box = ttk.LabelFrame(holder, text=field["label"], padding=8)
            box.pack(side="left", fill="both", expand=True, padx=(0 if not index else 10, 0))
            text = self._text_box(box, height=5, width=40, wrap="none")
            text.pack(fill="both", expand=True)
            self._setting_widgets[field["key"]] = ("list", text)

        ttk.Button(buttons, text="Zapisz", command=self.on_save_settings).pack(
            side="left", padx=(0, 8)
        )
        ttk.Button(buttons, text="Przywróć domyślne", command=self.on_reset_settings).pack(
            side="left"
        )
        self.var_settings_hint = tk.StringVar(value="")
        self._wrapped(buttons, textvariable=self.var_settings_hint).pack(
            side="left", fill="x", expand=True, padx=16
        )

    def _build_setting_widget(self, parent: Any, field: dict[str, Any]) -> Any:
        key = field["key"]
        kind = field["kind"]
        if kind == "bool":
            variable = tk.BooleanVar(value=False)
            self._setting_widgets[key] = ("bool", variable)
            return ttk.Checkbutton(parent, text="tak", variable=variable)
        if kind == "choice":
            labels = {value: label for value, label in field.get("choices", ())}
            self._choice_labels[key] = labels
            self._choice_values[key] = {label: value for value, label in labels.items()}
            variable = tk.StringVar(value="")
            self._setting_widgets[key] = ("choice", variable)
            return ttk.Combobox(
                parent,
                textvariable=variable,
                values=list(labels.values()),
                state="readonly",
                width=18,
            )
        variable = tk.StringVar(value="")
        self._setting_widgets[key] = (kind, variable)
        hidden = {"show": "•"} if kind == "secret" else {}
        return ttk.Entry(parent, textvariable=variable, width=20, **hidden)

    # ==================================================================
    # Refresh
    # ==================================================================
    def _refresh_all(self) -> None:
        self._guard("refresh_dashboard", self._refresh_dashboard)
        self._guard("refresh_quarantine", self._refresh_quarantine)
        self._guard("refresh_realtime", self._refresh_realtime)
        self._guard("refresh_feeds", self._refresh_feeds)
        self._guard("refresh_settings", self._refresh_settings)

    def _tick_refresh(self) -> None:
        if self._closing:
            return
        self._guard("refresh_dashboard", self._refresh_dashboard)
        self._guard("refresh_progress", self._refresh_progress)
        self._guard("refresh_realtime_status", self._refresh_realtime_status)
        self._guard("keep_mark", self.controller.keep_mark)
        self._guard("follow_settings", self._follow_settings)
        self._schedule(REFRESH_MS, self._tick_refresh)

    def _tick_update(self) -> None:
        """Keep the virus database fresh for as long as the window is open."""
        if self._closing:
            return
        self._guard("auto_update", self.controller.update_if_due)
        self._schedule(UPDATE_CHECK_MS, self._tick_update)

    def _refresh_dashboard(self) -> None:
        data = self.controller.dashboard()
        before, self._dashboard = self._dashboard, data
        self.banner.configure(
            text=data["status_label"].upper(),
            bg=STATUS_COLORS.get(data["status"], STATUS_COLORS["warning"]),
        )
        self.var_banner_detail.set(
            "\n".join(f"• {one_line(line)}" for line in data["status_reasons"])
        )
        if self.banner.winfo_viewable():             # the main page is in front of the user
            self.controller.notices_seen()

        self._refresh_suspended(data["suspended"], data["unhandled"])

        realtime = data["realtime"]
        self.var_realtime.set(bool(realtime["running"]))
        self.var_realtime_tab.set(bool(realtime["running"]))
        if not realtime["available"]:
            detail = "moduł niedostępny (tryb ograniczony)"
        elif realtime["running"]:
            detail = f"działa, mechanizm: {realtime.get('backend', '?')}"
        elif realtime["guarded_by"]:
            detail = realtime["state"]
        else:
            detail = "wyłączona — pliki nie są sprawdzane w tle"
        guards = [realtime] if realtime["running"] else realtime["guards"]
        unchecked = sum(guard.get("unchecked", 0) for guard in guards)
        if unchecked >= MANY_UNCHECKED:
            detail += f" · jeszcze niesprawdzone nowe pliki: {unchecked}"
        self.var_realtime_detail.set(detail)

        if data["db_version"] != self.var_db_version.get() or data["feeds"] != before.get("feeds"):
            self._refresh_feeds()                    # or it was another process that did something
        self.var_db_version.set(str(data["db_version"]))
        self.var_db_count.set(f"{data['db_indicators']:,}".replace(",", " "))
        self.var_db_updated.set(str(data["db_last_update_text"]))

        counts = data["counts"]
        self.var_count_scanned.set(str(counts.get("scanned", 0)))
        self.var_count_threats.set(str(counts.get("threats", 0)))
        self.var_count_quarantined.set(str(counts.get("quarantined", 0)))

        self.btn_cancel.configure(state="normal" if data["scan"]["running"] else "disabled")
        scan_state = "disabled" if data["scan"]["running"] else "normal"
        self.btn_quick.configure(state=scan_state)
        self.btn_full.configure(state=scan_state)
        self.btn_update.configure(state="disabled" if data["update_running"] else "normal")

        if data["update_running"] and not self._update_progress_running:
            self._update_progress_running = True
            self._guard("update_progress", self.update_progress.configure, {"mode": "indeterminate"})
            self._guard("update_progress_start", self.update_progress.start, 80)
        elif not data["update_running"] and self._update_progress_running:
            self._update_progress_running = False
            self._guard("update_progress_stop", self.update_progress.stop)
            self._guard("update_progress", self.update_progress.configure, {"mode": "determinate"})

        if self._update_asked and not data["update_running"]:
            self._update_asked = False
            self._tell_about_update()

        if time.monotonic() >= self._status_until and not self._under_way:
            self.var_status.set(one_line(
                f"Stan: {data['status_label']} · baza {data['db_version']} "
                f"({count_pl(data['db_indicators'], 'wskaźnik', 'wskaźniki', 'wskaźników')})"
                f"{', trwa aktualizacja' if data['update_running'] else ''}"
                " · ochrona w czasie rzeczywistym: "
                f"{realtime['state']} · "
                f"przeskanowano {counts.get('scanned', 0)}"
            ))

    def _refresh_suspended(
        self, rows: Sequence[dict[str, Any]], files: Sequence[dict[str, Any]]
    ) -> None:
        """Show programs and files waiting for a decision, and ask about new programs."""
        # Numbers are given out again after a restart of the computer.
        self._suspended_rows = {f"{row['pid']}/{row['created']}": row for row in rows}
        self._unhandled_rows = {row["path"]: row for row in files}
        waiting = {**self._suspended_rows, **self._unhandled_rows}
        shown = [(key, row["state"]) for key, row in waiting.items()]
        if shown != self._suspended_shown:
            chosen, first = self._selected(self.suspended_tree), not self._suspended_shown
            self._suspended_shown = shown
            self._clear_tree(self.suspended_tree)
            for key, row in waiting.items():
                self.suspended_tree.insert(
                    "", "end", iid=key,
                    values=_cells(
                        row["name"], row["threat"], row["since"], row["state"],
                        row["path"] if key in self._unhandled_rows
                        else row["program"] or row["cmdline"],
                    ),
                    tags=(row["severity"],),
                )
            # If the chosen one is gone the user chooses the next one himself.  Otherwise the
            # second half of a double click would decide about it, or do something else.
            if chosen in waiting or first and waiting:
                self.suspended_tree.selection_set(chosen if chosen in waiting else shown[0][0])
            self.on_suspended_select()
            self._arrange_dashboard(deciding=len(waiting))
        self._follow_questions(rows)
        self._asked_about &= set(map(_identity, rows))         # who comes back is news again
        for row in rows:
            who = _identity(row)
            if not row["on_trial"] and who not in self._asked_about:
                self.ask_about_suspended(row)
            if not row["on_trial"] or who in self._questions:
                self._asked_about.add(who)

    def _follow_questions(self, rows: Sequence[dict[str, Any]]) -> None:
        """Anybody may decide: the user in a terminal, or Aegis itself, once it is certain.

        So what is on the screen has to be looked at again and again.  Otherwise it says that
        a program stands still while that one is destroying the rest.
        """
        known_as = {tuple(who): row for row in rows for who in row["formerly"]}
        known_as.update({_identity(row): row for row in rows})
        questions, self._questions = self._questions, {}
        for who, question in questions.items():
            if not self._guard_exists(question.window):
                continue
            row = known_as.get(who)
            if row is not None and _identity(row) in self._questions:
                question.window.destroy()            # there is one about this program already
            elif row is not None:
                self._questions[_identity(row)] = question
                self._ask(question, row)
            elif who in self._decided_here:
                question.window.destroy()
            else:
                self._questions[who] = question
                self._conclude(question)

    def ask_about_suspended(self, row: dict[str, Any]) -> Any:
        """The question everything leads up to: end this program or let it go on?"""
        question = self._questions.get(_identity(row))
        if question is not None and self._guard_exists(question.window):
            question.window.lift()
            return question.window
        window = tk.Toplevel(self.root)
        window.configure(bg=THEMES.get(self.controller.config.theme, THEMES["dark"])["window"])
        self._guard("question_geometry", self._place, window, 780, 520)

        title = tk.Label(window, font=FONT_H1, fg="#ffffff", padx=16, pady=12, anchor="w")
        title.pack(fill="x")
        frame = ttk.Frame(window, padding=12)
        frame.pack(fill="both", expand=True)
        buttons = ttk.Frame(frame)
        buttons.pack(side="bottom", fill="x", pady=(10, 0))
        # Not among the details, where it could be scrolled out of sight.
        advice = self._wrapped(frame)
        advice.pack(side="bottom", fill="x", pady=(10, 0))
        box = self._text_box(frame, wrap="word", height=12)
        box.pack(fill="both", expand=True)
        question = _Question(window, title, box, advice, buttons, row)
        self._questions[_identity(row)] = question
        self._ask(question, row)
        return window

    def _ask(self, question: _Question, row: dict[str, Any]) -> None:
        """Ask what there is to be decided about the program now."""
        controller, question.row = self.controller, row
        choices, advice = controller.choices(row), controller.advise_suspended(row)
        details = controller.explain_suspended(row, advice=False)
        if question.said == (choices, advice, details):
            return
        same_answers = not question.settled and question.said and question.said[0] == choices
        question.said, question.settled = (choices, advice, details), False
        self._guard("question_top", question.window.attributes, "-topmost", True)
        question.window.title(f"Aegis AV — {choices['title']}")
        question.title.configure(text=choices["title"], bg=STATUS_COLORS["threat"])
        question.advice.configure(text=advice)
        box, place = question.details, question.details.yview()[0]
        box.configure(state="normal")
        box.delete("1.0", "end")
        box.insert("1.0", details)
        box.configure(state="disabled")
        box.yview_moveto(place)                      # where the user has been reading
        if same_answers:
            return                                   # or a click might meet nothing

        def decide(action: Callable[..., Any], label: str) -> None:
            question.window.destroy()
            self._decided_here.add(_identity(question.row))
            self._carry_out(label, action, question.row["pid"])

        def later() -> None:
            question.window.destroy()
            if question.row["ends"]:
                self._carry_out("odłożenie decyzji", controller.postpone, question.row["pid"])

        self._put_buttons(question, *(
            (choices[answer], command) for answer, command in (
                ("end", lambda: decide(controller.end_suspended, "zakończenie programu")),
                ("keep", lambda: decide(controller.resume_suspended, "wznowienie programu")),
                ("later", later),
            )
        ))

    def _conclude(self, question: _Question) -> None:
        """It has been decided elsewhere.  Whoever comes back to this window finds out what."""
        answered = self.controller.answered(question.row)
        if question.said == answered or question.settled and not answered["how"]:
            return                                   # by now nobody remembers any more
        question.said, question.settled = answered, True
        question.window.title(f"Aegis AV — {answered['title']}")
        question.title.configure(text=answered["title"], bg=STATUS_COLORS["settled"])
        question.advice.configure(text=answered["text"])
        self._put_buttons(question, ("", None), ("", None), ("Zamknij", question.window.destroy))
        self._guard("question_top", question.window.attributes, "-topmost", False)

    @staticmethod
    def _put_buttons(question: _Question, *answers: tuple[str, Callable[[], None] | None]) -> None:
        """The first one is the drastic one, and the last one stands apart."""
        for old in question.buttons.winfo_children():
            old.destroy()
        for place, (text, command) in enumerate(answers):
            if text:
                button = ttk.Button(question.buttons, text=text, command=command)
                if not place:
                    button.configure(style="Accent.TButton")
                last = place == len(answers) - 1
                button.pack(side="right" if last else "left", padx=(0, 0 if last else 8))

    def _refresh_progress(self) -> None:
        progress = self.controller.scan_progress()
        files = count_pl(progress.get("done", 0), "plik", "pliki", "plików")
        if progress["running"]:
            total = progress.get("total")
            done = progress.get("done", 0)
            current = one_line(progress.get("current", ""))
            if total:
                self._set_progress(progress.get("percent", 0.0))
                self.var_scan_current.set(f"{done}/{total} — {current}")
            else:
                self._set_progress(None)
                self.var_scan_current.set(f"{files} — {current}")
        else:
            self._set_progress(progress.get("percent", 0.0) if progress.get("finished_at") else 0.0)
            if progress.get("finished_at"):
                verb = "przerwane" if progress.get("cancelled") else "zakończone"
                self.var_scan_current.set(
                    f"Skanowanie {verb}: {files}, zagrożeń: {progress.get('threats', 0)}."
                )
            else:
                self.var_scan_current.set("Bezczynny.")

    def _set_progress(self, percent: float | None) -> None:
        if percent is None:
            if not self._progress_indeterminate:
                self._progress_indeterminate = True
                self._guard("progress_mode", self.scan_progress.configure, {"mode": "indeterminate"})
                self._guard("progress_start", self.scan_progress.start, 60)
            return
        if self._progress_indeterminate:
            self._progress_indeterminate = False
            self._guard("progress_stop", self.scan_progress.stop)
            self._guard("progress_mode", self.scan_progress.configure, {"mode": "determinate"})
        self.var_progress.set(int(max(0.0, min(100.0, float(percent)))))

    def _refresh_quarantine(self) -> None:
        """Entries never change, they only come and go, and there may be thousands."""
        tree = self.quarantine_tree
        rows = self.controller.quarantine_rows()
        shown = set(tree.get_children())
        gone = shown - {row["entry_id"] for row in rows}
        if gone:
            tree.delete(*gone)
        size = len(shown) - len(gone)
        for place, row in enumerate(rows):
            if row["entry_id"] in shown:
                continue
            size += 1
            tree.insert(
                "",
                place if place < size - 1 else "end",        # Tk would count its way there
                iid=row["entry_id"],
                values=_cells(
                    row["name"], row["threat"], row["severity_label"], row["date"],
                    row["size_text"], os.path.dirname(row["path"]),
                ),
                tags=(row["severity"],),
            )

    def _refresh_folders(self, status: dict[str, Any]) -> None:
        """The folders to be guarded, and which of them nobody guards.

        Protection may be started and ended in a terminal as well, so this is looked at again
        and again - but not on the disk, which might be one that does not answer.
        """
        unguarded, missing, uncovered = (
            set(status[key]) for key in ("unguarded", "missing", "uncovered")
        )
        rows = [
            (path, "teraz nie jest chroniony" if path in unguarded
             else "nie istnieje, więc nie jest chroniony" if path in missing
             else "ma za dużo plików, żeby pilnować wszystkich" if path in uncovered else "")
            for path in self.controller.config.realtime_paths or []
        ]
        if rows == self._folders_shown:
            return
        self._folders_shown, chosen = rows, self.paths_tree.selection()
        self._clear_tree(self.paths_tree)
        for path, why in rows:
            self.paths_tree.insert(
                "", "end", iid=path, values=_cells(f"{path}  — {why}" if why else path),
                tags=("medium",) if why else (),
            )
        self.paths_tree.selection_set([path for path in chosen if self.paths_tree.exists(path)])

    def _refresh_realtime(self) -> None:
        self._refresh_realtime_status()

        self._clear_tree(self.rules_tree)
        for rule in self.controller.behavior_rules():
            self.rules_tree.insert(
                "",
                "end",
                values=(
                    rule.get("id", "?"),
                    rule.get("name", ""),
                    rule.get("score", ""),
                    rule.get("description", ""),
                ),
            )

        self._clear_tree(self.alerts_tree)
        for alert in self.controller.recent_alerts(MAX_ALERT_ROWS):
            self._insert_alert(alert)

    def _refresh_realtime_status(self) -> None:
        status = self.controller.realtime_status()
        self._refresh_folders(status)
        self.var_realtime_tab.set(bool(status["running"]))
        procmon = self.controller.procmon_status()
        self.var_realtime_backend.set(
            f"mechanizm plików: {status.get('backend', '?')} · "
            f"monitor procesów: {procmon.get('backend', '?')} · "
            + (
                "ustalanie sprawcy: działa"
                if status.get("attribution", "none") != "none"
                else "ustalanie sprawcy: niedostępne w tym systemie"
            )
        )
        behavior = self.controller.behavior_status()
        self.var_behavior_status.set(
            f"Silnik behawioralny: {'aktywny' if behavior['available'] and behavior['enabled'] else 'nieaktywny'}"
            f" · reguły: {behavior['rules']}"
            f" · śledzone procesy: {behavior['tracked']}"
            f" · podejrzane: {behavior['threats']}"
            f" · alerty: {behavior['alerts']}"
            f" · okno korelacji: {behavior['window_sec']:.0f} s"
            f" · próg operacji masowych: {behavior['mass_ops_threshold']}"
            f" · próg entropii: {behavior['entropy_threshold']}"
        )

    def _insert_alert(self, alert: dict[str, Any]) -> None:
        process = alert.get("process") or "(nieprzypisane)"
        if alert.get("pid"):
            process = f"{process} [{alert['pid']}]"
        self.alerts_tree.insert(
            "",
            0,
            values=_cells(
                alert.get("time", ""), process, alert.get("rule", ""), alert.get("message", "")
            ),
        )
        children = self.alerts_tree.get_children()
        if len(children) > MAX_ALERT_ROWS:
            self.alerts_tree.delete(*children[MAX_ALERT_ROWS:])

    def _refresh_feeds(self) -> None:
        chosen = self._selected(self.feeds_tree)
        self._clear_tree(self.feeds_tree)
        for feed in self.controller.feeds():
            note = str(feed.get("description", ""))
            if feed.get("last_error") and feed["enabled"]:
                note += f"\nOstatni błąd: {feed['last_error']}"
            self._feed_notes[feed["id"]] = note
            self.feeds_tree.insert(
                "",
                "end",
                iid=feed["id"],
                values=(
                    "✓" if feed["enabled"] else "—",
                    feed["name"], feed["status"], feed["indicators"],
                    feed["last_update_text"], feed["source"],
                ),
                tags=(feed["tag"],),
            )
        if chosen and self.feeds_tree.exists(chosen):
            self.feeds_tree.selection_set(chosen)
        stats = self.controller.db_stats()
        self._clear_tree(self.kinds_tree)
        for kind, count in sorted((stats.get("by_kind") or {}).items()):
            self.kinds_tree.insert("", "end", values=(kind, count))
        self._clear_tree(self.sources_tree)
        for source, count in sorted((stats.get("by_source") or {}).items()):
            self.sources_tree.insert("", "end", values=(source, count))
        self.var_db_summary.set(
            f"Wersja bazy: {stats.get('version', '?')} · wskaźników: {stats.get('total', 0)} · "
            f"plik: {self.controller.config.db_path}"
        )

    def _refresh_settings(self) -> None:
        self._settings_shown = {}                    # in case the configuration is damaged
        self._settings_shown = self.controller.form_values()
        self._fill_settings(self._settings_shown)

    def _follow_settings(self) -> None:
        """Take over what has changed elsewhere, but not where the user is editing.

        "Przywróć" adds to the trusted files, "Ignoruj" to the exclusions.
        """
        if not self._settings_shown:
            return
        typed, shown = self._collect_settings(), self._settings_shown
        news = {
            key: value for key, value in self.controller.form_values().items()
            if value != shown[key] and typed[key] == shown[key]
        }
        shown.update(news)
        self._fill_settings(news)

    def _fill_settings(self, values: dict[str, Any]) -> None:
        for key, value in values.items():
            kind, widget = self._setting_widgets[key]
            if kind == "bool":
                widget.set(bool(value))
            elif kind == "choice":
                widget.set(self._choice_labels.get(key, {}).get(str(value), str(value)))
            elif kind == "list":
                widget.delete("1.0", "end")
                widget.insert("1.0", str(value))
            else:
                widget.set(str(value))

    def _collect_settings(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for key, (kind, widget) in self._setting_widgets.items():
            if kind == "bool":
                out[key] = bool(widget.get())
            elif kind == "choice":
                label = str(widget.get())
                out[key] = self._choice_values.get(key, {}).get(label, label)
            elif kind == "list":
                out[key] = str(widget.get("1.0", "end-1c"))      # Tk adds a line break
            else:
                out[key] = str(widget.get())
        return out

    # ==================================================================
    # Event pump
    # ==================================================================
    def _pump(self) -> None:
        if self._closing:
            return
        if self.told_to_leave:
            self.leave()
            return
        batch: list[Event] = []
        while len(batch) < MAX_EVENTS_PER_TICK:
            try:
                batch.append(self._events.get_nowait())
            except queue.Empty:
                break
        for event in batch:
            self._guard("event", self._handle_event, event)
        self._guard("log", self._append_log, [e for e in batch if e.type not in SIGNALS])
        self._guard("rows", self._drain_rows)
        # Once, however many events have asked for it.  Hundreds of files may be put into
        # quarantine at the same time.
        stale, self._stale = self._stale, {}
        for refresh in stale:
            self._guard(refresh.__name__, refresh)
        self._guard("answers", self._announce_answers)
        self._guard("failures", self._announce_failures)
        self._guard("remarks", self._announce_remarks)
        self._schedule(POLL_MS, self._pump)

    def _drain_rows(self) -> None:
        for row in self.controller.take_new_rows():
            path = row["path"]
            known = self.scan_tree.exists(path)
            values = _cells(
                row["name"],
                f"{row['result']} ({row['score']:.0f})" if row["is_threat"] else row["result"],
                row["threat"],
                row["layers"],
                row["severity_label"],
                row["folder"],
            )
            if known and row["settled"]:
                # Not moved: this is where the user has just been looking.
                self.scan_tree.item(path, values=values, tags=(row["tag"],))
                continue
            # Whatever needs attention goes to the top, the worst first, however
            # long the list of clean files is.
            place: int | str = "end"
            if row["tag"] != "clean":
                rank = ROW_ORDER.index(row["tag"])
                if path in self._row_ranks:
                    self._ranks.remove(self._row_ranks[path])
                place = bisect.bisect_right(self._ranks, rank)
                self._ranks.insert(place, rank)
                self._row_ranks[path] = rank
            if known:
                self.scan_tree.item(path, values=values, tags=(row["tag"],))
                if place != "end":
                    self.scan_tree.move(path, "", place)
            else:
                self.scan_tree.insert("", place, iid=path, values=values, tags=(row["tag"],))

    def _handle_event(self, event: Event) -> None:
        etype = event.type
        if etype is EventType.BEHAVIOR_ALERT:
            self._insert_alert(self.controller.alert_from_event(event))
        elif etype is EventType.QUARANTINE_CHANGED:
            self._stale[self._refresh_quarantine] = None
        elif etype in (
            EventType.DB_UPDATE_FEED, EventType.DB_UPDATE_FINISHED, EventType.DB_LOADED
        ):
            self._stale[self._refresh_feeds] = None
        elif etype in (EventType.SCAN_FINISHED, EventType.SCAN_CANCELLED):
            self._stale[self._refresh_progress] = None
            self._stale[self._refresh_dashboard] = None
        elif etype in (EventType.REALTIME_STARTED, EventType.REALTIME_STOPPED):
            self._stale[self._refresh_realtime] = None
        elif etype is EventType.ACTION_TAKEN:
            # A program may be waiting for an answer.
            self._stale[self._refresh_dashboard] = None
            self._stale[self._refresh_details] = None

    def _append_log(self, events: Sequence[Event]) -> None:
        wanted = dict(LEVEL_FILTERS).get(self.var_log_filter.get(), "")
        order = {"info": 0, "success": 0, "warning": 1, "error": 2}
        lines: list[str] = []                        # text and tag by turns, as Tk wants it
        for event in events:
            if not wanted or order.get(event.level, 0) >= order.get(wanted, 0):
                lines += [self.controller.format_event(event) + "\n", event.level]
        if not lines:
            return
        self.log_text.configure(state="normal")
        self.log_text.insert("end", *lines)
        self._log_lines += len(lines) // 2
        if self._log_lines > MAX_LOG_LINES:
            surplus = self._log_lines - MAX_LOG_LINES + 200          # not again for every line
            self.log_text.delete("1.0", f"{surplus + 1}.0")
            self._log_lines -= surplus
        self.log_text.see("end")
        self.log_text.configure(state="disabled")

    def _replay_history(self) -> None:
        wanted = dict(LEVEL_FILTERS).get(self.var_log_filter.get())
        self._guard(
            "history", self._append_log, self.controller.log_history(MAX_LOG_LINES, wanted)
        )

    # ==================================================================
    # Commands - dashboard / scanning
    # ==================================================================
    def on_toggle_realtime(self) -> None:
        self._toggle_realtime(bool(self.var_realtime.get()))

    def on_toggle_realtime_tab(self) -> None:
        self._toggle_realtime(bool(self.var_realtime_tab.get()))

    def _toggle_realtime(self, enabled: bool) -> None:
        self._status(
            "Włączanie ochrony w czasie rzeczywistym..."
            if enabled
            else "Wyłączanie ochrony w czasie rzeczywistym..."
        )
        # Runs off the UI thread: starting watchdog can touch the filesystem.
        self._protection_wanted = enabled
        self._carry_out("przełączenie ochrony", self._switch_realtime, again=True)

    def _switch_realtime(self) -> str | None:
        """The last click counts.  There may have been several, and each of them is carried
        out by a thread of its own, so none stops before it has done what is wanted now."""
        done, worked = None, True
        while done is not self._protection_wanted:
            done = self._protection_wanted
            worked = self.controller.set_realtime(done, remember=True)
        if worked:
            return None
        if self.controller.config.realtime_paths:
            return self._last_warning()
        return "Nie ma czego pilnować: dodaj katalog w zakładce „Ochrona w czasie rzeczywistym”."

    def _last_warning(self) -> str:
        """Why something has just failed.  The controller leaves that in the log."""
        warnings = self.controller.log_history(1, min_level="warning")
        return warnings[-1].message if warnings else "Powód jest nieznany."

    def on_quick_scan(self) -> None:
        self._start_scan(self.controller.quick_scan_paths())

    def on_full_scan(self) -> None:
        if not messagebox.askyesno(
            "Pełne skanowanie",
            "Pełne skanowanie obejmuje cały system i może potrwać bardzo długo.\n"
            "Rozpocząć teraz?",
        ):
            return
        self._start_scan(self.controller.full_scan_paths())

    def on_scan_file(self) -> None:
        path = filedialog.askopenfilename(title="Wybierz plik do przeskanowania")
        if path:
            self._start_scan([path])

    def on_scan_folder(self) -> None:
        path = filedialog.askdirectory(title="Wybierz folder do przeskanowania")
        if path:
            self._start_scan([path])

    def _start_scan(self, paths: Sequence[str]) -> None:
        if not paths:
            messagebox.showwarning("Skanowanie", "Nie wskazano żadnej ścieżki.")
            return
        self._clear_tree(self.scan_tree)
        self._ranks.clear()
        self._row_ranks.clear()
        if not self.controller.start_scan(list(paths)):
            messagebox.showwarning(
                "Skanowanie",
                "Nie udało się rozpocząć skanowania.\n"
                "Sprawdź zakładkę Dziennik — być może skanowanie już trwa "
                "albo skaner jest niedostępny.",
            )
            return
        self.notebook.select(self.tab_scan)
        self._status(f"Skanowanie rozpoczęte: {', '.join(paths)}")
        self._refresh_progress()

    def on_cancel_scan(self) -> None:
        self.controller.cancel_scan()
        self._status("Anulowanie skanowania...")

    # ==================================================================
    # Commands - suspended programs
    # ==================================================================
    def on_suspended_select(self, event: Any = None) -> None:
        """What can be done depends on what it is, and on whether it is still there."""
        chosen = self._selected(self.suspended_tree)
        row, is_file = self._suspended_rows.get(chosen or ""), chosen in self._unhandled_rows
        if is_file:
            choices = {"end": "Do kwarantanny", "keep": "Ignoruj — znam ten plik"}
        elif row is not None:
            choices = self.controller.choices(row)
        else:
            choices = {"end": "", "keep": ""}
        for button, text in (
            (self.btn_end, choices["end"]), (self.btn_keep, choices["keep"]),
            (self.btn_why, "Szczegóły" if is_file else "Co zrobił?" if row else ""),
        ):
            button.configure(state="normal" if text else "disabled")
            if text:
                button.configure(text=text)
        if is_file:
            self.btn_delete.pack(side="right")
        else:
            self.btn_delete.pack_forget()

    def _chosen_unhandled(self) -> str | None:
        """The path of the chosen file, or None if a program has been chosen instead.

        ``""`` if it has been dealt with a moment ago, which a double click finds out.
        """
        chosen = self._selected(self.suspended_tree)
        if chosen not in self._unhandled_rows:
            return None
        return chosen if self.controller.is_unhandled(chosen) else ""

    def _chosen_suspended(self) -> dict[str, Any] | None:
        chosen = self._selected(self.suspended_tree)
        rows = self.controller.suspended_rows()
        for row in rows:
            if f"{row['pid']}/{row['created']}" == chosen:
                return row
        if rows:                                     # else it has been decided a moment ago
            messagebox.showinfo("Wstrzymane programy", "Zaznacz program na liście.")
        return None

    def on_suspended_end(self) -> None:
        path = self._chosen_unhandled()
        if path is not None:
            self._put_away(path)
            return
        row = self._chosen_suspended()
        if row is None:
            return
        self._status(f"Kończenie programu {row['name']}...")
        self._decided_here.add(_identity(row))
        self._carry_out("zakończenie programu", self.controller.end_suspended, row["pid"])

    def on_suspended_resume(self) -> None:
        path = self._chosen_unhandled()
        if path is not None:
            self._leave_alone(path)
            return
        row = self._chosen_suspended()
        if row is None:
            return
        if row["pid"]:
            self._status(f"Wznawianie programu {row['name']}...")
        self._decided_here.add(_identity(row))
        self._carry_out("wznowienie programu", self.controller.resume_suspended, row["pid"])

    def on_suspended_details(self, event: Any = None) -> None:
        path = self._chosen_unhandled()
        if path is not None:
            self._explain(path)
            return
        row = self._chosen_suspended()
        if row is not None:
            self.ask_about_suspended(row)            # which says it all, and stays true

    def on_unhandled_delete(self) -> None:
        self._delete(self._chosen_unhandled() or "")

    # ==================================================================
    # Commands - scan result rows
    # ==================================================================
    def on_scan_details(self, event: Any = None) -> None:
        path = self._selected(self.scan_tree)
        if path is None:
            messagebox.showinfo("Szczegóły", "Zaznacz wiersz z listy wyników.")
            return
        self._explain(path)

    def on_row_quarantine(self) -> None:
        path = self._selected(self.scan_tree)
        if path is None:
            messagebox.showinfo("Kwarantanna", "Zaznacz wiersz z listy wyników.")
            return
        self._put_away(path)

    def on_row_delete(self) -> None:
        path = self._selected(self.scan_tree)
        if path is None:
            messagebox.showinfo("Usuwanie", "Zaznacz wiersz z listy wyników.")
            return
        self._delete(path)

    def on_row_ignore(self) -> None:
        path = self._selected(self.scan_tree)
        if path is None:
            messagebox.showinfo("Ignorowanie", "Zaznacz wiersz z listy wyników.")
            return
        self._leave_alone(path)

    # ==================================================================
    # Commands - a file in which something has been found
    # ==================================================================
    def _already_gone(self, path: str) -> bool:
        """Has this file been put away or deleted before?  Then say so, and that is all.

        Asked in this order, because what is under way may be done a moment later.
        """
        if any(path in request for request in list(self._under_way)):
            return True
        where = self.controller.whereabouts(path)
        if where:
            self._status(f"{path}: {where}")
        return bool(where) or not path

    def _explain(self, path: str) -> None:
        if path:
            self.show_details(
                f"Analiza: {os.path.basename(path)}", path, self.controller.explain_path(path)
            )

    def _put_away(self, path: str) -> None:
        if not self._already_gone(path):
            self._status(f"Przenoszenie do kwarantanny: {path}")
            self._carry_out("kwarantanna", self.controller.quarantine_path, path)

    def _delete(self, path: str) -> None:
        if self._already_gone(path) or not messagebox.askyesno(
            "Usuwanie", f"Usunąć trwale plik?\n\n{one_line(path)}"
        ):
            return
        if not self._already_gone(path):             # the question may have waited for long
            self._status(f"Usuwanie pliku: {path}")
            self._carry_out("usunięcie pliku", self.controller.delete_path, path)

    def _leave_alone(self, path: str) -> None:
        if not self._already_gone(path):
            self.controller.ignore_path(path)
            self._status(f"Dodano do wykluczeń: {path}")

    def show_details(self, title: str, path: str | None, text: str) -> Any:
        """Details window with the layer-by-layer explanation.

        *path* is the file that can be quarantined from here, if there is one.
        """
        title = one_line(title)
        window = tk.Toplevel(self.root)
        window.title(title)
        window.configure(bg=THEMES.get(self.controller.config.theme, THEMES["dark"])["window"])
        self._guard("details_geometry", self._place, window, 860, 580)
        self._guard("details_transient", window.transient, self.root)

        frame = ttk.Frame(window, padding=12)
        frame.pack(fill="both", expand=True)
        ttk.Label(frame, text=title, font=FONT_H1, anchor="w").pack(fill="x")
        self._wrapped(
            frame,
            text="Każda warstwa analizy hybrydowej wnosi własne punkty; zgodność "
            "kilku warstw podnosi ocenę.",
        ).pack(fill="x", pady=(2, 10))

        buttons = ttk.Frame(frame)
        buttons.pack(side="bottom", fill="x", pady=(10, 0))
        box = self._text_box(frame, wrap="word", height=22)
        box.pack(fill="both", expand=True)
        box.insert("1.0", text)
        box.configure(state="disabled")

        if path is not None and not self.controller.whereabouts(path):
            button = ttk.Button(
                buttons, text="Kwarantanna", command=lambda: self._put_away(path)
            )
            button.pack(side="left", padx=(0, 8))
            self._details.append((button, path))
        ttk.Button(buttons, text="Zamknij", command=window.destroy).pack(side="right")
        return window

    def _refresh_details(self) -> None:
        """What is shown in detail may have been put away, from there or from elsewhere."""
        self._details = [(button, path) for button, path in self._details if button.winfo_exists()]
        for button, path in self._details:
            where = self.controller.whereabouts(path)
            if where:
                button.configure(text=where.capitalize(), state="disabled")

    # ==================================================================
    # Commands - quarantine
    # ==================================================================
    def on_quarantine_restore(self) -> None:
        entry_id = self._selected(self.quarantine_tree)
        if entry_id is None:
            messagebox.showinfo("Kwarantanna", "Zaznacz wpis w tabeli.")
            return
        if not messagebox.askyesno(
            "Przywracanie",
            "Przywrócić plik na pierwotne miejsce?\n\n"
            "Zrób to tylko, jeśli wiesz, że jest nieszkodliwy. Aegis zapamięta tę zawartość "
            "jako zaufaną i nie zabierze jej więcej (zmienisz to w Ustawieniach).\n\n"
            "Nie dotyczy to zachowania: jeśli ten program zacznie niszczyć dokumenty, "
            "ochrona i tak zareaguje.",
        ):
            return
        self._status("Przywracanie pliku z kwarantanny...")
        self._carry_out("przywrócenie pliku", self.controller.restore, entry_id)

    def on_quarantine_delete(self) -> None:
        entry_id = self._selected(self.quarantine_tree)
        if entry_id is None:
            messagebox.showinfo("Kwarantanna", "Zaznacz wpis w tabeli.")
            return
        if not messagebox.askyesno("Usuwanie", "Usunąć ten wpis trwale?"):
            return
        self._status("Usuwanie wpisu kwarantanny...")
        self._carry_out("usunięcie wpisu", self.controller.delete, entry_id)

    def on_quarantine_rescan(self) -> None:
        entry_id = self._selected(self.quarantine_tree)
        if entry_id is None:
            messagebox.showinfo("Kwarantanna", "Zaznacz wpis w tabeli.")
            return
        self._status("Ponowna analiza próbki z kwarantanny...")
        self._carry_out("ponowna analiza", self._look_again, entry_id)

    def _look_again(self, entry_id: str) -> str | Callable[[], Any]:
        verdict = self.controller.rescan_quarantine_entry(entry_id)
        if verdict is None:
            return self._last_warning()
        return lambda: self.show_details(
            f"Ponowna analiza: {os.path.basename(verdict.path)}", None,
            self.controller.explain_verdict(verdict),
        )

    def on_quarantine_details(self, event: Any = None) -> None:
        entry_id = self._selected(self.quarantine_tree)
        if entry_id is None:
            messagebox.showinfo("Kwarantanna", "Zaznacz wpis w tabeli.")
            return
        self.show_details(
            "Analiza wpisu kwarantanny", None, self.controller.explain_quarantine_entry(entry_id)
        )

    def on_quarantine_purge(self) -> None:
        if not messagebox.askyesno(
            "Wyczyść kwarantannę",
            "Usunąć trwale WSZYSTKIE pliki z kwarantanny?\nTej operacji nie można cofnąć.",
        ):
            return
        self._status("Czyszczenie kwarantanny...")
        self._carry_out("czyszczenie kwarantanny", self._empty_quarantine)

    def _empty_quarantine(self) -> str | None:
        there = len(self.controller.quarantine_items())
        removed = self.controller.purge_quarantine()
        notice = self.controller.quarantine_notice()             # there may be more than is shown
        return notice or (self._last_warning() if removed < there else None)

    # ==================================================================
    # Commands - realtime paths
    # ==================================================================
    def on_add_path(self) -> None:
        path = filedialog.askdirectory(title="Wybierz katalog do ochrony")
        if not path:
            return
        if self.controller.add_realtime_path(path):
            self._refresh_realtime()
        else:
            messagebox.showwarning(
                "Pilnowane katalogi", "Nie dodano katalogu (już jest na liście albo nie istnieje)."
            )

    def on_remove_path(self) -> None:
        path = self._selected(self.paths_tree)
        if path is None:
            messagebox.showinfo("Pilnowane katalogi", "Zaznacz katalog na liście.")
            return
        self.controller.remove_realtime_path(path)
        self._refresh_realtime()

    # ==================================================================
    # Commands - database
    # ==================================================================
    def on_feed_click(self, event: Any = None) -> None:
        """A click in the first column toggles that feed."""
        if event is None:
            return
        try:
            column = self.feeds_tree.identify_column(event.x)
            row = self.feeds_tree.identify_row(event.y)
        except Exception as exc:  # noqa: BLE001
            self._note_error("identify", exc)
            return
        if str(column) == "#1" and row:
            self._toggle_feed(str(row))

    def on_feed_select(self, event: Any = None) -> None:
        self.var_feed_note.set(self._feed_notes.get(self._selected(self.feeds_tree) or "", ""))

    def on_feed_toggle(self, event: Any = None) -> None:
        feed_id = self._selected(self.feeds_tree)
        if feed_id is None:
            messagebox.showinfo("Baza wirusów", "Zaznacz źródło w tabeli.")
            return
        self._toggle_feed(feed_id)

    def _toggle_feed(self, feed_id: str) -> None:
        current = {feed["id"]: feed["enabled"] for feed in self.controller.feeds()}
        on = not current.get(feed_id, False)
        if feed_id == "builtin" and not on:
            messagebox.showinfo("Baza wirusów", ALWAYS_ON_PL)
            return
        self.controller.set_feed_enabled(feed_id, on)
        if on:
            self.controller.fetch_soon([feed_id])
        self._refresh_feeds()
        self._status(f"Źródło {feed_id}: {'włączone' if on else 'wyłączone'}")

    def on_update_selected(self) -> None:
        feed_id = self._selected(self.feeds_tree)
        if feed_id is None:
            messagebox.showinfo("Baza wirusów", "Zaznacz źródło w tabeli.")
            return
        self._update([feed_id], f"Aktualizacja źródła {feed_id}...")

    def on_update_all(self) -> None:
        self._update(None, "Aktualizacja bazy wirusów...")

    def _update(self, feed_ids: list[str] | None, saying: str) -> None:
        if self.controller.update_running:           # one that has started by itself, perhaps
            messagebox.showinfo("Baza wirusów", "Aktualizacja już trwa.")
        elif self.controller.update_database(feed_ids):
            self._status(saying)
        else:
            messagebox.showwarning(
                "Baza wirusów", "Nie udało się rozpocząć aktualizacji (zobacz Dziennik)."
            )
            return
        self._update_asked = True

    def _tell_about_update(self) -> None:
        """What came of the update that the user has asked for.  One that has started by
        itself interrupts nobody."""
        results = self.controller.last_update_results()
        added, updated, removed = numbers = [
            sum(getattr(result, what) for result in results)
            for what in ("added", "updated", "removed")
        ]
        news = f"nowych wskaźników: {added}, zmienionych: {updated}, wycofanych: {removed}."
        failed = {result.feed_id for result in results if not result.ok}
        if results and not failed:
            self._status(
                f"Baza wirusów zaktualizowana, {news}" if any(numbers)
                else "Baza wirusów jest aktualna, w źródłach nie ma nic nowego."
            )
            return
        feeds = self.controller.feeds()
        if failed:
            text = f"Nie pobrano{self.controller.what_failed(failed)}."
            if any(numbers):
                text += f" Z pozostałych źródeł: {news}"
        elif any(feed["enabled"] for feed in feeds if feed["id"] != "builtin"):
            text = self._last_warning()
        else:
            text = "Żadne źródło nie jest włączone. Włączysz je w zakładce „Baza wirusów”."
        self._failures.put(("aktualizacja bazy", text))

    def on_export_db(self) -> None:
        path = filedialog.asksaveasfilename(
            title="Zapisz bazę wskaźników",
            defaultextension=".json",
            filetypes=[("Plik JSON", "*.json"), ("Wszystkie pliki", "*.*")],
        )
        if path:
            self._carry_out(
                "eksport bazy", self._copy_database, self.controller.export_database, path,
                "Zapisano kopię bazy",
            )

    def on_import_db(self) -> None:
        path = filedialog.askopenfilename(
            title="Wybierz plik ze wskaźnikami",
            filetypes=[("Plik JSON", "*.json"), ("Wszystkie pliki", "*.*")],
        )
        if path:
            self._carry_out(
                "import bazy", self._copy_database, self.controller.import_database, path,
                "Zaimportowano wskaźniki",
            )

    def _copy_database(
        self, copy: Callable[[str], Any], path: str, done: str
    ) -> str | Callable[[], Any]:
        """Export or import, off the UI thread.  ``None`` means that nothing came of it."""
        outcome = copy(path)
        if outcome is None:
            return self._last_warning()
        if isinstance(outcome, tuple) and outcome[-1]:        # (new, changed, left out)
            self._remarks.put(("import bazy", [self._last_warning()]))
        return lambda: self._status(f"{done}: {path}")

    # ==================================================================
    # Commands - log / settings
    # ==================================================================
    def on_log_filter(self, event: Any = None) -> None:
        self.log_text.configure(state="normal")
        self.log_text.delete("1.0", "end")
        self.log_text.configure(state="disabled")
        self._log_lines = 0
        self._replay_history()

    def on_clear_log(self) -> None:
        self.log_text.configure(state="normal")
        self.log_text.delete("1.0", "end")
        self.log_text.configure(state="disabled")
        self._log_lines = 0

    def on_save_log(self) -> None:
        path = filedialog.asksaveasfilename(
            title="Zapisz dziennik",
            defaultextension=".log",
            filetypes=[("Plik tekstowy", "*.log"), ("Wszystkie pliki", "*.*")],
        )
        if not path:
            return
        if self.controller.export_log(path):
            messagebox.showinfo("Dziennik", f"Dziennik zapisany:\n{one_line(path)}")
        else:
            messagebox.showerror("Dziennik", self._last_warning())

    def on_save_settings(self) -> None:
        ok, errors = self.controller.apply_settings(
            self._collect_settings(), shown=self._settings_shown
        )
        if not ok:
            self.var_settings_hint.set("Popraw błędy i spróbuj ponownie.")
            messagebox.showerror("Ustawienia", "\n".join(errors))
            return
        self._guard("theme", self._apply_theme)
        if self.controller.save_config():
            news = self.controller.put_key_to_use(self._settings_shown.get("abuse_ch_key", ""))
            self.var_settings_hint.set(f"Zapisano. {news}".rstrip())
            self._status("Ustawienia zapisane.")
        else:
            self.var_settings_hint.set("Nie udało się zapisać pliku konfiguracyjnego.")
        self._refresh_settings()

    def on_reset_settings(self) -> None:
        if not messagebox.askyesno("Ustawienia", "Przywrócić ustawienia domyślne?"):
            return
        self._fill_settings(self.controller.default_form_values())
        self.var_settings_hint.set(
            "Wpisano wartości domyślne. Naciśnij „Zapisz”, aby je zastosować."
        )

    # ==================================================================
    # Lifecycle
    # ==================================================================
    def on_close(self) -> None:
        if self._closing:
            return
        if self.controller.scan_running and not messagebox.askyesno(
            "Aegis AV", "Trwa skanowanie. Zakończyć program?"
        ):
            return
        guarding = self.controller.realtime_running
        if any(row["on_trial"] for row in self.controller.suspended_rows()):
            # Whether it was one of these only turns out when protection ends.  That has to
            # come before the question, or somebody innocent would be ended as well.
            self.controller.set_realtime(False)
        waiting = [
            row for row in self.controller.suspended_rows()
            if row["running"] and not row["on_trial"]
        ]
        if waiting:
            names = ", ".join(one_line(row["name"]) for row in waiting)
            answer = messagebox.askyesnocancel(
                "Wstrzymane programy",
                f"Na Twoją decyzję czeka: {names}.\n\n"
                "Tak — zakończ teraz\n"
                "Nie — zostaw wstrzymane; zapytam przy następnym uruchomieniu, ale do tego "
                "czasu nikt nie dopilnuje, żeby się nie obudziły\n"
                "Anuluj — wróć do okna",
            )
            if answer is None:
                if guarding:
                    self._carry_out("włączenie ochrony", self.controller.set_realtime, True)
                return
            if answer:
                for row in waiting:
                    self._guard("end_suspended", self.controller.end_suspended, row["pid"])
        self.leave()

    def leave(self) -> None:
        """Close for good, and without a question: there may be nobody to answer it."""
        if self._closing:
            return
        self._closing = True
        for after_id in list(self._after_ids.values()):
            try:
                self.root.after_cancel(after_id)
            except Exception:  # noqa: BLE001 - an expired id is harmless
                pass
        self._after_ids.clear()
        try:
            self.controller.bus.unsubscribe(self._event_token)
        except Exception as exc:  # noqa: BLE001
            self._note_error("unsubscribe", exc)
        self.controller.set_realtime(False)
        self._guard("release_suspects", self.controller.release_suspects)
        self.controller.shutdown()
        try:
            self.root.destroy()
        except Exception:  # noqa: BLE001 - already torn down
            pass

    def run(self) -> int:
        self.root.mainloop()
        return 0


# --------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------
def _load_config(data_dir: str | None) -> Config:
    """Load settings, honouring ``--data-dir`` (never the real ~/.aegis then)."""
    if not data_dir:
        return Config.load()
    root = Path(data_dir).expanduser()
    candidate = root / "config.json"
    if candidate.is_file():
        config = Config.load(candidate)
        config.data_dir = root
        return config
    return Config(data_dir=root)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="run_gui.py", description="Aegis AV — okno programu", add_help=True
    )
    parser.add_argument(
        "--data-dir", metavar="KATALOG", default=None, help="katalog danych (domyślnie ~/.aegis)"
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    if not tkinter_available():
        sys.stderr.write(TK_MISSING_MESSAGE)
        if _TK_IMPORT_ERROR is not None:
            sys.stderr.write(f"\nSzczegóły techniczne: {_TK_IMPORT_ERROR}\n")
        return 2

    controller = AegisController(_load_config(args.data_dir))
    try:
        app = AegisApp(controller)
    except tk.TclError as exc:  # pragma: no cover - needs a display-less Tk
        controller.shutdown()
        sys.stderr.write(NO_DISPLAY_MESSAGE)
        sys.stderr.write(f"\nSzczegóły techniczne: {exc}\n")
        return 2
    except Exception as exc:  # noqa: BLE001
        controller.shutdown()
        sys.stderr.write(f"Nie udało się zbudować okna: {type(exc).__name__}: {exc}\n")
        return 2

    _leave_on_signals(app)
    try:
        code = app.run()
    finally:
        controller.shutdown()
    waiting = controller.suspended_rows()
    if app.told_to_leave and waiting:                # no question has been asked
        names = ", ".join(one_line(row["name"]) for row in waiting)
        sys.stderr.write(
            f"Na decyzję czeka: {names}. Zdecyduj w oknie albo z terminala:\n"
            "  python3 -m aegis suspended list\n"
        )
    return code


def _leave_on_signals(app: AegisApp) -> None:
    """Ctrl+C, `kill`, a closed terminal: leave as tidily as when the window is closed.

    An exception would not do.  Raised while Tk is calling us, which is most of the time, it
    is printed and forgotten, and leaves a window behind whose timers have stopped.
    """
    def leave(*_: Any) -> None:
        app.told_to_leave = True                     # the pump looks at it soon enough

    if threading.current_thread() is not threading.main_thread():
        return
    for name in ("SIGINT", "SIGTERM", "SIGHUP"):
        number = getattr(signal, name, None)
        if number is not None and signal.getsignal(number) is not signal.SIG_IGN:   # nohup, "&"
            signal.signal(number, leave)


if __name__ == "__main__":  # pragma: no cover - run via run_gui.py
    sys.exit(main())
