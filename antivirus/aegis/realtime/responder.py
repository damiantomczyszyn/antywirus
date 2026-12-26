"""Automated response - the part that actually does something about a threat.

Detection without response is a notification service.  This module turns a
:class:`~aegis.models.FileVerdict` or :class:`~aegis.models.ProcessVerdict`
into concrete, logged action:

* files are quarantined (reversible), deleted (not reversible, opt-in) or
  merely reported, following ``config.realtime_action``.  A file against which
  there is nothing but static hints is only ever reported: installers are packed
  too, and somebody's work is not worth a hunch;
* processes are suspended (the default), killed or reported, following
  ``config.behavior_action``.  Suspending freezes the process and its children
  between two instructions: encryption stops at that very moment, yet nothing is
  lost if it turns out to be a false alarm.  The user then decides whether to
  let it go on or end it.  A process that is only *presumed* to be the culprit is
  suspended whatever the setting says, never killed: see
  :mod:`aegis.realtime.trial` for how the presumption is put to the test.

Stopping a program means all of it: whoever has been started by it, and every copy
of it that is running, or it would go on under another number.  It is then kept
stopped whoever wakes it up, see :mod:`aegis.realtime.grip`.  Ended without asking is
only one that has been proven guilty.

Self-protection is the hard rule here.  Neither suspending nor killing is ever
applied to PID 1, to Aegis, to **any ancestor of Aegis** or to the programs the
desktop hangs on - an antivirus that freezes its own session is worse than none.
A process is also only touched if it is still the one that was observed: numbers
are handed out again, so they are checked against the start time.
"""

from __future__ import annotations

import json
import os
import signal
import time
from dataclasses import asdict, dataclass, field, fields, replace
from typing import TYPE_CHECKING, Any, Callable, Collection, Iterable, Sequence

from ..config import Config
from ..core.helpers import is_helper, ours
from ..engine.verdict import SEVERITY_LABELS_PL, count_pl
from ..events import EventBus, EventType
from ..locking import SharedLock
from ..models import (
    ActionKind,
    ActionResult,
    DetectionLayer,
    FileVerdict,
    ProcessVerdict,
    Severity,
)
from . import drives
from .attribution import (
    ProcessInfo, _stat, boot_id, describe_process, is_closed, is_kernel_thread, wall_clock,
)
from .behavior import EVIDENCE_TTL, parse_severity, severity_at_least
from .grip import Grip, find_waker
from .lifeline import Lifeline
from .programs import (
    copies_in, could_ruin_files, file_of, fingerprint, is_installed, is_system_file, is_terminal,
    name_of, program_of, script_not_found, title_of,
)

if TYPE_CHECKING:  # pragma: no cover - optional sibling modules
    from ..core.quarantine import Quarantine
    from ..core.scanner import Scanner

try:  # pragma: no cover - presence depends on the environment
    import psutil
except ImportError:  # pragma: no cover
    psutil = None  # type: ignore[assignment]

__all__ = ["Responder", "SuspendedProcess", "HAVE_PSUTIL"]

HAVE_PSUTIL = psutil is not None

#: Settings that make Aegis change something rather than just say so.
_HANDS_ON = frozenset(
    {
        ActionKind.QUARANTINE, ActionKind.DELETE, ActionKind.KILL_PROCESS,
        ActionKind.SUSPEND_PROCESS,
    }
)

#: Never suspended or terminated, whatever a rule says: without these the machine
#: or the desktop stops working.  Only honoured for programs installed by the
#: system - anybody can call a file ``lsass``.
_PROTECTED_NAMES: frozenset[str] = frozenset(
    {
        "init", "systemd", "systemd-journald", "systemd-logind", "kthreadd",
        "dbus-daemon", "dbus-broker", "sshd", "sshd-session", "login", "networkmanager",
        "xorg", "xwayland", "gdm", "gdm-session-wor", "sddm", "lightdm",
        "gnome-shell", "plasmashell", "kwin_wayland", "kwin_x11", "xfwm4",
        "sway", "hyprland", "i3", "openbox", "mutter", "cinnamon", "labwc",
        "gnome-session-b", "xfce4-session", "ksmserver", "pipewire", "pulseaudio",
        "launchd", "windowserver", "loginwindow", "finder",
        "wininit", "csrss", "smss", "services", "lsass", "winlogon", "svchost",
        "explorer", "dwm",
    }
)

#: Two start times this close belong to the same process; the sources differ in
#: precision.
_SAME_START = 1.5

_HAVE_PROC = os.path.isfile("/proc/self/status")
#: Where only the state can be seen, and not that a stop is on its way.
_STOP_SHOWS_AFTER = 0.0 if _HAVE_PROC else 2.0
#: How long a program that has been told to stop may take to get its turn and do so.
_STOPS_WITHIN = 0.05
#: Woken up this many times, each within a minute of the one before, it is time to find
#: out who does that - and even more often, that nothing helps.
_WHO_IS_IT = 2
_WOKEN_TOO_OFTEN = 5
#: It takes a tenth of a second or two, so take a break before trying again.
_SEARCH_AGAIN_SEC = 0.3
_WOKEN_FORGET_SEC = 60.0
#: Held down for this long after the last attempt to wake it, and twice as long each time.
_HOLD_DOWN_SEC = 1.0
_HOLD_DOWN_LONGEST = 30.0
#: Nobody types a command more often than this.
_FASTER_THAN_TYPED = 0.5
#: Two that see the same turn on somebody at the same moment.  The second one leaves it.
_JUST_NOW = 0.5
#: Of culprits that have ended before anybody had decided, so many are remembered.
_MOST_LEFT_BEHIND = 32
#: And so many programs that the user has vouched for after they had ended.
_MOST_KNOWN = 64
#: What has become of a program is remembered for longer than there is evidence against it,
#: or whoever else has been watching would bring it up again.
_SETTLED_SEC = EVIDENCE_TTL + 60.0
#: Two programs named within that time may have been taken for one another, unless the
#: second was started only when the first was over or about to end.
_SAME_ATTACK_SEC = 60.0
_BEFORE_SEC = 2.0
#: To end somebody, once the time has come.  After that something has come in between.
_TAKES_A_MOMENT = 5.0
#: How many times to go after a program that is always gone by the time we arrive.
_CHASES = 40
#: So many of the documents a program has destroyed are kept with it.  That is read and
#: written all the time, so the rest is only in the log - where a window has to draw it.
_MOST_LOST = 500
_LOST_PER_LINE = 50
#: Stands for whoever could not be found out.  No process has that number, and it is never
#: among those to be stopped or ended: to the system it would mean our own group.
_NOBODY = (0, 0.0)
_AS_TOLD = "zgodnie z ustawieniami nie zatrzymuję programów"


@dataclass(slots=True)
class SuspendedProcess:
    """A process waiting, frozen, for the user's decision."""

    pid: int
    created: float
    name: str = ""
    cmdline: str = ""
    program: str | None = None
    threat_name: str = ""
    score: float = 0.0
    severity: str = Severity.HIGH.value
    reasons: list[str] = field(default_factory=list)
    since: float = field(default_factory=time.time)
    # Every process stopped along with it, and when it was started.
    tree: dict[int, float] = field(default_factory=dict)
    presumed: bool = False           # suspended to find out whether it is the culprit
    proven: bool = False             # there is no doubt left; only then ended unasked
    woken: int = 0                   # how many times somebody else has woken it lately
    woken_at: float = 0.0
    rushed: int = 0                  # how many of these came faster than anybody can type
    # Those among them who stood still before, and whoever waits for it in the terminal it
    # was started from and must not notice that it stands still.
    asleep: list[tuple[int, float]] = field(default_factory=list)
    waiting: list[tuple[int, float]] = field(default_factory=list)
    # What it was known by before: pid and start time of processes that have ended.
    formerly: list[tuple[int, float]] = field(default_factory=list)
    # Whom it kept waking up, or would, given the chance: the same two of each.
    wakes: list[tuple[int, float]] = field(default_factory=list)
    companion: bool = False          # stopped only along with somebody who is suspected
    decided: bool = False            # the user wants it ended, and somebody is seeing to that
    # What there is to say about it besides what it has been seen doing to files.
    remarks: list[str] = field(default_factory=list)
    # What is in its file, see programs.fingerprint(), and where else it has been run from.
    content: str = ""
    copies: list[str] = field(default_factory=list)
    # Other files among those, which it ran to do its work, and what was in them.
    tools: dict[str, str] = field(default_factory=dict)
    # The script it was started with, if there is no file of that name.
    missing: str = ""
    # Nobody may look into it, so there is no telling which file it runs.
    closed: bool = False
    # The Aegis that wants to find out whether it was this one; there may be several.
    examiner: tuple[int, float] | None = None
    # Documents it has destroyed, up to _MOST_LOST of them, and how many there are in all.
    lost: list[str] = field(default_factory=list)
    lost_in_all: int = 0
    # Over before it could be stopped.  So it was never put to the test, and unless there is
    # proof, only numbers speak against it.
    got_away: bool = False
    # Why nobody has stopped it, in words for the user.  Then the tree are its processes, and
    # unless it has come to its end since, it goes on.
    at_large: str = ""
    # When it is going to be ended without asking, 0 for never: the settings may want that,
    # but the user has a right to know - and to more time, if he asks for it.
    ends_at: float = 0.0
    postponed: bool = False

    @property
    def label(self) -> str:
        """What to call it: a script by its own name, and not "python3"."""
        return title_of(self.program or "") or self.name or f"PID {self.pid}"

    @property
    def restless(self) -> bool:
        """Is somebody waking it up?  Then there is no telling what it gets done meanwhile."""
        return 0.0 <= time.time() - self.woken_at < _HOLD_DOWN_SEC

    @property
    def held_down(self) -> bool:
        """The more often somebody has done so, the longer we are prepared for the next time."""
        return 0.0 <= time.time() - self.woken_at < min(
            _HOLD_DOWN_SEC * 2 ** max(0, self.woken - 1), _HOLD_DOWN_LONGEST
        )

    def is_known_as(self, pid: int) -> bool:
        return pid == self.pid or any(pid == former for former, _created in self.formerly)

    def is_or_was(self, pid: int, created: float) -> bool:
        return any(
            pid == known and abs(started - created) <= _SAME_START
            for known, started in ((self.pid, self.created), *self.formerly)
        )

    @property
    def is_certain(self) -> bool:
        return self.proven or not self.got_away

    def is_program_of(self, other: "SuspendedProcess") -> bool:
        """The same program, run on another occasion?  A tool of the system can be used by
        anybody, so there it takes the same command."""
        if self.program and other.program and not is_system_file(self.program):
            return self.program == other.program or self.content == other.content != ""
        return self.cmdline == other.cmdline != ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, row: dict[str, Any]) -> "SuspendedProcess":
        """Raises ValueError, TypeError or KeyError if that is not what it is."""
        known = {field.name for field in fields(cls)}
        record = cls(**{name: value for name, value in row.items() if name in known})
        record.pid, record.created = int(record.pid), float(record.created)
        record.since, record.woken_at = float(record.since), float(record.woken_at)
        record.woken = int(record.woken)
        record.tree = {int(pid): float(created) for pid, created in dict(record.tree).items()}
        record.formerly = [(int(pid), float(created)) for pid, created in record.formerly]
        record.wakes = [(int(pid), float(created)) for pid, created in record.wakes]
        record.asleep = [(int(pid), float(created)) for pid, created in record.asleep]
        record.waiting = [(int(pid), float(created)) for pid, created in record.waiting]
        if record.examiner is not None:
            record.examiner = (int(record.examiner[0]), float(record.examiner[1]))
        record.lost, record.lost_in_all = [*map(str, record.lost)], int(record.lost_in_all)
        record.tools = {str(path): str(content) for path, content in dict(record.tools).items()}
        record.ends_at = float(record.ends_at)
        return record


@dataclass(slots=True)
class Outcome:
    """What has become of a program that somebody may still have a question about."""

    pid: int
    created: float
    # ended or resumed by the user; released, because it was not this one; kept: its file
    # was; cleared: somebody else was behind it; over: nothing was left to decide.
    how: str
    when: float = field(default_factory=time.time)
    label: str = ""
    put_away: bool = False           # its file is in quarantine
    lost_in_all: int = 0             # documents that have been written down

    def describe(self) -> str:
        """For the user, as the rest of a sentence about the program."""
        at = time.strftime("%H:%M:%S", time.localtime(self.when))
        return {
            "ended": f"zakończono go o {at}",
            "resumed": f"wznowiono go o {at} na życzenie użytkownika",
            "released": f"wznowiono go o {at}, bo to nie on niszczył pliki",
            "kept": "jego plik zostaje na miejscu, bo użytkownik go zna",
            "cleared": "to nie on zniszczył dokumenty, tylko inny program",
        }.get(self.how, "przestał działać") + (
            ", a jego plik jest w kwarantannie" if self.put_away else ""
        )

    @classmethod
    def from_dict(cls, row: dict[str, Any]) -> "Outcome":
        """Raises ValueError, TypeError or KeyError if that is not what it is."""
        return cls(
            int(row["pid"]), float(row["created"]), str(row["how"]), float(row["when"]),
            str(row.get("label", "")), bool(row.get("put_away")), int(row.get("lost_in_all", 0)),
        )


def _in_words(verdict: ProcessVerdict) -> list[str]:
    return [detection.detail or detection.rule for detection in verdict.detections]


class Responder:
    """Applies the configured counteraction to a verdict."""

    def __init__(
        self,
        config: Config,
        bus: EventBus,
        quarantine: "Quarantine",
        *,
        dry_run: bool = False,
        scanner: "Scanner | None" = None,
    ) -> None:
        self._config = config
        self._bus = bus
        self._quarantine = quarantine
        self._scanner = scanner
        self.dry_run = bool(dry_run)
        self._counters: dict[str, int] = {}
        self._members: Callable[[int], list[int]] = lambda pid: [pid]
        self._files: Callable[[int], list[str]] = lambda pid: []
        self._tools: Callable[[int], list[str]] = lambda pid: []
        self._lost_files: Callable[[int | None], list[str]] = lambda pid: []
        self._who: Callable[[int], ProcessInfo | None] = describe_process
        self._written_down: dict[tuple[int, float], set[str]] = {}            # in the log
        # Shared, through a file, with every other Aegis of this user: a decision
        # made on the command line has to reach the window and the other way round.
        self._lock = SharedLock(config.data_dir / "suspended.lock")
        self._beyond_reach: set[int] = set()              # cannot be stopped, or must not be
        self._grip = Grip()
        self._searched_at = 0.0                           # for whoever keeps waking them
        self._cleared: set[tuple[int, float]] = set()     # let go by the user
        self._settled: dict[tuple[int, float], Outcome] = {}
        self._known: list[str] = []                       # content of files he wants to keep
        self._me = (os.getpid(), self._start_time(os.getpid()))
        self._lifeline = Lifeline()
        self._left_behind: list[SuspendedProcess] = []
        self._just_ended: list[SuspendedProcess] = []     # and nobody has been told yet
        #: Documents that are gone, and nobody knows who it was; until the user knows that.
        self._unsolved: SuspendedProcess | None = None
        self._taken_note = False                          # just now, here or in another Aegis
        #: Whoever should have been stopped and has not been, and why; and those among them
        #: who may only have written what others wanted them to.
        self._at_large: dict[tuple[int, float], str] = {}
        self._go_betweens: set[tuple[int, float]] = set()
        self._suspended: dict[int, SuspendedProcess] = {}
        self._decisions_seen: tuple[int, ...] | None = None
        self._read_decisions()

    # ------------------------------------------------------------------
    # Wiring / introspection
    # ------------------------------------------------------------------
    def set_scanner(self, scanner: "Scanner | None") -> None:
        """Give the responder a scanner, so it can verify files after a kill.

        :class:`aegis.realtime.watcher.RealtimeMonitor` calls this automatically
        when it is constructed with both a scanner and a responder, which keeps
        the GUI controller free of extra wiring.
        """
        if scanner is not None:
            self._scanner = scanner

    @property
    def scanner(self) -> "Scanner | None":
        return self._scanner

    def set_tools(self, tools: Callable[[int], list[str]]) -> None:
        """Tell the responder what a program runs again and again to do its work.

        See :meth:`aegis.realtime.attribution.WriterTracker.tools_of`.
        """
        self._tools = tools

    def set_members(
        self, members: Callable[[int], list[int]], files: Callable[[int], list[str]] | None = None
    ) -> None:
        """Tell the responder how to find all processes of a program, and all copies of it.

        See :meth:`aegis.realtime.attribution.WriterTracker.members` and ``files_of()``.
        Without it only those count that a process has started itself.
        """
        self._members = members
        self._files = files or (lambda pid: [])

    def set_witness(
        self, lost_files: Callable[[int | None], list[str]],
        who: Callable[[int], ProcessInfo | None] | None = None,
    ) -> None:
        """Tell the responder who knows which documents a process has destroyed, and who that
        was, also when it is over.

        See :meth:`aegis.realtime.behavior.BehaviorEngine.lost_files` and ``info()`` of
        :class:`aegis.realtime.attribution.WriterTracker`.  Only the Aegis that is watching
        has seen it all, and it may be gone by the time somebody asks.
        """
        self._lost_files = lost_files
        self._who = who or describe_process

    @property
    def file_min_severity(self) -> Severity:
        """Severity at or above which a file threat is acted upon."""
        return parse_severity(self._config.realtime_min_severity, Severity.MEDIUM)

    @property
    def process_min_severity(self) -> Severity:
        """Severity at or above which a process is acted upon.

        Stopping a program is a bigger intrusion than putting a file away, so the
        floor is HIGH, or the file threshold if that is even stricter.
        """
        floor = Severity.HIGH
        wanted = parse_severity(self._config.realtime_min_severity, Severity.MEDIUM)
        return wanted if severity_at_least(wanted, floor) else floor

    @property
    def process_action(self) -> str:
        """What the user wants done with a dangerous process."""
        return str(self._config.behavior_action)

    def stats(self) -> dict[str, Any]:
        return dict(self._counters)

    # ------------------------------------------------------------------
    # Files
    # ------------------------------------------------------------------
    def handle_file_threat(
        self, verdict: FileVerdict, *, dry_run: bool | None = None,
        action: ActionKind | None = None,
    ) -> list[ActionResult]:
        """Quarantine / delete / report one malicious file.

        *action* is what the user is asking for right now.  Neither the reaction nor the
        level in the settings counts then: those are orders to realtime protection.
        """
        dry = self.dry_run if dry_run is None else bool(dry_run)
        if verdict is None or not verdict.is_threat:
            return []
        if action is None and not severity_at_least(verdict.severity, self.file_min_severity):
            result = self._report(
                verdict.path,
                f"poziom: {SEVERITY_LABELS_PL[verdict.severity]}, a reakcja ustawiona jest "
                f"od poziomu: {SEVERITY_LABELS_PL[self.file_min_severity]}",
                threat=verdict.threat_name,
            )
            self._publish(result, verdict.threat_name, severity=verdict.severity)
            return [result]

        action = ActionKind(action or self._config.realtime_action)
        if self._config.is_internal(verdict.path):
            # Our own vault / cache is never a target: acting on it would make
            # the monitor chase its own tail.
            result = self._report(
                verdict.path,
                "ścieżka należy do Aegis (skarbiec/cache) - pominięto",
                threat=verdict.threat_name,
                ok=False,
            )
            self._publish(result, verdict.threat_name, severity=verdict.severity)
            return [result]

        if action in _HANDS_ON and self._only_hints(verdict):
            result = self._report(
                verdict.path,
                f"{verdict.threat_name}: same poszlaki w budowie pliku, bez potwierdzenia "
                "sygnaturą ani zachowaniem - plik pozostaje na miejscu",
                threat=verdict.threat_name,
            )
        elif action in _HANDS_ON and action is not ActionKind.DELETE:
            # Process actions make no sense for a bare file: quarantine instead.
            result = self._quarantine_file(verdict, dry=dry)
        elif action is ActionKind.DELETE:
            result = self._delete_file(verdict, dry=dry)
        else:
            result = self._report(
                verdict.path,
                f"wykryto {verdict.threat_name} (poziom: {SEVERITY_LABELS_PL[verdict.severity]})",
                threat=verdict.threat_name,
            )
        self._publish(result, verdict.threat_name, severity=verdict.severity)
        return [result]

    @staticmethod
    def _only_hints(verdict: FileVerdict) -> bool:
        """Nothing but structural suspicion - never enough to touch a file."""
        return bool(verdict.detections) and all(
            detection.layer is DetectionLayer.HEURISTIC for detection in verdict.detections
        )

    def _quarantine_file(
        self, verdict: FileVerdict, *, dry: bool, threat_name: str = ""
    ) -> ActionResult:
        threat_name = threat_name or verdict.threat_name
        if dry:
            return self._bump(
                ActionResult(
                    kind=ActionKind.QUARANTINE,
                    target=verdict.path,
                    ok=True,
                    detail=f"[próba] plik zostałby przeniesiony do kwarantanny "
                    f"({threat_name})",
                )
            )
        if self._quarantine is None:
            return self._bump(
                ActionResult(
                    kind=ActionKind.REPORT,
                    target=verdict.path,
                    ok=False,
                    detail="brak modułu kwarantanny - tylko zgłoszenie",
                )
            )
        try:
            result = self._quarantine.quarantine(
                verdict.path, verdict, threat_name=threat_name
            )
        except Exception as exc:  # noqa: BLE001 - a failed vault must not crash realtime
            return self._bump(
                ActionResult(
                    kind=ActionKind.QUARANTINE,
                    target=verdict.path,
                    ok=False,
                    detail=f"kwarantanna nie powiodła się: {exc}",
                )
            )
        if not isinstance(result, ActionResult):  # defensive against a sibling bug
            result = ActionResult(
                kind=ActionKind.QUARANTINE,
                target=verdict.path,
                ok=bool(result),
                detail="kwarantanna zwróciła nietypowy wynik",
            )
        return self._bump(result)

    def _delete_file(self, verdict: FileVerdict, *, dry: bool) -> ActionResult:
        if dry:
            return self._bump(
                ActionResult(
                    kind=ActionKind.DELETE,
                    target=verdict.path,
                    ok=True,
                    detail=f"[próba] plik zostałby usunięty ({verdict.threat_name})",
                )
            )
        from ..core.quarantine import delete_file

        why_not = (
            delete_file(verdict.path, verdict.sha256) if os.path.lexists(verdict.path)
            else "już nie istnieje"
        )
        if why_not is not None:
            return self._bump(
                ActionResult(
                    kind=ActionKind.DELETE,
                    target=verdict.path,
                    ok=False,
                    detail=f"nie udało się usunąć pliku: {why_not}",
                )
            )
        return self._bump(
            ActionResult(
                kind=ActionKind.DELETE,
                target=verdict.path,
                ok=True,
                detail=f"plik usunięty ({verdict.threat_name})",
            )
        )

    # ------------------------------------------------------------------
    # Processes
    # ------------------------------------------------------------------
    def handle_process_threat(
        self, verdict: ProcessVerdict, *, dry_run: bool | None = None
    ) -> list[ActionResult]:
        """Suspend / kill / report one misbehaving actor."""
        dry = self.dry_run if dry_run is None else bool(dry_run)
        if verdict is None or not verdict.is_threat:
            return []

        target = f"pid:{verdict.pid}" if verdict.pid is not None else "pid:?"
        if not severity_at_least(verdict.severity, self.process_min_severity):
            result = self._report(
                target,
                f"poziom: {SEVERITY_LABELS_PL[verdict.severity]}, a na programy reaguję "
                f"od poziomu: {SEVERITY_LABELS_PL[self.process_min_severity]}",
                threat=verdict.threat_name,
            )
            self._publish(result, verdict.threat_name, severity=verdict.severity, pid=verdict.pid)
            return [result]

        action = ActionKind(self._config.behavior_action)
        results: list[ActionResult] = []
        lost: list[str] = []
        cleared = verdict.pid is not None and self.is_let_go(verdict.pid, verdict.created)

        if action in (ActionKind.SUSPEND_PROCESS, ActionKind.KILL_PROCESS) and not cleared:
            if verdict.pid is not None and not verdict.created:
                # Without a start time there is no telling whether the number
                # still belongs to the process that was observed.
                results.append(
                    self._refuse(
                        target, "nie można potwierdzić, że to wciąż ten sam proces - "
                        "tylko zgłoszenie", kind=action,
                    )
                )
            elif verdict.pid is None:
                results.append(
                    self._report(
                        target,
                        "nie udało się ustalić, który proces to robi - nie ma czego "
                        "zatrzymać, tylko zgłoszenie",
                        threat=verdict.threat_name,
                        ok=False,
                    )
                )
            elif action is ActionKind.SUSPEND_PROCESS or verdict.circumstantial:
                results.append(self._suspend(verdict, dry=dry))
            else:
                kill = self._kill_tree(verdict.pid, dry=dry, force=True, created=verdict.created)
                results.append(kill)
                if not kill.ok:
                    self._it_goes_on(verdict, kill.detail)
                else:
                    results.extend(self._clean_after_kill(verdict, dry=dry))
                    with self._lock:
                        lost = self._not_yet_written((verdict.pid, verdict.created))
                        self._read_decisions()
                        self._settled[(verdict.pid, verdict.created)] = Outcome(
                            verdict.pid, verdict.created, "ended",
                            label=self.name_of(verdict),
                            put_away=any(r.ok for r in results[1:]), lost_in_all=len(lost),
                        )
                        self._save_suspended()
        elif action in (ActionKind.QUARANTINE, ActionKind.DELETE):
            results.extend(self._quarantine_touched(verdict, dry=dry))
            if not results:
                results.append(
                    self._report(
                        target,
                        "brak plików kwalifikujących się do kwarantanny",
                        threat=verdict.threat_name,
                    )
                )
            self._it_goes_on(verdict, _AS_TOLD)
        else:
            if not cleared:
                self._it_goes_on(verdict, _AS_TOLD)
            note = " - proces dopuszczony przez użytkownika" if cleared else ""
            results.append(
                self._report(
                    target,
                    f"wykryto zachowanie {verdict.threat_name} "
                    f"(poziom: {SEVERITY_LABELS_PL[verdict.severity]}, "
                    f"{verdict.score:.0f}/100){note}",
                    threat=verdict.threat_name,
                )
            )

        for result in results:
            self._publish(
                result, verdict.threat_name, severity=verdict.severity, pid=verdict.pid,
                presumed=verdict.circumstantial,
                culprit=not cleared and result.kind is ActionKind.REPORT,
            )
        self._write_down(lost, self.name_of(verdict))
        return results

    def _it_goes_on(self, verdict: ProcessVerdict, why: str) -> None:
        """Nobody has stopped it.  If it is still there once it is quiet, the user has to know."""
        if verdict.pid is not None:
            if len(self._at_large) > 256:
                self._at_large.clear()
                self._go_betweens.clear()
            who = verdict.pid, verdict.created
            self._at_large[who] = why.removeprefix("odmowa: ")

    # ------------------------------------------------------------------
    # Suspending, and what the user decides afterwards
    # ------------------------------------------------------------------
    def _suspend(self, verdict: ProcessVerdict, *, dry: bool) -> ActionResult:
        """Freeze a program and remember it for the user."""
        assert verdict.pid is not None
        pid, created, target = verdict.pid, verdict.created, f"pid:{verdict.pid}"
        formerly: list[tuple[int, float]] = []
        reason = self._why_not(pid, created)
        if dry and not reason:
            return self._bump(
                ActionResult(
                    kind=ActionKind.SUSPEND_PROCESS, target=target, ok=True,
                    detail=f"[próba] proces zostałby wstrzymany ({verdict.threat_name})",
                )
            )
        if reason and not dry and not self._process_exists(pid):
            heir = self._chase(pid)
            if heir is not None:
                formerly, pid, target = [(pid, created)], heir, f"pid:{heir}"
                created, reason = self._start_time(heir), self._why_not(heir)
                if reason:
                    self._signal(heir, "resume")
            else:
                reason = "program już nie działa, więc nie ma kogo zatrzymać"
        if reason:
            self._it_goes_on(verdict, reason)
            return self._refuse(target, reason, kind=ActionKind.SUSPEND_PROCESS)
        info = describe_process(pid)
        if (why := self._why_it_must_go_on(pid, on_trial=verdict.circumstantial)) is not None:
            if formerly:
                self._signal(pid, "resume")
            self._it_goes_on(verdict, why)
            if verdict.circumstantial:
                self._go_betweens.add((verdict.pid, verdict.created))
            name = name_of(info) if info else self._process_name(pid)
            return self._report(
                target, f"{name} zapisuje niszczone pliki, ale go nie wstrzymano: {why}. Jeśli nie "
                f"znasz tego programu, zakończ go: kill {pid}", threat=verdict.threat_name, ok=False,
            )
        created = created or (info.created if info else 0.0)
        if formerly and info is not None and not os.path.isfile(verdict.program or ""):
            # It goes on as another program, and has got rid of the one before.
            verdict = replace(verdict, program=file_of(info), cmdline=info.cmdline)
        record = SuspendedProcess(
            pid=pid,
            created=created,
            name=self._name(verdict, info),
            cmdline=verdict.cmdline or (info.cmdline if info else ""),
            program=verdict.program,
            threat_name=verdict.threat_name,
            score=verdict.score,
            severity=verdict.severity.value,
            reasons=_in_words(verdict),
            tree={pid: created},
            presumed=verdict.circumstantial,
            proven=not verdict.circumstantial,
            formerly=formerly,
            examiner=self._me if verdict.circumstantial else None,
        )
        with self._lock:
            self._read_decisions()
            if any(pid in other.tree for other in self._suspended.values()):
                return self._report(
                    target, "proces jest już wstrzymany", threat=verdict.threat_name
                )
            if record.presumed and any(
                other.presumed and self.is_examined_elsewhere(other)
                and time.time() - other.since < _JUST_NOW for other in self._suspended.values()
            ):
                return self._report(
                    target, "sprawdza to właśnie inny Aegis", threat=verdict.threat_name
                )
            asleep = self._asleep_already(pid)
            if record.presumed:
                record.waiting = self._waiting_for(pid)
            # On record first: should Aegis be ended this very moment, it would be frozen
            # without anybody knowing.
            self._suspended[pid] = record
            self._save_suspended()
            for shell, _created in record.waiting:
                self._signal(shell, "suspend")
            self._wait_until_still(shell for shell, _created in record.waiting)
            stopped = self._freeze(pid)
            record.tree = stopped
            if pid not in record.tree:
                del self._suspended[pid]
                self._save_suspended()
                self._let_them_know(record)
                why = "nie udało się wstrzymać procesu (brak uprawnień albo już się zakończył)"
                self._it_goes_on(verdict, why)
                return self._refuse(target, why, kind=ActionKind.SUSPEND_PROCESS)
            companions: list[SuspendedProcess] = []
            if record.presumed or info is not None and is_terminal(info):
                record.tree, *others = self._by_program(stopped, first=pid)
                if record.presumed:
                    companions = self._try_as_well(
                        others, record, f"uruchomił go {record.label}, na którego wskazują poszlaki"
                    )
                else:                        # what else the user is doing there
                    self._wake(member for tree in others for member in tree.items()
                               if member not in asleep)
            self._beyond_reach |= set(self._members(pid)) - record.tree.keys()
            for stopped_now in (record, *companions):
                stopped_now.since = time.time()
                stopped_now.asleep = [who for who in stopped_now.tree.items() if who in asleep]
                self._note_copies(stopped_now)
            self._save_suspended()
        started = f", a z nim: {', '.join(c.label for c in companions)}" if companions else ""
        return self._bump(
            ActionResult(
                kind=ActionKind.SUSPEND_PROCESS, target=target, ok=True,
                detail=f"wstrzymano {record.label} (procesów: {len(record.tree)}{started}) - "
                + (
                    "wskazują na niego poszlaki, więc sprawdzam, czy to naprawdę on"
                    if record.presumed else "czeka na decyzję: zakończyć albo wznowić"
                ),
            )
        )

    def _why_it_must_go_on(self, pid: int, *, on_trial: bool) -> str | None:
        """Is this one not to be stopped because of all those who would have to wait for it?

        Whoever serves a drive (:mod:`aegis.realtime.drives`) cannot be tried like that.  Nor
        can it stand still until the user has decided if Aegis has to go through that drive.
        Otherwise somebody proven guilty is stopped all the same.
        """
        found = drives.drives_of(pid) if self.serves_a_drive(pid) else None
        if found is None or not on_trial and not drives.in_the_way(found, self._ways()):
            return None
        where = f"dysk {found[0]}" if found else "dysk"
        return (
            f"obsługuje {where}, więc robi to, co każą mu inne programy, a razem z nim stanęłoby "
            "wszystko, co z tego dysku korzysta"
        )

    def _ways(self) -> list[str]:
        """The folders that Aegis has to go through."""
        return [*map(os.path.expanduser, self._config.realtime_paths), self._config.data_dir]

    def serves_a_drive(self, pid: int) -> bool:
        """See :mod:`aegis.realtime.drives`.  Should nobody be allowed to look into it,
        stopping it for a moment tells."""
        if is_closed(pid) and not drives.serves_a_drive(pid):
            any(drives.stands_still_with(pid, drive) for drive in drives.served_unseen(self._ways()))
        return drives.serves_a_drive(pid)

    @staticmethod
    def _name(verdict: ProcessVerdict, info: ProcessInfo | None) -> str:
        """Without a file it goes by, an interpreter would be blamed for what it was told."""
        if verdict.program is None and info is not None:
            return name_of(info)
        return verdict.process or (info.name if info is not None else "")

    def _by_program(self, stopped: dict[int, float], first: int) -> list[dict[int, float]]:
        """Those who have been stopped together, each program by itself, that of *first* first."""
        elsewhere = {
            member for record in self._suspended.values() if record.pid != first
            for member in record.tree
        }
        left = {pid: created for pid, created in stopped.items() if pid not in elsewhere}
        programs = []
        while left:
            pid = first if first in left else next(iter(left))
            members = [other for other in self._members(pid) if other in left]
            order = [pid, *(m for m in members if m != pid)] if pid == first else members or [pid]
            programs.append({member: left.pop(member) for member in order})
        return programs

    def _try_as_well(
        self, programs: Iterable[dict[int, float]], suspect: SuspendedProcess, remark: str
    ) -> list[SuspendedProcess]:
        """Programs that had to be stopped along with *suspect* stand trial for themselves.

        If they were taken for one, that it became quiet when all of them were stopped would
        speak against the one that was suspected first, though it may have been another one:
        whoever has unpacked and started the culprit, say.
        """
        added = []
        for tree in programs:
            leader = next(iter(tree))
            info = describe_process(leader)
            added.append(SuspendedProcess(
                pid=leader, created=tree[leader],
                name=name_of(info) if info else self._process_name(leader),
                cmdline=info.cmdline if info else "",
                program=file_of(info) if info else None,
                threat_name=suspect.threat_name, score=suspect.score, severity=suspect.severity,
                reasons=[remark], remarks=[remark], tree=tree, presumed=True, companion=True,
                examiner=suspect.examiner,
            ))
            self._suspended[leader] = added[-1]
        return added

    def _note_copies(self, record: SuspendedProcess) -> None:
        """Later on it may be another Aegis that has to know, or nobody left to be asked."""
        if record.program and not record.content:
            record.content = fingerprint(record.program)
        used = {drives.image_of(path) or path for path in self._tools(record.pid)}
        # Not whatever else it has started: that may be anything of the user's.
        for pid in record.tree.keys() & {record.pid, *self._members(record.pid)}:
            info = describe_process(pid)
            path = file_of(info) if info is not None else None
            if path is not None:
                used.add(path)
            elif info is not None and pid == record.pid and record.program is None:
                record.missing = script_not_found(info)
                if not record.missing and not record.closed and is_closed(pid):
                    record.closed = True
                    remark = "nie pozwala sprawdzić, z którego pliku działa, więc nazwę mógł zmyślić"
                    record.remarks.append(remark)
                    record.reasons.append(remark)
        for path in used - {record.program} - record.tools.keys():
            if not is_system_file(path) and (content := fingerprint(path)) != record.content:
                record.tools[path] = content
        files = {drives.image_of(path) or path for path in self._files(record.pid)}
        found = {*record.copies, *files, *used}
        record.copies = sorted(found - {record.program})

    def _chase(self, pid: int) -> int | None:
        """Get hold of a program that keeps going by another number.

        *pid* has ended, but whoever carries on is known to belong to it.  Stopped right
        away, because it would be gone again once all questions had been answered.
        """
        untouchable = self._untouchable()
        for _ in range(_CHASES):
            for member in self._members(pid):
                if member != pid and member not in untouchable and self._signal(member, "suspend"):
                    return member
        return None

    def _asleep_already(self, pid: int) -> set[tuple[int, float]]:
        """Who of them has been stopped by the user, with Ctrl+Z say, and is to stay so."""
        if not _HAVE_PROC:
            return set()
        ours = {member for record in self._suspended.values() for member in record.tree}
        return {
            (member, self._start_time(member))
            for member in self._collect_tree(pid, forbidden=self._untouchable())
            if member not in ours and self._is_stopped(member) and self._process_exists(member)
        }

    def _waiting_for(self, pid: int) -> list[tuple[int, float]]:
        """The shell in whose foreground it is running, and whoever has started that one.

        As soon as a shell sees that its foreground job stands still, it takes the terminal
        back.  Waking the job up again does not undo that: it goes on in the background, and
        cannot ask the user anything any more.  So whoever is waiting for it has to stand
        still as well, from before it is stopped until after it goes on.
        """
        found: list[tuple[int, float]] = []
        try:
            _name, fields = _stat(pid)
            session, terminal = fields[3], int(fields[4])
            if not terminal or fields[2] != fields[5]:
                return []                    # not in the foreground of any
            own = self._untouchable() | {
                member for record in self._suspended.values() for member in record.tree
            }
            while len(found) < 16:
                boss = int(fields[1])
                _name, fields = _stat(boss)
                if fields[3] != session:
                    break
                if boss in own or boss <= 1 or self._is_protected(boss):
                    return []
                found.append((boss, self._start_time(boss)))
        except (OSError, ValueError, IndexError):
            pass
        return found[::-1]                   # whoever is waiting for the others comes first

    @staticmethod
    def _wait_until_still(pids: Iterable[int]) -> None:
        """A program told to stop does so when its turn comes.  Until then it still sees
        what is going on."""
        until = time.monotonic() + _STOPS_WITHIN
        for pid in pids:
            try:
                while _stat(pid)[1][0] not in (b"T", b"t", b"Z") and time.monotonic() < until:
                    time.sleep(0.0002)
            except (OSError, IndexError):
                continue                     # it has ended

    @staticmethod
    def _in_order(record: SuspendedProcess) -> list[tuple[int, float]]:
        """Those to be woken up.  Children first: the parent may be waiting for them."""
        return [
            who for who in sorted(
                reversed(record.tree.items()), key=lambda who: who[0] == record.pid
            ) if who not in record.asleep
        ]

    def _let_them_know(self, record: SuspendedProcess) -> None:
        """Whoever was kept from noticing may look at it now."""
        self._wake(reversed(record.waiting))
        record.waiting = []

    def _wake(self, those: Iterable[tuple[int, float]]) -> bool:
        return all([
            self._signal(pid, "resume") for pid, created in those if self._is_there(pid, created)
        ])

    def _freeze(self, pid: int, but: Collection[int] = ()) -> dict[int, float]:
        """Stop a whole program: *pid* first, so that it cannot start anybody else.

        Returns everybody who has been stopped, and when they were started.  Whoever serves
        a drive goes on, and so does what it has started: Aegis may have to read the very
        file that is running, and it lies on that drive if it came as an AppImage.
        """
        if not self._signal(pid, "suspend"):
            return {}
        frozen = {pid: self._start_time(pid)}
        spared = self._untouchable() | set(but)
        for _ in range(5):
            pending = [
                p for p in reversed(self._collect_tree(pid, forbidden=spared))
                if p not in frozen
            ]
            serving = [p for p in pending if self.serves_a_drive(p)]
            if serving:
                spared |= {*serving, *self._descendants(serving)}
                pending = [p for p in pending if p not in spared]
            if not pending:
                break
            for candidate in pending:
                # Also when it is gone, so as not to ask about it again.
                stopped = self._signal(candidate, "suspend")
                frozen[candidate] = self._start_time(candidate) if stopped else -1.0
        return {member: created for member, created in frozen.items() if created >= 0.0}

    def suspended(self) -> list[SuspendedProcess]:
        """Processes waiting for a decision.

        Ones that are gone drop out, and ones that were woken up are stopped again.
        """
        with self._lock:
            self._read_decisions()
            gone = [
                record for pid, record in self._suspended.items()
                if not self._is_there(pid, record.created)
            ]
            for record in gone:
                del self._suspended[record.pid]
                if self._rename(record):
                    self._suspended[record.pid] = record
                else:
                    self._has_ended(record)
            let_go = [record for record in self._suspended.values() if self._was_let_go(record)]
            for record in let_go:
                del self._suspended[record.pid]
                self._settle(record, "released")
            if gone or let_go:
                self._save_suspended()
            woken = self._stop_again()
            waiting = sorted(self._suspended.values(), key=lambda r: r.since)
            ended, self._just_ended = self._just_ended, []
        if let_go:
            self._say(
                "Aegis przestał działać w chwili, gdy sprawdzał: "
                f"{', '.join(record.label for record in let_go)}. Były tylko poszlaki, więc nikt "
                "nie został wstrzymany.",
                level="warning",
            )
        for record in ended:
            self._say(
                f"Program {record.label} przestał działać, zanim zapadła decyzja, ale jego plik "
                f"został: {record.program}. Możesz go jeszcze zabrać do kwarantanny.",
                level="warning",
            )
        for name in woken:
            self._say(
                f"Ktoś wznowił wstrzymany program {name} - dzieje się tak na przykład po "
                "zamknięciu terminala, w którym działał. Zatrzymano go ponownie. Jeśli mu "
                "ufasz, wznów go w Aegis.",
                level="warning",
            )
        return waiting

    def _was_let_go(self, record: SuspendedProcess) -> bool:
        """The Aegis that examined it has been killed, see :mod:`aegis.realtime.lifeline`."""
        return (
            record.presumed and record.examiner not in (None, self._me)
            and not self._is_there(*record.examiner) and not self._is_stopped(record.pid)
        )

    def _has_ended(self, record: SuspendedProcess) -> None:
        """By whatever hand: its own, that of the user, or by turning the computer off.

        If it was a culprit, it can be started again for as long as its file is there.
        """
        if record.decided:
            self._settle(record, "ended")    # by another Aegis, which is not done with it yet
        elif not record.presumed and self._files_left(record):
            self._keep_in_mind(record)
            self._just_ended.append(record)
        elif not record.presumed:
            self._settle(record, "over")

    def _keep_in_mind(self, record: SuspendedProcess) -> None:
        """One entry for each program, however often it has been run."""
        for other in [other for other in self._left_behind if other.is_program_of(record)]:
            self._drop(other)
            before = [*other.formerly, (other.pid, other.created), *record.formerly]
            record.formerly = before[-_MOST_LEFT_BEHIND:]
            record.proven = record.proven or other.is_certain
            files = {*record.copies, *other.copies, other.program or ""}
            record.copies = sorted(files - {record.program, ""})
            more = [path for path in record.lost if path not in other.lost]
            record.lost_in_all += other.lost_in_all - (len(record.lost) - len(more))
            record.lost = [*other.lost, *more][:_MOST_LOST]
            if other.at_large:               # and may still be running
                record.at_large = record.at_large or other.at_large
                record.tree = {**other.tree, **record.tree}
        self._left_behind.append(record)
        del self._left_behind[:-_MOST_LEFT_BEHIND]

    def name_of(self, verdict: ProcessVerdict) -> str:
        """What to call whoever *verdict* is about, also when it is over."""
        if verdict.program:
            return title_of(verdict.program)
        info = self._who(verdict.pid) if verdict.pid is not None else None
        return name_of(info) if info is not None else verdict.process or "?"

    def files_left(self, record: SuspendedProcess) -> list[str]:
        """Its files that are still there and could be put away."""
        return self._files_left(record)

    def _files_left(self, record: SuspendedProcess) -> list[str]:
        return [
            path for path in (record.program, *record.copies)
            if path and os.path.isfile(path) and not is_system_file(path)
            and not self._config.is_internal(path)
        ]

    def left_behind(self) -> list[SuspendedProcess]:
        """Culprits that ended before anybody had decided about them, and left their file, or
        who were over before they could be stopped.  Not those that are running again."""
        return [record for record, again in self.ended() if not again]

    def ended(self) -> list[tuple[SuspendedProcess, list[int]]]:
        """Programs that ended before anybody had decided about them, or were never stopped.

        Culprits that have left their file, and whoever destroyed documents and was over
        before it could be stopped - that is news even if there is no file.  Each comes with
        the processes it is running as by now, if somebody has started it again or it has
        never been anything but running.
        """
        with self._lock:
            over = self._undecided()
            again = self._running_again(over)
        return [(record, again.get(place, [])) for place, record in enumerate(over)]

    def _undecided(self) -> list[SuspendedProcess]:
        self._read_decisions()
        over, settled = [], []
        for record in self._left_behind:
            open_question = (
                record.got_away and record.lost or self._files_left(record)
                or self._still_going_on(record)
            )
            (over if open_question else settled).append(record)
        if settled:
            self._left_behind = over
            for record in settled:
                self._settle(record, "over")
            self._save_suspended()
        # If it is being decided about once more, that decision will do for this, too.
        return sorted(
            (
                record for record in over
                if not any(record.is_program_of(other) for other in self._suspended.values())
            ),
            key=lambda record: record.since,
        )

    def _still_going_on(self, record: SuspendedProcess) -> list[int]:
        """The processes of a program that nobody has stopped."""
        return [
            pid for pid, created in record.tree.items()
            if record.at_large and self._is_there(pid, created)
        ]

    def _running_again(self, records: Sequence[SuspendedProcess]) -> dict[int, list[int]]:
        """Which of these programs, by their place, are running, and as what processes?

        Whether somebody has started them again is left open where looking at everybody takes
        long, that is without /proc.
        """
        places = {
            path: place for place, record in enumerate(records)
            for path in (record.program, *record.copies) if path and not is_system_file(path)
        }
        found = {
            place: going_on for place, record in enumerate(records)
            if (going_on := self._still_going_on(record))
        }
        if not places or not _HAVE_PROC:
            return found
        names = {os.path.basename(path) for path in places}
        for entry in os.listdir("/proc"):
            info = describe_process(int(entry)) if entry.isdigit() else None
            if info is None or not any(name in f"{info.cmdline} {info.exe}" for name in names):
                continue
            place = places.get(program_of(info) or "")
            if place is not None and info.pid not in found.get(place, ()):
                found.setdefault(place, []).append(info.pid)
        return found

    # ------------------------------------------------------------------
    # What has been decided
    # ------------------------------------------------------------------
    def _settle(self, record: SuspendedProcess, how: str, *, put_away: bool = False) -> None:
        """Remember what has become of it: it is no news any more, whoever comes across it."""
        for pid, created in ((record.pid, record.created), *record.tree.items(), *record.formerly):
            self._settled[(pid, created)] = Outcome(
                pid, created, how, label=record.label, put_away=put_away,
                lost_in_all=record.lost_in_all,
            )

    def what_became_of(self, pid: int, created: float) -> Outcome | None:
        with self._lock:
            self._read_decisions()
            return next((
                outcome for outcome in self._settled.values()
                if outcome.pid == pid and abs(outcome.created - created) <= _SAME_START
            ), None)

    def is_on_record(self, pid: int, created: float) -> bool:
        """Is it one of those that a decision is waited for, or an earlier run of one?"""
        with self._lock:
            self._read_decisions()
            return any(
                record.is_or_was(pid, created) or pid in record.tree
                for record in (*self._suspended.values(), *self._left_behind)
            )

    def is_settled(self, pid: int, created: float) -> bool:
        """Has it been decided about, or is there nothing left to decide?"""
        outcome = self.what_became_of(pid, created)
        return outcome is not None and outcome.how != "released" or self.is_let_go(pid, created)

    @property
    def holding(self) -> bool:
        """Is anybody suspended?  A cheap question, for whoever asks often."""
        return bool(self._suspended)

    def clock_put_back(self, seconds: float) -> None:
        with self._lock:
            for record in self._suspended.values():
                record.since -= seconds
                record.woken_at -= seconds
                record.ends_at -= seconds if record.ends_at else 0.0

    def _is_there(self, pid: int, created: float) -> bool:
        return self._process_exists(pid) and self._is_same(pid, created)

    def _rename(self, record: SuspendedProcess) -> bool:
        """The process it was known by has ended, by whatever hand.

        Others stopped along with it may remain.  They must neither be forgotten and
        stay frozen for good, nor be set free by the end of one of them.
        """
        left = {
            pid: created for pid, created in record.tree.items()
            if pid != record.pid and self._is_there(pid, created)
        }
        if not left:
            return False
        record.formerly.append((record.pid, record.created))
        record.pid = next(
            (pid for pid in self._members(record.pid) if pid in left),
            min(left, key=lambda pid: (left[pid], pid)),
        )
        record.created, record.tree = left[record.pid], left
        info = describe_process(record.pid)
        path = file_of(info) if info is not None else None
        if path is not None and not os.path.isfile(record.program or "") and not is_system_file(path):
            record.program, record.content = path, fingerprint(path)
            record.name, record.cmdline = name_of(info), info.cmdline
        return True

    def _stop_again(self) -> list[str]:
        """Stop programs that were woken up by somebody else; returns whom to mention.

        It takes no ill will: when the terminal a program was started from is closed,
        the system itself tells its stopped jobs to go on.  A program prepared for
        being stopped could have a helper do the same, or have more copies started.
        """
        found = []
        held = self._grip.held
        for pid, record in self._suspended.items():
            if time.time() - record.since <= _STOP_SHOWS_AFTER:
                continue
            woken = any(not self._is_stopped(p) for p in (record.tree or [pid]) if p not in held)
            stirred = self._grip.has_stirred(record.tree.keys() & held)
            more = set(self._members(pid)) - record.tree.keys() - self._beyond_reach
            if woken or stirred or more:
                found.append((pid, woken, stirred))
        if not found:
            if not self._suspended:
                self._beyond_reach.clear()
            self._hold_down()
            return []
        self._read_decisions()               # another Aegis may have been told to let it go
        mention = []
        for pid, woken, stirred in found:
            record = self._suspended.get(pid)
            if record is None:
                continue
            if woken or not stirred:
                before, stopped = record.tree, self._freeze(pid)
                if record.presumed:
                    stopped = self._by_program(stopped, first=pid)[0] if stopped else {}
                record.tree = {**before, **stopped}
                self._beyond_reach |= set(self._members(pid)) - record.tree.keys()
                if woken or stopped.keys() - before.keys():
                    # What it did in the meantime is no proof of anybody else's guilt.
                    record.since = time.time()
            if woken or stirred:
                now = time.time()
                if now - record.woken_at > _WOKEN_FORGET_SEC:
                    record.woken = 0
                    mention.append(record.label)
                record.rushed = record.rushed + 1 if (
                    0.0 <= now - record.woken_at < _FASTER_THAN_TYPED
                ) else 0
                record.woken += 1
                record.woken_at = now
        self._save_suspended()
        self._hold_down()
        self._stop_the_waker()
        return mention

    def _hold_down(self) -> None:
        """Those who are being woken up stand still all the same, as long as that goes on."""
        no_longer = self._grip.hold({
            member for record in self._suspended.values() if record.held_down
            for member in record.tree
        })
        still = {member for record in self._suspended.values() for member in record.tree}
        for member in no_longer - still:
            self._signal(member, "resume")   # let go by another Aegis, while we held it down

    def _stop_the_waker(self) -> None:
        """Whoever keeps waking up a culprit shares its fate until the user has decided.

        If it is a mere suspect that he wakes up, he becomes one himself.
        """
        woken = [
            record for record in self._suspended.values()
            if record.restless and record.woken >= _WHO_IS_IT
        ]
        if not woken or 0.0 <= time.time() - self._searched_at < _SEARCH_AGAIN_SEC:
            return
        record = min(woken, key=lambda record: record.presumed)
        known = {member for other in self._suspended.values() for member in other.tree}
        waker = find_waker(record.pid, known | self._untouchable())
        self._searched_at = time.time()
        if waker is None or self._why_not(waker) or drives.serves_a_drive(waker):
            return
        stopped = self._freeze(waker)
        if record.presumed:
            outcome = "też stoi - sprawdzam, który z nich niszczy pliki."
            self._suspect_as_well(waker, stopped, woken)
        else:
            outcome = "został wstrzymany razem z nim."
            for pid, created in stopped.items():
                record.tree.setdefault(pid, created)
        for other in woken:
            # From now on there is peace, as soon as they have been stopped for the last time.
            self._freeze(other.pid)
            other.since = time.time()
            other.woken_at = other.since - _HOLD_DOWN_SEC
        self._save_suspended()
        self._say(
            f"Program {self._process_name(waker)} (PID {waker}) uporczywie wznawiał program "
            f"{record.label}, więc {outcome}",
            level="warning",
        )

    def _suspect_as_well(
        self, waker: int, stopped: dict[int, float], woken: Sequence[SuspendedProcess]
    ) -> None:
        """He may be behind it all, merely help, or have started the culprit."""
        label, name = woken[0].label, self._process_name(waker)
        his, *others = self._by_program(stopped, first=waker)
        records = [
            *self._try_as_well(
                [his], woken[0], f"uporczywie wznawiał wstrzymany program {label}"
            ),
            *self._try_as_well(
                others, woken[0],
                f"uruchomił go {name}, który uporczywie wznawiał wstrzymany program {label}",
            ),
        ]
        records[0].wakes = [(record.pid, record.created) for record in [*woken, *records[1:]]]

    def is_examined_elsewhere(self, record: SuspendedProcess) -> bool:
        """Is another Aegis about to find out whether it was this one?"""
        return record.examiner not in (None, self._me) and self._is_there(*record.examiner)

    def share_fate(self, pid: int, helpers: Iterable[int]) -> None:
        """*pid* is the culprit, and these are the ones who would not let it stand still."""
        with self._lock:
            self._read_decisions()
            record = self._suspended.get(pid)
            for helper in helpers:
                if record is None or helper == pid or helper not in self._suspended:
                    continue
                other = self._suspended.pop(helper)
                record.tree = {**other.tree, **record.tree}
                record.remarks += [
                    f"{other.label} (PID {helper}) uporczywie go wznawiał"
                    for _ in other.wakes[:1]
                ]
            self._save_suspended()

    def enforce(self) -> list[ActionResult]:
        """Deal with programs that somebody keeps waking up, and nobody knows who.

        A proven culprit is ended if it goes too fast to hold it down until the user has
        time.  Anybody else is up to the user - it could be an innocent program that is
        woken along with the culprit.  And if it goes slowly, it may well be the user who
        does so, by typing ``fg``: nobody has been asked yet then.
        """
        results: list[ActionResult] = []
        wanted = self._config.behavior_action == ActionKind.KILL_PROCESS.value
        for record in self.suspended():
            if record.woken < _WOKEN_TOO_OFTEN:
                continue
            if record.rushed < _WOKEN_TOO_OFTEN - 1 and not (record.proven and wanted):
                if record.woken == _WOKEN_TOO_OFTEN:
                    record.woken += 1        # said once
                    self._say(
                        f"Ktoś wciąż wznawia program {record.label}, a ja go zatrzymuję. Jeśli to "
                        "Ty (na przykład poleceniem fg), zdecyduj w Aegis: zakończyć go albo "
                        "wznowić.",
                        level="error",
                    )
                continue
            if not record.proven:
                if record.woken == _WOKEN_TOO_OFTEN:
                    record.woken += 1        # said once
                    self._say(
                        f"Ktoś uporczywie wznawia program {record.label}. Przytrzymuję go siłą, "
                        "co zajmuje jeden rdzeń procesora. Najlepiej zdecyduj: zakończyć albo "
                        "wznowić.",
                        level="error",
                    )
                continue
            record.woken = 0
            self._say(
                f"Ktoś uporczywie wznawia program {record.label}, a to on niszczy pliki. "
                "Kończę go.",
                level="error",
            )
            results += self.end_suspended(record.pid)
        return results

    def is_let_go(self, pid: int, created: float) -> bool:
        """Has the user vouched for this process?"""
        with self._lock:
            self._read_decisions()
            return any(
                known == pid and abs(started - created) <= _SAME_START
                for known, started in self._cleared
            )

    def confirm(
        self, pid: int, *, ask: bool = False, beyond_doubt: bool = True,
        evidence: ProcessVerdict | None = None,
    ) -> list[ActionResult]:
        """It was this one: the files have been safe ever since it was suspended.

        With *ask* the decision is left to the user whatever the settings say.  Unless
        it is *beyond_doubt* it may still turn out to be wrong, so nothing is done yet
        that could not be undone.  *evidence* is all there is by now, for the user to see.
        """
        with self._lock:
            self._read_decisions()
            record = self._suspended.get(pid)
            if record is None or record.proven or not (record.presumed or beyond_doubt):
                return []
            news, record.presumed, record.proven = record.presumed, False, beyond_doubt
            self._note_copies(record)
            if evidence is not None and evidence.detections:
                record.reasons = [*_in_words(evidence), *record.remarks]
                record.threat_name, record.score = evidence.threat_name, evidence.score
                record.severity = evidence.severity.value
            lost = self._note_losses(record)
            wrongly = self._clear_names(record)
            end = self._is_to_be_ended(record, ask=ask, news=news, beyond_doubt=beyond_doubt)
            self._let_them_know(record)
            self._save_suspended()
        for name in wrongly:
            self._say(
                f"To jednak nie {name} zniszczył dokumenty, tylko {record.label}: niszczenie "
                "trwało dalej, gdy tamten program już nie działał.", level="info",
            )
        self._write_down(lost, record.label)
        if end and beyond_doubt:
            return self.end_suspended(pid)
        if not news:
            return []
        result = self._bump(
            ActionResult(
                kind=ActionKind.SUSPEND_PROCESS, target=f"pid:{pid}", ok=True,
                detail=f"to {record.label}: odkąd stoi, pliki są bezpieczne - " + (
                    "jeśli tak pozostanie, za minutę go zakończę" if end
                    else "czeka na decyzję: zakończyć albo wznowić"
                ),
            )
        )
        self._publish(result, record.threat_name, pid=pid)
        return [result]

    def _is_to_be_ended(
        self, record: SuspendedProcess, *, ask: bool, news: bool, beyond_doubt: bool
    ) -> bool:
        """Without asking, that is.  As long as the verdict may turn out to be wrong the user
        is asked all the same, and then it is only ended if he has been told so."""
        from .trial import REOPEN_SEC        # which needs this module itself

        end = (
            self._config.behavior_action == ActionKind.KILL_PROCESS
            and not ask and not record.postponed and bool(news or record.ends_at)
        )
        if not end or beyond_doubt:
            record.ends_at = 0.0
        else:
            # If this is not the first time that it is found guilty, the minute has begun then.
            record.ends_at = record.ends_at or time.time() + REOPEN_SEC
            record.examiner = self._me
        return end

    def will_end_at(self, record: SuspendedProcess) -> float:
        """When it is going to be ended without asking, or 0.  Whoever wanted to may be over
        by now, or have been told something else."""
        mine = record.examiner == self._me
        if (
            record.presumed or time.time() > record.ends_at + _TAKES_A_MOMENT
            or not (mine or self.is_examined_elsewhere(record))
            or mine and self._config.behavior_action != ActionKind.KILL_PROCESS
        ):
            return 0.0
        return record.ends_at

    def postpone(self, pid: int) -> str | None:
        """Whatever the settings say, this one waits until the user has decided.  If it is
        too late for that, this is why."""
        with self._lock:
            record = next((r for r in self.suspended() if r.is_known_as(pid)), None)
            if record is None:
                return self._nothing_to_decide(pid)
            record.postponed, record.ends_at = True, 0.0
            self._save_suspended()
        self._say(f"Program {record.label} stoi i poczeka na decyzję.", level="info")
        return None

    def _clear_names(self, culprit: SuspendedProcess) -> list[str]:
        """Whoever has been named although it was the work of *culprit* all the time.

        He was running along with that one and went on after him, and what had been put
        down to that one has been put down to him since.
        """
        wrongly = [
            record for record in self._left_behind
            if not record.is_certain and record.lost and set(record.lost) <= set(culprit.lost)
            and wall_clock(culprit.created) < record.since - _BEFORE_SEC
            and culprit.since - record.since < _SAME_ATTACK_SEC
        ]
        for record in wrongly:
            self._drop(record)
            self._settle(record, "cleared")
        return [record.label for record in wrongly]

    def reconsider(self, pid: int, why: str) -> None:
        """The verdict was premature: back on trial, as long as nobody has decided."""
        with self._lock:
            self._read_decisions()
            record = self._suspended.get(pid)
            if record is None or record.presumed:
                return
            record.presumed, record.proven = True, False
            self._save_suspended()
        self._say(f"Sprawdzam jeszcze raz program {record.label}: {why}.", level="warning")

    def release(self, pid: int, why: str) -> ActionResult:
        """It was not this one.  Unlike :meth:`resume_process` this is no blank cheque."""
        return self._resume(pid, why, trusted=False)

    def resume_process(self, pid: int) -> ActionResult:
        """The user says it is harmless: let it run, and leave it alone from now on."""
        return self._resume(pid, "na życzenie użytkownika", trusted=True)

    def _resume(self, pid: int, why: str, *, trusted: bool) -> ActionResult:
        target = f"pid:{pid}"
        with self._lock:
            record = next((r for r in self.suspended() if r.is_known_as(pid)), None)
            if record is None:
                over = next((r for r in self._undecided() if r.is_known_as(pid)), None)
                if over is None:
                    return self._refuse(
                        target, self._nothing_to_decide(pid), kind=ActionKind.RESUME_PROCESS
                    )
                return self._bump(ActionResult(
                    kind=ActionKind.RESUME_PROCESS, target=target, ok=True, detail=self._keep(over),
                ))
            pid = record.pid
            if trusted:
                self._cleared |= set(record.tree.items()) | {(pid, record.created)}
                self._no_more_about(record, "kept")
            # On record before anybody moves, or another Aegis would stop it again.
            del self._suspended[pid]
            self._settle(record, "resumed" if trusted else "released")
            self._save_suspended()
            self._hold_down()
            ok = self._wake(self._in_order(record))
            self._let_them_know(record)
            if not ok and self._process_exists(pid) and self._is_stopped(pid):
                self._suspended[pid] = record
                for who in ((pid, record.created), *record.tree.items(), *record.formerly):
                    self._settled.pop(who, None)
                self._save_suspended()
        result = self._bump(
            ActionResult(
                kind=ActionKind.RESUME_PROCESS, target=target, ok=ok,
                detail=f"wznowiono {record.label}: {why}",
            )
        )
        self._publish(result, record.threat_name, pid=pid)
        return result

    def _keep(self, over: SuspendedProcess) -> str:
        """The user knows this program that has ended, so its file stays where it is."""
        self._drop(over)
        self._settle(over, "kept")
        if over.content:
            self._known = [*(c for c in self._known if c != over.content), over.content]
            del self._known[:-_MOST_KNOWN]
        again = self._running_again([over]).get(0, [])
        self._cleared |= {(pid, self._start_time(pid)) for pid in again}
        self._save_suspended()
        if again:
            return f"{over.label} działa dalej, a jego plik zostaje na miejscu"
        if self._files_left(over):
            return f"{over.label} już nie działa, a jego plik zostaje na miejscu"
        return f"{over.label} już nie działa, a jego pliku nie ma na dysku"

    def _no_more_about(self, record: SuspendedProcess, how: str) -> None:
        """What has been decided about a program goes for earlier runs of it as well."""
        for other in [other for other in self._left_behind if other.is_program_of(record)]:
            self._drop(other)
            self._settle(other, how)

    def _drop(self, over: SuspendedProcess) -> None:
        self._left_behind = [other for other in self._left_behind if other is not over]

    def _nothing_to_decide(self, pid: int) -> str:
        """Perhaps because it has been decided already, by whomever."""
        if not pid:
            return "nie ma go na liście" if self._unsolved is None else (
                "nie udało się ustalić, który to jest, więc nie ma kogo zakończyć"
            )
        settled = [outcome for outcome in self._settled.values() if outcome.pid == pid]
        if not settled:
            return f"program {pid} nie czeka na decyzję"
        last = max(settled, key=lambda outcome: outcome.when)
        return f"{last.label or 'ten program'} nie czeka już na decyzję: {last.describe()}"

    def end_suspended(self, pid: int) -> list[ActionResult]:
        """The user confirms the threat: kill the process and put its program away."""
        record = next((r for r in self.suspended() if r.is_known_as(pid)), None)
        if record is None:
            return self._end_what_is_over(pid)
        pid = record.pid
        self._note_copies(record)
        with self._lock:                     # or the others would wonder where it has gone
            record.decided = True
            lost = self._note_losses(record)
            self._save_suspended()
        self._write_down(lost, record.label)
        # This may take a second, and another Aegis cannot wait that long.
        kill = self._kill_tree(
            pid, dry=self.dry_run, force=True, created=record.created,
            also=[member for member, created in record.tree.items()
                  if self._is_there(member, created)],
            but=self._others_it_has_started(record),
        )
        with self._lock:
            self._let_them_know(record)
            self._read_decisions()           # others may have been suspended meanwhile
            if kill.ok and not self.dry_run:
                self._suspended.pop(pid, None)
                self._settle(record, "ended")
                self._no_more_about(record, "ended")
                self._hold_down()
            elif pid in self._suspended:
                self._suspended[pid].decided = False
            self._save_suspended()
        results = [kill]
        if kill.ok:
            for server in drives.servers_of(record.program or ""):
                self._kill_tree(server, dry=self.dry_run)        # politely, or its drive stays
            results += self._put_away(record)
        for result in results:
            self._publish(result, record.threat_name, pid=pid)
        return results

    def _others_it_has_started(self, record: SuspendedProcess) -> set[int]:
        """Whoever was running before and is not part of the program.

        They were stopped along with it and have been cleared: the user's other jobs in the
        same terminal, or an editor with something in it that has not been saved.
        """
        own = {*record.tree, *self._members(record.pid)}
        return {
            member for member in self._descendants(list(own)) if member not in own
            and wall_clock(self._start_time(member)) < record.since
        }

    def _end_what_is_over(self, pid: int) -> list[ActionResult]:
        """It has ended by itself, but its file is still there - or it is running (again)."""
        with self._lock:
            record = next((r for r in self._undecided() if r.is_known_as(pid)), None)
            if record is None:
                return [self._refuse(f"pid:{pid}", self._nothing_to_decide(pid))]
            again = {
                other: self._start_time(other)
                for other in self._running_again([record]).get(0, [])
            }
            if not self.dry_run:
                self._drop(record)
                record.tree = again
                self._settle(record, "ended")
                self._save_suspended()
        results: list[ActionResult] = []
        for other, created in again.items():
            if not results or self._is_there(other, created):       # else gone with the others
                results.append(
                    self._kill_tree(other, dry=self.dry_run, force=True, created=created)
                )
        if not again:
            results.append(self._bump(ActionResult(
                kind=ActionKind.KILL_PROCESS, target=f"pid:{pid}", ok=True,
                detail=f"{record.label} przestał działać już wcześniej",
            )))
        if all(result.ok for result in results):
            results += self._put_away(record)
        elif not self.dry_run:
            with self._lock:                 # it goes on, so there is still something to decide
                self._read_decisions()
                for who in ((record.pid, record.created), *again.items(), *record.formerly):
                    self._settled.pop(who, None)
                self._keep_in_mind(record)
                self._save_suspended()
        for result in results:
            self._publish(result, record.threat_name, pid=pid)
        return results

    def _put_away(self, record: SuspendedProcess) -> list[ActionResult]:
        """Its file, and every copy of it, now that the user has decided so."""
        results = self._quarantine_program(
            record.program, record.threat_name,
            parse_severity(record.severity), record.score, dry=self.dry_run,
            copies=record.copies, content=record.content, tools=record.tools,
        )
        if record.missing and not record.program:
            # Not a word about it would mean that everything is in order.
            results.append(self._report(
                record.missing, "nie znaleziono tego pliku: albo sam się usunął, albo został "
                "na dysku pod inną nazwą", threat=record.threat_name, ok=False,
            ))
        if record.closed and not record.program:
            results.append(self._report(
                record.label, "nie wiadomo, z którego pliku działał ten program: nie pozwolił tego "
                "sprawdzić, a nazwę mógł zmyślić", threat=record.threat_name, ok=False,
            ))
        if any(result.ok for result in results) and not self.dry_run:
            with self._lock:
                self._read_decisions()
                self._settle(record, "ended", put_away=True)
                self._save_suspended()
        return results

    # ------------------------------------------------------------------
    # What has been destroyed
    # ------------------------------------------------------------------
    def take_stock(
        self, serious: Iterable[ProcessVerdict], others: Iterable[ProcessVerdict] = (),
    ) -> tuple[list[int | None], list[int]]:
        """Put on record which documents are lost, and who has got away or simply goes on, now
        that it is quiet.

        A file encrypted in place keeps its name.  Unless they are written down, nobody can
        tell afterwards which ones to restore from a backup.  That goes for the *others* as
        well, who have done too little for anything to be done about them.

        Returns the processes about which there is nothing more to say (``None`` is whoever
        could not be found out), and those that have ended as well, but cannot have done what
        is put down to them.
        """
        lost: list[tuple[str, list[str]]] = []
        got_away: list[ActionResult] = []
        done, wronged = [], []
        with self._lock:
            self._read_decisions()
            before, known = self._unsolved, self._taken_note
            self._taken_note = False
            for record in self._suspended.values():
                if not record.presumed:
                    lost.append((record.label, self._note_losses(record)))
            held = {member for record in self._suspended.values() for member in record.tree}
            for verdict in others:
                who = (verdict.pid, verdict.created) if verdict.pid else _NOBODY
                if who is _NOBODY or not self.is_on_record(*who) and not self.is_settled(*who):
                    lost.append((self.name_of(verdict), self._not_yet_written(who)))
            for verdict in serious:
                if verdict.pid is None:
                    lost.append(("", self._note_unsolved(verdict, known=known)))
                    if known and self._unsolved is None:
                        done.append(None)
                    continue
                who = verdict.pid, verdict.created
                if verdict.pid in held or self.is_let_go(*who):
                    continue
                before = next((r for r in self._left_behind if r.is_or_was(*who)), None)
                if before is not None:
                    lost.append((before.label, self._note_losses(before, who)))
                    continue
                over = self._is_over(*who)
                if self.dry_run or not over and who not in self._at_large:
                    lost.append((self.name_of(verdict), self._not_yet_written(who)))
                    continue
                if who in self._go_betweens:
                    lost.append(("", self._note_unsolved(verdict, known=known)))
                    if known and self._unsolved is None:
                        done.append(verdict.pid)
                    continue
                outcome = self.what_became_of(*who)
                if outcome is not None and outcome.how != "released":
                    # Whoever has ended it, or was asked about it, has the first of them.
                    files = self._not_yet_written(who)[outcome.lost_in_all :]
                    lost.append((outcome.label or self.name_of(verdict), files))
                    done.append(verdict.pid)
                    continue
                info = self._who(verdict.pid)
                if info is not None and abs(info.created - verdict.created) > _SAME_START:
                    info = None              # the number belongs to somebody else by now
                if info and self._lost_files(verdict.pid) and not could_ruin_files(info):
                    wronged.append(verdict.pid)
                    continue
                record = self._got_away(verdict, info, "" if over else self._at_large[who])
                if record is None:
                    done.append(verdict.pid)
                    continue
                lost.append((record.label, self._note_losses(record)))
                got_away.append(self._bump(ActionResult(
                    kind=ActionKind.REPORT, target=f"pid:{record.pid}", ok=False,
                    detail=self._describe(record),
                )))
                self._keep_in_mind(record)
            solved = self._leave_out_what_is_solved() and before is not None
            changed = solved or self._unsolved is not before
            if got_away or done or changed or any(files for _label, files in lost):
                self._save_suspended()
        for result in got_away:
            self._publish(result, "", pid=int(result.target[4:]), culprit=True)
        for label, files in lost:
            self._write_down(files, label)
        return done, wronged

    def _is_over(self, pid: int, created: float) -> bool:
        """Has the whole program ended, and not only the process it was known by?"""
        return not self._is_there(pid, created) and not any(
            self._process_exists(member) for member in self._members(pid) if member != pid
        )

    def _got_away(
        self, verdict: ProcessVerdict, info: ProcessInfo | None, at_large: str = ""
    ) -> SuspendedProcess | None:
        """It was over before anybody could stop it, or there is a reason why nobody has.  Is
        there anything to say about that?

        What happens to its file is up to the user then, whatever the settings say: it never
        stood trial.
        """
        assert verdict.pid is not None
        record = SuspendedProcess(
            pid=verdict.pid, created=verdict.created, name=self._name(verdict, info),
            cmdline=verdict.cmdline, program=verdict.program, threat_name=verdict.threat_name,
            score=verdict.score, severity=verdict.severity.value, reasons=_in_words(verdict),
            got_away=True, proven=not verdict.circumstantial, at_large=at_large,
        )
        if at_large:
            record.tree = {
                member: self._start_time(member) for member in self._members(record.pid)
                if self._process_exists(member)
            } | {record.pid: record.created}
        self._note_copies(record)
        nothing = not (at_large or self._lost_files(record.pid) or self._files_left(record))
        if nothing or self._is_vouched_for(record):
            self._settle(record, "over")
            return None
        return record

    def _describe(self, record: SuspendedProcess) -> str:
        """What is known about somebody who has got away."""
        number, left = record.lost_in_all, self._files_left(record)
        did = f"{record.label} " + ("" if record.is_certain else "prawdopodobnie ") + (
            f"zniszczył {count_pl(number, 'dokument', 'dokumenty', 'dokumentów')}"
            if number else "szkodził"
        )
        if record.at_large:
            return f"{did} i nadal działa (PID {record.pid}) - {record.at_large}"
        return f"{did} i skończył się, zanim dało się go zatrzymać" + (
            f". Jego plik został: {left[0]} - zdecyduj, czy zabrać go do kwarantanny"
            if left else ""
        )

    def _is_vouched_for(self, record: SuspendedProcess) -> bool:
        """Has the user said that he knows this program, or given its file back?"""
        if record.content in self._known:
            return True
        self._config.refresh()
        if not record.program or not self._config.trusted_files:
            return False
        from ..core.hashing import sha256_file

        try:
            return self._config.is_trusted(sha256_file(record.program))
        except OSError:
            return False

    def _note_unsolved(self, verdict: ProcessVerdict, *, known: bool) -> list[str]:
        """Documents are gone, and nobody can be named.  That has to reach the user as well,
        and not only for as long as there is evidence.  What is *known* already is no news.

        The *verdict* may be about somebody who has only written what others wanted him to.

        Returns what goes into the log.
        """
        record = self._unsolved or SuspendedProcess(
            *_NOBODY, name="nieznany program", threat_name=verdict.threat_name,
            score=verdict.score, severity=verdict.severity.value, reasons=_in_words(verdict),
            got_away=True, proven=True,
        )
        unwritten = self._note_losses(record, by=verdict.pid)
        if record.lost and (unwritten or not known):
            self._unsolved = record
        return unwritten

    def _leave_out_what_is_solved(self) -> bool:
        """The culprit may be found out only after a while.  Returns whether he was."""
        record = self._unsolved
        if record is None:
            return False
        solved = {
            path for who, files in self._written_down.items() if who != _NOBODY for path in files
        }
        for other in (*self._suspended.values(), *self._left_behind):
            solved.update(() if other.presumed else other.lost)
        left = [path for path in record.lost if path not in solved]
        number = len(record.lost) - len(left)
        record.lost, record.lost_in_all = left, record.lost_in_all - number
        if not left:
            self._unsolved = None
        return number > 0

    def unsolved(self) -> SuspendedProcess | None:
        """What somebody unknown has destroyed, as long as the user has not taken note of it.

        It looks like the record of a program that got away, with 0 for the process.
        """
        with self._lock:
            self._read_decisions()
            return self._unsolved

    def take_note(self) -> ActionResult:
        """The user knows about it."""
        record = self.unsolved()
        if record is None:
            return self._refuse(
                "pid:0", self._nothing_to_decide(0), kind=ActionKind.RESUME_PROCESS
            )
        with self._lock:
            self._unsolved, self._taken_note = None, True
            self._save_suspended()
        number = count_pl(record.lost_in_all, "dokument", "dokumenty", "dokumentów")
        return self._bump(ActionResult(
            kind=ActionKind.RESUME_PROCESS, target="pid:0", ok=True,
            detail=f"przyjęto do wiadomości, że zniszczył {number}",
        ))

    def _not_yet_written(self, who: tuple[int, float], by: int | None = None) -> list[str]:
        """Documents that are known to be lost to *who* and not in the log yet.

        The evidence may be about another process: *by* whom they have been written.
        """
        if len(self._written_down) > 512:
            self._written_down.clear()
        known = self._written_down.setdefault(who, set())
        news = [path for path in self._lost_files(by or who[0] or None) if path not in known]
        known.update(news)
        return news

    def _note_losses(
        self, record: SuspendedProcess, who: tuple[int, float] | None = None,
        by: int | None = None,
    ) -> list[str]:
        """Bring its list up to date.  Returns what has to be added to the log: not what
        another Aegis has put on the list, for that has written it down as well."""
        who, listed = who or (record.pid, record.created), set(record.lost)
        first = who not in self._written_down
        unwritten = [path for path in self._not_yet_written(who, by) if path not in listed]
        if first:
            # Of theirs not all need be listed, and then ours are among the others.
            unwritten = unwritten[max(0, record.lost_in_all - len(listed)) :]
        lost = [
            *record.lost, *(p for p in self._lost_files(by or who[0] or None) if p not in listed)
        ]
        record.lost, record.lost_in_all = lost[:_MOST_LOST], max(record.lost_in_all, len(lost))
        return unwritten

    def _write_down(self, files: Sequence[str], label: str) -> None:
        """All of them, in the log."""
        whose = f"program {label}" if label.strip("?") else "sprawca nieznany"
        files = sorted(files)
        for start in range(0, len(files), _LOST_PER_LINE):
            part = files[start : start + _LOST_PER_LINE]
            number = f"{len(files)}" if len(part) == len(files) else (
                f"{start + 1}-{start + len(part)} z {len(files)}"
            )
            self._say(
                f"Zniszczone pliki ({number}), {whose}: " + "; ".join(part), level="warning",
                files=part,
            )

    @property
    def _suspended_file(self) -> str:
        return str(self._config.data_dir / "suspended.json")

    def _decisions_stamp(self) -> tuple[int, ...] | None:
        try:
            stat = os.stat(self._suspended_file)
        except OSError:
            return None
        return (stat.st_mtime_ns, stat.st_ino, stat.st_size)

    def _save_suspended(self) -> None:
        """A frozen process outlives Aegis; the next start has to know about it."""
        self._lifeline.hold(
            pid for record in self._suspended.values()
            if record.presumed and record.examiner == self._me
            for pid, _created in [*self._in_order(record), *reversed(record.waiting)]
        )
        cleared = [who for who in self._cleared if self._process_exists(who[0])]
        now = time.time()
        self._settled = {
            who: outcome for who, outcome in self._settled.items()
            if abs(now - outcome.when) < _SETTLED_SEC
        }
        content = {
            "boot": boot_id(),               # nobody in here has survived a restart
            "suspended": [record.to_dict() for record in self._suspended.values()],
            "left_behind": [record.to_dict() for record in self._left_behind],
            "unsolved": self._unsolved and self._unsolved.to_dict(),
            "cleared": cleared,
            "settled": [asdict(outcome) for outcome in self._settled.values()],
            "known": self._known,
        }
        try:
            if not any(value for name, value in content.items() if name != "boot"):
                if os.path.exists(self._suspended_file):
                    os.unlink(self._suspended_file)
            else:
                tmp = f"{self._suspended_file}.{os.getpid()}.tmp"
                with open(tmp, "w", encoding="utf-8") as fh:
                    json.dump(content, fh)   # with escapes: names of files need not be text
                os.replace(tmp, self._suspended_file)
            self._decisions_seen = self._decisions_stamp()
        except (OSError, ValueError):
            pass                             # what is in memory still holds

    def _read_decisions(self) -> None:
        """Take over what another Aegis has written since we last looked."""
        stamp = self._decisions_stamp()
        if stamp == self._decisions_seen:
            return
        self._decisions_seen = stamp
        try:
            with open(self._suspended_file, encoding="utf-8") as fh:
                content = json.load(fh)
            records = [SuspendedProcess.from_dict(row) for row in content["suspended"]]
            over = [SuspendedProcess.from_dict(row) for row in content.get("left_behind", ())]
            unsolved = (row := content.get("unsolved")) and SuspendedProcess.from_dict(row)
            same_boot = content.get("boot") == boot_id()
            cleared = {
                (int(pid), float(created)) for pid, created in content["cleared"] if same_boot
            }
            settled = [Outcome.from_dict(row) for row in content.get("settled", ()) if same_boot]
            known = [str(what) for what in content.get("known", ())]
        except FileNotFoundError:
            records, over, same_boot, cleared, settled, known = [], [], True, set(), [], []
            unsolved = None
        except (OSError, ValueError, TypeError, KeyError, AttributeError):
            return
        self._left_behind, self._known = over, known
        self._taken_note |= self._unsolved is not None and not unsolved
        self._unsolved = unsolved or None
        self._settled |= {(outcome.pid, outcome.created): outcome for outcome in settled}
        self._suspended = {}
        for record in records:
            if same_boot and (self._is_there(record.pid, record.created) or self._rename(record)):
                self._suspended[record.pid] = record
            else:
                self._has_ended(record)
        self._cleared |= cleared

    @staticmethod
    def _is_stopped(pid: int) -> bool:
        """Also when it is gone, when that cannot be told, and when the order to stop
        has been given but it is still waiting for a disk."""
        if _HAVE_PROC:
            # The kernel writes down the state first and the orders waiting a moment
            # later.  A program that stops in between looks like one that is running,
            # so that has to be seen twice.
            return any(Responder._stopped_or_ordered_to(pid) for _ in range(2))
        if HAVE_PSUTIL:
            try:
                return psutil.Process(pid).status() == psutil.STATUS_STOPPED
            except Exception:  # noqa: BLE001 - cannot tell, so leave it as it is
                pass
        return True

    @staticmethod
    def _stopped_or_ordered_to(pid: int) -> bool:
        try:
            with open(f"/proc/{pid}/status", encoding="ascii", errors="replace") as fh:
                fields = dict(line.split(":", 1) for line in fh if ":" in line)
            ordered = int(fields.get("ShdPnd", "0"), 16) | int(fields.get("SigPnd", "0"), 16)
            return (
                fields["State"].split()[0] in ("T", "t", "Z", "X")
                or bool(ordered >> (signal.SIGSTOP - 1) & 1)
            )
        except (OSError, ValueError, KeyError, IndexError):
            return True

    def _clean_after_kill(self, verdict: ProcessVerdict, *, dry: bool) -> list[ActionResult]:
        """After stopping an actor, put away its program and what it left behind."""
        results = self._quarantine_program(
            verdict.program, verdict.threat_name, verdict.severity, verdict.score, dry=dry,
            detections=verdict.detections,
            copies=self._files(verdict.pid) if verdict.pid is not None else (),
            tools={
                path: fingerprint(path) for path in self._tools(verdict.pid)
            } if verdict.pid is not None else None,
        )
        results.extend(self._quarantine_touched(verdict, dry=dry))
        return results

    def _quarantine_program(
        self,
        program: str | None,
        threat_name: str,
        severity: Severity,
        score: float,
        *,
        dry: bool,
        detections: Sequence[Any] = (),
        copies: Iterable[str] = (),
        content: str = "",
        tools: dict[str, str] | None = None,
    ) -> list[ActionResult]:
        """Without this the same program could simply be started again.

        Its *tools* go along with it.  As a rule it is one of them that does the damage.
        """
        # Only what is still the same: somebody may have put another file in its place.  The
        # one that has started all the others may have been over before anybody saw it, but
        # as a rule it is right next to them.
        content = content or (fingerprint(program) if program else "")
        known = [program] if program else []
        known += [copy for copy in copies if content and fingerprint(copy) == content]
        folders = dict.fromkeys(os.path.dirname(path) for path in known)
        alike = [copy for folder in folders for copy in copies_in(folder, content)]
        alike += [path for path, was in (tools or {}).items() if fingerprint(path) == was]
        return [
            self._quarantine_file(
                FileVerdict(
                    path=path, severity=severity, score=score, detections=list(detections)
                ),
                dry=dry,
                threat_name=threat_name,
            )
            for path in dict.fromkeys([*known, *alike])
            if os.path.isfile(path) and not is_system_file(path)
            and not self._config.is_internal(path)
        ]

    def _quarantine_touched(self, verdict: ProcessVerdict, *, dry: bool) -> list[ActionResult]:
        """Quarantine the actor's touched files that still look malicious.

        "Still look malicious" means a fresh scan says so.  Without a scanner
        the responder deliberately quarantines **nothing**: the files an actor
        touched are mostly the user's own documents, and sweeping them into the
        vault on a behavioural hunch would be the worst kind of false positive.
        """
        results: list[ActionResult] = []
        if self._scanner is None:
            return results
        floor = self.file_min_severity
        for path in list(verdict.touched_paths)[:64]:
            if self._config.is_internal(path):
                continue
            try:
                if not os.path.isfile(path):
                    continue
                file_verdict = self._scanner.scan_file(path)
            except Exception:  # noqa: BLE001 - a scan failure is not fatal here
                continue
            if file_verdict is None or not file_verdict.is_threat:
                continue
            if not severity_at_least(file_verdict.severity, floor) or self._only_hints(file_verdict):
                continue
            results.append(self._quarantine_file(file_verdict, dry=dry))
        return results

    # ------------------------------------------------------------------
    # Process termination with self-protection
    # ------------------------------------------------------------------
    def kill_process_tree(self, pid: int, *, dry_run: bool = False) -> ActionResult:
        """Terminate *pid* and its descendants, refusing anything suicidal."""
        result = self._kill_tree(pid, dry=self.dry_run or bool(dry_run))
        self._publish(result, "")
        return result

    def _why_not(self, pid: int, created: float = 0.0) -> str | None:
        """Reason not to touch *pid*, or ``None`` when it is fair game."""
        if pid <= 0:
            return "odmowa: PID <= 0 oznaczałby grupę procesów lub cały system"
        if pid == 1:
            return "odmowa: PID 1 to proces init/systemd"
        own = os.getpid()
        if pid == own or self._thread_group(pid) == own or is_helper(pid):
            return "odmowa: to własny proces Aegis"
        ancestors = self._own_ancestors()
        if pid in ancestors or self._thread_group(pid) in ancestors:
            return (
                f"odmowa: PID {pid} jest przodkiem procesu Aegis (PID {own}) - "
                "zatrzymanie go zatrzymałoby również antywirusa"
            )
        if is_kernel_thread(pid):
            return f"odmowa: {self._process_name(pid)} to część jądra systemu, a nie program"
        if self._is_protected(pid):
            return f"odmowa: {self._process_name(pid)} jest procesem chronionym systemowo"
        if not self._process_exists(pid):
            return f"proces o PID {pid} nie istnieje"
        if not self._is_same(pid, created):
            return (
                f"odmowa: PID {pid} należy już do innego procesu niż ten, "
                "którego dotyczy wykrycie"
            )
        return None

    def _untouchable(self) -> set[int]:
        return self._own_ancestors() | ours() | {os.getpid(), 1}

    @staticmethod
    def _is_same(pid: int, created: float) -> bool:
        """Is *pid* still the process that started at *created* (0 = unknown)?"""
        if not created:
            return True
        info = describe_process(pid)
        return info is None or not info.created or abs(info.created - created) <= _SAME_START

    @staticmethod
    def _thread_group(pid: int) -> int:
        """The process a number belongs to; on Linux it may be a mere thread."""
        try:
            with open(f"/proc/{pid}/status", encoding="ascii", errors="replace") as fh:
                for line in fh:
                    if line.startswith("Tgid:"):
                        return int(line.split()[1])
        except (OSError, ValueError, IndexError):
            pass
        return pid

    def _is_protected(self, pid: int) -> bool:
        name = self._process_name(pid).lower().removesuffix(".exe")
        if name not in _PROTECTED_NAMES:
            return False
        info = describe_process(pid)
        # With /proc there is a way to tell even if nobody may look into it.
        return info is None or is_installed(info) or not info.exe and not _HAVE_PROC

    def _kill_tree(
        self, pid: int, *, dry: bool, force: bool = False, created: float = 0.0,
        also: Iterable[int] = (), but: Collection[int] = (),
    ) -> ActionResult:
        """Implementation of :meth:`kill_process_tree` without publishing.

        *also* names processes known to belong to it that can no longer be found that way,
        and *but* those that do not, although it has started them.

        With *force* the tree is frozen and killed outright.  Asking a program
        politely and waiting is right for one that merely misbehaves; one that is
        encrypting documents would use the time to go on.
        """
        target = f"pid:{pid}"
        try:
            pid = int(pid)
        except (TypeError, ValueError):
            return self._refuse(target, "nieprawidłowy identyfikator procesu")
        reason = self._why_not(pid, created)
        if reason and force and not dry and not self._process_exists(pid):
            heir = self._chase(pid)
            if heir is not None:
                pid, target, reason = heir, f"pid:{heir}", self._why_not(heir)
        if reason:
            return self._refuse(target, reason)

        if force and not dry:
            self._freeze(pid, but)
        tree = self._collect_tree(pid, forbidden=self._untouchable() | set(but))
        tree = [*(member for member in also if member not in tree), *tree]
        if not tree:
            return self._refuse(target, f"proces o PID {pid} nie istnieje")

        if dry:
            listing = ", ".join(str(p) for p in tree)
            number = count_pl(len(tree), "proces", "procesy", "procesów")
            return self._bump(
                ActionResult(
                    kind=ActionKind.KILL_PROCESS,
                    target=target,
                    ok=True,
                    detail=f"[próba] zakończono by {number}: {listing}",
                )
            )

        grace = 0.0 if force else float(self._config.kill_grace_sec)
        if HAVE_PSUTIL:
            killed, survivors, denied = self._kill_psutil(tree, grace, polite=not force)
        else:  # pragma: no cover - exercised only without psutil
            killed, survivors, denied = self._kill_posix(tree, grace, polite=not force)

        if denied and not killed:
            return self._refuse(
                target, f"brak uprawnień do zakończenia procesów: {sorted(denied)}"
            )
        number = count_pl(len(tree), "procesu", "procesów", "procesów")
        detail = f"zakończono {killed} z {number} (drzewo PID {pid})"
        if survivors:
            detail += f"; nie udało się zakończyć: {sorted(survivors)}"
        if denied:
            detail += f"; brak uprawnień: {sorted(denied)}"
        return self._bump(
            ActionResult(
                kind=ActionKind.KILL_PROCESS,
                target=target,
                ok=killed > 0,
                detail=detail,
            )
        )

    def _signal(self, pid: int, what: str) -> bool:
        """Suspend or resume one process; False when it is gone or off limits."""
        try:
            if HAVE_PSUTIL:
                getattr(psutil.Process(pid), what)()
            else:
                os.kill(pid, signal.SIGSTOP if what == "suspend" else signal.SIGCONT)
            return True
        except Exception:  # noqa: BLE001 - gone, or not ours
            return False

    # -- termination backends -------------------------------------------
    def _kill_psutil(
        self, tree: Sequence[int], grace: float, *, polite: bool = True
    ) -> tuple[int, set[int], set[int]]:
        procs = []
        denied: set[int] = set()
        for pid in tree:
            try:
                procs.append(psutil.Process(pid))
            except psutil.NoSuchProcess:
                continue
            except psutil.AccessDenied:
                denied.add(pid)
        for proc in procs:
            try:
                proc.terminate() if polite else proc.kill()
            except psutil.NoSuchProcess:
                continue
            except psutil.AccessDenied:
                denied.add(proc.pid)
        gone, alive = psutil.wait_procs(procs, timeout=grace if polite else 1.0)

        # A zombie has already stopped executing; it lingers only until its
        # parent reaps it, and psutil.wait_procs() cannot reap a process that
        # is not our own child. Counting one as a survivor reports a
        # successful kill as a failure - the same user-visible bug the POSIX
        # path had - and would also waste the whole grace period a second time
        # waiting for something that will never disappear. _process_exists()
        # is the single source of truth here, and it treats a zombie as gone.
        alive = [proc for proc in alive if self._process_exists(proc.pid)]

        for proc in alive:
            try:
                proc.kill()
            except psutil.NoSuchProcess:
                continue
            except psutil.AccessDenied:
                denied.add(proc.pid)
        _gone2, alive2 = psutil.wait_procs(alive, timeout=grace)
        survivors = {proc.pid for proc in alive2 if self._process_exists(proc.pid)}
        killed = len([pid for pid in tree if pid not in survivors and pid not in denied])
        return killed, survivors, denied

    def _kill_posix(
        self, tree: Sequence[int], grace: float, *, polite: bool = True
    ) -> tuple[int, set[int], set[int]]:  # pragma: no cover - psutil present here
        denied: set[int] = set()
        pending: list[int] = []
        started = {pid: self._start_time(pid) for pid in tree}
        for pid in tree:
            try:
                os.kill(pid, signal.SIGTERM if polite else signal.SIGKILL)
                pending.append(pid)
            except ProcessLookupError:
                continue
            except PermissionError:
                denied.add(pid)
        deadline = time.monotonic() + max(0.0, grace)
        while pending and time.monotonic() < deadline:
            pending = [pid for pid in pending if self._process_exists(pid)]
            if pending:
                time.sleep(0.05)
        for pid in pending:
            # The one we asked to leave may be gone and its number taken over.
            if self._start_time(pid) != started[pid]:
                continue
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                continue
            except PermissionError:
                denied.add(pid)

        # SIGKILL is asynchronous. The kernel may not have torn the process
        # down yet, and a child whose parent we just killed has to be
        # reparented to init and reaped before it stops being visible. A fixed
        # sleep here reported "zakończono 0 z 3 procesów" for a kill that had
        # in fact worked - on a loaded machine, which is exactly the moment
        # ransomware is thrashing the disk and the report matters most.
        # So wait on the condition instead, bounded, and skip pids we were
        # never allowed to signal (they will never go away).
        reap_deadline = time.monotonic() + min(max(grace, 0.5), 5.0)
        while True:
            survivors = {pid for pid in tree if self._process_exists(pid)}
            if not survivors - denied or time.monotonic() >= reap_deadline:
                break
            time.sleep(0.02)
        killed = len([pid for pid in tree if pid not in survivors and pid not in denied])
        return killed, survivors, denied

    @staticmethod
    def _start_time(pid: int) -> float:
        info = describe_process(pid)
        return info.created if info else 0.0

    # -- process introspection ------------------------------------------
    def _own_ancestors(self) -> set[int]:
        """Every pid between this process and the root of the process tree."""
        own = os.getpid()
        chain: set[int] = set()
        if HAVE_PSUTIL:
            try:
                for parent in psutil.Process(own).parents():
                    chain.add(parent.pid)
                return chain
            except Exception:  # noqa: BLE001 - fall through to /proc
                chain.clear()
        pid = own
        for _ in range(64):  # the loop guard also protects against a ppid cycle
            parent = self._ppid(pid)
            if parent is None or parent <= 0 or parent in chain:
                break
            chain.add(parent)
            pid = parent
        chain.add(1)
        return chain

    @staticmethod
    def _ppid(pid: int) -> int | None:
        if HAVE_PSUTIL:
            try:
                return psutil.Process(pid).ppid()
            except Exception:  # noqa: BLE001
                return None
        try:
            with open(f"/proc/{pid}/stat", "rb") as fh:
                raw = fh.read()
        except OSError:
            return None
        try:
            tail = raw[raw.rindex(b")") + 2 :].split()
            return int(tail[1])
        except (ValueError, IndexError):
            return None

    @staticmethod
    def _process_exists(pid: int) -> bool:
        """True when *pid* is a live process.

        A zombie counts as gone: it has already stopped executing and only
        waits to be reaped, so reporting it as a survivor would make a
        successful kill look like a failure.  ``os.kill(pid, 0)`` happily
        succeeds for zombies, which is exactly the trap here.
        """
        if pid <= 0:
            return False
        if HAVE_PSUTIL:
            try:
                return psutil.Process(pid).status() != psutil.STATUS_ZOMBIE
            except psutil.NoSuchProcess:
                return False
            except psutil.AccessDenied:
                return True
            except Exception:  # noqa: BLE001 - fall through to the POSIX probe
                pass
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        except OSError:
            return False
        return not Responder._is_zombie(pid)

    @staticmethod
    def _is_zombie(pid: int) -> bool:
        try:
            with open(f"/proc/{pid}/stat", "rb") as fh:
                raw = fh.read()
            state = raw[raw.rindex(b")") + 2 :].split()[0]
        except (OSError, ValueError, IndexError):
            return False
        return state == b"Z"

    @staticmethod
    def _process_name(pid: int) -> str:
        if HAVE_PSUTIL:
            try:
                return psutil.Process(pid).name()
            except Exception:  # noqa: BLE001
                return ""
        try:
            with open(f"/proc/{pid}/comm", "r", encoding="utf-8", errors="replace") as fh:
                return fh.read().strip()
        except OSError:
            return ""

    def _collect_tree(self, pid: int, *, forbidden: Iterable[int]) -> list[int]:
        """All processes of a program and whoever they have started, *pid* last.

        The ones that must not be touched are left out.
        """
        blocked = set(forbidden)
        roots = [pid, *(member for member in self._members(pid) if member != pid)]
        roots = [root for root in roots if root not in blocked]
        ordered = list(dict.fromkeys(
            candidate for candidate in [*roots, *self._descendants(roots)]
            if candidate not in blocked and candidate > 1
            and (candidate == pid or not self._is_protected(candidate))
        ))
        # Children first, so a parent cannot respawn them while we work.
        ordered.sort(key=lambda p: (p == pid, p))
        return ordered

    @staticmethod
    def _descendants(roots: Sequence[int]) -> list[int]:
        if not _HAVE_PROC:
            found = []
            for root in roots if HAVE_PSUTIL else ():
                try:
                    found += [c.pid for c in psutil.Process(root).children(recursive=True)]
                except Exception:  # noqa: BLE001 - it has ended
                    continue
            return found
        found, waiting = [], list(roots)
        try:
            while waiting:
                children = Responder._children(waiting.pop())
                found += children
                waiting += children
            return found
        except FileNotFoundError:
            pass                             # not every kernel keeps such a list
        parents: dict[int, list[int]] = {}
        for entry in os.listdir("/proc"):
            if entry.isdigit():
                try:
                    parents.setdefault(int(_stat(int(entry))[1][1]), []).append(int(entry))
                except (OSError, ValueError, IndexError):
                    continue
        found, waiting = [], list(roots)
        while waiting:
            children = parents.pop(waiting.pop(), [])
            found += children
            waiting += children
        return found

    @staticmethod
    def _children(pid: int) -> list[int]:
        """Right from the kernel, which is a hundred times faster than asking everybody
        for their parents.  FileNotFoundError means that this one does not offer it."""
        found: list[int] = []
        try:
            threads = os.listdir(f"/proc/{pid}/task")
        except OSError:
            return found                     # it has ended
        for thread in threads:
            try:
                with open(f"/proc/{pid}/task/{thread}/children", "rb") as fh:
                    found += [int(child) for child in fh.read().split()]
            except FileNotFoundError:
                if os.path.exists(f"/proc/{pid}/task/{thread}/stat"):
                    raise
            except (OSError, ValueError):
                continue
        return found

    # ------------------------------------------------------------------
    # Bookkeeping
    # ------------------------------------------------------------------
    def _bump(self, result: ActionResult) -> ActionResult:
        key = f"{result.kind.value}_{'ok' if result.ok else 'fail'}"
        self._counters[key] = self._counters.get(key, 0) + 1
        return result

    def _refuse(
        self, target: str, reason: str, *, kind: ActionKind = ActionKind.KILL_PROCESS
    ) -> ActionResult:
        return self._bump(ActionResult(kind=kind, target=target, ok=False, detail=reason))

    def _report(
        self, target: str, detail: str, *, threat: str = "", ok: bool = True
    ) -> ActionResult:
        result = ActionResult(
            kind=ActionKind.REPORT, target=target, ok=ok, detail=detail
        )
        self._bump(result)
        return result

    def _say(self, message: str, *, level: str, **payload: Any) -> None:
        if self._bus is not None:
            self._bus.publish(EventType.LOG, message, level=level, **payload)

    def _publish(
        self,
        result: ActionResult,
        threat_name: str,
        *,
        severity: Severity | None = None,
        pid: int | None = None,
        presumed: bool = False,
        culprit: bool = False,
    ) -> None:
        """*culprit* means that somebody has been found out, although he was not stopped."""
        if self._bus is None:
            return
        culprit = culprit or result.ok and not presumed and result.kind in (
            ActionKind.SUSPEND_PROCESS, ActionKind.KILL_PROCESS
        )
        try:
            self._bus.publish(
                EventType.ACTION_TAKEN,
                result.describe(threat_name),
                level="success" if result.ok else "warning",
                action=result.kind.value,
                target=result.target,
                ok=result.ok,
                detail=result.detail,
                threat_name=threat_name,
                severity=severity.value if severity else None,
                pid=pid,
                presumed=presumed,
                culprit=culprit,
            )
        except Exception:  # noqa: BLE001 - best effort
            pass
