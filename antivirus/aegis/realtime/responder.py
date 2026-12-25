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
import threading
import time
from dataclasses import asdict, dataclass, field
from typing import TYPE_CHECKING, Any, Iterable, Sequence

from ..config import Config
from ..engine.verdict import SEVERITY_LABELS_PL
from ..events import EventBus, EventType
from ..models import (
    ActionKind,
    ActionResult,
    DetectionLayer,
    FileVerdict,
    ProcessVerdict,
    Severity,
)
from .attribution import describe_process, is_kernel_thread
from .behavior import parse_severity, severity_at_least
from .programs import is_system_file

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
        "dbus-daemon", "dbus-broker", "sshd", "login", "networkmanager",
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
#: Woken up this many times, each within a minute of the one before, a program
#: cannot be held by suspending it.
_WOKEN_TOO_OFTEN = 5
_WOKEN_FORGET_SEC = 60.0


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
    tree: list[int] = field(default_factory=list)
    presumed: bool = False           # suspended to find out whether it is the culprit
    woken: int = 0                   # how many times somebody else has woken it lately
    woken_at: float = 0.0

    @property
    def label(self) -> str:
        """What to call it: a script by its own name, and not "python3"."""
        return os.path.basename(self.program or "") or self.name or f"PID {self.pid}"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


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
        self._lock = threading.RLock()
        # Shared, through a file, with every other Aegis of this user: a decision
        # made on the command line has to reach the window and the other way round.
        self._cleared: set[tuple[int, float]] = set()     # let go by the user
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
        try:
            # The content is what is dangerous, not a link that leads to it.
            os.remove(os.path.realpath(verdict.path))
        except FileNotFoundError:
            return self._bump(
                ActionResult(
                    kind=ActionKind.DELETE,
                    target=verdict.path,
                    ok=False,
                    detail="plik już nie istnieje",
                )
            )
        except OSError as exc:
            return self._bump(
                ActionResult(
                    kind=ActionKind.DELETE,
                    target=verdict.path,
                    ok=False,
                    detail=f"nie udało się usunąć pliku: {exc}",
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
                if kill.ok:
                    results.extend(self._clean_after_kill(verdict, dry=dry))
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
        else:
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
            )
        return results

    # ------------------------------------------------------------------
    # Suspending, and what the user decides afterwards
    # ------------------------------------------------------------------
    def _suspend(self, verdict: ProcessVerdict, *, dry: bool) -> ActionResult:
        """Freeze a process with its children and remember it for the user."""
        assert verdict.pid is not None
        pid, target = verdict.pid, f"pid:{verdict.pid}"
        with self._lock:
            if pid in self._suspended:
                return self._report(target, "proces jest już wstrzymany", threat=verdict.threat_name)
        reason = self._why_not(pid, verdict.created)
        if reason:
            return self._refuse(target, reason, kind=ActionKind.SUSPEND_PROCESS)
        if dry:
            return self._bump(
                ActionResult(
                    kind=ActionKind.SUSPEND_PROCESS, target=target, ok=True,
                    detail=f"[próba] proces zostałby wstrzymany ({verdict.threat_name})",
                )
            )
        tree = self._freeze(pid)
        if pid not in tree:
            return self._refuse(
                target, "nie udało się wstrzymać procesu (brak uprawnień albo już się zakończył)",
                kind=ActionKind.SUSPEND_PROCESS,
            )
        info = describe_process(pid)
        record = SuspendedProcess(
            pid=pid,
            created=verdict.created or (info.created if info else 0.0),
            name=verdict.process or (info.name if info else ""),
            cmdline=verdict.cmdline or (info.cmdline if info else ""),
            program=verdict.program,
            threat_name=verdict.threat_name,
            score=verdict.score,
            severity=verdict.severity.value,
            reasons=[detection.detail or detection.rule for detection in verdict.detections],
            tree=tree,
            presumed=verdict.circumstantial,
        )
        with self._lock:
            self._suspended[pid] = record
            self._save_suspended()
        return self._bump(
            ActionResult(
                kind=ActionKind.SUSPEND_PROCESS, target=target, ok=True,
                detail=f"wstrzymano {record.label} (procesów: {len(tree)}) - "
                + (
                    "wskazują na niego poszlaki, więc sprawdzam, czy to naprawdę on"
                    if record.presumed else "czeka na decyzję: zakończyć albo wznowić"
                ),
            )
        )

    def _freeze(self, pid: int) -> list[int]:
        """Stop a whole tree.  The parent goes first so it cannot start more."""
        frozen: list[int] = []
        for _ in range(5):
            pending = [
                p for p in reversed(self._collect_tree(pid, forbidden=self._untouchable()))
                if p not in frozen
            ]
            if not pending:
                break
            for candidate in pending:
                if self._signal(candidate, "suspend"):
                    frozen.append(candidate)
            if pid not in frozen:
                break
        return frozen

    def suspended(self) -> list[SuspendedProcess]:
        """Processes waiting for a decision.

        Ones that are gone drop out, and ones that were woken up are stopped again.
        """
        with self._lock:
            self._read_decisions()
            gone = [
                pid for pid, record in self._suspended.items()
                if not self._process_exists(pid) or not self._is_same(pid, record.created)
            ]
            for pid in gone:
                del self._suspended[pid]
            if gone:
                self._save_suspended()
            woken = self._stop_again()
            waiting = sorted(self._suspended.values(), key=lambda r: r.since)
        for name in woken:
            self._say(
                f"Ktoś wznowił wstrzymany program {name} - dzieje się tak na przykład po "
                "zamknięciu terminala, w którym działał. Zatrzymano go ponownie. Jeśli mu "
                "ufasz, wznów go w Aegis.",
                level="warning",
            )
        return waiting

    @property
    def holding(self) -> bool:
        """Is anybody suspended?  A cheap question, for whoever asks often."""
        return bool(self._suspended)

    def _stop_again(self) -> list[str]:
        """Stop programs that were woken up by somebody else; returns whom to mention.

        It takes no ill will: when the terminal a program was started from is closed,
        the system itself tells its stopped jobs to go on.  A program prepared for
        being stopped could have a helper do the same.
        """
        def awake(record: SuspendedProcess) -> bool:
            return any(not self._is_stopped(pid) for pid in record.tree or [record.pid])

        now = time.time()
        found = [
            pid for pid, record in self._suspended.items()
            if now - record.since > _STOP_SHOWS_AFTER and awake(record)
        ]
        if not found:
            return []
        self._read_decisions()               # another Aegis may have been told to let it go
        mention = []
        for pid in found:
            record = self._suspended.get(pid)
            if record is None:
                continue
            record.tree = self._freeze(pid) or record.tree
            # What it did in the meantime is no proof of anybody else's guilt.
            record.since = time.time()
            if now - record.woken_at > _WOKEN_FORGET_SEC:
                record.woken = 0
                mention.append(record.label)
            record.woken += 1
            record.woken_at = now
        self._save_suspended()
        return mention

    def enforce(self) -> list[ActionResult]:
        """Deal with programs that do not stay suspended because somebody keeps waking them.

        With a proven culprit there is no point in waiting for the user, who would
        have no documents left by then.  Anybody else is up to the user, right now.
        """
        results: list[ActionResult] = []
        for record in self.suspended():
            if record.woken < _WOKEN_TOO_OFTEN:
                continue
            record.woken = 0
            if record.presumed:
                results += self.confirm(record.pid, ask=True)
                continue
            self._say(
                f"Ktoś uporczywie wznawia program {record.label}, więc nie da się "
                "go utrzymać wstrzymanego. Kończę go.",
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

    def confirm(self, pid: int, *, ask: bool = False) -> list[ActionResult]:
        """It was this one: the files have been safe ever since it was suspended.

        With *ask* the decision is left to the user whatever the settings say.
        """
        with self._lock:
            record = self._suspended.get(pid)
            if record is None or not record.presumed:
                return []
            record.presumed = False
            self._save_suspended()
        if self._config.behavior_action == ActionKind.KILL_PROCESS.value and not ask:
            return self.end_suspended(pid)
        result = self._bump(
            ActionResult(
                kind=ActionKind.SUSPEND_PROCESS, target=f"pid:{pid}", ok=True,
                detail=f"to {record.label}: odkąd stoi, pliki są bezpieczne - "
                "czeka na decyzję: zakończyć albo wznowić",
            )
        )
        self._publish(result, record.threat_name, pid=pid)
        return [result]

    def reconsider(self, pid: int, why: str) -> None:
        """The verdict was premature: back on trial, as long as nobody has decided."""
        with self._lock:
            record = self._suspended.get(pid)
            if record is None or record.presumed:
                return
            record.presumed = True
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
            record = next((r for r in self.suspended() if r.pid == pid), None)
            if record is None:
                return self._refuse(
                    target, f"proces {pid} nie jest wstrzymany", kind=ActionKind.RESUME_PROCESS
                )
            if trusted:
                self._cleared.add((pid, record.created))
            # On record before anybody moves, or another Aegis would stop it again.
            del self._suspended[pid]
            self._save_suspended()
            # Children first: the parent may be waiting for them.
            tree = [p for p in reversed(record.tree) if p != pid and self._process_exists(p)]
            ok = all([self._signal(p, "resume") for p in [*tree, pid]])
            if not ok and self._process_exists(pid) and self._is_stopped(pid):
                self._suspended[pid] = record
                self._save_suspended()
        result = self._bump(
            ActionResult(
                kind=ActionKind.RESUME_PROCESS, target=target, ok=ok,
                detail=f"wznowiono {record.label}: {why}",
            )
        )
        self._publish(result, record.threat_name, pid=pid)
        return result

    def end_suspended(self, pid: int) -> list[ActionResult]:
        """The user confirms the threat: kill the process and put its program away."""
        with self._lock:
            record = next((r for r in self.suspended() if r.pid == pid), None)
            if record is None:
                return [self._refuse(f"pid:{pid}", f"proces {pid} nie jest wstrzymany")]
            kill = self._kill_tree(pid, dry=self.dry_run, force=True, created=record.created)
            if kill.ok and not self.dry_run:
                del self._suspended[pid]
                self._save_suspended()
        results = [kill]
        if kill.ok:
            put_away = self._quarantine_program(
                record.program, record.threat_name, parse_severity(record.severity), record.score,
                dry=self.dry_run,
            )
            if put_away is not None:
                results.append(put_away)
        for result in results:
            self._publish(result, record.threat_name, pid=pid)
        return results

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
        cleared = [who for who in self._cleared if self._process_exists(who[0])]
        content = {
            "suspended": [record.to_dict() for record in self._suspended.values()],
            "cleared": cleared,
        }
        try:
            if not self._suspended and not cleared:
                if os.path.exists(self._suspended_file):
                    os.unlink(self._suspended_file)
            else:
                tmp = f"{self._suspended_file}.{os.getpid()}.tmp"
                with open(tmp, "w", encoding="utf-8") as fh:
                    json.dump(content, fh, ensure_ascii=False)
                os.replace(tmp, self._suspended_file)
            self._decisions_seen = self._decisions_stamp()
        except OSError:
            pass                          # what is in memory still holds

    def _read_decisions(self) -> None:
        """Take over what another Aegis has written since we last looked."""
        stamp = self._decisions_stamp()
        if stamp == self._decisions_seen:
            return
        self._decisions_seen = stamp
        try:
            with open(self._suspended_file, encoding="utf-8") as fh:
                content = json.load(fh)
            records = [SuspendedProcess(**row) for row in content["suspended"]]
            cleared = {(int(pid), float(created)) for pid, created in content["cleared"]}
        except FileNotFoundError:
            records, cleared = [], set()
        except (OSError, ValueError, TypeError, KeyError):
            return
        self._suspended = {
            r.pid: r for r in records
            if self._process_exists(r.pid) and self._is_same(r.pid, r.created)
        }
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
        results = []
        program = self._quarantine_program(
            verdict.program, verdict.threat_name, verdict.severity, verdict.score, dry=dry,
            detections=verdict.detections,
        )
        if program is not None:
            results.append(program)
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
    ) -> ActionResult | None:
        """Without this the same program could simply be started again."""
        if not program or is_system_file(program) or self._config.is_internal(program):
            return None
        if not os.path.isfile(program):
            return None
        return self._quarantine_file(
            FileVerdict(
                path=program, severity=severity, score=score, detections=list(detections)
            ),
            dry=dry,
            threat_name=threat_name,
        )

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
        if pid == own or self._thread_group(pid) == own:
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
        return self._own_ancestors() | {os.getpid(), 1}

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
        return info is None or not info.exe or is_system_file(info.exe)

    def _kill_tree(
        self, pid: int, *, dry: bool, force: bool = False, created: float = 0.0
    ) -> ActionResult:
        """Implementation of :meth:`kill_process_tree` without publishing.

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
        if reason:
            return self._refuse(target, reason)

        if force and not dry:
            self._freeze(pid)
        tree = self._collect_tree(pid, forbidden=self._untouchable())
        if not tree:
            return self._refuse(target, f"proces o PID {pid} nie istnieje")

        if dry:
            listing = ", ".join(str(p) for p in tree)
            return self._bump(
                ActionResult(
                    kind=ActionKind.KILL_PROCESS,
                    target=target,
                    ok=True,
                    detail=f"[próba] zakończono by {len(tree)} procesów: {listing}",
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
        detail = f"zakończono {killed} z {len(tree)} procesów (drzewo PID {pid})"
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
        """``pid`` plus its descendants, with the protected pids removed."""
        blocked = set(forbidden)
        found: list[int] = []
        if HAVE_PSUTIL:
            try:
                proc = psutil.Process(pid)
                found = [pid] + [child.pid for child in proc.children(recursive=True)]
            except Exception:  # noqa: BLE001 - fall back to /proc
                found = []
        if not found:
            found = [pid] + self._descendants_procfs(pid)
        ordered: list[int] = []
        for candidate in found:
            if candidate in blocked or candidate in ordered or candidate <= 1:
                continue
            if candidate != pid and self._is_protected(candidate):
                continue
            ordered.append(candidate)
        # Children first, so a parent cannot respawn them while we work.
        ordered.sort(key=lambda p: (p == pid, p))
        return ordered

    @staticmethod
    def _descendants_procfs(pid: int) -> list[int]:
        try:
            pids = [int(name) for name in os.listdir("/proc") if name.isdigit()]
        except OSError:
            return []
        parents: dict[int, int] = {}
        for candidate in pids:
            parent = Responder._ppid(candidate)
            if parent is not None:
                parents[candidate] = parent
        out: list[int] = []
        frontier = {pid}
        for _ in range(16):  # depth guard
            children = {c for c, p in parents.items() if p in frontier and c not in out}
            children.discard(pid)
            if not children:
                break
            out.extend(sorted(children))
            frontier = children
        return out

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

    def _say(self, message: str, *, level: str) -> None:
        if self._bus is not None:
            self._bus.publish(EventType.LOG, message, level=level)

    def _publish(
        self,
        result: ActionResult,
        threat_name: str,
        *,
        severity: Severity | None = None,
        pid: int | None = None,
        presumed: bool = False,
    ) -> None:
        if self._bus is None:
            return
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
            )
        except Exception:  # noqa: BLE001 - best effort
            pass
