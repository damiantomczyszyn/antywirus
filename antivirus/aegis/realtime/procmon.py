"""Process and socket monitoring - the actor attribution layer.

Filesystem events tell you *what* happened; this module tells you *who* did it
and *where they phoned*.  It samples the process table on an interval and turns
the differences into :class:`~aegis.models.BehaviorEvent` observations:

* ``PROCESS_START`` for a pid that appeared since the previous sample,
* ``PROCESS_STOP`` for a pid that disappeared,
* ``NET_CONNECT`` for every outgoing connection that was not there before.
  Connections are told apart by their local port, so calling the same server
  again counts again - that repetition is what beaconing looks like.  A closed
  connection stays in the system's table for about a minute without an owner,
  which lets us notice even ones too short to be caught open.

Three backends, picked automatically:

``psutil``
    Full detail, cross-platform.  Preferred when the package is importable.
``procfs``
    Pure-stdlib ``/proc`` parsing on Linux, including socket inode to pid
    mapping through ``/proc/<pid>/fd``.
``none``
    Everything else.  The monitor degrades silently: :meth:`poll_once` returns
    an empty list and :meth:`start` logs why instead of raising.

Sampling a process table is inherently racy - processes exit while you iterate
them, and most of ``/proc`` is unreadable for processes you do not own.  Every
per-process read is therefore wrapped individually: one unreadable process must
never abort a poll.

The first poll establishes a baseline, otherwise starting the monitor would
report every process on the machine as "new".  The exception is a connection to
an address known to be bad: that is worth reporting however old it is, and also
when a database update is what turned the address bad.
"""

from __future__ import annotations

import ipaddress
import os
import threading
import time
from collections.abc import Iterable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from ..config import Config
from ..core.helpers import is_helper
from ..events import EventBus, EventType
from ..models import BehaviorEvent, BehaviorKind

if TYPE_CHECKING:  # pragma: no cover - optional sibling module
    from ..core.signatures import SignatureDB

from .attribution import _TICKS, describe_process, wall_clock
from .behavior import BehaviorEngine

try:  # pragma: no cover - presence depends on the environment
    import psutil
except ImportError:  # pragma: no cover
    psutil = None  # type: ignore[assignment]

__all__ = ["ProcessMonitor", "HAVE_PSUTIL"]

HAVE_PSUTIL = psutil is not None

#: TCP states in ``/proc/net/tcp``.  The rest are connections, open or closing.
_LISTEN = "0A"
#: The timer of a connection that is over and merely waits to be forgotten.
_LINGERING = "03"
_NOT_A_CONNECTION = frozenset({"03", "07"})      # SYN_RECV (somebody calling), CLOSE

_TIME_WAIT_SEC = 60.0

#: How often to look for new connections where that is cheap.  Going through all
#: processes to find out whose they are is not, so that is allowed once a second on
#: average, and a few times in a row.
CONNECTION_INTERVAL = 0.25
OWNERS_PER_SEC = 1.0
OWNERS_IN_A_ROW = 5.0

#: Remembered "who usually talks to this address" entries.
_MAX_TALKERS = 4096

#: One connection: remote host, remote port, local port.
Connection = tuple[str, int, int]


@dataclass(slots=True)
class _ProcInfo:
    """One sampled process."""

    pid: int
    name: str = ""
    ppid: int | None = None
    exe: str = ""
    cmdline: str = ""
    create_time: float = 0.0


@dataclass(slots=True)
class _Row:
    """One line of the table of connections; port 0 means "listening"."""

    local: int
    host: str = ""
    port: int = 0
    pid: int | None = None
    inode: str = ""
    ago: float = 0.0                 # seconds since it was closed; 0 while it is open


def _plain_host(host: str) -> str:
    """``::ffff:1.2.3.4`` is IPv4 spoken through an IPv6 socket; say so.

    Otherwise such an address would never match an IPv4 blocklist.
    """
    try:
        address = ipaddress.ip_address(host.split("%", 1)[0])
    except ValueError:
        return host
    mapped = getattr(address, "ipv4_mapped", None)
    return str(mapped or address)


class ProcessMonitor:
    """Samples processes and outbound connections into a :class:`BehaviorEngine`."""

    def __init__(
        self,
        config: Config,
        bus: EventBus,
        behavior: BehaviorEngine,
        db: "SignatureDB | None" = None,
    ) -> None:
        self._config = config
        self._bus = bus
        self._behavior = behavior
        self._db = db
        self._lock = threading.RLock()
        self._thread: threading.Thread | None = None
        # One event per run, so a thread that outlived stop() cannot be brought
        # back to life by the next start().
        self._stop = threading.Event()
        self._known: dict[int, _ProcInfo] = {}
        self._starts: dict[int, tuple[float, float]] = {}     # pid -> by the wall, and ours
        self._connections: set[Connection] = set()
        self._talkers: dict[tuple[str, int], int] = {}    # address -> pid last seen using it
        self._db_revision: Any = None
        # Linux keeps the table of connections in a file that takes a fraction of a
        # millisecond to read, so it can be looked at often enough to see calls
        # that last a moment.
        self._table = "/proc/net/tcp" if os.path.isfile("/proc/net/tcp") else ""
        self._lookups = OWNERS_IN_A_ROW
        self._lookups_at = time.monotonic()
        self._listening: dict[int, float] = {}     # port -> when last seen
        self._primed = False
        self._polls = 0
        self._events = 0
        self._errors = 0
        self._backend = self._pick_backend()

    # ------------------------------------------------------------------
    # Backend selection
    # ------------------------------------------------------------------
    @staticmethod
    def _pick_backend() -> str:
        if HAVE_PSUTIL:
            return "psutil"
        if os.path.isdir("/proc") and os.path.isdir("/proc/self"):
            return "procfs"
        return "none"

    @property
    def backend(self) -> str:
        return self._backend

    @property
    def is_running(self) -> bool:
        thread = self._thread
        return bool(thread and thread.is_alive() and not self._stop.is_set())

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "backend": self._backend,
                "running": self.is_running,
                "primed": self._primed,
                "processes": len(self._known),
                "polls": self._polls,
                "events": self._events,
                "errors": self._errors,
                "interval": float(self._config.procmon_interval_sec),
                "enabled": bool(getattr(self._config, "procmon_enabled", True)),
            }

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------
    def start(self) -> None:
        """Start the sampling thread (no-op when already running or disabled)."""
        if self.is_running:
            return
        if not getattr(self._config, "procmon_enabled", True):
            self._log("Monitor procesów wyłączony w konfiguracji.", level="info")
            return
        if self._backend == "none":
            self._log(
                "Monitor procesów nieaktywny: brak psutil i brak /proc na tym systemie.",
                level="warning",
            )
            return
        self._stop = threading.Event()
        thread = threading.Thread(
            target=self._loop, args=(self._stop,), name="aegis-procmon", daemon=True
        )
        self._thread = thread
        thread.start()
        self._log(
            f"Monitor procesów uruchomiony (backend: {self._backend}, "
            f"próbkowanie co {self._config.procmon_interval_sec:.1f} s).",
            level="success",
        )

    def stop(self, timeout: float = 5.0) -> None:
        """Ask the sampling thread to finish and wait for it."""
        self._stop.set()
        thread, self._thread = self._thread, None
        if thread and thread is not threading.current_thread():
            thread.join(timeout=timeout)
        self._log("Monitor procesów zatrzymany.", level="info")

    def _loop(self, stop: threading.Event) -> None:
        interval = max(0.2, float(self._config.procmon_interval_sec))
        due = 0.0
        while not stop.is_set():
            try:
                if time.monotonic() >= due:
                    due = time.monotonic() + interval
                    self.poll_once()
                else:
                    self.poll_connections()
            except Exception as exc:  # noqa: BLE001 - the thread must survive anything
                with self._lock:
                    self._errors += 1
                self._log(f"Błąd próbkowania procesów: {exc}", level="error")
            left = max(0.05, due - time.monotonic())
            stop.wait(min(CONNECTION_INTERVAL, left) if self._table else left)

    # ------------------------------------------------------------------
    # The poll itself
    # ------------------------------------------------------------------
    def poll_once(self) -> list[BehaviorEvent]:
        """Take one sample and feed the diff into the behaviour engine.

        Synchronous and thread-safe, so tests can drive it without a thread.
        The very first call primes the baseline and returns an empty list.
        """
        if self._backend == "none":
            return []

        snapshot = self._sample_processes()
        connections = self._sample_connections(snapshot)

        with self._lock:
            self._polls += 1
            now = time.time()
            first = not self._primed
            self._primed = True
            events = [] if first else self._process_events(snapshot, now)
            events.extend(self._connection_events(connections, snapshot, now, first))
            self._known = snapshot
            self._starts = {pid: known for pid, known in self._starts.items() if pid in snapshot}
            self._events += len(events)
        return self._hand_over(events)

    def poll_connections(self) -> list[BehaviorEvent]:
        """Look for new connections only - cheap enough to do several times a second.

        Many are over within a moment, and the one thing beaconing consists of is
        when they were made.
        """
        if not self._primed or not self._table:
            return []
        rows = self._read_table()
        fresh = self._outgoing(rows, {}).keys() - self._connections
        owners: dict[str, int] = {}
        now = time.monotonic()
        self._lookups = min(
            OWNERS_IN_A_ROW, self._lookups + (now - self._lookups_at) * OWNERS_PER_SEC
        )
        self._lookups_at = now
        if fresh and self._lookups >= 1.0:
            self._lookups -= 1.0
            owners = self._socket_owners(int(p) for p in os.listdir("/proc") if p.isdigit())
        with self._lock:
            events = self._connection_events(
                self._outgoing(rows, owners), self._known, time.time(), first=False
            )
            self._events += len(events)
        return self._hand_over(events)

    def _hand_over(self, events: list[BehaviorEvent]) -> list[BehaviorEvent]:
        for event in events:
            try:
                self._behavior.observe(event)
            except Exception:  # noqa: BLE001 - a rule bug must not kill monitoring
                with self._lock:
                    self._errors += 1
        return events

    def _process_events(
        self, snapshot: dict[int, _ProcInfo], now: float
    ) -> list[BehaviorEvent]:
        """Processes that started or ended since the previous sample."""
        events: list[BehaviorEvent] = []
        for pid, previous in self._known.items():
            current = snapshot.get(pid)
            recycled = bool(
                current and previous.create_time and current.create_time
                and previous.create_time != current.create_time
            )
            if current is None or recycled:
                events.append(self._event(BehaviorKind.PROCESS_STOP, previous, now))
        for pid, info in snapshot.items():
            previous = self._known.get(pid)
            if previous is None or (
                previous.create_time and info.create_time
                and previous.create_time != info.create_time
            ) or self._became_another_program(previous, info):
                event = self._event(BehaviorKind.PROCESS_START, info, now)
                event.extra["parent_name"] = self._name_of(pid=info.ppid, snapshot=snapshot)
                events.append(event)
        return events

    def _became_another_program(self, before: _ProcInfo, now: _ProcInfo) -> bool:
        """A process begins as a copy of its parent, and may be seen before it starts what
        it is there for.  Not every new title is a new program: some show what they do."""
        was, is_now = (exe.removesuffix(" (deleted)") for exe in (before.exe, now.exe))
        if was and is_now and was != is_now:
            return True
        parent = self._known.get(before.ppid) if before.ppid is not None else None
        return now.cmdline != before.cmdline and (
            parent is not None and parent.cmdline == before.cmdline
        )

    def _connection_events(
        self,
        connections: dict[Connection, tuple[int | None, float]],
        snapshot: dict[int, _ProcInfo],
        now: float,
        first: bool,
    ) -> list[BehaviorEvent]:
        """Outgoing connections that are new, or known to be bad."""
        for (host, port, _local), (pid, _ago) in connections.items():
            if pid is not None:
                if len(self._talkers) >= _MAX_TALKERS:
                    self._talkers.clear()
                self._talkers[(host, port)] = pid

        fresh = set() if first else connections.keys() - self._connections
        self._connections = set(connections)
        revision = self._read_db_revision()
        if revision != self._db_revision:
            self._db_revision = revision
            fresh |= {c for c in connections if self._is_blocklisted(c[0])}

        events: list[BehaviorEvent] = []
        for connection in sorted(fresh, key=lambda c: (-connections[c][1], c)):
            host, port, _local = connection
            pid, ago = connections[connection]
            if pid is None:
                pid = self._talkers.get((host, port))
            event = self._event(BehaviorKind.NET_CONNECT, self._person(pid, snapshot), now - ago)
            event.remote_host, event.remote_port = host, port
            events.append(event)
        return events

    @staticmethod
    def _person(pid: int | None, snapshot: dict[int, _ProcInfo]) -> _ProcInfo:
        known = snapshot.get(pid) if pid is not None else None
        if known is None and pid is not None:
            found = describe_process(pid)            # started since the last sample
            if found is not None:
                known = _ProcInfo(
                    pid, found.name, exe=found.exe, cmdline=found.cmdline, create_time=found.created
                )
        return known or _ProcInfo(pid=pid)  # type: ignore[arg-type]

    def _event(self, kind: BehaviorKind, info: _ProcInfo, now: float) -> BehaviorEvent:
        return BehaviorEvent(
            kind=kind,
            timestamp=now,
            path=info.exe or None,
            pid=info.pid,
            ppid=info.ppid,
            process=info.name,
            cmdline=info.cmdline,
            extra={
                "exe": info.exe,
                "create_time": info.create_time,
                "started": wall_clock(info.create_time) if info.create_time else 0.0,
                "backend": self._backend,
            },
        )

    def _read_db_revision(self) -> Any:
        try:
            return self._db.revision() if self._db is not None else None
        except Exception:  # noqa: BLE001 - intel must not break monitoring
            return self._db_revision

    def _is_blocklisted(self, host: str) -> bool:
        if self._db is None:
            return False
        try:
            return self._db.lookup_network(host=host) is not None
        except Exception:  # noqa: BLE001 - intel must not break monitoring
            return False

    @staticmethod
    def _name_of(*, pid: int | None, snapshot: dict[int, _ProcInfo]) -> str:
        if pid is None:
            return ""
        info = snapshot.get(pid)
        return info.name if info else ""

    # ------------------------------------------------------------------
    # Sampling backends
    # ------------------------------------------------------------------
    def _sample_processes(self) -> dict[int, _ProcInfo]:
        if self._backend == "psutil":
            return self._sample_processes_psutil()
        if self._backend == "procfs":
            return self._sample_processes_procfs()
        return {}

    def _sample_processes_psutil(self) -> dict[int, _ProcInfo]:
        out: dict[int, _ProcInfo] = {}
        fields = ["pid", "name", "ppid", "exe", "cmdline", "create_time"]
        try:
            iterator = psutil.process_iter(fields)
        except Exception:  # noqa: BLE001 - whole-table failure: give up this poll
            return out
        for proc in iterator:
            try:
                info = proc.info
                if is_helper(int(info["pid"])):
                    continue
                cmdline = info.get("cmdline") or []
                created = float(info.get("create_time") or 0.0)
                out[int(info["pid"])] = _ProcInfo(
                    pid=int(info["pid"]),
                    name=info.get("name") or "",
                    ppid=info.get("ppid"),
                    exe=info.get("exe") or "",
                    cmdline=" ".join(cmdline) if isinstance(cmdline, list) else str(cmdline),
                    create_time=self._start_time(int(info["pid"]), created),
                )
            except Exception:  # noqa: BLE001 - process vanished or is unreadable
                continue
        return out

    def _start_time(self, pid: int, by_the_wall: float) -> float:
        """The start time that everybody else knows this process by.

        psutil gives the one by the clock on the wall, which moves if that is put right.
        """
        known = self._starts.get(pid)
        if known is None or known[0] != by_the_wall:
            info = describe_process(pid)
            known = self._starts[pid] = (by_the_wall, info.created if info else by_the_wall)
        return known[1]

    def _sample_processes_procfs(self) -> dict[int, _ProcInfo]:
        out: dict[int, _ProcInfo] = {}
        try:
            entries = os.listdir("/proc")
        except OSError:
            return out
        for entry in entries:
            if not entry.isdigit() or is_helper(int(entry)):
                continue
            pid = int(entry)
            info = self._read_procfs_one(pid)
            if info is not None:
                out[pid] = info
        return out

    @staticmethod
    def _read_procfs_one(pid: int) -> _ProcInfo | None:
        base = f"/proc/{pid}"
        try:
            with open(f"{base}/stat", "rb") as fh:
                raw = fh.read()
        except OSError:
            return None  # exited between listdir() and open(): perfectly normal
        name = ""
        ppid: int | None = None
        create_time = 0.0
        try:
            start = raw.index(b"(")
            end = raw.rindex(b")")
            name = raw[start + 1 : end].decode("utf-8", "replace")
            tail = raw[end + 2 :].split()
            ppid = int(tail[1])
            create_time = int(tail[19]) / _TICKS
        except (ValueError, IndexError):
            pass
        cmdline = ""
        try:
            with open(f"{base}/cmdline", "rb") as fh:
                cmdline = fh.read().replace(b"\x00", b" ").decode("utf-8", "replace").strip()
        except OSError:
            pass
        exe = ""
        try:
            exe = os.readlink(f"{base}/exe")
        except OSError:
            pass
        return _ProcInfo(
            pid=pid,
            name=name,
            ppid=ppid,
            exe=exe,
            cmdline=cmdline,
            create_time=create_time,
        )

    def _sample_connections(
        self, snapshot: dict[int, _ProcInfo]
    ) -> dict[Connection, tuple[int | None, float]]:
        """Outgoing connections: who owns them, and how long ago they were closed."""
        if self._table:
            return self._outgoing(self._read_table(), self._socket_owners(snapshot))
        if self._backend == "psutil":
            return self._outgoing(self._connections_psutil(snapshot), {})
        return {}

    def _outgoing(
        self, rows: list[_Row], owners: dict[str, int]
    ) -> dict[Connection, tuple[int | None, float]]:
        # What a server that has just been stopped leaves behind stays in the table
        # for a minute, and must not turn from calls received into calls made.
        now = time.monotonic()
        self._listening = {
            port: seen for port, seen in self._listening.items()
            if now - seen < 2 * _TIME_WAIT_SEC
        } | {row.local: now for row in rows if not row.port}
        out: dict[Connection, tuple[int | None, float]] = {}
        for row in rows:
            # Talking through a port we listen on means somebody called us.
            if not row.port or not row.host or row.local in self._listening:
                continue
            key = (_plain_host(row.host), row.port, row.local)
            pid = row.pid if row.pid is not None else owners.get(row.inode)
            if key not in out or out[key][0] is None:
                out[key] = (pid, row.ago)
        return out

    @staticmethod
    def _connections_psutil(snapshot: dict[int, _ProcInfo]) -> list[_Row]:
        found: list[Any] = []
        try:
            found = [(conn, conn.pid) for conn in psutil.net_connections(kind="inet")]
        except Exception:  # noqa: BLE001 - usually AccessDenied; try per-process
            for pid in list(snapshot):
                try:
                    proc = psutil.Process(pid)
                    getter = getattr(proc, "net_connections", None) or proc.connections
                    found.extend((conn, pid) for conn in getter(kind="inet"))
                except Exception:  # noqa: BLE001 - per-process failure is expected
                    continue
        rows: list[_Row] = []
        for conn, pid in found:
            local = conn.laddr.port if conn.laddr else 0
            if conn.raddr:
                rows.append(_Row(local, str(conn.raddr.ip), int(conn.raddr.port), pid or None))
            elif conn.status == psutil.CONN_LISTEN:
                rows.append(_Row(local))
        return rows

    def _socket_owners(self, pids: Iterable[int]) -> dict[str, int]:
        """Which process has which socket open: ``inode -> pid``."""
        owners: dict[str, int] = {}
        for pid in pids:
            try:
                handles = os.listdir(f"/proc/{pid}/fd")
            except OSError:
                continue  # not ours, or already gone
            for handle in handles:
                try:
                    link = os.readlink(f"/proc/{pid}/fd/{handle}")
                except OSError:
                    continue
                if link.startswith("socket:["):
                    owners[link[8:-1]] = pid
        return owners

    def _read_table(self) -> list[_Row]:
        rows: list[_Row] = []
        for table in (self._table, f"{self._table}6"):
            try:
                with open(table, encoding="ascii", errors="replace") as fh:
                    lines = fh.readlines()[1:]
            except OSError:
                continue
            for line in lines:
                parts = line.split()
                if len(parts) < 10:
                    continue
                local = int(parts[1].rsplit(":", 1)[1], 16)
                if parts[3] == _LISTEN:
                    rows.append(_Row(local))
                elif parts[3] not in _NOT_A_CONNECTION:
                    remote = self._parse_hex_endpoint(parts[2])
                    if remote is None:
                        continue
                    ago = 0.0
                    timer, left = parts[5].split(":", 1)
                    if timer == _LINGERING:
                        # Closed, and forgotten a minute later: the timer says when.
                        left = int(left, 16) / _TICKS
                        ago = min(max(_TIME_WAIT_SEC - left, 0.0), _TIME_WAIT_SEC)
                    rows.append(_Row(local, *remote, inode=parts[9], ago=ago))
        return rows

    @staticmethod
    def _parse_hex_endpoint(raw: str) -> tuple[str, int] | None:
        """Decode ``0100007F:1F90`` (little-endian hex) into ``("127.0.0.1", 8080)``."""
        if ":" not in raw:
            return None
        addr_hex, port_hex = raw.rsplit(":", 1)
        try:
            port = int(port_hex, 16)
        except ValueError:
            return None
        if port == 0:
            return None
        try:
            if len(addr_hex) == 8:
                octets = [int(addr_hex[i : i + 2], 16) for i in range(0, 8, 2)]
                host = ".".join(str(o) for o in reversed(octets))
            elif len(addr_hex) == 32:
                words = [addr_hex[i : i + 8] for i in range(0, 32, 8)]
                flat = b"".join(
                    bytes.fromhex(word)[::-1] for word in words
                )
                host = ":".join(flat[i : i + 2].hex() for i in range(0, 16, 2))
            else:
                return None
        except ValueError:
            return None
        return host, port

    # ------------------------------------------------------------------
    def _log(self, message: str, level: str = "info") -> None:
        if self._bus is None:
            return
        try:
            self._bus.publish(EventType.LOG, message, level=level, source="procmon")
        except Exception:  # noqa: BLE001 - best effort
            pass
