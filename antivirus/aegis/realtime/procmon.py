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
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from ..config import Config
from ..events import EventBus, EventType
from ..models import BehaviorEvent, BehaviorKind

if TYPE_CHECKING:  # pragma: no cover - optional sibling module
    from ..core.signatures import SignatureDB

from .attribution import _BOOT, _TICKS
from .behavior import BehaviorEngine

try:  # pragma: no cover - presence depends on the environment
    import psutil
except ImportError:  # pragma: no cover
    psutil = None  # type: ignore[assignment]

__all__ = ["ProcessMonitor", "HAVE_PSUTIL"]

HAVE_PSUTIL = psutil is not None

#: TCP states in ``/proc/net/tcp``.  The rest are connections, open or closing.
_LISTEN = "0A"
_NOT_A_CONNECTION = frozenset({"03", "07"})      # SYN_RECV (somebody calling), CLOSE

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
        self._connections: set[Connection] = set()
        self._talkers: dict[tuple[str, int], int] = {}    # address -> pid last seen using it
        self._db_revision: Any = None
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
        while not stop.is_set():
            try:
                self.poll_once()
            except Exception as exc:  # noqa: BLE001 - the thread must survive anything
                with self._lock:
                    self._errors += 1
                self._log(f"Błąd próbkowania procesów: {exc}", level="error")
            stop.wait(interval)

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
            self._events += len(events)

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
            ):
                event = self._event(BehaviorKind.PROCESS_START, info, now)
                event.extra["parent_name"] = self._name_of(pid=info.ppid, snapshot=snapshot)
                events.append(event)
        return events

    def _connection_events(
        self,
        connections: dict[Connection, int | None],
        snapshot: dict[int, _ProcInfo],
        now: float,
        first: bool,
    ) -> list[BehaviorEvent]:
        """Outgoing connections that are new, or known to be bad."""
        for (host, port, _local), pid in connections.items():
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
        for connection in sorted(fresh):
            host, port, _local = connection
            pid = connections[connection]
            if pid is None:
                pid = self._talkers.get((host, port))
            info = snapshot.get(pid) if pid is not None else None
            event = self._event(
                BehaviorKind.NET_CONNECT, info or _ProcInfo(pid=pid), now  # type: ignore[arg-type]
            )
            event.remote_host, event.remote_port = host, port
            events.append(event)
        return events

    def _event(self, kind: BehaviorKind, info: _ProcInfo, now: float) -> BehaviorEvent:
        return BehaviorEvent(
            kind=kind,
            timestamp=now,
            path=info.exe or None,
            pid=info.pid,
            ppid=info.ppid,
            process=info.name,
            cmdline=info.cmdline,
            extra={"exe": info.exe, "create_time": info.create_time, "backend": self._backend},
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
                cmdline = info.get("cmdline") or []
                out[int(info["pid"])] = _ProcInfo(
                    pid=int(info["pid"]),
                    name=info.get("name") or "",
                    ppid=info.get("ppid"),
                    exe=info.get("exe") or "",
                    cmdline=" ".join(cmdline) if isinstance(cmdline, list) else str(cmdline),
                    create_time=float(info.get("create_time") or 0.0),
                )
            except Exception:  # noqa: BLE001 - process vanished or is unreadable
                continue
        return out

    def _sample_processes_procfs(self) -> dict[int, _ProcInfo]:
        out: dict[int, _ProcInfo] = {}
        try:
            entries = os.listdir("/proc")
        except OSError:
            return out
        for entry in entries:
            if not entry.isdigit():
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
            create_time = _BOOT + int(tail[19]) / _TICKS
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
    ) -> dict[Connection, int | None]:
        """Outgoing connections and who owns them; closed ones have no owner."""
        if self._backend == "psutil":
            rows = self._connections_psutil(snapshot)
        elif self._backend == "procfs":
            rows = self._connections_procfs(snapshot)
        else:
            return {}
        listening = {local for local, _host, _port, _pid in rows if _port == 0}
        out: dict[Connection, int | None] = {}
        for local, host, port, pid in rows:
            # Talking through a port we listen on means somebody called us.
            if port == 0 or not host or local in listening:
                continue
            key = (_plain_host(host), port, local)
            if out.get(key) is None:
                out[key] = pid
        return out

    @staticmethod
    def _connections_psutil(
        snapshot: dict[int, _ProcInfo],
    ) -> list[tuple[int, str, int, int | None]]:
        """``(local port, remote host, remote port, pid)``; port 0 = listening."""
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
        rows: list[tuple[int, str, int, int | None]] = []
        for conn, pid in found:
            local = conn.laddr.port if conn.laddr else 0
            if conn.raddr:
                rows.append((local, str(conn.raddr.ip), int(conn.raddr.port), pid or None))
            elif conn.status == psutil.CONN_LISTEN:
                rows.append((local, "", 0, None))
        return rows

    def _connections_procfs(
        self, snapshot: dict[int, _ProcInfo]
    ) -> list[tuple[int, str, int, int | None]]:
        owners: dict[str, int] = {}
        for pid in snapshot:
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
        rows: list[tuple[int, str, int, int | None]] = []
        for table in ("tcp", "tcp6"):
            try:
                with open(f"/proc/net/{table}", encoding="ascii", errors="replace") as fh:
                    lines = fh.readlines()[1:]
            except OSError:
                continue
            for line in lines:
                parts = line.split()
                if len(parts) < 10:
                    continue
                local = int(parts[1].rsplit(":", 1)[1], 16)
                if parts[3] == _LISTEN:
                    rows.append((local, "", 0, None))
                elif parts[3] not in _NOT_A_CONNECTION:
                    remote = self._parse_hex_endpoint(parts[2])
                    if remote is not None:
                        rows.append((local, *remote, owners.get(parts[9])))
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
