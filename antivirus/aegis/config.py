"""Persistent configuration for Aegis AV.

Everything the product writes at runtime lives under :attr:`Config.data_dir`
(``~/.aegis`` by default), so the product never pollutes the directories it
is asked to protect.

The window, ``aegis realtime`` and a command in a terminal each have a
:class:`Config` of their own, read from the same file.  Two rules keep them from
working against each other: :meth:`Config.save` writes down only what was changed
here, and what the user has decided about files (:data:`DECISIONS`) and about the
sources of the virus database (:data:`SOURCES`) counts in all of them at once, not
after the next start.
"""

from __future__ import annotations

import json
import math
import os
import sys
import tempfile
import threading
from collections.abc import Callable, Iterable
from contextlib import nullcontext
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any

from .locking import SharedLock
from .models import ActionKind

__all__ = [
    "Config", "DECISIONS", "SOURCES", "default_data_dir", "default_scan_roots",
    "is_own_program",
]

#: Settings that are decisions about files: "Przywróć" and "Ignoruj".
DECISIONS = ("trusted_files", "excluded_paths")

#: Settings about where the virus database comes from.  Whichever process updates it does
#: so for all of them.
SOURCES = (
    "feeds_enabled", "feeds_declined", "feed_api_keys", "auto_update_on_start",
    "update_interval_hours",
)

#: Guards what a Config remembers about its file.  One for all of them will do: it is
#: only ever held for a moment, and never while waiting for another process.
_MEMORY = threading.RLock()

#: Parts of the system that are left out on the way through the whole disk.  Whoever
#: starts in one of them, or in a folder inside, wants it looked at.
SYSTEM_PLACES: tuple[str, ...] = ("/proc", "/sys", "/dev", "/run", "/snap")

#: Never left out along with them: on many distributions USB sticks appear here.
MOUNT_POINTS: tuple[str, ...] = ("/run/media",)

#: What ``excluded_names`` used to be as long as nobody had touched it, so this is what
#: stands in the settings of whoever has used an older version.  Nobody has decided that,
#: and anybody can call a folder "venv": packages are a usual way in.
_FORMER_EXCLUDED_NAMES = [
    "__pycache__", ".git", ".hg", ".svn", "node_modules", ".venv", "venv",
    ".mypy_cache", ".pytest_cache", ".ruff_cache", "site-packages", *SYSTEM_PLACES,
]

#: The program that is running lies here, wherever it was unpacked or installed.
PROGRAM_DIR = Path(__file__).resolve().parent

# Extensions worth a deep look even when "fast mode" is on.
DEFAULT_PRIORITY_EXTENSIONS: tuple[str, ...] = (
    ".exe", ".dll", ".sys", ".scr", ".com", ".pif", ".cpl", ".ocx", ".drv",
    ".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf",
    ".hta", ".jar", ".py", ".sh", ".elf", ".so", ".bin", ".lnk",
    ".doc", ".docm", ".xls", ".xlsm", ".ppt", ".pptm", ".rtf", ".pdf",
    ".zip", ".rar", ".7z", ".gz", ".tar", ".iso", ".img", ".msi",
)


# --------------------------------------------------------------------------
# Reading stored settings, and bringing two versions of them together
# --------------------------------------------------------------------------
def _one_of(value: Any, *kinds: type) -> Any:
    if type(value) not in kinds:               # True is an int, but not a number of threads
        raise TypeError(type(value).__name__)
    return value


def _amount(value: Any) -> int | float:
    if not 0 <= _one_of(value, int, float) < math.inf:                      # nor is it NaN
        raise ValueError(value)
    return value


#: How to read a setting of each type.  Whatever raises here is left at its default.
_READERS: dict[str, Callable[[Any], Any]] = {
    "Path": Path,
    "bool": lambda value: _one_of(value, bool),
    "int": lambda value: int(_amount(value)),
    "float": lambda value: float(_amount(value)),
    "str": lambda value: _one_of(value, str),
    "list[str]": lambda value: [
        item for item in _one_of(value, list, tuple) if isinstance(item, str)
    ],
    "dict[str, str]": lambda value: {
        key: item for key, item in _one_of(value, dict).items() if isinstance(item, str)
    },
    "ActionKind": ActionKind,
}


def _stamp(info: os.stat_result) -> tuple[int, ...]:
    return (info.st_mtime_ns, info.st_ino, info.st_size)


def _read_settings(path: Path) -> tuple[dict[str, Any], tuple[int, ...]]:
    """What the file says, and the stamp of exactly this version of it."""
    with open(path, encoding="utf-8") as fh:
        stamp = _stamp(os.fstat(fh.fileno()))
        try:
            data = json.load(fh)
        except RecursionError as exc:
            raise ValueError("nested without end") from exc
    if not isinstance(data, dict):
        raise ValueError("not a set of settings")
    return data, stamp


def _merge(before: Any, mine: Any, theirs: Any) -> Any:
    """*theirs*, with the change from *before* to *mine* made to it as well."""
    if isinstance(mine, list):
        kept = [item for item in theirs if item in mine or item not in before]
        return kept + [item for item in mine if item not in before and item not in kept]
    if isinstance(mine, dict):
        left = {key: item for key, item in theirs.items() if key in mine or key not in before}
        return {**left, **{key: item for key, item in mine.items() if before.get(key) != item}}
    return theirs if mine == before else mine


# --------------------------------------------------------------------------
# Places
# --------------------------------------------------------------------------
def _plain(path: str | os.PathLike[str]) -> str:
    """Absolute, with slashes, and with none at the end - so "" is the root."""
    return os.path.abspath(path).replace("\\", "/").rstrip("/")


def _inside(path: str, place: str) -> bool:
    return path == place or path.startswith(place + "/")


def is_own_program(path: str | os.PathLike[str]) -> bool:
    """Is this one of the files that the running Aegis consists of?

    They are full of what it looks for, and without any one of them there is no scanner, no
    protection and no quarantine to bring the file back from.
    """
    try:
        return PROGRAM_DIR in Path(path).resolve().parents
    except (OSError, RuntimeError, ValueError):
        return False


def _home() -> Path | None:
    """None for a user the system knows nothing about, as there are in containers."""
    try:
        return Path.home()
    except RuntimeError:
        return None


def default_data_dir() -> Path:
    """Per-user state directory, honouring platform conventions."""
    env = os.environ.get("AEGIS_DATA_DIR")
    if env:
        return Path(env).expanduser()
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA") or os.environ.get("APPDATA")
        if base:
            return Path(base) / "Aegis"
    xdg = os.environ.get("XDG_DATA_HOME")
    if xdg and sys.platform != "darwin":
        return Path(xdg) / "aegis"
    home = _home()
    if home is None:
        # A place of our own choosing would not do: a temporary directory is emptied now
        # and then, and the quarantine holds the only copy of the user's files.
        raise RuntimeError(
            "nie ma katalogu domowego, więc nie wiadomo, gdzie trzymać dane programu. "
            "Wskaż miejsce opcją --data-dir albo zmienną AEGIS_DATA_DIR."
        )
    if sys.platform == "darwin":
        return home / "Library" / "Application Support" / "Aegis"
    return home / ".aegis"


def default_scan_roots() -> list[str]:
    """Sensible directories to protect in realtime."""
    home = _home()
    if home is None:
        return []
    candidates = [home / "Downloads", home / "Desktop", home / "Documents", home / "Pobrane", home / "Pulpit", home / "Dokumenty"]
    found = [str(p) for p in candidates if p.is_dir()]
    return found or [str(home)]


@dataclass
class Config:
    """User-tunable settings.  Load with :meth:`load`, persist with :meth:`save`."""

    # --- locations ---
    data_dir: Path = field(default_factory=default_data_dir)

    # --- scanning ---
    max_file_size: int = 64 * 1024 * 1024       # skip bigger files
    hash_chunk_size: int = 1024 * 1024
    scan_threads: int = 4
    follow_symlinks: bool = False
    scan_archives: bool = True
    archive_max_depth: int = 2
    archive_max_members: int = 5000             # per file, nested archives included
    archive_max_uncompressed: int = 256 * 1024 * 1024
    #: Names of files and folders to be left out wherever they are.  For the settings file
    #: only: what is left out because of it is named in the result of every scan.
    excluded_names: list[str] = field(default_factory=list)
    excluded_paths: list[str] = field(default_factory=list)
    #: SHA-256 of files the user has restored from quarantine, i.e. vouched for.
    #: Tied to the content: a file that changes in any way is judged again.
    trusted_files: list[str] = field(default_factory=list)
    priority_extensions: list[str] = field(default_factory=lambda: list(DEFAULT_PRIORITY_EXTENSIONS))
    use_scan_cache: bool = True

    # --- realtime protection ---
    #: Switched on with the window, as anybody would expect of an antivirus.
    realtime_enabled: bool = True
    realtime_paths: list[str] = field(default_factory=default_scan_roots)
    realtime_action: ActionKind = ActionKind.QUARANTINE
    realtime_debounce_ms: int = 400
    realtime_min_severity: str = "medium"       # act at or above this severity
    #: Bounded intake queue. On overflow the monitor drops and counts events
    #: rather than growing without limit under a filesystem flood.
    realtime_queue_size: int = 2048

    # --- behaviour monitoring ---
    behavior_enabled: bool = True
    #: What to do with a process that behaves like malware (HIGH or worse).
    #: Suspending stops the damage at once and can be undone if the alarm turns
    #: out to be false, which neither reporting nor killing can offer.
    behavior_action: ActionKind = ActionKind.SUSPEND_PROCESS
    behavior_window_sec: float = 20.0
    behavior_mass_ops_threshold: int = 25
    behavior_entropy_threshold: float = 7.2
    #: Process names exempt from the *bulk* rules only - a compiler, installer
    #: or archiver legitimately writes hundreds of files a second. Empty means
    #: "use the built-in list" (see realtime.behavior.BENIGN_PROCESS_NAMES).
    #: A name is trivially spoofed, so an allowlisted process is still not
    #: permitted to encrypt files in place or drop ransom notes.
    behavior_allowlist: list[str] = field(default_factory=list)
    #: Seconds before the same rule may fire again for the same actor.
    #: 0 means "use the per-rule defaults" (30-120 s depending on the rule).
    behavior_cooldown_sec: float = 0.0
    #: In-place high-entropy rewrites required before encrypt_in_place fires.
    behavior_encrypt_min_hits: int = 3
    # NOTE: there is deliberately no `behavior_min_severity` here. The floor for
    # killing a process is HIGH, raised further if realtime_min_severity is
    # stricter; exposing it as a setting could only lower that floor, and
    # terminating a process destroys the user's work in progress.
    procmon_enabled: bool = True
    procmon_interval_sec: float = 2.0
    #: Seconds a process gets to exit after SIGTERM before SIGKILL.
    kill_grace_sec: float = 1.5

    # --- threat intel ---
    # Feeds that serve data anonymously AND are safe to enable unattended,
    # verified against the live endpoints on 2026-11-14. This list is the
    # authoritative one - it must agree with each FeedSpec.enabled_by_default,
    # or the feed table in the GUI will describe a default that is not real.
    #
    # Deliberately NOT here:
    #   feodo_aggressive - 7607 addresses instead of 5, but it includes
    #     offline and historical C2 addresses, and an address that has since
    #     been reassigned to a legitimate service would be reported as a hit.
    #     One click in Settings turns it on; the description states the trade.
    #   malwarebazaar_recent / urlhaus_online / threatfox_recent - need a free
    #     key, so enabling them by default would only produce warnings on a fresh
    #     install.  Entering the key in the window switches them on.
    #   sslbl_ipblocklist - upstream deprecated it on 2025-01-03; it still
    #     answers 200 but the body is a header and zero addresses.
    #   sslbl_certs - TLS certificate fingerprints, not file hashes. They can
    #     never match file content, so they would only pollute the hash space.
    #   clamav_daily - large download, and Cloudflare blocks some egress.
    feeds_enabled: list[str] = field(
        default_factory=lambda: [
            "builtin",
            "github_curated",
            "feodo_ipblocklist",
        ]
    )
    #: Sources behind a key that the user has switched off although there was one.  Entering
    #: a key switches on what it opens, but not these.
    feeds_declined: list[str] = field(default_factory=list)
    feed_api_keys: dict[str, str] = field(default_factory=dict)
    feed_timeout_sec: float = 30.0
    feed_max_indicators: int = 400_000
    #: Keep the database fresh on its own, for as long as the window or the
    #: realtime command runs: at the start and then every so many hours.
    auto_update_on_start: bool = True
    update_interval_hours: float = 24.0

    # --- ui ---
    language: str = "pl"
    theme: str = "dark"

    @property
    def abuse_ch_key(self) -> str:
        """The free key that opens the sources of abuse.ch which need one."""
        return self.feed_api_keys.get("abuse.ch", "")

    @abuse_ch_key.setter
    def abuse_ch_key(self, value: str) -> None:
        if value.strip():
            self.feed_api_keys["abuse.ch"] = value.strip()
        else:
            self.feed_api_keys.pop("abuse.ch", None)

    # ------------------------------------------------------------------
    # Derived paths
    # ------------------------------------------------------------------
    def __post_init__(self) -> None:
        self.data_dir = Path(self.data_dir).expanduser()
        self.realtime_action = ActionKind(self.realtime_action)
        self.behavior_action = ActionKind(self.behavior_action)
        # What the file said when we last read or wrote it, to tell what has been changed
        # here from what has been changed there.
        self._known: dict[str, Any] | None = None
        self._stamp: tuple[int, ...] | None = None
        self._said: frozenset[str] = frozenset()       # settings this version of it gives
        #: What the user has to know about the file, if anything.
        self.notice = ""

    @property
    def config_path(self) -> Path:
        return self.data_dir / "config.json"

    @property
    def db_path(self) -> Path:
        """SQLite virus database."""
        return self.data_dir / "signatures.db"

    @property
    def quarantine_dir(self) -> Path:
        return self.data_dir / "quarantine"

    @property
    def quarantine_index(self) -> Path:
        return self.quarantine_dir / "index.json"

    @property
    def log_path(self) -> Path:
        return self.data_dir / "aegis.log"

    @property
    def cache_path(self) -> Path:
        return self.data_dir / "scan_cache.json"

    @property
    def feed_state_path(self) -> Path:
        """ETag / Last-Modified bookkeeping so feeds are not re-downloaded."""
        return self.data_dir / "feed_state.json"

    @property
    def history_path(self) -> Path:
        return self.data_dir / "history.json"

    def ensure_dirs(self) -> None:
        """Create the runtime directory tree with private permissions."""
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.quarantine_dir.mkdir(parents=True, exist_ok=True)
        for d in (self.data_dir, self.quarantine_dir):
            try:
                d.chmod(0o700)
            except OSError:
                pass

    # ------------------------------------------------------------------
    # Self-protection
    # ------------------------------------------------------------------
    def internal_paths(self) -> list[Path]:
        """Paths the engine must never scan or watch (prevents feedback loops)."""
        return [Path(os.path.realpath(self.data_dir))]

    def is_internal(self, path: str | os.PathLike[str]) -> bool:
        # Asked about every file, so it is worth doing without the comfort of Path.
        try:
            resolved = os.path.normcase(os.path.realpath(path))
            internal = [os.path.normcase(place) for place in self.internal_paths()]
        except OSError:
            return False
        return any(
            resolved == place or resolved.startswith(os.path.join(place, "")) for place in internal
        )

    def is_excluded(self, path: str | os.PathLike[str], below: str = "") -> bool:
        """Has the user asked not to look at *path*?

        *below* is where somebody has chosen to start.  Excluded names are compared
        with every part of the path under it - and with nothing above it, or a folder
        would be skipped for where it happens to be.  For the same reason
        a part of the system does not count if that is what was chosen, or if the
        choice lies in it.  What the user has excluded always counts.  Without *below*
        only places do, not names.
        """
        self.refresh()
        text = _plain(path)
        start = _plain(below) if below else None
        own, system = self._places()
        if any(_inside(text, place) for place in own):
            return True
        if not any(_inside(text, place) for place in MOUNT_POINTS) and any(
            _inside(text, place) and (start is None or not _inside(start, place))
            for place in system
        ):
            return True
        if start is None or not text.startswith(start + "/"):
            return False
        return not self._names().isdisjoint(text[len(start) + 1:].split("/"))

    @staticmethod
    def is_system_place(path: str | os.PathLike[str]) -> bool:
        """Is it one of those that nobody has to exclude, and everybody has been told about?"""
        return _plain(path) in SYSTEM_PLACES

    def exclusions(self) -> tuple[set[str], list[str]]:
        """``(names, absolute places)``; the lists in the settings mix both."""
        self.refresh()
        own, system = self._places()
        return self._names(), own + system

    def mount_points(self, place: str | os.PathLike[str]) -> list[str]:
        """What is to be looked at inside *place* although it is left out."""
        return [
            path for path in MOUNT_POINTS
            if _inside(path, _plain(place)) and os.path.isdir(path) and not self.is_excluded(path)
        ]

    def _names(self) -> set[str]:
        return {name for name in self.excluded_names if name and not name.startswith("/")}

    def _places(self) -> tuple[list[str], list[str]]:
        """Those the user has excluded, and parts of the system.

        The latter used to be on the list as well.  Whoever has taken one of them off it
        wants it looked at, and has left the others there.
        """
        absolute = [name for name in self.excluded_names if name.startswith("/")]
        own = [name.rstrip("/") for name in absolute if name not in SYSTEM_PLACES]
        own += [_plain(os.path.expanduser(str(path))) for path in self.excluded_paths if path]
        system = [name for name in absolute if name in SYSTEM_PLACES]
        return own, system or list(SYSTEM_PLACES)

    # ------------------------------------------------------------------
    # Decisions shared with other Aegis processes
    # ------------------------------------------------------------------
    def says(self, name: str) -> bool:
        """Is setting *name* in the file, and can it be used, at this very moment?

        If not, we go on with a default, or with what it was before the file was damaged.
        That is as good as we can do, but nobody has decided it, so nothing that belongs to
        the user may be deleted because of it.
        """
        self.refresh()
        return name in self._said

    def is_trusted(self, sha256: str) -> bool:
        """Has the user vouched for exactly this content, in whichever process?"""
        self.refresh()
        return bool(sha256) and sha256 in self.trusted_files

    def decide(self, name: str, *, add: Iterable[str] = (), drop: Iterable[str] = ()) -> bool:
        """Change a list that all processes go by; False if that is how it already was.

        The others hear about it with the next :meth:`save`.
        """
        with _MEMORY:
            self.refresh()
            before = list(getattr(self, name))
            self._follow(name, list(drop), list(add))
            return getattr(self, name) != before

    def refresh(self) -> None:
        """Take over what another process has decided since we last looked.

        That is, :data:`DECISIONS` and :data:`SOURCES`.  The scanner asks about every single
        file, so this costs one ``stat`` as long as nothing has changed.
        """
        try:
            stamp = _stamp(os.stat(self.config_path))
        except OSError:
            stamp = None
        if stamp == self._stamp:
            return
        with _MEMORY:
            self._said = frozenset()
            if stamp is not None:
                # Not being able to read it does not mean that anything was withdrawn.
                try:
                    stored, stamp = _read_settings(self.config_path)
                except OSError:
                    return                # perhaps next time
                except ValueError:
                    stored = None         # not before it changes again
                if stored is not None:
                    theirs = self.from_dict(stored).to_dict()
                    ours = self.to_dict()
                    known = self._known or self._defaults()
                    for name in (*DECISIONS, *SOURCES):
                        self._follow(name, ours[name], _merge(known[name], ours[name], theirs[name]))
                        known[name] = theirs[name]
                    self._known = known
                    self._said = frozenset(self._usable(stored))
            # Last, or somebody else asking right now would think that we are done.
            self._stamp = stamp

    def _follow(self, name: str, before: Any, after: Any) -> None:
        """Make the change from *before* to *after* to a setting in memory.

        In place, one item at a time: somebody may be adding another one at this moment.
        """
        value = getattr(self, name)
        if isinstance(value, list):
            for item in [item for item in value if item in before and item not in after]:
                value.remove(item)
            value.extend(item for item in after if item not in before and item not in value)
        elif isinstance(value, dict):
            for key in before.keys() - after.keys():
                value.pop(key, None)
            value.update({key: item for key, item in after.items() if before.get(key) != item})
        elif before != after:
            setattr(self, name, ActionKind(after) if isinstance(value, ActionKind) else after)

    def _defaults(self) -> dict[str, Any]:
        return type(self)(data_dir=self.data_dir).to_dict()

    # ------------------------------------------------------------------
    # Serialisation
    # ------------------------------------------------------------------
    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for f in fields(self):
            value = getattr(self, f.name)
            if isinstance(value, Path):
                value = str(value)
            elif isinstance(value, ActionKind):
                value = value.value
            elif isinstance(value, (list, dict)):
                value = value.copy()
            out[f.name] = value
        return out

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Config":
        """Build a configuration from stored settings.

        What cannot be used is replaced by its default, and nothing else is: a slip in a
        file edited by hand must neither break every scan nor cost the user the rest.
        """
        return cls(**cls._usable(data))

    @classmethod
    def _usable(cls, data: dict[str, Any]) -> dict[str, Any]:
        usable: dict[str, Any] = {}
        for f in fields(cls):
            read = _READERS.get(str(f.type))
            try:
                usable[f.name] = read(data[f.name]) if read is not None else data[f.name]
            except (KeyError, TypeError, ValueError, OverflowError):
                continue
        if usable.get("excluded_names") == _FORMER_EXCLUDED_NAMES:
            del usable["excluded_names"]
        return usable

    @classmethod
    def load(cls, path: str | os.PathLike[str] | None = None) -> "Config":
        """Load settings, falling back to defaults for whatever cannot be used."""
        cfg_path = Path(path).expanduser() if path else default_data_dir() / "config.json"
        try:
            stored, stamp = _read_settings(cfg_path)
        except FileNotFoundError:
            return cls(data_dir=cfg_path.parent)
        except (OSError, ValueError):
            cfg = cls(data_dir=cfg_path.parent)
            cfg.notice = (
                f"Nie da się odczytać ustawień z pliku {cfg_path}, więc obowiązują domyślne. "
                "Zaufane pliki, wykluczenia, źródła bazy wirusów i lista pilnowanych folderów "
                "wymagają sprawdzenia."
            )
            return cfg
        if not path or not isinstance(stored.get("data_dir"), str):
            stored["data_dir"] = str(cfg_path.parent)
        cfg = cls.from_dict(stored)
        cfg._known, cfg._stamp = cfg.to_dict(), stamp
        cfg._said = frozenset(cls._usable(stored))
        return cfg

    def save(self, path: str | os.PathLike[str] | None = None) -> Path:
        """Atomically persist what has been changed here.

        Settings that another process has changed since we last looked stay as it left
        them, and are taken over.  *path* is for a copy, which simply gets everything.
        """
        target = Path(path).expanduser() if path else self.config_path
        target.parent.mkdir(parents=True, exist_ok=True)
        shared = target == self.config_path
        with SharedLock(f"{target}.lock") if shared else nullcontext(), _MEMORY:
            stored: dict[str, Any] = {}
            mine = settings = self.to_dict()
            illegible = False
            if shared:
                try:
                    stored, _ = _read_settings(target)
                except FileNotFoundError:
                    pass
                except (ValueError, PermissionError):
                    illegible = True
                else:
                    known, theirs = self._known or self._defaults(), self.from_dict(stored).to_dict()
                    settings = {
                        name: _merge(known[name], value, theirs[name]) for name, value in mine.items()
                    }
                    settings["data_dir"] = mine["data_dir"]     # the same place, spelt differently
            # A default that nobody has decided on would pass for a decision as soon as it stood
            # there, and lists would be deleted because of it: see says().
            undecided = {"feeds_enabled"} if (
                shared and "feeds_enabled" not in self._usable(stored)
                and settings["feeds_enabled"] == self._defaults()["feeds_enabled"]
            ) else set()
            # What a newer version may have added is kept.
            written = {
                **stored, **{name: settings[name] for name in settings if name not in undecided}
            }
            # With escapes, because an excluded name need not be valid UTF-8.
            payload = json.dumps(written, indent=2)
            fd, tmp = tempfile.mkstemp(dir=str(target.parent), prefix=".cfg-", suffix=".tmp")
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(payload)
                    fh.flush()
                    stamp = _stamp(os.fstat(fh.fileno()))
                if illegible:
                    # Whoever made a slip while editing it will want to see what was there.
                    os.replace(target, f"{target}.broken")
                os.replace(tmp, target)
            finally:
                if os.path.exists(tmp):
                    os.unlink(tmp)
            if shared:
                for name, value in settings.items():
                    self._follow(name, mine[name], value)
                self._known, self._stamp = settings, stamp
                self._said = frozenset(self._usable(written))
                self.notice = ""
        return target
