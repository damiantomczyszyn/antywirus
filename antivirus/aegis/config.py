"""Persistent configuration for Aegis AV.

Everything the product writes at runtime lives under :attr:`Config.data_dir`
(``~/.aegis`` by default), so the product never pollutes the directories it
is asked to protect.
"""

from __future__ import annotations

import json
import math
import os
import sys
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any

from .models import ActionKind

__all__ = ["Config", "default_data_dir", "default_scan_roots"]

# Directory names that are pointless or dangerous to walk.
DEFAULT_EXCLUDED_NAMES: tuple[str, ...] = (
    "__pycache__", ".git", ".hg", ".svn", "node_modules", ".venv", "venv",
    ".mypy_cache", ".pytest_cache", ".ruff_cache", "site-packages",
    "/proc", "/sys", "/dev", "/run", "/snap",
)

# Extensions worth a deep look even when "fast mode" is on.
DEFAULT_PRIORITY_EXTENSIONS: tuple[str, ...] = (
    ".exe", ".dll", ".sys", ".scr", ".com", ".pif", ".cpl", ".ocx", ".drv",
    ".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf",
    ".hta", ".jar", ".py", ".sh", ".elf", ".so", ".bin", ".lnk",
    ".doc", ".docm", ".xls", ".xlsm", ".ppt", ".pptm", ".rtf", ".pdf",
    ".zip", ".rar", ".7z", ".gz", ".tar", ".iso", ".img", ".msi",
)


# --------------------------------------------------------------------------
# Reading stored settings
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


def _read_settings(path: Path) -> dict[str, Any]:
    with open(path, encoding="utf-8") as fh:
        try:
            data = json.load(fh)
        except RecursionError as exc:
            raise ValueError("nested without end") from exc
    if not isinstance(data, dict):
        raise ValueError("not a set of settings")
    return data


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
    excluded_names: list[str] = field(default_factory=lambda: list(DEFAULT_EXCLUDED_NAMES))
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
    #     install.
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
        return [self.data_dir.resolve()]

    def is_internal(self, path: str | os.PathLike[str]) -> bool:
        try:
            resolved = Path(path).resolve()
        except OSError:
            return False
        for internal in self.internal_paths():
            if resolved == internal or internal in resolved.parents:
                return True
        return False

    def is_excluded(self, path: str | os.PathLike[str], below: str = "") -> bool:
        """Has the user asked not to look at *path*?

        Names such as ``node_modules`` are compared with every part of the path under
        *below* - and with nothing above it, or a folder somebody explicitly chose
        would be skipped for where it happens to be.  Without *below* only places
        count, not names.
        """
        text = os.path.abspath(path).replace("\\", "/")
        names, places = self.exclusions()
        if any(text == place or text.startswith(place + "/") for place in places):
            return True
        if not below:
            return False
        start = os.path.abspath(below).replace("\\", "/").rstrip("/") + "/"
        return text.startswith(start) and not names.isdisjoint(text[len(start):].split("/"))

    def exclusions(self) -> tuple[set[str], list[str]]:
        """``(names, absolute places)``; the lists in the settings mix both."""
        names = {name for name in self.excluded_names if name and not name.startswith("/")}
        places = [name for name in self.excluded_names if name.startswith("/")]
        places += [os.path.abspath(os.path.expanduser(str(p))) for p in self.excluded_paths if p]
        return names, [place.replace("\\", "/").rstrip("/") for place in places]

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
            out[f.name] = value
        return out

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Config":
        """Build a configuration from stored settings.

        What cannot be used is replaced by its default, and nothing else is: a slip in a
        file edited by hand must neither break every scan nor cost the user the rest.
        """
        usable: dict[str, Any] = {}
        for f in fields(cls):
            read = _READERS.get(str(f.type))
            try:
                usable[f.name] = read(data[f.name]) if read is not None else data[f.name]
            except (KeyError, TypeError, ValueError):
                continue
        return cls(**usable)

    @classmethod
    def load(cls, path: str | os.PathLike[str] | None = None) -> "Config":
        """Load settings, falling back to defaults for whatever cannot be used."""
        cfg_path = Path(path).expanduser() if path else default_data_dir() / "config.json"
        try:
            stored = _read_settings(cfg_path)
        except (OSError, ValueError):
            return cls(data_dir=cfg_path.parent)
        if not path or not isinstance(stored.get("data_dir"), str):
            stored["data_dir"] = str(cfg_path.parent)
        return cls.from_dict(stored)

    def save(self, path: str | os.PathLike[str] | None = None) -> Path:
        """Atomically persist settings."""
        target = Path(path).expanduser() if path else self.config_path
        target.parent.mkdir(parents=True, exist_ok=True)
        # With escapes, because an excluded name need not be valid UTF-8.
        payload = json.dumps(self.to_dict(), indent=2)
        fd, tmp = tempfile.mkstemp(dir=str(target.parent), prefix=".cfg-", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(payload)
            os.replace(tmp, target)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)
        return target
