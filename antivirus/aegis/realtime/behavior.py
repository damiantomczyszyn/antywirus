"""Runtime behaviour correlation - catching malware by what it does.

The static engine (``aegis.core``) answers "have we seen this file before?".
This module answers a different question: "is something on this machine acting
like malware *right now*?".  It never looks at a file's identity, only at the
stream of :class:`~aegis.models.BehaviorEvent` observations produced by
:mod:`aegis.realtime.watcher` (filesystem) and :mod:`aegis.realtime.procmon`
(processes and sockets).

State model
-----------
Observations are grouped per *actor*: a pid, or the ``pid=None`` bucket for
events nobody could be found for.  The operating system does not say who changed
a file; :mod:`aegis.realtime.attribution` works that out, so on a system where
it can see other processes most events arrive with a pid.

Two time spans matter.  *Pace* (how many files in how many seconds) only means
something within ``config.behavior_window_sec``.  *Evidence* - a document turned
into noise, a note demanding payment - keeps its meaning far longer, so it is
remembered for :data:`EVIDENCE_TTL`; otherwise encrypting one file every ten
seconds would be enough to stay invisible.

False positives
---------------
A compiler, an installer, ``git clone``, ``unzip`` and a backup all write
hundreds of files in a few seconds - exactly the pace of ransomware.  So pace on
its own is deliberately worth little:

1. **What happened to the content decides.**  A document that no longer looks
   like a document counts; a new photo does not, however random its bytes are, and
   neither does a new file of pure noise.  Whether there was a document before is
   for the watcher to say (:mod:`aegis.realtime.documents`).
2. **Bulk rules need company.**  ``mass_file_modify``, ``mass_delete`` and
   ``self_propagation`` start with a low confidence and only gain weight when a
   specific rule agrees, and only one that is convincing by itself: several weak
   hints do not vouch for each other.  Each rule counts once, no matter how long it
   keeps firing or how many servers are asked: an hour-long backup is not more
   suspicious than a short one.
3. **Actor attribution.** Counters are per pid, so ten processes writing three
   files each never look like one process writing thirty.
4. **Name allowlist** (:data:`BENIGN_PROCESS_NAMES`, overridable in the config)
   silences the *bulk* rules for build tools, package managers and archivers
   installed in a system directory.  It never silences a specific rule: a name
   is trivially spoofed.

Every rule also has a per-actor cooldown, so one rampage produces a handful of
alerts instead of five hundred identical ones.
"""

from __future__ import annotations

import ipaddress
import math
import re
import statistics
import threading
import time
from collections import Counter, deque
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, NamedTuple

from ..config import Config
from ..engine.verdict import apply_to_process_verdict, count_pl
from ..events import EventBus, EventType
from ..models import (
    SCORE_BEHAVIOR_STRONG,
    SCORE_INTEL_NETWORK,
    SEVERITY_ORDER,
    BehaviorEvent,
    BehaviorKind,
    Detection,
    DetectionLayer,
    Indicator,
    ProcessVerdict,
    Severity,
)
from .attribution import ProcessInfo, describe_process, is_closed, wall_clock
from .filetypes import known_extension
from .formats import TEXT
from .swaps import JUST_MADE, Swaps, that_holds_all

if TYPE_CHECKING:  # pragma: no cover - import cycle / optional dependency
    from ..core.signatures import SignatureDB

__all__ = [
    "BehaviorEngine",
    "BEHAVIOR_RULES",
    "BENIGN_PROCESS_NAMES",
    "RANSOM_NOTE_LANGUAGE",
    "describe_threat",
    "parse_severity",
    "severity_at_least",
]


# --------------------------------------------------------------------------
# Rule catalogue
# --------------------------------------------------------------------------
RULE_MASS_FILE_MODIFY = "mass_file_modify"
RULE_ENCRYPT_IN_PLACE = "encrypt_in_place"
RULE_MASS_RENAME_EXTENSION = "mass_rename_extension"
RULE_RANSOM_NOTE = "ransom_note"
RULE_AUTOSTART_WRITE = "autostart_write"
RULE_SELF_PROPAGATION = "self_propagation"
RULE_MASS_DELETE = "mass_delete"
RULE_SHADOW_COPY_TAMPER = "shadow_copy_tamper"
RULE_BLOCKLISTED_CONNECTION = "blocklisted_connection"
RULE_BEACON_PATTERN = "beacon_pattern"
RULE_SCRIPT_SPAWN_CHAIN = "script_spawn_chain"
RULE_EXEC_FROM_TEMP = "exec_from_temp"

#: Scores sit inside ``SCORE_BEHAVIOR_WEAK..SCORE_BEHAVIOR_STRONG`` (18..55).
#: ``blocklisted_connection`` is the exception: its evidence comes from the
#: intel layer, so it carries ``SCORE_INTEL_NETWORK`` and
#: ``DetectionLayer.INTEL`` - which is what makes the cross-layer
#: corroboration bonus in :func:`aegis.engine.verdict.fuse` fire.
_SCORE_MEDIUM = 40.0
_SCORE_BULK_DELETE = 42.0
_SCORE_BEACON = 32.0
_SCORE_SPAWN_CHAIN = 30.0
_SCORE_AUTOSTART = 22.0
_SCORE_EXEC_TEMP = 20.0

BEHAVIOR_RULES: list[dict[str, Any]] = [
    {
        "id": RULE_MASS_FILE_MODIFY,
        "name": "Masowa modyfikacja plików",
        "description": (
            "Jeden proces zapisuje lub zmienia nazwy wielu plików w krótkim "
            "czasie - klasyczny kształt ransomware. Samodzielnie ma obniżoną "
            "pewność, bo tak samo wygląda kompilacja albo rozpakowanie archiwum."
        ),
        "score": SCORE_BEHAVIOR_STRONG,
    },
    {
        "id": RULE_ENCRYPT_IN_PLACE,
        "name": "Szyfrowanie plików w miejscu",
        "description": (
            "Dokumenty zamieniają się w szum: treść przestaje pasować do typu "
            "pliku albo jej losowość gwałtownie rośnie. Tak samo liczy się "
            "zastąpienie ich zerami, czymś zupełnie innym albo jedną i tą samą "
            "treścią, a także odebranie prawa do odczytu po zapisaniu. "
            "Najsilniejsza przesłanka ransomware; wymaga kilku różnych plików."
        ),
        "score": SCORE_BEHAVIOR_STRONG,
    },
    {
        "id": RULE_MASS_RENAME_EXTENSION,
        "name": "Masowa zmiana rozszerzenia",
        "description": (
            "Wiele zmian nazw zbiegających się do jednego, nieznanego "
            "rozszerzenia (np. .locked, .encrypted) - podpis okupu na dysku."
        ),
        "score": SCORE_BEHAVIOR_STRONG,
    },
    {
        "id": RULE_RANSOM_NOTE,
        "name": "List z żądaniem okupu",
        "description": (
            "Pliki o nazwach typu READ_ME.txt, HOW_TO_DECRYPT.html tworzone w "
            "wielu katalogach albo plik zawierający język żądania okupu."
        ),
        "score": SCORE_BEHAVIOR_STRONG,
    },
    {
        "id": RULE_AUTOSTART_WRITE,
        "name": "Zapis do autostartu",
        "description": (
            "Modyfikacja lokalizacji autostartu (usługa systemd, cron, "
            "~/.config/autostart, rejestr Run, LaunchAgents). Sama w sobie "
            "słaba: robi to też instalator i odtwarzanie kopii zapasowej."
        ),
        "score": _SCORE_AUTOSTART,
    },
    {
        "id": RULE_SELF_PROPAGATION,
        "name": "Samo-rozprzestrzenianie",
        "description": (
            "Ten sam program lub skrypt zapisywany do kilku różnych katalogów "
            "- robak kopiujący się po dysku."
        ),
        "score": _SCORE_MEDIUM,
    },
    {
        "id": RULE_MASS_DELETE,
        "name": "Masowe usuwanie plików",
        "description": (
            "Hurtowe usuwanie plików przez jeden proces - wiper albo sprzątanie "
            "po szyfrowaniu oryginałów. Samo w sobie słabe, chyba że usunięte "
            "dokumenty trafiły przedtem do jednego zaszyfrowanego pliku."
        ),
        "score": _SCORE_BULK_DELETE,
    },
    {
        "id": RULE_SHADOW_COPY_TAMPER,
        "name": "Niszczenie kopii zapasowych",
        "description": (
            "Polecenie usuwające kopie w tle lub wyłączające odzyskiwanie "
            "systemu (vssadmin delete shadows, wmic shadowcopy delete, "
            "bcdedit /set recoveryenabled no, wbadmin delete)."
        ),
        "score": SCORE_BEHAVIOR_STRONG,
    },
    {
        "id": RULE_BLOCKLISTED_CONNECTION,
        "name": "Połączenie z adresem z listy zagrożeń",
        "description": (
            "Proces łączy się z adresem IP z bazy wskaźników albo dostał w "
            "poleceniu adres WWW lub domenę, które w niej są. Zgłaszane w "
            "warstwie intel, więc uruchamia premię za zgodność warstw."
        ),
        "score": SCORE_INTEL_NETWORK,
    },
    {
        "id": RULE_BEACON_PATTERN,
        "name": "Regularny sygnał do C2",
        "description": (
            "Powtarzalne połączenia wychodzące do tego samego hosta w "
            "podejrzanie równych odstępach - tak wygląda beaconing do serwera "
            "zarządzającego, ale też komunikator czy poczta. Liczy się tylko "
            "razem z innymi przesłankami."
        ),
        "score": _SCORE_BEACON,
    },
    {
        "id": RULE_SCRIPT_SPAWN_CHAIN,
        "name": "Dokument uruchamia powłokę",
        "description": (
            "Proces pakietu biurowego lub hosta skryptów (winword, soffice, "
            "wscript, mshta) uruchamia powłokę albo interpreter - typowy "
            "łańcuch z makra w załączniku."
        ),
        "score": _SCORE_SPAWN_CHAIN,
    },
    {
        "id": RULE_EXEC_FROM_TEMP,
        "name": "Uruchomienie z katalogu tymczasowego",
        "description": (
            "Proces wystartował z katalogu tymczasowego lub z folderu pobranych "
            "plików. Samodzielnie poniżej progu alarmu."
        ),
        "score": _SCORE_EXEC_TEMP,
    },
]

_RULE_SCORES: dict[str, float] = {r["id"]: float(r["score"]) for r in BEHAVIOR_RULES}
_RULE_NAMES: dict[str, str] = {r["id"]: str(r["name"]) for r in BEHAVIOR_RULES}

#: ``Behav.<Rule>`` threat names, per the naming convention in the contract.
_THREAT_NAMES: dict[str, str] = {
    RULE_MASS_FILE_MODIFY: "Behav.MassFileModify",
    RULE_ENCRYPT_IN_PLACE: "Behav.EncryptInPlace",
    RULE_MASS_RENAME_EXTENSION: "Behav.MassRenameExtension",
    RULE_RANSOM_NOTE: "Behav.RansomNote",
    RULE_AUTOSTART_WRITE: "Behav.AutostartWrite",
    RULE_SELF_PROPAGATION: "Behav.SelfPropagation",
    RULE_MASS_DELETE: "Behav.MassDelete",
    RULE_SHADOW_COPY_TAMPER: "Behav.ShadowCopyTamper",
    RULE_BLOCKLISTED_CONNECTION: "Behav.BlocklistedConnection",
    RULE_BEACON_PATTERN: "Behav.BeaconPattern",
    RULE_SCRIPT_SPAWN_CHAIN: "Behav.ScriptSpawnChain",
    RULE_EXEC_FROM_TEMP: "Behav.ExecFromTemp",
}

#: Seconds before the same rule may fire again for the same actor.
_DEFAULT_COOLDOWN = 30.0
_RULE_COOLDOWN: dict[str, float] = {
    RULE_MASS_FILE_MODIFY: 30.0,
    RULE_ENCRYPT_IN_PLACE: 30.0,
    RULE_MASS_RENAME_EXTENSION: 30.0,
    RULE_RANSOM_NOTE: 60.0,
    RULE_AUTOSTART_WRITE: 60.0,
    RULE_SELF_PROPAGATION: 60.0,
    RULE_MASS_DELETE: 30.0,
    RULE_SHADOW_COPY_TAMPER: 120.0,
    RULE_BLOCKLISTED_CONNECTION: 60.0,
    RULE_BEACON_PATTERN: 120.0,
    RULE_SCRIPT_SPAWN_CHAIN: 60.0,
    RULE_EXEC_FROM_TEMP: 120.0,
}

#: Rules whose confidence grows with corroboration from the specific rules.
_CORROBORATION_SCALED = frozenset(
    {RULE_MASS_FILE_MODIFY, RULE_MASS_DELETE, RULE_SELF_PROPAGATION, RULE_AUTOSTART_WRITE}
)

#: Rules specific enough to corroborate a bulk rule - if they are sure of themselves.
#: Not among them: ``.bashrc`` and the same ``gradlew.bat`` in four projects are what any
#: restored backup of a home folder contains.
_CORROBORATORS = frozenset(
    {
        RULE_ENCRYPT_IN_PLACE,
        RULE_MASS_RENAME_EXTENSION,
        RULE_RANSOM_NOTE,
        RULE_SHADOW_COPY_TAMPER,
        RULE_BLOCKLISTED_CONNECTION,
    }
)
CONVINCING = 0.75

#: Rules the name allowlist is allowed to suppress.  Everything else stays
#: armed even for a "trusted" name, because the name proves nothing.
_ALLOWLISTABLE = frozenset(
    {
        RULE_MASS_FILE_MODIFY,
        RULE_MASS_DELETE,
        RULE_SELF_PROPAGATION,
        RULE_EXEC_FROM_TEMP,
        RULE_SCRIPT_SPAWN_CHAIN,
    }
)

# --------------------------------------------------------------------------
# Tunables.  The ones worth changing are read from the config first.
# --------------------------------------------------------------------------
#: How long specific evidence counts, in seconds.
EVIDENCE_TTL = 600.0
ENCRYPT_MIN_HITS = 3            # different documents turned into noise before firing
ENCRYPT_IS_MASS = 10            # this many are "mass" whatever the pace
ALIKE_MIN = 5                   # documents of different lengths that are one and the same now
ALIKE_TEXT_MIN_TYPES = 3        # types among those, if it is a text
RENAME_EXT_MIN = 5              # renames converging on one extension
RENAME_EXT_SHARE = 0.75         # share of renames that must agree
RENAMED_ONLY = 0.5              # new names on files that are otherwise fine are odd at most
NOTE_MIN_DIRS_STRONG = 2        # unambiguous note names (HOW_TO_DECRYPT...)
NOTE_MIN_DIRS_WEAK = 3          # ambiguous note names (READ_ME...)
NOTE_MIN_LANGUAGE_HITS = 3      # extortion phrases in the body
NOTE_SURE_LANGUAGE_HITS = 4     # this many leave no doubt
NOTE_MAX_SIZE = 64 * 1024       # ransom notes are short; articles about them are not
PROPAGATION_MIN_DIRS = 3
BEACON_MIN_SAMPLES = 5
BEACON_MIN_INTERVAL = 1.0       # seconds; faster than this is a burst, not a beacon
BEACON_MAX_CV = 0.25            # coefficient of variation of inter-arrival times
BLANK_ENTROPY = 1.0             # below this a file holds next to nothing
CLEARING_AWAY = 1.0             # seconds between the files of a folder being deleted
ALL_GONE = 2.0                  # when no more have been deleted for that long, that was it
CLOCKS_DIFFER = 60.0            # seconds between a change and the time stamp of the file
SIZE_STABLE_LOW = 0.75
SIZE_STABLE_HIGH = 1.35
SIZE_STABLE_SLACK = 512

_MAX_TRACKED = 4096             # per-deque cap, so one rampage cannot eat RAM
_MAX_ACTORS = 512
_MAX_EVIDENCE_PER_ACTOR = 32
_MAX_TOUCHED_PATHS = 256
_MAX_PATH_CACHE = 4096
_GC_EVERY = 256

#: Build tools, package managers and archivers: bulk file churn is their job.
BENIGN_PROCESS_NAMES: frozenset[str] = frozenset(
    {
        # compilers / build systems
        "gcc", "g++", "cc", "c++", "clang", "clang++", "ld", "as", "ar", "ranlib",
        "make", "gmake", "ninja", "cmake", "meson", "scons", "bazel", "msbuild",
        "rustc", "cargo", "go", "javac", "gradle", "gradlew", "mvn",
        "dotnet", "tsc", "webpack", "esbuild", "rollup", "vite", "sphinx-build",
        # package managers
        "npm", "yarn", "pnpm", "pip", "pip3", "poetry", "uv", "conda", "mamba",
        "apt", "apt-get", "aptitude", "dpkg", "rpm", "dnf", "yum", "zypper",
        "pacman", "snap", "snapd", "flatpak", "brew", "nix", "nix-build",
        # version control / sync / archives
        "git", "git-lfs", "hg", "svn", "bzr", "rsync", "rclone", "cp", "mv",
        "tar", "zip", "unzip", "gzip", "gunzip", "bzip2", "xz", "zstd", "7z",
        "7za", "unrar", "rar", "cpio", "dd", "cabextract", "msiexec",
        # editors / containers.  No interpreters here: "python3" says nothing
        # about what the script it runs is up to.
        "code", "codium", "vim", "nvim", "emacs", "subl", "idea",
        "docker", "dockerd", "containerd", "podman", "buildkitd", "runc",
        # system maintenance
        "systemd", "systemd-journald", "journalctl", "rsyslogd", "logrotate",
        "updatedb", "mandb", "fc-cache", "fontconfig", "ldconfig", "dracut",
        "mkinitramfs", "update-initramfs", "tracker-miner-fs", "baloo_file",
        # the product itself
        "aegis", "aegis-gui", "aegis-cli",
    }
)

#: Where a program has to live for its name to mean anything.  Everybody can
#: call a file ``make``; putting it into one of these takes an administrator.
#: With a script it is the script that counts, see :func:`_goes_by_its_name`.
_TRUSTED_LOCATIONS: tuple[str, ...] = (
    "/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/opt/", "/snap/", "/nix/",
    "/system/", "/applications/", "/library/", "c:/windows/", "c:/program files",
)

#: Extensions that are common enough that converging on them is not a signal.
_COMMON_EXTENSIONS: frozenset[str] = frozenset(
    {
        "", ".txt", ".md", ".rst", ".log", ".json", ".xml", ".yaml", ".yml",
        ".csv", ".ini", ".cfg", ".conf", ".toml", ".html", ".htm", ".css",
        ".js", ".ts", ".tsx", ".jsx", ".py", ".pyc", ".pyo", ".c", ".h", ".cpp",
        ".hpp", ".cc", ".java", ".class", ".go", ".rs", ".rb", ".php", ".sh",
        ".o", ".obj", ".a", ".so", ".dll", ".exe", ".lib", ".d", ".gcda", ".gcno",
        ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".pdf", ".rtf", ".odt",
        ".jpg", ".jpeg", ".png", ".gif", ".svg", ".webp", ".mp3", ".mp4", ".zip",
        ".tar", ".gz", ".bak", ".tmp", ".temp", ".swp", ".part", ".crdownload",
        ".lock", ".pid", ".db", ".sqlite", ".bin", ".dat", ".map", ".ico",
        # encrypting or signing a single file on purpose
        ".gpg", ".asc", ".sig", ".age", ".p7m",
    }
)

#: Names a file only has while it is being written.  Renaming away from one of
#: these is how downloads finish and how editors save, not an attack.
_TRANSIENT_EXTENSIONS: frozenset[str] = frozenset(
    {
        "", ".tmp", ".temp", ".part", ".partial", ".crdownload", ".download",
        ".swp", ".swx", ".new", ".bak", ".old", ".lock", ".pid",
    }
)

#: What a worm would copy around.  ``__init__.py`` or ``index.js`` in twenty
#: directories is just a source tree.
_PROGRAM_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".exe", ".dll", ".scr", ".com", ".pif", ".cpl", ".msi", ".jar", ".elf", ".run",
        ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".wsf", ".hta", ".lnk", ".sh",
    }
)

#: File extensions a ransom note plausibly uses (``README.md`` is developer
#: documentation, not extortion).
_NOTE_EXTENSIONS: frozenset[str] = frozenset(
    {"", ".txt", ".html", ".htm", ".hta", ".rtf", ".url", ".vbs", ".lnk", ".inf"}
)

#: Unambiguous ransom-note name shapes.
_NOTE_PATTERNS_STRONG: tuple[re.Pattern[str], ...] = (
    re.compile(r"decrypt"),
    re.compile(r"^how[\W_]{0,3}to"),
    re.compile(r"restore[\W_]{0,3}(my[\W_]{0,3})?files"),
    re.compile(r"recover[\W_]{0,3}(my[\W_]{0,3})?files"),
    re.compile(r"unlock[\W_]{0,3}(my[\W_]{0,3})?files"),
    re.compile(r"your[\W_]{0,3}files"),
    re.compile(r"ransom"),
    re.compile(r"odszyfr"),
    re.compile(r"okup"),
    re.compile(r"recovery[\W_]{0,3}(key|instruction)"),
)

#: Ambiguous shapes - ``README.txt`` lives in half the source trees on earth.
_NOTE_PATTERNS_WEAK: tuple[re.Pattern[str], ...] = (
    re.compile(r"read[\W_]{0,3}me"),
    re.compile(r"important[\W_]{0,3}(info|read)"),
    re.compile(r"attention"),
    re.compile(r"uwaga"),
)

#: Extortion language, English and Polish.  Several of these have to come together.
RANSOM_NOTE_LANGUAGE: tuple[str, ...] = (
    "your files have been encrypted",
    "all your files",
    "have been encrypted",
    "files are encrypted",
    "pay the ransom",
    "bitcoin",
    "btc wallet",
    "monero",
    "decryption key",
    "decrypt your files",
    "private key",
    "tor browser",
    "onion",
    "do not rename",
    "contact us",
    "twoje pliki",
    "zostaly zaszyfrowane",
    "zostały zaszyfrowane",
    "zaszyfrowane",
    "odszyfrowanie",
    "klucz prywatny",
    "zaplac",
    "zapłać",
    "okup",
)

#: Any page about cryptocurrencies is full of those words, and any cloud storage says that
#: "your files are encrypted".  Only an extortionist says that they *have been* encrypted
#: by somebody else, or on what terms they can be had back.
_NOTE_CLAIM = re.compile(
    r"\b(your|all|important|personal)\b[^.!?\n]{0,80}\bbeen\b[^.!?\n]{0,20}"
    r"\b(encrypted|locked|stolen)"
    r"|\bfiles\b[^.!?\n]{0,60}\b(no longer accessible|unavailable)"
    r"|\bonly (we|way|method|possible)\b[^.!?\n]{0,60}\b(decrypt|recover|restor|private key)"
    r"|\bdecrypt\b[^.!?\n]{0,60}\b(must|have to|need to) pay"
    r"|\b(must|have to|need to) pay\b[^.!?\n]{0,60}\b(bitcoin|btc|monero)"
    r"|\bransom\b|\bdecryptor\b|\bzosta[łl]\w*\W{1,3}zaszyfrowan|\bokup(u|em|ie|y|ów)?\b"
)

#: Shadow-copy / backup destruction.  Each entry is a set of substrings that
#: must all be present in the normalised command line.
_SHADOW_PATTERNS: tuple[tuple[str, ...], ...] = (
    ("vssadmin", "delete shadows"),
    ("vssadmin", "resize shadowstorage"),
    ("wmic", "shadowcopy delete"),
    ("bcdedit", "recoveryenabled no"),
    ("bcdedit", "bootstatuspolicy ignoreallfailures"),
    ("wbadmin", "delete"),
    ("win32_shadowcopy", "delete"),
)

#: Autostart locations, matched case-insensitively against the whole path.
_AUTOSTART_MARKERS: tuple[str, ...] = (
    "/.config/autostart/",
    "/.config/systemd/user/",
    "/etc/systemd/system/",
    "/etc/systemd/user/",
    "/lib/systemd/system/",
    "/etc/init.d/",
    "/etc/rc.local",
    "/etc/cron.d/",
    "/etc/cron.daily/",
    "/etc/cron.hourly/",
    "/etc/crontab",
    "/var/spool/cron/",
    "/.bashrc",
    "/.bash_profile",
    "/.profile",
    "/.zshrc",
    "/.xprofile",
    "/library/launchagents/",
    "/library/launchdaemons/",
    "\\start menu\\programs\\startup\\",
    "/start menu/programs/startup/",
    "\\currentversion\\run",
    "/currentversion/run",
    "\\windows\\system32\\tasks\\",
)

#: Temp / download locations an executable has no business living in.
_TEMP_MARKERS: tuple[str, ...] = (
    "/tmp/",
    "/var/tmp/",
    "/dev/shm/",
    "/private/var/folders/",
    "\\appdata\\local\\temp\\",
    "\\windows\\temp\\",
    "/downloads/",
    "/pobrane/",
    "/.cache/",
)

#: Parents that should never be spawning a shell.
_SCRIPT_PARENTS: frozenset[str] = frozenset(
    {
        "winword", "excel", "powerpnt", "outlook", "onenote", "msaccess",
        "visio", "mspub", "soffice", "soffice.bin", "libreoffice",
        "acrord32", "acrobat", "wscript", "cscript", "mshta", "hh",
        "eqnedt32", "msdt", "wordpad",
    }
)

#: Shells and LOLBins that such a parent typically reaches for.
_SHELL_CHILDREN: frozenset[str] = frozenset(
    {
        "cmd", "command", "powershell", "pwsh", "powershell_ise",
        "sh", "bash", "dash", "zsh", "ksh", "csh", "fish",
        "wscript", "cscript", "mshta", "rundll32", "regsvr32", "msiexec",
        "certutil", "bitsadmin", "curl", "wget", "python", "python3", "perl",
        "ruby", "node", "osascript", "schtasks", "at", "reg", "wmic",
    }
)

#: Programs that search in texts or show them.  Whoever gives one of these an address
#: is investigating, not going there.
_ONLY_LOOKING: frozenset[str] = frozenset(
    {
        "grep", "egrep", "fgrep", "rg", "ag", "sed", "awk", "gawk", "mawk", "jq", "echo",
        "printf", "less", "vi", "vim", "nvim", "nano", "emacs", "logger", "notify-send",
    }
)

#: Stands for "somewhere in the command" where a finding about a connection has a host.
_IN_COMMAND = "://"

_WS_RE = re.compile(r"\s+")

#: Rules fed by file changes, whose author can often only be inferred.
_FILE_RULES = frozenset(
    {
        RULE_MASS_FILE_MODIFY, RULE_ENCRYPT_IN_PLACE, RULE_MASS_RENAME_EXTENSION,
        RULE_RANSOM_NOTE, RULE_AUTOSTART_WRITE, RULE_SELF_PROPAGATION, RULE_MASS_DELETE,
    }
)

#: What becomes of documents, and how the user is told.
NOISE, WIPED, REPLACED, ALIKE, LOCKED = "noise", "wiped", "replaced", "alike", "locked"
_ENDS: dict[str, tuple[str, str, str]] = {
    NOISE: (
        "dokument zamieniony w szum", "dokumenty zamienione w szum",
        "dokumentów zamienionych w szum",
    ),
    WIPED: ("dokument wymazany", "dokumenty wymazane", "dokumentów wymazanych"),
    REPLACED: (
        "dokument zastąpiony czymś innym", "dokumenty zastąpione czymś innym",
        "dokumentów zastąpionych czymś innym",
    ),
    ALIKE: (
        "dokument zastąpiony tą samą treścią", "dokumenty zastąpione tą samą treścią",
        "dokumentów zastąpionych tą samą treścią",
    ),
    LOCKED: (
        "dokument, którego nie da się już odczytać",
        "dokumenty, których nie da się już odczytać",
        "dokumentów, których nie da się już odczytać",
    ),
}

#: Event kinds that count as "this actor wrote a file".
_FILE_WRITE_KINDS = frozenset(
    {
        BehaviorKind.FILE_CREATE,
        BehaviorKind.FILE_MODIFY,
        BehaviorKind.FILE_RENAME,
        BehaviorKind.AUTOSTART_WRITE,
    }
)


# --------------------------------------------------------------------------
# Small shared helpers (also imported by watcher.py / responder.py)
# --------------------------------------------------------------------------
def parse_severity(value: Any, default: Severity = Severity.MEDIUM) -> Severity:
    """Coerce a config string such as ``"medium"`` into a :class:`Severity`."""
    if isinstance(value, Severity):
        return value
    try:
        return Severity(str(value).strip().lower())
    except (ValueError, AttributeError):
        return default


def severity_at_least(value: Severity, floor: Severity) -> bool:
    """True when *value* is at least as severe as *floor*."""
    return SEVERITY_ORDER.get(value, 0) >= SEVERITY_ORDER.get(floor, 0)


def describe_threat(threat_name: str) -> str:
    """Name of a behavioural finding for people; other names stay as they are."""
    for rule, name in _THREAT_NAMES.items():
        if name == threat_name:
            return f"{_RULE_NAMES[rule].lower()} ({threat_name})"
    return threat_name


def _basename(path: str | None) -> str:
    if not path:
        return ""
    cleaned = path.replace("\\", "/").rstrip("/")
    return cleaned.rsplit("/", 1)[-1]


def _dirname(path: str | None) -> str:
    if not path:
        return ""
    cleaned = path.replace("\\", "/")
    if "/" not in cleaned:
        return ""
    return cleaned.rsplit("/", 1)[0] or "/"


def _extension(path: str | None) -> str:
    name = _basename(path)
    if "." not in name[1:]:
        return ""
    return "." + name.rsplit(".", 1)[-1].lower()


def _without_extension(path: str) -> str:
    extension = _extension(path)
    return path[: -len(extension)] if extension else path


def _is_usual(extension: str) -> bool:
    return extension in _COMMON_EXTENSIONS or bool(known_extension(f"x{extension}"))


def _norm_name(name: str | None) -> str:
    """Normalise a process name: basename, lowercase, no ``.exe``."""
    if not name:
        return ""
    base = _basename(name).lower()
    if base.endswith(".exe"):
        base = base[:-4]
    return base


def _normalise_cmdline(cmdline: str) -> str:
    return _WS_RE.sub(" ", (cmdline or "").replace('"', " ").replace("'", " ")).strip().lower()


def _looks_like_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


_HOME_NETWORKS = tuple(
    ipaddress.ip_network(net) for net in (
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fc00::/7", "fe80::/10",
    )
)


def _in_home_network(host: str) -> bool:
    """A device of one's own: a printer, a thermostat, the router.

    Asking those how they are at regular intervals is what home automation does all
    day, and hardly where anybody would put a command server.
    """
    try:
        address = ipaddress.ip_address(host.split("%", 1)[0])
    except ValueError:
        return host.endswith((".local", ".lan", ".home.arpa"))
    return any(address in network for network in _HOME_NETWORKS)


def _size_is_stable(old: int, new: int) -> bool:
    """True when a rewrite kept roughly the same size (encryption, not replacement)."""
    if old <= 0 or new <= 0:
        return False
    low = old * SIZE_STABLE_LOW - SIZE_STABLE_SLACK
    high = old * SIZE_STABLE_HIGH + SIZE_STABLE_SLACK
    return low <= new <= high


# --------------------------------------------------------------------------
# Per-actor state
# --------------------------------------------------------------------------
def _goes_by_its_name(pid: int | None, exe: str, created: float) -> bool:
    """Is this the installed program that its name says it is?"""
    from .programs import is_installed, is_interpreter

    info = describe_process(pid) if pid is not None else None
    if info is not None and created and abs(info.created - created) < 1.5 and (
        info.exe or is_closed(info.pid)
    ):
        return is_installed(info)
    # It has ended.  All that is left is where its executable was, and with an interpreter,
    # which runs whatever it is given, that says nothing.
    where = exe.replace("\\", "/").lower()
    return not where or where.startswith(_TRUSTED_LOCATIONS) and not is_interpreter(where)


@dataclass(slots=True)
class _ActorState:
    """What is known about one pid (or the unattributed bucket)."""

    pid: int | None
    process: str = ""
    cmdline: str = ""
    exe: str = ""
    created: float = 0.0            # when the process started, if anybody said
    first_seen: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)
    event_count: int = 0
    ended: bool = False
    genuine: bool | None = None     # is it the installed program of that name, once asked

    # pace: pruned to config.behavior_window_sec
    writes: deque[tuple[float, str]] = field(default_factory=lambda: deque(maxlen=_MAX_TRACKED))
    deletes: deque[tuple[float, str]] = field(default_factory=lambda: deque(maxlen=_MAX_TRACKED))
    propagation: deque[tuple[float, str, str]] = field(default_factory=lambda: deque(maxlen=_MAX_TRACKED))
    connects: dict[str, deque[float]] = field(default_factory=dict)

    # evidence: pruned to EVIDENCE_TTL.  Files, since when, and in some cases what else.
    ruined: dict[str, tuple[float, str]] = field(default_factory=dict)    # and what they became
    contents: dict[str, _Content] = field(default_factory=dict)     # documents written anew
    copies: dict[str, tuple[float, str]] = field(default_factory=dict)    # with encrypted copies
    replaced: dict[str, tuple[float, str]] = field(default_factory=dict)  # ... and nothing else
    renames: dict[str, tuple[float, str]] = field(default_factory=dict)   # with unknown extensions
    swaps: Swaps = field(default_factory=Swaps)                     # deleted, with other new files
    notes: deque[tuple[float, str, float]] = field(default_factory=lambda: deque(maxlen=256))

    touched_paths: dict[str, None] = field(default_factory=dict)
    evidence: dict[tuple[str, str], Detection] = field(default_factory=dict)
    cooldowns: dict[tuple[str, str], float] = field(default_factory=dict)

    @property
    def detections(self) -> list[Detection]:
        return list(self.evidence.values())

    @property
    def lost_documents(self) -> int:
        """Documents that are noise now, or gone with noise in their place."""
        return len(self.lost())

    def lost(self) -> list[str]:
        everything = [*self.ruined, *self.replaced, *self.swaps.lost()]
        return list(dict.fromkeys(everything))              # copied, wiped and deleted: still one

    def touch(self, path: str | None) -> None:
        if not path:
            return
        if path in self.touched_paths:
            return
        if len(self.touched_paths) >= _MAX_TOUCHED_PATHS:
            return
        self.touched_paths[path] = None


#: What an actor has done to files, by path.
_TABLES = ("ruined", "contents", "copies", "replaced", "renames")


class _Content(NamedTuple):
    """What a document holds since it was last written."""

    noted: float
    what: str
    length_before: int
    changed: float
    seen: bool                      # was whoever did it seen with it?


@dataclass(slots=True)
class _Made:
    """A file that did not exist before."""

    by: int | None
    changed: float                  # when it was last written to
    seen: bool = False              # was that one seen with it?
    used_up: bool = False           # an encrypted or compressed copy was made of it at once

    def is_by(self, pid: int | None) -> bool:
        return self.by is not None and self.by == pid


# --------------------------------------------------------------------------
# Engine
# --------------------------------------------------------------------------
class BehaviorEngine:
    """Correlates :class:`BehaviorEvent` observations into :class:`Detection`s.

    Thread-safe: the filesystem watcher and the process monitor feed it from
    two different threads, and the GUI reads :meth:`verdicts` from a third.
    """

    def __init__(
        self,
        config: Config,
        bus: EventBus | None = None,
        db: "SignatureDB | None" = None,
    ) -> None:
        self._config = config
        self._bus = bus
        self._db = db
        self._lock = threading.RLock()
        self._actors: dict[int | None, _ActorState] = {}
        self._proc_names: dict[int, str] = {}
        self._path_info: dict[str, tuple[int, float | None]] = {}
        self._path_order: deque[str] = deque()
        self._made: dict[str, _Made] = {}
        self._copy_of: dict[str, str] = {}                      # encrypted copy -> original
        self._contents: dict[str, None] = {}                    # that documents were given lately
        self._cleared = 0.0           # when an encrypted copy was last seen being deleted
        self._deleting: tuple[float, float] | None = None    # one document after the other
        self._losses: list[tuple[str, float, int | None, bool]] = []         # see losses()
        self._observed = 0
        self._fired = 0
        self._since_gc = 0
        self._latest = 0.0            # newest timestamp seen: the engine's clock

        allow = getattr(config, "behavior_allowlist", None)
        if allow:
            self._allowlist = frozenset(_norm_name(n) for n in allow)
        else:
            self._allowlist = BENIGN_PROCESS_NAMES

    # -- public API ------------------------------------------------------
    @property
    def config(self) -> Config:
        return self._config

    def rules(self) -> list[dict[str, Any]]:
        """The armed rule catalogue, for the GUI's "what is watching" table."""
        return [dict(rule) for rule in BEHAVIOR_RULES]

    def reset(self) -> None:
        with self._lock:
            self._actors.clear()
            self._made.clear()
            self._copy_of.clear()
            self._cleared = 0.0
            self._deleting = None
            self._losses.clear()
            self._proc_names.clear()
            self._path_info.clear()
            self._path_order.clear()
            self._latest = 0.0
            self._observed = 0
            self._fired = 0
            self._since_gc = 0

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                "actors": len(self._actors),
                "observed": self._observed,
                "detections": self._fired,
                "window_sec": float(self._config.behavior_window_sec),
                "rules": len(BEHAVIOR_RULES),
                "intel": self._db is not None,
            }

    def observe(self, event: BehaviorEvent) -> list[Detection]:
        """Ingest one observation; return the detections it newly triggered."""
        if not getattr(self._config, "behavior_enabled", True):
            return []
        if not isinstance(event, BehaviorEvent):  # defensive: never trust a producer
            return []

        with self._lock:
            self._observed += 1
            now = float(event.timestamp or time.time())
            self._latest = max(self._latest, now)
            state = self._state_for(event)
            state.last_seen = max(state.last_seen, now)
            state.event_count += 1
            self._prune(state, now)
            others = self._ingest(state, event, now)
            concerned = [state, *(actor for actor in others if actor is not state)]
            results = []
            for actor in concerned:
                news = self._evaluate(actor, event, now)
                if news:
                    self._fired += len(news)
                    self._rescore(actor)
                results.append((actor, news))
                self._note_losses(actor)
            self._since_gc += 1
            if self._since_gc >= _GC_EVERY:
                self._since_gc = 0
                self._gc(now)

        for actor, news in results:  # publish outside the lock: subscribers may be slow
            for det in news:
                self._publish(det, actor)
        return [det for _actor, news in results for det in news]

    def verdicts(
        self, min_severity: Severity = Severity.LOW, *, now: float | None = None
    ) -> list[ProcessVerdict]:
        """Current per-actor verdicts at or above *min_severity*, worst first.

        Evidence older than :data:`EVIDENCE_TTL` no longer counts.  *now*
        defaults to the time of the latest observation; a caller running on the
        real clock should pass it, so old alerts fade even when nothing happens.
        """
        floor = parse_severity(min_severity, Severity.LOW)
        out: list[ProcessVerdict] = []
        with self._lock:
            moment = self._latest if now is None else now
            for state in self._actors.values():
                self._expire(state, moment)
                if not state.evidence:
                    continue
                verdict = self._build_verdict(state)
                if severity_at_least(verdict.severity, floor):
                    out.append(verdict)
        out.sort(key=lambda v: v.score, reverse=True)
        return out

    def verdict_for(self, pid: int | None) -> ProcessVerdict | None:
        with self._lock:
            state = self._actors.get(pid)
            if state is None:
                return None
            self._expire(state, self._latest)
            return self._build_verdict(state)

    def adopt(
        self, who: ProcessInfo, since: float = 0.0, *, source: int | None = None
    ) -> None:
        """Put unattributed observations since then down to *who*.

        The author of a burst is usually found out a moment after it began.
        Without this, what happened before would stay with nobody, and the count
        would start from zero.  With *source* it is those put down to that process,
        which turned out to be part of the same program.
        """
        with self._lock:
            nobody = self._actors.get(source)
            if nobody is None or source == who.pid:
                return
            state = self._state_for(
                BehaviorEvent(
                    kind=BehaviorKind.FILE_MODIFY, pid=who.pid, process=who.name,
                    cmdline=who.cmdline, timestamp=self._latest or time.time(),
                    extra={
                        "exe": who.exe, "create_time": who.created,
                        "started": wall_clock(who.created),
                    },
                )
            )
            self._hand_over(nobody, state, since)
            self._note_losses(state)

    def disown(self, pid: int) -> None:
        """Take back what was only presumed to be the work of *pid*."""
        with self._lock:
            state = self._actors.get(pid)
            if state is None:
                return
            nobody = self._actors.setdefault(
                None, _ActorState(pid=None, first_seen=state.first_seen, last_seen=state.last_seen)
            )
            self._hand_over(state, nobody, 0.0)

    def _hand_over(self, source: _ActorState, target: _ActorState, since: float) -> None:
        """Move file observations, and what was concluded from them."""
        for name in ("writes", "deletes", "propagation", "notes"):
            mine, theirs = getattr(source, name), getattr(target, name)
            moved = [item for item in mine if item[0] >= since]
            if moved:
                merged = sorted([*moved, *theirs], key=lambda item: item[0])
                kept = [item for item in mine if item[0] < since]
                theirs.clear()
                theirs.extend(merged)
                mine.clear()
                mine.extend(kept)
        for name in _TABLES:
            mine, theirs = getattr(source, name), getattr(target, name)

            def when(entry: tuple[str, Any]) -> float:
                return entry[1][0] if isinstance(entry[1], tuple) else entry[1]

            moved = {path: stamp for path, stamp in mine.items() if when((path, stamp)) >= since}
            if moved:
                for path in moved:
                    del mine[path]
                    target.touch(path)
                # Kept in order of time, which is what pruning relies on.
                merged = dict(sorted({**moved, **theirs}.items(), key=when))
                theirs.clear()
                theirs.update(merged)
        for path in target.swaps.take_over(source.swaps, since):
            target.touch(path)
        exempt = _ALLOWLISTABLE if self._allowlisted(target) else frozenset()
        for key, detection in list(source.evidence.items()):
            if key[0] in _FILE_RULES - exempt and detection.timestamp >= since:
                del source.evidence[key]
                known = target.evidence.get(key)
                if known is None or known.weighted < detection.weighted:
                    detection.pid = target.pid
                    target.evidence[key] = detection
        self._rescore(target)

    def forget(self, pid: int | None) -> None:
        """The matter is settled: the process was ended, or the user dealt with it."""
        with self._lock:
            self._actors.pop(pid, None)

    def suspected_of_ruin(self) -> list[int]:
        """Processes that lost documents have been put down to."""
        with self._lock:
            return [
                pid for pid, state in self._actors.items()
                if pid is not None and state.lost_documents
            ]

    def lost_files(self, pid: int | None) -> list[str]:
        """Documents turned into noise by *pid*, or gone with noise in their place."""
        with self._lock:
            state = self._actors.get(pid)
            return state.lost() if state is not None else []

    def encrypted_copy(self, path: str) -> str | None:
        """The file that is taken for an encrypted copy of *path*, if there is one."""
        with self._lock:
            return next(
                (state.copies[path][1] for state in self._actors.values() if path in state.copies),
                None,
            )

    def spoiled(self, path: str, pid: int | None) -> bool:
        """Has *path* been recorded as a document turned into noise where it was?"""
        with self._lock:
            state = self._actors.get(pid)
            return state is not None and (
                path in state.ruined
                or _without_extension(path) in state.ruined             # renamed since then
            )

    def losses(self) -> list[tuple[str, float, int | None, bool]]:
        """Documents found to have been replaced by a copy since this was last asked: which
        one, when, by whom, and was that one seen with the copy?

        A copy by itself harms nobody, so this is not known before the original is gone.
        Nor is it before the fifth that all photos are being replaced by the same one.
        """
        with self._lock:
            found, self._losses = self._losses, []
            return found

    def _note_losses(self, state: _ActorState) -> None:
        self._losses += (
            (path, when, state.pid, seen) for path, when, seen in state.swaps.news()
        )
        del self._losses[:-_MAX_TRACKED]      # if nobody wants to know

    def look_back(self, now: float) -> None:
        """Has everything that has just been deleted gone into one encrypted file?

        While it goes on nothing can be said: sooner or later the lengths of the documents
        add up to that of any file.  And this only deserves a warning, as people do put
        away their documents like that.
        """
        with self._lock:
            if self._deleting is None or now - self._deleting[1] < ALL_GONE:
                return
            since, self._deleting = self._deleting[0], None
            actors = list(self._actors.values())
            gone = {
                path: length for actor in actors
                for path, length in actor.swaps.without_a_copy(since).items()
            }
            files = {path: length for a in actors for path, length in a.swaps.unexplained().items()}
            archive = that_holds_all(files, gone)
            author = next((actor for actor in actors if archive in actor.swaps), None)
            if archive is None or author is None:
                return
            author.cooldowns.pop((RULE_MASS_DELETE, ""), None)
            found = self._fire(
                author, RULE_MASS_DELETE, now, confidence=1.0, path=archive,
                detail=count_pl(
                    len(gone), "dokument usunięty", "dokumenty usunięte", "dokumentów usuniętych"
                ) + f"; najpewniej są już tylko w zaszyfrowanym pliku {_basename(archive)}",
            )
        if found is not None:
            self._publish(found, author)

    def is_circumstantial(self, verdict: ProcessVerdict) -> bool:
        """Does acting on *verdict* rest on an inference about who did it?

        Who changed a file is always inferred, more or less surely.  What is
        certain about a process are its own connections and commands, and what its
        program contains; if that is enough on its own, no test is needed.
        """
        if verdict.pid is None:
            return False
        certain = ProcessVerdict(
            pid=verdict.pid,
            detections=[d for d in verdict.detections if d.rule not in _FILE_RULES],
        )
        apply_to_process_verdict(certain)
        return not severity_at_least(certain.severity, Severity.HIGH)

    # -- state management ------------------------------------------------
    def _state_for(self, event: BehaviorEvent) -> _ActorState:
        pid = event.pid
        state = self._actors.get(pid)
        if state is not None and self._is_another_process(state, event):
            # The system hands old numbers out again.  Whatever the previous
            # owner did must not be held against (or get killed with) this one.
            del self._actors[pid]
            state = None
        if state is None:
            if len(self._actors) >= _MAX_ACTORS:
                self._evict_actor()
            state = _ActorState(
                pid=pid,
                first_seen=float(event.timestamp or time.time()),
                last_seen=float(event.timestamp or time.time()),
            )
            self._actors[pid] = state
        if event.process and not state.process:
            state.process = event.process
        if event.cmdline and not state.cmdline:
            state.cmdline = event.cmdline
        if not state.exe:
            state.exe = str(event.extra.get("exe") or "")
        if not state.created:
            state.created = float(event.extra.get("create_time") or 0.0)
        return state

    @staticmethod
    def _is_another_process(state: _ActorState, event: BehaviorEvent) -> bool:
        if state.pid is None or event.kind is BehaviorKind.PROCESS_STOP:
            return False
        if state.ended:
            return True
        # A start may be reported after the first file events of that process
        # were already attributed to it, so compare with when it was created.
        created = float(event.extra.get("started") or event.extra.get("create_time") or 0.0)
        return created > state.first_seen + 1.0

    def _evict_actor(self) -> None:
        """Drop the least interesting actor: oldest with no detections."""
        candidates = [s for s in self._actors.values() if not s.evidence and s.pid is not None]
        if not candidates:
            candidates = [s for s in self._actors.values() if s.pid is not None]
        if not candidates:
            return
        victim = min(candidates, key=lambda s: s.last_seen)
        self._actors.pop(victim.pid, None)

    def _gc(self, now: float) -> None:
        """Forget actors that have been quiet for ten windows and look clean."""
        idle = float(self._config.behavior_window_sec) * 10.0
        for state in list(self._actors.values()):
            self._expire(state, now)
            if state.pid is not None and not state.evidence and now - state.last_seen > idle:
                del self._actors[state.pid]
        for pid in [p for p in self._proc_names if p not in self._actors]:
            if len(self._proc_names) > _MAX_ACTORS * 4:
                self._proc_names.pop(pid, None)

    @staticmethod
    def _expire(state: _ActorState, now: float) -> None:
        """Drop evidence that is too old to say anything about the present."""
        cutoff = now - EVIDENCE_TTL
        for key in [k for k, d in state.evidence.items() if d.timestamp < cutoff]:
            del state.evidence[key]

    def _prune(self, state: _ActorState, now: float) -> None:
        """Drop everything that fell out of its time span."""
        cutoff = now - float(self._config.behavior_window_sec)
        for recent in (state.writes, state.deletes, state.propagation):
            while recent and recent[0][0] < cutoff:
                recent.popleft()

        cutoff = now - EVIDENCE_TTL
        while state.notes and state.notes[0][0] < cutoff:
            state.notes.popleft()
        for table in (getattr(state, name) for name in _TABLES):
            # Insertion order is time order, so only the front can be stale.
            while table:
                oldest = next(iter(table))
                stamp = table[oldest]
                when = stamp[0] if isinstance(stamp, tuple) else stamp
                if when >= cutoff and len(table) <= _MAX_TRACKED:
                    break
                del table[oldest]
        state.swaps.expire(cutoff, _MAX_TRACKED)

        # Beaconing needs a longer memory than the file-churn window.
        beacon_cutoff = now - self._beacon_window()
        for host in list(state.connects):
            dq = state.connects[host]
            while dq and dq[0] < beacon_cutoff:
                dq.popleft()
            if not dq:
                del state.connects[host]

    def _beacon_window(self) -> float:
        return max(float(self._config.behavior_window_sec) * 3.0, 60.0)

    def _remember_path(self, path: str, size: int, entropy: float | None) -> None:
        if path not in self._path_info:
            self._path_order.append(path)
            while len(self._path_order) > _MAX_PATH_CACHE:
                self._path_info.pop(self._path_order.popleft(), None)
        self._path_info[path] = (int(size), entropy)

    # -- ingestion -------------------------------------------------------
    def _ingest(
        self, state: _ActorState, event: BehaviorEvent, now: float
    ) -> list[_ActorState]:
        """Take note of what happened; return everybody whom that sheds new light on."""
        kind = event.kind
        path = event.path
        concerned: list[_ActorState] = []

        if event.pid is not None and event.process:
            self._proc_names[event.pid] = event.process

        if path:
            state.touch(path)

        if kind in _FILE_WRITE_KINDS:
            state.writes.append((now, path or ""))
            if path:
                if kind is BehaviorKind.FILE_RENAME and event.old_path:
                    state.touch(event.old_path)
                    self._follow_rename(state, event, now)
                self._note_making(state, event, now)
                if self._is_sound(event):
                    if not self._check_alike(state, event, now):
                        self._is_back(state, path)
                    if event.extra.get("locked_up"):     # nothing wrong with that by itself
                        concerned = self._check_copy(state, event, now)
                elif event.extra.get("emptied"):
                    concerned = self._check_deleted(state, event, now)     # as good as gone
                elif self._is_noise(event):
                    self._check_sealed(state, event, now)
                    self._check_alike(state, event, now)
                    concerned = self._check_copy(state, event, now)
            self._check_propagation(state, event, now)
            self._check_note(state, event, now)
            if path:
                self._remember_path(path, event.size, event.entropy)
        elif kind is BehaviorKind.FILE_DELETE:
            state.deletes.append((now, path or ""))
            if path:
                concerned = self._check_deleted(state, event, now)
        elif kind is BehaviorKind.NET_CONNECT:
            host = (event.remote_host or "").strip().lower()
            if host:
                state.connects.setdefault(host, deque(maxlen=256)).append(now)
        elif kind is BehaviorKind.PROCESS_STOP:
            state.ended = True
        return concerned

    # What the watcher has found out about a file is in ``event.extra``.  Whoever reports
    # less - a file has changed, and this is its entropy - gets the obvious assumptions.
    def _is_noise(self, event: BehaviorEvent) -> bool:
        noise = event.extra.get("noise")
        if noise is None:
            return (event.entropy or 0.0) >= float(self._config.behavior_entropy_threshold)
        return bool(noise)

    def _is_sound(self, event: BehaviorEvent) -> bool:
        if "sound" in event.extra:
            return event.extra["sound"] is True
        return bool(event.entropy) and not self._is_noise(event)

    def _follow_rename(self, state: _ActorState, event: BehaviorEvent, now: float) -> None:
        """Note a document being given an extension nobody knows."""
        old_path, path = event.old_path or "", event.path or ""
        known = self._path_info.pop(old_path, None)
        if known is not None and path not in self._path_info:
            self._remember_path(path, *known)
        made = self._made.pop(old_path, None)
        if made is not None and not event.extra.get("document"):
            self._made[path] = made           # what takes the place of a document is one
        # A copy or a new file of noise is still the work of whoever wrote it.
        original = self._copy_of.pop(old_path, None)
        if original not in (None, path):
            self._copy_of[path] = original
        for actor in self._actors.values():
            actor.swaps.renamed(old_path, path)
            for table in (actor.copies, actor.replaced):
                if original in table:
                    since, _copy = table.pop(original)
                    if original != path:      # it has not been put in its place
                        table[original] = (since, path)
        old, new = _extension(old_path), _extension(path)
        was_usual = _is_usual(old) and old not in _TRANSIENT_EXTENSIONS
        if new != old and was_usual and not _is_usual(new):
            state.renames.pop(old_path, None)
            state.renames[old_path] = (now, new)

    def _note_making(self, state: _ActorState, event: BehaviorEvent, now: float) -> None:
        """Remember who made a new file, and when it was last written to."""
        path = event.path or ""
        made = self._made.pop(path, None)
        if made is None and not event.extra.get("new", event.kind is BehaviorKind.FILE_CREATE):
            return
        maker = made.by if made is not None and made.by is not None else state.pid
        self._made[path] = _Made(
            maker, self._time_of(event, now), bool(event.extra.get("seen")),
        )
        if len(self._made) > _MAX_PATH_CACHE:
            del self._made[next(iter(self._made))]

    @staticmethod
    def _time_of(event: BehaviorEvent, now: float) -> float:
        """When it happened, by the time stamp of the file - unless its clock is not ours."""
        touched = float(event.extra.get("touched") or now)
        if event.kind is BehaviorKind.FILE_DELETE:
            return min(touched, now)         # there is no time stamp, that is what we know
        return touched if now - CLOCKS_DIFFER < touched <= now else now

    def _check_sealed(self, state: _ActorState, event: BehaviorEvent, now: float) -> None:
        """Record a document whose content has just turned into noise."""
        if not event.extra.get("document", event.kind is not BehaviorKind.FILE_CREATE):
            return                       # nothing was lost by adding a file, or finishing it
        path = event.path or ""
        became = next((end for end in (WIPED, REPLACED, LOCKED) if event.extra.get(end)), NOISE)
        if event.extra.get("fits_name") is not False and became is NOISE:
            # Nothing wrong with the content as such, so it takes a comparison
            # with what was there before.
            known = self._path_info.get(path, (None, None))
            size = event.extra.get("prev_size", known[0])
            before = event.extra.get("prev_entropy", known[1])
            if size is None or before is None or not _size_is_stable(int(size), int(event.size)):
                return
            # A file that was noise already has lost nothing by being rewritten
            # (password stores, disk images), and one that was all zeros was
            # only reserving space for a download.
            threshold = float(self._config.behavior_entropy_threshold)
            if not BLANK_ENTROPY <= float(before) < threshold - 0.8:
                return
        for actor in self._actors.values():
            actor.swaps.back(path)            # it had been moved away in between
        state.ruined.pop(path, None)
        state.ruined[path] = (now, became)

    def _check_alike(self, state: _ActorState, event: BehaviorEvent, now: float) -> bool:
        """Has this document become the same as many others that it used to differ from?

        If every photo has become the same photo, there is nothing wrong with any of them,
        and still they have all been destroyed.  With texts more is needed: in a repository
        dozens of short ones are alike, or are all put back to what they were at first.
        """
        path, what = event.path or "", f"{event.extra.get('begins')}/{event.size}"
        known = state.contents.pop(path, None)
        if known is not None and known.what == what:
            state.contents[path] = known._replace(noted=now)
            return state.ruined.get(path, (0.0, ""))[1] == ALIKE
        before = int(event.extra.get("length_before") or 0)
        if not event.extra.get("begins") or not event.extra.get("document") or not before:
            return False
        state.contents[path] = _Content(
            now, what, before, self._time_of(event, now), bool(event.extra.get("seen"))
        )
        if what not in self._contents:
            self._contents[what] = None
            if len(self._contents) > _MAX_PATH_CACHE:
                del self._contents[next(iter(self._contents))]
            return False
        alike = {
            other: content for other, content in state.contents.items()
            if content.what == what and content.length_before != event.size
        }
        if len({content.length_before for content in alike.values()}) < ALIKE_MIN or (
            event.extra.get("kind") == TEXT
            and len(set(map(_extension, alike))) < ALIKE_TEXT_MIN_TYPES
        ):
            return False
        for other, content in alike.items():
            if other not in state.ruined:
                state.ruined[other] = (now, ALIKE)
                self._losses.append((other, content.changed, state.pid, content.seen))
        return path in alike

    def _check_copy(
        self, state: _ActorState, event: BehaviorEvent, now: float
    ) -> list[_ActorState]:
        """Watch new files of noise, and pair them with what they replace.

        Much ransomware writes an encrypted copy and deletes the original, which
        amounts to a rename but is never reported as one.  An archive with a password,
        made of a single document and named after it, is such a copy as well.
        """
        path = event.path or ""
        if not event.extra.get("new", event.kind is BehaviorKind.FILE_CREATE):
            return []
        locked_up = event.extra.get("locked_up")         # in an archive with a password
        if locked_up and not event.extra.get("copy"):
            return []
        if event.extra.get("recognised", True) and event.extra.get("fits_name") is not False and (
            not locked_up
        ):
            return []
        if path in self._copy_of or any(path in actor.ruined for actor in self._actors.values()):
            return []                        # it is on record already
        # Whoever wrote it counts, not who gave it another name.
        author = next((a for a in self._actors.values() if path in a.swaps), state)
        original = event.extra.get("original") or _without_extension(path)
        since = float(event.extra.get("since") or now)
        if not event.extra.get(
            "copy", _extension(original) and _extension(path) not in _COMMON_EXTENSIONS
        ):
            author.swaps.written(
                path, now, since, self._time_of(event, now),
                int(event.extra.get("content") or event.size),
                seen=bool(event.extra.get("seen")),
            )
            return [author]
        author.swaps.forget(path)
        made = self._made.get(original)
        if made is not None and (
            made.is_by(author.pid) or abs(since - made.changed) < JUST_MADE
        ):
            # Compressing what has just been built looks like that, and so does encrypting
            # the dump of a database, which nobody needs any more afterwards.
            made.used_up = True
            return []
        # Whoever deleted it: that writes nothing, so often nobody can tell.
        gone = [actor.swaps.back(original) for actor in self._actors.values()]
        table = author.replaced if any(gone) else author.copies
        table.pop(original, None)
        table[original] = (now, path)
        if any(gone):
            self._note_loss(author, original, path, 0.0)
        self._copy_of[path] = original
        if len(self._copy_of) > _MAX_PATH_CACHE:
            del self._copy_of[next(iter(self._copy_of))]
        return [author]

    def _check_deleted(
        self, state: _ActorState, event: BehaviorEvent, now: float
    ) -> list[_ActorState]:
        """A document is gone.  Did somebody leave an encrypted copy of it?

        What counts is who made the copy.  A deletion writes nothing, so whose work it
        was is often unknown - and without a notification service every renaming looks
        like a new file and a deletion.
        """
        path = event.path or ""
        self._path_info.pop(path, None)
        made = self._made.pop(path, None)
        if self._was_a_copy(path, now):
            return []
        copied = [actor for actor in self._actors.values() if path in actor.copies]
        # If the copies are being deleted as well, somebody is merely clearing a folder.
        clearing = event.extra.get("copy_gone") or now - self._cleared < CLEARING_AWAY
        for actor in copied:
            _since, copy = actor.copies.pop(path)
            if clearing:
                self._copy_of.pop(copy, None)
            else:
                actor.replaced.pop(path, None)
                actor.replaced[path] = (now, copy)
                self._note_loss(actor, path, copy, self._time_of(event, now))
        if copied and not clearing:
            return copied
        own = made is not None and (made.used_up or made.is_by(state.pid))
        if event.extra.get("document", True) and known_extension(path) and not own:
            self._deleting = (self._deleting[0] if self._deleting else now, now)
            state.swaps.deleted(
                path, now, self._time_of(event, now),
                int(event.size or event.extra.get("prev_size") or 0),
                written=made.changed if made is not None else 0.0,
            )
        return []

    def _note_loss(self, author: _ActorState, original: str, copy: str, since: float) -> None:
        """Only the *copy* is left of it, which came about after *since*."""
        made = self._made.get(copy)
        self._losses.append((
            original, max(since, made.changed if made is not None else 0.0) or self._latest,
            author.pid, made is not None and made.seen,
        ))

    def _was_a_copy(self, path: str, now: float) -> bool:
        """The file that is gone: was it one of those taken for an encrypted copy?"""
        original = self._copy_of.pop(path, None)
        if original is not None:
            self._cleared = now
        found = original is not None
        for actor in self._actors.values():
            tables = (actor.copies, actor.replaced)
            gone = [table.pop(original, None) for table in tables] if original is not None else []
            if any([*gone, actor.swaps.forget(path)]):
                found = True
                self._reconsider(actor)
        return found

    def _is_back(self, state: _ActorState, path: str) -> None:
        """There is a proper document at this place, so nothing has been lost there.

        It may only have been caught half-written.  That clears whoever made the change, and
        nobody - but not somebody else, whose damage was repaired.  If a file from here was
        given an odd name, it was the old version being put aside, and no damage at all.
        """
        for actor in self._actors.values():
            tables, swapped = [actor.renames], False
            if actor is not state:
                actor.contents.pop(path, None)
            if actor is state or actor.pid is None:
                tables += [actor.ruined, actor.replaced]
                swapped = any([actor.swaps.back(path), actor.swaps.forget(path)])
            if any([table.pop(path, None) is not None for table in tables]) or swapped:
                self._reconsider(actor)

    def _reconsider(self, state: _ActorState) -> None:
        """Some of it was not what it looked like.  Is there still enough to go by?"""
        if state.lost_documents < self._min_encrypt_hits():
            state.evidence.pop((RULE_ENCRYPT_IN_PLACE, ""), None)
        if self._dominant_rename_extension(state)[0] is None:
            state.evidence.pop((RULE_MASS_RENAME_EXTENSION, ""), None)
        for detection in state.evidence.values():
            if detection.rule in _CORROBORATION_SCALED:
                detection.confidence = 0.0
            elif detection.rule == RULE_MASS_RENAME_EXTENSION and not state.lost_documents:
                detection.confidence = RENAMED_ONLY
        self._rescore(state)

    def _check_propagation(self, state: _ActorState, event: BehaviorEvent, now: float) -> None:
        name = _basename(event.path).lower()
        directory = _dirname(event.path)
        if not name or not directory:
            return
        if not event.extra.get("is_program") and _extension(name) not in _PROGRAM_EXTENSIONS:
            return
        content_hash = event.extra.get("content_hash")
        if content_hash:
            state.propagation.append((now, f"treść {str(content_hash)[:12]}", directory))
        state.propagation.append((now, f"nazwa {name}", directory))

    def _check_note(self, state: _ActorState, event: BehaviorEvent, now: float) -> None:
        name = _basename(event.path).lower()
        if not name or _extension(name) not in _NOTE_EXTENSIONS or event.size > NOTE_MAX_SIZE:
            return
        phrases = self._note_language_hits(event)
        if phrases >= NOTE_SURE_LANGUAGE_HITS:
            strength = 1.0
        elif any(p.search(name) for p in _NOTE_PATTERNS_STRONG) or phrases >= NOTE_MIN_LANGUAGE_HITS:
            strength = 0.7
        elif any(p.search(name) for p in _NOTE_PATTERNS_WEAK):
            strength = 0.3
        else:
            return
        state.notes.append((now, _dirname(event.path), strength))

    @staticmethod
    def _note_language_hits(event: BehaviorEvent) -> int:
        sample = event.extra.get("sample_text")
        if not isinstance(sample, str) or not sample:
            return 0
        lowered = sample.lower()
        hits = sum(1 for phrase in RANSOM_NOTE_LANGUAGE if phrase in lowered)
        return hits if hits >= NOTE_MIN_LANGUAGE_HITS and _NOTE_CLAIM.search(lowered) else 0

    # -- rule evaluation -------------------------------------------------
    def _evaluate(self, state: _ActorState, event: BehaviorEvent, now: float) -> list[Detection]:
        fired: list[Detection] = []
        threshold = max(1, int(self._config.behavior_mass_ops_threshold))

        # --- ransomware cluster, specific rules first so that the bulk rules
        # --- fire with corroboration already on the record.
        lost = state.lost()
        hits = len(lost)
        if state.swaps.doubtful and hits < self._min_encrypt_hits():
            self._reconsider(state)
        if hits >= self._min_encrypt_hits():
            det = self._fire(
                state,
                RULE_ENCRYPT_IN_PLACE,
                now,
                confidence=min(1.0, 0.6 + 0.12 * hits),
                detail=self._describe_loss(state, hits),
                path=lost[-1],
            )
            if det:
                fired.append(det)

        rename_ext, rename_count, rename_share = self._dominant_rename_extension(state)
        if rename_ext is not None:
            det = self._fire(
                state,
                RULE_MASS_RENAME_EXTENSION,
                now,
                confidence=0.9 if hits else RENAMED_ONLY,
                detail=(
                    count_pl(rename_count, "dokument dostał", "dokumenty dostały", "dokumentów dostało")
                    + f" nieznane rozszerzenie {rename_ext} ({rename_share * 100:.0f}% takich zmian)"
                ),
                path=event.path,
            )
            if det:
                fired.append(det)

        note_det = self._evaluate_note(state, now, event)
        if note_det:
            fired.append(note_det)

        # Only when the command is run: file changes carry the command line of
        # whoever made them, and that would repeat the alarm for each file.
        shadow = (
            self._matched_shadow_pattern(event)
            if event.kind is BehaviorKind.PROCESS_START else None
        )
        if shadow:
            det = self._fire(
                state,
                RULE_SHADOW_COPY_TAMPER,
                now,
                confidence=1.0,
                detail=f"polecenie niszczące kopie zapasowe: {shadow}",
                path=event.path,
            )
            if det:
                fired.append(det)

        prop_key, prop_dirs = (None, 0)
        if event.kind in _FILE_WRITE_KINDS:
            prop_key, prop_dirs = self._propagation_hit(state)
        if prop_key is not None:
            det = self._fire(
                state,
                RULE_SELF_PROPAGATION,
                now,
                confidence=max(0.7, self._scaled_confidence(state, RULE_SELF_PROPAGATION)),
                detail=(
                    f"ten sam program ({prop_key}) zapisany w {prop_dirs} różnych katalogach"
                ),
                path=event.path,
            )
            if det:
                fired.append(det)

        if self._is_autostart(event):
            det = self._fire(
                state,
                RULE_AUTOSTART_WRITE,
                now,
                confidence=max(0.6, self._scaled_confidence(state, RULE_AUTOSTART_WRITE)),
                detail=f"zapis do lokalizacji autostartu: {event.path}",
                path=event.path,
            )
            if det:
                fired.append(det)

        # --- bulk rules, deliberately last and confidence-scaled -------
        if len(state.writes) > threshold or hits >= ENCRYPT_IS_MASS:
            det = self._fire(
                state,
                RULE_MASS_FILE_MODIFY,
                now,
                confidence=self._scaled_confidence(state, RULE_MASS_FILE_MODIFY),
                detail=(
                    count_pl(
                        len(state.writes), "zapis/zmiana nazwy", "zapisy/zmiany nazw",
                        "zapisów/zmian nazw",
                    )
                    + f" w ciągu {self._config.behavior_window_sec:.0f} s (próg {threshold})"
                    if len(state.writes) > threshold
                    else count_pl(
                        hits, "zniszczony plik", "zniszczone pliki", "zniszczonych plików"
                    )
                    + f" w ciągu ostatnich {EVIDENCE_TTL / 60:.0f} min"
                ),
                path=event.path,
            )
            if det:
                fired.append(det)

        if len(state.deletes) > threshold:
            det = self._fire(
                state,
                RULE_MASS_DELETE,
                now,
                confidence=self._scaled_confidence(state, RULE_MASS_DELETE),
                detail=(
                    count_pl(len(state.deletes), "usunięcie", "usunięcia", "usunięć")
                    + f" w ciągu {self._config.behavior_window_sec:.0f} s (próg {threshold})"
                ),
                path=event.path,
            )
            if det:
                fired.append(det)

        # --- network and process rules ---------------------------------
        if event.kind is BehaviorKind.NET_CONNECT:
            det = self._evaluate_blocklist(state, event, now)
            if det:
                fired.append(det)
            det = self._evaluate_beacon(state, event, now)
            if det:
                fired.append(det)

        if event.kind is BehaviorKind.PROCESS_START:
            det = self._evaluate_command(state, event, now)
            if det:
                fired.append(det)

            parent = self._spawn_chain_parent(event)
            if parent:
                det = self._fire(
                    state,
                    RULE_SCRIPT_SPAWN_CHAIN,
                    now,
                    confidence=0.8,
                    detail=(
                        f"{parent} (PID {event.ppid}) uruchomił "
                        f"{_norm_name(event.process) or '?'}"
                    ),
                    path=event.path,
                )
                if det:
                    fired.append(det)

            temp_dir = self._temp_exec_marker(event)
            if temp_dir:
                det = self._fire(
                    state,
                    RULE_EXEC_FROM_TEMP,
                    now,
                    confidence=0.6,
                    detail=f"proces uruchomiony z {temp_dir}: {event.path}",
                    path=event.path,
                )
                if det:
                    fired.append(det)

        return fired

    @staticmethod
    def _describe_loss(state: _ActorState, hits: int) -> str:
        ends = Counter(became for _when, became in state.ruined.values())
        ends[NOISE] += hits - ends.total()                 # of the others there are only copies
        return ", ".join(count_pl(ends[end], *forms) for end, forms in _ENDS.items() if ends[end])

    def _min_encrypt_hits(self) -> int:
        return max(2, int(getattr(self._config, "behavior_encrypt_min_hits", ENCRYPT_MIN_HITS)))

    def _evaluate_note(
        self, state: _ActorState, now: float, event: BehaviorEvent
    ) -> Detection | None:
        if not state.notes:
            return None
        sure = max(strength for _, _, strength in state.notes)
        named_dirs = {d for _, d, strength in state.notes if strength >= 0.7}
        all_dirs = {d for _, d, _ in state.notes}
        if sure >= 1.0:
            detail = "treść pliku wygląda na żądanie okupu"
            confidence = 1.0
        elif len(named_dirs) >= NOTE_MIN_DIRS_STRONG:
            detail = f"listy z żądaniem okupu w {len(named_dirs)} katalogach"
            confidence = 0.9
        elif len(all_dirs) >= NOTE_MIN_DIRS_WEAK:
            # README.txt in many places is what every source archive looks like;
            # it means something only next to documents that stopped being ones.
            detail = f"pliki typu README/UWAGA utworzone w {len(all_dirs)} katalogach"
            confidence = 0.75 if state.lost_documents else 0.25
        else:
            return None
        return self._fire(
            state,
            RULE_RANSOM_NOTE,
            now,
            confidence=confidence,
            detail=detail,
            path=event.path,
        )

    def _dominant_rename_extension(self, state: _ActorState) -> tuple[str | None, int, float]:
        """The unknown extension that renames are converging on, if any."""
        total = len(state.renames) + len(state.replaced)
        if total < RENAME_EXT_MIN:
            return None, 0, 0.0
        counts: dict[str, int] = {}
        given = [ext for _, ext in state.renames.values()]
        given += [_extension(copy) for _, copy in state.replaced.values()]
        for ext in given:
            counts[ext] = counts.get(ext, 0) + 1
        ext, count = max(counts.items(), key=lambda kv: kv[1])
        share = count / total
        if count < RENAME_EXT_MIN or share < RENAME_EXT_SHARE:
            return None, 0, 0.0
        if ext in _COMMON_EXTENSIONS:
            return None, 0, 0.0  # a save storm converging on .docx is not an attack
        return ext, count, share

    def _propagation_hit(self, state: _ActorState) -> tuple[str | None, int]:
        if not state.propagation:
            return None, 0
        dirs: dict[str, set[str]] = {}
        for _, key, directory in state.propagation:
            dirs.setdefault(key, set()).add(directory)
        key, seen = max(dirs.items(), key=lambda kv: len(kv[1]))
        if len(seen) < PROPAGATION_MIN_DIRS:
            return None, 0
        return key, len(seen)

    def _is_autostart(self, event: BehaviorEvent) -> bool:
        if event.kind is BehaviorKind.AUTOSTART_WRITE:
            return True
        if event.kind not in (
            BehaviorKind.FILE_CREATE,
            BehaviorKind.FILE_MODIFY,
            BehaviorKind.FILE_RENAME,
        ):
            return False
        if not event.path:
            return False
        probe = event.path.replace("\\", "/").lower()
        normalised = event.path.lower()
        return any(
            marker in probe or marker in normalised
            for marker in _AUTOSTART_MARKERS
        )

    @staticmethod
    def _matched_shadow_pattern(event: BehaviorEvent) -> str | None:
        cmdline = _normalise_cmdline(event.cmdline)
        if not cmdline:
            return None
        for parts in _SHADOW_PATTERNS:
            if all(part in cmdline for part in parts):
                return " ".join(parts)
        return None

    def _spawn_chain_parent(self, event: BehaviorEvent) -> str | None:
        child = _norm_name(event.process) or _norm_name(event.path)
        if child not in _SHELL_CHILDREN:
            return None
        parent = _norm_name(
            event.extra.get("parent_name")
            or event.extra.get("parent")
            or (self._proc_names.get(event.ppid) if event.ppid is not None else None)
        )
        if parent and parent in _SCRIPT_PARENTS:
            return parent
        return None

    def _temp_exec_marker(self, event: BehaviorEvent) -> str | None:
        exe = event.path or event.extra.get("exe") or ""
        if not exe:
            return None
        if self._config.is_internal(exe):
            return None
        probe = exe.replace("\\", "/").lower()
        for marker in _TEMP_MARKERS:
            needle = marker.replace("\\", "/")
            if needle in probe:
                return marker
        return None

    def _evaluate_blocklist(
        self, state: _ActorState, event: BehaviorEvent, now: float
    ) -> Detection | None:
        host = (event.remote_host or "").strip()
        if not host or self._db is None:
            return None
        indicator = self._lookup_network(host, event.extra.get("url"))
        if indicator is None:
            return None
        port = f":{event.remote_port}" if event.remote_port else ""
        # Very likely the place its command named, so this takes the place of that.
        state.evidence.pop((RULE_BLOCKLISTED_CONNECTION, _IN_COMMAND), None)
        return self._fire(
            state,
            RULE_BLOCKLISTED_CONNECTION,
            now,
            confidence=1.0,
            detail=f"połączenie z {host}{port} - wskaźnik {indicator.kind}: {indicator.value}",
            path=event.path,
            layer=DetectionLayer.INTEL,
            score=SCORE_INTEL_NETWORK,
            threat_name=indicator.name or _THREAT_NAMES[RULE_BLOCKLISTED_CONNECTION],
            indicator=indicator,
            cooldown_key=host.lower(),
        )

    def _evaluate_command(
        self, state: _ActorState, event: BehaviorEvent, now: float
    ) -> Detection | None:
        """``curl http://...`` with a listed address counts like a connection to it.

        Connections are only seen by number, and we never look names up: the servers
        asked would be the attacker's own.  So a name on a list can only be met here,
        where somebody has written it down.

        However many a command holds, they are one finding, and none at all once the
        program was seen going to a listed number.  We cannot tell whether that is the
        same place, and somebody who clicked on a bad link must not lose the browser.
        """
        if self._db is None or "://" not in event.cmdline or (
            _norm_name(event.process) in _ONLY_LOOKING
            and _goes_by_its_name(state.pid, state.exe, state.created)
        ) or any(rule == RULE_BLOCKLISTED_CONNECTION for rule, _key in state.evidence):
            return None
        try:
            command = event.cmdline.encode("utf-8", "replace")
            listed = self._db.listed_addresses([command], hosts=True)
        except Exception:  # noqa: BLE001 - intel layer must not break realtime
            return None
        if not listed:
            return None
        address, indicator = listed[0]
        # One bad page says less about the rest of the site.  Enough for a warning, but
        # not to stop "git", in which the scanner always finds some little thing.
        only_the_site = "derived-from-url" in indicator.tags
        return self._fire(
            state,
            RULE_BLOCKLISTED_CONNECTION,
            now,
            confidence=0.8 if only_the_site else 1.0,
            detail=f"adres w poleceniu: {address} - wskaźnik {indicator.kind}: {indicator.value}",
            path=event.path,
            layer=DetectionLayer.INTEL,
            score=SCORE_INTEL_NETWORK,
            threat_name=indicator.name or _THREAT_NAMES[RULE_BLOCKLISTED_CONNECTION],
            indicator=indicator,
            cooldown_key=_IN_COMMAND,
        )

    def _lookup_network(self, host: str, url: Any = None) -> Indicator | None:
        """Ask the signature database; never let its failure stop monitoring."""
        if self._db is None:
            return None
        attempts: list[dict[str, Any]] = []
        if _looks_like_ip(host):
            attempts.append({"ip": host})
        else:
            attempts.append({"host": host})
        if isinstance(url, str) and url:
            attempts.append({"url": url})
        for kwargs in attempts:
            try:
                found = self._db.lookup_network(**kwargs)
            except Exception:  # noqa: BLE001 - intel layer must not break realtime
                return None
            if found is not None:
                return found
        return None

    def _evaluate_beacon(
        self, state: _ActorState, event: BehaviorEvent, now: float
    ) -> Detection | None:
        host = (event.remote_host or "").strip().lower()
        if _in_home_network(host):
            return None  # Home Assistant asking the thermostat how it is, again
        samples = state.connects.get(host)
        if not samples or len(samples) < BEACON_MIN_SAMPLES:
            return None
        stamps = list(samples)
        intervals = [b - a for a, b in zip(stamps, stamps[1:]) if b > a]
        if len(intervals) < BEACON_MIN_SAMPLES - 1:
            return None
        mean = statistics.fmean(intervals)
        if mean < BEACON_MIN_INTERVAL:
            return None  # a burst of connections is not a beacon
        stdev = statistics.pstdev(intervals) if len(intervals) > 1 else 0.0
        cv = stdev / mean if mean else math.inf
        if cv > BEACON_MAX_CV:
            return None
        return self._fire(
            state,
            RULE_BEACON_PATTERN,
            now,
            confidence=0.45,          # chat, mail and sync clients do the same
            detail=(
                count_pl(len(stamps), "połączenie", "połączenia", "połączeń")
                + f" do {host} co ~{mean:.1f} s "
                f"(odchylenie {stdev:.2f} s, zmienność {cv * 100:.0f}%)"
            ),
            path=event.path,
        )

    # -- detection plumbing ----------------------------------------------
    def _allowlisted(self, state: _ActorState) -> bool:
        if _norm_name(state.process) not in self._allowlist:
            return False
        if state.genuine is None:
            state.genuine = _goes_by_its_name(state.pid, state.exe, state.created)
        return state.genuine

    def _scaled_confidence(self, state: _ActorState, rule: str) -> float:
        """Confidence of a bulk rule, as a function of corroborating evidence."""
        convincing = {d.rule for d in state.evidence.values() if d.confidence >= CONVINCING}
        signals = len(convincing & _CORROBORATORS - {rule})
        if signals >= 2:
            return 1.0
        if signals == 1:
            return 0.8
        return 0.55

    def _fire(
        self,
        state: _ActorState,
        rule: str,
        now: float,
        *,
        confidence: float,
        detail: str,
        path: str | None = None,
        layer: DetectionLayer = DetectionLayer.BEHAVIOR,
        score: float | None = None,
        threat_name: str | None = None,
        indicator: Indicator | None = None,
        cooldown_key: str = "",
    ) -> Detection | None:
        """Put a finding on record; return it only when it is worth an alert.

        There is one piece of evidence per rule, renewed for as long as the rule
        keeps matching.  Appending a new one every time let a single weak rule
        add up to a HIGH verdict just by going on long enough.
        """
        if rule in _ALLOWLISTABLE and self._allowlisted(state):
            return None

        key = (rule, cooldown_key)
        previous = state.evidence.pop(key, None)
        if previous is not None:
            confidence = max(confidence, previous.confidence)
        detection = Detection(
            layer=layer,
            rule=rule,
            threat_name=threat_name or _THREAT_NAMES.get(rule, f"Behav.{rule}"),
            score=_RULE_SCORES[rule] if score is None else score,
            confidence=confidence,
            detail=detail,
            path=path,
            pid=state.pid,
            indicator=indicator,
            timestamp=now,
        )
        state.evidence[key] = detection
        if len(state.evidence) > _MAX_EVIDENCE_PER_ACTOR:
            weakest = min(state.evidence, key=lambda k: state.evidence[k].weighted)
            del state.evidence[weakest]

        last = state.cooldowns.get(key)
        cooldown = float(
            self._config.behavior_cooldown_sec or _RULE_COOLDOWN.get(rule, _DEFAULT_COOLDOWN)
        )
        if last is not None and now - last < cooldown:
            return None
        state.cooldowns[key] = now
        if len(state.cooldowns) > 512:  # pathological host churn
            for stale in [k for k, t in state.cooldowns.items() if now - t > cooldown * 4][:256]:
                state.cooldowns.pop(stale, None)
        return detection

    def _rescore(self, state: _ActorState) -> None:
        """Raise the confidence of bulk detections once corroboration arrives.

        A ``mass_file_modify`` recorded before the entropy rewrites were
        visible would otherwise stay stuck at its initial low confidence, and
        the actor would never cross the response threshold even though the
        evidence is now overwhelming.
        """
        for det in state.evidence.values():
            if det.rule not in _CORROBORATION_SCALED:
                continue
            scaled = self._scaled_confidence(state, det.rule)
            floor = 0.6 if det.rule == RULE_AUTOSTART_WRITE else 0.0
            floor = max(floor, 0.7 if det.rule == RULE_SELF_PROPAGATION else 0.0)
            det.confidence = max(det.confidence, scaled, floor)

    def _build_verdict(self, state: _ActorState) -> ProcessVerdict:
        verdict = ProcessVerdict(
            pid=state.pid,
            process=state.process,
            cmdline=state.cmdline,
            detections=state.detections,
            event_count=state.event_count,
            first_seen=state.first_seen,
            last_seen=state.last_seen,
            touched_paths=list(state.touched_paths),
            created=state.created,
        )
        return apply_to_process_verdict(verdict)

    def _publish(self, detection: Detection, state: _ActorState) -> None:
        if self._bus is None:
            return
        if (
            detection.rule in (RULE_MASS_FILE_MODIFY, RULE_MASS_DELETE)
            and detection.confidence < 0.7
        ):
            # Unpacking an archive does as much.  On record, but not worth an alarm
            # until something else speaks against the program, too.
            return
        who = f"PID {state.pid}" if state.pid is not None else "nieprzypisany"
        name = _RULE_NAMES.get(detection.rule, detection.rule)
        process = state.process or "?"
        try:
            self._bus.publish(
                EventType.BEHAVIOR_ALERT,
                f"Behawior: {name} ({who}, {process}) - {detection.detail}",
                level="warning",
                rule=detection.rule,
                pid=state.pid,
                process=state.process,
                score=detection.score,
                confidence=detection.confidence,
                threat_name=detection.threat_name,
                layer=detection.layer.value,
                detection=detection.to_dict(),
            )
        except Exception:  # noqa: BLE001 - the bus is best effort
            pass
