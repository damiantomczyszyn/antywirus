"""Which file is a process actually running?

For a native program that is its executable.  For ``python3 zly.py`` it is not:
the interpreter belongs to the system and is as innocent as it gets, the script
is what matters - both for judging it and for putting it away afterwards.
"""

from __future__ import annotations

import hashlib
import os
import re
from collections.abc import Iterator
from functools import lru_cache
from itertools import islice

from ..core.helpers import LAUNCHER
from . import drives
from .attribution import ProcessInfo

__all__ = [
    "copies_in", "could_ruin_files", "file_of", "fingerprint", "identity_of", "is_installed",
    "is_interpreter", "is_system_file", "is_terminal", "is_tool", "name_of", "program_of",
    "script_not_found", "title_of",
]

_INTERPRETER = re.compile(
    r"(python|pypy|perl|ruby|node|nodejs|deno|bun|php|lua|java|javaw|dotnet|mono|bash|dash|sh|"
    r"zsh|ksh|fish|busybox|powershell|pwsh|cmd|wscript|cscript|mshta)w?[\d.]*(\.exe)?",
    re.IGNORECASE,
)

#: Single-letter options, by interpreter: those followed by code instead of a file,
#: and those followed by a value of their own.  The same letter means something else
#: to each: ``bash -e`` stops at errors, ``perl -e`` runs what comes next.
_LETTERS = tuple(
    (re.compile(names), frozenset(code), frozenset(value))
    for names, code, value in (
        (r"python|pypy", "c", "WX"),
        (r"perl", "eE", "IM"),
        (r"ruby", "e", "Ir"),
        (r"node|nodejs|deno|bun", "ep", "r"),
        (r"php", "r", "dcz"),
        (r"lua", "e", "l"),
        (r"bash|dash|sh|zsh|ksh|fish|busybox", "c", "oO"),
    )
)
#: Those that take code in the same word: ``python -cprint(1)``, but not ``sh -ce ...``.
_CODE_RIGHT_HERE = frozenset({"python", "pypy", "perl", "ruby", "php", "lua"})
#: The same for options spelled out.
_WORDS_CODE = frozenset({"--eval", "--print", "--run", "--command"})
_WORDS_VALUE = frozenset({
    "--require", "--import", "--loader", "--rcfile", "--init-file", "--define",
    "-cp", "-classpath", "--class-path", "--module-path",
})
#: PowerShell takes any unambiguous beginning of these, in any case.
_POWERSHELL_CODE = ("command", "encodedcommand", "ec")
_POWERSHELL_VALUE = (
    "executionpolicy", "ep", "windowstyle", "version", "inputformat", "outputformat",
    "configurationname", "psconsolefile", "workingdirectory",
)

#: Installed programs that ruin files when told to.  Ransomware likes to make do
#: with what it finds on the machine.
_TOOLS = re.compile(
    r"(openssl|gpg2?|gpg-agent|age|rage|ccrypt|aescrypt|mcrypt|veracrypt|cryptomator|"
    r"7z[ar]?|7zz|zip|rar|tar|bsdtar|gzip|pigz|bzip2|xz|zstd|lz4|"
    r"cp|mv|rm|dd|shred|srm|wipe|sed|tee|install|rsync|rclone|find|xargs|parallel|git|"
    r"wine(64)?(-preloader)?|cipher|robocopy|xcopy|certutil|format)(\.exe)?",
    re.IGNORECASE,
)

#: Bigger programs are told apart by where they are.  Applications built on Electron all
#: come with the very same one, 150 MB of it, and have nothing else in common.
_RUNTIME_SIZE = 64 << 20
#: Copies are looked for among so many files of a folder.
_MOST_ENTRIES = 5000

_SYSTEM = ("/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/opt/", "/snap/", "/nix/", "/etc/",
           "/system/", "/library/", "/applications/", "c:/windows/", "c:/program files")


def is_system_file(path: str) -> bool:
    """Installed where only an administrator can write."""
    return os.path.abspath(path).replace("\\", "/").lower().startswith(_SYSTEM)


def is_interpreter(path: str) -> bool:
    """Does it run whatever it is given?  Then what matters is that."""
    name = os.path.basename(path.replace("\\", "/")).removesuffix(" (deleted)")
    return _INTERPRETER.fullmatch(name) is not None


def is_installed(info: ProcessInfo) -> bool:
    """Has an administrator put there what this process is running?

    With a script the question is not where its interpreter lies.  The system calls the
    process by the name of the script, so anybody's own ``pipewire`` or ``make`` goes by
    the same name as the real one, and by the same executable as every other script.
    """
    program = program_of(info) if info.exe else None       # anybody can say who he is
    if program is None and not is_interpreter(info.exe):
        program = info.exe.removesuffix(" (deleted)")      # an update has replaced it
    return bool(program) and is_system_file(program)


def is_tool(info: ProcessInfo) -> bool:
    """One of those that ruin files if they are told to."""
    program = program_of(info) or ""
    return is_system_file(program) and _is_tool(program) if program else False


def _is_tool(program: str) -> bool:
    return _TOOLS.fullmatch(os.path.basename(program.replace("\\", "/"))) is not None


def could_ruin_files(info: ProcessInfo) -> bool:
    """Is it conceivable that this process is destroying documents?

    Whatever somebody brought along, code handed to an interpreter, and tools that
    do as they are told.  Installed scripts as well: ``pip`` and ``pytest`` are there to run
    what others have written, within their own process.  Not the rest of what is installed:
    a browser, a database or the display server may well write as much as the culprit
    does, but blaming one of those by mistake would do more damage than most malware.
    """
    if not info.exe:
        return True                           # nobody knows what it is
    program = program_of(info)
    if program == str(LAUNCHER):
        return False                          # looks into files for us, or for another Aegis
    return (
        program is None
        or not is_system_file(program)
        or is_interpreter(info.exe)
        or _is_tool(program)
    )


def program_of(info: ProcessInfo) -> str | None:
    """Path of the program or script behind a process, or ``None``."""
    return _file_or_code(info)[0]


def file_of(info: ProcessInfo) -> str | None:
    """What the user has to get rid of: that program, or the AppImage it is a part of."""
    path = program_of(info)
    return path and (drives.image_of(path) or path)


def name_of(info: ProcessInfo) -> str:
    """What to call a process in front of people: never just "python3", which is innocent."""
    path, code = _file_or_code(info)
    if path is None and os.path.isabs(code) and "\n" not in code:
        path = code                          # it is not there any more
    if path is not None:
        return title_of(path)
    return f"{info.name} -c …" if code else info.name


def title_of(path: str) -> str:
    """What to call the program in that file.  With ``python3 -m`` its folder has the name."""
    folder, name = os.path.split(path)
    return os.path.basename(folder) or name if name == "__main__.py" else name


def is_terminal(info: ProcessInfo) -> bool:
    """An interpreter without a script or code: somebody is typing, or did so once."""
    return is_interpreter(info.exe) and _file_or_code(info) == (None, "")


def script_not_found(info: ProcessInfo) -> str:
    """Where the script should be that this process was started with, but is not."""
    path, code = _file_or_code(info)
    if path is not None or not code:
        return ""
    folder = info.began or info.cwd or os.sep
    return code if any(code == os.path.join(folder, word) for word in info.argv[1:]) else ""


def identity_of(info: ProcessInfo) -> str | None:
    """The same for processes that run the same program, whoever started them.

    Malware multiplies, and nothing but the program itself ties its copies together:
    they need not have a common parent, and may have files of their own.  ``None`` if
    there is nothing to go by, and for what is installed: two people using the same
    shell are not up to the same thing.
    """
    path, code = _file_or_code(info)
    if path is not None:
        return None if is_system_file(path) else fingerprint(path)
    return f"{info.exe} {code}" if code else None


def fingerprint(path: str) -> str:
    """The same for files with the same program in them, and the path if that is not clear.

    Without reading hundreds of megabytes.
    """
    try:
        stat = os.stat(path)
        if stat.st_size > _RUNTIME_SIZE:
            return path
        return _read_fingerprint(path, stat.st_ino, stat.st_size, stat.st_mtime_ns)
    except OSError:
        return path                          # gone, or not for us to read


def copies_in(folder: str, content: str) -> list[str]:
    """Files right in *folder* with exactly that program in them, see :func:`fingerprint`."""
    size = content.partition(":")[0]
    found = []
    if size.isdigit():
        try:
            with os.scandir(folder) as entries:
                for entry in islice(entries, _MOST_ENTRIES):
                    if (
                        entry.is_file(follow_symlinks=False)
                        and entry.stat(follow_symlinks=False).st_size == int(size)
                        and fingerprint(entry.path) == content
                    ):
                        found.append(entry.path)
        except OSError:
            pass
    return found


@lru_cache(maxsize=256)
def _read_fingerprint(path: str, _inode: int, size: int, _changed: int) -> str:
    part = 1 << 16
    with open(path, "rb") as fh:
        digest = hashlib.sha256(fh.read(part))
        if size > part:
            fh.seek(max(part, size - part))
            digest.update(fh.read(part))
    return f"{size}:{digest.hexdigest()}"


def _file_or_code(info: ProcessInfo) -> tuple[str | None, str]:
    """The file a process runs, or else what its interpreter was given instead.

    Which is code, or a script that is not there any more: some delete themselves.
    """
    exe = info.exe.removesuffix(" (deleted)")
    name = os.path.basename(exe.replace("\\", "/")) or info.name
    if not exe and info.argv and not is_interpreter(name):
        name = os.path.basename(info.argv[0])               # a script goes by its own name
    if not _INTERPRETER.fullmatch(name):
        if exe and os.path.isfile(exe):
            return exe, ""
        return None, exe if exe and not is_system_file(exe) else ""

    def existing(path: str) -> str | None:
        path = path.strip('"')
        if info.script and os.path.basename(path) == os.path.basename(info.script):
            return info.script
        # A name refers to where it was started, wherever it has gone since.
        for folder in dict.fromkeys((info.began, info.cwd or os.sep)):
            full = os.path.normpath(os.path.join(folder, path)) if folder else ""
            if path and full and os.path.isfile(full):
                return full
        return None

    interpreter = re.split(r"[\d.]", name.lower())[0]
    arguments = iter(info.argv[1:])
    if interpreter in ("powershell", "pwsh"):
        script, code = _powershell(arguments)
        return existing(script), code
    if interpreter in ("cmd", "wscript", "cscript", "mshta"):
        # Options start with a slash there: cmd /c zly.bat, wscript //B zly.vbs
        script = next((found for word in arguments if (found := existing(word))), None)
        told = script is None and any(word.lower() in ("/c", "/k") for word in info.argv[1:])
        return script, " ".join(info.argv[1:]) if told else ""
    if interpreter == "dotnet":
        # Everything else it is told to do concerns the development kit.
        return next(
            (
                found for word in arguments
                if word.lower().endswith((".dll", ".exe")) and (found := existing(word))
            ),
            None,
        ), ""
    if interpreter in ("java", "javaw"):
        for argument in arguments:
            if argument == "-jar":
                return existing(next(arguments, "")), ""
            if argument in _WORDS_VALUE:
                next(arguments, "")
            elif not argument.startswith("-"):
                return existing(argument), ""
        return None, ""

    code, value = next(
        ((code, value) for names, code, value in _LETTERS if names.fullmatch(interpreter)),
        (frozenset(), frozenset()),
    )
    for argument in arguments:
        if argument[:1] not in ("-", "+") or argument == "-":
            script = existing(argument)
            return script, "" if script else os.path.join(info.began or info.cwd or os.sep, argument)
        if argument.startswith("--"):
            if argument in _WORDS_CODE:
                return None, next(arguments, "")
            if argument in _WORDS_VALUE:
                next(arguments, "")
            continue
        # Letters may be run together, as in "-uB" or "-ec".
        for at, letter in enumerate(argument[1:], start=1):
            if letter in code:
                # It follows, right here or, as with "sh -ec", in the next word.
                rest = argument[at + 1 :] if interpreter in _CODE_RIGHT_HERE else ""
                return None, rest or next(arguments, "")
            if letter == "m" and interpreter in ("python", "pypy"):
                module = argument[at + 1 :] or next(arguments, "")
                module = module.replace(".", os.sep)
                return module and (
                    existing(os.path.join(module, "__main__.py")) or existing(f"{module}.py")
                ) or None, ""
            if letter in value:
                if at == len(argument) - 1:
                    next(arguments, "")
                break                        # the rest of this word is its value
    return None, ""


def _powershell(arguments: Iterator[str]) -> tuple[str, str]:
    """The script it was given, or else the code."""
    for argument in arguments:
        if not argument.startswith("-"):
            return argument, ""
        option = argument[1:].lower()
        if option and "file".startswith(option):
            return next(arguments, ""), ""
        if option and any(word.startswith(option) for word in _POWERSHELL_CODE):
            return "", " ".join(arguments)
        if any(word.startswith(option) for word in _POWERSHELL_VALUE):
            next(arguments, "")
    return "", ""
