"""Which file is a process actually running?

For a native program that is its executable.  For ``python3 zly.py`` it is not:
the interpreter belongs to the system and is as innocent as it gets, the script
is what matters - both for judging it and for putting it away afterwards.
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterator

from .attribution import ProcessInfo

__all__ = ["could_ruin_files", "is_system_file", "program_of"]

_INTERPRETER = re.compile(
    r"(python|pypy|perl|ruby|node|nodejs|deno|bun|php|lua|java|javaw|bash|dash|sh|zsh|ksh|fish|"
    r"busybox|powershell|pwsh|cmd|wscript|cscript|mshta)w?[\d.]*(\.exe)?",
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
    r"cp|mv|rm|dd|shred|srm|wipe|sed|tee|install|rsync|rclone|find|xargs|git|"
    r"cipher|robocopy|xcopy|certutil|format)(\.exe)?",
    re.IGNORECASE,
)

_SYSTEM = ("/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/opt/", "/snap/", "/nix/", "/etc/",
           "/system/", "/library/", "/applications/", "c:/windows/", "c:/program files")


def is_system_file(path: str) -> bool:
    """Installed where only an administrator can write."""
    return os.path.abspath(path).replace("\\", "/").lower().startswith(_SYSTEM)


def could_ruin_files(info: ProcessInfo) -> bool:
    """Is it conceivable that this process is destroying documents?

    Whatever somebody brought along, code handed to an interpreter, and tools that
    do as they are told.  Not the rest of what is installed: a browser, a database
    or the display server may well write as much as the culprit does, but blaming
    one of those by mistake would do more damage than most malware.
    """
    program = program_of(info)
    return (
        program is None
        or not is_system_file(program)
        or _TOOLS.fullmatch(os.path.basename(program.replace("\\", "/"))) is not None
    )


def program_of(info: ProcessInfo) -> str | None:
    """Path of the program or script behind a process, or ``None``."""
    exe = info.exe.removesuffix(" (deleted)")
    name = os.path.basename(exe.replace("\\", "/")) or info.name
    if not _INTERPRETER.fullmatch(name):
        return exe if exe and os.path.isfile(exe) else None

    def existing(path: str) -> str | None:
        path = path.strip('"')
        full = os.path.normpath(os.path.join(info.cwd or os.sep, path))
        return full if path and os.path.isfile(full) else None

    interpreter = re.split(r"[\d.]", name.lower())[0]
    arguments = iter(info.argv[1:])
    if interpreter in ("powershell", "pwsh"):
        return existing(_powershell_script(arguments))
    if interpreter in ("cmd", "wscript", "cscript", "mshta"):
        # Options start with a slash there: cmd /c zly.bat, wscript //B zly.vbs
        return next((found for word in arguments if (found := existing(word))), None)
    if interpreter == "java" or interpreter == "javaw":
        for argument in arguments:
            if argument == "-jar":
                return existing(next(arguments, ""))
            if argument in _WORDS_VALUE:
                next(arguments, "")
            elif not argument.startswith("-"):
                return existing(argument)
        return None

    code, value = next(
        ((code, value) for names, code, value in _LETTERS if names.fullmatch(interpreter)),
        (frozenset(), frozenset()),
    )
    for argument in arguments:
        if argument[:1] not in ("-", "+") or argument == "-":
            return existing(argument)
        if argument.startswith("--"):
            if argument in _WORDS_CODE:
                return None
            if argument in _WORDS_VALUE:
                next(arguments, "")
            continue
        # Letters may be run together, as in "-uB" or "-ec".
        for at, letter in enumerate(argument[1:], start=1):
            last = at == len(argument) - 1
            if letter in code:
                return None
            if letter == "m" and interpreter in ("python", "pypy"):
                module = argument[at + 1 :] or next(arguments, "")
                module = module.replace(".", os.sep)
                return module and (
                    existing(os.path.join(module, "__main__.py")) or existing(f"{module}.py")
                ) or None
            if letter in value:
                if last:
                    next(arguments, "")
                break                        # the rest of this word is its value
    return None


def _powershell_script(arguments: Iterator[str]) -> str:
    for argument in arguments:
        if not argument.startswith("-"):
            return argument
        option = argument[1:].lower()
        if option and "file".startswith(option):
            return next(arguments, "")
        if any(word.startswith(option) for word in _POWERSHELL_CODE):
            return ""
        if any(word.startswith(option) for word in _POWERSHELL_VALUE):
            next(arguments, "")
    return ""
