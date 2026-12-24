"""Which file is a process actually running?

For a native program that is its executable.  For ``python3 zly.py`` it is not:
the interpreter belongs to the system and is as innocent as it gets, the script
is what matters - both for judging it and for putting it away afterwards.
"""

from __future__ import annotations

import os
import re

from .attribution import ProcessInfo

__all__ = ["could_ruin_files", "is_system_file", "program_of"]

_INTERPRETER = re.compile(
    r"(python|pypy|perl|ruby|node|nodejs|deno|bun|php|lua|java|javaw|bash|dash|sh|zsh|ksh|fish|"
    r"busybox|powershell|pwsh|cmd|wscript|cscript|mshta)w?[\d.]*(\.exe)?",
    re.IGNORECASE,
)

#: Options followed by a value that is not the script.
_TAKES_VALUE = frozenset({"-W", "-X", "-I", "-r", "--require", "-cp", "-classpath", "-File", "-O"})
#: Options after which code follows on the command line itself.
_INLINE_CODE = frozenset({"-c", "-e", "--eval", "-Command", "-EncodedCommand", "-enc", "/c"})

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
        full = os.path.normpath(os.path.join(info.cwd or os.sep, path))
        return full if os.path.isfile(full) else None

    arguments = iter(info.argv[1:])
    for argument in arguments:
        if argument in _INLINE_CODE:
            return None
        if argument == "-m":
            module = next(arguments, "").replace(".", os.sep)
            return module and (
                existing(os.path.join(module, "__main__.py")) or existing(f"{module}.py")
            ) or None
        if argument == "-jar":
            return existing(next(arguments, ""))
        if argument in _TAKES_VALUE:
            value = next(arguments, "")
            if argument == "-File":
                return existing(value)
        elif not argument.startswith("-"):
            return existing(argument)
    return None
