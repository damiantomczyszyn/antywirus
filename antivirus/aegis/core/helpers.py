"""Looking into files in processes of their own.

In one interpreter only one thread at a time gets anywhere.  While one is busy with a big
archive, another that keeps an eye on the documents has to wait for its turn thousands of
times a second, and by the time it notices anything a whole folder has been encrypted.  So
whoever has something more urgent to do gives the :class:`~aegis.core.scanner.Scanner`
:class:`Helpers`: child processes that do the reading, unpacking and matching, with a lower
priority than everything else on the computer.

They are started when there is something to do and end after a minute without anything.  One
that dies - an archive can be made to take up any amount of memory - is replaced, and the
file it died of is reported as not checked.  If there are none to be had at all, the scanner
does the work itself, as it does without them.

A question is a line of JSON, and so is the answer.  Nobody else has the other end of these
pipes.  Both are kept short: to an Aegis next to this one they are files being written, just
when documents are changing, and whoever writes as much as that is a suspect.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import IO, Any

from ..config import Config
from ..models import FileVerdict
from .archives import NOTE_INTERRUPTED

__all__ = ["LAUNCHER", "Helpers", "adopt", "is_helper", "ours", "part_with"]

#: A helper with nothing to do for this long is sent home.
IDLE_SEC = 60.0
#: Nothing takes this long.  Whatever it is waiting for is not going to happen.
MOST_SEC = 900.0
#: If none can be started, it is not tried again for a while.
RETRY_SEC = 60.0

#: What such a process is running, by which it can be told in a list of processes.
LAUNCHER = Path(__file__).resolve().with_name("_helper.py")

#: Processes that this one has started for itself: they are us, whatever they do.
_ours: set[int] = set()


def is_helper(pid: int) -> bool:
    """Is that one of our own?"""
    return pid in _ours


def ours() -> set[int]:
    return set(_ours)


def adopt(process: subprocess.Popen[bytes]) -> None:
    """One that is there for something else than to look into files."""
    _ours.add(process.pid)


def part_with(process: subprocess.Popen[bytes]) -> None:
    """Wait until it has ended.  From then on its number may belong to anybody."""
    process.wait()
    _ours.discard(process.pid)


class _Helper:
    """One child process and what it has been told so far."""

    def __init__(self, database: Path) -> None:
        apart: dict[str, Any] = {"start_new_session": True}      # Ctrl+C is meant for us
        if os.name == "nt":  # pragma: no cover - Windows
            apart = {
                "creationflags": subprocess.CREATE_NO_WINDOW
                | subprocess.BELOW_NORMAL_PRIORITY_CLASS
            }
        self._process = subprocess.Popen(
            # Nothing that lies in the current folder must be imported.
            [sys.executable, "-I", "-B", str(LAUNCHER), str(database)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, **apart,
        )
        adopt(self._process)
        self._settings = ""
        self.since = time.monotonic()         # busy or idle

    def ask(self, path: str, data: bytes | None, settings: str) -> dict[str, Any]:
        """Raises OSError or ValueError if it is gone or talks nonsense."""
        question: dict[str, Any] = {"path": path}
        if data is not None:
            question["size"] = len(data)
        if settings != self._settings:
            question["settings"] = self._settings = settings
        there, back = self._process.stdin, self._process.stdout
        assert there is not None and back is not None
        there.write(json.dumps(question).encode("ascii") + b"\n" + (data or b""))
        there.flush()
        answer = json.loads(back.readline() or b"gone")
        if not isinstance(answer, dict):
            raise ValueError("not an answer")
        return answer

    def end(self) -> None:
        """At once, in the middle of anything.  Its next answer will be the end of file."""
        if self._process.poll() is None:
            self._process.kill()

    def bury(self) -> None:
        self.end()
        for pipe in (self._process.stdin, self._process.stdout):
            try:
                pipe.close()                  # type: ignore[union-attr]
            except OSError:
                pass                          # something had been left in it
        part_with(self._process)


class Helpers:
    """At most *most* child processes that look into files.

    None is sent for before the work has taken *after* seconds.  Until then it is quicker
    done than said.
    """

    def __init__(
        self, config: Config, database: str | os.PathLike[str], most: int = 1, *,
        after: float = 0.0,
    ) -> None:
        self._config = config
        self._after, self._first, self._last = after, 0.0, 0.0
        self._database = Path(database)
        self._places = threading.BoundedSemaphore(max(1, most))
        self._lock = threading.Lock()
        self._idle: list[_Helper] = []
        self._busy: set[_Helper] = set()
        self._none_until = 0.0                # there were none to be had
        self._timer: threading.Timer | None = None
        self._closed = False

    def look_into(self, path: str, data: bytes | None = None, token: Any = None) -> FileVerdict | None:
        """What is in this file?  ``None`` if there is nobody to do it.

        The *data* that was in it is only sent if it has gone in the meantime.
        """
        verdict = self._look_into(path, None, token)
        if verdict is not None and verdict.error and data is not None:
            verdict = self._look_into(path, data, token)
        return verdict

    def _look_into(self, path: str, data: bytes | None, token: Any) -> FileVerdict | None:
        if not self._worth_it():
            return None
        on_cancel: Callable[[Callable[[], None]], None] = getattr(token, "on_cancel", _ignore)
        forget: Callable[[Callable[[], None]], None] = getattr(token, "forget", _ignore)
        self._config.refresh()
        settings = json.dumps(self._config.to_dict())
        with self._places:
            for _attempt in range(2):         # the first may have been sent home just now
                if self._closed or getattr(token, "cancelled", False):
                    break
                helper = self._take()
                if helper is None:
                    return None
                on_cancel(helper.end)
                try:
                    answer = helper.ask(path, data, settings)
                except (OSError, ValueError):
                    self._give_back(helper, fit=False)
                    continue
                finally:
                    forget(helper.end)
                self._give_back(helper, fit="verdict" in answer)
                if "verdict" in answer:
                    verdict = FileVerdict.from_dict({"path": path, **answer["verdict"]})
                    verdict.let_through = bool(answer.get("let_through"))
                    return verdict
                self._none_until = time.monotonic() + RETRY_SEC        # it cannot work here
                return None
        if self._closed or getattr(token, "cancelled", False):
            return FileVerdict(path=path, incomplete=NOTE_INTERRUPTED)
        return FileVerdict(
            path=path, skipped="błąd odczytu",
            error="Sprawdzanie tego pliku zakończyło się awarią (za mało pamięci?)",
        )

    def open(self) -> None:
        """Ready again after :meth:`close`."""
        self._closed = False

    def close(self) -> None:
        """Whoever is still waiting for an answer gets none."""
        with self._lock:
            self._closed = True
            helpers, self._idle = [*self._idle, *self._busy], []
            timer, self._timer = self._timer, None
        if timer is not None:
            timer.cancel()
        for helper in helpers:
            helper.end()
        for helper in helpers:
            if helper not in self._busy:
                helper.bury()

    def _worth_it(self) -> bool:
        now = time.monotonic()
        if now - self._last > 1.0:            # the first file of another scan
            self._first = now
        self._last = now
        return now - self._first >= self._after

    # -- coming and going --------------------------------------------------
    def _take(self) -> _Helper | None:
        with self._lock:
            if self._closed or time.monotonic() < self._none_until:
                return None
            helper = self._idle.pop() if self._idle else None
            if helper is None:
                try:
                    helper = _Helper(self._database)
                except (OSError, ValueError):
                    self._none_until = time.monotonic() + RETRY_SEC
                    return None
            helper.since = time.monotonic()
            self._busy.add(helper)
            self._look_after_them()
            return helper

    def _give_back(self, helper: _Helper, *, fit: bool) -> None:
        with self._lock:
            self._busy.discard(helper)
            helper.since = time.monotonic()
            if fit and not self._closed:
                self._idle.append(helper)
                return
        helper.bury()

    def _look_after_them(self) -> None:
        """Call back when the next one may be due.  To be called with the lock held."""
        if self._timer is not None or self._closed or not (self._idle or self._busy):
            return
        self._timer = threading.Timer(IDLE_SEC / 2, self._send_home)
        self._timer.daemon = True
        self._timer.start()

    def _send_home(self) -> None:
        now = time.monotonic()
        with self._lock:
            self._timer = None
            idle = [helper for helper in self._idle if now - helper.since >= IDLE_SEC]
            self._idle = [helper for helper in self._idle if helper not in idle]
            for helper in self._busy:
                if now - helper.since >= MOST_SEC:
                    helper.end()
            self._look_after_them()
        for helper in idle:
            helper.bury()


def _ignore(_act: Callable[[], None]) -> None:
    """For a token that cannot call back."""


# --------------------------------------------------------------------------
# The other side
# --------------------------------------------------------------------------
def serve(questions: IO[bytes], answers: IO[bytes], database: str) -> None:
    """Answer one question after the other, until nobody is there to ask any more."""
    from .scanner import Scanner
    from .signatures import SignatureDB

    class Shared(SignatureDB):
        """It belongs to whoever has started us, and so does what to do about any damage."""

        def _start_over(self, trouble: Exception) -> None:
            raise trouble

        def _rescue(self) -> None:
            pass

    scanner: Scanner | None = None
    while line := questions.readline():
        question = json.loads(line)
        data = questions.read(question["size"]) if "size" in question else None
        try:
            if "settings" in question:
                config = Config.from_dict(json.loads(question["settings"]))
                config.use_scan_cache = False         # is looked after by the one who asks
                if scanner is None:
                    scanner = Scanner(Shared(database), config)
                scanner.config = config
            assert scanner is not None
            verdict = scanner.scan_file(question["path"], data=data)
            said = verdict.to_dict()
            del said["path"], said["duration_ms"]
            # Nothing found, nothing wrong: as a rule there is hardly anything to say.
            answer = {"verdict": {key: value for key, value in said.items() if value}}
            if verdict.let_through:
                answer["let_through"] = True
        except Exception as exc:  # noqa: BLE001 - whoever asked has to do without
            answer = {"trouble": f"{type(exc).__name__}: {exc}"}
        answers.write(json.dumps(answer).encode("ascii") + b"\n")
        answers.flush()


def main() -> None:
    questions, answers = sys.stdin.buffer, os.fdopen(os.dup(sys.stdout.fileno()), "wb")
    # Nothing that is printed by mistake may get among the answers.
    os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
    if hasattr(os, "nice"):
        os.nice(10)
    try:
        serve(questions, answers, sys.argv[1])
    except (BrokenPipeError, KeyboardInterrupt):
        pass                                  # nobody there to hear it
