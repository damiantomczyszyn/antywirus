"""Having the kernel say what happens in the folders.

watchdog does that.  On Windows and macOS it asks once for a folder with everything in it.
On Linux every single folder has to be watched, there are only so many watches for all the
programs of a user, and some of what watchdog does about that will not do here:

* At the start it goes through everything, and gives up altogether if a folder vanishes
  meanwhile or if there are too many.  Nor does it know which of them are left out: ``/proc``
  and ``/sys`` have tens of thousands.  So all it gets is the protected folder itself, and
  those in it are added one by one.
* Before version 7 it does not watch a folder that was moved in from elsewhere.  And it stops
  listening, without a word, as soon as it comes across one that it could not watch.
* It wants to hear of every file that is opened, if only to be read.  That is thousands of
  messages for nothing whenever somebody makes a backup - or looks for viruses.

All this takes a look behind the scenes.  Should they have changed one day, watchdog is left
to do things its own way.  What it misses is noticed later on, see :mod:`aegis.realtime.patrol`.
"""

from __future__ import annotations

import contextlib
import ctypes
import errno
import logging
import os
import threading
import warnings
from typing import Any

from watchdog.observers import Observer
from watchdog.observers.api import ObservedWatch

try:
    from watchdog.observers import inotify_c
    from watchdog.observers.inotify import InotifyEmitter
except Exception:                            # other systems have none, which shows in many ways
    inotify_c = InotifyEmitter = None  # type: ignore[assignment,misc]

__all__ = ["Watches"]

# What it has to say is said in our own words, and not in English on somebody's terminal.
logging.getLogger("watchdog").addHandler(logging.NullHandler())
warnings.filterwarnings("ignore", message="Callback with id")


def _watch(instance: int, path: bytes, what: int) -> int:
    # The slash at the end leads to the folder, also if this is a link.  Without it inotify is
    # told to watch the link itself, and nothing ever happens to that.
    number = inotify_c.inotify_add_watch(instance, os.path.join(path, b""), what)
    if number < 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code), os.fsdecode(path))
    return number


def _look_for_room(path: bytes) -> None:
    """Raises ``OSError`` if this one cannot be watched.

    Versions 2 to 6 would find out as well, but leave open what they have got by then.
    """
    instance = inotify_c.inotify_init()
    if instance < 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))
    try:
        _watch(instance, path, inotify_c.InotifyConstants.IN_DELETE_SELF)
    finally:
        os.close(instance)


class _Numbers(dict):
    """The number of the watch of each folder, by its path."""

    def __missing__(self, path: bytes) -> int:
        return -1                            # not watched, which is no reason to give up


class _UpToSix:
    """How versions 2 to 6 of watchdog keep track of the folders."""

    def __init__(self, emitter: Any) -> None:
        self.reader: threading.Thread = emitter._inotify
        self._inotify = inotify = emitter._inotify._inotify
        with inotify._lock:
            inotify._is_recursive = True
            inotify._event_mask &= ~_NOT_FOR_US
            inotify._wd_for_path = _Numbers(inotify._wd_for_path)
        self.cover(inotify.path)

    def covers(self, path: bytes) -> bool:
        number = self._inotify._wd_for_path[path]            # it may belong to another by now
        return number >= 0 and self._inotify._path_for_wd.get(number) == path

    def cover(self, path: bytes) -> None:
        # Also if it seems to be watched: it may be a different folder by now, without anybody
        # having heard of it.  If it is still the same one, nothing changes.
        inotify = self._inotify
        with inotify._lock:
            number = _watch(inotify.fd, path, inotify._event_mask)
            inotify._wd_for_path[path] = number
            inotify._path_for_wd[number] = path

    def replaced(self, path: bytes) -> None:
        pass


class _SinceSeven:
    """How version 7 does."""

    def __init__(self, emitter: Any) -> None:
        self.reader: threading.Thread = emitter._inotify_fd
        self._group = group = emitter._inotify
        # All that is needed later on, so that it shows right now if there is no such thing.
        self._lock, self._folders, self._id = group._lock, group._nodes_by_wd, group._id
        self._find, self._insert = group._find_node_by_path, group._insert_node
        self._remove, self._watch = group._remove_node_and_watches, self.reader.add_callback
        with self._lock:
            group.is_recursive = True
        # When news were lost it would add all folders afresh.  We go through them as well.
        group.on_queue_overflow = lambda: None

    def covers(self, path: bytes) -> bool:
        folder = self._find(path)            # its number may belong to another one by now
        return folder is not None and folder.wd >= 0 and self._folders.get(folder.wd) is folder

    def cover(self, path: bytes) -> None:
        group = self._group
        with self._lock:
            if self.covers(path) or not group.is_active:
                return
            number = self._watch(os.path.join(path, b""), group.event_mask, group, self._id)
            if number < 0:
                raise PermissionError(errno.EACCES, os.strerror(errno.EACCES), os.fsdecode(path))
            self._insert(path, number)

    def replaced(self, path: bytes) -> None:
        with self._lock:
            folder = self._find(path)
            if folder is not None:
                self._remove(folder, path)


if InotifyEmitter is not None:
    _NOT_FOR_US = (
        inotify_c.InotifyConstants.IN_OPEN | inotify_c.InotifyConstants.IN_CLOSE_NOWRITE
    )

    class _Emitter(InotifyEmitter):
        """Watches a protected folder, those in it that it is told to, and new ones."""

        folders: _UpToSix | _SinceSeven | None = None

        def on_thread_start(self) -> None:
            watch = self._watch
            self._watch = ObservedWatch(watch.path, recursive=False)     # not all at once
            try:
                super().on_thread_start()
            finally:
                self._watch = watch
            try:
                old = hasattr(self._inotify, "_inotify")
                self.folders = _UpToSix(self) if old else _SinceSeven(self)
            except AttributeError:           # that is not how it works any more
                self.on_thread_stop()
                super().on_thread_start()
            except OSError:
                self.on_thread_stop()
                raise

        def get_event_mask_from_filter(self) -> int:
            return inotify_c.WATCHDOG_ALL_EVENTS & ~_NOT_FOR_US

        def queue_event(self, event: Any) -> None:
            # Whatever happens to a file is said of its folder as well.
            if not (event.is_directory and event.event_type == "modified"):
                super().queue_event(event)

        def path_of(self, folder: str) -> bytes:
            """What it is called here: the protected folder has a slash at the end."""
            inside = os.path.join(folder, "")
            return os.fsencode(inside if inside == self._watch.path else folder)


class Watches:
    """The protected folders, and which of the folders in them the kernel has an eye on.

    What happens there is told to *handler*.
    """

    #: Does every folder need a watch of its own?
    one_by_one = InotifyEmitter is not None

    def __init__(self, handler: Any) -> None:
        self._handler = handler
        self._lock = threading.Lock()
        self._watched: dict[str, tuple[Any, Any]] = {}      # by the protected folder
        self._observer = self._new_observer()

    def _new_observer(self) -> Any:
        observer = Observer()
        observer.daemon = True
        if self.one_by_one:
            observer._emitter_class = _Emitter
        observer.start()
        return observer

    def stop(self, timeout: float) -> None:
        with self._lock:
            self._watched.clear()
            self._observer.stop()
            self._observer.join(timeout=timeout)

    # ------------------------------------------------------------------
    # the protected folders
    # ------------------------------------------------------------------
    def __contains__(self, root: str) -> bool:
        return root in self._watched

    def add(self, root: str) -> None:
        """Watch this one.  Raises an exception if that is not possible."""
        path = os.path.join(root, "")        # with a slash at the end, see _watch()
        with self._lock:
            if self.one_by_one:
                _look_for_room(os.fsencode(path))
            reader = getattr(self._observer, "_inotify_fd", None)    # one for all of them, since 7
            if reader is not None and not reader.is_alive():
                self._observer.stop()
                self._observer = self._new_observer()
            watch = self._observer.schedule(self._handler, path, recursive=True)
            emitter = next(one for one in self._observer.emitters if one.watch == watch)
            self._watched[root] = watch, emitter

    def remove(self, root: str) -> None:
        with self._lock:
            watch, _emitter = self._watched.pop(root, (None, None))
            if watch is not None:
                with contextlib.suppress(Exception):         # it may be gone already
                    self._observer.unschedule(watch)

    def is_over(self, root: str) -> bool:
        """Is nobody listening any more?  As a rule the folder has been deleted then, and what
        is there now may be another one."""
        if root not in self._watched:
            return False
        _watch, emitter = self._watched[root]
        folders = getattr(emitter, "folders", None)
        return not emitter.is_alive() or (folders is not None and not folders.reader.is_alive())

    # ------------------------------------------------------------------
    # those in them
    # ------------------------------------------------------------------
    def covers(self, folder: str) -> bool:
        """Would we hear of a change in this folder?  Takes no time, and waits for nobody."""
        if not self.one_by_one:
            return True
        emitter = self._in_charge_of(folder)
        if emitter is None:
            return False
        return emitter.folders is None or emitter.folders.covers(emitter.path_of(folder))

    def cover(self, folder: str) -> bool:
        """Watch this folder, though not those in it.  Is that possible?"""
        if not self.one_by_one:
            return True
        with self._lock:
            emitter = self._in_charge_of(folder)
            if emitter is None:
                return False
            try:
                if emitter.folders is not None:
                    emitter.folders.cover(emitter.path_of(folder))
            except (FileNotFoundError, NotADirectoryError):
                pass                         # gone: there is nothing that could happen in it
            except OSError:
                return False
            return True

    def replaced(self, folder: str) -> None:
        """Something has been mounted there, or is not any more: it is a different folder."""
        with self._lock:
            emitter = self._in_charge_of(folder) if self.one_by_one else None
            if emitter is not None and emitter.folders is not None:
                emitter.folders.replaced(emitter.path_of(folder))

    def _in_charge_of(self, folder: str) -> Any:
        """The emitter of the innermost protected folder that it lies in."""
        while folder not in self._watched:
            above = os.path.dirname(folder)
            if above == folder:
                return None
            folder = above
        return self._watched[folder][1]
