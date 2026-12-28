"""Which files in the protected folders hold something that can be lost.

A new file full of noise harms nobody: an encrypted backup being fetched from a server
looks like that.  The same noise in the place of a contract is a contract lost.  So what
matters is not only what a file has become, but whether there was a document before.

A file is held to be a **document**

* if it was there when protection was switched on, and its extension says what has to be
  in it - nobody has looked, and with a hundred thousand files nobody could;
* if its content has been looked at since, and found to be fine.

``baza.sql.gpg`` says nothing about what is in it, so nobody expects to be able to read
it, however often it is overwritten.  A file that has turned up since is **new** until its
content is found to be fine, which a download only is in the end.

Changes are noted down when they are reported, not when somebody gets round to looking at
the files, so the register is right even while the news piles up.  Folders are kept as a
tree: one that is moved takes everything in it along.

How long each document is gets noted down as well.  Once it has been deleted nobody can
find out any more, and that is what an encrypted copy of it is told by.  Some are **odd**:
what a website sells as ``raport.xls`` is a web page, and has been from the beginning.
"""

from __future__ import annotations

import os
import threading
import time
from collections.abc import Iterable
from itertools import zip_longest
from typing import Any

from .filetypes import claims_a_type

__all__ = ["Documents"]

#: How long the place of a document that disappeared is remembered.  Whatever is put
#: there takes its place: moving a file away, encrypting it and moving it back is no
#: different from encrypting it where it was.
REMEMBER_SEC = 600.0
_MAX_REMEMBERED = 8192

#: What stands for a new file where a document has its length.  For an odd one, that is
#: ``_ODD`` less its length.
_NEW = -1
_ODD = -2


class _Folder:
    """The files in one folder: how long a document is, 0 if nobody knows, or ``_NEW``."""

    __slots__ = ("files", "folders")

    def __init__(self) -> None:
        self.files: dict[str, int] = {}
        self.folders: dict[str, _Folder] = {}


def _is_document(entry: int | None) -> bool:
    return entry is not None and entry != _NEW


class Documents:
    """A register of the documents, kept up to date by reports of what has changed.

    Until :meth:`all_listed`, files that were there from the start may be missing from it.
    Then the report itself has to do: what is said to have *changed* was there before, so
    its name decides, while a file said to have been *created* is taken for a new one.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._root = _Folder()
        # Files with their length, and whole folders.
        self._gone: dict[str, tuple[float, _Folder | int]] = {}
        self._listing = True

    # ------------------------------------------------------------------
    # asking
    # ------------------------------------------------------------------
    def __contains__(self, path: str) -> bool:
        with self._lock:
            return _is_document(self._known(path))

    def __len__(self) -> int:
        with self._lock:
            folders, count = [self._root], 0
            while folders:
                folder = folders.pop()
                count += sum(map(_is_document, folder.files.values()))
                folders += folder.folders.values()
            return count

    def is_new(self, path: str) -> bool:
        """Has it turned up since, and not been found to be fine yet?"""
        with self._lock:
            return self._known(path) == _NEW

    def had(self, path: str) -> bool:
        """Is there a document at this place, or was there one until recently?"""
        with self._lock:
            return self._before(path) is not None

    def length(self, path: str) -> int:
        """Of that document.  0 if there was none, or nobody knows."""
        with self._lock:
            entry = self._before(path) or 0
            return entry if entry >= 0 else _ODD - entry

    def is_odd(self, path: str) -> bool:
        """Has that document never been what its name says?"""
        with self._lock:
            return (self._before(path) or 0) <= _ODD

    def is_missed(self, path: str) -> bool:
        """Has it been said already that the document at this place is gone?"""
        with self._lock:
            place = self._place(path) if self._known(path) is None else None
            return place is not None and place[0] is self._gone

    def has_folder(self, path: str) -> bool:
        """Has anything been said about files in there?"""
        with self._lock:
            return self._folder(_split(path)) is not None

    # ------------------------------------------------------------------
    # what was there from the start
    # ------------------------------------------------------------------
    def listed(
        self, folder: str, names: Iterable[str], lengths: Iterable[int] = ()
    ) -> None:
        """These files are in *folder*.  Not meant are those reported as new meanwhile."""
        documents = [
            (os.path.normcase(name), length)
            for name, length in zip_longest(names, lengths, fillvalue=0) if claims_a_type(name)
        ]
        if documents:
            with self._lock:
                files = self._folder(_split(folder), create=True).files
                for name, length in documents:
                    if not files.get(name):
                        files[name] = length

    def all_listed(self) -> None:
        with self._lock:
            self._listing = False

    # ------------------------------------------------------------------
    # what is reported: was there a document before?
    # ------------------------------------------------------------------
    def created(self, path: str) -> bool:
        """Also said of a file from elsewhere that was moved over an old one."""
        with self._lock:
            before = self._before(path)
            self._set(path, _NEW if before is None else before)
            return before is not None

    def changed(self, path: str) -> bool:
        """Also said of files in a folder that was moved away, under their old names."""
        with self._lock:
            if self._must_have_been(path):
                self._set(path, 0)
            return self._before(path) is not None

    def moved(self, old: str, new: str) -> bool:
        """Was either of them one: the file that was moved, or what it took the place of?"""
        with self._lock:
            moved = 0 if self._must_have_been(old) else self._take_out(old)
            before = moved if _is_document(moved) else self._before(new)
            if before is not None or moved == _NEW:
                self._set(new, _NEW if before is None else before)
            return before is not None

    def deleted(self, path: str) -> bool:
        with self._lock:
            before = 0 if self._must_have_been(path) else self._take_out(path)
            if _is_document(before):
                self._remember(path, before)
            elif before is None:
                self._folder_gone(path)      # not every system says that it was a folder
            return _is_document(before)

    def folder_moved(self, old: str, new: str) -> None:
        with self._lock:
            node = self._detach(old)
            if node is not None:
                *above, name = _split(new)
                self._folder(above, create=True).folders[name] = node

    def folder_deleted(self, path: str) -> None:
        """Or moved out of sight, which looks just the same from here."""
        with self._lock:
            self._folder_gone(path)

    def seen(self, path: str, fine: bool, length: int = 0, odd: bool = False) -> None:
        """Somebody has looked at the content.  Unless it is *fine*, nothing is left to lose."""
        with self._lock:
            if fine:
                self._set(path, _ODD - length if odd else length)
                return
            if _is_document(self._known(path)):
                self._take_out(path)
            place = self._place(path)
            if place is not None:            # what comes next takes the place of noise
                table, key = place
                del table[key]

    # ------------------------------------------------------------------
    # the tree; whoever calls these holds the lock
    # ------------------------------------------------------------------
    def _folder(
        self, parts: list[str], *, create: bool = False, start: _Folder | None = None
    ) -> _Folder | None:
        node = start or self._root
        for part in parts:
            below = node.folders.get(part)
            if below is None:
                if not create:
                    return None
                below = node.folders[part] = _Folder()
            node = below
        return node

    def _known(self, path: str) -> int | None:
        """The length of a document, ``_NEW`` for a new file, ``None`` for any other."""
        *folders, name = _split(path)
        node = self._folder(folders)
        return node.files.get(name) if node is not None else None

    def _set(self, path: str, entry: int) -> None:
        *folders, name = _split(path)
        self._folder(folders, create=True).files[name] = entry

    def _take_out(self, path: str) -> int | None:
        *folders, name = _split(path)
        node = self._folder(folders)
        return node.files.pop(name, None) if node is not None else None

    def _detach(self, folder: str) -> _Folder | None:
        *above, name = _split(folder)
        node = self._folder(above)
        return node.folders.pop(name, None) if node is not None else None

    def _must_have_been(self, path: str) -> bool:
        """A document that is missing only because the list is not finished yet?"""
        return self._listing and self._known(path) is None and claims_a_type(path)

    # -- the places of documents that have disappeared --------------------
    def _folder_gone(self, path: str) -> None:
        node = self._detach(path)
        if node is not None and (node.files or node.folders):
            self._remember(path, node)

    def _remember(self, path: str, what: _Folder | int) -> None:
        path, now = os.path.normcase(path), time.monotonic()
        self._gone.pop(path, None)
        self._gone[path] = (now, what)
        while self._gone:
            oldest = next(iter(self._gone))
            if len(self._gone) <= _MAX_REMEMBERED and self._gone[oldest][0] > now - REMEMBER_SEC:
                break
            del self._gone[oldest]

    def _before(self, path: str) -> int | None:
        """The length of the document at this very place, or of the one that was there until
        recently, by itself or in a folder now gone."""
        entry = self._known(path)
        if not _is_document(entry):
            place = self._place(path)
            if place is None:
                return None
            table, key = place
            entry = table[key][1] if table is self._gone else table[key]
        return entry

    def _place(self, path: str) -> tuple[dict[str, Any], str] | None:
        """Where the one that is gone is noted down."""
        if not self._gone:
            return None
        path = os.path.normcase(path)
        parts, long_ago = path.split(os.sep), time.monotonic() - REMEMBER_SEC
        for depth in range(len(parts), 0, -1):
            when, what = self._gone.get(path, (long_ago, 0))
            if when > long_ago:
                folder = what if isinstance(what, _Folder) else None
                if depth == len(parts):
                    return (self._gone, path) if folder is None else None
                if folder is not None:
                    node = self._folder(parts[depth:-1], start=folder)
                    if node is not None and _is_document(node.files.get(parts[-1])):
                        return node.files, parts[-1]
                    return None
            path = os.path.dirname(path)
        return None


def _split(path: str) -> list[str]:
    """Where ``Umowa.docx`` and ``umowa.docx`` are the same file, so they are here."""
    return os.path.normcase(path).split(os.sep)
