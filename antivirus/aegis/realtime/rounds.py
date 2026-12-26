"""Noticing what has changed without being told: by going through the folders.

Where the kernel sends no news this is all there is.  Next to its news it catches what they
leave out: a file written through a hard link that lies somewhere else, whatever got lost in
the rush, a folder that nobody could be made to watch.

Every folder is compared with what it looked like the last time.  With 200,000 files that
takes more than a second, and as it must not take more than its share of the computer, all of
them are gone through a few times a minute at best.  They are taken from all over the place
then, a few at a time: whoever goes through them as well will soon have been where we come by.
Besides

* the folders are asked whether a file has been added to them, renamed or taken away, which
  goes twenty times as fast;
* those in which something has just happened are looked at again and again, together with the
  ones next to them: whoever has changed one document will go on with the next;
* protected folders with few files in them do not have to wait for those with many.

What is remembered of a file is its name, its size and its dates, closely packed: there may be
a million of them.
"""

from __future__ import annotations

import math
import os
import time
from array import array
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass, field

__all__ = ["FOUND", "MOST_FILES", "News", "Rounds", "Stamp", "THERE_BEFORE", "stamp_of"]

#: No more files than this are compared.  Far more than people have, but the backups of a
#: whole company may be in there, and nobody would thank us for that much memory.
MOST_FILES = 1_000_000

#: What a change of a file can be told by: its size, when it was written to, when anything
#: about it was changed, what else there is to change (rights, owner, links) - and which
#: file it is, whatever it may be called.
Stamp = tuple[int, int, int, int, int]
_PARTS = 5
#: Some file systems have dates and numbers that need all 64 bits.
_FITS = 2**63 - 1

#: All of it may take a tenth of one core.  Some of that goes to getting started each time.
_SHARE = 0.09
#: So there is no point in doing it for less than so long.
_SHORTEST_SEC = 0.005
#: If going through everything takes no longer than this, it is all that needs to be done.
_NEXT_TO_NOTHING = 0.05
#: Else the folders are asked as well, and the busy ones and the small ones looked at, with a
#: rest that is so many times as long as each of these has taken.  Whatever share is left goes
#: to everything.
_ASKING_REST, _BUSY_REST, _SMALL_REST = 39, 65, 65
#: One folder can be as big as all the others.  So that these need not wait for it, it has a
#: rest of its own after each look that was taken because something has changed in there.
_BIG_FOLDER_SEC, _BIG_FOLDER_REST = 0.01, 40

#: A folder is busy for so long after the last change in it.
_BUSY_SEC = 20.0
#: So many are looked at, the last few of them together with those around them.
_BUSY, _LAST_FEW, _AROUND = 24, 3, 8
#: Something may have been added to a folder since, and its date be the same all the same: as
#: a rule that is exact to a few milliseconds, but some file systems only keep full seconds.
_GRAIN_SEC, _COARSE_GRAIN_SEC = 0.02, 2.0

#: Listing a folder takes about as long as asking for so many files.
_AS_MANY_FILES = 8

#: Which folders in this one to go on with: those that are new, those as well that nobody has
#: been able to look at so far, or all of them.
_NEW_ONES, _UNSEEN_ONES, _ALL_OF_THEM = range(3)

#: What is in a folder nobody has seen before.  It was there before us, and is not news;
THERE_BEFORE = 0
#: it has just been made;
NEW = 1
#: it is on a drive that has just been plugged in, and may be as old as the hills.
FOUND = 2


def stamp_of(info: os.stat_result) -> Stamp:
    mode, inode, _device, links, owner, group, size = info[:7]
    return (
        size & _FITS, info.st_mtime_ns & _FITS, info.st_ctime_ns & _FITS,
        hash((mode, owner, group, links)) & _FITS, inode & _FITS,
    )


@dataclass(slots=True)
class News:
    """What is different now."""

    #: Folders that were there before us or are on a new drive, with the names of their files.
    listed: list[tuple[str, list[str]]] = field(default_factory=list)
    #: Folders that have been moved with everything in them: from where, to where.
    folders: list[tuple[str, str]] = field(default_factory=list)
    #: On a drive that has just been plugged in.
    found: list[tuple[str, Stamp]] = field(default_factory=list)
    new: list[tuple[str, Stamp]] = field(default_factory=list)
    #: Files of which only the path is different: from where, to where.
    moved: list[tuple[str, str, Stamp]] = field(default_factory=list)
    changed: list[tuple[str, Stamp]] = field(default_factory=list)
    #: Something was done to these, but size and date are what they were.
    touched: list[tuple[str, Stamp]] = field(default_factory=list)
    gone: list[str] = field(default_factory=list)


def _scattered(items: Sequence[str]) -> Iterator[str]:
    """All of them, every further one from the middle of what has been left out so far."""
    count = len(items)
    step = max(1, round(count * 0.618))
    while math.gcd(step, count) > 1:
        step += 1
    return (items[number * step % count] for number in range(count))


class _Listing:
    """The files in one folder, and the names of the folders in it."""

    __slots__ = ("names", "stamps", "folders", "itself", "when")

    def __init__(
        self, names: list[str], stamps: list[int], folders: list[str],
        itself: tuple[int, int, int], when: float,
    ) -> None:
        self.names = "\0".join(names)
        self.stamps = array("q", stamps)
        self.folders = "\0".join(folders)
        self.itself = itself                 # device, number and date
        self.when = when                     # we were here the last time

    def __len__(self) -> int:
        return len(self.stamps) // _PARTS

    def files(self) -> dict[str, Stamp]:
        if not self.stamps:
            return {}
        numbers = iter(self.stamps)
        return dict(zip(self.names.split("\0"), zip(*[numbers] * _PARTS)))  # type: ignore[arg-type]

    def below(self) -> list[str]:
        return self.folders.split("\0") if self.folders else []


@dataclass(slots=True)
class _Duty:
    """Something that is done over and over, but must not take more than its share."""

    rest: float
    took: float = 0.0
    ended: float = -math.inf

    def due(self, pace: float) -> float:
        return self.ended + max(pace, self.took * self.rest)

    def share(self, pace: float) -> float:
        return self.took / (self.took + max(pace, self.took * self.rest))

    def done(self, took: float) -> None:
        self.took, self.ended = took, time.monotonic()


class Rounds:
    """Goes through folders over and over.  To be used by one thread at a time.

    *read* lists a folder: the files in it, and the names of the folders to go on with.  It
    leaves out what is not to be looked at.  Files that were there from the start are no news,
    unless they have been changed after *since*.  If it need not be *quick*, everything is
    gone through every now and then, and that is all.
    """

    def __init__(
        self,
        read: Callable[[str], tuple[list[os.DirEntry[str]], list[str]]],
        *,
        since: float = math.inf,
        follow: bool = False,
        quick: bool = True,
        limit: int = MOST_FILES,
    ) -> None:
        self._read = read
        self._since = since * 1e9
        self._follow = follow
        self._quick = quick
        self._limit = limit
        #: Every so many seconds, unless that would take too much.
        self.pace = 0.5
        #: Whatever happened before this moment has been reported.
        self.known_until = 0.0
        #: Which of the folders to be gone through are not looked at completely.
        self.uncovered: list[str] = []

        self._roots: dict[str, int] = {}     # and what is in them if nobody has seen them
        self._seen: dict[str, _Listing] = {}
        self._files = 0                      # in all of these
        self._places: dict[tuple[int, int], str] = {}    # of folders, by device and number
        self._closed: set[str] = set()       # those that are there but cannot be read
        self._beyond: set[str] = set()       # those that there was no room for
        self._busy: dict[str, float] = {}    # and when the last change was made in them
        self._resting: dict[str, float] = {}             # and until when, because of their size
        self._small: list[str] = []          # roots that take next to no time
        # Not where they were.  They may turn up in a folder that has yet to be asked.
        self._gone: dict[str, Stamp] = {}
        self._gone_folders: dict[str, None] = {}

        self._news = News()
        self._been_everywhere = False        # at least once
        self._under_way: Iterator[None] | None = None    # going through everything
        self._took = self._took_so_far = 0.0             # the last time, and this time
        self._took_for_news = self._took_for_big = 0.0
        self._everything = _Duty(1 / _SHARE - 1)
        self._asking = _Duty(_ASKING_REST)
        self._visiting_busy, self._visiting_small = _Duty(_BUSY_REST), _Duty(_SMALL_REST)

    # ------------------------------------------------------------------
    # what to go through
    # ------------------------------------------------------------------
    def add(self, root: str, kind: int = THERE_BEFORE) -> None:
        self._roots[root] = kind
        self._begin_again()

    def drop(self, root: str) -> None:
        """It is out of reach, which does not say anything about the files in it."""
        self._forget(root)
        self._roots[root] = FOUND
        self._begin_again()

    def clock_put_back(self, seconds: float) -> None:
        self.known_until -= seconds
        for listing in self._seen.values():
            listing.when -= seconds
        self._busy.clear()

    # ------------------------------------------------------------------
    # when, and how much of it
    # ------------------------------------------------------------------
    @property
    def in_parts(self) -> bool:
        """Does it take too long to look at everything each time?"""
        return self._quick and self._took > _NEXT_TO_NOTHING

    @property
    def pause(self) -> float:
        """How long until there is something to do."""
        due = [self._next]
        if self.in_parts:
            due += [duty.due(self.pace) for duty in self._parts]
        return max(0.0, min(due) - time.monotonic())

    @property
    def _parts(self) -> tuple[_Duty, ...]:
        return self._visiting_busy, self._visiting_small, self._asking

    @property
    def _next(self) -> float:
        """When to go on with going through everything, or to begin again."""
        if not self._been_everywhere:
            return -math.inf                 # until then we do not know our way around
        if self._under_way is not None and not self._quick:
            return self._everything.due(0.0)
        return self._everything.due(self.pace)

    def _begin_again(self) -> None:
        self._under_way, self._everything.ended = None, -math.inf

    def look(self, seconds: float = math.inf) -> News:
        """Do what is due, but not go on for much longer than so many *seconds*.

        Without a limit: go through everything right now.
        """
        news, began = News(), time.time()
        self._news, at_once, all_asked = news, seconds == math.inf, False
        if at_once:
            self._begin_again()
        elif self.in_parts:
            self._do(self._visiting_busy, self._look_at_the_busy)
            self._do(self._visiting_small, self._look_at_the_small)
            all_asked = self._do(self._asking, self._ask_all)
            left = _SHARE - sum(duty.share(self.pace) for duty in self._parts)
            self._everything.rest = 1 / left - 1
            seconds = max(_SHORTEST_SEC, self.pace / self._everything.rest)
        if time.monotonic() >= self._next and self._go_on(seconds):
            all_asked = all_asked or at_once or not self.in_parts

        # A file or a folder that is not where it was may only have been moved.
        if all_asked:
            self._empty_gone_folders()
        self._recognise_moved()
        if all_asked:
            news.gone.extend(self._gone)
            self._gone.clear()
            self.known_until = min(
                [began, *(listing.when for listing in self._seen.values())]
            )
        self._news = News()                  # that one can be big
        return news

    def _go_on(self, seconds: float) -> bool:
        """With going through everything.  Is that done?"""
        started = time.monotonic()
        if self._under_way is None:
            self._under_way, self._took_so_far = self._go_through_all(), 0.0
        complete = True
        for _folder in self._under_way:
            if time.monotonic() - started >= seconds:
                complete = False
                break
        took = time.monotonic() - started
        self._took_so_far += took
        self._everything.done(took if self._been_everywhere else 0.0)
        if complete:
            self._under_way, self._been_everywhere = None, True
            self._took = self._took_so_far
            self._sum_up()
        return complete

    def _do(self, duty: _Duty, step: Callable[[], bool]) -> bool:
        """If it is time for it.  Has everything been done then?"""
        started, self._took_for_news, self._took_for_big = time.monotonic(), 0.0, 0.0
        if started < duty.due(self.pace):
            return False
        complete = step()
        took = time.monotonic() - started - self._took_for_big - self._took_for_news
        # Where something has changed it has to be looked at, however much that is.
        duty.done(took + self._took_for_news / duty.rest)
        # But one that is huge is at the expense of going through everything.
        self._everything.ended += self._took_for_big * (1 + self._everything.rest)
        return complete

    def _sum_up(self) -> None:
        """What do we know, now that we have been everywhere?"""
        for root in self._roots:
            if root in self._seen:
                self._roots[root] = FOUND    # should it ever be gone, and come back
        self.uncovered = [
            root for root in self._roots
            if any(folder == root or folder.startswith(os.path.join(root, ""))
                   for folder in self._beyond)
        ]
        size = {
            root: sum(len(self._seen[folder]) + _AS_MANY_FILES for folder in self._below(root))
            for root in self._roots
        }
        whole = self._files + _AS_MANY_FILES * len(self._seen)
        self._small, together = [], 0.0
        for root in sorted(size, key=size.__getitem__):
            together += self._took * size[root] / max(whole, 1)
            if together <= _NEXT_TO_NOTHING:
                self._small.append(root)
        self._everything.rest = 1 / _SHARE - 1

    # ------------------------------------------------------------------
    # which folders
    # ------------------------------------------------------------------
    def _go_through_all(self) -> Iterator[None]:
        """Everything, one folder after the other."""
        if not self._been_everywhere or self._beyond or self._files > self._limit:
            yield from self._share_out()
            return
        everywhere = list(self._seen)
        yield from self._work_off(
            [(root, kind) for root, kind in self._roots.items() if root not in self._seen]
        )
        for folder in _scattered(everywhere):
            if folder in self._seen:         # it may have been moved meanwhile
                yield from self._work_off([(folder, NEW)])

    def _work_off(self, todo: list[tuple[str, int]]) -> Iterator[None]:
        while todo:
            folder, kind = todo.pop()
            if self._is_room_for(folder):
                self._look(folder, kind, todo, _UNSEEN_ONES)
                yield

    def _is_room_for(self, folder: str) -> bool:
        if folder in self._seen or self._files < self._limit:
            return True
        self._beyond.add(folder)             # until everybody has got a share, see _share_out()
        return False

    def _share_out(self) -> Iterator[None]:
        """Go through all of it when there may be more files than can be kept track of.

        Each of the *roots* gets its share then, and what some of them do not need goes to the
        others.  So one that is huge is not at the expense of all that come after it.
        """
        left, done = self._limit, set()
        waiting = [(root, [(root, kind)]) for root, kind in self._roots.items()]
        while waiting and left > 0:
            share, unfinished = max(1, left // len(waiting)), []
            for root, todo in waiting:
                room = share
                while todo and room > 0:
                    folder, kind = todo.pop()
                    if folder in done:
                        continue             # one root lies within another
                    done.add(folder)
                    count = self._look(folder, kind, todo, _ALL_OF_THEM)
                    room, left = room - count, left - count
                    yield
                if todo:
                    unfinished.append((root, todo))
            waiting = unfinished
        self._beyond = {folder for _root, todo in waiting for folder, _kind in todo}
        for folder in self._beyond:
            self._forget(folder)

    def _ask_all(self) -> bool:
        different = []
        for folder, listing in self._seen.items():
            try:
                info = os.stat(folder)
            except (OSError, ValueError):
                continue                     # what became of it is seen in the one above
            if (info.st_dev, info.st_ino, info.st_mtime_ns) != listing.itself:
                different.append(folder)
        started = time.monotonic()
        complete = self._look_at(different)
        self._took_for_news = time.monotonic() - started - self._took_for_big
        return complete

    def _look_at_the_busy(self) -> bool:
        now = time.time()
        busy = sorted(
            (when, folder) for folder, when in self._busy.items()
            if when > now - _BUSY_SEC and folder in self._seen
        )[-_BUSY:]
        self._busy = {folder: when for when, folder in busy}
        if not busy:
            return True
        wanted = dict.fromkeys(folder for _when, folder in reversed(busy))
        everywhere = list(self._seen)
        for _when, folder in busy[-_LAST_FEW:]:
            at = everywhere.index(folder)
            wanted.update(dict.fromkeys(everywhere[max(0, at - _AROUND) : at + _AROUND + 1]))
        return self._look_at(wanted)

    def _look_at_the_small(self) -> bool:
        return self._look_at(folder for root in self._small for folder in self._below(root))

    def _look_at(self, folders: Iterable[str]) -> bool:
        """At each of them, unless it has to rest.  Did none have to?"""
        now, complete = time.monotonic(), True
        self._resting = {folder: until for folder, until in self._resting.items() if until > now}
        todo = [(folder, NEW) for folder in folders]
        while todo:
            folder, kind = todo.pop()
            if folder in self._resting:
                complete = False
                continue
            if not self._is_room_for(folder):
                continue
            started = time.monotonic()
            self._look(folder, kind, todo)
            took = time.monotonic() - started
            if took > _BIG_FOLDER_SEC:
                self._took_for_big += took
                rest = _BIG_FOLDER_REST * (1 + len(self._resting))
                self._resting[folder] = started + took * rest
        return complete

    # ------------------------------------------------------------------
    # one folder
    # ------------------------------------------------------------------
    def _look(
        self, folder: str, kind: int, todo: list[tuple[str, int]], which: int = _NEW_ONES
    ) -> int:
        """Compare it, and note down *which* ones to look at next.  Returns how many files it has.
        """
        began, before = time.time(), self._seen.get(folder)
        try:
            info = os.stat(folder)
            itself = info.st_dev, info.st_ino, info.st_mtime_ns
            if self._follow and self._is_known_elsewhere(folder, itself):
                self._forget(folder)
                return 0
            files, folders = self._read(folder)
        except (FileNotFoundError, NotADirectoryError):
            self._closed.discard(folder)
            return 0                         # that is seen in the one above
        except (OSError, ValueError):        # perhaps the next time
            if before is not None:
                before.when = began
            else:
                self._closed.add(folder)
            return 0
        if folder in self._closed:
            self._closed.remove(folder)
            kind = FOUND if kind == NEW else kind
        if before is not None and before.itself[0] != itself[0]:
            self._forget(folder)             # a drive has been plugged in here, or taken away
            before, kind = None, FOUND
        grain = _GRAIN_SEC if info.st_mtime_ns % 1_000_000_000 else _COARSE_GRAIN_SEC
        if abs(began - info.st_mtime) < grain:
            itself = (*itself[:2], 0)        # it does not tell yet

        names: list[str] = []
        stamps: list[int] = []
        for entry in files:
            try:
                stamps += stamp_of(entry.stat(follow_symlinks=self._follow))
                names.append(entry.name)
            except FileNotFoundError:
                continue                     # vanished this very moment: normal
            except (OSError, ValueError):
                stamp = before.files().get(entry.name) if before is not None else None
                if stamp is not None:        # nobody can tell what has become of it
                    stamps += stamp
                    names.append(entry.name)
        now = _Listing(names, stamps, folders, itself, began)
        if before is None and kind == NEW:
            above = self._seen.get(os.path.dirname(folder))
            if above is not None and above.itself[0] != itself[0]:
                kind = FOUND
            elif (before := self._former(folder, now)) is not None:
                # Nobody would come by those in it this time.
                todo += [(path, NEW) for path in reversed(self._below(folder)[1:])]
        self._files += len(now) - (len(before) if before is not None else 0)
        self._seen[folder] = now
        self._places[itself[:2]] = folder

        inside = os.path.join(folder, "")
        if before is None:
            self._report_all(folder, inside, names, now, kind)
            todo += [(inside + name, kind) for name in reversed(folders)]
            return len(names)
        if now.stamps != before.stamps or now.names != before.names:
            self._compare(folder, inside, before, now)
        if which != _NEW_ONES or now.folders != before.folders:
            had = set(before.below())
            for name in reversed(folders):
                path = inside + name
                if path in self._beyond:
                    if which == _ALL_OF_THEM:
                        todo.append((path, THERE_BEFORE))
                elif which == _ALL_OF_THEM or path not in self._seen:
                    todo.append((path, NEW))
            for name in had.difference(folders):
                path = inside + name
                if path not in self._seen:
                    continue
                if os.path.lexists(path):
                    self._forget(path)       # from now on it is none of our business
                else:
                    self._gone_folders[path] = None
        return len(names)

    def _report_all(
        self, folder: str, inside: str, names: list[str], now: _Listing, kind: int
    ) -> None:
        """Of a folder that nobody has seen before."""
        if not names:
            return
        files = ((inside + name, stamp) for name, stamp in now.files().items())
        if kind == NEW:
            self._news.new.extend(files)
            self._note_busy(folder, time.time())
            return
        self._news.listed.append((folder, names))
        if kind == FOUND:
            self._news.found.extend(files)
        else:
            self._news.new.extend(
                (path, stamp) for path, stamp in files if max(stamp[1:3]) > self._since
            )

    def _compare(self, folder: str, inside: str, before: _Listing, now: _Listing) -> None:
        news, old, latest = self._news, before.files(), 0
        for name, stamp in now.files().items():
            was = old.pop(name, None)
            if was == stamp:
                continue
            if was is None:
                news.new.append((inside + name, stamp))
            elif was[:2] != stamp[:2]:
                news.changed.append((inside + name, stamp))
            elif was[3] == stamp[3]:
                news.touched.append((inside + name, stamp))
            else:
                continue                     # only its rights
            latest = max(latest, *stamp[1:3])
        for name, stamp in old.items():
            self._gone[inside + name] = stamp
        if latest or old:
            self._note_busy(folder, min(latest / 1e9 if latest else math.inf, time.time()))

    def _note_busy(self, folder: str, when: float) -> None:
        self._busy[folder] = when
        if len(self._busy) > 100 * _BUSY:    # nobody has asked about them for a while
            for other in sorted(self._busy, key=self._busy.__getitem__)[: -_BUSY]:
                del self._busy[other]

    def _is_known_elsewhere(self, folder: str, itself: tuple[int, int, int]) -> bool:
        """Following links, is this only another way to a folder we know already?"""
        other = self._places.get(itself[:2], folder)
        return other != folder and other in self._seen and self._leads_to(other, itself)

    @staticmethod
    def _leads_to(path: str, itself: tuple[int, int, int]) -> bool:
        try:
            info = os.stat(path)
        except (OSError, ValueError):
            return False
        return (info.st_dev, info.st_ino) == itself[:2]

    # ------------------------------------------------------------------
    # what has only been moved
    # ------------------------------------------------------------------
    def _former(self, folder: str, now: _Listing) -> _Listing | None:
        """What was in this folder when it was somewhere else, if it has been moved here."""
        old = self._places.get(now.itself[:2])
        if old is None or old == folder or old not in self._seen:
            return None
        if self._leads_to(old, now.itself):
            return None                      # it is still there; this is another way to it
        before = self._seen[old]
        if before.stamps and not before.files().items() & now.files().items():
            return None                      # the number of one that is gone was used again
        for path in self._below(old):
            listing = self._seen.pop(path)
            path = folder + path[len(old) :]
            self._seen[path] = listing
            self._places[listing.itself[:2]] = path
        self._news.folders.append((old, folder))
        return before

    def _recognise_moved(self) -> None:
        news = self._news
        if not news.new or not self._gone:
            return
        places = {
            (stamp[4], *stamp[:2]): path for path, stamp in self._gone.items() if stamp[4]
        }
        new, news.new = news.new, []
        for path, stamp in new:
            old = places.pop((stamp[4], *stamp[:2]), None)
            if old is None:
                news.new.append((path, stamp))
            else:
                news.moved.append((old, path, stamp))
                del self._gone[old]

    def _empty_gone_folders(self) -> None:
        for gone in self._gone_folders:
            if gone in self._seen and not os.path.lexists(gone):
                for folder in self._below(gone):
                    inside = os.path.join(folder, "")
                    for name, stamp in self._seen[folder].files().items():
                        self._gone[inside + name] = stamp
                self._forget(gone)
        self._gone_folders.clear()

    def _below(self, folder: str) -> list[str]:
        """This folder and all those in it, as far as they have been seen."""
        found, todo = [], [folder]
        while todo:
            folder = todo.pop()
            listing = self._seen.get(folder)
            if listing is not None:
                found.append(folder)
                todo += [os.path.join(folder, name) for name in listing.below()]
        return found

    def _forget(self, folder: str) -> None:
        for path in self._below(folder):
            listing = self._seen.pop(path)
            self._files -= len(listing)
            if self._places.get(listing.itself[:2]) == path:
                del self._places[listing.itself[:2]]
