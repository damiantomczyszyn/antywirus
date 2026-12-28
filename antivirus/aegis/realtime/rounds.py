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
  goes twenty times as fast, and with that for a few of their files, others each time: whoever
  ruins one after the other is come across long before all of them have been compared;
* those in which something has just happened are looked at again and again, together with the
  ones next to them: whoever has changed one document will go on with the next;
* protected folders with few files in them do not have to wait for those with many.

Next to the news from the kernel there is no hurry, but another difficulty: whatever they have
reported is different, too.  So the question is whether somebody has looked at the file in that
very state, or is about to.  Unless there are so many news that they come in seconds late: then
it is us who have to be quick, see :meth:`Rounds.look_ahead` and :func:`copies`.

What is remembered of a file is its name, its size and its dates, closely packed: there may be
a million of them.
"""

from __future__ import annotations

import math
import os
import time
from array import array
from bisect import bisect_left, bisect_right
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from heapq import heappop, heappush, nlargest
from itertools import accumulate, chain, islice
from typing import Any

__all__ = [
    "FOUND", "MOST_FILES", "News", "Rounds", "SHARE", "Stamp", "THERE_BEFORE", "copies", "stamp_of",
]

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
SHARE = 0.09
#: So there is no point in doing it for less than so long.
_SHORTEST_SEC = 0.005
#: If going through everything takes no longer than this, it is all that needs to be done.
_NEXT_TO_NOTHING = 0.05
#: Else the folders are asked as well, and the busy ones and the small ones looked at, with a
#: rest that is so many times as long as each of these has taken.  Whatever share is left goes
#: to everything.
_ASKING_REST, _BUSY_REST, _SMALL_REST = 39, 65, 65
#: It takes many seconds until it is time to ask all of them again if there are thousands.  So
#: a few of these are asked in between.
_ASKING_SOME_REST = 79
#: While we are ahead of the news from the kernel, there is nobody else to see in time what
#: happens to the files.  So for these few seconds half of the time is ours.
_PACE_AHEAD, _AHEAD_REST = 0.25, 1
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
#: Asking for so many files is a matter of a moment.  Some from all over the place say more than
#: all of those in a few folders: what is ruined is ruined one folder after the other.  And for
#: as many folders, to see from their dates whether something is new in there, or gone.
_AT_A_GLANCE = 2000
#: To ask all folders is as good as that unless there are many more of them.
_MANY_GLANCES = 4

#: The news from the kernel take their time, and so does looking into what they are about.
_TOLD_SEC = 2.0
#: Where something is fresher than that, or somebody is about to look at it, we come by again
#: soon.  If there still is no telling, it takes twice as long each time - but a file cannot
#: be too fresh for ever.
_SOON_SEC, _SOON_LONGEST = 2.5, 20.0
_MOST_SOON = 256

#: So many folders at most are searched for a file that is not where it was.  While a big archive
#: is being unpacked there are thousands of new ones.
_MOST_SEARCHED = 256
#: To find out which ones have changed, all of them have to be asked.  While somebody is waiting
#: that must not take longer than this, and one search will do where several files are nowhere.
_SEARCH_SEC, _NOT_AGAIN_SEC = 2.0, 3.0
#: But so many are asked, and searched, however late it is.
_LEAST_ASKED, _LEAST_SEARCHED = 64, 8
#: Whoever puts files away has one place for them, or a few.
_MOST_PLACES = 4
#: Encrypting adds as much to one file as to the next, and never more than that.  It may have to
#: fill up the last block first.
_MOST_ADDED, _BLOCK = 4096, 16
#: So many different lengths have to agree on how much it is, and two in three.
_AGREE = 3
#: Databases and the documents of old programs only come in full sectors.  Nothing has been added
#: to such a file, and how much longer it is than another one of them says nothing.
_SECTOR = 512
#: It is the last files to disappear from a folder that are asked about,
_LAST_GONE = 64
#: and for each of them so many of the latest that are there may be a copy, though none that is
#: older than so many seconds.
_LATEST, _YOUNG_SEC = 4, 600.0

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


def copies(gone: Mapping[str, Stamp], there: Mapping[str, Stamp]) -> dict[str, str]:
    """Which of the files that are *there* is an encrypted copy of which that is *gone*?

    They can be called anything, but nothing is left out, so their lengths give them away: each
    is as much longer than the document as the others are than theirs.
    """
    by_length: dict[int, list[str]] = {}
    for name, (length, *_dates) in there.items():
        if length % _SECTOR:
            by_length.setdefault(length, []).append(name)
    lengths = sorted(by_length)
    for fill_up in (1, _BLOCK):              # nothing, or the last block
        full = {
            name: length if fill_up == 1 else (length // fill_up + 1) * fill_up
            for name, (length, *_dates) in gone.items()
        }
        votes, voters = Counter[int](), set(full.values())
        for length in voters:
            longer = bisect_left(lengths, length), bisect_right(lengths, length + _MOST_ADDED)
            votes.update(copy - length for copy in lengths[slice(*longer)])
        added, agree = max(votes.items(), key=lambda vote: (vote[1], -vote[0]), default=(0, 0))
        if agree >= _AGREE and agree * 3 >= len(voters) * 2:
            return {
                name: by_length[length + added].pop() for name, length in full.items()
                if by_length.get(length + added)
            }
    return {}


@dataclass(slots=True)
class News:
    """What is different now, and has not been before that moment."""

    since: float = 0.0
    #: Folders that were there before us or are on a new drive, with the files in them, how long
    #: these are and when they were written to.
    listed: list[tuple[str, dict[str, tuple[int, int]]]] = field(default_factory=list)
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
    #: These are not where they were, but may only have been moved: that remains to be seen.
    #: Nobody asks unless we are ahead of the news from the kernel.
    missing: dict[str, Stamp] = field(default_factory=dict)
    #: Those of them that only a copy is left of, and which one that is.
    replaced: dict[str, str] = field(default_factory=dict)


def _stride(count: int) -> int:
    """Whoever goes on by so many each time, round and round, comes by all of them - and every
    further one is from the middle of what has been left out so far."""
    step = max(1, round(count * 0.618))
    while math.gcd(step, count) > 1:
        step += 1
    return step


def _last_changed(folder: str) -> float:
    """When was something put in there, or taken away?"""
    try:
        info = os.stat(folder)
    except (OSError, ValueError):
        return -math.inf
    return max(info.st_mtime, info.st_ctime)


def _scattered(items: Sequence[str]) -> Iterator[str]:
    """All of them, taken from all over the place."""
    count, step = len(items), _stride(len(items))
    return (items[number * step % count] for number in range(count))


class _Listing:
    """The files in one folder, and the names of the folders in it."""

    __slots__ = ("names", "stamps", "folders", "itself", "when", "since")

    def __init__(
        self, names: list[str], stamps: list[int], folders: list[str],
        itself: tuple[int, int, int], when: float,
    ) -> None:
        self.names = "\0".join(names)
        self.stamps = array("q", stamps)
        self.folders = "\0".join(folders)
        self.itself = itself                 # device, number and date
        self.when = when                     # we were here the last time
        self.since = time.monotonic()        # and the first time

    def __len__(self) -> int:
        return len(self.stamps) // _PARTS

    def stamp(self, name: str) -> Stamp | None:
        """The same as with :meth:`files`, only that there may be thousands of others."""
        names, stamps = f"\0{self.names}\0", self.stamps
        at = names.find(f"\0{name}\0")
        first = names.count("\0", 0, at) * _PARTS
        if at < 0 or not stamps:
            return None
        return tuple(stamps[first : first + _PARTS])  # type: ignore[return-value]

    def files(self) -> dict[str, Stamp]:
        if not self.stamps:
            return {}
        numbers = iter(self.stamps)
        return dict(zip(self.names.split("\0"), zip(*[numbers] * _PARTS)))  # type: ignore[arg-type]

    def below(self) -> list[str]:
        return self.folders.split("\0") if self.folders else []


@dataclass(slots=True)
class _Missing:
    """A file that is not where it was.  It may only have been moved."""

    stamp: Stamp
    since: float                         # we have known since then (that clock only goes on),
    seen: float                          # it was still there then (by the one on the wall),
    elsewhere: float = math.inf          # and that is when it was found in another place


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
    unless they have been changed after *since*.

    Next to the news from the kernel, *known* tells whether somebody has looked at a file in
    this very state already, or (``None``) is about to.  And that a file is gone is only news as
    long as it is *missed*.  Everything is gone through every now and then in this case, and
    that is all.

    What lies on a drive that is *far* away is not news just because the drive is: to look into
    all of it means to fetch it first.  Nor is what a *view* shows of other folders.
    """

    def __init__(
        self,
        read: Callable[[str], tuple[list[os.DirEntry[str]], list[str]]],
        *,
        since: float = math.inf,
        follow: bool = False,
        known: Callable[[str, Stamp], bool | None] | None = None,
        missed: Callable[[str], bool] = lambda path: True,
        far: Callable[[int], bool] = lambda device: False,
        view: Callable[[int], bool] = lambda device: False,
        limit: int = MOST_FILES,
    ) -> None:
        self._read = read
        self._since = since * 1e9
        self._follow = follow
        self._known, self._is_missed = known, missed
        self._far, self._view = far, view
        self._limit = limit
        #: Every so many seconds, unless that would take too much: more than this *share* of
        #: one core.  If somebody stands still until everything has been compared, it may be more.
        self.pace, self.share = 0.5, SHARE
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
        # Where there was no telling yet: when to come back, and how long that is.
        self._soon: dict[str, tuple[float, float]] = {}
        self._undecided = False              # is there anything like that in this folder?
        #: To be looked at before anything else, and what is in them: folders that we have been
        #: sent to, and those on a drive that has just been plugged in.
        self._errands: dict[str, int] = {}
        # Not where they were, and since when they are missing.  They may turn up in a folder
        # that has yet to be asked.
        self._gone: dict[str, _Missing] = {}
        self._gone_folders: dict[str, float] = {}
        # The last of them from each folder, noted while we are ahead of the news.
        self._just_gone: dict[str, dict[str, Stamp]] = {}
        self._searched_until = 0.0           # see gone_for_good()
        self._turned_up: list[str] = []      # and in which folders they were in the end

        self._news = News()
        self._been_everywhere = False        # at least once
        self._under_way: Iterator[None] | None = None    # going through everything
        #: How long it took to go through everything the last time.
        self.took = 0.0
        self._took_so_far = 0.0              # and this time
        self._took_for_news = self._took_for_big = 0.0
        self._everything = _Duty(1 / SHARE - 1)
        self._asking, self._asking_some = _Duty(_ASKING_REST), _Duty(_ASKING_SOME_REST)
        self._visiting_busy, self._visiting_small = _Duty(_BUSY_REST), _Duty(_SMALL_REST)
        self._looking_again = _Duty(_BUSY_REST)
        self._glances = self._last_glance = 0            # go on, as it is other files each time
        self._in_between: Iterator[str] | None = None    # those that are asked then
        self._ahead = False                  # of the news from the kernel, right now
        self._rest_of_it: Iterator[str] | None = None    # going through what we know then
        self._looking_ahead = _Duty(_AHEAD_REST)

    # ------------------------------------------------------------------
    # what to go through
    # ------------------------------------------------------------------
    @property
    def roots(self) -> list[str]:
        return list(self._roots)

    def add(self, root: str, kind: int = THERE_BEFORE) -> None:
        self._roots[root] = kind
        self.begin_again()

    def remove(self, root: str) -> None:
        """This one is none of our business any more."""
        self._never_mind(root)
        del self._roots[root]
        self.begin_again()

    def drop(self, folder: str, *, look: bool = True) -> None:
        """It is out of reach, or something else is there now: a drive has been plugged in, or
        taken away.  That does not say anything about the files that were in it."""
        self._never_mind(folder)
        if folder in self._roots:
            self._roots[folder] = FOUND
            self.begin_again()
        elif look:
            self.visit(folder, FOUND)

    def _never_mind(self, folder: str) -> None:
        inside = os.path.join(folder, "")
        self._forget(folder)
        for waiting in (self._errands, self._gone, self._gone_folders):
            for path in [path for path in waiting if path == folder or path.startswith(inside)]:
                del waiting[path]

    def visit(self, folder: str, kind: int = NEW) -> None:
        """Something may have been going on there, so have a look before its turn comes.

        *kind* is what is in there, if nobody has seen it before.
        """
        self._errands[folder] = max(kind, self._errands.get(folder, kind))

    def clock_put_back(self, seconds: float) -> None:
        self.known_until -= seconds
        for listing in self._seen.values():
            listing.when -= seconds
        for file in self._gone.values():
            file.seen -= seconds
            file.elsewhere -= seconds
        self._busy.clear()

    def last_seen(self, path: str) -> Stamp | None:
        """What this file was like when we came by.  Anybody may ask, from another thread too:
        whoever does so in the wrong moment only gets no answer, or an old one."""
        if (file := self._gone.get(path)) is not None:
            return file.stamp
        listing = self._seen.get(os.path.dirname(path))
        return listing.stamp(os.path.basename(path)) if listing is not None else None

    # ------------------------------------------------------------------
    # when, and how much of it
    # ------------------------------------------------------------------
    @property
    def in_parts(self) -> bool:
        """Does it take too long to look at everything each time?"""
        return self._known is None and self.took > _NEXT_TO_NOTHING

    @property
    def undecided(self) -> bool:
        """Are there files of which nobody could tell so far whether anything is new about
        them?"""
        return bool(self._soon)

    @property
    def pause(self) -> float:
        """How long until there is something to do."""
        if self._errands:
            return 0.0
        due = [self._next]
        if self.in_parts:
            due += [duty.due(self.pace) for duty in self._parts]
        if self._soon:
            due.append(max(self._looking_again.due(0.0), min(self._soon.values())[0]))
        return max(0.0, min(due) - time.monotonic())

    @property
    def _parts(self) -> tuple[_Duty, ...]:
        parts = self._visiting_busy, self._visiting_small, self._asking
        return (*parts, self._asking_some) if self._has_many_folders else parts

    @property
    def _has_many_folders(self) -> bool:
        return len(self._seen) > _MANY_GLANCES * _AT_A_GLANCE

    @property
    def _next(self) -> float:
        """When to go on with going through everything, or to begin again."""
        if not self._been_everywhere:
            return -math.inf                 # until then we do not know our way around
        if self._under_way is not None and self._known is not None:
            return self._everything.due(0.0)
        return self._everything.due(self.pace)

    def begin_again(self) -> None:
        """Go through everything, starting now."""
        self._under_way, self._everything.ended = None, -math.inf

    def look(self, seconds: float = math.inf) -> News:
        """Do what is due, but not go on for much longer than so many *seconds*.

        Without a limit: go through everything right now.
        """
        news, began = News(self.known_until), time.time()
        self._news, at_once, all_asked = news, seconds == math.inf, False
        self._run_errands(seconds)
        if at_once:
            self.begin_again()
        elif self.in_parts:
            self._do(self._visiting_busy, self._look_at_the_busy)
            self._do(self._visiting_small, self._look_at_the_small)
            all_asked = self._do(self._asking, self._ask_all)
            if self._has_many_folders:
                self._do(self._asking_some, self._ask_some)
            left = self.share - sum(duty.share(self.pace) for duty in self._parts)
            self._everything.rest = 1 / left - 1
            seconds = max(_SHORTEST_SEC, self.pace / self._everything.rest)
        else:
            self._everything.rest = 1 / self.share - 1
            self._look_again()
        if time.monotonic() >= self._next and self._go_on(seconds):
            all_asked = all_asked or at_once or not self.in_parts
            self._run_errands(seconds)       # what has turned up belongs to it
        all_asked = all_asked and not self._errands

        # A file or a folder that is not where it was may only have been moved.
        if all_asked:
            self._empty_gone_folders()
        self._recognise_moved()
        if all_asked:
            wait = _TOLD_SEC if self._known is not None else 0.0
            compared = min([began, *(listing.when for listing in self._seen.values())])
            self._tell_what_is_gone(time.monotonic() - wait, compared)
            self._just_gone.clear()
            self.known_until = compared - wait
        elif self._known is None:            # and who knows when all have been asked
            news.missing = {path: file.stamp for path, file in self._gone.items()}
        self._news = News()                  # that one can be big
        return news

    def _run_errands(self, seconds: float) -> None:
        """There may be a whole drive to go through, and other things have to be done as well."""
        started = time.monotonic()
        while self._errands and time.monotonic() - started < seconds:
            folder, kind = self._errands.popitem()
            if self._is_room_for(folder):
                below: list[tuple[str, int]] = []
                self._look(folder, kind, below, _UNSEEN_ONES)
                self._errands.update(below)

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
            self.took = self._took_so_far
            self._sum_up()
        return complete

    @property
    def pause_ahead(self) -> float:
        """How long until it is time for :meth:`look_ahead`."""
        pace = _PACE_AHEAD if self._rest_of_it is None else 0.0
        return max(0.0, self._looking_ahead.due(pace) - time.monotonic())

    def look_ahead(self, seconds: float = math.inf, before: float = math.inf) -> News:
        """The news are seconds behind, so go through the files we know without waiting for them.

        Only through those: in what is being unpacked there is nothing to lose yet.  Whatever is
        said about a file may be said for a second time when the news come in.  Where there are
        none, what is being unpacked is known to us as well, except for folders from *before*.
        """
        started, news = time.monotonic(), News(self.known_until)
        if seconds == math.inf or started > self._looking_ahead.due(_SOON_SEC):
            self._rest_of_it = None          # what was left the last time is long out of date
        elif self.pause_ahead:
            return news
        if self._rest_of_it is None:
            self._rest_of_it = self._glance_at([
                folder for folder, listing in self._seen.items()
                if listing.since < before and not self._far(listing.itself[0])
            ])
        self._news, self._ahead = news, True
        below: list[tuple[str, int]] = []
        try:
            for folder in self._rest_of_it:
                if folder:
                    self._look(folder, NEW, below)
                if time.monotonic() - started >= seconds:
                    break
            else:
                self._rest_of_it = None
        finally:
            if before < math.inf:            # nobody else will tell of these
                self._recognise_moved()
                self._errands.update(below)
            self._news, self._ahead = News(), False
            self._looking_ahead.done(time.monotonic() - started)
        news.missing = {path: file.stamp for path, file in self._gone.items()}
        return news

    def _glance_at(self, folders: list[str]) -> Iterator[str]:
        """Until each file in there has been asked for.  Yields a folder if it has to be compared,
        and nothing but "" where there is no need to."""
        folders = list(_scattered(folders))
        starts = [0, *accumulate(len(self._seen[folder]) for folder in folders)]
        files = starts[-1]
        if files + _AS_MANY_FILES * len(folders) <= _AT_A_GLANCE:
            yield from (folder if folder in self._seen else "" for folder in folders)
            return
        # There may be thousands of folders with hardly anything in them.  So it is not from each
        # of them that a file is asked for, but every so many files, wherever these are.
        parts, turns = (max(1, math.ceil(n / _AT_A_GLANCE * 2)) for n in (files, len(folders)))
        next_one = self._last_glance + 1
        for glance in range(next_one, next_one + max(parts, turns)):
            self._last_glance = glance       # (somebody else may be at it in between)
            for folder in folders[glance * _stride(turns) % turns :: turns]:
                yield folder if self._has_another_date(folder) else ""
            at = glance * _stride(parts) % parts
            while at < files:
                number = bisect_right(starts, at) - 1
                folder, first = folders[number], at - starts[number]
                yield folder if self._is_different(folder, first, parts) else ""
                at += math.ceil((starts[number + 1] - at) / parts) * parts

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

    def _look_again(self) -> None:
        """Where there was no telling."""
        now, spent = time.monotonic(), 0.0
        due = [folder for folder, (when, _wait) in self._soon.items() if when <= now]
        if not due or now < self._looking_again.due(0.0):
            return
        for folder in due:
            started = time.monotonic()
            if self._is_room_for(folder):    # (new folders in there may be thousands, and wait)
                self._look(folder, NEW, [])
            took = time.monotonic() - started
            when, wait = self._soon.pop(folder, (now, 0.0))
            if when > now:                   # or else it is settled, or not there any more
                big = took > _BIG_FOLDER_SEC
                self._soon[folder] = when + took * _BIG_FOLDER_REST * big, wait
                spent += 0.0 if big else took
        self._looking_again.done(spent)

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
            together += self.took * size[root] / max(whole, 1)
            if together <= _NEXT_TO_NOTHING:
                self._small.append(root)
        self._everything.rest = 1 / self.share - 1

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
            listing = self._seen.get(folder)
            if listing is None:
                continue                     # it has been moved meanwhile
            if self._known is not None and self._far(listing.itself[0]):
                listing.when = time.time()   # the news have to do: nobody is asked about files
                continue                     # over the network again and again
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
        parts = max(1, self._files // _AT_A_GLANCE)
        self._glances += _stride(parts)
        different = [
            folder for number, folder in enumerate(self._seen, self._glances)
            if self._has_another_date(folder) or self._is_different(folder, number % parts, parts)
        ]
        started = time.monotonic()
        complete = self._look_at(different)
        self._took_for_news = time.monotonic() - started - self._took_for_big
        return complete

    def _ask_some(self) -> bool:
        """The protected folders themselves, and some folders and files from all over the place."""
        if self._in_between is None:
            self._in_between = self._glance_at(list(self._seen))
        asked = [*islice(self._in_between, _AT_A_GLANCE)]
        if len(asked) < _AT_A_GLANCE:
            self._in_between = None
        different = {folder for folder in self._roots if self._has_another_date(folder)}
        started = time.monotonic()
        complete = self._look_at(different.union(asked) - {""})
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
    def _has_another_date(self, folder: str) -> bool:
        """Then something has been put in there, or is gone, or has another name."""
        listing = self._seen.get(folder)
        try:
            info = os.stat(folder)
        except (OSError, ValueError):
            return False                     # what became of it is seen in the one above
        itself = info.st_dev, info.st_ino, info.st_mtime_ns
        return listing is not None and itself != listing.itself

    def _is_different(self, folder: str, first: int, parts: int) -> bool:
        """As far as can be told from the *first* of its files and one in so many after it."""
        listing = self._seen.get(folder)
        asked = range(first, len(listing) if listing is not None else 0, parts)
        if listing is None or not asked:
            return False
        names, inside = listing.names.split("\0"), os.path.join(folder, "")
        for at in asked:
            try:
                info = os.stat(inside + names[at], follow_symlinks=self._follow)
            except FileNotFoundError:
                return True
            except (OSError, ValueError):
                continue                     # nobody can tell what has become of it
            # Size and dates have to do: a list says less about the rest on some systems.
            if stamp_of(info)[:3] != tuple(listing.stamps[at * _PARTS : at * _PARTS + 3]):
                return True
        return False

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
            before, kind = None, THERE_BEFORE if self._view(itself[0]) else FOUND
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
        now, self._undecided = _Listing(names, stamps, folders, itself, began), False
        if before is None and kind == NEW:
            above = self._seen.get(os.path.dirname(folder))
            if above is not None and above.itself[0] != itself[0]:
                kind = THERE_BEFORE if self._view(itself[0]) else FOUND
            elif (before := self._former(folder, now)) is not None:
                # Nobody would come by those in it this time.
                todo += [(path, NEW) for path in reversed(self._below(folder)[1:])]
        if before is not None:
            now.since = before.since
        if self._far(itself[0]) and (kind == FOUND or self._known is not None):
            kind = THERE_BEFORE
        self._files += len(now) - (len(before) if before is not None else 0)
        self._seen[folder] = now
        self._places[itself[:2]] = folder

        inside = os.path.join(folder, "")
        if before is None:
            self._report_all(folder, inside, now, kind)
        elif now.stamps != before.stamps or now.names != before.names:
            self._compare(folder, inside, before, now)
        if self._undecided and not self._ahead:      # everything is looked at again afterwards
            self._come_back_soon(folder)
        elif self._soon and not self._undecided:
            self._soon.pop(folder, None)
        if before is None:
            below = [(inside + name, kind) for name in reversed(folders)]
            if kind == NEW or which == _ALL_OF_THEM:
                todo += below
            else:                            # a drive, and that can be a big one
                self._errands.update(below)
            return len(names)
        if which != _NEW_ONES or now.folders != before.folders:
            had = set(before.below())
            for name in reversed(folders):
                path = inside + name
                if path in self._errands:
                    continue                 # we know better what is in there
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
                    self._gone_folders.setdefault(path, time.monotonic())
        return len(names)

    def _report_all(self, folder: str, inside: str, now: _Listing, kind: int) -> None:
        """Of a folder that nobody has seen before."""
        if not now.stamps:
            return
        news, files = self._news, now.files()
        if kind == FOUND:
            news.found.extend(
                (inside + name, stamp) for name, stamp in files.items()
                if self._known is None or not self._known(inside + name, stamp)
            )
        else:
            since = self._since if kind == THERE_BEFORE else -math.inf
            wait = []
            for name, stamp in files.items():
                if max(stamp[1:3]) > since:
                    different = self._is_news(inside + name, stamp)
                    if different:
                        news.new.append((inside + name, stamp))
                    elif different is None:
                        wait.append(name)
            for name in wait:                # as if we had not seen it yet
                del files[name]
            if wait:
                self._keep(now, files)
        if kind == NEW:
            self._note_busy(folder, time.time())
        else:
            news.listed.append((folder, {name: stamp[:2] for name, stamp in files.items()}))

    def _compare(self, folder: str, inside: str, before: _Listing, now: _Listing) -> None:
        news, old, files, latest, waiting = self._news, before.files(), now.files(), 0, False
        for name, stamp in list(files.items()):
            was = old.pop(name, None)
            if was == stamp:
                continue
            if was is None:
                kind = news.new
                self._gone.pop(inside + name, None)      # it is back
            elif was[:2] != stamp[:2]:
                kind = news.changed
            elif was[3] == stamp[3]:
                kind = news.touched
            else:
                continue                     # only its rights
            different = self._is_news(inside + name, stamp)
            if different is None:            # next time, compared with what it was like before
                waiting = True
                if was is None:
                    del files[name]
                else:
                    files[name] = was
                continue
            if different:
                kind.append((inside + name, stamp))
            latest = max(latest, *stamp[1:3])
        for name, stamp in old.items():
            self._gone.setdefault(inside + name, _Missing(stamp, time.monotonic(), before.when))
        if self._ahead:
            self._look_for_copies(folder, inside, old, now, files)
        if waiting:
            self._keep(now, files)
        if latest or old:
            self._note_busy(folder, min(latest / 1e9 if latest else math.inf, time.time()))

    def _look_for_copies(
        self, folder: str, inside: str, old: dict[str, Stamp], now: _Listing,
        files: dict[str, Stamp],
    ) -> None:
        """What is new, and what is gone, we leave to the kernel to tell.  But not if the one is
        all that is left of the other."""
        if old:
            just_gone = {**self._just_gone.pop(folder, {}), **old}
            self._just_gone[folder] = dict(list(just_gone.items())[-_LAST_GONE:])
        elif folder not in self._just_gone:
            return
        there = now.files()                  # also those that we were not going to mention
        itself = {(stamp[4], *stamp[:2]) for stamp in there.values()}
        gone = {
            name: stamp for name, stamp in self._just_gone[folder].items()
            if stamp[0] and inside + name in self._gone and (stamp[4], *stamp[:2]) not in itself
        }
        if len(gone) < _AGREE:
            return
        long_ago = (time.time() - _YOUNG_SEC) * 1e9
        dates = {name: max(stamp[1:3]) for name, stamp in there.items()}
        latest = nlargest(_LATEST * len(gone), dates, key=dates.__getitem__)
        young = {name: there[name] for name in latest if dates[name] > long_ago}
        for name, copy in copies(gone, young).items():
            self._news.replaced[inside + name] = inside + copy
            if copy not in files:
                files[copy] = there[copy]
                self._news.new.append((inside + copy, there[copy]))

    def _keep(self, listing: _Listing, files: dict[str, Stamp]) -> None:
        """Remember these files instead of those that are there now."""
        self._files += len(files) - len(listing)
        listing.names = "\0".join(files)
        listing.stamps = array("q", (part for stamp in files.values() for part in stamp))

    def _is_news(self, path: str, stamp: Stamp) -> bool | None:
        """Is there anything to say about it?  ``None`` if that remains to be seen."""
        if self._known is None:
            return True
        known = self._known(path, stamp)
        if known:
            return False
        now, limit = time.time() * 1e9, _TOLD_SEC * 1e9
        if known is None or not self._ahead and (
            self._soon.get(os.path.dirname(path), (0.0, 0.0))[1] < _SOON_LONGEST
            and any(0 <= now - date < limit for date in stamp[1:3])
        ):
            self._undecided = True
            return None
        return True

    def _come_back_soon(self, folder: str) -> None:
        _when, wait = self._soon.get(folder, (0.0, _SOON_SEC / 2))
        if folder in self._soon or len(self._soon) < _MOST_SOON:
            wait = min(wait * 2, _SOON_LONGEST)
            self._soon[folder] = time.monotonic() + wait, wait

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
            (file.stamp[4], *file.stamp[:2]): path for path, file in self._gone.items()
            if file.stamp[4]
        }
        new, news.new = news.new, []
        for path, stamp in new:
            old = places.pop((stamp[4], *stamp[:2]), None)
            if old is None:
                news.new.append((path, stamp))
            else:
                news.moved.append((old, path, stamp))
                del self._gone[old]

    def _tell_what_is_gone(self, late: float, compared: float) -> None:
        """It has been missing since then at least, and *compared* is when everything was."""
        missing = {path: file for path, file in self._gone.items() if file.since <= late}
        found = self._find([path for path in missing if self._is_missed(path)])
        for path, file in missing.items():
            if path in found:
                if file.elsewhere == math.inf:
                    file.elsewhere = time.time()
                if file.elsewhere >= compared:
                    continue                 # we are going to come across it there
                self._news.moved.append((path, *found[path]))
            elif self._is_missed(path):
                self._news.gone.append(path)
            del self._gone[path]

    def gone_for_good(self, missing: Iterable[str]) -> list[str]:
        """Which of these are in no other folder, either?

        Somebody may encrypt his documents himself and put the originals away.  Whoever sees
        that a file is not where it was does not know yet, and when the news are late it takes
        a while until the kernel says so.  Those that have been found once are left out.
        """
        paths = [path for path in missing if self._gone[path].elsewhere == math.inf]
        in_a_hurry = time.monotonic() < self._searched_until
        found = self._find(paths, 0.0 if in_a_hurry else _SEARCH_SEC)
        for path in found:
            self._gone[path].elsewhere = time.time()
        if not in_a_hurry and len(paths) - len(found) >= _AGREE:
            # Somebody is deleting files this very moment.
            self._searched_until = time.monotonic() + _NOT_AGAIN_SEC
        return [path for path in paths if path not in found]

    def _around(self, paths: Iterable[str]) -> dict[str, float]:
        """The folders above these files and those next to them, and how many steps away."""
        above: dict[str, float] = {}
        for path in paths:
            folder, steps = os.path.dirname(path), 0
            while folder in self._seen and steps < above.get(folder, steps + 1):
                above[folder] = steps
                folder, steps = os.path.dirname(folder), steps + 1
        next_to_them = {
            os.path.join(folder, name): steps + 1
            for folder, steps in above.items() for name in self._seen[folder].below()
        }
        return {**next_to_them, **above}

    def _find(
        self, paths: list[str], seconds: float = math.inf
    ) -> dict[str, tuple[str, Stamp]]:
        """Where are they now?  In a folder that is new, or has changed since they were last
        seen, if they are anywhere at all.

        Most likely it is where others have turned up.  Else to look for them takes so many
        *seconds* at most, and half of that to find out which folders have changed.  Whoever
        puts something away does not go far, as a rule, let alone into the depths of a project,
        and has only just done it: so the nearest and the last to change take turns.
        """
        if not paths:
            return {}

        def itself(name: str, stamp: Stamp) -> tuple[Any, int, int]:
            # A list on Windows has no numbers.  But there it says when the file was made.
            return stamp[4] or (name, stamp[2]), stamp[0], stamp[1]

        began, wanted, signs = time.monotonic(), {}, set()
        for path in paths:
            name, stamp = os.path.basename(path), self._gone[path].stamp
            wanted[itself(name, stamp)] = path
            signs |= {name, stamp[4]}
        since = min(self._gone[path].seen for path in paths) - _COARSE_GRAIN_SEC
        found: dict[str, tuple[str, Stamp]] = {}
        searched: set[str] = set()

        def look_into(folder: str) -> list[str]:
            """Is any of them in there?  And which folders are?"""
            searched.add(folder)
            try:
                files, below = self._read(folder)
                for entry in files:
                    if entry.name in signs or entry.inode() in signs:
                        stamp = stamp_of(entry.stat(follow_symlinks=self._follow))
                        if (path := wanted.pop(itself(entry.name, stamp), "")):
                            found[path] = entry.path, stamp
                            others = [place for place in self._turned_up if place != folder]
                            self._turned_up = [folder, *others[: _MOST_PLACES - 1]]
            except (OSError, ValueError):
                return []
            return below

        for folder in self._turned_up:
            if wanted and _last_changed(folder) >= since:
                look_into(folder)
        if not wanted:
            return found

        away = self._around(paths)
        nearest: list[tuple[float, float, str]] = []
        latest: list[tuple[float, float, str]] = []

        def note(folder: str) -> None:
            steps, changed = away.get(folder, math.inf), _last_changed(folder)
            if changed >= since or folder not in self._seen:
                heappush(nearest, (steps, -changed, folder))
                heappush(latest, (-changed, steps, folder))

        others: list[str] = []
        if seconds:
            others = [folder for folder in _scattered([*self._seen]) if folder not in away]
            others.sort(key=lambda folder: folder.count(os.sep))
        for number, folder in enumerate(chain(sorted(away, key=away.__getitem__), others)):
            if number % _LEAST_ASKED == 0 < number and time.monotonic() - began > seconds / 2:
                break
            listing = self._seen.get(folder)
            if listing is not None and not self._far(listing.itself[0]):
                note(folder)
        while wanted and (todo := latest if len(searched) % 2 else nearest):
            if len(searched) >= _MOST_SEARCHED or (
                len(searched) >= _LEAST_SEARCHED and time.monotonic() - began > seconds
            ):
                break
            *_order, folder = heappop(todo)
            if folder in searched:
                continue
            for name in look_into(folder):
                path = os.path.join(folder, name)
                if path not in self._seen:       # nobody has asked for that one yet
                    away[path] = away.get(folder, math.inf) + 1
                    note(path)
        return found

    def _empty_gone_folders(self) -> None:
        for gone, since in self._gone_folders.items():
            if gone in self._seen and not os.path.lexists(gone):
                for folder in self._below(gone):
                    inside = os.path.join(folder, "")
                    before = self._seen[folder]
                    for name, stamp in before.files().items():
                        self._gone[inside + name] = _Missing(stamp, since, before.when)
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
