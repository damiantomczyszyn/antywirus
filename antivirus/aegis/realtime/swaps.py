"""Which deleted documents is an encrypted copy all that is left of?

Much ransomware leaves the original alone, writes an encrypted copy of it under a random
name, and then deletes it.  Neither half of that means anything by itself: a new file full
of noise may be a backup that has just been downloaded, and documents are deleted all the
time.  Nor do both, if they only happen one after the other: people copy such backups from
a stick and tidy up next.

What the two halves of one deed have in common is their **length**.  Encryption leaves
nothing out, and what it adds - a key, a checksum - is as long for one file as it is for
the next.  So a document belongs to a copy that is longer than it was by just as much as
the other copies are longer than theirs.  One file may well be 28 bytes longer than some
other by accident, but not three in a row.

Backup programs that encrypt make copies like that as well, and somebody may delete a few
of the files that are in the backup.  But then most copies still have their originals,
while an attack leaves none.  The other way round, if most of the documents that have
disappeared have no copy, those that seem to have one are an accident after all.

If everything went into one archive there is a single file for all of them, and only its
length to go by.  So this takes many documents, and few files that could be the one.
"""

from __future__ import annotations

import math
import os
from bisect import bisect_left, insort
from collections import Counter
from collections.abc import Collection, Iterable, Mapping
from typing import NamedTuple

__all__ = ["JUST_MADE", "Swaps", "that_holds_all"]

#: This many documents have to agree on how much longer their copies are,
ENOUGH = 3
#: and it has to be that unlikely for them to do so by accident.
_UNLIKELY = 1e-4
#: At most as many copies whose originals are still there, for each that has replaced one,
_LEFT_ALONE = 1.5
#: and at most as many deleted documents without a copy.
_NO_COPY = 1.0
#: Nobody adds more than that to a file,
_MOST_ADDED = 4096
#: apart from a checksum for each piece of a long one: one byte to so many at most.
_PER_PIECE = 512
#: Many ciphers work in blocks of this size and fill up the last one.
_BLOCK = 16
#: What is encrypted so soon after it was written, in seconds, was made for that: the dump
#: of a database, say, which nobody needs any more afterwards.
JUST_MADE = 1.0
#: Reading a document, deleting it and writing the copy comes to the same.  So long after
#: it was deleted the copy may still turn up, in seconds.
_BEHIND = 2.0
#: So many numbers to either side tell what comes about by accident.
_AROUND = 32
#: Copies that one document is compared with, and documents that are compared anew.
_MOST_COMPARED = 512
#: So many documents, or more, may have gone into one file,
_ALL_IN_ONE = 10
#: if a file that has nothing to do with them would be as long in one case of so many.
_CHANCE = 30


class _Copy(NamedTuple):
    """A new file full of noise."""

    noted: float
    begun: float
    made: float                     # when it was last written to
    length: int                     # of what is in it, should that be written in letters
    seen: bool                      # was its author seen with it?


class _Gone(NamedTuple):
    """A document that has been deleted."""

    noted: float
    since: float                    # it was still there then
    length: int                     # 0 if nobody knows
    written: float                  # when, if that was not long ago

    def may_be_in(self, copy: _Copy) -> bool:
        return (
            copy.made <= self.noted + _BEHIND
            and not 0 <= copy.begun - self.written < JUST_MADE
        )


class Swaps:
    """Keeps account of the noise that one program has written, and of what it has deleted."""

    def __init__(self) -> None:
        # Everything is entered in order of time.  (A copy under a new name comes last, and
        # is only forgotten a little later for that.)
        self._copies: dict[str, _Copy] = {}
        self._gone: dict[str, _Gone] = {}
        self._copy_of: dict[str, str] = {}               # document -> what is left of it
        self._original: dict[str, str] = {}              # and the other way round
        self._by_length: list[tuple[int, str]] = []      # all of the copies
        self._added: int | None = None                   # see _with()
        self._votes: Counter[int] = Counter()            # for that, one for each document
        self._favourite = 0
        self._voters = self._cast = self._tried = 0
        self._news: list[str] = []
        self._attack: bool | None = None                 # None: to be found out

    def __contains__(self, path: str) -> bool:
        """Is it one of the new files full of noise?"""
        return path in self._copies

    # ------------------------------------------------------------------
    # what happens
    # ------------------------------------------------------------------
    def written(
        self, path: str, noted: float, begun: float, made: float, length: int,
        seen: bool = False,
    ) -> None:
        """A new file of noise, written between *begun* and *made*, or gone on with."""
        if path in self._original:
            return                           # on record already
        self.forget(path)
        self._copies[path] = copy = _Copy(noted, begun, made, length, seen)
        insort(self._by_length, (length, path))
        for document, gone in reversed(self._gone.items()):
            if gone.noted < made - _BEHIND:
                break
            if (
                0 <= length - gone.length <= _MOST_ADDED and document not in self._copy_of
                and gone.may_be_in(copy)
            ):
                self._vote(gone.length, [length], again=True)
                if path not in self._original:
                    self._look_for_copy(document)
        self._think_again()

    def deleted(
        self, document: str, noted: float, since: float, length: int, written: float = 0.0
    ) -> None:
        """A document has disappeared, between *since* and the moment that was *noted*.

        If it is not an old one, it was *written* then.
        """
        self.back(document)
        self._gone[document] = gone = _Gone(noted, since, length, written)
        if self._voters > max(20, 2 * len(self._gone)):
            self._count_again()              # most of them are out of date by now
        else:
            self._compare(gone)
        self._look_for_copy(document)
        self._think_again()

    def renamed(self, old: str, new: str) -> None:
        """A copy goes by another name."""
        copy = self._copies.pop(old, None)
        if copy is None:
            return
        self.forget(new)
        self._copies[new] = copy
        del self._by_length[bisect_left(self._by_length, (copy.length, old))]
        insort(self._by_length, (copy.length, new))
        document = self._original.pop(old, None)
        if document is not None:
            self._original[new], self._copy_of[document] = document, new

    def forget(self, copy: str) -> bool:
        """It is gone, or not noise after all.  ``False`` if it never was."""
        if copy not in self._copies:
            return False
        self._take_apart(self._original.get(copy))
        del self._by_length[bisect_left(self._by_length, (self._copies.pop(copy).length, copy))]
        return True

    def back(self, document: str) -> bool:
        """There is something at its place again.  ``False`` if it was not missing."""
        self._take_apart(document)
        return self._gone.pop(document, None) is not None

    def expire(self, cutoff: float, most: int) -> None:
        """Drop what was noted before *cutoff*, and the oldest if there is too much of it."""
        for table, drop in ((self._copies, self.forget), (self._gone, self.back)):
            while table:
                oldest = next(iter(table))
                if table[oldest].noted >= cutoff and len(table) <= most:
                    break
                drop(oldest)

    def take_over(self, other: Swaps, since: float) -> list[str]:
        """Whatever was noted *since* then was not the work of the *other* one."""
        gone = {path: entry for path, entry in other._gone.items() if entry.noted >= since}
        copies = {
            path: entry for path, entry in other._copies.items()
            if entry.noted >= since or other._original.get(path) in gone
        }
        together = {path: other._copy_of[path] for path in gone if path in other._copy_of}
        untold = set(other._news)
        for path in gone:
            other.back(path)
        for path in copies:
            other.forget(path)
        for mine, more in ((self._gone, gone), (self._copies, copies)):
            merged = sorted({**more, **mine}.items(), key=lambda item: item[1].noted)
            mine.clear()
            mine.update(merged)
        self._by_length = sorted((copy.length, path) for path, copy in self._copies.items())
        for document, path in together.items():
            if (
                document not in self._copy_of and path not in self._original
                and self._gone[document] is gone[document] and self._copies[path] is copies[path]
            ):
                self._put_together(document, path, news=document in untold)
        if self._added is None:
            self._added = other._added
        self._count_again()
        for document in self._gone:
            if document not in self._copy_of:
                self._look_for_copy(document)
        self._think_again()
        return [*gone, *copies]

    # ------------------------------------------------------------------
    # what to make of it
    # ------------------------------------------------------------------
    def unexplained(self) -> dict[str, int]:
        """The files of noise that are no copy of anything, and how long they are."""
        return {
            path: copy.length for path, copy in self._copies.items()
            if path not in self._original
        }

    def without_a_copy(self, since: float) -> dict[str, int]:
        """What has been deleted since then without a copy, and how long it was."""
        return {
            path: gone.length for path, gone in self._gone.items()
            if gone.noted >= since and path not in self._copy_of
        }

    def lost(self) -> Collection[str]:
        """Documents that only an encrypted copy is left of."""
        return self._copy_of.keys() if self._is_an_attack() else ()

    @property
    def doubtful(self) -> bool:
        """Some look like it, but there is more that speaks against it."""
        return len(self._copy_of) >= ENOUGH and not self._is_an_attack()

    def news(self) -> list[tuple[str, float, bool]]:
        """Those that nobody has been told about: when it happened, and was the author of
        the copy seen with it?"""
        if not self._news or not self._is_an_attack():
            return []
        found, self._news = self._news, []
        news = []
        for document in found:
            if document in self._copy_of:
                copy = self._copies[self._copy_of[document]]
                news.append((document, max(copy.made, self._gone[document].since), copy.seen))
        return news

    def _is_an_attack(self) -> bool:
        if self._attack is None:
            self._attack = self._speaks_for_itself()
        return self._attack

    def _speaks_for_itself(self) -> bool:
        together = len(self._copy_of)
        if together < ENOUGH:
            return False
        if (
            len(self._copies) - together <= together * _LEFT_ALONE
            and len(self._gone) - together <= together * _NO_COPY
        ):
            return True
        # What else was going on at that time counts, not what somebody did long before.
        begin = min(self._copies[copy].made for copy in self._original)
        end = max(self._gone[document].noted for document in self._copy_of)
        alone = sum(
            begin <= copy.made <= end for path, copy in self._copies.items()
            if path not in self._original
        )
        without = sum(
            begin <= gone.noted <= end and gone.length > 0 for path, gone in self._gone.items()
            if path not in self._copy_of
        )
        return alone <= together * _LEFT_ALONE and without <= together * _NO_COPY

    # -- which belongs to which ------------------------------------------
    @staticmethod
    def _with(added: int, length: int) -> int:
        """How long is the copy of a document of that *length*?

        A number below zero stands for one that is added after the last block was filled up.
        """
        return length + added if added >= 0 else (length // _BLOCK + 1) * _BLOCK + ~added

    def _compare(self, gone: _Gone) -> None:
        near, at = [], bisect_left(self._by_length, (gone.length, ""))
        for length, path in self._by_length[at : at + _MOST_COMPARED]:
            if length > gone.length + _MOST_ADDED:
                break
            if gone.may_be_in(self._copies[path]):
                near.append(length)
        self._vote(gone.length, near)

    def _count_again(self) -> None:
        self._votes.clear()
        self._favourite = 0
        self._voters = self._cast = self._tried = 0
        for document in list(self._gone)[-_MOST_COMPARED:]:
            self._compare(self._gone[document])

    def _vote(self, length: int, copies: Iterable[int], *, again: bool = False) -> None:
        """Take down by how much these are longer.  None of them need be the right one."""
        if length <= 0:
            return
        self._voters += not again
        full = self._with(~0, length)
        more = {copy - length for copy in copies}
        more.update(~(copy - full) for copy in copies if copy >= full)
        if more:
            self._cast += len(more)
            self._votes.update(more)
            # If there is nothing to choose between two, less has been added rather than more.
            self._favourite = max(
                self._favourite, *more, key=lambda added: (self._votes[added], -abs(added)),
            )

    def _think_again(self) -> None:
        """Do more documents agree on something else than what has been gone by so far?"""
        self._attack = None
        added = self._favourite
        votes = self._votes[added]
        if votes < max(ENOUGH, len(self._copy_of) + 1, self._tried * 5 // 4 + 1):
            return
        average = self._by_accident(added)
        if votes < 2 * average and votes - average < self._voters - votes:
            return                           # it explains hardly any more than others do
        if _MOST_ADDED * _chance_of(votes, self._voters, average / self._voters) > _UNLIKELY:
            return
        self._tried = votes
        found = self._all_that_fit(added)
        if len(found) > len(self._copy_of):
            told = self._copy_of.keys() - set(self._news)
            for document in list(self._copy_of):
                self._take_apart(document)
            self._added, self._news = added, []
            for document, copy in found.items():
                self._put_together(document, copy, news=document not in told)

    def _by_accident(self, added: int) -> float:
        """How many votes would it get if there were nothing to it?

        As many as other numbers do, in particular those next to it: short files are more
        alike than long ones, and what a cipher has filled up only differs by whole blocks.
        """
        step = 1 if added >= 0 else _BLOCK
        near = [added + step * by for by in range(-_AROUND, _AROUND + 1) if by]
        near = [other for other in near if (other >= 0) == (added >= 0)]
        return max(
            self._cast / _MOST_ADDED, sum(self._votes[other] for other in near) / len(near),
        )

    def _all_that_fit(self, added: int) -> dict[str, str]:
        found: dict[str, str] = {}
        copies = self._by_length
        taken: set[str] = set()
        first = 0
        for document, gone in sorted(self._gone.items(), key=lambda item: item[1].length):
            if gone.length <= 0:
                continue
            least = self._with(added, gone.length)
            while first < len(copies) and (copies[first][0] < least or copies[first][1] in taken):
                first += 1
            for at in range(first, len(copies)):
                length, path = copies[at]
                if length > least + gone.length // _PER_PIECE:
                    break
                if path not in taken and gone.may_be_in(self._copies[path]):
                    found[document] = path
                    taken.add(path)
                    break
        return found

    def _look_for_copy(self, document: str) -> None:
        gone, added = self._gone[document], self._added
        if added is None or gone.length <= 0:
            return
        least = self._with(added, gone.length)
        for at in range(bisect_left(self._by_length, (least, "")), len(self._by_length)):
            length, path = self._by_length[at]
            if length > least + gone.length // _PER_PIECE:
                return
            if path not in self._original and gone.may_be_in(self._copies[path]):
                self._put_together(document, path)
                return

    def _put_together(self, document: str, copy: str, *, news: bool = True) -> None:
        self._copy_of[document], self._original[copy] = copy, document
        self._attack = None
        if news:
            self._news.append(document)

    def _take_apart(self, document: str | None) -> None:
        self._attack = None
        copy = self._copy_of.pop(document, None) if document is not None else None
        if copy is not None:
            del self._original[copy]


def that_holds_all(files: Mapping[str, int], documents: Mapping[str, int]) -> str | None:
    """Which of these *files* may be an archive of all the *documents*, going by its length?"""
    if len(documents) < _ALL_IN_ONE:
        return None
    lengths = _of_an_archive(documents)
    least, most = min(lengths)[0], max(lengths)[1]
    rivals = {path: length for path, length in files.items() if least / 4 < length < 4 * most}
    if sum(end - start for start, end in lengths) * len(rivals) * _CHANCE > least:
        return None
    return next(
        (path for path, length in rivals.items() if any(a <= length <= b for a, b in lengths)), None
    )


def _of_an_archive(documents: Mapping[str, int]) -> list[tuple[int, int]]:
    """How long it is, from and to, for each of the usual ways to put files into one."""
    count, plain = len(documents), sum(documents.values())
    # A tape archive has one block of 512 bytes in front of each file and fills up the last.
    # Two more are needed for each name that is too long for it, counted from the folder that
    # was packed or from the very top, and by some programs for the exact date of each file.
    blocks = sum(512 + -(-length // 512) * 512 for length in documents.values())
    folders = {os.path.dirname(path) for path in documents}
    above = len(os.fsencode(os.path.commonprefix(list(folders))))
    names = [len(os.fsencode(path)) for path in documents]
    longer = {count, *(sum(name - less > 100 for name in names) for less in (0, above))}
    more = 16 * 1024 + 2048 * len(folders)               # for those, and to end it with
    return [
        (plain, plain + 64 * count + 4096),
        *((blocks + 1024 * each, blocks + 1024 * each + more) for each in longer),
    ]


def _chance_of(times: int, of: int, share: float) -> float:
    """That at least so many *times* *of* so many something happens which usually happens to
    that *share* of them."""
    times = min(times, of)
    if not 0 < share < times / of:
        return float(share > 0)
    rare = math.exp(
        math.lgamma(of + 1) - math.lgamma(times + 1) - math.lgamma(of - times + 1)
        + times * math.log(share) + (of - times) * math.log1p(-share)
    )
    return rare / (1 - (of - times) / (times + 1) * share / (1 - share))
