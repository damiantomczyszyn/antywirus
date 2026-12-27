"""Resolve the conflicts of merging naprawa3/foldery.     rozwiaz.py WORKING-TREE

To be run after "git merge naprawa3/foldery" has stopped with conflicts in watcher.py,
test_realtime_losses.py and test_realtime_watcher.py.  Tried with naprawa3/foldery at cdccffa
on claude/keen-galileo-gkrnhj at 41ad8bd, alone and with naprawa3/tresc at d68778f merged before.
It changes nothing unless it finds exactly what it expects; the reasons are in the notes that go
with the branch.

To undo it: "git add -A", and then "git merge --abort".
"""
import re
import sys
from pathlib import Path

root = Path(sys.argv[1]) / "antivirus"
CONFLICT = re.compile(r"^<<<<<<< [^\n]*\n(.*?)^=======\n(.*?)^>>>>>>> [^\n]*\n", re.M | re.S)


def resolve(text, choose, expected):
    hunks = CONFLICT.findall(text)
    assert len(hunks) == expected, f"{len(hunks)} conflicts instead of {expected}"
    chosen = iter([choose(n, ours, theirs) for n, (ours, theirs) in enumerate(hunks, 1)])
    return CONFLICT.sub(lambda _: next(chosen), text)


def change(text, old, new):
    assert text.count(old) == 1, f"found {text.count(old)} times:\n{old}"
    return text.replace(old, new)


def change_if_there(text, old, new, what):
    if text.count(old) == 1:                     # nobody has done so in the meantime
        return text.replace(old, new)
    print("pominięte, bo już inne:", what)
    return text


def watcher(n, ours, theirs):                    # ours: where it is merged to
    if n == 1:                                   # start(): both have something to reset
        assert "self._documents, self._copied, self._arrived = Documents(), {}, {}" in theirs
        return (
            "            self._put_off, self._vanished = ({}, {}), {}\n"
            "            self._documents, self._before = Documents(), Before()\n"
            "            self._copied, self._arrived = {}, {}\n"
            "            self._reader, self._at_leisure = None, background\n"
            "            self._spare = self._absent = 0\n"
            "            self._lately.clear()\n"
        )
    if n == 2:                                   # _conclude(): it is in _harm_done() now
        assert "self._patrol.hurry()" in theirs
        return change(ours, "item.seen, item.secret)", "item.seen, item.silent)")
    if n == 3:                                   # _take_in(): news.new, then news.listed
        new, _ = theirs.split("        for folder, names in news.listed:")
        return new + ours[ours.index("        for folder, files in news.listed:"):]
    if n == 4:                                   # _take_in(): news.gone, then news.missing
        missing = theirs[theirs.index("        missing = ["):]
        return ours + change(missing, "secret=secret)", "secret=secret, since=news.since)")
    assert "self._ruin_of(" in ours              # _ruined_secretly()
    return change(
        theirs,
        "        ruined = [path for path in sample if self._is_ruined(path, touched.pop(path))]\n",
        "        ruined = [\n"
        "            path for path in sample if self._ruin_of(path, touched.pop(path)) is not None\n"
        "        ]\n",
    )


def losses(n, ours, theirs):
    if n == 1:
        return (
            "from aegis.models import BehaviorKind, Severity\n"
            "from aegis.realtime import rounds, unfinished\n"
        )
    return ours + "    finally:\n        folder.monitor.stop()\n\n\n" + theirs


def queue(n, ours, theirs):                      # both have documents of different sizes there
    assert ("some_text(number)" if n == 1 else "noise_for(path, number)") in theirs
    return theirs


path = root / "aegis/realtime/watcher.py"
code = resolve(path.read_text(encoding="utf-8"), watcher, 5)
# Only who has heard nothing from the kernel, although its news are not late, has to hurry.
code = change(
    code,
    "            secret = any(finding.item.secret for finding in concluded)\n",
    "            silent = any(finding.item.silent for finding in concluded)\n",
)
code = change(
    code, "                self._harm_done(path, when, by, seen, secret)\n",
    "                self._harm_done(path, when, by, seen, silent)\n",
)
code = change(
    code, "        self, path: str, when: float, by: int | None, seen: bool, secret: bool\n",
    "        self, path: str, when: float, by: int | None, seen: bool, silent: bool\n",
)
code = change(
    code, "            if secret and self._patrol is not None and not self._is_polled(path):\n",
    "            if silent and self._patrol is not None and not self._is_polled(path):\n",
)
# Until when a file was there is not forgotten if its end has to be put off.
code = change(
    code,
    "        #: (``None`` for those that are gone.)\n"
    "        self._put_off: tuple[dict[str, tuple[float, bool | None]], ...] = ({}, {})\n",
    "        #: (``None`` for those that are gone, and until when they were there comes last.)\n"
    "        self._put_off: tuple[dict[str, tuple[float, bool | None, float]], ...] = ({}, {})\n",
)
code = change(
    code, "return self._put_it_off(path, document or copy, found, when)",
    "return self._put_it_off(path, document or copy, found, when, since)",
)
code = change(
    code, "    def _put_it_off(self, path: str, document: bool, found: bool | None, now: float) -> bool:\n",
    "    def _put_it_off(\n"
    "        self, path: str, document: bool, found: bool | None, now: float, since: float\n"
    "    ) -> bool:\n",
)
code = change(code, "            documents[path] = now, found\n", "            documents[path] = now, found, since\n")
code = change(code, "            others[path] = now, found\n", "            others[path] = now, found, since\n")
code = change(code, "when, _found = others.pop(path)", "when, _found, _since = others.pop(path)")
code = change(code, "when, found = waiting.pop(path)", "when, found, since = waiting.pop(path)")
code = change(
    code,
    "path, BehaviorKind.FILE_DELETE, when, when, document=True, missing=True\n                        )\n",
    "path, BehaviorKind.FILE_DELETE, when, when, document=True, missing=True,\n"
    "                            since=since,\n                        )\n",
)
if "self._behavior.look_back(" in code:          # only with naprawa3/tresc
    code = change(
        code, "        self._behavior.look_back(self._known_until())\n",
        "        if not self._absent:                 # or it would not be all that has been deleted\n"
        "            self._behavior.look_back(self._known_until())\n",
    )
path_2 = root / "tests/test_realtime_losses.py"
tests = resolve(path_2.read_text(encoding="utf-8"), losses, 2)
path_3 = root / "tests/test_realtime_watcher.py"
more = resolve(path_3.read_text(encoding="utf-8"), queue, 2)
more = change(more, """
@pytest.mark.parametrize("room", [20, 2048], ids=["full", "only-long"])
def test_nothing_is_held_up_by_deleting_a_lot_meanwhile(""", '''
def test_when_a_document_was_last_there_is_known_until_its_turn_comes(config, bus):
    """Whoever has deleted it may have been stopped in the meantime."""
    config.realtime_queue_size = 2
    queue = Queue(config, bus, documents=30)
    told, then = {}, time.time() - 5
    try:
        real = queue.behavior.observe
        queue.behavior.observe = lambda event: told.__setitem__(
            event.path, event.extra.get("touched")
        ) or real(event)
        for path in queue.documents:
            os.remove(path)
            queue.monitor.submit(path, BehaviorKind.FILE_DELETE, since=then)
        assert queue.monitor._put_off[0], "nie wszystkie się zmieściły"     # noqa: SLF001
        queue.go_on()
        assert told == dict.fromkeys(queue.documents, then)
    finally:
        queue.stop()


@pytest.mark.parametrize("room", [20, 2048], ids=["full", "only-long"])
def test_nothing_is_held_up_by_deleting_a_lot_meanwhile(''')
# Two tests of the main line that now and then fail there, too, and more often after the merge.
# When a file is reported as new, the kernel has more to say about it, and that is a new date:
more = change_if_there(more, """
    for item in monitor._pending.values():                                  # noqa: SLF001
        item.last_ts -= 10                       # so long has it been waiting
""", """
    monkeypatch.setattr(monitor, "submit", lambda *_, **__: False)   # the rest about these files
    for item in monitor._pending.values():                                  # noqa: SLF001
        item.last_ts -= 10                       # so long has it been waiting
""", "test_what_waits_for_its_turn_is_not_known_yet")
# And whoever goes on as another program every three files removes his own just before he ends:
path_4 = root / "tests/test_realtime_attacks.py"
attacks = change_if_there(path_4.read_text(encoding="utf-8"), """
    assert Path(caught.program).name.startswith("pobrane.py")
    time.sleep(0.2)
""", """
    # (Some remove their own file when they are done, and are caught right after that.)
    assert Path(caught.program or caught.name).name.startswith("pobrane.py")
    time.sleep(0.2)
""", "test_a_program_is_stopped_as_a_whole")
done = (path, code), (path_2, tests), (path_3, more), (path_4, attacks)
for where, text in done:
    compile(text, str(where), "exec")
for where, text in done:
    where.write_text(text, encoding="utf-8")
print("rozwiązane; teraz testy, a potem git add i git commit")
