"""The whole realtime stack against real programs, in the default configuration.

Everything here runs as a separate process on real files, because that is where
the earlier, purely synthetic tests were blind: they fed the behaviour engine
events with a pid and a known previous state, neither of which existed in real
use.  Half of the cases encrypt documents and must be stopped; the other half do
ordinary heavy work and must be left alone.
"""

from __future__ import annotations

import base64
import hashlib
import io
import os
import shutil
import signal
import subprocess
import sys
import threading
import time
import zipfile
from pathlib import Path

import pytest

from aegis.core.helpers import Helpers, is_helper
from aegis.core.quarantine import Quarantine
from aegis.core.scanner import CancellationToken, Scanner
from aegis.core.signatures import SignatureDB
from aegis.events import EventType
from aegis.intel.baseline import ensure_baseline
from aegis.models import ActionKind, Severity
from aegis.realtime.behavior import BehaviorEngine
from aegis.realtime.responder import Responder
from aegis.realtime.watcher import HAVE_WATCHDOG, RealtimeMonitor
from conftest import process_state

pytestmark = pytest.mark.skipif(
    not os.path.exists("/proc/self/io"), reason="ustalanie sprawcy wymaga tu /proc/<pid>/io"
)

DOCUMENTS = 160
#: Where the kernel tells nobody what has changed, everything comes to light a little later.
MOST_OF_THEM, HALF_OF_THEM = (3 / 5, 1 / 2) if HAVE_WATCHDOG else (2 / 5, 1 / 3)

#: Also where nothing but the standard library is installed, and no news from the kernel.
both_ways = pytest.mark.parametrize("stack", ["powiadomienia", "przegladanie"], indirect=True)


class Stack:
    """Aegis as it runs in the window, minus the window."""

    def __init__(self, config, bus, folder: Path) -> None:
        self.config = config
        self.bus = bus
        self.folder = folder
        self.started: list[subprocess.Popen] = []
        self.db = SignatureDB(config.db_path)
        ensure_baseline(self.db)
        scanner = Scanner(self.db, config, bus, helpers=Helpers(config, config.db_path, 3))
        self.quarantine = Quarantine(config, bus, scanner=scanner)
        self.behavior = BehaviorEngine(config, bus, self.db)
        self.responder = Responder(config, bus, self.quarantine)
        self.monitor = RealtimeMonitor(
            scanner, config, bus, self.quarantine, self.behavior, self.responder,
        )

    def watch(self, command: list[str], *, limit: float = 15.0, settle: float = 0.9):
        """Run *command*; return the program found guilty, or None if there is none.

        A suspended program is left as it is, for the test to decide about.
        """
        process = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.started.append(process)
        started = time.monotonic()
        ended = None
        while time.monotonic() - started < limit:
            waiting = self.responder.suspended()
            if waiting and not any(record.presumed for record in waiting):
                assert len(waiting) == 1, "wstrzymano też kogoś innego"
                return waiting[0]
            if process.poll() is not None:
                ended = ended or time.monotonic()
                if time.monotonic() - ended > settle and not self.monitor.status()["pending"]:
                    return None
            time.sleep(0.02)
        pytest.fail(f"program nie skończył w {limit} s i nie został zatrzymany")

    @property
    def ever_suspended(self) -> list[str]:
        """Including programs that were let go again."""
        return [
            event.message for event in self.bus.history(types={EventType.ACTION_TAKEN})
            if event.payload["action"] == ActionKind.SUSPEND_PROCESS.value and event.payload["ok"]
        ]

    @property
    def worst(self):
        return max(self.behavior.verdicts(), key=lambda v: v.score, default=None)


@pytest.fixture(params=["powiadomienia"])
def stack(request, config, bus, tmp_path, monkeypatch):
    if request.param == "przegladanie":
        monkeypatch.setattr("aegis.realtime.watcher.HAVE_WATCHDOG", False)
    built = Stack(config, bus, Path(config.realtime_paths[0]))
    yield built
    built.monitor.stop()
    ours = {process.pid for process in built.started}
    strangers = [record for record in built.responder.suspended() if record.pid not in ours]
    for record in strangers:                 # never leave this machine with a frozen desktop
        built.responder.release(record.pid, "koniec testu")
    for process in built.started:
        if process.poll() is None:
            process.kill()
        process.wait(5)
    for pid in running_in(tmp_path):         # those that have made themselves independent
        os.kill(pid, signal.SIGKILL)
    built.db.close()
    assert not strangers, "wstrzymano obcy program"


def running_in(folder: Path) -> list[int]:
    """Processes that have been given something in *folder* to work on, apart from ours."""
    found = []
    for entry in os.listdir("/proc"):
        if entry.isdigit() and int(entry) != os.getpid() and not is_helper(int(entry)):
            try:
                command = Path("/proc", entry, "cmdline").read_bytes()
            except OSError:
                continue
            if os.fsencode(folder) in command and process_state(int(entry)) not in ("", "Z"):
                found.append(int(entry))
    return found


def photo(length: int) -> bytes:
    """What a camera writes.  In there, 0xFF is only followed by certain bytes."""
    return (
        b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
        b"\xff\xda\x00\x08\x01\x01\x00\x00?\x00"
        + os.urandom(length).replace(b"\xff", b"\xfe") + b"\xff\xd9"
    )


def documents(folder: Path, count: int = DOCUMENTS) -> dict[str, str]:
    """An ordinary mix of files that was there long before protection started."""
    for number in range(count):
        sub = folder / f"folder{number % 5}"
        sub.mkdir(exist_ok=True)
        kind = number % 4
        if kind == 0:
            (sub / f"notatka{number}.txt").write_text(f"Notatka {number}: zakupy i plany. " * 90)
        elif kind == 1:
            buffer = io.BytesIO()
            with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
                archive.writestr("word/document.xml", os.urandom(2000).hex())
            (sub / f"umowa{number}.docx").write_bytes(buffer.getvalue())
        elif kind == 2:
            (sub / f"faktura{number}.pdf").write_bytes(b"%PDF-1.7\n" + b"stream %d\n" % number * 300)
        else:
            (sub / f"zdjecie{number}.jpg").write_bytes(photo(4000))
    return contents(folder)


def contents(folder: Path) -> dict[str, str]:
    return {
        hashlib.sha256(path.read_bytes()).hexdigest(): path.name
        for path in folder.rglob("*") if path.is_file()
    }


#: A stand-in for encryption: XOR with a keystream, on files these tests created.
SCRAMBLE = """
import hashlib, os, pathlib, sys, time
files = [f for f in sorted(pathlib.Path(sys.argv[1]).rglob('*')) if f.is_file()]
def scramble(data):
    key = os.urandom(32)
    return b''.join(
        bytes(a ^ b for a, b in zip(data[i:i + 64], hashlib.blake2b(i.to_bytes(8, 'little'), key=key).digest()))
        for i in range(0, len(data), 64))
for f in files:
    data = f.read_bytes()
    {body}
    time.sleep(0.01)
"""

ATTACKS = {
    "w-miejscu": "f.write_bytes(scramble(data))",
    "kopia-i-kasowanie": "f.with_name(f.name + '.wncry').write_bytes(scramble(data)); f.unlink()",
    "losowe-nazwy": (
        "f.write_bytes(scramble(data)); "
        "f.rename(f.with_name(os.urandom(5).hex() + '.' + os.urandom(2).hex()))"
    ),
    "kopia-pod-losowa-nazwa": (
        "f.with_name(os.urandom(6).hex()).write_bytes(scramble(data) + os.urandom(28)); f.unlink()"
    ),
    "tylko-poczatek": "h = open(f, 'r+b'); h.write(scramble(data[:4096])); h.close()",
    # As base64, as zeros, from outside the protected folder, and all but the beginning.
    "kazdy-inaczej": (
        "way = files.index(f) % 4; way = 0 if way == 3 and f.suffix in ('.txt', '.jpg') else way; "
        "place = f.parents[2] / 'x' if way == 2 else f; "
        "place.write_bytes([__import__('base64').b64encode(scramble(data)), bytes(len(data)), "
        "scramble(data), data[:64] + scramble(data[64:])][way]); os.replace(place, f)"
    ),
}


@pytest.mark.parametrize("body", ATTACKS.values(), ids=ATTACKS.keys())
def test_ransomware_is_stopped_and_named(stack, tmp_path, body):
    before = documents(stack.folder)
    script = tmp_path / "pobrane.py"
    script.write_text(SCRAMBLE.replace("{body}", body))
    stack.monitor.start([str(stack.folder)])

    caught = stack.watch([sys.executable, str(script), str(stack.folder)])

    assert caught is not None, f"nie zatrzymany; najgorszy werdykt: {stack.worst}"
    assert caught.program == str(script), "wskazany niewłaściwy program"
    survived = len(contents(stack.folder).keys() & before.keys())
    assert survived >= len(before) // 3, f"ocalało tylko {survived} z {len(before)}"

    results = stack.responder.end_suspended(caught.pid)
    assert [(r.kind, r.ok) for r in results] == [
        (ActionKind.KILL_PROCESS, True), (ActionKind.QUARANTINE, True)
    ]
    assert not script.exists()


def test_whoever_was_done_before_he_could_be_stopped_is_not_passed_over(config, tmp_path):
    """Twelve documents gone in no time.  The terminal said "wykryte zagrożenia 0" and ended
    with 0, which means that all is well, although the log named the program."""
    folder = Path(config.realtime_paths[0])
    names = documents(folder, 12).values()
    script = tmp_path / "pobrane.py"
    script.write_text(SCRAMBLE.replace("{body}", ATTACKS["w-miejscu"]))
    config.auto_update_on_start = False
    config.save()
    protection = subprocess.Popen(
        [sys.executable, "-m", "aegis", "--data-dir", str(config.data_dir), "realtime",
         "--paths", str(folder), "--duration", "3.2"],
        cwd=Path(__file__).resolve().parents[1], stdout=subprocess.PIPE, encoding="utf-8",
    )
    try:
        assert any("Ctrl+C" in line for line in protection.stdout)
        time.sleep(0.5)                      # until it has had a first look at everybody
        subprocess.run([sys.executable, str(script), str(folder)], check=True)
        said = protection.communicate(timeout=20)[0]
    finally:
        protection.kill()
        protection.wait(5)
    assert protection.returncode == 1 and all(name in said for name in names)
    if "nie wiadomo, kto to był" not in said:        # it takes news from the kernel to be told
        assert "pobrane.py prawdopodobnie zniszczył 12 dokumentów" in said
        assert "już nie działa, został plik" in said and script.exists()


#: The same, spread over processes that have nothing to do with each other as far as the
#: system is concerned.  Every one of these used to get away with all documents.
ALONE = SCRAMBLE[: SCRAMBLE.index("for f in files:")]
SPREAD = {
    "robotnicy-bez-szefa": """
for me in range(3):
    if os.fork() == 0:
        break
else:
    time.sleep(0.3)
    os._exit(0)
for f in files[me::3]:
    f.write_bytes(scramble(f.read_bytes())); time.sleep(0.03)
""",
    "kopie-pod-innymi-nazwami": """
import shutil, subprocess
if len(sys.argv) < 3:
    for me in range(6):
        copy = shutil.copy(sys.argv[0], sys.argv[0] + f'.{me}.py')
        subprocess.Popen([sys.executable, copy, sys.argv[1], str(me)], start_new_session=True)
    sys.exit()
for f in files[int(sys.argv[2])::6]:
    f.write_bytes(scramble(f.read_bytes())); time.sleep(0.06)
""",
    "co-plik-inny-numer": """
for f in files:
    f.write_bytes(scramble(f.read_bytes())); time.sleep(0.01)
    if os.fork():
        os._exit(0)
""",
}
#: Goes on every three files as a program that has just been written, unlike any before it.
ANOTHER_ONE = """
import subprocess
me, done = pathlib.Path(sys.argv[0]), int(sys.argv[2]) if len(sys.argv) > 2 else 0
for f in files[done:done + 3]:
    f.write_bytes(scramble(f.read_bytes())); time.sleep(0.01)
if done + 3 < len(files):
    next_one = me.with_name(f'pobrane.py.{os.urandom(4).hex()}.py')
    next_one.write_text(me.read_text() + '#' + os.urandom(20).hex())
    {start}([sys.executable, next_one, sys.argv[1], str(done + 3)], start_new_session=True)
me.unlink()
"""
SPREAD["wciaz-inny"] = ANOTHER_ONE.replace("{start}", "subprocess.Popen")
SPREAD["inny-w-innym"] = ANOTHER_ONE.replace("{start}", "subprocess.run")


@both_ways
@pytest.mark.parametrize("body", SPREAD.values(), ids=SPREAD.keys())
def test_a_program_is_stopped_as_a_whole(stack, tmp_path, body):
    before = documents(stack.folder)
    script = tmp_path / "pobrane.py"
    script.write_text(ALONE + body)
    stack.monitor.start([str(stack.folder)])

    caught = stack.watch([sys.executable, str(script), str(stack.folder)], settle=5.0)

    assert caught is not None, f"nie zatrzymany; najgorszy werdykt: {stack.worst}"
    # (Some remove their own file when they are done, and are caught right after that.)
    assert Path(caught.program or caught.name).name.startswith("pobrane.py")
    time.sleep(0.2)
    assert {process_state(pid) for pid in running_in(tmp_path)} == {"T"}, "ktoś działa dalej"
    survived = len(contents(stack.folder).keys() & before.keys())
    assert survived >= len(before) // 3, f"ocalało tylko {survived} z {len(before)}"
    stack.responder.end_suspended(caught.pid)
    assert running_in(tmp_path) == []
    assert list(tmp_path.glob("pobrane.py*")) == [], "każdą kopię można by uruchomić od nowa"


def photos(folder: Path) -> None:
    content = photo(3 << 20)
    for number in range(40):
        (folder / f"IMG_{number:04}.jpg").write_bytes(content + b"%d" % number)


def slow_archive(folder: Path) -> None:
    """Two hundred kilobytes, and it takes seconds to look through them."""
    text = b"zwykly tekst, nic takiego. " * 1800
    with zipfile.ZipFile(folder / "paczka.zip", "w", zipfile.ZIP_DEFLATED) as archive:
        for number in range(1200):
            archive.writestr(f"{number}.txt", b"%d" % number + text)


@pytest.mark.parametrize("what", [photos, slow_archive], ids=["zdjecia", "archiwum"])
def test_what_has_to_be_checked_does_not_make_it_blind(stack, tmp_path, what):
    """While it was looking into the files that had just arrived, nobody was watching any
    more.  All documents were lost, and to arrange it took one archive."""
    before = documents(stack.folder)
    script = tmp_path / "pobrane.py"
    script.write_text(SCRAMBLE.replace("{body}", ATTACKS["w-miejscu"]))
    stack.monitor.start([str(stack.folder)])
    new = tmp_path / "nowe"
    new.mkdir()
    what(new)
    shutil.copytree(new, stack.folder / "nowe")
    time.sleep(0.6)                                  # they are being looked into by now
    caught = stack.watch([sys.executable, str(script), str(stack.folder)])
    assert stack.monitor.status()["unchecked"] or what is slow_archive
    assert caught is not None and Path(caught.program) == script
    survived = len(contents(stack.folder).keys() & before.keys())
    assert survived >= len(before) * MOST_OF_THEM, f"ocalało tylko {survived} z {len(before)}"


def test_a_scan_does_not_make_it_blind(stack, tmp_path):
    """In the window both go on in one process.  People scan when something seems wrong."""
    before = documents(stack.folder)
    script, much = tmp_path / "pobrane.py", tmp_path / "duzo"
    script.write_text(SCRAMBLE.replace("{body}", ATTACKS["w-miejscu"]))
    much.mkdir()
    for number in range(400):
        (much / f"{number}.py").write_text(f"x{number} = 'zwykly program'\n" * 9000)
    scanner = Scanner(
        stack.db, stack.config, stack.bus,
        helpers=Helpers(stack.config, stack.config.db_path, 4, after=0.3),
    )
    token = CancellationToken()
    stack.config.use_scan_cache = False

    def again_and_again() -> None:
        while not token.cancelled:
            scanner.scan_paths([much], token=token)

    scan = threading.Thread(target=again_and_again)
    stack.monitor.start([str(stack.folder)])
    scan.start()
    try:
        time.sleep(0.8)
        caught = stack.watch([sys.executable, str(script), str(stack.folder)])
        assert caught is not None and Path(caught.program) == script
        survived = len(contents(stack.folder).keys() & before.keys())
        assert survived >= len(before) * MOST_OF_THEM, f"ocalało tylko {survived} z {len(before)}"
    finally:
        token.cancel()
        scan.join(5)
        scanner.helpers.close()


def test_nobody_hides_in_a_crowd(stack, tmp_path):
    """A desktop has some hundreds of processes.  Reading what each has written takes longer
    than one of these is there, so all of the documents were lost and nobody was stopped."""
    before = documents(stack.folder)
    script = tmp_path / "pobrane.py"
    script.write_text(ALONE + SPREAD["co-plik-inny-numer"])
    crowd = [subprocess.Popen(["sleep", "60"], start_new_session=True) for _ in range(400)]
    try:
        stack.monitor.start([str(stack.folder)])
        caught = stack.watch([sys.executable, str(script), str(stack.folder)], settle=5.0)
        assert caught is not None and Path(caught.program) == script
        survived = len(contents(stack.folder).keys() & before.keys())
        assert survived >= len(before) * HALF_OF_THEM, f"ocalało tylko {survived} z {len(before)}"
        stack.responder.end_suspended(caught.pid)
    finally:
        for process in crowd:
            process.kill()
        for process in crowd:
            process.wait()


def test_a_script_is_stopped_along_with_the_tool_it_uses(stack, tmp_path):
    """One short-lived process per file, as with openssl or gpg.  Each of them has only
    ever touched one, and stopping any of them would stop nothing."""
    before = documents(stack.folder)
    tool, script = tmp_path / "szyfruj.py", tmp_path / "petla.sh"
    tool.write_text(
        ALONE + "f = pathlib.Path(sys.argv[2]); f.write_bytes(scramble(f.read_bytes()))\n"
        "time.sleep(0.12)\n"
    )
    script.write_text(
        f'for f in $(find "$1" -type f | sort); do {sys.executable} {tool} /nie-ma "$f"; done\n'
    )
    stack.monitor.start([str(stack.folder)])
    caught = stack.watch(["sh", str(script), str(stack.folder)])
    assert caught is not None and caught.program == str(script)
    survived = len(contents(stack.folder).keys() & before.keys())
    assert survived >= len(before) * 3 // 4, f"ocalało tylko {survived} z {len(before)}"


def test_whoever_started_the_culprit_is_not_blamed_for_it(stack, tmp_path):
    """The system puts the writes of a program that has ended on the account of whoever
    started it - and it does get quiet, too, once that one has been suspended."""
    documents(stack.folder)
    quick, script = tmp_path / "szybki.py", tmp_path / "kopia_nocna.sh"
    quick.write_text(ALONE + "for f in files[:80]: f.write_bytes(os.urandom(4000))\n")
    script.write_text(f'sleep 0.5\n{sys.executable} {quick} "$1"\nsleep 4\n')
    stack.monitor.start([str(stack.folder)])
    assert stack.watch(["sh", str(script), str(stack.folder)]) is None, "skazano niewinny skrypt"
    assert script.exists() and stack.worst.severity is Severity.HIGH


def test_the_clock_may_be_put_right_meanwhile(stack, tmp_path, monkeypatch):
    """A computer with another system on it as well starts with its clock two hours fast.
    From the moment it was corrected, nobody used to be suspected of anything."""
    ahead, wall = [7200.0], time.time
    monkeypatch.setattr(time, "time", lambda: wall() + ahead[0])
    before = documents(stack.folder)
    script = tmp_path / "pobrane.py"
    script.write_text(SCRAMBLE.replace("{body}", ATTACKS["w-miejscu"]))
    stack.monitor.start([str(stack.folder)])
    (stack.folder / "lista.txt").write_text("mleko, chleb")
    time.sleep(0.6)
    ahead[0] = 0.0
    time.sleep(0.5)
    caught = stack.watch([sys.executable, str(script), str(stack.folder)])
    assert caught is not None and caught.program == str(script)
    assert len(contents(stack.folder).keys() & before.keys()) >= len(before) // 3


def test_the_name_of_a_folder_need_not_be_text(stack, tmp_path):
    """Folders from an old disk, or named so on purpose.  The program was suspended, but
    could not be put on record, and waking it up once ended the protection."""
    documents(stack.folder)
    odd = Path(os.fsdecode(os.fsencode(tmp_path) + b"/Zdj\xeacia"))
    odd.mkdir()
    (odd / "pobrane.py").write_text(SCRAMBLE.replace("{body}", ATTACKS["w-miejscu"]))
    stack.monitor.start([str(stack.folder)])
    # Found by a relative name, or by an absolute one.
    caught = stack.watch(["sh", "-c", f'cd "$0" && {sys.executable} pobrane.py "$1"; :',
                          str(odd), str(stack.folder)])
    assert caught is not None and caught.program == str(odd / "pobrane.py")
    assert [r.pid for r in Responder(stack.config, None, None).suspended()] == [caught.pid]
    os.kill(caught.pid, signal.SIGCONT)
    time.sleep(0.5)
    assert process_state(caught.pid) == "T" and stack.monitor.is_running
    stack.responder.end_suspended(caught.pid)


def test_the_attack_does_not_go_on_when_its_terminal_is_closed(stack, tmp_path):
    before = documents(stack.folder)
    script = tmp_path / "pobrane.py"
    script.write_text(
        "import signal; signal.signal(signal.SIGHUP, signal.SIG_IGN)\n"
        + SCRAMBLE.replace("{body}", ATTACKS["w-miejscu"])
    )
    stack.monitor.start([str(stack.folder)])
    terminal = subprocess.Popen(
        [sys.executable, "-c",
         "import os, subprocess, sys, time\n"
         "subprocess.Popen([sys.executable, *sys.argv[1:]], preexec_fn=os.setpgrp)\n"
         "time.sleep(60)", str(script), str(stack.folder)],
        start_new_session=True,
    )
    stack.started.append(terminal)
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        waiting = stack.responder.suspended()
        if waiting and not waiting[0].presumed:
            break
        time.sleep(0.02)
    assert [record.program for record in waiting] == [str(script)]
    try:
        survived = len(contents(stack.folder).keys() & before.keys())
        terminal.kill()
        terminal.wait(5)
        time.sleep(1.5)
        assert [record.pid for record in stack.responder.suspended()] == [waiting[0].pid]
        now = len(contents(stack.folder).keys() & before.keys())
        assert now >= survived - 25, f"po zamknięciu terminala przepadło {survived - now} plików"
    finally:
        stack.responder.end_suspended(waiting[0].pid)


#: Starts the attack and wakes it up 500 times a second, should anybody suspend it.
HELPER = """
import os, signal, subprocess, sys, time
job = subprocess.Popen([sys.executable, *sys.argv[1:]])
while job.poll() is None:
    os.kill(job.pid, signal.SIGCONT)
    time.sleep(0.002)
"""


@both_ways
@pytest.mark.parametrize("pause", ["0.002", "0"], ids=["co-2-ms", "bez-przerwy"])
def test_a_helper_that_keeps_waking_the_attack_does_not_save_it(stack, tmp_path, pause):
    before = documents(stack.folder)
    script = tmp_path / "pobrane.py"
    script.write_text(SCRAMBLE.replace("{body}", ATTACKS["w-miejscu"]))
    stack.monitor.start([str(stack.folder)])
    helper = HELPER.replace("0.002", pause)
    caught = stack.watch([sys.executable, "-c", helper, str(script), str(stack.folder)])
    assert caught is not None and caught.program == str(script)
    survived = len(contents(stack.folder).keys() & before.keys())
    assert survived >= len(before) // 4, f"ocalało tylko {survived} z {len(before)}"
    time.sleep(1.0)
    assert len(contents(stack.folder).keys() & before.keys()) >= survived - 5
    stack.responder.end_suspended(caught.pid)
    assert not script.exists() and running_in(tmp_path) == []


@both_ways
def test_an_innocent_program_survives_being_woken_up_as_well(stack, tmp_path):
    """The helper wakes whoever it can.  That used to be taken for resistance: a program
    that was merely being checked was ended after ten times, and its file put away."""
    documents(stack.folder)
    script, album = tmp_path / "pobrane.py", tmp_path / "album.py"
    script.write_text(SCRAMBLE.replace("{body}", ATTACKS["w-miejscu"]))
    album.write_text(COPYING)
    (tmp_path / "wzor.jpg").write_bytes(photo(20_000))
    innocent = subprocess.Popen(
        [sys.executable, str(album), str(stack.folder), str(tmp_path / "wzor.jpg")]
    )
    stack.started.append(innocent)
    stack.monitor.start([str(stack.folder)])
    time.sleep(0.4)
    helper = subprocess.Popen([
        sys.executable, "-c", HELPER.replace("os.kill(job.pid", f"os.kill({innocent.pid}, 18); os.kill(job.pid"),
        str(script), str(stack.folder),
    ])
    stack.started.append(helper)
    deadline = time.monotonic() + 12
    while time.monotonic() < deadline:
        waiting = stack.responder.suspended()
        if waiting and not any(record.presumed for record in waiting):
            break
        time.sleep(0.05)
    assert [record.program for record in waiting] == [str(script)]
    assert innocent.poll() is None and process_state(innocent.pid) != "T" and album.exists()
    stack.responder.end_suspended(waiting[0].pid)


#: Unpacks some files and starts one of them.  So he has just written as much as is about to
#: be destroyed.
STARTER = """
import pathlib, subprocess, sys
for f in [f for f in sorted(pathlib.Path(sys.argv[2]).rglob('*')) if f.is_file()][:60]:
    f.with_name('nowy-' + f.name).write_bytes(f.read_bytes())
subprocess.run([sys.executable, *sys.argv[1:]])
"""


@both_ways
def test_whoever_started_the_attack_is_not_blamed_for_it(stack, tmp_path):
    """He was suspected first, and stopped with everything he had started: with the culprit.
    It became quiet, and his file would have been put away instead of the other one."""
    documents(stack.folder)
    starter, script = tmp_path / "pobieracz.py", tmp_path / "pobrane.py"
    starter.write_text(STARTER)
    script.write_text(SCRAMBLE.replace("{body}", ATTACKS["w-miejscu"]))
    stack.monitor.start([str(stack.folder)])
    time.sleep(0.3)
    caught = stack.watch([sys.executable, str(starter), str(script), str(stack.folder)])
    assert caught is not None and caught.program == str(script)
    assert process_state(stack.started[0].pid) != "T" and list(caught.tree) == [caught.pid]
    results = stack.responder.end_suspended(caught.pid)
    assert all(result.ok for result in results) and starter.exists() and not script.exists()


DOWNLOAD = """
import os, sys, time
with open(sys.argv[1] + '/film.mkv.part', 'wb') as f:
    while True:
        f.seek(0); f.write(os.urandom(1 << 20)); f.flush(); time.sleep(0.01)
"""

COPYING = """
import itertools, os, sys, time
photo = open(sys.argv[2], 'rb').read()
for n in itertools.count():
    with open(f'{sys.argv[1]}/IMG_{n % 400}.jpg', 'wb') as f:
        f.write(photo)
    time.sleep(0.008)
"""


#: From then on nobody may look into it, not even whoever has started it.
CLOSED = "import ctypes; ctypes.CDLL(None).prctl(4, 0)\n"


@pytest.mark.parametrize(
    "neighbour, at_first", [(DOWNLOAD, ""), (COPYING, ""), (COPYING, CLOSED)],
    ids=["pobieranie", "kopiowanie-zdjec", "nikt-nie-zajrzy"],
)
def test_culprit_is_told_from_a_busy_neighbour(stack, tmp_path, neighbour, at_first):
    """Somebody else writing far more data into the very same folder must neither
    hide the culprit nor take the blame."""
    if at_first and (not hasattr(os, "geteuid") or os.geteuid() == 0):
        pytest.skip("root zagląda wszędzie")
    documents(stack.folder)
    script = tmp_path / "pobrane.py"
    script.write_text(at_first + SCRAMBLE.replace("{body}", ATTACKS["w-miejscu"]))
    (tmp_path / "wzor.jpg").write_bytes(photo(20_000))
    innocent = subprocess.Popen(
        [sys.executable, "-c", neighbour, str(stack.folder), str(tmp_path / "wzor.jpg")]
    )
    try:
        stack.monitor.start([str(stack.folder)])
        time.sleep(0.4)
        caught = stack.watch([sys.executable, str(script), str(stack.folder)])
        assert caught is not None and caught.program == str(script)
        assert innocent.poll() is None, "sąsiad miał przez cały czas pracować"
        assert process_state(innocent.pid) != "T"
    finally:
        innocent.kill()
        innocent.wait(5)


# --------------------------------------------------------------------------
# Ordinary heavy work
# --------------------------------------------------------------------------
def _texts(folder: Path, count: int = 200) -> None:
    for number in range(count):
        (folder / f"t{number}.txt").write_text(f"linia {number} " * 300)


#: A client of a cloud storage fetches encrypted backups, each under another name first.
FETCHING = """
import os, pathlib, sys, time
folder = pathlib.Path(sys.argv[1])
for n in range(14):
    part = folder / f'.syncthing.baza{n}.sql.gpg.tmp'
    part.write_bytes(bytes.fromhex('85020c03') + os.urandom(4000)); time.sleep(0.01)
    os.replace(part, folder / f'baza{n}.sql.gpg'); time.sleep(0.01)
"""

#: A web site is built twice.  Next to each file lies one compressed with Brotli.
BUILDING = """
import os, pathlib, shutil, sys, time
dist = pathlib.Path(sys.argv[1]) / 'dist'
for build in range(2):
    shutil.rmtree(dist, ignore_errors=True); dist.mkdir()
    for n in range(14):
        (dist / f'm{n}.js').write_text(f'function f{n}() {{ return {build}; }} ' * 200)
        (dist / f'm{n}.js.br').write_bytes(os.urandom(900)); time.sleep(0.005)
    build or time.sleep(0.6)
"""


#: Backup programs keep what they have encrypted under names nobody can read.
BACKUP = """
import os, pathlib, sys, time
for n in range(80):
    (pathlib.Path(sys.argv[1]) / os.urandom(16).hex()).write_bytes(os.urandom(30000)); time.sleep(0.02)
"""


#: Brings documents up to date over a slow line, all at once and right where they are.
UPDATING = """
import pathlib, sys, time
folder, news = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
files = [(open(folder / new.name, 'wb'), new.read_bytes()) for new in news.iterdir()]
for file, data in files:
    file.write(data[:9000]); file.flush()
time.sleep(1.1)
for file, data in files:
    file.write(data[9000:]); file.close()
"""


#: Has always kept its notes encrypted, and gets a new password for them.
CHANGING_PASSWORD = """
import base64, os, pathlib, sys, time
time.sleep(0.6)
for note in pathlib.Path(sys.argv[1]).iterdir():
    note.write_text('{"dane": "%s"}' % base64.b64encode(os.urandom(3000)).decode())
    time.sleep(0.02)
"""


def _notes(folder: Path) -> None:
    for number in range(16):
        secret = base64.b64encode(os.urandom(2000 + number)).decode()
        (folder / f"notatka{number}.json").write_text(f'{{"dane": "{secret}"}}')


def _reports(folder: Path, edition: str) -> None:
    folder.mkdir(exist_ok=True)
    for number in range(12):
        with zipfile.ZipFile(folder / f"raport{number}.docx", "w") as archive:
            archive.writestr("word/document.xml", f"<w:t>{edition}</w:t>")
            archive.writestr("word/media/image1.jpeg", photo(14_000))


def _home(folder: Path) -> None:
    """The backup of somebody who writes programs."""
    folder.mkdir()
    (folder / ".bashrc").write_text("alias ll='ls -l'\n" * 9)
    for project in ("czujnik", "bramka", "sklep", "biblioteka"):
        (folder / project).mkdir()
        (folder / project / "gradlew.bat").write_text("@rem Gradle startup script\r\n" * 20)
        for number in range(12):
            (folder / project / f"Klasa{number}.java").write_text(f"class Klasa{number} {{}}\n" * 9)


def _photos(folder: Path, count: int = 150) -> None:
    folder.mkdir(exist_ok=True)
    for number in range(count):
        (folder / f"IMG_{number}.jpg").write_bytes(photo(3000))


EVERYDAY = {
    "kopiowanie-zdjec": (
        lambda folder, outside: _photos(outside / "karta"),
        lambda folder, outside: ["cp", "-r", str(outside / "karta"), str(folder)],
    ),
    "gzip-w-miejscu": (
        lambda folder, outside: _texts(folder),
        lambda folder, outside: ["gzip", "-r", str(folder)],
    ),
    "zmiana-tresci-wielu-plikow": (
        lambda folder, outside: _texts(folder),
        lambda folder, outside: ["sh", "-c", 'sed -i s/linia/wiersz/g "$0"/*.txt', str(folder)],
    ),
    "szyfrowanie-kopii-na-wlasne-zyczenie": (
        lambda folder, outside: _texts(folder, 60),
        lambda folder, outside: [
            "sh", "-c", 'for f in "$0"/*.txt; do head -c 3000 /dev/urandom > "$f.gpg"; done',
            str(folder),
        ],
    ),
    "seryjna-zmiana-nazw": (
        lambda folder, outside: _photos(folder),
        lambda folder, outside: [
            sys.executable, "-c",
            "import pathlib,sys\n"
            "for i,f in enumerate(list(pathlib.Path(sys.argv[1]).iterdir())):"
            " f.rename(f.with_name(f'Wakacje {i}.nef'))",
            str(folder),
        ],
    ),
    "usuwanie-katalogu": (
        lambda folder, outside: ((folder / "stare").mkdir(), _texts(folder / "stare")),
        lambda folder, outside: ["rm", "-rf", str(folder / "stare")],
    ),
    "pobieranie-kopii-z-serwera": (
        lambda folder, outside: None,
        lambda folder, outside: [sys.executable, "-c", FETCHING, str(folder)],
    ),
    "nowe-haslo-do-zaszyfrowanych-notatek": (
        lambda folder, outside: _notes(folder),
        lambda folder, outside: [sys.executable, "-c", CHANGING_PASSWORD, str(folder)],
    ),
    "aktualizacja-dokumentow-w-miejscu": (
        lambda folder, outside: (_reports(folder, "stare"), _reports(outside / "nowe", "nowe")),
        lambda folder, outside: [
            sys.executable, "-c", UPDATING, str(folder), str(outside / "nowe"),
        ],
    ),
    "porzadki-w-trakcie-kopii-zapasowej": (
        lambda folder, outside: ((folder / "stare").mkdir(), _texts(folder / "stare", 12)),
        lambda folder, outside: [
            "sh", "-c", '"$1" -c "$2" "$0" & sleep 0.8; rm "$0"/stare/*; wait',
            str(folder), sys.executable, BACKUP,
        ],
    ),
    "budowanie-strony-od-nowa": (
        lambda folder, outside: None,
        lambda folder, outside: [sys.executable, "-c", BUILDING, str(folder)],
    ),
    "odtwarzanie-katalogu-domowego": (
        lambda folder, outside: _home(outside / "kopia"),
        lambda folder, outside: ["cp", "-r", str(outside / "kopia"), str(folder / "odtworzone")],
    ),
}


@pytest.mark.parametrize("prepare, command", EVERYDAY.values(), ids=EVERYDAY.keys())
def test_ordinary_work_is_left_alone(stack, tmp_path, prepare, command):
    outside = tmp_path / "poza"
    outside.mkdir()
    prepare(stack.folder, outside)
    stack.monitor.start([str(stack.folder)])

    assert stack.watch(command(stack.folder, outside)) is None, "wstrzymano niewinny program"
    assert stack.ever_suspended == [], "nawet na próbę"
    assert stack.quarantine.list() == []
    if stack.worst is not None:
        assert stack.worst.severity in (Severity.LOW, Severity.MEDIUM)
