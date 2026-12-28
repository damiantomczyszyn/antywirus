"""Tests for the threat-intel feed layer.

No test here touches the network: :func:`aegis.intel.feeds.fetch` is exercised
against a fake ``urlopen``, or a server in this very process where it matters how
the bytes arrive, and :class:`~aegis.intel.feeds.IntelUpdater` against a fake
``fetch``.  The sample payloads below are trimmed copies of what the real
endpoints actually returned when the parsers were written, so a format change
upstream shows up as a failing test rather than as silently empty updates.
"""

from __future__ import annotations

import contextlib
import errno
import gzip
import hashlib
import io
import json
import pickle
import socket
import sqlite3
import ssl
import tarfile
import threading
import time
import urllib.error
import zipfile
from collections.abc import Callable, Iterator
from typing import Any

import pytest

from aegis.events import EventType
from aegis.intel import baseline, feeds
from aegis.intel.feeds import AVAILABLE_FEEDS, FeedSpec, IntelUpdater, parse_feed
from aegis.models import IndicatorKind, Severity


# ==========================================================================
# Test doubles
# ==========================================================================
class FakeDB:
    """Minimal stand-in for ``SignatureDB``: records every ``add_many`` call."""

    def __init__(self) -> None:
        self.calls: list[list[Any]] = []
        self.rows: dict[tuple[str, str], Any] = {}

    def add_many(self, indicators: Any) -> tuple[int, int]:
        batch = list(indicators)
        self.calls.append(batch)
        added = updated = 0
        for indicator in batch:
            if indicator.key in self.rows:
                updated += 1
            else:
                added += 1
            self.rows[indicator.key] = indicator
        return added, updated

    def sync_source(self, source: str, indicators: Any) -> tuple[int, int, int]:
        batch = list(indicators)
        wanted = {indicator.key for indicator in batch}
        gone = [k for k, v in self.rows.items() if v.source == source and k not in wanted]
        for key in gone:
            del self.rows[key]
        return (*self.add_many(batch), len(gone))

    def clear_source(self, source: str) -> int:
        victims = [k for k, v in self.rows.items() if v.source == source]
        for key in victims:
            del self.rows[key]
        return len(victims)

    def __len__(self) -> int:
        return len(self.rows)


class FakeResponse(io.BytesIO):
    """Just enough of an ``http.client.HTTPResponse`` for :func:`feeds.fetch`."""

    def __init__(self, body: bytes = b"", status: int = 200, headers: dict[str, str] | None = None):
        super().__init__(body)
        self.status = status
        self.headers = _Headers(headers or {})

    def getcode(self) -> int:
        return self.status

    def __enter__(self) -> "FakeResponse":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


class _Headers(dict):
    """Case-insensitive ``.get`` like ``email.message.Message``."""

    def get(self, key: str, default: Any = None) -> Any:  # type: ignore[override]
        for k, v in self.items():
            if k.lower() == key.lower():
                return v
        return default


@pytest.fixture()
def db() -> FakeDB:
    return FakeDB()


@pytest.fixture()
def no_sleep(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    """Make the retry backoff instant and record the delays it asked for."""
    delays: list[float] = []
    monkeypatch.setattr(feeds, "_sleep", lambda d: delays.append(d))
    return delays


# ==========================================================================
# Captured feed samples (trimmed, real format)
# ==========================================================================
FEODO_JSON = json.dumps(
    [
        {
            "ip_address": "162.243.103.246",
            "port": 8080,
            "status": "offline",
            "hostname": None,
            "as_number": 14061,
            "as_name": "DIGITALOCEAN-ASN",
            "country": "US",
            "first_seen": "2022-06-04 21:24:53",
            "last_online": "2026-03-07",
            "malware": "Emotet",
        },
        {
            "ip_address": "50.16.16.211",
            "port": 443,
            "status": "online",
            "hostname": "ec2-50-16-16-211.compute-1.amazonaws.com",
            "country": "US",
            "malware": "QakBot",
        },
        {"ip_address": "not-an-ip", "malware": "Junk"},
    ]
).encode()

FEODO_TXT = b"""\
################################################################
# abuse.ch Feodo Tracker Botnet C2 IP Blocklist (IPs only)     #
# Last updated: 2026-03-04 14:28:39 UTC                        #
################################################################
#
# DstIP
162.243.103.246
178.62.3.223
27.133.154.218
not-an-ip
"""

SSLBL_CERTS_CSV = b"""\
################################################################
# abuse.ch SSLBL SSL Certificate Blacklist (SHA1 Fingerprints) #
################################################################
#
# Listingdate,SHA1,Listingreason
2026-11-14 09:14:20,c8e6fc7bb95a5fe2122679cfca61f87c7ce2875a,NativeLoader C&C
2026-11-14 08:35:11,0d04a50138c74a1ecfa1a7b4a3afddeb2a4be571,QuasarRAT C&C
"""

SSLBL_IP_CSV = b"""\
################################################################
# abuse.ch SSLBL Botnet C2 IP Blacklist (CSV)                  #
#
# Firstseen,DstIP,DstPort
#
# ATTENTION: This list has been deprecated on 2025-01-03
#
"""

URLHAUS_TEXT = b"""\
# URLhaus plain-text dump
HTTP://Example-Bad.COM.:80/Payload/BOT.exe
https://93.184.216.34:443/dropper.bin
https://cdn.bad.example/a.php?id=1
garbage-without-host
"""

URLHAUS_CSV = (
    b'# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter\n'
    b'"1","2026-11-14 09:00:00","http://Bad.Example.COM/x.exe","online",'
    b'"2026-11-14","malware_download","exe,Loader","https://urlhaus.abuse.ch/url/1/","rep"\n'
)

BAZAAR_CSV = (
    b"# first_seen_utc,sha256_hash,md5_hash,sha1_hash,reporter,file_name,"
    b"file_type_guess,mime_type,signature,clamav,vtpercent,imphash\n"
    b'"2026-11-14 09:00:00","' + b"a" * 64 + b'","' + b"b" * 32 + b'","' + b"c" * 40 + b'",'
    b'"rep","x.exe","exe","application/x-dosexec","AgentTesla","n/a","50","ih"\n'
)

THREATFOX_JSON = json.dumps(
    {
        "1001": [
            {
                "ioc_value": "bad-c2.example.org",
                "ioc_type": "domain",
                "threat_type": "botnet_cc",
                "malware_printable": "Cobalt Strike",
            }
        ],
        "1002": [
            {
                "ioc_value": "93.184.215.14:8443",
                "ioc_type": "ip:port",
                "threat_type": "botnet_cc",
                "malware_printable": "AsyncRAT",
            },
            {
                "ioc_value": "http://bad.example/p.bin",
                "ioc_type": "url",
                "threat_type": "payload_delivery",
                "malware_printable": "Unknown",
            },
        ],
    }
).encode()


THREATFOX_CSV = b"""\
################################################################
# ThreatFox IOCs: full data dump
################################################################
# "first_seen_utc","ioc_id","ioc_value","ioc_type","threat_type","fk_malware","malware_alias","malware_printable","last_seen_utc","confidence_level","is_compromised","reference","tags","anonymous","reporter"
"2026-12-20 10:00:00", "1", "bad-c2.example.org", "domain", "botnet_cc", "win.cobalt_strike", "Agentemis,BEACON", "Cobalt Strike", "", "100", "False", "", "c2", "0", "rep"
"2026-12-20 10:00:01", "2", "93.184.215.14:8443", "ip:port", "botnet_cc", "win.asyncrat", "", "AsyncRAT", "", "75", "False", "", "", "0", "rep"
"2026-12-20 10:00:02", "3", "93.184.216.34:443", "ip:port", "botnet_cc", "unknown", "", "Unknown malware", "", "25", "False", "", "", "0", "rep"
"""


def _make_cvd(members: dict[str, bytes]) -> bytes:
    """Build a real CVD: 512-byte ASCII header + gzipped tar."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        for name, payload in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(payload)
            tar.addfile(info, io.BytesIO(payload))
    header = b"ClamAV-VDB:14 Nov 2026 10-00 +0000:27500:2000000:58:" + b"x" * 64
    return header.ljust(512, b":") + buffer.getvalue()


# ==========================================================================
# Catalogue
# ==========================================================================
def test_catalogue_is_well_formed() -> None:
    assert AVAILABLE_FEEDS, "feed catalogue must not be empty"
    for feed_id, spec in AVAILABLE_FEEDS.items():
        assert feed_id == spec.id
        assert isinstance(spec, FeedSpec)
        assert isinstance(spec.kind, IndicatorKind)
        assert isinstance(spec.severity, Severity)
        assert spec.name and spec.description
        # 'builtin' is local; everything else must be HTTPS.
        if spec.id != "builtin":
            assert spec.url.startswith("https://"), f"{feed_id} must use HTTPS"


def test_every_configured_default_feed_exists() -> None:
    """``Config.feeds_enabled`` defaults must all resolve to a real spec."""
    from aegis.config import Config

    for feed_id in Config().feeds_enabled:
        assert feed_id in AVAILABLE_FEEDS, f"default config references unknown feed {feed_id}"


def test_sources_that_need_a_key_take_it_in_the_address() -> None:
    for spec in AVAILABLE_FEEDS.values():
        assert spec.requires_key == ("{key}" in spec.url), spec.id
        assert "SECRET" in spec.resolved_url("SECRET") or not spec.requires_key
        assert "{" not in spec.resolved_url("SECRET")


# ==========================================================================
# URL normalisation
# ==========================================================================
@pytest.mark.parametrize(
    ("raw", "expected_url", "expected_host"),
    [
        ("HTTP://Example.COM/Path", "http://example.com/Path", "example.com"),
        ("http://example.com.:80/x", "http://example.com/x", "example.com"),
        ("https://example.com:443/x", "https://example.com/x", "example.com"),
        ("https://example.com:8443/x", "https://example.com:8443/x", "example.com"),
        ("http://example.com", "http://example.com/", "example.com"),
        ("example.com/x", "http://example.com/x", "example.com"),
        ("http://1.2.3.4/x", "http://1.2.3.4/x", "1.2.3.4"),
        ("garbage", "http://garbage/", "garbage"),
        ("", "", ""),
        ("http:///nohost", "", ""),
    ],
)
def test_normalise_url(raw: str, expected_url: str, expected_host: str) -> None:
    url, host = feeds.normalise_url(raw)
    assert (url, host) == (expected_url, expected_host)


def test_normalise_url_keeps_path_case_and_query() -> None:
    """Malware URLs are case- and parameter-sensitive: only the host folds."""
    url, _ = feeds.normalise_url("HTTPS://BAD.example/Payload/BOT.exe?Id=AbC")
    assert url == "https://bad.example/Payload/BOT.exe?Id=AbC"


def test_host_indicator_kind() -> None:
    assert feeds.host_indicator_kind("1.2.3.4") is IndicatorKind.IPV4
    assert feeds.host_indicator_kind("example.com") is IndicatorKind.DOMAIN


# ==========================================================================
# Parsers
# ==========================================================================
def test_parse_feodo_json_uses_real_family_names() -> None:
    out = parse_feed(AVAILABLE_FEEDS["feodo_ipblocklist"], FEODO_JSON)
    by_value = {i.value: i for i in out}
    assert set(by_value) == {"162.243.103.246", "50.16.16.211"}      # junk dropped
    assert by_value["50.16.16.211"].name == "Feodo.QakBot"
    assert by_value["162.243.103.246"].name == "Feodo.Emotet"
    assert all(i.kind is IndicatorKind.IPV4 for i in out)
    assert all(i.source == "feodo_ipblocklist" for i in out)
    # An offline C2 is historical evidence, not a live threat.
    assert by_value["50.16.16.211"].severity is Severity.HIGH
    assert by_value["162.243.103.246"].severity is Severity.MEDIUM


def test_parse_feodo_json_falls_back_to_plaintext() -> None:
    """The .json endpoint has been seen serving the plain list; cope with it."""
    out = parse_feed(AVAILABLE_FEEDS["feodo_ipblocklist"], FEODO_TXT)
    assert {i.value for i in out} == {"162.243.103.246", "178.62.3.223", "27.133.154.218"}


def test_parse_feodo_aggressive_skips_comments_and_junk() -> None:
    out = parse_feed(AVAILABLE_FEEDS["feodo_aggressive"], FEODO_TXT)
    assert len(out) == 3
    assert all(i.kind is IndicatorKind.IPV4 for i in out)
    assert not any(i.value.startswith("#") for i in out)


def test_parse_sslbl_certs_csv() -> None:
    out = parse_feed(AVAILABLE_FEEDS["sslbl_certs"], SSLBL_CERTS_CSV)
    assert len(out) == 2
    assert out[0].kind is IndicatorKind.SHA1
    assert out[0].value == "c8e6fc7bb95a5fe2122679cfca61f87c7ce2875a"
    assert out[0].name == "SSLBL.NativeLoader"
    assert out[1].name == "SSLBL.QuasarRAT"
    # Must be tagged so nobody mistakes a certificate print for a file hash.
    assert "not-a-file-hash" in out[0].tags


def test_parse_deprecated_sslbl_ip_list_is_empty_not_an_error() -> None:
    assert parse_feed(AVAILABLE_FEEDS["sslbl_ipblocklist"], SSLBL_IP_CSV) == []


def test_parse_urlhaus_text_derives_host_indicators() -> None:
    out = parse_feed(AVAILABLE_FEEDS["urlhaus_online"], URLHAUS_TEXT)
    urls = {i.value for i in out if i.kind is IndicatorKind.URL}
    domains = {i.value for i in out if i.kind is IndicatorKind.DOMAIN}
    ips = {i.value for i in out if i.kind is IndicatorKind.IPV4}

    # Scheme/host lowercased, trailing dot and default port stripped.
    assert "http://example-bad.com/Payload/BOT.exe" in urls
    assert "example-bad.com" in domains
    # A bare-IP host becomes an IPV4 indicator, not a bogus domain.
    assert "https://93.184.216.34/dropper.bin" in urls
    assert "93.184.216.34" in ips
    assert "cdn.bad.example" in domains
    # Derived hosts are weaker evidence than the exact URL.
    host_indicators = [i for i in out if i.kind is not IndicatorKind.URL]
    assert all(i.severity is Severity.MEDIUM for i in host_indicators)
    assert all("derived-from-url" in i.tags for i in host_indicators)


def test_parse_urlhaus_csv_uses_threat_label() -> None:
    out = parse_feed(AVAILABLE_FEEDS["urlhaus_online"], URLHAUS_CSV)
    assert out, "CSV payload must parse"
    assert out[0].kind is IndicatorKind.URL
    assert out[0].value == "http://bad.example.com/x.exe"
    assert out[0].name == "URLhaus.malware.download"
    assert {i.kind for i in out} == {IndicatorKind.URL, IndicatorKind.DOMAIN}


def test_parse_bazaar_csv_extracts_all_three_hashes_with_family() -> None:
    out = parse_feed(AVAILABLE_FEEDS["malwarebazaar_recent"], BAZAAR_CSV)
    assert {i.kind for i in out} == {
        IndicatorKind.SHA256,
        IndicatorKind.MD5,
        IndicatorKind.SHA1,
    }
    assert all(i.name == "MalwareBazaar.AgentTesla" for i in out)
    assert {len(i.value) for i in out} == {64, 32, 40}


def test_parse_bazaar_sha256_plain_list() -> None:
    body = b"# comment\n" + b"\n".join(bytes(str(d), "ascii") * 64 for d in range(1, 4))
    spec = FeedSpec("inne", "Inne źródło", "", "", IndicatorKind.SHA256, "Inne")
    out = parse_feed(spec, body)
    assert len(out) == 3
    assert all(i.kind is IndicatorKind.SHA256 for i in out)


def test_parse_threatfox_mixed_kinds() -> None:
    out = parse_feed(AVAILABLE_FEEDS["threatfox_recent"], THREATFOX_JSON)
    by_kind: dict[IndicatorKind, list[Any]] = {}
    for indicator in out:
        by_kind.setdefault(indicator.kind, []).append(indicator)

    assert by_kind[IndicatorKind.DOMAIN]
    assert by_kind[IndicatorKind.IPV4][0].value == "93.184.215.14"      # port stripped
    assert by_kind[IndicatorKind.IPV4][0].name == "ThreatFox.AsyncRAT"
    assert by_kind[IndicatorKind.URL][0].value == "http://bad.example/p.bin"
    # "Unknown" is not a family name.
    assert by_kind[IndicatorKind.URL][0].name == "ThreatFox.IOC"


def test_parse_curated_json_roundtrip() -> None:
    document = {
        "version": "1",
        "generated_at": "now",
        "indicators": [i.to_dict() for i in baseline.builtin_indicators()],
    }
    out = parse_feed(AVAILABLE_FEEDS["github_curated"], json.dumps(document).encode())
    assert len(out) == len(baseline.builtin_indicators())
    # Re-tagged with the feed id so clear_source() can roll the feed back.
    assert all(i.source == "github_curated" for i in out)
    assert {i.kind for i in out} >= {IndicatorKind.SHA256, IndicatorKind.PATTERN}


def test_parse_clamav_cvd() -> None:
    cvd = _make_cvd(
        {
            "daily.hsb": (
                b"# comment\n"
                + b"a" * 64 + b":1024:Win.Trojan.Emotet-9999\n"
                + b"b" * 40 + b":*:Unix.Malware.Mirai-1\n"
                b"garbage-line\n"
            ),
            "daily.hdb": b"c" * 32 + b":512:Win.Ransomware.Lockbit-7\n",
            # Hashes of sections of a program; the size comes first there.
            "daily.mdb": b"2048:" + b"d" * 32 + b":Win.Trojan.Sekcja-1\n",
            "daily.msb": b"2048:" + b"e" * 64 + b":Win.Trojan.Sekcja-2:73\n",
            "daily.ndb": b"ignored:this:section\n",
            "daily.info": b"metadata\n",
        }
    )
    out = parse_feed(AVAILABLE_FEEDS["clamav_daily"], cvd)
    by_kind = {i.kind: i for i in out}
    assert set(by_kind) == {IndicatorKind.SHA256, IndicatorKind.SHA1, IndicatorKind.MD5}
    assert by_kind[IndicatorKind.SHA256].name == "ClamAV.Win.Trojan.Emotet.9999"
    assert by_kind[IndicatorKind.MD5].name == "ClamAV.Win.Ransomware.Lockbit.7"
    assert all("clamav" in i.tags for i in out)


def test_parse_clamav_rejects_corrupt_container() -> None:
    with pytest.raises(ValueError):
        parse_feed(AVAILABLE_FEEDS["clamav_daily"], b"ClamAV-VDB:" + b"x" * 600)


def test_parsers_never_raise_on_garbage() -> None:
    """A malformed body yields nothing; it must not explode."""
    for feed_id, spec in AVAILABLE_FEEDS.items():
        if feed_id in ("clamav_daily", "builtin"):
            continue
        for junk in (b"", b"\x00\xff\xfe binary junk", b"{]", b",,,\n\"", b"[[[1]]]", b'{"a": 1}'):
            assert parse_feed(spec, junk) == []


def test_every_indicator_is_tagged_with_its_feed_id() -> None:
    samples = {
        "feodo_ipblocklist": FEODO_JSON,
        "feodo_aggressive": FEODO_TXT,
        "sslbl_certs": SSLBL_CERTS_CSV,
        "urlhaus_online": URLHAUS_TEXT,
        "malwarebazaar_recent": BAZAAR_CSV,
        "threatfox_recent": THREATFOX_JSON,
    }
    for feed_id, body in samples.items():
        out = parse_feed(AVAILABLE_FEEDS[feed_id], body)
        assert out, f"{feed_id} sample must parse to something"
        assert all(i.source == feed_id for i in out), feed_id


# ==========================================================================
# fetch()
# ==========================================================================
def test_fetch_sends_neutral_user_agent_and_no_identity(monkeypatch: pytest.MonkeyPatch) -> None:
    """Privacy: no hostname, user name or local path may ever leave the box."""
    import getpass
    import socket as socket_module

    monkeypatch.setenv("LOGNAME", "jan.kowalski")        # not every account has a name
    captured: dict[str, Any] = {}

    def fake_urlopen(request: Any, timeout: float = 0) -> FakeResponse:
        captured["headers"] = dict(request.headers)
        captured["url"] = request.full_url
        return FakeResponse(b"ok")

    monkeypatch.setattr(feeds, "_open", fake_urlopen)
    body, meta = feeds.fetch("https://example.invalid/feed")

    assert body == b"ok"
    assert meta["status"] == "200"
    headers = {k.lower(): v for k, v in captured["headers"].items()}
    assert headers["user-agent"] == "Aegis-AV/1.0"

    blob = " ".join(list(headers.keys()) + list(headers.values())).lower()
    for secret in (
        socket_module.gethostname().lower(),
        getpass.getuser().lower(),
        str(__import__("pathlib").Path.home()).lower(),
    ):
        if secret and len(secret) > 2:
            assert secret not in blob, f"identity leaked in headers: {secret}"


def test_fetch_conditional_headers_and_304(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}

    def fake_urlopen(request: Any, timeout: float = 0) -> FakeResponse:
        seen.update({k.lower(): v for k, v in request.headers.items()})
        return FakeResponse(b"", status=304, headers={"ETag": '"abc"'})

    monkeypatch.setattr(feeds, "_open", fake_urlopen)
    body, meta = feeds.fetch(
        "https://example.invalid/f", etag='"abc"', last_modified="Tue, 30 Jun 2026 04:53:05 GMT"
    )

    assert body is None, "304 must return (None, meta)"
    assert meta["status"] == "304"
    assert seen["if-none-match"] == '"abc"'
    assert seen["if-modified-since"] == "Tue, 30 Jun 2026 04:53:05 GMT"


def test_fetch_304_delivered_as_httperror(monkeypatch: pytest.MonkeyPatch) -> None:
    """Some stacks raise 304 instead of returning it."""

    def fake_urlopen(request: Any, timeout: float = 0) -> FakeResponse:
        raise urllib.error.HTTPError(
            request.full_url, 304, "Not Modified", _Headers({"ETag": '"z"'}), None  # type: ignore[arg-type]
        )

    monkeypatch.setattr(feeds, "_open", fake_urlopen)
    body, meta = feeds.fetch("https://example.invalid/f", etag='"z"')
    assert body is None
    assert meta["status"] == "304"


def test_fetch_captures_caching_metadata(monkeypatch: pytest.MonkeyPatch) -> None:
    headers = {
        "ETag": '"235-6557159bdc9f3"',
        "Last-Modified": "Tue, 30 Jun 2026 04:53:05 GMT",
        "Content-Type": "text/plain",
    }
    monkeypatch.setattr(
        feeds,
        "_open",
        lambda request, timeout=0: FakeResponse(b"1.2.3.4\n", headers=headers),
    )
    body, meta = feeds.fetch("https://example.invalid/f")
    assert body == b"1.2.3.4\n"
    assert meta["etag"] == '"235-6557159bdc9f3"'
    assert meta["last_modified"] == "Tue, 30 Jun 2026 04:53:05 GMT"
    assert meta["content_type"] == "text/plain"
    assert meta["bytes"] == "8"


def test_fetch_handles_gzip_body(monkeypatch: pytest.MonkeyPatch) -> None:
    payload = gzip.compress(b"1.1.1.1\n2.2.2.2\n")
    monkeypatch.setattr(
        feeds,
        "_open",
        lambda request, timeout=0: FakeResponse(
            payload, headers={"Content-Encoding": "gzip"}
        ),
    )
    body, _ = feeds.fetch("https://example.invalid/f.gz")
    assert body == b"1.1.1.1\n2.2.2.2\n"


def test_fetch_handles_zip_taking_largest_member(monkeypatch: pytest.MonkeyPatch) -> None:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("readme.txt", "small")
        archive.writestr("full_sha256.txt", "A" * 500)
    monkeypatch.setattr(
        feeds,
        "_open",
        lambda request, timeout=0: FakeResponse(buffer.getvalue()),
    )
    body, _ = feeds.fetch("https://example.invalid/full.zip")
    assert body == b"A" * 500


def test_fetch_enforces_max_bytes_while_streaming(monkeypatch: pytest.MonkeyPatch) -> None:
    """A feed far bigger than advertised must not exhaust memory."""
    monkeypatch.setattr(
        feeds,
        "_open",
        lambda request, timeout=0: FakeResponse(b"x" * 10_000),
    )
    body, meta = feeds.fetch("https://example.invalid/huge", max_bytes=1000)
    assert body is not None and len(body) == 1000
    assert meta["truncated"] == "1"


def test_fetch_retries_5xx_then_succeeds(
    monkeypatch: pytest.MonkeyPatch, no_sleep: list[float]
) -> None:
    attempts: list[int] = []

    def fake_urlopen(request: Any, timeout: float = 0) -> FakeResponse:
        attempts.append(1)
        if len(attempts) < 3:
            raise urllib.error.HTTPError(
                request.full_url, 503, "Service Unavailable", _Headers({}), None  # type: ignore[arg-type]
            )
        return FakeResponse(b"recovered")

    monkeypatch.setattr(feeds, "_open", fake_urlopen)
    body, _ = feeds.fetch("https://example.invalid/f")
    assert body == b"recovered"
    assert len(attempts) == 3
    assert no_sleep == [1.0, 2.0], "exponential backoff"


def test_fetch_honours_retry_after_on_429(
    monkeypatch: pytest.MonkeyPatch, no_sleep: list[float]
) -> None:
    state = {"n": 0}

    def fake_urlopen(request: Any, timeout: float = 0) -> FakeResponse:
        state["n"] += 1
        if state["n"] == 1:
            raise urllib.error.HTTPError(
                request.full_url, 429, "Too Many Requests",
                _Headers({"Retry-After": "7"}), None,  # type: ignore[arg-type]
            )
        return FakeResponse(b"ok")

    monkeypatch.setattr(feeds, "_open", fake_urlopen)
    body, _ = feeds.fetch("https://example.invalid/f")
    assert body == b"ok"
    assert no_sleep == [7.0]


def test_fetch_gives_up_after_max_attempts(
    monkeypatch: pytest.MonkeyPatch, no_sleep: list[float]
) -> None:
    attempts: list[int] = []

    def fake_urlopen(request: Any, timeout: float = 0) -> FakeResponse:
        attempts.append(1)
        raise urllib.error.URLError("timed out")

    monkeypatch.setattr(feeds, "_open", fake_urlopen)
    with pytest.raises(OSError):
        feeds.fetch("https://example.invalid/f")
    assert len(attempts) == feeds.MAX_ATTEMPTS == 3


def test_fetch_does_not_retry_permanent_410(
    monkeypatch: pytest.MonkeyPatch, no_sleep: list[float]
) -> None:
    """abuse.ch answers 410 Gone for the retired exports: retrying is pointless."""
    attempts: list[int] = []

    def fake_urlopen(request: Any, timeout: float = 0) -> FakeResponse:
        attempts.append(1)
        raise urllib.error.HTTPError(
            request.full_url, 410, "Gone", _Headers({}), None  # type: ignore[arg-type]
        )

    monkeypatch.setattr(feeds, "_open", fake_urlopen)
    with pytest.raises(urllib.error.HTTPError):
        feeds.fetch("https://example.invalid/export/")
    assert len(attempts) == 1
    assert no_sleep == []


# ==========================================================================
# IntelUpdater
# ==========================================================================
def _patch_fetch(monkeypatch: pytest.MonkeyPatch, bodies: dict[str, bytes]) -> list[str]:
    """Serve *bodies* keyed by feed id, matched against the requested URL."""
    requested: list[str] = []

    def fake_fetch(url: str, **kwargs: Any) -> tuple[bytes | None, dict[str, str]]:
        requested.append(url)
        for feed_id, body in bodies.items():
            spec = AVAILABLE_FEEDS[feed_id]
            if spec.url and spec.url.split("{key}")[0] in url:
                return body, {"status": "200", "etag": f'"{feed_id}"'}
        raise OSError(f"unexpected URL in test: {url}")

    monkeypatch.setattr(feeds, "fetch", fake_fetch)
    return requested


def test_update_publishes_events_in_order(
    monkeypatch: pytest.MonkeyPatch, db: FakeDB, config: Any, bus: Any
) -> None:
    _patch_fetch(monkeypatch, {"feodo_ipblocklist": FEODO_JSON})
    updater = IntelUpdater(db, config, bus)
    results = updater.update(["feodo_ipblocklist"])

    assert len(results) == 1 and results[0].ok
    types = [e.type for e in bus.history()]
    assert types == [
        EventType.DB_UPDATE_STARTED,
        EventType.DB_UPDATE_FEED,
        EventType.DB_UPDATE_FINISHED,
    ]
    finished = bus.history()[-1]
    assert finished.payload["added"] == 2
    assert finished.payload["failed"] == []


def test_update_events_one_feed_event_each(
    monkeypatch: pytest.MonkeyPatch, db: FakeDB, config: Any, bus: Any
) -> None:
    _patch_fetch(
        monkeypatch, {"feodo_ipblocklist": FEODO_JSON, "feodo_aggressive": FEODO_TXT}
    )
    updater = IntelUpdater(db, config, bus)
    updater.update(["feodo_ipblocklist", "feodo_aggressive"])
    feed_events = [e for e in bus.history() if e.type is EventType.DB_UPDATE_FEED]
    assert [e.payload["feed_id"] for e in feed_events] == [
        "feodo_ipblocklist",
        "feodo_aggressive",
    ]


def test_network_error_never_escapes_update(
    monkeypatch: pytest.MonkeyPatch, db: FakeDB, config: Any, bus: Any
) -> None:
    def boom(url: str, **kwargs: Any) -> tuple[bytes | None, dict[str, str]]:
        raise urllib.error.URLError("name resolution failed")

    monkeypatch.setattr(feeds, "fetch", boom)
    results = IntelUpdater(db, config, bus).update(["feodo_ipblocklist"])

    assert len(results) == 1
    assert results[0].ok is False
    assert "name resolution failed" in results[0].error
    assert bus.history()[-1].type is EventType.DB_UPDATE_FINISHED
    assert bus.history()[-1].payload["failed"] == ["feodo_ipblocklist"]


def test_http_error_becomes_feed_result(
    monkeypatch: pytest.MonkeyPatch, db: FakeDB, config: Any
) -> None:
    def gone(url: str, **kwargs: Any) -> tuple[bytes | None, dict[str, str]]:
        raise urllib.error.HTTPError(url, 410, "Gone", _Headers({}), None)  # type: ignore[arg-type]

    monkeypatch.setattr(feeds, "fetch", gone)
    result = IntelUpdater(db, config).update_feed("feodo_ipblocklist")
    assert result.ok is False
    assert "410" in result.error


def test_feed_requiring_a_key_is_skipped_not_attempted(
    monkeypatch: pytest.MonkeyPatch, db: FakeDB, config: Any
) -> None:
    called: list[str] = []

    def tracker(url: str, **kwargs: Any) -> tuple[bytes | None, dict[str, str]]:
        called.append(url)
        return b"", {}

    monkeypatch.setattr(feeds, "fetch", tracker)
    monkeypatch.delenv("AEGIS_URLHAUS_ONLINE_KEY", raising=False)
    monkeypatch.delenv("AEGIS_ABUSE_CH_KEY", raising=False)
    config.feed_api_keys = {}

    result = IntelUpdater(db, config).update_feed("urlhaus_online")
    assert result.ok is False
    assert called == [], "a keyless feed must not be requested at all"
    # Clear, actionable Polish message with Polish characters.
    assert "klucza API" in result.error
    assert "AEGIS_URLHAUS_ONLINE_KEY" in result.error
    assert "Źródło" in result.error


@pytest.mark.parametrize("where", ["one-source", "all-of-abuse.ch", "environment"])
@pytest.mark.parametrize("feed_id", ["urlhaus_online", "malwarebazaar_recent", "threatfox_recent"])
def test_api_key_becomes_part_of_the_address(
    monkeypatch: pytest.MonkeyPatch, db: FakeDB, config: Any, feed_id: str, where: str
) -> None:
    """abuse.ch moved every export that needs a key to such addresses, and one key
    opens them all.  Two of the three used to point at pages that answer 410 Gone
    whatever the key."""
    bodies = {
        "urlhaus_online": URLHAUS_CSV, "malwarebazaar_recent": BAZAAR_CSV,
        "threatfox_recent": THREATFOX_CSV,
    }
    seen: list[str] = []
    monkeypatch.setattr(
        feeds, "fetch", lambda url, **kw: seen.append(url) or (bodies[feed_id], {"status": "200"})
    )
    config.feed_api_keys = {}
    if where == "one-source":
        config.feed_api_keys = {feed_id: "TAJNY/KLUCZ"}
    elif where == "all-of-abuse.ch":
        config.abuse_ch_key = " TAJNY/KLUCZ "
    else:
        monkeypatch.setenv("AEGIS_ABUSE_CH_KEY", "TAJNY/KLUCZ")

    result = IntelUpdater(db, config).update_feed(feed_id)
    assert result.ok is True and result.added
    assert "-api.abuse.ch/v2/files/exports/TAJNY%2FKLUCZ/" in seen[0]


def test_api_key_never_ends_up_in_the_log(
    monkeypatch: pytest.MonkeyPatch, db: FakeDB, config: Any, bus: Any
) -> None:
    def failing(url: str, **kwargs: Any) -> Any:
        raise OSError(f"nie można otworzyć {url}")

    monkeypatch.setattr(feeds, "fetch", failing)
    config.abuse_ch_key = "TAJNYKLUCZ"
    result = IntelUpdater(db, config, bus).update(["urlhaus_online"])[0]
    assert not result.ok
    assert "TAJNYKLUCZ" not in result.error + "".join(
        event.message + repr(event.payload) for event in bus.history()
    )


def test_unchanged_feed_reports_304_and_adds_nothing(
    monkeypatch: pytest.MonkeyPatch, db: FakeDB, config: Any
) -> None:
    monkeypatch.setattr(
        feeds, "fetch", lambda url, **kw: (None, {"status": "304"})
    )
    result = IntelUpdater(db, config).update_feed("feodo_ipblocklist")
    assert result.ok is True
    assert result.skipped_unchanged is True
    assert result.added == 0
    assert db.calls == []


def test_etag_is_persisted_and_replayed(
    monkeypatch: pytest.MonkeyPatch, db: FakeDB, config: Any
) -> None:
    """The caching path: second run sends back what the first run stored."""
    conditional: list[dict[str, Any]] = []

    def fake_fetch(url: str, **kwargs: Any) -> tuple[bytes | None, dict[str, str]]:
        conditional.append(
            {"etag": kwargs.get("etag"), "last_modified": kwargs.get("last_modified")}
        )
        if conditional[-1]["etag"]:
            return None, {"status": "304"}
        return FEODO_JSON, {
            "status": "200",
            "etag": '"235-6557159bdc9f3"',
            "last_modified": "Tue, 30 Jun 2026 04:53:05 GMT",
        }

    monkeypatch.setattr(feeds, "fetch", fake_fetch)

    first = IntelUpdater(db, config).update_feed("feodo_ipblocklist")
    assert first.ok and not first.skipped_unchanged and first.added == 2
    assert conditional[0] == {"etag": None, "last_modified": None}
    assert config.feed_state_path.is_file(), "state must be persisted"

    # A brand new updater reads the state back off disk.
    second = IntelUpdater(db, config).update_feed("feodo_ipblocklist")
    assert second.skipped_unchanged is True
    assert conditional[1]["etag"] == '"235-6557159bdc9f3"'
    assert conditional[1]["last_modified"] == "Tue, 30 Jun 2026 04:53:05 GMT"


def test_force_ignores_cached_validators(
    monkeypatch: pytest.MonkeyPatch, db: FakeDB, config: Any
) -> None:
    conditional: list[Any] = []

    def fake_fetch(url: str, **kwargs: Any) -> tuple[bytes | None, dict[str, str]]:
        conditional.append(kwargs.get("etag"))
        return FEODO_JSON, {"status": "200", "etag": '"e"'}

    monkeypatch.setattr(feeds, "fetch", fake_fetch)
    updater = IntelUpdater(db, config)
    updater.update_feed("feodo_ipblocklist")
    updater.update_feed("feodo_ipblocklist", force=True)
    assert conditional == [None, None], "force must not send If-None-Match"


def test_state_file_is_private(monkeypatch: pytest.MonkeyPatch, db: FakeDB, config: Any) -> None:
    monkeypatch.setattr(feeds, "fetch", lambda url, **kw: (FEODO_JSON, {"status": "200"}))
    IntelUpdater(db, config).update_feed("feodo_ipblocklist")
    assert config.feed_state_path.stat().st_mode & 0o077 == 0, "state must be 0600"


def test_feed_max_indicators_truncates_with_a_warning(
    monkeypatch: pytest.MonkeyPatch, db: FakeDB, config: Any, bus: Any
) -> None:
    big = b"\n".join(f"45.10.{a}.{b}".encode() for a in range(5) for b in range(50))
    monkeypatch.setattr(feeds, "fetch", lambda url, **kw: (big, {"status": "200"}))
    config.feed_max_indicators = 10

    result = IntelUpdater(db, config, bus).update_feed("feodo_aggressive")
    assert result.ok is True
    assert result.count == len(db.rows) == 10, "must truncate, not fill the disk"
    warnings = [e for e in bus.history() if e.level == "warning"]
    assert any("limit" in e.message for e in warnings)


def test_budget_is_shared_across_feeds_in_one_update(
    monkeypatch: pytest.MonkeyPatch, db: FakeDB, config: Any
) -> None:
    _patch_fetch(
        monkeypatch, {"feodo_ipblocklist": FEODO_JSON, "feodo_aggressive": FEODO_TXT}
    )
    config.feed_max_indicators = 3
    results = IntelUpdater(db, config).update(["feodo_ipblocklist", "feodo_aggressive"])
    assert sum(r.added + r.updated for r in results) <= 3


def test_a_reason_with_an_odd_name_in_it_does_not_stop_the_update(monkeypatch, db, config) -> None:
    """A home folder from a system without UTF-8, and the disk is full."""
    monkeypatch.setattr(feeds, "fetch", lambda url, **kw: (FEODO_JSON, {"status": "200"}))

    def full(*args: Any) -> None:
        raise sqlite3.OperationalError("/home/ma\udcb3gosia/.aegis/signatures.db: disk is full")

    monkeypatch.setattr(db, "sync_source", full)
    [result] = IntelUpdater(db, config).update(["feodo_ipblocklist"])
    row = next(row for row in IntelUpdater(db, config).available() if row["id"] == "feodo_ipblocklist")
    assert not result.ok and "ma\udcb3gosia" in row["last_error"] == result.error


def test_a_result_does_not_hold_on_to_the_list(monkeypatch, real_db, config) -> None:
    """The window keeps the last results, and with them it kept some 200 MB."""
    many = b"\n".join(f"45.10.{n >> 8}.{n & 255}".encode() for n in range(1, 2001))
    monkeypatch.setattr(feeds, "fetch", lambda url, **kw: (many, {"status": "200"}))
    results = IntelUpdater(real_db, config).update(["feodo_aggressive", "builtin"])
    assert [result.to_dict()["count"] for result in results] == [2000, len(baseline.builtin_indicators())]
    assert len(pickle.dumps(results)) < 2000


def test_unknown_feed_id_is_a_result_not_an_exception(db: FakeDB, config: Any) -> None:
    result = IntelUpdater(db, config).update_feed("does_not_exist")
    assert result.ok is False
    assert "Nieznane źródło" in result.error


def test_builtin_pseudo_feed_needs_no_network(db: FakeDB, config: Any, bus: Any) -> None:
    """``builtin`` is in the default config: it must work with no HTTP at all."""
    result = IntelUpdater(db, config, bus).update_feed("builtin")
    assert result.ok is True
    assert result.added == result.count == len(baseline.builtin_indicators())
    assert {i.source for i in db.rows.values()} == {"builtin"}


def test_available_describes_feeds_for_the_gui(db: FakeDB, config: Any) -> None:
    rows = IntelUpdater(db, config).available()
    assert len(rows) == len(AVAILABLE_FEEDS)
    row = next(r for r in rows if r["id"] == "feodo_ipblocklist")
    assert set(row) >= {
        "id", "name", "description", "url", "kind", "severity",
        "requires_key", "has_key", "enabled", "enabled_by_default",
        "last_success", "last_error",
    }
    assert row["enabled"] is True, "it is in the default config"
    urlhaus = next(r for r in rows if r["id"] == "urlhaus_online")
    assert urlhaus["requires_key"] is True


def test_last_update_timestamp(monkeypatch: pytest.MonkeyPatch, db: FakeDB, config: Any) -> None:
    monkeypatch.setattr(feeds, "fetch", lambda url, **kw: (FEODO_JSON, {"status": "200"}))
    updater = IntelUpdater(db, config)
    assert updater.last_update() is None
    updater.update(["feodo_ipblocklist"])
    assert isinstance(updater.last_update(), float)
    # And it survives a restart.
    assert IntelUpdater(db, config).last_update() is not None


def test_update_defaults_to_configured_feeds(
    monkeypatch: pytest.MonkeyPatch, db: FakeDB, config: Any
) -> None:
    attempted: list[str] = []

    def fake_update_feed(self: Any, feed_id: str, **kwargs: Any) -> Any:
        attempted.append(feed_id)
        from aegis.models import FeedResult

        return FeedResult(feed_id=feed_id, ok=True)

    monkeypatch.setattr(IntelUpdater, "update_feed", fake_update_feed)
    config.feeds_enabled = ["builtin", "feodo_ipblocklist", "bogus_feed"]
    IntelUpdater(db, config).update()
    assert attempted == ["builtin", "feodo_ipblocklist"], "unknown ids are filtered out"


def test_corrupt_state_file_does_not_break_the_updater(db: FakeDB, config: Any) -> None:
    config.feed_state_path.write_text("{not json", encoding="utf-8")
    updater = IntelUpdater(db, config)
    assert updater.last_update() is None
    assert updater.available()


# ==========================================================================
# Integration with the real SignatureDB (skipped until Agent A lands)
# ==========================================================================
def test_update_into_real_signature_db(monkeypatch: pytest.MonkeyPatch, config: Any, bus: Any) -> None:
    signatures = pytest.importorskip(
        "aegis.core.signatures", reason="aegis.core.signatures not available yet"
    )
    real_db = signatures.SignatureDB(None)
    try:
        _patch_fetch(monkeypatch, {"feodo_ipblocklist": FEODO_JSON})
        results = IntelUpdater(real_db, config, bus).update(["builtin", "feodo_ipblocklist"])

        assert all(r.ok for r in results)
        assert len(real_db) == len(baseline.builtin_indicators()) + 2

        hit = real_db.lookup_network(ip="50.16.16.211")
        assert hit is not None and hit.name == "Feodo.QakBot"

        # Rolling one feed back leaves the rest of the database alone.
        removed = real_db.clear_source("feodo_ipblocklist")
        assert removed == 2
        assert len(real_db) == len(baseline.builtin_indicators())
    finally:
        real_db.close()


# ==========================================================================
# A list is only as good as what is left out of it
# ==========================================================================
def values(feed_id: str, body: bytes) -> set[str]:
    return {indicator.value for indicator in parse_feed(AVAILABLE_FEEDS[feed_id], body)}


def test_threatfox_csv_leaves_out_unconfirmed_reports() -> None:
    out = parse_feed(AVAILABLE_FEEDS["threatfox_recent"], THREATFOX_CSV)
    assert {(i.kind, i.value, i.name) for i in out} == {
        (IndicatorKind.DOMAIN, "bad-c2.example.org", "ThreatFox.Cobalt.Strike"),
        (IndicatorKind.IPV4, "93.184.215.14", "ThreatFox.AsyncRAT"),
    }


def test_private_addresses_are_nobodys_c2() -> None:
    """One bad row, and every contact with the router would raise an alarm."""
    body = b"192.168.1.1\n127.0.0.1\n10.0.0.5\n0.0.0.0\n224.0.0.1\n93.184.216.34\n"
    assert values("feodo_aggressive", body) == {"93.184.216.34"}


def test_malware_on_a_shared_service_does_not_condemn_the_service() -> None:
    body = (
        b"https://raw.githubusercontent.com/zly/repo/main/x.exe\n"
        b"https://www.dropbox.com/s/abc/x.exe\nhttps://cdn.zla-domena.example/x.exe\n"
    )
    out = parse_feed(AVAILABLE_FEEDS["urlhaus_online"], body)
    assert sum(i.kind is IndicatorKind.URL for i in out) == 3, "same adresy pozostają"
    assert {i.value for i in out if i.kind is IndicatorKind.DOMAIN} == {"cdn.zla-domena.example"}


def test_patterns_that_match_anything_are_refused() -> None:
    body = json.dumps(
        {"indicators": [
            {"kind": "pattern", "value": "00", "name": "Zly.Wzorzec"},
            {"kind": "pattern", "value": "4d5a??????", "name": "Kazdy.Program"},
            {"kind": "sha256", "value": "a" * 64, "name": "Dobry.Skrot"},
        ]}
    ).encode()
    assert values("github_curated", body) == {"a" * 64}


@pytest.mark.parametrize("packing", ["bazaar", "list", "clamav", "curated"])
def test_no_list_may_call_every_empty_file_a_threat(packing: str) -> None:
    """An empty __init__.py, a .gitkeep, a new note: all of them in quarantine."""
    digests = [hashlib.new(name).hexdigest() for name in ("sha256", "md5", "sha1")]
    good = "ab" * 32
    if packing == "bazaar":
        row = '"2026-12-24 10:00:00","{}","{}","{}","anon","x.exe","exe","","AgentTesla"\n'
        out = values("malwarebazaar_recent", (row.format(*digests) + row.format(good, "", "")).encode())
    elif packing == "list":
        spec = FeedSpec("inne", "Inne źródło", "", "", IndicatorKind.SHA256, "Inne")
        out = {i.value for i in parse_feed(spec, "\n".join([*digests, good]).encode())}
    elif packing == "clamav":
        lines = "".join(f"{digest}:0:Win.Test.Empty-1\n" for digest in [*digests, good])
        out = values("clamav_daily", _make_cvd({"daily.hsb": lines.encode()}))
    else:
        rows = [{"kind": hash_kind(d), "value": d.upper()} for d in [*digests, good]]
        out = values("github_curated", json.dumps({"indicators": rows}).encode())
    assert out == {good}


def hash_kind(digest: str) -> str:
    return {32: "md5", 40: "sha1", 64: "sha256"}[len(digest)]


def test_one_bad_row_does_not_spoil_the_curated_list() -> None:
    rows = [{"kind": "md5", "value": 123}, {"kind": "md5", "value": "ab" * 16, "name": ["x"]},
            {"kind": "md5", "value": "cd" * 16}]
    assert values("github_curated", json.dumps({"indicators": rows}).encode()) == {"cd" * 16}


@pytest.mark.parametrize(
    "feed_id, bad_line, good_line, expected",
    [
        ("urlhaus_online", b"http://host.example:99999/x", b"http://dobry.example/x", "dobry.example"),
        ("feodo_aggressive", b", , ,", b"93.184.216.34", "93.184.216.34"),
        ("feodo_aggressive", b"\x00\xff\xfe", b"93.184.216.34", "93.184.216.34"),
    ],
)
def test_one_bad_line_does_not_spoil_the_rest(feed_id, bad_line, good_line, expected) -> None:
    assert expected in values(feed_id, bad_line + b"\n" + good_line + b"\n")


@pytest.mark.parametrize(
    "feed_id, odd",
    [
        ("feodo_ipblocklist", {"ip_address": "50.16.16.211", "country": "\ud800"}),
        ("threatfox_recent", {"ioc_value": "x.example.org", "ioc_type": "domain", "threat_type": "\ud800"}),
        ("threatfox_recent", {"ioc_value": "http://x.example.org/\ud800", "ioc_type": "url"}),
        ("threatfox_recent", {"ioc_value": "a.example.org", "ioc_type": "domain", "confidence_level": 10**400}),
    ],
)
def test_one_odd_entry_does_not_spoil_the_rest(real_db, config, publisher, feed_id, odd) -> None:
    """JSON has escapes for halves of characters as well, and there is no way to store them."""
    config.feed_api_keys = {"abuse.ch": "klucz"}
    good = {"ip_address": "162.243.103.246", "ioc_value": "zly.example.org", "ioc_type": "domain"}
    publisher.pages[feed_id] = json.dumps([good, odd]).encode()
    [result] = IntelUpdater(real_db, config).update([feed_id])
    assert result.ok, result.error
    assert {good["ip_address"], good["ioc_value"]} & {i.value for i in real_db.iter_indicators()}


def test_a_web_page_is_not_an_empty_list(
    monkeypatch: pytest.MonkeyPatch, db: FakeDB, config: Any
) -> None:
    """A login page of a hotel network, or "this service has moved"."""
    monkeypatch.setattr(
        feeds, "fetch", lambda url, **kw: (b"<!DOCTYPE html><html>...", {"status": "200", "etag": "x"})
    )
    updater = IntelUpdater(db, config)
    assert updater.update_feed("feodo_ipblocklist").ok is False
    entry = next(r for r in updater.available() if r["id"] == "feodo_ipblocklist")
    assert entry["last_error"] and not entry["last_success"]


GOOD_LISTS = {
    "github_curated": json.dumps([{"kind": "sha256", "value": "a" * 64}]).encode(),
    "feodo_ipblocklist": FEODO_JSON,
    "feodo_aggressive": FEODO_TXT,
    "sslbl_certs": SSLBL_CERTS_CSV,
    "malwarebazaar_recent": BAZAAR_CSV,
    "urlhaus_online": URLHAUS_CSV,
    "threatfox_recent": THREATFOX_CSV,
}


def aged(config: Any, days: float) -> None:
    """As if everything the updater remembers had happened *days* ago."""
    state = json.loads(config.feed_state_path.read_text(encoding="utf-8"))
    for entry in state["feeds"].values():
        entry["last_success"] -= days * 86400
    config.feed_state_path.write_text(json.dumps(state), encoding="utf-8")


@pytest.mark.parametrize("feed_id", GOOD_LISTS)
@pytest.mark.parametrize(
    "answer",
    [
        b'{"error":"rate limit exceeded"}', b"Service temporarily unavailable", b"Forbidden",
        b'{"query_status": "unknown_auth_key"}', b"404: Not Found", b"[1, 2, 3]", b"\x00\x01\x02",
        b'[{"ip_address": "45.10.0.1", "port": 44',
    ],
)
def test_an_answer_that_is_no_list_is_an_error(
    monkeypatch, real_db, config, feed_id: str, answer: bytes
) -> None:
    """A stale database passed for fresh, and the next update waited another day."""
    config.abuse_ch_key = "k"
    config.feeds_enabled = [feed_id]
    lists(monkeypatch, GOOD_LISTS[feed_id], answer)
    IntelUpdater(real_db, config).update([feed_id])
    before = real_db.stats()["by_source"]
    assert before[feed_id], "dobra lista musi się wczytać"
    aged(config, days=10)

    updater = IntelUpdater(real_db, config)
    result = updater.update([feed_id])[0]
    assert not result.ok and "nie jest listą" in result.error
    assert time.time() - updater.last_update() > 9 * 86400
    entry = next(row for row in updater.available() if row["id"] == feed_id)
    assert "nie jest listą" in entry["last_error"]
    assert time.time() - entry["last_success"] > 9 * 86400
    assert real_db.stats()["by_source"] == before


@pytest.mark.parametrize(
    "answer",
    [b"[]", b" []\n", b"\xef\xbb\xbf[]", b"{}", b'{"version": "1", "indicators": []}', b"", b"\n \n",
     b"# same komentarze\n#\n", SSLBL_IP_CSV],
)
@pytest.mark.parametrize("feed_id", GOOD_LISTS)
def test_an_empty_list_is_fine(monkeypatch, real_db, config, feed_id: str, answer: bytes) -> None:
    config.abuse_ch_key = "k"
    config.feeds_enabled = [feed_id]
    lists(monkeypatch, GOOD_LISTS[feed_id], answer)
    updater = IntelUpdater(real_db, config)
    updater.update([feed_id])
    before = real_db.stats()["by_source"]
    aged(config, days=10)
    result = updater.update([feed_id])[0]
    assert result.ok and not result.error
    assert time.time() - updater.last_update() < 60
    assert real_db.stats()["by_source"] == before, "pusta lista niczego nie wycofuje"


def test_a_list_of_nothing_we_want_is_still_a_list(monkeypatch, real_db, config) -> None:
    lists(monkeypatch, b"192.168.1.1\n10.0.0.1\n")
    assert IntelUpdater(real_db, config).update_feed("feodo_aggressive").ok


LONG_LISTS = {
    "feodo_aggressive": lambda n: "".join(f"45.{i >> 8 & 255}.{i & 255}.7\n" for i in range(n)).encode(),
    "urlhaus_online": lambda n: "".join(
        f'"{i}","2026-12-24","http://zly{i}.example/x","online","","malware_download","exe","","r"\n'
        for i in range(n)).encode(),
    "malwarebazaar_recent": lambda n: "".join(
        f'"2026-12-24","{i:064x}","{i:032x}","{i:040x}","r","x.exe","exe"\n' for i in range(n)).encode(),
    "threatfox_recent": lambda n: "".join(
        f'"2026-12-24","{i}","zly{i}.example","domain","botnet_cc","win.x","","X","","100"\n'
        for i in range(n)).encode(),
    "clamav_daily": lambda n: _make_cvd(
        {"daily.hdb": "".join(f"{i:032x}:10:Win.X-{i}\n" for i in range(n)).encode()}),
}


@pytest.mark.parametrize("protecting", [True, False])
@pytest.mark.parametrize("feed_id", LONG_LISTS)
def test_reading_a_long_list_leaves_room_for_protection(
    monkeypatch, db: FakeDB, config, feed_id: str, protecting: bool
) -> None:
    """It shares the interpreter with whoever reads a list, and used to get a tenth of it."""
    config.abuse_ch_key = "k"
    _patch_fetch(monkeypatch, {feed_id: LONG_LISTS[feed_id](4000)})
    ends: list[float] = []
    monkeypatch.setattr(feeds, "_rest", lambda seconds: ends.append(time.perf_counter()))
    updater = IntelUpdater(db, config)
    updater.considerate = lambda: protecting
    started = time.thread_time()
    assert updater.update_feed(feed_id).added >= 4000
    took = time.thread_time() - started
    if protecting:
        # Meant to be one every half a millisecond, but some steps cannot be divided.
        assert len(ends) > took / 0.005, f"{len(ends)} przerw na {took * 1000:.0f} ms pracy"
    else:
        assert ends == [], "w terminalu nikt na nic nie czeka poza użytkownikiem"


def test_the_mark_some_editors_put_in_front_does_not_hide_the_list() -> None:
    mark = b"\xef\xbb\xbf"
    assert values("feodo_ipblocklist", mark + FEODO_JSON) == {"162.243.103.246", "50.16.16.211"}
    assert values("feodo_aggressive", mark + b"93.184.216.34\n") == {"93.184.216.34"}


# ==========================================================================
# Downloading
# ==========================================================================
def test_redirects_must_stay_encrypted() -> None:
    handler = feeds._HttpsRedirects()                                # noqa: SLF001
    request = feeds.urllib.request.Request("https://zrodlo.example/lista")
    followed = handler.redirect_request(request, None, 302, "Found", {}, "https://nowe.example/l")
    assert followed.full_url == "https://nowe.example/l"
    for target in ("http://zrodlo.example/lista", "ftp://zrodlo.example/lista"):
        with pytest.raises(urllib.error.HTTPError, match="bez szyfrowania"):
            handler.redirect_request(request, None, 302, "Found", {}, target)


@pytest.mark.parametrize("packing", ["gzip", "zip"])
def test_compression_bombs_are_refused(monkeypatch: pytest.MonkeyPatch, packing: str) -> None:
    monkeypatch.setattr(feeds, "MAX_UNPACKED", 1 << 20)
    if packing == "gzip":
        bomb = gzip.compress(bytes(50 << 20))
    else:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("lista.csv", bytes(50 << 20))
        bomb = buffer.getvalue()
    assert len(bomb) < 100_000
    monkeypatch.setattr(feeds, "_open", lambda request, timeout=0: FakeResponse(bomb))
    with pytest.raises(ValueError, match="po rozpakowaniu"):
        feeds.fetch("https://example.invalid/bomba")


@pytest.fixture()
def server(monkeypatch: pytest.MonkeyPatch, no_sleep) -> Iterator[Callable[..., str]]:
    """``server(answer, ...)`` gives an address whose visitors get one answer each, in
    this order: bytes to be sent as they are, or a function that talks to the socket."""
    monkeypatch.setenv("no_proxy", "*")
    listening = socket.create_server(("127.0.0.1", 0))
    answers: list[Any] = []
    open_sockets = [listening]

    def work() -> None:
        while True:
            try:
                visitor, _ = listening.accept()
            except OSError:
                return
            open_sockets[1:] = [visitor]
            with visitor, contextlib.suppress(OSError):
                while b"\r\n\r\n" not in visitor.recv(65536):
                    pass
                answer = answers.pop(0)
                if callable(answer):
                    answer(visitor)
                else:
                    visitor.sendall(answer)
                visitor.shutdown(socket.SHUT_WR)
                visitor.recv(1)

    def visit(*replies: Any) -> str:
        answers.extend(replies)
        return f"http://127.0.0.1:{listening.getsockname()[1]}/lista"

    visit.left = answers  # type: ignore[attr-defined]
    worker = threading.Thread(target=work, daemon=True)
    worker.start()
    yield visit
    for each in open_sockets:
        with contextlib.suppress(OSError):
            each.shutdown(socket.SHUT_RDWR)
    listening.close()
    worker.join(5)


def reply(body: bytes, *headers: str, send: int | None = None) -> bytes:
    """A complete answer, or only the first *send* bytes of its body."""
    head = "".join(f"{line}\r\n" for line in ("HTTP/1.1 200 OK", *headers))
    return head.encode() + b"\r\n" + body[:send]


def chunked(body: bytes, size: int = 1000, *, end: bytes = b"0\r\n\r\n") -> bytes:
    pieces = [body[at:at + size] for at in range(0, len(body), size)]
    return b"".join(b"%x\r\n%s\r\n" % (len(piece), piece) for piece in pieces) + end


ADDRESSES = b"".join(b"45.10.%d.%d\n" % (number // 200, number % 200) for number in range(600))
PACKED = gzip.compress(ADDRESSES)
CUT_OFF = {
    "plain": reply(ADDRESSES, f"Content-Length: {len(ADDRESSES)}", send=2000),
    "gzip": reply(
        PACKED, f"Content-Length: {len(PACKED)}", "Content-Encoding: gzip", send=len(PACKED) // 3
    ),
    "gzip-of-unknown-length": reply(PACKED, "Content-Encoding: gzip", send=len(PACKED) // 3),
    "between-chunks": reply(chunked(ADDRESSES, end=b""), "Transfer-Encoding: chunked"),
    "inside-a-chunk": reply(chunked(ADDRESSES), "Transfer-Encoding: chunked", send=2500),
    "in-the-headers": b"HTTP/1.1 200 OK\r\nServer: lab\r\n",
}


@pytest.mark.parametrize("where", CUT_OFF)
def test_a_download_cut_off_is_tried_again(server, where: str) -> None:
    """It looked like the whole list: whatever came after the cut was withdrawn, and the
    next update was told that nothing had changed."""
    whole = reply(ADDRESSES, f"Content-Length: {len(ADDRESSES)}", "ETag: v2")
    body, meta = feeds.fetch(server(CUT_OFF[where], whole), timeout=5)
    assert body == ADDRESSES and meta["etag"] == "v2" and "truncated" not in meta


@pytest.mark.parametrize("where", CUT_OFF)
def test_a_download_that_never_arrives_whole_is_an_error(server, where: str) -> None:
    with pytest.raises(ConnectionError, match="przerwane"):
        feeds.fetch(server(*[CUT_OFF[where]] * feeds.MAX_ATTEMPTS), timeout=5)
    assert not server.left, "ucięte pobieranie trzeba powtórzyć"


def test_a_list_cut_off_half_way_costs_no_protection(monkeypatch, real_db, config, server) -> None:
    whole = reply(ADDRESSES, f"Content-Length: {len(ADDRESSES)}", "ETag: v1")
    cut = reply(ADDRESSES, f"Content-Length: {len(ADDRESSES)}", "ETag: v2", send=2000)
    address = server(whole, *[cut] * feeds.MAX_ATTEMPTS, whole)
    monkeypatch.setattr(FeedSpec, "resolved_url", lambda self, key=None: address)
    updater = IntelUpdater(real_db, config)
    assert updater.update_feed("feodo_aggressive").added == 600

    result = updater.update_feed("feodo_aggressive")
    assert not result.ok and "przerwane" in result.error
    assert real_db.stats()["by_source"] == {"feodo_aggressive": 600}
    assert updater.update_feed("feodo_aggressive").ok, "serwer znów działa"
    assert real_db.stats()["by_source"] == {"feodo_aggressive": 600}


def test_complete_answers_of_every_kind_are_accepted(server) -> None:
    """Some servers leave the connection open although everything has been sent, and some
    pack a list in several pieces, one after another."""
    left_open = threading.Event()

    def leave_open(visitor: socket.socket) -> None:
        visitor.sendall(reply(ADDRESSES, f"Content-Length: {len(ADDRESSES)}"))
        left_open.wait(5)

    pieces = gzip.compress(ADDRESSES[:3000]) + gzip.compress(ADDRESSES[3000:])
    address = server(
        leave_open,
        reply(ADDRESSES),
        reply(chunked(ADDRESSES), "Transfer-Encoding: chunked"),
        reply(chunked(PACKED), "Transfer-Encoding: chunked", "Content-Encoding: gzip"),
        reply(pieces, f"Content-Length: {len(pieces)}", "Content-Encoding: gzip"),
    )
    started = time.monotonic()
    for _ in range(5):
        assert feeds.fetch(address, timeout=5)[0] == ADDRESSES
        left_open.set()
    assert time.monotonic() - started < 4
    for headers in (["Content-Length: 0"], ["Content-Length: 0", "Content-Encoding: gzip"]):
        assert feeds.fetch(server(reply(b"", *headers)), timeout=5)[0] == b""


def test_what_we_cut_off_ourselves_is_still_of_use(server) -> None:
    """Our own limit on the size is no reason to throw away what has arrived."""
    noise = b"".join(b"45.%d.%d.%d\n" % (n % 251, n % 241, n % 239) for n in range(20_000))
    packed = gzip.compress(noise)
    address = server(reply(packed, f"Content-Length: {len(packed)}", "Content-Encoding: gzip"))
    body, meta = feeds.fetch(address, timeout=5, max_bytes=len(packed) // 2)
    assert meta["truncated"] == "1" and len(body) > 1000 and noise.startswith(body)


def drip(before: bytes, drop: bytes) -> Callable[[socket.socket], None]:
    def answer(visitor: socket.socket) -> None:
        visitor.sendall(before)
        for _ in range(100):
            visitor.sendall(drop)
            time.sleep(0.02)

    return answer


@pytest.mark.parametrize(
    "before, drop",
    [
        (reply(b"", "Content-Length: 400000"), b"#"),
        (reply(b"", "Transfer-Encoding: chunked"), b"1\r\n#\r\n"),
        (reply(b"", "Transfer-Encoding: chunked") + b"1;", b"x"),
        (b"HTTP/1.1 200 OK\r\nX-Powoli: ", b"x"),
    ],
    ids=["body", "chunks", "length-of-a-chunk", "headers"],
)
def test_a_trickling_download_ends_in_time(monkeypatch, server, before: bytes, drop: bytes) -> None:
    """The timeout of the connection only limits the wait for the next byte."""
    monkeypatch.setattr(feeds, "MAX_DOWNLOAD_SEC", 0.3)
    address = server(drip(before, drop), reply(ADDRESSES))
    started = time.monotonic()
    with pytest.raises(TimeoutError, match="zbyt długo"):
        feeds.fetch(address, timeout=5)
    assert time.monotonic() - started < 1.5
    assert len(server.left) == 1, "czas się skończył, więc na drugą próbę go nie ma"


@pytest.mark.parametrize(
    "answer", [b"HTTP/1.1 503 Busy\r\nRetry-After: 20\r\n\r\n", CUT_OFF["plain"]],
    ids=["busy", "cut-off"],
)
def test_no_waiting_for_an_attempt_there_is_no_time_for(monkeypatch, server, no_sleep, answer) -> None:
    """And what went wrong says more than that the time is up."""
    monkeypatch.setattr(feeds, "MAX_DOWNLOAD_SEC", 0.9)
    with pytest.raises((urllib.error.HTTPError, ConnectionError), match="503|przerwane"):
        feeds.fetch(server(answer, reply(ADDRESSES)), timeout=5)
    assert no_sleep == [] and len(server.left) == 1


# ==========================================================================
# Being honest about how fresh the database is
# ==========================================================================
def test_failed_update_does_not_count_as_one(
    monkeypatch: pytest.MonkeyPatch, db: FakeDB, config: Any
) -> None:
    """Without a connection the window used to say "updated just now"."""
    def offline(url: str, **kwargs: Any) -> Any:
        raise OSError("brak sieci")

    monkeypatch.setattr(feeds, "fetch", offline)
    updater = IntelUpdater(db, config)
    updater.update(["builtin", "feodo_ipblocklist"])
    assert updater.last_update() is None


def test_an_update_by_another_process_is_noticed(
    monkeypatch: pytest.MonkeyPatch, db: FakeDB, config: Any
) -> None:
    monkeypatch.setattr(feeds, "fetch", lambda url, **kw: (FEODO_JSON, {"status": "200"}))
    window, cron = IntelUpdater(db, config), IntelUpdater(db, config)
    cron.update(["feodo_ipblocklist"])
    assert window.last_update() == cron.last_update() is not None
    row = next(r for r in window.available() if r["id"] == "feodo_ipblocklist")
    assert row["last_count"] == 2


def test_an_update_next_to_ours_is_not_forgotten(
    monkeypatch: pytest.MonkeyPatch, db: FakeDB, config: Any
) -> None:
    """Whoever was finished last wrote down only what it knew itself, so the other source
    seemed never to have been fetched."""
    window, cron = IntelUpdater(db, config), IntelUpdater(db, config)

    def fetch(url: str, **kwargs: Any) -> tuple[bytes, dict[str, str]]:
        if "aggressive" in url:
            return FEODO_TXT, {"status": "200"}
        cron.update(["feodo_aggressive"])                    # while the window is downloading
        return FEODO_JSON, {"status": "200"}

    monkeypatch.setattr(feeds, "fetch", fetch)
    window.update(["feodo_ipblocklist"])
    fetched = {row["id"] for row in IntelUpdater(db, config).available() if row["last_success"]}
    assert fetched == {"feodo_ipblocklist", "feodo_aggressive"}


@pytest.mark.parametrize("feed_id", ["urlhaus_online", "feodo_ipblocklist"])
def test_the_key_is_only_blamed_where_one_is_needed(
    monkeypatch: pytest.MonkeyPatch, db: FakeDB, config: Any, feed_id: str
) -> None:
    def refused(url: str, **kwargs: Any) -> Any:
        raise urllib.error.HTTPError(url, 403, "Forbidden", _Headers({}), None)  # type: ignore[arg-type]

    monkeypatch.setattr(feeds, "fetch", refused)
    config.abuse_ch_key = "k"
    updater = IntelUpdater(db, config)
    needed = feed_id == "urlhaus_online"
    error = updater.update_feed(feed_id).error
    assert "403" in error and ("klucz" in error) is needed
    why = next(row["why"] for row in updater.available() if row["id"] == feed_id)
    assert "403" in why and ("klucz" in why) is needed


@pytest.mark.parametrize(
    "trouble, said",
    [
        (urllib.error.HTTPError("u", 503, "x", None, None), "awaria serwera, HTTP 503"),  # type: ignore[arg-type]
        (urllib.error.HTTPError("u", 410, "x", None, None), "nie ma listy"),  # type: ignore[arg-type]
        (urllib.error.HTTPError("u", 429, "x", None, None), "zbyt wiele zapytań"),  # type: ignore[arg-type]
        (urllib.error.URLError(socket.gaierror(-3, "Temporary failure")), "brak połączenia"),
        (urllib.error.URLError(ssl.SSLCertVerificationError(1, "expired")), "certyfikat"),
        (urllib.error.URLError(TimeoutError("timed out")), "nie odpowiada"),
        (ConnectionResetError(104, "reset"), "brak połączenia"),
        (feeds._CutOff(), "zanim przyszła cała lista"),
        (ValueError("nieczytelny strumień gzip"), "nieczytelna odpowiedź"),
    ],
)
def test_the_reason_for_a_failure_fits_into_a_few_words(
    monkeypatch: pytest.MonkeyPatch, db: FakeDB, config: Any, trouble: Exception, said: str
) -> None:
    def failing(url: str, **kwargs: Any) -> Any:
        raise trouble

    monkeypatch.setattr(feeds, "fetch", failing)
    updater = IntelUpdater(db, config)
    assert not updater.update_feed("github_curated").ok
    why = next(row["why"] for row in updater.available() if row["id"] == "github_curated")
    assert said in why and len(why) < 60 and "http" not in why


@pytest.mark.parametrize(
    "trouble, said",
    [
        (urllib.error.URLError(OSError(errno.ENETUNREACH, "Network is unreachable")),
         "brak połączenia z serwerem (sieć jest nieosiągalna)"),
        (urllib.error.URLError(ConnectionRefusedError(errno.ECONNREFUSED, "Connection refused")),
         "brak połączenia z serwerem (odrzuca połączenie)"),
        (urllib.error.URLError(socket.gaierror(-2, "Name or service not known")),
         "brak połączenia z serwerem (nie udało się znaleźć jego adresu)"),
        (urllib.error.URLError(TimeoutError("timed out")), "serwer nie odpowiada"),
        (urllib.error.HTTPError("u", 404, "Not Found", None, None),  # type: ignore[arg-type]
         "nie ma listy pod tym adresem, HTTP 404"),
        (feeds._CutOff(), "połączenie zostało przerwane, zanim przyszła cała lista"),
        # What only an expert has to do with stays as it is, so that he can look it up.
        (urllib.error.URLError(OSError("Tunnel connection failed: 403 Forbidden")),
         "brak połączenia z serwerem (Tunnel connection failed: 403 Forbidden)"),
    ],
)
def test_the_log_says_what_exactly_went_wrong(
    monkeypatch: pytest.MonkeyPatch, db: FakeDB, config: Any, trouble: Exception, said: str
) -> None:
    """In the language of everything around it, that is: "<urlopen error [Errno 101] Network
    is unreachable>" stood in the middle of a Polish table."""
    def failing(url: str, **kwargs: Any) -> Any:
        raise trouble

    monkeypatch.setattr(feeds, "fetch", failing)
    error = IntelUpdater(db, config).update_feed("github_curated").error
    address = feeds.AVAILABLE_FEEDS["github_curated"].url
    assert error == f"Nie udało się pobrać {address}: {said}"


def test_a_list_that_cannot_be_read_is_described_in_a_few_words(
    monkeypatch: pytest.MonkeyPatch, db: FakeDB, config: Any
) -> None:
    broken = b"ClamAV-VDB:" + b" " * 501 + b"to nie jest archiwum"
    monkeypatch.setattr(feeds, "fetch", lambda url, **kwargs: (broken, {"status": "200"}))
    updater = IntelUpdater(db, config)
    assert "nieczytelny plik CVD: " in updater.update_feed("clamav_daily").error
    why = next(row["why"] for row in updater.available() if row["id"] == "clamav_daily")
    assert why == "nieczytelny plik CVD"


def test_switching_every_source_off_is_respected(db: FakeDB, config: Any) -> None:
    config.feeds_enabled = []
    assert IntelUpdater(db, config).update() == []


# ==========================================================================
# Addresses get cleaned up and change hands
# ==========================================================================
def lists(monkeypatch: pytest.MonkeyPatch, *bodies: bytes) -> list[dict[str, Any]]:
    """Serve these one after another, and record what was asked for."""
    queue, asked = list(bodies), []

    def fake_fetch(url: str, **kwargs: Any) -> tuple[bytes, dict[str, str]]:
        asked.append(kwargs)
        return queue.pop(0), {"status": "200", "etag": f"e{len(queue)}"}

    monkeypatch.setattr(feeds, "fetch", fake_fetch)
    return asked


@pytest.fixture()
def real_db():
    from aegis.core.signatures import SignatureDB

    database = SignatureDB(None)
    yield database
    database.close()


def test_the_print_of_a_certificate_is_not_that_of_a_file(real_db) -> None:
    """A certificate in a file of its own has the very same SHA-1.  It harms nobody, and the
    description of the source promises that no file will be taken for a threat."""
    prints = parse_feed(AVAILABLE_FEEDS["sslbl_certs"], SSLBL_CERTS_CSV)
    real_db.add_many(prints)
    assert real_db.lookup_hash(sha1=prints[0].value) is None
    assert real_db.count_of("sslbl_certs") == 2
    # The word of another source that this is a file, and a bad one, still counts.
    real_db.add_many(parse_feed(
        AVAILABLE_FEEDS["malwarebazaar_recent"],
        b'"2026-12-24","%s","","","","","","","Dridex"\n' % prints[0].value.encode(),
    ))
    assert real_db.lookup_hash(sha1=prints[0].value).source == "malwarebazaar_recent"


def test_withdrawn_addresses_stop_raising_alarms(monkeypatch, real_db, config) -> None:
    lists(monkeypatch, b"93.184.216.34\n93.184.215.14\n", b"93.184.215.14\n")
    updater = IntelUpdater(real_db, config)
    updater.update_feed("feodo_aggressive")
    assert real_db.lookup_network(ip="93.184.216.34")

    result = updater.update_feed("feodo_aggressive")
    assert (result.added, result.updated, result.removed) == (0, 0, 1)
    assert real_db.lookup_network(ip="93.184.216.34") is None
    assert real_db.lookup_network(ip="93.184.215.14")


def test_hashes_from_successive_lists_add_up(monkeypatch, real_db, config) -> None:
    """MalwareBazaar only lists the last 48 hours; a bad file stays bad."""
    config.abuse_ch_key = "k"
    lists(monkeypatch, BAZAAR_CSV, BAZAAR_CSV.replace(b"a" * 64, b"d" * 64))
    updater = IntelUpdater(real_db, config)
    updater.update_feed("malwarebazaar_recent")
    updater.update_feed("malwarebazaar_recent")
    assert real_db.lookup_hash(sha256="a" * 64) and real_db.lookup_hash(sha256="d" * 64)


@pytest.mark.parametrize("trouble", ["nothing", "part-of-it"])
def test_an_incomplete_list_withdraws_nothing(monkeypatch, real_db, config, trouble) -> None:
    asked = lists(
        monkeypatch, b"93.184.216.34\n93.184.215.14\n",
        b"# nic\n" if trouble == "nothing" else b"93.184.215.14\n93.184.216.35\n",
        b"93.184.215.14\n",
    )
    updater = IntelUpdater(real_db, config)
    updater.update_feed("feodo_aggressive")
    config.feed_max_indicators = 1
    updater.update_feed("feodo_aggressive")
    assert real_db.lookup_network(ip="93.184.216.34")
    updater.update_feed("feodo_aggressive")
    if trouble == "part-of-it":
        assert asked[2]["etag"] is None, "reszta listy nigdy nie zostałaby pobrana"


def test_unchanged_is_no_answer_when_the_database_is_new(monkeypatch, real_db, config) -> None:
    from aegis.core.signatures import SignatureDB

    asked = lists(monkeypatch, FEODO_JSON, FEODO_JSON, FEODO_JSON)
    IntelUpdater(real_db, config).update_feed("feodo_ipblocklist")
    IntelUpdater(real_db, config).update_feed("feodo_ipblocklist")
    assert asked[1]["etag"], "zwykle wystarczy zapytać, czy coś się zmieniło"
    with SignatureDB(None) as fresh:
        IntelUpdater(fresh, config).update_feed("feodo_ipblocklist")
        assert asked[2]["etag"] is None and len(fresh) == 2


class Publisher:
    """Answers in place of ``fetch`` like a web server that knows ETags."""

    def __init__(self, **pages: bytes) -> None:
        self.pages = pages
        self.asked: list[tuple[str, bool]] = []       # what for, and "only if it has changed"?

    def __call__(self, url: str, **kwargs: Any) -> tuple[bytes | None, dict[str, str]]:
        feed_id = next(i for i in self.pages if AVAILABLE_FEEDS[i].url.split("{key}")[0] in url)
        page, etag = self.pages[feed_id], str(hash(self.pages[feed_id]))
        self.asked.append((feed_id, bool(kwargs.get("etag"))))
        if kwargs.get("etag") == etag:
            return None, {"status": "304", "etag": etag}
        return page, {"status": "200", "etag": etag}


@pytest.fixture()
def publisher(monkeypatch: pytest.MonkeyPatch) -> Publisher:
    both = Publisher(feodo_ipblocklist=FEODO_JSON, feodo_aggressive=b"50.16.16.211\n45.99.0.1\n")
    monkeypatch.setattr(feeds, "fetch", both)
    return both


BOTH = ["feodo_ipblocklist", "feodo_aggressive"]


@pytest.mark.parametrize("order", [1, -1])
def test_one_list_dropping_an_address_does_not_speak_for_the_other(
    real_db, config, publisher, order
) -> None:
    """The first list answered "nothing has changed", so its address never came back."""
    updater = IntelUpdater(real_db, config)
    updater.update(BOTH[::order])
    assert real_db.lookup_network(ip="50.16.16.211").name == "Feodo.QakBot"
    publisher.pages["feodo_aggressive"] = b"45.99.0.1\n"
    results = {r.feed_id: r for r in updater.update(BOTH[::order])}
    assert results["feodo_ipblocklist"].skipped_unchanged
    assert results["feodo_aggressive"].removed == 0, "wskaźnik wciąż jest w bazie"
    found = real_db.lookup_network(ip="50.16.16.211")
    assert found and (found.name, found.source) == ("Feodo.QakBot", "feodo_ipblocklist")


def of_an_earlier_version(config: Any) -> None:
    """Turn database and state into what an earlier version would have left behind."""
    with contextlib.closing(sqlite3.connect(config.db_path)) as conn, conn:
        conn.execute("DELETE FROM meta WHERE key='identity'")
    state = json.loads(config.feed_state_path.read_text(encoding="utf-8"))
    del state["database"]
    config.feed_state_path.write_text(json.dumps(state), encoding="utf-8")


def test_after_an_upgrade_every_list_is_read_once_more(config, publisher) -> None:
    """There used to be room for one source per indicator only, so what the others say
    about it is missing - and "nothing has changed" would keep it that way."""
    from aegis.core.signatures import SignatureDB

    with SignatureDB(config.db_path) as db:
        IntelUpdater(db, config).update(BOTH)
    of_an_earlier_version(config)
    aged(config, days=0.5)
    publisher.asked.clear()

    with SignatureDB(config.db_path) as db:
        updater = IntelUpdater(db, config)
        assert updater.last_update() is not None, "dane zostały, więc ich wiek też"
        updater.update(BOTH)
        assert publisher.asked == [(feed_id, False) for feed_id in BOTH]
    with SignatureDB(config.db_path) as db:
        IntelUpdater(db, config).update(BOTH)
    assert publisher.asked[2:] == [(feed_id, True) for feed_id in BOTH]


@pytest.mark.parametrize("before", ["this-version", "earlier-version"])
def test_dates_and_etags_do_not_outlive_the_database(config, publisher, before: str) -> None:
    """Somebody deletes signatures.db.  It was called up to date with 18 rows in it."""
    from aegis.core.signatures import SignatureDB

    with SignatureDB(config.db_path) as db:
        updater = IntelUpdater(db, config)
        updater.update(BOTH)
        assert updater.last_update()
    if before == "earlier-version":
        of_an_earlier_version(config)
    config.db_path.unlink()
    publisher.asked.clear()

    with SignatureDB(config.db_path) as db:
        updater = IntelUpdater(db, config)
        assert updater.last_update() is None
        assert not any(row["last_success"] for row in updater.available())
        updater.update(BOTH)
        assert publisher.asked == [(feed_id, False) for feed_id in BOTH] and len(db) == 3


def test_rows_that_went_missing_are_fetched_again(real_db, config, publisher) -> None:
    from aegis.models import IndicatorKind as Kind

    updater = IntelUpdater(real_db, config)
    updater.update(BOTH)
    real_db.remove(Kind.IPV4, "45.99.0.1")
    updater.update(BOTH)
    assert publisher.asked[2:] == [("feodo_ipblocklist", True), ("feodo_aggressive", False)]
    assert real_db.lookup_network(ip="45.99.0.1")


@pytest.mark.parametrize(
    "junk",
    [
        '{"feeds": {"feodo_ipblocklist": 7}}', '{"feeds": [1]}', "[]", "7",
        json.dumps({"database": "ours", "feeds": {"feodo_ipblocklist": {"last_success": 10**400}}}),
    ],
)
def test_a_state_file_of_nonsense_is_no_obstacle(real_db, config, publisher, junk: str) -> None:
    config.feed_state_path.write_text(junk.replace("ours", real_db.identity), encoding="utf-8")
    updater = IntelUpdater(real_db, config)
    assert updater.available() and updater.last_update() is None
    assert all(result.ok for result in updater.update(BOTH))


def test_patterns_withdrawn_from_the_product_disappear(real_db) -> None:
    """How else would a pattern that causes false alarms ever go away?"""
    from aegis.models import Indicator

    real_db.add(
        Indicator(kind=IndicatorKind.PATTERN, value="deadbeefdeadbeef", name="Stary.Wzorzec",
                  source="builtin")
    )
    baseline.ensure_baseline(real_db)
    assert len(real_db) == len(baseline.builtin_indicators())
    assert baseline.ensure_baseline(real_db) == 0
