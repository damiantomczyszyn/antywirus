"""Threat-intel feeds: download open-source blocklists and turn them into indicators.

Design notes
------------
* **Standard library only.**  :func:`fetch` is built on :mod:`urllib.request`, so
  there is no ``requests`` dependency in the critical path.  The HTTPS proxy and
  CA bundle are picked up from the environment by ``urllib`` automatically; TLS
  verification is never disabled.
* **Privacy.**  Outbound requests carry a constant, neutral ``User-Agent``
  (:data:`USER_AGENT`) and nothing else that could identify the user: no
  hostname, no account name, no local paths, no telemetry.  See
  :func:`_request_headers`.
* **Robustness.**  A network failure must never propagate out of
  :meth:`IntelUpdater.update`; it becomes ``FeedResult(ok=False, error=...)``.
* **Politeness / bandwidth.**  ``ETag`` / ``Last-Modified`` are persisted per
  feed in ``config.feed_state_path`` so an unchanged feed costs one HTTP 304.

What the sources offer (checked on 2026-12-24)
----------------------------------------------
Feodo Tracker and SSLBL still serve anonymously.  Everything else at abuse.ch
answers **HTTP 410 Gone** under the old addresses and now needs a free Auth-Key,
the same one for all their services, as part of the path:
``https://<service>-api.abuse.ch/v2/files/exports/<key>/<file>``.  Those sources
are skipped - not attempted - for as long as there is no key.
"""

from __future__ import annotations

import csv
import errno
import gzip
import http.client
import io
import ipaddress
import json
import os
import queue
import re
import socket
import ssl
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
import zlib
from collections.abc import Iterable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, TypeVar

from ..config import Config
from ..core.addresses import normalise_host, normalise_url
from ..core.signatures import acceptable, respelled
from ..engine.verdict import count_pl, reason_pl
from ..events import EventBus, EventType
from ..locking import SharedLock
from ..models import FeedResult, Indicator, IndicatorKind, Severity

__all__ = [
    "FeedSpec",
    "AVAILABLE_FEEDS",
    "USER_AGENT",
    "parse_feed",
    "fetch",
    "IntelUpdater",
    "normalise_url",
    "host_indicator_kind",
]

#: Neutral client identity.  Deliberately constant: never leak who or where the
#: user is to a third-party feed operator.
USER_AGENT = "Aegis-AV/1.0"

#: Maximum number of HTTP attempts per feed (1 try + 2 retries).
MAX_ATTEMPTS = 3

#: Base delay for the exponential backoff, in seconds.
BACKOFF_BASE = 1.0

#: Longest delay we are willing to honour from a ``Retry-After`` header.
MAX_RETRY_AFTER = 30.0

#: Injectable sleep so tests do not actually wait.
_sleep: Callable[[float], None] = time.sleep

#: Upper bound for the ClamAV CVD download (the real daily.cvd is ~60-80 MB).
CLAMAV_MAX_BYTES = 96 * 1024 * 1024

#: No feed is bigger than this once unpacked; a compression bomb is.
MAX_UNPACKED = 256 * 1024 * 1024

#: Longest a single download may take, further attempts included, however steadily
#: it trickles in.
MAX_DOWNLOAD_SEC = 600.0

#: One key opens every service of abuse.ch.  Name of it in the configuration, and
#: of the environment variable.
ABUSE_CH = "abuse.ch"
ABUSE_CH_ENV = "AEGIS_ABUSE_CH_KEY"

#: Seconds before a source that could not be had is asked again without anybody asking for it.
TRY_AGAIN = 3600.0

#: Seconds of computing at a stretch, and of rest afterwards; see :func:`_in_turns`.
STRETCH = 0.0005

_T = TypeVar("_T")
_manners = threading.local()

_HEX_RE = re.compile(r"^[0-9a-f]+$")
_HASH_KIND_BY_LEN = {
    32: IndicatorKind.MD5,
    40: IndicatorKind.SHA1,
    64: IndicatorKind.SHA256,
}


# ==========================================================================
# Feed catalogue
# ==========================================================================
@dataclass(frozen=True)
class FeedSpec:
    """Static description of one threat-intel source.

    ``{key}`` in :attr:`url` stands for the user's API key.  *snapshot* marks a
    list that describes the present as a whole, as opposed to one that only
    announces what is new: whatever is no longer on it is dropped here too.
    """

    id: str
    name: str
    url: str
    description: str
    kind: IndicatorKind
    threat_prefix: str
    requires_key: bool = False
    enabled_by_default: bool = True
    severity: Severity = Severity.HIGH
    homepage: str = ""
    snapshot: bool = True
    nickname: str = ""

    @property
    def short_name(self) -> str:
        """For a sentence that names several of them."""
        return self.nickname or self.name.partition(" - ")[0]

    def resolved_url(self, key: str | None = None) -> str:
        """The URL to request, with the API key substituted if needed."""
        return self.url.replace("{key}", urllib.parse.quote(key or "", safe=""))


AVAILABLE_FEEDS: dict[str, FeedSpec] = {
    # ---------------------------------------------------------------- offline
    "builtin": FeedSpec(
        id="builtin",
        name="Wbudowana baza startowa",
        url="",                              # local: no HTTP request at all
        description=(
            "Baza dołączona do programu: EICAR, znaczniki próbek symulatora i "
            "ogólne wzorce złośliwych skryptów. Nie wymaga sieci, dzięki niej "
            "świeża instalacja wykrywa zagrożenia od razu."
        ),
        kind=IndicatorKind.PATTERN,
        threat_prefix="Aegis",
        enabled_by_default=True,
        homepage="",
    ),
    "github_curated": FeedSpec(
        id="github_curated",
        name="Aegis - kurowana baza (GitHub)",
        url=(
            "https://raw.githubusercontent.com/damiantomczyszyn/antywirus/"
            "claude/antivirus/antivirus/aegis/data/signatures_baseline.json"
        ),
        description=(
            "Kurowana lista wskaźników utrzymywana w repozytorium projektu. "
            "Zawsze dostępna, nie wymaga klucza - działa nawet gdy abuse.ch "
            "jest nieosiągalne."
        ),
        kind=IndicatorKind.PATTERN,          # mixed; the JSON carries real kinds
        threat_prefix="Aegis",
        enabled_by_default=True,
        homepage="https://github.com/damiantomczyszyn/antywirus",
        nickname="GitHub",
    ),
    # ------------------------------------------------- Feodo Tracker (anonymous)
    "feodo_ipblocklist": FeedSpec(
        id="feodo_ipblocklist",
        name="Feodo Tracker - C2 botnetów (JSON)",
        url="https://feodotracker.abuse.ch/downloads/ipblocklist.json",
        description=(
            "Adresy IP serwerów C2 botnetów bankowych (Emotet, QakBot, "
            "Dridex, TrickBot). Wariant JSON podaje rodzinę malware, więc "
            "nazwy zagrożeń są prawdziwe, a nie ogólne."
        ),
        kind=IndicatorKind.IPV4,
        threat_prefix="Feodo",
        enabled_by_default=True,
        severity=Severity.HIGH,
        homepage="https://feodotracker.abuse.ch/blocklist/",
    ),
    "feodo_aggressive": FeedSpec(
        id="feodo_aggressive",
        name="Feodo Tracker - lista agresywna",
        url="https://feodotracker.abuse.ch/downloads/ipblocklist_aggressive.txt",
        description=(
            "Pełna, agresywna lista IP z Feodo Tracker (także adresy offline "
            "i historyczne). Dużo większe pokrycie, ale wyższe ryzyko "
            "fałszywych alarmów - domyślnie wyłączona."
        ),
        kind=IndicatorKind.IPV4,
        threat_prefix="Feodo",
        enabled_by_default=False,
        severity=Severity.MEDIUM,
        homepage="https://feodotracker.abuse.ch/blocklist/",
        nickname="Feodo Tracker (lista agresywna)",
    ),
    # --------------------------------------------------------- SSLBL (abuse.ch)
    "sslbl_ipblocklist": FeedSpec(
        id="sslbl_ipblocklist",
        name="SSLBL - C2 botnetów (wycofana)",
        url="https://sslbl.abuse.ch/blacklist/sslipblacklist.csv",
        description=(
            "UWAGA: abuse.ch wycofało tę listę 2025-01-03. Endpoint nadal "
            "zwraca HTTP 200, ale sam plik zawiera już tylko nagłówek, bez "
            "żadnych adresów IP. Zostawiona dla zgodności konfiguracji."
        ),
        kind=IndicatorKind.IPV4,
        threat_prefix="SSLBL",
        enabled_by_default=False,
        severity=Severity.HIGH,
        homepage="https://sslbl.abuse.ch/blacklist/",
        nickname="SSLBL (adresy IP)",
    ),
    "sslbl_certs": FeedSpec(
        id="sslbl_certs",
        name="SSLBL - odciski certyfikatów C2 (SHA1)",
        url="https://sslbl.abuse.ch/blacklist/sslblacklist.csv",
        description=(
            "Odciski SHA1 certyfikatów TLS używanych przez serwery C2 wraz z "
            "nazwą rodziny. To odciski CERTYFIKATÓW, nie skróty plików - nie "
            "dopasują się do zawartości pliku, więc feed jest domyślnie "
            "wyłączony. Przydatny dopiero przy inspekcji ruchu TLS."
        ),
        kind=IndicatorKind.SHA1,
        threat_prefix="SSLBL",
        enabled_by_default=False,
        severity=Severity.HIGH,
        homepage="https://sslbl.abuse.ch/blacklist/",
        nickname="SSLBL (certyfikaty)",
    ),
    # ----------------------------- abuse.ch exports behind a (free) Auth-Key
    "malwarebazaar_recent": FeedSpec(
        id="malwarebazaar_recent",
        name="MalwareBazaar - ostatnie próbki",
        url="https://mb-api.abuse.ch/v2/files/exports/{key}/recent.csv",
        description=(
            "Skróty SHA256/SHA1/MD5 próbek z ostatnich 48 godzin wraz z nazwą "
            "rodziny. Skróty z kolejnych aktualizacji sumują się i zostają w bazie "
            "także po wyłączeniu źródła. Wymaga darmowego klucza z auth.abuse.ch."
        ),
        kind=IndicatorKind.SHA256,
        threat_prefix="MalwareBazaar",
        requires_key=True,
        enabled_by_default=False,
        severity=Severity.CRITICAL,
        homepage="https://bazaar.abuse.ch/export/",
        snapshot=False,
    ),
    "urlhaus_online": FeedSpec(
        id="urlhaus_online",
        name="URLhaus - adresy rozsiewające malware",
        url="https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv",
        description=(
            "Adresy URL, spod których w ostatnich 30 dniach pobierano malware. "
            "Szukamy ich w skryptach i programach oraz w poleceniach, którymi "
            "uruchamia się programy. Połączenia widać tylko po numerze IP, więc "
            "domen z tej listy w nich nie rozpoznamy. Wymaga darmowego klucza "
            "z auth.abuse.ch."
        ),
        kind=IndicatorKind.URL,
        threat_prefix="URLhaus",
        requires_key=True,
        enabled_by_default=False,
        severity=Severity.HIGH,
        homepage="https://urlhaus.abuse.ch/api/",
    ),
    "threatfox_recent": FeedSpec(
        id="threatfox_recent",
        name="ThreatFox - mieszane wskaźniki",
        url="https://threatfox-api.abuse.ch/v2/files/exports/{key}/full.csv.zip",
        description=(
            "Adresy IP, domeny, adresy URL i skróty z ostatnich 6 miesięcy, z "
            "nazwami rodzin. Adresy IP porównujemy z połączeniami, skróty z "
            "plikami, adresy URL ze skryptami, programami i poleceniami, a domeny "
            "tylko z poleceniami, bo połączenia widać wyłącznie po numerze IP. "
            "Wymaga darmowego klucza z auth.abuse.ch."
        ),
        kind=IndicatorKind.DOMAIN,          # mixed; every row carries its type
        threat_prefix="ThreatFox",
        requires_key=True,
        enabled_by_default=False,
        severity=Severity.HIGH,
        homepage="https://threatfox.abuse.ch/export/",
    ),
    # ------------------------------------------------------------ ClamAV CVD
    "clamav_daily": FeedSpec(
        id="clamav_daily",
        name="ClamAV - baza dzienna (daily.cvd)",
        url="https://database.clamav.net/daily.cvd",
        description=(
            "Oficjalna baza ClamAV: 512-bajtowy nagłówek ASCII + spakowany "
            "tar, z którego czytamy sekcje .hdb/.hsb (skróty plików). Duża "
            "(dziesiątki MB), więc domyślnie wyłączona i pobierana "
            "strumieniowo z limitem rozmiaru. Z tego kontenera endpoint "
            "odpowiada HTTP 403 (blokada Cloudflare). Pobrane skróty zostają "
            "w bazie także po wyłączeniu źródła."
        ),
        kind=IndicatorKind.SHA256,          # mixed md5/sha1/sha256
        threat_prefix="ClamAV",
        enabled_by_default=False,
        severity=Severity.CRITICAL,
        homepage="https://www.clamav.net/",
        snapshot=False,
    ),
}


# ==========================================================================
# Consideration for others
# ==========================================================================
def _in_turns(items: Iterable[_T]) -> Iterator[_T]:
    """*items*, with tiny pauses if protection is running in the same process.

    There is one interpreter for all threads, and who does nothing but compute hands it
    over every 5 ms.  Protection wants it back after each of its many looks at the disk, so
    while 180,000 rows were being read it had a tenth of its speed left: an attack cost
    240 documents then instead of 36.  An update is in no hurry.
    """
    if not getattr(_manners, "considerate", False):
        yield from items
        return
    clock = time.perf_counter
    rest = clock() + STRETCH
    for item in items:
        if clock() > rest:
            _rest(STRETCH)
            rest = clock() + STRETCH
        yield item


_rest: Callable[[float], None] = time.sleep


# ==========================================================================
# Normalisation helpers
# ==========================================================================
def _is_ipv4(value: str) -> bool:
    try:
        ipaddress.IPv4Address(value)
    except ValueError:
        return False
    return True


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def host_indicator_kind(host: str) -> IndicatorKind:
    """Classify a bare host: an IPv4 literal is an IP, anything else a domain."""
    return IndicatorKind.IPV4 if _is_ipv4(host) else IndicatorKind.DOMAIN


def _clean_name(raw: str, prefix: str, fallback: str) -> str:
    """Build a ``Prefix.Family`` threat name out of a messy feed label."""
    label = re.sub(r"[^0-9A-Za-z]+", ".", (raw or "").strip()).strip(".")
    label = re.sub(r"\.{2,}", ".", label)
    if not label or label.lower() in {"unknown", "none", "null", "na", "n.a"}:
        label = fallback
    return f"{prefix}.{label}"


def _first_token(line: str) -> str:
    """The value on a line of a plain list, without whatever follows it."""
    return next(iter(line.replace(",", " ").split()), "").strip('"')


def _decode(raw: bytes) -> str:
    """Feeds are ASCII/UTF-8 in practice; never raise on a stray byte."""
    return raw.decode("utf-8-sig", "replace")


def _first_char(raw: bytes) -> str:
    """What tells JSON, a web page and a plain list apart."""
    return _decode(raw.lstrip()[:16]).lstrip()[:1]


def _iter_lines(raw: bytes) -> Iterator[str]:
    """Yield stripped, non-comment, non-empty lines."""
    for line in _in_turns(_decode(raw).splitlines()):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        yield line


def _is_empty_list(raw: bytes) -> bool:
    """A list without entries, as opposed to an answer that is no list at all.

    Such as ``[]``, or nothing but comments.  "Too many requests" is not empty.
    """
    if _first_char(raw) in ("[", "{"):
        try:
            data = json.loads(_decode(raw))
        except ValueError:
            return False
        return not (data.get("indicators", data) if isinstance(data, dict) else data)
    return next(_iter_lines(raw), None) is None


def _csv_rows(raw: bytes) -> Iterator[list[str]]:
    """Parse an abuse.ch style CSV: ``#`` comment lines, quoted fields."""
    text = "\n".join(
        line for line in _decode(raw).splitlines() if line.strip() and not line.lstrip().startswith("#")
    )
    if not text:
        return
    rows = csv.reader(_in_turns(io.StringIO(text)), skipinitialspace=True)
    while True:
        try:
            row = next(rows)
        except StopIteration:
            return
        except csv.Error:                    # one hopeless line, not the whole feed
            continue
        if row:
            yield [cell.strip().strip('"') for cell in row]


def _header_rows(raw: bytes) -> list[str]:
    """Column names from the last ``#``-commented header line of a CSV."""
    header: list[str] = []
    for line in _decode(raw).splitlines():
        stripped = line.strip()
        if not stripped.startswith("#"):
            break
        candidate = stripped.lstrip("#").strip()
        if "," in candidate and " " not in candidate.replace(",", ""):
            header = [c.strip().strip('"').lower() for c in candidate.split(",")]
    return header


# ==========================================================================
# Per-feed parsers
# ==========================================================================
def _ip_indicators(
    spec: FeedSpec, raw: bytes, *, now: float, family: str = "C2"
) -> list[Indicator]:
    """Plain-text IP blocklist: one address per line, ``#`` comments."""
    out: list[Indicator] = []
    for line in _iter_lines(raw):
        token = _first_token(line)
        if not _is_ipv4(token):
            continue
        out.append(
            Indicator(
                kind=IndicatorKind.IPV4,
                value=token,
                name=f"{spec.threat_prefix}.{family}",
                severity=spec.severity,
                source=spec.id,
                tags=("c2", "network"),
                description=f"Adres C2 z listy {spec.name}",
                added_at=now,
            )
        )
    return out


def _parse_feodo_json(spec: FeedSpec, raw: bytes, *, now: float) -> list[Indicator]:
    """Feodo Tracker JSON: ``[{"ip_address","port","malware","status",...}]``."""
    try:
        data = json.loads(_decode(raw) or "[]")
    except ValueError:
        # The JSON variant occasionally serves the plain-text list.
        return _ip_indicators(spec, raw, now=now)
    if not isinstance(data, list):
        return []
    out: list[Indicator] = []
    for entry in data:
        if not isinstance(entry, dict):
            continue
        ip = str(entry.get("ip_address") or "").strip()
        if not _is_ipv4(ip):
            continue
        port = entry.get("port")
        status = str(entry.get("status") or "").strip().lower()
        tags = ["c2", "network"]
        if status:
            tags.append(status)
        detail = f"Serwer C2 {_clean_name(str(entry.get('malware') or ''), '', 'C2').lstrip('.')}"
        if port:
            detail += f", port {port}"
        if entry.get("country"):
            detail += f", kraj {entry['country']}"
        out.append(
            Indicator(
                kind=IndicatorKind.IPV4,
                value=ip,
                name=_clean_name(str(entry.get("malware") or ""), spec.threat_prefix, "C2"),
                # An offline C2 is historical evidence, not a live threat.
                severity=spec.severity if status != "offline" else Severity.MEDIUM,
                source=spec.id,
                tags=tuple(tags),
                description=detail,
                added_at=now,
            )
        )
    return out


def _parse_sslbl_ip_csv(spec: FeedSpec, raw: bytes, *, now: float) -> list[Indicator]:
    """SSLBL IP CSV: ``Firstseen,DstIP,DstPort`` (deprecated, usually empty)."""
    out: list[Indicator] = []
    for row in _csv_rows(raw):
        ip = next((cell for cell in row if _is_ipv4(cell)), "")
        if not ip:
            continue
        port = row[2] if len(row) > 2 else ""
        out.append(
            Indicator(
                kind=IndicatorKind.IPV4,
                value=ip,
                name=f"{spec.threat_prefix}.C2",
                severity=spec.severity,
                source=spec.id,
                tags=("c2", "network", "tls"),
                description=f"Serwer C2 z SSLBL{f', port {port}' if port else ''}",
                added_at=now,
            )
        )
    return out


def _parse_sslbl_certs_csv(spec: FeedSpec, raw: bytes, *, now: float) -> list[Indicator]:
    """SSLBL certificate CSV: ``Listingdate,SHA1,Listingreason``."""
    out: list[Indicator] = []
    for row in _csv_rows(raw):
        sha1 = next(
            (c.lower() for c in row if len(c) == 40 and _HEX_RE.match(c.lower())), ""
        )
        if not sha1:
            continue
        reason = row[2] if len(row) > 2 else ""
        family = re.sub(r"\s*C&?C\s*$", "", reason, flags=re.IGNORECASE)
        out.append(
            Indicator(
                kind=IndicatorKind.SHA1,
                value=sha1,
                name=_clean_name(family, spec.threat_prefix, "C2"),
                severity=spec.severity,
                source=spec.id,
                # With this tag no file is compared with it, and a future TLS-inspection
                # layer can tell these apart from genuine file hashes.
                tags=("ssl-cert", "c2", "not-a-file-hash"),
                description=f"Odcisk SHA1 certyfikatu TLS serwera C2 ({reason or 'C&C'})",
                added_at=now,
            )
        )
    return out


def _url_indicators(
    spec: FeedSpec,
    url: str,
    *,
    name: str,
    now: float,
    tags: Sequence[str] = ("malware-url", "network"),
    description: str = "",
) -> list[Indicator]:
    """Build the URL indicator plus the derived host indicator.

    A connection is only seen by number, and what a command names may be another file
    on the same server.  So every URL also contributes a DOMAIN (or IPV4, for a bare-IP
    host) indicator.
    """
    canonical, host = normalise_url(url)
    if not canonical:
        return []
    out = [
        Indicator(
            kind=IndicatorKind.URL,
            value=canonical,
            name=name,
            severity=spec.severity,
            source=spec.id,
            tags=tuple(tags),
            description=description or f"Adres URL rozsiewający malware ({spec.name})",
            added_at=now,
        )
    ]
    if host:
        out.append(
            Indicator(
                kind=host_indicator_kind(host),
                value=host,
                name=name,
                # A host is weaker evidence than the exact URL: shared hosting
                # and compromised legitimate sites are common.
                severity=Severity.MEDIUM,
                source=spec.id,
                tags=tuple(tags) + ("derived-from-url",),
                description=f"Host adresu URL rozsiewającego malware ({spec.name})",
                added_at=now,
            )
        )
    return out


def _parse_urlhaus_text(spec: FeedSpec, raw: bytes, *, now: float) -> list[Indicator]:
    """URLhaus plain text: one URL per line."""
    out: list[Indicator] = []
    for line in _iter_lines(raw):
        if "://" not in line and "." not in line.split("/", 1)[0]:
            continue                                     # "Forbidden" is no address
        out.extend(
            _url_indicators(spec, line, name=f"{spec.threat_prefix}.MalwareURL", now=now)
        )
    return out


def _parse_urlhaus_csv(spec: FeedSpec, raw: bytes, *, now: float) -> list[Indicator]:
    """URLhaus CSV: ``id,dateadded,url,url_status,last_online,threat,tags,...``."""
    header = _header_rows(raw)
    out: list[Indicator] = []
    for row in _csv_rows(raw):
        if header and row and row[0].strip().lower() == header[0]:
            continue                                     # repeated header row
        url = next((cell for cell in row if "://" in cell), "")
        if not url:
            continue
        threat = row[5] if len(row) > 5 else ""
        extra = row[6] if len(row) > 6 else ""
        tags = ["malware-url", "network"]
        tags += [t for t in re.split(r"[,|]", extra) if t and len(t) < 32][:4]
        out.extend(
            _url_indicators(
                spec,
                url,
                name=_clean_name(threat, spec.threat_prefix, "MalwareURL"),
                now=now,
                tags=tags,
            )
        )
    return out


def _parse_hash_list(spec: FeedSpec, raw: bytes, *, now: float) -> list[Indicator]:
    """One hex hash per line; the length decides md5/sha1/sha256."""
    out: list[Indicator] = []
    for line in _iter_lines(raw):
        token = _first_token(line).lower()
        kind = _HASH_KIND_BY_LEN.get(len(token))
        if kind is None or not _HEX_RE.match(token):
            continue
        out.append(
            Indicator(
                kind=kind,
                value=token,
                name=f"{spec.threat_prefix}.Sample",
                severity=spec.severity,
                source=spec.id,
                tags=("sample",),
                description=f"Znana próbka malware z {spec.name}",
                added_at=now,
            )
        )
    return out


def _parse_bazaar_csv(spec: FeedSpec, raw: bytes, *, now: float) -> list[Indicator]:
    """MalwareBazaar CSV: hash columns plus a ``signature`` (family) column.

    Layout (abuse.ch):
    ``first_seen_utc,sha256_hash,md5_hash,sha1_hash,reporter,file_name,
    file_type_guess,mime_type,signature,clamav,vtpercent,imphash,...``
    """
    out: list[Indicator] = []
    for row in _csv_rows(raw):
        hashes: dict[IndicatorKind, str] = {}
        for cell in row:
            token = cell.strip().lower()
            kind = _HASH_KIND_BY_LEN.get(len(token))
            if kind is not None and _HEX_RE.match(token) and kind not in hashes:
                hashes[kind] = token
        if not hashes:
            continue
        signature = row[8] if len(row) > 8 else ""
        file_type = row[6] if len(row) > 6 else ""
        name = _clean_name(signature, spec.threat_prefix, "Sample")
        detail = f"Próbka z MalwareBazaar{f' ({file_type})' if file_type else ''}"
        for kind, value in hashes.items():
            out.append(
                Indicator(
                    kind=kind,
                    value=value,
                    name=name,
                    severity=spec.severity,
                    source=spec.id,
                    tags=("sample", "malwarebazaar"),
                    description=detail,
                    added_at=now,
                )
            )
    return out


THREATFOX_MIN_CONFIDENCE = 50.0

_THREATFOX_KINDS: dict[str, IndicatorKind] = {
    "domain": IndicatorKind.DOMAIN,
    "url": IndicatorKind.URL,
    "ip:port": IndicatorKind.IPV4,
    "ip": IndicatorKind.IPV4,
    "md5_hash": IndicatorKind.MD5,
    "sha1_hash": IndicatorKind.SHA1,
    "sha256_hash": IndicatorKind.SHA256,
}


def _parse_threatfox_json(spec: FeedSpec, raw: bytes, *, now: float) -> list[Indicator]:
    """ThreatFox export: ``{"<id>": [{"ioc_value","ioc_type","malware_printable"}]}``."""
    try:
        data = json.loads(_decode(raw) or "{}")
    except ValueError:
        return []
    entries: list[dict[str, Any]] = []
    if isinstance(data, dict):
        for value in data.values():
            if isinstance(value, list):
                entries.extend(e for e in value if isinstance(e, dict))
            elif isinstance(value, dict):
                entries.append(value)
    elif isinstance(data, list):
        entries = [e for e in data if isinstance(e, dict)]
    return _threatfox_indicators(spec, entries, now=now)


def _threatfox_indicators(
    spec: FeedSpec, entries: Sequence[dict[str, Any]], *, now: float
) -> list[Indicator]:
    out: list[Indicator] = []
    for entry in _in_turns(entries):
        # Anybody can report to ThreatFox; low confidence means "unconfirmed".
        try:
            if float(entry.get("confidence_level") or 100) < THREATFOX_MIN_CONFIDENCE:
                continue
        except (TypeError, ValueError, OverflowError):
            pass
        value = str(entry.get("ioc_value") or "").strip()
        ioc_type = str(entry.get("ioc_type") or "").strip().lower()
        if not value:
            continue
        name = _clean_name(
            str(entry.get("malware_printable") or entry.get("malware") or ""),
            spec.threat_prefix,
            "IOC",
        )
        kind = _THREATFOX_KINDS.get(ioc_type)
        if kind is IndicatorKind.URL or (kind is None and "://" in value):
            out.extend(_url_indicators(spec, value, name=name, now=now))
            continue
        if kind is IndicatorKind.IPV4 or ioc_type == "ip:port":
            host = normalise_host(value)
            if not _is_ipv4(host):
                continue
            kind = IndicatorKind.IPV4
            value = host
        elif kind in (IndicatorKind.MD5, IndicatorKind.SHA1, IndicatorKind.SHA256):
            value = value.lower()
            if not _HEX_RE.match(value):
                continue
        elif kind is IndicatorKind.DOMAIN:
            value = normalise_host(value)
            if not value:
                continue
        else:
            continue
        out.append(
            Indicator(
                kind=kind,
                value=value,
                name=name,
                severity=spec.severity,
                source=spec.id,
                tags=("threatfox", str(entry.get("threat_type") or "ioc")),
                description=f"Wskaźnik ThreatFox typu {ioc_type or 'nieznany'}",
                added_at=now,
            )
        )
    return out


def _parse_threatfox_csv(spec: FeedSpec, raw: bytes, *, now: float) -> list[Indicator]:
    """ThreatFox CSV, of which only these columns matter, in this order::

        ..., ioc_value, ioc_type, threat_type, fk_malware, malware_alias,
        malware_printable, last_seen, confidence_level, ...
    """
    entries = []
    for row in _csv_rows(raw):
        at = next((i for i, cell in enumerate(row) if cell.lower() in _THREATFOX_KINDS), 0)
        if not at:
            continue
        rest = [*row[at:], *[""] * 7]
        entries.append(
            {
                "ioc_value": row[at - 1], "ioc_type": rest[0], "threat_type": rest[1],
                "malware": rest[2], "malware_printable": rest[4], "confidence_level": rest[6],
            }
        )
    return _threatfox_indicators(spec, entries, now=now)


def _parse_curated_json(spec: FeedSpec, raw: bytes, *, now: float) -> list[Indicator]:
    """Our own curated dump: ``{"version","generated_at","indicators":[...]}``."""
    try:
        data = json.loads(_decode(raw) or "{}")
    except ValueError:
        return []
    rows = data.get("indicators") if isinstance(data, dict) else data
    if not isinstance(rows, list):
        return []
    out: list[Indicator] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        try:
            indicator = respelled(Indicator.from_dict(row))
        except (KeyError, TypeError, ValueError):
            continue
        out.append(indicator)
    return out


def _parse_clamav_cvd(
    spec: FeedSpec, raw: bytes, *, now: float, limit: int | None = None
) -> list[Indicator]:
    """ClamAV CVD: 512-byte ASCII header, then a gzipped tar.

    We only read the databases of whole-file hashes (``.hdb``/``.hsb``), whose lines
    are ``hash:size:name``.  ``.mdb``/``.msb`` look alike but hold hashes of single
    *sections* of a program, which would never match a file, and the rest uses
    ClamAV's own signature language.
    """
    if raw[:10] != b"ClamAV-VDB":
        # Accept a bare gzipped tar too, so the parser is testable in isolation.
        body = raw
    else:
        body = raw[512:]
    out: list[Indicator] = []
    try:
        with tarfile.open(fileobj=io.BytesIO(body), mode="r:gz") as tar:
            for member in tar:
                if not member.isfile():
                    continue
                if not member.name.lower().endswith((".hdb", ".hsb")):
                    continue
                handle = tar.extractfile(member)
                if handle is None:
                    continue
                # Millions of lines: read one by one, and only as many as wanted.
                for raw_line in _in_turns(handle):
                    if limit is not None and len(out) >= limit:
                        return out
                    line = raw_line.decode("utf-8", "replace").strip()
                    if not line or line.startswith("#"):
                        continue
                    parts = line.split(":")
                    if len(parts) < 3:
                        continue
                    token = parts[0].strip().lower()
                    kind = _HASH_KIND_BY_LEN.get(len(token))
                    if kind is None or not _HEX_RE.match(token):
                        continue
                    out.append(
                        Indicator(
                            kind=kind,
                            value=token,
                            name=_clean_name(parts[2], spec.threat_prefix, "Malware"),
                            severity=spec.severity,
                            source=spec.id,
                            tags=("clamav", Path(member.name).suffix.lstrip(".")),
                            description=f"Sygnatura ClamAV z {member.name}",
                            added_at=now,
                        )
                    )
    except (tarfile.TarError, EOFError, OSError, zlib.error, gzip.BadGzipFile) as exc:
        raise ValueError(f"nieczytelny plik CVD: {exc}") from exc
    return out


def parse_feed(spec: FeedSpec, raw: bytes, limit: int | None = None) -> list[Indicator]:
    """Turn a downloaded feed body into indicators tagged ``source=spec.id``.

    Never raises on malformed content: unparseable lines are skipped.  Only
    something that is not the feed at all raises :class:`ValueError` - a corrupt
    CVD, or a web page saying that the service has moved.  *limit* spares the work
    of reading more than will be used.
    """
    return _wanted(spec, _read_entries(spec, raw, limit))


def _read_entries(spec: FeedSpec, raw: bytes, limit: int | None) -> list[Indicator]:
    """Everything in *raw* that could be read, whether we want it or not."""
    first = _first_char(raw)
    if first == "<":
        raise ValueError("zamiast listy przyszła strona WWW")
    now = time.time()
    if spec.id == "github_curated":
        indicators = _parse_curated_json(spec, raw, now=now)
    elif spec.id == "feodo_ipblocklist":
        indicators = _parse_feodo_json(spec, raw, now=now)
    elif spec.id == "feodo_aggressive":
        indicators = _ip_indicators(spec, raw, now=now)
    elif spec.id == "sslbl_ipblocklist":
        indicators = _parse_sslbl_ip_csv(spec, raw, now=now)
    elif spec.id == "sslbl_certs":
        indicators = _parse_sslbl_certs_csv(spec, raw, now=now)
    elif spec.id == "malwarebazaar_recent":
        indicators = _parse_bazaar_csv(spec, raw, now=now)
    elif spec.id == "urlhaus_online":
        indicators = (
            _parse_urlhaus_csv(spec, raw, now=now)
            if b"," in raw.split(b"\n", 1)[0] or b"url_status" in raw[:4096]
            else _parse_urlhaus_text(spec, raw, now=now)
        )
    elif spec.id == "threatfox_recent":
        indicators = (
            _parse_threatfox_json(spec, raw, now=now)
            if first in ("{", "[") else _parse_threatfox_csv(spec, raw, now=now)
        )
    elif spec.id == "clamav_daily":
        indicators = _parse_clamav_cvd(spec, raw, now=now, limit=limit)
    else:
        # Unknown feed: fall back to a format sniff so a spec added later still
        # yields something useful.
        if first in ("{", "["):
            indicators = _parse_curated_json(spec, raw, now=now) or _parse_threatfox_json(
                spec, raw, now=now
            )
        elif spec.kind in (IndicatorKind.URL, IndicatorKind.DOMAIN):
            indicators = _parse_urlhaus_text(spec, raw, now=now)
        elif spec.kind is IndicatorKind.IPV4:
            indicators = _ip_indicators(spec, raw, now=now)
        else:
            indicators = _parse_hash_list(spec, raw, now=now)
    return indicators


def _wanted(spec: FeedSpec, indicators: list[Indicator]) -> list[Indicator]:
    # Every indicator must carry the feed id so clear_source() can roll it back.
    return [
        ind if ind.source == spec.id else _retag(ind, spec.id)
        for ind in _in_turns(indicators) if acceptable(ind)
    ]


def _retag(indicator: Indicator, source: str) -> Indicator:
    """Copy *indicator* with a different ``source`` (it is frozen)."""
    data = indicator.to_dict()
    data["source"] = source
    return Indicator.from_dict(data)


# ==========================================================================
# HTTP
# ==========================================================================
def _request_headers(extra: dict[str, str] | None = None) -> dict[str, str]:
    """Outbound headers.

    Privacy rule: exactly one identity header, a constant product name.  No
    hostname, user name, locale, local path or anything else derived from the
    machine ever goes out.
    """
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "*/*",
        "Accept-Encoding": "gzip",
    }
    if extra:
        headers.update({k: v for k, v in extra.items() if v})
    return headers


def _parse_retry_after(value: str | None) -> float | None:
    if not value:
        return None
    value = value.strip()
    try:
        return max(0.0, min(MAX_RETRY_AFTER, float(value)))
    except ValueError:
        pass
    try:
        from email.utils import parsedate_to_datetime

        when = parsedate_to_datetime(value)
    except (TypeError, ValueError, IndexError):
        return None
    if when is None:
        return None
    delay = when.timestamp() - time.time()
    return max(0.0, min(MAX_RETRY_AFTER, delay))


class _HttpsRedirects(urllib.request.HTTPRedirectHandler):
    """Follow a source that has moved, but never onto an unencrypted connection,
    where anybody on the way could rewrite the database."""

    def redirect_request(
        self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str
    ) -> Any:
        if urllib.parse.urlsplit(newurl).scheme.lower() != "https":
            raise urllib.error.HTTPError(
                req.full_url, code, "przekierowanie na adres bez szyfrowania", headers, fp
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _open(request: urllib.request.Request, *, timeout: float) -> Any:
    """:func:`urllib.request.urlopen` with our rules for redirects."""
    return urllib.request.build_opener(_HttpsRedirects).open(request, timeout=timeout)


class _OutOfTime(TimeoutError):
    """Everything a download may take is used up, so there is no point in trying again."""

    def __init__(self) -> None:
        super().__init__("pobieranie trwa zbyt długo")


class _CutOff(ConnectionError):
    """There should be more of this list."""

    def __init__(self) -> None:
        super().__init__("połączenie zostało przerwane, zanim przyszła cała lista")


def _read_capped(handle: Any, max_bytes: int, deadline: float | None = None) -> tuple[bytes, bool]:
    """Stream *handle* into memory, stopping at *max_bytes*.

    Returns ``(data, truncated)``.  Reading in chunks means a feed that is far
    bigger than advertised can never exhaust memory or disk.  *deadline* (on the
    monotonic clock) ends one that keeps trickling in: the socket timeout only
    limits the wait for the next few bytes.  That takes ``read1``, which returns what
    has arrived; ``read`` waits for the whole chunk without a look at the clock.

    A connection that breaks off looks just like the end of a list, and whatever is
    missing would then count as withdrawn.  Raises :class:`ConnectionError` if less
    has arrived than the server promised.  Where it promises nothing - neither a
    length nor chunks, which our sources do not do - there is no telling.
    """
    promised = getattr(handle, "length", None)     # asked first, because it counts down
    data = bytearray()
    chunk_size = 256 * 1024
    while len(data) <= max_bytes and len(data) != promised:
        if deadline is not None and time.monotonic() > deadline:
            raise _OutOfTime
        try:
            chunk = handle.read1(min(chunk_size, max_bytes - len(data) + 1))
        except http.client.IncompleteRead as exc:
            raise _CutOff from exc
        if not chunk:
            break
        data += chunk
    if len(data) > max_bytes:
        return bytes(data[:max_bytes]), True
    if len(data) < (promised or 0):
        raise _CutOff
    if not data and promised is None and not getattr(handle, "chunked", False):
        raise _CutOff                              # nothing, not even a word that it is empty
    return bytes(data), False


def _get(
    request: urllib.request.Request, timeout: float, max_bytes: int, deadline: float
) -> tuple[int, Any, bytes, bool]:
    """One attempt: ``(status, headers, body, truncated)``."""
    with _open(request, timeout=timeout) as response:
        status = int(getattr(response, "status", 0) or response.getcode() or 0)
        if status == 304:
            return status, response.headers, b"", False
        return status, response.headers, *_read_capped(response, max_bytes, deadline)


def _in_time(deadline: float, task: Callable[..., Any], *args: Any) -> Any:
    """``task(*args)``, but waited for no longer than until *deadline*.

    The timeout of a connection starts again with every byte.  A server that sends
    its headers one letter at a time could keep us waiting for weeks, somewhere deep in
    the standard library - so the waiting is done by a thread that can be left behind.
    """
    outcome: queue.SimpleQueue[tuple[Any, BaseException | None]] = queue.SimpleQueue()

    def work() -> None:
        try:
            outcome.put((task(*args), None))
        except BaseException as exc:  # noqa: BLE001 - raised again below
            outcome.put((None, exc))

    threading.Thread(target=work, name="aegis-download", daemon=True).start()
    try:
        result, error = outcome.get(timeout=max(0.0, deadline - time.monotonic()))
    except queue.Empty:
        raise _OutOfTime from None
    if error is not None:
        raise error
    return result


def _gunzip(data: bytes, limit: int, whole: bool) -> bytes:
    """Unpack at most *limit* bytes, from several streams in a row if need be.

    Raises :class:`ConnectionError` if the end is missing although *data* is supposed
    to be *whole*.
    """
    out = bytearray()
    at = 0
    stream = zlib.decompressobj(16 + zlib.MAX_WBITS)
    while len(out) < limit:
        if stream.eof:
            if data[at:at + 2] != b"\x1f\x8b":
                break
            stream = zlib.decompressobj(16 + zlib.MAX_WBITS)
        piece = data[at:at + 65536]               # zlib copies whatever it leaves over
        if not piece:
            if whole:
                raise _CutOff
            break
        try:
            out += stream.decompress(piece, limit - len(out))
        except zlib.error as exc:
            raise ValueError(f"nieczytelny strumień gzip: {exc}") from exc
        at += len(piece) - len(stream.unconsumed_tail) - len(stream.unused_data)
    return bytes(out)


def _decompress(
    data: bytes, encoding: str = "", *, member: str | None = None, limit: int | None = None,
    whole: bool = False,
) -> bytes:
    """Transparently unwrap gzip / zip payloads, up to *limit* bytes.

    A truncated gzip stream is decompressed as far as it goes instead of
    failing, so a size-capped download still yields usable lines - unless *data*
    should be *whole*: then its end was lost on the way.  For a zip we take *member*
    when given, otherwise the largest member.
    """
    limit = MAX_UNPACKED if limit is None else limit
    if data[:4] == b"PK\x03\x04":
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                infos = [i for i in archive.infolist() if not i.is_dir()]
                if not infos:
                    return b""
                chosen = None
                if member:
                    chosen = next((i for i in infos if i.filename == member), None)
                if chosen is None:
                    chosen = max(infos, key=lambda i: i.file_size)
                with archive.open(chosen) as handle:
                    out = handle.read(limit + 1)
        except (zipfile.BadZipFile, OSError, RuntimeError, zlib.error) as exc:
            raise ValueError(f"nieczytelne archiwum ZIP: {exc}") from exc
    elif data[:2] == b"\x1f\x8b" or (data and "gzip" in encoding.lower()):
        out = _gunzip(data, limit + 1, whole)
    else:
        return data
    if len(out) > limit:
        raise ValueError(f"po rozpakowaniu ma ponad {limit >> 20} MB")
    return out


_TRANSIENT_ERRORS = (
    urllib.error.URLError,
    socket.timeout,
    TimeoutError,
    ConnectionError,
    OSError,
)


def fetch(
    url: str,
    *,
    timeout: float = 30.0,
    headers: dict[str, str] | None = None,
    etag: str | None = None,
    last_modified: str | None = None,
    max_bytes: int = 64 * 1024 * 1024,
) -> tuple[bytes | None, dict[str, str]]:
    """GET *url* and return ``(body, meta)``; ``(None, meta)`` on HTTP 304.

    * Conditional request: *etag* / *last_modified* become ``If-None-Match`` /
      ``If-Modified-Since``.
    * ``gzip``, ``zip`` and plain bodies are handled transparently.
    * Transient failures (timeout, 5xx, 429, an answer cut off half way) are
      retried with exponential backoff, at most :data:`MAX_ATTEMPTS` attempts in
      total; ``Retry-After`` is honoured when present.
    * All of it together takes at most :data:`MAX_DOWNLOAD_SEC`.
    * *max_bytes* is enforced while streaming, so an unexpectedly huge feed
      cannot exhaust memory.  ``meta["truncated"] == "1"`` reports the cut.

    Raises :class:`urllib.error.HTTPError` / :class:`OSError` for permanent
    failures; :meth:`IntelUpdater.update_feed` converts those into a
    ``FeedResult``.
    """
    conditional: dict[str, str] = {}
    if etag:
        conditional["If-None-Match"] = etag
    if last_modified:
        conditional["If-Modified-Since"] = last_modified
    request_headers = _request_headers({**conditional, **(headers or {})})

    meta: dict[str, str] = {"url": url}
    last_error: BaseException | None = None
    deadline = time.monotonic() + MAX_DOWNLOAD_SEC

    def pause(seconds: float) -> None:
        """Before the next attempt, unless there would be no time left for it."""
        if time.monotonic() + seconds >= deadline and last_error is not None:
            raise last_error
        _sleep(seconds)

    for attempt in range(1, MAX_ATTEMPTS + 1):
        request = urllib.request.Request(url, headers=request_headers, method="GET")
        try:
            status, info, payload, truncated = _in_time(
                deadline, _get, request, timeout, max_bytes, deadline
            )
            meta.update(
                {
                    "status": str(status),
                    "etag": (info.get("ETag") or "").strip(),
                    "last_modified": (info.get("Last-Modified") or "").strip(),
                    "content_type": (info.get("Content-Type") or "").strip(),
                }
            )
            if status == 304:
                meta["bytes"] = "0"
                return None, meta
            body = _decompress(
                payload, info.get("Content-Encoding") or "", whole=not truncated
            )
            meta["bytes"] = str(len(body))
            meta["raw_bytes"] = str(len(payload))
            if truncated:
                meta["truncated"] = "1"
            return body, meta

        except urllib.error.HTTPError as exc:
            meta["status"] = str(exc.code)
            if exc.code == 304:
                meta["bytes"] = "0"
                meta["etag"] = (exc.headers.get("ETag") or "").strip() if exc.headers else ""
                return None, meta
            last_error = exc
            retryable = exc.code == 429 or 500 <= exc.code < 600
            if not retryable or attempt >= MAX_ATTEMPTS:
                raise
            delay = _parse_retry_after(exc.headers.get("Retry-After") if exc.headers else None)
            pause(delay if delay is not None else BACKOFF_BASE * (2 ** (attempt - 1)))

        except _OutOfTime:
            raise

        except _TRANSIENT_ERRORS as exc:
            last_error = exc
            if attempt >= MAX_ATTEMPTS:
                raise
            pause(BACKOFF_BASE * (2 ** (attempt - 1)))

    # Unreachable in practice: the loop either returns or re-raises.
    raise OSError(f"nie udało się pobrać {url}: {last_error}")


def _in_short(trouble: BaseException, needs_key: bool) -> str:
    """Why a download failed, in a few words for the main page."""
    if isinstance(trouble, urllib.error.HTTPError):
        code = trouble.code
        if needs_key and code in (401, 403):
            what = "serwer nie przyjmuje klucza"
        else:
            what = {
                401: "serwer odmawia dostępu", 403: "serwer odmawia dostępu",
                404: "nie ma listy pod tym adresem", 410: "nie ma listy pod tym adresem",
                429: "zbyt wiele zapytań",
            }.get(code, "awaria serwera" if code >= 500 else "nieoczekiwana odpowiedź")
        return f"{what}, HTTP {code}"
    if isinstance(trouble, urllib.error.URLError) and isinstance(trouble.reason, BaseException):
        trouble = trouble.reason
    if isinstance(trouble, (_OutOfTime, _CutOff)):
        return str(trouble)
    if isinstance(trouble, ssl.SSLCertVerificationError):
        return "certyfikat serwera się nie zgadza"
    if isinstance(trouble, TimeoutError):
        return "serwer nie odpowiada"
    return "brak połączenia z serwerem" if isinstance(trouble, OSError) else "nieczytelna odpowiedź"


#: What the system says if there is no connection, in its own language.
_NO_CONNECTION_PL = {
    getattr(errno, name): what
    for name, what in {
        "ENETDOWN": "sieć jest wyłączona",
        "ENETUNREACH": "sieć jest nieosiągalna",
        "EHOSTUNREACH": "nie prowadzi do niego żadna droga",
        "ECONNREFUSED": "odrzuca połączenie",
        "ECONNRESET": "zerwał połączenie",
        "ECONNABORTED": "połączenie zostało zerwane",
    }.items()
    if hasattr(errno, name)
}


def _in_full(trouble: BaseException, needs_key: bool) -> str:
    """The same for the log, where somebody may look for what exactly it was."""
    short = _in_short(trouble, needs_key)
    if isinstance(trouble, urllib.error.HTTPError):
        return short
    if isinstance(trouble, urllib.error.URLError):
        reason = trouble.reason
        trouble = reason if isinstance(reason, BaseException) else OSError(reason)
    if isinstance(trouble, TimeoutError):
        return short
    if isinstance(trouble, socket.gaierror):
        detail = "nie udało się znaleźć jego adresu"
    elif isinstance(trouble, ssl.SSLCertVerificationError):
        detail = getattr(trouble, "verify_message", "") or str(trouble)
    else:
        detail = _NO_CONNECTION_PL.get(getattr(trouble, "errno", None)) or str(trouble)
    return short if detail in ("", short) else f"{short} ({detail})"


# ==========================================================================
# Feed state (ETag / Last-Modified bookkeeping)
# ==========================================================================
def _load_state(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"feeds": {}}
    if not isinstance(data, dict):
        return {"feeds": {}}
    data.pop("last_update", None)            # there used to be one date for all of them
    feeds = data.get("feeds")
    data["feeds"] = {
        feed_id: entry for feed_id, entry in feeds.items() if isinstance(entry, dict)
    } if isinstance(feeds, dict) else {}
    return data


def _state_about(database: str | None, state: dict[str, Any]) -> dict[str, Any]:
    """What *state* has to say about this *database* (see ``SignatureDB.identity``).

    A new one, because the former was deleted or damaged, is as good as never updated,
    and "nothing has changed since your last download" would leave it empty.
    """
    if database is None:                         # one that cannot be told from others
        return state
    if "database" not in state:
        # Written by an earlier version, where a row had room for one source only.  All
        # lists have to be read once more, for what each of them says about the rest.
        state["database"] = ""
        for entry in state["feeds"].values():
            entry.pop("etag", None)
            entry.pop("last_modified", None)
    if state["database"] != database:
        state = {"feeds": {}, "database": database}
    return state


def _save_state(path: Path, state: dict[str, Any]) -> None:
    """Atomically persist the feed state with private permissions."""
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        # With escapes, because a name in an error message need not be valid UTF-8.
        payload = json.dumps(state, indent=2, sort_keys=True)
        fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".feedstate-", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(payload)
            os.chmod(tmp, 0o600)
            os.replace(tmp, path)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)
    except OSError:
        # Losing the cache is annoying, never fatal: the next update just
        # re-downloads instead of getting a 304.
        pass


def _in_the_past(moment: Any) -> float | None:
    """*moment*, unless it has yet to come.

    Then the clock was wrong when it was written down, and nobody knows how long ago
    that is.  Taken at its word, it would make the database pass for fresh for years.
    """
    try:
        return float(moment) if 0 < float(moment) <= time.time() else None
    except (TypeError, ValueError, OverflowError):
        return None


# ==========================================================================
# The updater
# ==========================================================================
class IntelUpdater:
    """Pulls the configured feeds into a :class:`~aegis.core.signatures.SignatureDB`.

    Feeds run **sequentially** so the event order on the bus is deterministic:
    ``DB_UPDATE_STARTED``, one ``DB_UPDATE_FEED`` per feed, ``DB_UPDATE_FINISHED``.

    Each of them has dates of its own.  One that works says nothing about the others: they
    may have refused our key for a month.
    """

    def __init__(self, db: Any, config: Config, bus: EventBus | None = None) -> None:
        self.db = db
        self.config = config
        self.bus = bus
        #: Is protection running in this very process?  Whoever has started it knows.
        self.considerate: Callable[[], bool] = lambda: False
        self._state: dict[str, Any] = {"feeds": {}}
        self._state_seen: tuple[int, ...] | None = None
        self._remembering = threading.RLock()       # both are used by the window as well
        # Held while a list is stored or taken out.  Otherwise one that is switched off
        # while it is still being downloaded would come back a moment later.
        self._storing = threading.Lock()
        self._sync_state()

    def _sync_state(self) -> dict[str, dict[str, Any]]:
        """Take over what another Aegis has written: an update from cron, say.

        Returns what is known about each source.
        """
        with self._remembering:
            stamp = self._state_stamp()
            if stamp is not None and stamp != self._state_seen:
                self._state = _load_state(self.config.feed_state_path)
            self._state_seen = stamp
            self._state = _state_about(getattr(self.db, "identity", None), self._state)
            return self._state["feeds"]

    @contextmanager
    def _noting_down(self) -> Iterator[dict[str, dict[str, Any]]]:
        """Change what is known about a source.

        One process after the other, and each on top of what the others have written: it
        only knows about its own updates, and there may be two at a time.
        """
        with SharedLock(f"{self.config.feed_state_path}.lock"), self._remembering:
            yield self._sync_state()
            _save_state(self.config.feed_state_path, self._state)
            self._state_seen = self._state_stamp()

    def _state_stamp(self) -> tuple[int, ...] | None:
        try:
            stat = os.stat(self.config.feed_state_path)
        except OSError:
            return None
        return stat.st_mtime_ns, stat.st_ino, stat.st_size

    # -- public API ------------------------------------------------------
    def available(self) -> list[dict[str, Any]]:
        """Describe every known feed, for the feed table in the GUI."""
        known = self._sync_state()
        enabled = set(self._select(None))
        out: list[dict[str, Any]] = []
        for spec in AVAILABLE_FEEDS.values():
            entry = known.get(spec.id, {})
            error = str(entry.get("error") or "")
            out.append(
                {
                    "id": spec.id,
                    "name": spec.name,
                    "short_name": spec.short_name,
                    "description": spec.description,
                    "url": spec.url,
                    "kind": spec.kind.value,
                    "severity": spec.severity.value,
                    "requires_key": spec.requires_key,
                    "has_key": bool(self._key_for(spec)),
                    "enabled": spec.id in enabled,
                    "enabled_by_default": spec.enabled_by_default,
                    "homepage": spec.homepage,
                    "last_success": _in_the_past(entry.get("last_success")),
                    "last_attempt": _in_the_past(entry.get("last_attempt")),
                    "last_count": entry.get("count"),
                    "last_error": error,
                    # Older versions did not write down the reason by itself.
                    "why": entry.get("why") or error.partition(" przy pobieraniu ")[0],
                }
            )
        return out

    def last_update(self) -> float | None:
        """When anything the user relies on was last fetched, or confirmed to be current.

        That is what is switched on, short of the rows that come with the product - unless
        there is nothing else.  How old each of the others is, :meth:`available` can tell.
        """
        known = self._sync_state()
        on = self._select(None)
        dates = [
            _in_the_past(known.get(feed_id, {}).get("last_success"))
            for feed_id in ([i for i in on if i != "builtin"] or on)
        ]
        return max((date for date in dates if date), default=None)

    def due(self) -> list[str]:
        """Which sources should be fetched by now, of those that are switched on?

        Whose last success is longer ago than the user wants it to be, and whoever has
        failed, but not every few minutes: without a connection that would only fill the
        log.  A source that needs a key is of no concern to a process that has none.
        """
        known = self._sync_state()
        interval = max(0.5, float(self.config.update_interval_hours)) * 3600.0
        now = time.time()
        due: list[str] = []
        for feed_id in self._select(None):
            spec, entry = AVAILABLE_FEEDS[feed_id], known.get(feed_id, {})
            succeeded = _in_the_past(entry.get("last_success")) or 0.0
            tried = _in_the_past(entry.get("last_attempt")) or 0.0
            if now - succeeded < interval and not entry.get("error"):
                continue
            if now - tried < min(interval, TRY_AGAIN) or (spec.requires_key and not self._key_for(spec)):
                continue
            due.append(feed_id)
        return due

    def update(
        self, feed_ids: Sequence[str] | None = None, *, force: bool = False, by_name: bool = True
    ) -> list[FeedResult]:
        """Refresh *feed_ids* (default: all that are switched on).

        Whoever asks for a source *by_name* gets it, switched on or not, and it stays until
        he wants to be rid of it.  Otherwise *feed_ids* are a part of the ordinary update.
        """
        self._sync_state()
        by_name = by_name and feed_ids is not None
        if not by_name:
            self._drop_what_is_off()
        ids = self._select(feed_ids)
        started = time.time()
        self._publish(
            EventType.DB_UPDATE_STARTED,
            f"Aktualizacja bazy sygnatur: {count_pl(len(ids), 'źródło', 'źródła', 'źródeł')}",
            feeds=list(ids),
            count=len(ids),
        )

        results: list[FeedResult] = []
        budget = max(0, int(self.config.feed_max_indicators))
        for feed_id in ids:
            if not by_name and not self._is_on(feed_id):
                continue                              # switched off in the meantime
            result = self.update_feed(feed_id, force=force, _budget=budget, _by_name=by_name)
            results.append(result)
            budget = max(0, budget - result.added - result.updated)
            level = "success" if result.ok else "warning"
            spec = AVAILABLE_FEEDS.get(feed_id)
            name = spec.name if spec is not None else feed_id
            if result.skipped_unchanged:
                message = f"{name}: bez zmian"
                level = "info"
            elif result.ok:
                number = count_pl(result.count, "wskaźnik", "wskaźniki", "wskaźników")
                message = (
                    f"{name}: {number} (nowych {result.added}, zmienionych {result.updated}, "
                    f"wycofanych {result.removed})"
                )
            else:
                message = f"{name}: błąd - {result.error}"
            self._publish(EventType.DB_UPDATE_FEED, message, level=level, **result.to_dict())

        total_added = sum(r.added for r in results)
        total_updated = sum(r.updated for r in results)
        failed = [r.feed_id for r in results if not r.ok]
        self._publish(
            EventType.DB_UPDATE_FINISHED,
            (
                f"Zakończono aktualizację: nowych {total_added}, zmienionych {total_updated}"
                + (f", nieudane źródła: {', '.join(failed)}" if failed else "")
            ),
            level="warning" if failed else "success",
            added=total_added,
            updated=total_updated,
            failed=failed,
            duration_ms=(time.time() - started) * 1000.0,
            results=[r.to_dict() for r in results],
        )
        return results

    def forget(self, feed_id: str) -> int:
        """Take out whatever *feed_id* has provided, and what we remember about it.

        Returns how many indicators are gone.  Those another source lists stay.
        """
        with self._storing:
            gone = int(self.db.clear_source(feed_id))
            if feed_id in self._sync_state():
                with self._noting_down() as known:
                    known.pop(feed_id, None)
        return gone

    def update_feed(
        self, feed_id: str, *, force: bool = False, _budget: int | None = None,
        _by_name: bool = True,
    ) -> FeedResult:
        """Refresh exactly one feed.  Never raises - failures become the result."""
        started = time.time()
        _manners.considerate = self.considerate()
        self.config.refresh()                 # somebody may have entered a key just now
        spec = AVAILABLE_FEEDS.get(feed_id)
        if spec is None:
            return FeedResult(
                feed_id=feed_id,
                ok=False,
                error=f"Nieznane źródło danych: {feed_id}",
                duration_ms=(time.time() - started) * 1000.0,
            )

        if spec.id == "builtin":
            return self._update_builtin(spec, started)

        key = self._key_for(spec)
        if spec.requires_key and not key:
            # Do not even attempt the request: it would only produce a
            # confusing 401/403/410 in the log.  Nor is it written down.  Another process
            # may have a key in its environment, and get along well with this source.
            env_name = f"{ABUSE_CH_ENV} (lub AEGIS_{spec.id.upper()}_KEY)"
            return FeedResult(
                feed_id=spec.id,
                ok=False,
                error=(
                    f"Źródło '{spec.name}' wymaga darmowego klucza API z "
                    "https://auth.abuse.ch/. Wpisz go w Ustawieniach albo w zmiennej "
                    f"środowiskowej {env_name}."
                ),
                duration_ms=(time.time() - started) * 1000.0,
            )

        entry = self._sync_state().get(spec.id, {})
        if force or entry.get("kept") != self._rows_of(spec.id):
            # "Nothing has changed" is no help when something has, on our side.
            entry = {}
        max_bytes = CLAMAV_MAX_BYTES if spec.id == "clamav_daily" else 64 * 1024 * 1024

        def without_key(reason: str) -> str:
            """The address contains it, and that may be part of the reason."""
            return reason.replace(key, "***") if key else reason

        try:
            body, meta = fetch(
                spec.resolved_url(key),
                timeout=float(self.config.feed_timeout_sec),
                etag=entry.get("etag") or None,
                last_modified=entry.get("last_modified") or None,
                max_bytes=max_bytes,
            )
        except urllib.error.HTTPError as exc:
            refused = spec.requires_key and exc.code in (401, 403)
            return self._finish(
                spec,
                FeedResult(
                    feed_id=spec.id,
                    ok=False,
                    error=(
                        f"Nie udało się pobrać {spec.url}: {_in_full(exc, spec.requires_key)}"
                        + (" - sprawdź klucz API" if refused else "")
                    ),
                    duration_ms=(time.time() - started) * 1000.0,
                ),
                why=_in_short(exc, spec.requires_key),
            )
        except Exception as exc:  # noqa: BLE001 - a feed must never break update()
            return self._finish(
                spec,
                FeedResult(
                    feed_id=spec.id,
                    ok=False,
                    error=without_key(
                        f"Nie udało się pobrać {spec.url}: {_in_full(exc, spec.requires_key)}"
                    ),
                    duration_ms=(time.time() - started) * 1000.0,
                ),
                why=_in_short(exc, spec.requires_key),
            )

        if body is None:
            return self._finish(
                spec,
                FeedResult(
                    feed_id=spec.id,
                    ok=True,
                    skipped_unchanged=True,
                    duration_ms=(time.time() - started) * 1000.0,
                ),
                meta=meta,
            )

        limit = _budget if _budget is not None else max(0, int(self.config.feed_max_indicators))
        try:
            entries = _read_entries(spec, body, limit + 1)
            if not entries and not _is_empty_list(body):
                # Otherwise "too many requests" would make an old database look fresh.
                raise ValueError("odpowiedź nie jest listą wskaźników")
            indicators = _wanted(spec, entries)
        except Exception as exc:  # noqa: BLE001 - malformed payload is not a crash
            return self._finish(
                spec,
                FeedResult(
                    feed_id=spec.id,
                    ok=False,
                    error=without_key(f"Nieczytelne dane: {exc}"),
                    duration_ms=(time.time() - started) * 1000.0,
                ),
                why=without_key(str(exc).partition(": ")[0]),
            )

        complete = meta.get("truncated") != "1" and len(entries) <= limit
        if meta.get("truncated") == "1":
            self._publish(
                EventType.LOG,
                f"{spec.name}: pobrano tylko pierwsze {max_bytes >> 20} MB",
                level="warning",
            )

        if len(entries) > limit:
            indicators = indicators[:limit]
            self._publish(
                EventType.LOG,
                f"{spec.name}: przyjęto tylko "
                f"{count_pl(len(indicators), 'wskaźnik', 'wskaźniki', 'wskaźników')}, bo limit "
                f"na jedną aktualizację to {self.config.feed_max_indicators}",
                level="warning",
            )

        with self._storing:
            if not _by_name and not self._is_on(spec.id):
                return FeedResult(
                    feed_id=spec.id,
                    ok=True,
                    skipped_unchanged=True,
                    duration_ms=(time.time() - started) * 1000.0,
                )
            added = updated = removed = 0
            if indicators:
                try:
                    rows = _in_turns(indicators)
                    if spec.snapshot and complete:
                        added, updated, removed = self.db.sync_source(spec.id, rows)
                    else:
                        added, updated = self.db.add_many(rows)
                except Exception as exc:  # noqa: BLE001 - DB problem is a feed failure
                    return self._finish(
                        spec,
                        FeedResult(
                            feed_id=spec.id,
                            ok=False,
                            count=len(indicators),
                            error=f"Nie udało się zapisać wskaźników do bazy: {reason_pl(exc)}",
                            duration_ms=(time.time() - started) * 1000.0,
                        ),
                        why=f"nie udało się zapisać listy, {reason_pl(exc)}",
                    )

            return self._finish(
                spec,
                FeedResult(
                    feed_id=spec.id,
                    ok=True,
                    count=len(indicators),
                    added=int(added),
                    updated=int(updated),
                    removed=int(removed),
                    duration_ms=(time.time() - started) * 1000.0,
                ),
                # Having kept only a part, we must not be told next time that nothing
                # has changed.
                meta=meta if complete else None,
            )

    # -- internals -------------------------------------------------------
    def _is_on(self, feed_id: str) -> bool:
        return feed_id in self._select(None)

    def _drop_what_is_off(self) -> None:
        """Take out lists of the present that are switched off.

        Usually that happens at once.  What is left are lists switched off in the settings
        file, or while another process was just storing them.  Whoever asks for one by name,
        though, wants to have it, switched on or not.

        The file has to say so.  With one comma too many in it the default settings apply,
        and they know nothing about what the user has switched on.
        """
        if not self.config.says("feeds_enabled"):
            return
        for feed_id, entry in list(self._sync_state().items()):
            spec = AVAILABLE_FEEDS.get(feed_id)
            if (
                spec is None or not spec.snapshot or spec.id == "builtin"
                or entry.get("by_name") or self._is_on(feed_id)
            ):
                continue
            try:
                gone = self.forget(feed_id)
            except Exception:  # noqa: BLE001 - must not keep the others from being updated
                continue
            if gone:
                self._publish(
                    EventType.LOG,
                    f"Źródło „{spec.name}” jest wyłączone. Usunięte wskaźniki, których nie "
                    f"podaje nikt inny: {gone}.",
                )

    def _rows_of(self, source: str) -> int | None:
        """How many rows of the database came from *source*, if it can tell."""
        try:
            return int(self.db.count_of(source))
        except Exception:  # noqa: BLE001
            return None

    def _update_builtin(self, spec: FeedSpec, started: float) -> FeedResult:
        """The ``builtin`` pseudo-feed: load the shipped baseline, no HTTP."""
        from .baseline import builtin_indicators

        try:
            indicators = builtin_indicators()
            added, updated, removed = self.db.sync_source(spec.id, indicators)
        except Exception as exc:  # noqa: BLE001 - must not break update()
            return self._finish(
                spec,
                FeedResult(
                    feed_id=spec.id,
                    ok=False,
                    error=f"Nie udało się wczytać wbudowanej bazy: {reason_pl(exc)}",
                    duration_ms=(time.time() - started) * 1000.0,
                ),
                why=reason_pl(exc),
            )
        return self._finish(
            spec,
            FeedResult(
                feed_id=spec.id,
                ok=True,
                count=len(indicators),
                added=int(added),
                updated=int(updated),
                removed=int(removed),
                duration_ms=(time.time() - started) * 1000.0,
            ),
        )

    def _select(self, feed_ids: Sequence[str] | None) -> list[str]:
        if feed_ids is not None:
            return [fid for fid in feed_ids if fid]
        self.config.refresh()                # the window or a terminal may have switched some
        if self.config.feeds_enabled is None:
            return [spec.id for spec in AVAILABLE_FEEDS.values() if spec.enabled_by_default]
        # An empty list means that the user wants none, not that they forgot.  Copied at one
        # go, because another thread may be taking over a change.
        return [fid for fid in list(self.config.feeds_enabled) if fid in AVAILABLE_FEEDS]

    def _key_for(self, spec: FeedSpec) -> str:
        """The user's API key: for this source, or the one for all of abuse.ch."""
        keys = self.config.feed_api_keys or {}
        candidates = [keys.get(spec.id), os.environ.get(f"AEGIS_{spec.id.upper()}_KEY")]
        if ".abuse.ch/" in spec.url:
            candidates += [keys.get(ABUSE_CH), os.environ.get(ABUSE_CH_ENV)]
        return next((key.strip() for key in candidates if key and key.strip()), "")

    def _finish(
        self, spec: FeedSpec, result: FeedResult, *, meta: dict[str, str] | None = None,
        why: str = "",
    ) -> FeedResult:
        """Write down how it went with this source, and *why* it failed in a few words."""
        news = result.ok and not result.skipped_unchanged
        rows = self._rows_of(spec.id) if news else None
        by_name = not self._is_on(spec.id)
        with self._noting_down() as known:
            entry = known.setdefault(spec.id, {})
            entry.update(
                by_name=by_name, last_attempt=result.fetched_at, error=result.error, why=why
            )
            if result.ok:
                entry["last_success"] = result.fetched_at
            if news:
                entry.update(count=result.count, kept=rows)
                entry.pop("etag", None)
                entry.pop("last_modified", None)
            for name in ("etag", "last_modified"):
                if result.ok and meta and meta.get(name):
                    entry[name] = meta[name]
        return result

    def _publish(
        self, type: EventType, message: str, level: str = "info", **payload: Any
    ) -> None:
        if self.bus is not None:
            self.bus.publish(type, message, level=level, **payload)
