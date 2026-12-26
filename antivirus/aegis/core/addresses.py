"""Web addresses: how to spell them, whose they are, and where to find them in a file.

A list of malicious addresses is only of use if its entries are spelled exactly like the
ones met later on, in a script or on a command line.  So both pass through
:func:`normalise_url`.
"""

from __future__ import annotations

import ipaddress
import re
import urllib.parse
from collections.abc import Iterable, Iterator
from itertools import islice

__all__ = [
    "MAX_PLACES",
    "addresses_in",
    "is_named_everywhere",
    "is_number",
    "is_shared_host",
    "is_shared_suffix",
    "is_somebodys_host",
    "normalise_host",
    "normalise_url",
]

#: A program fetches things from a few places.  What names more than this many is a list
#: itself, or a browser.  Of 13,500 programs and scripts on a Linux system, eight do.
MAX_PLACES = 64

#: Longest address worth looking for, and how much of them we go through in one file.
#: Somebody could fill a big one with nothing else, just to keep us busy.
_MAX_LENGTH = 2048
_MAX_ADDRESSES = 5000
_MAX_CANDIDATES = 200_000

_HOST_RE = re.compile(r"[\w.:-]+")

#: Services where the path, not the host, says whose content it is.  URLhaus is
#: full of malware kept on these; blocking the host would mean raising the alarm
#: about everybody who uses GitHub or Dropbox.
_SHARED_HOSTS = frozenset(
    {
        # source code, packages and what programs load from them
        "github.com", "githubusercontent.com", "gitlab.com", "bitbucket.org", "sourceforge.net",
        "codeberg.org", "gitee.com", "pypi.org", "pythonhosted.org", "npmjs.org", "npmjs.com",
        "unpkg.com", "jsdelivr.net", "docker.io", "docker.com", "huggingface.co", "sf.net",
        # files and texts anybody can put there
        "google.com", "googleapis.com", "googleusercontent.com", "dropbox.com",
        "dropboxusercontent.com", "live.com", "1drv.ms", "amazonaws.com", "icloud.com",
        "box.com", "mediafire.com", "mega.nz", "wetransfer.com",
        "transfer.sh", "catbox.moe", "gofile.io", "archive.org", "ipfs.io", "pastebin.com",
        "paste.ee", "rentry.co", "telegra.ph", "notion.so",
        # people
        "discord.com", "discordapp.com", "discordapp.net", "t.me", "telegram.org", "facebook.com",
        "youtube.com", "twitter.com", "x.com", "linkedin.com", "steamcommunity.com",
        # addresses that merely lead to others
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rebrand.ly",
    }
)

#: What programs name for reasons of their own: standards, licences, certificates, the tools
#: they were made with, and services that tell them their own address.  Malware names them as
#: well, so now and then one gets into a report, and from there onto a list.
_NAMED_EVERYWHERE = frozenset(
    {
        "w3.org", "xmlsoap.org", "openxmlformats.org", "json-schema.org", "schema.org", "purl.org",
        "ietf.org", "rfc-editor.org", "whatwg.org", "unicode.org", "iana.org", "oasis-open.org",
        "xml.org", "opensource.org", "creativecommons.org", "spdx.org", "stackoverflow.com",
        "digicert.com", "verisign.com", "symantec.com", "symcb.com", "globalsign.com",
        "globalsign.net", "sectigo.com", "comodoca.com", "usertrust.com", "entrust.net",
        "godaddy.com", "thawte.com", "certum.pl", "letsencrypt.org", "lencr.org",
        "microsoft.com", "windowsupdate.com", "msftconnecttest.com", "msftncsi.com", "apple.com",
        "www.google.com", "adobe.com", "oracle.com", "mozilla.org", "apache.org", "gnu.org",
        "python.org", "nodejs.org", "jquery.com", "openssl.org", "curl.se", "kernel.org",
        "debian.org", "ubuntu.com", "wikipedia.org",
        "nsis.sf.net", "upx.sf.net", "innosetup.com", "jrsoftware.org", "remobjects.com",
        "autoitscript.com", "indyproject.org",
        "ipify.org", "ip-api.com", "ipinfo.io", "icanhazip.com", "ifconfig.me", "ifconfig.co",
        "ident.me", "checkip.dyndns.org", "myexternalip.com", "wtfismyip.com", "ipecho.net",
        "ipwho.is", "geoplugin.net", "freegeoip.app", "whatismyipaddress.com",
        # Name servers for everybody.  A browser that asks in private talks to one all day.
        "dns.google", "cloudflare-dns.com", "one.one.one.one", "quad9.net", "opendns.com",
        "nextdns.io", "cleanbrowsing.org",
        "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112",
        "208.67.222.222", "208.67.220.220",
        "2001:4860:4860::8888", "2001:4860:4860::8844", "2606:4700:4700::1111",
        "2606:4700:4700::1001", "2620:fe::fe", "2620:fe::9",
    }
)

#: Below these anybody can have a name, and somebody in particular has each of them.  Most of
#: the names on the lists are of that kind, but the ending alone is nobody's.
_SHARED_SUFFIXES = frozenset(
    {
        # what services keep for their customers, or pass on for them
        "github.io", "gitlab.io", "pages.dev", "workers.dev", "r2.dev", "web.app",
        "firebaseapp.com", "appspot.com", "netlify.app", "vercel.app", "herokuapp.com",
        "onrender.com", "fly.dev", "glitch.me", "repl.co", "surge.sh", "blogspot.com",
        "wordpress.com", "weebly.com", "wixsite.com", "000webhostapp.com", "sharepoint.com",
        "home.pl", "cba.pl", "prv.pl", "azurewebsites.net", "cloudapp.net", "windows.net",
        "core.windows.net", "blob.core.windows.net", "azureedge.net", "cloudfront.net",
        "akamaihd.net", "akamaized.net", "akamaiedge.net", "edgekey.net", "edgesuite.net",
        "fastly.net", "b-cdn.net",
        # computers at home, and tunnels to them
        "duckdns.org", "ddns.net", "dyndns.org", "no-ip.org", "no-ip.biz", "hopto.org",
        "zapto.org", "sytes.net", "myftp.biz", "mooo.com", "ngrok.io", "ngrok-free.app",
        "trycloudflare.com",
        # trades and towns
        "biz.pl", "info.pl", "sklep.pl", "szkola.pl", "waw.pl", "warszawa.pl", "krakow.pl",
        "lodz.pl", "wroclaw.pl", "poznan.pl", "gda.pl", "gdansk.pl", "szczecin.pl", "lublin.pl",
        "katowice.pl", "slask.pl",
    }
)

#: Most countries have some that look like this: com.pl, co.uk.
_OF_A_COUNTRY = re.compile(r"(?:com|net|org|edu|gov|mil|ac|co)\.[a-z]{2}")

#: Everything an address may consist of, short of the quotes that usually end it.
_ALLOWED = rb"[A-Za-z0-9\-._~:/?#\[\]@!$&()*+,;=%]"
_NARROW = re.compile(_ALLOWED + rb"{1,%d}" % _MAX_LENGTH)
_WIDE = re.compile(rb"(?:" + _ALLOWED + rb"\x00){1,%d}" % _MAX_LENGTH)

#: Where an address may be over although the text goes on: ``curl http://...;sh x`` has
#: no blank, and some scripts string several of them together.
_END = re.compile(r"[;,)(&$*@!#\]\[]")
_NEXT = re.compile(r"https?://", re.IGNORECASE)

#: So many addresses strung together, and so many readings of one, are tried at most.
_MAX_STRUNG = 6
_MAX_READINGS = 8


def _belongs_to(host: str, known: frozenset[str]) -> bool:
    labels = host.split(".")
    return host in known or any(".".join(labels[at:]) in known for at in range(1, len(labels) - 1))


def is_shared_host(host: str) -> bool:
    """Does the host belong to a service that keeps everybody's content?"""
    return _belongs_to(host, _SHARED_HOSTS)


def is_named_everywhere(host: str) -> bool:
    """Is it one of those that half of all programs name, for good reasons?"""
    return _belongs_to(host, _NAMED_EVERYWHERE)


def is_shared_suffix(host: str) -> bool:
    """Is it no more than the ending of everybody's names, like ``com.pl`` or ``github.io``?"""
    return host in _SHARED_SUFFIXES or _OF_A_COUNTRY.fullmatch(host) is not None


def is_number(host: str) -> bool:
    if ":" not in host and not host[-1:].isdigit():
        return False                       # so are most, and an exception takes its time
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def is_somebodys_host(host: str) -> bool:
    """False for the router, this very computer and a word that is no address."""
    if not is_number(host):
        return "." in host
    address = ipaddress.ip_address(host)
    return address.is_global and not address.is_multicast


def normalise_host(host: str) -> str:
    """Lowercase, strip the trailing root dot and any default port."""
    host = host.strip().strip(".").lower()
    if host.startswith("[") and "]" in host:          # [::1]:443
        host = host[1 : host.index("]")]
    elif host.count(":") == 1:
        host = host.rsplit(":", 1)[0]
    return host.strip(".")


def normalise_url(raw: str) -> tuple[str, str]:
    """Canonicalise a feed URL.

    Returns ``(url, host)``.  The scheme and host are lowercased, the trailing
    root dot is dropped and a redundant default port (80 for http, 443 for
    https) is removed; the path, query and fragment are left byte-for-byte
    intact because malware URLs are case- and parameter-sensitive.
    Returns ``("", "")`` when *raw* cannot be understood.
    """
    raw = raw.strip().strip('"').strip()
    if not raw:
        return "", ""
    candidate = raw if "://" in raw else f"http://{raw}"
    try:
        parts = urllib.parse.urlsplit(candidate)
    except ValueError:
        return "", ""
    scheme = (parts.scheme or "http").lower()
    host = normalise_host(parts.hostname or "")
    if not _HOST_RE.fullmatch(host):
        return "", ""
    try:
        port = parts.port
    except ValueError:                       # "http://host:99999/"
        return "", ""
    netloc = f"[{host}]" if ":" in host else host
    if port is not None and not (
        (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    ):
        netloc = f"{netloc}:{port}"
    path = parts.path or "/"
    url = urllib.parse.urlunsplit((scheme, netloc, path, parts.query, parts.fragment))
    return url, host


def addresses_in(blocks: Iterable[bytes]) -> Iterator[list[tuple[str, str]]]:
    """The http(s) addresses in the text or program made up of *blocks*.

    Each comes as ``[(url, host), ...]`` in canonical spelling: the longest reading
    first, then those that end at a character which may or may not belong to it.
    Strings of two-byte characters, as Windows programs have them, are read as well.
    """
    left = _MAX_ADDRESSES
    tail = b""
    for block in blocks:
        data = tail + block
        for run in (*_runs(data, left), *_runs(data, left, wide=True)):
            left -= 1
            yield from _readings(run)
        if left <= 0:
            return
        tail = data[-2 * _MAX_LENGTH - 16 :]
    for run in (*_runs(tail, left, at_end=True), *_runs(tail, left, wide=True, at_end=True)):
        yield from _readings(run)


def _runs(
    data: bytes, limit: int, *, wide: bool = False, at_end: bool = False
) -> Iterator[str]:
    """Pieces of text that begin with an address and go on without a blank.

    One that reaches the end of *data* may have been cut in two there.  So those are
    left to the next round, and *at_end* asks for nothing else.
    """
    width = 2 if wide else 1
    end = 0
    # Searching for the colon and the slashes is what makes this fast: they are rare in
    # programs, and "http" in any mixture of cases is far slower to look for.
    candidates = re.finditer(rb":\x00/\x00/\x00" if wide else rb"://", data)
    for found in islice(candidates, _MAX_CANDIDATES):
        at = found.start()
        before = data[max(0, at - 5 * width) : at].lower()[::width]
        if at < end or not before.endswith((b"http", b"https")):
            continue
        rest = (_WIDE if wide else _NARROW).match(data, found.end())
        if rest is None:
            continue
        end = rest.end()
        if limit > 0 and (len(data) - end < width) is at_end:
            limit -= 1
            scheme = "https" if before.endswith(b"s") else "http"
            yield f"{scheme}://{rest.group()[::width].decode('ascii')}"


def _readings(run: str) -> Iterator[list[tuple[str, str]]]:
    """Take a run of text apart: ``http://a/x@http://b/y;sh`` holds two addresses."""
    begins = [found.start() for found in islice(_NEXT.finditer(run), _MAX_STRUNG)]
    for begin, end in zip(begins, [*begins[1:], len(run)], strict=True):
        stops = islice(_END.finditer(run, begin + 7, end), _MAX_READINGS)
        ends = {len(run), end, *(stop.start() for stop in stops)}
        readings: dict[str, str] = {}
        for stop in sorted(ends, reverse=True):
            url, host = normalise_url(run[begin:stop].rstrip(".,:;!?"))
            if url and is_somebodys_host(host):
                readings.setdefault(url, host)
        if readings:
            yield list(readings.items())
