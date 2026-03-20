"""Parses raw source content into normalized (value, type) tuples.

Supported formats (defined in sources.json):
  plaintext_ip               — one IP or CIDR per line, # comments stripped
  plaintext_ip_with_comments — same
  spamhaus_drop              — "IP/CIDR ; SBLxxx" format
  plaintext_url              — one URL per line
  plaintext_url_with_comments— same with # comments
  phishtank_csv              — CSV with a 'url' column
"""
import csv
import ipaddress
import io
import logging
import re

logger = logging.getLogger(__name__)

# RFC 1918 + loopback + link-local private ranges to exclude
_PRIVATE_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
]


def _is_private(addr_str: str) -> bool:
    try:
        net = ipaddress.ip_network(addr_str, strict=False)
        # IPv6 excluded entirely
        if net.version == 6:
            return True
        return any(net.subnet_of(priv) or net.overlaps(priv) for priv in _PRIVATE_NETWORKS)
    except ValueError:
        return False


def _valid_ip_or_cidr(value: str) -> bool:
    try:
        ipaddress.ip_network(value, strict=False)
        return True
    except ValueError:
        return False


def _valid_url(value: str) -> bool:
    return value.startswith(("http://", "https://"))


# ---------------------------------------------------------------------------
# Format parsers
# ---------------------------------------------------------------------------

def _parse_plaintext_ip(content: bytes) -> list[str]:
    results = []
    for line in content.decode("utf-8", errors="ignore").splitlines():
        line = line.split("#")[0].strip()
        if not line:
            continue
        # Handle tab/space-separated lines (e.g. ipsum: "1.2.3.4\t9")
        token = line.split()[0]
        if not _valid_ip_or_cidr(token):
            continue
        if _is_private(token):
            continue
        results.append(token)
    return results


def _parse_spamhaus_drop(content: bytes) -> list[str]:
    """Lines like: 1.2.3.0/24 ; SBL123456"""
    results = []
    for line in content.decode("utf-8", errors="ignore").splitlines():
        line = line.strip()
        if not line or line.startswith(";"):
            continue
        cidr = line.split(";")[0].strip()
        if not _valid_ip_or_cidr(cidr):
            continue
        if _is_private(cidr):
            continue
        results.append(cidr)
    return results


def _parse_plaintext_url(content: bytes) -> list[str]:
    results = []
    for line in content.decode("utf-8", errors="ignore").splitlines():
        line = line.split("#")[0].strip()
        if not line:
            continue
        if not _valid_url(line):
            continue
        results.append(line)
    return results


def _parse_phishtank_csv(content: bytes) -> list[str]:
    """PhishTank CSV: columns include 'url'."""
    results = []
    try:
        reader = csv.DictReader(io.StringIO(content.decode("utf-8", errors="ignore")))
        for row in reader:
            url = row.get("url", "").strip()
            if url and _valid_url(url):
                results.append(url)
    except Exception as e:
        logger.error("PhishTank CSV parse error: %s", e)
    return results


_FORMAT_MAP = {
    "plaintext_ip": _parse_plaintext_ip,
    "plaintext_ip_with_comments": _parse_plaintext_ip,
    "spamhaus_drop": _parse_spamhaus_drop,
    "plaintext_url": _parse_plaintext_url,
    "plaintext_url_with_comments": _parse_plaintext_url,
    "phishtank_csv": _parse_phishtank_csv,
}


def parse(source_format: str, content: bytes) -> list[str]:
    """Return list of normalized value strings for the given format."""
    parser_fn = _FORMAT_MAP.get(source_format)
    if not parser_fn:
        logger.warning("Unknown format '%s', skipping.", source_format)
        return []
    values = parser_fn(content)
    logger.debug("Parsed %d entries for format %s", len(values), source_format)
    return values
