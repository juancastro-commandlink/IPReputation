"""Tests for pipeline/parser.py — format parsers."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent / "iprep_ng"))

from pipeline.parser import parse


# ---------------------------------------------------------------------------
# plaintext_ip
# ---------------------------------------------------------------------------

def test_plaintext_ip_basic():
    content = b"1.2.3.4\n5.6.7.8\n"
    assert parse("plaintext_ip", content) == ["1.2.3.4", "5.6.7.8"]


def test_plaintext_ip_strips_comments():
    content = b"# this is a comment\n1.2.3.4 # inline comment\n"
    assert parse("plaintext_ip", content) == ["1.2.3.4"]


def test_plaintext_ip_handles_tab_separated():
    # ipsum format: "IP\tcount"
    content = b"1.2.3.4\t9\n5.6.7.8\t3\n"
    assert parse("plaintext_ip", content) == ["1.2.3.4", "5.6.7.8"]


def test_plaintext_ip_filters_private():
    content = b"10.0.0.1\n192.168.1.1\n172.16.0.5\n127.0.0.1\n8.8.8.8\n"
    result = parse("plaintext_ip", content)
    assert result == ["8.8.8.8"]


def test_plaintext_ip_filters_ipv6():
    content = b"2001:db8::1\n1.2.3.4\n"
    result = parse("plaintext_ip", content)
    assert "2001:db8::1" not in result
    assert "1.2.3.4" in result


def test_plaintext_ip_allows_cidr():
    content = b"185.220.101.0/24\n"
    result = parse("plaintext_ip", content)
    assert "185.220.101.0/24" in result


def test_plaintext_ip_ignores_invalid():
    content = b"not-an-ip\n1.2.3.4\n\n"
    result = parse("plaintext_ip", content)
    assert result == ["1.2.3.4"]


# ---------------------------------------------------------------------------
# spamhaus_drop
# ---------------------------------------------------------------------------

def test_spamhaus_drop_basic():
    content = b"; Spamhaus DROP\n1.2.3.0/24 ; SBL123\n5.6.7.0/24 ; SBL456\n"
    result = parse("spamhaus_drop", content)
    assert "1.2.3.0/24" in result
    assert "5.6.7.0/24" in result


def test_spamhaus_drop_skips_comments():
    content = b"; header line\n1.2.3.0/24 ; SBL123\n"
    result = parse("spamhaus_drop", content)
    assert len(result) == 1


def test_spamhaus_drop_filters_private():
    content = b"10.0.0.0/8 ; SBL999\n1.2.3.0/24 ; SBL123\n"
    result = parse("spamhaus_drop", content)
    assert "10.0.0.0/8" not in result
    assert "1.2.3.0/24" in result


# ---------------------------------------------------------------------------
# plaintext_url
# ---------------------------------------------------------------------------

def test_plaintext_url_basic():
    content = b"http://evil.com/malware\nhttps://phish.net/login\n"
    result = parse("plaintext_url", content)
    assert "http://evil.com/malware" in result
    assert "https://phish.net/login" in result


def test_plaintext_url_rejects_non_http():
    content = b"ftp://old.server.com\nhttp://valid.com\n"
    result = parse("plaintext_url", content)
    assert "ftp://old.server.com" not in result
    assert "http://valid.com" in result


def test_plaintext_url_strips_comments():
    content = b"# comment\nhttp://evil.com\n"
    result = parse("plaintext_url", content)
    assert result == ["http://evil.com"]


# ---------------------------------------------------------------------------
# phishtank_csv
# ---------------------------------------------------------------------------

def test_phishtank_csv_basic():
    content = (
        b"phish_id,url,phish_detail_url,submission_time,verified,verification_time,online,target\n"
        b"1,http://phish.example.com/login,https://phishtank.org/1,2024-01-01,yes,2024-01-01,yes,PayPal\n"
    )
    result = parse("phishtank_csv", content)
    assert "http://phish.example.com/login" in result


def test_phishtank_csv_empty():
    content = b"phish_id,url\n"
    assert parse("phishtank_csv", content) == []


# ---------------------------------------------------------------------------
# Unknown format
# ---------------------------------------------------------------------------

def test_unknown_format_returns_empty():
    assert parse("not_a_real_format", b"1.2.3.4\n") == []
