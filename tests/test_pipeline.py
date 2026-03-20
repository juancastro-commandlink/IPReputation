"""Tests for pipeline components: deduplicator, expiry, exporter."""
import sys
from datetime import datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "iprep_ng"))

import pytest
from models import db, FeedEntry, FeedFile, Source
from pipeline.deduplicator import upsert_entries
from pipeline.expiry import expire_entries
from pipeline.exporter import export_feeds


@pytest.fixture(autouse=True)
def clean_tables(app, db):
    with app.app_context():
        FeedEntry.query.delete()
        FeedFile.query.delete()
        db.session.commit()
        yield
        FeedEntry.query.delete()
        FeedFile.query.delete()
        db.session.commit()


# ---------------------------------------------------------------------------
# Deduplicator
# ---------------------------------------------------------------------------

def test_upsert_inserts_new_entries(app, db):
    with app.app_context():
        result = upsert_entries(["1.2.3.4", "5.6.7.8"], "ip", "test_source")
        assert result["added"] == 2
        assert result["updated"] == 0
        assert FeedEntry.query.count() == 2


def test_upsert_updates_existing_entry(app, db):
    with app.app_context():
        upsert_entries(["1.2.3.4"], "ip", "source_a")
        result = upsert_entries(["1.2.3.4"], "ip", "source_b")
        assert result["added"] == 0
        assert result["updated"] == 1

        entry = FeedEntry.query.filter_by(value="1.2.3.4").first()
        assert "source_a" in entry.source_ids
        assert "source_b" in entry.source_ids


def test_upsert_deduplicates_within_call(app, db):
    with app.app_context():
        # Same value twice in input list — only one row should exist
        upsert_entries(["1.2.3.4", "1.2.3.4"], "ip", "src")
        assert FeedEntry.query.filter_by(value="1.2.3.4").count() == 1


def test_upsert_separates_types(app, db):
    with app.app_context():
        upsert_entries(["1.2.3.4"], "ip", "src")
        upsert_entries(["1.2.3.4"], "url", "src")
        assert FeedEntry.query.count() == 2


# ---------------------------------------------------------------------------
# Expiry
# ---------------------------------------------------------------------------

def test_expiry_removes_stale_entries(app, db):
    with app.app_context():
        # Seed a source with ttl_days=3
        if not Source.query.get("test_src"):
            db.session.add(Source(
                id="test_src", name="Test", url="http://x.com",
                type="ip", format="plaintext_ip", enabled=True, ttl_days=3
            ))
            db.session.commit()

        old_date = datetime.utcnow() - timedelta(days=5)
        entry = FeedEntry(value="9.9.9.9", type="ip",
                          first_seen=old_date, last_seen=old_date, source_ids="test_src")
        db.session.add(entry)
        db.session.commit()

        expired = expire_entries()
        assert expired == 1
        assert FeedEntry.query.filter_by(value="9.9.9.9").count() == 0


def test_expiry_keeps_fresh_entries(app, db):
    with app.app_context():
        if not Source.query.get("test_src"):
            db.session.add(Source(
                id="test_src", name="Test", url="http://x.com",
                type="ip", format="plaintext_ip", enabled=True, ttl_days=7
            ))
            db.session.commit()

        entry = FeedEntry(value="8.8.8.8", type="ip",
                          first_seen=datetime.utcnow(), last_seen=datetime.utcnow(),
                          source_ids="test_src")
        db.session.add(entry)
        db.session.commit()

        expired = expire_entries()
        assert expired == 0
        assert FeedEntry.query.filter_by(value="8.8.8.8").count() == 1


# ---------------------------------------------------------------------------
# Exporter
# ---------------------------------------------------------------------------

def test_exporter_creates_cdb_file(app, db, tmp_path):
    with app.app_context():
        upsert_entries(["1.2.3.4", "5.6.7.8"], "ip", "src")
        result = export_feeds(tmp_path)
        assert result["ip"]["changed"] is True
        assert (tmp_path / "ips.cdb").exists()

        content = (tmp_path / "ips.cdb").read_text()
        assert "1.2.3.4:" in content
        assert "5.6.7.8:" in content


def test_exporter_no_change_on_identical_content(app, db, tmp_path):
    with app.app_context():
        upsert_entries(["1.2.3.4"], "ip", "src")
        r1 = export_feeds(tmp_path)
        assert r1["ip"]["changed"] is True

        r2 = export_feeds(tmp_path)
        assert r2["ip"]["changed"] is False


def test_exporter_cdb_format(app, db, tmp_path):
    with app.app_context():
        upsert_entries(["1.2.3.4"], "ip", "src")
        export_feeds(tmp_path)
        lines = (tmp_path / "ips.cdb").read_text().strip().splitlines()
        assert all(line.endswith(":") for line in lines if line)
