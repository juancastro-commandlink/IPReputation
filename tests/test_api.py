"""Tests for REST API endpoints."""
import sys
import json
from pathlib import Path
from datetime import datetime

sys.path.insert(0, str(Path(__file__).parent.parent / "iprep_ng"))

import pytest
from models import db, FeedFile, FeedEntry, WazuhServer, Source


@pytest.fixture(autouse=True)
def clean_db(app, db):
    with app.app_context():
        FeedEntry.query.delete()
        FeedFile.query.delete()
        WazuhServer.query.delete()
        db.session.commit()
        yield
        FeedEntry.query.delete()
        FeedFile.query.delete()
        WazuhServer.query.delete()
        db.session.commit()


# ---------------------------------------------------------------------------
# Auth
# ---------------------------------------------------------------------------

def test_unauthenticated_request_returns_401(client):
    resp = client.get("/api/v1/stats")
    assert resp.status_code == 401


def test_authenticated_request_succeeds(client, auth_headers):
    resp = client.get("/api/v1/stats", headers=auth_headers)
    assert resp.status_code == 200


# ---------------------------------------------------------------------------
# Health
# ---------------------------------------------------------------------------

def test_health_endpoint(client):
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.get_json()["status"] == "ok"


# ---------------------------------------------------------------------------
# Stats
# ---------------------------------------------------------------------------

def test_stats_structure(client, auth_headers):
    resp = client.get("/api/v1/stats", headers=auth_headers)
    data = resp.get_json()
    assert "ip_entry_count" in data
    assert "url_entry_count" in data
    assert "source_breakdown" in data


# ---------------------------------------------------------------------------
# Feed checksums
# ---------------------------------------------------------------------------

def test_checksum_no_feed_returns_404(client, auth_headers):
    resp = client.get("/api/v1/feed/ips/checksum", headers=auth_headers)
    assert resp.status_code == 404


def test_checksum_returns_md5_when_feed_exists(client, app, auth_headers):
    with app.app_context():
        ff = FeedFile(type="ip", md5="abc123", entry_count=100, generated_at=datetime.utcnow())
        db.session.add(ff)
        db.session.commit()

    resp = client.get("/api/v1/feed/ips/checksum", headers=auth_headers)
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["md5"] == "abc123"
    assert data["entry_count"] == 100


def test_checksum_unknown_feed_type_returns_404(client, auth_headers):
    resp = client.get("/api/v1/feed/unknown/checksum", headers=auth_headers)
    assert resp.status_code == 404


# ---------------------------------------------------------------------------
# Servers
# ---------------------------------------------------------------------------

def test_servers_empty_list(client, auth_headers):
    resp = client.get("/api/v1/servers", headers=auth_headers)
    assert resp.status_code == 200
    assert resp.get_json() == []


def test_heartbeat_self_registers(client):
    resp = client.post(
        "/api/v1/servers/10.0.0.1/heartbeat",
        json={"ip_md5": "aaa", "url_md5": "bbb", "script_version": "1.0.0"},
    )
    assert resp.status_code == 200
    assert resp.get_json()["ip"] == "10.0.0.1"


def test_heartbeat_appears_in_server_list(client, auth_headers):
    client.post("/api/v1/servers/10.0.0.2/heartbeat", json={"ip_md5": "aaa"})
    resp = client.get("/api/v1/servers", headers=auth_headers)
    ips = [s["ip"] for s in resp.get_json()]
    assert "10.0.0.2" in ips


def test_deregister_server(client, auth_headers):
    client.post("/api/v1/servers/10.0.0.3/heartbeat", json={})
    resp = client.delete("/api/v1/servers/10.0.0.3", headers=auth_headers)
    assert resp.status_code == 200

    resp = client.get("/api/v1/servers", headers=auth_headers)
    ips = [s["ip"] for s in resp.get_json()]
    assert "10.0.0.3" not in ips


def test_deregister_nonexistent_server_returns_404(client, auth_headers):
    resp = client.delete("/api/v1/servers/99.99.99.99", headers=auth_headers)
    assert resp.status_code == 404


# ---------------------------------------------------------------------------
# Sources
# ---------------------------------------------------------------------------

def test_sources_list_not_empty(client, auth_headers):
    resp = client.get("/api/v1/sources", headers=auth_headers)
    assert resp.status_code == 200
    assert len(resp.get_json()) > 0


def test_patch_source_ttl(client, auth_headers):
    # Get first source id
    sources = client.get("/api/v1/sources", headers=auth_headers).get_json()
    sid = sources[0]["id"]

    resp = client.patch(
        f"/api/v1/sources/{sid}",
        json={"ttl_days": 10},
        headers=auth_headers,
    )
    assert resp.status_code == 200
    assert resp.get_json()["ttl_days"] == 10


def test_patch_source_unknown_field_returns_400(client, auth_headers):
    sources = client.get("/api/v1/sources", headers=auth_headers).get_json()
    sid = sources[0]["id"]
    resp = client.patch(
        f"/api/v1/sources/{sid}",
        json={"not_a_field": "value"},
        headers=auth_headers,
    )
    assert resp.status_code == 400


# ---------------------------------------------------------------------------
# Pipeline
# ---------------------------------------------------------------------------

def test_pipeline_status_idle(client, auth_headers):
    resp = client.get("/api/v1/pipeline/status", headers=auth_headers)
    assert resp.status_code == 200
    assert resp.get_json()["status"] == "idle"


def test_pipeline_runs_empty(client, auth_headers):
    resp = client.get("/api/v1/pipeline/runs", headers=auth_headers)
    assert resp.status_code == 200
    assert isinstance(resp.get_json(), list)
