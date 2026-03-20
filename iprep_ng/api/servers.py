"""Wazuh server registration, heartbeat, and status endpoints."""
from datetime import datetime

from flask import Blueprint, jsonify, request, current_app

from models import db, WazuhServer, FeedFile
from auth.basic import require_auth, require_admin

servers_bp = Blueprint("servers", __name__, url_prefix="/api/v1/servers")


def _latest_md5(feed_type: str):
    latest = (
        FeedFile.query.filter_by(type=feed_type)
        .order_by(FeedFile.generated_at.desc())
        .first()
    )
    return latest.md5 if latest else None


def _server_list():
    latest_ip_md5 = _latest_md5("ip")
    latest_url_md5 = _latest_md5("url")
    cfg = current_app.config
    offline_h = cfg.get("SERVER_OFFLINE_THRESHOLD_HOURS", 24)
    outdated_h = cfg.get("SERVER_OUTDATED_THRESHOLD_HOURS", 6)

    servers = WazuhServer.query.filter_by(active=True).all()
    return [
        s.to_dict(
            latest_ip_md5=latest_ip_md5,
            latest_url_md5=latest_url_md5,
            offline_hours=offline_h,
            outdated_hours=outdated_h,
        )
        for s in servers
    ]


@servers_bp.route("", methods=["GET"])
@require_auth
def list_servers():
    return jsonify(_server_list())


@servers_bp.route("/<server_ip>", methods=["GET"])
@require_auth
def get_server(server_ip):
    server = WazuhServer.query.get(server_ip)
    if not server:
        return jsonify({"error": "Server not found"}), 404

    latest_ip_md5 = _latest_md5("ip")
    latest_url_md5 = _latest_md5("url")
    cfg = current_app.config
    return jsonify(server.to_dict(
        latest_ip_md5=latest_ip_md5,
        latest_url_md5=latest_url_md5,
        offline_hours=cfg.get("SERVER_OFFLINE_THRESHOLD_HOURS", 24),
        outdated_hours=cfg.get("SERVER_OUTDATED_THRESHOLD_HOURS", 6),
    ))


@servers_bp.route("/<server_ip>/heartbeat", methods=["POST"])
def heartbeat(server_ip):
    """Pull script check-in. Self-registers on first call.
    No admin auth required — pull script uses a separate API key (future) or
    is trusted by network controls. Basic auth still applies if enabled globally.
    """
    data = request.get_json(silent=True) or {}

    server = WazuhServer.query.get(server_ip)
    if not server:
        # Self-register
        server = WazuhServer(
            ip=server_ip,
            registered_at=datetime.utcnow(),
            active=True,
        )
        db.session.add(server)

    server.last_seen = datetime.utcnow()
    server.current_ip_md5 = data.get("ip_md5")
    server.current_url_md5 = data.get("url_md5")
    server.script_version = data.get("script_version")
    server.last_error = data.get("error")
    if data.get("fqdn"):
        server.fqdn = data["fqdn"]

    db.session.commit()
    return jsonify({"status": "ok", "ip": server_ip})


@servers_bp.route("/<server_ip>", methods=["PATCH"])
@require_admin
def update_server(server_ip):
    """Update FQDN or active flag for a server."""
    server = WazuhServer.query.get(server_ip)
    if not server:
        return jsonify({"error": "Server not found"}), 404

    data = request.get_json(silent=True) or {}
    if "fqdn" in data:
        server.fqdn = data["fqdn"]
    if "active" in data:
        server.active = bool(data["active"])

    db.session.commit()
    return jsonify(server.to_dict())


@servers_bp.route("/<server_ip>", methods=["DELETE"])
@require_admin
def deregister_server(server_ip):
    """Soft-delete: marks server inactive (preserves history)."""
    server = WazuhServer.query.get(server_ip)
    if not server:
        return jsonify({"error": "Server not found"}), 404

    server.active = False
    db.session.commit()
    return jsonify({"status": "deregistered", "ip": server_ip})
