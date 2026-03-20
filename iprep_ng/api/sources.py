"""Source registry endpoints — reads/writes sources.json and the Source table."""
import json

from flask import Blueprint, jsonify, request, current_app

from models import db, Source
from auth.basic import require_auth, require_admin

sources_bp = Blueprint("sources", __name__, url_prefix="/api/v1/sources")

PATCHABLE_FIELDS = {"enabled", "ttl_days", "description", "url", "name"}


def _sync_to_json(app):
    """Write current Source table state back to sources.json."""
    sources = Source.query.all()
    data = []
    for s in sources:
        entry = {
            "id": s.id,
            "name": s.name,
            "url": s.url,
            "type": s.type,
            "format": s.format,
            "enabled": s.enabled,
            "ttl_days": s.ttl_days,
            "description": s.description or "",
        }
        data.append(entry)
    sources_file = app.config["SOURCES_FILE"]
    sources_file.write_text(json.dumps(data, indent=2))


@sources_bp.route("", methods=["GET"])
@require_auth
def list_sources():
    sources = Source.query.all()
    return jsonify([s.to_dict() for s in sources])


@sources_bp.route("/<source_id>", methods=["GET"])
@require_auth
def get_source(source_id):
    source = Source.query.get(source_id)
    if not source:
        return jsonify({"error": "Source not found"}), 404
    return jsonify(source.to_dict())


@sources_bp.route("/<source_id>", methods=["PATCH"])
@require_admin
def update_source(source_id):
    source = Source.query.get(source_id)
    if not source:
        return jsonify({"error": "Source not found"}), 404

    data = request.get_json(silent=True) or {}
    unknown = set(data.keys()) - PATCHABLE_FIELDS
    if unknown:
        return jsonify({"error": f"Unknown fields: {sorted(unknown)}"}), 400

    if "enabled" in data:
        source.enabled = bool(data["enabled"])
    if "ttl_days" in data:
        ttl = int(data["ttl_days"])
        if ttl < 1:
            return jsonify({"error": "ttl_days must be >= 1"}), 400
        source.ttl_days = ttl
    if "description" in data:
        source.description = data["description"]
    if "url" in data:
        source.url = data["url"]
    if "name" in data:
        source.name = data["name"]

    db.session.commit()
    _sync_to_json(current_app._get_current_object())
    return jsonify(source.to_dict())


@sources_bp.route("", methods=["POST"])
@require_admin
def add_source():
    data = request.get_json(silent=True) or {}
    required = {"id", "name", "url", "type", "format"}
    missing = required - set(data.keys())
    if missing:
        return jsonify({"error": f"Missing fields: {sorted(missing)}"}), 400

    if Source.query.get(data["id"]):
        return jsonify({"error": "Source ID already exists"}), 409

    if data["type"] not in ("ip", "url"):
        return jsonify({"error": "type must be 'ip' or 'url'"}), 400

    source = Source(
        id=data["id"],
        name=data["name"],
        url=data["url"],
        type=data["type"],
        format=data["format"],
        enabled=data.get("enabled", True),
        ttl_days=data.get("ttl_days", 7),
        description=data.get("description", ""),
    )
    db.session.add(source)
    db.session.commit()
    _sync_to_json(current_app._get_current_object())
    return jsonify(source.to_dict()), 201


@sources_bp.route("/<source_id>", methods=["DELETE"])
@require_admin
def delete_source(source_id):
    source = Source.query.get(source_id)
    if not source:
        return jsonify({"error": "Source not found"}), 404

    db.session.delete(source)
    db.session.commit()
    _sync_to_json(current_app._get_current_object())
    return jsonify({"status": "deleted", "id": source_id})
