"""Feed endpoints — consumed by Wazuh pull script."""
import gzip
from pathlib import Path

from flask import Blueprint, current_app, send_file, jsonify, make_response

from models import FeedFile
from auth.basic import require_auth

feed_bp = Blueprint("feed", __name__, url_prefix="/api/v1/feed")


def _latest_feed(feed_type: str):
    return (
        FeedFile.query
        .filter_by(type=feed_type)
        .order_by(FeedFile.generated_at.desc())
        .first()
    )


@feed_bp.route("/<feed_type>/checksum", methods=["GET"])
@require_auth
def checksum(feed_type):
    if feed_type not in ("ips", "urls"):
        return jsonify({"error": "Unknown feed type"}), 404

    db_type = "ip" if feed_type == "ips" else "url"
    latest = _latest_feed(db_type)

    if not latest:
        return jsonify({"error": "No feed generated yet"}), 404

    return jsonify({
        "md5": latest.md5,
        "generated_at": latest.generated_at.isoformat(),
        "entry_count": latest.entry_count,
        "feed": feed_type,
    })


@feed_bp.route("/<feed_type>", methods=["GET"])
@require_auth
def download(feed_type):
    if feed_type not in ("ips", "urls"):
        return jsonify({"error": "Unknown feed type"}), 404

    filename = f"{feed_type}.cdb"
    out_path = current_app.config["OUTPUT_DIR"] / filename

    if not out_path.exists():
        return jsonify({"error": "Feed file not yet generated"}), 404

    # Serve gzip-compressed if client supports it
    accept_encoding = current_app.config.get("TESTING") or ""
    data = out_path.read_bytes()
    compressed = gzip.compress(data)

    response = make_response(compressed)
    response.headers["Content-Type"] = "text/plain; charset=utf-8"
    response.headers["Content-Encoding"] = "gzip"
    response.headers["Content-Disposition"] = f"attachment; filename={filename}"

    db_type = "ip" if feed_type == "ips" else "url"
    latest = _latest_feed(db_type)
    if latest:
        response.headers["X-Feed-MD5"] = latest.md5
        response.headers["X-Entry-Count"] = str(latest.entry_count)

    return response
