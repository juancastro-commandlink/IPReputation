"""Stats endpoints — consumed by Admin UI."""
from flask import Blueprint, jsonify

from models import FeedEntry, FeedFile, PipelineRun, Source
from auth.basic import require_auth

stats_bp = Blueprint("stats", __name__, url_prefix="/api/v1/stats")


@stats_bp.route("", methods=["GET"])
@require_auth
def stats():
    ip_count = FeedEntry.query.filter_by(type="ip").count()
    url_count = FeedEntry.query.filter_by(type="url").count()

    latest_ip = (
        FeedFile.query.filter_by(type="ip").order_by(FeedFile.generated_at.desc()).first()
    )
    latest_url = (
        FeedFile.query.filter_by(type="url").order_by(FeedFile.generated_at.desc()).first()
    )
    last_run = (
        PipelineRun.query.order_by(PipelineRun.started_at.desc()).first()
    )

    sources = Source.query.all()
    source_breakdown = [
        {
            "id": s.id,
            "name": s.name,
            "type": s.type,
            "enabled": s.enabled,
            "entry_count": s.entry_count,
            "last_fetched": s.last_fetched.isoformat() if s.last_fetched else None,
        }
        for s in sources
    ]

    return jsonify({
        "ip_entry_count": ip_count,
        "url_entry_count": url_count,
        "total_entry_count": ip_count + url_count,
        "latest_ip_feed": latest_ip.to_dict() if latest_ip else None,
        "latest_url_feed": latest_url.to_dict() if latest_url else None,
        "last_pipeline_run": last_run.to_dict() if last_run else None,
        "source_breakdown": source_breakdown,
    })


@stats_bp.route("/normalization", methods=["GET"])
@require_auth
def normalization():
    """Per-run normalization stats: entries added/expired, file changes."""
    runs = (
        PipelineRun.query
        .order_by(PipelineRun.started_at.desc())
        .limit(20)
        .all()
    )
    return jsonify([r.to_dict() for r in runs])


@stats_bp.route("/history", methods=["GET"])
@require_auth
def history():
    """Time-series of total entry counts from FeedFile snapshots."""
    ip_history = (
        FeedFile.query.filter_by(type="ip")
        .order_by(FeedFile.generated_at.asc())
        .all()
    )
    url_history = (
        FeedFile.query.filter_by(type="url")
        .order_by(FeedFile.generated_at.asc())
        .all()
    )
    return jsonify({
        "ip": [{"generated_at": f.generated_at.isoformat(), "entry_count": f.entry_count} for f in ip_history],
        "url": [{"generated_at": f.generated_at.isoformat(), "entry_count": f.entry_count} for f in url_history],
    })
