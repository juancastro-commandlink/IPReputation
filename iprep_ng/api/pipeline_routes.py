"""Pipeline management endpoints."""
import threading

from flask import Blueprint, jsonify, current_app

from models import PipelineRun
from auth.basic import require_auth, require_admin

pipeline_bp = Blueprint("pipeline", __name__, url_prefix="/api/v1/pipeline")

_pipeline_lock = threading.Lock()


@pipeline_bp.route("/status", methods=["GET"])
@require_auth
def status():
    running = PipelineRun.query.filter_by(status="running").first()
    return jsonify({
        "status": "running" if running else "idle",
        "current_run_id": running.id if running else None,
    })


@pipeline_bp.route("/runs", methods=["GET"])
@require_auth
def list_runs():
    runs = (
        PipelineRun.query
        .order_by(PipelineRun.started_at.desc())
        .limit(50)
        .all()
    )
    return jsonify([r.to_dict() for r in runs])


@pipeline_bp.route("/runs/<int:run_id>", methods=["GET"])
@require_auth
def get_run(run_id):
    run = PipelineRun.query.get(run_id)
    if not run:
        return jsonify({"error": "Run not found"}), 404
    return jsonify(run.to_dict())


@pipeline_bp.route("/trigger", methods=["POST"])
@require_admin
def trigger():
    """Queue an immediate out-of-schedule pipeline run."""
    if not _pipeline_lock.acquire(blocking=False):
        return jsonify({"error": "A pipeline run is already in progress"}), 409

    app = current_app._get_current_object()

    def _run():
        try:
            from pipeline import run_pipeline
            run_pipeline(app, triggered_by="manual")
        finally:
            _pipeline_lock.release()

    thread = threading.Thread(target=_run, daemon=True)
    thread.start()

    return jsonify({"status": "triggered"}), 202
