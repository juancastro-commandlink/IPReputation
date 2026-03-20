"""Flask application factory for IPRep NG."""
import json
import logging
import os
from pathlib import Path

from flask import Flask, jsonify, send_from_directory
from flask_cors import CORS
from werkzeug.security import generate_password_hash

from config import get_config
from models import db, User, Source
from auth.base import get_auth_provider
from api import register_blueprints

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s — %(message)s",
)
logger = logging.getLogger(__name__)


def create_app(config_override=None):
    app = Flask(__name__, template_folder="templates", static_folder="static")
    app.config.from_object(get_config())

    if config_override:
        app.config.update(config_override)

    # Ensure instance and output dirs exist
    Path(app.instance_path).mkdir(parents=True, exist_ok=True)
    app.config["OUTPUT_DIR"].mkdir(parents=True, exist_ok=True)

    # Extensions
    db.init_app(app)
    CORS(app, resources={r"/api/*": {"origins": "*"}})

    # Auth provider attached to app extensions for access in decorators
    with app.app_context():
        app.extensions["auth_provider"] = get_auth_provider(app)

    # Blueprints
    register_blueprints(app)

    # UI catch-all — serve index.html for any non-API route
    @app.route("/", defaults={"path": ""})
    @app.route("/<path:path>")
    def ui(path):
        if path.startswith("api/"):
            return jsonify({"error": "Not found"}), 404
        return send_from_directory(app.template_folder, "index.html")

    # Health check (unauthenticated)
    @app.route("/health")
    def health():
        return jsonify({"status": "ok"})

    with app.app_context():
        _init_db(app)

    return app


def _init_db(app):
    """Create tables and seed initial data on first run."""
    db.create_all()
    _seed_users()
    _seed_sources(app)


def _seed_users():
    if User.query.count() == 0:
        admin = User(
            username="admin",
            password_hash=generate_password_hash("admin"),
            is_admin=True,
        )
        db.session.add(admin)
        db.session.commit()
        logger.warning(
            "Default admin/admin user created — change this password immediately."
        )


def _seed_sources(app):
    """Load sources.json into the Source table (insert only, never overwrite)."""
    sources_file = app.config["SOURCES_FILE"]
    if not sources_file.exists():
        logger.warning("sources.json not found at %s", sources_file)
        return

    data = json.loads(sources_file.read_text())
    added = 0
    for entry in data:
        if not Source.query.get(entry["id"]):
            source = Source(
                id=entry["id"],
                name=entry["name"],
                url=entry["url"],
                type=entry["type"],
                format=entry["format"],
                enabled=entry.get("enabled", True),
                ttl_days=entry.get("ttl_days", 7),
                description=entry.get("description", ""),
            )
            db.session.add(source)
            added += 1
    if added:
        db.session.commit()
        logger.info("Seeded %d sources from sources.json.", added)


if __name__ == "__main__":
    from scheduler import init_scheduler, shutdown_scheduler
    import atexit

    application = create_app()
    init_scheduler(application)
    atexit.register(shutdown_scheduler)

    port = application.config.get("PORT", 5002)
    logger.info("IPRep NG starting on port %d", port)
    application.run(host="0.0.0.0", port=port, use_reloader=False)
