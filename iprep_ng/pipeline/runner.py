"""Orchestrates a full pipeline run: fetch → parse → upsert → expire → export."""
import json
import logging
from datetime import datetime

from models import db, Source, PipelineRun
from .fetcher import fetch_source
from .parser import parse
from .deduplicator import upsert_entries
from .expiry import expire_entries
from .exporter import export_feeds

logger = logging.getLogger(__name__)


def run_pipeline(app, triggered_by: str = "scheduler"):
    """Execute a full pipeline run within an app context.

    Args:
        app:          Flask application instance
        triggered_by: "scheduler" or "manual"
    """
    with app.app_context():
        run = PipelineRun(started_at=datetime.utcnow(), triggered_by=triggered_by)
        db.session.add(run)
        db.session.commit()

        errors = []
        entries_added = 0
        sources_fetched = 0
        sources_skipped = 0
        sources_failed = 0

        sources = Source.query.filter_by(enabled=True).all()
        logger.info("Pipeline run #%d started (%d active sources).", run.id, len(sources))

        # --- Fetch + Parse + Upsert ---
        for source in sources:
            result = fetch_source(source)

            if not result.ok:
                sources_failed += 1
                errors.append(f"[{source.id}] fetch error: {result.error}")
                source.last_error = result.error
                db.session.commit()
                continue

            if result.skipped:
                sources_skipped += 1
                continue

            # Update source metadata
            source.last_md5 = result.md5
            if result.etag:
                source.last_etag = result.etag
            source.last_error = None

            values = parse(source.format, result.content)
            source.entry_count = len(values)
            source.last_fetched = datetime.utcnow()
            db.session.commit()

            counts = upsert_entries(values, source.type, source.id)
            entries_added += counts["added"]
            sources_fetched += 1

        # --- Expiry ---
        entries_expired = expire_entries()

        # --- Export ---
        from flask import current_app
        cfg = current_app.config
        export_results = export_feeds(
            cfg["OUTPUT_DIR"],
            min_ip=cfg.get("MIN_IP_ENTRIES", 0),
            min_url=cfg.get("MIN_URL_ENTRIES", 0),
        )

        total_entries = sum(
            r["count"] for r in export_results.values() if r.get("count") is not None
        )

        # --- Close run ---
        run.completed_at = datetime.utcnow()
        run.status = "failed" if sources_failed == len(sources) else (
            "partial" if errors else "completed"
        )
        run.entries_added = entries_added
        run.entries_expired = entries_expired
        run.entries_total = total_entries
        run.sources_fetched = sources_fetched
        run.sources_skipped = sources_skipped
        run.sources_failed = sources_failed
        run.ip_file_changed = export_results.get("ip", {}).get("changed", False)
        run.url_file_changed = export_results.get("url", {}).get("changed", False)
        run.errors = json.dumps(errors)
        db.session.commit()

        logger.info(
            "Pipeline run #%d %s: +%d entries, -%d expired, %d total.",
            run.id, run.status, entries_added, entries_expired, total_entries,
        )
        return run
