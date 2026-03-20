"""Upserts parsed entries into FeedEntry, tracking source tags and last_seen."""
import logging
from datetime import datetime

from models import db, FeedEntry

logger = logging.getLogger(__name__)


def upsert_entries(values: list[str], entry_type: str, source_id: str) -> dict:
    """Insert new entries or update last_seen + source_ids on existing ones.

    Args:
        values:     Normalized list of IPs/CIDRs or URLs
        entry_type: "ip" or "url"
        source_id:  Source identifier string

    Returns:
        {"added": int, "updated": int}
    """
    added = 0
    updated = 0
    now = datetime.utcnow()

    for value in values:
        existing = FeedEntry.query.filter_by(value=value, type=entry_type).first()
        if existing:
            existing.last_seen = now
            # Add source_id to tags if not already present
            tags = set(existing.source_ids.split(",")) if existing.source_ids else set()
            tags.discard("")
            if source_id not in tags:
                tags.add(source_id)
                existing.source_ids = ",".join(sorted(tags))
            updated += 1
        else:
            entry = FeedEntry(
                value=value,
                type=entry_type,
                first_seen=now,
                last_seen=now,
                source_ids=source_id,
            )
            db.session.add(entry)
            added += 1

    db.session.commit()
    logger.info("Source %s: %d added, %d updated (%s)", source_id, added, updated, entry_type)
    return {"added": added, "updated": updated}
