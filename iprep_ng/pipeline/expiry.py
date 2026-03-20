"""Removes FeedEntries whose last_seen has passed their source's TTL."""
import logging
from datetime import datetime, timedelta

from models import db, FeedEntry, Source

logger = logging.getLogger(__name__)


def expire_entries() -> int:
    """Delete entries that have aged out of all their contributing sources.

    An entry is expired when last_seen < now - min(ttl of sources that tagged it).
    If an entry is tagged by multiple sources, it survives until the longest TTL
    of those sources has elapsed since last_seen.

    Returns:
        Number of entries deleted.
    """
    now = datetime.utcnow()
    sources = {s.id: s.ttl_days for s in Source.query.filter_by(enabled=True).all()}

    expired = 0
    batch = FeedEntry.query.all()

    for entry in batch:
        tags = [t for t in entry.source_ids.split(",") if t]
        if not tags:
            # Orphaned entry with no source — expire after 1 day
            if (now - entry.last_seen).days >= 1:
                db.session.delete(entry)
                expired += 1
            continue

        # Use the maximum TTL across all tagging sources (most lenient wins)
        max_ttl = max(sources.get(tag, 7) for tag in tags)
        cutoff = now - timedelta(days=max_ttl)

        if entry.last_seen < cutoff:
            db.session.delete(entry)
            expired += 1

    db.session.commit()
    logger.info("Expiry: removed %d entries.", expired)
    return expired
