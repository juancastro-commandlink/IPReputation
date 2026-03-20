"""Writes Wazuh CDB format output files and records FeedFile metadata."""
import hashlib
import logging
import os
from datetime import datetime
from pathlib import Path

from models import db, FeedEntry, FeedFile

logger = logging.getLogger(__name__)

CDB_SUFFIX = ":"   # Wazuh CDB list format: each line is "value:"


def _write_cdb(entries: list[str], path: Path) -> str:
    """Write sorted entries to a CDB file atomically. Returns MD5 of written content."""
    tmp_path = path.with_suffix(".tmp")
    content = "\n".join(f"{e}{CDB_SUFFIX}" for e in sorted(set(entries))) + "\n"
    encoded = content.encode("utf-8")

    tmp_path.write_bytes(encoded)
    os.replace(tmp_path, path)   # atomic on POSIX

    return hashlib.md5(encoded).hexdigest()


def export_feeds(output_dir: Path, min_ip: int = 0, min_url: int = 0) -> dict:
    """Query DB, write CDB files, update FeedFile records.

    Only creates a new FeedFile record (and replaces the file) when the MD5
    has changed since the last export.

    Args:
        output_dir: Directory to write ips.cdb and urls.cdb
        min_ip:     Minimum IP entry count safety threshold
        min_url:    Minimum URL entry count safety threshold

    Returns:
        {
          "ip":  {"changed": bool, "md5": str, "count": int},
          "url": {"changed": bool, "md5": str, "count": int},
        }
    """
    output_dir.mkdir(parents=True, exist_ok=True)
    results = {}

    for feed_type, filename, min_threshold in [
        ("ip", "ips.cdb", min_ip),
        ("url", "urls.cdb", min_url),
    ]:
        entries = [
            row.value
            for row in FeedEntry.query.filter_by(type=feed_type).all()
        ]

        if len(entries) < min_threshold:
            logger.error(
                "Feed %s has %d entries, below minimum %d — skipping file replacement.",
                feed_type, len(entries), min_threshold
            )
            results[feed_type] = {"changed": False, "md5": None, "count": len(entries), "skipped": True}
            continue

        out_path = output_dir / filename
        new_md5 = _write_cdb(entries, out_path)

        # Check last recorded MD5
        last = (
            FeedFile.query
            .filter_by(type=feed_type)
            .order_by(FeedFile.generated_at.desc())
            .first()
        )

        if last and last.md5 == new_md5:
            logger.info("Feed %s: content unchanged (MD5=%s).", feed_type, new_md5)
            results[feed_type] = {"changed": False, "md5": new_md5, "count": len(entries), "skipped": False}
        else:
            record = FeedFile(
                type=feed_type,
                md5=new_md5,
                entry_count=len(entries),
                generated_at=datetime.utcnow(),
                file_path=str(out_path),
            )
            db.session.add(record)
            db.session.commit()
            logger.info("Feed %s: new file written, MD5=%s, %d entries.", feed_type, new_md5, len(entries))
            results[feed_type] = {"changed": True, "md5": new_md5, "count": len(entries), "skipped": False}

    return results
