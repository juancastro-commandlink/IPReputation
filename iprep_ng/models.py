from datetime import datetime
from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()


class User(db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    is_admin = db.Column(db.Boolean, default=False, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def to_dict(self):
        return {"id": self.id, "username": self.username, "is_admin": self.is_admin}


class Source(db.Model):
    """Mirrors sources.json; authoritative config lives in the JSON file,
    this table holds runtime state (last fetch, MD5, entry count)."""
    __tablename__ = "sources"

    id = db.Column(db.String(64), primary_key=True)
    name = db.Column(db.String(256), nullable=False)
    url = db.Column(db.String(1024), nullable=False)
    type = db.Column(db.String(16), nullable=False)       # ip | url
    format = db.Column(db.String(64), nullable=False)
    enabled = db.Column(db.Boolean, default=True)
    ttl_days = db.Column(db.Integer, default=7)
    description = db.Column(db.Text)
    last_fetched = db.Column(db.DateTime)
    last_md5 = db.Column(db.String(32))
    last_etag = db.Column(db.String(256))
    entry_count = db.Column(db.Integer, default=0)
    last_error = db.Column(db.Text)

    def to_dict(self):
        return {
            "id": self.id,
            "name": self.name,
            "url": self.url,
            "type": self.type,
            "format": self.format,
            "enabled": self.enabled,
            "ttl_days": self.ttl_days,
            "description": self.description,
            "last_fetched": self.last_fetched.isoformat() if self.last_fetched else None,
            "last_md5": self.last_md5,
            "entry_count": self.entry_count,
            "last_error": self.last_error,
        }


class FeedEntry(db.Model):
    """Normalized, deduplicated threat intel entries."""
    __tablename__ = "feed_entries"

    id = db.Column(db.Integer, primary_key=True)
    value = db.Column(db.String(512), nullable=False)
    type = db.Column(db.String(16), nullable=False)        # ip | url
    first_seen = db.Column(db.DateTime, default=datetime.utcnow)
    last_seen = db.Column(db.DateTime, default=datetime.utcnow)
    source_ids = db.Column(db.Text, default="")            # comma-separated source ids

    __table_args__ = (
        db.Index("ix_feed_entry_value_type", "value", "type", unique=True),
        db.Index("ix_feed_entry_last_seen", "last_seen"),
        db.Index("ix_feed_entry_type", "type"),
    )


class FeedFile(db.Model):
    """Metadata for each generated output file snapshot."""
    __tablename__ = "feed_files"

    id = db.Column(db.Integer, primary_key=True)
    type = db.Column(db.String(16), nullable=False)        # ip | url
    md5 = db.Column(db.String(32), nullable=False)
    entry_count = db.Column(db.Integer, nullable=False)
    generated_at = db.Column(db.DateTime, default=datetime.utcnow)
    file_path = db.Column(db.String(512))

    def to_dict(self):
        return {
            "id": self.id,
            "type": self.type,
            "md5": self.md5,
            "entry_count": self.entry_count,
            "generated_at": self.generated_at.isoformat() if self.generated_at else None,
        }


class WazuhServer(db.Model):
    """Registered Wazuh servers. IP is the unique identifier; FQDN added later."""
    __tablename__ = "wazuh_servers"

    ip = db.Column(db.String(45), primary_key=True)        # IPv4 (up to /CIDR notation if needed)
    fqdn = db.Column(db.String(256))
    current_ip_md5 = db.Column(db.String(32))
    current_url_md5 = db.Column(db.String(32))
    last_seen = db.Column(db.DateTime)
    last_error = db.Column(db.Text)
    script_version = db.Column(db.String(32))
    registered_at = db.Column(db.DateTime, default=datetime.utcnow)
    active = db.Column(db.Boolean, default=True)

    def to_dict(self, latest_ip_md5=None, latest_url_md5=None, offline_hours=24, outdated_hours=6):
        now = datetime.utcnow()
        status = "unknown"

        if self.last_seen:
            hours_since = (now - self.last_seen).total_seconds() / 3600
            if hours_since > offline_hours:
                status = "offline"
            elif latest_ip_md5 and latest_url_md5:
                ip_current = self.current_ip_md5 == latest_ip_md5
                url_current = self.current_url_md5 == latest_url_md5
                if ip_current and url_current:
                    status = "current"
                elif hours_since > outdated_hours:
                    status = "outdated"
                else:
                    status = "stale"

        return {
            "ip": self.ip,
            "fqdn": self.fqdn,
            "current_ip_md5": self.current_ip_md5,
            "current_url_md5": self.current_url_md5,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "last_error": self.last_error,
            "script_version": self.script_version,
            "registered_at": self.registered_at.isoformat() if self.registered_at else None,
            "active": self.active,
            "status": status,
        }


class PipelineRun(db.Model):
    """Audit log for each pipeline execution."""
    __tablename__ = "pipeline_runs"

    id = db.Column(db.Integer, primary_key=True)
    started_at = db.Column(db.DateTime, default=datetime.utcnow)
    completed_at = db.Column(db.DateTime)
    status = db.Column(db.String(32), default="running")   # running | completed | partial | failed
    triggered_by = db.Column(db.String(64), default="scheduler")  # scheduler | manual
    entries_added = db.Column(db.Integer, default=0)
    entries_expired = db.Column(db.Integer, default=0)
    entries_total = db.Column(db.Integer, default=0)
    sources_fetched = db.Column(db.Integer, default=0)
    sources_skipped = db.Column(db.Integer, default=0)
    sources_failed = db.Column(db.Integer, default=0)
    ip_file_changed = db.Column(db.Boolean, default=False)
    url_file_changed = db.Column(db.Boolean, default=False)
    errors = db.Column(db.Text, default="[]")              # JSON array of error strings

    def duration_seconds(self):
        if self.completed_at and self.started_at:
            return (self.completed_at - self.started_at).total_seconds()
        return None

    def to_dict(self):
        return {
            "id": self.id,
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
            "status": self.status,
            "triggered_by": self.triggered_by,
            "duration_seconds": self.duration_seconds(),
            "entries_added": self.entries_added,
            "entries_expired": self.entries_expired,
            "entries_total": self.entries_total,
            "sources_fetched": self.sources_fetched,
            "sources_skipped": self.sources_skipped,
            "sources_failed": self.sources_failed,
            "ip_file_changed": self.ip_file_changed,
            "url_file_changed": self.url_file_changed,
            "errors": self.errors,
        }
