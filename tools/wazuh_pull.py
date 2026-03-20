#!/usr/bin/env python3
"""IPRep NG — Wazuh Pull Script

Runs on each Wazuh server via cron. Checks for updated threat intel feed files,
downloads them only if the MD5 has changed, restarts wazuh-manager, and
posts a heartbeat back to the IPRep NG service.

Usage:
    python3 wazuh_pull.py

Configuration (environment variables or .env file next to this script):
    IPREP_BASE_URL          Base URL of the IPRep NG service (required)
    IPREP_SERVER_ID         Unique ID for this server — defaults to hostname
    IPREP_API_USER          Basic auth username
    IPREP_API_PASS          Basic auth password
    IPREP_RESTART_WINDOW    Max minutes to jitter restart (default: 60)
    IPREP_MIN_IP_ENTRIES    Abort IP file replacement if below this count (default: 5000)
    IPREP_MIN_URL_ENTRIES   Abort URL file replacement if below this count (default: 500)
    WAZUH_IP_LIST_PATH      Destination path for IP CDB file
    WAZUH_URL_LIST_PATH     Destination path for URL CDB file
    WAZUH_MD5_STORE         File to persist last-known MD5 checksums (default: .iprep_md5)
    WAZUH_RESTART_CMD       Command to restart Wazuh (default: systemctl restart wazuh-manager)
    WAZUH_RESTART_TIMEOUT   Seconds to wait for Wazuh to come back up (default: 120)
    IPREP_DRY_RUN           Set to 'true' to skip file writes and restart (for testing)
"""
import base64
import gzip
import hashlib
import json
import logging
import os
import platform
import random
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

SCRIPT_VERSION = "1.0.0"

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

def _env(key, default=None, required=False):
    val = os.environ.get(key, default)
    if required and not val:
        raise RuntimeError(f"Required environment variable {key} is not set.")
    return val


def _load_dotenv():
    env_file = Path(__file__).parent / ".env"
    if env_file.exists():
        for line in env_file.read_text().splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, _, v = line.partition("=")
            os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


_load_dotenv()

BASE_URL          = _env("IPREP_BASE_URL", required=True).rstrip("/")
SERVER_ID         = _env("IPREP_SERVER_ID", socket.gethostname())
API_USER          = _env("IPREP_API_USER", "admin")
API_PASS          = _env("IPREP_API_PASS", "admin")
RESTART_WINDOW    = int(_env("IPREP_RESTART_WINDOW", "60"))
MIN_IP_ENTRIES    = int(_env("IPREP_MIN_IP_ENTRIES", "5000"))
MIN_URL_ENTRIES   = int(_env("IPREP_MIN_URL_ENTRIES", "500"))
DRY_RUN           = _env("IPREP_DRY_RUN", "false").lower() == "true"

IP_LIST_PATH      = Path(_env("WAZUH_IP_LIST_PATH", "/var/ossec/etc/lists/malicious_ips.cdb"))
URL_LIST_PATH     = Path(_env("WAZUH_URL_LIST_PATH", "/var/ossec/etc/lists/malicious_urls.cdb"))
MD5_STORE         = Path(_env("WAZUH_MD5_STORE", Path(__file__).parent / ".iprep_md5"))
RESTART_CMD       = _env("WAZUH_RESTART_CMD", "systemctl restart wazuh-manager").split()
RESTART_TIMEOUT   = int(_env("WAZUH_RESTART_TIMEOUT", "120"))

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler(Path(__file__).parent / "wazuh_pull.log", mode="a"),
    ],
)
logger = logging.getLogger("wazuh_pull")

# ---------------------------------------------------------------------------
# HTTP helpers
# ---------------------------------------------------------------------------

def _auth_header():
    token = base64.b64encode(f"{API_USER}:{API_PASS}".encode()).decode()
    return {"Authorization": f"Basic {token}"}


def _get(path: str, timeout: int = 30) -> tuple[int, bytes, dict]:
    """Returns (status_code, body_bytes, headers_dict)."""
    req = urllib.request.Request(BASE_URL + path, headers=_auth_header())
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read(), dict(resp.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read(), {}
    except Exception as e:
        raise RuntimeError(f"Request failed: {e}") from e


def _post(path: str, payload: dict, timeout: int = 15) -> int:
    data = json.dumps(payload).encode()
    req = urllib.request.Request(
        BASE_URL + path,
        data=data,
        headers={**_auth_header(), "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status
    except Exception:
        return 0

# ---------------------------------------------------------------------------
# MD5 store (persists last-known checksums between runs)
# ---------------------------------------------------------------------------

def _load_md5s() -> dict:
    if MD5_STORE.exists():
        try:
            return json.loads(MD5_STORE.read_text())
        except Exception:
            pass
    return {}


def _save_md5s(store: dict):
    MD5_STORE.write_text(json.dumps(store, indent=2))

# ---------------------------------------------------------------------------
# Feed update logic
# ---------------------------------------------------------------------------

def _fetch_checksum(feed: str) -> dict | None:
    """GET /api/v1/feed/{feed}/checksum → dict or None on error."""
    status, body, _ = _get(f"/api/v1/feed/{feed}/checksum")
    if status != 200:
        logger.error("Checksum fetch failed for %s: HTTP %d", feed, status)
        return None
    return json.loads(body)


def _download_feed(feed: str) -> bytes | None:
    """GET /api/v1/feed/{feed} → decompressed bytes or None on error."""
    status, body, headers = _get(f"/api/v1/feed/{feed}", timeout=120)
    if status != 200:
        logger.error("Feed download failed for %s: HTTP %d", feed, status)
        return None
    if headers.get("Content-Encoding") == "gzip" or body[:2] == b"\x1f\x8b":
        body = gzip.decompress(body)
    return body


def _validate_content(content: bytes, feed: str, min_entries: int) -> bool:
    count = content.count(b"\n")
    if count < min_entries:
        logger.error(
            "Feed %s has %d entries, below minimum %d — aborting replacement.",
            feed, count, min_entries
        )
        return False
    return True


def _atomic_write(content: bytes, dest: Path):
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=dest.parent, delete=False, suffix=".tmp") as f:
        f.write(content)
        tmp = Path(f.name)
    shutil.move(str(tmp), str(dest))


def process_feed(feed: str, dest_path: Path, min_entries: int, md5_store: dict) -> tuple[bool, str | None]:
    """Check, download if changed, write.

    Returns:
        (updated: bool, new_md5: str | None)
    """
    info = _fetch_checksum(feed)
    if not info:
        return False, None

    remote_md5 = info["md5"]
    local_md5 = md5_store.get(feed)

    if remote_md5 == local_md5:
        logger.info("Feed %s: MD5 unchanged (%s), skipping.", feed, remote_md5[:8])
        return False, remote_md5

    logger.info("Feed %s: MD5 changed %s → %s, downloading…",
                feed, (local_md5 or "none")[:8], remote_md5[:8])

    content = _download_feed(feed)
    if content is None:
        return False, None

    # Verify MD5 of downloaded content
    actual_md5 = hashlib.md5(content).hexdigest()
    if actual_md5 != remote_md5:
        logger.error("Feed %s: MD5 mismatch after download (expected %s, got %s).",
                     feed, remote_md5, actual_md5)
        return False, None

    if not _validate_content(content, feed, min_entries):
        return False, None

    if DRY_RUN:
        logger.info("[DRY RUN] Would write %d bytes to %s", len(content), dest_path)
        return True, remote_md5

    _atomic_write(content, dest_path)
    logger.info("Feed %s: written %d bytes to %s", feed, len(content), dest_path)
    return True, remote_md5

# ---------------------------------------------------------------------------
# Wazuh restart
# ---------------------------------------------------------------------------

def _restart_wazuh() -> bool:
    if DRY_RUN:
        logger.info("[DRY RUN] Would restart wazuh-manager.")
        return True

    jitter = random.randint(0, RESTART_WINDOW * 60)
    logger.info("Sleeping %ds before restart (jitter window: %dm)…", jitter, RESTART_WINDOW)
    time.sleep(jitter)

    logger.info("Restarting wazuh-manager: %s", " ".join(RESTART_CMD))
    try:
        result = subprocess.run(RESTART_CMD, timeout=30, capture_output=True, text=True)
        if result.returncode != 0:
            logger.error("Restart command failed: %s", result.stderr)
            return False
    except subprocess.TimeoutExpired:
        logger.error("Restart command timed out.")
        return False
    except Exception as e:
        logger.error("Restart command error: %s", e)
        return False

    # Poll until healthy
    deadline = time.time() + RESTART_TIMEOUT
    while time.time() < deadline:
        check = subprocess.run(
            ["systemctl", "is-active", "wazuh-manager"],
            capture_output=True, text=True
        )
        if check.stdout.strip() == "active":
            logger.info("wazuh-manager is active.")
            return True
        time.sleep(3)

    logger.error("wazuh-manager did not become active within %ds.", RESTART_TIMEOUT)
    return False

# ---------------------------------------------------------------------------
# Heartbeat
# ---------------------------------------------------------------------------

def send_heartbeat(md5_store: dict, restarted: bool, restart_at: str | None, error: str | None):
    payload = {
        "ip_md5":         md5_store.get("ips"),
        "url_md5":        md5_store.get("urls"),
        "restarted":      restarted,
        "restart_at":     restart_at,
        "ip_count":       None,
        "url_count":      None,
        "script_version": SCRIPT_VERSION,
        "error":          error,
        "fqdn":           socket.getfqdn(),
    }
    status = _post(f"/api/v1/servers/{SERVER_ID}/heartbeat", payload)
    if status in (200, 201):
        logger.info("Heartbeat sent (server: %s).", SERVER_ID)
    else:
        logger.warning("Heartbeat failed (HTTP %d).", status)

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    logger.info("=== IPRep NG pull script v%s ===", SCRIPT_VERSION)
    if DRY_RUN:
        logger.info("DRY RUN mode — no files will be written, no restart will occur.")

    md5_store = _load_md5s()
    restart_needed = False
    error_msg = None
    restart_at = None

    try:
        for feed, dest, min_count in [
            ("ips",  IP_LIST_PATH,  MIN_IP_ENTRIES),
            ("urls", URL_LIST_PATH, MIN_URL_ENTRIES),
        ]:
            updated, new_md5 = process_feed(feed, dest, min_count, md5_store)
            if new_md5:
                md5_store[feed] = new_md5
            if updated:
                restart_needed = True

        _save_md5s(md5_store)

        if restart_needed:
            ok = _restart_wazuh()
            restart_at = datetime.now(timezone.utc).isoformat()
            if not ok:
                error_msg = "wazuh-manager restart failed or timed out."
        else:
            logger.info("No feed changes — no restart needed.")

    except Exception as e:
        error_msg = str(e)
        logger.exception("Unexpected error: %s", e)

    send_heartbeat(md5_store, restarted=restart_needed, restart_at=restart_at, error=error_msg)
    logger.info("=== Pull complete ===")
    return 1 if error_msg else 0


if __name__ == "__main__":
    sys.exit(main())
