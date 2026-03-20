"""Downloads upstream source files with ETag and MD5 deduplication."""
import hashlib
import logging

import requests

logger = logging.getLogger(__name__)

HEADERS = {
    "User-Agent": "IPRepNG/1.0 (internal threat intel aggregator)",
    "Accept-Encoding": "gzip, deflate",
}
TIMEOUT = 30


class FetchResult:
    def __init__(self, source_id: str, skipped: bool, content: bytes = None,
                 md5: str = None, etag: str = None, error: str = None):
        self.source_id = source_id
        self.skipped = skipped
        self.content = content
        self.md5 = md5
        self.etag = etag
        self.error = error

    @property
    def ok(self):
        return self.error is None


def fetch_source(source) -> FetchResult:
    """Fetch a source, skipping download if ETag or MD5 is unchanged.

    Args:
        source: Source model instance with .id, .url, .last_etag, .last_md5

    Returns:
        FetchResult with content=None if skipped (unchanged).
    """
    headers = dict(HEADERS)
    if source.last_etag:
        headers["If-None-Match"] = source.last_etag

    try:
        resp = requests.get(source.url, headers=headers, timeout=TIMEOUT)
    except requests.RequestException as e:
        logger.error("Fetch failed for %s: %s", source.id, e)
        return FetchResult(source.id, skipped=False, error=str(e))

    if resp.status_code == 304:
        logger.info("Source %s: 304 Not Modified, skipping.", source.id)
        return FetchResult(source.id, skipped=True)

    if resp.status_code != 200:
        err = f"HTTP {resp.status_code}"
        logger.error("Source %s: %s", source.id, err)
        return FetchResult(source.id, skipped=False, error=err)

    content = resp.content
    md5 = hashlib.md5(content).hexdigest()

    if md5 == source.last_md5:
        logger.info("Source %s: MD5 unchanged, skipping.", source.id)
        return FetchResult(source.id, skipped=True, md5=md5)

    etag = resp.headers.get("ETag")
    logger.info("Source %s: fetched %d bytes, MD5=%s", source.id, len(content), md5)
    return FetchResult(source.id, skipped=False, content=content, md5=md5, etag=etag)
