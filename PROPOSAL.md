# IPReputation NG — Architecture Proposal

**Version:** 1.0
**Date:** 2026-03-18
**Status:** Pending Team Review
**Branch:** `dev`

---

## Table of Contents

1. [Overview](#overview)
2. [System Topology](#system-topology)
3. [Data Flow Diagrams](#data-flow-diagrams)
   - [Daily Pipeline Run](#1-daily-pipeline-run)
   - [Wazuh Server Pull Cycle](#2-wazuh-server-pull-cycle)
   - [Admin Interactions](#3-admin-interactions)
   - [Entry Expiration](#4-entry-expiration)
4. [API Route Reference](#api-route-reference)
5. [Scheduled Behavior](#scheduled-behavior)
6. [Pull Script Contract](#pull-script-contract)
7. [Source Registry Schema](#source-registry-schema)
8. [Database Models](#database-models)
9. [Network Efficiency Strategy](#network-efficiency-strategy)
10. [Technology Stack](#technology-stack)
11. [What Is Being Retired](#what-is-being-retired)
12. [Open Questions and Future Considerations](#open-questions-and-future-considerations)

---

## Overview

The current IPReputation service operates as a reactive cache: it queries upstream threat intelligence APIs on demand when an IP is submitted and caches the enriched result. While functional, this model has several limitations:

- API rate limits constrain lookup throughput
- Each cache miss incurs latency and API cost
- Coverage is limited to IPs that were explicitly queried
- No URL or domain intelligence

**IPReputation NG** shifts to a **proactive bulk-ingest model**:

1. Download complete threat intelligence datasets from free upstream sources daily
2. Normalize, deduplicate, and merge them into two canonical output files
3. Distribute those files to 19 Wazuh servers via a lightweight pull mechanism
4. Expose a REST API for operational visibility and administrative control

Wazuh servers gain full threat intelligence coverage at startup rather than relying on per-event enrichment.

---

## System Topology

```
╔══════════════════════════════════════════════════════════════════════╗
║                        UPSTREAM SOURCES                              ║
║                                                                      ║
║  ┌──────────────┐  ┌─────────────┐  ┌──────────┐  ┌─────────────┐  ║
║  │ stamparm/    │  │ Feodo       │  │ Spamhaus │  │ CI Army     │  ║
║  │ ipsum        │  │ Tracker     │  │ DROP /   │  │ (CINS)      │  ║
║  │ (GitHub)     │  │ (abuse.ch)  │  │ EDROP    │  │             │  ║
║  └──────┬───────┘  └──────┬──────┘  └────┬─────┘  └──────┬──────┘  ║
║         │                │               │               │          ║
║  ┌──────┴───────┐  ┌──────┴──────┐  ┌────┴─────┐                   ║
║  │ URLhaus      │  │ OpenPhish   │  │ PhishTank│                   ║
║  │ (abuse.ch)   │  │             │  │          │                   ║
║  └──────┬───────┘  └──────┬──────┘  └────┬─────┘                   ║
╚═════════╪════════════════╪══════════════╪══════════════════════════╝
          │  HTTP GET      │  (conditional,│ gzip)
          └────────────────┴──────────────┘
                           │
                           ▼
╔══════════════════════════════════════════════════════════════════════╗
║                     IPREP NG SERVICE                                 ║
║                                                                      ║
║  ┌─────────────────────────┐    ┌───────────────────────────────┐   ║
║  │      PIPELINE           │    │         REST API (Flask)      │   ║
║  │                         │    │                               │   ║
║  │  APScheduler (daily)    │    │  /api/v1/feed/*               │   ║
║  │  ┌─────────────────┐    │    │  /api/v1/stats/*              │   ║
║  │  │ Fetcher         │    │    │  /api/v1/servers/*            │   ║
║  │  │ Parser          │    │    │  /api/v1/sources/*            │   ║
║  │  │ Deduplicator    │    │    │  /api/v1/pipeline/*           │   ║
║  │  │ Expiry Job      │    │    │                               │   ║
║  │  │ Exporter        │    │    │                               │   ║
║  │  └────────┬────────┘    │    └──────────────┬────────────────┘   ║
║  └───────────╪─────────────┘                   │                    ║
║              │                                 │                    ║
║  ┌───────────▼─────────────────────────────────▼────────────────┐   ║
║  │                      SQLite Database                          │   ║
║  │                                                               │   ║
║  │  Sources │ FeedEntries │ FeedFiles │ WazuhServers │ PipelineRuns │ ║
║  └───────────────────────────────────────────────────────────────┘   ║
║                                                                      ║
║  ┌────────────────────┐   ┌────────────────────────────────────┐    ║
║  │  ips.cdb           │   │  urls.cdb                          │    ║
║  │  (Wazuh CDB fmt)   │   │  (Wazuh CDB fmt)                   │    ║
║  └────────────────────┘   └────────────────────────────────────┘    ║
╚══════════════════════════════════════════════════════════════════════╝
          │                                    │
          │ REST (pull)                         │ REST (admin)
          │                                    │
          ▼                                    ▼
╔═══════════════════════════╗    ╔══════════════════════════════════╗
║   19 × WAZUH SERVERS      ║    ║         ADMIN UI (Browser)       ║
║                           ║    ║                                  ║
║  ┌─────────────────────┐  ║    ║  Dashboard   Source Manager      ║
║  │  pull_script.py     │  ║    ║  Server Grid  Pipeline History   ║
║  │  (cron, daily)      │  ║    ║  Normalization Stats             ║
║  └──────────┬──────────┘  ║    ╚══════════════════════════════════╝
║             │             ║
║  ┌──────────▼──────────┐  ║
║  │  /var/ossec/etc/    │  ║
║  │  lists/             │  ║
║  │   malicious_ips.cdb │  ║
║  │   malicious_urls.cdb│  ║
║  └──────────┬──────────┘  ║
║             │             ║
║  ┌──────────▼──────────┐  ║
║  │  wazuh-manager      │  ║
║  │  (restart on change)│  ║
║  └─────────────────────┘  ║
╚═══════════════════════════╝
```

---

## Data Flow Diagrams

### 1. Daily Pipeline Run

Triggered by APScheduler at a configurable time (default: 02:00 UTC).

```
APScheduler fires
│
├─► Create PipelineRun record (status: running)
│
├─► FOR EACH active source in sources.json:
│   │
│   ├─► HEAD request to source URL
│   │     ├─► ETag / Last-Modified matches stored value?
│   │     │     YES → mark source: skipped (not modified), continue
│   │     │     NO  → proceed to download
│   │     │
│   └─► GET source URL (Accept-Encoding: gzip)
│         ├─► Compute MD5 of response body
│         ├─► MD5 matches stored source MD5?
│         │     YES → mark source: skipped (content identical), continue
│         │     NO  → proceed to parse
│         │
│         ├─► Parse raw content into normalized records
│         │     ├─► Strip comments, blank lines
│         │     ├─► Filter IPv6 addresses (excluded for now)
│         │     ├─► Filter RFC 1918 private ranges
│         │     ├─► Validate IP / CIDR / URL format
│         │     └─► Tag each record with source_id
│         │
│         └─► UPSERT into FeedEntries
│               ├─► New entry    → INSERT (first_seen = now, last_seen = now)
│               └─► Known entry  → UPDATE last_seen = now, add source_id to tags
│
├─► EXPIRY JOB:
│   └─► FOR EACH source:
│         DELETE FeedEntries WHERE
│           source_id = source.id
│           AND last_seen < now - source.ttl_days
│           AND entry not present in any other active source
│
├─► DEDUPLICATION + MERGE:
│   ├─► SELECT DISTINCT value FROM FeedEntries WHERE type = 'ip'
│   ├─► SELECT DISTINCT value FROM FeedEntries WHERE type = 'url'
│   └─► Write to temp files
│
├─► EXPORTER:
│   ├─► Compute MD5 of temp IP file
│   ├─► MD5 matches current ips.cdb?
│   │     YES → discard temp, no FeedFile update (servers will not restart)
│   │     NO  → atomic replace ips.cdb, insert new FeedFile record
│   │
│   └─► Repeat for urls.cdb
│
└─► Close PipelineRun record
      (status: completed | partial | failed)
      (duration, entries_added, entries_expired, entries_total, errors[])
```

---

### 2. Wazuh Server Pull Cycle

Runs on each Wazuh server via cron (configurable interval, recommended: every 4–6 hours).

```
Cron fires on Wazuh server
│
├─► GET /api/v1/feed/ips/checksum
│     Response: { "md5": "abc123", "generated_at": "...", "entry_count": 487203 }
│
│     ├─► md5 matches /var/ossec/etc/lists/.ips.md5 ?
│     │     YES → skip IP list download
│     │     NO  → proceed
│     │
│     └─► GET /api/v1/feed/ips
│           (server sends Accept-Encoding: gzip)
│           │
│           ├─► Write to temp file: /tmp/malicious_ips.cdb.tmp
│           ├─► Validate: line count > MIN_ENTRIES_THRESHOLD (safety check)
│           ├─► Atomic replace:
│           │     mv /tmp/malicious_ips.cdb.tmp \
│           │        /var/ossec/etc/lists/malicious_ips.cdb
│           ├─► Write new MD5 to /var/ossec/etc/lists/.ips.md5
│           └─► Set flag: RESTART_NEEDED = true
│
├─► GET /api/v1/feed/urls/checksum
│     └─► (same pattern as above, sets RESTART_NEEDED = true if changed)
│
├─► IF RESTART_NEEDED:
│   │
│   ├─► Sleep: random(0, restart_window_minutes) × 60 seconds
│   │         (jitter prevents 19 simultaneous restarts)
│   │
│   ├─► systemctl restart wazuh-manager
│   │
│   ├─► Wait for service health: poll until active or timeout (120s)
│   │
│   └─► Record restart_at timestamp
│
└─► POST /api/v1/servers/{server_id}/heartbeat
      Body: {
        "ip_md5":     "abc123",
        "url_md5":    "def456",
        "restarted":  true,
        "restart_at": "2026-03-18T03:47:22Z",
        "ip_count":   487203,
        "url_count":  93441,
        "script_version": "1.0.0"
      }
```

---

### 3. Admin Interactions

```
Admin Browser → REST API → Database / sources.json

┌─────────────────────────────────────────────────────────────┐
│ Source Management                                           │
│                                                             │
│  GET  /api/v1/sources                                       │
│       ← [ { id, name, url, type, ttl_days, enabled,        │
│             last_fetched, last_md5, entry_count } ]         │
│                                                             │
│  PATCH /api/v1/sources/{id}                                 │
│       → { ttl_days: 10, enabled: false }                    │
│       ← writes change to sources.json (persistent)         │
│       ← updates Source record in DB                        │
└─────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────┐
│ Pipeline Management                                         │
│                                                             │
│  POST /api/v1/pipeline/trigger                              │
│       → {}  (no body required)                              │
│       ← { run_id: 42, status: "queued" }                   │
│                                                             │
│  GET  /api/v1/pipeline/runs                                 │
│       ← [ { id, started_at, status, duration_s,            │
│             entries_added, entries_expired,                 │
│             entries_total, errors[] } ]                     │
└─────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────┐
│ Server Visibility                                           │
│                                                             │
│  GET  /api/v1/servers                                       │
│       ← [ { id, name, ip, current_ip_md5,                  │
│             current_url_md5, last_seen, status } ]          │
│                                                             │
│  Status values:                                             │
│    "current"  — server MD5 matches latest FeedFile         │
│    "stale"    — server MD5 behind, within grace window     │
│    "outdated" — server MD5 behind, past grace window       │
│    "offline"  — no heartbeat in > threshold hours          │
└─────────────────────────────────────────────────────────────┘
```

---

### 4. Entry Expiration

```
FeedEntry lifecycle:

  Source A reports 1.2.3.4     → INSERT  first_seen=D0  last_seen=D0  sources=[A]
  Source B also reports 1.2.3.4→ UPDATE  last_seen=D0   sources=[A,B]

  Day 3: Source A drops 1.2.3.4 from its list
         → last_seen for source A not updated (was D0, now 3 days old)
         → Source B still reports it → last_seen updated to D3 for source B

  Day 8: Source B also drops 1.2.3.4
         → Entry last_seen = D3, TTL for source B = 7 days
         → D3 + 7 = D10 → entry survives until D10

  Day 10: Expiry job runs
          → last_seen(D3) < now(D10) - ttl(7)
          → Entry deleted from FeedEntries
          → Next export generates new output MD5
          → Servers detect change on next poll, download, restart
```

---

## API Route Reference

### Feed Endpoints
Consumed by: Wazuh pull script

| Method | Route | Description |
|--------|-------|-------------|
| `GET` | `/api/v1/feed/ips` | Download current IP CDB file (gzip) |
| `GET` | `/api/v1/feed/urls` | Download current URL CDB file (gzip) |
| `GET` | `/api/v1/feed/ips/checksum` | `{ md5, generated_at, entry_count }` |
| `GET` | `/api/v1/feed/urls/checksum` | `{ md5, generated_at, entry_count }` |

---

### Stats Endpoints
Consumed by: Admin UI

| Method | Route | Description |
|--------|-------|-------------|
| `GET` | `/api/v1/stats` | Total counts, source breakdown, last run summary |
| `GET` | `/api/v1/stats/normalization` | Dupes removed, invalids filtered, CIDR stats per run |
| `GET` | `/api/v1/stats/history` | Time-series of entry counts across pipeline runs |

---

### Server Management Endpoints
Consumed by: Admin UI, pull script

| Method | Route | Description |
|--------|-------|-------------|
| `GET` | `/api/v1/servers` | All registered servers + sync status |
| `POST` | `/api/v1/servers` | Register a new Wazuh server |
| `GET` | `/api/v1/servers/{id}` | Single server detail + heartbeat history |
| `POST` | `/api/v1/servers/{id}/heartbeat` | Pull script check-in (updates sync state) |
| `DELETE` | `/api/v1/servers/{id}` | Deregister a server |

---

### Source Management Endpoints
Consumed by: Admin UI

| Method | Route | Description |
|--------|-------|-------------|
| `GET` | `/api/v1/sources` | All sources with config and last-fetch metadata |
| `POST` | `/api/v1/sources` | Add a new source (writes to sources.json) |
| `PATCH` | `/api/v1/sources/{id}` | Update TTL, enabled flag, etc. (writes to sources.json) |
| `DELETE` | `/api/v1/sources/{id}` | Remove a source (writes to sources.json) |

> **Note:** All source mutations write back to `sources.json` immediately for persistence across restarts, and also update the in-memory Source record in the database.

---

### Pipeline Endpoints
Consumed by: Admin UI

| Method | Route | Description |
|--------|-------|-------------|
| `GET` | `/api/v1/pipeline/runs` | Paginated list of pipeline run history |
| `GET` | `/api/v1/pipeline/runs/{id}` | Detail for a single run including per-source results |
| `POST` | `/api/v1/pipeline/trigger` | Queue an immediate out-of-schedule run |
| `GET` | `/api/v1/pipeline/status` | Current run status (idle / running / queued) |

---

## Scheduled Behavior

| Event | Schedule | Description |
|-------|----------|-------------|
| **Pipeline run** | Daily at 02:00 UTC | Fetch all active sources, parse, dedup, expire, export |
| **Expiry evaluation** | Part of pipeline run | Delete entries past TTL, regenerate files if changed |
| **Wazuh pull** (per server) | Every 4–6 hours (configurable per server) | Checksum check, conditional download, jittered restart |
| **Heartbeat timeout** | Evaluated on `GET /api/v1/servers` | Servers with no heartbeat > 24h marked `offline` |

---

## Pull Script Contract

### Script Location
`tools/wazuh_pull.py` (deployed to each Wazuh server)

### Configuration
The script is configured via environment variables or a local `.env` file:

```bash
IPREP_BASE_URL=https://iprep.internal:5000    # Service base URL
IPREP_SERVER_ID=wazuh-prod-07                 # Unique identifier for this server
IPREP_API_KEY=<token>                         # Auth token (future: mTLS)
IPREP_RESTART_WINDOW=60                       # Max minutes to jitter restart
IPREP_MIN_IP_ENTRIES=10000                    # Safety threshold: abort if below
IPREP_MIN_URL_ENTRIES=1000                    # Safety threshold: abort if below
WAZUH_IP_LIST_PATH=/var/ossec/etc/lists/malicious_ips.cdb
WAZUH_URL_LIST_PATH=/var/ossec/etc/lists/malicious_urls.cdb
WAZUH_MD5_STORE=/var/ossec/etc/lists/.iprep_checksums
```

### Endpoints Called

```
GET  {IPREP_BASE_URL}/api/v1/feed/ips/checksum
GET  {IPREP_BASE_URL}/api/v1/feed/ips              # only if MD5 differs
GET  {IPREP_BASE_URL}/api/v1/feed/urls/checksum
GET  {IPREP_BASE_URL}/api/v1/feed/urls             # only if MD5 differs
POST {IPREP_BASE_URL}/api/v1/servers/{IPREP_SERVER_ID}/heartbeat
```

### Heartbeat Payload

```json
{
  "ip_md5":         "a1b2c3d4e5f6...",
  "url_md5":        "f6e5d4c3b2a1...",
  "restarted":      true,
  "restart_at":     "2026-03-18T03:47:22Z",
  "ip_count":       487203,
  "url_count":      93441,
  "script_version": "1.0.0",
  "error":          null
}
```

> If the script errors at any step (download failed, validation failed, restart failed), `error` contains the exception message and the heartbeat is still sent so the server appears in the UI with a failed state rather than going dark.

### Behavior Summary

```
1. Fetch IP checksum          → compare to stored MD5
2. If changed: download IP file, validate, atomic replace, store new MD5
3. Fetch URL checksum         → compare to stored MD5
4. If changed: download URL file, validate, atomic replace, store new MD5
5. If any file updated:
     sleep(random(0, IPREP_RESTART_WINDOW) * 60)
     systemctl restart wazuh-manager
     wait for service healthy (poll up to 120s)
6. POST heartbeat (always, even on error)
```

### Safety Checks
- Minimum entry thresholds prevent deploying an accidentally empty or truncated list
- Atomic file replacement (`tmp → rename`) ensures no partial reads by Wazuh
- If Wazuh fails to restart within 120s, the script reports the error but does **not** roll back the file (the new file is valid; the restart issue is a separate operational concern)

---

## Source Registry Schema

`sources.json` — the authoritative source definition file, readable by humans and writable by the admin API.

```json
[
  {
    "id":          "ipsum",
    "name":        "stamparm/ipsum",
    "url":         "https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt",
    "type":        "ip",
    "format":      "plaintext_ip",
    "enabled":     true,
    "ttl_days":    3,
    "description": "Aggregated daily IP blocklist from 30+ sources"
  },
  {
    "id":          "feodo",
    "name":        "Feodo Tracker C2",
    "url":         "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
    "type":        "ip",
    "format":      "plaintext_ip_with_comments",
    "enabled":     true,
    "ttl_days":    7,
    "description": "Botnet C2 server IPs from abuse.ch"
  },
  {
    "id":          "spamhaus_drop",
    "name":        "Spamhaus DROP",
    "url":         "https://www.spamhaus.org/drop/drop.txt",
    "type":        "ip",
    "format":      "spamhaus_drop",
    "enabled":     true,
    "ttl_days":    14,
    "description": "Spamhaus Don't Route Or Peer list (CIDR ranges)"
  },
  {
    "id":          "spamhaus_edrop",
    "name":        "Spamhaus EDROP",
    "url":         "https://www.spamhaus.org/drop/edrop.txt",
    "type":        "ip",
    "format":      "spamhaus_drop",
    "enabled":     true,
    "ttl_days":    14,
    "description": "Spamhaus Extended DROP list"
  },
  {
    "id":          "cins",
    "name":        "CI Army (CINS Score)",
    "url":         "http://cinsscore.com/list/ci-badguys.txt",
    "type":        "ip",
    "format":      "plaintext_ip",
    "enabled":     true,
    "ttl_days":    3,
    "description": "Top scoring attack-source IPs"
  },
  {
    "id":          "urlhaus",
    "name":        "URLhaus Malware URLs",
    "url":         "https://urlhaus.abuse.ch/downloads/text/",
    "type":        "url",
    "format":      "plaintext_url_with_comments",
    "enabled":     true,
    "ttl_days":    3,
    "description": "Active malware distribution URLs from abuse.ch"
  },
  {
    "id":          "openphish",
    "name":        "OpenPhish",
    "url":         "https://openphish.com/feed.txt",
    "type":        "url",
    "format":      "plaintext_url",
    "enabled":     true,
    "ttl_days":    3,
    "description": "Active phishing URLs"
  },
  {
    "id":          "phishtank",
    "name":        "PhishTank",
    "url":         "http://data.phishtank.com/data/online-valid.csv",
    "type":        "url",
    "format":      "phishtank_csv",
    "enabled":     true,
    "ttl_days":    3,
    "description": "Community-verified phishing URLs"
  }
]
```

---

## Database Models

```
WazuhServer
  id               TEXT  PK
  name             TEXT
  ip               TEXT
  current_ip_md5   TEXT
  current_url_md5  TEXT
  last_seen        DATETIME
  last_error       TEXT

Source
  id               TEXT  PK  (matches sources.json id)
  name             TEXT
  url              TEXT
  type             TEXT  (ip | url)
  format           TEXT
  enabled          BOOL
  ttl_days         INT
  last_fetched     DATETIME
  last_md5         TEXT
  last_etag        TEXT
  entry_count      INT

FeedEntry
  id               INT   PK  autoincrement
  value            TEXT       (IP, CIDR, or URL)
  type             TEXT       (ip | url)
  first_seen       DATETIME
  last_seen        DATETIME
  source_ids       TEXT       (comma-separated source ids)

  INDEX (value, type)        -- fast dedup lookups
  INDEX (last_seen)          -- fast expiry queries

FeedFile
  id               INT   PK  autoincrement
  type             TEXT       (ip | url)
  md5              TEXT
  entry_count      INT
  generated_at     DATETIME
  file_path        TEXT

PipelineRun
  id               INT   PK  autoincrement
  started_at       DATETIME
  completed_at     DATETIME
  status           TEXT       (running | completed | partial | failed)
  entries_added    INT
  entries_expired  INT
  entries_total    INT
  sources_fetched  INT
  sources_skipped  INT
  sources_failed   INT
  errors           TEXT       (JSON array of error strings)
```

---

## Network Efficiency Strategy

| Mechanism | Benefit |
|-----------|---------|
| ETag / Last-Modified headers | Skip download if source server reports no change |
| MD5 comparison (fallback) | Skip processing even if headers unavailable |
| Output MD5 gate | CDB file only replaced when content actually changed |
| HTTP gzip compression | ~75% reduction in transfer size on feed downloads |
| Jittered restart window | Distributes 19 Wazuh restarts across a configurable window |
| Pull-based distribution | No server-side credential management; servers pull when ready |
| Heartbeat-based tracking | Central visibility without polling 19 remote hosts |

---

## Technology Stack

| Component | Technology |
|-----------|-----------|
| Backend framework | Flask |
| Database ORM | Flask-SQLAlchemy |
| Database engine | SQLite (upgradeable to PostgreSQL) |
| Scheduler | APScheduler (embedded) |
| HTTP client | requests (with session reuse) |
| Output format | Wazuh CDB (plain text, colon-terminated) |
| Compression | gzip (HTTP Content-Encoding, served natively) |
| Pull script | Python 3 (stdlib only where possible) |
| Admin UI | REST-first; frontend TBD (React or plain JS against this API) |

---

## What Is Being Retired

The original `iprepapp/` application remains untouched on the `main` branch and continues to function as a working reference implementation. It is not deleted, deprecated in place, or modified. The `dev` branch introduces `iprep_ng/` as a parallel application.

| Old Behavior | New Behavior |
|-------------|-------------|
| On-demand IP lookup against upstream APIs | Proactive daily bulk ingest of full datasets |
| 30-day response cache per queried IP | TTL-based entry expiry per source (3–14 days) |
| Results served via UI query | Results distributed as CDB files to Wazuh servers |
| GreyNoise, Spamhaus, AbuseIPDB, VirusTotal drivers | stamparm/ipsum, Feodo, Spamhaus DROP/EDROP, CINS, URLhaus, OpenPhish, PhishTank |
| Jinja2 server-side rendered UI | REST-only API; decoupled frontend |
| Single-server deployment | Central service + 19 Wazuh server pull agents |

---

## Open Questions and Future Considerations

| # | Topic | Notes |
|---|-------|-------|
| 1 | **Authentication** | Pull script and admin API should use API key auth initially; mTLS between pull script and service is the target state for production |
| 2 | **Admin UI frontend** | React SPA or lightweight vanilla JS — to be decided; all data is available via REST |
| 3 | **IPv6** | Excluded from current scope; `sources.json` `format` field allows per-source parser flags when needed |
| 4 | **CIDR expansion** | Wazuh supports CIDR notation natively; no expansion planned unless a source requires it |
| 5 | **PostgreSQL migration** | SQLite is sufficient for this write volume; SQLAlchemy abstraction makes migration straightforward |
| 6 | **Source authentication** | PhishTank requires an API key for higher-rate downloads; field reserved in `sources.json` |
| 7 | **Alerting** | If pipeline fails or a server goes `offline`, no alerting mechanism exists yet — webhook or email hook is a natural next step |
| 8 | **Rollback** | If a bad feed corrupts the output, no rollback to prior FeedFile is implemented; `FeedFile` table retains history to support this |
| 9 | **Wazuh API vs pull script** | If Wazuh's own manager API is preferred over the pull script for CDB updates, the `/feed/` endpoints are compatible — the Wazuh API can pull directly from them |

---

*This document was generated for internal architecture review and is subject to revision based on team feedback.*
