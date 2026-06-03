# ADO Ticket Counter

A Python CLI tool that calls the **Azure DevOps REST API** to count work items grouped by state (Active, Blocked, Closed, Resolved, …) for a given project and board.

---

## Project structure

```
ado-ticket-counter/
├── main.py          # CLI entry point & output formatting
├── ado_client.py    # Azure DevOps REST API client
├── config.py        # Configuration loader (env vars / .env)
├── requirements.txt
├── .env.example     # Template – copy to .env and fill in values
└── README.md
```

---

## Quick start

### 1. Install dependencies

```bash
pip install -r requirements.txt
```

### 2. Configure credentials

```bash
cp .env.example .env
```

Edit `.env` and supply at minimum:

| Variable | Description |
|---|---|
| `ADO_ORG` | Organisation slug from the ADO URL (`dev.azure.com/**org**/...`) |
| `ADO_PROJECT` | Project name |
| `ADO_PAT` | Personal Access Token with **Work Items (Read)** scope |

Create a PAT at `https://dev.azure.com/<org>/_userSettings/tokens`.

You can also authenticate without PAT using Entra OAuth. See Authentication modes below.

### 3. Run

```bash
# Default: ASCII table to stdout
python main.py

# JSON output
python main.py --format json

# CSV output saved to a file
python main.py --format csv --output results.csv

# Break down by work-item type (User Story / Bug / Task …)
python main.py --by-type

# List available boards (useful for discovery)
python main.py --boards

# Validate auth mode and ADO connectivity (no report query)
python main.py --auth-check

# Verbose / debug logging
python main.py -v
```

---

## Optional filters (set in `.env` or as env vars)

| Variable | Description |
|---|---|
| `ADO_WORK_ITEM_TYPES` | Comma-separated types to include (default: `User Story,Bug,Task,Feature,Epic`) |
| `ADO_TEAM` | Team name inside the project (default: project default team) |
| `ADO_ITERATION_PATH` | Restrict to a sprint/iteration, e.g. `MyProject\Sprint 1` |
| `ADO_AREA_PATH` | Restrict to an area, e.g. `MyProject\TeamA` |
| `ADO_MAX_RESULTS` | Max items fetched per query — ADO hard limit is 20 000 (default: `5000`) |
| `ADO_API_VERSION` | API version string (default: `7.1`) |

---

## REST API mode

Start API server:

```bash
uvicorn api:app --host 127.0.0.1 --port 8000
```

Windows note:

- If you see `WinError 10013` when binding `0.0.0.0:8000`, use `127.0.0.1` as shown above.

Endpoints:

| Endpoint | Method | Description |
|---|---|---|
| `/health` | GET | Health check |
| `/startup-check` | GET | Validates auth configuration and ADO connectivity |
| `/boards` | GET | Lists available boards for the requested team |
| `/board-details` | GET | Returns work-item summary for the requested board filters |
| `/tickets-metrics` | GET | Returns Open / Closed / Blocked counts for a date range |
| `/tag-ticket-counts` | GET | Returns ticket counts grouped by requested tags for a date range |
| `/median-first-response-time` | GET | Returns median minutes/hours from ticket creation to first non-creator comment |
| `/median-close-time` | GET | Returns median minutes/hours/days from ticket creation to closure |
| `/open-aging-metrics` | GET | Currently open tickets (not Closed/Resolved/Deleted/Removed) by fixed created-date age buckets |
| `/opened-closed-flow` | GET | Returns opened vs closed ticket counts by week/month with net flow |
| `/tenable/plugins/summary` | GET | Returns aggregated Tenable plugin catalog metrics (24h cache) |
| `/tenable/plugins/refresh` | POST | Starts async plugin catalog refresh; returns job id and progress |
| `/tenable/plugins/jobs/{job_id}` | GET | Poll refresh job status, progress (`page 12/33`), and summary when complete |
| `/slack/feed/summary` | GET | Returns Vulnerability Research feed items (CVE/keyword matches + NVD enrichment, cached) |

API board selection is request-scoped. Pass these query parameters on each request instead of relying on `.env`:

| Query parameter | Description |
|---|---|
| `ADO_ORG` | Organization slug (required for `/tickets-metrics` and `/tag-ticket-counts`) |
| `ADO_PROJECT` | Project name (required for `/tickets-metrics` and `/tag-ticket-counts`) |
| `ADO_TEAM` | Team name inside the project. Empty uses the default team |
| `ADO_ITERATION_PATH` | Optional sprint/iteration filter, e.g. `MyProject\Sprint 1` |
| `ADO_AREA_PATH` | Restrict to an area, e.g. `MyProject\TeamA` |
| `ADO_AREA_PATHS` | Optional repeated/comma-separated area paths to consolidate metrics across multiple scopes |

New endpoint-specific parameters:

| Query parameter | Endpoint | Description |
|---|---|---|
| `startDate` | `/tickets-metrics`, `/tag-ticket-counts` | Required date in `yyyy-MM-dd` format |
| `endDate` | `/tickets-metrics`, `/tag-ticket-counts` | Required date in `yyyy-MM-dd` format |
| `tags` | `/tag-ticket-counts` | Required tag list. Repeat query param (`&tags=A&tags=B`) or comma-separate (`tags=A,B`) |
| `forceRefresh` | `/median-first-response-time`, `/median-close-time` | Optional boolean. `true` bypasses cache and rebuilds snapshot |
| `asOfDate` | `/open-aging-metrics` | Optional snapshot date (`yyyy-MM-dd`). Defaults to today (UTC). Age = `asOfDate` − created date. Buckets: `0-7`, `7-14`, `15-30`, `30-60`, `60+` days. `startDate`/`endDate` are ignored |
| `grain` | `/opened-closed-flow` | Optional `week` or `month`. Defaults to `week` |
| `weekStart` | `/opened-closed-flow` | Optional `monday` or `sunday` for weekly bucketing. Defaults to `monday` |
| `force_refresh` | `/tenable/plugins/summary`, `/tenable/plugins/refresh` | Optional boolean. `true` bypasses the 24h plugin catalog cache |
| `startDate` | `/slack/feed/summary` | Required date in `yyyy-MM-dd` format |
| `endDate` | `/slack/feed/summary` | Required date in `yyyy-MM-dd` format |
| `force_refresh` | `/slack/feed/summary` | Optional boolean. `true` bypasses the Slack message snapshot cache |

Tenable auth settings in `.env`:

- `TENABLE_BASE_URL` (default: `https://cloud.tenable.com`)
- `TENABLE_ACCESS_KEY`
- `TENABLE_SECRET_KEY`
- `TENABLE_TIMEOUT_SECONDS` (default: `30`)

Outbound headers used for Tenable:

- `accept: application/json`
- `X-ApiKeys: accessKey=ACCESS_KEY;secretKey=SECRET_KEY`

Slack + NVD settings in `.env` (Vulnerability Research page):

- `SLACK_BOT_TOKEN` — Bot token with `channels:history` (and `groups:history` for private channels)
- `SLACK_CHANNEL_ID` — Channel ID to read (`C0B3K3065HU` for `#vm-squad-rss-feeds`)
- `SLACK_KEYWORDS` — Comma-separated keyword filters (default includes `critical`, `zero-day`, etc.)
- `SLACK_FEED_CACHE_TTL_MINUTES` (default: `30`)
- `SLACK_HISTORY_LOOKBACK_DAYS` (default: `30`)
- `NVD_TIMEOUT_SECONDS` (default: `15`) — NVD calls are unauthenticated and rate-limited in code (~5 req/30s)

**ACS DV scaling:** `config/spec.dv.yaml` uses `minReplicas: 1` / `maxReplicas: 1` so the SQLite cache and Tenable refresh jobs stay on one pod (suitable for low internal traffic). The UI uses async `POST /tenable/plugins/refresh` + job polling; nginx proxy timeout is 300s. After API deploy, CI triggers a non-blocking catalog warm-up via the same refresh endpoint.

State grouping for `/remediation-support-metrics`:

- `open`: states `New` and `Active`
- `blocked`: state `Blocked`
- `closed`: states `Closed`, `Done`, `Removed`, `Resolved`

Example:

```bash
curl "http://localhost:8000/health"
curl "http://localhost:8000/startup-check"
curl "http://localhost:8000/boards?ADO_TEAM=My%20Team"
curl "http://localhost:8000/board-details?by_type=true&ADO_TEAM=My%20Team&ADO_ITERATION_PATH=MyProject%5CSprint%201&ADO_AREA_PATH=MyProject%5CTeamA"
curl "http://localhost:8000/remediation-support-metrics?startDate=2026-04-01&endDate=2026-04-30&ADO_ORG=geico&ADO_PROJECT=Vulnerability%20Management&ADO_TEAM=VM%20Team&ADO_AREA_PATH=Vulnerability%20Management%5CExceptions"
curl "http://localhost:8000/tag-ticket-counts?startDate=2026-04-01&endDate=2026-04-30&ADO_ORG=geico&ADO_PROJECT=Vulnerability%20Management&ADO_TEAM=VM%20Team&ADO_AREA_PATH=Vulnerability%20Management%5CExceptions&tags=False%20Positive&tags=Reported%20False%20Positive"
curl "http://localhost:8000/median-first-response-time?startDate=2026-04-01&endDate=2026-04-30&ADO_ORG=geico&ADO_PROJECT=Vulnerability%20Management&ADO_AREA_PATH=Vulnerability%20Management%5CExceptions"
curl "http://localhost:8000/median-close-time?startDate=2026-04-01&endDate=2026-04-30&ADO_ORG=geico&ADO_PROJECT=Vulnerability%20Management&ADO_AREA_PATH=Vulnerability%20Management%5CExceptions"
curl "http://localhost:8000/open-aging-metrics?ADO_ORG=geico&ADO_PROJECT=Vulnerability%20Management&ADO_AREA_PATH=Vulnerability%20Management%5CExceptions"
curl "http://localhost:8000/opened-closed-flow?startDate=2026-04-01&endDate=2026-04-30&ADO_ORG=geico&ADO_PROJECT=Vulnerability%20Management&ADO_AREA_PATH=Vulnerability%20Management%5CExceptions&grain=week&weekStart=monday"
curl "http://localhost:8000/tenable/plugins/summary"
curl "http://localhost:8000/slack/feed/summary?startDate=2026-05-01&endDate=2026-05-31"
```

### Median endpoint response examples

`GET /median-first-response-time`

```json
{
  "organization": "geico",
  "project": "Vulnerability Management",
  "team": "Vulnerability Management Team",
  "iteration_path": "",
  "area_path": "Vulnerability Management\\Exceptions",
  "start_date": "2026-04-01",
  "end_date": "2026-04-30",
  "population_rule": "created_in_range",
  "tickets_in_scope": 312,
  "tickets_with_qualifying_response": 241,
  "tickets_without_qualifying_response": 71,
  "median_minutes": 185.5,
  "median_hours": 3.09,
  "result_truncated": false,
  "cache": {
    "snapshot_id": "b6c2...e9",
    "hit": true,
    "built_at_utc": "2026-05-08T10:21:03Z",
    "expires_at_utc": "2026-05-08T10:31:03Z"
  },
  "metric_cache": {
    "hit": true,
    "computed_at_utc": "2026-05-08T10:21:05Z"
  }
}
```

`GET /median-close-time`

```json
{
  "organization": "geico",
  "project": "Vulnerability Management",
  "team": "Vulnerability Management Team",
  "iteration_path": "",
  "area_path": "Vulnerability Management\\Exceptions",
  "start_date": "2026-04-01",
  "end_date": "2026-04-30",
  "population_rule": "created_in_range",
  "tickets_in_scope": 312,
  "tickets_closed_with_valid_duration": 198,
  "tickets_not_closed_or_invalid_duration": 114,
  "median_minutes": 4320,
  "median_hours": 72,
  "median_days": 3,
  "result_truncated": false,
  "cache": {
    "snapshot_id": "b6c2...e9",
    "hit": true,
    "built_at_utc": "2026-05-08T10:21:03Z",
    "expires_at_utc": "2026-05-08T10:31:03Z"
  },
  "metric_cache": {
    "hit": true,
    "computed_at_utc": "2026-05-08T10:21:06Z"
  }
}
```

### Cache behavior for median endpoints

- Shared snapshot cache: both median endpoints use the same snapshot key built from org/project/area/iteration/date range.
- Snapshot cache hit (`cache.hit=true`) means ticket and comment metadata was reused.
- Optional precomputed metric result cache (`metric_cache.hit=true`) means the full metric payload was reused for the same snapshot.
- Set `forceRefresh=true` to bypass both caches and rebuild from Azure DevOps.

Cache-related `.env` settings:

- `CACHE_DB_PATH`: SQLite file path for cached snapshots and metric payloads
- `CACHE_TTL_RECENT_MINUTES`: TTL for ranges ending today/yesterday
- `CACHE_TTL_HISTORICAL_MINUTES`: TTL for older ranges
- `CACHE_USE_PRECOMPUTED_METRICS`: enable/disable precomputed metric payload cache

---

## Example output

### `--format table` (default)

```
+---------------+-------+------------+
| State         | Count | % of Total |
+---------------+-------+------------+
| Active        |    42 |      46.2% |
| Resolved      |    25 |      27.5% |
| Closed        |    18 |      19.8% |
| New           |     4 |       4.4% |
| Blocked       |     2 |       2.2% |
+---------------+-------+------------+
| TOTAL         |    91 |     100.0% |
+---------------+-------+------------+
```

### `--format json`

```json
{
  "total": 91,
  "by_state": {
    "Active": 42,
    "Resolved": 25,
    "Closed": 18,
    "New": 4,
    "Blocked": 2
  }
}
```

### `--by-type --format table`

```
+----------+------------+-----+------+---------+-------+
| State    | User Story | Bug | Task | Feature | Total |
+----------+------------+-----+------+---------+-------+
| Active   |         20 |  12 |    8 |       2 |    42 |
| Resolved |         15 |   7 |    3 |       0 |    25 |
| ...      |        ... | ... |  ... |     ... |   ... |
+----------+------------+-----+------+---------+-------+
| TOTAL    |         xx |  xx |   xx |      xx |    91 |
+----------+------------+-----+------+---------+-------+
```

---

## Authentication note

The tool supports three authentication modes:

| Mode | `ADO_AUTH_MODE` | Use case |
|---|---|---|
| PAT | `pat` (default) | Quick local setup |
| Static bearer token | `bearer_token` | You already obtain OAuth token elsewhere |
| Entra OAuth (client credentials) | `entra_client_secret` | Service-to-service production setup |

### PAT mode (default)

Set:

- `ADO_AUTH_MODE=pat`
- `ADO_PAT=<your_pat>`

### Static bearer token mode

Set:

- `ADO_AUTH_MODE=bearer_token`
- `ADO_BEARER_TOKEN=<oauth_access_token>`

### Entra OAuth client credentials mode

Set:

- `ADO_AUTH_MODE=entra_client_secret`
- `ENTRA_TENANT_ID=<tenant_id>`
- `ENTRA_CLIENT_ID=<app_registration_client_id>`
- `ENTRA_CLIENT_SECRET=<client_secret>`

Optional:

- `ADO_RESOURCE_APP_ID=499b84ac-1321-427f-aa17-267ca6975798`

In this mode, the app uses Entra to acquire an access token for Azure DevOps and sends it as `Authorization: Bearer <token>`.

### Startup check

Run a quick validation to verify:

- active auth mode configuration
- token acquisition (for Entra mode)
- ADO project API connectivity

```bash
python main.py --auth-check
```

For PAT mode, the PAT is never written to disk by this tool — it lives only in environment variables / the `.env` file.

> **Important:** Keep your `.env` file out of source control. It is already in `.gitignore` by convention — add it manually if your repo does not already ignore it.

---

## Required PAT scopes

| Scope | Permission |
|---|---|
| Work Items | Read |

No write permissions are needed.
