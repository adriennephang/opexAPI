# Vulnerability Management OpEx Dashboard — Functional Guide

Audience: product owners, operations leads, and analysts who use the dashboard day to day.

---

## Purpose

The **Vulnerability Management OpEx Dashboard** is an internal web application that helps the VM team monitor operational metrics from **Azure DevOps (ADO)** work items and vulnerability intelligence from **Tenable**. It replaces manual WIQL exports and ad-hoc spreadsheets with live charts and tables for remediation support, risk/exception tracking, false-positive review, and plugin-catalog insights.

**URL (DV):** `https://vm-cs-opex.cloud.geico.net`

---

## Who uses it

- Vulnerability Management team members (~20 users)
- Low daily traffic; intended for periodic operational review, not public or customer-facing use

---

## Navigation

| Page | What it shows |
|------|----------------|
| **Remediation Support** | Default home. Ticket flow and aging for the remediation support queue (and similar boards). |
| **Risk Acceptance/Exceptions** | Metrics for Risk Acceptance and Exceptions area paths. |
| **False Positives** | False-positive tag volumes and ticket details. |
| **Vulnerability Research** | CVE and keyword matches from the `#vm-squad-rss-feeds` Slack channel, enriched with NVD severity data. |
| **Tenable** | Aggregated Tenable plugin catalog statistics (refreshed at most once per 24 hours). |

---

## Date range control

Most ADO pages share a **reporting date range** bar at the top:

1. Choose a **preset** (Last 7 / 15 / 30 days, Last 6 months, Last 1 year).
2. Or click **Use custom dates**, set **From** / **To**, then **Fetch**.

Panels below the control refresh when you change the range and fetch. **Open ticket aging** is a snapshot of currently open tickets and does not depend on the date-range picker.

---

## Remediation Support

Board: **Remediation Support** (Vulnerability Remediation Support Queue area path).

| Panel | What you learn |
|-------|----------------|
| **Tickets by Tag — Opened & Closed** | Activity in the range by ADO tag (e.g. False Positive, remediation tags). Opened = created in range; Closed = closed/resolved in range. |
| **Status of Tickets Created in Selected Range** | Breakdown of tickets *created* in the range by state (New, Active, Blocked, Backlog, Closed/Resolved). |
| **Opened vs Closed Flow** | Time series of opened and closed tickets (week or month grain). |
| **Open Ticket Aging** | How long open tickets have been open, by age bucket and board column. |
| **Median First Response Time** | Typical time until first team response (New→Active or first non-creator comment). |
| **Median Close Time** | Typical time from creation to closure for tickets created in the range. |

---

## Risk Acceptance / Exceptions

Boards whose names include **Risk Acceptance** or **Exceptions**.

| Panel | What you learn |
|-------|----------------|
| **Board snapshot by work item type** | Opened/closed style activity split by type. |
| **Created in range by type** | Tickets created in the range, grouped by type. |
| **Median close time** | Time to complete for tickets created in the range. |
| **Open ticket aging** | Age distribution of open tickets. |
| **Opened vs closed flow** | Opened and closed trends over time. |

---

## False Positives

Tracks tickets tagged with configured false-positive labels (e.g. **False Positive**, **Reported False Positive**, **Negative False Positive**).

| Feature | What you learn |
|---------|----------------|
| **Tag summary cards** | Count of tickets per tag in the selected date range. Click a card to drill into that tag. |
| **Ticket table** | Title, ADO link, created/closed dates, state, assignee, requestor, description. |
| **Sortable columns** | Click a column header to sort ascending or descending. |

---

## Tenable

Summarizes the full Tenable plugin catalog (~300k+ checks). Data is cached on the server for **24 hours**.

| Panel | What you learn |
|-------|----------------|
| **Exploitability indicator** | Plugins with public exploit, malware, or Metasploit associations. |
| **Attack vector distribution** | Counts by CVSS access vector (Network, Local, Adjacent, Unknown, etc.). |
| **High-profile vulnerabilities** | Plugins flagged *in the news* with CVE references. |
| **Unsupported vulnerabilities** | Plugins targeting vendor-unsupported software. |
| **Top affected platforms** | Most common platforms from CPE data. |

**First load after cache expiry** can take several minutes. The page shows download progress (e.g. catalog page 12 of 33). After that, loads are fast until the next daily refresh.

---

## Vulnerability Research

Reads the **`#vm-squad-rss-feeds`** Slack channel for VM-relevant messages. The server extracts **CVE IDs** and matches **keywords** (for example *critical*, *zero-day*), enriches CVEs from the **NVD** API, and caches Slack messages for about **30 minutes**.

| Feature | What you learn |
|---------|----------------|
| **Date range** | Same preset/custom range control as other ADO pages (default Last 7 days). |
| **Message table** | Posted time, snippet, CVE badges with severity/CVSS, matched keywords, link to open the Slack message. |
| **Sortable columns** | Sort by posted date, message text, or top CVE severity. |
| **Cache banner** | Indicates when results came from server cache vs a fresh Slack pull. |

Messages with no CVE and no keyword match are omitted. Requires `SLACK_BOT_TOKEN` and `SLACK_CHANNEL_ID` on the API (see technical guide).

---

## Board configuration

Which ADO area paths and tags appear on each page is defined in **`boards.config.json`** (shipped with the UI build). Typical boards:

- Remediation Support  
- Exceptions  
- Risk Acceptance  

False-positive tags are listed under `falsePositiveMetrics`. Changes require a UI redeploy.

---

## Data sources and freshness

| Source | Content |
|--------|---------|
| **Azure DevOps** | Work items, states, tags, dates, comments (for response-time metrics). |
| **Tenable.io** | Plugin catalog attributes used for aggregate panels. |
| **Slack + NVD** | `#vm-squad-rss-feeds` channel messages (Vulnerability Research); CVE metadata from NVD. |

ADO metrics are cached briefly on the server (about 10 minutes for recent ranges, 24 hours for older ranges). Tenable data is cached for 24 hours. Slack message snapshots are cached for about 30 minutes; NVD CVE lookups for 24 hours.

---

## Limitations

- **Internal only** — requires corporate network and appropriate ADO/Tenable access via the backend.
- **Single API instance (DV)** — brief unavailability possible during deployments.
- **Tenable refresh** — one full catalog download per day under normal use; manual refresh on the Tenable page triggers a new job if cache expired.

---

## Related documentation

- Technical architecture, deployment, and APIs: [OPEX_DASHBOARD_TECHNICAL.md](./OPEX_DASHBOARD_TECHNICAL.md)
- API endpoint reference: `README.md` in `vm-cs-opex-api`

---

*Functional guide — DV environment, May 2026.*
