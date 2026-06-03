# Vulnerability Management OpEx Dashboard — Technical Guide

Audience: engineers deploying, integrating, or extending the dashboard.

---

## Repositories

| Repository | Role |
|------------|------|
| `vm-cs-opex-api` | FastAPI backend, ACS API component spec, API CI/CD |
| `vm-cs-opex-dashboard` | React UI, nginx config, ACS UI component spec, UI CI/CD |

---

## Architecture

```
Browser
   │
   ▼
UI (nginx :8080)  ── /api/ado/* ──►  API (FastAPI/uvicorn :8000)
   │                                      │
   │                                      ├── Azure DevOps REST API
   │                                      └── Tenable.io API
   │
   └── Static React assets (Vite build)
```

- **UI** serves the React app and reverse-proxies `/api/ado/` to the API (`nginx.conf` → `vm-cs-opex-api-dv.cloud.geico.net`).
- **API** runs WIQL and work-item batch calls, aggregates metrics, caches in SQLite, and paginates the Tenable plugin catalog.
- **Board scope** comes from `public/boards.config.json` in the UI; ADO org/project and secrets come from API environment/Vault.

---

## Technology stack

### Frontend (`vm-cs-opex-dashboard`)

| Layer | Technology |
|-------|------------|
| Language | TypeScript |
| Framework | React 19 |
| Routing | React Router 7 |
| Build | Vite 8 |
| Charts | Recharts 3 |
| Design system | GEICO Hue (`@gds/web-components`) |
| Runtime | nginx (Alpine) serving `dist/` |

Styling: `dashboard-template.css` (design tokens), `dashboard.css`, page-specific CSS. **Light/dark mode:** `prefers-color-scheme: dark` overrides design tokens; form controls use `--dash-control-*` variables for readable selects and date pickers in both themes.

### Backend (`vm-cs-opex-api`)

| Layer | Technology |
|-------|------------|
| Language | Python 3.12 |
| Web framework | FastAPI |
| ASGI server | uvicorn |
| HTTP client | `requests` |
| Auth | ADO PAT; optional Entra OAuth via `msal` |
| Config | `python-dotenv` (local), env vars (ACS) |
| Cache | SQLite (`snapshot_cache`, `tenable_plugins`) |

---

## Infrastructure and deployment (DV)

### Platform

**GEICO ACS** — Knative HTTP serverless:

| Setting | Value |
|---------|--------|
| Classification | `service.serverless.knative.http` |
| Network zone | `st` |
| PATH system entry ID | `d18uk83iju09r363nc00` |
| Product tag | `vulnerability-management` |
| PCI | `isPCI: false` |

### Components

| Component | ACS name | Domain | Port |
|-----------|----------|--------|------|
| API | `vm-cs-opex-api` | `vm-cs-opex-api.cloud.geico.net` | 8000 |
| UI | `vm-cs-opex-ui` | `vm-cs-opex.cloud.geico.net` | 8080 |

**Scaling:** `minReplicas: 1`, `maxReplicas: 1` (SQLite cache + Tenable async jobs on one pod).

**API resources:** 512Mi request / 2Gi limit; 250m CPU request / **500m CPU limit**.

**Timeouts:** ACS `requestTimeoutSeconds: 300`; UI nginx proxy read/send: 300s.

**Storage:** API `emptyDir` at `/data/cache` (500Mi) — `CACHE_DB_PATH=/data/cache/ado_metrics_cache.sqlite3`.

### CI/CD

Push to **`development`** → GitHub Actions:

1. Docker build → JFrog Artifactory (`.../vmt-automation/`)
2. ACS spec/metadata publish
3. `pv-cicdaction-passdeployment@v8` → ACS **dv** (east)

API workflow may POST `/tenable/plugins/refresh` after deploy (cache warm-up, non-blocking).

UI Docker build uses BuildKit secret `ADO_PAT` for `@gds/*` npm from Azure Artifacts.

### Images

- `.../vmt-automation/vm-cs-opex-api` — base `geico-python:3.12-slim-bullseye` + GEICO/Zscaler CAs
- `.../vmt-automation/vm-cs-opex-ui` — multi-stage Node build + nginx

Component specs: `config/spec.dv.yaml` in each repo.

---

## Secrets management

Secrets are **not** in git or images. Runtime injection via **HashiCorp Vault** on the API component.

| Setting | Value |
|---------|--------|
| Vault | `https://vltoss-vault-np1.geico.net` |
| Role | `vr_vmt-operations-np` |
| Path | `ve_vmt-operations-np/data/vmt_cs_secrets` |
| K8s SA | `vmt-kube-svc` |
| Inject file | `/vault/secrets/config` |

Startup: `. /vault/secrets/config && exec uvicorn api:app ...`

| Vault key | Env var | Use |
|-----------|---------|-----|
| `ADO_PAT` | `ADO_PAT` | ADO PAT |
| `ADO_BEARER_TOKEN` | `ADO_BEARER_TOKEN` | Optional bearer auth |
| `ENTRA_TENANT_ID` | `ENTRA_TENANT_ID` | Entra OAuth |
| `ENTRA_CLIENT_ID` | `ENTRA_CLIENT_ID` | Entra OAuth |
| `ENTRA_CLIENT_SECRET` | `ENTRA_CLIENT_SECRET` | Entra OAuth |
| `TENABLE_API_ACCESS_KEY` | `TENABLE_ACCESS_KEY` | Tenable API |
| `TENABLE_API_SECRET_KEY` | `TENABLE_SECRET_KEY` | Tenable API |
| `SLACK_BOT_TOKEN` | `SLACK_BOT_TOKEN` | Slack Web API (Vulnerability Research) |

Non-secrets (org, project, cache TTLs, Tenable URL, `SLACK_CHANNEL_ID` (`C0B3K3065HU` / `#vm-squad-rss-feeds`), `SLACK_KEYWORDS`) are plain env in `config/spec.dv.yaml`.

**UI:** No runtime secrets. `ADO_PAT` in CI is build-time only for Hue packages. Optional `VITE_API_AUTH_TOKEN` for local dev proxy.

---

## API endpoints

| Method | Path | Description |
|--------|------|-------------|
| GET | `/health` | Liveness |
| GET | `/startup-check` | ADO connectivity |
| GET | `/tickets-metrics` | Open/closed/blocked counts |
| GET | `/tag-ticket-counts` | Counts by tag |
| GET | `/tag-tickets` | Tickets for one tag |
| GET | `/median-first-response-time` | Median first response |
| GET | `/median-close-time` | Median close time |
| GET | `/open-aging-metrics` | Open ticket aging |
| GET | `/opened-closed-flow` | Opened/closed series |
| GET | `/state-snapshot-series` | State snapshot series |
| GET | `/tenable/plugins/summary` | Tenable aggregates (cached) |
| POST | `/tenable/plugins/refresh` | Start async catalog refresh |
| GET | `/tenable/plugins/jobs/{job_id}` | Poll refresh job |
| GET | `/slack/feed/summary` | Vulnerability Research feed (CVE/keyword + NVD enrichment) |

ADO scope (`ADO_ORG`, `ADO_PROJECT`, `ADO_TEAM`, `ADO_AREA_PATH`, dates) is passed as **query parameters** per request.

**Slack feed query params:** `startDate`, `endDate` (required), `force_refresh` (optional boolean).

---

## Caching

| Data | Storage | TTL |
|------|---------|-----|
| ADO snapshots & derived metrics | SQLite `/data/cache` | ~10 min (recent) / 24 h (historical) |
| Tenable plugin catalog | Same DB | 24 hours |
| Slack message snapshot | Same DB | 30 minutes (configurable) |
| NVD CVE enrichment | Same DB | 24 hours |

Tenable refresh: paginated download (~10k plugins/page), job table with progress, client polling. Cache-hit refresh does not insert job rows; job retention capped at 25 rows.

Slack feed: `conversations.history` paginated pull (lookback default 30 days), relevance filter (CVE regex or keyword list), synchronous NVD enrichment per unique CVE.

Tenable plugin refresh jobs: `pending` / `running` / `aggregating` jobs with no `updated_at` change for `TENABLE_REFRESH_JOB_STALE_MINUTES` (default 30) are marked `failed` on poll or when starting a new job. `force_refresh=true` supersedes any in-flight job and starts a new one.

---

## Local development

### API

```bash
pip install -r requirements.txt
cp .env.example .env
uvicorn api:app --host 0.0.0.0 --port 8000
```

### UI

```bash
npm ci
npm run dev
```

Edit `public/boards.config.json` for board scopes. Vite proxies `/api/ado` to the API.

---

## Operational notes

- Single API replica keeps SQLite and Tenable jobs consistent; deploys may cause short blips.
- API `limits.cpu: 500m` fits DV namespace CPU quota.
- Tenable plugins without `cvss_vector.AccessVector` count as **Unknown** in attack-vector charts.
- UI nginx timeout 300s avoids 504s on long Tenable refreshes.
- **Vulnerability Research deploy checklist:** add `SLACK_BOT_TOKEN` to Vault; confirm `SLACK_CHANNEL_ID` is `C0B3K3065HU` (`#vm-squad-rss-feeds`) in `config/spec.dv.yaml`; invite Slack bot to channel; redeploy API then UI; confirm egress to `slack.com` and `services.nvd.nist.gov`.

---

## Related documentation

- Functional guide (panels, usage): [OPEX_DASHBOARD_FUNCTIONAL.md](./OPEX_DASHBOARD_FUNCTIONAL.md)
- API README: endpoint parameters and curl examples
- ACS: [GEICO ACS configure how-to](https://docs.geico.net/docs/geico-private/platform-user-docs/docs/acs/how-to-guides/configure)

---

*Technical guide — DV environment, May 2026.*
