"""
Configuration loader for ADO Ticket Counter.
Values are read from environment variables or a .env file.
"""
import os
from dotenv import load_dotenv

load_dotenv()

# ── Required ─────────────────────────────────────────────────────────────────
ADO_ORG         = os.getenv("ADO_ORG", "")            # e.g. "mycompany"
ADO_PROJECT     = os.getenv("ADO_PROJECT", "")        # e.g. "MyProject"
ADO_PAT         = os.getenv("ADO_PAT", "")            # Personal Access Token

# ADO auth mode:
# - pat:                 Azure DevOps PAT (default)
# - bearer_token:        Use pre-acquired OAuth access token from ADO_BEARER_TOKEN
# - entra_client_secret: Acquire OAuth token using Entra app credentials
ADO_AUTH_MODE = os.getenv("ADO_AUTH_MODE", "pat").strip().lower()

# Used when ADO_AUTH_MODE=bearer_token
ADO_BEARER_TOKEN = os.getenv("ADO_BEARER_TOKEN", "")

# Used when ADO_AUTH_MODE=entra_client_secret
ENTRA_TENANT_ID = os.getenv("ENTRA_TENANT_ID", "")
ENTRA_CLIENT_ID = os.getenv("ENTRA_CLIENT_ID", "")
ENTRA_CLIENT_SECRET = os.getenv("ENTRA_CLIENT_SECRET", "")

# Azure DevOps resource app ID for OAuth scope
ADO_RESOURCE_APP_ID = os.getenv(
    "ADO_RESOURCE_APP_ID",
    "499b84ac-1321-427f-aa17-267ca6975798",
)

# ── Optional ─────────────────────────────────────────────────────────────────
# Comma-separated list of work item types to include.
# Leave empty to include ALL types tracked on the board.
ADO_WORK_ITEM_TYPES = os.getenv(
    "ADO_WORK_ITEM_TYPES",
    "User Story,Bug,Task,Feature,Epic"
)

# Team name inside the project (leave empty to use the default team)
ADO_TEAM = os.getenv("ADO_TEAM", "")

# Iteration path filter (e.g. "MyProject\\Sprint 1"). Leave empty for all.
ADO_ITERATION_PATH = os.getenv("ADO_ITERATION_PATH", "")

# Area path filter (e.g. "MyProject\\TeamA"). Leave empty for all.
ADO_AREA_PATH = os.getenv("ADO_AREA_PATH", "")

# Maximum number of work items returned by a single WIQL query (ADO max = 20000)
ADO_MAX_RESULTS = int(os.getenv("ADO_MAX_RESULTS", "5000"))

# API version
ADO_API_VERSION = os.getenv("ADO_API_VERSION", "7.1")

# TLS/SSL verification for outbound Azure DevOps requests.
# Keep verify enabled by default. For corporate TLS interception, set ADO_CA_BUNDLE
# to a PEM file containing your corporate root/intermediate certificates.
ADO_SSL_VERIFY = os.getenv("ADO_SSL_VERIFY", "true").strip().lower() not in {
    "0",
    "false",
    "no",
    "off",
}
ADO_CA_BUNDLE = os.getenv("ADO_CA_BUNDLE", "").strip()

# Tenable API settings.
TENABLE_BASE_URL = os.getenv("TENABLE_BASE_URL", "https://cloud.tenable.com").strip().rstrip("/")
TENABLE_ACCESS_KEY = os.getenv("TENABLE_ACCESS_KEY", "").strip()
TENABLE_SECRET_KEY = os.getenv("TENABLE_SECRET_KEY", "").strip()
TENABLE_TIMEOUT_SECONDS = float(os.getenv("TENABLE_TIMEOUT_SECONDS", "30").strip())
TENABLE_PLUGIN_CACHE_TTL_HOURS = int(os.getenv("TENABLE_PLUGIN_CACHE_TTL_HOURS", "24").strip())
TENABLE_REFRESH_JOB_STALE_MINUTES = int(
    os.getenv("TENABLE_REFRESH_JOB_STALE_MINUTES", "30").strip()
)

# Slack feed settings (Vulnerability Research page — #vm-squad-rss-feeds).
SLACK_BOT_TOKEN = os.getenv("SLACK_BOT_TOKEN", "").strip()
SLACK_CHANNEL_ID = os.getenv("SLACK_CHANNEL_ID", "").strip()
SLACK_KEYWORDS = os.getenv(
    "SLACK_KEYWORDS",
    "critical,zero-day,actively exploited,emergency,ransomware",
).strip()
SLACK_FEED_CACHE_TTL_MINUTES = int(os.getenv("SLACK_FEED_CACHE_TTL_MINUTES", "30").strip())
SLACK_HISTORY_LOOKBACK_DAYS = int(os.getenv("SLACK_HISTORY_LOOKBACK_DAYS", "30").strip())
SLACK_TIMEOUT_SECONDS = float(os.getenv("SLACK_TIMEOUT_SECONDS", "30").strip())

# NVD CVE enrichment (Slack feed).
NVD_BASE_URL = os.getenv(
    "NVD_BASE_URL", "https://services.nvd.nist.gov/rest/json/cves/2.0"
).strip().rstrip("/")
NVD_TIMEOUT_SECONDS = float(os.getenv("NVD_TIMEOUT_SECONDS", "15").strip())
CVE_ENRICHMENT_CACHE_TTL_HOURS = int(os.getenv("CVE_ENRICHMENT_CACHE_TTL_HOURS", "24").strip())

# Snapshot cache settings for derived metrics.
CACHE_DB_PATH = os.getenv("CACHE_DB_PATH", ".cache/ado_metrics_cache.sqlite3").strip()
CACHE_TTL_RECENT_MINUTES = int(os.getenv("CACHE_TTL_RECENT_MINUTES", "10"))
CACHE_TTL_HISTORICAL_MINUTES = int(os.getenv("CACHE_TTL_HISTORICAL_MINUTES", "1440"))
CACHE_USE_PRECOMPUTED_METRICS = os.getenv(
    "CACHE_USE_PRECOMPUTED_METRICS", "true"
).strip().lower() not in {"0", "false", "no", "off"}

# Per-ticket ADO enrichment (/updates, /comments) during snapshot builds.
# 0 = no cap (not recommended for large scopes). Used by median-first-response snapshots.
SNAPSHOT_MAX_ENRICHMENT_ITEMS = int(os.getenv("SNAPSHOT_MAX_ENRICHMENT_ITEMS", "500"))
SNAPSHOT_ENRICHMENT_MAX_WORKERS = int(os.getenv("SNAPSHOT_ENRICHMENT_MAX_WORKERS", "5"))


def validate(require_project_context: bool = True):
    """Raise ValueError if required settings are missing."""
    missing: list[str] = []
    if require_project_context:
        missing.extend(
            [
                k
                for k, v in {
                    "ADO_ORG": ADO_ORG,
                    "ADO_PROJECT": ADO_PROJECT,
                }.items()
                if not v
            ]
        )

    if ADO_AUTH_MODE not in {"pat", "bearer_token", "entra_client_secret"}:
        raise ValueError(
            "Invalid ADO_AUTH_MODE. Use one of: pat, bearer_token, entra_client_secret."
        )

    if ADO_AUTH_MODE == "pat" and not ADO_PAT:
        missing.append("ADO_PAT")

    if ADO_AUTH_MODE == "bearer_token" and not ADO_BEARER_TOKEN:
        missing.append("ADO_BEARER_TOKEN")

    if ADO_AUTH_MODE == "entra_client_secret":
        oauth_missing = [
            k
            for k, v in {
                "ENTRA_TENANT_ID": ENTRA_TENANT_ID,
                "ENTRA_CLIENT_ID": ENTRA_CLIENT_ID,
                "ENTRA_CLIENT_SECRET": ENTRA_CLIENT_SECRET,
            }.items()
            if not v
        ]
        missing.extend(oauth_missing)

    if missing:
        raise ValueError(
            f"Missing required environment variables: {', '.join(missing)}. "
            "Copy .env.example to .env and fill in the values."
        )

    if ADO_CA_BUNDLE and not os.path.exists(ADO_CA_BUNDLE):
        raise ValueError(
            f"ADO_CA_BUNDLE file not found: {ADO_CA_BUNDLE}. "
            "Provide a valid PEM certificate bundle path."
        )

    if CACHE_TTL_RECENT_MINUTES <= 0 or CACHE_TTL_HISTORICAL_MINUTES <= 0:
        raise ValueError(
            "CACHE_TTL_RECENT_MINUTES and CACHE_TTL_HISTORICAL_MINUTES must be positive integers."
        )

    if TENABLE_TIMEOUT_SECONDS <= 0:
        raise ValueError("TENABLE_TIMEOUT_SECONDS must be a positive number.")

    if SNAPSHOT_MAX_ENRICHMENT_ITEMS < 0:
        raise ValueError("SNAPSHOT_MAX_ENRICHMENT_ITEMS must be >= 0 (0 means no cap).")

    if SNAPSHOT_ENRICHMENT_MAX_WORKERS <= 0:
        raise ValueError("SNAPSHOT_ENRICHMENT_MAX_WORKERS must be a positive integer.")
