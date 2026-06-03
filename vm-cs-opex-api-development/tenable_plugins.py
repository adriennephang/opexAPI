"""Fetch, cache, and aggregate Tenable plugin catalog data."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
import json
import os
import sqlite3
import threading
import time
import uuid
from typing import Any, Callable

import requests

import config

TENABLE_PLUGINS_CACHE_KEY = "tenable:plugins:full"
TOP_PLATFORM_LIMIT = 15

_MAX_RATE_LIMIT_ATTEMPTS = 4
_INITIAL_BACKOFF_SECONDS = 2.0
_MAX_BACKOFF_SECONDS = 30.0

JOB_STATUS_PENDING = "pending"
JOB_STATUS_RUNNING = "running"
JOB_STATUS_AGGREGATING = "aggregating"
JOB_STATUS_COMPLETED = "completed"
JOB_STATUS_FAILED = "failed"

_ACTIVE_JOB_STATUSES = (
    JOB_STATUS_PENDING,
    JOB_STATUS_RUNNING,
    JOB_STATUS_AGGREGATING,
)

ProgressCallback = Callable[[int, int | None, int], None]
FetchPluginsFn = Callable[..., list[dict[str, Any]]]

_job_lock = threading.Lock()

_MAX_JOB_ROWS = 25


def _connect(db_path: str) -> sqlite3.Connection:
    parent = os.path.dirname(db_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: str) -> None:
    conn = _connect(db_path)
    try:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS tenable_plugin_catalog (
              cache_key TEXT PRIMARY KEY,
              fetched_at_utc TEXT NOT NULL,
              expires_at_utc TEXT NOT NULL,
              plugin_count INTEGER NOT NULL,
              payload_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS tenable_plugin_refresh_job (
              job_id TEXT PRIMARY KEY,
              status TEXT NOT NULL,
              progress_page INTEGER,
              progress_total_pages INTEGER,
              progress_plugins_loaded INTEGER,
              progress_label TEXT NOT NULL DEFAULT '',
              error_message TEXT,
              result_json TEXT,
              created_at_utc TEXT NOT NULL,
              updated_at_utc TEXT NOT NULL
            );
            """
        )
        conn.commit()
    finally:
        conn.close()


def now_utc() -> datetime:
    return datetime.now(UTC)


def _iso_z(dt: datetime) -> str:
    return dt.isoformat().replace("+00:00", "Z")


def _parse_iso_z(raw: str) -> datetime | None:
    text = (raw or "").strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _bool(value: Any) -> bool:
    return bool(value) if value is not None else False


def _normalize_plugin(raw: dict[str, Any]) -> dict[str, Any]:
    attrs = raw.get("attributes")
    if not isinstance(attrs, dict):
        attrs = {}

    cve_raw = attrs.get("cve")
    cves: list[str] = []
    if isinstance(cve_raw, list):
        cves = [str(item).strip() for item in cve_raw if str(item).strip()]

    cpe_raw = attrs.get("cpe")
    cpes: list[str] = []
    if isinstance(cpe_raw, list):
        cpes = [str(item).strip() for item in cpe_raw if str(item).strip()]

    cvss_vector = attrs.get("cvss_vector")
    access_vector = ""
    if isinstance(cvss_vector, dict):
        access_vector = str(cvss_vector.get("AccessVector") or "").strip()

    return {
        "id": int(raw.get("id") or 0),
        "name": str(raw.get("name") or "").strip(),
        "in_the_news": _bool(attrs.get("in_the_news")),
        "exploit_available": _bool(attrs.get("exploit_available")),
        "exploited_by_malware": _bool(attrs.get("exploited_by_malware")),
        "exploit_framework_metasploit": _bool(attrs.get("exploit_framework_metasploit")),
        "unsupported_by_vendor": _bool(attrs.get("unsupported_by_vendor")),
        "cpe": cpes,
        "access_vector": access_vector,
        "risk_factor": str(attrs.get("risk_factor") or "").strip(),
        "cves": cves,
    }


def _platform_label_from_cpe(cpe: str) -> str | None:
    text = cpe.strip()
    if not text:
        return None

    parts = text.split(":")
    if len(parts) < 4:
        return None

    prefix = parts[0]
    kind = parts[1] if len(parts) > 1 else ""

    if prefix in {"cpe", "p-cpe"} and kind in {"/o", "/a"} and len(parts) >= 4:
        vendor = parts[2].replace("_", " ")
        product = parts[3].replace("_", " ")
        return f"{vendor} {product}".strip()

    return None


def _classify_access_vector(access_vector: str) -> str:
    normalized = access_vector.strip().lower()
    if normalized == "network":
        return "network"
    if normalized in {"local-access", "local"}:
        return "local"
    if normalized in {"adjacent network", "adjacent-network"}:
        return "adjacent_network"
    if not normalized:
        return "unknown"
    return "other"


def _plugin_list_entry(plugin: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": plugin["id"],
        "name": plugin["name"],
        "cves": plugin["cves"],
        "risk_factor": plugin["risk_factor"],
    }


def build_plugin_summary(plugins: list[dict[str, Any]]) -> dict[str, Any]:
    high_profile: list[dict[str, Any]] = []
    unsupported: list[dict[str, Any]] = []
    exploitability = {
        "exploit_available": 0,
        "exploited_by_malware": 0,
        "exploit_framework_metasploit": 0,
    }
    attack_vector_counts: dict[str, int] = {}
    platform_counts: dict[str, int] = {}

    for plugin in plugins:
        if plugin["in_the_news"]:
            high_profile.append(_plugin_list_entry(plugin))

        if plugin["unsupported_by_vendor"]:
            unsupported.append(_plugin_list_entry(plugin))

        if plugin["exploit_available"]:
            exploitability["exploit_available"] += 1
        if plugin["exploited_by_malware"]:
            exploitability["exploited_by_malware"] += 1
        if plugin["exploit_framework_metasploit"]:
            exploitability["exploit_framework_metasploit"] += 1

        av_label = plugin["access_vector"] or "Unknown"
        attack_vector_counts[av_label] = attack_vector_counts.get(av_label, 0) + 1

        seen_platforms: set[str] = set()
        for cpe in plugin["cpe"]:
            platform = _platform_label_from_cpe(cpe)
            if not platform or platform in seen_platforms:
                continue
            seen_platforms.add(platform)
            platform_counts[platform] = platform_counts.get(platform, 0) + 1

    high_profile.sort(key=lambda row: (row["name"].lower(), row["id"]))
    unsupported.sort(key=lambda row: (row["name"].lower(), row["id"]))

    attack_vector_distribution = [
        {"vector": vector, "count": count}
        for vector, count in sorted(
            attack_vector_counts.items(),
            key=lambda item: (-item[1], item[0].lower()),
        )
    ]

    top_affected_platforms = [
        {"platform": platform, "count": count}
        for platform, count in sorted(
            platform_counts.items(),
            key=lambda item: (-item[1], item[0].lower()),
        )[:TOP_PLATFORM_LIMIT]
    ]

    return {
        "total_plugins": len(plugins),
        "high_profile_vulnerabilities": high_profile,
        "unsupported_vulnerabilities": unsupported,
        "exploitability": exploitability,
        "top_affected_platforms": top_affected_platforms,
        "attack_vector_distribution": attack_vector_distribution,
    }


_RISK_FACTOR_SEVERITY = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
}
_SEVERITY_RANK = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Unknown": 4}


def severity_from_risk_factor(risk_factor: str) -> str:
    normalized = (risk_factor or "").strip().lower()
    return _RISK_FACTOR_SEVERITY.get(normalized, "Unknown")


def _cve_plugin_entry(plugin: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": plugin["id"],
        "name": plugin["name"],
        "risk_factor": plugin["risk_factor"],
        "exploit_available": plugin.get("exploit_available", False),
        "in_the_news": plugin.get("in_the_news", False),
    }


def build_cve_plugin_index(plugins: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    index: dict[str, list[dict[str, Any]]] = {}
    for plugin in plugins:
        for raw_cve in plugin.get("cves") or []:
            cve_id = str(raw_cve).strip().upper()
            if not cve_id:
                continue
            index.setdefault(cve_id, []).append(plugin)
    return index


def assess_cve_from_plugins(plugins: list[dict[str, Any]]) -> dict[str, Any]:
    if not plugins:
        return {"severity": "Unknown", "plugins": []}

    def sort_key(plugin: dict[str, Any]) -> tuple[int, str, int]:
        severity = severity_from_risk_factor(str(plugin.get("risk_factor") or ""))
        return (
            _SEVERITY_RANK.get(severity, len(_SEVERITY_RANK)),
            str(plugin.get("name") or "").lower(),
            int(plugin.get("id") or 0),
        )

    ordered = sorted(plugins, key=sort_key)
    top_severity = severity_from_risk_factor(str(ordered[0].get("risk_factor") or ""))
    return {
        "severity": top_severity,
        "plugins": [_cve_plugin_entry(plugin) for plugin in ordered],
    }


def lookup_cves_in_catalog(db_path: str, cve_ids: list[str]) -> dict[str, dict[str, Any]]:
    """Match CVE ids against the cached Tenable plugin catalog (no network I/O)."""
    init_db(db_path)
    cached = _get_cached_catalog(db_path)
    if cached is None:
        return {}

    plugins, _cache_meta = cached
    index = build_cve_plugin_index(plugins)
    result: dict[str, dict[str, Any]] = {}
    for raw in cve_ids:
        cve_id = str(raw or "").strip().upper()
        if not cve_id or cve_id in result:
            continue
        matching = index.get(cve_id)
        if matching:
            result[cve_id] = assess_cve_from_plugins(matching)
    return result


def _get_cached_catalog(db_path: str) -> tuple[list[dict[str, Any]], dict[str, Any]] | None:
    conn = _connect(db_path)
    try:
        row = conn.execute(
            """
            SELECT fetched_at_utc, expires_at_utc, plugin_count, payload_json
            FROM tenable_plugin_catalog
            WHERE cache_key = ?
            """,
            (TENABLE_PLUGINS_CACHE_KEY,),
        ).fetchone()
        if row is None:
            return None

        expires_at = _parse_iso_z(str(row["expires_at_utc"]))
        if expires_at is None or expires_at <= now_utc():
            return None

        try:
            payload = json.loads(str(row["payload_json"]))
        except json.JSONDecodeError:
            return None

        if not isinstance(payload, list):
            return None

        cache_meta = {
            "hit": True,
            "fetched_at_utc": str(row["fetched_at_utc"]),
            "expires_at_utc": str(row["expires_at_utc"]),
            "plugin_count": int(row["plugin_count"]),
        }
        return payload, cache_meta
    finally:
        conn.close()


def _save_catalog(db_path: str, plugins: list[dict[str, Any]], fetched_at: datetime) -> dict[str, Any]:
    expires_at = fetched_at + timedelta(hours=config.TENABLE_PLUGIN_CACHE_TTL_HOURS)
    cache_meta = {
        "hit": False,
        "fetched_at_utc": _iso_z(fetched_at),
        "expires_at_utc": _iso_z(expires_at),
        "plugin_count": len(plugins),
    }
    conn = _connect(db_path)
    try:
        conn.execute(
            """
            INSERT INTO tenable_plugin_catalog (
              cache_key, fetched_at_utc, expires_at_utc, plugin_count, payload_json
            ) VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(cache_key) DO UPDATE SET
              fetched_at_utc=excluded.fetched_at_utc,
              expires_at_utc=excluded.expires_at_utc,
              plugin_count=excluded.plugin_count,
              payload_json=excluded.payload_json
            """,
            (
                TENABLE_PLUGINS_CACHE_KEY,
                cache_meta["fetched_at_utc"],
                cache_meta["expires_at_utc"],
                len(plugins),
                json.dumps(plugins, separators=(",", ":")),
            ),
        )
        conn.commit()
    finally:
        conn.close()
    return cache_meta


def _progress_label(page: int, total_pages: int | None, plugins_loaded: int) -> str:
    if total_pages is not None and total_pages > 0:
        return f"page {page}/{total_pages}"
    if plugins_loaded > 0:
        return f"{plugins_loaded:,} plugins loaded"
    return f"page {page}"


def _estimate_total_pages(total_count: int | None, *, page_size: int) -> int | None:
    if total_count is None or total_count <= 0:
        return None
    return max(1, (total_count + page_size - 1) // page_size)


def _insert_job(
    db_path: str,
    *,
    job_id: str,
    status: str,
    progress_label: str = "",
    result_json: str | None = None,
) -> None:
    now = _iso_z(now_utc())
    conn = _connect(db_path)
    try:
        conn.execute(
            """
            INSERT INTO tenable_plugin_refresh_job (
              job_id, status, progress_page, progress_total_pages,
              progress_plugins_loaded, progress_label, error_message,
              result_json, created_at_utc, updated_at_utc
            ) VALUES (?, ?, NULL, NULL, NULL, ?, NULL, ?, ?, ?)
            """,
            (job_id, status, progress_label, result_json, now, now),
        )
        # Keep the jobs table bounded even if clients refresh frequently.
        conn.execute(
            """
            DELETE FROM tenable_plugin_refresh_job
            WHERE job_id NOT IN (
              SELECT job_id
              FROM tenable_plugin_refresh_job
              ORDER BY created_at_utc DESC
              LIMIT ?
            )
            """,
            (_MAX_JOB_ROWS,),
        )
        conn.commit()
    finally:
        conn.close()


def _update_job(
    db_path: str,
    job_id: str,
    *,
    status: str | None = None,
    progress_page: int | None = None,
    progress_total_pages: int | None = None,
    progress_plugins_loaded: int | None = None,
    progress_label: str | None = None,
    error_message: str | None = None,
    result_json: str | None = None,
    only_if_status_in: tuple[str, ...] | None = None,
) -> bool:
    fields: list[str] = ["updated_at_utc = ?"]
    values: list[Any] = [_iso_z(now_utc())]

    if status is not None:
        fields.append("status = ?")
        values.append(status)
    if progress_page is not None:
        fields.append("progress_page = ?")
        values.append(progress_page)
    if progress_total_pages is not None:
        fields.append("progress_total_pages = ?")
        values.append(progress_total_pages)
    if progress_plugins_loaded is not None:
        fields.append("progress_plugins_loaded = ?")
        values.append(progress_plugins_loaded)
    if progress_label is not None:
        fields.append("progress_label = ?")
        values.append(progress_label)
    if error_message is not None:
        fields.append("error_message = ?")
        values.append(error_message)
    if result_json is not None:
        fields.append("result_json = ?")
        values.append(result_json)

    where = "WHERE job_id = ?"
    values.append(job_id)
    if only_if_status_in:
        placeholders = ", ".join("?" for _ in only_if_status_in)
        where += f" AND status IN ({placeholders})"
        values.extend(only_if_status_in)

    conn = _connect(db_path)
    try:
        cursor = conn.execute(
            f"UPDATE tenable_plugin_refresh_job SET {', '.join(fields)} {where}",
            values,
        )
        conn.commit()
        return cursor.rowcount > 0
    finally:
        conn.close()


def _load_job_row(db_path: str, job_id: str) -> sqlite3.Row | None:
    conn = _connect(db_path)
    try:
        return conn.execute(
            """
            SELECT job_id, status, progress_page, progress_total_pages,
                   progress_plugins_loaded, progress_label, error_message,
                   result_json, created_at_utc, updated_at_utc
            FROM tenable_plugin_refresh_job
            WHERE job_id = ?
            """,
            (job_id,),
        ).fetchone()
    finally:
        conn.close()


def _get_active_job_row(db_path: str) -> sqlite3.Row | None:
    placeholders = ", ".join("?" for _ in _ACTIVE_JOB_STATUSES)
    conn = _connect(db_path)
    try:
        return conn.execute(
            f"""
            SELECT job_id, status, progress_page, progress_total_pages,
                   progress_plugins_loaded, progress_label, error_message,
                   result_json, created_at_utc, updated_at_utc
            FROM tenable_plugin_refresh_job
            WHERE status IN ({placeholders})
            ORDER BY created_at_utc DESC
            LIMIT 1
            """,
            _ACTIVE_JOB_STATUSES,
        ).fetchone()
    finally:
        conn.close()


def _job_updated_at(row: sqlite3.Row) -> datetime | None:
    return _parse_iso_z(str(row["updated_at_utc"] or ""))


def _is_job_stale(row: sqlite3.Row) -> bool:
    updated_at = _job_updated_at(row)
    if updated_at is None:
        return True
    stale_after = timedelta(minutes=config.TENABLE_REFRESH_JOB_STALE_MINUTES)
    return now_utc() - updated_at > stale_after


def _fail_job(
    db_path: str,
    job_id: str,
    *,
    error_message: str,
    progress_label: str = "failed",
) -> None:
    _update_job(
        db_path,
        job_id,
        status=JOB_STATUS_FAILED,
        progress_label=progress_label,
        error_message=error_message,
    )


def _job_should_continue(db_path: str, job_id: str) -> bool:
    row = _load_job_row(db_path, job_id)
    if row is None:
        return False
    return str(row["status"]) in _ACTIVE_JOB_STATUSES


def _resolve_active_job(
    db_path: str,
    *,
    supersede: bool,
) -> sqlite3.Row | None:
    """Return a reusable active job row, or None after failing stale/superseded jobs."""
    row = _get_active_job_row(db_path)
    if row is None:
        return None

    job_id = str(row["job_id"])
    if _is_job_stale(row):
        _fail_job(
            db_path,
            job_id,
            error_message=(
                "Refresh job timed out while "
                f"{row['status']}. Please try again."
            ),
        )
        return None

    if supersede:
        _fail_job(
            db_path,
            job_id,
            error_message="Superseded by a new refresh request.",
        )
        return None

    return row


def _build_job_progress(row: sqlite3.Row) -> dict[str, Any]:
    page = row["progress_page"]
    total_pages = row["progress_total_pages"]
    plugins_loaded = row["progress_plugins_loaded"]
    label = str(row["progress_label"] or "").strip()
    if not label:
        if page is not None:
            label = _progress_label(int(page), int(total_pages) if total_pages is not None else None, int(plugins_loaded or 0))
        else:
            label = "starting"
    return {
        "page": int(page) if page is not None else None,
        "total_pages": int(total_pages) if total_pages is not None else None,
        "plugins_loaded": int(plugins_loaded) if plugins_loaded is not None else None,
        "label": label,
    }


def _serialize_job(row: sqlite3.Row) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "job_id": str(row["job_id"]),
        "status": str(row["status"]),
        "progress": _build_job_progress(row),
        "created_at_utc": str(row["created_at_utc"]),
        "updated_at_utc": str(row["updated_at_utc"]),
    }
    if row["error_message"]:
        payload["error"] = str(row["error_message"])
    if row["result_json"]:
        try:
            payload["summary"] = json.loads(str(row["result_json"]))
        except json.JSONDecodeError:
            payload["error"] = "Stored job result is corrupted."
            payload["status"] = JOB_STATUS_FAILED
    return payload


def _summary_from_cache(
    db_path: str,
) -> dict[str, Any] | None:
    cached = _get_cached_catalog(db_path)
    if cached is None:
        return None
    plugins, cache_meta = cached
    summary = build_plugin_summary(plugins)
    summary["cache"] = cache_meta
    return summary


def fetch_all_plugins(
    *,
    base_url: str,
    headers: dict[str, str],
    timeout_seconds: float,
    sleep_fn: Callable[[float], None] = time.sleep,
    on_progress: ProgressCallback | None = None,
) -> list[dict[str, Any]]:
    page = 1
    size = 10_000
    all_plugins: list[dict[str, Any]] = []
    total_count: int | None = None
    total_pages: int | None = None

    while True:
        delay_seconds = _INITIAL_BACKOFF_SECONDS
        response: requests.Response | None = None
        for attempt in range(_MAX_RATE_LIMIT_ATTEMPTS):
            response = requests.get(
                f"{base_url.rstrip('/')}/plugins/plugin",
                headers=headers,
                params={"page": page, "size": size},
                timeout=timeout_seconds,
            )
            if response.status_code != 429:
                break
            if attempt < _MAX_RATE_LIMIT_ATTEMPTS - 1:
                sleep_fn(delay_seconds)
                delay_seconds = min(delay_seconds * 2, _MAX_BACKOFF_SECONDS)
                continue
            raise requests.HTTPError(
                f"Tenable rate limit (429) exceeded after {_MAX_RATE_LIMIT_ATTEMPTS} attempts",
                response=response,
            )

        assert response is not None
        response.raise_for_status()
        payload = response.json()
        if not isinstance(payload, dict):
            raise ValueError("Tenable API returned unexpected JSON payload.")

        if total_count is None:
            try:
                total_count = int(payload.get("total_count") or 0)
            except (TypeError, ValueError):
                total_count = 0
            total_pages = _estimate_total_pages(total_count, page_size=size)

        data = payload.get("data")
        plugin_details: list[Any] = []
        if isinstance(data, dict):
            raw_details = data.get("plugin_details")
            if isinstance(raw_details, list):
                plugin_details = raw_details

        if not plugin_details:
            break

        for raw in plugin_details:
            if isinstance(raw, dict):
                all_plugins.append(_normalize_plugin(raw))

        if on_progress is not None:
            on_progress(page, total_pages, len(all_plugins))

        if total_count is not None and len(all_plugins) >= total_count:
            break
        if len(plugin_details) < size:
            break
        page += 1

    return all_plugins


def get_plugin_summary(
    *,
    db_path: str,
    base_url: str,
    headers: dict[str, str],
    timeout_seconds: float,
    force_refresh: bool = False,
    fetch_fn: Callable[..., list[dict[str, Any]]] | None = None,
) -> dict[str, Any]:
    init_db(db_path)

    cache_meta: dict[str, Any]
    plugins: list[dict[str, Any]]

    if not force_refresh:
        cached = _get_cached_catalog(db_path)
        if cached is not None:
            plugins, cache_meta = cached
            summary = build_plugin_summary(plugins)
            summary["cache"] = cache_meta
            return summary

    fetch = fetch_fn or fetch_all_plugins
    plugins = fetch(base_url=base_url, headers=headers, timeout_seconds=timeout_seconds)
    fetched_at = now_utc()
    cache_meta = _save_catalog(db_path, plugins, fetched_at)

    summary = build_plugin_summary(plugins)
    summary["cache"] = cache_meta
    return summary


def _run_refresh_job(
    *,
    db_path: str,
    job_id: str,
    base_url: str,
    headers: dict[str, str],
    timeout_seconds: float,
    fetch_fn: FetchPluginsFn | None = None,
) -> None:
    try:
        if not _update_job(
            db_path,
            job_id,
            status=JOB_STATUS_RUNNING,
            progress_label="starting",
            only_if_status_in=_ACTIVE_JOB_STATUSES,
        ):
            return

        def _on_progress(page: int, total_pages: int | None, plugins_loaded: int) -> None:
            _update_job(
                db_path,
                job_id,
                status=JOB_STATUS_RUNNING,
                progress_page=page,
                progress_total_pages=total_pages,
                progress_plugins_loaded=plugins_loaded,
                progress_label=_progress_label(page, total_pages, plugins_loaded),
                only_if_status_in=_ACTIVE_JOB_STATUSES,
            )

        fetch = fetch_fn or fetch_all_plugins
        plugins = fetch(
            base_url=base_url,
            headers=headers,
            timeout_seconds=timeout_seconds,
            on_progress=_on_progress,
        )

        if not _job_should_continue(db_path, job_id):
            return

        if not _update_job(
            db_path,
            job_id,
            status=JOB_STATUS_AGGREGATING,
            progress_label="aggregating",
            only_if_status_in=_ACTIVE_JOB_STATUSES,
        ):
            return

        fetched_at = now_utc()
        cache_meta = _save_catalog(db_path, plugins, fetched_at)
        summary = build_plugin_summary(plugins)
        summary["cache"] = cache_meta

        _update_job(
            db_path,
            job_id,
            status=JOB_STATUS_COMPLETED,
            progress_label="complete",
            progress_plugins_loaded=len(plugins),
            result_json=json.dumps(summary, separators=(",", ":")),
            only_if_status_in=_ACTIVE_JOB_STATUSES,
        )
    except Exception as exc:
        _update_job(
            db_path,
            job_id,
            status=JOB_STATUS_FAILED,
            progress_label="failed",
            error_message=str(exc),
            only_if_status_in=_ACTIVE_JOB_STATUSES,
        )


def start_refresh_job(
    *,
    db_path: str,
    base_url: str,
    headers: dict[str, str],
    timeout_seconds: float,
    force_refresh: bool = False,
    fetch_fn: FetchPluginsFn | None = None,
) -> dict[str, Any]:
    init_db(db_path)

    if not force_refresh:
        cached_summary = _summary_from_cache(db_path)
        if cached_summary is not None:
            # If we already have a valid catalog cache, return a completed payload
            # without creating a new job row (avoids unbounded DB growth).
            fetched_at = str(cached_summary.get("cache", {}).get("fetched_at_utc") or "").strip()
            job_id = f"cache:{fetched_at}" if fetched_at else "cache"
            return {
                "job_id": job_id,
                "status": JOB_STATUS_COMPLETED,
                "progress": {
                    "label": "complete",
                    "page": None,
                    "total_pages": None,
                    "plugins_loaded": cached_summary["total_plugins"],
                },
                "summary": cached_summary,
            }

    with _job_lock:
        reusable = _resolve_active_job(db_path, supersede=force_refresh)
        if reusable is not None:
            return _serialize_job(reusable)

        job_id = str(uuid.uuid4())
        _insert_job(
            db_path,
            job_id=job_id,
            status=JOB_STATUS_PENDING,
            progress_label="starting",
        )

        thread = threading.Thread(
            target=_run_refresh_job,
            kwargs={
                "db_path": db_path,
                "job_id": job_id,
                "base_url": base_url,
                "headers": headers,
                "timeout_seconds": timeout_seconds,
                "fetch_fn": fetch_fn,
            },
            daemon=True,
        )
        thread.start()

    row = _load_job_row(db_path, job_id)
    if row is None:
        raise RuntimeError("Failed to create refresh job.")
    return _serialize_job(row)


def get_refresh_job(db_path: str, job_id: str) -> dict[str, Any] | None:
    init_db(db_path)
    row = _load_job_row(db_path, job_id)
    if row is None:
        return None

    if str(row["status"]) in _ACTIVE_JOB_STATUSES and _is_job_stale(row):
        _fail_job(
            db_path,
            job_id,
            error_message=(
                "Refresh job timed out while "
                f"{row['status']}. Please try again."
            ),
        )
        row = _load_job_row(db_path, job_id)
        if row is None:
            return None

    return _serialize_job(row)
