"""NVD CVE 2.0 lookup with SQLite cache and rate limiting."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
import json
import logging
import os
import sqlite3
import threading
import time
from typing import Any

import requests

import config

logger = logging.getLogger(__name__)

# Without an API key NVD allows ~5 requests per 30 seconds; always throttle to stay within limits.
_NVD_MIN_INTERVAL_NO_KEY_SECONDS = 6.5
_last_nvd_request_at: float = 0.0
_nvd_rate_limit_lock = threading.Lock()


def _connect(db_path: str) -> sqlite3.Connection:
    parent = os.path.dirname(db_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    return conn


def init_cve_cache_table(db_path: str) -> None:
    conn = _connect(db_path)
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS cve_enrichment_cache (
              cve_id TEXT PRIMARY KEY,
              fetched_at_utc TEXT NOT NULL,
              expires_at_utc TEXT NOT NULL,
              payload_json TEXT NOT NULL
            );
            """
        )
        conn.commit()
    finally:
        conn.close()


def _iso_z(dt: datetime) -> str:
    return dt.astimezone(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _now_utc() -> datetime:
    return datetime.now(UTC)


def _normalize_cve_id(raw: str) -> str:
    text = raw.strip().upper()
    if not text.startswith("CVE-"):
        raise ValueError(f"Invalid CVE id: {raw!r}")
    return text


def _severity_from_score(score: float | None) -> str:
    if score is None:
        return "Unknown"
    if score >= 9.0:
        return "Critical"
    if score >= 7.0:
        return "High"
    if score >= 4.0:
        return "Medium"
    if score > 0:
        return "Low"
    return "Unknown"


def _parse_nvd_cve_item(item: dict[str, Any]) -> dict[str, Any]:
    cve_block = item.get("cve") or {}
    cve_id = str(cve_block.get("id") or "").strip().upper()

    descriptions = cve_block.get("descriptions") or []
    summary = ""
    for desc in descriptions:
        if str(desc.get("lang", "")).lower() == "en":
            summary = str(desc.get("value") or "").strip()
            break
    if not summary and descriptions:
        summary = str(descriptions[0].get("value") or "").strip()
    if len(summary) > 280:
        summary = summary[:277] + "…"

    cvss_score: float | None = None
    severity = "Unknown"
    metrics = cve_block.get("metrics") or {}
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if not entries:
            continue
        primary = next((m for m in entries if m.get("type") == "Primary"), entries[0])
        data = primary.get("cvssData") or {}
        raw_score = data.get("baseScore")
        if raw_score is not None:
            try:
                cvss_score = float(raw_score)
            except (TypeError, ValueError):
                cvss_score = None
        severity = str(data.get("baseSeverity") or _severity_from_score(cvss_score)).title()
        break

    if severity == "Unknown" and cvss_score is not None:
        severity = _severity_from_score(cvss_score)

    return {
        "cve_id": cve_id,
        "cvss_score": cvss_score,
        "severity": severity,
        "summary": summary,
    }


def _get_cached_cve(db_path: str, cve_id: str) -> dict[str, Any] | None:
    conn = _connect(db_path)
    try:
        row = conn.execute(
            """
            SELECT payload_json, expires_at_utc
            FROM cve_enrichment_cache
            WHERE cve_id = ?
            """,
            (cve_id,),
        ).fetchone()
        if row is None:
            return None
        expires = str(row["expires_at_utc"])
        if expires <= _iso_z(_now_utc()):
            return None
        payload = json.loads(str(row["payload_json"]))
        return payload if isinstance(payload, dict) else None
    finally:
        conn.close()


def _save_cached_cve(db_path: str, cve_id: str, payload: dict[str, Any]) -> None:
    fetched_at = _now_utc()
    expires_at = fetched_at + timedelta(hours=config.CVE_ENRICHMENT_CACHE_TTL_HOURS)
    conn = _connect(db_path)
    try:
        conn.execute(
            """
            INSERT INTO cve_enrichment_cache (
              cve_id, fetched_at_utc, expires_at_utc, payload_json
            ) VALUES (?, ?, ?, ?)
            ON CONFLICT(cve_id) DO UPDATE SET
              fetched_at_utc = excluded.fetched_at_utc,
              expires_at_utc = excluded.expires_at_utc,
              payload_json = excluded.payload_json
            """,
            (cve_id, _iso_z(fetched_at), _iso_z(expires_at), json.dumps(payload)),
        )
        conn.commit()
    finally:
        conn.close()


def _throttle_nvd_request() -> None:
    global _last_nvd_request_at
    elapsed = time.monotonic() - _last_nvd_request_at
    if elapsed < _NVD_MIN_INTERVAL_NO_KEY_SECONDS:
        time.sleep(_NVD_MIN_INTERVAL_NO_KEY_SECONDS - elapsed)


def _mark_nvd_request() -> None:
    global _last_nvd_request_at
    _last_nvd_request_at = time.monotonic()


def fetch_cve_from_nvd(
    cve_id: str,
    *,
    timeout_seconds: float | None = None,
    session: requests.Session | None = None,
) -> dict[str, Any]:
    normalized = _normalize_cve_id(cve_id)
    timeout = timeout_seconds if timeout_seconds is not None else config.NVD_TIMEOUT_SECONDS
    headers: dict[str, str] = {"Accept": "application/json"}

    with _nvd_rate_limit_lock:
        _throttle_nvd_request()
        http = session or requests
        response = http.get(
            config.NVD_BASE_URL,
            params={"cveId": normalized},
            headers=headers,
            timeout=timeout,
        )
        _mark_nvd_request()
    response.raise_for_status()
    body = response.json()
    vulnerabilities = body.get("vulnerabilities") or []
    if not vulnerabilities:
        return {
            "cve_id": normalized,
            "cvss_score": None,
            "severity": "Unknown",
            "summary": "",
        }
    return _parse_nvd_cve_item(vulnerabilities[0])


def get_cve_enrichment(
    db_path: str,
    cve_id: str,
    *,
    force_refresh: bool = False,
    timeout_seconds: float | None = None,
    session: requests.Session | None = None,
) -> dict[str, Any]:
    normalized = _normalize_cve_id(cve_id)
    if not force_refresh:
        cached = _get_cached_cve(db_path, normalized)
        if cached is not None:
            return cached

    payload = fetch_cve_from_nvd(
        normalized,
        timeout_seconds=timeout_seconds,
        session=session,
    )
    _save_cached_cve(db_path, normalized, payload)
    return payload


def _unknown_cve_payload(cve_id: str) -> dict[str, Any]:
    return {
        "cve_id": cve_id,
        "cvss_score": None,
        "severity": "Unknown",
        "summary": "",
    }


def _is_nvd_connectivity_error(exc: Exception) -> bool:
    if isinstance(exc, (requests.ConnectionError, requests.Timeout, json.JSONDecodeError)):
        return True
    if isinstance(exc, requests.HTTPError):
        if exc.response is None:
            return True
        status = exc.response.status_code
        return status >= 500 or status in {403, 429}
    return False


def _format_nvd_error(exc: Exception) -> str:
    if isinstance(exc, requests.ConnectionError):
        return "Unable to connect to NVD (network unreachable or blocked)."
    if isinstance(exc, requests.Timeout):
        return f"NVD request timed out after {config.NVD_TIMEOUT_SECONDS:g}s."
    if isinstance(exc, requests.HTTPError) and exc.response is not None:
        return f"NVD returned HTTP {exc.response.status_code}."
    if isinstance(exc, json.JSONDecodeError):
        return "NVD returned an invalid response."
    return str(exc) or "NVD lookup failed."


def enrich_cves_with_status(
    db_path: str,
    cve_ids: list[str],
    *,
    force_refresh: bool = False,
    timeout_seconds: float | None = None,
) -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
    init_cve_cache_table(db_path)
    unique = sorted({_normalize_cve_id(c) for c in cve_ids if c and c.strip()})
    result: dict[str, dict[str, Any]] = {}
    meta: dict[str, Any] = {
        "status": "ok",
        "message": "",
        "cached_count": 0,
        "lookup_count": 0,
        "skipped_count": 0,
    }
    network_unavailable = False
    first_error: Exception | None = None

    with requests.Session() as session:
        for cve_id in unique:
            if not force_refresh:
                cached = _get_cached_cve(db_path, cve_id)
                if cached is not None:
                    result[cve_id] = cached
                    meta["cached_count"] = int(meta["cached_count"]) + 1
                    continue

            if network_unavailable:
                result[cve_id] = _unknown_cve_payload(cve_id)
                meta["skipped_count"] = int(meta["skipped_count"]) + 1
                continue

            try:
                payload = fetch_cve_from_nvd(
                    cve_id,
                    timeout_seconds=timeout_seconds,
                    session=session,
                )
                _save_cached_cve(db_path, cve_id, payload)
                result[cve_id] = payload
                meta["lookup_count"] = int(meta["lookup_count"]) + 1
            except (requests.RequestException, ValueError, json.JSONDecodeError) as exc:
                result[cve_id] = _unknown_cve_payload(cve_id)
                meta["lookup_count"] = int(meta["lookup_count"]) + 1
                if _is_nvd_connectivity_error(exc):
                    if first_error is None:
                        first_error = exc
                    network_unavailable = True

    if network_unavailable:
        meta["status"] = "unavailable"
        meta["message"] = (
            "Unable to reach the NVD API. CVE severity uses cached NVD data, "
            "Tenable plugin catalog matches, and message text where available."
        )
        if first_error is not None:
            meta["detail"] = _format_nvd_error(first_error)
        skipped = int(meta["skipped_count"])
        if skipped > 0:
            meta["message"] = (
                f"{meta['message']} Skipped {skipped} additional NVD lookup(s) after the connection failure."
            )
        log_detail = meta.get("detail")
        if log_detail:
            logger.warning("%s %s", meta["message"], log_detail)
        else:
            logger.warning("%s", meta["message"])

    return result, meta


def enrich_cves(
    db_path: str,
    cve_ids: list[str],
    *,
    force_refresh: bool = False,
    timeout_seconds: float | None = None,
) -> dict[str, dict[str, Any]]:
    results, _meta = enrich_cves_with_status(
        db_path,
        cve_ids,
        force_refresh=force_refresh,
        timeout_seconds=timeout_seconds,
    )
    return results
