"""Fetch, parse, enrich, and cache Slack channel messages for Vulnerability Research."""

from __future__ import annotations

from datetime import UTC, date, datetime, timedelta
import json
import os
import re
import sqlite3
from typing import Any, Callable

import requests

import config
import nvd_client
import tenable_plugins

SLACK_API_BASE = "https://slack.com/api"
CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
_MESSAGE_SEVERITY_PATTERN = re.compile(
    r"\b(critical|high|medium|low)\s+severity\b",
    re.IGNORECASE,
)
_SEVERITY_RANK = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Unknown": 4}

FetchMessagesFn = Callable[..., list[dict[str, Any]]]
EnrichCvesFn = Callable[..., dict[str, dict[str, Any]]]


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
            CREATE TABLE IF NOT EXISTS slack_message_snapshot (
              channel_id TEXT PRIMARY KEY,
              fetched_at_utc TEXT NOT NULL,
              expires_at_utc TEXT NOT NULL,
              message_count INTEGER NOT NULL,
              messages_json TEXT NOT NULL
            );
            """
        )
        conn.commit()
    finally:
        conn.close()
    nvd_client.init_cve_cache_table(db_path)


def _iso_z(dt: datetime) -> str:
    return dt.astimezone(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _now_utc() -> datetime:
    return datetime.now(UTC)


def parse_keywords(raw: str) -> list[str]:
    return [part.strip().lower() for part in raw.split(",") if part.strip()]


def extract_cve_ids(text: str) -> list[str]:
    seen: set[str] = set()
    ordered: list[str] = []
    for match in CVE_PATTERN.finditer(text or ""):
        cve_id = match.group(0).upper()
        if cve_id not in seen:
            seen.add(cve_id)
            ordered.append(cve_id)
    return ordered


def extract_keywords(text: str, keywords: list[str]) -> list[str]:
    lowered = (text or "").lower()
    return [kw for kw in keywords if kw and kw in lowered]


def extract_message_severity(text: str) -> str | None:
    """Parse Tenable-style severity labels from RSS message text (e.g. Critical Severity)."""
    best: str | None = None
    best_rank = len(_SEVERITY_RANK)
    for match in _MESSAGE_SEVERITY_PATTERN.finditer(text or ""):
        label = match.group(1).strip().lower()
        severity = label.capitalize()
        rank = _SEVERITY_RANK.get(severity, len(_SEVERITY_RANK))
        if rank < best_rank:
            best_rank = rank
            best = severity
    return best


def _is_unknown_severity(severity: str | None) -> bool:
    return not severity or str(severity).strip().lower() == "unknown"


def _split_cve_enrichment_entry(
    cve_id: str,
    entry: dict[str, Any] | None,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    if not isinstance(entry, dict):
        return None, None
    if "nvd" in entry or "tenable" in entry:
        nvd_payload = entry.get("nvd")
        tenable_payload = entry.get("tenable")
        return (
            nvd_payload if isinstance(nvd_payload, dict) else None,
            tenable_payload if isinstance(tenable_payload, dict) else None,
        )
    return entry, None


def _merge_cve_enrichment(
    cve_id: str,
    nvd_payload: dict[str, Any] | None,
    *,
    tenable_payload: dict[str, Any] | None = None,
    message_severity: str | None,
) -> dict[str, Any]:
    payload = nvd_payload if isinstance(nvd_payload, dict) else {}
    tenable = tenable_payload if isinstance(tenable_payload, dict) else {}
    tenable_plugins_list = tenable.get("plugins") if isinstance(tenable.get("plugins"), list) else []
    merged: dict[str, Any] = {
        "cve_id": cve_id,
        "cvss_score": payload.get("cvss_score"),
        "severity": str(payload.get("severity") or "Unknown"),
        "summary": str(payload.get("summary") or ""),
        "severity_source": "unknown",
        "tenable_plugins": tenable_plugins_list,
    }
    if not _is_unknown_severity(merged["severity"]):
        merged["severity_source"] = "nvd"
    elif not _is_unknown_severity(str(tenable.get("severity") or "")):
        merged["severity"] = str(tenable["severity"])
        merged["severity_source"] = "tenable"
    elif message_severity:
        merged["severity"] = message_severity
        merged["severity_source"] = "message"
    return merged


def message_text(message: dict[str, Any]) -> str:
    parts: list[str] = []
    text = str(message.get("text") or "").strip()
    if text:
        parts.append(text)
    for attachment in message.get("attachments") or []:
        if not isinstance(attachment, dict):
            continue
        for key in ("text", "fallback", "pretext", "title"):
            value = str(attachment.get(key) or "").strip()
            if value:
                parts.append(value)
    blocks = message.get("blocks") or []
    for block in blocks:
        if not isinstance(block, dict):
            continue
        block_text = str(block.get("text", {}).get("text") if isinstance(block.get("text"), dict) else "").strip()
        if block_text:
            parts.append(block_text)
    return "\n".join(parts).strip()


def _ts_to_utc_iso(ts: str) -> str:
    try:
        seconds = float(ts)
    except (TypeError, ValueError):
        return ""
    return _iso_z(datetime.fromtimestamp(seconds, tz=UTC))


def _message_date(ts: str) -> date | None:
    try:
        seconds = float(ts)
    except (TypeError, ValueError):
        return None
    return datetime.fromtimestamp(seconds, tz=UTC).date()


def _should_skip_message(message: dict[str, Any]) -> bool:
    subtype = str(message.get("subtype") or "").strip()
    if subtype in {"channel_join", "channel_leave", "group_join", "group_leave"}:
        return True
    if message.get("hidden"):
        return True
    return not message_text(message)


def _slack_get(
    method: str,
    token: str,
    *,
    params: dict[str, Any] | None = None,
    timeout_seconds: float,
    session: requests.Session,
) -> dict[str, Any]:
    response = session.get(
        f"{SLACK_API_BASE}/{method}",
        params=params or {},
        headers={"Authorization": f"Bearer {token}"},
        timeout=timeout_seconds,
    )
    response.raise_for_status()
    payload = response.json()
    if not isinstance(payload, dict):
        raise ValueError(f"Slack {method} returned non-object JSON.")
    if not payload.get("ok"):
        raise RuntimeError(str(payload.get("error") or f"Slack {method} failed"))
    return payload


def _fetch_permalink(
    token: str,
    channel_id: str,
    message_ts: str,
    *,
    timeout_seconds: float,
    session: requests.Session,
) -> str:
    try:
        payload = _slack_get(
            "chat.getPermalink",
            token,
            params={"channel": channel_id, "message_ts": message_ts},
            timeout_seconds=timeout_seconds,
            session=session,
        )
        return str(payload.get("permalink") or "").strip()
    except Exception:
        return ""


def _attach_permalinks(
    items: list[dict[str, Any]],
    token: str,
    channel_id: str,
    *,
    timeout_seconds: float,
    session: requests.Session | None = None,
) -> None:
    http = session or requests.Session()
    owns_session = session is None
    try:
        for item in items:
            message_id = str(item.get("message_id") or "").strip()
            if not message_id:
                continue
            if str(item.get("permalink") or "").strip():
                continue
            item["permalink"] = _fetch_permalink(
                token,
                channel_id,
                message_id,
                timeout_seconds=timeout_seconds,
                session=http,
            )
    finally:
        if owns_session:
            http.close()


def fetch_channel_messages(
    token: str,
    channel_id: str,
    *,
    lookback_days: int,
    timeout_seconds: float,
    session: requests.Session | None = None,
) -> list[dict[str, Any]]:
    if not token:
        raise RuntimeError("SLACK_BOT_TOKEN is not configured.")
    if not channel_id:
        raise RuntimeError("SLACK_CHANNEL_ID is not configured.")

    oldest_dt = _now_utc() - timedelta(days=max(1, lookback_days))
    oldest = str(int(oldest_dt.timestamp()))
    cursor = ""
    normalized: list[dict[str, Any]] = []

    http = session or requests.Session()
    owns_session = session is None
    try:
        while True:
            params: dict[str, Any] = {
                "channel": channel_id,
                "oldest": oldest,
                "limit": 200,
            }
            if cursor:
                params["cursor"] = cursor

            payload = _slack_get(
                "conversations.history",
                token,
                params=params,
                timeout_seconds=timeout_seconds,
                session=http,
            )
            messages = payload.get("messages") or []
            if not isinstance(messages, list):
                raise ValueError("Slack conversations.history messages is not a list.")

            for raw in messages:
                if not isinstance(raw, dict):
                    continue
                if raw.get("thread_ts") and raw.get("thread_ts") != raw.get("ts"):
                    continue
                if _should_skip_message(raw):
                    continue
                ts = str(raw.get("ts") or "").strip()
                if not ts:
                    continue
                text = message_text(raw)
                normalized.append(
                    {
                        "message_id": ts,
                        "posted_at_utc": _ts_to_utc_iso(ts),
                        "user": str(raw.get("user") or raw.get("bot_id") or ""),
                        "text": text,
                        "permalink": "",
                    }
                )

            cursor = str((payload.get("response_metadata") or {}).get("next_cursor") or "")
            if not cursor:
                break
    finally:
        if owns_session:
            http.close()

    normalized.sort(key=lambda row: row.get("message_id", ""), reverse=True)
    return normalized


def _get_cached_snapshot(db_path: str, channel_id: str) -> tuple[list[dict[str, Any]], dict[str, Any]] | None:
    conn = _connect(db_path)
    try:
        row = conn.execute(
            """
            SELECT fetched_at_utc, expires_at_utc, message_count, messages_json
            FROM slack_message_snapshot
            WHERE channel_id = ?
            """,
            (channel_id,),
        ).fetchone()
        if row is None:
            return None
        if str(row["expires_at_utc"]) <= _iso_z(_now_utc()):
            return None
        messages = json.loads(str(row["messages_json"]))
        if not isinstance(messages, list):
            return None
        cache_meta = {
            "hit": True,
            "fetched_at_utc": str(row["fetched_at_utc"]),
            "expires_at_utc": str(row["expires_at_utc"]),
            "message_count": int(row["message_count"]),
        }
        return messages, cache_meta
    finally:
        conn.close()


def _save_snapshot(db_path: str, channel_id: str, messages: list[dict[str, Any]]) -> dict[str, Any]:
    fetched_at = _now_utc()
    expires_at = fetched_at + timedelta(minutes=config.SLACK_FEED_CACHE_TTL_MINUTES)
    cache_meta = {
        "hit": False,
        "fetched_at_utc": _iso_z(fetched_at),
        "expires_at_utc": _iso_z(expires_at),
        "message_count": len(messages),
    }
    conn = _connect(db_path)
    try:
        conn.execute(
            """
            INSERT INTO slack_message_snapshot (
              channel_id, fetched_at_utc, expires_at_utc, message_count, messages_json
            ) VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(channel_id) DO UPDATE SET
              fetched_at_utc = excluded.fetched_at_utc,
              expires_at_utc = excluded.expires_at_utc,
              message_count = excluded.message_count,
              messages_json = excluded.messages_json
            """,
            (
                channel_id,
                cache_meta["fetched_at_utc"],
                cache_meta["expires_at_utc"],
                len(messages),
                json.dumps(messages),
            ),
        )
        conn.commit()
    finally:
        conn.close()
    return cache_meta


def _load_messages(
    db_path: str,
    channel_id: str,
    token: str,
    *,
    force_refresh: bool,
    lookback_days: int,
    timeout_seconds: float,
    fetch_fn: FetchMessagesFn | None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    if not force_refresh:
        cached = _get_cached_snapshot(db_path, channel_id)
        if cached is not None:
            return cached

    fetch = fetch_fn or fetch_channel_messages
    messages = fetch(
        token,
        channel_id,
        lookback_days=lookback_days,
        timeout_seconds=timeout_seconds,
    )
    cache_meta = _save_snapshot(db_path, channel_id, messages)
    return messages, cache_meta


def _in_date_range(posted_at_utc: str, start: date, end: date) -> bool:
    if not posted_at_utc:
        return False
    try:
        posted = datetime.fromisoformat(posted_at_utc.replace("Z", "+00:00")).date()
    except ValueError:
        return False
    return start <= posted <= end


def _compact_message(text: str) -> str:
    return " ".join((text or "").split())


def _enrich_cves_for_feed(
    db_path: str,
    cve_ids: list[str],
    *,
    force_refresh: bool = False,
    timeout_seconds: float | None = None,
) -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
    unique = sorted({str(c).strip().upper() for c in cve_ids if c and str(c).strip()})
    if not unique:
        return {}, {"status": "ok", "message": ""}

    nvd_map, nvd_meta = nvd_client.enrich_cves_with_status(
        db_path,
        unique,
        force_refresh=force_refresh,
        timeout_seconds=timeout_seconds,
    )
    tenable_map = tenable_plugins.lookup_cves_in_catalog(db_path, unique)
    if nvd_meta.get("status") == "unavailable" and not tenable_map:
        nvd_meta["tenable_catalog_available"] = False
        nvd_meta["message"] = (
            f"{nvd_meta.get('message', '').strip()} "
            "The Tenable plugin catalog is not cached locally—refresh it from the Tenable page "
            "for plugin-based severity."
        ).strip()
    else:
        nvd_meta["tenable_catalog_available"] = bool(tenable_map)
    enrichment = {
        cve_id: {
            "nvd": nvd_map.get(cve_id),
            "tenable": tenable_map.get(cve_id),
        }
        for cve_id in unique
    }
    return enrichment, nvd_meta


def build_feed_items(
    messages: list[dict[str, Any]],
    *,
    start_date: date,
    end_date: date,
    keywords: list[str],
    cve_enrichment: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for message in messages:
        text = str(message.get("text") or "")
        posted_at = str(message.get("posted_at_utc") or "")
        if not _in_date_range(posted_at, start_date, end_date):
            continue
        cves = extract_cve_ids(text)
        matched_keywords = extract_keywords(text, keywords)
        if not cves and not matched_keywords:
            continue
        message_severity = extract_message_severity(text)
        enriched = []
        for cve_id in cves:
            nvd_payload, tenable_payload = _split_cve_enrichment_entry(cve_id, cve_enrichment.get(cve_id))
            enriched.append(
                _merge_cve_enrichment(
                    cve_id,
                    nvd_payload,
                    tenable_payload=tenable_payload,
                    message_severity=message_severity,
                )
            )
        items.append(
            {
                "message_id": str(message.get("message_id") or ""),
                "posted_at_utc": posted_at,
                "snippet": _compact_message(text),
                "permalink": str(message.get("permalink") or ""),
                "keywords": matched_keywords,
                "cves": enriched,
            }
        )
    items.sort(key=lambda row: row.get("posted_at_utc", ""), reverse=True)
    return items


def get_feed_summary(
    db_path: str,
    *,
    start_date: date,
    end_date: date,
    token: str,
    channel_id: str,
    keywords_raw: str,
    lookback_days: int,
    timeout_seconds: float,
    force_refresh: bool = False,
    fetch_fn: FetchMessagesFn | None = None,
    enrich_fn: EnrichCvesFn | None = None,
) -> dict[str, Any]:
    if start_date > end_date:
        raise ValueError("startDate must be on or before endDate.")

    init_db(db_path)
    keywords = parse_keywords(keywords_raw)
    messages, cache_meta = _load_messages(
        db_path,
        channel_id,
        token,
        force_refresh=force_refresh,
        lookback_days=lookback_days,
        timeout_seconds=timeout_seconds,
        fetch_fn=fetch_fn,
    )

    candidate_messages = [
        msg
        for msg in messages
        if _in_date_range(str(msg.get("posted_at_utc") or ""), start_date, end_date)
    ]
    cve_ids: list[str] = []
    for msg in candidate_messages:
        text = str(msg.get("text") or "")
        cves = extract_cve_ids(text)
        matched_keywords = extract_keywords(text, keywords)
        if cves or matched_keywords:
            cve_ids.extend(cves)

    enrich = enrich_fn or _enrich_cves_for_feed
    nvd_enrichment: dict[str, Any] = {"status": "ok", "message": ""}
    if cve_ids:
        if enrich_fn is not None:
            cve_enrichment = enrich(db_path, sorted(set(cve_ids)))
        else:
            cve_enrichment, nvd_enrichment = _enrich_cves_for_feed(db_path, sorted(set(cve_ids)))
    else:
        cve_enrichment = {}

    items = build_feed_items(
        messages,
        start_date=start_date,
        end_date=end_date,
        keywords=keywords,
        cve_enrichment=cve_enrichment,
    )
    _attach_permalinks(
        items,
        token,
        channel_id,
        timeout_seconds=timeout_seconds,
    )
    return {"items": items, "cache": cache_meta, "nvd_enrichment": nvd_enrichment}
