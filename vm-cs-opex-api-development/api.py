"""
REST API for Azure DevOps board details.

Run locally:
	uvicorn api:app --host 0.0.0.0 --port 8000
"""

from __future__ import annotations

from datetime import date
from datetime import UTC, datetime
from datetime import timedelta
import logging
import re
import statistics
from html import unescape
from typing import Any

import requests
from fastapi import FastAPI, HTTPException, Query, status

import config
from ado_client import ADOClient
from main import count_by_state, count_by_state_and_type
import snapshot_cache
import slack_feed
import tenable_plugins

app = FastAPI(
	title="ADO Board Details API",
	version="1.0.0",
	description="REST API to fetch Azure DevOps board and startup-check details.",
)

LOGGER = logging.getLogger(__name__)

snapshot_cache.init_db(config.CACHE_DB_PATH)
tenable_plugins.init_db(config.CACHE_DB_PATH)
slack_feed.init_db(config.CACHE_DB_PATH)

OPEN_STATES = ("New", "Active")
BLOCKED_STATE = "Blocked"
CLOSED_STATES = ("Closed", "Done", "Removed", "Resolved")
TERMINAL_STATES = ("Closed", "Resolved", "Deleted", "Removed")
# Non-overlapping day ranges for open ticket aging (inclusive bounds).
OPEN_AGING_AGE_BUCKETS: tuple[tuple[str, int, int | None], ...] = (
	("0-7", 0, 7),
	("7-14", 8, 14),
	("15-30", 15, 30),
	("30-60", 31, 60),
	("60+", 61, None),
)
DEV_TEAM_REVIEW_TAG = "Dev Team Review"


def _value_or_none(value: str) -> str | None:
	trimmed = value.strip()
	return trimmed if trimmed else None


def _build_tenable_headers() -> dict[str, str]:
	if not config.TENABLE_ACCESS_KEY or not config.TENABLE_SECRET_KEY:
		raise HTTPException(
			status_code=400,
			detail="Missing Tenable credentials. Set TENABLE_ACCESS_KEY and TENABLE_SECRET_KEY.",
		)
	return {
		"accept": "application/json",
		"X-ApiKeys": (
			f"accessKey={config.TENABLE_ACCESS_KEY};"
			f"secretKey={config.TENABLE_SECRET_KEY}"
		),
	}


def _escape_wiql_string(value: str) -> str:
	return value.replace("'", "''")


def _parse_date(label: str, raw: str) -> date:
	try:
		return date.fromisoformat(raw)
	except ValueError as exc:
		raise HTTPException(
			status_code=400,
			detail=f"Invalid {label}: '{raw}'. Expected yyyy-MM-dd.",
		) from exc


def _parse_ado_dt(raw: str) -> datetime | None:
	text = (raw or "").strip()
	if not text:
		return None
	if text.endswith("Z"):
		text = text[:-1] + "+00:00"
	try:
		dt = datetime.fromisoformat(text)
	except ValueError:
		return None
	if dt.tzinfo is None:
		return dt.replace(tzinfo=UTC)
	return dt.astimezone(UTC)


def _is_same_actor(ticket: dict[str, Any], comment: dict[str, Any]) -> bool:
	creator_id = str(ticket.get("creator_id", "") or "").strip().lower()
	commenter_id = str(comment.get("commenter_id", "") or "").strip().lower()
	if creator_id and commenter_id:
		return creator_id == commenter_id

	creator_unique = str(ticket.get("creator_unique_name", "") or "").strip().lower()
	commenter_unique = str(comment.get("commenter_unique_name", "") or "").strip().lower()
	if creator_unique and commenter_unique:
		return creator_unique == commenter_unique

	creator_name = str(ticket.get("creator_display_name", "") or "").strip().lower()
	commenter_name = str(comment.get("commenter_display_name", "") or "").strip().lower()
	if creator_name and commenter_name:
		return creator_name == commenter_name

	return False


def _compute_median_first_response_minutes(
	tickets: list[dict[str, Any]],
	comments_by_ticket: dict[int, list[dict[str, Any]]],
) -> tuple[float | None, int, int, int]:
	latencies: list[float] = []
	for ticket in tickets:
		created = _parse_ado_dt(str(ticket.get("created_at_utc", "")))
		if created is None:
			continue

		first_candidate: datetime | None = None
		state_transition = _parse_ado_dt(str(ticket.get("new_to_active_at_utc", "")))
		if state_transition is not None:
			first_candidate = state_transition

		ticket_id = int(ticket.get("ticket_id", 0) or 0)
		comments = comments_by_ticket.get(ticket_id, [])
		for comment in comments:
			if bool(comment.get("is_deleted", False)):
				continue
			if _is_same_actor(ticket, comment):
				continue
			commented = _parse_ado_dt(str(comment.get("commented_at_utc", "")))
			if commented is None:
				continue
			if first_candidate is None or commented < first_candidate:
				first_candidate = commented
			break

		if first_candidate is not None:
			delta = (first_candidate - created).total_seconds() / 60.0
			if delta >= 0:
				latencies.append(delta)

	tickets_in_scope = len(tickets)
	with_response = len(latencies)
	without_response = tickets_in_scope - with_response
	median_minutes = statistics.median(latencies) if latencies else None
	return median_minutes, tickets_in_scope, with_response, without_response


def _completion_at_utc(ticket: dict[str, Any]) -> datetime | None:
	"""Prefer Closed Date; fall back to Resolved Date for time-to-complete metrics."""
	for field in ("closed_at_utc", "resolved_at_utc"):
		completion = _parse_ado_dt(str(ticket.get(field, "")))
		if completion is not None:
			return completion
	return None


def _compute_median_close_minutes(
	tickets: list[dict[str, Any]],
) -> tuple[float | None, int, int, int]:
	latencies: list[float] = []
	for ticket in tickets:
		created = _parse_ado_dt(str(ticket.get("created_at_utc", "")))
		completed = _completion_at_utc(ticket)
		if created is None or completed is None:
			continue
		delta = (completed - created).total_seconds() / 60.0
		if delta >= 0:
			latencies.append(delta)

	tickets_in_scope = len(tickets)
	closed_with_duration = len(latencies)
	not_closed_or_invalid = tickets_in_scope - closed_with_duration
	median_minutes = statistics.median(latencies) if latencies else None
	return median_minutes, tickets_in_scope, closed_with_duration, not_closed_or_invalid


def _select_enrichment_ticket_ids(ticket_ids: list[int]) -> tuple[list[int], bool]:
	"""Stable cap for per-ticket ADO /updates and /comments calls."""
	unique_ids = sorted({ticket_id for ticket_id in ticket_ids if ticket_id > 0})
	max_items = config.SNAPSHOT_MAX_ENRICHMENT_ITEMS
	if max_items <= 0 or len(unique_ids) <= max_items:
		return unique_ids, False
	return unique_ids[:max_items], True


def _enrichment_snapshot_variant(include_comments: bool, include_state_transitions: bool) -> str:
	if include_comments or include_state_transitions:
		return "median_first_response_enriched"
	return ""


def _build_scope_snapshot(
	*,
	client: ADOClient,
	start_date: str,
	end_date: str,
	force_refresh: bool,
	exclude_tags: tuple[str, ...] = (),
) -> tuple[dict[str, Any], list[dict[str, Any]], dict[int, list[dict[str, Any]]], bool]:
	return _build_scope_snapshot_custom(
		client=client,
		start_date=start_date,
		end_date=end_date,
		force_refresh=force_refresh,
		population_rule="created_in_range",
		query=_build_created_in_range_wiql(
			project=client.project,
			start_date=start_date,
			end_date=end_date,
			area_path=client.area_path,
			iteration_path=client.iteration_path,
			exclude_tags=exclude_tags,
		),
		include_comments=False,
		include_state_transitions=False,
	)


def _build_scope_snapshot_for_median_first_response(
	*,
	client: ADOClient,
	start_date: str,
	end_date: str,
	force_refresh: bool,
	exclude_tags: tuple[str, ...] = (),
) -> tuple[dict[str, Any], list[dict[str, Any]], dict[int, list[dict[str, Any]]], bool]:
	return _build_scope_snapshot_custom(
		client=client,
		start_date=start_date,
		end_date=end_date,
		force_refresh=force_refresh,
		population_rule="created_in_range",
		query=_build_created_in_range_wiql(
			project=client.project,
			start_date=start_date,
			end_date=end_date,
			area_path=client.area_path,
			iteration_path=client.iteration_path,
			exclude_tags=exclude_tags,
		),
		include_comments=True,
		include_state_transitions=True,
	)


def _build_scope_snapshot_custom(
	*,
	client: ADOClient,
	start_date: str,
	end_date: str,
	force_refresh: bool,
	population_rule: str,
	query: str,
	include_comments: bool,
	include_state_transitions: bool = False,
) -> tuple[dict[str, Any], list[dict[str, Any]], dict[int, list[dict[str, Any]]], bool]:
	snapshot_variant = _enrichment_snapshot_variant(include_comments, include_state_transitions)
	scope_key = snapshot_cache.build_scope_key(
		organization=client.organization,
		project=client.project,
		area_path=client.area_path,
		iteration_path=client.iteration_path,
		start_date=start_date,
		end_date=end_date,
		population_rule=population_rule,
		snapshot_variant=snapshot_variant,
	)
	snapshot_id = snapshot_cache.build_snapshot_id(scope_key)
	now = snapshot_cache.now_utc()

	if not force_refresh:
		snapshot = snapshot_cache.get_valid_snapshot(
			db_path=config.CACHE_DB_PATH,
			snapshot_id=snapshot_id,
			current=now,
		)
		if snapshot is not None:
			tickets = snapshot_cache.load_snapshot_tickets(config.CACHE_DB_PATH, snapshot_id)
			comments = (
				snapshot_cache.load_snapshot_comments(config.CACHE_DB_PATH, snapshot_id)
				if include_comments
				else {}
			)
			return snapshot, tickets, comments, True

	ids, truncated = client.run_wiql(query)
	core_rows = client.get_work_items_core(ids)
	all_ticket_ids = [
		int(row.get("ticket_id", 0) or 0)
		for row in core_rows
		if int(row.get("ticket_id", 0) or 0) > 0
	]
	enrichment_ids, enrichment_truncated = (
		_select_enrichment_ticket_ids(all_ticket_ids)
		if (include_comments or include_state_transitions)
		else ([], False)
	)

	state_transitions: dict[int, str] = {}
	if include_state_transitions and enrichment_ids and hasattr(
		client, "get_first_state_transition_times_parallel"
	):
		state_transitions = client.get_first_state_transition_times_parallel(
			enrichment_ids,
			from_state="New",
			to_state="Active",
		)
	elif include_state_transitions and enrichment_ids and hasattr(client, "get_first_state_transition_times"):
		state_transitions = client.get_first_state_transition_times(
			enrichment_ids,
			from_state="New",
			to_state="Active",
		)
	for row in core_rows:
		ticket_id = int(row.get("ticket_id", 0) or 0)
		row["new_to_active_at_utc"] = state_transitions.get(ticket_id, "")

	all_comments: list[dict[str, Any]] = []
	if include_comments and enrichment_ids:
		if hasattr(client, "get_work_item_comments_for_ids"):
			all_comments = client.get_work_item_comments_for_ids(enrichment_ids)
		else:
			for ticket_id in enrichment_ids:
				all_comments.extend(client.get_work_item_comments(ticket_id))

	end_day = _parse_date("endDate", end_date)
	expires_at = snapshot_cache.compute_expiry(
		end_date=end_day,
		current=now,
		recent_ttl_minutes=config.CACHE_TTL_RECENT_MINUTES,
		historical_ttl_minutes=config.CACHE_TTL_HISTORICAL_MINUTES,
	)

	snapshot = {
		"snapshot_id": snapshot_id,
		"scope_key": scope_key,
		"organization": client.organization,
		"project": client.project,
		"area_path": client.area_path,
		"iteration_path": client.iteration_path,
		"start_date": start_date,
		"end_date": end_date,
		"population_rule": population_rule,
		"source_wiql": query,
		"source_result_truncated": bool(truncated),
		"tickets_in_scope_count": len(core_rows),
		"enrichment_tickets_in_scope": len(all_ticket_ids),
		"enrichment_tickets_enriched": len(enrichment_ids),
		"enrichment_truncated": enrichment_truncated,
		"built_at_utc": now.isoformat().replace("+00:00", "Z"),
		"expires_at_utc": expires_at.isoformat().replace("+00:00", "Z"),
	}

	snapshot_cache.save_snapshot(
		db_path=config.CACHE_DB_PATH,
		snapshot=snapshot,
		tickets=core_rows,
		comments=all_comments,
	)

	comment_map: dict[int, list[dict[str, Any]]] = {}
	for c in all_comments:
		ticket_id = int(c.get("ticket_id", 0) or 0)
		comment_map.setdefault(ticket_id, []).append(c)

	for values in comment_map.values():
		values.sort(key=lambda x: x.get("commented_at_utc", ""))

	return snapshot, core_rows, comment_map, False


def _is_terminal_state(state: str) -> bool:
	normalized = state.strip().lower()
	return normalized in {value.lower() for value in TERMINAL_STATES}


def _build_currently_open_wiql(
	*,
	project: str,
	area_path: str,
	iteration_path: str,
	exclude_tags: tuple[str, ...] = (),
) -> str:
	"""Work items whose current state is not closed/resolved/deleted/removed."""
	conditions = _scope_conditions(project, area_path, iteration_path)
	conditions.extend(_exclude_tags_conditions(exclude_tags))
	conditions.append(f"[System.State] NOT IN ({_quoted_list(TERMINAL_STATES)})")
	where = " AND ".join(conditions)
	return f"SELECT [System.Id] FROM WorkItems WHERE {where}"


def _normalize_area_paths(primary_area_path: str, raw_area_paths: list[str]) -> list[str]:
	values: list[str] = []
	base = primary_area_path.strip()
	if base:
		values.append(base)

	for raw in raw_area_paths:
		for item in str(raw).split(","):
			area = item.strip()
			if area:
				values.append(area)

	seen: set[str] = set()
	ordered: list[str] = []
	for area in values:
		key = area.lower()
		if key in seen:
			continue
		seen.add(key)
		ordered.append(area)

	# Preserve existing behavior (project-wide scope) when no area filter is provided.
	return ordered if ordered else [""]


def _dedupe_tickets_by_id(tickets: list[dict[str, Any]]) -> list[dict[str, Any]]:
	seen: set[int] = set()
	unique: list[dict[str, Any]] = []
	for ticket in tickets:
		ticket_id = int(ticket.get("ticket_id", 0) or 0)
		if ticket_id <= 0:
			continue
		if ticket_id in seen:
			continue
		seen.add(ticket_id)
		unique.append(ticket)
	return unique


def _end_of_day_utc(day: date) -> datetime:
	return datetime(day.year, day.month, day.day, 23, 59, 59, tzinfo=UTC)


def _open_aging_bucket_for_age(age_days: int) -> str | None:
	for label, min_days, max_days in OPEN_AGING_AGE_BUCKETS:
		if age_days < min_days:
			continue
		if max_days is not None and age_days > max_days:
			continue
		return label
	return None


def _open_aging_board_column_label(ticket: dict[str, Any]) -> str:
	column = str(ticket.get("board_column", "") or "").strip()
	return column if column else "Unknown"


def _merge_board_columns_into_tickets(
	tickets: list[dict[str, Any]],
	column_rows: list[dict[str, Any]],
) -> None:
	by_id = {
		int(row.get("ticket_id", 0) or 0): str(row.get("board_column", "") or "")
		for row in column_rows
		if int(row.get("ticket_id", 0) or 0) > 0
	}
	for ticket in tickets:
		ticket_id = int(ticket.get("ticket_id", 0) or 0)
		if ticket_id <= 0:
			continue
		ticket["board_column"] = by_id.get(ticket_id, "")


def _compute_open_aging(
	*,
	tickets: list[dict[str, Any]],
	as_of_date: str,
) -> tuple[int, list[dict[str, Any]], list[dict[str, Any]]]:
	"""Count currently open tickets in fixed age buckets; stack by board column."""
	as_of = _parse_date("asOfDate", as_of_date)
	as_of_dt = _end_of_day_utc(as_of)
	age_rows: list[tuple[int, str]] = []
	open_by_column_counts: dict[str, int] = {}

	for ticket in tickets:
		state = str(ticket.get("state", "") or "").strip() or "Unknown"
		if _is_terminal_state(state):
			continue
		created = _parse_ado_dt(str(ticket.get("created_at_utc", "")))
		if created is None or created > as_of_dt:
			continue
		age_days = int((as_of_dt - created).total_seconds() // 86400)
		if age_days < 0:
			continue
		column = _open_aging_board_column_label(ticket)
		age_rows.append((age_days, column))
		open_by_column_counts[column] = open_by_column_counts.get(column, 0) + 1

	open_total = len(age_rows)
	open_by_column = [
		{"column": column, "count": count}
		for column, count in sorted(open_by_column_counts.items(), key=lambda kv: (-kv[1], kv[0].lower()))
	]
	bucket_rows: list[dict[str, Any]] = []
	for label, min_days, max_days in OPEN_AGING_AGE_BUCKETS:
		in_bucket = [
			(age, column)
			for age, column in age_rows
			if _open_aging_bucket_for_age(age) == label
		]
		count = len(in_bucket)
		pct = (count / open_total * 100.0) if open_total else 0.0
		by_column_counts: dict[str, int] = {}
		for _age, column in in_bucket:
			by_column_counts[column] = by_column_counts.get(column, 0) + 1
		bucket_rows.append(
			{
				"bucket_label": label,
				"min_days": min_days,
				"max_days": max_days,
				"count": count,
				"pct": round(pct, 2),
				"by_column": [
					{"column": column, "count": column_count}
					for column, column_count in sorted(
						by_column_counts.items(), key=lambda kv: (-kv[1], kv[0].lower())
					)
				],
			}
		)

	return open_total, bucket_rows, open_by_column


def _week_bucket_start(day: date, week_start: str) -> date:
	if week_start == "sunday":
		offset = (day.weekday() + 1) % 7
	else:
		offset = day.weekday()
	return day - timedelta(days=offset)


def _month_bucket_start(day: date) -> date:
	return day.replace(day=1)


def _next_month_start(day: date) -> date:
	if day.month == 12:
		return date(day.year + 1, 1, 1)
	return date(day.year, day.month + 1, 1)


def _bucket_start(day: date, grain: str, week_start: str) -> date:
	if grain == "month":
		return _month_bucket_start(day)
	if grain == "day":
		return day
	return _week_bucket_start(day, week_start)


def _next_bucket_start(start: date, grain: str) -> date:
	if grain == "month":
		return _next_month_start(start)
	if grain == "day":
		return start + timedelta(days=1)
	return start + timedelta(days=7)


def _build_bucket_starts(
	*,
	start: date,
	end: date,
	grain: str,
	week_start: str,
) -> list[date]:
	starts: list[date] = []
	current = _bucket_start(start, grain, week_start)
	while current <= end:
		starts.append(current)
		current = _next_bucket_start(current, grain)
	return starts


def _to_utc_date(raw: str) -> date | None:
	dt = _parse_ado_dt(raw)
	if dt is None:
		return None
	return dt.date()


def _compute_opened_closed_flow(
	*,
	opened_tickets: list[dict[str, Any]],
	closed_tickets: list[dict[str, Any]],
	start_date: str,
	end_date: str,
	grain: str,
	week_start: str,
) -> tuple[list[dict[str, Any]], dict[str, int]]:
	start = _parse_date("startDate", start_date)
	end = _parse_date("endDate", end_date)
	bucket_starts = _build_bucket_starts(
		start=start,
		end=end,
		grain=grain,
		week_start=week_start,
	)

	opened_by_bucket: dict[str, int] = {b.isoformat(): 0 for b in bucket_starts}
	closed_by_bucket: dict[str, int] = {b.isoformat(): 0 for b in bucket_starts}

	for ticket in opened_tickets:
		d = _to_utc_date(str(ticket.get("created_at_utc", "")))
		if d is None or d < start or d > end:
			continue
		k = _bucket_start(d, grain, week_start).isoformat()
		if k in opened_by_bucket:
			opened_by_bucket[k] += 1

	for ticket in closed_tickets:
		completion = _completion_at_utc(ticket)
		if completion is None:
			continue
		d = completion.date()
		if d < start or d > end:
			continue
		k = _bucket_start(d, grain, week_start).isoformat()
		if k in closed_by_bucket:
			closed_by_bucket[k] += 1

	buckets: list[dict[str, Any]] = []
	total_opened = 0
	total_closed = 0

	for bucket_start in bucket_starts:
		next_start = _next_bucket_start(bucket_start, grain)
		bucket_end = min(next_start - timedelta(days=1), end)
		key = bucket_start.isoformat()
		opened = opened_by_bucket.get(key, 0)
		closed = closed_by_bucket.get(key, 0)
		net_flow = opened - closed
		total_opened += opened
		total_closed += closed
		buckets.append(
			{
				"bucket_start": bucket_start.isoformat(),
				"bucket_end": bucket_end.isoformat(),
				"opened": opened,
				"closed": closed,
				"net_flow": net_flow,
			}
		)

	totals = {
		"opened_total": total_opened,
		"closed_total": total_closed,
		"net_flow_total": total_opened - total_closed,
	}
	return buckets, totals


def _quoted_list(values: tuple[str, ...]) -> str:
	return ", ".join(f"'{_escape_wiql_string(v)}'" for v in values)


def _scope_conditions(
	project: str,
	area_path: str,
	iteration_path: str,
) -> list[str]:
	conditions = [f"[System.TeamProject] = '{_escape_wiql_string(project)}'"]
	if area_path:
		conditions.append(
			f"[System.AreaPath] UNDER '{_escape_wiql_string(area_path)}'"
		)
	if iteration_path:
		conditions.append(
			f"[System.IterationPath] UNDER '{_escape_wiql_string(iteration_path)}'"
		)
	return conditions


def _exclude_tags_conditions(tags: tuple[str, ...] = ()) -> list[str]:
	conditions: list[str] = []
	for tag in tags:
		normalized = (tag or "").strip()
		if not normalized:
			continue
		conditions.append(
			f"[System.Tags] NOT CONTAINS '{_escape_wiql_string(normalized)}'"
		)
	return conditions


def _reporting_window_overlap_conditions(start_date: str, end_date: str) -> list[str]:
	s = _escape_wiql_string(start_date)
	e = _escape_wiql_string(end_date)
	return [
		f"[System.CreatedDate] <= '{e}'",
		f"([Microsoft.VSTS.Common.ClosedDate] >= '{s}' OR [Microsoft.VSTS.Common.ClosedDate] = '')",
	]


def _build_open_or_blocked_wiql(
	*,
	project: str,
	start_date: str,
	end_date: str,
	area_path: str,
	iteration_path: str,
	blocked_only: bool,
	exclude_tags: tuple[str, ...] = (),
) -> str:
	conditions = _scope_conditions(project, area_path, iteration_path)
	conditions.extend(_reporting_window_overlap_conditions(start_date, end_date))
	conditions.extend(_exclude_tags_conditions(exclude_tags))
	if blocked_only:
		conditions.append(f"[System.State] = '{_escape_wiql_string(BLOCKED_STATE)}'")
	else:
		conditions.append(f"[System.State] IN ({_quoted_list(OPEN_STATES)})")

	where = " AND ".join(conditions)
	as_of = f"{_escape_wiql_string(end_date)}T23:59:59Z"
	return (
		"SELECT [System.Id] FROM WorkItems "
		f"WHERE {where} "
		f"ASOF '{as_of}'"
	)


def _build_state_as_of_wiql(
	*,
	project: str,
	start_date: str,
	end_date: str,
	area_path: str,
	iteration_path: str,
	state: str,
	exclude_tags: tuple[str, ...] = (),
) -> str:
	conditions = _scope_conditions(project, area_path, iteration_path)
	conditions.extend(_reporting_window_overlap_conditions(start_date, end_date))
	conditions.extend(_exclude_tags_conditions(exclude_tags))
	conditions.append(f"[System.State] = '{_escape_wiql_string(state)}'")

	where = " AND ".join(conditions)
	as_of = f"{_escape_wiql_string(end_date)}T23:59:59Z"
	return (
		"SELECT [System.Id] FROM WorkItems "
		f"WHERE {where} "
		f"ASOF '{as_of}'"
	)


def _build_board_column_as_of_wiql(
	*,
	project: str,
	start_date: str,
	end_date: str,
	area_path: str,
	iteration_path: str,
	column: str,
	exclude_tags: tuple[str, ...] = (),
) -> str:
	conditions = _scope_conditions(project, area_path, iteration_path)
	conditions.extend(_reporting_window_overlap_conditions(start_date, end_date))
	conditions.extend(_exclude_tags_conditions(exclude_tags))
	conditions.append(f"[System.BoardColumn] = '{_escape_wiql_string(column)}'")

	where = " AND ".join(conditions)
	as_of = f"{_escape_wiql_string(end_date)}T23:59:59Z"
	return (
		"SELECT [System.Id] FROM WorkItems "
		f"WHERE {where} "
		f"ASOF '{as_of}'"
	)


def _build_overlap_as_of_wiql(
	*,
	project: str,
	start_date: str,
	end_date: str,
	area_path: str,
	iteration_path: str,
	exclude_tags: tuple[str, ...] = (),
) -> str:
	conditions = _scope_conditions(project, area_path, iteration_path)
	conditions.extend(_reporting_window_overlap_conditions(start_date, end_date))
	conditions.extend(_exclude_tags_conditions(exclude_tags))
	conditions.append("[System.State] <> ''")

	where = " AND ".join(conditions)
	as_of = f"{_escape_wiql_string(end_date)}T23:59:59Z"
	return (
		"SELECT [System.Id] FROM WorkItems "
		f"WHERE {where} "
		f"ASOF '{as_of}'"
	)


def _build_states_as_of_wiql(
	*,
	project: str,
	start_date: str,
	end_date: str,
	area_path: str,
	iteration_path: str,
	states: tuple[str, ...],
	exclude_tags: tuple[str, ...] = (),
) -> str:
	conditions = _scope_conditions(project, area_path, iteration_path)
	conditions.extend(_reporting_window_overlap_conditions(start_date, end_date))
	conditions.extend(_exclude_tags_conditions(exclude_tags))
	conditions.append(f"[System.State] IN ({_quoted_list(states)})")
	where = " AND ".join(conditions)
	as_of = f"{_escape_wiql_string(end_date)}T23:59:59Z"
	return (
		"SELECT [System.Id] FROM WorkItems "
		f"WHERE {where} "
		f"ASOF '{as_of}'"
	)


def _build_closed_wiql(
	*,
	project: str,
	start_date: str,
	end_date: str,
	area_path: str,
	iteration_path: str,
	exclude_tags: tuple[str, ...] = (),
) -> str:
	"""Work items in a terminal state completed in-range via Closed Date or Resolved Date."""
	conditions = _scope_conditions(project, area_path, iteration_path)
	conditions.extend(_exclude_tags_conditions(exclude_tags))
	conditions.append(f"[System.State] IN ({_quoted_list(CLOSED_STATES)})")
	start = _escape_wiql_string(start_date)
	end = _escape_wiql_string(end_date)
	conditions.append(
		"("
		f"([Microsoft.VSTS.Common.ClosedDate] >= '{start}' "
		f"AND [Microsoft.VSTS.Common.ClosedDate] <= '{end}') "
		f"OR ([Microsoft.VSTS.Common.ResolvedDate] >= '{start}' "
		f"AND [Microsoft.VSTS.Common.ResolvedDate] <= '{end}')"
		")"
	)
	where = " AND ".join(conditions)
	return f"SELECT [System.Id] FROM WorkItems WHERE {where}"


def _build_closed_states_in_range_wiql(
	*,
	project: str,
	start_date: str,
	end_date: str,
	area_path: str,
	iteration_path: str,
	states: tuple[str, ...],
	exclude_tags: tuple[str, ...] = (),
) -> str:
	conditions = _scope_conditions(project, area_path, iteration_path)
	conditions.extend(_exclude_tags_conditions(exclude_tags))
	conditions.append(f"[System.State] IN ({_quoted_list(states)})")
	conditions.append(
		f"[Microsoft.VSTS.Common.ClosedDate] >= '{_escape_wiql_string(start_date)}'"
	)
	conditions.append(
		f"[Microsoft.VSTS.Common.ClosedDate] <= '{_escape_wiql_string(end_date)}'"
	)
	where = " AND ".join(conditions)
	return f"SELECT [System.Id] FROM WorkItems WHERE {where}"


def _build_tag_wiql(
	*,
	project: str,
	tag: str,
	start_date: str,
	end_date: str,
	area_path: str,
	iteration_path: str,
) -> str:
	conditions = _scope_conditions(project, area_path, iteration_path)
	conditions.extend(_reporting_window_overlap_conditions(start_date, end_date))
	conditions.append(f"[System.Tags] CONTAINS '{_escape_wiql_string(tag)}'")
	where = " AND ".join(conditions)
	return f"SELECT [System.Id] FROM WorkItems WHERE {where}"


def _build_tag_ticket_counts_wiql(
	*,
	project: str,
	tag: str,
	start_date: str,
	end_date: str,
	area_path: str,
	iteration_path: str,
) -> str:
	"""Count work items created in [start_date, end_date] whose tags contain tag."""
	conditions = _scope_conditions(project, area_path, iteration_path)
	conditions.append("[System.State] <> ''")
	conditions.append(
		f"[System.CreatedDate] >= '{_escape_wiql_string(start_date)}'"
	)
	conditions.append(
		f"[System.CreatedDate] <= '{_escape_wiql_string(end_date)}'"
	)
	conditions.append(f"[System.Tags] CONTAINS '{_escape_wiql_string(tag)}'")
	where = " AND ".join(conditions)
	return f"SELECT [System.Id] FROM WorkItems WHERE {where}"


BOARD_TAG_SNAPSHOT_NO_TAG = "No tag"


def _parse_ado_tags_field(raw: Any) -> list[str]:
	text = str(raw or "").strip()
	if not text:
		return []
	return [part.strip() for part in text.split(";") if part.strip()]


def _merge_tag_open_closed_counts(
	target: dict[str, dict[str, int]],
	source: dict[str, dict[str, int]],
) -> None:
	for tag, counts in source.items():
		row = target.setdefault(tag, {"open": 0, "closed": 0})
		row["open"] += counts["open"]
		row["closed"] += counts["closed"]


def _accumulate_tag_activity_counts(
	counts: dict[str, dict[str, int]],
	ticket_ids: list[int],
	raw_items: list[dict[str, Any]],
	*,
	bucket: str,
) -> None:
	tags_by_id: dict[int, list[str]] = {}
	for raw in raw_items:
		ticket_id = int(raw.get("id") or raw.get("System.Id") or 0)
		if ticket_id <= 0:
			continue
		tags_by_id[ticket_id] = _parse_ado_tags_field(raw.get("System.Tags"))

	for ticket_id in ticket_ids:
		tags = tags_by_id.get(int(ticket_id)) or []
		if not tags:
			tags = [BOARD_TAG_SNAPSHOT_NO_TAG]
		for tag in tags:
			row = counts.setdefault(tag, {"open": 0, "closed": 0})
			row[bucket] += 1


def _compute_board_tag_open_closed_for_scope(
	client: ADOClient,
	*,
	start_date: str,
	end_date: str,
	exclude_tags: tuple[str, ...] = (),
) -> tuple[dict[str, dict[str, int]], bool]:
	"""Open = created in range; closed = closed/resolved in range (same rules as opened-closed-flow)."""
	created_query = _build_created_in_range_wiql(
		project=client.project,
		start_date=start_date,
		end_date=end_date,
		area_path=client.area_path,
		iteration_path=client.iteration_path,
		exclude_tags=exclude_tags,
	)
	closed_query = _build_closed_wiql(
		project=client.project,
		start_date=start_date,
		end_date=end_date,
		area_path=client.area_path,
		iteration_path=client.iteration_path,
		exclude_tags=exclude_tags,
	)

	created_ids, created_truncated = client.run_wiql(created_query)
	closed_ids, closed_truncated = client.run_wiql(closed_query)
	result_truncated = created_truncated or closed_truncated

	counts: dict[str, dict[str, int]] = {}

	if created_ids:
		created_items = client.fetch_work_items_by_fields(created_ids, ["System.Tags"])
		_accumulate_tag_activity_counts(
			counts,
			created_ids,
			created_items,
			bucket="open",
		)

	if closed_ids:
		closed_items = client.fetch_work_items_by_fields(closed_ids, ["System.Tags"])
		_accumulate_tag_activity_counts(
			counts,
			closed_ids,
			closed_items,
			bucket="closed",
		)

	return counts, result_truncated


def _build_created_in_range_wiql(
	*,
	project: str,
	start_date: str,
	end_date: str,
	area_path: str,
	iteration_path: str,
	exclude_tags: tuple[str, ...] = (),
) -> str:
	"""Build WIQL for items created (with creation date) in the date range."""
	conditions = _scope_conditions(project, area_path, iteration_path)
	conditions.extend(_exclude_tags_conditions(exclude_tags))
	conditions.append(f"[System.State] <> ''")
	conditions.append(
		f"[System.CreatedDate] >= '{_escape_wiql_string(start_date)}'"
	)
	conditions.append(
		f"[System.CreatedDate] <= '{_escape_wiql_string(end_date)}'"
	)
	where = " AND ".join(conditions)
	return f"SELECT [System.Id] FROM WorkItems WHERE {where}"


def _build_created_in_range_state_as_of_wiql(
	*,
	project: str,
	start_date: str,
	end_date: str,
	area_path: str,
	iteration_path: str,
	states: tuple[str, ...],
	exclude_tags: tuple[str, ...] = (),
) -> str:
	conditions = _scope_conditions(project, area_path, iteration_path)
	conditions.extend(_exclude_tags_conditions(exclude_tags))
	conditions.append(f"[System.CreatedDate] >= '{_escape_wiql_string(start_date)}'")
	conditions.append(f"[System.CreatedDate] <= '{_escape_wiql_string(end_date)}'")
	conditions.append(f"[System.State] IN ({_quoted_list(states)})")

	where = " AND ".join(conditions)
	as_of = f"{_escape_wiql_string(end_date)}T23:59:59Z"
	return (
		"SELECT [System.Id] FROM WorkItems "
		f"WHERE {where} "
		f"ASOF '{as_of}'"
	)


def _build_created_in_range_board_column_as_of_wiql(
	*,
	project: str,
	start_date: str,
	end_date: str,
	area_path: str,
	iteration_path: str,
	column: str,
	exclude_tags: tuple[str, ...] = (),
) -> str:
	conditions = _scope_conditions(project, area_path, iteration_path)
	conditions.extend(_exclude_tags_conditions(exclude_tags))
	conditions.append(f"[System.CreatedDate] >= '{_escape_wiql_string(start_date)}'")
	conditions.append(f"[System.CreatedDate] <= '{_escape_wiql_string(end_date)}'")
	conditions.append(f"[System.BoardColumn] = '{_escape_wiql_string(column)}'")

	where = " AND ".join(conditions)
	as_of = f"{_escape_wiql_string(end_date)}T23:59:59Z"
	return (
		"SELECT [System.Id] FROM WorkItems "
		f"WHERE {where} "
		f"ASOF '{as_of}'"
	)


def _build_created_in_range_as_of_wiql(
	*,
	project: str,
	start_date: str,
	end_date: str,
	area_path: str,
	iteration_path: str,
	exclude_tags: tuple[str, ...] = (),
) -> str:
	conditions = _scope_conditions(project, area_path, iteration_path)
	conditions.extend(_exclude_tags_conditions(exclude_tags))
	conditions.append(f"[System.CreatedDate] >= '{_escape_wiql_string(start_date)}'")
	conditions.append(f"[System.CreatedDate] <= '{_escape_wiql_string(end_date)}'")
	conditions.append("[System.State] <> ''")

	where = " AND ".join(conditions)
	as_of = f"{_escape_wiql_string(end_date)}T23:59:59Z"
	return (
		"SELECT [System.Id] FROM WorkItems "
		f"WHERE {where} "
		f"ASOF '{as_of}'"
	)


def _normalize_board_column_bucket(column: str) -> str:
	value = (column or "").strip().lower()
	if not value:
		return "other"
	if "block" in value:
		return "blocked"
	if "backlog" in value:
		return "backlog"
	if "resolv" in value:
		return "resolved"
	if "clos" in value:
		return "closed"
	if "activ" in value:
		return "active"
	if "new" in value:
		return "new"
	return "other"


def _aggregate_board_column_counts(rows: list[dict[str, Any]]) -> dict[str, int]:
	counts = {
		"new": 0,
		"active": 0,
		"blocked": 0,
		"backlog": 0,
		"closed": 0,
		"resolved": 0,
		"closed_resolved": 0,
	}
	for row in rows:
		bucket = _normalize_board_column_bucket(str(row.get("board_column", "")))
		if bucket in {"new", "active", "blocked", "backlog", "closed", "resolved"}:
			counts[bucket] += 1

	counts["closed_resolved"] = counts["closed"] + counts["resolved"]
	return counts


def _normalize_tags(tags: list[str]) -> list[str]:
	values: list[str] = []
	for raw in tags:
		for item in raw.split(","):
			tag = item.strip()
			if tag:
				values.append(tag)
	seen: set[str] = set()
	ordered: list[str] = []
	for tag in values:
		if tag not in seen:
			ordered.append(tag)
			seen.add(tag)
	return ordered


_TAG_TICKET_DETAIL_FIELDS = [
	"System.Id",
	"System.Title",
	"System.CreatedDate",
	"Microsoft.VSTS.Common.ClosedDate",
	"Microsoft.VSTS.Common.ResolvedDate",
	"System.Description",
	"System.AssignedTo",
	"System.CreatedBy",
	"System.State",
	"System.BoardColumn",
]


def _strip_html_to_plain(html: str) -> str:
	text = unescape(html or "")
	text = re.sub(r"<br\s*/?>", "\n", text, flags=re.I)
	text = re.sub(r"</p\s*>", "\n", text, flags=re.I)
	text = re.sub(r"<[^>]+>", "", text)
	text = re.sub(r"\r\n?", "\n", text)
	return text.strip()


def _format_ado_date_field(raw: str) -> str:
	dt = _parse_ado_dt(raw)
	if dt is None:
		return ""
	return dt.date().isoformat()


def _identity_display_name(value: Any) -> str:
	if isinstance(value, dict):
		return str(value.get("displayName", "") or "").strip()
	return str(value or "").strip()


def _normalize_tag_ticket_row(item: dict[str, Any]) -> dict[str, Any]:
	ticket_id = int(item.get("id") or item.get("System.Id") or 0)
	closed_raw = str(
		item.get("Microsoft.VSTS.Common.ClosedDate", "") or ""
	).strip()
	resolved_raw = str(
		item.get("Microsoft.VSTS.Common.ResolvedDate", "") or ""
	).strip()
	closed_or_resolved_raw = closed_raw or resolved_raw
	description_html = str(item.get("System.Description", "") or "")
	return {
		"ticket_id": ticket_id,
		"title": str(item.get("System.Title", "") or "").strip(),
		"state": str(item.get("System.State", "") or "").strip(),
		"board_column": str(item.get("System.BoardColumn", "") or "").strip(),
		"created_date": _format_ado_date_field(
			str(item.get("System.CreatedDate", "") or "")
		),
		"closed_or_resolved_date": _format_ado_date_field(closed_or_resolved_raw),
		"description": _strip_html_to_plain(description_html),
		"assigned_to": _identity_display_name(item.get("System.AssignedTo")),
		"requestor": _identity_display_name(item.get("System.CreatedBy")),
	}


def _get_client(
    organization: str = "",
    project: str = "",
    team: str = "",
    iteration_path: str = "",
    area_path: str = "",
) -> ADOClient:
	try:
		return ADOClient(
			organization=_value_or_none(organization),
			project=_value_or_none(project),
			team=_value_or_none(team),
			iteration_path=_value_or_none(iteration_path),
			area_path=_value_or_none(area_path),
		)
	except ValueError as exc:
		raise HTTPException(status_code=400, detail=str(exc)) from exc


def _raise_ado_error(exc: requests.HTTPError) -> None:
	response = exc.response
	status_code = response.status_code if response is not None else 502
	raise HTTPException(status_code=status_code, detail=str(exc)) from exc


def _raise_tenable_error(exc: requests.HTTPError) -> None:
	response = exc.response
	status_code = response.status_code if response is not None else 502
	detail = str(exc)
	if response is not None and response.text:
		detail = f"{detail}: {response.text}"
	raise HTTPException(status_code=status_code, detail=detail) from exc


@app.get("/health")
def health() -> dict[str, str]:
	return {"status": "ok"}


@app.get("/tenable/plugins/summary")
def get_tenable_plugins_summary(
	force_refresh: bool = Query(default=False),
) -> dict[str, Any]:
	headers = _build_tenable_headers()
	try:
		return tenable_plugins.get_plugin_summary(
			db_path=config.CACHE_DB_PATH,
			base_url=config.TENABLE_BASE_URL,
			headers=headers,
			timeout_seconds=config.TENABLE_TIMEOUT_SECONDS,
			force_refresh=force_refresh,
		)
	except requests.HTTPError as exc:
		_raise_tenable_error(exc)
	except requests.Timeout as exc:
		raise HTTPException(status_code=504, detail=f"Tenable API timeout: {exc}") from exc
	except requests.RequestException as exc:
		raise HTTPException(status_code=502, detail=f"Tenable API request failed: {exc}") from exc
	except ValueError as exc:
		raise HTTPException(status_code=502, detail="Tenable API returned non-JSON response.") from exc


def _handle_tenable_plugin_errors(fn):
	try:
		return fn()
	except requests.HTTPError as exc:
		_raise_tenable_error(exc)
	except requests.Timeout as exc:
		raise HTTPException(status_code=504, detail=f"Tenable API timeout: {exc}") from exc
	except requests.RequestException as exc:
		raise HTTPException(status_code=502, detail=f"Tenable API request failed: {exc}") from exc
	except ValueError as exc:
		raise HTTPException(status_code=502, detail="Tenable API returned non-JSON response.") from exc
	except RuntimeError as exc:
		raise HTTPException(status_code=500, detail=str(exc)) from exc


@app.post("/tenable/plugins/refresh")
def post_tenable_plugins_refresh(
	force_refresh: bool = Query(default=False),
) -> dict[str, Any]:
	headers = _build_tenable_headers()
	return _handle_tenable_plugin_errors(
		lambda: tenable_plugins.start_refresh_job(
			db_path=config.CACHE_DB_PATH,
			base_url=config.TENABLE_BASE_URL,
			headers=headers,
			timeout_seconds=config.TENABLE_TIMEOUT_SECONDS,
			force_refresh=force_refresh,
		)
	)


@app.get("/tenable/plugins/jobs/{job_id}")
def get_tenable_plugins_job(job_id: str) -> dict[str, Any]:
	_build_tenable_headers()
	payload = tenable_plugins.get_refresh_job(config.CACHE_DB_PATH, job_id)
	if payload is None:
		raise HTTPException(status_code=404, detail=f"Tenable refresh job '{job_id}' not found.")
	return payload


def _ensure_slack_configured() -> None:
	if not config.SLACK_BOT_TOKEN:
		raise HTTPException(status_code=503, detail="Slack integration is not configured (SLACK_BOT_TOKEN).")
	if not config.SLACK_CHANNEL_ID:
		raise HTTPException(status_code=503, detail="Slack integration is not configured (SLACK_CHANNEL_ID).")


@app.get("/slack/feed/summary")
def get_slack_feed_summary(
	start_date: str = Query(..., alias="startDate"),
	end_date: str = Query(..., alias="endDate"),
	force_refresh: bool = Query(default=False),
) -> dict[str, Any]:
	_ensure_slack_configured()
	start = _parse_date("startDate", start_date)
	end = _parse_date("endDate", end_date)
	if start > end:
		raise HTTPException(status_code=400, detail="startDate must be <= endDate.")
	try:
		return slack_feed.get_feed_summary(
			config.CACHE_DB_PATH,
			start_date=start,
			end_date=end,
			token=config.SLACK_BOT_TOKEN,
			channel_id=config.SLACK_CHANNEL_ID,
			keywords_raw=config.SLACK_KEYWORDS,
			lookback_days=config.SLACK_HISTORY_LOOKBACK_DAYS,
			timeout_seconds=config.SLACK_TIMEOUT_SECONDS,
			force_refresh=force_refresh,
		)
	except ValueError as exc:
		raise HTTPException(status_code=400, detail=str(exc)) from exc
	except RuntimeError as exc:
		raise HTTPException(status_code=502, detail=str(exc)) from exc
	except requests.HTTPError as exc:
		raise HTTPException(status_code=502, detail=f"Slack API error: {exc}") from exc
	except requests.Timeout as exc:
		raise HTTPException(status_code=504, detail=f"Slack API timeout: {exc}") from exc
	except requests.RequestException as exc:
		raise HTTPException(status_code=502, detail=f"Slack API request failed: {exc}") from exc


@app.get("/startup-check")
def startup_check() -> dict[str, Any]:
	"""Validate auth setup and ADO connectivity."""
	client = _get_client()
	try:
		return client.run_startup_check()
	except requests.HTTPError as exc:
		_raise_ado_error(exc)


@app.get("/boards")
def get_boards(
	ado_org: str = Query(default="", alias="ADO_ORG"),
	ado_project: str = Query(default="", alias="ADO_PROJECT"),
	ado_team: str = Query(default="", alias="ADO_TEAM"),
) -> dict[str, Any]:
	client = _get_client(
		organization=ado_org,
		project=ado_project,
		team=ado_team,
	)
	try:
		boards = client.get_boards()
	except requests.HTTPError as exc:
		_raise_ado_error(exc)

	return {
		"organization": client.organization,
		"project": client.project,
		"team": client.team,
		"count": len(boards),
		"boards": boards,
	}


@app.get("/board-details")
def board_details(
	by_type: bool = Query(default=False),
	include_items: bool = Query(default=False),
	ado_org: str = Query(default="", alias="ADO_ORG"),
	ado_project: str = Query(default="", alias="ADO_PROJECT"),
	ado_team: str = Query(default="", alias="ADO_TEAM"),
	ado_iteration_path: str = Query(default="", alias="ADO_ITERATION_PATH"),
	ado_area_path: str = Query(default="", alias="ADO_AREA_PATH"),
) -> dict[str, Any]:
	client = _get_client(
		organization=ado_org,
		project=ado_project,
		team=ado_team,
		iteration_path=ado_iteration_path,
		area_path=ado_area_path,
	)
	try:
		items = client.get_work_items()
	except requests.HTTPError as exc:
		_raise_ado_error(exc)

	payload: dict[str, Any] = {
		"organization": client.organization,
		"project": client.project,
		"team": client.team,
		"iteration_path": client.iteration_path,
		"area_path": client.area_path,
		"total": len(items),
		"by_state": count_by_state(items),
	}
	if by_type:
		payload["by_state_and_type"] = count_by_state_and_type(items)
	if include_items:
		payload["items"] = items
	return payload


@app.get("/tickets-metrics")
def tickets_metrics(
	start_date: str = Query(..., alias="startDate"),
	end_date: str = Query(..., alias="endDate"),
	ado_org: str = Query(..., alias="ADO_ORG"),
	ado_project: str = Query(..., alias="ADO_PROJECT"),
	ado_team: str = Query(default="", alias="ADO_TEAM"),
	ado_iteration_path: str = Query(default="", alias="ADO_ITERATION_PATH"),
	ado_area_path: str = Query(default="", alias="ADO_AREA_PATH"),
) -> dict[str, Any]:
	start = _parse_date("startDate", start_date)
	end = _parse_date("endDate", end_date)
	if start > end:
		raise HTTPException(status_code=400, detail="startDate must be <= endDate.")

	client = _get_client(
		organization=ado_org,
		project=ado_project,
		team=ado_team,
		iteration_path=ado_iteration_path,
		area_path=ado_area_path,
	)

	excluded_tags = (DEV_TEAM_REVIEW_TAG,)

	new_query = _build_state_as_of_wiql(
		project=client.project,
		start_date=start_date,
		end_date=end_date,
		area_path=client.area_path,
		iteration_path=client.iteration_path,
		state="New",
		exclude_tags=excluded_tags,
	)
	active_query = _build_state_as_of_wiql(
		project=client.project,
		start_date=start_date,
		end_date=end_date,
		area_path=client.area_path,
		iteration_path=client.iteration_path,
		state="Active",
		exclude_tags=excluded_tags,
	)
	blocked_query = _build_open_or_blocked_wiql(
		project=client.project,
		start_date=start_date,
		end_date=end_date,
		area_path=client.area_path,
		iteration_path=client.iteration_path,
		blocked_only=True,
		exclude_tags=excluded_tags,
	)
	closed_query = _build_closed_wiql(
		project=client.project,
		start_date=start_date,
		end_date=end_date,
		area_path=client.area_path,
		iteration_path=client.iteration_path,
		exclude_tags=excluded_tags,
	)
	created_query = _build_created_in_range_wiql(
		project=client.project,
		start_date=start_date,
		end_date=end_date,
		area_path=client.area_path,
		iteration_path=client.iteration_path,
		exclude_tags=excluded_tags,
	)
	dev_team_review_query = _build_tag_wiql(
		project=client.project,
		tag=DEV_TEAM_REVIEW_TAG,
		start_date=start_date,
		end_date=end_date,
		area_path=client.area_path,
		iteration_path=client.iteration_path,
	)
	backlog_query = _build_state_as_of_wiql(
		project=client.project,
		start_date=start_date,
		end_date=end_date,
		area_path=client.area_path,
		iteration_path=client.iteration_path,
		state="Backlog",
		exclude_tags=excluded_tags,
	)
	closed_resolved_query = _build_closed_states_in_range_wiql(
		project=client.project,
		start_date=start_date,
		end_date=end_date,
		area_path=client.area_path,
		iteration_path=client.iteration_path,
		states=("Closed", "Resolved"),
		exclude_tags=excluded_tags,
	)
	snapshot_columns_query = _build_overlap_as_of_wiql(
		project=client.project,
		start_date=start_date,
		end_date=end_date,
		area_path=client.area_path,
		iteration_path=client.iteration_path,
		exclude_tags=excluded_tags,
	)
	created_new_query = _build_created_in_range_state_as_of_wiql(
		project=client.project,
		start_date=start_date,
		end_date=end_date,
		area_path=client.area_path,
		iteration_path=client.iteration_path,
		states=("New",),
		exclude_tags=excluded_tags,
	)
	created_active_query = _build_created_in_range_state_as_of_wiql(
		project=client.project,
		start_date=start_date,
		end_date=end_date,
		area_path=client.area_path,
		iteration_path=client.iteration_path,
		states=("Active",),
		exclude_tags=excluded_tags,
	)
	created_blocked_query = _build_created_in_range_state_as_of_wiql(
		project=client.project,
		start_date=start_date,
		end_date=end_date,
		area_path=client.area_path,
		iteration_path=client.iteration_path,
		states=("Blocked",),
		exclude_tags=excluded_tags,
	)
	created_backlog_query = _build_created_in_range_state_as_of_wiql(
		project=client.project,
		start_date=start_date,
		end_date=end_date,
		area_path=client.area_path,
		iteration_path=client.iteration_path,
		states=("Backlog",),
		exclude_tags=excluded_tags,
	)
	created_closed_query = _build_created_in_range_state_as_of_wiql(
		project=client.project,
		start_date=start_date,
		end_date=end_date,
		area_path=client.area_path,
		iteration_path=client.iteration_path,
		states=("Closed",),
		exclude_tags=excluded_tags,
	)
	created_resolved_query = _build_created_in_range_state_as_of_wiql(
		project=client.project,
		start_date=start_date,
		end_date=end_date,
		area_path=client.area_path,
		iteration_path=client.iteration_path,
		states=("Resolved",),
		exclude_tags=excluded_tags,
	)
	created_columns_query = _build_created_in_range_as_of_wiql(
		project=client.project,
		start_date=start_date,
		end_date=end_date,
		area_path=client.area_path,
		iteration_path=client.iteration_path,
		exclude_tags=excluded_tags,
	)

	try:
		new_ids, new_truncated = client.run_wiql(new_query)
		active_ids, active_truncated = client.run_wiql(active_query)
		blocked_ids, blocked_truncated = client.run_wiql(blocked_query)
		closed_ids, closed_truncated = client.run_wiql(closed_query)
		created_ids, created_truncated = client.run_wiql(created_query)
		dev_team_review_ids, dev_team_review_truncated = client.run_wiql(dev_team_review_query)
		backlog_ids, backlog_truncated = client.run_wiql(backlog_query)
		closed_resolved_ids, closed_resolved_truncated = client.run_wiql(closed_resolved_query)
		created_new_ids, created_new_truncated = client.run_wiql(created_new_query)
		created_active_ids, created_active_truncated = client.run_wiql(created_active_query)
		created_blocked_ids, created_blocked_truncated = client.run_wiql(created_blocked_query)
		created_backlog_ids, created_backlog_truncated = client.run_wiql(created_backlog_query)
		created_closed_ids, created_closed_truncated = client.run_wiql(created_closed_query)
		created_resolved_ids, created_resolved_truncated = client.run_wiql(created_resolved_query)
		snapshot_column_ids, snapshot_column_truncated = client.run_wiql(snapshot_columns_query)
		created_column_ids, created_column_truncated = client.run_wiql(created_columns_query)
	except requests.HTTPError as exc:
		_raise_ado_error(exc)

	snapshot_column_counts = _aggregate_board_column_counts(
		client.get_work_items_board_columns(snapshot_column_ids)
	)
	created_column_counts = _aggregate_board_column_counts(
		client.get_work_items_board_columns(created_column_ids)
	)

	open_count = len(new_ids) + len(active_ids)

	return {
		"organization": client.organization,
		"project": client.project,
		"team": client.team,
		"iteration_path": client.iteration_path,
		"area_path": client.area_path,
		"start_date": start_date,
		"end_date": end_date,
		"created": len(created_ids),
		"new": len(new_ids),
		"active": len(active_ids),
		"open": open_count,
		"closed": len(closed_ids),
		"blocked": len(blocked_ids),
		"backlog": len(backlog_ids),
		"closed_resolved_now": len(closed_resolved_ids),
		"board_column_counts": {
			"new": snapshot_column_counts["new"],
			"active": snapshot_column_counts["active"],
			"blocked": snapshot_column_counts["blocked"],
			"backlog": snapshot_column_counts["backlog"],
			"closed": snapshot_column_counts["closed"],
			"resolved": snapshot_column_counts["resolved"],
			"closed_resolved": snapshot_column_counts["closed_resolved"],
		},
		"created_state_counts": {
			"new": len(created_new_ids),
			"active": len(created_active_ids),
			"blocked": len(created_blocked_ids),
			"backlog": len(created_backlog_ids),
			"closed": len(created_closed_ids),
			"resolved": len(created_resolved_ids),
			"closed_resolved": len(created_closed_ids) + len(created_resolved_ids),
		},
		"created_board_column_counts": {
			"new": created_column_counts["new"],
			"active": created_column_counts["active"],
			"blocked": created_column_counts["blocked"],
			"backlog": created_column_counts["backlog"],
			"closed": created_column_counts["closed"],
			"resolved": created_column_counts["resolved"],
			"closed_resolved": created_column_counts["closed_resolved"],
		},
		"dev_team_review": len(dev_team_review_ids),
		"result_truncated": (
			new_truncated
			or active_truncated
			or blocked_truncated
			or closed_truncated
			or created_truncated
			or dev_team_review_truncated
			or backlog_truncated
			or closed_resolved_truncated
			or created_new_truncated
			or created_active_truncated
			or created_blocked_truncated
			or created_backlog_truncated
			or created_closed_truncated
			or created_resolved_truncated
			or snapshot_column_truncated
			or created_column_truncated
		),
	}


@app.get("/tag-ticket-counts")
def tag_ticket_counts(
	start_date: str = Query(..., alias="startDate"),
	end_date: str = Query(..., alias="endDate"),
	ado_org: str = Query(..., alias="ADO_ORG"),
	ado_project: str = Query(..., alias="ADO_PROJECT"),
	ado_team: str = Query(default="", alias="ADO_TEAM"),
	ado_iteration_path: str = Query(default="", alias="ADO_ITERATION_PATH"),
	ado_area_path: str = Query(default="", alias="ADO_AREA_PATH"),
	tags: list[str] = Query(..., alias="tags"),
) -> dict[str, Any]:
	start = _parse_date("startDate", start_date)
	end = _parse_date("endDate", end_date)
	if start > end:
		raise HTTPException(status_code=400, detail="startDate must be <= endDate.")

	normalized_tags = _normalize_tags(tags)
	if not normalized_tags:
		raise HTTPException(
			status_code=400,
			detail="At least one non-empty tag is required.",
		)

	client = _get_client(
		organization=ado_org,
		project=ado_project,
		team=ado_team,
		iteration_path=ado_iteration_path,
		area_path=ado_area_path,
	)

	rows: list[dict[str, Any]] = []
	result_truncated = False
	try:
		for tag in normalized_tags:
			query = _build_tag_ticket_counts_wiql(
				project=client.project,
				tag=tag,
				start_date=start_date,
				end_date=end_date,
				area_path=client.area_path,
				iteration_path=client.iteration_path,
			)
			ids, truncated = client.run_wiql(query)
			rows.append({"tag": tag, "count": len(ids)})
			result_truncated = result_truncated or truncated
	except requests.HTTPError as exc:
		_raise_ado_error(exc)

	return {
		"organization": client.organization,
		"project": client.project,
		"team": client.team,
		"iteration_path": client.iteration_path,
		"area_path": client.area_path,
		"start_date": start_date,
		"end_date": end_date,
		"rows": rows,
		"result_truncated": result_truncated,
	}


@app.get("/tag-open-closed-counts")
def tag_open_closed_counts(
	start_date: str = Query(..., alias="startDate"),
	end_date: str = Query(..., alias="endDate"),
	ado_org: str = Query(..., alias="ADO_ORG"),
	ado_project: str = Query(..., alias="ADO_PROJECT"),
	ado_team: str = Query(default="", alias="ADO_TEAM"),
	ado_iteration_path: str = Query(default="", alias="ADO_ITERATION_PATH"),
	ado_area_path: str = Query(default="", alias="ADO_AREA_PATH"),
	ado_area_paths: list[str] = Query(default=[], alias="ADO_AREA_PATHS"),
) -> dict[str, Any]:
	start = _parse_date("startDate", start_date)
	end = _parse_date("endDate", end_date)
	if start > end:
		raise HTTPException(status_code=400, detail="startDate must be <= endDate.")

	area_paths = _normalize_area_paths(ado_area_path, ado_area_paths)
	if not area_paths:
		raise HTTPException(
			status_code=400,
			detail="ADO_AREA_PATH or ADO_AREA_PATHS is required.",
		)

	excluded_tags = (DEV_TEAM_REVIEW_TAG,)
	merged_counts: dict[str, dict[str, int]] = {}
	result_truncated = False
	primary_client: ADOClient | None = None

	try:
		for scope_area_path in area_paths:
			client = _get_client(
				organization=ado_org,
				project=ado_project,
				team=ado_team,
				iteration_path=ado_iteration_path,
				area_path=scope_area_path,
			)
			if primary_client is None:
				primary_client = client
			scope_counts, truncated = _compute_board_tag_open_closed_for_scope(
				client,
				start_date=start_date,
				end_date=end_date,
				exclude_tags=excluded_tags,
			)
			_merge_tag_open_closed_counts(merged_counts, scope_counts)
			result_truncated = result_truncated or truncated
	except requests.HTTPError as exc:
		_raise_ado_error(exc)

	if primary_client is None:
		raise HTTPException(status_code=500, detail="Failed to initialize ADO client.")

	rows: list[dict[str, Any]] = []
	for tag, counts in merged_counts.items():
		open_count = counts["open"]
		closed_count = counts["closed"]
		rows.append(
			{
				"tag": tag,
				"open": open_count,
				"closed": closed_count,
				"total": open_count + closed_count,
			}
		)

	rows.sort(
		key=lambda row: (
			1 if row["tag"] == BOARD_TAG_SNAPSHOT_NO_TAG else 0,
			-row["total"],
			row["tag"].lower(),
		),
	)

	return {
		"organization": primary_client.organization,
		"project": primary_client.project,
		"team": primary_client.team,
		"iteration_path": primary_client.iteration_path,
		"area_path": primary_client.area_path,
		"area_paths": area_paths,
		"start_date": start_date,
		"end_date": end_date,
		"rows": rows,
		"result_truncated": result_truncated,
	}


@app.get("/tag-tickets")
def tag_tickets(
	start_date: str = Query(..., alias="startDate"),
	end_date: str = Query(..., alias="endDate"),
	ado_org: str = Query(..., alias="ADO_ORG"),
	ado_project: str = Query(..., alias="ADO_PROJECT"),
	ado_team: str = Query(default="", alias="ADO_TEAM"),
	ado_iteration_path: str = Query(default="", alias="ADO_ITERATION_PATH"),
	ado_area_path: str = Query(default="", alias="ADO_AREA_PATH"),
	tag: str = Query(..., alias="tag"),
) -> dict[str, Any]:
	start = _parse_date("startDate", start_date)
	end = _parse_date("endDate", end_date)
	if start > end:
		raise HTTPException(status_code=400, detail="startDate must be <= endDate.")

	normalized_tag = tag.strip()
	if not normalized_tag:
		raise HTTPException(status_code=400, detail="A non-empty tag is required.")

	client = _get_client(
		organization=ado_org,
		project=ado_project,
		team=ado_team,
		iteration_path=ado_iteration_path,
		area_path=ado_area_path,
	)

	try:
		query = _build_tag_ticket_counts_wiql(
			project=client.project,
			tag=normalized_tag,
			start_date=start_date,
			end_date=end_date,
			area_path=client.area_path,
			iteration_path=client.iteration_path,
		)
		ids, truncated = client.run_wiql(query)
		raw_items = client.fetch_work_items_by_fields(ids, _TAG_TICKET_DETAIL_FIELDS)
		tickets = [_normalize_tag_ticket_row(item) for item in raw_items]
		tickets.sort(key=lambda row: row.get("created_date", ""), reverse=True)
	except requests.HTTPError as exc:
		_raise_ado_error(exc)

	return {
		"organization": client.organization,
		"project": client.project,
		"team": client.team,
		"iteration_path": client.iteration_path,
		"area_path": client.area_path,
		"start_date": start_date,
		"end_date": end_date,
		"tag": normalized_tag,
		"tickets": tickets,
		"result_truncated": truncated,
	}


@app.get("/median-first-response-time")
def median_first_response_time(
	start_date: str = Query(..., alias="startDate"),
	end_date: str = Query(..., alias="endDate"),
	ado_org: str = Query(..., alias="ADO_ORG"),
	ado_project: str = Query(..., alias="ADO_PROJECT"),
	ado_team: str = Query(default="", alias="ADO_TEAM"),
	ado_iteration_path: str = Query(default="", alias="ADO_ITERATION_PATH"),
	ado_area_path: str = Query(default="", alias="ADO_AREA_PATH"),
	force_refresh: bool = Query(default=False, alias="forceRefresh"),
) -> dict[str, Any]:
	start = _parse_date("startDate", start_date)
	end = _parse_date("endDate", end_date)
	if start > end:
		raise HTTPException(status_code=400, detail="startDate must be <= endDate.")

	client = _get_client(
		organization=ado_org,
		project=ado_project,
		team=ado_team,
		iteration_path=ado_iteration_path,
		area_path=ado_area_path,
	)
	excluded_tags = (DEV_TEAM_REVIEW_TAG,)

	try:
		snapshot, tickets, comments_by_ticket, cache_hit = _build_scope_snapshot_for_median_first_response(
			client=client,
			start_date=start_date,
			end_date=end_date,
			force_refresh=force_refresh,
			exclude_tags=excluded_tags,
		)
	except requests.HTTPError as exc:
		_raise_ado_error(exc)

	snapshot_id = str(snapshot.get("snapshot_id", ""))
	if config.CACHE_USE_PRECOMPUTED_METRICS and not force_refresh and snapshot_id:
		cached_payload = snapshot_cache.get_metric_result(
			db_path=config.CACHE_DB_PATH,
			snapshot_id=snapshot_id,
			metric_name="median_first_response_time",
		)
		if cached_payload is not None:
			return cached_payload

	median_minutes, tickets_in_scope, with_response, without_response = _compute_median_first_response_minutes(
		tickets=tickets,
		comments_by_ticket=comments_by_ticket,
	)
	median_hours = (median_minutes / 60.0) if median_minutes is not None else None

	response_payload = {
		"organization": client.organization,
		"project": client.project,
		"team": client.team,
		"iteration_path": client.iteration_path,
		"area_path": client.area_path,
		"excluded_tags": list(excluded_tags),
		"start_date": start_date,
		"end_date": end_date,
		"population_rule": snapshot.get("population_rule", "created_in_range"),
		"tickets_in_scope": tickets_in_scope,
		"tickets_with_qualifying_response": with_response,
		"tickets_without_qualifying_response": without_response,
		"median_minutes": median_minutes,
		"median_hours": median_hours,
		"result_truncated": bool(snapshot.get("source_result_truncated", False)),
		"enrichment_truncated": bool(snapshot.get("enrichment_truncated", False)),
		"enrichment_tickets_in_scope": snapshot.get("enrichment_tickets_in_scope"),
		"enrichment_tickets_enriched": snapshot.get("enrichment_tickets_enriched"),
		"cache": {
			"snapshot_id": snapshot.get("snapshot_id", ""),
			"hit": cache_hit,
			"built_at_utc": snapshot.get("built_at_utc", ""),
			"expires_at_utc": snapshot.get("expires_at_utc", ""),
		},
		"metric_cache": {
			"hit": False,
			"computed_at_utc": snapshot_cache.now_utc().isoformat().replace("+00:00", "Z"),
		},
	}

	if config.CACHE_USE_PRECOMPUTED_METRICS and snapshot_id:
		snapshot_cache.save_metric_result(
			db_path=config.CACHE_DB_PATH,
			snapshot_id=snapshot_id,
			metric_name="median_first_response_time",
			payload=response_payload,
			computed_at_utc=str(response_payload["metric_cache"]["computed_at_utc"]),
		)

	return response_payload


@app.get("/median-close-time")
def median_close_time(
	start_date: str = Query(..., alias="startDate"),
	end_date: str = Query(..., alias="endDate"),
	ado_org: str = Query(..., alias="ADO_ORG"),
	ado_project: str = Query(..., alias="ADO_PROJECT"),
	ado_team: str = Query(default="", alias="ADO_TEAM"),
	ado_iteration_path: str = Query(default="", alias="ADO_ITERATION_PATH"),
	ado_area_path: str = Query(default="", alias="ADO_AREA_PATH"),
	ado_area_paths: list[str] = Query(default=[], alias="ADO_AREA_PATHS"),
	force_refresh: bool = Query(default=False, alias="forceRefresh"),
) -> dict[str, Any]:
	start = _parse_date("startDate", start_date)
	end = _parse_date("endDate", end_date)
	if start > end:
		raise HTTPException(status_code=400, detail="startDate must be <= endDate.")

	area_paths = _normalize_area_paths(ado_area_path, ado_area_paths)
	excluded_tags = (DEV_TEAM_REVIEW_TAG,)

	all_tickets: list[dict[str, Any]] = []
	result_truncated = False
	cache_scopes: list[dict[str, Any]] = []

	try:
		for scope_area_path in area_paths:
			client = _get_client(
				organization=ado_org,
				project=ado_project,
				team=ado_team,
				iteration_path=ado_iteration_path,
				area_path=scope_area_path,
			)
			snapshot, tickets, _comments_by_ticket, cache_hit = _build_scope_snapshot(
				client=client,
				start_date=start_date,
				end_date=end_date,
				force_refresh=force_refresh,
				exclude_tags=excluded_tags,
			)
			all_tickets.extend(tickets)
			result_truncated = result_truncated or bool(snapshot.get("source_result_truncated", False))
			cache_scopes.append(
				{
					"area_path": scope_area_path,
					"snapshot_id": snapshot.get("snapshot_id", ""),
					"hit": cache_hit,
					"built_at_utc": snapshot.get("built_at_utc", ""),
					"expires_at_utc": snapshot.get("expires_at_utc", ""),
				}
			)
	except requests.HTTPError as exc:
		_raise_ado_error(exc)

	unique_tickets = _dedupe_tickets_by_id(all_tickets)
	median_minutes, tickets_in_scope, closed_with_duration, not_closed_or_invalid = _compute_median_close_minutes(
		tickets=unique_tickets,
	)
	median_hours = (median_minutes / 60.0) if median_minutes is not None else None
	median_days = (median_minutes / (60.0 * 24.0)) if median_minutes is not None else None
	primary_cache = cache_scopes[0] if cache_scopes else {
		"snapshot_id": "",
		"hit": False,
		"built_at_utc": "",
		"expires_at_utc": "",
	}

	response_payload = {
		"organization": ado_org,
		"project": ado_project,
		"team": ado_team,
		"iteration_path": ado_iteration_path,
		"area_path": area_paths[0],
		"area_paths": area_paths,
		"excluded_tags": list(excluded_tags),
		"start_date": start_date,
		"end_date": end_date,
		"population_rule": "created_in_range",
		"tickets_in_scope": tickets_in_scope,
		"tickets_closed_with_valid_duration": closed_with_duration,
		"tickets_not_closed_or_invalid_duration": not_closed_or_invalid,
		"median_minutes": median_minutes,
		"median_hours": median_hours,
		"median_days": median_days,
		"result_truncated": result_truncated,
		"cache": {
			"snapshot_id": primary_cache["snapshot_id"],
			"hit": bool(primary_cache["hit"]),
			"built_at_utc": primary_cache["built_at_utc"],
			"expires_at_utc": primary_cache["expires_at_utc"],
			"scopes": cache_scopes,
		},
		"metric_cache": {
			"hit": False,
			"computed_at_utc": snapshot_cache.now_utc().isoformat().replace("+00:00", "Z"),
		},
	}

	return response_payload


@app.get("/open-aging-metrics")
def open_aging_metrics(
	start_date: str = Query(default="", alias="startDate"),
	end_date: str = Query(default="", alias="endDate"),
	ado_org: str = Query(..., alias="ADO_ORG"),
	ado_project: str = Query(..., alias="ADO_PROJECT"),
	ado_team: str = Query(default="", alias="ADO_TEAM"),
	ado_iteration_path: str = Query(default="", alias="ADO_ITERATION_PATH"),
	ado_area_path: str = Query(default="", alias="ADO_AREA_PATH"),
	ado_area_paths: list[str] = Query(default=[], alias="ADO_AREA_PATHS"),
	as_of_date: str | None = Query(default=None, alias="asOfDate"),
	force_refresh: bool = Query(default=False, alias="forceRefresh"),
) -> dict[str, Any]:
	"""Open ticket aging by board column and fixed created-date age buckets (ignores reporting date range)."""
	today = snapshot_cache.now_utc().date()
	resolved_as_of = as_of_date or today.isoformat()
	as_of = _parse_date("asOfDate", resolved_as_of)
	cache_day = as_of.isoformat()

	area_paths = _normalize_area_paths(ado_area_path, ado_area_paths)
	excluded_tags = (DEV_TEAM_REVIEW_TAG,)

	all_tickets: list[dict[str, Any]] = []
	result_truncated = False
	cache_scopes: list[dict[str, Any]] = []
	column_client: ADOClient | None = None

	try:
		for scope_area_path in area_paths:
			client = _get_client(
				organization=ado_org,
				project=ado_project,
				team=ado_team,
				iteration_path=ado_iteration_path,
				area_path=scope_area_path,
			)
			column_client = client
			open_query = _build_currently_open_wiql(
				project=client.project,
				area_path=client.area_path,
				iteration_path=client.iteration_path,
				exclude_tags=excluded_tags,
			)
			snapshot, tickets, _comments, cache_hit = _build_scope_snapshot_custom(
				client=client,
				start_date=cache_day,
				end_date=cache_day,
				force_refresh=force_refresh,
				population_rule="currently_open",
				query=open_query,
				include_comments=False,
			)
			all_tickets.extend(tickets)
			result_truncated = result_truncated or bool(snapshot.get("source_result_truncated", False))
			cache_scopes.append(
				{
					"area_path": scope_area_path,
					"snapshot_id": snapshot.get("snapshot_id", ""),
					"hit": cache_hit,
					"built_at_utc": snapshot.get("built_at_utc", ""),
					"expires_at_utc": snapshot.get("expires_at_utc", ""),
				}
			)
	except requests.HTTPError as exc:
		_raise_ado_error(exc)

	deduped_tickets = _dedupe_tickets_by_id(all_tickets)
	if deduped_tickets and column_client is not None:
		ticket_ids = [
			int(ticket.get("ticket_id", 0) or 0)
			for ticket in deduped_tickets
			if int(ticket.get("ticket_id", 0) or 0) > 0
		]
		try:
			column_rows = column_client.get_work_items_board_columns(ticket_ids)
		except requests.HTTPError as exc:
			_raise_ado_error(exc)
		_merge_board_columns_into_tickets(deduped_tickets, column_rows)

	open_total, age_bucket_rows, open_by_column = _compute_open_aging(
		tickets=deduped_tickets,
		as_of_date=resolved_as_of,
	)
	primary_cache = cache_scopes[0] if cache_scopes else {
		"snapshot_id": "",
		"hit": False,
		"built_at_utc": "",
		"expires_at_utc": "",
	}

	response_payload = {
		"organization": ado_org,
		"project": ado_project,
		"team": ado_team,
		"iteration_path": ado_iteration_path,
		"area_path": area_paths[0],
		"area_paths": area_paths,
		"start_date": cache_day,
		"end_date": cache_day,
		"as_of_date": resolved_as_of,
		"population_rule": "currently_open",
		"open_tickets_total": open_total,
		"open_by_column": open_by_column,
		"age_buckets": age_bucket_rows,
		"thresholds": age_bucket_rows,
		"result_truncated": result_truncated,
		"cache": {
			"snapshot_id": primary_cache["snapshot_id"],
			"hit": bool(primary_cache["hit"]),
			"built_at_utc": primary_cache["built_at_utc"],
			"expires_at_utc": primary_cache["expires_at_utc"],
			"scopes": cache_scopes,
		},
		"metric_cache": {
			"hit": False,
			"computed_at_utc": snapshot_cache.now_utc().isoformat().replace("+00:00", "Z"),
		},
	}

	return response_payload


@app.get("/opened-closed-flow")
def opened_closed_flow(
	start_date: str = Query(..., alias="startDate"),
	end_date: str = Query(..., alias="endDate"),
	ado_org: str = Query(..., alias="ADO_ORG"),
	ado_project: str = Query(..., alias="ADO_PROJECT"),
	ado_team: str = Query(default="", alias="ADO_TEAM"),
	ado_iteration_path: str = Query(default="", alias="ADO_ITERATION_PATH"),
	ado_area_path: str = Query(default="", alias="ADO_AREA_PATH"),
	ado_area_paths: list[str] = Query(default=[], alias="ADO_AREA_PATHS"),
	grain: str = Query(default="week", alias="grain"),
	week_start: str = Query(default="monday", alias="weekStart"),
	force_refresh: bool = Query(default=False, alias="forceRefresh"),
) -> dict[str, Any]:
	start = _parse_date("startDate", start_date)
	end = _parse_date("endDate", end_date)
	if start > end:
		raise HTTPException(status_code=400, detail="startDate must be <= endDate.")

	grain_normalized = grain.strip().lower()
	if grain_normalized not in {"day", "week", "month"}:
		raise HTTPException(status_code=400, detail="grain must be 'day', 'week', or 'month'.")

	week_start_normalized = week_start.strip().lower()
	if week_start_normalized not in {"monday", "sunday"}:
		raise HTTPException(status_code=400, detail="weekStart must be either 'monday' or 'sunday'.")

	area_paths = _normalize_area_paths(ado_area_path, ado_area_paths)
	excluded_tags = (DEV_TEAM_REVIEW_TAG,)

	all_opened_tickets: list[dict[str, Any]] = []
	all_closed_tickets: list[dict[str, Any]] = []
	created_scope_cache: list[dict[str, Any]] = []
	closed_scope_cache: list[dict[str, Any]] = []
	result_truncated = False

	try:
		for scope_area_path in area_paths:
			client = _get_client(
				organization=ado_org,
				project=ado_project,
				team=ado_team,
				iteration_path=ado_iteration_path,
				area_path=scope_area_path,
			)

			created_query = _build_created_in_range_wiql(
				project=client.project,
				start_date=start_date,
				end_date=end_date,
				area_path=client.area_path,
				iteration_path=client.iteration_path,
				exclude_tags=excluded_tags,
			)
			closed_query = _build_closed_wiql(
				project=client.project,
				start_date=start_date,
				end_date=end_date,
				area_path=client.area_path,
				iteration_path=client.iteration_path,
				exclude_tags=excluded_tags,
			)

			created_snapshot, opened_tickets, _created_comments, created_cache_hit = _build_scope_snapshot_custom(
				client=client,
				start_date=start_date,
				end_date=end_date,
				force_refresh=force_refresh,
				population_rule="created_in_range",
				query=created_query,
				include_comments=False,
			)
			closed_snapshot, closed_tickets, _closed_comments, closed_cache_hit = _build_scope_snapshot_custom(
				client=client,
				start_date=start_date,
				end_date=end_date,
				force_refresh=force_refresh,
				population_rule="closed_in_range",
				query=closed_query,
				include_comments=False,
			)

			all_opened_tickets.extend(opened_tickets)
			all_closed_tickets.extend(closed_tickets)
			result_truncated = result_truncated or bool(created_snapshot.get("source_result_truncated", False)) or bool(closed_snapshot.get("source_result_truncated", False))

			created_scope_cache.append(
				{
					"area_path": scope_area_path,
					"snapshot_id": created_snapshot.get("snapshot_id", ""),
					"hit": created_cache_hit,
					"built_at_utc": created_snapshot.get("built_at_utc", ""),
					"expires_at_utc": created_snapshot.get("expires_at_utc", ""),
				}
			)
			closed_scope_cache.append(
				{
					"area_path": scope_area_path,
					"snapshot_id": closed_snapshot.get("snapshot_id", ""),
					"hit": closed_cache_hit,
					"built_at_utc": closed_snapshot.get("built_at_utc", ""),
					"expires_at_utc": closed_snapshot.get("expires_at_utc", ""),
				}
			)
	except requests.HTTPError as exc:
		_raise_ado_error(exc)

	buckets, totals = _compute_opened_closed_flow(
		opened_tickets=_dedupe_tickets_by_id(all_opened_tickets),
		closed_tickets=_dedupe_tickets_by_id(all_closed_tickets),
		start_date=start_date,
		end_date=end_date,
		grain=grain_normalized,
		week_start=week_start_normalized,
	)
	primary_created_cache = created_scope_cache[0] if created_scope_cache else {
		"snapshot_id": "",
		"hit": False,
		"built_at_utc": "",
		"expires_at_utc": "",
	}
	primary_closed_cache = closed_scope_cache[0] if closed_scope_cache else {
		"snapshot_id": "",
		"hit": False,
		"built_at_utc": "",
		"expires_at_utc": "",
	}

	response_payload = {
		"organization": ado_org,
		"project": ado_project,
		"team": ado_team,
		"iteration_path": ado_iteration_path,
		"area_path": area_paths[0],
		"area_paths": area_paths,
		"start_date": start_date,
		"end_date": end_date,
		"grain": grain_normalized,
		"week_start": week_start_normalized,
		"buckets": buckets,
		"totals": totals,
		"result_truncated": result_truncated,
		"cache": {
			"created_snapshot": {
				"snapshot_id": primary_created_cache["snapshot_id"],
				"hit": bool(primary_created_cache["hit"]),
				"built_at_utc": primary_created_cache["built_at_utc"],
				"expires_at_utc": primary_created_cache["expires_at_utc"],
				"scopes": created_scope_cache,
			},
			"closed_snapshot": {
				"snapshot_id": primary_closed_cache["snapshot_id"],
				"hit": bool(primary_closed_cache["hit"]),
				"built_at_utc": primary_closed_cache["built_at_utc"],
				"expires_at_utc": primary_closed_cache["expires_at_utc"],
				"scopes": closed_scope_cache,
			},
		},
		"metric_cache": {
			"hit": False,
			"computed_at_utc": snapshot_cache.now_utc().isoformat().replace("+00:00", "Z"),
		},
	}

	return response_payload


def _compute_state_snapshot_buckets(
	*,
	start_date: str,
	end_date: str,
	grain: str,
	week_start: str,
	state_counts_by_bucket: dict[str, dict[str, int]],
) -> list[dict[str, Any]]:
	"""
	Build list of state snapshot buckets from state counts keyed by bucket end date ISO string.
	
	Args:
		start_date: YYYY-MM-DD start date string
		end_date: YYYY-MM-DD end date string
		grain: 'week' or 'month'
		week_start: 'monday' or 'sunday'
		state_counts_by_bucket: dict mapping bucket end date ISO string to state counts
	
	Returns:
		List of bucket dicts with bucket_start, bucket_end, new, active, blocked, closed counts
	"""
	start = _parse_date("startDate", start_date)
	end = _parse_date("endDate", end_date)
	bucket_starts = _build_bucket_starts(
		start=start,
		end=end,
		grain=grain,
		week_start=week_start,
	)

	buckets: list[dict[str, Any]] = []
	for bucket_start in bucket_starts:
		bucket_end = _next_bucket_start(bucket_start, grain)
		bucket_end = min(bucket_end - timedelta(days=1), end)
		bucket_end_key = bucket_end.isoformat()
		
		state_counts = state_counts_by_bucket.get(bucket_end_key, {
			"new": 0,
			"active": 0,
			"blocked": 0,
			"closed": 0,
		})
		
		buckets.append({
			"bucket_start": bucket_start.isoformat(),
			"bucket_end": bucket_end.isoformat(),
			"new": state_counts.get("new", 0),
			"active": state_counts.get("active", 0),
			"blocked": state_counts.get("blocked", 0),
			"closed": state_counts.get("closed", 0),
		})
	
	return buckets


@app.get("/state-snapshot-series")
def state_snapshot_series(
	start_date: str = Query(..., alias="startDate"),
	end_date: str = Query(..., alias="endDate"),
	ado_org: str = Query(..., alias="ADO_ORG"),
	ado_project: str = Query(..., alias="ADO_PROJECT"),
	ado_team: str = Query(default="", alias="ADO_TEAM"),
	ado_iteration_path: str = Query(default="", alias="ADO_ITERATION_PATH"),
	ado_area_path: str = Query(default="", alias="ADO_AREA_PATH"),
	ado_area_paths: list[str] = Query(default=[], alias="ADO_AREA_PATHS"),
	grain: str = Query(default="week", alias="grain"),
	week_start: str = Query(default="monday", alias="weekStart"),
	force_refresh: bool = Query(default=False, alias="forceRefresh"),
) -> dict[str, Any]:
	"""
	Return ticket state counts (new, active, blocked, closed) by week or month bucket.
	Each bucket represents the ASOF state at the bucket end date.
	"""
	start = _parse_date("startDate", start_date)
	end = _parse_date("endDate", end_date)
	if start > end:
		raise HTTPException(status_code=400, detail="startDate must be <= endDate.")

	grain_normalized = grain.strip().lower()
	if grain_normalized not in {"week", "month"}:
		raise HTTPException(status_code=400, detail="grain must be either 'week' or 'month'.")

	week_start_normalized = week_start.strip().lower()
	if week_start_normalized not in {"monday", "sunday"}:
		raise HTTPException(status_code=400, detail="weekStart must be either 'monday' or 'sunday'.")

	area_paths = _normalize_area_paths(ado_area_path, ado_area_paths)
	excluded_tags = (DEV_TEAM_REVIEW_TAG,)

	# Build bucket boundaries
	bucket_starts = _build_bucket_starts(
		start=start,
		end=end,
		grain=grain_normalized,
		week_start=week_start_normalized,
	)

	# For each bucket end date, query the state counts at that point in time
	state_counts_by_bucket: dict[str, dict[str, int]] = {}
	result_truncated = False

	try:
		for scope_area_path in area_paths:
			for bucket_start in bucket_starts:
				bucket_end = _next_bucket_start(bucket_start, grain_normalized)
				bucket_end = min(bucket_end - timedelta(days=1), end)
				bucket_end_key = bucket_end.isoformat()
				
				if bucket_end_key not in state_counts_by_bucket:
					state_counts_by_bucket[bucket_end_key] = {
						"new": 0,
						"active": 0,
						"blocked": 0,
						"closed": 0,
					}
				
				client = _get_client(
					organization=ado_org,
					project=ado_project,
					team=ado_team,
					iteration_path=ado_iteration_path,
					area_path=scope_area_path,
				)

				# Query state counts at bucket end date (ASOF)
				bucket_end_str = bucket_end_key
				states_to_query = [("New", "new"), ("Active", "active"), ("Blocked", "blocked"), ("Closed", "closed")]
				
				for ado_state, key in states_to_query:
					query = _build_state_as_of_wiql(
						project=client.project,
						start_date=start_date,
						end_date=bucket_end_str,
						area_path=client.area_path,
						iteration_path=client.iteration_path,
						state=ado_state,
						exclude_tags=excluded_tags,
					)
					
					try:
						ticket_ids, _ = client.run_wiql(query)
						state_counts_by_bucket[bucket_end_key][key] = \
							state_counts_by_bucket[bucket_end_key].get(key, 0) + len(ticket_ids)
					except requests.HTTPError as exc:
						if exc.response.status_code == 400:
							result_truncated = True
						else:
							raise

	except requests.HTTPError as exc:
		_raise_ado_error(exc)

	# Build response buckets
	buckets = _compute_state_snapshot_buckets(
		start_date=start_date,
		end_date=end_date,
		grain=grain_normalized,
		week_start=week_start_normalized,
		state_counts_by_bucket=state_counts_by_bucket,
	)

	return {
		"organization": ado_org,
		"project": ado_project,
		"team": ado_team,
		"iteration_path": ado_iteration_path,
		"area_path": area_paths[0],
		"area_paths": area_paths,
		"start_date": start_date,
		"end_date": end_date,
		"grain": grain_normalized,
		"week_start": week_start_normalized,
		"buckets": buckets,
		"result_truncated": result_truncated,
		"metric_cache": {
			"hit": False,
			"computed_at_utc": snapshot_cache.now_utc().isoformat().replace("+00:00", "Z"),
		},
	}

