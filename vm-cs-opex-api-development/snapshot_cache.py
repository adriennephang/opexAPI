from __future__ import annotations

from datetime import UTC, date, datetime, timedelta
import hashlib
import os
import sqlite3
from typing import Any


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
            CREATE TABLE IF NOT EXISTS metric_snapshot (
              snapshot_id TEXT PRIMARY KEY,
              scope_key TEXT NOT NULL UNIQUE,
              organization TEXT NOT NULL,
              project TEXT NOT NULL,
              area_path TEXT NOT NULL DEFAULT '',
              iteration_path TEXT NOT NULL DEFAULT '',
              start_date TEXT NOT NULL,
              end_date TEXT NOT NULL,
              population_rule TEXT NOT NULL,
              source_wiql TEXT NOT NULL,
              source_result_truncated INTEGER NOT NULL,
              tickets_in_scope_count INTEGER NOT NULL,
              built_at_utc TEXT NOT NULL,
              expires_at_utc TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS snapshot_ticket (
              snapshot_id TEXT NOT NULL,
              ticket_id INTEGER NOT NULL,
              created_at_utc TEXT NOT NULL,
              closed_at_utc TEXT NOT NULL DEFAULT '',
                            new_to_active_at_utc TEXT NOT NULL DEFAULT '',
              creator_id TEXT NOT NULL DEFAULT '',
              creator_unique_name TEXT NOT NULL DEFAULT '',
              creator_display_name TEXT NOT NULL DEFAULT '',
              PRIMARY KEY (snapshot_id, ticket_id)
            );

            CREATE TABLE IF NOT EXISTS snapshot_ticket_comment (
              snapshot_id TEXT NOT NULL,
              ticket_id INTEGER NOT NULL,
              comment_id INTEGER NOT NULL,
              commented_at_utc TEXT NOT NULL,
              commenter_id TEXT NOT NULL DEFAULT '',
              commenter_unique_name TEXT NOT NULL DEFAULT '',
              commenter_display_name TEXT NOT NULL DEFAULT '',
              is_deleted INTEGER NOT NULL DEFAULT 0,
              PRIMARY KEY (snapshot_id, ticket_id, comment_id)
            );

                        CREATE TABLE IF NOT EXISTS snapshot_metric_result (
                            snapshot_id TEXT NOT NULL,
                            metric_name TEXT NOT NULL,
                            computed_at_utc TEXT NOT NULL,
                            payload_json TEXT NOT NULL,
                            PRIMARY KEY (snapshot_id, metric_name)
                        );

            CREATE INDEX IF NOT EXISTS idx_snapshot_expiry
              ON metric_snapshot(expires_at_utc);
            CREATE INDEX IF NOT EXISTS idx_ticket_created
              ON snapshot_ticket(snapshot_id, created_at_utc);
            CREATE INDEX IF NOT EXISTS idx_comment_ticket_time
              ON snapshot_ticket_comment(snapshot_id, ticket_id, commented_at_utc);
            """
        )
        conn.commit()

        # Backward-compatible migration for existing databases.
        for migration_sql in (
            "ALTER TABLE snapshot_ticket ADD COLUMN new_to_active_at_utc TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE snapshot_ticket ADD COLUMN resolved_at_utc TEXT NOT NULL DEFAULT ''",
        ):
            try:
                conn.execute(migration_sql)
                conn.commit()
            except sqlite3.OperationalError:
                # Column already exists.
                pass
    finally:
        conn.close()


def build_scope_key(
    *,
    organization: str,
    project: str,
    area_path: str,
    iteration_path: str,
    start_date: str,
    end_date: str,
    population_rule: str,
    snapshot_variant: str = "",
) -> str:
    variant = snapshot_variant.strip()
    variant_part = f"|variant={variant}" if variant else ""
    return (
        "v1"
        f"|org={organization.strip()}"
        f"|project={project.strip()}"
        f"|area={area_path.strip()}"
        f"|iteration={iteration_path.strip()}"
        f"|start={start_date.strip()}"
        f"|end={end_date.strip()}"
        f"|population={population_rule.strip()}"
        f"{variant_part}"
    )


def build_snapshot_id(scope_key: str) -> str:
    return hashlib.sha256(scope_key.encode("utf-8")).hexdigest()


def now_utc() -> datetime:
    return datetime.now(UTC)


def compute_expiry(
    *,
    end_date: date,
    current: datetime,
    recent_ttl_minutes: int,
    historical_ttl_minutes: int,
) -> datetime:
    if end_date >= (current.date() - timedelta(days=1)):
        return current + timedelta(minutes=recent_ttl_minutes)
    return current + timedelta(minutes=historical_ttl_minutes)


def get_valid_snapshot(db_path: str, snapshot_id: str, current: datetime) -> dict[str, Any] | None:
    conn = _connect(db_path)
    try:
        row = conn.execute(
            """
            SELECT *
            FROM metric_snapshot
            WHERE snapshot_id = ?
            """,
            (snapshot_id,),
        ).fetchone()
        if row is None:
            return None

        expires = _parse_dt(row["expires_at_utc"])
        if expires <= current:
            return None
        return dict(row)
    finally:
        conn.close()


def save_snapshot(
    *,
    db_path: str,
    snapshot: dict[str, Any],
    tickets: list[dict[str, Any]],
    comments: list[dict[str, Any]],
) -> None:
    conn = _connect(db_path)
    try:
        conn.execute("BEGIN")
        conn.execute(
            """
            INSERT INTO metric_snapshot (
              snapshot_id, scope_key, organization, project, area_path, iteration_path,
              start_date, end_date, population_rule, source_wiql, source_result_truncated,
              tickets_in_scope_count, built_at_utc, expires_at_utc
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(snapshot_id) DO UPDATE SET
              scope_key=excluded.scope_key,
              organization=excluded.organization,
              project=excluded.project,
              area_path=excluded.area_path,
              iteration_path=excluded.iteration_path,
              start_date=excluded.start_date,
              end_date=excluded.end_date,
              population_rule=excluded.population_rule,
              source_wiql=excluded.source_wiql,
              source_result_truncated=excluded.source_result_truncated,
              tickets_in_scope_count=excluded.tickets_in_scope_count,
              built_at_utc=excluded.built_at_utc,
              expires_at_utc=excluded.expires_at_utc
            """,
            (
                snapshot["snapshot_id"],
                snapshot["scope_key"],
                snapshot["organization"],
                snapshot["project"],
                snapshot["area_path"],
                snapshot["iteration_path"],
                snapshot["start_date"],
                snapshot["end_date"],
                snapshot["population_rule"],
                snapshot["source_wiql"],
                int(bool(snapshot["source_result_truncated"])),
                int(snapshot["tickets_in_scope_count"]),
                snapshot["built_at_utc"],
                snapshot["expires_at_utc"],
            ),
        )

        conn.execute(
            "DELETE FROM snapshot_ticket WHERE snapshot_id = ?",
            (snapshot["snapshot_id"],),
        )
        conn.execute(
            "DELETE FROM snapshot_ticket_comment WHERE snapshot_id = ?",
            (snapshot["snapshot_id"],),
        )
        conn.execute(
            "DELETE FROM snapshot_metric_result WHERE snapshot_id = ?",
            (snapshot["snapshot_id"],),
        )

        conn.executemany(
            """
            INSERT INTO snapshot_ticket (
                            snapshot_id, ticket_id, created_at_utc, closed_at_utc, resolved_at_utc,
                            new_to_active_at_utc,
              creator_id, creator_unique_name, creator_display_name
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    snapshot["snapshot_id"],
                    int(t["ticket_id"]),
                    t.get("created_at_utc", ""),
                    t.get("closed_at_utc", ""),
                    t.get("resolved_at_utc", ""),
                                        t.get("new_to_active_at_utc", ""),
                    t.get("creator_id", ""),
                    t.get("creator_unique_name", ""),
                    t.get("creator_display_name", ""),
                )
                for t in tickets
            ],
        )

        conn.executemany(
            """
            INSERT INTO snapshot_ticket_comment (
              snapshot_id, ticket_id, comment_id, commented_at_utc,
              commenter_id, commenter_unique_name, commenter_display_name, is_deleted
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    snapshot["snapshot_id"],
                    int(c["ticket_id"]),
                    int(c["comment_id"]),
                    c.get("commented_at_utc", ""),
                    c.get("commenter_id", ""),
                    c.get("commenter_unique_name", ""),
                    c.get("commenter_display_name", ""),
                    int(bool(c.get("is_deleted", False))),
                )
                for c in comments
            ],
        )
        conn.commit()
    finally:
        conn.close()


def get_metric_result(db_path: str, snapshot_id: str, metric_name: str) -> dict[str, Any] | None:
    conn = _connect(db_path)
    try:
        row = conn.execute(
            """
            SELECT payload_json, computed_at_utc
            FROM snapshot_metric_result
            WHERE snapshot_id = ? AND metric_name = ?
            """,
            (snapshot_id, metric_name),
        ).fetchone()
        if row is None:
            return None
        import json

        payload = json.loads(str(row["payload_json"]))
        if isinstance(payload, dict):
            payload.setdefault("metric_cache", {})
            payload["metric_cache"]["hit"] = True
            payload["metric_cache"]["computed_at_utc"] = str(row["computed_at_utc"])
        return payload if isinstance(payload, dict) else None
    finally:
        conn.close()


def save_metric_result(
    db_path: str,
    snapshot_id: str,
    metric_name: str,
    payload: dict[str, Any],
    computed_at_utc: str,
) -> None:
    import json

    conn = _connect(db_path)
    try:
        conn.execute(
            """
            INSERT INTO snapshot_metric_result (snapshot_id, metric_name, computed_at_utc, payload_json)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(snapshot_id, metric_name) DO UPDATE SET
              computed_at_utc=excluded.computed_at_utc,
              payload_json=excluded.payload_json
            """,
            (snapshot_id, metric_name, computed_at_utc, json.dumps(payload, separators=(",", ":"))),
        )
        conn.commit()
    finally:
        conn.close()


def load_snapshot_tickets(db_path: str, snapshot_id: str) -> list[dict[str, Any]]:
    conn = _connect(db_path)
    try:
        rows = conn.execute(
            """
            SELECT * FROM snapshot_ticket
            WHERE snapshot_id = ?
            ORDER BY ticket_id ASC
            """,
            (snapshot_id,),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def load_snapshot_comments(db_path: str, snapshot_id: str) -> dict[int, list[dict[str, Any]]]:
    conn = _connect(db_path)
    try:
        rows = conn.execute(
            """
            SELECT * FROM snapshot_ticket_comment
            WHERE snapshot_id = ?
            ORDER BY ticket_id ASC, commented_at_utc ASC
            """,
            (snapshot_id,),
        ).fetchall()
        grouped: dict[int, list[dict[str, Any]]] = {}
        for row in rows:
            as_dict = dict(row)
            ticket_id = int(as_dict["ticket_id"])
            grouped.setdefault(ticket_id, []).append(as_dict)
        return grouped
    finally:
        conn.close()


def _parse_dt(raw: str) -> datetime:
    value = raw.strip()
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)