import tempfile
import unittest
from unittest.mock import patch

import api
import snapshot_cache


class FakeClient:
    def __init__(self) -> None:
        self.organization = "geico"
        self.project = "Vulnerability Management"
        self.area_path = "Vulnerability Management\\Exceptions"
        self.iteration_path = ""
        self.run_wiql_calls = 0
        self.team = "Vulnerability Management Team"

    def run_wiql(self, query: str, top: int | None = None):
        self.run_wiql_calls += 1
        return [101, 102], False

    def get_work_items_core(self, ids):
        return [
            {
                "ticket_id": 101,
                "created_at_utc": "2026-04-10T10:00:00Z",
                "closed_at_utc": "2026-04-12T10:00:00Z",
                "creator_id": "u1",
                "creator_unique_name": "u1@corp",
                "creator_display_name": "User One",
            },
            {
                "ticket_id": 102,
                "created_at_utc": "2026-04-10T12:00:00Z",
                "closed_at_utc": "",
                "creator_id": "u2",
                "creator_unique_name": "u2@corp",
                "creator_display_name": "User Two",
            },
        ]

    def get_work_item_comments_for_ids(self, work_item_ids: list[int]):
        comments: list[dict] = []
        for work_item_id in work_item_ids:
            comments.extend(self.get_work_item_comments(work_item_id))
        return comments

    def get_first_state_transition_times_parallel(self, work_item_ids, **kwargs):
        return {wid: "2026-04-10T10:30:00Z" for wid in work_item_ids}

    def get_work_item_comments(self, work_item_id: int):
        if work_item_id == 101:
            return [
                {
                    "ticket_id": 101,
                    "comment_id": 1,
                    "commented_at_utc": "2026-04-10T11:00:00Z",
                    "commenter_id": "u1",
                    "commenter_unique_name": "u1@corp",
                    "commenter_display_name": "User One",
                    "is_deleted": False,
                },
                {
                    "ticket_id": 101,
                    "comment_id": 2,
                    "commented_at_utc": "2026-04-10T12:00:00Z",
                    "commenter_id": "agent",
                    "commenter_unique_name": "agent@corp",
                    "commenter_display_name": "Agent",
                    "is_deleted": False,
                },
            ]
        return []


class SnapshotReuseTests(unittest.TestCase):
    def test_same_scope_returns_same_snapshot_reuse(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = f"{tmp}/cache.sqlite3"
            snapshot_cache.init_db(db_path)
            client = FakeClient()

            with patch.object(api.config, "CACHE_DB_PATH", db_path), \
                 patch.object(api.config, "CACHE_TTL_RECENT_MINUTES", 10), \
                 patch.object(api.config, "CACHE_TTL_HISTORICAL_MINUTES", 1440):
                s1, tickets1, comments1, hit1 = api._build_scope_snapshot_for_median_first_response(
                    client=client,
                    start_date="2026-04-01",
                    end_date="2026-04-30",
                    force_refresh=False,
                )
                s2, tickets2, comments2, hit2 = api._build_scope_snapshot_for_median_first_response(
                    client=client,
                    start_date="2026-04-01",
                    end_date="2026-04-30",
                    force_refresh=False,
                )

            self.assertFalse(hit1)
            self.assertTrue(hit2)
            self.assertEqual(s1["snapshot_id"], s2["snapshot_id"])
            self.assertEqual(client.run_wiql_calls, 1)
            self.assertEqual(len(tickets1), len(tickets2))
            self.assertEqual(len(comments1.get(101, [])), len(comments2.get(101, [])))

    def test_force_refresh_rebuilds_snapshot(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = f"{tmp}/cache.sqlite3"
            snapshot_cache.init_db(db_path)
            client = FakeClient()

            with patch.object(api.config, "CACHE_DB_PATH", db_path), \
                 patch.object(api.config, "CACHE_TTL_RECENT_MINUTES", 10), \
                 patch.object(api.config, "CACHE_TTL_HISTORICAL_MINUTES", 1440):
                _s1, _t1, _c1, hit1 = api._build_scope_snapshot(
                    client=client,
                    start_date="2026-04-01",
                    end_date="2026-04-30",
                    force_refresh=False,
                )
                s2, _t2, _c2, hit2 = api._build_scope_snapshot(
                    client=client,
                    start_date="2026-04-01",
                    end_date="2026-04-30",
                    force_refresh=True,
                )

            self.assertFalse(hit1)
            self.assertFalse(hit2)
            self.assertEqual(s2["population_rule"], "created_in_range")
            self.assertEqual(client.run_wiql_calls, 2)

    def test_lean_and_enriched_snapshots_use_different_cache_keys(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = f"{tmp}/cache.sqlite3"
            snapshot_cache.init_db(db_path)
            client = FakeClient()

            with patch.object(api.config, "CACHE_DB_PATH", db_path), \
                 patch.object(api.config, "CACHE_TTL_RECENT_MINUTES", 10), \
                 patch.object(api.config, "CACHE_TTL_HISTORICAL_MINUTES", 1440):
                lean, _, _, _ = api._build_scope_snapshot(
                    client=client,
                    start_date="2026-04-01",
                    end_date="2026-04-30",
                    force_refresh=False,
                )
                enriched, _, _, _ = api._build_scope_snapshot_for_median_first_response(
                    client=client,
                    start_date="2026-04-01",
                    end_date="2026-04-30",
                    force_refresh=False,
                )

            self.assertNotEqual(lean["snapshot_id"], enriched["snapshot_id"])

    def test_enrichment_cap_limits_ado_calls(self):
        class ManyTicketClient(FakeClient):
            def get_work_items_core(self, ids):
                return [
                    {
                        "ticket_id": ticket_id,
                        "created_at_utc": "2026-04-10T10:00:00Z",
                        "closed_at_utc": "",
                        "creator_id": "u1",
                        "creator_unique_name": "u1@corp",
                        "creator_display_name": "User One",
                    }
                    for ticket_id in ids
                ]

            def run_wiql(self, query: str, top: int | None = None):
                return list(range(1, 12)), False

            def get_work_item_comments_for_ids(self, work_item_ids: list[int]):
                self.enriched_comment_ids = list(work_item_ids)
                return []

            def get_first_state_transition_times_parallel(self, work_item_ids, **kwargs):
                self.enriched_transition_ids = list(work_item_ids)
                return {wid: "2026-04-10T10:30:00Z" for wid in work_item_ids}

        with tempfile.TemporaryDirectory() as tmp:
            db_path = f"{tmp}/cache.sqlite3"
            snapshot_cache.init_db(db_path)
            client = ManyTicketClient()

            with patch.object(api.config, "CACHE_DB_PATH", db_path), \
                 patch.object(api.config, "CACHE_TTL_RECENT_MINUTES", 10), \
                 patch.object(api.config, "CACHE_TTL_HISTORICAL_MINUTES", 1440), \
                 patch.object(api.config, "SNAPSHOT_MAX_ENRICHMENT_ITEMS", 3):
                snapshot, _, _, _ = api._build_scope_snapshot_for_median_first_response(
                    client=client,
                    start_date="2026-04-01",
                    end_date="2026-04-30",
                    force_refresh=False,
                )

            self.assertTrue(snapshot["enrichment_truncated"])
            self.assertEqual(snapshot["enrichment_tickets_in_scope"], 11)
            self.assertEqual(snapshot["enrichment_tickets_enriched"], 3)
            self.assertEqual(client.enriched_comment_ids, [1, 2, 3])
            self.assertEqual(client.enriched_transition_ids, [1, 2, 3])


class MedianCalculationTests(unittest.TestCase):
    def test_first_response_edge_cases(self):
        tickets = [
            {
                "ticket_id": 1,
                "created_at_utc": "2026-04-10T10:00:00Z",
                "creator_id": "u1",
                "creator_unique_name": "u1@corp",
                "creator_display_name": "User One",
                "new_to_active_at_utc": "2026-04-10T11:30:00Z",
            },
            {
                "ticket_id": 2,
                "created_at_utc": "2026-04-10T10:00:00Z",
                "creator_id": "u2",
                "creator_unique_name": "u2@corp",
                "creator_display_name": "User Two",
                "new_to_active_at_utc": "2026-04-10T10:20:00Z",
            },
            {
                "ticket_id": 3,
                "created_at_utc": "2026-04-10T10:00:00Z",
                "creator_id": "u3",
                "creator_unique_name": "u3@corp",
                "creator_display_name": "User Three",
                "new_to_active_at_utc": "",
            },
        ]

        comments = {
            1: [
                {
                    "commented_at_utc": "2026-04-10T11:00:00Z",
                    "commenter_id": "u1",
                    "commenter_unique_name": "u1@corp",
                    "commenter_display_name": "User One",
                    "is_deleted": False,
                },
                {
                    "commented_at_utc": "2026-04-10T12:00:00Z",
                    "commenter_id": "agent",
                    "commenter_unique_name": "agent@corp",
                    "commenter_display_name": "Agent",
                    "is_deleted": False,
                },
            ],
            2: [
                {
                    "commented_at_utc": "2026-04-10T11:00:00Z",
                    "commenter_id": "u2",
                    "commenter_unique_name": "u2@corp",
                    "commenter_display_name": "User Two",
                    "is_deleted": False,
                }
            ],
            3: [],
        }

        median, total, with_response, without_response = api._compute_median_first_response_minutes(
            tickets=tickets,
            comments_by_ticket=comments,
        )

        self.assertEqual(total, 3)
        self.assertEqual(with_response, 2)
        self.assertEqual(without_response, 1)
        self.assertEqual(median, 55.0)

    def test_close_time_missing_close_date(self):
        tickets = [
            {
                "ticket_id": 1,
                "created_at_utc": "2026-04-10T10:00:00Z",
                "closed_at_utc": "2026-04-10T11:00:00Z",
            },
            {
                "ticket_id": 2,
                "created_at_utc": "2026-04-10T10:00:00Z",
                "closed_at_utc": "",
            },
            {
                "ticket_id": 3,
                "created_at_utc": "2026-04-10T10:00:00Z",
                "closed_at_utc": "2026-04-10T13:00:00Z",
            },
        ]

        median, total, closed_with_duration, not_closed_or_invalid = api._compute_median_close_minutes(
            tickets=tickets,
        )

        self.assertEqual(total, 3)
        self.assertEqual(closed_with_duration, 2)
        self.assertEqual(not_closed_or_invalid, 1)
        self.assertEqual(median, 120.0)

    def test_close_time_uses_resolved_date_when_closed_date_missing(self):
        tickets = [
            {
                "ticket_id": 1,
                "created_at_utc": "2026-04-10T10:00:00Z",
                "closed_at_utc": "",
                "resolved_at_utc": "2026-04-10T12:00:00Z",
            },
            {
                "ticket_id": 2,
                "created_at_utc": "2026-04-10T10:00:00Z",
                "closed_at_utc": "2026-04-10T14:00:00Z",
                "resolved_at_utc": "2026-04-10T11:00:00Z",
            },
        ]

        median, total, closed_with_duration, not_closed_or_invalid = api._compute_median_close_minutes(
            tickets=tickets,
        )

        self.assertEqual(total, 2)
        self.assertEqual(closed_with_duration, 2)
        self.assertEqual(not_closed_or_invalid, 0)
        # 120 min (resolved) and 240 min (closed); median = 180
        self.assertEqual(median, 180.0)

    def test_completion_at_utc_prefers_closed_over_resolved(self):
        ticket = {
            "closed_at_utc": "2026-04-10T14:00:00Z",
            "resolved_at_utc": "2026-04-10T11:00:00Z",
        }
        completion = api._completion_at_utc(ticket)
        self.assertIsNotNone(completion)
        self.assertEqual(completion.isoformat().replace("+00:00", "Z"), "2026-04-10T14:00:00Z")


class EnrichmentSelectionTests(unittest.TestCase):
    def test_select_enrichment_ticket_ids_stable_cap(self):
        with patch.object(api.config, "SNAPSHOT_MAX_ENRICHMENT_ITEMS", 2):
            selected, truncated = api._select_enrichment_ticket_ids([30, 10, 20, 10])
        self.assertTrue(truncated)
        self.assertEqual(selected, [10, 20])

    def test_select_enrichment_ticket_ids_no_cap_when_zero(self):
        with patch.object(api.config, "SNAPSHOT_MAX_ENRICHMENT_ITEMS", 0):
            selected, truncated = api._select_enrichment_ticket_ids(list(range(1, 6)))
        self.assertFalse(truncated)
        self.assertEqual(selected, [1, 2, 3, 4, 5])


class AgingAndFlowCalculationTests(unittest.TestCase):
    def test_open_aging_age_buckets(self):
        tickets = [
            {
                "ticket_id": 1,
                "created_at_utc": "2026-04-28T00:00:00Z",
                "state": "Active",
                "board_column": "Active",
            },
            {
                "ticket_id": 2,
                "created_at_utc": "2026-04-20T00:00:00Z",
                "state": "New",
                "board_column": "New",
            },
            {
                "ticket_id": 3,
                "created_at_utc": "2026-04-01T00:00:00Z",
                "state": "Closed",
                "board_column": "Closed",
            },
            {
                "ticket_id": 4,
                "created_at_utc": "2026-03-01T00:00:00Z",
                "state": "Blocked",
                "board_column": "Blocked",
            },
            {
                "ticket_id": 5,
                "created_at_utc": "2025-01-01T00:00:00Z",
                "state": "Active",
                "board_column": "Active",
            },
        ]

        total, rows, open_by_column = api._compute_open_aging(
            tickets=tickets,
            as_of_date="2026-04-30",
        )

        self.assertEqual(total, 4)
        self.assertEqual(len(open_by_column), 3)
        self.assertEqual(rows[0]["by_column"][0]["column"], "Active")
        labels = [row["bucket_label"] for row in rows]
        self.assertEqual(labels, ["0-7", "7-14", "15-30", "30-60", "60+"])
        by_label = {row["bucket_label"]: row for row in rows}
        self.assertEqual(by_label["0-7"]["count"], 1)
        self.assertEqual(by_label["0-7"]["pct"], 25.0)
        self.assertEqual(by_label["7-14"]["count"], 1)
        self.assertEqual(by_label["15-30"]["count"], 0)
        self.assertEqual(by_label["30-60"]["count"], 1)
        self.assertEqual(by_label["60+"]["count"], 1)

    def test_opened_closed_flow_weekly(self):
        opened = [
            {"ticket_id": 1, "created_at_utc": "2026-04-01T10:00:00Z"},
            {"ticket_id": 2, "created_at_utc": "2026-04-04T10:00:00Z"},
            {"ticket_id": 3, "created_at_utc": "2026-04-15T10:00:00Z"},
        ]
        closed = [
            {"ticket_id": 4, "closed_at_utc": "2026-04-03T10:00:00Z"},
            {"ticket_id": 5, "closed_at_utc": "2026-04-17T10:00:00Z"},
            {"ticket_id": 6, "closed_at_utc": "2026-04-18T10:00:00Z"},
        ]

        buckets, totals = api._compute_opened_closed_flow(
            opened_tickets=opened,
            closed_tickets=closed,
            start_date="2026-04-01",
            end_date="2026-04-30",
            grain="week",
            week_start="monday",
        )

        self.assertGreaterEqual(len(buckets), 4)
        self.assertEqual(totals["opened_total"], 3)
        self.assertEqual(totals["closed_total"], 3)
        self.assertEqual(totals["net_flow_total"], 0)

    def test_opened_closed_flow_daily(self):
        opened = [
            {"ticket_id": 1, "created_at_utc": "2026-04-01T10:00:00Z"},
            {"ticket_id": 2, "created_at_utc": "2026-04-02T10:00:00Z"},
        ]
        closed = [
            {"ticket_id": 3, "closed_at_utc": "2026-04-01T10:00:00Z"},
        ]

        buckets, totals = api._compute_opened_closed_flow(
            opened_tickets=opened,
            closed_tickets=closed,
            start_date="2026-04-01",
            end_date="2026-04-03",
            grain="day",
            week_start="monday",
        )

        self.assertEqual(len(buckets), 3)

        self.assertEqual(buckets[0]["bucket_start"], "2026-04-01")
        self.assertEqual(buckets[0]["bucket_end"], "2026-04-01")
        self.assertEqual(buckets[0]["opened"], 1)
        self.assertEqual(buckets[0]["closed"], 1)
        self.assertEqual(buckets[0]["net_flow"], 0)

        self.assertEqual(buckets[1]["bucket_start"], "2026-04-02")
        self.assertEqual(buckets[1]["bucket_end"], "2026-04-02")
        self.assertEqual(buckets[1]["opened"], 1)
        self.assertEqual(buckets[1]["closed"], 0)
        self.assertEqual(buckets[1]["net_flow"], 1)

        self.assertEqual(buckets[2]["bucket_start"], "2026-04-03")
        self.assertEqual(buckets[2]["bucket_end"], "2026-04-03")
        self.assertEqual(buckets[2]["opened"], 0)
        self.assertEqual(buckets[2]["closed"], 0)
        self.assertEqual(buckets[2]["net_flow"], 0)

        self.assertEqual(totals["opened_total"], 2)
        self.assertEqual(totals["closed_total"], 1)
        self.assertEqual(totals["net_flow_total"], 1)

    def test_opened_closed_flow_counts_resolved_date_when_no_closed_date(self):
        closed = [
            {
                "ticket_id": 10,
                "closed_at_utc": "",
                "resolved_at_utc": "2026-04-05T14:00:00Z",
            },
        ]

        buckets, totals = api._compute_opened_closed_flow(
            opened_tickets=[],
            closed_tickets=closed,
            start_date="2026-04-01",
            end_date="2026-04-30",
            grain="day",
            week_start="monday",
        )

        self.assertEqual(totals["closed_total"], 1)
        bucket_for_resolved = next(
            (bucket for bucket in buckets if bucket["closed"] == 1),
            None,
        )
        self.assertIsNotNone(bucket_for_resolved)
        self.assertEqual(bucket_for_resolved["bucket_start"], "2026-04-05")


if __name__ == "__main__":
    unittest.main()
