import tempfile
import unittest
from unittest.mock import Mock, patch

from fastapi.testclient import TestClient

import api
import snapshot_cache


class _FakeClient:
    def __init__(self) -> None:
        self.organization = "geico"
        self.project = "Vulnerability Management"
        self.team = "Vulnerability Management Team"
        self.iteration_path = ""
        self.area_path = "Vulnerability Management\\Exceptions"

    def get_work_items_board_columns(self, ids: list[int]) -> list[dict]:
        return [{"ticket_id": ticket_id, "board_column": "Active"} for ticket_id in ids]


class ApiEndpointIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp_dir = tempfile.TemporaryDirectory()
        self.db_path = f"{self._tmp_dir.name}/cache.sqlite3"
        snapshot_cache.init_db(self.db_path)
        self.client = TestClient(api.app)

    def tearDown(self) -> None:
        self._tmp_dir.cleanup()

    def test_open_aging_metrics_snapshot_cache_hit_metric_always_recomputes(self):
        """Open aging uses snapshot cache only; metric_cache.hit is always false."""
        fake_snapshot = {
            "snapshot_id": "open-snapshot-1",
            "population_rule": "currently_open",
            "source_result_truncated": False,
            "built_at_utc": "2026-05-08T10:00:00Z",
            "expires_at_utc": "2026-05-08T10:30:00Z",
        }
        tickets = [
            {"ticket_id": 1, "created_at_utc": "2026-04-01T00:00:00Z"},
            {"ticket_id": 2, "created_at_utc": "2026-04-20T00:00:00Z"},
        ]

        side_effect_values = [
            (fake_snapshot, tickets, {}, False),
            (fake_snapshot, tickets, {}, True),
        ]

        with patch.object(api.config, "CACHE_DB_PATH", self.db_path), \
             patch.object(api, "_get_client", return_value=_FakeClient()), \
             patch.object(api, "_build_scope_snapshot_custom", side_effect=side_effect_values), \
             patch.object(api, "_compute_open_aging", wraps=api._compute_open_aging) as compute_mock:
            params = {
                "ADO_ORG": "geico",
                "ADO_PROJECT": "Vulnerability Management",
            }
            first = self.client.get("/open-aging-metrics", params=params)
            second = self.client.get("/open-aging-metrics", params=params)

            self.assertEqual(first.status_code, 200)
            self.assertEqual(second.status_code, 200)
            first_json = first.json()
            second_json = second.json()

            self.assertFalse(first_json["metric_cache"]["hit"])
            self.assertFalse(second_json["metric_cache"]["hit"])
            self.assertEqual(compute_mock.call_count, 2)
            self.assertFalse(first_json["cache"]["hit"])
            self.assertTrue(second_json["cache"]["hit"])

    def test_opened_closed_flow_accepts_day_grain(self):
        created_snapshot = {
            "snapshot_id": "created-snapshot-1",
            "population_rule": "created_in_range",
            "source_result_truncated": False,
            "built_at_utc": "2026-05-08T10:00:00Z",
            "expires_at_utc": "2026-05-08T10:30:00Z",
        }
        closed_snapshot = {
            "snapshot_id": "closed-snapshot-1",
            "population_rule": "closed_in_range",
            "source_result_truncated": False,
            "built_at_utc": "2026-05-08T10:00:00Z",
            "expires_at_utc": "2026-05-08T10:30:00Z",
        }
        side_effect_values = [
            (created_snapshot, [], {}, False),
            (closed_snapshot, [], {}, False),
        ]

        with patch.object(api, "_get_client", return_value=_FakeClient()), \
             patch.object(api, "_build_scope_snapshot_custom", side_effect=side_effect_values):
            response = self.client.get(
                "/opened-closed-flow",
                params={
                    "startDate": "2026-04-01",
                    "endDate": "2026-04-30",
                    "ADO_ORG": "geico",
                    "ADO_PROJECT": "Vulnerability Management",
                    "grain": "day",
                },
            )

            self.assertEqual(response.status_code, 200)
            body = response.json()
            self.assertEqual(body["grain"], "day")
            self.assertIn("buckets", body)
            self.assertIn("totals", body)

    def test_opened_closed_flow_snapshot_cache_hit_metric_always_recomputes(self):
        """Opened/closed flow uses snapshot cache only; metric_cache.hit is always false."""
        created_snapshot = {
            "snapshot_id": "created-snapshot-1",
            "population_rule": "created_in_range",
            "source_result_truncated": False,
            "built_at_utc": "2026-05-08T10:00:00Z",
            "expires_at_utc": "2026-05-08T10:30:00Z",
        }
        closed_snapshot = {
            "snapshot_id": "closed-snapshot-1",
            "population_rule": "closed_in_range",
            "source_result_truncated": False,
            "built_at_utc": "2026-05-08T10:00:00Z",
            "expires_at_utc": "2026-05-08T10:30:00Z",
        }
        created_tickets = [
            {"ticket_id": 1, "created_at_utc": "2026-04-02T00:00:00Z"},
            {"ticket_id": 2, "created_at_utc": "2026-04-15T00:00:00Z"},
        ]
        closed_tickets = [
            {"ticket_id": 1, "closed_at_utc": "2026-04-03T00:00:00Z"},
            {"ticket_id": 2, "closed_at_utc": "2026-04-18T00:00:00Z"},
        ]

        side_effect_values = [
            (created_snapshot, created_tickets, {}, False),
            (closed_snapshot, closed_tickets, {}, False),
            (created_snapshot, created_tickets, {}, True),
            (closed_snapshot, closed_tickets, {}, True),
        ]

        with patch.object(api.config, "CACHE_DB_PATH", self.db_path), \
             patch.object(api, "_get_client", return_value=_FakeClient()), \
             patch.object(api, "_build_scope_snapshot_custom", side_effect=side_effect_values), \
             patch.object(api, "_compute_opened_closed_flow", wraps=api._compute_opened_closed_flow) as compute_mock:
            params = {
                "startDate": "2026-04-01",
                "endDate": "2026-04-30",
                "ADO_ORG": "geico",
                "ADO_PROJECT": "Vulnerability Management",
                "grain": "week",
                "weekStart": "monday",
            }
            first = self.client.get("/opened-closed-flow", params=params)
            second = self.client.get("/opened-closed-flow", params=params)

            self.assertEqual(first.status_code, 200)
            self.assertEqual(second.status_code, 200)
            first_json = first.json()
            second_json = second.json()

            self.assertFalse(first_json["metric_cache"]["hit"])
            self.assertFalse(second_json["metric_cache"]["hit"])
            self.assertEqual(compute_mock.call_count, 2)
            self.assertFalse(first_json["cache"]["created_snapshot"]["hit"])
            self.assertFalse(first_json["cache"]["closed_snapshot"]["hit"])
            self.assertTrue(second_json["cache"]["created_snapshot"]["hit"])
            self.assertTrue(second_json["cache"]["closed_snapshot"]["hit"])

    def test_tickets_metrics_excludes_dev_team_review_and_returns_separate_count(self):
        fake_client = _FakeClient()
        fake_client.run_wiql = Mock(
            side_effect=[
                ([1, 2], False),          # new
                ([3, 4, 5], False),       # active
                ([6], False),             # blocked
                ([7, 8], False),          # closed
                ([9, 10, 11], False),     # created
                ([12, 13, 14, 15], False) # dev team review
            ]
        )

        with patch.object(api, "_get_client", return_value=fake_client):
            response = self.client.get(
                "/tickets-metrics",
                params={
                    "startDate": "2026-04-01",
                    "endDate": "2026-04-30",
                    "ADO_ORG": "geico",
                    "ADO_PROJECT": "Vulnerability Management",
                    "ADO_AREA_PATH": "Vulnerability Management\\Exceptions",
                },
            )

        self.assertEqual(response.status_code, 200)
        payload = response.json()
        self.assertEqual(payload["new"], 2)
        self.assertEqual(payload["active"], 3)
        self.assertEqual(payload["open"], 5)
        self.assertEqual(payload["blocked"], 1)
        self.assertEqual(payload["closed"], 2)
        self.assertEqual(payload["created"], 3)
        self.assertEqual(payload["dev_team_review"], 4)

        wiql_queries = [str(call.args[0]) for call in fake_client.run_wiql.call_args_list]
        self.assertEqual(len(wiql_queries), 6)

        for query in wiql_queries[:5]:
            self.assertIn("[System.Tags] NOT CONTAINS 'Dev Team Review'", query)
        self.assertIn("[System.Tags] CONTAINS 'Dev Team Review'", wiql_queries[5])

    def test_tickets_metrics_truncated_includes_dev_team_review_query(self):
        fake_client = _FakeClient()
        fake_client.run_wiql = Mock(
            side_effect=[
                ([1], False),
                ([2], False),
                ([3], False),
                ([4], False),
                ([5], False),
                ([6], True),
            ]
        )

        with patch.object(api, "_get_client", return_value=fake_client):
            response = self.client.get(
                "/tickets-metrics",
                params={
                    "startDate": "2026-04-01",
                    "endDate": "2026-04-30",
                    "ADO_ORG": "geico",
                    "ADO_PROJECT": "Vulnerability Management",
                },
            )

        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json()["result_truncated"])

    def test_tag_tickets_returns_ticket_details(self):
        fake_client = _FakeClient()
        fake_client.run_wiql = Mock(return_value=([101, 102], False))
        fake_client.fetch_work_items_by_fields = Mock(
            return_value=[
                {
                    "id": 101,
                    "System.Title": "Sample ticket",
                    "System.CreatedDate": "2026-04-10T12:00:00Z",
                    "Microsoft.VSTS.Common.ClosedDate": "2026-04-15T18:00:00Z",
                    "Microsoft.VSTS.Common.ResolvedDate": "",
                    "System.Description": "<p>Test <b>description</b></p>",
                    "System.AssignedTo": {"displayName": "Assignee One"},
                    "System.CreatedBy": {"displayName": "Creator Two"},
                    "System.State": "Closed",
                    "System.BoardColumn": "Done",
                },
            ]
        )

        with patch.object(api, "_get_client", return_value=fake_client):
            response = self.client.get(
                "/tag-tickets",
                params={
                    "startDate": "2026-04-01",
                    "endDate": "2026-04-30",
                    "ADO_ORG": "geico",
                    "ADO_PROJECT": "Vulnerability Management",
                    "ADO_AREA_PATH": fake_client.area_path,
                    "tag": "False Positive",
                },
            )

        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(body["tag"], "False Positive")
        self.assertEqual(len(body["tickets"]), 1)
        ticket = body["tickets"][0]
        self.assertEqual(ticket["ticket_id"], 101)
        self.assertEqual(ticket["title"], "Sample ticket")
        self.assertEqual(ticket["created_date"], "2026-04-10")
        self.assertEqual(ticket["closed_or_resolved_date"], "2026-04-15")
        self.assertEqual(ticket["description"], "Test description")
        self.assertEqual(ticket["assigned_to"], "Assignee One")
        self.assertEqual(ticket["requestor"], "Creator Two")
        self.assertEqual(ticket["board_column"], "Done")

    def test_tag_open_closed_counts_discovers_all_tags_with_no_tag_bucket(self):
        fake_client = _FakeClient()
        tag_fields_by_id = {
            1: {"id": 1, "System.Tags": "risk owner; False Positive"},
            2: {"id": 2, "System.Tags": ""},
            3: {"id": 3, "System.Tags": "remediation support"},
            4: {"id": 4, "System.Tags": "risk owner"},
        }

        def _fetch_fields(ids, fields):
            return [tag_fields_by_id[ticket_id] for ticket_id in ids if ticket_id in tag_fields_by_id]

        fake_client.run_wiql = Mock(
            side_effect=[
                ([1, 2, 3], False),
                ([3, 4], False),
            ]
        )
        fake_client.fetch_work_items_by_fields = Mock(side_effect=_fetch_fields)

        with patch.object(api, "_get_client", return_value=fake_client):
            response = self.client.get(
                "/tag-open-closed-counts",
                params={
                    "startDate": "2026-05-16",
                    "endDate": "2026-05-22",
                    "ADO_ORG": "geico",
                    "ADO_PROJECT": "Vulnerability Management",
                    "ADO_AREA_PATH": fake_client.area_path,
                },
            )

        self.assertEqual(response.status_code, 200)
        body = response.json()
        by_tag = {row["tag"]: row for row in body["rows"]}
        self.assertEqual(by_tag["risk owner"]["open"], 1)
        self.assertEqual(by_tag["risk owner"]["closed"], 1)
        self.assertEqual(by_tag["False Positive"]["open"], 1)
        self.assertEqual(by_tag[api.BOARD_TAG_SNAPSHOT_NO_TAG]["open"], 1)
        self.assertEqual(by_tag["remediation support"]["closed"], 1)

    def test_tag_tickets_validation_errors(self):
        response = self.client.get(
            "/tag-tickets",
            params={
                "startDate": "2026-04-30",
                "endDate": "2026-04-01",
                "ADO_ORG": "geico",
                "ADO_PROJECT": "Vulnerability Management",
                "tag": "False Positive",
            },
        )
        self.assertEqual(response.status_code, 400)

        response2 = self.client.get(
            "/tag-tickets",
            params={
                "startDate": "2026-04-01",
                "endDate": "2026-04-30",
                "ADO_ORG": "geico",
                "ADO_PROJECT": "Vulnerability Management",
                "tag": "   ",
            },
        )
        self.assertEqual(response2.status_code, 400)


if __name__ == "__main__":
    unittest.main()
