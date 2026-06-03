import json
import os
import tempfile
import unittest
from datetime import UTC, date, datetime, timedelta
from unittest.mock import Mock, patch

import requests

import api
import config
import nvd_client
import slack_feed
import tenable_plugins
from fastapi.testclient import TestClient


class NvdClientTests(unittest.TestCase):
    def test_parse_nvd_cve_item_extracts_cvss_and_summary(self):
        item = {
            "cve": {
                "id": "CVE-2024-1234",
                "descriptions": [{"lang": "en", "value": "Example vulnerability description."}],
                "metrics": {
                    "cvssMetricV31": [
                        {
                            "type": "Primary",
                            "cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"},
                        }
                    ]
                },
            }
        }
        parsed = nvd_client._parse_nvd_cve_item(item)
        self.assertEqual(parsed["cve_id"], "CVE-2024-1234")
        self.assertEqual(parsed["cvss_score"], 9.8)
        self.assertEqual(parsed["severity"], "Critical")
        self.assertIn("Example vulnerability", parsed["summary"])

    def test_enrich_cves_with_status_skips_remaining_lookups_after_connectivity_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "cache.sqlite3")
            nvd_client.init_cve_cache_table(db_path)

            def fail_fetch(cve_id: str, **_kwargs):
                raise requests.ConnectionError("Network blocked")

            with patch.object(nvd_client, "fetch_cve_from_nvd", side_effect=fail_fetch) as fetch_mock:
                results, meta = nvd_client.enrich_cves_with_status(
                    db_path,
                    ["CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003"],
                )

            self.assertEqual(fetch_mock.call_count, 1)
            self.assertEqual(meta["status"], "unavailable")
            self.assertEqual(meta["skipped_count"], 2)
            self.assertEqual(results["CVE-2024-0001"]["severity"], "Unknown")
            self.assertEqual(results["CVE-2024-0003"]["severity"], "Unknown")

    def test_enrich_cves_with_status_continues_after_not_found_response(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "cache.sqlite3")
            nvd_client.init_cve_cache_table(db_path)

            response = Mock()
            response.status_code = 404
            response.raise_for_status.side_effect = requests.HTTPError(response=response)

            def fetch_side_effect(cve_id: str, **_kwargs):
                if cve_id == "CVE-2024-0001":
                    raise requests.HTTPError(response=response)
                return {
                    "cve_id": cve_id,
                    "cvss_score": 8.1,
                    "severity": "High",
                    "summary": "Example",
                }

            with patch.object(nvd_client, "fetch_cve_from_nvd", side_effect=fetch_side_effect) as fetch_mock:
                results, meta = nvd_client.enrich_cves_with_status(
                    db_path,
                    ["CVE-2024-0001", "CVE-2024-0002"],
                )

            self.assertEqual(fetch_mock.call_count, 2)
            self.assertEqual(meta["status"], "ok")
            self.assertEqual(results["CVE-2024-0002"]["severity"], "High")

    def test_enrich_cves_uses_sqlite_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "cache.sqlite3")
            nvd_client.init_cve_cache_table(db_path)

            def fake_fetch(cve_id: str, **_kwargs):
                return {
                    "cve_id": cve_id,
                    "cvss_score": 7.5,
                    "severity": "High",
                    "summary": "Cached lookup",
                }

            with patch.object(nvd_client, "fetch_cve_from_nvd", side_effect=fake_fetch) as fetch_mock:
                first = nvd_client.enrich_cves(db_path, ["CVE-2024-9999"])
                second = nvd_client.enrich_cves(db_path, ["CVE-2024-9999"])

            self.assertEqual(first["CVE-2024-9999"]["severity"], "High")
            self.assertEqual(second["CVE-2024-9999"]["severity"], "High")
            self.assertEqual(fetch_mock.call_count, 1)


class SlackFeedLogicTests(unittest.TestCase):
    def test_extract_cve_ids_and_keywords(self):
        text = "Patch CVE-2024-0001 urgently; this is a critical zero-day issue."
        self.assertEqual(slack_feed.extract_cve_ids(text), ["CVE-2024-0001"])
        keywords = slack_feed.parse_keywords("critical,zero-day")
        self.assertEqual(slack_feed.extract_keywords(text, keywords), ["critical", "zero-day"])

    def test_extract_message_severity_from_tenable_text(self):
        text = "New Plugin ID 318140 with Critical Severity Synopsis for CVE-2026-49389"
        self.assertEqual(slack_feed.extract_message_severity(text), "Critical")

        medium = "Plugin with Medium Severity details and CVE-2026-1111"
        self.assertEqual(slack_feed.extract_message_severity(medium), "Medium")

    def test_build_feed_items_uses_message_severity_when_nvd_unknown(self):
        messages = [
            {
                "message_id": "200.000",
                "posted_at_utc": "2026-05-29T08:00:00Z",
                "text": "CVE-2026-49389 with Critical Severity from Tenable RSS.",
                "permalink": "https://example.test/msg/2",
            },
        ]
        items = slack_feed.build_feed_items(
            messages,
            start_date=date(2026, 5, 29),
            end_date=date(2026, 5, 31),
            keywords=["critical"],
            cve_enrichment={
                "CVE-2026-49389": {
                    "nvd": {
                        "cve_id": "CVE-2026-49389",
                        "cvss_score": None,
                        "severity": "Unknown",
                        "summary": "",
                    }
                }
            },
        )
        self.assertEqual(len(items), 1)
        cve = items[0]["cves"][0]
        self.assertEqual(cve["severity"], "Critical")
        self.assertEqual(cve["severity_source"], "message")

    def test_build_feed_items_uses_tenable_severity_when_nvd_unknown(self):
        messages = [
            {
                "message_id": "200.000",
                "posted_at_utc": "2026-05-29T08:00:00Z",
                "text": "CVE-2024-0001 reported in Tenable catalog.",
                "permalink": "https://example.test/msg/2",
            },
        ]
        items = slack_feed.build_feed_items(
            messages,
            start_date=date(2026, 5, 29),
            end_date=date(2026, 5, 31),
            keywords=["tenable"],
            cve_enrichment={
                "CVE-2024-0001": {
                    "nvd": {
                        "cve_id": "CVE-2024-0001",
                        "cvss_score": None,
                        "severity": "Unknown",
                        "summary": "",
                    },
                    "tenable": {
                        "severity": "High",
                        "plugins": [
                            {
                                "id": 318140,
                                "name": "Example Plugin",
                                "risk_factor": "High",
                                "exploit_available": True,
                                "in_the_news": False,
                            }
                        ],
                    },
                }
            },
        )
        cve = items[0]["cves"][0]
        self.assertEqual(cve["severity"], "High")
        self.assertEqual(cve["severity_source"], "tenable")
        self.assertEqual(len(cve["tenable_plugins"]), 1)
        self.assertEqual(cve["tenable_plugins"][0]["id"], 318140)

    def test_build_feed_items_prefers_tenable_over_message_text(self):
        messages = [
            {
                "message_id": "200.000",
                "posted_at_utc": "2026-05-29T08:00:00Z",
                "text": "CVE-2024-0001 with Low Severity in RSS text.",
                "permalink": "https://example.test/msg/2",
            },
        ]
        items = slack_feed.build_feed_items(
            messages,
            start_date=date(2026, 5, 29),
            end_date=date(2026, 5, 31),
            keywords=["low"],
            cve_enrichment={
                "CVE-2024-0001": {
                    "nvd": {"cve_id": "CVE-2024-0001", "severity": "Unknown", "summary": ""},
                    "tenable": {
                        "severity": "Critical",
                        "plugins": [{"id": 1, "name": "News Plugin", "risk_factor": "Critical"}],
                    },
                }
            },
        )
        cve = items[0]["cves"][0]
        self.assertEqual(cve["severity"], "Critical")
        self.assertEqual(cve["severity_source"], "tenable")

    def test_build_feed_items_prefers_nvd_severity_over_message_text(self):
        messages = [
            {
                "message_id": "200.000",
                "posted_at_utc": "2026-05-29T08:00:00Z",
                "text": "CVE-2024-4242 with Medium Severity in RSS text.",
                "permalink": "https://example.test/msg/2",
            },
        ]
        items = slack_feed.build_feed_items(
            messages,
            start_date=date(2026, 5, 29),
            end_date=date(2026, 5, 31),
            keywords=["critical"],
            cve_enrichment={
                "CVE-2024-4242": {
                    "nvd": {
                        "cve_id": "CVE-2024-4242",
                        "cvss_score": 9.1,
                        "severity": "Critical",
                        "summary": "From NVD",
                    }
                }
            },
        )
        cve = items[0]["cves"][0]
        self.assertEqual(cve["severity"], "Critical")
        self.assertEqual(cve["severity_source"], "nvd")

    def test_build_feed_items_filters_by_date_and_relevance(self):
        messages = [
            {
                "message_id": "100.000",
                "posted_at_utc": "2026-05-28T12:00:00Z",
                "text": "FYI team meeting moved to Friday.",
                "permalink": "https://example.test/msg/1",
            },
            {
                "message_id": "200.000",
                "posted_at_utc": "2026-05-29T08:00:00Z",
                "text": "CVE-2024-4242 reported as critical in the wild.",
                "permalink": "https://example.test/msg/2",
            },
        ]
        items = slack_feed.build_feed_items(
            messages,
            start_date=date(2026, 5, 29),
            end_date=date(2026, 5, 31),
            keywords=["critical"],
            cve_enrichment={
                "CVE-2024-4242": {
                    "nvd": {
                        "cve_id": "CVE-2024-4242",
                        "cvss_score": 9.1,
                        "severity": "Critical",
                        "summary": "Test CVE",
                    }
                }
            },
        )
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["message_id"], "200.000")
        self.assertEqual(items[0]["cves"][0]["cve_id"], "CVE-2024-4242")

    def test_get_feed_summary_cache_hit_skips_fetch(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "cache.sqlite3")
            slack_feed.init_db(db_path)
            messages = [
                {
                    "message_id": "300.000",
                    "posted_at_utc": "2026-05-30T10:00:00Z",
                    "text": "critical CVE-2024-7777 update",
                    "permalink": "https://example.test/msg/3",
                }
            ]
            slack_feed._save_snapshot(db_path, "C123", messages)

            def should_not_fetch(*_args, **_kwargs):
                raise AssertionError("fetch should not run on cache hit")

            with patch.object(
                nvd_client,
                "enrich_cves_with_status",
                return_value=(
                    {"CVE-2024-7777": {"cve_id": "CVE-2024-7777", "severity": "High"}},
                    {"status": "ok", "message": ""},
                ),
            ), patch.object(
                tenable_plugins, "lookup_cves_in_catalog", return_value={}
            ):
                summary = slack_feed.get_feed_summary(
                    db_path,
                    start_date=date(2026, 5, 29),
                    end_date=date(2026, 5, 31),
                    token="xoxb-test",
                    channel_id="C123",
                    keywords_raw="critical",
                    lookback_days=30,
                    timeout_seconds=10,
                    fetch_fn=should_not_fetch,
                )

            self.assertTrue(summary["cache"]["hit"])
            self.assertEqual(len(summary["items"]), 1)
            self.assertEqual(summary["nvd_enrichment"]["status"], "ok")

    def test_get_feed_summary_returns_nvd_unavailable_status(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "cache.sqlite3")
            slack_feed.init_db(db_path)
            messages = [
                {
                    "message_id": "300.000",
                    "posted_at_utc": "2026-05-30T10:00:00Z",
                    "text": "critical CVE-2024-7777 update",
                    "permalink": "https://example.test/msg/3",
                }
            ]
            slack_feed._save_snapshot(db_path, "C123", messages)

            def should_not_fetch(*_args, **_kwargs):
                raise AssertionError("fetch should not run on cache hit")

            with patch.object(
                nvd_client,
                "enrich_cves_with_status",
                return_value=(
                    {"CVE-2024-7777": {"cve_id": "CVE-2024-7777", "severity": "Unknown", "summary": ""}},
                    {
                        "status": "unavailable",
                        "message": "Unable to reach the NVD API.",
                        "detail": "Unable to connect to NVD (network unreachable or blocked).",
                        "skipped_count": 0,
                    },
                ),
            ), patch.object(
                tenable_plugins,
                "lookup_cves_in_catalog",
                return_value={
                    "CVE-2024-7777": {
                        "severity": "High",
                        "plugins": [{"id": 1, "name": "Example", "risk_factor": "High"}],
                    }
                },
            ):
                summary = slack_feed.get_feed_summary(
                    db_path,
                    start_date=date(2026, 5, 29),
                    end_date=date(2026, 5, 31),
                    token="xoxb-test",
                    channel_id="C123",
                    keywords_raw="critical",
                    lookback_days=30,
                    timeout_seconds=10,
                    fetch_fn=should_not_fetch,
                )

            self.assertEqual(summary["nvd_enrichment"]["status"], "unavailable")
            self.assertEqual(summary["items"][0]["cves"][0]["severity"], "High")
            self.assertEqual(summary["items"][0]["cves"][0]["severity_source"], "tenable")


class SlackFeedApiTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(api.app)

    def test_slack_feed_summary_requires_configuration(self):
        with patch.object(config, "SLACK_BOT_TOKEN", ""), patch.object(config, "SLACK_CHANNEL_ID", ""):
            response = self.client.get(
                "/slack/feed/summary",
                params={"startDate": "2026-05-01", "endDate": "2026-05-31"},
            )
        self.assertEqual(response.status_code, 503)

    def test_slack_feed_summary_happy_path(self):
        payload = {
            "items": [
                {
                    "message_id": "1.0",
                    "posted_at_utc": "2026-05-30T10:00:00Z",
                    "snippet": "critical CVE-2024-1111",
                    "permalink": "https://example.test",
                    "keywords": ["critical"],
                    "cves": [{"cve_id": "CVE-2024-1111", "severity": "High"}],
                }
            ],
            "cache": {
                "hit": True,
                "fetched_at_utc": "2026-05-31T00:00:00Z",
                "expires_at_utc": "2026-05-31T01:00:00Z",
                "message_count": 1,
            },
        }
        with patch.object(config, "SLACK_BOT_TOKEN", "xoxb-test"), patch.object(
            config, "SLACK_CHANNEL_ID", "C123"
        ), patch.object(slack_feed, "get_feed_summary", return_value=payload):
            response = self.client.get(
                "/slack/feed/summary",
                params={"startDate": "2026-05-01", "endDate": "2026-05-31"},
            )
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(len(body["items"]), 1)
        self.assertTrue(body["cache"]["hit"])


if __name__ == "__main__":
    unittest.main()
