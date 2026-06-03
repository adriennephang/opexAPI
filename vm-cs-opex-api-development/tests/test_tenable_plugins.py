import json
import json
import os
import tempfile
import time
import unittest
from datetime import UTC, datetime, timedelta
from unittest.mock import Mock, call, patch

import api
import config
import tenable_plugins
from fastapi.testclient import TestClient


class TenablePluginsLogicTests(unittest.TestCase):
    @staticmethod
    def _plugin_page_response(*, status_code: int = 200, plugin_details: list[dict] | None = None):
        response = Mock()
        response.status_code = status_code
        response.raise_for_status = Mock()
        details = plugin_details if plugin_details is not None else [
            {
                "id": 1,
                "name": "Example Plugin",
                "attributes": {},
            }
        ]
        response.json.return_value = {
            "total_count": len(details),
            "data": {"plugin_details": details},
        }
        return response

    def test_build_plugin_summary_aggregates_fields(self):
        plugins = [
            {
                "id": 1,
                "name": "News Plugin",
                "in_the_news": True,
                "exploit_available": True,
                "exploited_by_malware": False,
                "exploit_framework_metasploit": True,
                "unsupported_by_vendor": False,
                "cpe": ["cpe:/o:microsoft:windows:10"],
                "access_vector": "Network",
                "risk_factor": "Critical",
                "cves": ["CVE-2024-0001"],
            },
            {
                "id": 2,
                "name": "Unsupported Local Plugin",
                "in_the_news": False,
                "exploit_available": False,
                "exploited_by_malware": True,
                "exploit_framework_metasploit": False,
                "unsupported_by_vendor": True,
                "cpe": ["cpe:/a:apache:http_server:2.4"],
                "access_vector": "Local-access",
                "risk_factor": "Medium",
                "cves": [],
            },
        ]

        summary = tenable_plugins.build_plugin_summary(plugins)

        self.assertEqual(summary["total_plugins"], 2)
        self.assertEqual(len(summary["high_profile_vulnerabilities"]), 1)
        self.assertEqual(summary["high_profile_vulnerabilities"][0]["name"], "News Plugin")
        self.assertEqual(summary["high_profile_vulnerabilities"][0]["cves"], ["CVE-2024-0001"])
        self.assertEqual(len(summary["unsupported_vulnerabilities"]), 1)
        self.assertEqual(summary["unsupported_vulnerabilities"][0]["name"], "Unsupported Local Plugin")
        self.assertEqual(summary["exploitability"]["exploit_available"], 1)
        self.assertEqual(summary["exploitability"]["exploited_by_malware"], 1)
        self.assertEqual(summary["exploitability"]["exploit_framework_metasploit"], 1)
        vectors = {row["vector"]: row["count"] for row in summary["attack_vector_distribution"]}
        self.assertEqual(vectors["Network"], 1)
        self.assertEqual(vectors["Local-access"], 1)
        platforms = {row["platform"]: row["count"] for row in summary["top_affected_platforms"]}
        self.assertEqual(platforms["microsoft windows"], 1)
        self.assertEqual(platforms["apache http server"], 1)

    def test_lookup_cves_in_catalog_matches_plugins_by_cve(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "cache.sqlite3")
            plugins = [
                {
                    "id": 318140,
                    "name": "Example Plugin",
                    "in_the_news": False,
                    "exploit_available": True,
                    "exploited_by_malware": False,
                    "exploit_framework_metasploit": False,
                    "unsupported_by_vendor": False,
                    "cpe": [],
                    "access_vector": "Network",
                    "risk_factor": "High",
                    "cves": ["CVE-2024-0001"],
                },
                {
                    "id": 99,
                    "name": "Other Plugin",
                    "in_the_news": True,
                    "exploit_available": False,
                    "exploited_by_malware": False,
                    "exploit_framework_metasploit": False,
                    "unsupported_by_vendor": False,
                    "cpe": [],
                    "access_vector": "Network",
                    "risk_factor": "Critical",
                    "cves": ["CVE-2024-0001", "CVE-2024-0002"],
                },
            ]
            tenable_plugins.init_db(db_path)
            tenable_plugins._save_catalog(db_path, plugins, datetime.now(UTC))

            matches = tenable_plugins.lookup_cves_in_catalog(
                db_path,
                ["CVE-2024-0001", "CVE-2024-9999"],
            )

        self.assertIn("CVE-2024-0001", matches)
        self.assertNotIn("CVE-2024-9999", matches)
        self.assertEqual(matches["CVE-2024-0001"]["severity"], "Critical")
        self.assertEqual(len(matches["CVE-2024-0001"]["plugins"]), 2)

    def test_get_plugin_summary_uses_cache_until_expired(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "cache.sqlite3")
            plugins = [
                {
                    "id": 10,
                    "name": "Cached Plugin",
                    "in_the_news": True,
                    "exploit_available": False,
                    "exploited_by_malware": False,
                    "exploit_framework_metasploit": False,
                    "unsupported_by_vendor": False,
                    "cpe": [],
                    "access_vector": "Network",
                    "risk_factor": "High",
                    "cves": ["CVE-2024-9999"],
                }
            ]
            fetched_at = datetime.now(UTC)
            tenable_plugins.init_db(db_path)
            tenable_plugins._save_catalog(db_path, plugins, fetched_at)

            def _should_not_fetch(**_kwargs):
                raise AssertionError("fetch should not run when cache is valid")

            first = tenable_plugins.get_plugin_summary(
                db_path=db_path,
                base_url="https://cloud.tenable.com",
                headers={},
                timeout_seconds=30,
                fetch_fn=_should_not_fetch,
            )
            self.assertTrue(first["cache"]["hit"])
            self.assertEqual(first["total_plugins"], 1)

            expired_at = fetched_at - timedelta(hours=config.TENABLE_PLUGIN_CACHE_TTL_HOURS + 1)
            conn = tenable_plugins._connect(db_path)
            try:
                conn.execute(
                    """
                    UPDATE tenable_plugin_catalog
                    SET fetched_at_utc = ?, expires_at_utc = ?
                    WHERE cache_key = ?
                    """,
                    (
                        tenable_plugins._iso_z(expired_at),
                        tenable_plugins._iso_z(expired_at + timedelta(hours=1)),
                        tenable_plugins.TENABLE_PLUGINS_CACHE_KEY,
                    ),
                )
                conn.commit()
            finally:
                conn.close()

            def _refresh_fetch(**_kwargs):
                return plugins + [
                    {
                        "id": 11,
                        "name": "Fresh Plugin",
                        "in_the_news": False,
                        "exploit_available": False,
                        "exploited_by_malware": False,
                        "exploit_framework_metasploit": False,
                        "unsupported_by_vendor": False,
                        "cpe": [],
                        "access_vector": "Network",
                        "risk_factor": "Low",
                        "cves": [],
                    }
                ]

            second = tenable_plugins.get_plugin_summary(
                db_path=db_path,
                base_url="https://cloud.tenable.com",
                headers={},
                timeout_seconds=30,
                fetch_fn=_refresh_fetch,
            )
            self.assertFalse(second["cache"]["hit"])
            self.assertEqual(second["total_plugins"], 2)

    def test_get_plugin_summary_refreshes_on_corrupted_cache_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "cache.sqlite3")
            plugins = [
                {
                    "id": 10,
                    "name": "Cached Plugin",
                    "in_the_news": True,
                    "exploit_available": False,
                    "exploited_by_malware": False,
                    "exploit_framework_metasploit": False,
                    "unsupported_by_vendor": False,
                    "cpe": [],
                    "access_vector": "Network",
                    "risk_factor": "High",
                    "cves": ["CVE-2024-9999"],
                }
            ]
            fetched_at = datetime.now(UTC)
            tenable_plugins.init_db(db_path)
            tenable_plugins._save_catalog(db_path, plugins, fetched_at)

            conn = tenable_plugins._connect(db_path)
            try:
                conn.execute(
                    """
                    UPDATE tenable_plugin_catalog
                    SET payload_json = ?
                    WHERE cache_key = ?
                    """,
                    ("not-valid-json", tenable_plugins.TENABLE_PLUGINS_CACHE_KEY),
                )
                conn.commit()
            finally:
                conn.close()

            refreshed = plugins + [
                {
                    "id": 11,
                    "name": "Refreshed Plugin",
                    "in_the_news": False,
                    "exploit_available": False,
                    "exploited_by_malware": False,
                    "exploit_framework_metasploit": False,
                    "unsupported_by_vendor": False,
                    "cpe": [],
                    "access_vector": "Network",
                    "risk_factor": "Low",
                    "cves": [],
                }
            ]

            summary = tenable_plugins.get_plugin_summary(
                db_path=db_path,
                base_url="https://cloud.tenable.com",
                headers={},
                timeout_seconds=30,
                fetch_fn=lambda **_kwargs: refreshed,
            )

            self.assertFalse(summary["cache"]["hit"])
            self.assertEqual(summary["total_plugins"], 2)

    def test_fetch_all_plugins_raises_on_non_object_json(self):
        response = Mock()
        response.status_code = 200
        response.raise_for_status = Mock()
        response.json.return_value = []

        with patch("tenable_plugins.requests.get", return_value=response):
            with self.assertRaises(ValueError):
                tenable_plugins.fetch_all_plugins(
                    base_url="https://cloud.tenable.com",
                    headers={},
                    timeout_seconds=30,
                )

    def test_fetch_all_plugins_raises_on_invalid_json(self):
        response = Mock()
        response.status_code = 200
        response.raise_for_status = Mock()
        response.json.side_effect = json.JSONDecodeError(
            "Expecting value", "", 0
        )

        with patch("tenable_plugins.requests.get", return_value=response):
            with self.assertRaises(json.JSONDecodeError):
                tenable_plugins.fetch_all_plugins(
                    base_url="https://cloud.tenable.com",
                    headers={},
                    timeout_seconds=30,
                )

    def test_fetch_all_plugins_retries_429_with_backoff(self):
        rate_limited = Mock(status_code=429)
        success = self._plugin_page_response()

        sleep_fn = Mock()
        with patch(
            "tenable_plugins.requests.get",
            side_effect=[rate_limited, rate_limited, success],
        ):
            plugins = tenable_plugins.fetch_all_plugins(
                base_url="https://cloud.tenable.com",
                headers={},
                timeout_seconds=30,
                sleep_fn=sleep_fn,
            )

        self.assertEqual(len(plugins), 1)
        sleep_fn.assert_has_calls([call(2.0), call(4.0)])

    def test_fetch_all_plugins_fails_after_rate_limit_retries(self):
        rate_limited = Mock(status_code=429)
        sleep_fn = Mock()

        with patch(
            "tenable_plugins.requests.get",
            return_value=rate_limited,
        ):
            with self.assertRaises(Exception) as ctx:
                tenable_plugins.fetch_all_plugins(
                    base_url="https://cloud.tenable.com",
                    headers={},
                    timeout_seconds=30,
                    sleep_fn=sleep_fn,
                )

        self.assertIn("429", str(ctx.exception))
        self.assertIn("4 attempts", str(ctx.exception))
        sleep_fn.assert_has_calls([call(2.0), call(4.0), call(8.0)])

    def test_start_refresh_job_returns_completed_from_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "cache.sqlite3")
            plugins = [
                {
                    "id": 10,
                    "name": "Cached Plugin",
                    "in_the_news": True,
                    "exploit_available": False,
                    "exploited_by_malware": False,
                    "exploit_framework_metasploit": False,
                    "unsupported_by_vendor": False,
                    "cpe": [],
                    "access_vector": "Network",
                    "risk_factor": "High",
                    "cves": ["CVE-2024-9999"],
                }
            ]
            tenable_plugins.init_db(db_path)
            tenable_plugins._save_catalog(db_path, plugins, datetime.now(UTC))

            payload = tenable_plugins.start_refresh_job(
                db_path=db_path,
                base_url="https://cloud.tenable.com",
                headers={},
                timeout_seconds=30,
            )

            self.assertEqual(payload["status"], tenable_plugins.JOB_STATUS_COMPLETED)
            self.assertEqual(payload["summary"]["total_plugins"], 1)
            self.assertEqual(payload["progress"]["label"], "complete")

    def test_start_refresh_job_runs_async_and_reports_progress(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "cache.sqlite3")
            plugins = [
                {
                    "id": 1,
                    "name": "Fresh Plugin",
                    "in_the_news": False,
                    "exploit_available": False,
                    "exploited_by_malware": False,
                    "exploit_framework_metasploit": False,
                    "unsupported_by_vendor": False,
                    "cpe": [],
                    "access_vector": "Network",
                    "risk_factor": "Low",
                    "cves": [],
                }
            ]

            def _fetch(**kwargs):
                on_progress = kwargs.get("on_progress")
                if on_progress is not None:
                    on_progress(1, 2, 1)
                    on_progress(2, 2, 1)
                return plugins

            started = tenable_plugins.start_refresh_job(
                db_path=db_path,
                base_url="https://cloud.tenable.com",
                headers={},
                timeout_seconds=30,
                force_refresh=True,
                fetch_fn=_fetch,
            )
            self.assertEqual(started["status"], tenable_plugins.JOB_STATUS_PENDING)

            job_id = started["job_id"]
            final_payload = None
            for _ in range(50):
                payload = tenable_plugins.get_refresh_job(db_path, job_id)
                self.assertIsNotNone(payload)
                assert payload is not None
                if payload["status"] == tenable_plugins.JOB_STATUS_COMPLETED:
                    final_payload = payload
                    break
                time.sleep(0.05)

            self.assertIsNotNone(final_payload)
            assert final_payload is not None
            self.assertEqual(final_payload["summary"]["total_plugins"], 1)
            self.assertEqual(final_payload["progress"]["label"], "complete")

    def test_get_refresh_job_marks_stale_aggregating_job_failed(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "cache.sqlite3")
            tenable_plugins.init_db(db_path)
            stale_at = datetime.now(UTC) - timedelta(minutes=45)
            conn = tenable_plugins._connect(db_path)
            try:
                conn.execute(
                    """
                    INSERT INTO tenable_plugin_refresh_job (
                      job_id, status, progress_page, progress_total_pages,
                      progress_plugins_loaded, progress_label, error_message,
                      result_json, created_at_utc, updated_at_utc
                    ) VALUES (?, ?, ?, ?, ?, ?, NULL, NULL, ?, ?)
                    """,
                    (
                        "stale-job",
                        tenable_plugins.JOB_STATUS_AGGREGATING,
                        33,
                        33,
                        328303,
                        "aggregating",
                        tenable_plugins._iso_z(stale_at),
                        tenable_plugins._iso_z(stale_at),
                    ),
                )
                conn.commit()
            finally:
                conn.close()

            with patch.object(config, "TENABLE_REFRESH_JOB_STALE_MINUTES", 30):
                payload = tenable_plugins.get_refresh_job(db_path, "stale-job")

            self.assertIsNotNone(payload)
            assert payload is not None
            self.assertEqual(payload["status"], tenable_plugins.JOB_STATUS_FAILED)
            self.assertIn("timed out", payload["error"].lower())

    def test_start_refresh_job_starts_new_job_when_active_job_is_stale(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "cache.sqlite3")
            tenable_plugins.init_db(db_path)
            stale_at = datetime.now(UTC) - timedelta(minutes=45)
            conn = tenable_plugins._connect(db_path)
            try:
                conn.execute(
                    """
                    INSERT INTO tenable_plugin_refresh_job (
                      job_id, status, progress_page, progress_total_pages,
                      progress_plugins_loaded, progress_label, error_message,
                      result_json, created_at_utc, updated_at_utc
                    ) VALUES (?, ?, ?, ?, ?, ?, NULL, NULL, ?, ?)
                    """,
                    (
                        "stale-job",
                        tenable_plugins.JOB_STATUS_AGGREGATING,
                        33,
                        33,
                        328303,
                        "aggregating",
                        tenable_plugins._iso_z(stale_at),
                        tenable_plugins._iso_z(stale_at),
                    ),
                )
                conn.commit()
            finally:
                conn.close()

            plugins = [
                {
                    "id": 1,
                    "name": "Fresh Plugin",
                    "in_the_news": False,
                    "exploit_available": False,
                    "exploited_by_malware": False,
                    "exploit_framework_metasploit": False,
                    "unsupported_by_vendor": False,
                    "cpe": [],
                    "access_vector": "Network",
                    "risk_factor": "Low",
                    "cves": [],
                }
            ]

            def _fetch(**kwargs):
                on_progress = kwargs.get("on_progress")
                if on_progress is not None:
                    on_progress(1, 1, 1)
                return plugins

            with patch.object(config, "TENABLE_REFRESH_JOB_STALE_MINUTES", 30):
                started = tenable_plugins.start_refresh_job(
                    db_path=db_path,
                    base_url="https://cloud.tenable.com",
                    headers={},
                    timeout_seconds=30,
                    fetch_fn=_fetch,
                )

            self.assertNotEqual(started["job_id"], "stale-job")
            self.assertEqual(started["status"], tenable_plugins.JOB_STATUS_PENDING)

            stale_payload = tenable_plugins.get_refresh_job(db_path, "stale-job")
            self.assertIsNotNone(stale_payload)
            assert stale_payload is not None
            self.assertEqual(stale_payload["status"], tenable_plugins.JOB_STATUS_FAILED)

            for _ in range(50):
                payload = tenable_plugins.get_refresh_job(db_path, started["job_id"])
                if payload and payload["status"] == tenable_plugins.JOB_STATUS_COMPLETED:
                    break
                time.sleep(0.05)

    def test_start_refresh_job_supersedes_active_job_on_force_refresh(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "cache.sqlite3")
            tenable_plugins.init_db(db_path)
            recent = datetime.now(UTC) - timedelta(minutes=2)
            conn = tenable_plugins._connect(db_path)
            try:
                conn.execute(
                    """
                    INSERT INTO tenable_plugin_refresh_job (
                      job_id, status, progress_page, progress_total_pages,
                      progress_plugins_loaded, progress_label, error_message,
                      result_json, created_at_utc, updated_at_utc
                    ) VALUES (?, ?, ?, ?, ?, ?, NULL, NULL, ?, ?)
                    """,
                    (
                        "active-job",
                        tenable_plugins.JOB_STATUS_RUNNING,
                        5,
                        33,
                        50000,
                        "page 5",
                        tenable_plugins._iso_z(recent),
                        tenable_plugins._iso_z(recent),
                    ),
                )
                conn.commit()
            finally:
                conn.close()

            with patch.object(config, "TENABLE_REFRESH_JOB_STALE_MINUTES", 30):
                started = tenable_plugins.start_refresh_job(
                    db_path=db_path,
                    base_url="https://cloud.tenable.com",
                    headers={},
                    timeout_seconds=30,
                    force_refresh=True,
                    fetch_fn=lambda **kwargs: [],
                )

            self.assertNotEqual(started["job_id"], "active-job")
            superseded = tenable_plugins.get_refresh_job(db_path, "active-job")
            self.assertIsNotNone(superseded)
            assert superseded is not None
            self.assertEqual(superseded["status"], tenable_plugins.JOB_STATUS_FAILED)
            self.assertIn("Superseded", superseded["error"])

            for _ in range(50):
                payload = tenable_plugins.get_refresh_job(db_path, started["job_id"])
                if payload and payload["status"] in {
                    tenable_plugins.JOB_STATUS_COMPLETED,
                    tenable_plugins.JOB_STATUS_FAILED,
                }:
                    break
                time.sleep(0.05)


class TenablePluginsEndpointTests(unittest.TestCase):
    def setUp(self):
        self._tmp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self._tmp_dir.name, "cache.sqlite3")
        tenable_plugins.init_db(self.db_path)
        cache_db_path_patch = patch.object(api.config, "CACHE_DB_PATH", self.db_path)
        cache_db_path_patch.start()
        self.addCleanup(cache_db_path_patch.stop)
        self.client = TestClient(api.app)

    def tearDown(self):
        self._tmp_dir.cleanup()

    def test_tenable_plugins_summary_success(self):
        sample_plugins = [
            {
                "id": 100,
                "name": "High Profile",
                "in_the_news": True,
                "exploit_available": True,
                "exploited_by_malware": False,
                "exploit_framework_metasploit": False,
                "unsupported_by_vendor": False,
                "cpe": ["cpe:/o:canonical:ubuntu_linux:22.04"],
                "access_vector": "Network",
                "risk_factor": "Critical",
                "cves": ["CVE-2024-1000"],
            }
        ]

        with patch.object(api.config, "TENABLE_ACCESS_KEY", "access"), \
             patch.object(api.config, "TENABLE_SECRET_KEY", "secret"), \
             patch.object(
                 tenable_plugins,
                 "get_plugin_summary",
                 return_value={
                     "total_plugins": 1,
                     "high_profile_vulnerabilities": sample_plugins,
                     "unsupported_vulnerabilities": [],
                     "exploitability": {
                         "exploit_available": 1,
                         "exploited_by_malware": 0,
                         "exploit_framework_metasploit": 0,
                     },
                     "top_affected_platforms": [{"platform": "canonical ubuntu linux", "count": 1}],
                     "attack_vector_distribution": [{"vector": "Network", "count": 1}],
                     "cache": {
                         "hit": False,
                         "fetched_at_utc": "2026-05-22T00:00:00Z",
                         "expires_at_utc": "2026-05-23T00:00:00Z",
                         "plugin_count": 1,
                     },
                 },
             ):
            response = self.client.get("/tenable/plugins/summary")

        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(body["total_plugins"], 1)
        self.assertEqual(body["high_profile_vulnerabilities"][0]["cves"], ["CVE-2024-1000"])

    def test_tenable_plugins_summary_missing_credentials(self):
        with patch.object(api.config, "TENABLE_ACCESS_KEY", ""), \
             patch.object(api.config, "TENABLE_SECRET_KEY", ""):
            response = self.client.get("/tenable/plugins/summary")

        self.assertEqual(response.status_code, 400)

    def test_tenable_plugins_summary_non_json_response(self):
        with patch.object(api.config, "TENABLE_ACCESS_KEY", "access"), \
             patch.object(api.config, "TENABLE_SECRET_KEY", "secret"), \
             patch.object(
                 tenable_plugins,
                 "get_plugin_summary",
                 side_effect=ValueError("Expecting value: line 1 column 1 (char 0)"),
             ):
            response = self.client.get("/tenable/plugins/summary")

        self.assertEqual(response.status_code, 502)
        self.assertEqual(response.json()["detail"], "Tenable API returned non-JSON response.")

    def test_tenable_plugins_summary_bad_tenable_payload(self):
        with patch.object(api.config, "TENABLE_ACCESS_KEY", "access"), \
             patch.object(api.config, "TENABLE_SECRET_KEY", "secret"), \
             patch.object(
                 tenable_plugins,
                 "fetch_all_plugins",
                 side_effect=ValueError("Tenable API returned unexpected JSON payload."),
             ):
            response = self.client.get("/tenable/plugins/summary?force_refresh=true")

        self.assertEqual(response.status_code, 502)
        self.assertEqual(response.json()["detail"], "Tenable API returned non-JSON response.")

    def test_tenable_plugins_refresh_returns_completed_from_cache(self):
        plugins = [
            {
                "id": 100,
                "name": "Cached Plugin",
                "in_the_news": True,
                "exploit_available": False,
                "exploited_by_malware": False,
                "exploit_framework_metasploit": False,
                "unsupported_by_vendor": False,
                "cpe": [],
                "access_vector": "Network",
                "risk_factor": "High",
                "cves": ["CVE-2024-1000"],
            }
        ]
        tenable_plugins._save_catalog(self.db_path, plugins, datetime.now(UTC))

        with patch.object(api.config, "TENABLE_ACCESS_KEY", "access"), \
             patch.object(api.config, "TENABLE_SECRET_KEY", "secret"):
            response = self.client.post("/tenable/plugins/refresh")

        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(body["status"], tenable_plugins.JOB_STATUS_COMPLETED)
        self.assertEqual(body["summary"]["total_plugins"], 1)

    def test_tenable_plugins_job_not_found(self):
        with patch.object(api.config, "TENABLE_ACCESS_KEY", "access"), \
             patch.object(api.config, "TENABLE_SECRET_KEY", "secret"):
            response = self.client.get("/tenable/plugins/jobs/does-not-exist")

        self.assertEqual(response.status_code, 404)

    def test_tenable_plugins_job_unknown_id_returns_404_even_when_cache_exists(self):
        plugins = [
            {
                "id": 100,
                "name": "Cached Plugin",
                "in_the_news": True,
                "exploit_available": False,
                "exploited_by_malware": False,
                "exploit_framework_metasploit": False,
                "unsupported_by_vendor": False,
                "cpe": [],
                "access_vector": "Network",
                "risk_factor": "High",
                "cves": ["CVE-2024-1000"],
            }
        ]
        tenable_plugins._save_catalog(self.db_path, plugins, datetime.now(UTC))

        with patch.object(api.config, "TENABLE_ACCESS_KEY", "access"), \
             patch.object(api.config, "TENABLE_SECRET_KEY", "secret"):
            response = self.client.get("/tenable/plugins/jobs/definitely-not-a-real-job")

        self.assertEqual(response.status_code, 404)


if __name__ == "__main__":
    unittest.main()
