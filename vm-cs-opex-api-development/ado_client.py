"""
Azure DevOps REST API client.

Responsibilities
----------------
1. Execute a WIQL query to retrieve work-item IDs for a project / team.
2. Batch-fetch work-item details (System.State, System.WorkItemType, etc.).
3. Return a tidy list of dicts that main.py can aggregate.
"""

from __future__ import annotations

import base64
import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

import msal
import requests
from requests.adapters import HTTPAdapter

import config

logger = logging.getLogger(__name__)

# ADO accepts at most 200 IDs per batch-fetch request
_BATCH_SIZE = 200

_HTTP_TIMEOUT_SECONDS = 30
_MAX_ATTEMPTS = 4
_INITIAL_BACKOFF_SECONDS = 1.0
_MAX_BACKOFF_SECONDS = 30.0


def _create_http_session() -> requests.Session:
    """Shared requests session with connection pooling for ADO calls."""
    session = requests.Session()
    adapter = HTTPAdapter(pool_connections=10, pool_maxsize=10)
    session.mount("https://", adapter)
    session.mount("http://", adapter)
    return session


def _is_transient_request_error(exc: BaseException) -> bool:
    """Return True for errors that may succeed on retry (proxy/network blips)."""
    return isinstance(
        exc,
        (
            requests.exceptions.ConnectionError,
            requests.exceptions.ChunkedEncodingError,
            requests.exceptions.Timeout,
        ),
    )


class ADOClient:
    """Thin wrapper around the Azure DevOps REST API."""

    def __init__(
        self,
        *,
        organization: str | None = None,
        project: str | None = None,
        team: str | None = None,
        iteration_path: str | None = None,
        area_path: str | None = None,
    ) -> None:
        config.validate(require_project_context=False)

        self._organization = (
            config.ADO_ORG.strip() if organization is None else organization.strip()
        )
        self._project = (
            config.ADO_PROJECT.strip() if project is None else project.strip()
        )
        if not self._organization or not self._project:
            raise ValueError(
                "Missing required ADO organization or project. "
                "Provide ADO_ORG/ADO_PROJECT in environment or request params."
            )

        self._base_url = (
            f"https://dev.azure.com/{self._organization}/{self._project}"
        )
        self._team = config.ADO_TEAM.strip() if team is None else team.strip()
        self._iteration_path = (
            config.ADO_ITERATION_PATH.strip()
            if iteration_path is None
            else iteration_path.strip()
        )
        self._area_path = (
            config.ADO_AREA_PATH.strip()
            if area_path is None
            else area_path.strip()
        )
        self._headers = self._build_auth_headers()
        self._api_ver = config.ADO_API_VERSION
        self._ssl_verify: bool | str = (
            config.ADO_CA_BUNDLE if config.ADO_CA_BUNDLE else config.ADO_SSL_VERIFY
        )
        self._thread_local = threading.local()

        if self._ssl_verify is False:
            logger.warning(
                "ADO_SSL_VERIFY is disabled. TLS certificate verification is OFF. "
                "Use only for local troubleshooting."
            )

    @property
    def team(self) -> str:
        return self._team or f"{self._project} Team"

    @property
    def organization(self) -> str:
        return self._organization

    @property
    def project(self) -> str:
        return self._project

    @property
    def iteration_path(self) -> str:
        return self._iteration_path

    @property
    def area_path(self) -> str:
        return self._area_path

    def _build_auth_headers(self) -> dict[str, str]:
        """Build HTTP headers according to configured auth mode."""
        mode = config.ADO_AUTH_MODE

        if mode == "pat":
            # PAT authentication: the username can be anything; only the token matters.
            token = base64.b64encode(f":{config.ADO_PAT}".encode()).decode()
            auth_value = f"Basic {token}"
        elif mode == "bearer_token":
            auth_value = f"Bearer {config.ADO_BEARER_TOKEN}"
        else:
            bearer = self._acquire_entra_token()
            auth_value = f"Bearer {bearer}"

        return {
            "Authorization": auth_value,
            "Content-Type": "application/json",
        }

    @staticmethod
    def _acquire_entra_token() -> str:
        """Acquire an Azure DevOps OAuth token via Entra client credentials."""
        authority = f"https://login.microsoftonline.com/{config.ENTRA_TENANT_ID}"
        scopes = [f"{config.ADO_RESOURCE_APP_ID}/.default"]

        app = msal.ConfidentialClientApplication(
            client_id=config.ENTRA_CLIENT_ID,
            authority=authority,
            client_credential=config.ENTRA_CLIENT_SECRET,
        )
        result = app.acquire_token_for_client(scopes=scopes)
        access_token = result.get("access_token")
        if not access_token:
            err = result.get("error")
            desc = result.get("error_description")
            raise ValueError(
                "Failed to acquire Entra token for Azure DevOps. "
                f"error={err}, description={desc}"
            )
        return str(access_token)

    # ── Public interface ──────────────────────────────────────────────────────

    def get_work_items(self) -> list[dict[str, Any]]:
        """
        Return a list of work-item dicts, each containing at minimum:
          - id, title, state, work_item_type, area_path, iteration_path, assigned_to
        """
        ids = self._run_wiql_query()
        if not ids:
            logger.info("WIQL query returned 0 work items.")
            return []

        logger.info("Fetching details for %d work item(s) …", len(ids))
        items = self._fetch_work_item_details(ids)
        return items

    def get_boards(self) -> list[dict[str, Any]]:
        """
        Return the list of boards available for the configured team.
        Useful for discovery / debugging.
        """
        url = (
            f"https://dev.azure.com/{self._organization}/{self._project}"
            f"/{self.team}/_apis/work/boards"
            f"?api-version={self._api_ver}"
        )
        resp = self._get(url)
        return resp.get("value", [])

    def run_startup_check(self) -> dict[str, Any]:
        """
        Validate configured authentication and project connectivity.

        Returns a small diagnostic payload suitable for CLI output.
        Raises on auth/config/connectivity failure.
        """
        url = (
            f"https://dev.azure.com/{self._organization}/_apis/projects/{self._project}"
            f"?api-version={self._api_ver}"
        )
        project_resp = self._get(url)

        return {
            "status": "ok",
            "auth_mode": config.ADO_AUTH_MODE,
            "authorization_scheme": (
                "Basic" if config.ADO_AUTH_MODE == "pat" else "Bearer"
            ),
            "organization": self._organization,
            "project": project_resp.get("name", self._project),
            "project_id": project_resp.get("id", ""),
            "api_version": self._api_ver,
        }

    # ── Private helpers ───────────────────────────────────────────────────────

    def _run_wiql_query(self) -> list[int]:
        """Execute a WIQL query and return a list of work-item IDs."""
        query = self._build_wiql()
        logger.debug("WIQL: %s", query)
        ids, _ = self.run_wiql(query=query)
        return ids

    def run_wiql(self, query: str, *, top: int | None = None) -> tuple[list[int], bool]:
        """Execute a custom WIQL query and return IDs plus truncation flag."""
        max_results = top if top is not None else config.ADO_MAX_RESULTS
        url = (
            f"{self._base_url}/_apis/wit/wiql"
            f"?api-version={self._api_ver}"
            f"&$top={max_results}"
        )
        resp = self._post(url, {"query": query})
        work_items = resp.get("workItems", [])
        ids = [item["id"] for item in work_items if "id" in item]
        return ids, bool(resp.get("resultTruncated"))

    def get_work_items_core(self, ids: list[int]) -> list[dict[str, Any]]:
        """Fetch core metadata needed for time-based metrics."""
        if not ids:
            return []

        fields = [
            "System.Id",
            "System.CreatedDate",
            "System.CreatedBy",
            "Microsoft.VSTS.Common.ClosedDate",
            "Microsoft.VSTS.Common.ResolvedDate",
            "System.ChangedDate",
            "System.State",
        ]
        url = (
            f"{self._base_url}/_apis/wit/workitemsbatch"
            f"?api-version={self._api_ver}"
        )

        rows: list[dict[str, Any]] = []
        for chunk_start in range(0, len(ids), _BATCH_SIZE):
            chunk = ids[chunk_start: chunk_start + _BATCH_SIZE]
            payload = {"ids": chunk, "fields": fields}
            batch_resp = self._post(url, payload)
            for raw in batch_resp.get("value", []):
                f = raw.get("fields", {})
                creator = self._normalize_identity(f.get("System.CreatedBy"))
                rows.append(
                    {
                        "ticket_id": int(raw.get("id", 0)),
                        "created_at_utc": str(f.get("System.CreatedDate", "")),
                        "closed_at_utc": str(f.get("Microsoft.VSTS.Common.ClosedDate", "")),
                        "resolved_at_utc": str(
                            f.get("Microsoft.VSTS.Common.ResolvedDate", "")
                        ),
                        "changed_at_utc": str(f.get("System.ChangedDate", "")),
                        "state": str(f.get("System.State", "")),
                        "creator_id": creator.get("id", ""),
                        "creator_unique_name": creator.get("unique_name", ""),
                        "creator_display_name": creator.get("display_name", ""),
                    }
                )
        return rows

    def fetch_work_items_by_fields(
        self,
        ids: list[int],
        fields: list[str],
    ) -> list[dict[str, Any]]:
        """Batch-fetch work items with an arbitrary field list."""
        if not ids:
            return []

        field_list = list(fields)
        if "System.Id" not in field_list:
            field_list = ["System.Id", *field_list]

        url = (
            f"{self._base_url}/_apis/wit/workitemsbatch"
            f"?api-version={self._api_ver}"
        )

        rows: list[dict[str, Any]] = []
        for chunk_start in range(0, len(ids), _BATCH_SIZE):
            chunk = ids[chunk_start : chunk_start + _BATCH_SIZE]
            payload = {"ids": chunk, "fields": field_list}
            batch_resp = self._post(url, payload)
            for raw in batch_resp.get("value", []):
                ado_fields = raw.get("fields", {})
                row: dict[str, Any] = {"id": raw.get("id")}
                for field_name in field_list:
                    row[field_name] = ado_fields.get(field_name, "")
                rows.append(row)
        return rows

    def get_work_item_comments(self, work_item_id: int) -> list[dict[str, Any]]:
        """Fetch all comments for a work item."""
        results: list[dict[str, Any]] = []
        continuation_token: str | None = None

        while True:
            url = (
                f"{self._base_url}/_apis/wit/workItems/{work_item_id}/comments"
                f"?api-version=7.1-preview.3"
            )
            if continuation_token:
                url = f"{url}&continuationToken={continuation_token}"

            payload = self._get(url)
            comments = payload.get("comments") or payload.get("value") or []

            for raw in comments:
                author = self._normalize_identity(raw.get("createdBy"))
                comment_id = raw.get("id")
                if comment_id is None:
                    continue
                results.append(
                    {
                        "ticket_id": int(work_item_id),
                        "comment_id": int(comment_id),
                        "commented_at_utc": str(raw.get("createdDate", "")),
                        "commenter_id": author.get("id", ""),
                        "commenter_unique_name": author.get("unique_name", ""),
                        "commenter_display_name": author.get("display_name", ""),
                        "is_deleted": bool(raw.get("isDeleted", False)),
                    }
                )

            next_token = payload.get("continuationToken")
            if not next_token:
                break
            continuation_token = str(next_token)

        return results

    def get_work_items_board_columns(self, ids: list[int]) -> list[dict[str, Any]]:
        """Fetch current board-column values for the provided work item IDs."""
        if not ids:
            return []

        fields = [
            "System.Id",
            "System.BoardColumn",
        ]
        url = (
            f"{self._base_url}/_apis/wit/workitemsbatch"
            f"?api-version={self._api_ver}"
        )

        rows: list[dict[str, Any]] = []
        for chunk_start in range(0, len(ids), _BATCH_SIZE):
            chunk = ids[chunk_start: chunk_start + _BATCH_SIZE]
            payload = {"ids": chunk, "fields": fields}
            batch_resp = self._post(url, payload)
            for raw in batch_resp.get("value", []):
                f = raw.get("fields", {})
                rows.append(
                    {
                        "ticket_id": int(raw.get("id", 0)),
                        "board_column": str(f.get("System.BoardColumn", "")),
                    }
                )

        return rows

    def get_first_state_transition_times(
        self,
        work_item_ids: list[int],
        *,
        from_state: str = "New",
        to_state: str = "Active",
    ) -> dict[int, str]:
        """Return first revision timestamp where state transitioned from from_state -> to_state."""
        transitions: dict[int, str] = {}
        if not work_item_ids:
            return transitions

        from_state_norm = from_state.strip().lower()
        to_state_norm = to_state.strip().lower()

        for work_item_id in work_item_ids:
            next_token: str | None = None
            matched_at: str | None = None

            while True:
                url = (
                    f"{self._base_url}/_apis/wit/workItems/{work_item_id}/updates"
                    f"?api-version={self._api_ver}"
                )
                if next_token:
                    url = f"{url}&continuationToken={next_token}"

                payload = self._get(url)

                for update in payload.get("value", []):
                    fields = update.get("fields") or {}
                    state_change = fields.get("System.State") or {}
                    old_value = str(state_change.get("oldValue", "") or "").strip().lower()
                    new_value = str(state_change.get("newValue", "") or "").strip().lower()
                    if old_value != from_state_norm or new_value != to_state_norm:
                        continue

                    revised = str(update.get("revisedDate", "") or "").strip()
                    if revised:
                        matched_at = revised
                        break

                if matched_at:
                    transitions[int(work_item_id)] = matched_at
                    break

                next_token_raw = payload.get("continuationToken")
                if not next_token_raw:
                    break
                next_token = str(next_token_raw)

        return transitions

    def get_first_state_transition_times_parallel(
        self,
        work_item_ids: list[int],
        *,
        from_state: str = "New",
        to_state: str = "Active",
        max_workers: int | None = None,
    ) -> dict[int, str]:
        """Bounded parallel wrapper around get_first_state_transition_times."""
        if not work_item_ids:
            return {}

        workers = max_workers if max_workers is not None else config.SNAPSHOT_ENRICHMENT_MAX_WORKERS
        transitions: dict[int, str] = {}
        if workers <= 1:
            return self.get_first_state_transition_times(
                work_item_ids,
                from_state=from_state,
                to_state=to_state,
            )

        with ThreadPoolExecutor(max_workers=workers) as executor:
            futures = {
                executor.submit(
                    self.get_first_state_transition_times,
                    [work_item_id],
                    from_state=from_state,
                    to_state=to_state,
                ): work_item_id
                for work_item_id in work_item_ids
            }
            for future in as_completed(futures):
                work_item_id = futures[future]
                try:
                    transitions.update(future.result())
                except Exception:
                    logger.exception(
                        "Failed to load state transitions for work item %s",
                        work_item_id,
                    )
        return transitions

    def get_work_item_comments_for_ids(
        self,
        work_item_ids: list[int],
        *,
        max_workers: int | None = None,
    ) -> list[dict[str, Any]]:
        """Fetch comments for many work items with optional bounded parallelism."""
        if not work_item_ids:
            return []

        workers = max_workers if max_workers is not None else config.SNAPSHOT_ENRICHMENT_MAX_WORKERS
        if workers <= 1:
            comments: list[dict[str, Any]] = []
            for work_item_id in work_item_ids:
                comments.extend(self.get_work_item_comments(work_item_id))
            return comments

        comments: list[dict[str, Any]] = []
        with ThreadPoolExecutor(max_workers=workers) as executor:
            futures = {
                executor.submit(self.get_work_item_comments, work_item_id): work_item_id
                for work_item_id in work_item_ids
            }
            for future in as_completed(futures):
                work_item_id = futures[future]
                try:
                    comments.extend(future.result())
                except Exception:
                    logger.exception(
                        "Failed to load comments for work item %s",
                        work_item_id,
                    )
        return comments

    def _build_wiql(self) -> str:
        """
        Build a WIQL SELECT statement based on the configured filters.
        WIQL does not support GROUP BY, so we retrieve individual rows and
        aggregate in Python.
        """
        # Base fields
        select = (
            "SELECT [System.Id], [System.Title], [System.State], "
            "[System.WorkItemType], [System.AreaPath], "
            "[System.IterationPath], [System.AssignedTo] "
            "FROM WorkItems"
        )

        conditions: list[str] = [
            f"[System.TeamProject] = '{self._project}'",
            "[System.State] <> ''",               # skip items with no state
        ]

        # Work item type filter
        types = [
            t.strip()
            for t in config.ADO_WORK_ITEM_TYPES.split(",")
            if t.strip()
        ]
        if types:
            quoted = ", ".join(f"'{t}'" for t in types)
            conditions.append(
                f"[System.WorkItemType] IN ({quoted})"
            )

        # Iteration path filter
        if self._iteration_path:
            conditions.append(
                f"[System.IterationPath] UNDER '{self._iteration_path}'"
            )

        # Area path filter
        if self._area_path:
            conditions.append(
                f"[System.AreaPath] UNDER '{self._area_path}'"
            )

        where_clause = " AND ".join(conditions)
        return f"{select} WHERE {where_clause} ORDER BY [System.State] ASC"

    def _fetch_work_item_details(
        self, ids: list[int]
    ) -> list[dict[str, Any]]:
        """
        Batch-fetch work items in chunks of _BATCH_SIZE (ADO limit: 200).
        Returns a normalised list of dicts.
        """
        fields = [
            "System.Id",
            "System.Title",
            "System.State",
            "System.WorkItemType",
            "System.AreaPath",
            "System.IterationPath",
            "System.AssignedTo",
            "System.CreatedDate",
            "System.ChangedDate",
        ]
        url = (
            f"{self._base_url}/_apis/wit/workitemsbatch"
            f"?api-version={self._api_ver}"
        )
        results: list[dict[str, Any]] = []

        for chunk_start in range(0, len(ids), _BATCH_SIZE):
            chunk = ids[chunk_start: chunk_start + _BATCH_SIZE]
            payload = {"ids": chunk, "fields": fields}
            batch_resp = self._post(url, payload)
            for raw in batch_resp.get("value", []):
                f = raw.get("fields", {})
                assigned_to_field = f.get("System.AssignedTo", {})
                results.append(
                    {
                        "id": raw.get("id"),
                        "title": f.get("System.Title", ""),
                        "state": f.get("System.State", "Unknown"),
                        "work_item_type": f.get("System.WorkItemType", ""),
                        "area_path": f.get("System.AreaPath", ""),
                        "iteration_path": f.get("System.IterationPath", ""),
                        "assigned_to": (
                            assigned_to_field.get("displayName", "")
                            if isinstance(assigned_to_field, dict)
                            else str(assigned_to_field)
                        ),
                        "created_date": f.get("System.CreatedDate", ""),
                        "changed_date": f.get("System.ChangedDate", ""),
                    }
                )

        return results

    # ── HTTP primitives ───────────────────────────────────────────────────────

    def _get_session(self) -> requests.Session:
        """One pooled session per thread (safe for ThreadPoolExecutor workers)."""
        session = getattr(self._thread_local, "session", None)
        if session is None:
            session = _create_http_session()
            self._thread_local.session = session
        return session

    def _request(self, method: str, url: str, *, json: dict | None = None) -> dict[str, Any]:
        delay_seconds = _INITIAL_BACKOFF_SECONDS
        last_error: BaseException | None = None
        resp: requests.Response | None = None

        for attempt in range(_MAX_ATTEMPTS):
            try:
                resp = self._get_session().request(
                    method,
                    url,
                    headers=self._headers,
                    json=json,
                    timeout=_HTTP_TIMEOUT_SECONDS,
                    verify=self._ssl_verify,
                )
            except requests.RequestException as exc:
                if _is_transient_request_error(exc) and attempt < _MAX_ATTEMPTS - 1:
                    logger.warning(
                        "ADO %s %s failed (%s); retrying in %.1fs (attempt %d/%d)",
                        method,
                        url,
                        exc,
                        delay_seconds,
                        attempt + 1,
                        _MAX_ATTEMPTS,
                    )
                    last_error = exc
                    time.sleep(delay_seconds)
                    delay_seconds = min(delay_seconds * 2, _MAX_BACKOFF_SECONDS)
                    continue
                raise

            if resp.status_code == 429 and attempt < _MAX_ATTEMPTS - 1:
                logger.warning(
                    "ADO rate limit (429) for %s %s; retrying in %.1fs (attempt %d/%d)",
                    method,
                    url,
                    delay_seconds,
                    attempt + 1,
                    _MAX_ATTEMPTS,
                )
                time.sleep(delay_seconds)
                delay_seconds = min(delay_seconds * 2, _MAX_BACKOFF_SECONDS)
                continue

            self._raise_for_status(resp)
            return resp.json()

        if last_error is not None:
            raise last_error
        raise requests.HTTPError(
            f"ADO {method} failed after {_MAX_ATTEMPTS} attempts",
            response=resp,
        )

    def _get(self, url: str) -> dict[str, Any]:
        return self._request("GET", url)

    def _post(self, url: str, body: dict) -> dict[str, Any]:
        return self._request("POST", url, json=body)

    @staticmethod
    def _normalize_identity(value: Any) -> dict[str, str]:
        if isinstance(value, dict):
            return {
                "id": str(value.get("id", "") or ""),
                "unique_name": str(
                    value.get("uniqueName")
                    or value.get("unique_name")
                    or value.get("descriptor")
                    or ""
                ),
                "display_name": str(value.get("displayName", "") or ""),
            }

        text = str(value or "")
        return {
            "id": "",
            "unique_name": text,
            "display_name": text,
        }

    @staticmethod
    def _raise_for_status(resp: requests.Response) -> None:
        if resp.status_code >= 400:
            raise requests.HTTPError(
                f"ADO API error {resp.status_code}: {resp.text[:500]}",
                response=resp,
            )
