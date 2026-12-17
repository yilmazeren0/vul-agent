from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import httpx

from vul_agent.adapters.base import JiraAdapter, JiraTicket
from vul_agent.config import NetworkConfig


class FixtureJiraAdapter(JiraAdapter):
    def __init__(self, fixture_path: Path):
        self.fixture_path = fixture_path
        self.posted_comments: list[tuple[str, str]] = []

    def fetch_tickets(self, repo_id: str | None = None) -> list[JiraTicket]:
        if not self.fixture_path.exists():
            return []
        raw = json.loads(self.fixture_path.read_text(encoding="utf-8"))
        items = raw if isinstance(raw, list) else raw.get("issues", [])
        tickets = [JiraTicket.model_validate(item) for item in items]
        if repo_id:
            tickets = [t for t in tickets if t.repo_id == repo_id]
        return tickets

    def post_comment(self, jira_key: str, body: str) -> dict[str, Any]:
        self.posted_comments.append((jira_key, body))
        return {"status": "recorded_locally", "jira_key": jira_key, "length": len(body)}


class HttpJiraAdapter(JiraAdapter):
    def __init__(
        self,
        base_url: str,
        token: str | None = None,
        token_env: str = "JIRA_API_TOKEN",
        network: NetworkConfig | None = None,
        client: httpx.Client | None = None,
    ):
        self.base_url = base_url.rstrip("/")
        self.token = token or os.environ.get(token_env, "")
        self.network = network or NetworkConfig()
        self._client = client
        self._owned_client: httpx.Client | None = None

    def _get_client(self) -> httpx.Client:
        if self._client is not None:
            return self._client
        if self._owned_client is None:
            self._owned_client = self.network.build_httpx_client(self.base_url)
        return self._owned_client

    def close(self) -> None:
        if self._owned_client is not None:
            self._owned_client.close()
            self._owned_client = None

    def _headers(self) -> dict[str, str]:
        headers = {"Accept": "application/json", "Content-Type": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return headers

    def fetch_tickets(self, repo_id: str | None = None) -> list[JiraTicket]:
        client = self._get_client()
        params = {"repo_id": repo_id} if repo_id else {}
        resp = client.get(f"{self.base_url}/rest/api/2/search", params=params, headers=self._headers())
        resp.raise_for_status()
        payload = resp.json()
        issues = payload.get("issues", payload) if isinstance(payload, dict) else payload
        tickets: list[JiraTicket] = []
        for item in issues:
            if "fields" in item:
                fields = item["fields"]
                tickets.append(
                    JiraTicket(
                        key=item["key"],
                        repo_id=fields.get("customfield_repo_id") or fields.get("repo_id", ""),
                        cve_ids=fields.get("customfield_cve_ids") or fields.get("cve_ids", []),
                        fortify_instance_ids=fields.get("fortify_instance_ids", []),
                        package_coord=fields.get("package_coord"),
                        target_versions=fields.get("target_versions", []),
                        summary=fields.get("summary", ""),
                        severity=fields.get("severity", "HIGH"),
                    )
                )
            else:
                tickets.append(JiraTicket.model_validate(item))
        if repo_id:
            tickets = [t for t in tickets if t.repo_id == repo_id]
        return tickets

    def post_comment(self, jira_key: str, body: str) -> dict[str, Any]:
        client = self._get_client()
        resp = client.post(
            f"{self.base_url}/rest/api/2/issue/{jira_key}/comment",
            json={"body": body},
            headers=self._headers(),
        )
        resp.raise_for_status()
        return resp.json()
