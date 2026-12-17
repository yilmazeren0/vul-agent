from __future__ import annotations

import json
from pathlib import Path

import httpx

from vul_agent.adapters.base import NexusAdapter
from vul_agent.config import NetworkConfig


class FixtureNexusAdapter(NexusAdapter):
    """Offline/local Nexus catalog backed by a JSON map of 'group:artifact' -> [versions]."""

    def __init__(self, fixture_path: Path | None = None, versions_map: dict[str, list[str]] | None = None):
        if versions_map is not None:
            self._catalog = dict(versions_map)
        elif fixture_path and fixture_path.exists():
            self._catalog = json.loads(fixture_path.read_text(encoding="utf-8"))
        else:
            self._catalog = {}

    def has_artifact(self, group_id: str, artifact_id: str, version: str) -> bool:
        return version in self.list_versions(group_id, artifact_id)

    def list_versions(self, group_id: str, artifact_id: str) -> list[str]:
        return list(self._catalog.get(f"{group_id}:{artifact_id}", []))


class HttpNexusAdapter(NexusAdapter):
    """Nexus 3 REST API (/service/rest/v1/search) adapter."""

    def __init__(
        self,
        base_url: str,
        repository: str = "maven-public",
        network: NetworkConfig | None = None,
        client: httpx.Client | None = None,
    ):
        self.base_url = base_url.rstrip("/")
        self.repository = repository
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

    def has_artifact(self, group_id: str, artifact_id: str, version: str) -> bool:
        client = self._get_client()
        resp = client.get(
            f"{self.base_url}/service/rest/v1/search",
            params={
                "repository": self.repository,
                "maven.groupId": group_id,
                "maven.artifactId": artifact_id,
                "maven.baseVersion": version,
            },
        )
        resp.raise_for_status()
        items = resp.json().get("items", [])
        return any(str(item.get("version")) == version for item in items)

    def list_versions(self, group_id: str, artifact_id: str) -> list[str]:
        client = self._get_client()
        resp = client.get(
            f"{self.base_url}/service/rest/v1/search",
            params={
                "repository": self.repository,
                "maven.groupId": group_id,
                "maven.artifactId": artifact_id,
            },
        )
        resp.raise_for_status()
        items = resp.json().get("items", [])
        return sorted({str(item["version"]) for item in items if item.get("version")})
