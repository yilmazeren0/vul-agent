from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query


def create_mock_enterprise_app(fixtures_dir: Path) -> FastAPI:
    """Local HTTP emulator for Jira REST v2, Fortify SSC /ssc/api/v1, and Nexus 3 Search API."""
    app = FastAPI(title="vul-agent Local Enterprise Mock Server")
    jira_comments: list[dict[str, Any]] = []

    def _load_json(name: str, default: Any) -> Any:
        p = fixtures_dir / name
        if not p.exists():
            return default
        return json.loads(p.read_text(encoding="utf-8"))

    @app.get("/rest/api/2/search")
    def jira_search(repo_id: str | None = None) -> dict[str, Any]:
        items = _load_json("jira.json", [])
        if repo_id:
            items = [i for i in items if i.get("repo_id") == repo_id]
        return {"issues": items}

    @app.post("/rest/api/2/issue/{jira_key}/comment")
    def jira_comment(jira_key: str, payload: dict[str, Any]) -> dict[str, Any]:
        entry = {"jira_key": jira_key, "body": payload.get("body", "")}
        jira_comments.append(entry)
        return {"status": "created", "jira_key": jira_key, "comment_count": len(jira_comments)}

    @app.get("/service/rest/v1/search")
    def nexus_search(
        repository: str = "maven-public",
        group_id: str | None = Query(default=None, alias="maven.groupId"),
        artifact_id: str | None = Query(default=None, alias="maven.artifactId"),
        base_version: str | None = Query(default=None, alias="maven.baseVersion"),
    ) -> dict[str, Any]:
        catalog = _load_json("nexus.json", {})
        coord = f"{group_id}:{artifact_id}"
        versions = catalog.get(coord, [])
        if base_version:
            versions = [v for v in versions if v == base_version]
        items = [
            {
                "repository": repository,
                "group": group_id,
                "name": artifact_id,
                "version": v,
            }
            for v in versions
        ]
        return {"items": items}

    @app.get("/ssc/api/v1/projectVersions/{pv_id}/issues")
    def fortify_issues(pv_id: str, showsuppressed: str = "false") -> dict[str, Any]:
        ssc = _load_json("fortify_ssc.json", {"project_versions": {}})
        pv = ssc.get("project_versions", {}).get(pv_id)
        if pv is None:
            raise HTTPException(status_code=404, detail=f"ProjectVersion {pv_id} not found")
        issues = pv.get("issues", [])
        if showsuppressed.lower() == "false":
            issues = [i for i in issues if not i.get("suppressed", False)]
        return {"data": issues}

    @app.get("/ssc/api/v1/issueDetails/{issue_id}")
    def fortify_issue_details(issue_id: str) -> dict[str, Any]:
        ssc = _load_json("fortify_ssc.json", {"project_versions": {}})
        for pv in ssc.get("project_versions", {}).values():
            details = pv.get("issue_details", {})
            if str(issue_id) in details:
                return details[str(issue_id)]
        raise HTTPException(status_code=404, detail=f"IssueDetails {issue_id} not found")

    return app
