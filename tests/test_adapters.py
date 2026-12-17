from __future__ import annotations

import json
import subprocess
import zipfile
from pathlib import Path

import httpx
import pytest

from vul_agent.adapters.fortify import (
    FortifyFPRStreamingAdapter,
    FortifySSCRestAdapter,
)
from vul_agent.adapters.git_adapter import LocalGitWorktreeAdapter
from vul_agent.adapters.jira import FixtureJiraAdapter, HttpJiraAdapter
from vul_agent.adapters.llm import (
    OpenAICompatibleLLMAdapter,
    RecordReplayLLMAdapter,
    extract_json_payload,
)
from vul_agent.adapters.mock_servers import create_mock_enterprise_app
from vul_agent.adapters.nexus import FixtureNexusAdapter, HttpNexusAdapter
from vul_agent.adapters.prisma import PrismaJsonAdapter
from vul_agent.config import LLMConfig, NetworkConfig
from vul_agent.models import AdversaryVerdict, ConfidenceTier, DeliveryArtifact


SAMPLE_FVDL = """<?xml version="1.0" encoding="UTF-8"?>
<FVDL xmlns="xmlns://www.fortifysoftware.com/schema/fvdl" version="1.12">
  <Vulnerabilities>
    <Vulnerability>
      <ClassInfo>
        <ClassID>SQLI-001</ClassID>
        <Kingdom>Input Validation and Representation</Kingdom>
        <Type>SQL Injection</Type>
        <DefaultSeverity>4.5</DefaultSeverity>
      </ClassInfo>
      <InstanceInfo>
        <InstanceID>INST-ACTIVE-1</InstanceID>
        <InstanceSeverity>4.5</InstanceSeverity>
      </InstanceInfo>
      <AnalysisInfo>
        <Unified>
          <Context>
            <Function name="findByCode" enclosingClass="ReportService"/>
          </Context>
          <Trace>
            <Primary>
              <Entry>
                <Node isDefault="true">
                  <SourceLocation path="src/main/java/com/acme/ReportController.java" line="28" snippet="SNIP-1"/>
                  <Action type="InCall">request.getParameter</Action>
                </Node>
              </Entry>
              <Entry>
                <Node isDefault="true">
                  <SourceLocation path="src/main/java/com/acme/ReportService.java" line="54" snippet="SNIP-2"/>
                  <Action type="Sink">jdbcTemplate.queryForList</Action>
                </Node>
              </Entry>
            </Primary>
          </Trace>
        </Unified>
      </AnalysisInfo>
    </Vulnerability>
    <Vulnerability>
      <ClassInfo>
        <ClassID>LOW-001</ClassID>
        <Type>Log Forging</Type>
        <DefaultSeverity>1.5</DefaultSeverity>
      </ClassInfo>
      <InstanceInfo>
        <InstanceID>INST-SUPPRESSED-2</InstanceID>
        <InstanceSeverity>4.5</InstanceSeverity>
        <Suppressed>true</Suppressed>
      </InstanceInfo>
      <AnalysisInfo>
        <Unified>
          <Trace>
            <Primary>
              <Entry>
                <Node>
                  <SourceLocation path="src/main/java/com/acme/Logger.java" line="10"/>
                </Node>
              </Entry>
            </Primary>
          </Trace>
        </Unified>
      </AnalysisInfo>
    </Vulnerability>
  </Vulnerabilities>
  <Snippets>
    <Snippet id="SNIP-1">
      <Text>String code = request.getParameter("code");</Text>
    </Snippet>
    <Snippet id="SNIP-2">
      <Text>jdbcTemplate.queryForList("SELECT * FROM tx WHERE code = '" + code + "'");</Text>
    </Snippet>
  </Snippets>
</FVDL>
"""


def test_prisma_adapter_filters_os_packages_and_keeps_app_deps(tmp_path: Path):
    prisma_file = tmp_path / "prisma.json"
    prisma_file.write_text(
        json.dumps(
            {
                "results": [
                    {
                        "id": "vuln-payments-boot2",
                        "packages": [
                            {"type": "os", "name": "openssl", "version": "3.0.2"},
                            {"type": "deb", "name": "libc6", "version": "2.35"},
                            {"type": "apk", "name": "musl", "version": "1.2.3"},
                            {
                                "type": "jar",
                                "name": "org.springframework:spring-webmvc",
                                "version": "5.3.23",
                            },
                        ],
                        "vulnerabilities": [
                            {
                                "id": "CVE-2023-0286",
                                "severity": "high",
                                "packageName": "openssl",
                                "packageVersion": "3.0.2",
                                "packageType": "deb",
                                "status": "fixed in 3.0.7",
                            },
                            {
                                "id": "CVE-2023-20861",
                                "severity": "critical",
                                "packageName": "org.springframework:spring-expression",
                                "packageVersion": "5.3.23",
                                "packageType": "jar",
                                "status": "fixed in 5.3.27",
                            },
                            {
                                "id": "CVE-2024-22262",
                                "severity": "high",
                                "packageName": "org.springframework:spring-web",
                                "packageVersion": "5.3.23",
                                "packageType": "jar",
                                "status": "fixed in 5.3.34",
                            },
                        ],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    adapter = PrismaJsonAdapter()
    findings, filtered_os = adapter.load_findings(prisma_file)
    assert filtered_os == 1
    assert len(findings) == 2
    assert {f.cve_id for f in findings} == {"CVE-2023-20861", "CVE-2024-22262"}
    assert all(f.package_type == "jar" for f in findings)


def test_fortify_fpr_streaming_parser_extracts_active_traces_and_skips_suppressed(tmp_path: Path):
    fpr_path = tmp_path / "scan.fpr"
    with zipfile.ZipFile(fpr_path, "w") as zf:
        zf.writestr("audit.fvdl", SAMPLE_FVDL)

    adapter = FortifyFPRStreamingAdapter()
    findings = adapter.fetch_findings(fpr_path)
    assert len(findings) == 1
    f = findings[0]
    assert f.instance_id == "INST-ACTIVE-1"
    assert f.category == "SQL Injection"
    assert f.cwe_id == "CWE-89"
    assert f.severity == "CRITICAL"
    assert len(f.taint_trace) == 2
    assert f.taint_trace[0].role == "SOURCE"
    assert f.taint_trace[-1].role == "SINK"
    assert "request.getParameter" in f.taint_trace[0].snippet
    assert "jdbcTemplate.queryForList" in f.taint_trace[-1].snippet


def test_http_adapters_against_local_mock_enterprise_server(tmp_path: Path):
    fixtures = tmp_path / "fixtures"
    fixtures.mkdir()
    (fixtures / "jira.json").write_text(
        json.dumps(
            [
                {
                    "key": "SEC-101",
                    "repo_id": "vuln-payments-boot2",
                    "cve_ids": ["CVE-2023-20861"],
                    "package_coord": "org.springframework:spring-expression",
                    "target_versions": ["5.3.27"],
                    "summary": "Upgrade spring-expression",
                }
            ]
        ),
        encoding="utf-8",
    )
    (fixtures / "nexus.json").write_text(
        json.dumps(
            {
                "org.springframework:spring-expression": ["5.3.23", "5.3.27", "5.3.34"],
                "org.springframework.boot:spring-boot-starter-parent": ["2.7.5", "2.7.18"],
            }
        ),
        encoding="utf-8",
    )
    (fixtures / "fortify_ssc.json").write_text(
        json.dumps(
            {
                "project_versions": {
                    "pv-1": {
                        "issues": [
                            {
                                "id": 1001,
                                "issueInstanceId": "SSC-INST-1",
                                "issueName": "Path Manipulation",
                                "friority": "Critical",
                                "suppressed": False,
                                "primaryLocation": "FileController.java",
                                "fullFileName": "src/main/java/com/acme/FileController.java",
                                "lineNumber": 33,
                            },
                            {
                                "id": 1002,
                                "issueInstanceId": "SSC-INST-SUPP",
                                "issueName": "SQL Injection",
                                "friority": "Critical",
                                "suppressed": True,
                                "primaryLocation": "X.java",
                                "fullFileName": "src/main/java/com/acme/X.java",
                                "lineNumber": 10,
                            },
                        ],
                        "issue_details": {
                            "1001": {
                                "data": {
                                    "traceNodes": [
                                        {
                                            "fullPath": "src/main/java/com/acme/FileController.java",
                                            "line": 25,
                                            "method": "download",
                                            "text": "String file = req.getParameter(\"file\");",
                                            "nodeType": "SOURCE",
                                        },
                                        {
                                            "fullPath": "src/main/java/com/acme/FileController.java",
                                            "line": 33,
                                            "method": "download",
                                            "text": "Files.readAllBytes(Paths.get(baseDir, file));",
                                            "nodeType": "SINK",
                                        },
                                    ]
                                }
                            }
                        },
                    }
                }
            }
        ),
        encoding="utf-8",
    )

    from fastapi.testclient import TestClient

    app = create_mock_enterprise_app(fixtures)
    client = TestClient(app, base_url="http://mock.local")

    jira = HttpJiraAdapter(base_url="http://mock.local", token="t", client=client)
    tickets = jira.fetch_tickets(repo_id="vuln-payments-boot2")
    assert len(tickets) == 1
    assert tickets[0].key == "SEC-101"
    comment_resp = jira.post_comment("SEC-101", "Automated verification complete")
    assert comment_resp["status"] == "created"

    nexus = HttpNexusAdapter(base_url="http://mock.local", repository="maven-public", client=client)
    assert nexus.has_artifact("org.springframework", "spring-expression", "5.3.27") is True
    assert nexus.has_artifact("org.springframework", "spring-expression", "9.9.9") is False
    assert "5.3.34" in nexus.list_versions("org.springframework", "spring-expression")

    fortify = FortifySSCRestAdapter(base_url="http://mock.local/ssc", token="ft", client=client)
    findings = fortify.fetch_findings("pv-1")
    assert len(findings) == 1
    assert findings[0].instance_id == "SSC-INST-1"
    assert findings[0].cwe_id == "CWE-22"
    assert len(findings[0].taint_trace) == 2

    # Also check fixture adapters directly
    assert len(FixtureJiraAdapter(fixtures / "jira.json").fetch_tickets("vuln-payments-boot2")) == 1
    assert FixtureNexusAdapter(fixtures / "nexus.json").has_artifact("org.springframework", "spring-expression", "5.3.27")


def test_llm_json_extraction_and_record_replay(tmp_path: Path):
    fenced = 'Here is the analysis:\n```json\n{"decision": "CONFIRM", "confidence": 0.9, "reasoning": "unsanitized"}\n```'
    parsed = extract_json_payload(fenced)
    assert parsed["decision"] == "CONFIRM"

    # Mock remote OpenAI-compatible HTTP endpoint
    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        assert body["model"] == "qwen-3.8-27b"
        assert body["temperature"] == 0.0
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "role": "assistant",
                            "content": '```json\n{"decision":"FALSE_POSITIVE_DRAFT","sanitizer_evidence":"PathSanitizer","confidence":0.95,"reasoning":"validated"}\n```',
                        }
                    }
                ],
                "usage": {"prompt_tokens": 500, "completion_tokens": 80, "total_tokens": 580},
            },
        )

    client = httpx.Client(transport=httpx.MockTransport(handler))
    cfg = LLMConfig(mode="openai_compatible", base_url="http://remote-llm.local/v1", model="qwen-3.8-27b")
    remote = OpenAICompatibleLLMAdapter(cfg=cfg, network=NetworkConfig(), client=client)
    replay_path = tmp_path / "replay.jsonl"
    recorder = RecordReplayLLMAdapter(replay_path=replay_path, delegate=remote, mode="record")

    res1 = recorder.complete_json(
        role="fp_adversary",
        system_prompt="Be skeptical",
        messages=[{"role": "user", "content": "Analyze path traversal"}],
        response_model=AdversaryVerdict,
    )
    assert res1.parsed.decision == "FALSE_POSITIVE_DRAFT"
    assert res1.total_tokens == 580
    assert replay_path.exists()

    # Now replay strictly offline without delegate
    replayer = RecordReplayLLMAdapter(replay_path=replay_path, delegate=None, mode="replay")
    res2 = replayer.complete_json(
        role="fp_adversary",
        system_prompt="Be skeptical",
        messages=[{"role": "user", "content": "Analyze path traversal"}],
        response_model=AdversaryVerdict,
    )
    assert res2.parsed.decision == "FALSE_POSITIVE_DRAFT"
    assert res2.total_tokens == 580


def test_git_worktree_adapter_isolates_changes_and_cleans_up(tmp_path: Path):
    repo = tmp_path / "sample-repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-b", "main"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@local"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "tester"], cwd=repo, check=True)
    (repo / "App.java").write_text("class App { int x = 1; }\n", encoding="utf-8")
    subprocess.run(["git", "add", "App.java"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)

    adapter = LocalGitWorktreeAdapter(worktree_root=tmp_path / ".wt")
    wt = adapter.create_worktree(repo, "sec/test-branch")
    try:
        (wt / "App.java").write_text("class App { int x = 2; }\n", encoding="utf-8")
        diff = adapter.diff_worktree(wt)
        assert "-class App { int x = 1; }" in diff
        assert "+class App { int x = 2; }" in diff
        # Main repo must remain completely untouched
        assert "int x = 1;" in (repo / "App.java").read_text(encoding="utf-8")
    finally:
        adapter.remove_worktree(repo, wt)

    assert not wt.exists()
    out = adapter.publish_delivery(
        repo_path=repo,
        artifact=DeliveryArtifact(
            work_order_id="wo-1",
            finding_key="abcd1234",
            tier=ConfidenceTier.TIER_1,
            branch_name="sec/test-branch",
            pr_title="Fix",
            pr_body="Body",
            test_plan="mvn test",
        ),
        output_dir=tmp_path / "deliveries",
    )
    assert out.exists()
