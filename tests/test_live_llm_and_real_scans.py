from __future__ import annotations

import json
from pathlib import Path

import httpx

from vul_agent.adapters.llm import OpenAICompatibleLLMAdapter
from vul_agent.config import LLMConfig, NetworkConfig, load_config, load_dotenv_file
from vul_agent.models import AdversaryVerdict


def test_dotenv_loader_and_nvidia_env_overrides(tmp_path: Path, monkeypatch):
    env_file = tmp_path / ".env"
    env_file.write_text(
        "NVIDIA_BASE_URL=http://127.0.0.1:8317/v1\n"
        "NVIDIA_MODEL=gemini-4-hydrogen-xhigh\n"
        "NVIDIA_REASONING_EFFORT=medium\n"
        "NVIDIA_API_KEY=test-secret-key\n",
        encoding="utf-8",
    )
    for k in ("NVIDIA_BASE_URL", "NVIDIA_MODEL", "NVIDIA_REASONING_EFFORT", "NVIDIA_API_KEY"):
        monkeypatch.delenv(k, raising=False)

    load_dotenv_file(env_file)
    cfg = load_config(Path("configs/local_live_llm.yaml"))
    assert cfg.llm.mode == "openai_compatible"
    assert cfg.llm.resolved_base_url() == "http://127.0.0.1:8317/v1"
    assert cfg.llm.resolved_model() == "gemini-4-hydrogen-xhigh"
    assert cfg.llm.resolved_reasoning_effort() == "medium"
    assert cfg.llm.resolved_api_key() == "test-secret-key"


def test_openai_adapter_supports_reasoning_effort_202_polling_and_multipart_content():
    seen_payloads: list[dict] = []
    poll_count = 0

    def handler(req: httpx.Request) -> httpx.Response:
        nonlocal poll_count
        if req.url.path.endswith("/chat/completions"):
            body = json.loads(req.content.decode("utf-8"))
            seen_payloads.append(body)
            assert body["reasoning_effort"] == "medium"
            assert body["seed"] == 0
            assert body["stream"] is False
            return httpx.Response(202, json={"requestId": "req-abc-123"})
        if req.url.path.endswith("/status/req-abc-123"):
            poll_count += 1
            return httpx.Response(
                200,
                json={
                    "choices": [
                        {
                            "message": {
                                "role": "assistant",
                                "content": [
                                    {"type": "text", "text": '{"decision": "CONFIRM", '},
                                    {"type": "text", "text": '"confidence": 0.91, "reasoning": "unsanitized"}'},
                                ],
                            }
                        }
                    ],
                    "usage": {"prompt_tokens": 200, "completion_tokens": 50},
                },
            )
        return httpx.Response(404)

    client = httpx.Client(transport=httpx.MockTransport(handler))
    cfg = LLMConfig(
        mode="openai_compatible",
        base_url="http://127.0.0.1:8317/v1",
        model="gemini-4-hydrogen-xhigh",
        reasoning_effort="medium",
        max_tokens=4096,
    )
    adapter = OpenAICompatibleLLMAdapter(cfg=cfg, network=NetworkConfig(), client=client, poll_interval_seconds=0.0)
    res = adapter.complete_json(
        role="fp_adversary",
        system_prompt="Audit this",
        messages=[{"role": "user", "content": "check"}],
        response_model=AdversaryVerdict,
    )
    assert poll_count == 1
    assert len(seen_payloads) == 1
    assert res.parsed.decision == "CONFIRM"
    assert res.total_tokens == 250


def test_real_fortify_fpr_parses_audit_xml_suppressions_and_unified_node_pool():
    from vul_agent.adapters.fortify import FortifyFPRStreamingAdapter

    fpr_suppressed = Path("tests/fixtures/real_scans/fortify_suppressed_with_comments.fpr")
    adapter = FortifyFPRStreamingAdapter(include_severities={"CRITICAL", "HIGH", "MEDIUM", "LOW"})
    findings = adapter.fetch_findings(fpr_suppressed)
    ids = {f.instance_id for f in findings}

    # Active issue D3166922519EDD92D132761602EB71B4 MUST be kept
    assert "D3166922519EDD92D132761602EB71B4" in ids
    # Suppressed issue in audit.xml MUST be filtered out!
    assert "87E3EC5CC8154C006783CC461A6DDEEB" not in ids
    # Findings referencing UnifiedNodePool via NodeRef must have non-empty sink_file & taint_trace
    assert all(f.sink_file for f in findings)

    # Stream-parse real 1.9MB commercial Fortify .fpr archive cleanly!
    fpr_many = Path("tests/fixtures/real_scans/fortify_many_findings.fpr")
    many_findings = FortifyFPRStreamingAdapter(include_severities={"CRITICAL", "HIGH"}).fetch_findings(fpr_many)
    assert len(many_findings) > 0
    assert any(len(f.taint_trace) >= 1 and f.sink_file for f in many_findings)


def test_real_twistlock_json_filters_os_and_non_java_packages():
    from vul_agent.adapters.prisma import PrismaJsonAdapter

    adapter = PrismaJsonAdapter()
    findings, filtered = adapter.load_findings(
        Path("tests/fixtures/real_scans/twistlock_findings_include_packages.json")
    )
    assert filtered >= 2
    assert findings == []  # Only OS (glibc/dpkg) & python (pycrypto) in this real Twistlock image scan!

    # Also verify modern Prisma Cloud grouped packages[].pkgs[] layout
    modern_prisma = {
        "results": [
            {
                "id": "bank-svc",
                "packages": [
                    {"pkgsType": "os", "pkgs": [{"name": "openssl", "version": "3.0.2"}]},
                    {"pkgsType": "jar", "pkgs": [{"name": "org.apache.logging.log4j:log4j-core", "version": "2.14.1"}]},
                ],
                "vulnerabilities": [
                    {"id": "CVE-2023-0286", "severity": "high", "packageName": "openssl", "packageVersion": "3.0.2"},
                    {"id": "CVE-2021-44228", "severity": "critical", "packageName": "org.apache.logging.log4j:log4j-core", "packageVersion": "2.14.1", "status": "fixed in 2.17.1"},
                ],
            }
        ]
    }
    jar_findings, os_filtered = adapter.load_findings(modern_prisma)
    assert os_filtered == 1
    assert len(jar_findings) == 1
    assert jar_findings[0].cve_id == "CVE-2021-44228"
    assert jar_findings[0].fixed_version == "2.17.1"


def test_spotbugs_findsecbugs_xml_translates_to_fortify_records(tmp_path: Path):
    from vul_agent.benchmarks.scanner_bridge import parse_spotbugs_findsecbugs_xml

    java_file = tmp_path / "src/main/java/com/acme/QueryDao.java"
    java_file.parent.mkdir(parents=True)
    java_file.write_text(
        'package com.acme;\nclass QueryDao {\n    void run(String s) { stmt.executeQuery("SELECT " + s); }\n}\n',
        encoding="utf-8",
    )
    sb_xml = tmp_path / "spotbugsXml.xml"
    sb_xml.write_text(
        """<?xml version="1.0" encoding="UTF-8"?>
<BugCollection>
  <BugInstance type="SQL_INJECTION_JDBC" priority="1">
    <Method classname="com.acme.QueryDao" name="run"/>
    <SourceLine classname="com.acme.QueryDao" start="3" sourcepath="com/acme/QueryDao.java"/>
  </BugInstance>
</BugCollection>
""",
        encoding="utf-8",
    )
    records = parse_spotbugs_findsecbugs_xml(sb_xml, tmp_path)
    assert len(records) == 1
    assert records[0]["cwe"] == "CWE-89"
    assert records[0]["category"] == "SQL Injection"
    assert records[0]["severity"] == "CRITICAL"
    assert records[0]["sink_file"] == "src/main/java/com/acme/QueryDao.java"
    assert "executeQuery" in records[0]["snippet"]
