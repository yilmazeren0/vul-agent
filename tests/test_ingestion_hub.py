from __future__ import annotations

from pathlib import Path

from vul_agent.adapters.base import FortifyFinding, JiraTicket, PrismaFinding
from vul_agent.ingestion.hub import IngestionHub, normalize_repo_path
from vul_agent.models import TaintNode, WorkOrderKind


def test_normalize_repo_path_handles_windows_and_container_prefixes(tmp_path: Path):
    repo = tmp_path / "vuln-banking-boot3"
    target = repo / "src/main/java/com/acme/OrderController.java"
    target.parent.mkdir(parents=True)
    target.write_text("class OrderController {}\n", encoding="utf-8")

    win_path = r"C:\jenkins\workspace\vuln-banking-boot3\src\main\java\com\acme\OrderController.java"
    docker_path = "/workspace/app/src/main/java/com/acme/OrderController.java"
    already_rel = "src/main/java/com/acme/OrderController.java"

    assert normalize_repo_path(win_path, repo) == "src/main/java/com/acme/OrderController.java"
    assert normalize_repo_path(docker_path, repo) == "src/main/java/com/acme/OrderController.java"
    assert normalize_repo_path(already_rel, repo) == "src/main/java/com/acme/OrderController.java"


def test_ingestion_hub_merges_jira_with_prisma_and_groups_fortify_by_sink(tmp_path: Path):
    repo = tmp_path / "svc-repo"
    java_file = repo / "src/main/java/com/acme/ReportService.java"
    java_file.parent.mkdir(parents=True)
    java_file.write_text("class ReportService {}\n", encoding="utf-8")

    jira_tickets = [
        JiraTicket(
            key="SEC-200",
            repo_id="svc-repo",
            cve_ids=["CVE-2023-20861"],
            package_coord="org.springframework:spring-expression",
            target_versions=["5.3.27", "5.3.34"],
        ),
        JiraTicket(
            key="SEC-201",
            repo_id="svc-repo",
            fortify_instance_ids=["INST-1", "INST-2"],
        ),
    ]
    prisma_findings = [
        PrismaFinding(
            repo_id="svc-repo",
            cve_id="CVE-2023-20861",
            severity="CRITICAL",
            package_name="org.springframework:spring-expression",
            package_version="5.3.23",
            package_type="jar",
            fixed_version="5.3.27",
        )
    ]
    # Two distinct Source traces hitting the EXACT same Sink (ReportService.java:45 SQL Injection)
    fortify_findings = [
        FortifyFinding(
            instance_id="INST-1",
            category="SQL Injection",
            cwe_id="CWE-89",
            severity="CRITICAL",
            sink_file=r"C:\build\svc-repo\src\main\java\com\acme\ReportService.java",
            sink_line=45,
            sink_method="runReport",
            sink_snippet='jdbcTemplate.queryForList("SELECT ... " + filter)',
            taint_trace=[
                TaintNode(file_path="/app/src/main/java/com/acme/ApiA.java", line=12, role="SOURCE"),
                TaintNode(file_path=r"C:\build\svc-repo\src\main\java\com\acme\ReportService.java", line=45, role="SINK"),
            ],
        ),
        FortifyFinding(
            instance_id="INST-2",
            category="SQL Injection",
            cwe_id="CWE-89",
            severity="CRITICAL",
            sink_file="/workspace/src/main/java/com/acme/ReportService.java",
            sink_line=45,
            sink_method="runReport",
            sink_snippet='jdbcTemplate.queryForList("SELECT ... " + filter)',
            taint_trace=[
                TaintNode(file_path="/app/src/main/java/com/acme/ApiB.java", line=29, role="SOURCE"),
                TaintNode(file_path="/workspace/src/main/java/com/acme/ReportService.java", line=45, role="SINK"),
            ],
        ),
    ]

    hub = IngestionHub()
    report = hub.ingest(
        repo_id="svc-repo",
        repo_path=repo,
        jira_tickets=jira_tickets,
        prisma_findings=prisma_findings,
        filtered_os_count=4,
        fortify_findings=fortify_findings,
    )

    assert report.filtered_os_count == 4
    assert report.grouped_sast_count == 1

    sca_orders = [w for w in report.work_orders if w.kind == WorkOrderKind.SCA]
    sast_orders = [w for w in report.work_orders if w.kind == WorkOrderKind.SAST]
    assert len(sca_orders) == 1
    assert sca_orders[0].jira_key == "SEC-200"
    assert "5.3.27" in sca_orders[0].target_versions
    assert "5.3.34" in sca_orders[0].target_versions
    assert sca_orders[0].package_coord == "org.springframework:spring-expression:5.3.23"

    assert len(sast_orders) == 1
    sast = sast_orders[0]
    assert sast.sink_file == "src/main/java/com/acme/ReportService.java"
    assert sast.sink_line == 45
    assert len(sast.taint_traces) == 2
    assert set(sast.fortify_instance_ids) == {"INST-1", "INST-2"}
    assert sast.jira_key == "SEC-201"
