from pathlib import Path

import pytest
from pydantic import ValidationError

from vul_agent.config import (
    AblationFlags,
    OrgSecurityCatalog,
    VulAgentConfig,
    load_config,
)
from vul_agent.models import (
    AdversaryVerdict,
    ConfidenceTier,
    DeliveryArtifact,
    FixProposal,
    SCAPlan,
    SCAStrategy,
    SearchReplaceBlock,
    TaintNode,
    WorkOrder,
    WorkOrderKind,
)


def test_load_local_default_config():
    cfg = load_config(Path("configs/local_default.yaml"))
    assert isinstance(cfg, VulAgentConfig)
    assert cfg.profile == "local_mock"
    assert cfg.sast.token_budget_min == 4000
    assert cfg.sast.token_budget_max == 6000
    assert cfg.llm.temperature == 0.0
    assert cfg.llm.max_tool_calls == 3
    assert cfg.verification.max_fix_retries == 3
    assert cfg.ablation.enable_fp_adversary is True
    assert cfg.ablation.enable_ast_slicer is True
    assert cfg.ablation.enable_finding_validator is True


def test_load_enterprise_template_config():
    cfg = load_config(Path("configs/enterprise_template.yaml"))
    assert cfg.profile == "enterprise"
    assert cfg.llm.model == "qwen-3.8-27b"
    assert cfg.network.ca_bundle_path is not None
    assert cfg.adapters.fortify_mode == "ssc_rest"
    assert cfg.adapters.nexus_mode == "http"


def test_org_security_catalog_loads_sanitizers_and_allowlist():
    catalog = OrgSecurityCatalog.from_yaml(Path("configs/org_security_catalog.yaml"))
    assert len(catalog.sanitizers) >= 3
    assert any(s.cwe == "CWE-22" for s in catalog.sanitizers)
    assert any(s.cwe == "CWE-89" for s in catalog.sanitizers)
    assert "java.security.SecureRandom" in catalog.allowed_import_prefixes


def test_search_replace_block_rejects_empty_search():
    with pytest.raises(ValidationError):
        SearchReplaceBlock(
            file_path="src/main/java/App.java",
            search="",
            replace="SecureRandom rng = new SecureRandom();",
            rationale="replace weak rng",
        )


def test_work_order_and_sca_plan_models():
    wo = WorkOrder(
        id="wo-1",
        repo_id="vuln-payments-boot2",
        repo_path=Path("benchmarks/repos/vuln-payments-boot2"),
        kind=WorkOrderKind.SCA,
        severity="CRITICAL",
        cve_ids=["CVE-2023-20861"],
        package_coord="org.springframework:spring-expression:5.3.23",
        jira_key="SEC-101",
        target_versions=["5.3.27"],
    )
    assert wo.finding_key()
    plan = SCAPlan(
        work_order_id=wo.id,
        strategy=SCAStrategy.BOOT_PATCH,
        target_pom="pom.xml",
        expected_fixed_cves=["CVE-2023-20861"],
        introduced_cves=[],
        roi_score=1.0,
        nexus_verified=True,
        rationale="Spring Boot parent patch upgrade closes CVE with zero regressions",
    )
    assert plan.strategy == SCAStrategy.BOOT_PATCH
    assert plan.introduced_cves == []


def test_taint_node_and_delivery_artifact_roundtrip():
    node = TaintNode(
        file_path="src/main/java/com/acme/ReportController.java",
        line=42,
        method_name="exportReport",
        snippet="String q = request.getParameter(\"filter\");",
        role="SOURCE",
    )
    verdict = AdversaryVerdict(
        decision="CONFIRM",
        exploit_path="HTTP param flows unsanitized to JdbcTemplate.query",
        confidence=0.92,
        reasoning="No sanitizer on path",
    )
    proposal = FixProposal(
        status="PATCH",
        blocks=[
            SearchReplaceBlock(
                file_path="src/main/java/com/acme/ReportService.java",
                search='jdbcTemplate.queryForList("SELECT * FROM tx WHERE code = \'" + code + "\'")',
                replace='jdbcTemplate.queryForList("SELECT * FROM tx WHERE code = ?", code)',
                rationale="Parameterize SQL query",
            )
        ],
        summary="Parameterized SQL query",
    )
    artifact = DeliveryArtifact(
        work_order_id="wo-sast-1",
        tier=ConfidenceTier.TIER_1,
        branch_name="sec/fix-wo-sast-1",
        pr_title="[SEC] Fix CWE-89 in ReportService",
        pr_body="Automated fix",
        test_plan="mvn test -Dtest=ReportServiceTest",
    )
    assert node.role == "SOURCE"
    assert verdict.decision == "CONFIRM"
    assert len(proposal.blocks) == 1
    assert artifact.tier == ConfidenceTier.TIER_1
    assert AblationFlags().enable_diff_auditor is True
