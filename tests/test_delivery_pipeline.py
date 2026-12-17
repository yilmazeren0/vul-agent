from __future__ import annotations

import subprocess
from pathlib import Path

from vul_agent.adapters.base import FortifyFinding, JiraTicket
from vul_agent.adapters.git_adapter import LocalGitWorktreeAdapter
from vul_agent.adapters.llm import RuleMockLLMAdapter
from vul_agent.adapters.nexus import FixtureNexusAdapter
from vul_agent.config import VulAgentConfig
from vul_agent.delivery.learning_db import LearningDB
from vul_agent.delivery.tiering import DeliveryBuilder
from vul_agent.models import (
    ConfidenceTier,
    DeltaReport,
    DiffAuditViolation,
    TaintNode,
    VerificationResult,
    WorkOrder,
    WorkOrderKind,
)
from vul_agent.pipeline import RemediationPipeline


def test_confidence_tiering_and_targeted_test_plan(tmp_path: Path):
    repo = tmp_path / "app"
    ctrl = repo / "src/main/java/com/acme/ReportController.java"
    tst = repo / "src/test/java/com/acme/ReportControllerTest.java"
    ctrl.parent.mkdir(parents=True)
    tst.parent.mkdir(parents=True)
    ctrl.write_text(
        """package com.acme;
import org.springframework.web.bind.annotation.*;
@RestController
@RequestMapping("/api/reports")
public class ReportController {
    @GetMapping("/search")
    public String search() { return ""; }
}
""",
        encoding="utf-8",
    )
    tst.write_text("package com.acme;\nclass ReportControllerTest {}\n", encoding="utf-8")

    wo = WorkOrder(
        id="sast-1",
        repo_id="app",
        repo_path=repo,
        kind=WorkOrderKind.SAST,
        cwe_id="CWE-89",
        category="SQL Injection",
        sink_file="src/main/java/com/acme/ReportController.java",
        sink_line=6,
    )
    builder = DeliveryBuilder()

    # Tier 1: small clean diff, green build/test, validator approved, zero delta/audit issues
    t1 = builder.build(
        work_order=wo,
        repo_path=repo,
        verification=VerificationResult(
            build_ok=True,
            test_ok=True,
            diff_lines_changed=6,
            touched_files=["src/main/java/com/acme/ReportController.java"],
            tests_covering_touched_classes=True,
        ),
        is_deterministic=False,
        validator_approved=True,
    )
    assert t1.tier == ConfidenceTier.TIER_1
    assert "/api/reports/search" in t1.test_plan
    assert "mvn test -Dtest=ReportControllerTest" in t1.test_plan

    # Tier 2: green build but low test coverage OR non-breaking japicmp warning
    t2 = builder.build(
        work_order=wo,
        repo_path=repo,
        verification=VerificationResult(
            build_ok=True,
            test_ok=True,
            diff_lines_changed=10,
            touched_files=["src/main/java/com/acme/ReportController.java"],
            tests_covering_touched_classes=False,
            japicmp_delta=DeltaReport(tool="japicmp", new_warnings=["METHOD_DEPRECATED:foo"]),
        ),
        is_deterministic=False,
        validator_approved=True,
    )
    assert t2.tier == ConfidenceTier.TIER_2
    assert t2.risk_summary

    # Tier 3: Diff-Auditor violation OR FALSE_POSITIVE_DRAFT OR build failure
    t3_audit = builder.build(
        work_order=wo,
        repo_path=repo,
        verification=VerificationResult(
            build_ok=True,
            test_ok=True,
            diff_audit_violations=[
                DiffAuditViolation(rule="suppress_warnings_added", file_path="A.java", detail="cheat")
            ],
        ),
        is_deterministic=False,
        validator_approved=True,
    )
    assert t3_audit.tier == ConfidenceTier.TIER_3
    assert t3_audit.jira_comment

    t3_fp = builder.build(
        work_order=wo,
        repo_path=repo,
        verification=None,
        is_deterministic=False,
        validator_approved=False,
        false_positive_reason="Guarded by PathSanitizer.resolveUnderRoot",
    )
    assert t3_fp.tier == ConfidenceTier.TIER_3
    assert "PathSanitizer.resolveUnderRoot" in t3_fp.false_positive_draft


def test_learning_db_golden_fix_promotion_guidance_and_idempotency(tmp_path: Path):
    db = LearningDB(tmp_path / "learning.sqlite")

    # Idempotency lock
    assert db.acquire_run_lock("repo-a", "key-1") is True
    assert db.acquire_run_lock("repo-a", "key-1") is False  # Already active/completed!

    # Developer manual override ingested 3 times -> promotes to OpenRewrite recipe candidate!
    for i in range(3):
        promoted = db.ingest_developer_override(
            cwe_id="CWE-89",
            pattern_key="jdbc-concat",
            before_snippet='jdbcTemplate.queryForList("SELECT ... " + code)',
            after_snippet='jdbcTemplate.queryForList("SELECT ... ?", code)',
            notes=f"dev fix #{i + 1}",
        )
    assert promoted.occurrences == 3
    assert promoted.openrewrite_recipe_candidate is True

    golden = db.find_golden_fix("CWE-89")
    assert golden is not None
    assert "SELECT ... ?" in golden.after_snippet

    db.record_learned_guidance("CWE-22", "Reject patches that do not call normalize() before startsWith()")
    rules = db.get_learned_guidance("CWE-22")
    assert len(rules) == 1
    assert "normalize()" in rules[0]


def test_end_to_end_pipeline_runs_deterministic_and_llm_sast_and_respects_idempotency(tmp_path: Path):
    repo = tmp_path / "mini-bank"
    pkg = repo / "src/main/java/com/acme/banking"
    pkg.mkdir(parents=True)
    subprocess.run(["git", "init", "-b", "main"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "t@local"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "t"], cwd=repo, check=True)

    (pkg / "OtpService.java").write_text(
        """package com.acme.banking;
import java.util.Random;
public class OtpService {
    public int nextOtp() {
        Random rng = new Random();
        return rng.nextInt(999999);
    }
}
""",
        encoding="utf-8",
    )
    (pkg / "ReportService.java").write_text(
        """package com.acme.banking;
public class ReportService {
    private final Object jdbcTemplate = null;
    public Object find(String code) {
        return jdbcTemplate.queryForList("SELECT * FROM tx WHERE code = '" + code + "'");
    }
}
""",
        encoding="utf-8",
    )
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)

    cfg = VulAgentConfig(
        db_path=str(tmp_path / "learn.sqlite"),
        output_dir=str(tmp_path / "deliveries"),
    )
    cfg.verification.worktree_root = str(tmp_path / ".wt")

    pipeline = RemediationPipeline(
        config=cfg,
        llm=RuleMockLLMAdapter(),
        nexus=FixtureNexusAdapter(),
        git_adapter=LocalGitWorktreeAdapter(worktree_root=tmp_path / ".wt"),
        skip_maven_build=True,  # No pom.xml in this micro unit-test repo
    )
    fortify_findings = [
        FortifyFinding(
            instance_id="F-RNG",
            category="Insecure Randomness",
            cwe_id="CWE-330",
            severity="HIGH",
            sink_file="src/main/java/com/acme/banking/OtpService.java",
            sink_line=5,
            sink_method="nextOtp",
            taint_trace=[
                TaintNode(
                    file_path="src/main/java/com/acme/banking/OtpService.java",
                    line=5,
                    method_name="nextOtp",
                    snippet="Random rng = new Random();",
                    role="SINK",
                )
            ],
        ),
        FortifyFinding(
            instance_id="F-SQLI",
            category="SQL Injection",
            cwe_id="CWE-89",
            severity="CRITICAL",
            sink_file="src/main/java/com/acme/banking/ReportService.java",
            sink_line=5,
            sink_method="find",
            sink_snippet='jdbcTemplate.queryForList("SELECT * FROM tx WHERE code = \'" + code + "\'")',
            taint_trace=[
                TaintNode(
                    file_path="src/main/java/com/acme/banking/ReportService.java",
                    line=5,
                    method_name="find",
                    snippet='jdbcTemplate.queryForList("SELECT * FROM tx WHERE code = \'" + code + "\'")',
                    role="SINK",
                )
            ],
        ),
    ]

    result1 = pipeline.run(
        repo_id="mini-bank",
        repo_path=repo,
        jira_tickets=[JiraTicket(key="SEC-1", repo_id="mini-bank", fortify_instance_ids=["F-SQLI"])],
        fortify_findings=fortify_findings,
    )
    assert len(result1.outcomes) == 2
    assert all(o.artifact.tier in {ConfidenceTier.TIER_1, ConfidenceTier.TIER_2} for o in result1.outcomes)
    # Main repo MUST remain untouched!
    assert "new Random()" in (pkg / "OtpService.java").read_text(encoding="utf-8")

    # Second run with same findings -> skipped via idempotency lock unless force=True
    result2 = pipeline.run(
        repo_id="mini-bank",
        repo_path=repo,
        fortify_findings=fortify_findings,
    )
    assert result2.skipped_idempotent_count == 2
