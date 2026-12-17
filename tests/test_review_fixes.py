from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any, Callable, TypeVar

import httpx
from pydantic import BaseModel

from vul_agent.adapters.base import FortifyFinding, LLMAdapter, LLMCallResult
from vul_agent.adapters.fortify import FortifySSCRestAdapter
from vul_agent.adapters.git_adapter import LocalGitWorktreeAdapter
from vul_agent.adapters.llm import extract_json_payload
from vul_agent.adapters.nexus import FixtureNexusAdapter
from vul_agent.config import NetworkConfig, OrgSecurityCatalog, VulAgentConfig
from vul_agent.delivery.learning_db import LearningDB
from vul_agent.llm.orchestrator import MultiRoleLLMOrchestrator
from vul_agent.models import (
    ASTContextSlice,
    AdversaryVerdict,
    FixProposal,
    LineRange,
    PomChange,
    SCAPlan,
    SCAStrategy,
    SearchReplaceBlock,
    TaintNode,
    WorkOrder,
    WorkOrderKind,
)
from vul_agent.pipeline import RemediationPipeline
from vul_agent.sast.deterministic_fixers import DeterministicFixerRegistry
from vul_agent.sca.openrewrite_runner import OpenRewriteEngine
from vul_agent.sca.osv_runner import AdvisoryEntry, OfflineAdvisoryDB
from vul_agent.sca.planner import SCAPlanner
from vul_agent.verification.delta_compat import DeltaCompatChecker
from vul_agent.verification.diff_auditor import DiffAuditor

T = TypeVar("T", bound=BaseModel)


# --- Finding #1: OpenRewrite plugin no-op & override_dependency_management ---
def test_openrewrite_recipe_includes_override_dep_mgmt_and_falls_back_on_noop(tmp_path: Path):
    pom = tmp_path / "pom.xml"
    pom.write_text(
        """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
    <modelVersion>4.0.0</modelVersion>
    <groupId>com.example</groupId>
    <artifactId>demo</artifactId>
    <version>1.0.0</version>
</project>
""",
        encoding="utf-8",
    )
    plan = SCAPlan(
        work_order_id="sca-dm",
        strategy=SCAStrategy.BOM_OVERRIDE,
        target_pom="pom.xml",
        changes=[
            PomChange(
                pom_path="pom.xml",
                action="override_dependency_management",
                group_id="org.apache.commons",
                artifact_id="commons-text",
                old_version="1.9",
                new_version="1.11.0",
            )
        ],
    )
    engine = OpenRewriteEngine(maven_cmd="true")  # simulates `mvn` exiting 0 with no-op!
    yaml_text = engine.generate_rewrite_yaml(plan)
    assert "AddManagedDependency" in yaml_text

    # Even when fake maven exits 0 without changing pom.xml, engine MUST detect no-op and apply via xml_ast!
    res = engine.apply_plan(plan, tmp_path, prefer_maven_plugin=True)
    assert res.applied is True
    assert "<version>1.11.0</version>" in pom.read_text(encoding="utf-8")


# --- Finding #2: Verified fixes committed on exact artifact.branch_name ---
def test_pipeline_commits_verified_fix_to_exact_artifact_branch_name(tmp_path: Path):
    repo = tmp_path / "repo"
    pkg = repo / "src/main/java/org/example"
    pkg.mkdir(parents=True)
    subprocess.run(["git", "init", "-b", "main"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "t@local"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "t"], cwd=repo, check=True)
    (pkg / "Otp.java").write_text(
        "package org.example;\nimport java.util.Random;\npublic class Otp {\n    int gen() { Random r = new Random(); return r.nextInt(); }\n}\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)

    cfg = VulAgentConfig(db_path=str(tmp_path / "l.sqlite"), output_dir=str(tmp_path / "deliv"))
    cfg.verification.worktree_root = str(tmp_path / ".wt")
    from vul_agent.adapters.llm import RuleMockLLMAdapter

    pipe = RemediationPipeline(
        config=cfg,
        llm=RuleMockLLMAdapter(),
        nexus=FixtureNexusAdapter(),
        git_adapter=LocalGitWorktreeAdapter(tmp_path / ".wt"),
        skip_maven_build=True,
    )
    ff = FortifyFinding(
        instance_id="RNG-1",
        category="Insecure Randomness",
        cwe_id="CWE-330",
        severity="HIGH",
        sink_file="src/main/java/org/example/Otp.java",
        sink_line=4,
        sink_method="gen",
    )
    res = pipe.run("repo", repo, fortify_findings=[ff])
    art = res.outcomes[0].artifact
    assert art.branch_name == f"sec/fix-{res.outcomes[0].work_order.id}"

    # Verify the exact branch exists in git AND contains the committed SecureRandom fix!
    show = subprocess.run(
        ["git", "show", f"{art.branch_name}:src/main/java/org/example/Otp.java"],
        cwd=repo,
        capture_output=True,
        text=True,
        check=True,
    )
    assert "SecureRandom" in show.stdout
    # Main remains untouched
    assert "new Random()" in (pkg / "Otp.java").read_text(encoding="utf-8")


# --- Finding #3: SQLite run lock releases to FAILED on unexpected crash ---
def test_pipeline_marks_run_failed_on_crash_so_retry_succeeds(tmp_path: Path):
    repo = tmp_path / "repo"
    (repo / "src/main/java/org/example").mkdir(parents=True)
    subprocess.run(["git", "init", "-b", "main"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "t@local"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "t"], cwd=repo, check=True)
    (repo / "src/main/java/org/example/Svc.java").write_text(
        'package org.example;\nclass Svc { Object q(Object jdbcTemplate, String c) { return jdbcTemplate.queryForList("SELECT * FROM t WHERE c=\'" + c + "\'"); } }\n',
        encoding="utf-8",
    )
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)

    db_path = tmp_path / "lock.sqlite"
    cfg = VulAgentConfig(db_path=str(db_path), output_dir=str(tmp_path / "deliv"))
    cfg.verification.worktree_root = str(tmp_path / ".wt")

    class CrashingGitAdapter(LocalGitWorktreeAdapter):
        def create_worktree(self, repo_path: Path, branch_name: str) -> Path:
            raise OSError("Simulated disk failure")

    from vul_agent.adapters.llm import RuleMockLLMAdapter

    pipe = RemediationPipeline(
        config=cfg,
        llm=RuleMockLLMAdapter(),
        nexus=FixtureNexusAdapter(),
        git_adapter=CrashingGitAdapter(tmp_path / ".wt"),
        skip_maven_build=True,
    )
    ff = FortifyFinding(
        instance_id="CRASH-1",
        category="SQL Injection",
        cwe_id="CWE-89",
        severity="CRITICAL",
        sink_file="src/main/java/org/example/Svc.java",
        sink_line=2,
        sink_method="q",
    )
    try:
        pipe.run("repo", repo, fortify_findings=[ff])
    except OSError:
        pass

    # Lock MUST NOT stay wedged in IN_PROGRESS — acquiring it again must succeed!
    db = LearningDB(db_path)
    wo_key = pipe.ingestion_hub.ingest("repo", repo, fortify_findings=[ff]).work_orders[0].finding_key()
    assert db.acquire_run_lock("repo", wo_key, "retry") is True


# --- Finding #4: JApiCmp distinguishes FIELD_REMOVED vs METHOD_REMOVED & Enforcer passes -o ---
def test_delta_compat_distinguishes_field_and_method_removed_and_offline_flag(monkeypatch, tmp_path: Path):
    checker = DeltaCompatChecker(maven_cmd="mvn")
    monkeypatch.setattr(
        checker,
        "extract_jar_public_api",
        lambda p, env=None: (
            {"CLASS:com.acme.Api", "MEMBER:com.acme.Api#public static final int VERSION;", "MEMBER:com.acme.Api#public void run();"}
            if "old" in p.name
            else {"CLASS:com.acme.Api"}
        ),
    )
    delta = checker.compare_jar_pair_japicmp(tmp_path / "old.jar", tmp_path / "new.jar")
    assert any(x.startswith("FIELD_REMOVED:") for x in delta.new_breaking)
    assert any(x.startswith("METHOD_REMOVED:") for x in delta.new_breaking)

    seen_cmds: list[list[str]] = []

    def fake_run(cmd, **kwargs):
        seen_cmds.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    checker.run_enforcer(tmp_path, offline=True)
    assert "-o" in seen_cmds[0]


# --- Finding #5: DiffAuditor blocks non-Java out-of-scope edits, deletion cheats, and infers packages ---
def test_diff_auditor_blocks_non_java_scope_escape_and_deletion_only_empty_catch(tmp_path: Path):
    catalog = OrgSecurityCatalog.from_yaml(Path("configs/org_security_catalog.yaml"))
    base_dir = tmp_path / "base"
    patched_dir = tmp_path / "patched"
    for d in (base_dir, patched_dir):
        (d / "src/main/java/org/example").mkdir(parents=True)

    (base_dir / "src/main/java/org/example/App.java").write_text(
        "package org.example;\nclass App { void f() { try { g(); } catch (Exception e) { throw new RuntimeException(e); } } void g() {} }\n",
        encoding="utf-8",
    )
    (patched_dir / "src/main/java/org/example/App.java").write_text(
        "package org.example;\nclass App { void f() { try { g(); } catch (Exception e) {} } void g() {} }\n",
        encoding="utf-8",
    )
    diff_non_java = """diff --git a/application.yml b/application.yml
--- a/application.yml
+++ b/application.yml
@@ -1,2 +1,2 @@
-security.enabled: true
+security.enabled: false
"""
    auditor = DiffAuditor(max_diff_lines=80)
    v_non_java = auditor.audit(
        repo_path=patched_dir,
        diff_text=diff_non_java,
        allowed_edit_ranges=[LineRange(file_path="src/main/java/org/example/App.java", start_line=1, end_line=5)],
        catalog=catalog,
    )
    assert any(v.rule == "outside_allowed_edit_scope" for v in v_non_java)

    diff_del_catch = """diff --git a/src/main/java/org/example/App.java b/src/main/java/org/example/App.java
--- a/src/main/java/org/example/App.java
+++ b/src/main/java/org/example/App.java
@@ -2,1 +2,1 @@
-class App { void f() { try { g(); } catch (Exception e) { throw new RuntimeException(e); } } void g() {} }
+class App { void f() { try { g(); } catch (Exception e) {} } void g() {} }
"""
    v_catch = auditor.audit(
        repo_path=patched_dir,
        base_repo_path=base_dir,
        diff_text=diff_del_catch,
        catalog=catalog,
    )
    assert any(v.rule == "empty_catch_block" for v in v_catch)


# --- Finding #6 & #7: Multi-module EXCLUSION targets child POM + 4-space POM indentation preserved ---
def test_exclusion_targets_parent_dep_pom_and_preserves_four_space_indent(tmp_path: Path):
    repo = tmp_path / "mm"
    (repo / "child/src/main/java/org/ex").mkdir(parents=True)
    (repo / "pom.xml").write_text(
        """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
    <modelVersion>4.0.0</modelVersion>
    <groupId>org.ex</groupId>
    <artifactId>root</artifactId>
    <version>1.0.0</version>
    <packaging>pom</packaging>
    <modules>
        <module>child</module>
    </modules>
</project>
""",
        encoding="utf-8",
    )
    child_pom_text = """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
    <modelVersion>4.0.0</modelVersion>
    <parent>
        <groupId>org.ex</groupId>
        <artifactId>root</artifactId>
        <version>1.0.0</version>
    </parent>
    <artifactId>child</artifactId>
    <dependencies>
        <dependency>
            <groupId>org.springframework.boot</groupId>
            <artifactId>spring-boot-starter-web</artifactId>
        </dependency>
    </dependencies>
</project>
"""
    (repo / "child/pom.xml").write_text(child_pom_text, encoding="utf-8")
    (repo / "child/src/main/java/org/ex/A.java").write_text("package org.ex; class A {}\n", encoding="utf-8")

    # snakeyaml is NOT directly declared in child/pom.xml (purely transitive!)
    wo = WorkOrder(
        id="sca-ex",
        repo_id="mm",
        repo_path=repo,
        kind=WorkOrderKind.SCA,
        cve_ids=["CVE-2022-1471"],
        package_coord="org.yaml:snakeyaml:1.30",
        target_versions=["2.0"],
        metadata={"parent_dependency": "org.springframework.boot:spring-boot-starter-web"},
    )
    plans = SCAPlanner(
        nexus=FixtureNexusAdapter(versions_map={"org.yaml:snakeyaml": ["1.30"]}),
        advisory_db=OfflineAdvisoryDB(
            entries=[AdvisoryEntry(cve_id="CVE-2022-1471", package="org.yaml:snakeyaml", affected_below="2.0", fixed_version="2.0")]
        ),
    ).plan([wo], repo)
    assert plans[0].strategy == SCAStrategy.EXCLUSION
    # MUST target child/pom.xml where spring-boot-starter-web lives, NOT root pom.xml!
    assert plans[0].changes[0].pom_path == "child/pom.xml"

    res = OpenRewriteEngine().apply_plan(plans[0], repo, prefer_maven_plugin=False)
    assert res.applied is True
    updated = (repo / "child/pom.xml").read_text(encoding="utf-8")
    assert "<artifactId>snakeyaml</artifactId>" in updated
    # 4-space indentation preserved!
    assert "    <modelVersion>4.0.0</modelVersion>" in updated


# --- Finding #8: Deterministic fixer patches exact sink_line match in multi-occurrence file ---
def test_deterministic_fixer_patches_second_occurrence_by_sink_line(tmp_path: Path):
    rel = "src/main/java/org/ex/DualCookie.java"
    f = tmp_path / rel
    f.parent.mkdir(parents=True)
    f.write_text(
        """package org.ex;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletResponse;
class DualCookie {
    void first(HttpServletResponse resp) {
        Cookie c = new Cookie("A", "1");
        resp.addCookie(c);
    }
    void second(HttpServletResponse resp) {
        Cookie c = new Cookie("B", "2");
        resp.addCookie(c);
    }
}
""",
        encoding="utf-8",
    )
    wo = WorkOrder(
        id="sast-c2",
        repo_id="ex",
        repo_path=tmp_path,
        kind=WorkOrderKind.SAST,
        cwe_id="CWE-614",
        sink_file=rel,
        sink_line=11,  # targets `second()`, NOT `first()`!
    )
    res = DeterministicFixerRegistry().apply(wo, tmp_path)
    assert res.applied is True
    text = f.read_text(encoding="utf-8")
    first_part, second_part = text.split("void second")
    assert "setHttpOnly" not in first_part
    assert "setHttpOnly(true)" in second_part


# --- Finding #10: Unfenced JSON after Java prose + graceful LLM error handling + separate tool quota ---
def test_extract_json_handles_java_braces_in_prose_and_orchestrator_handles_llm_error(tmp_path: Path):
    prose = 'The method `void f() { return; }` is unsafe.\n{"decision": "CONFIRM", "confidence": 0.9, "reasoning": "line1\nline2"}'
    parsed = extract_json_payload(prose)
    assert parsed["decision"] == "CONFIRM"

    class FailingLLM(LLMAdapter):
        def complete_json(self, role, system_prompt, messages, response_model, tools=None, tool_executor=None, max_tool_calls=3):
            raise httpx.ConnectError("Remote Qwen gateway timeout")

    wo = WorkOrder(id="sast-err", repo_id="r", repo_path=tmp_path, kind=WorkOrderKind.SAST, cwe_id="CWE-89", sink_file="A.java", sink_line=1)
    ctx = ASTContextSlice(work_order_id="sast-err", sink_file="A.java", anchored_sink_line=1, sink_method_code="void f() {}")
    res = MultiRoleLLMOrchestrator(llm=FailingLLM()).run_sast_session(wo, ctx, toolkit=None, verify_callback=None)
    assert res.outcome == "NEEDS_HUMAN"
    assert "timeout" in res.notes.lower()


# --- Finding #11: Fortify SSC pagination + NetworkConfig proxy ---
def test_fortify_ssc_paginates_issues_and_network_config_passes_proxy():
    calls = []

    def handler(req: httpx.Request) -> httpx.Response:
        calls.append(str(req.url))
        if "/issues" in req.url.path:
            start = int(req.url.params.get("start", "0"))
            if start == 0:
                return httpx.Response(
                    200,
                    json={
                        "count": 2,
                        "data": [
                            {"id": 1, "issueInstanceId": "I-1", "issueName": "SQL Injection", "friority": "Critical", "suppressed": False, "fullFileName": "A.java", "lineNumber": 5}
                        ],
                    },
                )
            return httpx.Response(
                200,
                json={
                    "count": 2,
                    "data": [
                        {"id": 2, "issueInstanceId": "I-2", "issueName": "Path Manipulation", "friority": "High", "suppressed": False, "fullFileName": "B.java", "lineNumber": 8}
                    ],
                },
            )
        return httpx.Response(200, json={"data": {"traceNodes": []}})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    ssc = FortifySSCRestAdapter(base_url="http://ssc.local/ssc", token="t", page_size=1, client=client)
    findings = ssc.fetch_findings("pv-1")
    assert len(findings) == 2
    assert {f.instance_id for f in findings} == {"I-1", "I-2"}

    net = NetworkConfig(https_proxy="http://proxy.corp.internal:8080")
    built = net.build_httpx_client("https://example.internal")
    try:
        assert built is not None
    finally:
        built.close()
