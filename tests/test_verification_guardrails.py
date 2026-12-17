from __future__ import annotations

import subprocess
from pathlib import Path

from vul_agent.adapters.git_adapter import LocalGitWorktreeAdapter
from vul_agent.config import OrgSecurityCatalog
from vul_agent.models import LineRange, SearchReplaceBlock
from vul_agent.verification.delta_compat import DeltaCompatChecker, parse_enforcer_conflicts
from vul_agent.verification.diff_auditor import DiffAuditor
from vul_agent.verification.patcher import apply_search_replace
from vul_agent.verification.sandbox import VerificationSandbox
from vul_agent.verification.semgrep_runner import SemgrepMicroScanner


def test_patcher_applies_exact_unique_match_and_rolls_back_atomically_on_ambiguity(tmp_path: Path):
    rel = "src/main/java/App.java"
    f = tmp_path / rel
    f.parent.mkdir(parents=True)
    original = "class App {\n    int a = 1;\n    int b = 1;\n}\n"
    f.write_text(original, encoding="utf-8")

    # Ambiguous (matches twice: '1;') -> must fail cleanly without partial edits
    ambig = apply_search_replace(
        tmp_path,
        [
            SearchReplaceBlock(file_path=rel, search="int a = 1;", replace="int a = 2;"),
            SearchReplaceBlock(file_path=rel, search="= 1;", replace="= 9;"),
        ],
    )
    assert ambig.applied is False
    assert "multiple" in ambig.error.lower() or "ambiguous" in ambig.error.lower()
    assert f.read_text(encoding="utf-8") == original  # atomic rollback!

    # Zero match -> must fail cleanly
    missing = apply_search_replace(
        tmp_path, [SearchReplaceBlock(file_path=rel, search="doesNotExist();", replace="x();")]
    )
    assert missing.applied is False

    # Unique exact match -> succeeds
    ok = apply_search_replace(
        tmp_path, [SearchReplaceBlock(file_path=rel, search="int a = 1;", replace="int a = 2;")]
    )
    assert ok.applied is True
    assert "int a = 2;" in f.read_text(encoding="utf-8")


def test_diff_auditor_blocks_cheats_empty_catch_deleted_test_bad_import_and_scope_violation(tmp_path: Path):
    catalog = OrgSecurityCatalog.from_yaml(Path("configs/org_security_catalog.yaml"))
    rel = "src/main/java/com/acme/Service.java"
    f = tmp_path / rel
    f.parent.mkdir(parents=True)
    f.write_text(
        """package com.acme;

import com.evil.BackdoorLib;

public class Service {
    @SuppressWarnings("all")
    public void handle() {
        try {
            doWork();
        } catch (Exception e) {
        }
    }
    private void doWork() {}
}
""",
        encoding="utf-8",
    )
    fake_diff = """diff --git a/src/main/java/com/acme/Service.java b/src/main/java/com/acme/Service.java
--- a/src/main/java/com/acme/Service.java
+++ b/src/main/java/com/acme/Service.java
@@ -2,4 +2,10 @@ package com.acme;
+import com.evil.BackdoorLib;
+@SuppressWarnings("all")
+        try {
+            doWork();
+        } catch (Exception e) {
+        }
-@Test
-    void oldTest() {}
"""
    auditor = DiffAuditor(max_diff_lines=5)
    violations = auditor.audit(
        repo_path=tmp_path,
        diff_text=fake_diff,
        allowed_edit_ranges=[LineRange(file_path=rel, start_line=12, end_line=15, symbol_name="doWork")],
        catalog=catalog,
        project_base_packages=["com.acme."],
    )
    rules = {v.rule for v in violations}
    assert "suppress_warnings_added" in rules
    assert "empty_catch_block" in rules
    assert "test_deleted" in rules
    assert "disallowed_import" in rules
    assert "diff_line_limit_exceeded" in rules
    assert "outside_allowed_edit_scope" in rules


def test_delta_compat_ignores_pre_existing_warnings_and_flags_only_new_breaks():
    before_enforcer = """
[WARNING] Dependency convergence error for org.slf4j:slf4j-api:1.7.36 paths to dependency are:
+-com.acme:app:1.0.0
  +-org.slf4j:slf4j-api:1.7.36
"""
    after_enforcer_same = before_enforcer
    after_enforcer_new = (
        before_enforcer
        + "\n[ERROR] Dependency convergence error for com.fasterxml.jackson.core:jackson-core:2.13.4 paths to dependency are:\n"
    )

    c_before = parse_enforcer_conflicts(before_enforcer)
    assert len(c_before) == 1

    delta_clean = DeltaCompatChecker.compute_enforcer_delta(before_enforcer, after_enforcer_same)
    assert delta_clean.pre_existing_count == 1
    assert delta_clean.has_new_breaking is False

    delta_broken = DeltaCompatChecker.compute_enforcer_delta(before_enforcer, after_enforcer_new)
    assert delta_broken.pre_existing_count == 1
    assert delta_broken.has_new_breaking is True
    assert any("jackson-core" in item for item in delta_broken.new_breaking)

    # JApiCmp delta: ignore pre-existing binary warning, flag newly added METHOD_REMOVED
    japicmp_delta = DeltaCompatChecker.compute_japicmp_delta(
        before_issues={"CLASS_SERIALVERSIONUID_MODIFIED:com.acme.LegacyDto"},
        after_issues={
            "CLASS_SERIALVERSIONUID_MODIFIED:com.acme.LegacyDto",
            "METHOD_REMOVED:com.acme.PaymentApi#charge(String)",
        },
    )
    assert japicmp_delta.pre_existing_count == 1
    assert japicmp_delta.has_new_breaking is True
    assert any("METHOD_REMOVED" in b for b in japicmp_delta.new_breaking)


def test_semgrep_micro_rescan_runs_real_semgrep_and_detects_resolution_delta(tmp_path: Path):
    base_dir = tmp_path / "base"
    patched_dir = tmp_path / "patched"
    rel = "src/main/java/com/acme/QuerySvc.java"
    (base_dir / rel).parent.mkdir(parents=True)
    (patched_dir / rel).parent.mkdir(parents=True)

    (base_dir / rel).write_text(
        """package com.acme;
public class QuerySvc {
    public Object find(org.springframework.jdbc.core.JdbcTemplate jdbcTemplate, String code) {
        return jdbcTemplate.queryForList("SELECT * FROM tx WHERE code = '" + code + "'");
    }
}
""",
        encoding="utf-8",
    )
    (patched_dir / rel).write_text(
        """package com.acme;
public class QuerySvc {
    public Object find(org.springframework.jdbc.core.JdbcTemplate jdbcTemplate, String code) {
        return jdbcTemplate.queryForList("SELECT * FROM tx WHERE code = ?", code);
    }
}
""",
        encoding="utf-8",
    )

    scanner = SemgrepMicroScanner(semgrep_cmd="semgrep")
    delta = scanner.rescan_delta(
        base_dir=base_dir,
        patched_dir=patched_dir,
        rel_paths=[rel],
        rules_path=Path("rules/semgrep/java-security.yml"),
    )
    assert delta.pre_existing_count >= 1
    assert len(delta.resolved) >= 1
    assert delta.has_new_breaking is False


def test_verification_sandbox_cleans_up_worktree_on_exception(tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-b", "main"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "t@local"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "t"], cwd=repo, check=True)
    (repo / "README.md").write_text("hi\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)

    wt_root = tmp_path / ".wt"
    git_adapter = LocalGitWorktreeAdapter(worktree_root=wt_root)
    sandbox = VerificationSandbox(git_adapter=git_adapter)

    try:
        with sandbox.isolated_worktree(repo, "sec/crash-test") as wt:
            assert wt.exists()
            raise RuntimeError("Simulated mid-verification crash")
    except RuntimeError:
        pass

    # Guaranteed teardown: no leaked worktree directories!
    assert list(wt_root.glob("*")) == []
