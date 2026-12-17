from __future__ import annotations

from pathlib import Path

from vul_agent.config import OrgSecurityCatalog
from vul_agent.models import TaintNode, WorkOrder, WorkOrderKind
from vul_agent.sast.ast_slicer import JavaASTSlicer
from vul_agent.sast.readonly_tools import ReadOnlyCodeToolkit


def _create_large_java_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "java-repo"
    pkg = repo / "src/main/java/com/acme/banking"
    (pkg / "dto").mkdir(parents=True)
    (pkg / "security").mkdir(parents=True)

    (pkg / "dto/ReportFilterDto.java").write_text(
        """package com.acme.banking.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;

public class ReportFilterDto {
    @NotBlank
    @Pattern(regexp = "^[A-Z0-9_]{1,20}$")
    private String accountCode;

    private String notes;

    public String getAccountCode() { return accountCode; }
}
""",
        encoding="utf-8",
    )

    (pkg / "security/PathSanitizer.java").write_text(
        """package com.acme.banking.security;

import java.nio.file.Path;

public class PathSanitizer {
    public static Path resolveUnderRoot(Path baseDir, String userPath) {
        Path resolved = baseDir.resolve(userPath).normalize();
        if (!resolved.startsWith(baseDir.normalize())) {
            throw new SecurityException("Traversal blocked");
        }
        return resolved;
    }
}
""",
        encoding="utf-8",
    )

    # Create a large service with 25 unrelated methods so we prove AST slicing omits bloat!
    unrelated = "\n".join(
        f"""    public String unrelatedHelper{i}(String x) {{
        // filler comment line {i} to make the full file large
        return "helper-{i}-" + x;
    }}"""
        for i in range(25)
    )

    (pkg / "ReportService.java").write_text(
        f"""package com.acme.banking;

import com.acme.banking.dto.ReportFilterDto;
import java.util.List;
import java.util.Map;
import org.springframework.jdbc.core.JdbcTemplate;

public class ReportService {{
    private final JdbcTemplate jdbcTemplate;
    private final String auditPrefix = "RPT";

    public ReportService(JdbcTemplate jdbcTemplate) {{
        this.jdbcTemplate = jdbcTemplate;
    }}

{unrelated}

    public List<Map<String, Object>> findByFilter(ReportFilterDto filter) {{
        String code = filter.getAccountCode();
        return runRawQuery(code);
    }}

    public List<Map<String, Object>> runRawQuery(String code) {{
        return jdbcTemplate.queryForList("SELECT * FROM tx WHERE code = '" + code + "'");
    }}
}}
""",
        encoding="utf-8",
    )
    return repo


def test_ast_slicer_extracts_only_relevant_methods_fields_dtos_and_stays_in_budget(tmp_path: Path):
    repo = _create_large_java_repo(tmp_path)
    catalog = OrgSecurityCatalog.from_yaml(Path("configs/org_security_catalog.yaml"))
    rel = "src/main/java/com/acme/banking/ReportService.java"
    lines = (repo / rel).read_text(encoding="utf-8").splitlines()
    actual_sink_line = next(i + 1 for i, l in enumerate(lines) if "jdbcTemplate.queryForList" in l)
    actual_src_line = next(i + 1 for i, l in enumerate(lines) if "filter.getAccountCode()" in l)

    wo = WorkOrder(
        id="sast-sqli-1",
        repo_id="java-repo",
        repo_path=repo,
        kind=WorkOrderKind.SAST,
        cwe_id="CWE-89",
        category="SQL Injection",
        sink_file=rel,
        # Simulate +14 line drift from an older Fortify scan!
        sink_line=actual_sink_line + 14,
        sink_method="runRawQuery",
        sink_snippet='jdbcTemplate.queryForList("SELECT * FROM tx WHERE code = \'" + code + "\'")',
        taint_traces=[
            [
                TaintNode(
                    file_path=rel,
                    line=actual_src_line,
                    method_name="findByFilter",
                    snippet="String code = filter.getAccountCode();",
                    role="SOURCE",
                ),
                TaintNode(
                    file_path=rel,
                    line=actual_sink_line + 14,
                    method_name="runRawQuery",
                    snippet='jdbcTemplate.queryForList("SELECT * FROM tx WHERE code = \'" + code + "\'")',
                    role="SINK",
                ),
            ]
        ],
    )

    slicer = JavaASTSlicer()
    ctx = slicer.build_context(
        work_order=wo,
        repo_path=repo,
        catalog=catalog,
        golden_fix="Use JdbcTemplate ? bind variables instead of concatenation.",
        learned_guidance=["Never concatenate user input into SQL strings."],
        min_tokens=4000,
        max_tokens=6000,
    )

    # Line drift anchor must snap to the real sink line
    assert abs(ctx.anchored_sink_line - actual_sink_line) <= 2
    assert ctx.line_drift != 0
    # Must include sink method, source method, referenced jdbcTemplate field, and ReportFilterDto annotations
    assert "runRawQuery" in ctx.sink_method_code
    assert any("findByFilter" in s for s in ctx.source_methods_code)
    assert any("jdbcTemplate" in f for f in ctx.class_fields_code)
    assert any("@Pattern" in d and "ReportFilterDto" in d for d in ctx.dto_definitions)
    # Must NOT include the 25 unrelated helper methods!
    rendered = ctx.render_prompt()
    assert "unrelatedHelper10" not in rendered
    assert "SqlInputValidator" in ctx.org_catalog_prompt
    assert ctx.token_count <= 6000
    assert len(ctx.allowed_edit_ranges) >= 1


def test_ast_slicer_trims_by_priority_when_budget_is_tight(tmp_path: Path):
    repo = _create_large_java_repo(tmp_path)
    catalog = OrgSecurityCatalog.from_yaml(Path("configs/org_security_catalog.yaml"))
    rel = "src/main/java/com/acme/banking/ReportService.java"
    lines = (repo / rel).read_text(encoding="utf-8").splitlines()
    actual_sink_line = next(i + 1 for i, l in enumerate(lines) if "jdbcTemplate.queryForList" in l)

    wo = WorkOrder(
        id="sast-budget",
        repo_id="java-repo",
        repo_path=repo,
        kind=WorkOrderKind.SAST,
        cwe_id="CWE-89",
        sink_file=rel,
        sink_line=actual_sink_line,
        sink_method="runRawQuery",
    )
    huge_guidance = ["Guideline " + ("x" * 2000) for _ in range(5)]
    ctx = JavaASTSlicer().build_context(
        work_order=wo,
        repo_path=repo,
        catalog=catalog,
        learned_guidance=huge_guidance,
        min_tokens=200,
        max_tokens=600,
    )
    assert ctx.token_count <= 600
    assert len(ctx.truncation_log) >= 1
    assert "runRawQuery" in ctx.sink_method_code  # Highest priority Sink is preserved!


def test_readonly_code_toolkit_symbol_and_type_lookups_with_hard_quota(tmp_path: Path):
    repo = _create_large_java_repo(tmp_path)
    toolkit = ReadOnlyCodeToolkit(repo_path=repo, max_calls=3)

    body = toolkit.execute("get_symbol_body", {"class_name": "PathSanitizer", "method_name": "resolveUnderRoot"})
    assert "startsWith(baseDir.normalize())" in body
    assert toolkit.call_count == 1

    fields = toolkit.execute("get_type_fields", {"type_name": "ReportFilterDto"})
    assert "@Pattern" in fields
    assert "accountCode" in fields
    assert toolkit.call_count == 2

    # 3rd call allowed (even on missing symbol -> graceful message)
    missing = toolkit.execute("get_symbol_body", {"class_name": "NonExistent", "method_name": "foo"})
    assert "not found" in missing.lower()
    assert toolkit.call_count == 3

    # 4th call MUST be blocked by hard quota
    blocked = toolkit.execute("get_type_fields", {"type_name": "ReportFilterDto"})
    assert "quota" in blocked.lower()
    assert toolkit.call_count == 3


def test_readonly_code_toolkit_works_inside_dot_worktrees_directory(tmp_path: Path):
    # Regression test: worktrees live inside `.worktrees/<branch>`, so relative path check must not filter them out!
    wt_repo = _create_large_java_repo(tmp_path / ".worktrees" / "sec-fix-1")
    toolkit = ReadOnlyCodeToolkit(repo_path=wt_repo, max_calls=3)
    # Also verifies camelCase field name fallback ("pathSanitizer" -> PathSanitizer)
    body = toolkit.execute("get_symbol_body", {"class_name": "pathSanitizer", "method_name": "resolveUnderRoot"})
    assert "startsWith(baseDir.normalize())" in body
