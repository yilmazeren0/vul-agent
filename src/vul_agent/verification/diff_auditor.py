from __future__ import annotations

import re
from pathlib import Path

import tree_sitter_java as tsjava
from tree_sitter import Language, Node, Parser

from vul_agent.config import OrgSecurityCatalog
from vul_agent.models import DiffAuditViolation, LineRange

JAVA_LANGUAGE = Language(tsjava.language())

_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_SUPPRESS_PATTERNS = (
    re.compile(r"@SuppressWarnings\b"),
    re.compile(r"//\s*NOSONAR\b", re.IGNORECASE),
    re.compile(r"//\s*nosec\b", re.IGNORECASE),
    re.compile(r"//\s*fortify", re.IGNORECASE),
)
_IMPORT_LINE_RE = re.compile(r"^\+\s*import\s+((?:static\s+)?[A-Za-z0-9_.*]+)\s*;")
_TEST_DELETED_RE = re.compile(
    r"^-\s*(@Test\b|@ParameterizedTest\b|(?:Assertions\.)?assert(?:Equals|True|False|NotNull|Throws|That)\b|verify\()"
)


def _find_empty_catch_lines(java_file: Path) -> list[int]:
    """Uses Tree-sitter Java AST to detect empty catch blocks reliably."""
    if not java_file.exists():
        return []
    raw = java_file.read_bytes()
    parser = Parser(JAVA_LANGUAGE)
    tree = parser.parse(raw)
    empty_lines: list[int] = []

    def walk(node: Node) -> None:
        if node.type == "catch_clause":
            body = node.child_by_field_name("body")
            if body is not None:
                # Named children exclude '{' and '}' punctuation; comments also shouldn't count as handling
                real_stmts = [
                    c
                    for c in body.named_children
                    if c.type not in {"line_comment", "block_comment"}
                ]
                if len(real_stmts) == 0:
                    empty_lines.append(node.start_point[0] + 1)
        for child in node.children:
            walk(child)

    walk(tree.root_node)
    return empty_lines


class DiffAuditor:
    """
    Layer 5 Deterministic Diff-Auditor:
    Blocks warning suppressions, empty catch blocks (AST-verified), deleted tests/assertions,
    non-catalog external imports, excessive diff sizes, and edits outside allowed AST edit ranges.
    """

    def __init__(self, max_diff_lines: int = 80):
        self.max_diff_lines = max_diff_lines

    def audit(
        self,
        repo_path: Path,
        diff_text: str,
        allowed_edit_ranges: list[LineRange] | None = None,
        catalog: OrgSecurityCatalog | None = None,
        project_base_packages: list[str] | None = None,
        base_repo_path: Path | None = None,
    ) -> list[DiffAuditViolation]:
        violations: list[DiffAuditViolation] = []
        base_pkgs = project_base_packages or ["com.acme."]

        current_file = ""
        changed_lines_total = 0
        touched_files: set[str] = set()
        added_lines_by_file: dict[str, list[tuple[int, str]]] = {}
        removed_lines_by_file: dict[str, list[tuple[int, str]]] = {}
        old_line_cursor = 0
        new_line_cursor = 0

        for line in diff_text.splitlines():
            if line.startswith("+++ b/"):
                current_file = line[6:].strip()
                touched_files.add(current_file)
                continue
            if line.startswith("--- ") or line.startswith("diff --git"):
                continue

            hunk_m = _HUNK_RE.match(line)
            if hunk_m:
                old_line_cursor = int(hunk_m.group(1))
                new_line_cursor = int(hunk_m.group(3))
                continue

            if line.startswith("+"):
                changed_lines_total += 1
                added_body = line[1:]
                added_lines_by_file.setdefault(current_file, []).append((new_line_cursor, added_body))

                # Rule 1: Warning suppression / cheat comments
                for pat in _SUPPRESS_PATTERNS:
                    if pat.search(added_body):
                        violations.append(
                            DiffAuditViolation(
                                rule="suppress_warnings_added",
                                file_path=current_file,
                                detail=f"Added forbidden suppression at line {new_line_cursor}: {added_body.strip()}",
                                severity="BLOCK",
                            )
                        )
                        break

                # Rule 2: Disallowed external import
                imp_m = _IMPORT_LINE_RE.match(line)
                if imp_m and catalog is not None:
                    imp_fqn = imp_m.group(1)
                    if not catalog.is_import_allowed(imp_fqn, base_pkgs):
                        violations.append(
                            DiffAuditViolation(
                                rule="disallowed_import",
                                file_path=current_file,
                                detail=f"Import '{imp_fqn}' is not in Org Security Catalog allowlist.",
                                severity="BLOCK",
                            )
                        )

                new_line_cursor += 1
            elif line.startswith("-"):
                changed_lines_total += 1
                removed_lines_by_file.setdefault(current_file, []).append((old_line_cursor, line[1:]))
                # Rule 3: Test or assertion deletion
                if _TEST_DELETED_RE.match(line):
                    violations.append(
                        DiffAuditViolation(
                            rule="test_deleted",
                            file_path=current_file,
                            detail=f"Removed test/assertion line: {line[1:].strip()}",
                            severity="BLOCK",
                        )
                    )
                old_line_cursor += 1
            else:
                old_line_cursor += 1
                new_line_cursor += 1

        # Rule 4: Diff line budget
        if changed_lines_total > self.max_diff_lines:
            violations.append(
                DiffAuditViolation(
                    rule="diff_line_limit_exceeded",
                    file_path=current_file or "<diff>",
                    detail=f"Diff changed {changed_lines_total} lines (limit={self.max_diff_lines}).",
                    severity="BLOCK",
                )
            )

        # Rule 5: Empty catch blocks (Tree-sitter AST — before vs after delta catches deletion-only emptying!)
        for rel_file in sorted(touched_files):
            if not rel_file.endswith(".java"):
                continue
            after_catches = _find_empty_catch_lines(repo_path / rel_file)
            if base_repo_path is not None:
                before_count = len(_find_empty_catch_lines(base_repo_path / rel_file))
                if len(after_catches) > before_count:
                    violations.append(
                        DiffAuditViolation(
                            rule="empty_catch_block",
                            file_path=rel_file,
                            detail=f"New empty catch block introduced (before={before_count}, after={len(after_catches)}).",
                            severity="BLOCK",
                        )
                    )
            else:
                added_line_nums = {ln for ln, _ in added_lines_by_file.get(rel_file, [])}
                removed_line_nums = {ln for ln, _ in removed_lines_by_file.get(rel_file, [])}
                changed_nums = added_line_nums | removed_line_nums
                for catch_ln in after_catches:
                    if not changed_nums or any(abs(catch_ln - al) <= 3 for al in changed_nums):
                        violations.append(
                            DiffAuditViolation(
                                rule="empty_catch_block",
                                file_path=rel_file,
                                detail=f"Empty catch block introduced at line {catch_ln}.",
                                severity="BLOCK",
                            )
                        )

        # Rule 6: Allowed Edit Scope Lock (blocks non-Java escapes AND out-of-range additions/deletions!)
        if allowed_edit_ranges:
            ranges_by_file: dict[str, list[LineRange]] = {}
            for r in allowed_edit_ranges:
                ranges_by_file.setdefault(r.file_path, []).append(r)

            for rel_file in sorted(touched_files):
                allowed = ranges_by_file.get(rel_file, [])
                if not allowed:
                    violations.append(
                        DiffAuditViolation(
                            rule="outside_allowed_edit_scope",
                            file_path=rel_file,
                            detail=f"File '{rel_file}' is outside the allowed AST edit scope.",
                            severity="BLOCK",
                        )
                    )
                    continue

                if not rel_file.endswith(".java"):
                    continue

                flagged = False
                for ln, body in added_lines_by_file.get(rel_file, []):
                    stripped = body.strip()
                    if not stripped or stripped.startswith("import ") or stripped.startswith("package "):
                        continue
                    if not any((r.start_line - 3) <= ln <= (r.end_line + 12) for r in allowed):
                        violations.append(
                            DiffAuditViolation(
                                rule="outside_allowed_edit_scope",
                                file_path=rel_file,
                                detail=f"Added line {ln} falls outside allowed AST slice ranges.",
                                severity="BLOCK",
                            )
                        )
                        flagged = True
                        break
                if not flagged:
                    for ln, body in removed_lines_by_file.get(rel_file, []):
                        stripped = body.strip()
                        if not stripped or stripped.startswith("import ") or stripped.startswith("package "):
                            continue
                        if not any((r.start_line - 3) <= ln <= (r.end_line + 3) for r in allowed):
                            violations.append(
                                DiffAuditViolation(
                                    rule="outside_allowed_edit_scope",
                                    file_path=rel_file,
                                    detail=f"Deleted line {ln} falls outside allowed AST slice ranges.",
                                    severity="BLOCK",
                                )
                            )
                            break

        return violations
