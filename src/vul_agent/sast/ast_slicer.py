from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

import tree_sitter_java as tsjava
from tree_sitter import Language, Node, Parser

from vul_agent.config import OrgSecurityCatalog
from vul_agent.models import ASTContextSlice, LineRange, WorkOrder

JAVA_LANGUAGE = Language(tsjava.language())


def estimate_tokens(text: str) -> int:
    """Fast, deterministic token approximation (~3.8 chars/token for Java + JSON)."""
    if not text:
        return 0
    return max(1, (len(text) + 3) // 4)


@dataclass
class JavaMethodInfo:
    class_name: str
    name: str
    start_line: int  # 1-based
    end_line: int    # 1-based
    code: str
    param_types: list[str]


@dataclass
class JavaFieldInfo:
    name: str
    type_name: str
    start_line: int
    end_line: int
    code: str


def _node_text(node: Node, source_bytes: bytes) -> str:
    return source_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def parse_java_file(file_path: Path) -> tuple[str, list[JavaMethodInfo], list[JavaFieldInfo], list[str]]:
    """Parses a Java file with Tree-sitter, returning source, methods, fields, and class names."""
    source_text = file_path.read_text(encoding="utf-8", errors="replace")
    source_bytes = source_text.encode("utf-8")
    parser = Parser(JAVA_LANGUAGE)
    tree = parser.parse(source_bytes)

    methods: list[JavaMethodInfo] = []
    fields: list[JavaFieldInfo] = []
    classes: list[str] = []

    def walk(node: Node, current_class: str = "") -> None:
        if node.type in {"class_declaration", "record_declaration", "interface_declaration"}:
            name_node = node.child_by_field_name("name")
            cls_name = _node_text(name_node, source_bytes) if name_node else current_class
            if cls_name:
                classes.append(cls_name)
            for child in node.children:
                walk(child, cls_name)
            return

        if node.type in {"method_declaration", "constructor_declaration"}:
            name_node = node.child_by_field_name("name")
            m_name = _node_text(name_node, source_bytes) if name_node else "<init>"
            param_types: list[str] = []
            params = node.child_by_field_name("parameters")
            if params:
                for p in params.children:
                    if p.type == "formal_parameter":
                        t_node = p.child_by_field_name("type")
                        if t_node:
                            raw_t = _node_text(t_node, source_bytes)
                            base_t = re.split(r"[<\[\s]", raw_t)[0]
                            if base_t:
                                param_types.append(base_t)
            methods.append(
                JavaMethodInfo(
                    class_name=current_class,
                    name=m_name,
                    start_line=node.start_point[0] + 1,
                    end_line=node.end_point[0] + 1,
                    code=_node_text(node, source_bytes),
                    param_types=param_types,
                )
            )
            return

        if node.type == "field_declaration":
            field_code = _node_text(node, source_bytes)
            t_node = node.child_by_field_name("type")
            t_name = _node_text(t_node, source_bytes) if t_node else ""
            for child in node.children:
                if child.type == "variable_declarator":
                    v_name_node = child.child_by_field_name("name")
                    if v_name_node:
                        fields.append(
                            JavaFieldInfo(
                                name=_node_text(v_name_node, source_bytes),
                                type_name=t_name,
                                start_line=node.start_point[0] + 1,
                                end_line=node.end_point[0] + 1,
                                code=field_code,
                            )
                        )
            return

        for child in node.children:
            walk(child, current_class)

    walk(tree.root_node)
    return source_text, methods, fields, classes


def anchor_method_with_drift(
    methods: list[JavaMethodInfo],
    reported_line: int,
    method_name: str = "",
    snippet: str = "",
) -> tuple[JavaMethodInfo | None, int, int]:
    """
    Locates the true enclosing method even when Fortify line numbers drifted after commits.
    Returns (matched_method, anchored_line, line_drift).
    """
    if not methods:
        return None, reported_line, 0

    clean_snippet = (snippet or "").strip()

    # 1. Exact snippet match inside a method (strongest anchor against line drift!)
    if clean_snippet and len(clean_snippet) >= 12:
        snippet_hits: list[tuple[JavaMethodInfo, int]] = []
        for m in methods:
            if clean_snippet in m.code:
                for offset, ln in enumerate(m.code.splitlines()):
                    if clean_snippet in ln:
                        snippet_hits.append((m, m.start_line + offset))
                        break
                else:
                    snippet_hits.append((m, m.start_line))
        if snippet_hits:
            best_m, best_line = min(snippet_hits, key=lambda pair: abs(pair[1] - reported_line))
            return best_m, best_line, best_line - reported_line

    # 2. Method name match (prefer closest to reported_line if overloaded)
    if method_name:
        simple_name = method_name.split(".")[-1].split("(")[0].strip()
        named = [m for m in methods if m.name == simple_name]
        if named:
            best_m = min(named, key=lambda m: abs(((m.start_line + m.end_line) // 2) - reported_line))
            if best_m.start_line <= reported_line <= best_m.end_line:
                return best_m, reported_line, 0
            anchored = (best_m.start_line + best_m.end_line) // 2
            return best_m, anchored, anchored - reported_line

    # 3. Direct line containment
    for m in methods:
        if m.start_line <= reported_line <= m.end_line:
            return m, reported_line, 0

    # 4. Nearest method by line distance
    nearest = min(
        methods,
        key=lambda m: min(abs(m.start_line - reported_line), abs(m.end_line - reported_line)),
    )
    anchored = nearest.start_line if reported_line < nearest.start_line else nearest.end_line
    return nearest, anchored, anchored - reported_line


class JavaASTSlicer:
    """
    Layer 3b: Builds compact, priority-budgeted (4k-6k token) Java AST context slices
    using Tree-sitter, never dumping entire files blindly in standard hybrid mode.
    """

    def build_context(
        self,
        work_order: WorkOrder,
        repo_path: Path,
        catalog: OrgSecurityCatalog | None = None,
        golden_fix: str | None = None,
        learned_guidance: list[str] | None = None,
        min_tokens: int = 4000,
        max_tokens: int = 6000,
        full_file_mode: bool = False,
        enable_one_hop_helpers: bool = True,
    ) -> ASTContextSlice:
        sink_rel = work_order.sink_file or ""
        sink_path = repo_path / sink_rel
        reported_line = work_order.sink_line or 1

        if not sink_rel or not sink_path.exists():
            return ASTContextSlice(
                work_order_id=work_order.id,
                sink_file=sink_rel,
                anchored_sink_line=reported_line,
                sink_method_code=work_order.sink_snippet or "// sink file unavailable",
                token_count=estimate_tokens(work_order.sink_snippet or ""),
            )

        sink_src, sink_methods, sink_fields, _ = parse_java_file(sink_path)
        if full_file_mode:
            # Ablation mode: naive full-file prompt without AST slicing
            lines_count = max(1, len(sink_src.splitlines()))
            return ASTContextSlice(
                work_order_id=work_order.id,
                sink_file=sink_rel,
                anchored_sink_line=reported_line,
                sink_method_code=sink_src,
                allowed_edit_ranges=[
                    LineRange(
                        file_path=sink_rel,
                        start_line=1,
                        end_line=lines_count,
                        symbol_name="<full-file>",
                    )
                ],
                token_count=estimate_tokens(sink_src),
                full_file_mode=True,
            )

        sink_method, anchored_line, drift = anchor_method_with_drift(
            sink_methods,
            reported_line=reported_line,
            method_name=work_order.sink_method or "",
            snippet=work_order.sink_snippet or "",
        )
        sink_code = sink_method.code if sink_method else self._line_window(sink_src, reported_line, 12)
        allowed_ranges: list[LineRange] = []
        if sink_method:
            allowed_ranges.append(
                LineRange(
                    file_path=sink_rel,
                    start_line=max(1, sink_method.start_line - 2),
                    end_line=sink_method.end_line + 2,
                    symbol_name=sink_method.name,
                )
            )
        else:
            allowed_ranges.append(
                LineRange(
                    file_path=sink_rel,
                    start_line=max(1, anchored_line - 15),
                    end_line=anchored_line + 15,
                    symbol_name="<window>",
                )
            )

        # Referenced class fields used by sink method
        used_fields: list[str] = []
        referenced_types: set[str] = set()
        if sink_method:
            referenced_types.update(sink_method.param_types)
        for fld in sink_fields:
            if re.search(rf"\b{re.escape(fld.name)}\b", sink_code):
                used_fields.append(fld.code)

        # Extract Source methods and Propagator excerpts from taint traces
        source_codes: list[str] = []
        seen_source_keys: set[tuple[str, str]] = set()
        propagators: list[str] = []

        for trace in work_order.taint_traces:
            for node in trace:
                n_path = repo_path / node.file_path
                if not n_path.exists():
                    continue
                if node.role == "SOURCE":
                    n_src, n_methods, _, _ = parse_java_file(n_path)
                    src_m, _, _ = anchor_method_with_drift(
                        n_methods, node.line, node.method_name, node.snippet
                    )
                    if src_m:
                        key = (node.file_path, src_m.name)
                        if key not in seen_source_keys and not (
                            node.file_path == sink_rel and sink_method and src_m.name == sink_method.name
                        ):
                            seen_source_keys.add(key)
                            source_codes.append(f"// {node.file_path}:{src_m.start_line}\n{src_m.code}")
                            referenced_types.update(src_m.param_types)
                            allowed_ranges.append(
                                LineRange(
                                    file_path=node.file_path,
                                    start_line=max(1, src_m.start_line - 2),
                                    end_line=src_m.end_line + 2,
                                    symbol_name=src_m.name,
                                )
                            )
                elif node.role == "PROPAGATOR":
                    n_src = n_path.read_text(encoding="utf-8", errors="replace")
                    excerpt = self._line_window(n_src, node.line, 4)
                    entry = f"// {node.file_path}:{node.line}\n{excerpt}"
                    if entry not in propagators:
                        propagators.append(entry)

        # 1-hop cross-file helper method pre-slicing (surfaces cross-file sanitizers/allowlists immediately!)
        if enable_one_hop_helpers:
            field_type_map = {
                fld.name: re.split(r"[<\[\s]", fld.type_name)[0]
                for fld in sink_fields
                if fld.name and fld.type_name
            }
            helper_snippets = self._collect_one_hop_helpers(
                repo_path=repo_path,
                code_blobs=[sink_code, *source_codes],
                field_type_map=field_type_map,
                exclude_rel=sink_rel,
            )
            for hs in helper_snippets:
                if hs not in propagators:
                    propagators.append(hs)

        # Extract referenced DTO definitions (with validation annotations)
        dto_defs = self._collect_dto_definitions(repo_path, referenced_types)

        # Org Security Catalog entries matching CWE + noise suppression rules
        org_prompt = ""
        if catalog is not None:
            entries = catalog.for_cwe(work_order.cwe_id)
            parts: list[str] = []
            for e in entries:
                parts.append(f"- {e.name} (`{e.class_fqn}`): `{e.method_signature}` — {e.usage_example} ({e.notes})")
            if catalog.noise_suppression_rules:
                parts.append("Noise / FP Rules:")
                parts.extend(f"- {r}" for r in catalog.noise_suppression_rules)
            org_prompt = "\n".join(parts)

        guidance_prompt = "\n".join(f"- {g}" for g in (learned_guidance or []))
        golden_prompt = golden_fix or ""

        ctx = ASTContextSlice(
            work_order_id=work_order.id,
            sink_file=sink_rel,
            anchored_sink_line=anchored_line,
            line_drift=drift,
            sink_method_code=sink_code,
            source_methods_code=source_codes,
            class_fields_code=used_fields,
            propagator_excerpts=propagators,
            dto_definitions=dto_defs,
            org_catalog_prompt=org_prompt,
            golden_fix_prompt=golden_prompt,
            learned_guidance_prompt=guidance_prompt,
            allowed_edit_ranges=allowed_ranges,
            full_file_mode=False,
        )
        return self._enforce_token_budget(ctx, max_tokens=max_tokens)

    def _collect_one_hop_helpers(
        self,
        repo_path: Path,
        code_blobs: list[str],
        field_type_map: dict[str, str],
        exclude_rel: str,
        max_helpers: int = 3,
    ) -> list[str]:
        """Resolves 1-hop project helper calls (e.g., deskValidator.requireValidDesk(...)) into compact excerpts."""
        call_re = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\.([a-z][A-Za-z0-9_]*)\s*\(")
        skip_receivers = {
            "jdbcTemplate", "jdbcClient", "restTemplate", "restClient", "entityManager",
            "log", "logger", "Files", "Paths", "Path", "String", "Integer", "Long",
            "Collections", "List", "Map", "Set", "Optional", "Objects", "System", "response", "request",
        }
        # Index repo Java files by lowercase stem once
        java_by_stem: dict[str, Path] = {}
        for jf in repo_path.rglob("*.java"):
            try:
                rel_parts = jf.relative_to(repo_path).parts
            except ValueError:
                continue
            if "target" in rel_parts or ".worktrees" in rel_parts or "test" in rel_parts:
                continue
            java_by_stem[jf.stem.lower()] = jf

        found: list[str] = []
        seen: set[tuple[str, str]] = set()
        for blob in code_blobs:
            for m in call_re.finditer(blob):
                recv, method_name = m.group(1), m.group(2)
                if recv in skip_receivers:
                    continue
                target_type = field_type_map.get(recv, recv)
                target_file = java_by_stem.get(target_type.lower())
                if target_file is None:
                    continue
                rel = target_file.relative_to(repo_path).as_posix()
                if rel == exclude_rel or (rel, method_name) in seen:
                    continue
                _, methods, fields, _ = parse_java_file(target_file)
                for hm in methods:
                    if hm.name == method_name:
                        seen.add((rel, method_name))
                        used_f = [
                            f.code for f in fields if re.search(rf"\b{re.escape(f.name)}\b", hm.code)
                        ]
                        field_prefix = ("\n".join(used_f) + "\n") if used_f else ""
                        found.append(
                            f"// 1-hop helper {rel}:{hm.start_line}-{hm.end_line}\n{field_prefix}{hm.code}"
                        )
                        break
                if len(found) >= max_helpers:
                    return found
        return found

    def _collect_dto_definitions(self, repo_path: Path, type_names: set[str]) -> list[str]:
        skip_builtins = {
            "String", "Integer", "Long", "Boolean", "Double", "Float", "Object",
            "List", "Map", "Set", "Optional", "Path", "File", "HttpServletRequest",
            "HttpServletResponse", "Principal", "int", "long", "boolean", "byte",
        }
        candidates = {t for t in type_names if t and t not in skip_builtins and t[0].isupper()}
        if not candidates:
            return []

        defs: list[str] = []
        for java_file in repo_path.rglob("*.java"):
            if "/target/" in java_file.as_posix():
                continue
            stem = java_file.stem
            if stem in candidates:
                src, _, fields, _ = parse_java_file(java_file)
                if fields:
                    field_block = "\n".join(f"    {f.code}" for f in fields)
                    defs.append(f"// DTO {java_file.relative_to(repo_path).as_posix()}\nclass {stem} {{\n{field_block}\n}}")
                else:
                    defs.append(f"// Type {java_file.relative_to(repo_path).as_posix()}\n{src[:1200]}")
        return defs

    def _enforce_token_budget(self, ctx: ASTContextSlice, max_tokens: int) -> ASTContextSlice:
        """Priority-ordered trimming (lowest priority dropped first; Sink/Source/Fields preserved)."""
        trunc_log: list[str] = []

        def current_tokens() -> int:
            return estimate_tokens(ctx.render_prompt())

        # Lowest -> highest drop priority
        if current_tokens() > max_tokens and ctx.learned_guidance_prompt:
            ctx.learned_guidance_prompt = ""
            trunc_log.append("dropped:learned_guidance")

        while current_tokens() > max_tokens and ctx.propagator_excerpts:
            ctx.propagator_excerpts.pop()
            trunc_log.append("dropped:propagator_excerpt")

        while current_tokens() > max_tokens and ctx.dto_definitions:
            ctx.dto_definitions.pop()
            trunc_log.append("dropped:dto_definition")

        if current_tokens() > max_tokens and ctx.golden_fix_prompt:
            ctx.golden_fix_prompt = ""
            trunc_log.append("dropped:golden_fix")

        if current_tokens() > max_tokens and ctx.org_catalog_prompt:
            ctx.org_catalog_prompt = ctx.org_catalog_prompt[:400]
            trunc_log.append("trimmed:org_catalog")

        while current_tokens() > max_tokens and len(ctx.source_methods_code) > 1:
            ctx.source_methods_code.pop()
            trunc_log.append("dropped:extra_source_method")

        if current_tokens() > max_tokens and ctx.source_methods_code:
            ctx.source_methods_code = [ctx.source_methods_code[0][:800]]
            trunc_log.append("trimmed:source_method")

        if current_tokens() > max_tokens:
            # Final hard cap preserving Sink method head
            max_chars = max(200, max_tokens * 3)
            ctx.sink_method_code = ctx.sink_method_code[:max_chars]
            trunc_log.append("trimmed:sink_method_tail")

        ctx.truncation_log = trunc_log
        ctx.token_count = current_tokens()
        return ctx

    @staticmethod
    def _line_window(source: str, center_line: int, radius: int) -> str:
        lines = source.splitlines()
        start = max(0, center_line - 1 - radius)
        end = min(len(lines), center_line + radius)
        return "\n".join(lines[start:end])
