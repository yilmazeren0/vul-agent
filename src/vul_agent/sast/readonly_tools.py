from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from vul_agent.sast.ast_slicer import parse_java_file

_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


class ReadOnlyCodeToolkit:
    """
    Controlled read-only code inspection tools for LLM roles.
    Exposes ONLY `get_symbol_body` and `get_type_fields` with a strict hard call quota —
    never arbitrary filesystem paths or shell access.
    """

    def __init__(self, repo_path: Path, max_calls: int = 3):
        self.repo_path = repo_path.resolve()
        self.max_calls = max_calls
        self.call_count = 0

    @staticmethod
    def openai_tool_schemas() -> list[dict[str, Any]]:
        return [
            {
                "type": "function",
                "function": {
                    "name": "get_symbol_body",
                    "description": "Retrieve the exact Java method body for a class and method name in this repository.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "class_name": {"type": "string", "description": "Simple Java class name (e.g. PathSanitizer)"},
                            "method_name": {"type": "string", "description": "Method name (e.g. resolveUnderRoot)"},
                        },
                        "required": ["class_name", "method_name"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "get_type_fields",
                    "description": "Retrieve field declarations and annotations (e.g., @Valid, @Pattern) of a Java DTO/class.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "type_name": {"type": "string", "description": "Simple Java class/DTO name"},
                        },
                        "required": ["type_name"],
                    },
                },
            },
        ]

    def execute(self, tool_name: str, arguments: dict[str, Any]) -> str:
        if self.call_count >= self.max_calls:
            return f"ERROR: Read-only tool call quota ({self.max_calls}) exceeded."
        self.call_count += 1

        if tool_name == "get_symbol_body":
            return self.get_symbol_body(
                str(arguments.get("class_name", "")),
                str(arguments.get("method_name", "")),
            )
        if tool_name == "get_type_fields":
            return self.get_type_fields(str(arguments.get("type_name", "")))
        return f"ERROR: Tool '{tool_name}' is not permitted."

    def get_symbol_body(self, class_name: str, method_name: str) -> str:
        simple_cls = class_name.split(".")[-1].strip()
        simple_method = method_name.strip()
        if not _IDENT_RE.match(simple_cls) or not _IDENT_RE.match(simple_method):
            return "ERROR: Invalid Java identifier."

        files = self._iter_java_files()
        # Exact class name match first, then case-insensitive fallback (handles camelCase field names)
        ordered = [f for f in files if f.stem == simple_cls] + [
            f for f in files if f.stem != simple_cls and f.stem.lower() == simple_cls.lower()
        ]
        for java_file in ordered:
            _, methods, _, _ = parse_java_file(java_file)
            for m in methods:
                if m.name == simple_method:
                    rel = java_file.relative_to(self.repo_path).as_posix()
                    return f"// {rel}:{m.start_line}-{m.end_line}\n{m.code}"
        return f"Symbol not found: {simple_cls}.{simple_method}"

    def get_type_fields(self, type_name: str) -> str:
        simple_type = type_name.split(".")[-1].strip()
        if not _IDENT_RE.match(simple_type):
            return "ERROR: Invalid Java type identifier."

        for java_file in self._iter_java_files():
            if java_file.stem == simple_type:
                _, _, fields, _ = parse_java_file(java_file)
                rel = java_file.relative_to(self.repo_path).as_posix()
                if not fields:
                    return f"// {rel}\n(no fields declared)"
                body = "\n".join(f"  {f.code}" for f in fields)
                return f"// {rel}\nclass {simple_type} {{\n{body}\n}}"
        return f"Type not found: {simple_type}"

    def _iter_java_files(self) -> list[Path]:
        results: list[Path] = []
        for p in self.repo_path.rglob("*.java"):
            try:
                rel_parts = p.relative_to(self.repo_path).parts
            except ValueError:
                continue
            if "target" in rel_parts or ".worktrees" in rel_parts:
                continue
            results.append(p)
        return results
