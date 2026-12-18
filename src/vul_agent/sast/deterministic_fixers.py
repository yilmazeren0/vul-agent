from __future__ import annotations

import re
from pathlib import Path

from pydantic import BaseModel, Field

from vul_agent.models import SearchReplaceBlock, WorkOrder
from vul_agent.sast.router import MECHANICAL_CWE_HANDLERS


class DeterministicFixResult(BaseModel):
    applied: bool
    handler_name: str
    blocks: list[SearchReplaceBlock] = Field(default_factory=list)
    summary: str = ""
    error: str = ""


def _ensure_import(source: str, import_fqn: str) -> str:
    stmt = f"import {import_fqn};"
    if stmt in source:
        return source
    # Insert right after last import, or after package declaration
    import_matches = list(re.finditer(r"^import\s+[^;]+;\s*$", source, re.MULTILINE))
    if import_matches:
        end = import_matches[-1].end()
        return source[:end] + "\n" + stmt + source[end:]
    pkg_m = re.search(r"^package\s+[^;]+;\s*$", source, re.MULTILINE)
    if pkg_m:
        end = pkg_m.end()
        return source[:end] + "\n\n" + stmt + source[end:]
    return stmt + "\n" + source


def _nearest_match(matches: list[re.Match[str]], source: str, target_line: int | None) -> re.Match[str] | None:
    if not matches:
        return None
    if not target_line:
        return matches[0]

    def line_of(m: re.Match[str]) -> int:
        return source[: m.start()].count("\n") + 1

    return min(matches, key=lambda m: abs(line_of(m) - target_line))


class DeterministicFixerRegistry:
    """Applies zero-LLM deterministic Java fixes for mechanical CWEs."""

    def apply(self, work_order: WorkOrder, repo_path: Path) -> DeterministicFixResult:
        cwe = (work_order.cwe_id or "").upper()
        handler = MECHANICAL_CWE_HANDLERS.get(cwe)
        if not handler:
            return DeterministicFixResult(
                applied=False, handler_name="none", error=f"No deterministic handler for {cwe}"
            )
        if not work_order.sink_file:
            return DeterministicFixResult(
                applied=False, handler_name=handler, error="WorkOrder missing sink_file"
            )
        target_file = repo_path / work_order.sink_file
        if not target_file.exists():
            return DeterministicFixResult(
                applied=False, handler_name=handler, error=f"File not found: {work_order.sink_file}"
            )

        original = target_file.read_text(encoding="utf-8")
        if handler == "xxe_parser_hardening":
            updated, blocks, summary = self._fix_xxe(original, work_order.sink_file, work_order.sink_line)
        elif handler == "weak_rng_to_secure_random":
            updated, blocks, summary = self._fix_weak_rng(original, work_order.sink_file, work_order.sink_line)
        elif handler == "insecure_cookie_flags":
            updated, blocks, summary = self._fix_insecure_cookie(original, work_order.sink_file, work_order.sink_line)
        elif handler == "weak_hash_to_sha256":
            updated, blocks, summary = self._fix_weak_hash(original, work_order.sink_file, work_order.sink_line)
        else:
            return DeterministicFixResult(applied=False, handler_name=handler, error="Unhandled fixer")

        if updated == original:
            return DeterministicFixResult(
                applied=False,
                handler_name=handler,
                summary="Already hardened or pattern not matched",
                error="No changes needed",
            )

        target_file.write_text(updated, encoding="utf-8")
        return DeterministicFixResult(
            applied=True,
            handler_name=handler,
            blocks=blocks,
            summary=summary,
        )

    def _fix_xxe(
        self, source: str, rel_file: str, sink_line: int | None
    ) -> tuple[str, list[SearchReplaceBlock], str]:
        patterns = [
            (
                "dbf",
                re.compile(
                    r"^(?P<indent>[ \t]*)(?:final\s+)?DocumentBuilderFactory\s+(?P<var>\w+)\s*=\s*DocumentBuilderFactory\.newInstance\(\)\s*;",
                    re.MULTILINE,
                ),
            ),
            (
                "sax",
                re.compile(
                    r"^(?P<indent>[ \t]*)(?:final\s+)?SAXParserFactory\s+(?P<var>\w+)\s*=\s*SAXParserFactory\.newInstance\(\)\s*;",
                    re.MULTILINE,
                ),
            ),
            (
                "xif",
                re.compile(
                    r"^(?P<indent>[ \t]*)(?:final\s+)?XMLInputFactory\s+(?P<var>\w+)\s*=\s*XMLInputFactory\.newInstance\(\)\s*;",
                    re.MULTILINE,
                ),
            ),
            (
                "tf",
                re.compile(
                    r"^(?P<indent>[ \t]*)(?:final\s+)?TransformerFactory\s+(?P<var>\w+)\s*=\s*TransformerFactory\.newInstance\(\)\s*;",
                    re.MULTILINE,
                ),
            ),
        ]

        candidates: list[tuple[str, re.Match[str]]] = []
        for kind, pat in patterns:
            for m in pat.finditer(source):
                candidates.append((kind, m))

        if not candidates:
            return source, [], "No XML factory instantiation matched"

        if sink_line:
            kind, match = min(
                candidates,
                key=lambda km: abs((source[: km[1].start()].count("\n") + 1) - sink_line),
            )
        else:
            kind, match = candidates[0]

        indent = match.group("indent")
        var = match.group("var")
        line_text = match.group(0)
        window_after = source[match.end() : match.end() + 400]

        if kind in {"dbf", "sax"}:
            if "disallow-doctype-decl" in window_after:
                return source, [], "XXE already hardened"
            extra = (
                f'\n{indent}{var}.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);'
                f'\n{indent}{var}.setFeature("http://xml.org/sax/features/external-general-entities", false);'
                f'\n{indent}{var}.setFeature("http://xml.org/sax/features/external-parameter-entities", false);'
            )
            if kind == "dbf":
                extra += f"\n{indent}{var}.setXIncludeAware(false);\n{indent}{var}.setExpandEntityReferences(false);"
            replacement = line_text + extra
        elif kind == "xif":
            if "IS_SUPPORTING_EXTERNAL_ENTITIES" in window_after:
                return source, [], "XMLInputFactory already hardened"
            replacement = (
                line_text
                + f"\n{indent}{var}.setProperty(XMLInputFactory.SUPPORT_DTD, false);"
                + f"\n{indent}{var}.setProperty(XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, false);"
            )
        else:  # TransformerFactory
            if "ACCESS_EXTERNAL_DTD" in window_after:
                return source, [], "TransformerFactory already hardened"
            replacement = (
                line_text
                + f'\n{indent}{var}.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");'
                + f'\n{indent}{var}.setAttribute(XMLConstants.ACCESS_EXTERNAL_STYLESHEET, "");'
            )
            updated = source[: match.start()] + replacement + source[match.end() :]
            updated = _ensure_import(updated, "javax.xml.XMLConstants")
            block = SearchReplaceBlock(
                file_path=rel_file,
                search=line_text,
                replace=replacement,
                rationale="Disable DTD and external entity processing (CWE-611 XXE)",
            )
            return updated, [block], f"Hardened {kind.upper()} XML parser against XXE (CWE-611)"

        updated = source[: match.start()] + replacement + source[match.end() :]
        block = SearchReplaceBlock(
            file_path=rel_file,
            search=line_text,
            replace=replacement,
            rationale="Disable DTD and external entity processing (CWE-611 XXE)",
        )
        return updated, [block], f"Hardened {kind.upper()} XML parser against XXE (CWE-611)"

    def _fix_weak_rng(
        self, source: str, rel_file: str, sink_line: int | None
    ) -> tuple[str, list[SearchReplaceBlock], str]:
        pat = re.compile(
            r"(?P<prefix>(?:^|[;{]\s*)[ \t]*)(?P<mods>(?:(?:private|public|protected|static|final)\s+)*)"
            r"(?:java\.util\.)?Random\s+(?P<var>\w+)\s*=\s*new\s+(?:java\.util\.)?Random\([^)]*\)\s*;",
            re.MULTILINE,
        )
        matches = list(pat.finditer(source))
        match = _nearest_match(matches, source, sink_line)
        if match is None:
            return source, [], "No java.util.Random instantiation matched"

        old_line = match.group(0)
        prefix = match.group("prefix")
        mods = match.group("mods")
        var = match.group("var")
        new_line = f"{prefix}{mods}SecureRandom {var} = new SecureRandom();"

        updated = source[: match.start()] + new_line + source[match.end() :]
        updated = _ensure_import(updated, "java.security.SecureRandom")
        # Remove unused java.util.Random import if no longer referenced
        if re.search(r"\bRandom\b", re.sub(r"import\s+java\.util\.Random\s*;", "", updated)) is None:
            updated = re.sub(r"^import\s+java\.util\.Random\s*;\n?", "", updated, flags=re.MULTILINE)

        block = SearchReplaceBlock(
            file_path=rel_file,
            search=old_line,
            replace=new_line,
            rationale="Replace predictable java.util.Random with java.security.SecureRandom (CWE-330)",
        )
        return updated, [block], "Replaced java.util.Random with java.security.SecureRandom"

    def _fix_insecure_cookie(
        self, source: str, rel_file: str, sink_line: int | None
    ) -> tuple[str, list[SearchReplaceBlock], str]:
        pat = re.compile(
            r"^(?P<indent>[ \t]*)(?P<resp>\w+)\.addCookie\(\s*(?P<cookie>\w+)\s*\)\s*;",
            re.MULTILINE,
        )
        matches = list(pat.finditer(source))
        match = _nearest_match(matches, source, sink_line)
        if match is None:
            return source, [], "No addCookie call matched"

        indent = match.group("indent")
        cookie_var = match.group("cookie")
        old_line = match.group(0)
        window_before = source[max(0, match.start() - 400) : match.start()]

        additions: list[str] = []
        if f"{cookie_var}.setHttpOnly(true)" not in window_before:
            additions.append(f"{indent}{cookie_var}.setHttpOnly(true);")
        if f"{cookie_var}.setSecure(true)" not in window_before:
            additions.append(f"{indent}{cookie_var}.setSecure(true);")

        if not additions:
            return source, [], "Cookie flags already set"

        new_snippet = "\n".join([*additions, old_line])
        updated = source[: match.start()] + new_snippet + source[match.end() :]
        block = SearchReplaceBlock(
            file_path=rel_file,
            search=old_line,
            replace=new_snippet,
            rationale="Enforce HttpOnly and Secure cookie flags (CWE-614 / CWE-1004)",
        )
        return updated, [block], "Set HttpOnly(true) and Secure(true) flags on cookie"

    def _fix_weak_hash(
        self, source: str, rel_file: str, sink_line: int | None
    ) -> tuple[str, list[SearchReplaceBlock], str]:
        pat = re.compile(r'MessageDigest\.getInstance\(\s*"(?:MD5|SHA-1|SHA1)"\s*\)')
        matches = list(pat.finditer(source))
        match = _nearest_match(matches, source, sink_line)
        if match is None:
            return source, [], "No weak MD5/SHA-1 MessageDigest call matched"

        old_call = match.group(0)
        new_call = 'MessageDigest.getInstance("SHA-256")'
        updated = source[: match.start()] + new_call + source[match.end() :]
        block = SearchReplaceBlock(
            file_path=rel_file,
            search=old_call,
            replace=new_call,
            rationale="Upgrade broken MD5/SHA-1 hash algorithm to SHA-256 (CWE-328)",
        )
        return updated, [block], "Upgraded MessageDigest algorithm to SHA-256"
