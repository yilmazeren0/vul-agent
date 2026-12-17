from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

from vul_agent.models import DeltaReport


class SemgrepMicroScanner:
    """Layer 5 Offline Micro Re-Scan: runs local Semgrep rules ONLY on changed files and returns delta."""

    def __init__(self, semgrep_cmd: str = "semgrep"):
        self.semgrep_cmd = semgrep_cmd

    def is_available(self) -> bool:
        return shutil.which(self.semgrep_cmd) is not None

    def scan_files(self, files: list[Path], rules_path: Path) -> list[dict]:
        existing = [str(f) for f in files if f.exists()]
        if not existing or not rules_path.exists() or not self.is_available():
            return []
        proc = subprocess.run(
            [
                self.semgrep_cmd,
                "--config",
                str(rules_path),
                "--json",
                "--metrics=off",
                "--no-git-ignore",
                "--quiet",
                *existing,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if not proc.stdout.strip():
            return []
        try:
            data = json.loads(proc.stdout)
            return list(data.get("results", []))
        except json.JSONDecodeError:
            return []

    @staticmethod
    def _finding_keys(results: list[dict], root_dir: Path) -> set[str]:
        keys: set[str] = set()
        root_resolved = root_dir.resolve()
        for r in results:
            check_id = str(r.get("check_id", "unknown"))
            raw_path = Path(str(r.get("path", ""))).resolve()
            try:
                rel = raw_path.relative_to(root_resolved).as_posix()
            except ValueError:
                rel = raw_path.name
            extra = r.get("extra", {})
            cwe = ""
            if isinstance(extra, dict):
                meta = extra.get("metadata", {})
                if isinstance(meta, dict):
                    cwe = str(meta.get("cwe", ""))
            keys.add(f"{check_id}|{cwe}|{rel}")
        return keys

    def rescan_delta(
        self,
        base_dir: Path,
        patched_dir: Path,
        rel_paths: list[str],
        rules_path: Path,
    ) -> DeltaReport:
        java_rels = [p for p in rel_paths if p.endswith(".java")]
        if not java_rels:
            return DeltaReport(tool="semgrep")

        base_resolved = base_dir.resolve()
        patched_resolved = patched_dir.resolve()
        base_files = [base_resolved / p for p in java_rels if (base_resolved / p).exists()]
        patched_files = [patched_resolved / p for p in java_rels if (patched_resolved / p).exists()]

        # Scan base & patched in ONE semgrep invocation to avoid double startup latency
        combined_results = self.scan_files([*base_files, *patched_files], rules_path)
        before_results: list[dict] = []
        after_results: list[dict] = []
        for r in combined_results:
            rp = Path(str(r.get("path", ""))).resolve()
            if patched_resolved in rp.parents or rp == patched_resolved:
                after_results.append(r)
            elif base_resolved in rp.parents or rp == base_resolved:
                before_results.append(r)

        before_keys = self._finding_keys(before_results, base_resolved)
        after_keys = self._finding_keys(after_results, patched_resolved)

        return DeltaReport(
            tool="semgrep",
            pre_existing_count=len(before_keys),
            new_breaking=sorted(after_keys - before_keys),
            resolved=sorted(before_keys - after_keys),
        )
