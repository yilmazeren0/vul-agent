from __future__ import annotations

from collections import Counter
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
    def _finding_counts(results: list[dict], root_dir: Path) -> Counter[str]:
        counts: Counter[str] = Counter()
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
            counts[f"{check_id}|{cwe}|{rel}"] += 1
        return counts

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

        before_counts = self._finding_counts(before_results, base_resolved)
        after_counts = self._finding_counts(after_results, patched_resolved)

        # Multiset delta catches added duplicate findings of the same rule in the same file!
        added = after_counts - before_counts
        removed = before_counts - after_counts

        return DeltaReport(
            tool="semgrep",
            pre_existing_count=sum(before_counts.values()),
            new_breaking=sorted(added.elements()),
            resolved=sorted(removed.elements()),
        )
