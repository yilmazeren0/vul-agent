from __future__ import annotations

import re
import shutil
import subprocess
import zipfile
from pathlib import Path

from pydantic import BaseModel

from vul_agent.models import DeltaReport

_ENFORCER_CONFLICT_RE = re.compile(
    r"Dependency convergence error for\s+([^\s]+)", re.IGNORECASE
)
_BREAKING_JAPICMP_PREFIXES = (
    "METHOD_REMOVED",
    "CLASS_REMOVED",
    "METHOD_RETURN_TYPE_CHANGED",
    "METHOD_NO_LONGER_STATIC",
    "FIELD_REMOVED",
    "SUPERCLASS_REMOVED",
)


def parse_enforcer_conflicts(maven_output: str) -> set[str]:
    """Extracts normalized dependency convergence conflict keys from Maven Enforcer output."""
    conflicts: set[str] = set()
    for match in _ENFORCER_CONFLICT_RE.finditer(maven_output or ""):
        coord = match.group(1).strip().rstrip(":")
        # Normalize to groupId:artifactId so version reordering doesn't look like a different pre-existing issue
        parts = coord.split(":")
        key = ":".join(parts[:2]) if len(parts) >= 2 else coord
        conflicts.add(f"CONVERGENCE:{key}")
    return conflicts


class DeltaCompatResult(BaseModel):
    enforcer: DeltaReport
    japicmp: DeltaReport


class DeltaCompatChecker:
    """
    Layer 5 Delta API & Classpath Compatibility:
    Computes `after - before` deltas for Maven Enforcer `dependencyConvergence` and JApiCmp
    bytecode signatures so pre-existing project warnings NEVER block automation.
    """

    def __init__(self, maven_cmd: str = "mvn", java_home: str | None = None):
        self.maven_cmd = maven_cmd
        self.java_home = java_home

    @staticmethod
    def compute_enforcer_delta(before_output: str, after_output: str) -> DeltaReport:
        before = parse_enforcer_conflicts(before_output)
        after = parse_enforcer_conflicts(after_output)
        new_issues = sorted(after - before)
        resolved = sorted(before - after)
        return DeltaReport(
            tool="enforcer",
            pre_existing_count=len(before),
            new_breaking=new_issues,
            resolved=resolved,
        )

    @staticmethod
    def compute_japicmp_delta(before_issues: set[str], after_issues: set[str]) -> DeltaReport:
        new_items = sorted(after_issues - before_issues)
        resolved = sorted(before_issues - after_issues)
        new_breaking: list[str] = []
        new_warnings: list[str] = []
        for item in new_items:
            if item.startswith(_BREAKING_JAPICMP_PREFIXES):
                new_breaking.append(item)
            else:
                new_warnings.append(item)
        return DeltaReport(
            tool="japicmp",
            pre_existing_count=len(before_issues),
            new_breaking=new_breaking,
            new_warnings=new_warnings,
            resolved=resolved,
        )

    def run_enforcer(self, repo_path: Path, env: dict[str, str] | None = None) -> str:
        if not shutil.which(self.maven_cmd):
            return ""
        proc = subprocess.run(
            [
                self.maven_cmd,
                "-B",
                "org.apache.maven.plugins:maven-enforcer-plugin:3.4.1:enforce",
                "-Drules=dependencyConvergence",
            ],
            cwd=repo_path,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        return (proc.stdout or "") + "\n" + (proc.stderr or "")

    def extract_jar_public_api(self, jar_path: Path, env: dict[str, str] | None = None) -> set[str]:
        """Extracts public class & method signatures from a JAR using JDK `javap` (bytecode level)."""
        javap = str(Path(self.java_home) / "bin/javap") if self.java_home else (shutil.which("javap") or "javap")
        if not jar_path.exists():
            return set()
        class_names: list[str] = []
        with zipfile.ZipFile(jar_path, "r") as zf:
            for name in zf.namelist():
                if name.endswith(".class") and "$" not in name and not name.startswith("META-INF/"):
                    class_names.append(name[:-6].replace("/", "."))
        if not class_names:
            return set()

        signatures: set[str] = set()
        # Batch in chunks of 40 classes
        for i in range(0, len(class_names), 40):
            chunk = class_names[i : i + 40]
            proc = subprocess.run(
                [javap, "-public", "-cp", str(jar_path), *chunk],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            current_cls = ""
            for line in proc.stdout.splitlines():
                stripped = line.strip()
                cls_m = re.match(r"public\s+(?:abstract\s+|final\s+)?(?:class|interface|enum)\s+([^\s{<]+)", stripped)
                if cls_m:
                    current_cls = cls_m.group(1)
                    signatures.add(f"CLASS:{current_cls}")
                elif current_cls and stripped.startswith("public ") and stripped.endswith(";"):
                    signatures.add(f"MEMBER:{current_cls}#{stripped}")
        return signatures

    def compare_jar_pair_japicmp(
        self, old_jar: Path, new_jar: Path, env: dict[str, str] | None = None
    ) -> DeltaReport:
        """Compares bytecode public API between baseline JAR and upgraded JAR."""
        old_sigs = self.extract_jar_public_api(old_jar, env=env)
        new_sigs = self.extract_jar_public_api(new_jar, env=env)
        removed = sorted(old_sigs - new_sigs)
        breaking: list[str] = []
        for sig in removed:
            if sig.startswith("CLASS:"):
                breaking.append(f"CLASS_REMOVED:{sig[6:]}")
            elif sig.startswith("MEMBER:"):
                breaking.append(f"METHOD_REMOVED:{sig[7:]}")
        return DeltaReport(
            tool="japicmp",
            pre_existing_count=0,
            new_breaking=breaking,
        )
