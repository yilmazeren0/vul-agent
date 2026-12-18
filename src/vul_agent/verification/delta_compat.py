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
_INTERNAL_SHADED_RE = re.compile(
    r"(?:^|\.)(?:internal|shaded|shadow|repackaged|cglib|javassist)(?:\.|$)",
    re.IGNORECASE,
)
_JAVA_IMPORT_RE = re.compile(
    r"^\s*import\s+(static\s+)?([A-Za-z0-9_$.]+(?:\.\*)?)\s*;",
    re.MULTILINE,
)


def is_internal_or_shaded_class(fqn: str) -> bool:
    """Returns True for shaded/internal library packages that carry no binary compatibility guarantee."""
    if not fqn or fqn in {"module-info", "package-info"} or fqn.endswith(".package-info"):
        return True
    return bool(_INTERNAL_SHADED_RE.search(fqn))


def extract_repo_referenced_imports(repo_path: Path) -> tuple[set[str], set[str]]:
    """Extracts external Java classes and wildcard packages referenced by the repository."""
    exact_classes: set[str] = set()
    wildcard_packages: set[str] = set()
    for jf in repo_path.rglob("*.java"):
        try:
            rel_parts = jf.relative_to(repo_path).parts
        except ValueError:
            continue
        if "target" in rel_parts or ".worktrees" in rel_parts or ".git" in rel_parts:
            continue
        text = jf.read_text(encoding="utf-8", errors="ignore")
        for m in _JAVA_IMPORT_RE.finditer(text):
            is_static = bool(m.group(1))
            target = m.group(2).strip()
            if target.startswith(("java.", "javax.")):
                continue
            if target.endswith(".*"):
                prefix = target[:-1]  # keep trailing dot
                if is_static:
                    # import static pkg.ClassName.*; -> class is pkg.ClassName
                    cls = target[:-2]
                    exact_classes.add(cls)
                else:
                    wildcard_packages.add(prefix)
            elif is_static:
                # import static pkg.ClassName.MEMBER; -> class is pkg.ClassName
                cls = target.rsplit(".", 1)[0] if "." in target else target
                exact_classes.add(cls)
            else:
                exact_classes.add(target)
    return exact_classes, wildcard_packages


def parse_javap_public_descriptors(javap_stdout: str) -> set[str]:
    """
    Parses `javap -public -s` output into erased JVM binary compatibility signatures.
    Using JVM descriptors ignores binary-compatible source changes such as `throws`
    adjustments, `final` removal, or generic wildcard widening (`List<Object[]>` vs
    `List<? extends Object[]>`), while still catching true binary breaks (`CLASS_REMOVED`,
    `METHOD_REMOVED`, `FIELD_REMOVED`, return-type or static modifier changes).
    """
    signatures: set[str] = set()
    current_cls = ""
    pending_member: tuple[bool, str, bool] | None = None  # (is_method, name, is_static)

    cls_re = re.compile(
        r"public\s+(?:(?:abstract|final|sealed|non-sealed)\s+)*(?:class|interface|enum|record)\s+([^\s{<]+)"
    )
    method_name_re = re.compile(r"([A-Za-z0-9_$.<>]+)\s*\(")
    field_name_re = re.compile(r"([A-Za-z0-9_$]+)\s*;$")

    for line in javap_stdout.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        cls_m = cls_re.match(stripped)
        if cls_m:
            current_cls = cls_m.group(1)
            pending_member = None
            signatures.add(f"CLASS:{current_cls}")
            continue
        if stripped == "}":
            current_cls = ""
            pending_member = None
            continue
        if not current_cls:
            continue
        if stripped.startswith("descriptor:") and pending_member is not None:
            desc = stripped.split(":", 1)[1].strip()
            is_method, name, is_static = pending_member
            tag = "static" if is_static else "instance"
            if is_method:
                signatures.add(f"MEMBER:{current_cls}#{tag}#{name}{desc}")
            else:
                signatures.add(f"MEMBER:{current_cls}#{tag}#{name}:{desc}")
            pending_member = None
            continue
        if stripped.startswith("public ") and stripped.endswith(";"):
            if "(" in stripped:
                before_paren = stripped.split("(", 1)[0]
                m = method_name_re.search(stripped)
                if m:
                    is_static = bool(re.search(r"\bstatic\b", before_paren))
                    pending_member = (True, m.group(1), is_static)
            else:
                m = field_name_re.search(stripped)
                if m:
                    prefix = stripped[: m.start()]
                    is_static = bool(re.search(r"\bstatic\b", prefix))
                    pending_member = (False, m.group(1), is_static)
    return signatures


def _class_matches_references(
    cls_fqn: str,
    referenced_classes: set[str] | None,
    referenced_packages: set[str] | None,
) -> bool:
    if referenced_classes is None and referenced_packages is None:
        return True
    if referenced_classes and cls_fqn in referenced_classes:
        return True
    if referenced_packages:
        for pkg in referenced_packages:
            if cls_fqn.startswith(pkg):
                return True
    return False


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

    # Process-wide cache of JAR bytecode public API signatures keyed by (jar_path, mtime_ns, subset_key)
    _JAR_API_CACHE: dict[tuple[str, int, tuple[str, ...] | None], set[str]] = {}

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

    def run_enforcer(
        self, repo_path: Path, env: dict[str, str] | None = None, offline: bool = False
    ) -> str:
        if not shutil.which(self.maven_cmd):
            return ""
        cmd = [
            self.maven_cmd,
            "-B",
            "org.apache.maven.plugins:maven-enforcer-plugin:3.4.1:enforce",
            "-Drules=dependencyConvergence",
        ]
        if offline:
            cmd.append("-o")
        proc = subprocess.run(
            cmd,
            cwd=repo_path,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        return (proc.stdout or "") + "\n" + (proc.stderr or "")

    def resolve_classpath_jars(
        self, repo_path: Path, env: dict[str, str] | None = None, offline: bool = False
    ) -> dict[str, Path]:
        """Resolves Maven compile classpath JARs keyed by artifactId for before/after JApiCmp comparison."""
        if not shutil.which(self.maven_cmd):
            return {}
        cmd = [
            self.maven_cmd,
            "-B",
            "-q",
            "dependency:build-classpath",
            "-Dmdep.outputFile=target/.vul-agent-cp.txt",
        ]
        if offline:
            cmd.append("-o")
        subprocess.run(cmd, cwd=repo_path, env=env, capture_output=True, text=True, check=False)
        jars: dict[str, Path] = {}
        for cp_file in repo_path.rglob(".vul-agent-cp.txt"):
            text = cp_file.read_text(encoding="utf-8", errors="ignore").strip()
            for entry in text.split(":"):
                p = Path(entry.strip())
                if p.suffix == ".jar" and p.exists():
                    # Maven repository layout: .../<artifactId>/<version>/<artifactId>-<version>.jar
                    artifact_key = p.parent.parent.name if len(p.parents) >= 2 else p.stem
                    jars[artifact_key] = p
        return jars

    def compare_classpath_jars(
        self,
        before_jars: dict[str, Path],
        after_jars: dict[str, Path],
        env: dict[str, str] | None = None,
        repo_path: Path | None = None,
    ) -> DeltaReport:
        """
        Runs bytecode JApiCmp delta ONLY on dependency JARs whose version actually changed.
        When `repo_path` is provided, scopes bytecode comparison to non-internal classes
        actually referenced by the application (avoiding false-positive blockers on shaded
        internals or unused transitive CVE removals like Logback SocketReceiver).
        """
        ref_classes: set[str] | None = None
        ref_pkgs: set[str] | None = None
        if repo_path is not None and repo_path.exists():
            ref_classes, ref_pkgs = extract_repo_referenced_imports(repo_path)

        breaking: list[str] = []
        warnings: list[str] = []
        for artifact_id, old_jar in before_jars.items():
            new_jar = after_jars.get(artifact_id)
            if new_jar is None or new_jar == old_jar:
                continue
            pair = self.compare_jar_pair_japicmp(
                old_jar,
                new_jar,
                env=env,
                referenced_classes=ref_classes,
                referenced_packages=ref_pkgs,
            )
            breaking.extend(pair.new_breaking)
            warnings.extend(pair.new_warnings)
        return DeltaReport(
            tool="japicmp",
            pre_existing_count=0,
            new_breaking=sorted(set(breaking)),
            new_warnings=sorted(set(warnings)),
        )

    def extract_jar_public_api(
        self,
        jar_path: Path,
        env: dict[str, str] | None = None,
        referenced_classes: set[str] | None = None,
        referenced_packages: set[str] | None = None,
    ) -> set[str]:
        """Extracts public class & method signatures from a JAR using JDK `javap` (bytecode level)."""
        javap = str(Path(self.java_home) / "bin/javap") if self.java_home else (shutil.which("javap") or "javap")
        if not jar_path.exists():
            return set()
        class_names: list[str] = []
        with zipfile.ZipFile(jar_path, "r") as zf:
            for name in zf.namelist():
                if name.endswith(".class") and "$" not in name and not name.startswith("META-INF/"):
                    fqn = name[:-6].replace("/", ".")
                    if is_internal_or_shaded_class(fqn):
                        continue
                    if not _class_matches_references(fqn, referenced_classes, referenced_packages):
                        continue
                    class_names.append(fqn)
        if not class_names:
            return set()

        class_names.sort()
        mtime_ns = jar_path.stat().st_mtime_ns
        subset_key = tuple(class_names) if (referenced_classes is not None or referenced_packages is not None) else None
        cache_key = (str(jar_path), mtime_ns, subset_key)
        cached = self._JAR_API_CACHE.get(cache_key)
        if cached is not None:
            return set(cached)

        signatures: set[str] = set()
        # Batch in chunks of 300 classes using `javap -public -s` (JVM erased descriptors)
        for i in range(0, len(class_names), 300):
            chunk = class_names[i : i + 300]
            proc = subprocess.run(
                [javap, "-public", "-s", "-cp", str(jar_path), *chunk],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            signatures.update(parse_javap_public_descriptors(proc.stdout))
        self._JAR_API_CACHE[cache_key] = set(signatures)
        return signatures

    @staticmethod
    def compute_filtered_sig_delta(
        old_sigs: set[str],
        new_sigs: set[str],
        referenced_classes: set[str] | None = None,
        referenced_packages: set[str] | None = None,
    ) -> DeltaReport:
        """Computes breaking JApiCmp delta while ignoring internal/shaded and unreferenced classes."""
        removed = sorted(old_sigs - new_sigs)
        breaking: list[str] = []
        for sig in removed:
            if sig.startswith("CLASS:"):
                cls_fqn = sig[6:]
                if is_internal_or_shaded_class(cls_fqn):
                    continue
                if not _class_matches_references(cls_fqn, referenced_classes, referenced_packages):
                    continue
                breaking.append(f"CLASS_REMOVED:{cls_fqn}")
            elif sig.startswith("MEMBER:"):
                member = sig[7:]
                cls_fqn = member.split("#", 1)[0]
                if is_internal_or_shaded_class(cls_fqn):
                    continue
                if not _class_matches_references(cls_fqn, referenced_classes, referenced_packages):
                    continue
                prefix = "METHOD_REMOVED:" if "(" in member else "FIELD_REMOVED:"
                breaking.append(f"{prefix}{member}")
        return DeltaReport(
            tool="japicmp",
            pre_existing_count=0,
            new_breaking=breaking,
        )

    def compare_jar_pair_japicmp(
        self,
        old_jar: Path,
        new_jar: Path,
        env: dict[str, str] | None = None,
        referenced_classes: set[str] | None = None,
        referenced_packages: set[str] | None = None,
    ) -> DeltaReport:
        """Compares bytecode public API between baseline JAR and upgraded JAR."""
        extra_kwargs: dict[str, set[str] | None] = {}
        if referenced_classes is not None or referenced_packages is not None:
            extra_kwargs["referenced_classes"] = referenced_classes
            extra_kwargs["referenced_packages"] = referenced_packages
        old_sigs = self.extract_jar_public_api(old_jar, env=env, **extra_kwargs)
        if not old_sigs:
            return DeltaReport(tool="japicmp", pre_existing_count=0)
        new_sigs = self.extract_jar_public_api(new_jar, env=env, **extra_kwargs)
        return self.compute_filtered_sig_delta(
            old_sigs,
            new_sigs,
            referenced_classes=referenced_classes,
            referenced_packages=referenced_packages,
        )
