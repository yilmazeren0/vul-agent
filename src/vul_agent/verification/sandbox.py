from __future__ import annotations

import contextlib
import os
import re
import subprocess
from pathlib import Path
from typing import Iterator

from pydantic import BaseModel

from vul_agent.adapters.git_adapter import LocalGitWorktreeAdapter


class MavenBuildResult(BaseModel):
    ok: bool
    exit_code: int
    error_summary: str = ""
    raw_output: str = ""
    tests_run: int = 0
    tests_failed: int = 0


def read_pom_java_version(repo_path: Path | None) -> int | None:
    """Reads <java.version> or <maven.compiler.release> from root pom.xml."""
    if repo_path is None:
        return None
    pom = repo_path / "pom.xml"
    if not pom.exists():
        return None
    text = pom.read_text(encoding="utf-8", errors="ignore")
    for tag in ("java.version", "maven.compiler.release", "maven.compiler.source"):
        m = re.search(rf"<{re.escape(tag)}>\s*(\d+)", text)
        if m:
            return int(m.group(1))
    return None


def detect_preferred_java_home(
    explicit_java_home: str | None = None, repo_path: Path | None = None
) -> str | None:
    if explicit_java_home and Path(explicit_java_home).exists():
        return explicit_java_home

    desired = read_pom_java_version(repo_path)
    # If project targets Java >= 21 (e.g., Spring Boot 4 / JDK 24), use system JDK 21+/24!
    if desired is not None and desired >= 21:
        sys_jdk = os.environ.get("JAVA_HOME")
        if sys_jdk and Path(sys_jdk).exists():
            return sys_jdk
        for cand in sorted(Path("/Library/Java/JavaVirtualMachines").glob("jdk-2*/Contents/Home"), reverse=True):
            if (cand / "bin/java").exists():
                return str(cand)

    # Otherwise prefer local Temurin JDK 17 for Spring Boot 2.7 / 3.x / 4.0 compatibility
    local_jdks = Path.home() / ".local/jdks"
    if local_jdks.exists():
        for cand in sorted(local_jdks.glob("jdk-17*/Contents/Home")):
            if (cand / "bin/java").exists():
                return str(cand)
    return os.environ.get("JAVA_HOME")


def ensure_maven_truststore(java_home: str | None, ca_pem: str | None) -> str | None:
    """
    If a corporate/proxy CA PEM is configured via SSL_CERT_FILE / ca_bundle_path,
    builds a local JKS truststore combining JDK cacerts + that CA (strict TLS, zero bypass!).
    """
    if not ca_pem or not Path(ca_pem).exists():
        return None
    jhome = Path(java_home) if java_home else None
    if not jhome:
        return None
    cacerts = jhome / "lib/security/cacerts"
    keytool = jhome / "bin/keytool"
    if not cacerts.exists() or not keytool.exists():
        return None

    truststore = Path(".vul-agent/maven-truststore.jks").resolve()
    truststore.parent.mkdir(parents=True, exist_ok=True)
    if truststore.exists() and truststore.stat().st_mtime >= Path(ca_pem).stat().st_mtime:
        return str(truststore)

    if truststore.exists():
        truststore.unlink()
    import shutil

    shutil.copy2(cacerts, truststore)
    subprocess.run(
        [
            str(keytool),
            "-importcert",
            "-noprompt",
            "-trustcacerts",
            "-alias",
            "vul-agent-corp-ca",
            "-file",
            ca_pem,
            "-keystore",
            str(truststore),
            "-storepass",
            "changeit",
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    return str(truststore)


def extract_maven_error_summary(output: str) -> str:
    """Extracts concise [ERROR] / compiler failure lines suitable for LLM feedback loop."""
    error_lines = [
        line.strip()
        for line in output.splitlines()
        if line.startswith("[ERROR]") or "FAILURE" in line or "COMPILATION ERROR" in line
    ]
    if not error_lines:
        tail = output.splitlines()[-20:]
        return "\n".join(tail)
    # Deduplicate noisy Maven footer lines
    filtered = [
        l
        for l in error_lines
        if not l.startswith("[ERROR] -> [Help")
        and not l.startswith("[ERROR] To see the full")
        and not l.startswith("[ERROR] Re-run Maven")
        and not l.startswith("[ERROR] For more information")
    ]
    return "\n".join(filtered[:25])


def _parse_surefire_counts(output: str) -> tuple[int, int]:
    total_run = 0
    total_fail = 0
    for m in re.finditer(r"Tests run:\s*(\d+),\s*Failures:\s*(\d+),\s*Errors:\s*(\d+)", output):
        total_run += int(m.group(1))
        total_fail += int(m.group(2)) + int(m.group(3))
    return total_run, total_fail


class VerificationSandbox:
    """Manages isolated git worktrees and real Maven build/test execution."""

    def __init__(
        self,
        git_adapter: LocalGitWorktreeAdapter,
        maven_cmd: str = "mvn",
        java_home: str | None = None,
        ca_bundle_path: str | None = None,
        maven_offline: bool = False,
    ):
        self.git_adapter = git_adapter
        self.maven_cmd = maven_cmd
        self.java_home = detect_preferred_java_home(java_home)
        self.ca_bundle_path = ca_bundle_path or os.environ.get("SSL_CERT_FILE")
        self.maven_offline = maven_offline

    @contextlib.contextmanager
    def isolated_worktree(self, repo_path: Path, branch_name: str) -> Iterator[Path]:
        wt = self.git_adapter.create_worktree(repo_path, branch_name)
        try:
            yield wt
        finally:
            self.git_adapter.remove_worktree(repo_path, wt)

    def build_env(self, repo_path: Path | None = None) -> dict[str, str]:
        env = dict(os.environ)
        jhome = detect_preferred_java_home(
            explicit_java_home=None if repo_path else self.java_home,
            repo_path=repo_path,
        ) or self.java_home
        if jhome:
            env["JAVA_HOME"] = jhome
            env["PATH"] = f"{jhome}/bin:{env.get('PATH', '')}"
        truststore = ensure_maven_truststore(jhome, self.ca_bundle_path)
        maven_opts = env.get("MAVEN_OPTS", "")
        if truststore and "javax.net.ssl.trustStore" not in maven_opts:
            maven_opts = (
                f"{maven_opts} -Djavax.net.ssl.trustStore={truststore} "
                "-Djavax.net.ssl.trustStorePassword=changeit"
            ).strip()
        # Pass proxy settings to Maven JVM cleanly if HTTP_PROXY/HTTPS_PROXY is set
        proxy = env.get("HTTPS_PROXY") or env.get("https_proxy")
        if proxy and "https.proxyHost" not in maven_opts:
            m = re.match(r"https?://([^:]+):(\d+)", proxy)
            if m:
                host, port = m.group(1), m.group(2)
                maven_opts = (
                    f"{maven_opts} -Dhttp.proxyHost={host} -Dhttp.proxyPort={port} "
                    f"-Dhttps.proxyHost={host} -Dhttps.proxyPort={port}"
                ).strip()
        if maven_opts:
            env["MAVEN_OPTS"] = maven_opts
        return env

    def run_maven_test(
        self,
        worktree_path: Path,
        goals: list[str] | None = None,
        timeout_seconds: int = 180,
    ) -> MavenBuildResult:
        cmd = [self.maven_cmd, "-B", *(goals or ["test"])]
        if self.maven_offline:
            cmd.append("-o")
        proc = subprocess.run(
            cmd,
            cwd=worktree_path,
            env=self.build_env(repo_path=worktree_path),
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
        combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
        run_cnt, fail_cnt = _parse_surefire_counts(combined)
        return MavenBuildResult(
            ok=proc.returncode == 0,
            exit_code=proc.returncode,
            error_summary="" if proc.returncode == 0 else extract_maven_error_summary(combined),
            raw_output=combined,
            tests_run=run_cnt,
            tests_failed=fail_cnt,
        )
