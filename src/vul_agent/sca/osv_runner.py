from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field


def parse_maven_version(ver: str) -> tuple[int, ...]:
    """Parses Maven versions (e.g., 2.13.4.2, 5.3.27, 2.7.18.RELEASE) into comparable int tuples."""
    nums = [int(x) for x in re.findall(r"\d+", ver or "")]
    return tuple(nums) if nums else (0,)


def compare_versions(a: str, b: str) -> int:
    va, vb = parse_maven_version(a), parse_maven_version(b)
    max_len = max(len(va), len(vb))
    pa = va + (0,) * (max_len - len(va))
    pb = vb + (0,) * (max_len - len(vb))
    if pa < pb:
        return -1
    if pa > pb:
        return 1
    return 0


class AdvisoryEntry(BaseModel):
    cve_id: str
    package: str  # groupId:artifactId
    affected_below: str | None = None
    affected_versions: set[str] = Field(default_factory=set)
    fixed_version: str | None = None

    def affects(self, version: str) -> bool:
        if self.affected_versions and version in self.affected_versions:
            return True
        if self.affected_below and compare_versions(version, self.affected_below) < 0:
            return True
        return False


# Built-in Spring Boot BOM managed versions for common vulnerable enterprise Java artifacts
DEFAULT_BOOT_BOM_VERSIONS: dict[str, dict[str, str]] = {
    "2.7.5": {
        "org.springframework:spring-webmvc": "5.3.23",
        "org.springframework:spring-web": "5.3.23",
        "org.springframework:spring-expression": "5.3.23",
        "com.fasterxml.jackson.core:jackson-databind": "2.13.4.2",
        "org.yaml:snakeyaml": "1.30",
        "org.apache.tomcat.embed:tomcat-embed-core": "9.0.68",
    },
    "2.7.18": {
        "org.springframework:spring-webmvc": "5.3.31",
        "org.springframework:spring-web": "5.3.31",
        "org.springframework:spring-expression": "5.3.31",
        "com.fasterxml.jackson.core:jackson-databind": "2.13.5",
        "org.yaml:snakeyaml": "1.33",
        "org.apache.tomcat.embed:tomcat-embed-core": "9.0.83",
    },
    "3.2.5": {
        "org.springframework:spring-webmvc": "6.1.6",
        "org.springframework:spring-web": "6.1.6",
        "org.springframework:spring-expression": "6.1.6",
        "com.fasterxml.jackson.core:jackson-databind": "2.15.4",
        "org.yaml:snakeyaml": "2.2",
        "org.apache.tomcat.embed:tomcat-embed-core": "10.1.20",
    },
    "3.3.5": {
        "org.springframework:spring-webmvc": "6.1.14",
        "org.springframework:spring-web": "6.1.14",
        "org.springframework:spring-expression": "6.1.14",
        "com.fasterxml.jackson.core:jackson-databind": "2.17.2",
        "org.yaml:snakeyaml": "2.2",
        "org.apache.tomcat.embed:tomcat-embed-core": "10.1.31",
    },
    "3.5.11": {
        "org.springframework:spring-webmvc": "6.2.15",
        "org.springframework:spring-web": "6.2.15",
        "org.springframework:spring-expression": "6.2.15",
        "org.springframework.security:spring-security-core": "6.5.7",
        "com.fasterxml.jackson.core:jackson-databind": "2.19.2",
        "org.apache.tomcat.embed:tomcat-embed-core": "10.1.48",
    },
    "3.5.16": {
        "org.springframework:spring-webmvc": "6.2.20",
        "org.springframework:spring-web": "6.2.20",
        "org.springframework:spring-expression": "6.2.20",
        "org.springframework.security:spring-security-core": "6.5.12",
        "com.fasterxml.jackson.core:jackson-databind": "2.19.4",
        "org.apache.tomcat.embed:tomcat-embed-core": "10.1.53",
    },
    "4.0.0": {
        "org.springframework:spring-webmvc": "7.0.0",
        "org.springframework:spring-web": "7.0.0",
        "org.springframework:spring-expression": "7.0.0",
        "tools.jackson.core:jackson-databind": "3.0.0",
        "org.apache.tomcat.embed:tomcat-embed-core": "11.0.14",
    },
    "4.0.11": {
        "org.springframework:spring-webmvc": "7.0.11",
        "org.springframework:spring-web": "7.0.11",
        "org.springframework:spring-expression": "7.0.11",
        "tools.jackson.core:jackson-databind": "3.0.11",
        "org.apache.tomcat.embed:tomcat-embed-core": "11.0.22",
    },
    "4.1.4": {
        "org.springframework:spring-webmvc": "7.1.4",
        "org.springframework:spring-web": "7.1.4",
        "org.springframework:spring-expression": "7.1.4",
        "tools.jackson.core:jackson-databind": "3.1.2",
        "org.apache.tomcat.embed:tomcat-embed-core": "11.0.26",
    },
}


class OfflineAdvisoryDB:
    """Offline OSV-compatible advisory index for --no-introduce validation & ROI calculation."""

    def __init__(
        self,
        entries: list[AdvisoryEntry] | None = None,
        boot_bom_versions: dict[str, dict[str, str]] | None = None,
    ):
        self.entries: list[AdvisoryEntry] = list(entries or [])
        self.boot_bom_versions: dict[str, dict[str, str]] = {
            k: dict(v) for k, v in DEFAULT_BOOT_BOM_VERSIONS.items()
        }
        if boot_bom_versions:
            for boot_ver, deps in boot_bom_versions.items():
                self.boot_bom_versions.setdefault(boot_ver, {}).update(deps)

    def add_entry(self, entry: AdvisoryEntry) -> None:
        self.entries.append(entry)

    def cves_for(self, package: str, version: str) -> set[str]:
        return {e.cve_id for e in self.entries if e.package == package and e.affects(version)}

    def introduced_cves(self, package: str, old_version: str, new_version: str) -> list[str]:
        old_cves = self.cves_for(package, old_version)
        new_cves = self.cves_for(package, new_version)
        return sorted(new_cves - old_cves)

    def fixed_cves(self, package: str, old_version: str, new_version: str) -> list[str]:
        old_cves = self.cves_for(package, old_version)
        new_cves = self.cves_for(package, new_version)
        return sorted(old_cves - new_cves)

    def bom_for_boot(self, boot_version: str) -> dict[str, str]:
        return dict(self.boot_bom_versions.get(boot_version, {}))


class OSVFinding(BaseModel):
    cve_id: str
    osv_id: str
    package: str
    installed_version: str
    fixed_versions: list[str] = Field(default_factory=list)
    severity: str = "HIGH"


class OSVScanResult(BaseModel):
    findings: list[OSVFinding] = Field(default_factory=list)
    raw_output: dict[str, Any] = Field(default_factory=dict)
    command_used: list[str] = Field(default_factory=list)
    exit_code: int = 0


class OSVScannerRunner:
    """Executes real local `osv-scanner` CLI (supporting offline DB and guided remediation)."""

    def __init__(self, osv_cmd: str = "osv-scanner"):
        self.osv_cmd = osv_cmd

    def is_available(self) -> bool:
        return shutil.which(self.osv_cmd) is not None

    def scan_repo(self, repo_path: Path, offline: bool = False) -> OSVScanResult:
        cmd = [
            self.osv_cmd,
            "scan",
            "source",
            "--no-ignore",
            "--format=json",
            "--recursive",
            str(repo_path),
        ]
        if offline:
            cmd.append("--offline")
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        # osv-scanner exits 0 (no vulns) or 1 (vulns found)
        raw: dict[str, Any] = {}
        if proc.stdout.strip():
            try:
                raw = json.loads(proc.stdout)
            except json.JSONDecodeError:
                raw = {}

        findings: list[OSVFinding] = []
        for res in raw.get("results", []):
            for pkg_entry in res.get("packages", []):
                pkg_info = pkg_entry.get("package", {})
                pkg_name = str(pkg_info.get("name", ""))
                pkg_ver = str(pkg_info.get("version", ""))
                for vuln in pkg_entry.get("vulnerabilities", []):
                    osv_id = str(vuln.get("id", ""))
                    aliases = vuln.get("aliases", [])
                    cve_id = next((a for a in aliases if str(a).startswith("CVE-")), osv_id)
                    fixed: list[str] = []
                    for aff in vuln.get("affected", []):
                        for rng in aff.get("ranges", []):
                            for ev in rng.get("events", []):
                                if ev.get("fixed") and ev["fixed"] not in fixed:
                                    fixed.append(str(ev["fixed"]))
                    sev = "HIGH"
                    db_spec = vuln.get("database_specific", {})
                    if isinstance(db_spec, dict) and db_spec.get("severity"):
                        s = str(db_spec["severity"]).upper()
                        if s in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
                            sev = s
                    findings.append(
                        OSVFinding(
                            cve_id=cve_id,
                            osv_id=osv_id,
                            package=pkg_name,
                            installed_version=pkg_ver,
                            fixed_versions=fixed,
                            severity=sev,
                        )
                    )

        return OSVScanResult(
            findings=findings,
            raw_output=raw,
            command_used=cmd,
            exit_code=proc.returncode,
        )

    def to_advisory_db(self, scan_result: OSVScanResult) -> OfflineAdvisoryDB:
        entries: list[AdvisoryEntry] = []
        for f in scan_result.findings:
            fix = f.fixed_versions[0] if f.fixed_versions else None
            entries.append(
                AdvisoryEntry(
                    cve_id=f.cve_id,
                    package=f.package,
                    affected_below=fix,
                    affected_versions={f.installed_version},
                    fixed_version=fix,
                )
            )
        return OfflineAdvisoryDB(entries=entries)
