from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from vul_agent.adapters.base import PrismaAdapter, PrismaFinding

OS_PACKAGE_TYPES = frozenset(
    {"os", "deb", "rpm", "apk", "alpine", "debian", "ubuntu", "rhel", "centos", "linux", "yum"}
)
APP_PACKAGE_TYPES = frozenset({"jar", "java", "maven", "gradle", "npm", "nodejs"})

_FIXED_IN_RE = re.compile(r"fixed\s+in\s+([^\s,;]+)", re.IGNORECASE)


def _normalize_severity(raw: str | None) -> str:
    val = (raw or "HIGH").strip().upper()
    if val in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
        return val
    if val in {"IMPORTANT", "SEVERE"}:
        return "HIGH"
    if val in {"MODERATE"}:
        return "MEDIUM"
    return "LOW"


def _extract_fixed_version(status: str, explicit_fix: str | None = None) -> str | None:
    if explicit_fix:
        return explicit_fix.strip()
    m = _FIXED_IN_RE.search(status or "")
    return m.group(1) if m else None


class PrismaJsonAdapter(PrismaAdapter):
    """Parses Prisma Cloud / Twistlock scan JSON, filtering OS packages and keeping app JAR/NPM deps."""

    def load_findings(self, source: Path | dict[str, Any]) -> tuple[list[PrismaFinding], int]:
        data = json.loads(source.read_text(encoding="utf-8")) if isinstance(source, Path) else source
        findings: list[PrismaFinding] = []
        filtered_os = 0

        results = data.get("results")
        if results is None:
            results = [{"id": data.get("id", "default"), "vulnerabilities": data.get("vulnerabilities", []), "packages": data.get("packages", [])}]

        for result in results:
            repo_id = result.get("id") or result.get("name") or "unknown-repo"
            pkg_type_lookup: dict[tuple[str, str], str] = {}
            for pkg in result.get("packages", []):
                # Support both legacy flat packages[] and modern Prisma Cloud grouped {pkgsType, pkgs[]}
                if "pkgs" in pkg and isinstance(pkg["pkgs"], list):
                    grp_type = str(pkg.get("pkgsType") or pkg.get("type") or "").lower()
                    for sub in pkg["pkgs"]:
                        pkg_type_lookup[(str(sub.get("name", "")), str(sub.get("version", "")))] = grp_type
                else:
                    p_name = str(pkg.get("name", ""))
                    p_ver = str(pkg.get("version", ""))
                    p_type = str(pkg.get("type", "")).lower()
                    pkg_type_lookup[(p_name, p_ver)] = p_type

            for vuln in result.get("vulnerabilities", []):
                pkg_name = str(vuln.get("packageName") or vuln.get("package_name") or "")
                pkg_ver = str(vuln.get("packageVersion") or vuln.get("package_version") or "")
                pkg_type = str(
                    vuln.get("packageType")
                    or vuln.get("package_type")
                    or pkg_type_lookup.get((pkg_name, pkg_ver), "")
                ).lower()

                if pkg_type in OS_PACKAGE_TYPES or (pkg_type and pkg_type not in APP_PACKAGE_TYPES):
                    filtered_os += 1
                    continue

                if not pkg_type:
                    # Fallback heuristic: Maven group:artifact coordinates count as jar
                    if ":" in pkg_name:
                        pkg_type = "jar"
                    else:
                        filtered_os += 1
                        continue

                status = str(vuln.get("status", ""))
                fixed_version = _extract_fixed_version(status, vuln.get("fixedVersion"))
                findings.append(
                    PrismaFinding(
                        repo_id=repo_id,
                        cve_id=str(vuln.get("id") or vuln.get("cve") or ""),
                        severity=_normalize_severity(vuln.get("severity")),  # type: ignore[arg-type]
                        package_name=pkg_name,
                        package_version=pkg_ver,
                        package_type="jar" if pkg_type in {"jar", "java", "maven", "gradle"} else "npm",
                        fixed_version=fixed_version,
                        status=status,
                    )
                )

        return findings, filtered_os
