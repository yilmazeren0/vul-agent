#!/usr/bin/env python3
"""
Fetches real open-source vulnerable Java / Spring Boot repositories into `benchmarks/oss_repos/`
and scans them via `ScannerBridge` (OSV-Scanner + Trivy + Semgrep -> Prisma JSON & Fortify FPR/SSC).
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from vul_agent.benchmarks.scanner_bridge import ScannerBridge

OSS_CATALOG: dict[str, dict[str, str]] = {
    "java-sec-code": {
        "url": "https://github.com/JoyChou93/java-sec-code.git",
        "ref": "HEAD",
        "description": "Real Spring Boot vulnerable app (SQLi, SSRF, XXE, Path Traversal, RCE, Deserialization, XSS)",
    },
    "java-goof": {
        "url": "https://github.com/snyk-labs/java-goof.git",
        "ref": "HEAD",
        "description": "Snyk intentionally vulnerable multi-module Maven app (Log4Shell, 143+ OSV / 495 Trivy CVEs)",
    },
    "owasp-benchmark": {
        "url": "https://github.com/OWASP-Benchmark/BenchmarkJava.git",
        "ref": "HEAD",
        "description": "OWASP BenchmarkJava (2,740 labeled TP + FP Java SAST cases with expectedresults-1.2.csv)",
    },
}


def fetch_and_scan(name: str, dest_root: Path = Path("benchmarks/oss_repos")) -> Path:
    if name not in OSS_CATALOG:
        raise ValueError(f"Unknown OSS benchmark repo '{name}'. Choices: {list(OSS_CATALOG)}")
    entry = OSS_CATALOG[name]
    repo_dir = dest_root / name
    dest_root.mkdir(parents=True, exist_ok=True)
    if not repo_dir.exists():
        subprocess.run(
            ["git", "clone", "--depth", "1", entry["url"], str(repo_dir)],
            check=True,
        )
        if entry["ref"] != "HEAD":
            subprocess.run(["git", "fetch", "--depth", "1", "origin", "tag", entry["ref"]], cwd=repo_dir, check=False)
            subprocess.run(["git", "checkout", entry["ref"]], cwd=repo_dir, check=False)

    out_dir = dest_root / f"{name}-scan"
    out = ScannerBridge().scan_repo(repo_dir, out_dir, repo_id=name)
    print(f"[{name}] SCA={out.sca_count} (+{out.injected_os_noise_count} OS noise), SAST={out.sast_count}")
    print(f"  Prisma JSON : {out.prisma_json_path}")
    print(f"  Fortify FPR : {out.fortify_fpr_path}")
    print(f"  Fortify SSC : {out.fortify_ssc_path}")
    print(f"  Jira Tickets: {out.jira_json_path}")
    return out_dir


if __name__ == "__main__":
    targets = sys.argv[1:] or ["java-sec-code", "java-goof"]
    for t in targets:
        fetch_and_scan(t)
