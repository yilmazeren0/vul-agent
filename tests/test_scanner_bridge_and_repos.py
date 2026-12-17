from __future__ import annotations

import json
import zipfile
from pathlib import Path

from vul_agent.adapters.fortify import FortifyFPRStreamingAdapter
from vul_agent.adapters.prisma import PrismaJsonAdapter
from vul_agent.benchmarks.scanner_bridge import ScannerBridge, materialize_git_repo


def test_scanner_bridge_runs_real_osv_and_semgrep_and_emits_prisma_and_fortify(tmp_path: Path):
    # Test on synthetic Boot 3 SAST repo
    sast_repo = materialize_git_repo(
        Path("benchmarks/repos/vuln-banking-boot3"),
        tmp_path / "vuln-banking-boot3",
    )
    out_sast = tmp_path / "scan-sast"
    bridge = ScannerBridge(rules_path=Path("rules/semgrep/java-security.yml"))
    res_sast = bridge.scan_repo(sast_repo, out_sast, repo_id="vuln-banking-boot3")

    assert res_sast.fortify_fpr_path.exists()
    assert res_sast.fortify_ssc_path.exists()
    assert res_sast.prisma_json_path.exists()
    assert res_sast.jira_json_path.exists()
    assert res_sast.sast_count >= 5

    # Verify emitted .fpr archive is genuinely parseable by FortifyFPRStreamingAdapter!
    with zipfile.ZipFile(res_sast.fortify_fpr_path, "r") as zf:
        assert "audit.fvdl" in zf.namelist()
    fpr_findings = FortifyFPRStreamingAdapter(include_severities={"CRITICAL", "HIGH", "MEDIUM"}).fetch_findings(
        res_sast.fortify_fpr_path
    )
    assert len(fpr_findings) >= 5
    cwes = {f.cwe_id for f in fpr_findings}
    assert "CWE-89" in cwes
    assert "CWE-611" in cwes
    assert "CWE-330" in cwes
    assert "CWE-22" in cwes

    # Verify emitted Fortify SSC JSON has project_versions & issue_details
    ssc_data = json.loads(res_sast.fortify_ssc_path.read_text(encoding="utf-8"))
    assert "vuln-banking-boot3" in ssc_data["project_versions"]

    # Test on synthetic Boot 2 SCA repo
    sca_repo = materialize_git_repo(
        Path("benchmarks/repos/vuln-payments-boot2"),
        tmp_path / "vuln-payments-boot2",
    )
    out_sca = tmp_path / "scan-sca"
    res_sca = bridge.scan_repo(sca_repo, out_sca, repo_id="vuln-payments-boot2")
    assert res_sca.sca_count >= 2
    assert res_sca.injected_os_noise_count >= 2

    # Verify emitted Prisma Cloud JSON filters injected OS noise and keeps real JAR CVEs!
    prisma_findings, filtered_os = PrismaJsonAdapter().load_findings(res_sca.prisma_json_path)
    assert filtered_os >= 2
    assert len(prisma_findings) >= 2
    assert all(f.package_type == "jar" for f in prisma_findings)
