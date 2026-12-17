from __future__ import annotations

import re
from pathlib import Path

from vul_agent.models import (
    ConfidenceTier,
    DeliveryArtifact,
    SCAPlan,
    VerificationResult,
    WorkOrder,
    WorkOrderKind,
)

_CLASS_MAPPING_RE = re.compile(r'@RequestMapping\(\s*(?:value\s*=\s*)?"([^"]+)"')
_METHOD_MAPPING_RE = re.compile(
    r'@(Get|Post|Put|Delete|Patch|Request)Mapping\(\s*(?:value\s*=\s*)?"([^"]+)"'
)

_CWE_TEST_HINTS: dict[str, list[str]] = {
    "CWE-89": [
        "Send SQL metacharacters (`' OR '1'='1`) to the affected endpoint/service and verify zero rows/error leakage.",
        "Confirm valid normal input still returns expected query results.",
    ],
    "CWE-22": [
        "Attempt path traversal payload (`../../etc/passwd`, `..\\..\\secret`) and verify rejection (`SecurityException` / 400).",
        "Confirm legitimate file lookup inside root directory still succeeds.",
    ],
    "CWE-611": [
        "Submit XML containing `<!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]>` and verify parser rejects DOCTYPE.",
        "Confirm well-formed business XML parses identically.",
    ],
    "CWE-330": [
        "Verify generated tokens/OTPs maintain expected format and length using `SecureRandom`.",
    ],
    "CWE-614": [
        "Inspect `Set-Cookie` response header and verify both `HttpOnly` and `Secure` attributes are present.",
    ],
    "CWE-918": [
        "Attempt outbound request to `http://169.254.169.254/latest/meta-data/` and verify allowlist validator rejects it.",
        "Confirm approved internal HTTPS endpoint still succeeds.",
    ],
    "CWE-78": [
        "Attempt shell metacharacter injection (`report1; id`) and verify argument validator rejects it.",
    ],
    "CWE-117": [
        "Pass input containing `\\r\\nFAKE LOG ENTRY` and verify log output strips CR/LF characters.",
    ],
}


def extract_spring_endpoints(repo_path: Path, rel_files: list[str]) -> list[str]:
    endpoints: list[str] = []
    for rel in rel_files:
        p = repo_path / rel
        if not p.exists() or not rel.endswith(".java"):
            continue
        text = p.read_text(encoding="utf-8", errors="ignore")
        base_m = _CLASS_MAPPING_RE.search(text)
        base = base_m.group(1).rstrip("/") if base_m else ""
        for m in _METHOD_MAPPING_RE.finditer(text):
            verb = m.group(1).upper()
            sub = m.group(2)
            full = f"{base}/{sub.lstrip('/')}" if base else sub
            entry = f"{verb} {full}" if verb != "REQUEST" else full
            if entry not in endpoints:
                endpoints.append(entry)
    return endpoints


def find_matching_test_classes(repo_path: Path, rel_files: list[str]) -> list[str]:
    test_names: list[str] = []
    test_files = [
        tf
        for tf in repo_path.rglob("*Test.java")
        if "target" not in tf.relative_to(repo_path).parts
    ]
    for rel in rel_files:
        stem = Path(rel).stem
        for tf in test_files:
            if tf.stem in test_names:
                continue
            if stem in tf.stem:
                test_names.append(tf.stem)
                continue
            content = tf.read_text(encoding="utf-8", errors="ignore")
            if re.search(rf"\b{re.escape(stem)}\b", content):
                test_names.append(tf.stem)
    return test_names


class DeliveryBuilder:
    """Layer 6a: Assigns Confidence Tier (1/2/3) and generates targeted PR/Jira test plans."""

    def __init__(self, small_diff_threshold: int = 25):
        self.small_diff_threshold = small_diff_threshold

    def build(
        self,
        work_order: WorkOrder,
        repo_path: Path,
        verification: VerificationResult | None,
        is_deterministic: bool,
        validator_approved: bool,
        sca_plan: SCAPlan | None = None,
        summary: str = "",
        false_positive_reason: str = "",
        needs_human_reason: str = "",
        metrics: dict | None = None,
    ) -> DeliveryArtifact:
        branch_name = f"sec/fix-{work_order.id}"
        finding_key = work_order.finding_key()

        # Case A: False Positive Draft -> Tier 3 (no code edit, Fortify audit justification)
        if false_positive_reason:
            fp_draft = (
                f"### Fortify Audit Recommendation: Not an Issue (False Positive)\n"
                f"- **Work Order:** `{work_order.id}` ({work_order.cwe_id or work_order.category})\n"
                f"- **Sink:** `{work_order.sink_file}:{work_order.sink_line}`\n"
                f"- **Fortify Instances:** {', '.join(work_order.fortify_instance_ids) or 'N/A'}\n"
                f"- **Justification:** {false_positive_reason}\n"
            )
            return DeliveryArtifact(
                work_order_id=work_order.id,
                finding_key=finding_key,
                tier=ConfidenceTier.TIER_3,
                branch_name="",
                pr_title=f"[SEC][FP-DRAFT] {work_order.cwe_id or work_order.category} in {work_order.sink_file}",
                false_positive_draft=fp_draft,
                jira_comment=fp_draft,
                metrics=metrics or {},
            )

        # Case B: NEEDS_HUMAN or Nexus approval needed -> Tier 3 technical comment
        if needs_human_reason or (sca_plan and sca_plan.approval_request):
            reason = needs_human_reason or (sca_plan.approval_request if sca_plan else "")
            comment = (
                f"### Technical Escalation (Tier 3 — Human Action Required)\n"
                f"- **Work Order:** `{work_order.id}` ({work_order.kind.value})\n"
                f"- **Reason:** {reason}\n"
            )
            if verification and verification.failure_summary:
                comment += f"- **Verification Summary:**\n```\n{verification.failure_summary[:800]}\n```\n"
            return DeliveryArtifact(
                work_order_id=work_order.id,
                finding_key=finding_key,
                tier=ConfidenceTier.TIER_3,
                branch_name=branch_name,
                pr_title=f"[SEC][NEEDS-HUMAN] {work_order.id}",
                jira_comment=comment,
                risk_summary=reason,
                metrics=metrics or {},
            )

        # Evaluate verification gates for Tier 1 / Tier 2 / Tier 3
        risks: list[str] = []
        blockers: list[str] = []

        if verification is None:
            blockers.append("Verification did not run.")
        else:
            if not verification.build_ok or not verification.test_ok:
                blockers.append(f"Build/test failed: {verification.failure_summary[:400]}")
            if verification.diff_audit_blocked:
                rules = ", ".join(sorted({v.rule for v in verification.diff_audit_violations if v.severity == "BLOCK"}))
                blockers.append(f"Diff-Auditor blocked patch ({rules}).")
            if verification.japicmp_delta and verification.japicmp_delta.has_new_breaking:
                blockers.append(
                    f"JApiCmp breaking binary API delta: {verification.japicmp_delta.new_breaking[:5]}"
                )
            if verification.enforcer_delta and verification.enforcer_delta.has_new_breaking:
                blockers.append(
                    f"Maven Enforcer new convergence conflict: {verification.enforcer_delta.new_breaking[:5]}"
                )
            if verification.semgrep_delta and verification.semgrep_delta.has_new_breaking:
                blockers.append(
                    f"Semgrep micro re-scan detected new security finding(s): {verification.semgrep_delta.new_breaking}"
                )

            # Non-blocking risk downgrades -> Tier 2 (Draft PR)
            if verification.japicmp_delta and verification.japicmp_delta.new_warnings:
                risks.append(f"JApiCmp non-breaking warning(s): {verification.japicmp_delta.new_warnings[:5]}")
            if not verification.tests_covering_touched_classes:
                risks.append("Low/no direct unit test coverage detected for touched class(es).")
            if not is_deterministic and verification.diff_lines_changed > self.small_diff_threshold:
                risks.append(
                    f"Medium LLM diff size ({verification.diff_lines_changed} lines > {self.small_diff_threshold})."
                )

        if not is_deterministic and not validator_approved:
            blockers.append("Independent `finding_validator` did not approve the patch.")

        touched = verification.touched_files if verification else []
        test_plan = self._build_targeted_test_plan(work_order, repo_path, touched, sca_plan)

        if blockers:
            tier = ConfidenceTier.TIER_3
            jira_comment = (
                f"### Automated Remediation Blocked (Tier 3)\n"
                f"- **Work Order:** `{work_order.id}`\n"
                f"- **Blockers:**\n"
                + "\n".join(f"  - {b}" for b in blockers)
                + f"\n\n### Suggested Next Steps & Test Plan\n{test_plan}\n"
            )
            return DeliveryArtifact(
                work_order_id=work_order.id,
                finding_key=finding_key,
                tier=tier,
                branch_name=branch_name,
                pr_title=f"[SEC][BLOCKED] {work_order.id}",
                test_plan=test_plan,
                jira_comment=jira_comment,
                risk_summary="; ".join(blockers),
                metrics=metrics or {},
            )

        tier = ConfidenceTier.TIER_2 if risks else ConfidenceTier.TIER_1
        pr_prefix = "[SEC][READY]" if tier == ConfidenceTier.TIER_1 else "[SEC][DRAFT]"
        target_label = (
            f"SCA {sca_plan.strategy.value} ({', '.join(work_order.cve_ids[:3])})"
            if work_order.kind == WorkOrderKind.SCA and sca_plan
            else f"{work_order.cwe_id or work_order.category} in {work_order.sink_file}"
        )
        pr_body_parts = [
            f"Automated remediation for **{target_label}** (`{work_order.id}`).",
            f"- **Mode:** {'Deterministic' if is_deterministic else 'Hybrid AST + Multi-Role LLM'}",
            f"- **Summary:** {summary or (sca_plan.rationale if sca_plan else 'Security patch applied and verified')}",
        ]
        if work_order.jira_key:
            pr_body_parts.append(f"- **Jira:** `{work_order.jira_key}`")
        if verification and verification.diff_text:
            pr_body_parts.append(f"\n```diff\n{verification.diff_text[:2500]}\n```")

        return DeliveryArtifact(
            work_order_id=work_order.id,
            finding_key=finding_key,
            tier=tier,
            branch_name=branch_name,
            pr_title=f"{pr_prefix} Fix {target_label}",
            pr_body="\n".join(pr_body_parts),
            test_plan=test_plan,
            risk_summary="\n".join(f"- {r}" for r in risks),
            metrics=metrics or {},
        )

    def _build_targeted_test_plan(
        self,
        work_order: WorkOrder,
        repo_path: Path,
        touched_files: list[str],
        sca_plan: SCAPlan | None,
    ) -> str:
        lines: list[str] = []
        if touched_files:
            lines.append("**Affected Files / Classes:**")
            for tf in touched_files:
                lines.append(f"- `{tf}`")

        endpoints = extract_spring_endpoints(repo_path, touched_files)
        if endpoints:
            lines.append("\n**Affected Spring Endpoints:**")
            for ep in endpoints:
                lines.append(f"- `{ep}`")

        test_classes = find_matching_test_classes(repo_path, touched_files)
        lines.append("\n**Targeted Maven Commands:**")
        if test_classes:
            lines.append(f"- `mvn test -Dtest={','.join(test_classes)}`")
        else:
            lines.append("- `mvn test`")

        if work_order.kind == WorkOrderKind.SCA and sca_plan:
            lines.append("- `mvn dependency:tree` and `mvn enforcer:enforce -Drules=dependencyConvergence`")
            lines.append(f"\n**CVE Verification ({', '.join(work_order.cve_ids)}):**")
            lines.append(f"- Verify `{sca_plan.strategy.value}` resolved CVEs with `osv-scanner scan source .`.")
            if sca_plan.pinned_cleanups:
                lines.append(f"- Confirm {len(sca_plan.pinned_cleanups)} obsolete version pin(s) stay removed.")
        else:
            cwe = (work_order.cwe_id or "").upper()
            hints = _CWE_TEST_HINTS.get(cwe, ["Execute targeted security regression tests for the affected sink."])
            lines.append(f"\n**{cwe or work_order.category} Security Verification Steps:**")
            for h in hints:
                lines.append(f"- {h}")

        return "\n".join(lines)
