from __future__ import annotations

import subprocess
import time
from pathlib import Path
from typing import Iterable

from pydantic import BaseModel, Field

from vul_agent.adapters.base import FortifyFinding, JiraTicket, LLMAdapter, NexusAdapter, PrismaFinding
from vul_agent.adapters.git_adapter import LocalGitWorktreeAdapter
from vul_agent.config import OrgSecurityCatalog, VulAgentConfig
from vul_agent.delivery.learning_db import LearningDB
from vul_agent.delivery.tiering import DeliveryBuilder, find_matching_test_classes
from vul_agent.ingestion.hub import IngestionHub, IngestionReport
from vul_agent.llm.orchestrator import LLMOrchestrationResult, MultiRoleLLMOrchestrator, VerifyStepOutput
from vul_agent.models import (
    DeliveryArtifact,
    FixProposal,
    SCAPlan,
    SCAStrategy,
    VerificationResult,
    WorkOrder,
    WorkOrderKind,
)
from vul_agent.sast.ast_slicer import JavaASTSlicer, parse_java_file
from vul_agent.sast.deterministic_fixers import DeterministicFixerRegistry
from vul_agent.sast.readonly_tools import ReadOnlyCodeToolkit
from vul_agent.sast.router import RouteKind, SASTRouter
from vul_agent.sca.openrewrite_runner import OpenRewriteEngine
from vul_agent.sca.osv_runner import OfflineAdvisoryDB
from vul_agent.sca.planner import SCAPlanner
from vul_agent.verification.delta_compat import DeltaCompatChecker
from vul_agent.verification.diff_auditor import DiffAuditor
from vul_agent.verification.patcher import apply_search_replace
from vul_agent.verification.sandbox import VerificationSandbox
from vul_agent.verification.semgrep_runner import SemgrepMicroScanner


class WorkOrderOutcome(BaseModel):
    work_order: WorkOrder
    artifact: DeliveryArtifact
    sca_plan: SCAPlan | None = None
    verification: VerificationResult | None = None
    llm_result: LLMOrchestrationResult | None = None
    route: str = ""
    delivery_path: str = ""
    latency_ms: float = 0.0


class PipelineRunResult(BaseModel):
    repo_id: str
    ingestion: IngestionReport
    outcomes: list[WorkOrderOutcome] = Field(default_factory=list)
    skipped_idempotent_count: int = 0


def _count_diff_lines(diff_text: str) -> int:
    count = 0
    for ln in diff_text.splitlines():
        if ln.startswith(("+++", "---", "diff --git", "@@")):
            continue
        if ln.startswith("+") or ln.startswith("-"):
            count += 1
    return count


def _infer_project_base_packages(repo_path: Path) -> list[str]:
    """Infers repository Java base packages so DiffAuditor allows internal imports on any repo."""
    pkgs: set[str] = {"com.acme."}
    import re

    pkg_re = re.compile(r"^\s*package\s+([A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)?)", re.MULTILINE)
    count = 0
    for jf in repo_path.rglob("*.java"):
        try:
            rel = jf.relative_to(repo_path).parts
        except ValueError:
            continue
        if "target" in rel or ".worktrees" in rel:
            continue
        m = pkg_re.search(jf.read_text(encoding="utf-8", errors="ignore")[:500])
        if m:
            pkgs.add(m.group(1) + ".")
        count += 1
        if count >= 40:
            break
    return sorted(pkgs)


class RemediationPipeline:
    """End-to-end 6-layer hybrid SCA + SAST security vulnerability remediation pipeline."""

    def __init__(
        self,
        config: VulAgentConfig,
        llm: LLMAdapter,
        nexus: NexusAdapter,
        git_adapter: LocalGitWorktreeAdapter | None = None,
        advisory_db: OfflineAdvisoryDB | None = None,
        skip_maven_build: bool = False,
    ):
        self.config = config
        self.llm = llm
        self.nexus = nexus
        self.git_adapter = git_adapter or LocalGitWorktreeAdapter(Path(config.verification.worktree_root))
        self.advisory_db = advisory_db or OfflineAdvisoryDB()
        self.skip_maven_build = skip_maven_build

        self.db = LearningDB(Path(config.db_path))
        catalog_path = Path(config.sast.org_catalog_path)
        self.catalog = (
            OrgSecurityCatalog.from_yaml(catalog_path)
            if (catalog_path.exists() and config.ablation.enable_org_catalog)
            else OrgSecurityCatalog()
        )
        self.ingestion_hub = IngestionHub()
        self.sca_planner = SCAPlanner(
            nexus=nexus,
            advisory_db=self.advisory_db,
            enable_pinning_cleaner=config.ablation.enable_pinning_cleaner,
        )
        self.openrewrite = OpenRewriteEngine(maven_cmd=config.verification.maven_cmd)
        self.sast_router = SASTRouter(enabled=config.ablation.enable_deterministic_router)
        self.det_fixers = DeterministicFixerRegistry()
        self.ast_slicer = JavaASTSlicer()
        self.llm_orch = MultiRoleLLMOrchestrator(
            llm=llm,
            max_fix_retries=config.verification.max_fix_retries,
            max_tool_calls=config.llm.max_tool_calls,
        )
        self.sandbox = VerificationSandbox(
            git_adapter=self.git_adapter,
            maven_cmd=config.verification.maven_cmd,
            java_home=config.verification.java_home,
            ca_bundle_path=config.network.ca_bundle_path,
            maven_offline=config.verification.maven_offline,
        )
        self.diff_auditor = DiffAuditor(max_diff_lines=config.verification.max_diff_lines)
        self.delta_compat = DeltaCompatChecker(
            maven_cmd=config.verification.maven_cmd,
            java_home=self.sandbox.java_home,
        )
        self.semgrep = SemgrepMicroScanner(semgrep_cmd=config.verification.semgrep_cmd)
        self.delivery_builder = DeliveryBuilder()

    def run(
        self,
        repo_id: str,
        repo_path: Path,
        jira_tickets: Iterable[JiraTicket] = (),
        prisma_findings: Iterable[PrismaFinding] = (),
        filtered_os_count: int = 0,
        fortify_findings: Iterable[FortifyFinding] = (),
        force: bool = False,
    ) -> PipelineRunResult:
        ingestion = self.ingestion_hub.ingest(
            repo_id=repo_id,
            repo_path=repo_path,
            jira_tickets=jira_tickets,
            prisma_findings=prisma_findings,
            filtered_os_count=filtered_os_count,
            fortify_findings=fortify_findings,
        )
        return self.run_work_orders(repo_id=repo_id, repo_path=repo_path, ingestion=ingestion, force=force)

    def run_work_orders(
        self,
        repo_id: str,
        repo_path: Path,
        ingestion: IngestionReport,
        force: bool = False,
    ) -> PipelineRunResult:
        outcomes: list[WorkOrderOutcome] = []
        skipped = 0

        sca_orders = [w for w in ingestion.work_orders if w.kind == WorkOrderKind.SCA]
        sast_orders = [w for w in ingestion.work_orders if w.kind == WorkOrderKind.SAST]

        # --- Process SCA Orders (Batched for Spring Boot parent ROI) ---
        active_sca: list[WorkOrder] = []
        for wo in sca_orders:
            if not force and not self.db.acquire_run_lock(repo_id, wo.finding_key(), wo.id):
                skipped += 1
                continue
            active_sca.append(wo)

        if active_sca:
            plans = self.sca_planner.plan(active_sca, repo_path)
            wo_map = {w.id: w for w in active_sca}
            completed_wids: set[str] = set()
            try:
                for plan in plans:
                    first_id = plan.work_order_id.split(",")[0]
                    wo = wo_map.get(first_id, active_sca[0])
                    outcome = self._execute_sca_plan(wo, plan, repo_path)
                    outcomes.append(outcome)
                    for wid in plan.work_order_id.split(","):
                        if wid in wo_map:
                            completed_wids.add(wid)
                            self.db.record_run_result(
                                repo_id,
                                wo_map[wid].finding_key(),
                                wid,
                                "COMPLETED",
                                outcome.artifact.tier.value,
                                {"strategy": plan.strategy.value},
                            )
            except Exception as exc:
                for wid, w in wo_map.items():
                    if wid not in completed_wids:
                        self.db.record_run_result(
                            repo_id,
                            w.finding_key(),
                            wid,
                            "FAILED",
                            "TIER_3",
                            {"error": str(exc)},
                        )
                raise

        # --- Process SAST Orders ---
        for wo in sast_orders:
            if not force and not self.db.acquire_run_lock(repo_id, wo.finding_key(), wo.id):
                skipped += 1
                continue
            try:
                outcome = self._execute_sast_order(wo, repo_path)
                outcomes.append(outcome)
                self.db.record_run_result(
                    repo_id,
                    wo.finding_key(),
                    wo.id,
                    "COMPLETED",
                    outcome.artifact.tier.value,
                    {"route": outcome.route},
                )
            except Exception as exc:
                self.db.record_run_result(
                    repo_id,
                    wo.finding_key(),
                    wo.id,
                    "FAILED",
                    "TIER_3",
                    {"error": str(exc)},
                )
                raise

        return PipelineRunResult(
            repo_id=repo_id,
            ingestion=ingestion,
            outcomes=outcomes,
            skipped_idempotent_count=skipped,
        )

    def _execute_sca_plan(self, wo: WorkOrder, plan: SCAPlan, repo_path: Path) -> WorkOrderOutcome:
        t0 = time.perf_counter()
        if plan.strategy in {SCAStrategy.NEEDS_APPROVAL, SCAStrategy.NO_ACTION}:
            artifact = self.delivery_builder.build(
                work_order=wo,
                repo_path=repo_path,
                verification=None,
                is_deterministic=True,
                validator_approved=True,
                sca_plan=plan,
                needs_human_reason=plan.approval_request or plan.rationale,
            )
            d_path = self.git_adapter.publish_delivery(repo_path, artifact, Path(self.config.output_dir))
            return WorkOrderOutcome(
                work_order=wo,
                artifact=artifact,
                sca_plan=plan,
                route=f"SCA:{plan.strategy.value}",
                delivery_path=str(d_path),
                latency_ms=(time.perf_counter() - t0) * 1000.0,
            )

        verification = VerificationResult()
        branch_name = f"sec/fix-{wo.id}"
        base_pkgs = _infer_project_base_packages(repo_path)
        committed_sha = ""

        with self.sandbox.isolated_worktree(repo_path, branch_name) as wt:
            env = self.sandbox.build_env(repo_path=wt)
            before_enforcer = ""
            before_jars: dict[str, Path] = {}
            if not self.skip_maven_build and self.config.ablation.enable_delta_compat and (wt / "pom.xml").exists():
                before_enforcer = self.delta_compat.run_enforcer(
                    wt, env=env, offline=self.config.verification.maven_offline
                )
                before_jars = self.delta_compat.resolve_classpath_jars(
                    wt, env=env, offline=self.config.verification.maven_offline
                )

            apply_res = self.openrewrite.apply_plan(
                plan,
                wt,
                prefer_maven_plugin=self.config.verification.prefer_openrewrite_plugin and not self.skip_maven_build,
                env=env,
            )
            diff_text = self.git_adapter.diff_worktree(wt)
            verification.diff_text = diff_text
            verification.diff_lines_changed = _count_diff_lines(diff_text)
            verification.touched_files = apply_res.modified_files

            if not apply_res.applied:
                verification.build_ok = False
                verification.failure_summary = apply_res.error
            else:
                if self.skip_maven_build or not (wt / "pom.xml").exists():
                    verification.build_ok = True
                    verification.test_ok = True
                else:
                    mvn_res = self.sandbox.run_maven_test(wt, goals=["test"])
                    verification.build_ok = mvn_res.ok
                    verification.test_ok = mvn_res.ok
                    verification.failure_summary = mvn_res.error_summary
                    if self.config.ablation.enable_delta_compat:
                        after_enforcer = self.delta_compat.run_enforcer(
                            wt, env=env, offline=self.config.verification.maven_offline
                        )
                        verification.enforcer_delta = self.delta_compat.compute_enforcer_delta(
                            before_enforcer, after_enforcer
                        )
                        if before_jars:
                            after_jars = self.delta_compat.resolve_classpath_jars(
                                wt, env=env, offline=self.config.verification.maven_offline
                            )
                            verification.japicmp_delta = self.delta_compat.compare_classpath_jars(
                                before_jars, after_jars, env=env, repo_path=wt
                            )

                if self.config.ablation.enable_diff_auditor:
                    verification.diff_audit_violations = self.diff_auditor.audit(
                        repo_path=wt,
                        base_repo_path=repo_path,
                        diff_text=diff_text,
                        catalog=self.catalog,
                        project_base_packages=base_pkgs,
                    )

            preview = self.delivery_builder.build(
                work_order=wo,
                repo_path=repo_path,
                verification=verification,
                is_deterministic=True,
                validator_approved=True,
                sca_plan=plan,
                summary=plan.rationale,
            )
            if preview.tier.value in {"TIER_1", "TIER_2"} and diff_text.strip():
                committed_sha = self.git_adapter.commit_changes(
                    wt, f"sec({wo.id}): remediate SCA ({plan.strategy.value})"
                )

        if not committed_sha:
            self.git_adapter.delete_branch(repo_path, branch_name)

        artifact = self.delivery_builder.build(
            work_order=wo,
            repo_path=repo_path,
            verification=verification,
            is_deterministic=True,
            validator_approved=True,
            sca_plan=plan,
            summary=plan.rationale,
            metrics={"latency_ms": (time.perf_counter() - t0) * 1000.0, "commit_sha": committed_sha},
        )
        d_path = self.git_adapter.publish_delivery(
            repo_path, artifact, Path(self.config.output_dir), diff_text=verification.diff_text
        )
        return WorkOrderOutcome(
            work_order=wo,
            artifact=artifact,
            sca_plan=plan,
            verification=verification,
            route=f"SCA:{plan.strategy.value}",
            delivery_path=str(d_path),
            latency_ms=(time.perf_counter() - t0) * 1000.0,
        )

    def _execute_sast_order(self, wo: WorkOrder, repo_path: Path) -> WorkOrderOutcome:
        t0 = time.perf_counter()
        decision = self.sast_router.route(wo)
        rules_path = Path(self.config.sast.semgrep_rules_path)
        branch_name = f"sec/fix-{wo.id}"
        base_pkgs = _infer_project_base_packages(repo_path)

        if decision.kind == RouteKind.DETERMINISTIC:
            verification = VerificationResult()
            summary = ""
            committed_sha = ""
            with self.sandbox.isolated_worktree(repo_path, branch_name) as wt:
                det_res = self.det_fixers.apply(wo, wt)
                summary = det_res.summary
                diff_text = self.git_adapter.diff_worktree(wt)
                verification.diff_text = diff_text
                verification.diff_lines_changed = _count_diff_lines(diff_text)
                verification.touched_files = [wo.sink_file] if wo.sink_file else []
                verification.tests_covering_touched_classes = (
                    bool(find_matching_test_classes(wt, verification.touched_files))
                    or self.skip_maven_build
                )

                if not det_res.applied:
                    verification.build_ok = False
                    verification.failure_summary = det_res.error
                else:
                    if self.skip_maven_build or not (wt / "pom.xml").exists():
                        verification.build_ok = True
                        verification.test_ok = True
                    else:
                        mvn_res = self.sandbox.run_maven_test(wt, goals=["test"])
                        verification.build_ok = mvn_res.ok
                        verification.test_ok = mvn_res.ok
                        verification.failure_summary = mvn_res.error_summary

                    if self.config.ablation.enable_semgrep_rescan and verification.touched_files:
                        verification.semgrep_delta = self.semgrep.rescan_delta(
                            repo_path, wt, verification.touched_files, rules_path
                        )
                    if self.config.ablation.enable_diff_auditor:
                        verification.diff_audit_violations = self.diff_auditor.audit(
                            repo_path=wt,
                            base_repo_path=repo_path,
                            diff_text=diff_text,
                            catalog=self.catalog,
                            project_base_packages=base_pkgs,
                        )

                preview = self.delivery_builder.build(
                    work_order=wo,
                    repo_path=repo_path,
                    verification=verification,
                    is_deterministic=True,
                    validator_approved=True,
                    summary=summary,
                )
                if preview.tier.value in {"TIER_1", "TIER_2"} and diff_text.strip():
                    committed_sha = self.git_adapter.commit_changes(
                        wt, f"sec({wo.id}): deterministic fix ({wo.cwe_id or wo.category})"
                    )

            if not committed_sha:
                self.git_adapter.delete_branch(repo_path, branch_name)

            artifact = self.delivery_builder.build(
                work_order=wo,
                repo_path=repo_path,
                verification=verification,
                is_deterministic=True,
                validator_approved=True,
                summary=summary,
                metrics={"latency_ms": (time.perf_counter() - t0) * 1000.0, "total_tokens": 0, "commit_sha": committed_sha},
            )
            d_path = self.git_adapter.publish_delivery(
                repo_path, artifact, Path(self.config.output_dir), diff_text=verification.diff_text
            )
            return WorkOrderOutcome(
                work_order=wo,
                artifact=artifact,
                verification=verification,
                route=f"SAST:DETERMINISTIC:{decision.handler_name}",
                delivery_path=str(d_path),
                latency_ms=(time.perf_counter() - t0) * 1000.0,
            )

        # --- Hybrid AST Slicer + Multi-Role LLM Branch ---
        golden_rec = self.db.find_golden_fix(wo.cwe_id) if self.config.ablation.enable_golden_fix else None
        golden_prompt = (
            f"Before:\n```java\n{golden_rec.before_snippet}\n```\nAfter:\n```java\n{golden_rec.after_snippet}\n```"
            if golden_rec
            else None
        )
        guidance = (
            self.db.get_learned_guidance(wo.cwe_id)
            if self.config.ablation.enable_learned_guidance
            else []
        )

        ctx = self.ast_slicer.build_context(
            work_order=wo,
            repo_path=repo_path,
            catalog=self.catalog if self.config.ablation.enable_org_catalog else None,
            golden_fix=golden_prompt,
            learned_guidance=guidance,
            min_tokens=self.config.sast.token_budget_min,
            max_tokens=self.config.sast.token_budget_max,
            full_file_mode=not self.config.ablation.enable_ast_slicer,
            enable_one_hop_helpers=self.config.ablation.enable_one_hop_helpers,
        )

        verification = VerificationResult()
        llm_res: LLMOrchestrationResult | None = None
        committed_sha = ""

        with self.sandbox.isolated_worktree(repo_path, branch_name) as wt:
            toolkit = ReadOnlyCodeToolkit(wt, max_calls=self.config.llm.max_tool_calls)

            def verify_cb(proposal: FixProposal, attempt: int) -> VerifyStepOutput:
                # Reset worktree cleanly before each attempt
                subprocess.run(["git", "checkout", "--", "."], cwd=wt, check=False, capture_output=True)
                patch_res = apply_search_replace(wt, proposal.blocks)
                if not patch_res.applied:
                    verification.build_ok = False
                    verification.failure_summary = patch_res.error
                    return VerifyStepOutput(ok=False, error_summary=patch_res.error)

                diff_text = self.git_adapter.diff_worktree(wt)
                verification.diff_text = diff_text
                verification.diff_lines_changed = _count_diff_lines(diff_text)
                verification.touched_files = patch_res.modified_files
                verification.tests_covering_touched_classes = (
                    bool(find_matching_test_classes(wt, patch_res.modified_files))
                    or self.skip_maven_build
                )

                # Run Diff-Auditor BEFORE expensive Maven build
                if self.config.ablation.enable_diff_auditor:
                    violations = self.diff_auditor.audit(
                        repo_path=wt,
                        base_repo_path=repo_path,
                        diff_text=diff_text,
                        allowed_edit_ranges=ctx.allowed_edit_ranges if not ctx.full_file_mode else None,
                        catalog=self.catalog,
                        project_base_packages=base_pkgs,
                    )
                    verification.diff_audit_violations = violations
                    if verification.diff_audit_blocked:
                        msg = "; ".join(f"{v.rule}: {v.detail}" for v in violations if v.severity == "BLOCK")
                        verification.build_ok = False
                        verification.failure_summary = f"Diff-Auditor rejected patch: {msg}"
                        return VerifyStepOutput(ok=False, error_summary=verification.failure_summary)

                # Run real Maven build + tests
                if self.skip_maven_build or not (wt / "pom.xml").exists():
                    verification.build_ok = True
                    verification.test_ok = True
                else:
                    mvn_res = self.sandbox.run_maven_test(wt, goals=["test"])
                    verification.build_ok = mvn_res.ok
                    verification.test_ok = mvn_res.ok
                    verification.failure_summary = mvn_res.error_summary
                    if not mvn_res.ok:
                        feedback = mvn_res.error_summary
                        # Adaptive retry: on missing symbol/package errors, attach file's import header
                        if any(k in feedback for k in ("cannot find symbol", "package ", "incompatible types")):
                            headers: list[str] = []
                            for mf in patch_res.modified_files[:2]:
                                mp = wt / mf
                                if mp.exists():
                                    head_lines = "\n".join(mp.read_text(encoding="utf-8", errors="ignore").splitlines()[:25])
                                    headers.append(f"// Current top of {mf}:\n{head_lines}")
                            if headers:
                                feedback = feedback + "\n\n" + "\n\n".join(headers)
                        return VerifyStepOutput(ok=False, error_summary=feedback)

                # Offline Semgrep Micro Re-Scan
                if self.config.ablation.enable_semgrep_rescan:
                    sem_delta = self.semgrep.rescan_delta(
                        repo_path, wt, patch_res.modified_files, rules_path
                    )
                    verification.semgrep_delta = sem_delta
                    if sem_delta.has_new_breaking:
                        err = f"Semgrep micro re-scan found newly introduced issue(s): {sem_delta.new_breaking}"
                        verification.failure_summary = err
                        return VerifyStepOutput(ok=False, error_summary=err)

                # Extract AFTER patched sink method slice for clean-context validator
                patched_slice = ""
                if wo.sink_file and (wt / wo.sink_file).exists():
                    _, methods, _, _ = parse_java_file(wt / wo.sink_file)
                    for m in methods:
                        if wo.sink_method and m.name == wo.sink_method:
                            patched_slice = m.code
                            break
                    if not patched_slice:
                        patched_slice = (wt / wo.sink_file).read_text(encoding="utf-8")[:2000]
                return VerifyStepOutput(ok=True, patched_slice_code=patched_slice)

            llm_res = self.llm_orch.run_sast_session(
                work_order=wo,
                context_slice=ctx,
                toolkit=toolkit,
                verify_callback=verify_cb,
                ablation=self.config.ablation,
            )
            verification.retry_count = llm_res.retry_count
            verification.circuit_breaker_tripped = llm_res.circuit_breaker_tripped

            if llm_res.outcome in {"PATCHED_VALIDATED", "PATCHED_UNVALIDATED"}:
                preview = self.delivery_builder.build(
                    work_order=wo,
                    repo_path=repo_path,
                    verification=verification,
                    is_deterministic=False,
                    validator_approved=True,
                )
                if preview.tier.value in {"TIER_1", "TIER_2"} and verification.diff_text.strip():
                    committed_sha = self.git_adapter.commit_changes(
                        wt, f"sec({wo.id}): remediate {wo.cwe_id or wo.category}"
                    )
            elif self.config.ablation.enable_auto_learning and wo.cwe_id:
                # Self-improving learning loop: persist guardrail/validator rejection lessons into SQLite
                if verification.diff_audit_blocked:
                    rules_hit = ", ".join(sorted({v.rule for v in verification.diff_audit_violations if v.severity == "BLOCK"}))
                    self.db.record_learned_guidance(
                        wo.cwe_id, f"Avoid triggering Diff-Auditor rules ({rules_hit}) when patching {wo.cwe_id}."
                    )
                elif llm_res.outcome == "VALIDATION_REJECTED" and llm_res.notes:
                    self.db.record_learned_guidance(
                        wo.cwe_id, f"Validator feedback: {llm_res.notes[:200]}"
                    )

        if not committed_sha:
            self.git_adapter.delete_branch(repo_path, branch_name)

        metrics = {
            "latency_ms": (time.perf_counter() - t0) * 1000.0,
            "llm_calls": llm_res.llm_calls,
            "total_tokens": llm_res.total_tokens,
            "tool_calls": llm_res.tool_calls,
            "context_tokens": ctx.token_count,
            "line_drift": ctx.line_drift,
            "retry_count": llm_res.retry_count,
            "commit_sha": committed_sha,
        }

        if llm_res.outcome == "FALSE_POSITIVE_DRAFT":
            artifact = self.delivery_builder.build(
                work_order=wo,
                repo_path=repo_path,
                verification=None,
                is_deterministic=False,
                validator_approved=False,
                false_positive_reason=llm_res.notes,
                metrics=metrics,
            )
        elif llm_res.outcome == "NEEDS_HUMAN":
            artifact = self.delivery_builder.build(
                work_order=wo,
                repo_path=repo_path,
                verification=verification if verification.failure_summary else None,
                is_deterministic=False,
                validator_approved=False,
                needs_human_reason=llm_res.notes,
                metrics=metrics,
            )
        else:
            approved = llm_res.outcome in {"PATCHED_VALIDATED", "PATCHED_UNVALIDATED"}
            artifact = self.delivery_builder.build(
                work_order=wo,
                repo_path=repo_path,
                verification=verification,
                is_deterministic=False,
                validator_approved=approved,
                summary=llm_res.fix_proposal.summary if llm_res.fix_proposal else "",
                metrics=metrics,
            )

        d_path = self.git_adapter.publish_delivery(
            repo_path, artifact, Path(self.config.output_dir), diff_text=verification.diff_text
        )
        return WorkOrderOutcome(
            work_order=wo,
            artifact=artifact,
            verification=verification,
            llm_result=llm_res,
            route=f"SAST:HYBRID_LLM:{llm_res.outcome}",
            delivery_path=str(d_path),
            latency_ms=(time.perf_counter() - t0) * 1000.0,
        )
