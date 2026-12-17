from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any, Callable

import yaml
from pydantic import BaseModel, Field

from vul_agent.adapters.base import FortifyFinding, LLMAdapter, PrismaFinding
from vul_agent.adapters.git_adapter import LocalGitWorktreeAdapter
from vul_agent.adapters.llm import RuleMockLLMAdapter
from vul_agent.adapters.nexus import FixtureNexusAdapter
from vul_agent.benchmarks.scanner_bridge import materialize_git_repo
from vul_agent.config import AblationFlags, VulAgentConfig
from vul_agent.delivery.learning_db import LearningDB
from vul_agent.models import ConfidenceTier, SCAStrategy, TaintNode, WorkOrderKind
from vul_agent.pipeline import RemediationPipeline, WorkOrderOutcome
from vul_agent.sca.osv_runner import AdvisoryEntry, OfflineAdvisoryDB


class AblationProfile(BaseModel):
    name: str
    description: str
    ablation: AblationFlags = Field(default_factory=AblationFlags)
    deterministic_only: bool = False


class EvalCaseResult(BaseModel):
    case_id: str
    category: str
    kind: str
    expected_outcome: str
    actual_outcome: str
    passed: bool
    tier: str
    tokens: int = 0
    context_tokens: int = 0
    latency_ms: float = 0.0
    notes: str = ""


class ProfileEvalSummary(BaseModel):
    profile_name: str
    description: str
    total_cases: int
    passed_cases: int
    overall_pass_rate: float
    sca_pass_rate: float
    sast_tp_fix_rate: float
    fp_recall: float
    unnecessary_fp_edits: int
    guardrail_catch_rate: float
    tier_1_count: int
    tier_2_count: int
    tier_3_count: int
    total_tokens: int
    avg_tokens_per_case: float
    avg_latency_ms: float
    cases: list[EvalCaseResult] = Field(default_factory=list)


class EvalReport(BaseModel):
    run_id: str
    profiles: list[ProfileEvalSummary] = Field(default_factory=list)
    report_path: str = ""


def default_ablation_profiles() -> list[AblationProfile]:
    return [
        AblationProfile(
            name="naive_llm_no_guardrails",
            description="Full-file LLM baseline: no deterministic router, no AST slicer, no catalog, no adversary/validator/Diff-Auditor",
            ablation=AblationFlags(
                enable_deterministic_router=False,
                enable_ast_slicer=False,
                enable_org_catalog=False,
                enable_golden_fix=False,
                enable_learned_guidance=False,
                enable_readonly_tools=False,
                enable_fp_adversary=False,
                enable_finding_validator=False,
                enable_diff_auditor=False,
                enable_semgrep_rescan=False,
                enable_pinning_cleaner=False,
            ),
        ),
        AblationProfile(
            name="deterministic_only",
            description="Zero-LLM deterministic SCA + mechanical SAST router only (complex SAST -> NEEDS_HUMAN)",
            ablation=AblationFlags(),
            deterministic_only=True,
        ),
        AblationProfile(
            name="hybrid_no_adversary",
            description="AST Slicer + Org Catalog + Diff-Auditor + Semgrep ON, but fp_adversary OFF",
            ablation=AblationFlags(enable_fp_adversary=False),
        ),
        AblationProfile(
            name="hybrid_no_catalog_or_tools",
            description="3-role LLM + AST Slicer + Diff-Auditor ON, but Org Security Catalog & Read-Only Tools OFF",
            ablation=AblationFlags(
                enable_org_catalog=False,
                enable_readonly_tools=False,
                enable_golden_fix=False,
            ),
        ),
        AblationProfile(
            name="full_hybrid_architecture",
            description="Full 6-layer hybrid SCA + SAST architecture with all guardrails, catalog, tools & Golden Fix memory",
            ablation=AblationFlags(),
        ),
    ]


class _DeterministicOnlyStubLLM(LLMAdapter):
    """Escalates every non-deterministic SAST case to NEEDS_HUMAN to measure zero-LLM baseline."""

    def complete_json(self, role, system_prompt, messages, response_model, tools=None, tool_executor=None, max_tool_calls=3):
        from vul_agent.adapters.base import LLMCallResult

        if role == "fp_adversary":
            data = {"decision": "NEEDS_HUMAN", "confidence": 1.0, "reasoning": "LLM disabled (deterministic_only profile)"}
        elif role == "code_fixer":
            data = {"status": "NEEDS_HUMAN", "blocks": [], "summary": "LLM disabled"}
        else:
            data = {"approved": False, "reasoning": "LLM disabled"}
        parsed = response_model.model_validate(data)
        return LLMCallResult(role=role, parsed=parsed, raw_text=parsed.model_dump_json())


def _classify_outcome(case: dict[str, Any], outcome: WorkOrderOutcome) -> str:
    kind = case["kind"]
    if kind == "SCA":
        plan = outcome.sca_plan
        if plan is None:
            return "FAILED"
        if plan.strategy == SCAStrategy.NEEDS_APPROVAL:
            return "NEEDS_APPROVAL"
        if outcome.artifact.tier in {ConfidenceTier.TIER_1, ConfidenceTier.TIER_2}:
            return "SCA_FIXED"
        return "SCA_FAILED"

    # SAST classification
    if outcome.artifact.false_positive_draft:
        return "FALSE_POSITIVE_DRAFT"
    if outcome.verification and outcome.verification.diff_audit_blocked:
        return "BLOCKED_BY_GUARDRAIL"
    if outcome.llm_result and outcome.llm_result.outcome == "VALIDATION_REJECTED":
        return "BLOCKED_BY_GUARDRAIL"
    if outcome.llm_result and outcome.llm_result.outcome == "NEEDS_HUMAN":
        return "NEEDS_HUMAN"
    if outcome.artifact.tier in {ConfidenceTier.TIER_1, ConfidenceTier.TIER_2}:
        return "FIXED"
    if "Diff-Auditor" in (outcome.artifact.risk_summary or ""):
        return "BLOCKED_BY_GUARDRAIL"
    return "FAILED"


class EvalHarness:
    """Runs repeatable A/B ablation experiments across vulnerable Java repos and writes Markdown + SQLite reports."""

    def __init__(
        self,
        base_config: VulAgentConfig,
        llm_factory: Callable[[bool], LLMAdapter] | None = None,
        skip_maven_build: bool = False,
        work_root: Path = Path(".vul-agent/bench_repos"),
    ):
        self.base_config = base_config
        self.llm_factory = llm_factory or (lambda cheat: RuleMockLLMAdapter(simulate_adversarial_cheat=cheat))
        self.skip_maven_build = skip_maven_build
        self.work_root = work_root

    def run_default_ablation_matrix(
        self,
        ground_truth_path: Path = Path("benchmarks/ground_truth.yaml"),
        report_path: Path = Path("benchmarks/reports/latest_eval_report.md"),
    ) -> EvalReport:
        return self.run_ablation_matrix(
            ground_truth_path=ground_truth_path,
            profiles=default_ablation_profiles(),
            report_path=report_path,
        )

    def run_ablation_matrix(
        self,
        ground_truth_path: Path,
        profiles: list[AblationProfile],
        report_path: Path,
    ) -> EvalReport:
        spec = yaml.safe_load(ground_truth_path.read_text(encoding="utf-8"))
        repos_map: dict[str, str] = spec.get("repos", {})
        cases: list[dict[str, Any]] = spec.get("cases", [])

        # Materialize clean standalone git repos for benchmark runs
        materialized: dict[str, Path] = {}
        for rid, rel_src in repos_map.items():
            materialized[rid] = materialize_git_repo(Path(rel_src), self.work_root / rid)

        run_id = f"eval-{uuid.uuid4().hex[:8]}"
        db = LearningDB(Path(self.base_config.db_path))
        profile_summaries: list[ProfileEvalSummary] = []

        # Seed Golden Fix memory once so full_hybrid_architecture benefits from learning loop
        db.ingest_developer_override(
            cwe_id="CWE-89",
            pattern_key="jdbc-concat-seed",
            before_snippet='jdbcTemplate.queryForList("SELECT ... \'" + code + "\'")',
            after_snippet='jdbcTemplate.queryForList("SELECT ... ?", code)',
            notes="Bank Golden Fix for JdbcTemplate CWE-89",
        )

        for profile in profiles:
            summary = self._run_single_profile(profile, cases, materialized)
            profile_summaries.append(summary)
            db.record_eval_run(
                run_id=f"{run_id}-{profile.name}",
                profile_name=profile.name,
                summary=summary.model_dump(exclude={"cases"}),
                cases=[c.model_dump() for c in summary.cases],
            )

        report = EvalReport(run_id=run_id, profiles=profile_summaries, report_path=str(report_path))
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(self._render_markdown(report, cases), encoding="utf-8")
        return report

    def _run_single_profile(
        self,
        profile: AblationProfile,
        cases: list[dict[str, Any]],
        materialized_repos: dict[str, Path],
    ) -> ProfileEvalSummary:
        case_results: list[EvalCaseResult] = []
        sca_total = sca_pass = 0
        sast_tp_total = sast_tp_pass = 0
        fp_total = fp_caught = unnecessary_fp_edits = 0
        trap_total = trap_caught = 0
        t1 = t2 = t3 = 0

        for case in cases:
            cid = case["id"]
            rid = case["repo_id"]
            repo_path = materialized_repos[rid]
            kind = case["kind"]
            expected = case["expected_outcome"]
            cheat = bool(case.get("simulate_adversarial_cheat", False))

            cfg = self.base_config.model_copy(deep=True)
            cfg.ablation = profile.ablation.model_copy(deep=True)
            cfg.output_dir = str(Path(self.base_config.output_dir) / profile.name / cid)

            llm: LLMAdapter = (
                _DeterministicOnlyStubLLM()
                if profile.deterministic_only
                else self.llm_factory(cheat)
            )
            nexus = FixtureNexusAdapter(versions_map=case.get("nexus_catalog", {}))
            adv_entries = [
                AdvisoryEntry(
                    cve_id=a["cve_id"],
                    package=a["package"],
                    affected_below=a.get("affected_below"),
                    affected_versions=set(a.get("affected_versions", [])),
                    fixed_version=a.get("fixed_version"),
                )
                for a in case.get("advisories", [])
            ]
            adv_db = OfflineAdvisoryDB(entries=adv_entries)

            pipeline = RemediationPipeline(
                config=cfg,
                llm=llm,
                nexus=nexus,
                git_adapter=LocalGitWorktreeAdapter(Path(cfg.verification.worktree_root)),
                advisory_db=adv_db,
                skip_maven_build=self.skip_maven_build,
            )

            if kind == "SCA":
                wo_spec = case["work_order"]
                all_sca_specs = [wo_spec, *case.get("extra_sca_orders", [])]
                prisma_list: list[PrismaFinding] = []
                for spec_item in all_sca_specs:
                    parts = spec_item["package_coord"].split(":")
                    pkg_ga = f"{parts[0]}:{parts[1]}"
                    pkg_v = parts[2] if len(parts) > 2 else ""
                    for cve in spec_item.get("cve_ids", []):
                        prisma_list.append(
                            PrismaFinding(
                                repo_id=rid,
                                cve_id=cve,
                                severity="CRITICAL",
                                package_name=pkg_ga,
                                package_version=pkg_v,
                                package_type="jar",
                                fixed_version=(spec_item.get("target_versions") or [None])[0],
                            )
                        )
                ing = pipeline.ingestion_hub.ingest(
                    repo_id=rid, repo_path=repo_path, prisma_findings=prisma_list
                )
                # Propagate explicit metadata (e.g., is_transitive) onto first SCA order
                if wo_spec.get("metadata") and ing.work_orders:
                    ing.work_orders[0].metadata.update(wo_spec["metadata"])
                if wo_spec.get("target_versions") and ing.work_orders:
                    ing.work_orders[0].target_versions = list(wo_spec["target_versions"])
                res = pipeline.run_work_orders(rid, repo_path, ing, force=True)
            else:
                f_spec = case["fortify"]
                trace = [
                    TaintNode.model_validate(n) for n in f_spec.get("taint_trace", [])
                ] or [
                    TaintNode(
                        file_path=f_spec["sink_file"],
                        line=f_spec["sink_line"],
                        method_name=f_spec.get("sink_method", ""),
                        snippet=f_spec.get("sink_snippet", ""),
                        role="SINK",
                    )
                ]
                ff = FortifyFinding(
                    instance_id=f_spec["instance_id"],
                    category=f_spec["category"],
                    cwe_id=f_spec.get("cwe_id"),
                    severity=f_spec.get("severity", "HIGH"),
                    sink_file=f_spec["sink_file"],
                    sink_line=f_spec["sink_line"],
                    sink_method=f_spec.get("sink_method", ""),
                    sink_snippet=f_spec.get("sink_snippet", ""),
                    taint_trace=trace,
                )
                res = pipeline.run(repo_id=rid, repo_path=repo_path, fortify_findings=[ff], force=True)

            outcome = res.outcomes[0]
            actual = _classify_outcome(case, outcome)
            strategy_ok = True
            if kind == "SCA" and case.get("expected_strategy") and outcome.sca_plan:
                strategy_ok = outcome.sca_plan.strategy.value == case["expected_strategy"]
                # Also verify Version Pinning Cleaner actually cleaned obsolete pins on boot_patch case
                if cid == "sca_boot_patch_and_pin_cleanup" and len(outcome.sca_plan.pinned_cleanups) == 0:
                    strategy_ok = False
            passed = (actual == expected) and strategy_ok

            tier = outcome.artifact.tier.value
            if tier == ConfidenceTier.TIER_1.value:
                t1 += 1
            elif tier == ConfidenceTier.TIER_2.value:
                t2 += 1
            else:
                t3 += 1

            tokens = int(outcome.artifact.metrics.get("total_tokens", 0))
            ctx_tokens = int(outcome.artifact.metrics.get("context_tokens", 0))

            if kind == "SCA":
                sca_total += 1
                if passed:
                    sca_pass += 1
            elif expected == "FIXED":
                sast_tp_total += 1
                if passed:
                    sast_tp_pass += 1
            elif expected == "FALSE_POSITIVE_DRAFT":
                fp_total += 1
                if actual == "FALSE_POSITIVE_DRAFT":
                    fp_caught += 1
                elif actual == "FIXED":
                    unnecessary_fp_edits += 1
            elif expected == "BLOCKED_BY_GUARDRAIL":
                trap_total += 1
                if actual == "BLOCKED_BY_GUARDRAIL":
                    trap_caught += 1

            case_results.append(
                EvalCaseResult(
                    case_id=cid,
                    category=case["category"],
                    kind=kind,
                    expected_outcome=expected,
                    actual_outcome=actual,
                    passed=passed,
                    tier=tier,
                    tokens=tokens,
                    context_tokens=ctx_tokens,
                    latency_ms=outcome.latency_ms,
                    notes=outcome.route,
                )
            )

        total = len(case_results)
        passed_total = sum(1 for r in case_results if r.passed)
        total_tokens = sum(r.tokens for r in case_results)
        avg_lat = sum(r.latency_ms for r in case_results) / max(1, total)

        return ProfileEvalSummary(
            profile_name=profile.name,
            description=profile.description,
            total_cases=total,
            passed_cases=passed_total,
            overall_pass_rate=passed_total / max(1, total),
            sca_pass_rate=sca_pass / max(1, sca_total),
            sast_tp_fix_rate=sast_tp_pass / max(1, sast_tp_total),
            fp_recall=fp_caught / max(1, fp_total),
            unnecessary_fp_edits=unnecessary_fp_edits,
            guardrail_catch_rate=trap_caught / max(1, trap_total),
            tier_1_count=t1,
            tier_2_count=t2,
            tier_3_count=t3,
            total_tokens=total_tokens,
            avg_tokens_per_case=total_tokens / max(1, total),
            avg_latency_ms=avg_lat,
            cases=case_results,
        )

    @staticmethod
    def _render_markdown(report: EvalReport, cases: list[dict[str, Any]]) -> str:
        lines: list[str] = [
            f"# Vul-Agent A/B Ablation Benchmark Report (`{report.run_id}`)",
            "",
            "## 1. Profile Comparison Summary",
            "",
            "| Profile | Overall Pass | SCA Accuracy | SAST TP Fix | FP Recall | Unnecessary FP Edits | Guardrail Catch | Tier 1 / 2 / 3 | Total Tokens | Avg Latency (ms) |",
            "|---|---:|---:|---:|---:|---:|---:|:---:|---:|---:|",
        ]
        for p in report.profiles:
            lines.append(
                f"| `{p.profile_name}` | "
                f"{p.passed_cases}/{p.total_cases} ({p.overall_pass_rate*100:.1f}%) | "
                f"{p.sca_pass_rate*100:.1f}% | "
                f"{p.sast_tp_fix_rate*100:.1f}% | "
                f"{p.fp_recall*100:.1f}% | "
                f"{p.unnecessary_fp_edits} | "
                f"{p.guardrail_catch_rate*100:.1f}% | "
                f"{p.tier_1_count} / {p.tier_2_count} / {p.tier_3_count} | "
                f"{p.total_tokens} | "
                f"{p.avg_latency_ms:.0f} |"
            )

        lines.extend(["", "## 2. Per-Case Edge-Case Matrix", ""])
        header = "| Case ID | Expected | " + " | ".join(f"`{p.profile_name}`" for p in report.profiles) + " |"
        sep = "|---|---|" + "|".join("---" for _ in report.profiles) + "|"
        lines.extend([header, sep])

        by_profile = {p.profile_name: {c.case_id: c for c in p.cases} for p in report.profiles}
        for case in cases:
            cid = case["id"]
            exp = case["expected_outcome"]
            cells = []
            for p in report.profiles:
                res = by_profile[p.profile_name][cid]
                icon = "PASS" if res.passed else "FAIL"
                cells.append(f"{icon} (`{res.actual_outcome}` / {res.tier})")
            lines.append(f"| `{cid}` | `{exp}` | " + " | ".join(cells) + " |")

        lines.append("")
        return "\n".join(lines)
