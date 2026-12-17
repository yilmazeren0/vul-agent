from __future__ import annotations

from pathlib import Path

from vul_agent.adapters.llm import RuleMockLLMAdapter
from vul_agent.benchmarks.eval_harness import AblationProfile, EvalHarness
from vul_agent.config import AblationFlags, VulAgentConfig


def test_eval_harness_compares_ablation_profiles_and_detects_fp_and_guardrail_deltas(tmp_path: Path):
    cfg = VulAgentConfig(
        db_path=str(tmp_path / "eval.sqlite"),
        output_dir=str(tmp_path / "deliveries"),
    )
    cfg.verification.worktree_root = str(tmp_path / ".wt")

    profiles = [
        AblationProfile(
            name="naive_llm_no_guardrails",
            description="Full-file LLM, no deterministic router, no adversary, no validator, no diff-auditor",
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
            name="full_hybrid_architecture",
            description="Complete 6-layer hybrid SCA+SAST architecture with all guardrails",
            ablation=AblationFlags(),
        ),
    ]

    harness = EvalHarness(
        base_config=cfg,
        llm_factory=lambda cheat: RuleMockLLMAdapter(simulate_adversarial_cheat=cheat),
        skip_maven_build=True,  # Fast unit test; full real-Maven run happens in benchmark execution
        work_root=tmp_path / "bench_repos",
    )
    report_file = tmp_path / "eval_report.md"
    report = harness.run_ablation_matrix(
        ground_truth_path=Path("benchmarks/ground_truth.yaml"),
        profiles=profiles,
        report_path=report_file,
    )

    assert report_file.exists()
    assert len(report.profiles) == 2

    naive = next(p for p in report.profiles if p.profile_name == "naive_llm_no_guardrails")
    full = next(p for p in report.profiles if p.profile_name == "full_hybrid_architecture")

    # Full hybrid architecture MUST strictly outperform naive baseline on overall pass rate, FP accuracy, and cheat blocking!
    assert full.overall_pass_rate > naive.overall_pass_rate
    assert full.fp_recall > naive.fp_recall
    assert full.guardrail_catch_rate == 1.0
    assert naive.guardrail_catch_rate == 0.0
    assert full.overall_pass_rate >= 0.90
    md = report_file.read_text(encoding="utf-8")
    assert "full_hybrid_architecture" in md
    assert "naive_llm_no_guardrails" in md
