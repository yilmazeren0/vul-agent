from __future__ import annotations

from pathlib import Path
from typing import Optional

import typer
import uvicorn
from rich.console import Console
from rich.table import Table

from vul_agent.adapters.fortify import FortifyFPRStreamingAdapter, FortifySSCRestAdapter
from vul_agent.adapters.jira import FixtureJiraAdapter, HttpJiraAdapter
from vul_agent.adapters.llm import (
    OpenAICompatibleLLMAdapter,
    RecordReplayLLMAdapter,
    RuleMockLLMAdapter,
)
from vul_agent.adapters.mock_servers import create_mock_enterprise_app
from vul_agent.adapters.nexus import FixtureNexusAdapter, HttpNexusAdapter
from vul_agent.adapters.prisma import PrismaJsonAdapter
from vul_agent.config import VulAgentConfig, load_config
from vul_agent.delivery.learning_db import LearningDB
from vul_agent.pipeline import RemediationPipeline

app = typer.Typer(name="vul-agent", help="Enterprise Hybrid SCA + SAST Vulnerability Remediation CLI")
console = Console()


def _build_llm(cfg: VulAgentConfig, simulate_adversarial_cheat: bool = False):
    if simulate_adversarial_cheat:
        return RuleMockLLMAdapter(simulate_adversarial_cheat=True)
    if cfg.llm.mode == "openai_compatible":
        adapter = OpenAICompatibleLLMAdapter(cfg.llm, cfg.network)
        if cfg.llm.record_file:
            return RecordReplayLLMAdapter(Path(cfg.llm.record_file), delegate=adapter, mode="record")
        return adapter
    if cfg.llm.mode == "record_replay":
        if not cfg.llm.replay_file:
            raise typer.BadParameter("llm.replay_file must be set in record_replay mode")
        return RecordReplayLLMAdapter(Path(cfg.llm.replay_file), delegate=None, mode="replay")
    return RuleMockLLMAdapter(simulate_adversarial_cheat=False)


@app.command()
def run(
    repo_path: Path = typer.Argument(..., help="Target Java/Spring Boot git repository"),
    repo_id: str = typer.Option(..., "--repo-id", help="Repository identifier"),
    config_path: Path = typer.Option(Path("configs/local_default.yaml"), "--config", "-c"),
    prisma_json: Optional[Path] = typer.Option(None, "--prisma-json"),
    fortify_fpr: Optional[Path] = typer.Option(None, "--fortify-fpr"),
    fortify_pv_id: Optional[str] = typer.Option(None, "--fortify-pv-id"),
    jira_fixtures: Optional[Path] = typer.Option(None, "--jira-fixtures"),
    nexus_fixtures: Optional[Path] = typer.Option(None, "--nexus-fixtures"),
    force: bool = typer.Option(False, "--force", help="Ignore SQLite idempotency lock"),
) -> None:
    """Execute the 6-layer hybrid SCA + SAST remediation pipeline on a repository."""
    cfg = load_config(config_path)

    jira = (
        HttpJiraAdapter(cfg.adapters.jira_base_url, token_env=cfg.adapters.jira_token_env, network=cfg.network)
        if cfg.adapters.jira_mode == "http"
        else FixtureJiraAdapter(jira_fixtures or Path(cfg.adapters.jira_fixtures_path or "nonexistent.json"))
    )
    nexus = (
        HttpNexusAdapter(cfg.adapters.nexus_base_url, cfg.adapters.nexus_repo_name, network=cfg.network)
        if cfg.adapters.nexus_mode == "http"
        else FixtureNexusAdapter(nexus_fixtures or (Path(cfg.adapters.nexus_fixtures_path) if cfg.adapters.nexus_fixtures_path else None))
    )

    prisma_findings, filtered_os = ([], 0)
    if prisma_json and prisma_json.exists():
        prisma_findings, filtered_os = PrismaJsonAdapter().load_findings(prisma_json)

    fortify_findings = []
    if cfg.adapters.fortify_mode == "ssc_rest" and fortify_pv_id:
        fortify_findings = FortifySSCRestAdapter(
            cfg.adapters.fortify_ssc_url, token_env=cfg.adapters.fortify_token_env, network=cfg.network
        ).fetch_findings(fortify_pv_id)
    elif fortify_fpr and fortify_fpr.exists():
        fortify_findings = FortifyFPRStreamingAdapter().fetch_findings(fortify_fpr)

    from vul_agent.sca.osv_runner import OfflineAdvisoryDB, OSVScannerRunner

    advisory_db = OfflineAdvisoryDB()
    osv_runner = OSVScannerRunner(osv_cmd=cfg.verification.osv_scanner_cmd)
    if osv_runner.is_available() and (repo_path / "pom.xml").exists():
        advisory_db = osv_runner.to_advisory_db(
            osv_runner.scan_repo(repo_path, offline=cfg.verification.maven_offline)
        )

    pipeline = RemediationPipeline(
        config=cfg, llm=_build_llm(cfg), nexus=nexus, advisory_db=advisory_db
    )
    result = pipeline.run(
        repo_id=repo_id,
        repo_path=repo_path,
        jira_tickets=jira.fetch_tickets(repo_id=repo_id),
        prisma_findings=prisma_findings,
        filtered_os_count=filtered_os,
        fortify_findings=fortify_findings,
        force=force,
    )

    table = Table(title=f"Vul-Agent Remediation Summary ({repo_id})")
    table.add_column("Work Order")
    table.add_column("Route")
    table.add_column("Tier")
    table.add_column("Delivery")
    for o in result.outcomes:
        table.add_row(o.work_order.id, o.route, o.artifact.tier.value, o.delivery_path)
    console.print(table)


@app.command("learn-override")
def learn_override(
    cwe_id: str = typer.Option(..., "--cwe"),
    pattern_key: str = typer.Option(..., "--pattern"),
    before: str = typer.Option(..., "--before"),
    after: str = typer.Option(..., "--after"),
    notes: str = typer.Option("", "--notes"),
    db_path: Path = typer.Option(Path(".vul-agent/learning.sqlite"), "--db"),
) -> None:
    """Ingest a developer's pre-merge manual fix into the SQLite Golden Fix memory."""
    rec = LearningDB(db_path).ingest_developer_override(cwe_id, pattern_key, before, after, notes)
    console.print(
        f"Recorded Golden Fix #{rec.id} for {rec.cwe_id} (occurrences={rec.occurrences}, "
        f"openrewrite_candidate={rec.openrewrite_recipe_candidate})"
    )


@app.command("learn-guidance")
def learn_guidance(
    cwe_id: str = typer.Option(..., "--cwe"),
    rule: str = typer.Option(..., "--rule"),
    db_path: Path = typer.Option(Path(".vul-agent/learning.sqlite"), "--db"),
) -> None:
    """Record a learned review/FP guidance rule into SQLite memory."""
    LearningDB(db_path).record_learned_guidance(cwe_id, rule)
    console.print(f"Recorded learned guidance for {cwe_id.upper()}: {rule}")


@app.command("mock-server")
def mock_server(
    fixtures_dir: Path = typer.Argument(..., help="Directory containing jira.json, nexus.json, fortify_ssc.json"),
    host: str = typer.Option("127.0.0.1", "--host"),
    port: int = typer.Option(8787, "--port"),
) -> None:
    """Start local HTTP mock server emulating Jira, Fortify SSC /ssc/api/v1, and Nexus 3."""
    fastapi_app = create_mock_enterprise_app(fixtures_dir)
    uvicorn.run(fastapi_app, host=host, port=port)


@app.command("scan-bridge")
def scan_bridge_cmd(
    repo_path: Path = typer.Argument(..., help="Target Java/Spring Boot repository to scan"),
    output_dir: Path = typer.Argument(..., help="Directory to write Prisma JSON, Fortify FPR/SSC & Jira fixtures"),
    repo_id: Optional[str] = typer.Option(None, "--repo-id"),
) -> None:
    """Run local OSV-Scanner + Semgrep and emit authentic Prisma Cloud JSON & Fortify FPR/SSC payloads."""
    from vul_agent.benchmarks.scanner_bridge import ScannerBridge

    out = ScannerBridge().scan_repo(repo_path=repo_path, output_dir=output_dir, repo_id=repo_id)
    console.print(
        f"Scanner Bridge completed for {out.repo_id}: "
        f"SCA findings={out.sca_count} (+{out.injected_os_noise_count} OS noise), "
        f"SAST findings={out.sast_count}\n"
        f"  Prisma JSON : {out.prisma_json_path}\n"
        f"  Fortify FPR : {out.fortify_fpr_path}\n"
        f"  Fortify SSC : {out.fortify_ssc_path}\n"
        f"  Jira Tickets: {out.jira_json_path}"
    )


@app.command("eval")
def eval_cmd(
    ground_truth: Path = typer.Option(Path("benchmarks/ground_truth.yaml"), "--ground-truth"),
    config_path: Path = typer.Option(Path("configs/local_default.yaml"), "--config", "-c"),
    report_path: Path = typer.Option(Path("benchmarks/reports/latest_eval_report.md"), "--report"),
    skip_maven: bool = typer.Option(False, "--skip-maven"),
) -> None:
    """Run the A/B ablation evaluation matrix and write comparative metrics report."""
    from vul_agent.benchmarks.eval_harness import EvalHarness

    cfg = load_config(config_path)
    harness = EvalHarness(
        base_config=cfg,
        llm_factory=lambda cheat: _build_llm(cfg, simulate_adversarial_cheat=cheat),
        skip_maven_build=skip_maven,
    )
    report = harness.run_default_ablation_matrix(ground_truth_path=ground_truth, report_path=report_path)
    console.print(f"Eval report written to {report_path} ({len(report.profiles)} ablation profiles).")


@app.command("eval-owasp")
def eval_owasp_cmd(
    benchmark_root: Path = typer.Option(Path("benchmarks/oss_repos/owasp-benchmark"), "--benchmark-root"),
    config_path: Path = typer.Option(Path("configs/local_live_llm.yaml"), "--config", "-c"),
    report_path: Path = typer.Option(Path("benchmarks/reports/owasp_benchmark_report.md"), "--report"),
    per_category: int = typer.Option(2, "--per-category", help="TP and FP count per CWE category"),
) -> None:
    """Evaluate fp_adversary + AST Slicer on real OWASP BenchmarkJava TP/FP ground truth (Youden Index)."""
    from vul_agent.benchmarks.owasp_benchmark import (
        OwaspBenchmarkEvaluator,
        load_owasp_expected_results,
    )

    cfg = load_config(config_path)
    cases = load_owasp_expected_results(
        benchmark_root, per_category_tp=per_category, per_category_fp=per_category
    )
    evaluator = OwaspBenchmarkEvaluator(config=cfg, llm_factory=lambda: _build_llm(cfg))
    sc = evaluator.evaluate(benchmark_root=benchmark_root, cases=cases, report_path=report_path)
    console.print(
        f"OWASP BenchmarkJava ({sc.total} cases): TPR={sc.tpr*100:.1f}%, FPR={sc.fpr*100:.1f}%, "
        f"Youden Index={sc.youden_index:.1f}%, Accuracy={sc.accuracy*100:.1f}% -> {report_path}"
    )
