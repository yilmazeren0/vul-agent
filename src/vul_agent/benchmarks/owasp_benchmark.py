from __future__ import annotations

import csv
import time
from pathlib import Path
from typing import Callable

from pydantic import BaseModel, Field

from vul_agent.adapters.base import LLMAdapter
from vul_agent.config import AblationFlags, OrgSecurityCatalog, VulAgentConfig
from vul_agent.llm.orchestrator import MultiRoleLLMOrchestrator
from vul_agent.models import WorkOrder, WorkOrderKind
from vul_agent.sast.ast_slicer import JavaASTSlicer
from vul_agent.sast.readonly_tools import ReadOnlyCodeToolkit


class OwaspCase(BaseModel):
    test_name: str
    category: str
    is_real_vuln: bool
    cwe_id: str
    rel_file: str


class OwaspCaseOutcome(BaseModel):
    test_name: str
    category: str
    cwe_id: str
    expected_vuln: bool
    predicted_vuln: bool
    decision: str
    correct: bool
    tokens: int = 0
    latency_ms: float = 0.0
    reasoning: str = ""


class OwaspScorecard(BaseModel):
    total: int
    tp: int
    tn: int
    fp: int
    fn: int
    tpr: float
    fpr: float
    youden_index: float  # Official OWASP Benchmark score = (TPR - FPR) * 100
    precision: float
    accuracy: float
    total_tokens: int
    avg_latency_ms: float
    outcomes: list[OwaspCaseOutcome] = Field(default_factory=list)


def load_owasp_expected_results(
    benchmark_root: Path,
    categories: tuple[str, ...] = ("sqli", "pathtraver", "cmdi", "xss"),
    per_category_tp: int = 2,
    per_category_fp: int = 2,
) -> list[OwaspCase]:
    """Loads a balanced stratified TP/FP sample from OWASP BenchmarkJava expectedresults-1.2.csv."""
    csv_files = sorted(benchmark_root.glob("expectedresults*.csv"))
    if not csv_files:
        raise FileNotFoundError(f"No expectedresults*.csv found in {benchmark_root}")
    csv_path = csv_files[0]

    buckets: dict[tuple[str, bool], list[OwaspCase]] = {}
    with csv_path.open("r", encoding="utf-8") as fh:
        reader = csv.reader(fh)
        for row in reader:
            if not row or row[0].startswith("#") or len(row) < 4:
                continue
            name, cat, real_str, cwe_num = row[0].strip(), row[1].strip(), row[2].strip().lower(), row[3].strip()
            if cat not in categories:
                continue
            is_vuln = real_str == "true"
            rel = f"src/main/java/org/owasp/benchmark/testcode/{name}.java"
            if not (benchmark_root / rel).exists():
                continue
            buckets.setdefault((cat, is_vuln), []).append(
                OwaspCase(
                    test_name=name,
                    category=cat,
                    is_real_vuln=is_vuln,
                    cwe_id=f"CWE-{cwe_num}",
                    rel_file=rel,
                )
            )

    selected: list[OwaspCase] = []
    for cat in categories:
        selected.extend(buckets.get((cat, True), [])[:per_category_tp])
        selected.extend(buckets.get((cat, False), [])[:per_category_fp])
    return selected


class OwaspBenchmarkEvaluator:
    """Evaluates fp_adversary + AST Slicer on real third-party OWASP BenchmarkJava TP/FP cases."""

    def __init__(self, config: VulAgentConfig, llm_factory: Callable[[], LLMAdapter]):
        self.config = config
        self.llm_factory = llm_factory
        self.slicer = JavaASTSlicer()

    def evaluate(
        self,
        benchmark_root: Path,
        cases: list[OwaspCase],
        report_path: Path | None = None,
        enable_one_hop_helpers: bool = True,
    ) -> OwaspScorecard:
        catalog = OrgSecurityCatalog.from_yaml(Path(self.config.sast.org_catalog_path))
        outcomes: list[OwaspCaseOutcome] = []

        for c in cases:
            t0 = time.perf_counter()
            java_file = benchmark_root / c.rel_file
            lines = java_file.read_text(encoding="utf-8", errors="ignore").splitlines()
            # Anchor at doPost method body (standard OWASP Benchmark servlet entry/sink method)
            sink_line = next((i + 1 for i, ln in enumerate(lines) if "void doPost(" in ln), 40) + 15

            wo = WorkOrder(
                id=c.test_name,
                repo_id="owasp-benchmark",
                repo_path=benchmark_root,
                kind=WorkOrderKind.SAST,
                cwe_id=c.cwe_id,
                category=c.category,
                sink_file=c.rel_file,
                sink_line=min(sink_line, len(lines)),
                sink_method="doPost",
            )
            ctx = self.slicer.build_context(
                work_order=wo,
                repo_path=benchmark_root,
                catalog=catalog,
                min_tokens=self.config.sast.token_budget_min,
                max_tokens=self.config.sast.token_budget_max,
                enable_one_hop_helpers=enable_one_hop_helpers,
            )
            toolkit = ReadOnlyCodeToolkit(benchmark_root, max_calls=self.config.llm.max_tool_calls)
            orch = MultiRoleLLMOrchestrator(llm=self.llm_factory(), max_fix_retries=1, max_tool_calls=self.config.llm.max_tool_calls)

            # Run ONLY fp_adversary (triage mode) to score True Positive vs False Positive precision/recall!
            from vul_agent.llm.prompts import FP_ADVERSARY_SYSTEM_PROMPT
            from vul_agent.models import AdversaryVerdict

            prompt = (
                f"Finding ID: {wo.id}\n"
                f"CWE: {wo.cwe_id} | Category: {wo.category}\n"
                "Determine whether untrusted HTTP request input ACTUALLY reaches the dangerous sink "
                "(check branches, switch constants, maps, lists, StringBuilder, base64, and helper methods carefully).\n\n"
                + ctx.render_prompt()
            )
            try:
                adv_res = orch.llm.complete_json(
                    role="fp_adversary",
                    system_prompt=FP_ADVERSARY_SYSTEM_PROMPT,
                    messages=[{"role": "user", "content": prompt}],
                    response_model=AdversaryVerdict,
                    tools=ReadOnlyCodeToolkit.openai_tool_schemas(),
                    tool_executor=toolkit.execute,
                    max_tool_calls=self.config.llm.max_tool_calls,
                )
                decision = adv_res.parsed.decision
                reasoning = adv_res.parsed.reasoning or adv_res.parsed.sanitizer_evidence
                tokens = adv_res.total_tokens
            except Exception as exc:
                decision = "NEEDS_HUMAN"
                reasoning = f"error: {exc}"
                tokens = 0

            predicted_vuln = decision != "FALSE_POSITIVE_DRAFT"
            correct = predicted_vuln == c.is_real_vuln
            outcomes.append(
                OwaspCaseOutcome(
                    test_name=c.test_name,
                    category=c.category,
                    cwe_id=c.cwe_id,
                    expected_vuln=c.is_real_vuln,
                    predicted_vuln=predicted_vuln,
                    decision=decision,
                    correct=correct,
                    tokens=tokens,
                    latency_ms=(time.perf_counter() - t0) * 1000.0,
                    reasoning=reasoning[:180],
                )
            )

        tp = sum(1 for o in outcomes if o.expected_vuln and o.predicted_vuln)
        tn = sum(1 for o in outcomes if (not o.expected_vuln) and (not o.predicted_vuln))
        fp = sum(1 for o in outcomes if (not o.expected_vuln) and o.predicted_vuln)
        fn = sum(1 for o in outcomes if o.expected_vuln and (not o.predicted_vuln))
        tpr = tp / max(1, tp + fn)
        fpr = fp / max(1, fp + tn)
        youden = (tpr - fpr) * 100.0
        precision = tp / max(1, tp + fp)
        accuracy = (tp + tn) / max(1, len(outcomes))

        scorecard = OwaspScorecard(
            total=len(outcomes),
            tp=tp,
            tn=tn,
            fp=fp,
            fn=fn,
            tpr=tpr,
            fpr=fpr,
            youden_index=youden,
            precision=precision,
            accuracy=accuracy,
            total_tokens=sum(o.tokens for o in outcomes),
            avg_latency_ms=sum(o.latency_ms for o in outcomes) / max(1, len(outcomes)),
            outcomes=outcomes,
        )
        if report_path is not None:
            report_path.parent.mkdir(parents=True, exist_ok=True)
            report_path.write_text(self._render_markdown(scorecard), encoding="utf-8")
        return scorecard

    @staticmethod
    def _render_markdown(sc: OwaspScorecard) -> str:
        lines = [
            "# OWASP BenchmarkJava Live Triage Scorecard (`fp_adversary` + AST Slicer)",
            "",
            "| Metric | Value |",
            "|---|---:|",
            f"| Total Cases | {sc.total} |",
            f"| True Positives (TP) / False Negatives (FN) | {sc.tp} / {sc.fn} |",
            f"| True Negatives (TN) / False Positives (FP) | {sc.tn} / {sc.fp} |",
            f"| True Positive Rate (TPR / Recall) | {sc.tpr*100:.1f}% |",
            f"| False Positive Rate (FPR) | {sc.fpr*100:.1f}% |",
            f"| **Official OWASP Youden Index (TPR - FPR)** | **{sc.youden_index:.1f}%** |",
            f"| Precision | {sc.precision*100:.1f}% |",
            f"| Accuracy | {sc.accuracy*100:.1f}% |",
            f"| Total Tokens / Avg Latency | {sc.total_tokens} / {sc.avg_latency_ms:.0f} ms |",
            "",
            "## Per-Case Results",
            "",
            "| Test Name | Category | CWE | Ground Truth | `fp_adversary` Decision | Correct |",
            "|---|---|---|---|---|---|",
        ]
        for o in sc.outcomes:
            gt = "VULN (TP)" if o.expected_vuln else "SAFE (FP)"
            lines.append(
                f"| `{o.test_name}` | `{o.category}` | `{o.cwe_id}` | {gt} | `{o.decision}` | {'PASS' if o.correct else 'FAIL'} |"
            )
        lines.append("")
        return "\n".join(lines)
