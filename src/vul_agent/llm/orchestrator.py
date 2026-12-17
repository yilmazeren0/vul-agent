from __future__ import annotations

import hashlib
import re
from typing import Callable, Literal

import httpx
from pydantic import BaseModel, Field

from vul_agent.adapters.base import LLMAdapter
from vul_agent.config import AblationFlags
from vul_agent.llm.prompts import (
    CODE_FIXER_SYSTEM_PROMPT,
    FINDING_VALIDATOR_SYSTEM_PROMPT,
    FP_ADVERSARY_SYSTEM_PROMPT,
)
from vul_agent.models import (
    ASTContextSlice,
    AdversaryVerdict,
    FixProposal,
    ValidatorVerdict,
    WorkOrder,
)
from vul_agent.sast.readonly_tools import ReadOnlyCodeToolkit


class VerifyStepOutput(BaseModel):
    ok: bool
    patched_slice_code: str = ""
    error_summary: str = ""


class LLMOrchestrationResult(BaseModel):
    outcome: Literal[
        "FALSE_POSITIVE_DRAFT",
        "NEEDS_HUMAN",
        "PATCHED_VALIDATED",
        "PATCHED_UNVALIDATED",
        "VALIDATION_REJECTED",
        "VERIFICATION_FAILED",
    ]
    adversary_verdict: AdversaryVerdict | None = None
    fix_proposal: FixProposal | None = None
    validator_verdict: ValidatorVerdict | None = None
    retry_count: int = 0
    circuit_breaker_tripped: bool = False
    llm_calls: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    tool_calls: int = 0
    latency_ms: float = 0.0
    notes: str = ""


def _error_fingerprint(error_summary: str) -> str:
    # Normalize line numbers / temp paths so identical semantic build failures hash identically
    norm = re.sub(r"\d+", "#", (error_summary or "").strip().lower())
    norm = re.sub(r"\s+", " ", norm)
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()[:16]


class MultiRoleLLMOrchestrator:
    """
    Layer 4: Coordinates 3 strictly isolated LLM sessions (fp_adversary, code_fixer, finding_validator)
    against a remote OpenAI-compatible endpoint (e.g. Qwen 3.8 27B) to eliminate confirmation bias.
    """

    def __init__(self, llm: LLMAdapter, max_fix_retries: int = 3, max_tool_calls: int = 3):
        self.llm = llm
        self.max_fix_retries = max(1, max_fix_retries)
        self.max_tool_calls = max_tool_calls

    def run_sast_session(
        self,
        work_order: WorkOrder,
        context_slice: ASTContextSlice,
        toolkit: ReadOnlyCodeToolkit | None,
        verify_callback: Callable[[FixProposal, int], VerifyStepOutput] | None,
        ablation: AblationFlags | None = None,
    ) -> LLMOrchestrationResult:
        flags = ablation or AblationFlags()
        stats = {
            "llm_calls": 0,
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "total_tokens": 0,
            "tool_calls": 0,
            "latency_ms": 0.0,
        }

        def _record(res) -> None:
            stats["llm_calls"] += 1
            stats["prompt_tokens"] += res.prompt_tokens
            stats["completion_tokens"] += res.completion_tokens
            stats["total_tokens"] += res.total_tokens
            stats["tool_calls"] += res.tool_calls_made
            stats["latency_ms"] += res.latency_ms

        def _fresh_toolkit() -> tuple[list[dict] | None, Callable | None]:
            if toolkit is None or not flags.enable_readonly_tools:
                return None, None
            # Each isolated role gets its own independent tool call quota!
            role_tk = ReadOnlyCodeToolkit(repo_path=toolkit.repo_path, max_calls=toolkit.max_calls)
            return ReadOnlyCodeToolkit.openai_tool_schemas(), role_tk.execute

        rendered_context = context_slice.render_prompt()
        finding_header = (
            f"Finding ID: {work_order.id}\n"
            f"CWE: {work_order.cwe_id or 'UNKNOWN'} | Category: {work_order.category}\n"
            f"Severity: {work_order.severity}\n\n"
        )

        # --- ISOLATED SESSION 1: fp_adversary ---
        adversary_verdict: AdversaryVerdict | None = None
        if flags.enable_fp_adversary:
            adv_tools, adv_exec = _fresh_toolkit()
            try:
                adv_res = self.llm.complete_json(
                    role="fp_adversary",
                    system_prompt=FP_ADVERSARY_SYSTEM_PROMPT,
                    messages=[{"role": "user", "content": finding_header + rendered_context}],
                    response_model=AdversaryVerdict,
                    tools=adv_tools,
                    tool_executor=adv_exec,
                    max_tool_calls=self.max_tool_calls,
                )
            except (ValueError, RuntimeError, httpx.HTTPError) as exc:
                return LLMOrchestrationResult(
                    outcome="NEEDS_HUMAN",
                    notes=f"LLM error during fp_adversary: {exc}",
                    **stats,
                )
            _record(adv_res)
            adversary_verdict = adv_res.parsed

            if adversary_verdict.decision == "FALSE_POSITIVE_DRAFT":
                return LLMOrchestrationResult(
                    outcome="FALSE_POSITIVE_DRAFT",
                    adversary_verdict=adversary_verdict,
                    notes=adversary_verdict.sanitizer_evidence or adversary_verdict.reasoning,
                    **stats,
                )
            if adversary_verdict.decision == "NEEDS_HUMAN":
                return LLMOrchestrationResult(
                    outcome="NEEDS_HUMAN",
                    adversary_verdict=adversary_verdict,
                    notes=adversary_verdict.reasoning,
                    **stats,
                )

        # --- ISOLATED SESSION 2: code_fixer (fresh context, bounded retry loop + circuit breaker) ---
        fixer_messages: list[dict[str, str]] = [
            {
                "role": "user",
                "content": (
                    finding_header
                    + rendered_context
                    + "\n\nProduce minimal exact-match JSON SEARCH/REPLACE blocks to remediate this finding."
                ),
            }
        ]
        last_proposal: FixProposal | None = None
        last_verify = VerifyStepOutput(ok=False)
        last_err_fp: str | None = None
        consecutive_same_err = 0
        retry_count = 0
        fix_tools, fix_exec = _fresh_toolkit()

        for attempt in range(1, self.max_fix_retries + 1):
            retry_count = attempt
            try:
                fix_res = self.llm.complete_json(
                    role="code_fixer",
                    system_prompt=CODE_FIXER_SYSTEM_PROMPT,
                    messages=list(fixer_messages),
                    response_model=FixProposal,
                    tools=fix_tools,
                    tool_executor=fix_exec,
                    max_tool_calls=self.max_tool_calls,
                )
            except (ValueError, RuntimeError, httpx.HTTPError) as exc:
                return LLMOrchestrationResult(
                    outcome="NEEDS_HUMAN",
                    adversary_verdict=adversary_verdict,
                    fix_proposal=last_proposal,
                    retry_count=retry_count,
                    notes=f"LLM error during code_fixer attempt {attempt}: {exc}",
                    **stats,
                )
            _record(fix_res)
            last_proposal = fix_res.parsed

            if last_proposal.status == "NEEDS_HUMAN" or not last_proposal.blocks:
                return LLMOrchestrationResult(
                    outcome="NEEDS_HUMAN",
                    adversary_verdict=adversary_verdict,
                    fix_proposal=last_proposal,
                    retry_count=retry_count,
                    notes=last_proposal.notes or last_proposal.summary or "code_fixer escalated to NEEDS_HUMAN",
                    **stats,
                )

            if verify_callback is None:
                last_verify = VerifyStepOutput(ok=True, patched_slice_code=last_proposal.blocks[0].replace)
                break

            last_verify = verify_callback(last_proposal, attempt)
            if last_verify.ok:
                break

            # Circuit breaker: abort immediately if the same error fingerprint repeats consecutively
            err_fp = _error_fingerprint(last_verify.error_summary)
            if err_fp == last_err_fp:
                consecutive_same_err += 1
            else:
                last_err_fp = err_fp
                consecutive_same_err = 1

            if consecutive_same_err >= 2:
                return LLMOrchestrationResult(
                    outcome="NEEDS_HUMAN",
                    adversary_verdict=adversary_verdict,
                    fix_proposal=last_proposal,
                    retry_count=retry_count,
                    circuit_breaker_tripped=True,
                    notes=f"Circuit breaker tripped: repeated identical verification error: {last_verify.error_summary[:300]}",
                    **stats,
                )

            # Feed back ONLY concise verification error summary for the next retry turn
            fixer_messages.append({"role": "assistant", "content": last_proposal.model_dump_json()})
            fixer_messages.append(
                {
                    "role": "user",
                    "content": (
                        f"Verification failed on attempt {attempt}. Error summary:\n"
                        f"{last_verify.error_summary[:1200]}\n\n"
                        "Return corrected exact-match JSON SEARCH/REPLACE blocks or status NEEDS_HUMAN."
                    ),
                }
            )

        if not last_verify.ok:
            return LLMOrchestrationResult(
                outcome="VERIFICATION_FAILED",
                adversary_verdict=adversary_verdict,
                fix_proposal=last_proposal,
                retry_count=retry_count,
                notes=last_verify.error_summary[:500],
                **stats,
            )

        # --- ISOLATED SESSION 3: finding_validator (brand-new clean context!) ---
        if not flags.enable_finding_validator:
            return LLMOrchestrationResult(
                outcome="PATCHED_UNVALIDATED",
                adversary_verdict=adversary_verdict,
                fix_proposal=last_proposal,
                retry_count=retry_count,
                **stats,
            )

        catalog_block = (
            f"\n\n### Approved Org Security Catalog\n{context_slice.org_catalog_prompt}"
            if context_slice.org_catalog_prompt
            else ""
        )
        validator_prompt = (
            f"Target Security Requirement: Remediate {work_order.cwe_id or work_order.category} "
            f"at {context_slice.sink_file}:{context_slice.anchored_sink_line}.\n\n"
            f"### BEFORE (Original Sink Method)\n```java\n{context_slice.sink_method_code}\n```\n\n"
            f"### AFTER (Patched Code Slice)\n```java\n{last_verify.patched_slice_code}\n```"
            f"{catalog_block}\n\n"
            "Independently confirm whether the vulnerability is closed without introducing new flaws."
        )
        val_tools, val_exec = _fresh_toolkit()
        try:
            val_res = self.llm.complete_json(
                role="finding_validator",
                system_prompt=FINDING_VALIDATOR_SYSTEM_PROMPT,
                messages=[{"role": "user", "content": validator_prompt}],
                response_model=ValidatorVerdict,
                tools=val_tools,
                tool_executor=val_exec,
                max_tool_calls=min(2, self.max_tool_calls),
            )
        except (ValueError, RuntimeError, httpx.HTTPError) as exc:
            return LLMOrchestrationResult(
                outcome="NEEDS_HUMAN",
                adversary_verdict=adversary_verdict,
                fix_proposal=last_proposal,
                retry_count=retry_count,
                notes=f"LLM error during finding_validator: {exc}",
                **stats,
            )
        _record(val_res)
        val_verdict = val_res.parsed

        if val_verdict.approved and not val_verdict.new_vulnerability_introduced:
            return LLMOrchestrationResult(
                outcome="PATCHED_VALIDATED",
                adversary_verdict=adversary_verdict,
                fix_proposal=last_proposal,
                validator_verdict=val_verdict,
                retry_count=retry_count,
                **stats,
            )

        return LLMOrchestrationResult(
            outcome="VALIDATION_REJECTED",
            adversary_verdict=adversary_verdict,
            fix_proposal=last_proposal,
            validator_verdict=val_verdict,
            retry_count=retry_count,
            notes=val_verdict.residual_risk or val_verdict.reasoning,
            **stats,
        )
