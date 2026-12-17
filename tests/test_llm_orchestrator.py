from __future__ import annotations

from pathlib import Path
from typing import Any, Callable, TypeVar

from pydantic import BaseModel

from vul_agent.adapters.base import LLMAdapter, LLMCallResult
from vul_agent.config import AblationFlags
from vul_agent.llm.orchestrator import MultiRoleLLMOrchestrator, VerifyStepOutput
from vul_agent.models import (
    ASTContextSlice,
    AdversaryVerdict,
    FixProposal,
    SearchReplaceBlock,
    ValidatorVerdict,
    WorkOrder,
    WorkOrderKind,
)

T = TypeVar("T", bound=BaseModel)


class ScriptedLLMAdapter(LLMAdapter):
    def __init__(self, responses: list[BaseModel]):
        self.responses = list(responses)
        self.calls: list[dict[str, Any]] = []

    def complete_json(
        self,
        role: str,
        system_prompt: str,
        messages: list[dict[str, Any]],
        response_model: type[T],
        tools: list[dict[str, Any]] | None = None,
        tool_executor: Callable[[str, dict[str, Any]], str] | None = None,
        max_tool_calls: int = 3,
    ) -> LLMCallResult[T]:
        self.calls.append({"role": role, "system": system_prompt, "messages": list(messages)})
        parsed = self.responses.pop(0)
        assert isinstance(parsed, response_model)
        return LLMCallResult(
            role=role,
            parsed=parsed,
            raw_text=parsed.model_dump_json(),
            prompt_tokens=300,
            completion_tokens=90,
            total_tokens=390,
        )


def _sample_wo_and_ctx(tmp_path: Path) -> tuple[WorkOrder, ASTContextSlice]:
    wo = WorkOrder(
        id="sast-1",
        repo_id="banking",
        repo_path=tmp_path,
        kind=WorkOrderKind.SAST,
        cwe_id="CWE-89",
        category="SQL Injection",
        sink_file="src/main/java/com/acme/Repo.java",
        sink_line=20,
    )
    ctx = ASTContextSlice(
        work_order_id="sast-1",
        sink_file="src/main/java/com/acme/Repo.java",
        anchored_sink_line=20,
        sink_method_code='public List<?> q(String c) { return jdbc.queryForList("SELECT * FROM t WHERE c=\'" + c + "\'"); }',
        token_count=200,
    )
    return wo, ctx


def test_false_positive_draft_stops_before_code_fixer(tmp_path: Path):
    wo, ctx = _sample_wo_and_ctx(tmp_path)
    llm = ScriptedLLMAdapter(
        [
            AdversaryVerdict(
                decision="FALSE_POSITIVE_DRAFT",
                sanitizer_evidence="Validated by @Pattern",
                confidence=0.95,
                reasoning="Not exploitable",
            )
        ]
    )
    orch = MultiRoleLLMOrchestrator(llm=llm, max_fix_retries=3)
    result = orch.run_sast_session(wo, ctx, toolkit=None, verify_callback=None)

    assert result.outcome == "FALSE_POSITIVE_DRAFT"
    assert len(llm.calls) == 1
    assert llm.calls[0]["role"] == "fp_adversary"
    assert result.fix_proposal is None
    assert result.validator_verdict is None


def test_isolated_three_role_pipeline_confirms_fixes_and_validates(tmp_path: Path):
    wo, ctx = _sample_wo_and_ctx(tmp_path)
    block = SearchReplaceBlock(
        file_path="src/main/java/com/acme/Repo.java",
        search='"SELECT * FROM t WHERE c=\'" + c + "\'"',
        replace='"SELECT * FROM t WHERE c=?", c',
        rationale="Parameterize SQL",
    )
    llm = ScriptedLLMAdapter(
        [
            AdversaryVerdict(decision="CONFIRM", exploit_path="direct concat", confidence=0.9, reasoning="real"),
            FixProposal(status="PATCH", blocks=[block], summary="parameterized"),
            ValidatorVerdict(approved=True, residual_risk="none", new_vulnerability_introduced=False, reasoning="clean"),
        ]
    )

    def verify_cb(proposal: FixProposal, attempt: int) -> VerifyStepOutput:
        return VerifyStepOutput(
            ok=True,
            patched_slice_code='public List<?> q(String c) { return jdbc.queryForList("SELECT * FROM t WHERE c=?", c); }',
        )

    orch = MultiRoleLLMOrchestrator(llm=llm, max_fix_retries=3)
    res = orch.run_sast_session(wo, ctx, toolkit=None, verify_callback=verify_cb)

    assert res.outcome == "PATCHED_VALIDATED"
    assert [c["role"] for c in llm.calls] == ["fp_adversary", "code_fixer", "finding_validator"]
    # Strict session isolation: each role starts with a fresh 1-message user prompt (no prior role leakage!)
    assert len(llm.calls[0]["messages"]) == 1
    assert len(llm.calls[1]["messages"]) == 1
    assert len(llm.calls[2]["messages"]) == 1
    # Validator sees patched code AND approved Org Security Catalog, NOT adversary's reasoning
    validator_prompt = llm.calls[2]["messages"][0]["content"]
    assert "SELECT * FROM t WHERE c=?" in validator_prompt
    assert res.total_tokens == 390 * 3


def test_finding_validator_receives_org_catalog_context_in_clean_session(tmp_path: Path):
    wo, ctx = _sample_wo_and_ctx(tmp_path)
    ctx.org_catalog_prompt = "- PathSanitizer (`com.acme.banking.security.PathSanitizer`): resolveUnderRoot"
    block = SearchReplaceBlock(
        file_path="src/main/java/com/acme/Repo.java",
        search='"SELECT * FROM t WHERE c=\'" + c + "\'"',
        replace='"SELECT * FROM t WHERE c=?", c',
        rationale="Parameterize SQL",
    )
    llm = ScriptedLLMAdapter(
        [
            AdversaryVerdict(decision="CONFIRM", confidence=0.9, reasoning="real"),
            FixProposal(status="PATCH", blocks=[block], summary="fixed"),
            ValidatorVerdict(approved=True, reasoning="confirmed with approved catalog"),
        ]
    )
    res = MultiRoleLLMOrchestrator(llm=llm).run_sast_session(
        wo,
        ctx,
        toolkit=None,
        verify_callback=lambda p, a: VerifyStepOutput(ok=True, patched_slice_code="safe"),
    )
    assert res.outcome == "PATCHED_VALIDATED"
    assert "Approved Org Security Catalog" in llm.calls[2]["messages"][0]["content"]
    assert "PathSanitizer" in llm.calls[2]["messages"][0]["content"]


def test_retry_feedback_loop_trips_circuit_breaker_on_identical_compile_error(tmp_path: Path):
    wo, ctx = _sample_wo_and_ctx(tmp_path)
    bad_block = SearchReplaceBlock(
        file_path="src/main/java/com/acme/Repo.java",
        search='"SELECT * FROM t WHERE c=\'" + c + "\'"',
        replace='"SELECT * FROM t WHERE c=?", missingVar',
        rationale="broken attempt",
    )
    llm = ScriptedLLMAdapter(
        [
            AdversaryVerdict(decision="CONFIRM", confidence=0.9, reasoning="real"),
            FixProposal(status="PATCH", blocks=[bad_block], summary="attempt 1"),
            FixProposal(status="PATCH", blocks=[bad_block], summary="attempt 2"),
            # Should NOT reach attempt 3 because identical error fingerprint repeats twice!
            FixProposal(status="PATCH", blocks=[bad_block], summary="attempt 3"),
        ]
    )

    def failing_verify(proposal: FixProposal, attempt: int) -> VerifyStepOutput:
        return VerifyStepOutput(
            ok=False,
            error_summary="[ERROR] Repo.java:[20,42] cannot find symbol: variable missingVar",
        )

    orch = MultiRoleLLMOrchestrator(llm=llm, max_fix_retries=3)
    res = orch.run_sast_session(wo, ctx, toolkit=None, verify_callback=failing_verify)

    assert res.outcome == "NEEDS_HUMAN"
    assert res.circuit_breaker_tripped is True
    assert res.retry_count == 2
    assert len(llm.calls) == 3  # 1 adversary + 2 fixer attempts (stopped before 3rd!)


def test_ablation_can_disable_adversary_and_validator(tmp_path: Path):
    wo, ctx = _sample_wo_and_ctx(tmp_path)
    block = SearchReplaceBlock(
        file_path="src/main/java/com/acme/Repo.java",
        search='"SELECT * FROM t WHERE c=\'" + c + "\'"',
        replace='"SELECT * FROM t WHERE c=?", c',
        rationale="Parameterize SQL",
    )
    llm = ScriptedLLMAdapter([FixProposal(status="PATCH", blocks=[block], summary="fixed")])
    flags = AblationFlags(enable_fp_adversary=False, enable_finding_validator=False)
    orch = MultiRoleLLMOrchestrator(llm=llm, max_fix_retries=2)
    res = orch.run_sast_session(
        wo,
        ctx,
        toolkit=None,
        verify_callback=lambda p, a: VerifyStepOutput(ok=True, patched_slice_code="ok"),
        ablation=flags,
    )
    assert res.outcome == "PATCHED_UNVALIDATED"
    assert [c["role"] for c in llm.calls] == ["code_fixer"]
