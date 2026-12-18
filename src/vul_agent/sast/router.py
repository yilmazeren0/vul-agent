from __future__ import annotations

from enum import Enum

from pydantic import BaseModel

from vul_agent.models import WorkOrder


class RouteKind(str, Enum):
    DETERMINISTIC = "DETERMINISTIC"
    HYBRID_LLM = "HYBRID_LLM"


class RouteDecision(BaseModel):
    kind: RouteKind
    handler_name: str
    reason: str = ""


MECHANICAL_CWE_HANDLERS: dict[str, str] = {
    "CWE-611": "xxe_parser_hardening",
    "CWE-330": "weak_rng_to_secure_random",
    "CWE-338": "weak_rng_to_secure_random",
    "CWE-614": "insecure_cookie_flags",
    "CWE-1004": "insecure_cookie_flags",
    "CWE-328": "weak_hash_to_sha256",
}


class SASTRouter:
    """Layer 3a: Routes mechanical CWEs to deterministic AST/OpenRewrite rules; complex CWEs to AST Slicer + LLM."""

    def __init__(self, enabled: bool = True):
        self.enabled = enabled

    def route(self, work_order: WorkOrder) -> RouteDecision:
        if not self.enabled:
            return RouteDecision(
                kind=RouteKind.HYBRID_LLM,
                handler_name="ast_slicer_multi_role_llm",
                reason="Deterministic router disabled via ablation flag",
            )
        cwe = (work_order.cwe_id or "").upper()
        if cwe in MECHANICAL_CWE_HANDLERS:
            return RouteDecision(
                kind=RouteKind.DETERMINISTIC,
                handler_name=MECHANICAL_CWE_HANDLERS[cwe],
                reason=f"{cwe} is a mechanical vulnerability handled deterministically without LLM",
            )
        return RouteDecision(
            kind=RouteKind.HYBRID_LLM,
            handler_name="ast_slicer_multi_role_llm",
            reason=f"{cwe or work_order.category} requires contextual/business-logic analysis",
        )
