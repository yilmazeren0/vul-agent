from __future__ import annotations

import hashlib
from enum import Enum
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator


class WorkOrderKind(str, Enum):
    SCA = "SCA"
    SAST = "SAST"


class SCAStrategy(str, Enum):
    BOOT_PATCH = "BOOT_PATCH"
    BOOT_MINOR = "BOOT_MINOR"
    BOM_OVERRIDE = "BOM_OVERRIDE"
    EXCLUSION = "EXCLUSION"
    DOWNGRADE = "DOWNGRADE"
    NEEDS_APPROVAL = "NEEDS_APPROVAL"
    NO_ACTION = "NO_ACTION"


class ConfidenceTier(str, Enum):
    TIER_1 = "TIER_1"
    TIER_2 = "TIER_2"
    TIER_3 = "TIER_3"


class TaintNode(BaseModel):
    file_path: str
    line: int = Field(ge=0)
    method_name: str = ""
    snippet: str = ""
    role: Literal["SOURCE", "PROPAGATOR", "SINK"] = "PROPAGATOR"


class WorkOrder(BaseModel):
    id: str
    repo_id: str
    repo_path: Path
    kind: WorkOrderKind
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"] = "HIGH"
    cve_ids: list[str] = Field(default_factory=list)
    cwe_id: str | None = None
    category: str = ""
    package_coord: str | None = None  # groupId:artifactId:version
    package_type: str | None = None
    jira_key: str | None = None
    target_versions: list[str] = Field(default_factory=list)
    sink_file: str | None = None
    sink_line: int | None = None
    sink_method: str | None = None
    sink_snippet: str | None = None
    taint_traces: list[list[TaintNode]] = Field(default_factory=list)
    fortify_instance_ids: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)

    def finding_key(self) -> str:
        if self.kind == WorkOrderKind.SCA:
            cves = ",".join(sorted(set(self.cve_ids)))
            raw = f"SCA|{self.repo_id}|{self.package_coord or ''}|{cves}"
        else:
            raw = (
                f"SAST|{self.repo_id}|{self.sink_file or ''}|"
                f"{self.sink_line or 0}|{self.cwe_id or self.category}"
            )
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


class PomChange(BaseModel):
    pom_path: str
    action: Literal[
        "upgrade_parent",
        "upgrade_property",
        "override_dependency_management",
        "upgrade_dependency",
        "exclude_transitive",
        "remove_version_pin",
        "downgrade_dependency",
    ]
    group_id: str = ""
    artifact_id: str = ""
    property_name: str | None = None
    old_version: str | None = None
    new_version: str | None = None
    exclusion_group_id: str | None = None
    exclusion_artifact_id: str | None = None
    reason: str = ""


class SCAPlan(BaseModel):
    work_order_id: str
    strategy: SCAStrategy
    target_pom: str
    changes: list[PomChange] = Field(default_factory=list)
    pinned_cleanups: list[PomChange] = Field(default_factory=list)
    expected_fixed_cves: list[str] = Field(default_factory=list)
    introduced_cves: list[str] = Field(default_factory=list)
    roi_score: float = 0.0
    nexus_verified: bool = False
    approval_request: str | None = None
    rationale: str = ""


class LineRange(BaseModel):
    file_path: str
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    symbol_name: str = ""


class ASTContextSlice(BaseModel):
    work_order_id: str
    sink_file: str
    anchored_sink_line: int
    line_drift: int = 0
    sink_method_code: str = ""
    source_methods_code: list[str] = Field(default_factory=list)
    class_fields_code: list[str] = Field(default_factory=list)
    propagator_excerpts: list[str] = Field(default_factory=list)
    dto_definitions: list[str] = Field(default_factory=list)
    org_catalog_prompt: str = ""
    golden_fix_prompt: str = ""
    learned_guidance_prompt: str = ""
    allowed_edit_ranges: list[LineRange] = Field(default_factory=list)
    token_count: int = 0
    truncation_log: list[str] = Field(default_factory=list)
    full_file_mode: bool = False

    def render_prompt(self) -> str:
        sections: list[str] = [
            f"### Sink Anchor: {self.sink_file}:{self.anchored_sink_line} (drift={self.line_drift})",
            "### Sink Method\n```java\n" + self.sink_method_code + "\n```",
        ]
        if self.class_fields_code:
            sections.append(
                "### Referenced Class Fields\n```java\n"
                + "\n".join(self.class_fields_code)
                + "\n```"
            )
        if self.source_methods_code:
            sections.append(
                "### Source Methods\n```java\n"
                + "\n\n".join(self.source_methods_code)
                + "\n```"
            )
        if self.propagator_excerpts:
            sections.append(
                "### Propagator Excerpts\n```java\n"
                + "\n\n".join(self.propagator_excerpts)
                + "\n```"
            )
        if self.dto_definitions:
            sections.append(
                "### Referenced DTOs & Validation Annotations\n```java\n"
                + "\n\n".join(self.dto_definitions)
                + "\n```"
            )
        if self.org_catalog_prompt:
            sections.append("### Org Security Catalog (Approved Sanitizers)\n" + self.org_catalog_prompt)
        if self.golden_fix_prompt:
            sections.append("### Golden Fix Reference\n" + self.golden_fix_prompt)
        if self.learned_guidance_prompt:
            sections.append("### Learned Guidance\n" + self.learned_guidance_prompt)
        return "\n\n".join(sections)


class AdversaryVerdict(BaseModel):
    decision: Literal["CONFIRM", "FALSE_POSITIVE_DRAFT", "NEEDS_HUMAN"]
    exploit_path: str = ""
    sanitizer_evidence: str = ""
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    reasoning: str = ""


class SearchReplaceBlock(BaseModel):
    file_path: str
    search: str
    replace: str
    rationale: str = ""

    @field_validator("search")
    @classmethod
    def search_must_not_be_empty(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("search block must not be empty")
        return v


class FixProposal(BaseModel):
    status: Literal["PATCH", "NEEDS_HUMAN"]
    blocks: list[SearchReplaceBlock] = Field(default_factory=list)
    summary: str = ""
    notes: str = ""


class ValidatorVerdict(BaseModel):
    approved: bool
    residual_risk: str = ""
    new_vulnerability_introduced: bool = False
    reasoning: str = ""


class DiffAuditViolation(BaseModel):
    rule: str
    file_path: str
    detail: str
    severity: Literal["BLOCK", "WARN"] = "BLOCK"


class DeltaReport(BaseModel):
    tool: Literal["japicmp", "enforcer", "semgrep"]
    pre_existing_count: int = 0
    new_breaking: list[str] = Field(default_factory=list)
    new_warnings: list[str] = Field(default_factory=list)
    resolved: list[str] = Field(default_factory=list)

    @property
    def has_new_breaking(self) -> bool:
        return len(self.new_breaking) > 0


class VerificationResult(BaseModel):
    build_ok: bool = False
    test_ok: bool = False
    retry_count: int = 0
    circuit_breaker_tripped: bool = False
    japicmp_delta: DeltaReport | None = None
    enforcer_delta: DeltaReport | None = None
    semgrep_delta: DeltaReport | None = None
    diff_audit_violations: list[DiffAuditViolation] = Field(default_factory=list)
    diff_lines_changed: int = 0
    touched_files: list[str] = Field(default_factory=list)
    tests_covering_touched_classes: bool = True
    failure_summary: str = ""
    diff_text: str = ""

    @property
    def diff_audit_blocked(self) -> bool:
        return any(v.severity == "BLOCK" for v in self.diff_audit_violations)


class DeliveryArtifact(BaseModel):
    work_order_id: str
    finding_key: str = ""
    tier: ConfidenceTier
    branch_name: str = ""
    pr_title: str = ""
    pr_body: str = ""
    test_plan: str = ""
    jira_comment: str = ""
    false_positive_draft: str = ""
    risk_summary: str = ""
    metrics: dict[str, Any] = Field(default_factory=dict)
