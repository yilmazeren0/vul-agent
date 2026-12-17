from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any, Callable, Generic, Literal, TypeVar

from pydantic import BaseModel, Field

from vul_agent.models import DeliveryArtifact, TaintNode

T = TypeVar("T", bound=BaseModel)


class JiraTicket(BaseModel):
    key: str
    repo_id: str
    cve_ids: list[str] = Field(default_factory=list)
    fortify_instance_ids: list[str] = Field(default_factory=list)
    package_coord: str | None = None
    target_versions: list[str] = Field(default_factory=list)
    summary: str = ""
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"] = "HIGH"


class PrismaFinding(BaseModel):
    repo_id: str
    cve_id: str
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"] = "HIGH"
    package_name: str
    package_version: str
    package_type: str
    fixed_version: str | None = None
    status: str = ""


class FortifyFinding(BaseModel):
    instance_id: str
    category: str
    cwe_id: str | None = None
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"] = "HIGH"
    sink_file: str
    sink_line: int = 0
    sink_method: str = ""
    sink_snippet: str = ""
    suppressed: bool = False
    taint_trace: list[TaintNode] = Field(default_factory=list)
    raw_metadata: dict[str, Any] = Field(default_factory=dict)


class LLMCallResult(BaseModel, Generic[T]):
    role: str
    parsed: T
    raw_text: str
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    tool_calls_made: int = 0
    latency_ms: float = 0.0


class JiraAdapter(ABC):
    @abstractmethod
    def fetch_tickets(self, repo_id: str | None = None) -> list[JiraTicket]: ...

    @abstractmethod
    def post_comment(self, jira_key: str, body: str) -> dict[str, Any]: ...


class PrismaAdapter(ABC):
    @abstractmethod
    def load_findings(self, source: Path | dict[str, Any]) -> tuple[list[PrismaFinding], int]: ...


class FortifyAdapter(ABC):
    @abstractmethod
    def fetch_findings(self, project_ref: str | Path) -> list[FortifyFinding]: ...


class NexusAdapter(ABC):
    @abstractmethod
    def has_artifact(self, group_id: str, artifact_id: str, version: str) -> bool: ...

    @abstractmethod
    def list_versions(self, group_id: str, artifact_id: str) -> list[str]: ...


class GitAdapter(ABC):
    @abstractmethod
    def create_worktree(self, repo_path: Path, branch_name: str) -> Path: ...

    @abstractmethod
    def remove_worktree(self, repo_path: Path, worktree_path: Path) -> None: ...

    @abstractmethod
    def diff_worktree(self, worktree_path: Path) -> str: ...

    @abstractmethod
    def commit_changes(self, worktree_path: Path, message: str) -> str: ...

    @abstractmethod
    def publish_delivery(
        self, repo_path: Path, artifact: DeliveryArtifact, output_dir: Path
    ) -> Path: ...


class LLMAdapter(ABC):
    @abstractmethod
    def complete_json(
        self,
        role: str,
        system_prompt: str,
        messages: list[dict[str, Any]],
        response_model: type[T],
        tools: list[dict[str, Any]] | None = None,
        tool_executor: Callable[[str, dict[str, Any]], str] | None = None,
        max_tool_calls: int = 3,
    ) -> LLMCallResult[T]: ...
