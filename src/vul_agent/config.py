from __future__ import annotations

import os
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field, model_validator


class NetworkConfig(BaseModel):
    ca_bundle_path: str | None = None
    http_proxy: str | None = None
    https_proxy: str | None = None
    timeout_seconds: float = 60.0

    def resolved_verify(self) -> str | bool:
        if self.ca_bundle_path:
            expanded = os.path.expandvars(os.path.expanduser(self.ca_bundle_path))
            if Path(expanded).exists():
                return expanded
        env_ca = os.environ.get("SSL_CERT_FILE") or os.environ.get("REQUESTS_CA_BUNDLE")
        if env_ca and Path(env_ca).exists():
            return env_ca
        return True

    def build_httpx_client(self, base_url: str):
        import ssl
        import httpx

        verify = self.resolved_verify()
        if isinstance(verify, str):
            verify = ssl.create_default_context(cafile=verify)
        is_loopback = any(h in base_url for h in ("127.0.0.1", "localhost", "[::1]"))
        kwargs: dict = {
            "base_url": base_url.rstrip("/"),
            "verify": verify,
            "timeout": self.timeout_seconds,
            # Bypass ambient HTTP_PROXY/HTTPS_PROXY for local gateways (e.g. http://127.0.0.1:8317/v1)
            "trust_env": not is_loopback,
        }
        proxy = self.https_proxy or self.http_proxy
        if proxy and not is_loopback:
            kwargs["proxy"] = proxy
        return httpx.Client(**kwargs)


class AdapterEndpointsConfig(BaseModel):
    jira_mode: Literal["fixture", "http"] = "fixture"
    jira_base_url: str = "http://127.0.0.1:8787"
    jira_token_env: str = "JIRA_API_TOKEN"
    jira_fixtures_path: str | None = None

    prisma_mode: Literal["json_file"] = "json_file"

    fortify_mode: Literal["fpr_streaming", "ssc_rest"] = "fpr_streaming"
    fortify_ssc_url: str = "http://127.0.0.1:8787/ssc"
    fortify_token_env: str = "FORTIFY_SSC_TOKEN"

    nexus_mode: Literal["fixture", "http"] = "fixture"
    nexus_base_url: str = "http://127.0.0.1:8787"
    nexus_repo_name: str = "maven-public"
    nexus_fixtures_path: str | None = None


class LLMConfig(BaseModel):
    mode: Literal["openai_compatible", "record_replay", "rule_mock"] = "rule_mock"
    base_url: str = "https://integrate.api.nvidia.com/v1"
    base_url_env: str | None = None
    api_key_env: str = "NVIDIA_API_KEY"
    model: str = "deepseek-ai/deepseek-v4.1-flash"
    model_env: str | None = None
    reasoning_effort: str | None = None
    reasoning_effort_env: str | None = None
    temperature: float = 0.0
    top_p: float = 0.95
    seed: int = 0
    thinking: bool = False
    max_tokens: int = 4096
    max_tool_calls: int = 3
    replay_file: str | None = None
    record_file: str | None = None

    def resolved_base_url(self) -> str:
        if self.base_url_env:
            env_val = os.environ.get(self.base_url_env, "").strip()
            if env_val.startswith(("http://", "https://")):
                return env_val.rstrip("/")
        return self.base_url.rstrip("/")

    def resolved_model(self) -> str:
        if self.model_env:
            env_val = os.environ.get(self.model_env, "").strip()
            if env_val:
                return env_val
        return self.model

    def resolved_api_key(self) -> str:
        return os.environ.get(self.api_key_env, "").strip() or os.environ.get("VUL_AGENT_LLM_API_KEY", "").strip()

    def resolved_reasoning_effort(self) -> str | None:
        env_raw = os.environ.get(self.reasoning_effort_env, "").strip().lower() if self.reasoning_effort_env else ""
        raw = env_raw or (self.reasoning_effort or "").strip().lower()
        return raw if raw in {"minimal", "low", "medium", "high"} else None


class SASTConfig(BaseModel):
    token_budget_min: int = 4000
    token_budget_max: int = 6000
    org_catalog_path: str = "configs/org_security_catalog.yaml"
    semgrep_rules_path: str = "rules/semgrep/java-security.yml"

    @model_validator(mode="after")
    def validate_budget(self) -> SASTConfig:
        if self.token_budget_min > self.token_budget_max:
            raise ValueError("token_budget_min must be <= token_budget_max")
        return self


class VerificationConfig(BaseModel):
    max_fix_retries: int = 3
    max_diff_lines: int = 80
    java_home: str | None = None
    maven_cmd: str = "mvn"
    osv_scanner_cmd: str = "osv-scanner"
    semgrep_cmd: str = "semgrep"
    trivy_cmd: str = "trivy"
    prefer_openrewrite_plugin: bool = True
    worktree_root: str = ".worktrees"
    maven_offline: bool = False


class AblationFlags(BaseModel):
    enable_deterministic_router: bool = True
    enable_ast_slicer: bool = True
    enable_org_catalog: bool = True
    enable_golden_fix: bool = True
    enable_learned_guidance: bool = True
    enable_readonly_tools: bool = True
    enable_fp_adversary: bool = True
    enable_finding_validator: bool = True
    enable_diff_auditor: bool = True
    enable_semgrep_rescan: bool = True
    enable_delta_compat: bool = True
    enable_pinning_cleaner: bool = True
    enable_one_hop_helpers: bool = True
    enable_auto_learning: bool = True


class VulAgentConfig(BaseModel):
    profile: str = "local_mock"
    db_path: str = ".vul-agent/learning.sqlite"
    output_dir: str = ".vul-agent/deliveries"
    network: NetworkConfig = Field(default_factory=NetworkConfig)
    adapters: AdapterEndpointsConfig = Field(default_factory=AdapterEndpointsConfig)
    llm: LLMConfig = Field(default_factory=LLMConfig)
    sast: SASTConfig = Field(default_factory=SASTConfig)
    verification: VerificationConfig = Field(default_factory=VerificationConfig)
    ablation: AblationFlags = Field(default_factory=AblationFlags)


class SanitizerEntry(BaseModel):
    name: str
    cwe: str
    class_fqn: str
    method_signature: str
    usage_example: str
    notes: str = ""


class OrgSecurityCatalog(BaseModel):
    organization: str = "Enterprise Bank"
    sanitizers: list[SanitizerEntry] = Field(default_factory=list)
    allowed_import_prefixes: list[str] = Field(default_factory=list)
    noise_suppression_rules: list[str] = Field(default_factory=list)

    @classmethod
    def from_yaml(cls, path: Path) -> OrgSecurityCatalog:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        return cls.model_validate(data)

    def for_cwe(self, cwe: str | None) -> list[SanitizerEntry]:
        if not cwe:
            return []
        norm = cwe.upper()
        return [entry for entry in self.sanitizers if entry.cwe.upper() == norm]

    def is_import_allowed(self, import_fqn: str, project_base_packages: list[str]) -> bool:
        clean = import_fqn.removeprefix("static ").strip()
        # Standard JDK / Jakarta / Javax imports are always safe even when Org Catalog is disabled
        if clean.startswith(("java.", "javax.", "jakarta.")):
            return True
        for pkg in project_base_packages:
            if clean.startswith(pkg):
                return True
        for prefix in self.allowed_import_prefixes:
            if clean == prefix or clean.startswith(prefix + ".") or clean.startswith(prefix):
                return True
        return False


def load_dotenv_file(path: Path = Path(".env"), override: bool = False) -> bool:
    """Loads KEY=VALUE pairs from a local .env or .dev.vars file into os.environ."""
    if not path.exists():
        return False
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, val = stripped.split("=", 1)
        key = key.strip()
        val = val.strip().strip('"').strip("'")
        if key and (override or key not in os.environ):
            os.environ[key] = val
    return True


def load_config(path: Path) -> VulAgentConfig:
    load_dotenv_file(Path(".env"))
    load_dotenv_file(Path(".dev.vars"))
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return VulAgentConfig.model_validate(raw)
