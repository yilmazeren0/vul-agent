# Vul-Agent Hybrid SCA + SAST Remediation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build and benchmark the end-to-end 6-layer hybrid Java/Spring Boot SCA + SAST security remediation system (`vul-agent`), local open-source scanner-to-Fortify/Prisma bridge, synthetic + OSS vulnerable Spring Boot test repos, and A/B ablation evaluation harness.

**Architecture:** Python 3.12+ (`uv`) orchestrator structured cleanly into 6 pipeline layers behind local-first adapter protocols, delegating Java compilation/testing/OpenRewrite/JApiCmp/Enforcer to real Maven + JDK runtimes, AST slicing/Diff-Auditor to `tree-sitter-java`, SCA/SAST scanning to real `osv-scanner`/`trivy`/`semgrep`, and complex SAST reasoning to 3 isolated sessions against a remote OpenAI-compatible LLM endpoint (with deterministic Record/Replay & Mock modes for CI/evals).

**Tech Stack:** Python 3.12+, `uv`, Pydantic v2, `httpx`, `pyyaml`, `tree-sitter`, `tree-sitter-java`, `typer`, `rich`, `fastapi`, `uvicorn`, `packaging`, `lxml`, `pytest`, SQLite3; Java 17/21/24, Maven 3.9+, OpenRewrite Maven Plugin, JApiCmp, Maven Enforcer, `osv-scanner`, `trivy`, `semgrep`.

**Spec:** [2026-12-18-vul-agent-hybrid-remediation-design.md](../../specs/2026-12-18-vul-agent-hybrid-remediation-design.md)

## Global Constraints
- Patch format from LLM MUST be exact-match JSON `SEARCH / REPLACE` blocks (uniquely matching 1 occurrence per block); unified diffs from LLM are forbidden.
- Delta compatibility approach: pre-existing JApiCmp / Enforcer / Semgrep findings MUST NOT block; ONLY newly introduced incompatibilities/findings block or downgrade tier.
- AST Slicer context budget MUST stay within 4,000–6,000 tokens (configurable for ablation runs) via priority-ordered trimming; never dump entire Java source files in standard hybrid mode.
- Multi-role LLM sessions (`fp_adversary`, `code_fixer`, `finding_validator`) MUST be isolated conversations (`messages` never shared across roles), `temperature=0.0`, using OpenAI-compatible remote endpoint with custom CA bundle support.
- Read-only symbol tools (`get_symbol_body`, `get_type_fields`) MUST enforce a hard call quota (`max_tool_calls=3` default) and prohibit arbitrary filesystem reads.
- Verification MUST run inside an isolated `git worktree`; the main branch MUST NEVER be modified directly, and worktrees MUST be cleaned up in `finally` blocks.
- Build/test LLM feedback loop MUST cap at `max_fix_retries` (default 3) and trip a circuit breaker to `NEEDS_HUMAN` if the same error fingerprint repeats twice consecutively.
- OS packages (`deb`, `rpm`, `apk`, `os`, `alpine`, `debian`, `ubuntu`, `rhel`) MUST be filtered out during Ingestion.
- Zero `fcli` CLI dependency; Fortify SSC REST API (`/api/v1`) is primary and streaming `.fpr` (`audit.fvdl`) parser is offline fallback.
- Never bypass TLS/SSL certificate checks or access controls; support corporate CA bundle configuration cleanly.

## Review Focus
1. **Fortify Line Drift & Windows/Container Path Normalization:** Fortify `.fpr`/SSC payloads containing `C:\build\workspace\svc\src\...` or `/app/src/...` with line numbers shifted ±15 lines after commits must normalize cleanly to repo-relative POSIX paths and anchor onto the true target method via signature/snippet hash. (Pinned in Tasks 3 & 6)
2. **Ambiguous, Out-of-Scope, or Cheat `SEARCH / REPLACE` Patches:** LLM patches matching 0 or 2+ occurrences, editing outside `allowed_edit_ranges`, adding `@SuppressWarnings`/`NOSONAR`, introducing empty `catch {}`, deleting `@Test`, or importing non-catalog packages must be deterministically rejected without corrupting the worktree. (Pinned in Tasks 7 & 8)
3. **Multi-Module Maven Pinning Cleanup & Pre-Existing Warning Tolerance:** Upgrading a Spring Boot parent BOM must clean obsolete version pins in parent/child POMs while Delta Compatibility ignores pre-existing Enforcer/JApiCmp warnings and only blocks on newly introduced regressions. (Pinned in Tasks 4 & 8)
4. **Malformed/Fenced LLM JSON & Retry Circuit Breaker:** Markdown-fenced or partially malformed JSON responses from remote OpenAI-compatible LLMs must be safely parsed/repaired, and identical consecutive compile error fingerprints must trip the circuit breaker immediately to `NEEDS_HUMAN` (Tier 3). (Pinned in Task 7)
5. **Duplicate Run Idempotency & Worktree Teardown on Crash:** Re-running the same `repo_id + finding_key` must respect the SQLite run lock/state, and unexpected exceptions during verification must still remove the temporary `git worktree` cleanly. (Pinned in Tasks 8 & 9)

---

## File Structure Overview

- `pyproject.toml`, `configs/local_default.yaml`, `configs/enterprise_template.yaml`, `configs/org_security_catalog.yaml`, `rules/semgrep/java-security.yml`
- `src/vul_agent/__init__.py`, `config.py`, `models.py`
- `src/vul_agent/adapters/`: `base.py`, `jira.py`, `prisma.py`, `fortify.py`, `nexus.py`, `git_adapter.py`, `llm.py`, `mock_servers.py`
- `src/vul_agent/ingestion/`: `hub.py`
- `src/vul_agent/sca/`: `pom_parser.py`, `osv_runner.py`, `planner.py`, `openrewrite_runner.py`
- `src/vul_agent/sast/`: `router.py`, `deterministic_fixers.py`, `ast_slicer.py`, `readonly_tools.py`
- `src/vul_agent/llm/`: `prompts.py`, `orchestrator.py`
- `src/vul_agent/verification/`: `patcher.py`, `diff_auditor.py`, `delta_compat.py`, `semgrep_runner.py`, `sandbox.py`
- `src/vul_agent/delivery/`: `tiering.py`, `learning_db.py`
- `src/vul_agent/pipeline.py`, `src/vul_agent/cli.py`
- `src/vul_agent/benchmarks/`: `scanner_bridge.py`, `eval_harness.py`
- `benchmarks/repos/vuln-payments-boot2/` (synthetic multi-module Spring Boot 2.7 Maven repo)
- `benchmarks/repos/vuln-banking-boot3/` (synthetic Spring Boot 3.2 SAST + edge-case Maven repo)
- `benchmarks/ground_truth.yaml`, `benchmarks/fetch_oss_repos.py`
- `tests/`: unit + integration + end-to-end test suite matching every module.

---

### Task 1: Project Scaffolding, Local Toolchain Verification & Core Config/Models

**Files:**
- Create: `pyproject.toml`
- Create: `src/vul_agent/__init__.py`
- Create: `src/vul_agent/config.py`
- Create: `src/vul_agent/models.py`
- Create: `configs/local_default.yaml`
- Create: `configs/enterprise_template.yaml`
- Create: `configs/org_security_catalog.yaml`
- Test: `tests/test_config_models.py`

**Interfaces:**
- Produces: `VulAgentConfig`, `load_config(path: Path) -> VulAgentConfig`, `AblationFlags`, `OrgSecurityCatalog`, `WorkOrder`, `TaintNode`, `SCAPlan`, `PomChange`, `ASTContextSlice`, `AdversaryVerdict`, `SearchReplaceBlock`, `FixProposal`, `ValidatorVerdict`, `VerificationResult`, `DeltaReport`, `DiffAuditViolation`, `DeliveryArtifact`, `ConfidenceTier`, `WorkOrderKind`, `SCAStrategy`.

- [ ] **Step 1: Initialize Python `uv` environment & install external local tools (`osv-scanner`, `semgrep`, `trivy`, JDK 17/21 if available)**
  - Create `pyproject.toml` with dependencies (`pydantic>=2.7`, `httpx>=0.27`, `pyyaml>=6.0`, `tree-sitter>=0.23`, `tree-sitter-java>=0.23`, `typer>=0.12`, `rich>=13.7`, `fastapi>=0.115`, `uvicorn>=0.30`, `packaging>=24.0`, `lxml>=5.2`, dev `pytest>=8.3`, `pytest-asyncio`).
  - Run `uv sync` and install `osv-scanner`, `trivy`, `semgrep`, and Temurin/OpenJDK 17/21 (using `HOMEBREW_NO_ENV_FILTERING=1` / `uv tool` respecting system proxy CA cleanly).
  - Verify versions of `uv run pytest`, `osv-scanner`, `semgrep`, `trivy`, `java`, `mvn`.
- [ ] **Step 2: Write failing tests in `tests/test_config_models.py`**
  - Verify `load_config()` loads `configs/local_default.yaml` and `configs/enterprise_template.yaml` with CA bundle, remote OpenAI-compatible LLM endpoint, token budget (`4000..6000`), and `AblationFlags`.
  - Verify `WorkOrder`, `SCAPlan`, `SearchReplaceBlock` (rejects empty `search`), `DeliveryArtifact` serialization/validation.
  - Verify `OrgSecurityCatalog.from_yaml()` loads approved sanitizers & import allowlist.
- [ ] **Step 3: Run pytest and verify FAIL**
  - Run: `uv run pytest tests/test_config_models.py -v`
  - Expected: FAIL (`ModuleNotFoundError: No module named 'vul_agent.config'`)
- [ ] **Step 4: Implement `src/vul_agent/config.py`, `src/vul_agent/models.py`, and YAML configs**
- [ ] **Step 5: Run pytest and verify PASS**
  - Run: `uv run pytest tests/test_config_models.py -v`
  - Expected: PASS
- [ ] **Step 6: Commit**

---

### Task 2: Local-First Adapter Interfaces & Implementations (Jira, Prisma, Fortify SSC + FPR, Nexus, Git, LLM, Mock Server)

**Files:**
- Create: `src/vul_agent/adapters/__init__.py`
- Create: `src/vul_agent/adapters/base.py`
- Create: `src/vul_agent/adapters/jira.py`
- Create: `src/vul_agent/adapters/prisma.py`
- Create: `src/vul_agent/adapters/fortify.py`
- Create: `src/vul_agent/adapters/nexus.py`
- Create: `src/vul_agent/adapters/git_adapter.py`
- Create: `src/vul_agent/adapters/llm.py`
- Create: `src/vul_agent/adapters/mock_servers.py`
- Test: `tests/test_adapters.py`

**Interfaces:**
- Consumes: Task 1 models & config (`VulAgentConfig`, `WorkOrder`, `TaintNode`).
- Produces:
  - `JiraAdapter` (`FixtureJiraAdapter`, `HttpJiraAdapter`) -> `fetch_tickets(repo_id: str | None) -> list[JiraTicket]`, `post_comment(jira_key: str, body: str) -> dict`
  - `PrismaAdapter` (`PrismaJsonAdapter`) -> `load_findings(source: Path | dict) -> list[PrismaFinding]`
  - `FortifyAdapter` (`FortifySSCRestAdapter`, `FortifyFPRStreamingAdapter`) -> `fetch_findings(project_ref: str | Path) -> list[FortifyFinding]`
  - `NexusAdapter` (`FixtureNexusAdapter`, `HttpNexusAdapter`) -> `has_artifact(group_id: str, artifact_id: str, version: str) -> bool`, `list_versions(group_id: str, artifact_id: str) -> list[str]`
  - `GitAdapter` (`LocalGitWorktreeAdapter`) -> `create_worktree(repo_path: Path, branch_name: str) -> Path`, `remove_worktree(repo_path: Path, worktree_path: Path) -> None`, `diff_worktree(worktree_path: Path) -> str`, `commit_changes(worktree_path: Path, message: str) -> str`, `publish_delivery(repo_path: Path, artifact: DeliveryArtifact, output_dir: Path) -> Path`
  - `LLMAdapter` (`OpenAICompatibleLLMAdapter`, `RecordReplayLLMAdapter`, `RuleMockLLMAdapter`) -> `complete_json(role: str, system_prompt: str, messages: list[dict], response_model: type[T], tools: list[dict] | None = None, tool_executor: Callable | None = None, max_tool_calls: int = 3) -> LLMCallResult[T]`
  - `create_mock_enterprise_app(fixtures_dir: Path) -> FastAPI` (hosts `/rest/api/2/...`, `/ssc/api/v1/...`, `/service/rest/v1/search`).

- [ ] **Step 1: Write failing tests in `tests/test_adapters.py`**
  - Test Prisma JSON parsing keeping `jar`/`npm` and filtering out `deb`/`rpm`/`apk`/`os` packages.
  - Test Fortify `.fpr` streaming XML parser (`audit.fvdl` inside zip) extracting active non-suppressed Critical/High findings + full taint traces (`SOURCE`/`PROPAGATOR`/`SINK`) + snippets.
  - Test `FortifySSCRestAdapter`, `HttpJiraAdapter`, and `HttpNexusAdapter` against in-process `FastAPI` `mock_servers` (real HTTP calls via `httpx.ASGITransport`!).
  - Test `OpenAICompatibleLLMAdapter` JSON parsing including markdown code-fenced JSON repair, token accounting, and `RecordReplayLLMAdapter` roundtrip.
  - Test `LocalGitWorktreeAdapter` creates isolated worktree, leaves main branch untouched, and cleans up reliably even after exceptions.
- [ ] **Step 2: Run pytest and verify FAIL**
- [ ] **Step 3: Implement all adapters and mock FastAPI server**
- [ ] **Step 4: Run pytest and verify PASS**
- [ ] **Step 5: Commit**

---

### Task 3: Layer 1 — Ingestion & Normalization Hub

**Files:**
- Create: `src/vul_agent/ingestion/__init__.py`
- Create: `src/vul_agent/ingestion/hub.py`
- Test: `tests/test_ingestion_hub.py`

**Interfaces:**
- Consumes: Task 1 models, Task 2 adapters (`JiraTicket`, `PrismaFinding`, `FortifyFinding`).
- Produces: `normalize_repo_path(raw_path: str, repo_root: Path) -> str`, `IngestionHub.ingest(...) -> IngestionReport` (returns deduplicated `list[WorkOrder]`, `filtered_os_count`, `grouped_sast_count`).

- [ ] **Step 1: Write failing tests in `tests/test_ingestion_hub.py`**
  - OS findings (`deb`, `rpm`, `apk`, `alpine`) dropped and counted in `filtered_os_count`.
  - Jira fixed-version tickets merged onto matching Prisma JAR findings by `repo_id` + `CVE` / `package_coord`.
  - Multiple Fortify findings with different Source traces reaching the same Sink (`file:line:category`) collapse into a single SAST `WorkOrder` preserving all taint traces.
  - Review Focus #1: Windows paths (`C:\jenkins\workspace\banking\src\main\java\com\acme\OrderController.java`) and container paths (`/workspace/app/src/main/java/...`) normalize to exact repo-relative POSIX paths.
- [ ] **Step 2: Run pytest and verify FAIL**
- [ ] **Step 3: Implement `src/vul_agent/ingestion/hub.py`**
- [ ] **Step 4: Run pytest and verify PASS**
- [ ] **Step 5: Commit**

---

### Task 4: Layer 2 — SCA Planner, Multi-Module POM Analyzer, OSV-Scanner & OpenRewrite Engine

**Files:**
- Create: `src/vul_agent/sca/__init__.py`
- Create: `src/vul_agent/sca/pom_parser.py`
- Create: `src/vul_agent/sca/osv_runner.py`
- Create: `src/vul_agent/sca/planner.py`
- Create: `src/vul_agent/sca/openrewrite_runner.py`
- Test: `tests/test_sca_engine.py`

**Interfaces:**
- Consumes: Task 1 models (`WorkOrder`, `SCAPlan`, `SCAStrategy`), Task 2 `NexusAdapter`.
- Produces:
  - `MavenWorkspace.inspect(repo_path: Path) -> MavenProjectGraph` (parent Spring Boot version, multi-module POMs, properties, managed deps, manual pins, declared deps)
  - `OSVScannerRunner.scan_and_recommend(repo_path: Path, offline_db: Path | None = None) -> OSVResult`
  - `SCAPlanner.plan(work_orders: list[WorkOrder], repo_path: Path) -> list[SCAPlan]`
  - `OpenRewriteEngine.apply_plan(plan: SCAPlan, repo_path: Path, prefer_maven_plugin: bool = True) -> ApplyResult`

- [ ] **Step 1: Write failing tests in `tests/test_sca_engine.py`**
  - Strict upgrade hierarchy order: `BOOT_PATCH` preferred over `BOOT_MINOR`, over `BOM_OVERRIDE`, over `EXCLUSION`, over `DOWNGRADE`.
  - `--no-introduce` enforcement: rejects any upgrade/downgrade candidate that introduces a new CVE; chooses highest ROI (CVEs fixed / changes).
  - Nexus gate: when Jira target version is missing from Nexus, picks nearest approved version that closes the CVE, or returns `NEEDS_APPROVAL` without breaking build.
  - Review Focus #3: Version Pinning Cleaner removes obsolete `<jackson.version>` / child `<version>` pins when Spring Boot parent BOM advances past the pinned version in a multi-module project.
  - Exclusion strategy verifies the artifact's package is unused in project Java source before excluding; refuses exclusion if imported.
  - OpenRewriteEngine applies plan cleanly (preserving XML formatting) and verifies updated `pom.xml` parses cleanly.
- [ ] **Step 2: Run pytest and verify FAIL**
- [ ] **Step 3: Implement `pom_parser.py`, `osv_runner.py`, `planner.py`, `openrewrite_runner.py`**
- [ ] **Step 4: Run pytest and verify PASS**
- [ ] **Step 5: Commit**

---

### Task 5: Layer 3a — Hybrid SAST Router & Deterministic Mechanical Fixers

**Files:**
- Create: `src/vul_agent/sast/__init__.py`
- Create: `src/vul_agent/sast/router.py`
- Create: `src/vul_agent/sast/deterministic_fixers.py`
- Test: `tests/test_sast_router_deterministic.py`

**Interfaces:**
- Consumes: Task 1 models (`WorkOrder`, `SearchReplaceBlock`).
- Produces:
  - `SASTRouter.route(work_order: WorkOrder) -> RouteDecision` (`DETERMINISTIC` | `HYBRID_LLM`, `handler_name`)
  - `DeterministicFixerRegistry.apply(work_order: WorkOrder, repo_path: Path) -> DeterministicFixResult` (handles CWE-611 XXE `DocumentBuilderFactory`/`SAXParserFactory`/`XMLInputFactory`/`TransformerFactory`, CWE-330/338 `java.util.Random` → `SecureRandom`, CWE-614/1004 `Cookie` `setHttpOnly(true)` & `setSecure(true)`).

- [ ] **Step 1: Write failing tests in `tests/test_sast_router_deterministic.py`**
  - Router sends CWE-611, CWE-330/338, CWE-614/1004 to `DETERMINISTIC`; sends CWE-89, CWE-22, CWE-918, CWE-78, CWE-79, CWE-639 to `HYBRID_LLM`.
  - XXE fixer inserts `disallow-doctype-decl` / external entity disable features on `DocumentBuilderFactory` and `IS_SUPPORTING_EXTERNAL_ENTITIES=false` on `XMLInputFactory` without duplicating if already present.
  - Weak RNG fixer converts `new Random()` to `new SecureRandom()` and adds `java.security.SecureRandom` import cleanly.
  - Insecure Cookie fixer adds `setHttpOnly(true)` and `setSecure(true)` before `response.addCookie(...)`.
- [ ] **Step 2: Run pytest and verify FAIL**
- [ ] **Step 3: Implement `router.py` and `deterministic_fixers.py`**
- [ ] **Step 4: Run pytest and verify PASS**
- [ ] **Step 5: Commit**

---

### Task 6: Layer 3b — Tree-sitter Java AST Slicer, Line-Drift Anchor & Controlled Read-Only Tools

**Files:**
- Create: `src/vul_agent/sast/ast_slicer.py`
- Create: `src/vul_agent/sast/readonly_tools.py`
- Test: `tests/test_ast_slicer_tools.py`

**Interfaces:**
- Consumes: Task 1 models (`WorkOrder`, `ASTContextSlice`, `OrgSecurityCatalog`, `AblationFlags`).
- Produces:
  - `JavaASTSlicer.build_context(work_order: WorkOrder, repo_path: Path, catalog: OrgSecurityCatalog, golden_fix: str | None = None, learned_guidance: list[str] | None = None, min_tokens: int = 4000, max_tokens: int = 6000, full_file_mode: bool = False) -> ASTContextSlice`
  - `ReadOnlyCodeToolkit` with `get_symbol_body(class_name: str, method_name: str) -> str`, `get_type_fields(type_name: str) -> str`, `call_count`, `max_calls`.

- [ ] **Step 1: Write failing tests in `tests/test_ast_slicer_tools.py`**
  - Extracts ONLY Sink method, Source method, referenced class fields, Propagator excerpts, and DTO classes with `@Valid`/`@Pattern` annotations — NOT unrelated methods in a 300-line controller/service!
  - Review Focus #1: Line-drift anchor locates the true Sink method when Fortify reported line is shifted +15 lines away, using method name / snippet similarity.
  - Enforces token ceiling (`<= max_tokens`, e.g. 6000) via priority-ordered trimming and records `truncation_log`.
  - Computes exact `allowed_edit_ranges` covering the sink/source method spans.
  - `ReadOnlyCodeToolkit` returns method body & DTO fields by symbol name, blocks arbitrary path traversal / non-Java file reads, and enforces `max_calls=3` quota (4th call returns quota-exceeded error).
- [ ] **Step 2: Run pytest and verify FAIL**
- [ ] **Step 3: Implement `ast_slicer.py` and `readonly_tools.py`**
- [ ] **Step 4: Run pytest and verify PASS**
- [ ] **Step 5: Commit**

---

### Task 7: Layer 4 — Multi-Role Remote LLM Orchestrator (`fp_adversary`, `code_fixer`, `finding_validator`)

**Files:**
- Create: `src/vul_agent/llm/__init__.py`
- Create: `src/vul_agent/llm/prompts.py`
- Create: `src/vul_agent/llm/orchestrator.py`
- Test: `tests/test_llm_orchestrator.py`

**Interfaces:**
- Consumes: Task 1 models, Task 2 `LLMAdapter`, Task 6 `ASTContextSlice` & `ReadOnlyCodeToolkit`.
- Produces: `MultiRoleLLMOrchestrator.run_sast_session(work_order, context_slice, toolkit, verify_callback, ablation_flags) -> LLMOrchestrationResult` (strictly isolated 3-role sessions, build-error feedback loop with circuit breaker).

- [ ] **Step 1: Write failing tests in `tests/test_llm_orchestrator.py`**
  - Session isolation: verifies each role (`fp_adversary`, `code_fixer`, `finding_validator`) receives clean isolated message history (no cross-role contamination).
  - When `fp_adversary` returns `FALSE_POSITIVE_DRAFT`, `code_fixer` and `finding_validator` are NEVER invoked and zero edits occur.
  - When `fp_adversary` returns `CONFIRM`, `code_fixer` runs, produces JSON `SEARCH / REPLACE`, verification callback runs, and `finding_validator` inspects ONLY before/after patched slice in a fresh session.
  - Review Focus #4: Build-error feedback loop retries up to `max_fix_retries`, and trips circuit breaker immediately to `NEEDS_HUMAN` when two consecutive compile errors have the same fingerprint.
  - Ablation flags (`enable_fp_adversary=False`, `enable_finding_validator=False`) bypass respective roles cleanly for A/B experiments.
- [ ] **Step 2: Run pytest and verify FAIL**
- [ ] **Step 3: Implement `prompts.py` and `orchestrator.py`**
- [ ] **Step 4: Run pytest and verify PASS**
- [ ] **Step 5: Commit**

---

### Task 8: Layer 5 — Verification Sandbox, Patcher, Diff-Auditor, Delta Compat (JApiCmp + Enforcer) & Semgrep Micro Re-Scan

**Files:**
- Create: `src/vul_agent/verification/__init__.py`
- Create: `src/vul_agent/verification/patcher.py`
- Create: `src/vul_agent/verification/diff_auditor.py`
- Create: `src/vul_agent/verification/delta_compat.py`
- Create: `src/vul_agent/verification/semgrep_runner.py`
- Create: `src/vul_agent/verification/sandbox.py`
- Create: `rules/semgrep/java-security.yml`
- Test: `tests/test_verification_guardrails.py`

**Interfaces:**
- Consumes: Task 1 models, Task 2 `LocalGitWorktreeAdapter`.
- Produces:
  - `apply_search_replace(repo_path: Path, blocks: list[SearchReplaceBlock]) -> PatchApplyResult`
  - `DiffAuditor.audit(repo_path: Path, changed_files: list[str], diff_text: str, allowed_edit_ranges: dict, catalog: OrgSecurityCatalog, max_diff_lines: int = 80) -> list[DiffAuditViolation]`
  - `DeltaCompatChecker.compare(baseline_worktree: Path, patched_worktree: Path) -> DeltaCompatResult` (runs real Maven Enforcer `dependencyConvergence` + JApiCmp JAR bytecode comparison and computes `after - before` delta!)
  - `SemgrepMicroScanner.rescan_delta(base_files_dir: Path, patched_files_dir: Path, rel_paths: list[str], rules_path: Path) -> SemgrepDeltaResult`
  - `VerificationSandbox.verify_patch(...) -> VerificationResult`

- [ ] **Step 1: Write failing tests in `tests/test_verification_guardrails.py`**
  - Review Focus #2: `apply_search_replace` succeeds on unique match, fails cleanly on 0 matches or >=2 matches without partial corruption (atomic rollback).
  - Review Focus #2: `DiffAuditor` catches: `@SuppressWarnings`, `// NOSONAR`, empty `catch (Exception e) {}` via Tree-sitter AST, deleted `@Test` method, non-allowlisted import (`com.evil.Hack`), diff > max lines, and edit outside `allowed_edit_ranges`.
  - Review Focus #3: `DeltaCompatChecker` ignores pre-existing Enforcer/JApiCmp issues present in `before`, and blocks ONLY on *newly added* `METHOD_REMOVED` / `dependencyConvergence` violations in `after`.
  - `SemgrepMicroScanner` runs real `semgrep` with `rules/semgrep/java-security.yml` on vulnerable vs patched Java snippet and confirms finding disappears (and detects newly introduced SAST vulnerability).
  - Review Focus #5: `VerificationSandbox` runs inside isolated worktree and tears down worktree even when build/hook raises an exception.
- [ ] **Step 2: Run pytest and verify FAIL**
- [ ] **Step 3: Implement `patcher.py`, `diff_auditor.py`, `delta_compat.py`, `semgrep_runner.py`, `sandbox.py`, and `rules/semgrep/java-security.yml`**
- [ ] **Step 4: Run pytest and verify PASS**
- [ ] **Step 5: Commit**

---

### Task 9: Layer 6 — Confidence Tiering, Targeted Test Plan, SQLite Learning Loop, Pipeline & CLI

**Files:**
- Create: `src/vul_agent/delivery/__init__.py`
- Create: `src/vul_agent/delivery/tiering.py`
- Create: `src/vul_agent/delivery/learning_db.py`
- Create: `src/vul_agent/pipeline.py`
- Create: `src/vul_agent/cli.py`
- Test: `tests/test_delivery_pipeline.py`

**Interfaces:**
- Consumes: Layers 1–5.
- Produces:
  - `DeliveryBuilder.build(...) -> DeliveryArtifact` (Tier 1/2/3 assignment + Spring endpoint extraction + targeted `mvn test -Dtest=...` commands + CVE/CWE verification steps + FP audit draft)
  - `LearningDB` (SQLite: `acquire_run_lock`, `record_run_result`, `upsert_golden_fix`, `find_golden_fix`, `ingest_developer_override`, `record_learned_guidance`, `get_learned_guidance`, `record_eval_run`)
  - `RemediationPipeline.run(...) -> PipelineRunResult`
  - Typer CLI: `vul-agent run`, `vul-agent scan-bridge`, `vul-agent eval`, `vul-agent learn`, `vul-agent mock-server`.

- [ ] **Step 1: Write failing tests in `tests/test_delivery_pipeline.py`**
  - Tier 1 assigned for clean deterministic/small validated fix with green build/test + zero delta issues; Tier 2 for green build + medium diff / low test coverage / non-breaking JApiCmp warning; Tier 3 for build fail / breaking delta / Diff-Auditor block / `NEEDS_HUMAN` / `FALSE_POSITIVE_DRAFT`.
  - Targeted test plan extracts actual `@GetMapping`/`@PostMapping` endpoints and matching test classes from Java files.
  - SQLite `LearningDB` records developer override → retrieves it as CWE-matched Golden Fix on next run, and flags `openrewrite_recipe_candidate=True` once repeated >= 3 times.
  - Review Focus #5: Duplicate run idempotency lock skips/returns cached state on duplicate `repo_id + finding_key`.
  - Full `RemediationPipeline.run()` executes end-to-end on fixture SCA + SAST work orders.
- [ ] **Step 2: Run pytest and verify FAIL**
- [ ] **Step 3: Implement `tiering.py`, `learning_db.py`, `pipeline.py`, `cli.py`**
- [ ] **Step 4: Run pytest and verify PASS**
- [ ] **Step 5: Commit**

---

### Task 10: Synthetic Vulnerable Spring Boot Repos, OSS Fetcher & Local Open-Source Scanner Bridge

**Files:**
- Create: `benchmarks/repos/vuln-payments-boot2/` (multi-module Spring Boot 2.7 Maven project: `pom.xml`, `common-dto/`, `payments-api/` with real JUnit 5 tests + intentional SCA edge cases)
- Create: `benchmarks/repos/vuln-banking-boot3/` (Spring Boot 3.2 Maven project with mechanical + complex SAST vulns, intentional FPs, line-drift, multi-source→single-sink, `NEEDS_HUMAN` IDOR, Org Security Catalog classes, and real JUnit 5 tests)
- Create: `src/vul_agent/benchmarks/__init__.py`
- Create: `src/vul_agent/benchmarks/scanner_bridge.py`
- Create: `benchmarks/fetch_oss_repos.py`
- Test: `tests/test_scanner_bridge_and_repos.py`

**Interfaces:**
- Produces:
  - Compiling & test-passing vulnerable Spring Boot Maven repos (`mvn test` green out of the box!)
  - `ScannerBridge.scan_repo(repo_path: Path, output_dir: Path) -> BridgeOutput` (runs real `osv-scanner` / `trivy` + real `semgrep`, emits Prisma Cloud JSON with OS noise + Jira tickets + Fortify `.fpr` (`audit.fvdl`) zip + Fortify SSC REST JSON fixtures)
  - `fetch_oss_repos.py` to clone/pin real OSS vulnerable Java Spring Boot repos (e.g., `spring-petclinic` vulnerable commit or `snyk-labs/java-goof`) and scan them through `ScannerBridge`.

- [ ] **Step 1: Build both synthetic Maven repos (`vuln-payments-boot2` & `vuln-banking-boot3`) and verify `mvn test` passes cleanly on both**
- [ ] **Step 2: Write failing tests in `tests/test_scanner_bridge_and_repos.py`**
  - Verify `ScannerBridge` runs real `osv-scanner` + `semgrep` on both repos, produces valid Prisma Cloud JSON (parseable by `PrismaJsonAdapter`), valid `.fpr` zip (`audit.fvdl` parseable by `FortifyFPRStreamingAdapter`), and valid Fortify SSC REST JSON!
- [ ] **Step 3: Implement `scanner_bridge.py` and `benchmarks/fetch_oss_repos.py`**
- [ ] **Step 4: Run pytest and verify PASS**
- [ ] **Step 5: Commit**

---

### Task 11: A/B Ablation Evaluation Harness & Full Edge-Case Benchmark Run

**Files:**
- Create: `benchmarks/ground_truth.yaml` (all synthetic + edge-case scenarios with ground-truth expected decisions, including SCA hierarchy, version pinning, Nexus miss, JApiCmp delta, pre-existing Enforcer warning, deterministic SAST, complex SAST, intentional FPs, line drift, multi-source sink grouping, `NEEDS_HUMAN`, Diff-Auditor adversarial traps)
- Create: `src/vul_agent/benchmarks/eval_harness.py`
- Test: `tests/test_eval_harness.py`

**Interfaces:**
- Consumes: `RemediationPipeline`, `ScannerBridge`, `LearningDB`, `benchmarks/ground_truth.yaml`.
- Produces:
  - `EvalHarness.run_ablation_matrix(profiles: list[AblationProfile], ...) -> EvalReport`
  - Persisted metrics in SQLite + comparative Markdown report at `benchmarks/reports/latest_eval_report.md` showing exact success rate, compile/test pass rate, FP precision/recall, Diff-Auditor catch rate, Tier distribution, token usage, and error breakdown across every profile.

- [ ] **Step 1: Write failing tests in `tests/test_eval_harness.py`**
  - Verify metric computation (SCA accuracy, SAST TP fix rate, FP precision/recall, regression/error rate, Diff-Auditor catch rate, Tier counts, token & latency aggregation).
  - Verify A/B comparison table generation across multiple profiles.
- [ ] **Step 2: Run pytest and verify FAIL**
- [ ] **Step 3: Implement `benchmarks/ground_truth.yaml` and `src/vul_agent/benchmarks/eval_harness.py`**
- [ ] **Step 4: Run full unit + integration test suite (`uv run pytest -v`) and execute the real end-to-end A/B benchmark across both vulnerable Spring Boot repos (with real Maven builds, real `osv-scanner`, real `semgrep`, real `git worktree` sandboxes, and real JApiCmp/Enforcer checks!)**
- [ ] **Step 5: Commit**
