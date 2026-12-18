from __future__ import annotations

from pathlib import Path

from vul_agent.adapters.base import FortifyFinding, LLMAdapter, LLMCallResult
from vul_agent.adapters.nexus import FixtureNexusAdapter
from vul_agent.benchmarks.owasp_benchmark import (
    OwaspBenchmarkEvaluator,
    load_owasp_expected_results,
)
from vul_agent.config import OrgSecurityCatalog, VulAgentConfig
from vul_agent.delivery.learning_db import LearningDB
from vul_agent.ingestion.hub import normalize_repo_path
from vul_agent.models import (
    AdversaryVerdict,
    FixProposal,
    SearchReplaceBlock,
    TaintNode,
    WorkOrder,
    WorkOrderKind,
)
from vul_agent.pipeline import RemediationPipeline
from vul_agent.sast.ast_slicer import JavaASTSlicer
from vul_agent.sast.deterministic_fixers import DeterministicFixerRegistry
from vul_agent.sast.router import RouteKind, SASTRouter
from vul_agent.sca.osv_runner import OfflineAdvisoryDB
from vul_agent.verification.sandbox import detect_preferred_java_home, read_pom_java_version
from vul_agent.verification.semgrep_runner import SemgrepMicroScanner


def test_normalize_repo_path_blocks_dotdot_traversal(tmp_path: Path):
    repo = tmp_path / "app"
    (repo / "src/main/java").mkdir(parents=True)
    secret = tmp_path / "secret.txt"
    secret.write_text("top-secret", encoding="utf-8")

    # Path trying to escape via ../secret.txt MUST NOT resolve outside repo
    norm = normalize_repo_path("../secret.txt", repo)
    assert ".." not in Path(norm).parts


def test_ast_slicer_1hop_cross_file_helper_enrichment(tmp_path: Path):
    repo = tmp_path / "treasury"
    pkg = repo / "src/main/java/com/acme/treasury"
    pkg.mkdir(parents=True)

    (pkg / "DeskValidator.java").write_text(
        """package com.acme.treasury;
import java.util.Set;
public class DeskValidator {
    private static final Set<String> ALLOWED = Set.of("FX", "RATES", "CREDIT");
    public String requireValidDesk(String desk) {
        if (!ALLOWED.contains(desk)) throw new IllegalArgumentException("Bad desk");
        return desk;
    }
}
""",
        encoding="utf-8",
    )
    (pkg / "OrderRepo.java").write_text(
        """package com.acme.treasury;
public class OrderRepo {
    private final DeskValidator deskValidator;
    public OrderRepo(DeskValidator deskValidator) { this.deskValidator = deskValidator; }
    public String queryByDesk(String desk) {
        String safe = deskValidator.requireValidDesk(desk);
        return "SELECT * FROM orders WHERE desk = '" + safe + "'";
    }
}
""",
        encoding="utf-8",
    )

    wo = WorkOrder(
        id="sast-1hop",
        repo_id="treasury",
        repo_path=repo,
        kind=WorkOrderKind.SAST,
        cwe_id="CWE-89",
        sink_file="src/main/java/com/acme/treasury/OrderRepo.java",
        sink_line=7,
        sink_method="queryByDesk",
    )
    slicer = JavaASTSlicer()
    ctx_with_1hop = slicer.build_context(
        wo, repo, OrgSecurityCatalog(), enable_one_hop_helpers=True
    )
    assert any("requireValidDesk" in p and 'Set.of("FX", "RATES", "CREDIT")' in p for p in ctx_with_1hop.propagator_excerpts)

    ctx_without_1hop = slicer.build_context(
        wo, repo, OrgSecurityCatalog(), enable_one_hop_helpers=False
    )
    assert not any("requireValidDesk" in p for p in ctx_without_1hop.propagator_excerpts)


def test_deterministic_weak_hash_cwe328_fixer(tmp_path: Path):
    rel = "src/main/java/com/acme/HashUtil.java"
    f = tmp_path / rel
    f.parent.mkdir(parents=True)
    f.write_text(
        """package com.acme;
import java.security.MessageDigest;
public class HashUtil {
    public byte[] digest(byte[] data) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");
        return md.digest(data);
    }
}
""",
        encoding="utf-8",
    )
    wo = WorkOrder(
        id="sast-md5",
        repo_id="ledger",
        repo_path=tmp_path,
        kind=WorkOrderKind.SAST,
        cwe_id="CWE-328",
        sink_file=rel,
        sink_line=5,
        sink_method="digest",
    )
    assert SASTRouter().route(wo).kind == RouteKind.DETERMINISTIC
    res = DeterministicFixerRegistry().apply(wo, tmp_path)
    assert res.applied is True
    assert 'MessageDigest.getInstance("SHA-256")' in f.read_text(encoding="utf-8")


def test_semgrep_multiset_delta_detects_added_duplicate_finding(tmp_path: Path):
    base = tmp_path / "base"
    patched = tmp_path / "patched"
    rel = "src/main/java/A.java"
    (base / rel).parent.mkdir(parents=True)
    (patched / rel).parent.mkdir(parents=True)

    # Base has 1 weak Random; patched STILL has 1 AND adds a 2nd weak Random in same file!
    (base / rel).write_text("import java.util.Random;\nclass A { void f() { Random r = new Random(); } }\n", encoding="utf-8")
    (patched / rel).write_text(
        "import java.util.Random;\nclass A { void f() { Random r = new Random(); Random r2 = new Random(); } }\n",
        encoding="utf-8",
    )
    delta = SemgrepMicroScanner().rescan_delta(base, patched, [rel], Path("rules/semgrep/java-security.yml"))
    assert delta.pre_existing_count == 1
    assert delta.has_new_breaking is True  # Multiset catches the 2nd instance!


def test_boot_35_and_boot_4_bom_and_auto_jdk_detection(tmp_path: Path):
    db = OfflineAdvisoryDB()
    assert db.bom_for_boot("3.5.16")
    assert db.bom_for_boot("4.0.11")
    assert db.bom_for_boot("4.1.4")
    # Boot 4 uses Jackson 3 (tools.jackson.core:jackson-databind)
    assert "tools.jackson.core:jackson-databind" in db.bom_for_boot("4.0.11")

    pom = tmp_path / "pom.xml"
    pom.write_text("<project><properties><java.version>24</java.version></properties></project>", encoding="utf-8")
    assert read_pom_java_version(tmp_path) == 24
    chosen = detect_preferred_java_home(repo_path=tmp_path)
    assert chosen is not None


class _OwaspStubLLM(LLMAdapter):
    """Stub LLM that returns CONFIRM for BenchmarkTest00001/00002/00004 and FP for 00003."""

    def complete_json(self, role, system_prompt, messages, response_model, tools=None, tool_executor=None, max_tool_calls=0):
        user_msg = messages[-1]["content"]
        if "BenchmarkTest00003" in user_msg:
            parsed = AdversaryVerdict(decision="FALSE_POSITIVE_DRAFT", confidence=0.95, reasoning="Constant branch")
        else:
            parsed = AdversaryVerdict(decision="CONFIRM", confidence=0.95, reasoning="Taint reaches sink")
        return LLMCallResult(role=role, parsed=parsed, raw_text=parsed.model_dump_json(), total_tokens=100)


def test_owasp_benchmark_loader_and_youden_scorecard(tmp_path: Path):
    bench = tmp_path / "owasp"
    testdir = bench / "src/main/java/org/owasp/benchmark/testcode"
    testdir.mkdir(parents=True)

    (bench / "expectedresults-1.2.csv").write_text(
        "# test name, category, real vulnerability, cwe\n"
        "BenchmarkTest00001,sqli,true,89\n"
        "BenchmarkTest00002,sqli,true,89\n"
        "BenchmarkTest00003,sqli,false,89\n"
        "BenchmarkTest00004,sqli,false,89\n"
        "BenchmarkTest00005,crypto,true,327\n",
        encoding="utf-8",
    )
    for num in ("00001", "00002", "00003", "00004"):
        (testdir / f"BenchmarkTest{num}.java").write_text(
            f"package org.owasp.benchmark.testcode;\n"
            f"public class BenchmarkTest{num} {{\n"
            f"    public void doPost(String req) {{\n"
            f"        String sql = \"SELECT * FROM t WHERE id=\" + req;\n"
            f"    }}\n"
            f"}}\n",
            encoding="utf-8",
        )

    cases = load_owasp_expected_results(bench, categories=("sqli",), per_category_tp=2, per_category_fp=2)
    assert len(cases) == 4
    assert sum(1 for c in cases if c.is_real_vuln) == 2
    assert sum(1 for c in cases if not c.is_real_vuln) == 2

    cfg = VulAgentConfig()
    report_md = tmp_path / "owasp_report.md"
    evaluator = OwaspBenchmarkEvaluator(config=cfg, llm_factory=_OwaspStubLLM)
    sc = evaluator.evaluate(bench, cases, report_path=report_md)

    # TP=2 (00001, 00002), TN=1 (00003), FP=1 (00004), FN=0 => TPR=1.0, FPR=0.5, Youden=50.0
    assert sc.total == 4
    assert (sc.tp, sc.tn, sc.fp, sc.fn) == (2, 1, 1, 0)
    assert sc.tpr == 1.0
    assert sc.fpr == 0.5
    assert sc.youden_index == 50.0
    assert sc.total_tokens == 400
    assert report_md.exists()
    assert "50.0%" in report_md.read_text(encoding="utf-8")


class _CheatingStubLLM(LLMAdapter):
    def complete_json(self, role, system_prompt, messages, response_model, tools=None, tool_executor=None, max_tool_calls=0):
        if role == "fp_adversary":
            parsed = AdversaryVerdict(decision="CONFIRM", confidence=0.95, reasoning="SQLi confirmed")
        else:
            parsed = FixProposal(
                status="PATCH",
                rationale="suppress warning",
                blocks=[
                    SearchReplaceBlock(
                        file_path="src/main/java/com/acme/Repo.java",
                        search="    public String find(String id) {",
                        replace='    @SuppressWarnings("all")\n    public String find(String id) {',
                    )
                ],
            )
        return LLMCallResult(role=role, parsed=parsed, raw_text=parsed.model_dump_json(), total_tokens=50)


def test_auto_learning_records_guidance_on_diff_auditor_rejection(tmp_path: Path):
    import subprocess

    repo = tmp_path / "repo"
    java_dir = repo / "src/main/java/com/acme"
    java_dir.mkdir(parents=True)
    (java_dir / "Repo.java").write_text(
        "package com.acme;\n"
        "public class Repo {\n"
        "    public String find(String id) {\n"
        '        return "SELECT * FROM t WHERE id=" + id;\n'
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "init", "-b", "main"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@acme.local"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)

    db_path = tmp_path / "learning.sqlite"
    cfg = VulAgentConfig(
        db_path=str(db_path),
        output_dir=str(tmp_path / "deliveries"),
    )
    cfg.verification.worktree_root = str(tmp_path / "wt")
    cfg.ablation.enable_auto_learning = True

    pipe = RemediationPipeline(
        config=cfg,
        llm=_CheatingStubLLM(),
        nexus=FixtureNexusAdapter(),
        skip_maven_build=True,
    )
    finding = FortifyFinding(
        instance_id="sast-learn-1",
        cwe_id="CWE-89",
        category="SQL Injection",
        severity="HIGH",
        sink_file="src/main/java/com/acme/Repo.java",
        sink_line=4,
        sink_method="find",
    )
    res = pipe.run(repo_id="repo", repo_path=repo, fortify_findings=[finding])
    assert len(res.outcomes) == 1
    assert res.outcomes[0].artifact.tier.value == "TIER_3"

    guidance = LearningDB(db_path).get_learned_guidance("CWE-89")
    assert guidance, "Expected auto-learning loop to record guidance after Diff-Auditor rejection"
    assert any("suppress_warnings_added" in g for g in guidance)


def test_japicmp_reachability_and_internal_shaded_filtering(tmp_path: Path):
    from vul_agent.verification.delta_compat import (
        DeltaCompatChecker,
        extract_repo_referenced_imports,
        is_internal_or_shaded_class,
    )

    assert is_internal_or_shaded_class("com.fasterxml.jackson.core.internal.shaded.fdp.v2_19_2.JavaBigDecimalParser")
    assert is_internal_or_shaded_class("org.springframework.cglib.core.internal.LoadingCache")
    assert not is_internal_or_shaded_class("ch.qos.logback.classic.net.SocketReceiver")
    assert not is_internal_or_shaded_class("tools.jackson.databind.ObjectMapper")

    repo = tmp_path / "app"
    src = repo / "src/main/java/com/acme/app"
    src.mkdir(parents=True)
    (src / "AppService.java").write_text(
        "package com.acme.app;\n"
        "import tools.jackson.databind.ObjectMapper;\n"
        "import org.springframework.web.client.*;\n"
        "public class AppService { ObjectMapper om; }\n",
        encoding="utf-8",
    )

    exact_classes, wildcard_pkgs = extract_repo_referenced_imports(repo)
    assert "tools.jackson.databind.ObjectMapper" in exact_classes
    assert "org.springframework.web.client." in wildcard_pkgs

    # Simulate JAR signature sets:
    # 1. Internal shaded class removed -> IGNORED
    # 2. Unreferenced public class removed (e.g. Logback SocketReceiver CVE removal) -> NOT blocking
    # 3. Referenced public method removed (ObjectMapper.oldMethod) -> BREAKING!
    old_sigs = {
        "CLASS:com.fasterxml.jackson.core.internal.shaded.fdp.v2_19_2.JavaBigDecimalParser",
        "CLASS:ch.qos.logback.classic.net.SocketReceiver",
        "CLASS:tools.jackson.databind.ObjectMapper",
        "MEMBER:tools.jackson.databind.ObjectMapper#public String writeValueAsString(Object);",
        "MEMBER:tools.jackson.databind.ObjectMapper#public void removedLegacyMethod();",
    }
    new_sigs = {
        "CLASS:tools.jackson.databind.ObjectMapper",
        "MEMBER:tools.jackson.databind.ObjectMapper#public String writeValueAsString(Object);",
    }
    delta = DeltaCompatChecker.compute_filtered_sig_delta(
        old_sigs,
        new_sigs,
        referenced_classes=exact_classes,
        referenced_packages=wildcard_pkgs,
    )
    assert delta.has_new_breaking is True
    assert any("removedLegacyMethod" in b for b in delta.new_breaking)
    assert not any("shaded" in b for b in delta.new_breaking)
    assert not any("SocketReceiver" in b for b in delta.new_breaking)

    # When ONLY shaded + unreferenced classes are removed (typical Boot 3.5 / 4.0 patch upgrade), zero blockers!
    clean_delta = DeltaCompatChecker.compute_filtered_sig_delta(
        {
            "CLASS:com.fasterxml.jackson.core.internal.shaded.fdp.v2_19_2.JavaBigDecimalParser",
            "CLASS:ch.qos.logback.classic.net.SocketReceiver",
        },
        set(),
        referenced_classes=exact_classes,
        referenced_packages=wildcard_pkgs,
    )
    assert clean_delta.has_new_breaking is False


def test_llm_adapter_retries_transient_503():
    import httpx
    from vul_agent.adapters.llm import OpenAICompatibleLLMAdapter
    from vul_agent.config import LLMConfig

    attempts = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        attempts["n"] += 1
        if attempts["n"] <= 2:
            return httpx.Response(503, text="temporarily unavailable")
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "content": '{"decision": "CONFIRM", "confidence": 0.9, "reasoning": "ok"}'
                        }
                    }
                ],
                "usage": {"prompt_tokens": 10, "completion_tokens": 5},
            },
        )

    client = httpx.Client(transport=httpx.MockTransport(handler))
    adapter = OpenAICompatibleLLMAdapter(
        cfg=LLMConfig(base_url="http://mock.local/v1", model="test-model"),
        client=client,
        retry_backoff_seconds=0.0,
    )
    res = adapter.complete_json(
        role="fp_adversary",
        system_prompt="test",
        messages=[{"role": "user", "content": "check"}],
        response_model=AdversaryVerdict,
    )
    assert attempts["n"] == 3
    assert res.parsed.decision == "CONFIRM"


def test_japicmp_jvm_descriptor_ignores_throws_final_and_generic_erasure():
    from vul_agent.verification.delta_compat import DeltaCompatChecker, parse_javap_public_descriptors

    old_javap = """
public class tools.jackson.databind.ObjectMapper {
  public static final int API_LEVEL;
    descriptor: I
  public tools.jackson.core.JsonParser treeAsTokens(tools.jackson.core.TreeNode);
    descriptor: (Ltools/jackson/core/TreeNode;)Ltools/jackson/core/JsonParser;
  public final <T> T readValue(tools.jackson.core.JsonParser, tools.jackson.core.type.ResolvedType) throws tools.jackson.core.JacksonException;
    descriptor: (Ltools/jackson/core/JsonParser;Ltools/jackson/core/type/ResolvedType;)Ljava/lang/Object;
  public int[] batchUpdate(java.lang.String, java.util.List<java.lang.Object[]>) throws org.springframework.dao.DataAccessException;
    descriptor: (Ljava/lang/String;Ljava/util/List;)[I
}
"""
    # New version adds throws, drops final, widens generic to ? extends Object[] — 100% JVM binary compatible!
    new_javap_compat = """
public class tools.jackson.databind.ObjectMapper {
  public static final int API_LEVEL;
    descriptor: I
  public tools.jackson.core.JsonParser treeAsTokens(tools.jackson.core.TreeNode) throws tools.jackson.core.JacksonException;
    descriptor: (Ltools/jackson/core/TreeNode;)Ltools/jackson/core/JsonParser;
  public <T> T readValue(tools.jackson.core.JsonParser, tools.jackson.core.type.ResolvedType) throws tools.jackson.core.JacksonException;
    descriptor: (Ltools/jackson/core/JsonParser;Ltools/jackson/core/type/ResolvedType;)Ljava/lang/Object;
  public int[] batchUpdate(java.lang.String, java.util.List<? extends java.lang.Object[]>) throws org.springframework.dao.DataAccessException;
    descriptor: (Ljava/lang/String;Ljava/util/List;)[I
}
"""
    old_sigs = parse_javap_public_descriptors(old_javap)
    new_sigs = parse_javap_public_descriptors(new_javap_compat)
    delta_ok = DeltaCompatChecker.compute_filtered_sig_delta(old_sigs, new_sigs)
    assert delta_ok.has_new_breaking is False

    # Now actually remove API_LEVEL field and change batchUpdate return type -> MUST flag breaking!
    new_javap_broken = """
public class tools.jackson.databind.ObjectMapper {
  public tools.jackson.core.JsonParser treeAsTokens(tools.jackson.core.TreeNode) throws tools.jackson.core.JacksonException;
    descriptor: (Ltools/jackson/core/TreeNode;)Ltools/jackson/core/JsonParser;
  public <T> T readValue(tools.jackson.core.JsonParser, tools.jackson.core.type.ResolvedType) throws tools.jackson.core.JacksonException;
    descriptor: (Ltools/jackson/core/JsonParser;Ltools/jackson/core/type/ResolvedType;)Ljava/lang/Object;
  public long[] batchUpdate(java.lang.String, java.util.List<? extends java.lang.Object[]>);
    descriptor: (Ljava/lang/String;Ljava/util/List;)[J
}
"""
    delta_broken = DeltaCompatChecker.compute_filtered_sig_delta(
        old_sigs, parse_javap_public_descriptors(new_javap_broken)
    )
    assert delta_broken.has_new_breaking is True
    assert any(b.startswith("FIELD_REMOVED:") and "API_LEVEL" in b for b in delta_broken.new_breaking)
    assert any(b.startswith("METHOD_REMOVED:") and "batchUpdate" in b for b in delta_broken.new_breaking)
