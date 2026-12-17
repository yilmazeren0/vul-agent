from __future__ import annotations

from pathlib import Path

from vul_agent.adapters.nexus import FixtureNexusAdapter
from vul_agent.models import SCAStrategy, WorkOrder, WorkOrderKind
from vul_agent.sca.openrewrite_runner import OpenRewriteEngine
from vul_agent.sca.osv_runner import AdvisoryEntry, OfflineAdvisoryDB
from vul_agent.sca.planner import SCAPlanner
from vul_agent.sca.pom_parser import MavenWorkspace

MULTI_MODULE_ROOT_POM = """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <parent>
    <groupId>org.springframework.boot</groupId>
    <artifactId>spring-boot-starter-parent</artifactId>
    <version>2.7.5</version>
  </parent>
  <groupId>com.acme</groupId>
  <artifactId>payments-parent</artifactId>
  <version>1.0.0</version>
  <packaging>pom</packaging>
  <modules>
    <module>payments-api</module>
  </modules>
  <properties>
    <java.version>17</java.version>
    <jackson-bom.version>2.13.4</jackson-bom.version>
  </properties>
</project>
"""

CHILD_POM = """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <parent>
    <groupId>com.acme</groupId>
    <artifactId>payments-parent</artifactId>
    <version>1.0.0</version>
  </parent>
  <artifactId>payments-api</artifactId>
  <dependencies>
    <dependency>
      <groupId>org.springframework.boot</groupId>
      <artifactId>spring-boot-starter-web</artifactId>
    </dependency>
    <dependency>
      <groupId>com.fasterxml.jackson.core</groupId>
      <artifactId>jackson-databind</artifactId>
      <version>2.13.4</version>
    </dependency>
    <dependency>
      <groupId>org.apache.commons</groupId>
      <artifactId>commons-text</artifactId>
      <version>1.9</version>
    </dependency>
    <dependency>
      <groupId>org.yaml</groupId>
      <artifactId>snakeyaml</artifactId>
      <version>1.30</version>
    </dependency>
  </dependencies>
</project>
"""


def _setup_multi_module_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "payments"
    (repo / "payments-api/src/main/java/com/acme").mkdir(parents=True)
    (repo / "pom.xml").write_text(MULTI_MODULE_ROOT_POM, encoding="utf-8")
    (repo / "payments-api/pom.xml").write_text(CHILD_POM, encoding="utf-8")
    (repo / "payments-api/src/main/java/com/acme/App.java").write_text(
        "package com.acme;\nimport com.fasterxml.jackson.databind.ObjectMapper;\npublic class App {}\n",
        encoding="utf-8",
    )
    return repo


def test_pom_workspace_inspects_multi_module_parent_and_pins(tmp_path: Path):
    repo = _setup_multi_module_repo(tmp_path)
    graph = MavenWorkspace.inspect(repo)
    assert graph.spring_boot_version == "2.7.5"
    assert len(graph.modules) == 2
    assert graph.root_pom.properties["jackson-bom.version"] == "2.13.4"
    child = graph.module_by_path("payments-api/pom.xml")
    assert any(d.artifact_id == "jackson-databind" and d.version == "2.13.4" for d in child.dependencies)


def test_sca_planner_prefers_boot_patch_and_cleans_obsolete_version_pins(tmp_path: Path):
    repo = _setup_multi_module_repo(tmp_path)
    nexus = FixtureNexusAdapter(
        versions_map={
            "org.springframework.boot:spring-boot-starter-parent": ["2.7.5", "2.7.18", "3.2.5"],
            "com.fasterxml.jackson.core:jackson-databind": ["2.13.4", "2.13.5"],
            "org.springframework:spring-webmvc": ["5.3.23", "5.3.31"],
        }
    )
    advisories = OfflineAdvisoryDB(
        entries=[
            AdvisoryEntry(
                cve_id="CVE-2023-20861",
                package="org.springframework:spring-webmvc",
                affected_below="5.3.27",
                fixed_version="5.3.27",
            ),
            AdvisoryEntry(
                cve_id="CVE-2022-42003",
                package="com.fasterxml.jackson.core:jackson-databind",
                affected_below="2.13.4.2",
                fixed_version="2.13.5",
            ),
        ],
        boot_bom_versions={
            "2.7.18": {
                "org.springframework:spring-webmvc": "5.3.31",
                "com.fasterxml.jackson.core:jackson-databind": "2.13.5",
                "org.yaml:snakeyaml": "1.33",
            }
        },
    )
    orders = [
        WorkOrder(
            id="sca-1",
            repo_id="payments",
            repo_path=repo,
            kind=WorkOrderKind.SCA,
            severity="CRITICAL",
            cve_ids=["CVE-2023-20861"],
            package_coord="org.springframework:spring-webmvc:5.3.23",
            target_versions=["5.3.27"],
        ),
        WorkOrder(
            id="sca-2",
            repo_id="payments",
            repo_path=repo,
            kind=WorkOrderKind.SCA,
            severity="HIGH",
            cve_ids=["CVE-2022-42003"],
            package_coord="com.fasterxml.jackson.core:jackson-databind:2.13.4",
            target_versions=["2.13.5"],
        ),
    ]

    planner = SCAPlanner(nexus=nexus, advisory_db=advisories)
    plans = planner.plan(orders, repo)
    assert len(plans) >= 1
    primary = plans[0]
    assert primary.strategy == SCAStrategy.BOOT_PATCH
    assert primary.nexus_verified is True
    assert primary.introduced_cves == []
    assert set(primary.expected_fixed_cves) >= {"CVE-2023-20861", "CVE-2022-42003"}
    # Version Pinning Cleaner must remove obsolete jackson pins in root properties & child dep
    cleanup_actions = [c.action for c in primary.pinned_cleanups]
    assert "remove_version_pin" in cleanup_actions
    assert any(c.property_name == "jackson-bom.version" for c in primary.pinned_cleanups)
    assert any(c.artifact_id == "jackson-databind" and c.pom_path == "payments-api/pom.xml" for c in primary.pinned_cleanups)

    # Apply via OpenRewriteEngine (XML deterministic fallback mode)
    engine = OpenRewriteEngine()
    res = engine.apply_plan(primary, repo, prefer_maven_plugin=False)
    assert res.applied is True
    root_text = (repo / "pom.xml").read_text(encoding="utf-8")
    child_text = (repo / "payments-api/pom.xml").read_text(encoding="utf-8")
    assert "<version>2.7.18</version>" in root_text
    assert "<jackson-bom.version>" not in root_text
    assert "<version>2.13.4</version>" not in child_text


def test_sca_planner_enforces_no_introduce_and_nexus_gate(tmp_path: Path):
    repo = _setup_multi_module_repo(tmp_path)
    # 1.9 vulnerable to CVE-OLD; 1.10.0 fixes CVE-OLD but introduces CVE-NEW; 1.10.1 fixes both but NOT in Nexus!
    # 1.11.0 is in Nexus and fixes both cleanly.
    nexus = FixtureNexusAdapter(
        versions_map={
            "org.apache.commons:commons-text": ["1.9", "1.10.0", "1.11.0"],
        }
    )
    advisories = OfflineAdvisoryDB(
        entries=[
            AdvisoryEntry(
                cve_id="CVE-2022-42889",
                package="org.apache.commons:commons-text",
                affected_below="1.10.0",
                fixed_version="1.10.0",
            ),
            AdvisoryEntry(
                cve_id="CVE-2023-99999",
                package="org.apache.commons:commons-text",
                affected_versions={"1.10.0"},
                fixed_version="1.10.1",
            ),
        ]
    )
    wo = WorkOrder(
        id="sca-text",
        repo_id="payments",
        repo_path=repo,
        kind=WorkOrderKind.SCA,
        cve_ids=["CVE-2022-42889"],
        package_coord="org.apache.commons:commons-text:1.9",
        target_versions=["1.10.0", "1.10.1"],
    )
    planner = SCAPlanner(nexus=nexus, advisory_db=advisories)
    plans = planner.plan([wo], repo)
    assert len(plans) == 1
    p = plans[0]
    assert p.strategy == SCAStrategy.BOM_OVERRIDE
    assert p.introduced_cves == []
    assert p.nexus_verified is True
    assert p.changes[0].new_version == "1.11.0"


def test_sca_planner_requests_nexus_approval_when_no_safe_version_in_nexus(tmp_path: Path):
    repo = _setup_multi_module_repo(tmp_path)
    nexus = FixtureNexusAdapter(versions_map={"org.apache.commons:commons-text": ["1.9"]})
    advisories = OfflineAdvisoryDB(
        entries=[
            AdvisoryEntry(
                cve_id="CVE-2022-42889",
                package="org.apache.commons:commons-text",
                affected_below="1.10.0",
                fixed_version="1.10.0",
            )
        ]
    )
    wo = WorkOrder(
        id="sca-missing",
        repo_id="payments",
        repo_path=repo,
        kind=WorkOrderKind.SCA,
        cve_ids=["CVE-2022-42889"],
        package_coord="org.apache.commons:commons-text:1.9",
        target_versions=["1.10.0"],
    )
    plans = SCAPlanner(nexus=nexus, advisory_db=advisories).plan([wo], repo)
    assert plans[0].strategy == SCAStrategy.NEEDS_APPROVAL
    assert plans[0].nexus_verified is False
    assert plans[0].approval_request is not None


def test_sca_planner_uses_exclusion_only_for_unused_transitive_and_rejects_unsafe_downgrade(tmp_path: Path):
    repo = _setup_multi_module_repo(tmp_path)
    # snakeyaml is NOT imported anywhere in App.java, and no newer version exists in Nexus -> EXCLUSION
    nexus = FixtureNexusAdapter(versions_map={"org.yaml:snakeyaml": ["1.30"]})
    advisories = OfflineAdvisoryDB(
        entries=[
            AdvisoryEntry(
                cve_id="CVE-2022-1471",
                package="org.yaml:snakeyaml",
                affected_below="2.0",
                fixed_version="2.0",
            )
        ]
    )
    wo = WorkOrder(
        id="sca-excl",
        repo_id="payments",
        repo_path=repo,
        kind=WorkOrderKind.SCA,
        cve_ids=["CVE-2022-1471"],
        package_coord="org.yaml:snakeyaml:1.30",
        target_versions=["2.0"],
        metadata={"is_transitive": True, "parent_dependency": "org.springframework.boot:spring-boot-starter-web"},
    )
    plans = SCAPlanner(nexus=nexus, advisory_db=advisories).plan([wo], repo)
    assert plans[0].strategy == SCAStrategy.EXCLUSION
    assert plans[0].changes[0].action == "exclude_transitive"

    # Now test last-resort safe DOWNGRADE when an older version in Nexus has 0 CVEs and dep IS used
    (repo / "payments-api/src/main/java/com/acme/YamlUse.java").write_text(
        "package com.acme;\nimport org.yaml.snakeyaml.Yaml;\nclass YamlUse {}\n",
        encoding="utf-8",
    )
    nexus_dg = FixtureNexusAdapter(versions_map={"org.yaml:snakeyaml": ["1.29", "1.30"]})
    adv_dg = OfflineAdvisoryDB(
        entries=[
            AdvisoryEntry(
                cve_id="CVE-2022-ONLY-130",
                package="org.yaml:snakeyaml",
                affected_versions={"1.30"},
                fixed_version="2.0",
            )
        ]
    )
    wo_dg = WorkOrder(
        id="sca-dg",
        repo_id="payments",
        repo_path=repo,
        kind=WorkOrderKind.SCA,
        cve_ids=["CVE-2022-ONLY-130"],
        package_coord="org.yaml:snakeyaml:1.30",
        target_versions=["2.0"],
    )
    plans_dg = SCAPlanner(nexus=nexus_dg, advisory_db=adv_dg).plan([wo_dg], repo)
    assert plans_dg[0].strategy == SCAStrategy.DOWNGRADE
    assert plans_dg[0].changes[0].new_version == "1.29"
    assert plans_dg[0].introduced_cves == []
