from __future__ import annotations

from pathlib import Path

from vul_agent.adapters.base import NexusAdapter
from vul_agent.models import PomChange, SCAPlan, SCAStrategy, WorkOrder, WorkOrderKind
from vul_agent.sca.osv_runner import (
    AdvisoryEntry,
    OfflineAdvisoryDB,
    compare_versions,
    parse_maven_version,
)
from vul_agent.sca.pom_parser import MavenProjectGraph, MavenWorkspace

# Maps Spring Boot BOM property names to Maven groupId:artifactId coordinates
BOOT_PROPERTY_TO_GA: dict[str, str] = {
    "jackson-bom.version": "com.fasterxml.jackson.core:jackson-databind",
    "jackson.version": "com.fasterxml.jackson.core:jackson-databind",
    "snakeyaml.version": "org.yaml:snakeyaml",
    "spring-framework.version": "org.springframework:spring-webmvc",
    "tomcat.version": "org.apache.tomcat.embed:tomcat-embed-core",
    "commons-text.version": "org.apache.commons:commons-text",
}


def _split_coord(coord: str | None) -> tuple[str, str, str]:
    if not coord:
        return "", "", ""
    parts = coord.split(":")
    if len(parts) >= 3:
        return parts[0], parts[1], parts[2]
    if len(parts) == 2:
        return parts[0], parts[1], ""
    return "", parts[0], ""


def _major_minor(version: str) -> tuple[int, int]:
    nums = parse_maven_version(version)
    return (nums[0] if len(nums) > 0 else 0, nums[1] if len(nums) > 1 else 0)


class SCAPlanner:
    """
    Layer 2 Unified SCA Planner:
    Combines Jira target versions + OSV --no-introduce ROI + Nexus Gate + Version Pinning Cleaner.
    Strict Upgrade Hierarchy:
      1. BOOT_PATCH
      2. BOOT_MINOR
      3. BOM_OVERRIDE (same-minor safest patch first, then nearest approved safe version)
      4. EXCLUSION (only for unused transitive deps verified against Java imports)
      5. DOWNGRADE (last resort ONLY with zero introduced CVEs)
      6. NEEDS_APPROVAL (when no safe version exists in Nexus)
    """

    def __init__(
        self,
        nexus: NexusAdapter,
        advisory_db: OfflineAdvisoryDB | None = None,
        enable_pinning_cleaner: bool = True,
    ):
        self.nexus = nexus
        self.advisory_db = advisory_db or OfflineAdvisoryDB()
        self.enable_pinning_cleaner = enable_pinning_cleaner

    def plan(self, work_orders: list[WorkOrder], repo_path: Path) -> list[SCAPlan]:
        sca_orders = [w for w in work_orders if w.kind == WorkOrderKind.SCA]
        if not sca_orders:
            return []

        graph = MavenWorkspace.inspect(repo_path)
        self._enrich_advisory_db_from_orders(sca_orders)

        plans: list[SCAPlan] = []
        covered_order_ids: set[str] = set()

        # Step 1 & 2: Try Spring Boot Parent Patch, then Minor (highest ROI — closes multiple CVEs in 1 change)
        if graph.spring_boot_version:
            boot_plan, covered = self._try_boot_upgrade(graph, sca_orders)
            if boot_plan is not None:
                plans.append(boot_plan)
                covered_order_ids.update(covered)

        # Step 3-6: Plan remaining uncovered SCA orders individually
        for wo in sca_orders:
            if wo.id in covered_order_ids:
                continue
            plans.append(self._plan_single_order(wo, graph))

        return plans

    def _enrich_advisory_db_from_orders(self, orders: list[WorkOrder]) -> None:
        for wo in orders:
            g, a, v = _split_coord(wo.package_coord)
            if not (g and a and v):
                continue
            ga = f"{g}:{a}"
            existing = self.advisory_db.cves_for(ga, v)
            for cve in wo.cve_ids:
                if cve not in existing:
                    fix = wo.target_versions[0] if wo.target_versions else None
                    self.advisory_db.add_entry(
                        AdvisoryEntry(
                            cve_id=cve,
                            package=ga,
                            affected_below=fix,
                            affected_versions={v},
                            fixed_version=fix,
                        )
                    )

    def _try_boot_upgrade(
        self, graph: MavenProjectGraph, orders: list[WorkOrder]
    ) -> tuple[SCAPlan | None, set[str]]:
        current_boot = graph.spring_boot_version
        if not current_boot:
            return None, set()

        available = self.nexus.list_versions(
            "org.springframework.boot", "spring-boot-starter-parent"
        )
        cur_maj, cur_min = _major_minor(current_boot)

        # Rank candidates: first PATCH (same major & minor), then MINOR (same major, higher minor)
        patch_candidates = sorted(
            [
                v
                for v in available
                if compare_versions(v, current_boot) > 0 and _major_minor(v) == (cur_maj, cur_min)
            ],
            key=parse_maven_version,
        )
        minor_candidates = sorted(
            [
                v
                for v in available
                if compare_versions(v, current_boot) > 0
                and parse_maven_version(v)[0] == cur_maj
                and _major_minor(v)[1] > cur_min
            ],
            key=parse_maven_version,
        )

        for strategy, candidates in (
            (SCAStrategy.BOOT_PATCH, patch_candidates),
            (SCAStrategy.BOOT_MINOR, minor_candidates),
        ):
            best_plan: SCAPlan | None = None
            best_covered: set[str] = set()

            for cand_boot in candidates:
                bom = self.advisory_db.bom_for_boot(cand_boot)
                if not bom:
                    continue
                fixed_cves: set[str] = set()
                introduced_cves: set[str] = set()
                covered_ids: set[str] = set()

                for wo in orders:
                    g, a, old_v = _split_coord(wo.package_coord)
                    ga = f"{g}:{a}"
                    if ga not in bom or not old_v:
                        continue
                    new_v = bom[ga]
                    intro = self.advisory_db.introduced_cves(ga, old_v, new_v)
                    introduced_cves.update(intro)
                    fixed = self.advisory_db.fixed_cves(ga, old_v, new_v)
                    if fixed and not intro:
                        fixed_cves.update(fixed)
                        covered_ids.add(wo.id)

                # --no-introduce enforcement
                if introduced_cves or not fixed_cves:
                    continue

                cleanups = (
                    self._find_obsolete_pins(graph, bom) if self.enable_pinning_cleaner else []
                )
                changes = [
                    PomChange(
                        pom_path=graph.spring_boot_pom_path,
                        action="upgrade_parent",
                        group_id="org.springframework.boot",
                        artifact_id="spring-boot-starter-parent",
                        old_version=current_boot,
                        new_version=cand_boot,
                        reason=f"{strategy.value} upgrade closes {len(fixed_cves)} CVE(s) with 0 new CVEs",
                    )
                ]
                roi = len(fixed_cves) / float(max(1, len(changes)))
                if best_plan is None or roi > best_plan.roi_score:
                    best_plan = SCAPlan(
                        work_order_id=",".join(sorted(covered_ids)),
                        strategy=strategy,
                        target_pom=graph.spring_boot_pom_path,
                        changes=changes,
                        pinned_cleanups=cleanups,
                        expected_fixed_cves=sorted(fixed_cves),
                        introduced_cves=[],
                        roi_score=roi,
                        nexus_verified=True,
                        rationale=(
                            f"Spring Boot {strategy.value}: {current_boot} -> {cand_boot} "
                            f"closes {sorted(fixed_cves)} and cleans {len(cleanups)} obsolete pin(s)."
                        ),
                    )
                    best_covered = covered_ids

            if best_plan is not None:
                return best_plan, best_covered

        return None, set()

    def _find_obsolete_pins(
        self, graph: MavenProjectGraph, new_bom: dict[str, str]
    ) -> list[PomChange]:
        """Version Pinning Cleaner: removes manual property/dep pins now superseded by Parent BOM."""
        cleanups: list[PomChange] = []
        for mod in graph.modules:
            for prop_name, prop_val in mod.properties.items():
                ga = BOOT_PROPERTY_TO_GA.get(prop_name)
                if ga and ga in new_bom and compare_versions(new_bom[ga], prop_val) >= 0:
                    cleanups.append(
                        PomChange(
                            pom_path=mod.rel_path,
                            action="remove_version_pin",
                            property_name=prop_name,
                            old_version=prop_val,
                            new_version=new_bom[ga],
                            reason=f"Parent BOM manages {ga} at {new_bom[ga]} (>= pinned {prop_val})",
                        )
                    )
            for dep in mod.dependencies:
                if dep.version and not dep.version.startswith("${"):
                    if dep.ga in new_bom and compare_versions(new_bom[dep.ga], dep.version) >= 0:
                        cleanups.append(
                            PomChange(
                                pom_path=mod.rel_path,
                                action="remove_version_pin",
                                group_id=dep.group_id,
                                artifact_id=dep.artifact_id,
                                old_version=dep.version,
                                new_version=new_bom[dep.ga],
                                reason=f"Parent BOM manages {dep.ga} at {new_bom[dep.ga]} (>= pinned {dep.version})",
                            )
                        )
        return cleanups

    def _plan_single_order(self, wo: WorkOrder, graph: MavenProjectGraph) -> SCAPlan:
        g, a, old_v = _split_coord(wo.package_coord)
        ga = f"{g}:{a}"
        target_poms = graph.find_dependency_poms(g, a)
        target_pom = target_poms[0].rel_path if target_poms else graph.root_pom.rel_path

        nexus_versions = sorted(self.nexus.list_versions(g, a), key=parse_maven_version)
        cur_maj, cur_min = _major_minor(old_v)

        # Step 3: BOM_OVERRIDE — try same-minor safe patches first, then higher safe versions in Nexus
        upgrade_candidates = [v for v in nexus_versions if compare_versions(v, old_v) > 0]
        # Sort: same major.minor first, then same major, then lowest safe version (minimal diff)
        upgrade_candidates.sort(
            key=lambda v: (
                0 if _major_minor(v) == (cur_maj, cur_min) else (1 if parse_maven_version(v)[0] == cur_maj else 2),
                parse_maven_version(v),
            )
        )

        # Prioritize Jira target versions if they are in Nexus AND safe
        prioritized: list[str] = []
        for tv in wo.target_versions:
            if tv in upgrade_candidates and tv not in prioritized:
                prioritized.append(tv)
        for v in upgrade_candidates:
            if v not in prioritized:
                prioritized.append(v)

        for cand in prioritized:
            intro = self.advisory_db.introduced_cves(ga, old_v, cand)
            if intro:
                continue  # --no-introduce gate rejects this candidate!
            remaining = self.advisory_db.cves_for(ga, cand) & set(wo.cve_ids)
            if remaining:
                continue  # does not close the target CVE(s)
            action = (
                "upgrade_dependency"
                if any(d.ga == ga and d.version for m in target_poms for d in m.dependencies)
                else "override_dependency_management"
            )
            return SCAPlan(
                work_order_id=wo.id,
                strategy=SCAStrategy.BOM_OVERRIDE,
                target_pom=target_pom,
                changes=[
                    PomChange(
                        pom_path=target_pom,
                        action=action,  # type: ignore[arg-type]
                        group_id=g,
                        artifact_id=a,
                        old_version=old_v,
                        new_version=cand,
                        reason=f"Safe Nexus-verified version {cand} closes {wo.cve_ids} with 0 introduced CVEs",
                    )
                ],
                expected_fixed_cves=list(wo.cve_ids),
                introduced_cves=[],
                roi_score=float(max(1, len(wo.cve_ids))),
                nexus_verified=True,
                rationale=f"BOM/Dependency override {ga}: {old_v} -> {cand} (Nexus verified, 0 new CVEs).",
            )

        # Step 4: EXCLUSION — only if transitive (explicitly marked OR not declared directly) AND unused in Java source
        is_direct_dep = any(d.ga == ga for m in graph.modules for d in m.dependencies)
        is_transitive = bool(wo.metadata.get("is_transitive", False)) or (not is_direct_dep)
        parent_dep = str(wo.metadata.get("parent_dependency", ""))
        if is_transitive and not MavenWorkspace.is_package_used_in_sources(graph.repo_path, g, a):
            pg, pa, _ = _split_coord(parent_dep)
            if not (pg and pa):
                pg, pa = "org.springframework.boot", "spring-boot-starter-web"
            parent_poms = graph.find_dependency_poms(pg, pa)
            excl_pom = parent_poms[0].rel_path if parent_poms else target_pom
            return SCAPlan(
                work_order_id=wo.id,
                strategy=SCAStrategy.EXCLUSION,
                target_pom=excl_pom,
                changes=[
                    PomChange(
                        pom_path=excl_pom,
                        action="exclude_transitive",
                        group_id=pg,
                        artifact_id=pa,
                        exclusion_group_id=g,
                        exclusion_artifact_id=a,
                        reason=f"Transitive dependency {ga} is unused in project sources; safely excluded from {excl_pom}.",
                    )
                ],
                expected_fixed_cves=list(wo.cve_ids),
                introduced_cves=[],
                roi_score=float(max(1, len(wo.cve_ids))),
                nexus_verified=True,
                rationale=f"Excluded unused transitive dependency {ga} from {pg}:{pa} in {excl_pom}.",
            )

        # Step 5: DOWNGRADE — last resort ONLY if strictly 0 new CVEs introduced & closes target CVEs
        downgrade_candidates = sorted(
            [v for v in nexus_versions if compare_versions(v, old_v) < 0],
            key=parse_maven_version,
            reverse=True,
        )
        for cand in downgrade_candidates:
            intro = self.advisory_db.introduced_cves(ga, old_v, cand)
            remaining = self.advisory_db.cves_for(ga, cand) & set(wo.cve_ids)
            if not intro and not remaining:
                return SCAPlan(
                    work_order_id=wo.id,
                    strategy=SCAStrategy.DOWNGRADE,
                    target_pom=target_pom,
                    changes=[
                        PomChange(
                            pom_path=target_pom,
                            action="downgrade_dependency",
                            group_id=g,
                            artifact_id=a,
                            old_version=old_v,
                            new_version=cand,
                            reason=f"Last-resort safe downgrade {old_v} -> {cand} with 0 introduced CVEs",
                        )
                    ],
                    expected_fixed_cves=list(wo.cve_ids),
                    introduced_cves=[],
                    roi_score=float(max(1, len(wo.cve_ids))) * 0.5,
                    nexus_verified=True,
                    rationale=f"Last-resort downgrade {ga}: {old_v} -> {cand} (zero new CVEs).",
                )

        # Step 6: NEEDS_APPROVAL — no safe approved version in Nexus (do not break the build!)
        requested = wo.target_versions[0] if wo.target_versions else "latest-safe"
        return SCAPlan(
            work_order_id=wo.id,
            strategy=SCAStrategy.NEEDS_APPROVAL,
            target_pom=target_pom,
            expected_fixed_cves=[],
            introduced_cves=[],
            roi_score=0.0,
            nexus_verified=False,
            approval_request=(
                f"Nexus repository lacks a safe approved version for {ga} "
                f"(current={old_v}, requested={requested}, CVEs={wo.cve_ids}). "
                f"Please ingest/approve {ga}:{requested} into internal Nexus."
            ),
            rationale="Blocked at Nexus Gate to avoid broken build on unapproved artifact version.",
        )
