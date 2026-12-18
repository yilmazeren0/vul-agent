from __future__ import annotations

import re
from pathlib import Path
from typing import Iterable

from pydantic import BaseModel, Field

from vul_agent.adapters.base import FortifyFinding, JiraTicket, PrismaFinding
from vul_agent.models import TaintNode, WorkOrder, WorkOrderKind

_SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:[\\/]")


def normalize_repo_path(raw_path: str, repo_root: Path) -> str:
    """Normalizes absolute, Windows, or container build paths to repo-relative POSIX paths."""
    if not raw_path:
        return ""
    cleaned = raw_path.strip().replace("\\", "/")
    cleaned = _WINDOWS_DRIVE_RE.sub("", cleaned).lstrip("/")

    repo_resolved = repo_root.resolve()
    # Direct relative match (strictly confined inside repo_resolved — blocks ../ escapes)
    candidate = (repo_resolved / cleaned).resolve()
    if repo_resolved in candidate.parents and candidate.exists():
        return candidate.relative_to(repo_resolved).as_posix()

    # Try stripping leading path segments (handles /workspace/app/... or C:/jenkins/workspace/svc/...)
    parts = [p for p in cleaned.split("/") if p and p not in {".", ".."}]
    for idx in range(len(parts)):
        sub = "/".join(parts[idx:])
        sub_cand = (repo_resolved / sub).resolve()
        if repo_resolved in sub_cand.parents and sub_cand.exists():
            return sub_cand.relative_to(repo_resolved).as_posix()

    # Common Java/Maven source anchor fallback even if file does not yet exist on disk
    safe_joined = "/".join(parts)
    for marker in ("src/main/java/", "src/test/java/", "src/main/resources/", "pom.xml", "build.gradle"):
        pos = safe_joined.find(marker)
        if pos != -1:
            return safe_joined[pos:]

    return safe_joined


class IngestionReport(BaseModel):
    work_orders: list[WorkOrder] = Field(default_factory=list)
    filtered_os_count: int = 0
    grouped_sast_count: int = 0
    sca_count: int = 0
    sast_count: int = 0


class IngestionHub:
    """Layer 1: Normalizes Jira, Prisma Cloud (app-only), and Fortify SSC/FPR into canonical WorkOrders."""

    def ingest(
        self,
        repo_id: str,
        repo_path: Path,
        jira_tickets: Iterable[JiraTicket] = (),
        prisma_findings: Iterable[PrismaFinding] = (),
        filtered_os_count: int = 0,
        fortify_findings: Iterable[FortifyFinding] = (),
    ) -> IngestionReport:
        tickets = list(jira_tickets)
        sca_orders = self._build_sca_orders(repo_id, repo_path, list(prisma_findings), tickets)
        sast_orders, grouped_count = self._build_sast_orders(
            repo_id, repo_path, list(fortify_findings), tickets
        )

        all_orders = sorted(
            [*sca_orders, *sast_orders],
            key=lambda w: (_SEVERITY_RANK.get(w.severity, 9), w.kind.value, w.id),
        )
        return IngestionReport(
            work_orders=all_orders,
            filtered_os_count=filtered_os_count,
            grouped_sast_count=grouped_count,
            sca_count=len(sca_orders),
            sast_count=len(sast_orders),
        )

    def _build_sca_orders(
        self,
        repo_id: str,
        repo_path: Path,
        prisma_findings: list[PrismaFinding],
        tickets: list[JiraTicket],
    ) -> list[WorkOrder]:
        # Group Prisma findings by package_name + package_version so multiple CVEs in same artifact merge
        grouped: dict[tuple[str, str], list[PrismaFinding]] = {}
        for pf in prisma_findings:
            key = (pf.package_name, pf.package_version)
            grouped.setdefault(key, []).append(pf)

        orders: list[WorkOrder] = []
        matched_ticket_keys: set[str] = set()

        for idx, ((pkg_name, pkg_ver), items) in enumerate(sorted(grouped.items()), start=1):
            cves = sorted({i.cve_id for i in items if i.cve_id})
            best_sev = min((i.severity for i in items), key=lambda s: _SEVERITY_RANK.get(s, 9))
            target_versions: list[str] = []
            for item in items:
                if item.fixed_version and item.fixed_version not in target_versions:
                    target_versions.append(item.fixed_version)

            jira_key: str | None = None
            for t in tickets:
                cve_overlap = bool(set(t.cve_ids) & set(cves))
                pkg_match = bool(t.package_coord and pkg_name and t.package_coord.startswith(pkg_name))
                if cve_overlap or pkg_match:
                    jira_key = jira_key or t.key
                    matched_ticket_keys.add(t.key)
                    for tv in t.target_versions:
                        if tv not in target_versions:
                            target_versions.append(tv)

            coord = f"{pkg_name}:{pkg_ver}" if pkg_ver and not pkg_name.endswith(f":{pkg_ver}") else pkg_name
            orders.append(
                WorkOrder(
                    id=f"sca-{repo_id}-{idx}",
                    repo_id=repo_id,
                    repo_path=repo_path,
                    kind=WorkOrderKind.SCA,
                    severity=best_sev,  # type: ignore[arg-type]
                    cve_ids=cves,
                    package_coord=coord,
                    package_type=items[0].package_type,
                    jira_key=jira_key,
                    target_versions=target_versions,
                )
            )

        # Include Jira-only SCA tickets (when Prisma report wasn't supplied for a ticket)
        extra_idx = len(orders) + 1
        for t in tickets:
            if t.key in matched_ticket_keys or not t.package_coord:
                continue
            orders.append(
                WorkOrder(
                    id=f"sca-{repo_id}-{extra_idx}",
                    repo_id=repo_id,
                    repo_path=repo_path,
                    kind=WorkOrderKind.SCA,
                    severity=t.severity,
                    cve_ids=list(t.cve_ids),
                    package_coord=t.package_coord,
                    package_type="jar",
                    jira_key=t.key,
                    target_versions=list(t.target_versions),
                )
            )
            extra_idx += 1

        return orders

    def _build_sast_orders(
        self,
        repo_id: str,
        repo_path: Path,
        fortify_findings: list[FortifyFinding],
        tickets: list[JiraTicket],
    ) -> tuple[list[WorkOrder], int]:
        # Group Fortify findings by normalized sink (repo_relative_path:line:category)
        sink_groups: dict[tuple[str, int, str], list[FortifyFinding]] = {}
        for ff in fortify_findings:
            if ff.suppressed:
                continue
            norm_sink = normalize_repo_path(ff.sink_file, repo_path)
            key = (norm_sink, ff.sink_line, ff.category.strip().lower())
            sink_groups.setdefault(key, []).append(ff)

        grouped_merges = 0
        orders: list[WorkOrder] = []
        for idx, ((norm_sink, sink_line, _cat_low), items) in enumerate(
            sorted(sink_groups.items()), start=1
        ):
            if len(items) > 1:
                grouped_merges += len(items) - 1

            best_sev = min((i.severity for i in items), key=lambda s: _SEVERITY_RANK.get(s, 9))
            primary = items[0]
            traces: list[list[TaintNode]] = []
            instance_ids: list[str] = []
            for item in items:
                instance_ids.append(item.instance_id)
                norm_trace = [
                    TaintNode(
                        file_path=normalize_repo_path(n.file_path, repo_path),
                        line=n.line,
                        method_name=n.method_name,
                        snippet=n.snippet,
                        role=n.role,
                    )
                    for n in item.taint_trace
                ]
                if norm_trace:
                    traces.append(norm_trace)

            jira_key: str | None = None
            for t in tickets:
                if set(t.fortify_instance_ids) & set(instance_ids):
                    jira_key = t.key
                    break

            orders.append(
                WorkOrder(
                    id=f"sast-{repo_id}-{idx}",
                    repo_id=repo_id,
                    repo_path=repo_path,
                    kind=WorkOrderKind.SAST,
                    severity=best_sev,  # type: ignore[arg-type]
                    cwe_id=primary.cwe_id,
                    category=primary.category,
                    jira_key=jira_key,
                    sink_file=norm_sink,
                    sink_line=sink_line,
                    sink_method=primary.sink_method,
                    sink_snippet=primary.sink_snippet,
                    taint_traces=traces,
                    fortify_instance_ids=instance_ids,
                )
            )

        return orders, grouped_merges
