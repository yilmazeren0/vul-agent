from __future__ import annotations

import os
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any

import httpx

from vul_agent.adapters.base import FortifyAdapter, FortifyFinding
from vul_agent.config import NetworkConfig
from vul_agent.models import TaintNode

CATEGORY_TO_CWE: dict[str, str] = {
    "sql injection": "CWE-89",
    "path manipulation": "CWE-22",
    "path traversal": "CWE-22",
    "xml external entity injection": "CWE-611",
    "xxe": "CWE-611",
    "insecure randomness": "CWE-330",
    "weak random": "CWE-330",
    "cookie security: cookie not sent over ssl": "CWE-614",
    "cookie security: httponly not set": "CWE-1004",
    "insecure cookie": "CWE-614",
    "server-side request forgery": "CWE-918",
    "ssrf": "CWE-918",
    "command injection": "CWE-78",
    "os command injection": "CWE-78",
    "cross-site scripting": "CWE-79",
    "xss": "CWE-79",
    "log forging": "CWE-117",
    "log injection": "CWE-117",
    "access control: database": "CWE-639",
    "idor": "CWE-639",
    "unsafe deserialization": "CWE-502",
    "weak cryptographic hash": "CWE-328",
}


def map_category_to_cwe(category: str, explicit_cwe: str | None = None) -> str | None:
    if explicit_cwe:
        val = explicit_cwe.strip().upper()
        return val if val.startswith("CWE-") else f"CWE-{val}"
    lower = category.strip().lower()
    if lower in CATEGORY_TO_CWE:
        return CATEGORY_TO_CWE[lower]
    for key, cwe in CATEGORY_TO_CWE.items():
        if key in lower:
            return cwe
    return None


def _map_fortify_severity(raw: str | float | None) -> str:
    if raw is None:
        return "HIGH"
    if isinstance(raw, (int, float)):
        if raw >= 4.0:
            return "CRITICAL"
        if raw >= 3.0:
            return "HIGH"
        if raw >= 2.0:
            return "MEDIUM"
        return "LOW"
    s = str(raw).strip().upper()
    try:
        return _map_fortify_severity(float(s))
    except ValueError:
        pass
    if s in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
        return s
    return "HIGH"


def _local_tag(tag: str) -> str:
    if "}" in tag:
        return tag.split("}", 1)[1]
    return tag


class FortifyFPRStreamingAdapter(FortifyAdapter):
    """Offline fallback streaming parser for Fortify .fpr archives (audit.fvdl)."""

    def __init__(self, include_severities: set[str] | None = None):
        self.include_severities = include_severities or {"CRITICAL", "HIGH"}

    def fetch_findings(self, project_ref: str | Path) -> list[FortifyFinding]:
        fpr_path = Path(project_ref)
        if not fpr_path.exists():
            raise FileNotFoundError(f"Fortify FPR archive not found: {fpr_path}")

        snippets: dict[str, str] = {}
        node_pool: dict[str, dict[str, Any]] = {}
        suppressed_ids: set[str] = set()
        raw_vulns: list[dict[str, Any]] = []

        with zipfile.ZipFile(fpr_path, "r") as zf:
            names = zf.namelist()
            # 1. Read Fortify audit.xml if present (real Fortify stores issue suppressions & audit tags here!)
            audit_xml_name = next((n for n in names if n.endswith("audit.xml")), None)
            if audit_xml_name:
                with zf.open(audit_xml_name) as astream:
                    for _, elem in ET.iterparse(astream, events=("end",)):
                        if _local_tag(elem.tag) == "Issue":
                            iid = elem.attrib.get("instanceId", "").strip()
                            if iid and elem.attrib.get("suppressed", "").lower() == "true":
                                suppressed_ids.add(iid)
                            elem.clear()

            # 2. Stream-parse audit.fvdl (Vulnerabilities, UnifiedNodePool, Snippets)
            fvdl_name = next(
                (n for n in names if n.endswith("audit.fvdl") or n.endswith(".fvdl")),
                None,
            )
            if not fvdl_name:
                raise ValueError(f"No audit.fvdl found inside {fpr_path}")

            with zf.open(fvdl_name) as stream:
                in_node_pool = False
                for event, elem in ET.iterparse(stream, events=("start", "end")):
                    tag = _local_tag(elem.tag)
                    if event == "start":
                        if tag == "UnifiedNodePool":
                            in_node_pool = True
                        continue

                    if tag == "UnifiedNodePool":
                        in_node_pool = False
                        elem.clear()
                    elif in_node_pool and tag == "Node":
                        nid = elem.attrib.get("id", "")
                        parsed_node = self._parse_node_elem(elem)
                        if nid and parsed_node:
                            node_pool[nid] = parsed_node
                        elem.clear()
                    elif tag == "Snippet":
                        sid = elem.attrib.get("id", "")
                        text_el = next((c for c in elem if _local_tag(c.tag) == "Text"), None)
                        if sid and text_el is not None and text_el.text:
                            snippets[sid] = text_el.text.strip()
                        elem.clear()
                    elif tag == "Vulnerability":
                        parsed = self._parse_vulnerability_elem(elem)
                        if parsed is not None:
                            raw_vulns.append(parsed)
                        elem.clear()

        findings: list[FortifyFinding] = []
        for item in raw_vulns:
            if item["suppressed"] or item["instance_id"] in suppressed_ids:
                continue
            if item["severity"] not in self.include_severities:
                continue

            # Resolve both inline <Node> and <NodeRef id="..."/> entries from UnifiedNodePool
            resolved_raw_nodes: list[dict[str, Any]] = []
            for entry in item["trace_nodes"]:
                if "node_ref" in entry:
                    pooled = node_pool.get(entry["node_ref"])
                    if pooled:
                        resolved_raw_nodes.append(pooled)
                else:
                    resolved_raw_nodes.append(entry)

            trace_nodes: list[TaintNode] = []
            total = len(resolved_raw_nodes)
            for idx, node in enumerate(resolved_raw_nodes):
                if total == 1:
                    role = "SINK"
                elif idx == 0:
                    role = "SOURCE"
                elif idx == total - 1:
                    role = "SINK"
                else:
                    role = "PROPAGATOR"
                snippet_text = node.get("snippet_text") or snippets.get(node.get("snippet_id", ""), "")
                trace_nodes.append(
                    TaintNode(
                        file_path=node["path"],
                        line=node["line"],
                        method_name=node.get("method_name", ""),
                        snippet=snippet_text,
                        role=role,  # type: ignore[arg-type]
                    )
                )

            sink_node = trace_nodes[-1] if trace_nodes else None
            findings.append(
                FortifyFinding(
                    instance_id=item["instance_id"],
                    category=item["category"],
                    cwe_id=map_category_to_cwe(item["category"], item.get("cwe_id")),
                    severity=item["severity"],
                    sink_file=sink_node.file_path if sink_node else item.get("fallback_file", ""),
                    sink_line=sink_node.line if sink_node else item.get("fallback_line", 0),
                    sink_method=item.get("sink_method") or (sink_node.method_name if sink_node else ""),
                    sink_snippet=sink_node.snippet if sink_node else "",
                    suppressed=False,
                    taint_trace=trace_nodes,
                    raw_metadata=item.get("metadata", {}),
                )
            )

        return findings

    @staticmethod
    def _parse_node_elem(node_el: ET.Element) -> dict[str, Any] | None:
        src_loc = next((c for c in node_el if _local_tag(c.tag) == "SourceLocation"), None)
        action = next((c for c in node_el if _local_tag(c.tag) == "Action"), None)
        if src_loc is None:
            return None
        path = src_loc.attrib.get("path", "")
        line = int(src_loc.attrib.get("line", "0") or 0)
        snippet_id = src_loc.attrib.get("snippet", "")
        method = src_loc.attrib.get("method", "")
        if not method and action is not None and action.text:
            method = action.text.strip()
        return {
            "path": path,
            "line": line,
            "snippet_id": snippet_id,
            "method_name": method,
        }

    def _parse_vulnerability_elem(self, vuln_el: ET.Element) -> dict[str, Any] | None:
        category = ""
        subtype = ""
        explicit_cwe = None
        default_sev = None
        instance_id = ""
        instance_sev = None
        suppressed = False
        sink_method = ""
        fallback_file = ""
        fallback_line = 0
        trace_nodes: list[dict[str, Any]] = []

        for child in vuln_el.iter():
            tag = _local_tag(child.tag)
            if tag == "Type" and not category and child.text:
                category = child.text.strip()
            elif tag == "Subtype" and not subtype and child.text:
                subtype = child.text.strip()
            elif tag == "CWE" and child.text:
                explicit_cwe = child.text.strip()
            elif tag == "DefaultSeverity" and child.text:
                default_sev = child.text.strip()
            elif tag == "InstanceID" and child.text:
                instance_id = child.text.strip()
            elif tag == "InstanceSeverity" and child.text:
                instance_sev = child.text.strip()
            elif tag == "Suppressed" and child.text:
                suppressed = child.text.strip().lower() == "true"
            elif tag == "Function" and not sink_method:
                sink_method = child.attrib.get("name", "")
            elif tag == "Def":
                k = child.attrib.get("key", "")
                v = child.attrib.get("value", "")
                if k == "PrimaryLocation.file" and v and not fallback_file:
                    fallback_file = v
                elif k == "PrimaryLocation.line" and v.isdigit() and not fallback_line:
                    fallback_line = int(v)
            elif tag == "NodeRef":
                ref_id = child.attrib.get("id", "")
                if ref_id:
                    trace_nodes.append({"node_ref": ref_id})
            elif tag == "Node":
                parsed_node = self._parse_node_elem(child)
                if parsed_node is not None:
                    trace_nodes.append(parsed_node)

        full_category = f"{category}: {subtype}" if subtype else category
        severity = _map_fortify_severity(instance_sev or default_sev)
        if not instance_id:
            return None
        return {
            "instance_id": instance_id,
            "category": full_category,
            "cwe_id": explicit_cwe,
            "severity": severity,
            "suppressed": suppressed,
            "sink_method": sink_method,
            "fallback_file": fallback_file,
            "fallback_line": fallback_line,
            "trace_nodes": trace_nodes,
        }


class FortifySSCRestAdapter(FortifyAdapter):
    """Primary Fortify SSC REST API (/api/v1) adapter — zero fcli dependency."""

    def __init__(
        self,
        base_url: str,
        token: str | None = None,
        token_env: str = "FORTIFY_SSC_TOKEN",
        network: NetworkConfig | None = None,
        include_severities: set[str] | None = None,
        page_size: int = 200,
        client: httpx.Client | None = None,
    ):
        self.base_url = base_url.rstrip("/")
        self.token = token or os.environ.get(token_env, "")
        self.network = network or NetworkConfig()
        self.include_severities = include_severities or {"CRITICAL", "HIGH"}
        self.page_size = max(1, page_size)
        self._client = client
        self._owned_client: httpx.Client | None = None

    def _get_client(self) -> httpx.Client:
        if self._client is not None:
            return self._client
        if self._owned_client is None:
            self._owned_client = self.network.build_httpx_client(self.base_url)
        return self._owned_client

    def close(self) -> None:
        if self._owned_client is not None:
            self._owned_client.close()
            self._owned_client = None

    def _headers(self) -> dict[str, str]:
        headers = {"Accept": "application/json"}
        if self.token:
            headers["Authorization"] = f"FortifyToken {self.token}"
        return headers

    def fetch_findings(self, project_ref: str | Path) -> list[FortifyFinding]:
        project_version_id = str(project_ref)
        client = self._get_client()
        url = f"{self.base_url}/api/v1/projectVersions/{project_version_id}/issues"
        issues: list[dict[str, Any]] = []
        start = 0
        while True:
            resp = client.get(
                url,
                params={
                    "showsuppressed": "false",
                    "showremoved": "false",
                    "start": start,
                    "limit": self.page_size,
                },
                headers=self._headers(),
            )
            resp.raise_for_status()
            payload = resp.json()
            batch = payload.get("data", [])
            issues.extend(batch)
            total = payload.get("count")
            if not batch or len(batch) < self.page_size:
                break
            start += len(batch)
            if total is not None and start >= int(total):
                break

        findings: list[FortifyFinding] = []
        for issue in issues:
            if issue.get("suppressed") or issue.get("removed"):
                continue
            sev = _map_fortify_severity(issue.get("friority") or issue.get("severity"))
            if sev not in self.include_severities:
                continue

            issue_id = issue["id"]
            details_resp = client.get(
                f"{self.base_url}/api/v1/issueDetails/{issue_id}",
                headers=self._headers(),
            )
            details_resp.raise_for_status()
            details_data = details_resp.json().get("data", {})

            trace_nodes: list[TaintNode] = []
            raw_nodes = details_data.get("traceNodes", [])
            for idx, node in enumerate(raw_nodes):
                raw_role = str(node.get("nodeType", "")).upper()
                if raw_role in {"SOURCE", "PROPAGATOR", "SINK"}:
                    role = raw_role
                elif idx == 0 and len(raw_nodes) > 1:
                    role = "SOURCE"
                elif idx == len(raw_nodes) - 1:
                    role = "SINK"
                else:
                    role = "PROPAGATOR"
                trace_nodes.append(
                    TaintNode(
                        file_path=node.get("fullPath") or node.get("path") or "",
                        line=int(node.get("line", 0) or 0),
                        method_name=node.get("method", ""),
                        snippet=node.get("text", ""),
                        role=role,  # type: ignore[arg-type]
                    )
                )

            sink_file = issue.get("fullFileName") or (trace_nodes[-1].file_path if trace_nodes else "")
            sink_line = int(issue.get("lineNumber", 0) or (trace_nodes[-1].line if trace_nodes else 0))
            category = issue.get("issueName") or issue.get("category") or "Unknown"
            findings.append(
                FortifyFinding(
                    instance_id=str(issue.get("issueInstanceId") or issue_id),
                    category=category,
                    cwe_id=map_category_to_cwe(category, issue.get("cwe")),
                    severity=sev,  # type: ignore[arg-type]
                    sink_file=sink_file,
                    sink_line=sink_line,
                    sink_method=trace_nodes[-1].method_name if trace_nodes else "",
                    sink_snippet=trace_nodes[-1].snippet if trace_nodes else "",
                    suppressed=False,
                    taint_trace=trace_nodes,
                    raw_metadata={"ssc_issue_id": issue_id},
                )
            )
        return findings
