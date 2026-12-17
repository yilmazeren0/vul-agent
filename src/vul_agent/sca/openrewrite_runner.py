from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import yaml
from lxml import etree
from pydantic import BaseModel, Field

from vul_agent.models import PomChange, SCAPlan, SCAStrategy
from vul_agent.sca.pom_parser import MAVEN_NS


class ApplyResult(BaseModel):
    applied: bool
    engine: str = "xml_ast"
    modified_files: list[str] = Field(default_factory=list)
    rewrite_recipe_yaml: str = ""
    error: str = ""


def _q(tag: str, ns: str | None) -> str:
    return f"{{{ns}}}{tag}" if ns else tag


def _get_ns(root: etree._Element) -> str | None:
    if isinstance(root.tag, str) and root.tag.startswith("{"):
        return root.tag.split("}", 1)[0][1:]
    return None


def _find_child(elem: etree._Element, name: str, ns: str | None) -> etree._Element | None:
    return elem.find(_q(name, ns))


def _ensure_child(elem: etree._Element, name: str, ns: str | None) -> etree._Element:
    child = _find_child(elem, name, ns)
    if child is None:
        child = etree.SubElement(elem, _q(name, ns))
    return child


class OpenRewriteEngine:
    """
    Deterministically applies finalized SCAPlans via OpenRewrite recipes
    (org.openrewrite.maven:rewrite-maven-plugin) with exact lxml POM AST execution for offline speed.
    """

    def __init__(self, maven_cmd: str = "mvn"):
        self.maven_cmd = maven_cmd

    def generate_rewrite_yaml(self, plan: SCAPlan) -> str:
        recipe_list: list[dict] = []
        for change in [*plan.changes, *plan.pinned_cleanups]:
            if change.action == "upgrade_parent":
                recipe_list.append(
                    {
                        "org.openrewrite.maven.UpgradeParentVersion": {
                            "groupId": change.group_id,
                            "artifactId": change.artifact_id,
                            "newVersion": change.new_version,
                        }
                    }
                )
            elif change.action in {"upgrade_dependency", "downgrade_dependency"}:
                recipe_list.append(
                    {
                        "org.openrewrite.maven.UpgradeDependencyVersion": {
                            "groupId": change.group_id,
                            "artifactId": change.artifact_id,
                            "newVersion": change.new_version,
                        }
                    }
                )
            elif change.action == "override_dependency_management":
                recipe_list.append(
                    {
                        "org.openrewrite.maven.AddManagedDependency": {
                            "groupId": change.group_id,
                            "artifactId": change.artifact_id,
                            "version": change.new_version,
                            "onlyIfUsing": f"{change.group_id}:{change.artifact_id}",
                        }
                    }
                )
            elif change.action == "upgrade_property" and change.property_name:
                recipe_list.append(
                    {
                        "org.openrewrite.maven.ChangePropertyValue": {
                            "key": change.property_name,
                            "newValue": change.new_version,
                        }
                    }
                )
            elif change.action == "exclude_transitive":
                recipe_list.append(
                    {
                        "org.openrewrite.maven.ExcludeDependency": {
                            "groupId": change.exclusion_group_id,
                            "artifactId": change.exclusion_artifact_id,
                        }
                    }
                )
            elif change.action == "remove_version_pin":
                recipe_list.append("org.openrewrite.maven.RemoveRedundantDependencyVersions")

        doc = {
            "type": "specs.openrewrite.org/v1beta/recipe",
            "name": f"com.acme.vulagent.Remediate_{plan.work_order_id.replace(',', '_').replace('-', '_')}",
            "displayName": f"SCA Remediation ({plan.strategy.value})",
            "recipeList": recipe_list,
        }
        return yaml.safe_dump(doc, sort_keys=False)

    def apply_plan(
        self,
        plan: SCAPlan,
        repo_path: Path,
        prefer_maven_plugin: bool = True,
        env: dict[str, str] | None = None,
        timeout_seconds: int = 120,
    ) -> ApplyResult:
        if plan.strategy in {SCAStrategy.NEEDS_APPROVAL, SCAStrategy.NO_ACTION}:
            return ApplyResult(applied=False, engine="none", error=plan.approval_request or "No action")

        recipe_yaml = self.generate_rewrite_yaml(plan)

        all_changes = [*plan.changes, *plan.pinned_cleanups]
        has_property_pin_cleanup = any(
            c.action == "remove_version_pin" and c.property_name for c in all_changes
        )

        if prefer_maven_plugin and shutil.which(self.maven_cmd) and not has_property_pin_cleanup:
            recipe_file = repo_path / "rewrite.yml"
            target_poms = sorted({c.pom_path for c in all_changes})
            before_snapshots = {
                p: (repo_path / p).read_bytes()
                for p in target_poms
                if (repo_path / p).exists()
            }
            try:
                recipe_file.write_text(recipe_yaml, encoding="utf-8")
                recipe_name = f"com.acme.vulagent.Remediate_{plan.work_order_id.replace(',', '_').replace('-', '_')}"
                proc = subprocess.run(
                    [
                        self.maven_cmd,
                        "-q",
                        "org.openrewrite.maven:rewrite-maven-plugin:5.43.0:run",
                        f"-Drewrite.activeRecipes={recipe_name}",
                    ],
                    cwd=repo_path,
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=timeout_seconds,
                    check=False,
                )
                changed_by_plugin = [
                    p
                    for p, old_bytes in before_snapshots.items()
                    if (repo_path / p).exists() and (repo_path / p).read_bytes() != old_bytes
                ]
                if proc.returncode == 0 and changed_by_plugin:
                    return ApplyResult(
                        applied=True,
                        engine="openrewrite_maven_plugin",
                        modified_files=changed_by_plugin,
                        rewrite_recipe_yaml=recipe_yaml,
                    )
            except subprocess.TimeoutExpired:
                pass
            finally:
                if recipe_file.exists():
                    recipe_file.unlink()

        # Deterministic offline XML AST application (exact parity with generated recipe)
        modified: set[str] = set()
        for change in all_changes:
            pom_file = repo_path / change.pom_path
            if not pom_file.exists():
                return ApplyResult(
                    applied=False,
                    engine="xml_ast",
                    rewrite_recipe_yaml=recipe_yaml,
                    error=f"Target POM not found: {change.pom_path}",
                )
            self._apply_change_xml(pom_file, change)
            modified.add(change.pom_path)

        return ApplyResult(
            applied=True,
            engine="xml_ast",
            modified_files=sorted(modified),
            rewrite_recipe_yaml=recipe_yaml,
        )

    @staticmethod
    def _detect_indent_unit(pom_file: Path) -> str:
        raw = pom_file.read_text(encoding="utf-8", errors="ignore")
        for line in raw.splitlines():
            stripped = line.lstrip(" ")
            spaces = len(line) - len(stripped)
            if spaces >= 2 and stripped.startswith("<"):
                return "    " if spaces >= 4 else "  "
        return "  "

    def _apply_change_xml(self, pom_file: Path, change: PomChange) -> None:
        indent_unit = self._detect_indent_unit(pom_file)
        parser = etree.XMLParser(remove_blank_text=False)
        tree = etree.parse(str(pom_file), parser)
        root = tree.getroot()
        ns = _get_ns(root) or MAVEN_NS
        if _get_ns(root) is None:
            ns = None  # type: ignore[assignment]

        if change.action == "upgrade_parent":
            parent = _find_child(root, "parent", ns)
            if parent is not None:
                ver_el = _ensure_child(parent, "version", ns)
                ver_el.text = change.new_version

        elif change.action == "upgrade_property" and change.property_name:
            props = _ensure_child(root, "properties", ns)
            prop_el = _ensure_child(props, change.property_name, ns)
            prop_el.text = change.new_version

        elif change.action in {"upgrade_dependency", "downgrade_dependency"}:
            updated = False
            for container_name in ("dependencies",):
                container = _find_child(root, container_name, ns)
                if container is not None:
                    for dep in container.findall(_q("dependency", ns)):
                        g = (_find_child(dep, "groupId", ns).text or "").strip() if _find_child(dep, "groupId", ns) is not None else ""
                        a = (_find_child(dep, "artifactId", ns).text or "").strip() if _find_child(dep, "artifactId", ns) is not None else ""
                        if g == change.group_id and a == change.artifact_id:
                            ver_el = _ensure_child(dep, "version", ns)
                            ver_el.text = change.new_version
                            updated = True
            if not updated:
                self._upsert_dep_mgmt(root, ns, change)

        elif change.action == "override_dependency_management":
            self._upsert_dep_mgmt(root, ns, change)

        elif change.action == "exclude_transitive":
            deps = _find_child(root, "dependencies", ns)
            if deps is not None:
                for dep in deps.findall(_q("dependency", ns)):
                    g = (_find_child(dep, "groupId", ns).text or "").strip() if _find_child(dep, "groupId", ns) is not None else ""
                    a = (_find_child(dep, "artifactId", ns).text or "").strip() if _find_child(dep, "artifactId", ns) is not None else ""
                    if g == change.group_id and a == change.artifact_id:
                        exclusions = _ensure_child(dep, "exclusions", ns)
                        excl = etree.SubElement(exclusions, _q("exclusion", ns))
                        eg = etree.SubElement(excl, _q("groupId", ns))
                        eg.text = change.exclusion_group_id
                        ea = etree.SubElement(excl, _q("artifactId", ns))
                        ea.text = change.exclusion_artifact_id

        elif change.action == "remove_version_pin":
            if change.property_name:
                props = _find_child(root, "properties", ns)
                if props is not None:
                    prop_el = _find_child(props, change.property_name, ns)
                    if prop_el is not None:
                        props.remove(prop_el)
            elif change.group_id and change.artifact_id:
                deps = _find_child(root, "dependencies", ns)
                if deps is not None:
                    for dep in deps.findall(_q("dependency", ns)):
                        g = (_find_child(dep, "groupId", ns).text or "").strip() if _find_child(dep, "groupId", ns) is not None else ""
                        a = (_find_child(dep, "artifactId", ns).text or "").strip() if _find_child(dep, "artifactId", ns) is not None else ""
                        if g == change.group_id and a == change.artifact_id:
                            ver_el = _find_child(dep, "version", ns)
                            if ver_el is not None:
                                dep.remove(ver_el)

        etree.indent(tree, space=indent_unit)
        tree.write(str(pom_file), encoding="UTF-8", xml_declaration=True)

    def _upsert_dep_mgmt(self, root: etree._Element, ns: str | None, change: PomChange) -> None:
        dm = _ensure_child(root, "dependencyManagement", ns)
        deps = _ensure_child(dm, "dependencies", ns)
        for dep in deps.findall(_q("dependency", ns)):
            g = (_find_child(dep, "groupId", ns).text or "").strip() if _find_child(dep, "groupId", ns) is not None else ""
            a = (_find_child(dep, "artifactId", ns).text or "").strip() if _find_child(dep, "artifactId", ns) is not None else ""
            if g == change.group_id and a == change.artifact_id:
                _ensure_child(dep, "version", ns).text = change.new_version
                return
        dep = etree.SubElement(deps, _q("dependency", ns))
        etree.SubElement(dep, _q("groupId", ns)).text = change.group_id
        etree.SubElement(dep, _q("artifactId", ns)).text = change.artifact_id
        etree.SubElement(dep, _q("version", ns)).text = change.new_version
