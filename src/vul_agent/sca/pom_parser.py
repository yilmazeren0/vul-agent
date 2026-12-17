from __future__ import annotations

import re
from pathlib import Path

from lxml import etree
from pydantic import BaseModel, Field

MAVEN_NS = "http://maven.apache.org/POM/4.0.0"

# Maps Maven artifact group/name hints to Java import prefixes for unused-transitive checks
_ARTIFACT_IMPORT_HINTS: dict[str, tuple[str, ...]] = {
    "org.yaml:snakeyaml": ("org.yaml.snakeyaml",),
    "com.fasterxml.jackson.core:jackson-databind": ("com.fasterxml.jackson.databind",),
    "org.apache.commons:commons-text": ("org.apache.commons.text",),
    "org.apache.commons:commons-collections4": ("org.apache.commons.collections4",),
    "commons-io:commons-io": ("org.apache.commons.io",),
    "com.google.guava:guava": ("com.google.common",),
    "org.apache.logging.log4j:log4j-core": ("org.apache.logging.log4j",),
}


def _strip_ns(tag: str) -> str:
    return tag.split("}", 1)[1] if "}" in tag else tag


def _child_text(elem: etree._Element | None, name: str) -> str | None:
    if elem is None:
        return None
    for child in elem:
        if isinstance(child.tag, str) and _strip_ns(child.tag) == name:
            return (child.text or "").strip() or None
    return None


def _child_elem(elem: etree._Element | None, name: str) -> etree._Element | None:
    if elem is None:
        return None
    for child in elem:
        if isinstance(child.tag, str) and _strip_ns(child.tag) == name:
            return child
    return None


class MavenDependency(BaseModel):
    group_id: str
    artifact_id: str
    version: str | None = None
    scope: str | None = None
    in_dependency_management: bool = False

    @property
    def ga(self) -> str:
        return f"{self.group_id}:{self.artifact_id}"


class MavenPom(BaseModel):
    rel_path: str
    group_id: str = ""
    artifact_id: str = ""
    version: str = ""
    parent_group_id: str | None = None
    parent_artifact_id: str | None = None
    parent_version: str | None = None
    modules: list[str] = Field(default_factory=list)
    properties: dict[str, str] = Field(default_factory=dict)
    dependency_management: list[MavenDependency] = Field(default_factory=list)
    dependencies: list[MavenDependency] = Field(default_factory=list)


class MavenProjectGraph(BaseModel):
    repo_path: Path
    root_pom: MavenPom
    modules: list[MavenPom] = Field(default_factory=list)
    spring_boot_version: str | None = None
    spring_boot_pom_path: str = "pom.xml"

    def module_by_path(self, rel_path: str) -> MavenPom:
        for mod in self.modules:
            if mod.rel_path == rel_path:
                return mod
        raise KeyError(f"Module POM not found: {rel_path}")

    def find_dependency_poms(self, group_id: str, artifact_id: str) -> list[MavenPom]:
        ga = f"{group_id}:{artifact_id}"
        matched: list[MavenPom] = []
        for mod in self.modules:
            if any(d.ga == ga for d in mod.dependencies) or any(
                d.ga == ga for d in mod.dependency_management
            ):
                matched.append(mod)
        return matched


class MavenWorkspace:
    """Inspects single- or multi-module Maven workspaces."""

    @classmethod
    def inspect(cls, repo_path: Path) -> MavenProjectGraph:
        repo_path = repo_path.resolve()
        root_pom_file = repo_path / "pom.xml"
        if not root_pom_file.exists():
            raise FileNotFoundError(f"Root pom.xml not found in {repo_path}")

        root_pom = cls._parse_pom(root_pom_file, repo_path)
        modules: list[MavenPom] = [root_pom]
        visited: set[str] = {root_pom.rel_path}

        queue = list(root_pom.modules)
        while queue:
            mod_name = queue.pop(0)
            mod_pom_file = (repo_path / mod_name / "pom.xml").resolve()
            if not mod_pom_file.exists():
                continue
            rel = mod_pom_file.relative_to(repo_path).as_posix()
            if rel in visited:
                continue
            visited.add(rel)
            parsed = cls._parse_pom(mod_pom_file, repo_path)
            modules.append(parsed)
            for sub in parsed.modules:
                queue.append(str(Path(mod_name) / sub))

        boot_ver: str | None = None
        boot_pom = root_pom.rel_path
        for mod in modules:
            if (
                mod.parent_group_id == "org.springframework.boot"
                and mod.parent_artifact_id == "spring-boot-starter-parent"
                and mod.parent_version
            ):
                boot_ver = mod.parent_version
                boot_pom = mod.rel_path
                break
            for dm in mod.dependency_management:
                if (
                    dm.group_id == "org.springframework.boot"
                    and dm.artifact_id == "spring-boot-dependencies"
                    and dm.version
                ):
                    boot_ver = dm.version
                    boot_pom = mod.rel_path
                    break

        return MavenProjectGraph(
            repo_path=repo_path,
            root_pom=root_pom,
            modules=modules,
            spring_boot_version=boot_ver,
            spring_boot_pom_path=boot_pom,
        )

    @classmethod
    def _parse_pom(cls, pom_file: Path, repo_root: Path) -> MavenPom:
        tree = etree.parse(str(pom_file))
        root = tree.getroot()
        parent_el = _child_elem(root, "parent")

        properties: dict[str, str] = {}
        props_el = _child_elem(root, "properties")
        if props_el is not None:
            for p in props_el:
                if isinstance(p.tag, str):
                    properties[_strip_ns(p.tag)] = (p.text or "").strip()

        modules: list[str] = []
        mods_el = _child_elem(root, "modules")
        if mods_el is not None:
            for m in mods_el:
                if isinstance(m.tag, str) and _strip_ns(m.tag) == "module" and m.text:
                    modules.append(m.text.strip())

        dep_mgmt: list[MavenDependency] = []
        dm_el = _child_elem(root, "dependencyManagement")
        dm_deps_el = _child_elem(dm_el, "dependencies")
        if dm_deps_el is not None:
            for d in dm_deps_el:
                if isinstance(d.tag, str) and _strip_ns(d.tag) == "dependency":
                    dep_mgmt.append(
                        MavenDependency(
                            group_id=_child_text(d, "groupId") or "",
                            artifact_id=_child_text(d, "artifactId") or "",
                            version=_child_text(d, "version"),
                            scope=_child_text(d, "scope"),
                            in_dependency_management=True,
                        )
                    )

        deps: list[MavenDependency] = []
        deps_el = _child_elem(root, "dependencies")
        if deps_el is not None:
            for d in deps_el:
                if isinstance(d.tag, str) and _strip_ns(d.tag) == "dependency":
                    deps.append(
                        MavenDependency(
                            group_id=_child_text(d, "groupId") or "",
                            artifact_id=_child_text(d, "artifactId") or "",
                            version=_child_text(d, "version"),
                            scope=_child_text(d, "scope"),
                            in_dependency_management=False,
                        )
                    )

        return MavenPom(
            rel_path=pom_file.resolve().relative_to(repo_root).as_posix(),
            group_id=_child_text(root, "groupId") or _child_text(parent_el, "groupId") or "",
            artifact_id=_child_text(root, "artifactId") or "",
            version=_child_text(root, "version") or _child_text(parent_el, "version") or "",
            parent_group_id=_child_text(parent_el, "groupId"),
            parent_artifact_id=_child_text(parent_el, "artifactId"),
            parent_version=_child_text(parent_el, "version"),
            modules=modules,
            properties=properties,
            dependency_management=dep_mgmt,
            dependencies=deps,
        )

    @staticmethod
    def is_package_used_in_sources(repo_path: Path, group_id: str, artifact_id: str) -> bool:
        """Checks Java source files to verify whether a package is imported before allowing exclusion."""
        ga = f"{group_id}:{artifact_id}"
        prefixes = _ARTIFACT_IMPORT_HINTS.get(ga)
        if not prefixes:
            # Conservative fallback: derive probable package prefix from groupId
            prefixes = (group_id,)

        import_re = re.compile(r"^\s*import\s+(?:static\s+)?([a-zA-Z0-9_.*]+)\s*;", re.MULTILINE)
        for java_file in repo_path.rglob("*.java"):
            if "/target/" in java_file.as_posix():
                continue
            content = java_file.read_text(encoding="utf-8", errors="ignore")
            for match in import_re.finditer(content):
                imp = match.group(1)
                if any(imp.startswith(p) for p in prefixes):
                    return True
        return False
