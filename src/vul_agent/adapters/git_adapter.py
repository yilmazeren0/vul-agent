from __future__ import annotations

import json
import re
import shutil
import subprocess
import uuid
from pathlib import Path

from vul_agent.adapters.base import GitAdapter
from vul_agent.models import DeliveryArtifact


def _slugify(value: str) -> str:
    return re.sub(r"[^a-zA-Z0-9._-]+", "-", value).strip("-")[:48] or "work"


class LocalGitWorktreeAdapter(GitAdapter):
    """Manages isolated git worktrees so main branches are never dirtied."""

    def __init__(self, worktree_root: Path = Path(".worktrees")):
        self.worktree_root = worktree_root

    def create_worktree(self, repo_path: Path, branch_name: str) -> Path:
        repo_path = repo_path.resolve()
        self.worktree_root.mkdir(parents=True, exist_ok=True)
        unique_dir = self.worktree_root.resolve() / f"{_slugify(branch_name)}-{uuid.uuid4().hex[:8]}"
        # Detach HEAD so multiple parallel/repeat runs never collide on existing branch names
        subprocess.run(
            ["git", "worktree", "add", "--detach", str(unique_dir), "HEAD"],
            cwd=repo_path,
            check=True,
            capture_output=True,
            text=True,
        )
        # Create or reset local branch inside worktree cleanly
        subprocess.run(
            ["git", "checkout", "-B", branch_name],
            cwd=unique_dir,
            check=True,
            capture_output=True,
            text=True,
        )
        return unique_dir

    def remove_worktree(self, repo_path: Path, worktree_path: Path) -> None:
        repo_path = repo_path.resolve()
        worktree_path = worktree_path.resolve()
        try:
            subprocess.run(
                ["git", "worktree", "remove", "--force", str(worktree_path)],
                cwd=repo_path,
                check=False,
                capture_output=True,
                text=True,
            )
        finally:
            if worktree_path.exists():
                shutil.rmtree(worktree_path, ignore_errors=True)
            subprocess.run(
                ["git", "worktree", "prune"],
                cwd=repo_path,
                check=False,
                capture_output=True,
                text=True,
            )

    def diff_worktree(self, worktree_path: Path) -> str:
        proc = subprocess.run(
            ["git", "diff", "HEAD"],
            cwd=worktree_path,
            check=True,
            capture_output=True,
            text=True,
        )
        return proc.stdout

    def commit_changes(self, worktree_path: Path, message: str) -> str:
        subprocess.run(["git", "add", "-A"], cwd=worktree_path, check=True, capture_output=True)
        subprocess.run(
            ["git", "commit", "-m", message],
            cwd=worktree_path,
            check=True,
            capture_output=True,
            text=True,
        )
        rev = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=worktree_path,
            check=True,
            capture_output=True,
            text=True,
        )
        return rev.stdout.strip()

    def delete_branch(self, repo_path: Path, branch_name: str) -> None:
        if not branch_name:
            return
        subprocess.run(
            ["git", "branch", "-D", branch_name],
            cwd=repo_path.resolve(),
            check=False,
            capture_output=True,
            text=True,
        )

    def publish_delivery(
        self, repo_path: Path, artifact: DeliveryArtifact, output_dir: Path, diff_text: str = ""
    ) -> Path:
        output_dir.mkdir(parents=True, exist_ok=True)
        slug = _slugify(f"{artifact.tier.value.lower()}-{artifact.work_order_id}")
        json_path = output_dir / f"{slug}.json"
        md_path = output_dir / f"{slug}.md"
        if diff_text:
            (output_dir / f"{slug}.patch").write_text(diff_text, encoding="utf-8")
        json_path.write_text(
            json.dumps(artifact.model_dump(mode="json"), indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        md_sections = [
            f"# [{artifact.tier.value}] {artifact.pr_title or artifact.work_order_id}",
            "",
            f"- **Work Order:** `{artifact.work_order_id}`",
            f"- **Branch:** `{artifact.branch_name}`",
            "",
        ]
        if artifact.pr_body:
            md_sections.extend(["## Summary", artifact.pr_body, ""])
        if artifact.risk_summary:
            md_sections.extend(["## Risk Summary", artifact.risk_summary, ""])
        if artifact.test_plan:
            md_sections.extend(["## Targeted Test Plan", artifact.test_plan, ""])
        if artifact.false_positive_draft:
            md_sections.extend(["## Fortify False Positive Audit Draft", artifact.false_positive_draft, ""])
        if artifact.jira_comment:
            md_sections.extend(["## Jira / MR Technical Comment", artifact.jira_comment, ""])
        md_path.write_text("\n".join(md_sections), encoding="utf-8")
        return md_path
