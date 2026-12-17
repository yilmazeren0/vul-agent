from __future__ import annotations

from pathlib import Path

from pydantic import BaseModel, Field

from vul_agent.models import SearchReplaceBlock


class PatchApplyResult(BaseModel):
    applied: bool
    modified_files: list[str] = Field(default_factory=list)
    error: str = ""


def apply_search_replace(repo_path: Path, blocks: list[SearchReplaceBlock]) -> PatchApplyResult:
    """
    Atomically applies exact-match JSON SEARCH/REPLACE blocks.
    Every block MUST match uniquely (count == 1). On any mismatch or ambiguity,
    zero files are written to disk.
    """
    if not blocks:
        return PatchApplyResult(applied=False, error="No SEARCH/REPLACE blocks provided")

    repo_resolved = repo_path.resolve()
    originals: dict[Path, str] = {}
    staged_contents: dict[Path, str] = {}

    for idx, block in enumerate(blocks, start=1):
        target = (repo_resolved / block.file_path).resolve()
        # Prevent path escape outside repo worktree
        if repo_resolved not in target.parents and target != repo_resolved:
            return PatchApplyResult(
                applied=False,
                error=f"Block #{idx} attempts path traversal outside worktree: {block.file_path}",
            )
        if not target.exists():
            return PatchApplyResult(
                applied=False,
                error=f"Block #{idx} target file does not exist: {block.file_path}",
            )

        if target not in originals:
            orig_text = target.read_text(encoding="utf-8")
            originals[target] = orig_text
            staged_contents[target] = orig_text

        # Validate uniqueness against original file (as seen by LLM) AND staged buffer
        orig_occ = originals[target].count(block.search)
        if orig_occ == 0:
            return PatchApplyResult(
                applied=False,
                error=f"Block #{idx} SEARCH text not found in {block.file_path}",
            )
        if orig_occ > 1:
            return PatchApplyResult(
                applied=False,
                error=(
                    f"Block #{idx} SEARCH text is ambiguous (matched {orig_occ} times) "
                    f"in {block.file_path}; provide more surrounding context."
                ),
            )

        current = staged_contents[target]
        occurrences = current.count(block.search)
        if occurrences != 1:
            return PatchApplyResult(
                applied=False,
                error=(
                    f"Block #{idx} conflicts with an earlier block in {block.file_path} "
                    f"(staged matches={occurrences})."
                ),
            )

        staged_contents[target] = current.replace(block.search, block.replace, 1)

    # All blocks validated — commit atomically to worktree files
    modified: list[str] = []
    for path, new_text in staged_contents.items():
        path.write_text(new_text, encoding="utf-8")
        modified.append(path.relative_to(repo_resolved).as_posix())

    return PatchApplyResult(applied=True, modified_files=sorted(modified))
