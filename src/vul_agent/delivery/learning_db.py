from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pydantic import BaseModel


class GoldenFixRecord(BaseModel):
    id: int
    cwe_id: str
    pattern_key: str
    before_snippet: str
    after_snippet: str
    notes: str
    occurrences: int
    openrewrite_recipe_candidate: bool


class LearningDB:
    """
    Layer 6b SQLite Feedback, Learning Memory & Idempotency Run Store:
    - `runs`: idempotent concurrency lock & run history by (repo_id, finding_key)
    - `golden_fixes`: developer pre-merge overrides & validated patterns (promoted to OpenRewrite candidates >= 3)
    - `learned_guidance`: recurring review rejections & noise/FP rules
    - `eval_runs` & `eval_cases`: A/B ablation benchmark metrics history
    """

    def __init__(self, db_path: Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS runs (
                    repo_id TEXT NOT NULL,
                    finding_key TEXT NOT NULL,
                    work_order_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    tier TEXT,
                    updated_at TEXT NOT NULL,
                    metadata_json TEXT,
                    PRIMARY KEY (repo_id, finding_key)
                );

                CREATE TABLE IF NOT EXISTS golden_fixes (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    cwe_id TEXT NOT NULL,
                    pattern_key TEXT NOT NULL,
                    before_snippet TEXT NOT NULL,
                    after_snippet TEXT NOT NULL,
                    notes TEXT DEFAULT '',
                    occurrences INTEGER NOT NULL DEFAULT 1,
                    openrewrite_recipe_candidate INTEGER NOT NULL DEFAULT 0,
                    updated_at TEXT NOT NULL,
                    UNIQUE (cwe_id, pattern_key)
                );

                CREATE TABLE IF NOT EXISTS learned_guidance (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    cwe_id TEXT NOT NULL,
                    rule_text TEXT NOT NULL,
                    occurrences INTEGER NOT NULL DEFAULT 1,
                    updated_at TEXT NOT NULL,
                    UNIQUE (cwe_id, rule_text)
                );

                CREATE TABLE IF NOT EXISTS eval_runs (
                    run_id TEXT PRIMARY KEY,
                    profile_name TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    summary_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS eval_cases (
                    run_id TEXT NOT NULL,
                    case_id TEXT NOT NULL,
                    expected_outcome TEXT NOT NULL,
                    actual_outcome TEXT NOT NULL,
                    passed INTEGER NOT NULL,
                    tier TEXT NOT NULL,
                    tokens INTEGER NOT NULL DEFAULT 0,
                    latency_ms REAL NOT NULL DEFAULT 0.0,
                    details_json TEXT,
                    PRIMARY KEY (run_id, case_id)
                );
                """
            )

    @staticmethod
    def _now() -> str:
        return datetime.now(timezone.utc).isoformat()

    def acquire_run_lock(self, repo_id: str, finding_key: str, work_order_id: str = "") -> bool:
        conn = sqlite3.connect(str(self.db_path), isolation_level=None)
        try:
            conn.execute("BEGIN IMMEDIATE")
            cur = conn.execute(
                """
                INSERT INTO runs (repo_id, finding_key, work_order_id, status, updated_at)
                VALUES (?, ?, ?, 'IN_PROGRESS', ?)
                ON CONFLICT(repo_id, finding_key) DO UPDATE SET
                    work_order_id = excluded.work_order_id,
                    status = 'IN_PROGRESS',
                    updated_at = excluded.updated_at
                WHERE runs.status NOT IN ('IN_PROGRESS', 'COMPLETED')
                """,
                (repo_id, finding_key, work_order_id, self._now()),
            )
            acquired = cur.rowcount == 1
            conn.execute("COMMIT")
            return acquired
        except Exception:
            conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def record_run_result(
        self,
        repo_id: str,
        finding_key: str,
        work_order_id: str,
        status: str,
        tier: str,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO runs (repo_id, finding_key, work_order_id, status, tier, updated_at, metadata_json)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(repo_id, finding_key) DO UPDATE SET
                    work_order_id = excluded.work_order_id,
                    status = excluded.status,
                    tier = excluded.tier,
                    updated_at = excluded.updated_at,
                    metadata_json = excluded.metadata_json
                """,
                (
                    repo_id,
                    finding_key,
                    work_order_id,
                    status,
                    tier,
                    self._now(),
                    json.dumps(metadata or {}, ensure_ascii=False),
                ),
            )

    def ingest_developer_override(
        self,
        cwe_id: str,
        pattern_key: str,
        before_snippet: str,
        after_snippet: str,
        notes: str = "",
    ) -> GoldenFixRecord:
        cwe_norm = cwe_id.upper()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT id, occurrences FROM golden_fixes WHERE cwe_id = ? AND pattern_key = ?",
                (cwe_norm, pattern_key),
            ).fetchone()
            if row is None:
                occ = 1
                candidate = 0
                conn.execute(
                    """
                    INSERT INTO golden_fixes
                        (cwe_id, pattern_key, before_snippet, after_snippet, notes, occurrences, openrewrite_recipe_candidate, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (cwe_norm, pattern_key, before_snippet, after_snippet, notes, occ, candidate, self._now()),
                )
            else:
                occ = int(row["occurrences"]) + 1
                candidate = 1 if occ >= 3 else 0
                conn.execute(
                    """
                    UPDATE golden_fixes
                    SET before_snippet = ?, after_snippet = ?, notes = ?,
                        occurrences = ?, openrewrite_recipe_candidate = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (before_snippet, after_snippet, notes, occ, candidate, self._now(), row["id"]),
                )
            saved = conn.execute(
                "SELECT * FROM golden_fixes WHERE cwe_id = ? AND pattern_key = ?",
                (cwe_norm, pattern_key),
            ).fetchone()
            return GoldenFixRecord(
                id=saved["id"],
                cwe_id=saved["cwe_id"],
                pattern_key=saved["pattern_key"],
                before_snippet=saved["before_snippet"],
                after_snippet=saved["after_snippet"],
                notes=saved["notes"],
                occurrences=saved["occurrences"],
                openrewrite_recipe_candidate=bool(saved["openrewrite_recipe_candidate"]),
            )

    def find_golden_fix(self, cwe_id: str | None) -> GoldenFixRecord | None:
        if not cwe_id:
            return None
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM golden_fixes WHERE cwe_id = ? ORDER BY occurrences DESC, id DESC LIMIT 1",
                (cwe_id.upper(),),
            ).fetchone()
            if row is None:
                return None
            return GoldenFixRecord(
                id=row["id"],
                cwe_id=row["cwe_id"],
                pattern_key=row["pattern_key"],
                before_snippet=row["before_snippet"],
                after_snippet=row["after_snippet"],
                notes=row["notes"],
                occurrences=row["occurrences"],
                openrewrite_recipe_candidate=bool(row["openrewrite_recipe_candidate"]),
            )

    def record_learned_guidance(self, cwe_id: str, rule_text: str) -> None:
        cwe_norm = cwe_id.upper()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO learned_guidance (cwe_id, rule_text, occurrences, updated_at)
                VALUES (?, ?, 1, ?)
                ON CONFLICT(cwe_id, rule_text) DO UPDATE SET
                    occurrences = occurrences + 1,
                    updated_at = excluded.updated_at
                """,
                (cwe_norm, rule_text.strip(), self._now()),
            )

    def get_learned_guidance(self, cwe_id: str | None) -> list[str]:
        if not cwe_id:
            return []
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT rule_text FROM learned_guidance WHERE cwe_id = ? ORDER BY occurrences DESC LIMIT 5",
                (cwe_id.upper(),),
            ).fetchall()
            return [str(r["rule_text"]) for r in rows]

    def record_eval_run(
        self, run_id: str, profile_name: str, summary: dict[str, Any], cases: list[dict[str, Any]]
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO eval_runs (run_id, profile_name, created_at, summary_json) VALUES (?, ?, ?, ?)",
                (run_id, profile_name, self._now(), json.dumps(summary, ensure_ascii=False)),
            )
            for c in cases:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO eval_cases
                        (run_id, case_id, expected_outcome, actual_outcome, passed, tier, tokens, latency_ms, details_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        run_id,
                        c["case_id"],
                        c["expected_outcome"],
                        c["actual_outcome"],
                        1 if c["passed"] else 0,
                        c["tier"],
                        int(c.get("tokens", 0)),
                        float(c.get("latency_ms", 0.0)),
                        json.dumps(c.get("details", {}), ensure_ascii=False),
                    ),
                )
