"""SQLite 持久化：已确认的数据处理整改行动清单。"""

from __future__ import annotations

import json
import os
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any

DEFAULT_DB = "privacy_compliance.db"


def db_path() -> Path:
    return Path(os.getenv("PRIVACY_COMPLIANCE_DB", DEFAULT_DB)).expanduser()


class AssessmentStore:
    def __init__(self, path: Path | None = None) -> None:
        self.path = path or db_path()
        if self.path.parent != Path("."):
            self.path.parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as conn, conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS assessments (
                    assessment_id TEXT PRIMARY KEY,
                    case_id TEXT NOT NULL,
                    input_sha256 TEXT NOT NULL,
                    record_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    UNIQUE(case_id, input_sha256)
                )
                """
            )
            conn.commit()

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.path)

    def save(self, record: dict[str, Any]) -> dict[str, Any]:
        payload = json.dumps(record, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        with closing(self._connect()) as conn, conn:
            conn.execute(
                """
                INSERT INTO assessments
                    (assessment_id, case_id, input_sha256, record_json, created_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(case_id, input_sha256) DO NOTHING
                """,
                (
                    record["assessment_id"],
                    record["case_id"],
                    record["input_sha256"],
                    payload,
                    record["created_at"],
                ),
            )
            conn.commit()
            row = conn.execute(
                "SELECT record_json FROM assessments WHERE case_id = ? AND input_sha256 = ?",
                (record["case_id"], record["input_sha256"]),
            ).fetchone()
        if not row:
            raise RuntimeError("行动清单未能持久化")
        return json.loads(row[0])

    def get(self, assessment_id: str) -> dict[str, Any] | None:
        with closing(self._connect()) as conn, conn:
            row = conn.execute(
                "SELECT record_json FROM assessments WHERE assessment_id = ?",
                (assessment_id,),
            ).fetchone()
        return json.loads(row[0]) if row else None

    def find(self, case_id: str, input_sha256: str) -> dict[str, Any] | None:
        with closing(self._connect()) as conn, conn:
            row = conn.execute(
                "SELECT record_json FROM assessments WHERE case_id = ? AND input_sha256 = ?",
                (case_id, input_sha256),
            ).fetchone()
        return json.loads(row[0]) if row else None

    def count(self) -> int:
        with closing(self._connect()) as conn, conn:
            row = conn.execute("SELECT COUNT(*) FROM assessments").fetchone()
        return int(row[0]) if row else 0

    def list(self, limit: int = 50) -> list[dict[str, Any]]:
        with closing(self._connect()) as conn, conn:
            rows = conn.execute(
                "SELECT record_json FROM assessments ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
        return [json.loads(row[0]) for row in rows]
