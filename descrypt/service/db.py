"""SQLite persistence layer for quarantine item metadata and append-only audit log."""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class QuarantineDB:
    """Thread-safe SQLite store for quarantine metadata and audit history."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _init_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS items (
                    item_id TEXT PRIMARY KEY,
                    sha256 TEXT NOT NULL,
                    size_bytes INTEGER NOT NULL,
                    state TEXT NOT NULL,
                    verdict TEXT,
                    score INTEGER,
                    original_filename TEXT NOT NULL,
                    source_url TEXT NOT NULL,
                    referrer TEXT NOT NULL,
                    content_type TEXT NOT NULL,
                    triage_json TEXT,
                    report_json TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    deleted_at TEXT
                )
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    action TEXT NOT NULL,
                    item_id TEXT,
                    sha256 TEXT,
                    verdict TEXT,
                    detail TEXT NOT NULL
                )
                """
            )
            self._conn.commit()

    def insert_item(self, row: dict[str, Any]) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO items (
                    item_id, sha256, size_bytes, state, verdict, score,
                    original_filename, source_url, referrer, content_type,
                    triage_json, report_json, created_at, updated_at, expires_at, deleted_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    row["item_id"],
                    row["sha256"],
                    row["size_bytes"],
                    row["state"],
                    row.get("verdict"),
                    row.get("score"),
                    row["original_filename"],
                    row["source_url"],
                    row["referrer"],
                    row["content_type"],
                    row.get("triage_json"),
                    row.get("report_json"),
                    row["created_at"],
                    row["updated_at"],
                    row["expires_at"],
                    row.get("deleted_at"),
                ),
            )
            self._conn.commit()

    def update_item(
        self,
        item_id: str,
        *,
        state: str | None = None,
        verdict: str | None = None,
        score: int | None = None,
        triage: dict[str, Any] | None = None,
        report: dict[str, Any] | None = None,
        deleted_at: str | None = None,
    ) -> None:
        sets: list[str] = ["updated_at = ?"]
        vals: list[Any] = [utc_now_iso()]
        if state is not None:
            sets.append("state = ?")
            vals.append(state)
        if verdict is not None:
            sets.append("verdict = ?")
            vals.append(verdict)
        if score is not None:
            sets.append("score = ?")
            vals.append(score)
        if triage is not None:
            sets.append("triage_json = ?")
            vals.append(json.dumps(triage))
        if report is not None:
            sets.append("report_json = ?")
            vals.append(json.dumps(report))
        if deleted_at is not None:
            sets.append("deleted_at = ?")
            vals.append(deleted_at)

        vals.append(item_id)
        sql = f"UPDATE items SET {', '.join(sets)} WHERE item_id = ?"
        with self._lock:
            self._conn.execute(sql, vals)
            self._conn.commit()

    def get_item(self, item_id: str) -> dict[str, Any] | None:
        with self._lock:
            cur = self._conn.execute(
                "SELECT * FROM items WHERE item_id = ?", (item_id,)
            )
            row = cur.fetchone()
            return dict(row) if row is not None else None

    def list_items(
        self,
        *,
        state: str | None = None,
        verdict: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        where: list[str] = []
        params: list[Any] = []
        if state:
            where.append("state = ?")
            params.append(state)
        if verdict:
            where.append("verdict = ?")
            params.append(verdict)
        clause = f"WHERE {' AND '.join(where)}" if where else ""

        with self._lock:
            total = self._conn.execute(
                f"SELECT COUNT(*) FROM items {clause}", params
            ).fetchone()[0]
            rows = self._conn.execute(
                f"SELECT * FROM items {clause} ORDER BY created_at DESC LIMIT ? OFFSET ?",
                params + [limit, offset],
            ).fetchall()
            return [dict(r) for r in rows], int(total)

    def list_expired_active_items(self, now_iso: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM items WHERE state != 'DELETED' AND expires_at <= ?",
                (now_iso,),
            ).fetchall()
            return [dict(r) for r in rows]

    def append_audit(
        self,
        *,
        action: str,
        item_id: str | None,
        sha256: str | None,
        verdict: str | None,
        detail: str,
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO audit_log (timestamp, action, item_id, sha256, verdict, detail)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (utc_now_iso(), action, item_id, sha256, verdict, detail),
            )
            self._conn.commit()

    def list_audit(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
            return [dict(r) for r in rows]
