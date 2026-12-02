from __future__ import annotations

import json
import os
import secrets
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from threading import Lock
from typing import Any


class AuditStore:
    """SQLite WAL persistence for PR audit runs, findings, SARIF bundles, and operator events."""

    def __init__(self, data_dir: str) -> None:
        Path(data_dir).mkdir(parents=True, exist_ok=True)
        self.db_path = os.path.join(data_dir, "code_auditor.db")
        self._lock = Lock()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.executescript(
                """
                PRAGMA journal_mode=WAL;
                PRAGMA synchronous=NORMAL;
                PRAGMA foreign_keys=ON;
                PRAGMA busy_timeout=5000;

                CREATE TABLE IF NOT EXISTS audit_runs (
                    id TEXT PRIMARY KEY,
                    repository TEXT NOT NULL,
                    pr_number INTEGER NOT NULL DEFAULT 0,
                    file_path TEXT NOT NULL,
                    language TEXT NOT NULL,
                    security_score REAL NOT NULL,
                    merge_gate TEXT NOT NULL,
                    findings_count INTEGER NOT NULL,
                    critical_count INTEGER NOT NULL,
                    high_count INTEGER NOT NULL,
                    sarif_json TEXT NOT NULL,
                    ai_summary TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_audit_runs_created ON audit_runs(created_at DESC);

                CREATE TABLE IF NOT EXISTS audit_findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_id TEXT NOT NULL,
                    rule_id TEXT NOT NULL,
                    cwe TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    line_number INTEGER NOT NULL,
                    title TEXT NOT NULL,
                    snippet TEXT NOT NULL DEFAULT '',
                    remediation TEXT NOT NULL,
                    FOREIGN KEY (run_id) REFERENCES audit_runs(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS operator_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    detail TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );
                """
            )
            self._conn.commit()

    def ping(self) -> None:
        with self._lock:
            self._conn.execute("SELECT 1").fetchone()

    def save_run(self, payload: dict[str, Any]) -> dict[str, Any]:
        run_id = payload.get("id") or f"run-{secrets.token_hex(6)}"
        created_at = datetime.now(timezone.utc).isoformat()
        findings = payload.get("findings", [])

        with self._lock:
            self._conn.execute(
                """
                INSERT INTO audit_runs (
                    id, repository, pr_number, file_path, language,
                    security_score, merge_gate, findings_count, critical_count,
                    high_count, sarif_json, ai_summary, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    payload["repository"],
                    int(payload.get("pr_number", 0)),
                    payload["file_path"],
                    payload["language"],
                    float(payload["security_score"]),
                    payload["merge_gate"],
                    len(findings),
                    int(payload["critical_count"]),
                    int(payload["high_count"]),
                    json.dumps(payload["sarif"]),
                    payload.get("ai_summary", ""),
                    created_at,
                ),
            )
            for item in findings:
                self._conn.execute(
                    """
                    INSERT INTO audit_findings (
                        run_id, rule_id, cwe, severity, line_number, title, snippet, remediation
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        run_id,
                        item["rule_id"],
                        item["cwe"],
                        item["severity"],
                        int(item["line_number"]),
                        item["title"],
                        item.get("snippet", ""),
                        item["remediation"],
                    ),
                )
            self._conn.commit()

        return {
            "id": run_id,
            "repository": payload["repository"],
            "pr_number": int(payload.get("pr_number", 0)),
            "file_path": payload["file_path"],
            "language": payload["language"],
            "security_score": float(payload["security_score"]),
            "merge_gate": payload["merge_gate"],
            "findings_count": len(findings),
            "critical_count": int(payload["critical_count"]),
            "high_count": int(payload["high_count"]),
            "findings": findings,
            "sarif": payload["sarif"],
            "ai_summary": payload.get("ai_summary", ""),
            "created_at": created_at,
        }

    def list_runs(self, limit: int = 30) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT id, repository, pr_number, file_path, language,
                       security_score, merge_gate, findings_count, critical_count,
                       high_count, ai_summary, created_at
                FROM audit_runs ORDER BY created_at DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()
            out: list[dict[str, Any]] = []
            for row in rows:
                d = dict(row)
                f_rows = self._conn.execute(
                    """
                    SELECT rule_id, cwe, severity, line_number, title, snippet, remediation
                    FROM audit_findings WHERE run_id = ? ORDER BY line_number ASC
                    """,
                    (d["id"],),
                ).fetchall()
                d["findings"] = [dict(fr) for fr in f_rows]
                out.append(d)
            return out

    def get_sarif(self, run_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT sarif_json FROM audit_runs WHERE id = ?", (run_id,)).fetchone()
            if not row:
                return None
            return json.loads(row["sarif_json"])

    def record_event(self, actor: str, action: str, detail: str) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO operator_events (actor, action, detail, created_at) VALUES (?, ?, ?, ?)",
                (actor, action, detail, datetime.now(timezone.utc).isoformat()),
            )
            self._conn.commit()

    def list_events(self, limit: int = 30) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, actor, action, detail, created_at FROM operator_events ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]

    def close(self) -> None:
        with self._lock:
            self._conn.close()
