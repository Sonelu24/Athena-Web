#!/usr/bin/env python3
# Copyright (c) 2026 Alexandru Iosif Mocanu (Sonelu). All rights reserved.
"""
Athena-Web v2.2 - Persistent SQLite Storage & Telemetry Extractor
Pure Python standard library (sqlite3 + json + re + threading).
"""

import json
import os
import re
import sqlite3
import threading
import time
from pathlib import Path

DEFAULT_DB_PATH = Path(__file__).resolve().parent / "data" / "athena_history.db"

MITRE_ID_RE = re.compile(r"\b(T1\d{3}(?:\.\d{3})?)\b")
CRIT_LINE_RE = re.compile(
    r"\[(?:CRITICAL|COMPROMISED)\s*\]|\[CVSS\s+[\d.]+\s+CRITICAL\]|\[CRITICAL\s+ALERT",
    re.I,
)
HIGH_LINE_RE = re.compile(
    r"\[(?:HIGH|ALERT)\s*\]|\[CVSS\s+[\d.]+\s+HIGH\s*\]",
    re.I,
)
MED_LINE_RE = re.compile(
    r"\[(?:MEDIUM|MODERATE|WARN(?:ING)?)\s*\]|\[CVSS\s+[\d.]+\s+(?:MEDIUM|MODERATE)\s*\]",
    re.I,
)
SUMMARY_SKIP_RE = re.compile(r"^\s*(?:\[!\]\s*)?(?:SUMMARY|VERDICT)\s*:", re.I)


def extract_telemetry(output: str) -> dict:
    """Extracts severity finding counts and unique MITRE ATT&CK IDs from tool stdout."""
    if not output:
        return {
            "critical_count": 0,
            "high_count": 0,
            "medium_count": 0,
            "mitre_tags": [],
        }

    critical_count = 0
    high_count = 0
    medium_count = 0

    for line in output.splitlines():
        if SUMMARY_SKIP_RE.search(line) or "VERDICT:" in line or "Verdict:" in line:
            continue
        if CRIT_LINE_RE.search(line):
            critical_count += 1
        elif HIGH_LINE_RE.search(line):
            high_count += 1
        elif MED_LINE_RE.search(line):
            medium_count += 1

    mitre_tags = sorted(set(MITRE_ID_RE.findall(output)))
    return {
        "critical_count": critical_count,
        "high_count": high_count,
        "medium_count": medium_count,
        "mitre_tags": mitre_tags,
    }


def _row_to_job(row: sqlite3.Row, include_output: bool = True) -> dict:
    """Converts a SQLite row from `jobs` into an API-friendly dictionary."""
    try:
        args = json.loads(row["args_json"] or "[]")
    except Exception:
        args = []
    try:
        mitre_tags = json.loads(row["mitre_tags"] or "[]")
    except Exception:
        mitre_tags = []

    item = {
        "id": row["id"],
        "tool": row["tool"],
        "tool_name": row["tool_name"],
        "team": row["team"],
        "args": args,
        "status": row["status"],
        "exit_code": row["exit_code"],
        "critical_count": row["critical_count"],
        "high_count": row["high_count"],
        "medium_count": row["medium_count"],
        "mitre_tags": mitre_tags,
        "duration": row["duration_sec"],
        "duration_sec": row["duration_sec"],
        "created_at": row["created_at"],
        "finished_at": row["finished_at"],
    }
    if include_output:
        item["output"] = row["output"]
    else:
        raw_out = row["output"] or ""
        item["output_bytes"] = len(raw_out.encode("utf-8", errors="replace"))
    return item


def _row_to_audit(row: sqlite3.Row, include_html: bool = True) -> dict:
    """Converts a SQLite row from `audits` into an API-friendly dictionary."""
    try:
        mitre_tags = json.loads(row["mitre_tags"] or "[]")
    except Exception:
        mitre_tags = []
    try:
        tools = json.loads(row["tools_json"] or "[]")
    except Exception:
        tools = []

    item = {
        "id": row["id"],
        "profile": row["profile"],
        "target": row["target"],
        "grade": row["grade"],
        "score": row["score"],
        "critical_count": row["critical_count"],
        "high_count": row["high_count"],
        "medium_count": row["medium_count"],
        "mitre_tags": mitre_tags,
        "tools": tools,
        "created_at": row["created_at"],
    }
    if include_html:
        item["html_report"] = row["html_report"]
    return item


class HistoryStore:
    """Thread-safe SQLite persistence layer for Athena-Web jobs and chained audits."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        resolved = Path(db_path or os.environ.get("ATHENA_DB_PATH") or DEFAULT_DB_PATH)
        self.db_path = resolved
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.db_path), timeout=30.0, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL;")
            cur.execute("PRAGMA synchronous=NORMAL;")
            cur.execute("PRAGMA foreign_keys=ON;")
            cur.executescript(
                """
                CREATE TABLE IF NOT EXISTS jobs (
                    id TEXT PRIMARY KEY,
                    tool TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    team TEXT NOT NULL,
                    args_json TEXT NOT NULL,
                    status TEXT NOT NULL,
                    exit_code INTEGER,
                    output TEXT NOT NULL DEFAULT '',
                    critical_count INTEGER NOT NULL DEFAULT 0,
                    high_count INTEGER NOT NULL DEFAULT 0,
                    medium_count INTEGER NOT NULL DEFAULT 0,
                    mitre_tags TEXT NOT NULL DEFAULT '[]',
                    duration_sec REAL,
                    created_at REAL NOT NULL,
                    finished_at REAL
                );

                CREATE INDEX IF NOT EXISTS idx_jobs_created ON jobs(created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_jobs_team ON jobs(team, created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_jobs_tool ON jobs(tool, created_at DESC);

                CREATE TABLE IF NOT EXISTS audits (
                    id TEXT PRIMARY KEY,
                    profile TEXT NOT NULL,
                    target TEXT NOT NULL,
                    grade TEXT NOT NULL,
                    score INTEGER NOT NULL,
                    critical_count INTEGER NOT NULL DEFAULT 0,
                    high_count INTEGER NOT NULL DEFAULT 0,
                    medium_count INTEGER NOT NULL DEFAULT 0,
                    mitre_tags TEXT NOT NULL DEFAULT '[]',
                    tools_json TEXT NOT NULL DEFAULT '[]',
                    html_report TEXT NOT NULL DEFAULT '',
                    created_at REAL NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_audits_created ON audits(created_at DESC);
                """
            )
            self._conn.commit()

    def close(self) -> None:
        """Closes the underlying SQLite connection cleanly."""
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    def insert_job(self, job: dict) -> None:
        """Inserts a newly queued job record into SQLite."""
        output = job.get("output") or ""
        telemetry = extract_telemetry(output)
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO jobs (
                    id, tool, tool_name, team, args_json, status, exit_code, output,
                    critical_count, high_count, medium_count, mitre_tags,
                    duration_sec, created_at, finished_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    status=excluded.status,
                    exit_code=excluded.exit_code,
                    output=excluded.output,
                    critical_count=excluded.critical_count,
                    high_count=excluded.high_count,
                    medium_count=excluded.medium_count,
                    mitre_tags=excluded.mitre_tags,
                    duration_sec=excluded.duration_sec,
                    finished_at=excluded.finished_at
                """,
                (
                    job["id"],
                    job["tool"],
                    job["tool_name"],
                    job["team"],
                    json.dumps(job.get("args", [])),
                    job.get("status", "queued"),
                    job.get("exit_code"),
                    output,
                    telemetry["critical_count"],
                    telemetry["high_count"],
                    telemetry["medium_count"],
                    json.dumps(telemetry["mitre_tags"]),
                    job.get("duration"),
                    float(job.get("created_at") or time.time()),
                    job.get("finished_at"),
                ),
            )
            self._conn.commit()

    def finalize_job(self, job: dict) -> dict:
        """Extracts telemetry and commits the final job state to SQLite."""
        output = job.get("output") or ""
        telemetry = extract_telemetry(output)
        job.update(telemetry)
        with self._lock:
            self._conn.execute(
                """
                UPDATE jobs SET
                    status = ?,
                    exit_code = ?,
                    output = ?,
                    critical_count = ?,
                    high_count = ?,
                    medium_count = ?,
                    mitre_tags = ?,
                    duration_sec = ?,
                    finished_at = ?
                WHERE id = ?
                """,
                (
                    job.get("status", "completed"),
                    job.get("exit_code"),
                    output,
                    telemetry["critical_count"],
                    telemetry["high_count"],
                    telemetry["medium_count"],
                    json.dumps(telemetry["mitre_tags"]),
                    job.get("duration"),
                    job.get("finished_at"),
                    job["id"],
                ),
            )
            self._conn.commit()
        return telemetry

    def get_job(self, job_id: str) -> dict | None:
        """Retrieves a full job record by ID."""
        with self._lock:
            row = self._conn.execute("SELECT * FROM jobs WHERE id = ?", (job_id,)).fetchone()
        return _row_to_job(row, include_output=True) if row else None

    def list_history(
        self,
        team: str | None = None,
        query: str | None = None,
        limit: int = 40,
    ) -> list[dict]:
        """Lists historical jobs filtered by optional team ('red'|'blue') and search query."""
        limit = max(1, min(int(limit), 200))
        clauses: list[str] = []
        params: list[object] = []

        if team and team.lower() in ("red", "blue"):
            clauses.append("team = ?")
            params.append(team.lower())

        if query and query.strip():
            like = f"%{query.strip()}%"
            clauses.append("(tool LIKE ? OR tool_name LIKE ? OR args_json LIKE ? OR output LIKE ? OR mitre_tags LIKE ?)")
            params.extend([like, like, like, like, like])

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM jobs {where_sql} ORDER BY created_at DESC LIMIT ?"
        params.append(limit)

        with self._lock:
            rows = self._conn.execute(sql, tuple(params)).fetchall()
        return [_row_to_job(r, include_output=False) for r in rows]

    def delete_job(self, job_id: str) -> bool:
        """Deletes a single job record from history. Returns True if deleted."""
        with self._lock:
            cur = self._conn.execute("DELETE FROM jobs WHERE id = ?", (job_id,))
            self._conn.commit()
            return cur.rowcount > 0

    def clear_history(self, team: str | None = None) -> int:
        """Clears saved job history (optionally scoped to one team). Returns deleted count."""
        with self._lock:
            if team and team.lower() in ("red", "blue"):
                cur = self._conn.execute("DELETE FROM jobs WHERE team = ?", (team.lower(),))
            else:
                cur = self._conn.execute("DELETE FROM jobs")
            self._conn.commit()
            return cur.rowcount

    def insert_audit(self, audit: dict) -> None:
        """Saves a chained audit record and rendered HTML report to SQLite."""
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO audits (
                    id, profile, target, grade, score,
                    critical_count, high_count, medium_count,
                    mitre_tags, tools_json, html_report, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    grade=excluded.grade,
                    score=excluded.score,
                    critical_count=excluded.critical_count,
                    high_count=excluded.high_count,
                    medium_count=excluded.medium_count,
                    mitre_tags=excluded.mitre_tags,
                    tools_json=excluded.tools_json,
                    html_report=excluded.html_report
                """,
                (
                    audit["id"],
                    audit["profile"],
                    audit["target"],
                    audit["grade"],
                    int(audit["score"]),
                    int(audit.get("critical_count", 0)),
                    int(audit.get("high_count", 0)),
                    int(audit.get("medium_count", 0)),
                    json.dumps(audit.get("mitre_tags", [])),
                    json.dumps(audit.get("tools", [])),
                    audit.get("html_report", ""),
                    float(audit.get("created_at") or time.time()),
                ),
            )
            self._conn.commit()

    def get_audit(self, audit_id: str) -> dict | None:
        """Retrieves an audit record by ID."""
        with self._lock:
            row = self._conn.execute("SELECT * FROM audits WHERE id = ?", (audit_id,)).fetchone()
        return _row_to_audit(row, include_html=True) if row else None

    def list_audits(self, limit: int = 20) -> list[dict]:
        """Lists saved chained audits ordered newest first."""
        limit = max(1, min(int(limit), 100))
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM audits ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
        return [_row_to_audit(r, include_html=False) for r in rows]

    def count_stats(self) -> dict:
        """Returns persistent job and audit counts for /api/status."""
        with self._lock:
            total_jobs = self._conn.execute("SELECT COUNT(*) FROM jobs").fetchone()[0]
            total_audits = self._conn.execute("SELECT COUNT(*) FROM audits").fetchone()[0]
        return {
            "total_jobs": int(total_jobs),
            "total_audits": int(total_audits),
        }
