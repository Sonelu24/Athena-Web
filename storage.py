#!/usr/bin/env python3
# Copyright (c) 2026 Alexandru Iosif Mocanu (Sonelu). All rights reserved.
"""
Athena v3.0 - Unified Persistent SQLite Storage, Mini-SIEM Tables & Telemetry Extractor
Shared across Athena-Web and Athena-CLI (WAL mode, zero external dependencies).

Schema v3.0 (100% backward compatible with v2.2 databases via automatic ALTER migration):
  - jobs            : tool runs from Web & CLI (with workspace_id & source)
  - audits          : chained multi-tool executive audits (with workspace_id)
  - findings        : normalized deduplicated findings with MITRE ATT&CK & fingerprint
  - iocs            : extracted entity table (ip, domain, url, sha256, md5, cve, email)
  - ioc_links       : cross-tool entity links driving the IOC pivot graph
  - incidents       : correlated & manual SOC incident tickets (lifecycle tracked)
  - incident_notes  : timestamped analyst investigation timeline & state transitions
  - cli_history     : lightweight CLI command history (legacy compatible)
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from extensions import DEFAULT_WORKSPACE_ID

UNIFIED_DB_PATH = Path.home() / ".athena" / "athena.db"
DEFAULT_DB_PATH = UNIFIED_DB_PATH
SCHEMA_VERSION = "3.0"

VALID_INCIDENT_STATUSES = ("OPEN", "INVESTIGATING", "CONTAINED", "CLOSED", "FALSE_POSITIVE")
VALID_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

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


def resolve_db_path(db_path: str | Path | None = None, *, prefer_cli_env: bool = False) -> Path:
    """Resolves the unified Athena SQLite DB path (~/.athena/athena.db or ATHENA_DB_PATH)."""
    if db_path is not None and str(db_path).strip():
        return Path(db_path)
    env_unified = os.environ.get("ATHENA_DB_PATH", "").strip()
    if env_unified:
        return Path(env_unified)
    if prefer_cli_env:
        env_cli = os.environ.get("ATHENA_CLI_DB_PATH", "").strip()
        if env_cli:
            return Path(env_cli)
    return UNIFIED_DB_PATH


def extract_telemetry(output: str) -> dict[str, Any]:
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


def _safe_json_loads(raw: str | None, default: Any) -> Any:
    try:
        return json.loads(raw) if raw else default
    except Exception:
        return default


def _row_to_job(row: sqlite3.Row, include_output: bool = True) -> dict[str, Any]:
    """Converts a SQLite row from `jobs` into an API-friendly dictionary."""
    keys = row.keys()
    item: dict[str, Any] = {
        "id": row["id"],
        "workspace_id": row["workspace_id"] if "workspace_id" in keys else DEFAULT_WORKSPACE_ID,
        "source": row["source"] if "source" in keys else "web",
        "tool": row["tool"],
        "tool_name": row["tool_name"],
        "team": row["team"],
        "args": _safe_json_loads(row["args_json"], []),
        "status": row["status"],
        "exit_code": row["exit_code"],
        "critical_count": row["critical_count"],
        "high_count": row["high_count"],
        "medium_count": row["medium_count"],
        "mitre_tags": _safe_json_loads(row["mitre_tags"], []),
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


def _row_to_audit(row: sqlite3.Row, include_html: bool = True) -> dict[str, Any]:
    """Converts a SQLite row from `audits` into an API-friendly dictionary."""
    keys = row.keys()
    item: dict[str, Any] = {
        "id": row["id"],
        "workspace_id": row["workspace_id"] if "workspace_id" in keys else DEFAULT_WORKSPACE_ID,
        "profile": row["profile"],
        "target": row["target"],
        "grade": row["grade"],
        "score": row["score"],
        "critical_count": row["critical_count"],
        "high_count": row["high_count"],
        "medium_count": row["medium_count"],
        "mitre_tags": _safe_json_loads(row["mitre_tags"], []),
        "tools": _safe_json_loads(row["tools_json"], []),
        "created_at": row["created_at"],
    }
    if include_html:
        item["html_report"] = row["html_report"]
    return item


def _row_to_finding(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "workspace_id": row["workspace_id"],
        "job_id": row["job_id"],
        "audit_id": row["audit_id"],
        "tool": row["tool"],
        "team": row["team"],
        "severity": row["severity"],
        "title": row["title"],
        "detail": row["detail"],
        "mitre_id": row["mitre_id"],
        "asset": row["asset"],
        "fingerprint": row["fingerprint"],
        "created_at": row["created_at"],
    }


def _row_to_incident(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "workspace_id": row["workspace_id"],
        "title": row["title"],
        "severity": row["severity"],
        "status": row["status"],
        "rule_id": row["rule_id"],
        "primary_ioc": row["primary_ioc"],
        "mitre_tags": _safe_json_loads(row["mitre_tags"], []),
        "linked_job_ids": _safe_json_loads(row["linked_job_ids"], []),
        "linked_finding_ids": _safe_json_loads(row["linked_finding_ids"], []),
        "assignee": row["assignee"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
        "closed_at": row["closed_at"],
    }


class HistoryStore:
    """Thread-safe WAL SQLite persistence layer for Athena Jobs, Audits & Mini-SIEM."""

    def __init__(self, db_path: str | Path | None = None, *, prefer_cli_env: bool = False) -> None:
        self.db_path = resolve_db_path(db_path, prefer_cli_env=prefer_cli_env)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.db_path), timeout=30.0, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _ensure_column(self, cur: sqlite3.Cursor, table: str, column: str, definition: str) -> None:
        """Migration helper: adds a column if missing without losing existing rows."""
        cols = {r[1] for r in cur.execute(f"PRAGMA table_info({table})").fetchall()}
        if column not in cols:
            cur.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")

    def _init_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL;")
            cur.execute("PRAGMA synchronous=NORMAL;")
            cur.execute("PRAGMA foreign_keys=ON;")
            cur.execute("PRAGMA busy_timeout=15000;")

            cur.executescript(
                """
                CREATE TABLE IF NOT EXISTS meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS jobs (
                    id TEXT PRIMARY KEY,
                    workspace_id TEXT NOT NULL DEFAULT 'default',
                    source TEXT NOT NULL DEFAULT 'web',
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

                CREATE TABLE IF NOT EXISTS audits (
                    id TEXT PRIMARY KEY,
                    workspace_id TEXT NOT NULL DEFAULT 'default',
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

                CREATE TABLE IF NOT EXISTS findings (
                    id TEXT PRIMARY KEY,
                    workspace_id TEXT NOT NULL DEFAULT 'default',
                    job_id TEXT NOT NULL,
                    audit_id TEXT NOT NULL DEFAULT '',
                    tool TEXT NOT NULL,
                    team TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    title TEXT NOT NULL,
                    detail TEXT NOT NULL DEFAULT '',
                    mitre_id TEXT NOT NULL DEFAULT '',
                    asset TEXT NOT NULL DEFAULT '',
                    fingerprint TEXT NOT NULL,
                    created_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS iocs (
                    id TEXT PRIMARY KEY,
                    workspace_id TEXT NOT NULL DEFAULT 'default',
                    ioc_type TEXT NOT NULL,
                    value TEXT NOT NULL,
                    first_seen REAL NOT NULL,
                    last_seen REAL NOT NULL,
                    hit_count INTEGER NOT NULL DEFAULT 1
                );

                CREATE TABLE IF NOT EXISTS ioc_links (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ioc_id TEXT NOT NULL,
                    job_id TEXT NOT NULL,
                    tool TEXT NOT NULL,
                    team TEXT NOT NULL,
                    severity TEXT NOT NULL DEFAULT 'INFO',
                    context_line TEXT NOT NULL DEFAULT '',
                    seen_at REAL NOT NULL,
                    FOREIGN KEY (ioc_id) REFERENCES iocs(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS incidents (
                    id TEXT PRIMARY KEY,
                    workspace_id TEXT NOT NULL DEFAULT 'default',
                    title TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'OPEN',
                    rule_id TEXT NOT NULL DEFAULT 'MANUAL',
                    primary_ioc TEXT NOT NULL DEFAULT '',
                    mitre_tags TEXT NOT NULL DEFAULT '[]',
                    linked_job_ids TEXT NOT NULL DEFAULT '[]',
                    linked_finding_ids TEXT NOT NULL DEFAULT '[]',
                    assignee TEXT NOT NULL DEFAULT '',
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL,
                    closed_at REAL
                );

                CREATE TABLE IF NOT EXISTS incident_notes (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id TEXT NOT NULL,
                    author TEXT NOT NULL DEFAULT 'analyst',
                    action TEXT NOT NULL DEFAULT 'COMMENT',
                    note TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    FOREIGN KEY (incident_id) REFERENCES incidents(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS cli_history (
                    id TEXT PRIMARY KEY,
                    kind TEXT NOT NULL,
                    command TEXT NOT NULL,
                    team TEXT NOT NULL,
                    args_json TEXT NOT NULL,
                    exit_code INTEGER,
                    duration_sec REAL,
                    summary TEXT NOT NULL,
                    details TEXT NOT NULL DEFAULT '',
                    created_at REAL NOT NULL
                );
                """
            )

            # Backward-compatible v2.2 -> v3.0 column migrations
            self._ensure_column(cur, "jobs", "workspace_id", "TEXT NOT NULL DEFAULT 'default'")
            self._ensure_column(cur, "jobs", "source", "TEXT NOT NULL DEFAULT 'web'")
            self._ensure_column(cur, "audits", "workspace_id", "TEXT NOT NULL DEFAULT 'default'")
            self._ensure_column(cur, "findings", "workspace_id", "TEXT NOT NULL DEFAULT 'default'")
            self._ensure_column(cur, "iocs", "workspace_id", "TEXT NOT NULL DEFAULT 'default'")
            self._ensure_column(cur, "incidents", "workspace_id", "TEXT NOT NULL DEFAULT 'default'")

            # Indexes (created after migrations so workspace_id always exists)
            cur.executescript(
                """
                CREATE INDEX IF NOT EXISTS idx_jobs_created ON jobs(created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_jobs_team ON jobs(team, created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_jobs_tool ON jobs(tool, created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_jobs_ws ON jobs(workspace_id, created_at DESC);

                CREATE INDEX IF NOT EXISTS idx_audits_created ON audits(created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_audits_ws ON audits(workspace_id, created_at DESC);

                CREATE UNIQUE INDEX IF NOT EXISTS idx_findings_dedup
                    ON findings(workspace_id, job_id, fingerprint);
                CREATE INDEX IF NOT EXISTS idx_findings_ws_sev
                    ON findings(workspace_id, severity, created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_findings_tool
                    ON findings(workspace_id, tool, created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_findings_mitre
                    ON findings(workspace_id, mitre_id);
                CREATE INDEX IF NOT EXISTS idx_findings_job
                    ON findings(job_id);

                CREATE UNIQUE INDEX IF NOT EXISTS idx_iocs_ws_type_val
                    ON iocs(workspace_id, ioc_type, value);
                CREATE INDEX IF NOT EXISTS idx_iocs_hits
                    ON iocs(workspace_id, hit_count DESC, last_seen DESC);

                CREATE UNIQUE INDEX IF NOT EXISTS idx_ioc_links_dedup
                    ON ioc_links(ioc_id, job_id, tool);
                CREATE INDEX IF NOT EXISTS idx_ioc_links_job
                    ON ioc_links(job_id);

                CREATE INDEX IF NOT EXISTS idx_incidents_ws_status
                    ON incidents(workspace_id, status, updated_at DESC);
                CREATE INDEX IF NOT EXISTS idx_incidents_rule_ioc
                    ON incidents(workspace_id, rule_id, primary_ioc);
                CREATE INDEX IF NOT EXISTS idx_incident_notes_inc
                    ON incident_notes(incident_id, created_at ASC);
                """
            )

            cur.execute(
                "INSERT INTO meta (key, value) VALUES ('schema_version', ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (SCHEMA_VERSION,),
            )
            self._conn.commit()

    def get_schema_version(self) -> str:
        with self._lock:
            row = self._conn.execute("SELECT value FROM meta WHERE key = 'schema_version'").fetchone()
        return str(row["value"]) if row else "unknown"

    def close(self) -> None:
        """Closes the underlying SQLite connection cleanly."""
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    # ------------------------------------------------------------------ Jobs
    def insert_job(self, job: dict[str, Any], workspace_id: str | None = None) -> None:
        """Inserts or updates a job record in SQLite."""
        ws = workspace_id or job.get("workspace_id") or DEFAULT_WORKSPACE_ID
        source = str(job.get("source") or "web")
        output = job.get("output") or ""
        telemetry = extract_telemetry(output)
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO jobs (
                    id, workspace_id, source, tool, tool_name, team, args_json, status,
                    exit_code, output, critical_count, high_count, medium_count,
                    mitre_tags, duration_sec, created_at, finished_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                    ws,
                    source,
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
                    job.get("duration") if job.get("duration") is not None else job.get("duration_sec"),
                    float(job.get("created_at") or time.time()),
                    job.get("finished_at"),
                ),
            )
            self._conn.commit()

    def finalize_job(self, job: dict[str, Any]) -> dict[str, Any]:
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
                    job.get("duration") if job.get("duration") is not None else job.get("duration_sec"),
                    job.get("finished_at"),
                    job["id"],
                ),
            )
            self._conn.commit()
        return telemetry

    def get_job(self, job_id: str, workspace_id: str | None = None) -> dict[str, Any] | None:
        """Retrieves a full job record by ID (optionally scoped to workspace_id)."""
        with self._lock:
            if workspace_id:
                row = self._conn.execute(
                    "SELECT * FROM jobs WHERE id = ? AND workspace_id = ?", (job_id, workspace_id)
                ).fetchone()
            else:
                row = self._conn.execute("SELECT * FROM jobs WHERE id = ?", (job_id,)).fetchone()
        return _row_to_job(row, include_output=True) if row else None

    def list_history(
        self,
        team: str | None = None,
        query: str | None = None,
        limit: int = 40,
        workspace_id: str = DEFAULT_WORKSPACE_ID,
    ) -> list[dict[str, Any]]:
        """Lists historical jobs filtered by workspace, optional team, and search query."""
        limit = max(1, min(int(limit), 200))
        clauses: list[str] = ["workspace_id = ?"]
        params: list[object] = [workspace_id]

        if team and team.lower() in ("red", "blue"):
            clauses.append("team = ?")
            params.append(team.lower())

        if query and query.strip():
            like = f"%{query.strip()}%"
            clauses.append("(tool LIKE ? OR tool_name LIKE ? OR args_json LIKE ? OR output LIKE ? OR mitre_tags LIKE ?)")
            params.extend([like, like, like, like, like])

        where_sql = f"WHERE {' AND '.join(clauses)}"
        sql = f"SELECT * FROM jobs {where_sql} ORDER BY created_at DESC LIMIT ?"
        params.append(limit)

        with self._lock:
            rows = self._conn.execute(sql, tuple(params)).fetchall()
        return [_row_to_job(r, include_output=False) for r in rows]

    def _recompute_ioc_counts_locked(self, cur: sqlite3.Cursor) -> None:
        """Refreshes iocs.hit_count after link removals and prunes orphan IOCs."""
        cur.execute(
            """
            UPDATE iocs
            SET hit_count = (
                SELECT COUNT(*) FROM ioc_links WHERE ioc_links.ioc_id = iocs.id
            )
            """
        )
        cur.execute("DELETE FROM iocs WHERE hit_count <= 0")

    def delete_job(self, job_id: str, workspace_id: str | None = None) -> bool:
        """Deletes a single job record and its derived findings/IOC links."""
        with self._lock:
            cur = self._conn.cursor()
            if workspace_id:
                cur.execute("DELETE FROM jobs WHERE id = ? AND workspace_id = ?", (job_id, workspace_id))
            else:
                cur.execute("DELETE FROM jobs WHERE id = ?", (job_id,))
            deleted = cur.rowcount > 0
            if deleted:
                cur.execute("DELETE FROM findings WHERE job_id = ?", (job_id,))
                cur.execute("DELETE FROM ioc_links WHERE job_id = ?", (job_id,))
                self._recompute_ioc_counts_locked(cur)
            self._conn.commit()
            return deleted

    def clear_history(self, team: str | None = None, workspace_id: str = DEFAULT_WORKSPACE_ID) -> int:
        """Clears saved job history (optionally scoped to one team & workspace)."""
        with self._lock:
            cur = self._conn.cursor()
            if team and team.lower() in ("red", "blue"):
                job_ids = [
                    r[0]
                    for r in cur.execute(
                        "SELECT id FROM jobs WHERE workspace_id = ? AND team = ?",
                        (workspace_id, team.lower()),
                    ).fetchall()
                ]
                cur.execute(
                    "DELETE FROM jobs WHERE workspace_id = ? AND team = ?",
                    (workspace_id, team.lower()),
                )
            else:
                job_ids = [
                    r[0]
                    for r in cur.execute(
                        "SELECT id FROM jobs WHERE workspace_id = ?",
                        (workspace_id,),
                    ).fetchall()
                ]
                cur.execute("DELETE FROM jobs WHERE workspace_id = ?", (workspace_id,))
            deleted = cur.rowcount
            if job_ids:
                placeholders = ",".join("?" for _ in job_ids)
                cur.execute(f"DELETE FROM findings WHERE job_id IN ({placeholders})", tuple(job_ids))
                cur.execute(f"DELETE FROM ioc_links WHERE job_id IN ({placeholders})", tuple(job_ids))
                self._recompute_ioc_counts_locked(cur)
            self._conn.commit()
            return deleted

    # ---------------------------------------------------------------- Audits
    def insert_audit(self, audit: dict[str, Any], workspace_id: str | None = None) -> None:
        """Saves a chained audit record and rendered HTML report to SQLite."""
        ws = workspace_id or audit.get("workspace_id") or DEFAULT_WORKSPACE_ID
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO audits (
                    id, workspace_id, profile, target, grade, score,
                    critical_count, high_count, medium_count,
                    mitre_tags, tools_json, html_report, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                    ws,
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

    def get_audit(self, audit_id: str, workspace_id: str | None = None) -> dict[str, Any] | None:
        """Retrieves an audit record by ID."""
        with self._lock:
            if workspace_id:
                row = self._conn.execute(
                    "SELECT * FROM audits WHERE id = ? AND workspace_id = ?", (audit_id, workspace_id)
                ).fetchone()
            else:
                row = self._conn.execute("SELECT * FROM audits WHERE id = ?", (audit_id,)).fetchone()
        return _row_to_audit(row, include_html=True) if row else None

    def list_audits(self, limit: int = 20, workspace_id: str = DEFAULT_WORKSPACE_ID) -> list[dict[str, Any]]:
        """Lists saved chained audits ordered newest first."""
        limit = max(1, min(int(limit), 100))
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM audits WHERE workspace_id = ? ORDER BY created_at DESC LIMIT ?",
                (workspace_id, limit),
            ).fetchall()
        return [_row_to_audit(r, include_html=False) for r in rows]

    # -------------------------------------------------------------- Findings
    def upsert_findings(self, findings: list[dict[str, Any]], workspace_id: str = DEFAULT_WORKSPACE_ID) -> int:
        """Idempotently inserts normalized findings (deduplicated by workspace + job + fingerprint)."""
        if not findings:
            return 0
        inserted = 0
        now = time.time()
        with self._lock:
            cur = self._conn.cursor()
            for f in findings:
                ws = f.get("workspace_id") or workspace_id or DEFAULT_WORKSPACE_ID
                fid = f.get("id") or f"fnd_{uuid.uuid4().hex[:12]}"
                cur.execute(
                    """
                    INSERT OR IGNORE INTO findings (
                        id, workspace_id, job_id, audit_id, tool, team, severity,
                        title, detail, mitre_id, asset, fingerprint, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        fid,
                        ws,
                        str(f["job_id"]),
                        str(f.get("audit_id") or ""),
                        str(f["tool"]),
                        str(f.get("team") or "blue"),
                        str(f.get("severity") or "INFO").upper(),
                        str(f["title"])[:260],
                        str(f.get("detail") or "")[:600],
                        str(f.get("mitre_id") or ""),
                        str(f.get("asset") or "")[:200],
                        str(f["fingerprint"]),
                        float(f.get("created_at") or now),
                    ),
                )
                if cur.rowcount > 0:
                    inserted += 1
            self._conn.commit()
        return inserted

    def list_findings(
        self,
        *,
        severity: str | None = None,
        tool: str | None = None,
        team: str | None = None,
        mitre: str | None = None,
        query: str | None = None,
        job_id: str | None = None,
        audit_id: str | None = None,
        limit: int = 100,
        workspace_id: str = DEFAULT_WORKSPACE_ID,
    ) -> list[dict[str, Any]]:
        """Searches and filters normalized findings."""
        limit = max(1, min(int(limit), 500))
        clauses = ["workspace_id = ?"]
        params: list[object] = [workspace_id]

        if severity:
            clauses.append("severity = ?")
            params.append(severity.strip().upper())
        if tool:
            clauses.append("tool = ?")
            params.append(tool.strip().lower())
        if team and team.lower() in ("red", "blue", "purple"):
            clauses.append("team = ?")
            params.append(team.lower())
        if mitre:
            clauses.append("mitre_id LIKE ?")
            params.append(f"%{mitre.strip().upper()}%")
        if job_id:
            clauses.append("job_id = ?")
            params.append(job_id.strip())
        if audit_id:
            clauses.append("audit_id = ?")
            params.append(audit_id.strip())
        if query and query.strip():
            like = f"%{query.strip()}%"
            clauses.append("(title LIKE ? OR detail LIKE ? OR asset LIKE ? OR tool LIKE ? OR mitre_id LIKE ?)")
            params.extend([like, like, like, like, like])

        sql = f"SELECT * FROM findings WHERE {' AND '.join(clauses)} ORDER BY created_at DESC LIMIT ?"
        params.append(limit)
        with self._lock:
            rows = self._conn.execute(sql, tuple(params)).fetchall()
        return [_row_to_finding(r) for r in rows]

    # ---------------------------------------------------------- IOCs & Graph
    def upsert_ioc_links(
        self,
        job_id: str,
        tool: str,
        team: str,
        ioc_entries: list[dict[str, Any]],
        *,
        workspace_id: str = DEFAULT_WORKSPACE_ID,
        seen_at: float | None = None,
    ) -> int:
        """Upserts IOC entities and idempotently links them to (job_id, tool)."""
        if not ioc_entries:
            return 0
        now = float(seen_at or time.time())
        linked_new = 0
        with self._lock:
            cur = self._conn.cursor()
            for entry in ioc_entries:
                itype = str(entry["ioc_type"]).strip().lower()
                val = str(entry["value"]).strip()
                if not itype or not val:
                    continue
                sev = str(entry.get("severity") or "INFO").upper()
                ctx = str(entry.get("context_line") or "")[:300]

                row = cur.execute(
                    "SELECT id, first_seen, last_seen FROM iocs WHERE workspace_id = ? AND ioc_type = ? AND value = ?",
                    (workspace_id, itype, val),
                ).fetchone()
                if row:
                    ioc_id = row["id"]
                    new_first = min(float(row["first_seen"]), now)
                    new_last = max(float(row["last_seen"]), now)
                    cur.execute(
                        "UPDATE iocs SET first_seen = ?, last_seen = ? WHERE id = ?",
                        (new_first, new_last, ioc_id),
                    )
                else:
                    ioc_id = f"ioc_{uuid.uuid4().hex[:12]}"
                    cur.execute(
                        """
                        INSERT INTO iocs (id, workspace_id, ioc_type, value, first_seen, last_seen, hit_count)
                        VALUES (?, ?, ?, ?, ?, ?, 0)
                        """,
                        (ioc_id, workspace_id, itype, val, now, now),
                    )

                cur.execute(
                    """
                    INSERT OR IGNORE INTO ioc_links (ioc_id, job_id, tool, team, severity, context_line, seen_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (ioc_id, job_id, tool, team, sev, ctx, now),
                )
                if cur.rowcount > 0:
                    linked_new += 1

                cnt = cur.execute("SELECT COUNT(*) FROM ioc_links WHERE ioc_id = ?", (ioc_id,)).fetchone()[0]
                cur.execute("UPDATE iocs SET hit_count = ? WHERE id = ?", (int(cnt), ioc_id))

            self._conn.commit()
        return linked_new

    def list_iocs(
        self,
        *,
        ioc_type: str | None = None,
        query: str | None = None,
        min_hits: int = 1,
        limit: int = 100,
        workspace_id: str = DEFAULT_WORKSPACE_ID,
    ) -> list[dict[str, Any]]:
        """Lists IOCs ordered by cross-tool hit_count and recency, enriched with linked tools."""
        limit = max(1, min(int(limit), 500))
        clauses = ["workspace_id = ?", "hit_count >= ?"]
        params: list[object] = [workspace_id, max(1, int(min_hits))]

        if ioc_type:
            clauses.append("ioc_type = ?")
            params.append(ioc_type.strip().lower())
        if query and query.strip():
            clauses.append("value LIKE ?")
            params.append(f"%{query.strip()}%")

        sql = f"SELECT * FROM iocs WHERE {' AND '.join(clauses)} ORDER BY hit_count DESC, last_seen DESC LIMIT ?"
        params.append(limit)

        with self._lock:
            rows = self._conn.execute(sql, tuple(params)).fetchall()
            results: list[dict[str, Any]] = []
            for r in rows:
                link_rows = self._conn.execute(
                    "SELECT job_id, tool, team, severity, context_line, seen_at FROM ioc_links WHERE ioc_id = ? ORDER BY seen_at DESC",
                    (r["id"],),
                ).fetchall()
                tools = sorted({lr["tool"] for lr in link_rows})
                teams = sorted({lr["team"] for lr in link_rows})
                max_sev = min(
                    (lr["severity"] for lr in link_rows),
                    key=lambda s: SEVERITY_RANK.get(s, 9),
                    default="INFO",
                )
                results.append({
                    "id": r["id"],
                    "workspace_id": r["workspace_id"],
                    "ioc_type": r["ioc_type"],
                    "value": r["value"],
                    "first_seen": r["first_seen"],
                    "last_seen": r["last_seen"],
                    "hit_count": r["hit_count"],
                    "sensor_count": len(tools),
                    "tools": tools,
                    "teams": teams,
                    "max_severity": max_sev,
                    "links": [dict(lr) for lr in link_rows[:12]],
                })
        return results

    def get_ioc_pivot(self, ioc_value: str, workspace_id: str = DEFAULT_WORKSPACE_ID) -> dict[str, Any] | None:
        """Returns full cross-tool pivot detail for a specific IOC value."""
        with self._lock:
            r = self._conn.execute(
                "SELECT * FROM iocs WHERE workspace_id = ? AND value = ?",
                (workspace_id, ioc_value.strip()),
            ).fetchone()
            if not r:
                return None
            links = [
                dict(lr)
                for lr in self._conn.execute(
                    "SELECT job_id, tool, team, severity, context_line, seen_at FROM ioc_links WHERE ioc_id = ? ORDER BY seen_at DESC",
                    (r["id"],),
                ).fetchall()
            ]
        return {
            "id": r["id"],
            "workspace_id": r["workspace_id"],
            "ioc_type": r["ioc_type"],
            "value": r["value"],
            "first_seen": r["first_seen"],
            "last_seen": r["last_seen"],
            "hit_count": r["hit_count"],
            "tools": sorted({ln["tool"] for ln in links}),
            "teams": sorted({ln["team"] for ln in links}),
            "links": links,
        }

    # ------------------------------------------------- Incidents & Timeline
    def create_or_update_correlated_incident(
        self,
        *,
        rule_id: str,
        primary_ioc: str,
        title: str,
        severity: str,
        mitre_tags: list[str],
        linked_job_ids: list[str],
        linked_finding_ids: list[str],
        detail_note: str = "",
        workspace_id: str = DEFAULT_WORKSPACE_ID,
    ) -> tuple[dict[str, Any], bool]:
        """
        Idempotently creates or updates an active correlated incident for (workspace, rule_id, primary_ioc).
        Returns (incident_dict, was_created).
        """
        sev = severity.upper() if severity.upper() in VALID_SEVERITIES else "HIGH"
        now = time.time()
        norm_mitre = sorted({m.upper() for m in mitre_tags if m})
        norm_jobs = sorted({j for j in linked_job_ids if j})
        norm_findings = sorted({f for f in linked_finding_ids if f})

        with self._lock:
            cur = self._conn.cursor()
            existing = cur.execute(
                """
                SELECT * FROM incidents
                WHERE workspace_id = ? AND rule_id = ? AND primary_ioc = ?
                  AND status IN ('OPEN', 'INVESTIGATING')
                ORDER BY updated_at DESC LIMIT 1
                """,
                (workspace_id, rule_id, primary_ioc),
            ).fetchone()

            if existing:
                old_jobs = set(_safe_json_loads(existing["linked_job_ids"], []))
                old_findings = set(_safe_json_loads(existing["linked_finding_ids"], []))
                old_mitre = set(_safe_json_loads(existing["mitre_tags"], []))

                merged_jobs = sorted(old_jobs | set(norm_jobs))
                merged_findings = sorted(old_findings | set(norm_findings))
                merged_mitre = sorted(old_mitre | set(norm_mitre))
                best_sev = (
                    sev
                    if SEVERITY_RANK.get(sev, 9) < SEVERITY_RANK.get(existing["severity"], 9)
                    else existing["severity"]
                )

                changed = (
                    merged_jobs != sorted(old_jobs)
                    or merged_findings != sorted(old_findings)
                    or merged_mitre != sorted(old_mitre)
                    or best_sev != existing["severity"]
                    or title != existing["title"]
                )
                if changed:
                    cur.execute(
                        """
                        UPDATE incidents
                        SET title = ?, severity = ?, mitre_tags = ?, linked_job_ids = ?,
                            linked_finding_ids = ?, updated_at = ?
                        WHERE id = ?
                        """,
                        (
                            title[:260],
                            best_sev,
                            json.dumps(merged_mitre),
                            json.dumps(merged_jobs),
                            json.dumps(merged_findings),
                            now,
                            existing["id"],
                        ),
                    )
                    if detail_note:
                        cur.execute(
                            "INSERT INTO incident_notes (incident_id, author, action, note, created_at) VALUES (?, 'siem-engine', 'CORRELATED_UPDATE', ?, ?)",
                            (existing["id"], detail_note[:600], now),
                        )
                    self._conn.commit()
                updated = cur.execute("SELECT * FROM incidents WHERE id = ?", (existing["id"],)).fetchone()
                return _row_to_incident(updated), False

            inc_id = f"INC-{uuid.uuid4().hex[:8].upper()}"
            cur.execute(
                """
                INSERT INTO incidents (
                    id, workspace_id, title, severity, status, rule_id, primary_ioc,
                    mitre_tags, linked_job_ids, linked_finding_ids, assignee,
                    created_at, updated_at, closed_at
                ) VALUES (?, ?, ?, ?, 'OPEN', ?, ?, ?, ?, ?, '', ?, ?, NULL)
                """,
                (
                    inc_id,
                    workspace_id,
                    title[:260],
                    sev,
                    rule_id,
                    primary_ioc[:200],
                    json.dumps(norm_mitre),
                    json.dumps(norm_jobs),
                    json.dumps(norm_findings),
                    now,
                    now,
                ),
            )
            cur.execute(
                "INSERT INTO incident_notes (incident_id, author, action, note, created_at) VALUES (?, 'siem-engine', 'CREATED', ?, ?)",
                (inc_id, (detail_note or f"Auto-correlated by rule {rule_id}")[:600], now),
            )
            self._conn.commit()
            row = cur.execute("SELECT * FROM incidents WHERE id = ?", (inc_id,)).fetchone()
            return _row_to_incident(row), True

    def create_incident(
        self,
        *,
        title: str,
        severity: str = "HIGH",
        rule_id: str = "MANUAL",
        primary_ioc: str = "",
        mitre_tags: list[str] | None = None,
        linked_job_ids: list[str] | None = None,
        linked_finding_ids: list[str] | None = None,
        assignee: str = "",
        note: str = "",
        author: str = "analyst",
        workspace_id: str = DEFAULT_WORKSPACE_ID,
    ) -> dict[str, Any]:
        """Creates a new manual or escalated SOC incident ticket."""
        sev = severity.upper() if severity.upper() in VALID_SEVERITIES else "HIGH"
        now = time.time()
        inc_id = f"INC-{uuid.uuid4().hex[:8].upper()}"
        with self._lock:
            cur = self._conn.cursor()
            cur.execute(
                """
                INSERT INTO incidents (
                    id, workspace_id, title, severity, status, rule_id, primary_ioc,
                    mitre_tags, linked_job_ids, linked_finding_ids, assignee,
                    created_at, updated_at, closed_at
                ) VALUES (?, ?, ?, ?, 'OPEN', ?, ?, ?, ?, ?, ?, ?, ?, NULL)
                """,
                (
                    inc_id,
                    workspace_id,
                    title[:260],
                    sev,
                    rule_id,
                    primary_ioc[:200],
                    json.dumps(sorted(set(mitre_tags or []))),
                    json.dumps(sorted(set(linked_job_ids or []))),
                    json.dumps(sorted(set(linked_finding_ids or []))),
                    assignee[:80],
                    now,
                    now,
                ),
            )
            cur.execute(
                "INSERT INTO incident_notes (incident_id, author, action, note, created_at) VALUES (?, ?, 'CREATED', ?, ?)",
                (inc_id, author[:80], (note or "Incident created by operator")[:600], now),
            )
            self._conn.commit()
            row = cur.execute("SELECT * FROM incidents WHERE id = ?", (inc_id,)).fetchone()
        return _row_to_incident(row)

    def get_incident(self, incident_id: str, workspace_id: str | None = None) -> dict[str, Any] | None:
        """Retrieves an incident with its full timeline notes and resolved findings."""
        with self._lock:
            if workspace_id:
                row = self._conn.execute(
                    "SELECT * FROM incidents WHERE id = ? AND workspace_id = ?",
                    (incident_id, workspace_id),
                ).fetchone()
            else:
                row = self._conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
            if not row:
                return None
            inc = _row_to_incident(row)
            notes = [
                dict(nr)
                for nr in self._conn.execute(
                    "SELECT id, incident_id, author, action, note, created_at FROM incident_notes WHERE incident_id = ? ORDER BY created_at ASC",
                    (incident_id,),
                ).fetchall()
            ]
            f_ids = inc["linked_finding_ids"]
            linked_findings: list[dict[str, Any]] = []
            if f_ids:
                placeholders = ",".join("?" for _ in f_ids)
                f_rows = self._conn.execute(
                    f"SELECT * FROM findings WHERE id IN ({placeholders}) ORDER BY created_at DESC",
                    tuple(f_ids),
                ).fetchall()
                linked_findings = [_row_to_finding(fr) for fr in f_rows]
            inc["notes"] = notes
            inc["findings"] = linked_findings
            return inc

    def list_incidents(
        self,
        *,
        status: str | None = None,
        severity: str | None = None,
        rule_id: str | None = None,
        query: str | None = None,
        limit: int = 100,
        workspace_id: str = DEFAULT_WORKSPACE_ID,
    ) -> list[dict[str, Any]]:
        """Lists SOC incidents ordered by active priority & update time."""
        limit = max(1, min(int(limit), 300))
        clauses = ["workspace_id = ?"]
        params: list[object] = [workspace_id]

        if status:
            clauses.append("status = ?")
            params.append(status.strip().upper())
        if severity:
            clauses.append("severity = ?")
            params.append(severity.strip().upper())
        if rule_id:
            clauses.append("rule_id = ?")
            params.append(rule_id.strip().upper())
        if query and query.strip():
            like = f"%{query.strip()}%"
            clauses.append("(id LIKE ? OR title LIKE ? OR primary_ioc LIKE ? OR mitre_tags LIKE ? OR assignee LIKE ?)")
            params.extend([like, like, like, like, like])

        sql = f"SELECT * FROM incidents WHERE {' AND '.join(clauses)} ORDER BY updated_at DESC LIMIT ?"
        params.append(limit)
        with self._lock:
            rows = self._conn.execute(sql, tuple(params)).fetchall()
        return [_row_to_incident(r) for r in rows]

    def update_incident(
        self,
        incident_id: str,
        *,
        status: str | None = None,
        severity: str | None = None,
        assignee: str | None = None,
        author: str = "analyst",
        note: str = "",
        workspace_id: str | None = None,
    ) -> dict[str, Any] | None:
        """Updates incident status/severity/assignee and logs an audit note."""
        now = time.time()
        with self._lock:
            cur = self._conn.cursor()
            if workspace_id:
                row = cur.execute(
                    "SELECT * FROM incidents WHERE id = ? AND workspace_id = ?",
                    (incident_id, workspace_id),
                ).fetchone()
            else:
                row = cur.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
            if not row:
                return None

            new_status = row["status"]
            new_sev = row["severity"]
            new_assignee = row["assignee"]
            closed_at = row["closed_at"]
            changes: list[str] = []

            if status is not None:
                st_up = status.strip().upper()
                if st_up not in VALID_INCIDENT_STATUSES:
                    raise ValueError(f"Invalid incident status '{status}'. Valid: {', '.join(VALID_INCIDENT_STATUSES)}")
                if st_up != new_status:
                    changes.append(f"status {new_status} -> {st_up}")
                    new_status = st_up
                    closed_at = now if st_up in ("CLOSED", "FALSE_POSITIVE") else None

            if severity is not None:
                sv_up = severity.strip().upper()
                if sv_up not in VALID_SEVERITIES:
                    raise ValueError(f"Invalid severity '{severity}'")
                if sv_up != new_sev:
                    changes.append(f"severity {new_sev} -> {sv_up}")
                    new_sev = sv_up

            if assignee is not None and assignee.strip() != new_assignee:
                changes.append(f"assignee '{new_assignee or 'unassigned'}' -> '{assignee.strip()}'")
                new_assignee = assignee.strip()[:80]

            cur.execute(
                """
                UPDATE incidents
                SET status = ?, severity = ?, assignee = ?, updated_at = ?, closed_at = ?
                WHERE id = ?
                """,
                (new_status, new_sev, new_assignee, now, closed_at, incident_id),
            )
            if changes or note.strip():
                action = "STATUS_CHANGE" if status is not None else "UPDATE"
                log_msg = "; ".join(changes)
                if note.strip():
                    log_msg = f"{log_msg} | {note.strip()}" if log_msg else note.strip()
                cur.execute(
                    "INSERT INTO incident_notes (incident_id, author, action, note, created_at) VALUES (?, ?, ?, ?, ?)",
                    (incident_id, author[:80], action, log_msg[:600], now),
                )
            self._conn.commit()
        return self.get_incident(incident_id, workspace_id=workspace_id)

    def add_incident_note(
        self,
        incident_id: str,
        note: str,
        *,
        author: str = "analyst",
        action: str = "COMMENT",
    ) -> dict[str, Any] | None:
        """Appends a timestamped analyst note to an incident."""
        clean_note = note.strip()
        if not clean_note:
            raise ValueError("Note content cannot be empty")
        now = time.time()
        with self._lock:
            cur = self._conn.cursor()
            exists = cur.execute("SELECT 1 FROM incidents WHERE id = ?", (incident_id,)).fetchone()
            if not exists:
                return None
            cur.execute(
                "INSERT INTO incident_notes (incident_id, author, action, note, created_at) VALUES (?, ?, ?, ?, ?)",
                (incident_id, author[:80], action[:40], clean_note[:1000], now),
            )
            note_id = cur.lastrowid
            cur.execute("UPDATE incidents SET updated_at = ? WHERE id = ?", (now, incident_id))
            self._conn.commit()
        return {
            "id": note_id,
            "incident_id": incident_id,
            "author": author[:80],
            "action": action[:40],
            "note": clean_note[:1000],
            "created_at": now,
        }

    # ---------------------------------------------------- SOC Stats & Sync
    def count_stats(self, workspace_id: str = DEFAULT_WORKSPACE_ID) -> dict[str, int]:
        """Returns persistent job, audit, finding, IOC, and incident counts."""
        with self._lock:
            total_jobs = self._conn.execute(
                "SELECT COUNT(*) FROM jobs WHERE workspace_id = ?", (workspace_id,)
            ).fetchone()[0]
            total_audits = self._conn.execute(
                "SELECT COUNT(*) FROM audits WHERE workspace_id = ?", (workspace_id,)
            ).fetchone()[0]
            total_findings = self._conn.execute(
                "SELECT COUNT(*) FROM findings WHERE workspace_id = ?", (workspace_id,)
            ).fetchone()[0]
            total_iocs = self._conn.execute(
                "SELECT COUNT(*) FROM iocs WHERE workspace_id = ?", (workspace_id,)
            ).fetchone()[0]
            open_incidents = self._conn.execute(
                "SELECT COUNT(*) FROM incidents WHERE workspace_id = ? AND status IN ('OPEN', 'INVESTIGATING')",
                (workspace_id,),
            ).fetchone()[0]
            total_incidents = self._conn.execute(
                "SELECT COUNT(*) FROM incidents WHERE workspace_id = ?", (workspace_id,)
            ).fetchone()[0]
        return {
            "total_jobs": int(total_jobs),
            "total_audits": int(total_audits),
            "total_findings": int(total_findings),
            "total_iocs": int(total_iocs),
            "open_incidents": int(open_incidents),
            "total_incidents": int(total_incidents),
        }

    def get_soc_overview(self, workspace_id: str = DEFAULT_WORKSPACE_ID) -> dict[str, Any]:
        """Aggregates Mini-SIEM KPIs, severity counts, MITRE coverage, and timeline buckets."""
        with self._lock:
            sev_rows = self._conn.execute(
                "SELECT severity, COUNT(*) AS cnt FROM findings WHERE workspace_id = ? GROUP BY severity",
                (workspace_id,),
            ).fetchall()
            sev_counts = {s: 0 for s in VALID_SEVERITIES}
            for r in sev_rows:
                sev_counts[r["severity"]] = int(r["cnt"])

            mitre_rows = self._conn.execute(
                "SELECT mitre_id, COUNT(*) AS cnt FROM findings WHERE workspace_id = ? AND mitre_id != '' GROUP BY mitre_id ORDER BY cnt DESC",
                (workspace_id,),
            ).fetchall()
            mitre_counts = {r["mitre_id"]: int(r["cnt"]) for r in mitre_rows}

            tool_rows = self._conn.execute(
                "SELECT tool, team, COUNT(*) AS cnt FROM findings WHERE workspace_id = ? GROUP BY tool, team ORDER BY cnt DESC",
                (workspace_id,),
            ).fetchall()
            by_tool = [{"tool": r["tool"], "team": r["team"], "count": int(r["cnt"])} for r in tool_rows]

            inc_rows = self._conn.execute(
                "SELECT status, COUNT(*) AS cnt FROM incidents WHERE workspace_id = ? GROUP BY status",
                (workspace_id,),
            ).fetchall()
            inc_by_status = {st: 0 for st in VALID_INCIDENT_STATUSES}
            for r in inc_rows:
                inc_by_status[r["status"]] = int(r["cnt"])

            corr_iocs = self._conn.execute(
                """
                SELECT COUNT(*) FROM (
                    SELECT l.ioc_id FROM ioc_links l
                    JOIN iocs i ON i.id = l.ioc_id
                    WHERE i.workspace_id = ?
                    GROUP BY l.ioc_id HAVING COUNT(DISTINCT l.tool) >= 2
                )
                """,
                (workspace_id,),
            ).fetchone()[0]

            # Build 12 recent chronological buckets for timeline charts
            f_times = self._conn.execute(
                "SELECT severity, created_at FROM findings WHERE workspace_id = ? ORDER BY created_at ASC",
                (workspace_id,),
            ).fetchall()

        stats = self.count_stats(workspace_id=workspace_id)
        buckets: list[dict[str, Any]] = []
        if f_times:
            t_min = float(f_times[0]["created_at"])
            t_max = float(f_times[-1]["created_at"])
            span = max(t_max - t_min, 60.0)
            n_buckets = 12
            step = span / n_buckets
            buckets = [
                {"index": i, "start_ts": round(t_min + i * step, 2), "CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
                for i in range(n_buckets)
            ]
            for ft in f_times:
                idx = min(n_buckets - 1, max(0, int((float(ft["created_at"]) - t_min) / step)))
                sv = ft["severity"]
                if sv in buckets[idx]:
                    buckets[idx][sv] += 1

        return {
            "workspace_id": workspace_id,
            "schema_version": self.get_schema_version(),
            "stats": stats,
            "findings_by_severity": sev_counts,
            "incidents_by_status": inc_by_status,
            "correlated_ioc_count": int(corr_iocs),
            "mitre_counts": mitre_counts,
            "top_tools": by_tool[:10],
            "timeline_buckets": buckets,
        }

    def merge_from_db(
        self,
        source_db_path: str | Path,
        *,
        workspace_id: str = DEFAULT_WORKSPACE_ID,
    ) -> dict[str, Any]:
        """
        Idempotently merges jobs and audits from another Athena SQLite DB (e.g. remote Kali
        athena.db, legacy athena_history.db, or legacy ~/.athena/history.db) into this store.
        """
        src_path = Path(source_db_path)
        if not src_path.is_file():
            raise FileNotFoundError(f"Source database not found: {src_path}")
        if src_path.resolve() == self.db_path.resolve():
            return {
                "source_db": str(src_path),
                "target_db": str(self.db_path),
                "jobs_imported": 0,
                "jobs_skipped": 0,
                "audits_imported": 0,
                "audits_skipped": 0,
                "imported_job_ids": [],
            }

        src_conn = sqlite3.connect(str(src_path), timeout=15.0)
        src_conn.row_factory = sqlite3.Row
        jobs_imported = 0
        jobs_skipped = 0
        audits_imported = 0
        audits_skipped = 0
        imported_job_ids: list[str] = []

        try:
            tables = {
                r[0]
                for r in src_conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            }

            with self._lock:
                cur = self._conn.cursor()

                if "jobs" in tables:
                    for r in src_conn.execute("SELECT * FROM jobs ORDER BY created_at ASC").fetchall():
                        r_keys = r.keys()
                        exists = cur.execute("SELECT 1 FROM jobs WHERE id = ?", (r["id"],)).fetchone()
                        if exists:
                            jobs_skipped += 1
                            continue
                        cur.execute(
                            """
                            INSERT INTO jobs (
                                id, workspace_id, source, tool, tool_name, team, args_json, status,
                                exit_code, output, critical_count, high_count, medium_count,
                                mitre_tags, duration_sec, created_at, finished_at
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                r["id"],
                                workspace_id,
                                r["source"] if "source" in r_keys else "sync",
                                r["tool"],
                                r["tool_name"],
                                r["team"],
                                r["args_json"],
                                r["status"],
                                r["exit_code"],
                                r["output"],
                                r["critical_count"],
                                r["high_count"],
                                r["medium_count"],
                                r["mitre_tags"],
                                r["duration_sec"],
                                r["created_at"],
                                r["finished_at"],
                            ),
                        )
                        jobs_imported += 1
                        imported_job_ids.append(str(r["id"]))

                if "audits" in tables:
                    for r in src_conn.execute("SELECT * FROM audits ORDER BY created_at ASC").fetchall():
                        exists = cur.execute("SELECT 1 FROM audits WHERE id = ?", (r["id"],)).fetchone()
                        if exists:
                            audits_skipped += 1
                            continue
                        cur.execute(
                            """
                            INSERT INTO audits (
                                id, workspace_id, profile, target, grade, score,
                                critical_count, high_count, medium_count,
                                mitre_tags, tools_json, html_report, created_at
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                r["id"],
                                workspace_id,
                                r["profile"],
                                r["target"],
                                r["grade"],
                                r["score"],
                                r["critical_count"],
                                r["high_count"],
                                r["medium_count"],
                                r["mitre_tags"],
                                r["tools_json"],
                                r["html_report"],
                                r["created_at"],
                            ),
                        )
                        audits_imported += 1

                # Legacy CLI history.db support (cli_history -> jobs if not already present)
                if "cli_history" in tables and "jobs" not in tables:
                    for r in src_conn.execute("SELECT * FROM cli_history ORDER BY created_at ASC").fetchall():
                        if r["kind"] != "tool":
                            continue
                        jid = f"cli_{r['id']}"
                        exists = cur.execute("SELECT 1 FROM jobs WHERE id = ?", (jid,)).fetchone()
                        if exists:
                            jobs_skipped += 1
                            continue
                        out_txt = r["details"] or r["summary"] or ""
                        tel = extract_telemetry(out_txt)
                        cur.execute(
                            """
                            INSERT INTO jobs (
                                id, workspace_id, source, tool, tool_name, team, args_json, status,
                                exit_code, output, critical_count, high_count, medium_count,
                                mitre_tags, duration_sec, created_at, finished_at
                            ) VALUES (?, ?, 'cli-legacy', ?, ?, ?, ?, 'completed', ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                jid,
                                workspace_id,
                                r["command"],
                                r["command"],
                                r["team"],
                                r["args_json"],
                                r["exit_code"],
                                out_txt,
                                tel["critical_count"],
                                tel["high_count"],
                                tel["medium_count"],
                                json.dumps(tel["mitre_tags"]),
                                r["duration_sec"],
                                r["created_at"],
                                r["created_at"],
                            ),
                        )
                        jobs_imported += 1
                        imported_job_ids.append(jid)

                self._conn.commit()
        finally:
            src_conn.close()

        return {
            "source_db": str(src_path),
            "target_db": str(self.db_path),
            "jobs_imported": jobs_imported,
            "jobs_skipped": jobs_skipped,
            "audits_imported": audits_imported,
            "audits_skipped": audits_skipped,
            "imported_job_ids": imported_job_ids,
        }
