#!/usr/bin/env python3
# Copyright (c) 2026 Alexandru Iosif Mocanu (Sonelu). All rights reserved.
"""
Athena v3.0 - Opt-In Continuous Local Watchers & Real-Time SOC Event Broadcaster

Pure Python standard library (threading, subprocess, queue, hashlib, pathlib).
Shared identically between Athena-Web (/api/soc/watchers + /api/soc/stream) and
Athena-CLI (`athena watch <target> --tool <tool> [--interval 15]`).
"""

from __future__ import annotations

import hashlib
import os
import queue
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable

import siem_engine
from extensions import DEFAULT_WORKSPACE_ID
from storage import HistoryStore

ALLOWED_WATCH_TOOLS: dict[str, dict[str, str]] = {
    "ssh": {"script": "blue/log_analyzer.py", "name": "SSH & Auth Log Analyzer", "team": "blue"},
    "weblog": {"script": "blue/weblog_hunter.py", "name": "Web & WAF Log Forensics Hunter", "team": "blue"},
    "fim": {"script": "blue/fim.py", "name": "File Integrity Monitor", "team": "blue"},
    "sig-scan": {"script": "blue/sig_scanner.py", "name": "YARA-Style Signature Scanner", "team": "blue"},
    "php2shell-detect": {"script": "blue/php2shell_detector.py", "name": "PHP2Shell Web Shell Detector", "team": "blue"},
}


def compute_target_signature(target: str) -> str:
    """Fast mtime+size fingerprint for a file or directory to avoid redundant full re-runs."""
    if target == "--demo":
        return "demo"
    p = Path(target)
    if p.is_file():
        st = p.stat()
        return f"f:{st.st_size}:{st.st_mtime_ns}"
    if p.is_dir():
        h = hashlib.sha256()
        count = 0
        for child in sorted(p.rglob("*")):
            if count >= 400:
                break
            try:
                if child.is_file():
                    st = child.stat()
                    h.update(f"{child.name}:{st.st_size}:{st.st_mtime_ns}\n".encode("utf-8", errors="ignore"))
                    count += 1
            except OSError:
                continue
        return f"d:{count}:{h.hexdigest()[:16]}"
    return "missing"


def build_watch_args(tool: str, target: str, state_dir: Path | None = None) -> list[str]:
    """Builds safe CLI arguments for one watcher poll cycle."""
    if target == "--demo":
        return ["--demo"]
    if tool == "fim":
        tpath = Path(target)
        baseline = (tpath / ".fim_baseline.json") if tpath.is_dir() else Path(f"{target}.fim.json")
        if not baseline.is_file() and state_dir is not None:
            state_dir.mkdir(parents=True, exist_ok=True)
            key = hashlib.sha256(str(tpath.resolve()).encode("utf-8", errors="ignore")).hexdigest()[:12]
            baseline = state_dir / f"watch_fim_{key}.json"
        if baseline.is_file():
            return ["check", target, "-b", str(baseline)]
        return ["init", target, "-b", str(baseline)]
    if tool == "sig-scan":
        return [target, "--max-size", "10"]
    return [target]


def run_watch_cycle(
    *,
    tool: str,
    target: str,
    tools_dir: Path,
    store: HistoryStore,
    workspace_id: str = DEFAULT_WORKSPACE_ID,
    last_output_hash: str = "",
    timeout: float = 35.0,
    state_dir: Path | None = None,
) -> dict[str, Any]:
    """Executes one safe stdlib watcher poll cycle, indexing telemetry when output changes."""
    meta = ALLOWED_WATCH_TOOLS[tool]
    script_path = tools_dir / meta["script"]
    args = build_watch_args(tool, target, state_dir=state_dir)

    env = dict(os.environ)
    env.setdefault("PYTHONIOENCODING", "utf-8")
    env["NO_COLOR"] = "1"

    t0 = time.time()
    proc = subprocess.run(
        [sys.executable, str(script_path), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        timeout=timeout,
    )
    t1 = time.time()
    output = proc.stdout or ""
    if proc.stderr:
        output = f"{output}\n{proc.stderr}".strip()
    out_hash = hashlib.sha256(output.encode("utf-8", errors="ignore")).hexdigest()
    changed = out_hash != last_output_hash

    ing: dict[str, Any] | None = None
    job_id = ""
    if changed and output.strip():
        job_id = f"w_{uuid.uuid4().hex[:10]}"
        job_rec = {
            "id": job_id,
            "workspace_id": workspace_id,
            "source": "watcher",
            "tool": tool,
            "tool_name": meta["name"],
            "team": meta["team"],
            "args": args,
            "status": "completed" if proc.returncode in (0, 2) else "failed",
            "exit_code": proc.returncode,
            "output": output,
            "duration": round(t1 - t0, 2),
            "created_at": t0,
            "finished_at": t1,
        }
        store.insert_job(job_rec, workspace_id=workspace_id)
        ing = siem_engine.ingest_job_telemetry(store, job_rec, run_correlate=True, workspace_id=workspace_id)

    return {
        "changed": changed,
        "output_hash": out_hash,
        "exit_code": proc.returncode,
        "duration_sec": round(t1 - t0, 2),
        "job_id": job_id,
        "ingestion": ing,
        "checked_at": t1,
    }


class WatcherManager:
    """Thread-safe manager for opt-in continuous local watchers + SSE event broadcast."""

    def __init__(
        self,
        store_getter: Callable[[], HistoryStore],
        tools_dir: Path,
        state_dir: Path | None = None,
    ) -> None:
        self._store_getter = store_getter
        self._tools_dir = tools_dir
        self._state_dir = state_dir or (Path.home() / ".athena" / "watch_state")
        self._lock = threading.Lock()
        self._watchers: dict[str, dict[str, Any]] = {}
        self._stop_events: dict[str, threading.Event] = {}
        self._subscribers: list[queue.Queue] = []

    def subscribe(self) -> queue.Queue:
        q: queue.Queue = queue.Queue(maxsize=64)
        with self._lock:
            self._subscribers.append(q)
        return q

    def unsubscribe(self, q: queue.Queue) -> None:
        with self._lock:
            if q in self._subscribers:
                self._subscribers.remove(q)

    def publish(self, event_name: str, payload: dict[str, Any]) -> None:
        """Broadcasts a real-time SOC event to all active /api/soc/stream subscribers."""
        msg = (event_name, payload)
        with self._lock:
            subs = list(self._subscribers)
        for q in subs:
            try:
                q.put_nowait(msg)
            except queue.Full:
                try:
                    q.get_nowait()
                    q.put_nowait(msg)
                except Exception:
                    pass

    def _public_snapshot(self, w: dict[str, Any]) -> dict[str, Any]:
        return {k: v for k, v in w.items() if not k.startswith("_")}

    def start_watcher(
        self,
        *,
        tool: str,
        target: str,
        interval: float = 15.0,
        workspace_id: str = DEFAULT_WORKSPACE_ID,
        max_cycles: int | None = None,
    ) -> dict[str, Any]:
        clean_tool = tool.strip().lower()
        if clean_tool not in ALLOWED_WATCH_TOOLS:
            raise ValueError(f"Unsupported watch tool '{tool}'. Allowed: {', '.join(sorted(ALLOWED_WATCH_TOOLS))}")

        clean_target = target.strip()
        if not clean_target:
            raise ValueError("Watch target path (or '--demo') is required")
        if clean_target != "--demo" and not Path(clean_target).exists():
            raise ValueError(f"Watch target path does not exist: {clean_target}")

        safe_interval = max(1.0, min(float(interval), 3600.0))
        wid = f"watch_{uuid.uuid4().hex[:8]}"
        now = time.time()
        stop_ev = threading.Event()

        rec: dict[str, Any] = {
            "id": wid,
            "workspace_id": workspace_id,
            "tool": clean_tool,
            "tool_name": ALLOWED_WATCH_TOOLS[clean_tool]["name"],
            "target": clean_target,
            "interval_sec": safe_interval,
            "status": "running",
            "cycles": 0,
            "hits": 0,
            "last_job_id": "",
            "last_error": "",
            "created_at": now,
            "last_checked_at": None,
        }

        with self._lock:
            self._watchers[wid] = rec
            self._stop_events[wid] = stop_ev

        def _loop() -> None:
            last_target_sig = ""
            last_output_hash = ""
            cycles_done = 0
            while not stop_ev.is_set():
                try:
                    cur_sig = compute_target_signature(clean_target)
                    should_run = (cycles_done == 0) or (cur_sig != last_target_sig) or (clean_target == "--demo")
                    if should_run:
                        res = run_watch_cycle(
                            tool=clean_tool,
                            target=clean_target,
                            tools_dir=self._tools_dir,
                            store=self._store_getter(),
                            workspace_id=workspace_id,
                            last_output_hash=last_output_hash,
                            state_dir=self._state_dir,
                        )
                        last_target_sig = cur_sig
                        last_output_hash = res["output_hash"]
                        ing = res.get("ingestion") or {}
                        f_new = int(ing.get("findings_inserted", 0))
                        corr = ing.get("correlation") or {}

                        with self._lock:
                            if wid in self._watchers:
                                w = self._watchers[wid]
                                w["cycles"] += 1
                                w["last_checked_at"] = res["checked_at"]
                                w["last_error"] = ""
                                if res["job_id"]:
                                    w["last_job_id"] = res["job_id"]
                                if f_new > 0:
                                    w["hits"] += f_new
                                snap = self._public_snapshot(w)
                            else:
                                break

                        if res["changed"] and res["job_id"]:
                            self.publish("watcher_hit", {
                                "watcher_id": wid,
                                "tool": clean_tool,
                                "target": clean_target,
                                "job_id": res["job_id"],
                                "findings_inserted": f_new,
                                "iocs_linked": int(ing.get("iocs_linked", 0)),
                                "incidents_created": int(corr.get("incidents_created", 0)),
                                "timestamp": res["checked_at"],
                            })
                            if corr.get("incidents_created", 0) > 0 or corr.get("incidents_updated", 0) > 0:
                                self.publish("incident_update", {
                                    "watcher_id": wid,
                                    "incidents_created": int(corr.get("incidents_created", 0)),
                                    "incidents_updated": int(corr.get("incidents_updated", 0)),
                                    "timestamp": res["checked_at"],
                                })
                    else:
                        with self._lock:
                            if wid in self._watchers:
                                self._watchers[wid]["cycles"] += 1
                                self._watchers[wid]["last_checked_at"] = time.time()
                except Exception as exc:
                    with self._lock:
                        if wid in self._watchers:
                            self._watchers[wid]["last_error"] = str(exc)[:240]
                            self._watchers[wid]["last_checked_at"] = time.time()

                cycles_done += 1
                if max_cycles is not None and cycles_done >= max_cycles:
                    break
                stop_ev.wait(timeout=safe_interval)

            with self._lock:
                if wid in self._watchers:
                    self._watchers[wid]["status"] = "stopped"

        threading.Thread(target=_loop, daemon=True, name=f"athena-{wid}").start()
        return self._public_snapshot(rec)

    def list_watchers(self, workspace_id: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            items = [
                self._public_snapshot(w)
                for w in self._watchers.values()
                if workspace_id is None or w["workspace_id"] == workspace_id
            ]
        items.sort(key=lambda x: x["created_at"], reverse=True)
        return items

    def get_watcher(self, watcher_id: str) -> dict[str, Any] | None:
        with self._lock:
            w = self._watchers.get(watcher_id)
            return self._public_snapshot(w) if w else None

    def stop_watcher(self, watcher_id: str) -> dict[str, Any] | None:
        with self._lock:
            w = self._watchers.get(watcher_id)
            ev = self._stop_events.get(watcher_id)
            if not w:
                return None
            if ev:
                ev.set()
            w["status"] = "stopped"
            return self._public_snapshot(w)

    def remove_watcher(self, watcher_id: str) -> bool:
        with self._lock:
            ev = self._stop_events.pop(watcher_id, None)
            if ev:
                ev.set()
            return self._watchers.pop(watcher_id, None) is not None

    def stop_all(self) -> None:
        with self._lock:
            for ev in self._stop_events.values():
                ev.set()
            for w in self._watchers.values():
                w["status"] = "stopped"
