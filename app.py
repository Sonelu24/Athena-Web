#!/usr/bin/env python3
# Copyright (c) 2027 Alexandru Iosif Mocanu (Sonelu). All rights reserved.
"""
Athena-Web v3.0 - Localhost Full-Stack SOC, Mini-SIEM & Recon Security Platform
Runs locally on http://127.0.0.1:8080 with zero external dependencies (pure Python standard library).

For education & authorized security testing only.
"""

import argparse
import difflib
import email
import io
import json
import mimetypes
import os
import queue
import shlex
import subprocess
import sys
import threading
import time
import uuid
from http import HTTPStatus
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

import audit_engine
import extensions
import siem_engine
import watchers
from storage import HistoryStore

VERSION = "3.0"
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8080

BASE_DIR = Path(__file__).resolve().parent
TOOLS_DIR = BASE_DIR / "tools"
STATIC_DIR = BASE_DIR / "static"
TEMPLATES_DIR = BASE_DIR / "templates"
UPLOADS_DIR = BASE_DIR / "uploads"

# Ensure directories exist
STATIC_DIR.mkdir(parents=True, exist_ok=True)
TEMPLATES_DIR.mkdir(parents=True, exist_ok=True)
UPLOADS_DIR.mkdir(parents=True, exist_ok=True)

# Tool catalog matching ATHENA_SPEC.md
TOOLS_CATALOG = {
    # 🔵 Blue Team (Defense)
    "ssh": {
        "name": "SSH & Auth Log Analyzer",
        "team": "blue",
        "script": "blue/log_analyzer.py",
        "desc": "Parse SSH & system auth logs for brute-force bursts, invalid users, and root logins",
        "syntax": "<auth.log>",
        "example": "/var/log/auth.log",
    },
    "fim": {
        "name": "File Integrity Monitor",
        "team": "blue",
        "script": "blue/fim.py",
        "desc": "Cryptographic SHA-256 integrity baseline & unauthorized file modification detector",
        "syntax": "[init|check] <dir>",
        "example": "check /etc",
    },
    "phish": {
        "name": "Phishing Email Analyzer",
        "team": "blue",
        "script": "blue/phishing_analyzer.py",
        "desc": "Forensic email header inspection, SPF/DKIM/DMARC auth, lookalikes & malicious attachments",
        "syntax": "<email.eml>",
        "example": "suspicious_invoice.eml",
    },
    "pcap": {
        "name": "PCAP Threat Hunter",
        "team": "blue",
        "script": "blue/pcap_hunter.py",
        "desc": "Network packet dissection for port scans, plaintext creds (HTTP/FTP), and DNS tunnels",
        "syntax": "<capture.pcap>",
        "example": "traffic.pcapng",
    },
    "triage": {
        "name": "Malware Triage Scanner",
        "team": "blue",
        "script": "blue/malware_triage.py",
        "desc": "Static binary analysis, Shannon entropy, dangerous API imports & suspicious PE/ELF headers",
        "syntax": "<file.exe|elf>",
        "example": "suspect_sample.exe",
    },
    "ioc": {
        "name": "IOC Extractor & Defanger",
        "team": "blue",
        "script": "blue/ioc_extractor.py",
        "desc": "Extract & defang IPv4/v6, URLs, domains, hashes & CVEs into JSON/CSV or STIX 2.1",
        "syntax": "<file|text>",
        "example": "threat_intel_dump.txt",
    },
    "php2shell-detect": {
        "name": "PHP2Shell Web Shell Detector",
        "team": "blue",
        "script": "blue/php2shell_detector.py",
        "desc": "Scan upload folders for polyglot web shells, hidden eval backdoors & Apache/PHP exploit logs",
        "syntax": "<dir|logfile>",
        "example": "/var/www/html/uploads",
    },
    "live-ir": {
        "name": "Live IR Volatile Collector",
        "team": "blue",
        "script": "blue/live_ir.py",
        "desc": "Capture live sockets, running processes, LOLBin/temp-path anomalies & persistence with SHA-256 custody",
        "syntax": "[--quick|--no-persistence]",
        "example": "--quick",
    },
    "sig-scan": {
        "name": "YARA-Style Signature Scanner",
        "team": "blue",
        "script": "blue/sig_scanner.py",
        "desc": "Pure-Python YARA .yar parser & 20 built-in SOC rules for web shells, reverse shells & ransomware",
        "syntax": "<file|dir> [-r custom.yar]",
        "example": "/var/www/html --ext .php,.sh",
    },
    "weblog": {
        "name": "Web & WAF Log Forensics Hunter",
        "team": "blue",
        "script": "blue/weblog_hunter.py",
        "desc": "Multi-format Apache/Nginx/JSON/IIS/.gz log hunter for evasion-decoded SQLi, LFI, SSRF, C2 beacons & exfil spikes",
        "syntax": "<access.log|.gz|dir>",
        "example": "access.log --export-blocklist deny.conf",
    },
    # 🔴 Red Team (Offense)
    "map": {
        "name": "Website Crawler & Site Mapper",
        "team": "red",
        "script": "red/site_mapper.py",
        "desc": "Crawl web applications, map directory trees, discover forms & extract JS API routes/secrets",
        "syntax": "<url> [-m pages]",
        "example": "https://example.com -m 25",
    },
    "headers": {
        "name": "Security Header Scanner",
        "team": "red",
        "script": "red/header_scanner.py",
        "desc": "Audit HTTP security headers, CORS wildcard misconfigurations & TLS posture (Grade A+ to F)",
        "syntax": "<url>",
        "example": "https://example.com",
    },
    "breach": {
        "name": "Password Breach Checker",
        "team": "red",
        "script": "red/breach_checker.py",
        "desc": "Check password exposure in 800M+ breaches via HaveIBeenPwned k-Anonymity SHA-1 API",
        "syntax": "<password>",
        "example": "P@ssw0rd2026",
    },
    "cve": {
        "name": "CVE Dependency Scanner",
        "team": "red",
        "script": "red/cve_scanner.py",
        "desc": "Scan requirements.txt / package.json against OSV.dev & NIST NVD for known vulnerabilities",
        "syntax": "<requirements.txt>",
        "example": "requirements.txt",
    },
    "jwt": {
        "name": "JWT Security Auditor",
        "team": "red",
        "script": "red/jwt_auditor.py",
        "desc": "Audit JSON Web Tokens for alg:none bypass, weak HMAC secrets brute-force & claims tampering",
        "syntax": "<token>",
        "example": "eyJhbGciOi...",
    },
    "tls": {
        "name": "TLS & Certificate Inspector",
        "team": "red",
        "script": "red/tls_inspector.py",
        "desc": "Inspect SSL/TLS certificate expiry, cipher suites, SAN endpoints & AIA intermediate chains",
        "syntax": "<domain[:port]>",
        "example": "example.com",
    },
    "php2shell-audit": {
        "name": "PHP2Shell Exposure Auditor",
        "team": "red",
        "script": "red/php2shell_auditor.py",
        "desc": "Audit web upload forms against MIME mismatches, .htaccess overrides & extension bypasses",
        "syntax": "<url>",
        "example": "https://example.com/upload.php",
    },
    "takeover": {
        "name": "Subdomain Takeover Hunter",
        "team": "red",
        "script": "red/takeover_hunter.py",
        "desc": "RFC 1035 wire-protocol DNS CNAME tracer, 25+ cloud takeover fingerprints & dangling NS/MX/SPF audit",
        "syntax": "<domain> [--discover] [--deep-dns]",
        "example": "example.com --discover --deep-dns",
    },
    "cloud-audit": {
        "name": "Cloud Bucket Exposure Auditor",
        "team": "red",
        "script": "red/cloud_auditor.py",
        "desc": "Multi-cloud read-only auditor for AWS S3, GCP Storage, Azure Blob & DigitalOcean Spaces XML listings",
        "syntax": "<keyword> [-p s3,gcp,azure]",
        "example": "example-corp -p s3,gcp,azure",
    },
    "portscan": {
        "name": "Stealth Origin & Port Auditor",
        "team": "red",
        "script": "red/port_scanner.py",
        "desc": "3-stage WAF origin unmasking, IPv4/v6 passive discovery, Whisper timing & safe protocol exposure checks",
        "syntax": "<target> [--mode passive|whisper|fast]",
        "example": "example.com --mode passive --origin",
    },
}

# Aliases to guarantee web/CLI naming compatibility
TOOL_ALIASES = {
    "mapper": "map",
    "site_mapper": "map",
    "sitemapper": "map",
    "header": "headers",
    "security_headers": "headers",
    "header_scanner": "headers",
    "phishing": "phish",
    "phishing_analyzer": "phish",
    "malware": "triage",
    "malware_triage": "triage",
    "php2shell_detector": "php2shell-detect",
    "php2shell_detect": "php2shell-detect",
    "php2shell-detector": "php2shell-detect",
    "php2shell_auditor": "php2shell-audit",
    "php2shell_audit": "php2shell-audit",
    "php2shell-auditor": "php2shell-audit",
    "takeover_hunter": "takeover",
    "subdomain_takeover": "takeover",
    "cloud_audit": "cloud-audit",
    "cloud_auditor": "cloud-audit",
    "bucket_audit": "cloud-audit",
    "live_ir": "live-ir",
    "liveir": "live-ir",
    "ir_collector": "live-ir",
    "sig_scan": "sig-scan",
    "sig_scanner": "sig-scan",
    "yara": "sig-scan",
    "ioc_extractor": "ioc",
    "pcap_hunter": "pcap",
    "log_analyzer": "ssh",
    "ssh_analyzer": "ssh",
    "cve_scanner": "cve",
    "jwt_auditor": "jwt",
    "tls_inspector": "tls",
    "breach_checker": "breach",
    "port_scanner": "portscan",
    "ports": "portscan",
    "stealthscan": "portscan",
    "weblog_hunter": "weblog",
    "access_log": "weblog",
    "waf-log": "weblog",
}

# Strict whitelist of allowed file extensions per tool to prevent invalid artifact uploads
TOOL_ALLOWED_EXTENSIONS = {
    # Blue Team
    "phish": {".eml", ".msg", ".mbox", ".txt"},
    "pcap": {".pcap", ".pcapng", ".cap"},
    "ssh": {".log", ".txt", ".gz"},
    "fim": {".json", ".txt", ".db", ".hash", ".baseline"},
    "triage": {".exe", ".dll", ".sys", ".elf", ".bin", ".so", ".sh", ".ps1", ".bat", ".cmd", ".vbs", ".py", ".apk", ".msi", ".scr", ".com"},
    "ioc": {".txt", ".log", ".csv", ".json", ".eml", ".md"},
    "php2shell-detect": {".log", ".txt", ".php", ".phtml", ".php3", ".php4", ".php5", ".htaccess"},
    "sig-scan": {".php", ".phtml", ".jsp", ".aspx", ".asp", ".ps1", ".sh", ".bat", ".cmd", ".py", ".js", ".html", ".txt", ".log", ".exe", ".dll", ".elf", ".bin", ".yar", ".yara"},
    "weblog": {".log", ".txt", ".gz", ".json", ".jsonl"},
    # Red Team
    "cve": {".txt", ".json", ".xml", ".lock", ".toml", ".pip", ".req", ".mod"},
}

# In-memory asynchronous job manager + persistent SQLite history store
JOBS_LOCK = threading.Lock()
JOBS_COND = threading.Condition(JOBS_LOCK)
JOBS: dict[str, dict] = {}
ACTIVE_PROCS: dict[str, subprocess.Popen] = {}
AUDITS_LOCK = threading.Lock()
AUDITS: dict[str, dict] = {}
_STORE_LOCK = threading.Lock()
_STORE: HistoryStore | None = None
_WATCHER_LOCK = threading.Lock()
_WATCHERS: watchers.WatcherManager | None = None


def get_watcher_manager() -> watchers.WatcherManager:
    """Lazily initializes and returns the singleton WatcherManager."""
    global _WATCHERS
    if _WATCHERS is None:
        with _WATCHER_LOCK:
            if _WATCHERS is None:
                _WATCHERS = watchers.WatcherManager(get_store, TOOLS_DIR)
    return _WATCHERS


def reset_watcher_manager() -> None:
    """Stops active watchers and resets the manager (used for isolated tests)."""
    global _WATCHERS
    with _WATCHER_LOCK:
        if _WATCHERS is not None:
            _WATCHERS.stop_all()
        _WATCHERS = None


def get_store() -> HistoryStore:
    """Lazily initializes and returns the singleton HistoryStore (or registered Premium StorageBackend)."""
    global _STORE
    if _STORE is None:
        with _STORE_LOCK:
            if _STORE is None:
                reg = extensions.get_registry()
                reg.load_configured_extensions()
                factory = reg.get_storage_factory()
                _STORE = factory() if callable(factory) else HistoryStore()
    return _STORE


def set_store(store: HistoryStore) -> None:
    """Replaces the active HistoryStore instance (used for isolated testing)."""
    global _STORE
    with _STORE_LOCK:
        if _STORE is not None and _STORE is not store:
            _STORE.close()
        _STORE = store


def _kill_process_gracefully(proc: subprocess.Popen) -> None:
    """Terminates a running subprocess and escalates to kill if needed."""
    try:
        if proc.poll() is not None:
            return
        proc.terminate()
        try:
            proc.wait(timeout=1.5)
        except subprocess.TimeoutExpired:
            proc.kill()
    except Exception:
        pass


def execute_job(job_id: str, tool_key: str, args: list[str]) -> None:
    """Asynchronous background worker executing a tool via unbuffered Popen with SSE streaming."""
    script_rel = TOOLS_CATALOG[tool_key]["script"]
    script_path = TOOLS_DIR / script_rel

    with JOBS_LOCK:
        if JOBS[job_id].get("cancel_requested"):
            JOBS[job_id]["status"] = "cancelled"
            JOBS[job_id]["finished_at"] = time.time()
            JOBS_COND.notify_all()
            get_store().finalize_job(dict(JOBS[job_id]))
            return
        JOBS[job_id]["status"] = "running"
        JOBS[job_id]["started_at"] = time.time()
        JOBS_COND.notify_all()

    env = dict(os.environ)
    env.setdefault("PYTHONIOENCODING", "utf-8")
    env["PYTHONUNBUFFERED"] = "1"
    env.setdefault("NO_COLOR", "1")  # Clean plain text for web rendering

    cmd = [sys.executable, "-u", str(script_path), *args]
    output_lines: list[str] = []
    proc: subprocess.Popen | None = None

    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
            env=env,
        )

        with JOBS_LOCK:
            ACTIVE_PROCS[job_id] = proc
            cancel_now = bool(JOBS[job_id].get("cancel_requested"))
        if cancel_now:
            _kill_process_gracefully(proc)

        try:
            if proc.stdout:
                for line in iter(proc.stdout.readline, ""):
                    output_lines.append(line)
                    with JOBS_LOCK:
                        JOBS[job_id]["output"] = "".join(output_lines)
                        JOBS_COND.notify_all()
        finally:
            if proc.stdout:
                proc.stdout.close()

        proc.wait()
        exit_code = proc.returncode

        with JOBS_LOCK:
            ACTIVE_PROCS.pop(job_id, None)
            if job_id not in JOBS:
                JOBS_COND.notify_all()
                return
            was_cancelled = bool(JOBS[job_id].get("cancel_requested"))
            if was_cancelled:
                cancel_note = "\n[!] Job cancelled by operator.\n"
                if not output_lines or not output_lines[-1].endswith(cancel_note.strip()):
                    output_lines.append(cancel_note)
                    JOBS[job_id]["output"] = "".join(output_lines)
                JOBS[job_id]["status"] = "cancelled"
            else:
                JOBS[job_id]["status"] = "completed"
            JOBS[job_id]["exit_code"] = exit_code
            JOBS[job_id]["finished_at"] = time.time()
            JOBS[job_id]["duration"] = round(JOBS[job_id]["finished_at"] - JOBS[job_id]["started_at"], 2)
            snapshot = dict(JOBS[job_id])

        telemetry = get_store().finalize_job(snapshot)
        try:
            siem_engine.ingest_job_telemetry(get_store(), snapshot, run_correlate=True)
        except Exception:
            pass
        with JOBS_LOCK:
            if job_id in JOBS:
                JOBS[job_id].update(telemetry)
            JOBS_COND.notify_all()

    except Exception as exc:
        snapshot = None
        with JOBS_LOCK:
            ACTIVE_PROCS.pop(job_id, None)
            if job_id in JOBS:
                JOBS[job_id]["status"] = "cancelled" if JOBS[job_id].get("cancel_requested") else "failed"
                JOBS[job_id]["error"] = str(exc)
                JOBS[job_id]["finished_at"] = time.time()
                JOBS[job_id]["duration"] = round(
                    JOBS[job_id]["finished_at"] - JOBS[job_id].get("started_at", JOBS[job_id]["finished_at"]),
                    2,
                )
                snapshot = dict(JOBS[job_id])
        if snapshot is not None:
            get_store().finalize_job(snapshot)
        with JOBS_LOCK:
            JOBS_COND.notify_all()


def execute_audit(audit_id: str, profile: str, target: str | None, demo: bool) -> None:
    """Runs a chained multi-tool audit asynchronously and persists its Executive HTML Report."""

    def _on_step(idx: int, total: int, tool_key: str, phase: str, step_res: dict | None) -> None:
        with AUDITS_LOCK:
            cur = AUDITS.get(audit_id)
            if cur is None:
                return
            cur["current_step"] = idx
            cur["total_steps"] = total
            cur["current_tool"] = tool_key
            if phase == "done" and step_res is not None:
                cur["completed_steps"].append({
                    "tool": step_res["tool"],
                    "tool_name": step_res["tool_name"],
                    "duration_sec": step_res["duration_sec"],
                    "critical_count": step_res["critical_count"],
                    "high_count": step_res["high_count"],
                    "medium_count": step_res["medium_count"],
                })
                cur["critical_count"] += step_res["critical_count"]
                cur["high_count"] += step_res["high_count"]
                cur["medium_count"] += step_res["medium_count"]

    def _cancel_check() -> bool:
        with AUDITS_LOCK:
            return bool(AUDITS.get(audit_id, {}).get("cancel_requested"))

    try:
        result = audit_engine.run_chained_audit(
            profile,
            target,
            demo=demo,
            tools_dir=TOOLS_DIR,
            audit_id=audit_id,
            on_step=_on_step,
            cancel_check=_cancel_check,
        )
        get_store().insert_audit(result)
        try:
            siem_engine.ingest_audit_telemetry(get_store(), result, run_correlate=True)
        except Exception:
            pass

        with AUDITS_LOCK:
            cur = AUDITS.get(audit_id)
            if cur is not None:
                was_cancelled = bool(cur.get("cancel_requested"))
                cur.update({
                    "status": "cancelled" if was_cancelled else "completed",
                    "score": result["score"],
                    "grade": result["grade"],
                    "verdict": result["verdict"],
                    "critical_count": result["critical_count"],
                    "high_count": result["high_count"],
                    "medium_count": result["medium_count"],
                    "mitre_tags": result["mitre_tags"],
                    "tools": result["tools"],
                    "duration_sec": result["duration_sec"],
                    "timestamp_utc": result["timestamp_utc"],
                    "html_report": result["html_report"],
                    "report_url": f"/api/audit/{audit_id}/report",
                })
    except Exception as exc:
        with AUDITS_LOCK:
            cur = AUDITS.get(audit_id)
            if cur is not None:
                cur["status"] = "failed"
                cur["error"] = str(exc)


class AthenaHTTPRequestHandler(SimpleHTTPRequestHandler):
    """Custom multi-threaded HTTP request handler for Athena-Web."""

    server_version = f"Athena-Web/{VERSION}"

    def end_headers(self):
        # Security headers for local application
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        super().end_headers()

    def do_GET(self):
        url = urlparse(self.path)
        path = url.path.rstrip("/")

        if path == "/favicon.ico":
            self.send_response(HTTPStatus.NO_CONTENT)
            self.end_headers()
            return

        # 🟣 Route: Landing Portal (The Hub)
        if path == "" or path == "/index":
            self.serve_template("index.html")
            return

        # 🔴 Route: Offensive Wing (Red Team)
        if path == "/red":
            self.serve_template("red.html")
            return

        # 🔵 Route: Defensive Wing (Blue Team)
        if path == "/blue":
            self.serve_template("blue.html")
            return

        # 🛡️ Route: Blue Command SOC Mini-SIEM Console (/soc)
        if path == "/soc":
            self.serve_template("soc.html")
            return

        # 🦉 Route: Hidden Easter Egg Credits (/secret)
        if path == "/secret":
            self.serve_template("secret.html")
            return

        # 🤖 Route: robots.txt (CTF / Recon Easter Egg hint for site_mapper)
        if path == "/robots.txt":
            robots_txt = (
                "User-agent: *\n"
                "Allow: /\n"
                "Allow: /red\n"
                "Allow: /blue\n"
                "Allow: /soc\n"
                "# Curious operators who enumerate find the truth:\n"
                "Disallow: /secret\n"
            ).encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(robots_txt)))
            self.end_headers()
            self.wfile.write(robots_txt)
            return

        # 🔌 REST API: System Status & Health
        if path == "/api/status":
            store = get_store()
            stats = store.count_stats()
            with JOBS_LOCK:
                active_jobs = sum(1 for j in JOBS.values() if j.get("status") == "running")
            self.send_json(
                {
                    "status": "online",
                    "suite": "Athena Purple Team Platform",
                    "version": VERSION,
                    "schema_version": store.get_schema_version(),
                    "active_jobs": active_jobs,
                    "total_jobs": stats["total_jobs"],
                    "total_audits": stats["total_audits"],
                    "total_findings": stats["total_findings"],
                    "total_iocs": stats["total_iocs"],
                    "open_incidents": stats["open_incidents"],
                    "total_incidents": stats["total_incidents"],
                    "tools_count": len(TOOLS_CATALOG),
                    "server_time": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
                }
            )
            return

        # 🔌 REST API: Tools Catalog
        if path == "/api/tools":
            self.send_json(TOOLS_CATALOG)
            return

        # 📜 REST API: Persistent Scan History & Diff
        if path == "/api/history":
            qs = parse_qs(url.query)
            team = qs.get("team", [None])[0]
            query = qs.get("q", [None])[0]
            raw_limit = qs.get("limit", ["40"])[0]
            limit = int(raw_limit) if str(raw_limit).isdigit() else 40
            items = get_store().list_history(team=team, query=query, limit=limit)
            self.send_json({"items": items, "count": len(items), "team": team or "all", "query": query or ""})
            return

        if path == "/api/history/diff":
            qs = parse_qs(url.query)
            id_a = (qs.get("a", [""])[0] or "").strip()
            id_b = (qs.get("b", [""])[0] or "").strip()
            if not id_a or not id_b:
                self.send_json({"error": "Missing query parameters 'a' and 'b'"}, status=400)
                return

            with JOBS_LOCK:
                job_a = dict(JOBS[id_a]) if id_a in JOBS else None
                job_b = dict(JOBS[id_b]) if id_b in JOBS else None
            if job_a is None:
                job_a = get_store().get_job(id_a)
            if job_b is None:
                job_b = get_store().get_job(id_b)

            if not job_a or not job_b:
                missing = id_a if not job_a else id_b
                self.send_json({"error": f"History record not found: {missing}"}, status=404)
                return

            lines_a = (job_a.get("output") or "").splitlines()
            lines_b = (job_b.get("output") or "").splitlines()
            diff_lines = list(
                difflib.unified_diff(
                    lines_a,
                    lines_b,
                    fromfile=f"{job_a['tool']} ({job_a['id']})",
                    tofile=f"{job_b['tool']} ({job_b['id']})",
                    lineterm="",
                )
            )
            added = sum(1 for ln in diff_lines if ln.startswith("+") and not ln.startswith("+++"))
            removed = sum(1 for ln in diff_lines if ln.startswith("-") and not ln.startswith("---"))
            self.send_json(
                {
                    "a": {"id": job_a["id"], "tool": job_a["tool"], "args": job_a["args"], "created_at": job_a["created_at"]},
                    "b": {"id": job_b["id"], "tool": job_b["tool"], "args": job_b["args"], "created_at": job_b["created_at"]},
                    "has_changes": len(diff_lines) > 0,
                    "added_lines": added,
                    "removed_lines": removed,
                    "diff_lines": diff_lines,
                    "diff_text": "\n".join(diff_lines) if diff_lines else "No differences between the two outputs.",
                }
            )
            return

        if path.startswith("/api/history/"):
            job_id = path.removeprefix("/api/history/").strip("/")
            with JOBS_LOCK:
                job = dict(JOBS[job_id]) if job_id in JOBS else None
            if job is None:
                job = get_store().get_job(job_id)
            if not job:
                self.send_json({"error": f"History record '{job_id}' not found"}, status=404)
                return
            self.send_json(job)
            return

        # ⚡ REST API: Chained Audits & Executive Reports
        if path == "/api/audits":
            db_audits = get_store().list_audits(limit=20)
            for a in db_audits:
                a["status"] = "completed"
                a["report_url"] = f"/api/audit/{a['id']}/report"
            seen_ids = {a["id"] for a in db_audits}

            running_audits: list[dict] = []
            with AUDITS_LOCK:
                for aid, a in AUDITS.items():
                    if aid not in seen_ids:
                        summary = {k: v for k, v in a.items() if k != "html_report"}
                        summary["report_url"] = f"/api/audit/{aid}/report"
                        running_audits.append(summary)
            running_audits.sort(key=lambda x: x.get("created_at", 0), reverse=True)
            self.send_json({"items": running_audits + db_audits})
            return

        if path.startswith("/api/audit/"):
            rest = path.removeprefix("/api/audit/")
            if rest.endswith("/report"):
                audit_id = rest[: -len("/report")].strip("/")
                with AUDITS_LOCK:
                    audit_obj = dict(AUDITS[audit_id]) if audit_id in AUDITS else None
                if audit_obj is None or not audit_obj.get("html_report"):
                    audit_obj = get_store().get_audit(audit_id)
                if not audit_obj:
                    self.send_json({"error": f"Audit '{audit_id}' not found"}, status=404)
                    return

                qs = parse_qs(url.query)
                fmt = (qs.get("format", ["html"])[0] or "html").lower()
                download = qs.get("download", ["0"])[0] in ("1", "true", "yes")

                if fmt == "json":
                    payload = {k: v for k, v in audit_obj.items() if k != "html_report"}
                    data = json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8")
                    ctype = "application/json; charset=utf-8"
                    ext = "json"
                elif fmt == "md":
                    if "profile_title" not in audit_obj:
                        audit_obj["profile_title"] = audit_engine.AUDIT_PROFILES.get(
                            audit_obj.get("profile", "purple"), {}
                        ).get("title", "Athena Security Audit")
                    if "timestamp_utc" not in audit_obj:
                        audit_obj["timestamp_utc"] = time.strftime(
                            "%Y-%m-%d %H:%M:%S UTC", time.gmtime(audit_obj.get("created_at") or time.time())
                        )
                    if "verdict" not in audit_obj:
                        _, _, audit_obj["verdict"] = audit_engine.compute_audit_score(
                            audit_obj.get("critical_count", 0),
                            audit_obj.get("high_count", 0),
                            audit_obj.get("medium_count", 0),
                        )
                    data = audit_engine.render_markdown_report(audit_obj).encode("utf-8")
                    ctype = "text/markdown; charset=utf-8"
                    ext = "md"
                else:
                    html_doc = audit_obj.get("html_report") or audit_engine.render_html_report(audit_obj)
                    data = html_doc.encode("utf-8")
                    ctype = "text/html; charset=utf-8"
                    ext = "html"

                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "no-cache, no-store, must-revalidate")
                if download:
                    self.send_header("Content-Disposition", f'attachment; filename="athena-audit-{audit_id}.{ext}"')
                self.end_headers()
                self.wfile.write(data)
                return

            audit_id = rest.strip("/")
            with AUDITS_LOCK:
                live_audit = dict(AUDITS[audit_id]) if audit_id in AUDITS else None
            if live_audit is not None:
                payload = {k: v for k, v in live_audit.items() if k != "html_report"}
                payload["report_url"] = f"/api/audit/{audit_id}/report"
                self.send_json(payload)
                return

            persisted_audit = get_store().get_audit(audit_id)
            if not persisted_audit:
                self.send_json({"error": f"Audit '{audit_id}' not found"}, status=404)
                return
            payload = {k: v for k, v in persisted_audit.items() if k != "html_report"}
            payload["status"] = "completed"
            payload["report_url"] = f"/api/audit/{audit_id}/report"
            self.send_json(payload)
            return

        # 🔌 REST API: Job Status Polling & Real-Time SSE Streaming
        if path.startswith("/api/job/"):
            rest = path.removeprefix("/api/job/")
            if rest.endswith("/stream"):
                job_id = rest[: -len("/stream")].strip("/")
                self.handle_job_stream(job_id)
                return

            job_id = rest.strip("/")
            with JOBS_LOCK:
                job = dict(JOBS[job_id]) if job_id in JOBS else None
            if job is None:
                job = get_store().get_job(job_id)
            if not job:
                self.send_json({"error": "Job not found"}, status=404)
                return
            self.send_json(job)
            return

        # 🛡️ REST API: Mini-SIEM / SOC Telemetry, Incidents, IOCs & Watchers
        if path == "/api/soc/stream":
            self.handle_soc_stream(parse_qs(url.query))
            return
        if path.startswith("/api/soc/"):
            self._handle_soc_get(path, parse_qs(url.query))
            return

        # 📁 Static Files (CSS, JS, SVG)
        if path.startswith("/static/"):
            rel_file = unquote(path.removeprefix("/static/").lstrip("/"))
            file_path = (STATIC_DIR / rel_file).resolve()
            if file_path.is_file() and str(file_path).startswith(str(STATIC_DIR.resolve())):
                self.serve_file(file_path)
                return
            self.send_error(HTTPStatus.NOT_FOUND, "File not found")
            return

        # 🖼️ Logos Directory
        if path.startswith("/logos/"):
            rel_file = unquote(path.removeprefix("/logos/").lstrip("/"))
            file_path = (BASE_DIR / "logos" / rel_file).resolve()
            if file_path.is_file() and str(file_path).startswith(str((BASE_DIR / "logos").resolve())):
                self.serve_file(file_path)
                return
            self.send_error(HTTPStatus.NOT_FOUND, "Logo not found")
            return

        self.send_error(HTTPStatus.NOT_FOUND, "Not Found")

    def do_POST(self):
        url = urlparse(self.path)
        path = url.path.rstrip("/")

        # 🛡️ REST API: Mini-SIEM / SOC Actions
        if path.startswith("/api/soc/"):
            self._handle_soc_post(path)
            return

        # 🚀 REST API: Execute Tool Subprocess
        if path == "/api/run":
            length = int(self.headers.get("Content-Length", 0))
            if length <= 0 or length > 1_000_000:
                self.send_error(HTTPStatus.BAD_REQUEST, "Invalid content length")
                return

            try:
                raw_data = self.rfile.read(length).decode("utf-8")
                payload = json.loads(raw_data)
            except Exception as e:
                self.send_json({"error": f"Invalid JSON payload: {e}"}, status=400)
                return

            tool_key = payload.get("tool", "").strip().lower()
            tool_key = TOOL_ALIASES.get(tool_key, tool_key)
            if tool_key not in TOOLS_CATALOG:
                self.send_json({"error": f"Unknown tool: '{tool_key}'"}, status=400)
                return

            is_demo = bool(payload.get("demo", False))
            raw_args = payload.get("args", [])

            if is_demo:
                args = ["--demo"]
            elif isinstance(raw_args, list):
                args = [str(a) for a in raw_args if str(a).strip()]
            elif isinstance(raw_args, str) and raw_args.strip():
                args = shlex.split(raw_args, posix=(os.name != "nt"))
            else:
                args = ["--demo"]

            job_id = uuid.uuid4().hex[:12]
            created_ts = time.time()
            job_record = {
                "id": job_id,
                "tool": tool_key,
                "tool_name": TOOLS_CATALOG[tool_key]["name"],
                "team": TOOLS_CATALOG[tool_key]["team"],
                "args": args,
                "status": "queued",
                "output": "",
                "exit_code": None,
                "created_at": created_ts,
            }
            with JOBS_LOCK:
                JOBS[job_id] = dict(job_record)
                JOBS_COND.notify_all()
            get_store().insert_job(job_record)

            # Launch background worker
            thread = threading.Thread(target=execute_job, args=(job_id, tool_key, args), daemon=True)
            thread.start()

            self.send_json({"job_id": job_id, "status": "queued", "tool": tool_key})
            return

        # ⏹️ REST API: Cancel Active Job
        if path.startswith("/api/job/") and path.endswith("/cancel"):
            self._drain_request_body()
            job_id = path.removeprefix("/api/job/")[: -len("/cancel")].strip("/")
            proc_to_kill: subprocess.Popen | None = None
            response_payload: dict | None = None

            with JOBS_LOCK:
                job = JOBS.get(job_id)
                if job is None:
                    persisted = get_store().get_job(job_id)
                    if persisted is None:
                        self.send_json({"error": "Job not found"}, status=404)
                        return
                    self.send_json({"id": job_id, "status": persisted["status"], "cancelled": False})
                    return

                current_status = job.get("status")
                if current_status in ("completed", "failed", "cancelled"):
                    response_payload = {"id": job_id, "status": current_status, "cancelled": False}
                else:
                    job["cancel_requested"] = True
                    job["status"] = "cancelled"
                    proc_to_kill = ACTIVE_PROCS.get(job_id)
                    JOBS_COND.notify_all()
                    response_payload = {"id": job_id, "status": "cancelled", "cancelled": True}

            if proc_to_kill is not None:
                _kill_process_gracefully(proc_to_kill)

            self.send_json(response_payload)
            return

        # ⚡ REST API: Launch Chained Multi-Tool Audit
        if path == "/api/audit":
            length = int(self.headers.get("Content-Length", 0))
            if length <= 0 or length > 200_000:
                self.send_json({"error": "Invalid content length"}, status=400)
                return
            try:
                payload = json.loads(self.rfile.read(length).decode("utf-8"))
            except Exception as e:
                self.send_json({"error": f"Invalid JSON payload: {e}"}, status=400)
                return

            profile = str(payload.get("profile") or "purple").strip().lower()
            if profile not in audit_engine.AUDIT_PROFILES:
                self.send_json(
                    {"error": f"Unknown audit profile '{profile}'. Valid: web, host, purple"},
                    status=400,
                )
                return

            demo = bool(payload.get("demo", False))
            raw_target = str(payload.get("target") or "").strip()
            prof_meta = audit_engine.AUDIT_PROFILES[profile]
            target_label = raw_target or prof_meta["default_target"]
            if demo and "(Demo" not in target_label:
                target_label = f"{target_label} (Demo Simulation)"

            audit_id = uuid.uuid4().hex[:12]
            with AUDITS_LOCK:
                AUDITS[audit_id] = {
                    "id": audit_id,
                    "profile": profile,
                    "profile_title": prof_meta["title"],
                    "target": target_label,
                    "demo": demo,
                    "status": "running",
                    "current_step": 0,
                    "total_steps": len(prof_meta["tools"]),
                    "current_tool": prof_meta["tools"][0],
                    "completed_steps": [],
                    "grade": None,
                    "score": None,
                    "verdict": "RUNNING",
                    "critical_count": 0,
                    "high_count": 0,
                    "medium_count": 0,
                    "mitre_tags": [],
                    "tools": [],
                    "created_at": time.time(),
                    "report_url": f"/api/audit/{audit_id}/report",
                }

            threading.Thread(
                target=execute_audit,
                args=(audit_id, profile, raw_target or None, demo),
                daemon=True,
            ).start()

            self.send_json({
                "audit_id": audit_id,
                "status": "running",
                "profile": profile,
                "total_steps": len(prof_meta["tools"]),
                "report_url": f"/api/audit/{audit_id}/report",
            })
            return

        if path.startswith("/api/audit/") and path.endswith("/cancel"):
            self._drain_request_body()
            audit_id = path.removeprefix("/api/audit/")[: -len("/cancel")].strip("/")
            with AUDITS_LOCK:
                cur = AUDITS.get(audit_id)
                if cur is None:
                    self.send_json({"error": "Audit not found"}, status=404)
                    return
                cur["cancel_requested"] = True
                self.send_json({"id": audit_id, "cancelled": True, "status": cur["status"]})
            return

        # 📤 REST API: File Upload for Forensic Triage
        if path == "/api/upload":
            content_type = self.headers.get("Content-Type", "")
            if not content_type.startswith("multipart/form-data"):
                self.send_json({"error": "Expected multipart/form-data"}, status=400)
                return

            length = int(self.headers.get("Content-Length", 0))
            if length <= 0 or length > 50_000_000:
                self.send_error(HTTPStatus.BAD_REQUEST, "Invalid content length (max 50MB)")
                return

            try:
                raw_body = self.rfile.read(length)
                msg_bytes = f"Content-Type: {content_type}\r\n\r\n".encode("utf-8") + raw_body
                msg = email.message_from_bytes(msg_bytes)

                fields: dict[str, str] = {}
                file_parts: list[tuple[str, bytes]] = []

                if msg.is_multipart():
                    for part in msg.get_payload():
                        filename = part.get_filename()
                        name = part.get_param("name", header="content-disposition")
                        if filename:
                            file_parts.append((filename, part.get_payload(decode=True) or b""))
                        else:
                            p = part.get_payload(decode=True)
                            if p and name:
                                fields[name] = p.decode("utf-8", errors="replace").strip()

                if not file_parts:
                    self.send_json({"error": "No file field found in upload"}, status=400)
                    return

                tool_key = fields.get("tool", "").strip().lower()
                canonical_tool = TOOL_ALIASES.get(tool_key, tool_key)

                raw_filename, file_bytes = file_parts[0]
                safe_name = Path(raw_filename).name.replace(" ", "_")
                lower_name = safe_name.lower()
                ext = Path(safe_name).suffix.lower()

                # Strict file extension validation if tool specified or known
                if canonical_tool and canonical_tool in TOOL_ALLOWED_EXTENSIONS:
                    allowed = TOOL_ALLOWED_EXTENSIONS[canonical_tool]
                    is_valid = False
                    if canonical_tool == "ssh" and lower_name in {"auth.log", "syslog", "secure", "messages"}:
                        is_valid = True
                    elif ext in allowed:
                        is_valid = True

                    if not is_valid:
                        allowed_str = ", ".join(sorted(allowed))
                        self.send_json({
                            "status": "error",
                            "error": f"Invalid file type '{ext or lower_name}' for {tool_key}. Allowed extensions: {allowed_str}"
                        }, status=400)
                        return

                # Global sanity check: reject non-forensic media files
                disallowed_media = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".mp4", ".mp3", ".wav", ".avi"}
                if ext in disallowed_media and canonical_tool != "triage":
                    self.send_json({
                        "status": "error",
                        "error": f"Invalid artifact: '{ext}' image/media files are not permitted."
                    }, status=400)
                    return

                save_path = UPLOADS_DIR / f"{uuid.uuid4().hex[:8]}_{safe_name}"
                with open(save_path, "wb") as f:
                    f.write(file_bytes)

                self.send_json({
                    "status": "success",
                    "filename": safe_name,
                    "server_path": str(save_path.resolve()),
                    "path": str(save_path.resolve()),
                    "size_bytes": len(file_bytes),
                })
            except Exception as e:
                self.send_json({"error": f"Upload failed: {e}"}, status=500)
            return

        self.send_error(HTTPStatus.NOT_FOUND, "Not Found")

    def do_PATCH(self):
        url = urlparse(self.path)
        path = url.path.rstrip("/")
        if path.startswith("/api/soc/"):
            self._handle_soc_patch(path)
            return
        self.send_json({"error": "Not Found"}, status=404)

    def do_PUT(self):
        self.do_PATCH()

    def do_DELETE(self):
        url = urlparse(self.path)
        path = url.path.rstrip("/")

        # 🛡️ REST API: Stop & Remove Local Watcher
        if path.startswith("/api/soc/watchers/"):
            wid = path.removeprefix("/api/soc/watchers/").strip("/")
            if not get_watcher_manager().remove_watcher(wid):
                self.send_json({"error": f"Watcher '{wid}' not found"}, status=404)
                return
            self.send_json({"deleted": True, "id": wid})
            return

        # 🗑️ REST API: Clear All / Team History
        if path == "/api/history":
            qs = parse_qs(url.query)
            team = qs.get("team", [None])[0]
            deleted_count = get_store().clear_history(team=team)
            with JOBS_LOCK:
                to_drop = [
                    jid
                    for jid, j in JOBS.items()
                    if j.get("status") in ("completed", "failed", "cancelled")
                    and (not team or j.get("team") == team.lower())
                ]
                for jid in to_drop:
                    JOBS.pop(jid, None)
            self.send_json({"deleted_count": deleted_count, "team": team or "all"})
            return

        # 🗑️ REST API: Delete Single History Entry
        if path.startswith("/api/history/"):
            job_id = path.removeprefix("/api/history/").strip("/")
            with JOBS_LOCK:
                active = JOBS.get(job_id)
                if active and active.get("status") in ("queued", "running"):
                    self.send_json({"error": "Cannot delete a running job; cancel it first"}, status=409)
                    return
                JOBS.pop(job_id, None)
            deleted = get_store().delete_job(job_id)
            if not deleted:
                self.send_json({"error": f"History record '{job_id}' not found"}, status=404)
                return
            self.send_json({"deleted": True, "id": job_id})
            return

        self.send_json({"error": "Not Found"}, status=404)

    def handle_job_stream(self, job_id: str) -> None:
        """Streams live tool stdout via Server-Sent Events (SSE)."""
        with JOBS_LOCK:
            in_mem = job_id in JOBS
        persisted = None if in_mem else get_store().get_job(job_id)

        if not in_mem and persisted is None:
            self.send_json({"error": "Job not found"}, status=404)
            return

        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache, no-store, must-revalidate")
        self.send_header("Connection", "close")
        self.end_headers()

        def _write_sse(event_name: str, payload: dict) -> None:
            msg = f"event: {event_name}\ndata: {json.dumps(payload)}\n\n".encode("utf-8")
            self.wfile.write(msg)
            self.wfile.flush()

        try:
            # Handle historical jobs stored on disk before restart
            if persisted is not None:
                if persisted.get("output"):
                    _write_sse("chunk", {"chunk": persisted["output"], "status": persisted["status"]})
                _write_sse("done", persisted)
                return

            sent_len = 0
            while True:
                chunk = ""
                done_payload: dict | None = None
                cur_status = "running"

                with JOBS_LOCK:
                    job = JOBS.get(job_id)
                    if job is None:
                        break
                    cur_output = job.get("output") or ""
                    cur_status = job.get("status", "running")
                    if len(cur_output) > sent_len:
                        chunk = cur_output[sent_len:]
                        sent_len = len(cur_output)

                    if cur_status in ("completed", "failed", "cancelled"):
                        done_payload = dict(job)
                    elif not chunk:
                        JOBS_COND.wait(timeout=0.75)

                if chunk:
                    _write_sse("chunk", {"chunk": chunk, "status": cur_status})

                if done_payload is not None:
                    # Flush any final bytes added just as the job finished
                    final_out = done_payload.get("output") or ""
                    if len(final_out) > sent_len:
                        _write_sse("chunk", {"chunk": final_out[sent_len:], "status": done_payload["status"]})
                    _write_sse("done", done_payload)
                    break

                if not chunk:
                    self.wfile.write(b": keepalive\n\n")
                    self.wfile.flush()

        except (BrokenPipeError, ConnectionResetError, OSError):
            return

    def _drain_request_body(self, max_bytes: int = 65_536) -> None:
        """Consumes any small request body on empty-body POST routes so Windows TCP avoids RST (WinError 10053)."""
        raw_len = self.headers.get("Content-Length")
        length = int(raw_len) if raw_len and raw_len.isdigit() else 0
        if 0 < length <= max_bytes:
            try:
                self.rfile.read(length)
            except OSError:
                pass

    def _read_json_body(self, max_bytes: int = 500_000, allow_empty: bool = False) -> dict | None:
        raw_len = self.headers.get("Content-Length")
        length = int(raw_len) if raw_len and raw_len.isdigit() else 0
        if length == 0:
            if allow_empty:
                return {}
            self.send_json({"error": "Empty request body"}, status=400)
            return None
        if length > max_bytes:
            self.send_json({"error": "Payload too large"}, status=413)
            return None
        try:
            return json.loads(self.rfile.read(length).decode("utf-8"))
        except Exception as exc:
            self.send_json({"error": f"Invalid JSON payload: {exc}"}, status=400)
            return None

    def _resolve_tenant(self) -> extensions.TenantContext:
        hdrs = {k: v for k, v in self.headers.items()}
        return extensions.get_registry().resolve_tenant(hdrs)

    def _handle_soc_get(self, path: str, qs: dict) -> None:
        tenant = self._resolve_tenant()
        ws = tenant.workspace_id
        store = get_store()

        if path == "/api/soc/overview":
            ov = store.get_soc_overview(workspace_id=ws)
            w_list = get_watcher_manager().list_watchers(workspace_id=ws)
            ov["active_watchers"] = sum(1 for w in w_list if w["status"] == "running")
            ov["total_watchers"] = len(w_list)
            self.send_json(ov)
            return

        if path == "/api/soc/alerts":
            raw_limit = qs.get("limit", ["100"])[0]
            limit = int(raw_limit) if str(raw_limit).isdigit() else 100
            items = store.list_findings(
                severity=qs.get("severity", [None])[0],
                tool=qs.get("tool", [None])[0],
                team=qs.get("team", [None])[0],
                mitre=qs.get("mitre", [None])[0],
                job_id=qs.get("job_id", [None])[0],
                query=qs.get("q", [None])[0],
                limit=limit,
                workspace_id=ws,
            )
            self.send_json({"items": items, "count": len(items), "workspace_id": ws})
            return

        if path == "/api/soc/iocs":
            raw_limit = qs.get("limit", ["100"])[0]
            raw_min = qs.get("min_hits", ["1"])[0]
            items = store.list_iocs(
                ioc_type=qs.get("type", [None])[0],
                query=qs.get("q", [None])[0],
                min_hits=int(raw_min) if str(raw_min).isdigit() else 1,
                limit=int(raw_limit) if str(raw_limit).isdigit() else 100,
                workspace_id=ws,
            )
            self.send_json({"items": items, "count": len(items), "workspace_id": ws})
            return

        if path.startswith("/api/soc/iocs/"):
            ioc_val = unquote(path.removeprefix("/api/soc/iocs/").strip("/"))
            piv = store.get_ioc_pivot(ioc_val, workspace_id=ws)
            if not piv:
                self.send_json({"error": f"IOC '{ioc_val}' not found"}, status=404)
                return
            self.send_json(piv)
            return

        if path == "/api/soc/incidents":
            raw_limit = qs.get("limit", ["100"])[0]
            items = store.list_incidents(
                status=qs.get("status", [None])[0],
                severity=qs.get("severity", [None])[0],
                rule_id=qs.get("rule_id", [None])[0],
                query=qs.get("q", [None])[0],
                limit=int(raw_limit) if str(raw_limit).isdigit() else 100,
                workspace_id=ws,
            )
            self.send_json({"items": items, "count": len(items), "workspace_id": ws})
            return

        if path.startswith("/api/soc/incidents/"):
            rest = path.removeprefix("/api/soc/incidents/")
            if rest.endswith("/report"):
                inc_id = rest[: -len("/report")].strip("/")
                inc = store.get_incident(inc_id, workspace_id=ws)
                if not inc:
                    self.send_json({"error": f"Incident '{inc_id}' not found"}, status=404)
                    return
                fmt = (qs.get("format", ["html"])[0] or "html").lower()
                download = qs.get("download", ["0"])[0] in ("1", "true", "yes")
                data, ctype, ext = siem_engine.export_incident_report(inc, fmt=fmt, context=tenant)
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "no-cache, no-store, must-revalidate")
                if download:
                    self.send_header("Content-Disposition", f'attachment; filename="athena-incident-{inc_id}.{ext}"')
                self.end_headers()
                self.wfile.write(data)
                return

            inc_id = rest.strip("/")
            inc = store.get_incident(inc_id, workspace_id=ws)
            if not inc:
                self.send_json({"error": f"Incident '{inc_id}' not found"}, status=404)
                return
            self.send_json(inc)
            return

        if path == "/api/soc/watchers":
            items = get_watcher_manager().list_watchers(workspace_id=ws)
            self.send_json({
                "items": items,
                "count": len(items),
                "allowed_tools": sorted(watchers.ALLOWED_WATCH_TOOLS.keys()),
            })
            return

        self.send_json({"error": "Not Found"}, status=404)

    def _handle_soc_post(self, path: str) -> None:
        tenant = self._resolve_tenant()
        ws = tenant.workspace_id
        store = get_store()

        if path == "/api/soc/incidents":
            payload = self._read_json_body()
            if payload is None:
                return
            title = str(payload.get("title") or "").strip()
            if not title:
                self.send_json({"error": "Field 'title' is required"}, status=400)
                return
            inc = store.create_incident(
                title=title,
                severity=str(payload.get("severity") or "HIGH"),
                rule_id=str(payload.get("rule_id") or "MANUAL"),
                primary_ioc=str(payload.get("primary_ioc") or ""),
                mitre_tags=list(payload.get("mitre_tags") or []),
                linked_job_ids=list(payload.get("linked_job_ids") or []),
                linked_finding_ids=list(payload.get("linked_finding_ids") or []),
                assignee=str(payload.get("assignee") or ""),
                note=str(payload.get("note") or ""),
                author=str(payload.get("author") or tenant.actor),
                workspace_id=ws,
            )
            get_watcher_manager().publish("incident_update", {"action": "created", "incident": inc})
            self.send_json(inc, status=201)
            return

        if path.startswith("/api/soc/incidents/") and path.endswith("/notes"):
            inc_id = path.removeprefix("/api/soc/incidents/")[: -len("/notes")].strip("/")
            payload = self._read_json_body()
            if payload is None:
                return
            note_txt = str(payload.get("note") or "").strip()
            if not note_txt:
                self.send_json({"error": "Field 'note' is required"}, status=400)
                return
            author = str(payload.get("author") or tenant.actor)
            action = str(payload.get("action") or "COMMENT")
            res = store.add_incident_note(inc_id, note_txt, author=author, action=action)
            if not res:
                self.send_json({"error": f"Incident '{inc_id}' not found"}, status=404)
                return
            get_watcher_manager().publish("incident_update", {"action": "note_added", "incident_id": inc_id})
            self.send_json(res, status=201)
            return

        if path == "/api/soc/correlate":
            self._drain_request_body()
            corr = siem_engine.run_correlation(store, workspace_id=ws)
            if corr["incidents_created"] or corr["incidents_updated"]:
                get_watcher_manager().publish("incident_update", {
                    "action": "correlated",
                    "incidents_created": corr["incidents_created"],
                    "incidents_updated": corr["incidents_updated"],
                })
            self.send_json(corr)
            return

        if path == "/api/soc/demo-scenario":
            self._drain_request_body()
            res = siem_engine.load_demo_scenario(store, workspace_id=ws)
            get_watcher_manager().publish("incident_update", {
                "action": "demo_loaded",
                "incidents_created": res["correlation"]["incidents_created"],
            })
            self.send_json(res)
            return

        if path == "/api/soc/watchers":
            payload = self._read_json_body()
            if payload is None:
                return
            tool = str(payload.get("tool") or "").strip().lower()
            target = str(payload.get("target") or "").strip()
            interval = float(payload.get("interval") or payload.get("interval_sec") or 15.0)
            max_cycles_raw = payload.get("max_cycles")
            max_cycles = int(max_cycles_raw) if max_cycles_raw is not None else None
            try:
                rec = get_watcher_manager().start_watcher(
                    tool=tool,
                    target=target,
                    interval=interval,
                    workspace_id=ws,
                    max_cycles=max_cycles,
                )
            except ValueError as exc:
                self.send_json({"error": str(exc)}, status=400)
                return
            self.send_json(rec, status=201)
            return

        self.send_json({"error": "Not Found"}, status=404)

    def _handle_soc_patch(self, path: str) -> None:
        if not path.startswith("/api/soc/incidents/"):
            self.send_json({"error": "Not Found"}, status=404)
            return
        inc_id = path.removeprefix("/api/soc/incidents/").strip("/")
        payload = self._read_json_body()
        if payload is None:
            return
        tenant = self._resolve_tenant()
        try:
            updated = get_store().update_incident(
                inc_id,
                status=payload.get("status"),
                severity=payload.get("severity"),
                assignee=payload.get("assignee"),
                author=str(payload.get("author") or tenant.actor),
                note=str(payload.get("note") or ""),
                workspace_id=tenant.workspace_id,
            )
        except ValueError as exc:
            self.send_json({"error": str(exc)}, status=400)
            return
        if not updated:
            self.send_json({"error": f"Incident '{inc_id}' not found"}, status=404)
            return
        get_watcher_manager().publish("incident_update", {"action": "updated", "incident_id": inc_id, "status": updated["status"]})
        self.send_json(updated)

    def handle_soc_stream(self, qs: dict) -> None:
        """Real-time SSE stream pushing SOC overview snapshots, watcher hits, and incident updates."""
        tenant = self._resolve_tenant()
        ws = tenant.workspace_id
        once = qs.get("once", ["0"])[0] in ("1", "true", "yes")
        mgr = get_watcher_manager()
        sub_q = mgr.subscribe()

        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache, no-store, must-revalidate")
        self.send_header("Connection", "close")
        self.end_headers()

        def _send_ev(name: str, payload: dict) -> None:
            frame = f"event: {name}\ndata: {json.dumps(payload)}\n\n".encode("utf-8")
            self.wfile.write(frame)
            self.wfile.flush()

        try:
            ov = get_store().get_soc_overview(workspace_id=ws)
            _send_ev("snapshot", {"overview": ov, "watchers": mgr.list_watchers(workspace_id=ws)})
            if once:
                return
            while True:
                try:
                    ev_name, ev_payload = sub_q.get(timeout=15.0)
                    _send_ev(ev_name, ev_payload)
                except queue.Empty:
                    self.wfile.write(b": keepalive\n\n")
                    self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            return
        finally:
            mgr.unsubscribe(sub_q)

    def serve_template(self, filename: str) -> None:
        """Serve an HTML template file."""
        tmpl = TEMPLATES_DIR / filename
        if not tmpl.is_file():
            # Return placeholder HTML until templates are built in subsequent steps
            content = f"""<!DOCTYPE html>
<html>
<head><title>Athena - {filename}</title></head>
<body style="background:#08020e; color:#fff; font-family:sans-serif; text-align:center; padding:50px;">
  <h1 style="color:#d946ef;">Athena Purple Team Suite</h1>
  <p>Template <code>{filename}</code> is being authored in Step 2.2 / 2.3 / 2.4.</p>
</body></html>"""
            data = content.encode("utf-8")
        else:
            data = tmpl.read_bytes()

        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-cache, no-store, must-revalidate")
        self.send_header("Pragma", "no-cache")
        self.send_header("Expires", "0")
        self.end_headers()
        self.wfile.write(data)

    def serve_file(self, file_path: Path) -> None:
        """Serve a static asset with inferred MIME type."""
        mime, _ = mimetypes.guess_type(str(file_path))
        mime = mime or "application/octet-stream"
        data = file_path.read_bytes()

        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-cache, no-store, must-revalidate")
        self.send_header("Pragma", "no-cache")
        self.send_header("Expires", "0")
        self.end_headers()
        self.wfile.write(data)

    def send_json(self, payload: dict, status: int = 200) -> None:
        """Helper to send a JSON response."""
        data = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, format, *args):
        # Clean terminal logging (safe if parent stdio pipe closes)
        try:
            sys.stderr.write(f"[{time.strftime('%H:%M:%S')}] {args[0]} - {args[1]}\n")
        except (OSError, ValueError):
            pass


class _AthenaHTTPServer(ThreadingHTTPServer):
    """Strict localhost server that avoids Windows SO_REUSEADDR dual-binding."""

    allow_reuse_address = os.name != "nt"


def run_server(host: str = DEFAULT_HOST, port: int = DEFAULT_PORT) -> None:
    """Starts the multi-threaded HTTP server."""
    # Ensure UTF-8 console output
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    server_address = (host, port)
    try:
        httpd = _AthenaHTTPServer(server_address, AthenaHTTPRequestHandler)
    except OSError as e:
        print(f"[!] Error: Could not bind to http://{host}:{port}/ ({e})")
        print(f"    Another process may be using port {port}. Try: python app.py --port {port + 1}")
        sys.exit(1)

    store = get_store()
    print(
        f"""
      █████╗ ████████╗██╗  ██╗███████╗███╗   ██╗ █████╗ 
     ██╔══██╗╚══██╔══╝██║  ██║██╔════╝████╗  ██║██╔══██╗
     ███████║   ██║   ███████║█████╗  ██╔██╗ ██║███████║
     ██╔══██║   ██║   ██╔══██║██╔══╝  ██║╚██╗██║██╔══██║
     ██║  ██║   ██║   ██║  ██║███████╗██║ ╚████║██║  ██║
     ╚═╝  ╚═╝   ╚═╝   ╚═╝  ╚═╝╚══════╝╚═╝  ╚═══╝╚═╝  ╚═╝
              [ Athena Purple Team Suite v3.0 ]
             -- Offensive & Defensive Security --

[*] Server Address : http://{host}:{port}/
[*] Mode           : Localhost Air-Gapped (Zero Cloud Data Leaks)
[*] Multi-Threading: Active (ThreadingHTTPServer)
[*] Persistence    : SQLite WAL ({store.db_path})
[*] Tools Loaded   : {len(TOOLS_CATALOG)} (10 Defensive + 10 Offensive)

Press Ctrl+C to stop the server.
"""
    )

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Shutting down Athena-Web server cleanly...")
        reset_watcher_manager()
        httpd.server_close()
        print("[*] Server stopped. Goodbye.")


def main():
    env_port = int(os.environ.get("ATHENA_PORT", DEFAULT_PORT))
    parser = argparse.ArgumentParser(description="Athena-Web: Localhost Purple Team Security Platform")
    parser.add_argument("--host", default=DEFAULT_HOST, help=f"Host address to bind (default: {DEFAULT_HOST})")
    parser.add_argument("--port", type=int, default=env_port, help=f"Port number to bind (default: {env_port})")
    args = parser.parse_args()

    run_server(host=args.host, port=args.port)


if __name__ == "__main__":
    main()
