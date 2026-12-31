#!/usr/bin/env python3
# Copyright (c) 2026 Alexandru Iosif Mocanu (Sonelu). All rights reserved.
"""
Athena v2.2 - Chained Audit Orchestrator & Executive HTML/Markdown/JSON Report Engine
Shared module used by both Athena-CLI and Athena-Web (100% Python standard library).
"""

import html
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable
from urllib.parse import urlparse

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

TOOL_REGISTRY: dict[str, tuple[str, str, str]] = {
    "headers": ("Security Header Scanner", "red", "red/header_scanner.py"),
    "tls": ("TLS & Certificate Inspector", "red", "red/tls_inspector.py"),
    "takeover": ("Subdomain Takeover Hunter", "red", "red/takeover_hunter.py"),
    "cloud-audit": ("Cloud Bucket Exposure Auditor", "red", "red/cloud_auditor.py"),
    "map": ("Website Crawler & Site Mapper", "red", "red/site_mapper.py"),
    "portscan": ("Stealth Origin & Port Auditor", "red", "red/port_scanner.py"),
    "live-ir": ("Live IR Volatile Collector", "blue", "blue/live_ir.py"),
    "sig-scan": ("YARA-Style Signature Engine", "blue", "blue/sig_scanner.py"),
    "fim": ("File Integrity Monitor", "blue", "blue/fim.py"),
    "weblog": ("Web & WAF Log Forensics Hunter", "blue", "blue/weblog_hunter.py"),
}

AUDIT_PROFILES: dict[str, dict] = {
    "web": {
        "title": "Offensive Web Perimeter Audit",
        "team": "red",
        "description": "Chains HTTP header analysis, TLS posture, subdomain takeover, cloud bucket exposure, stealth port/origin audit, and crawling.",
        "default_target": "https://example.com",
        "tools": ["headers", "tls", "takeover", "cloud-audit", "portscan", "map"],
    },
    "host": {
        "title": "Defensive Host & Webroot Triage",
        "team": "blue",
        "description": "Chains live volatile IR telemetry, YARA-style web shell/malware signatures, and cryptographic file integrity verification.",
        "default_target": ".",
        "tools": ["live-ir", "sig-scan", "fim"],
    },
    "purple": {
        "title": "Full Purple Team Combined Audit",
        "team": "purple",
        "description": "Combined external reconnaissance + internal host & web-log threat hunting across Red and Blue wings.",
        "default_target": "https://example.com",
        "tools": ["headers", "takeover", "cloud-audit", "portscan", "live-ir", "sig-scan", "weblog"],
    },
}


def extract_findings_telemetry(output: str) -> dict:
    """Extracts severity counts, MITRE tags, and top notable alert lines from tool output."""
    if not output:
        return {
            "critical_count": 0,
            "high_count": 0,
            "medium_count": 0,
            "mitre_tags": [],
            "notable_lines": [],
        }

    critical = 0
    high = 0
    medium = 0
    notable: list[str] = []

    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if SUMMARY_SKIP_RE.search(line) or "VERDICT:" in line or "Verdict:" in line:
            continue
        if CRIT_LINE_RE.search(line):
            critical += 1
            if len(notable) < 6:
                notable.append(line)
        elif HIGH_LINE_RE.search(line):
            high += 1
            if len(notable) < 6:
                notable.append(line)
        elif MED_LINE_RE.search(line):
            medium += 1
            if len(notable) < 6:
                notable.append(line)

    mitre_tags = sorted(set(MITRE_ID_RE.findall(output)))
    return {
        "critical_count": critical,
        "high_count": high,
        "medium_count": medium,
        "mitre_tags": mitre_tags,
        "notable_lines": notable,
    }


def compute_audit_score(critical: int, high: int, medium: int) -> tuple[int, str, str]:
    """Computes aggregated 0-100 posture score, letter grade (A+ to F), and risk verdict."""
    penalty = (critical * 20) + (high * 10) + (medium * 4)
    score = max(0, min(100, 100 - penalty))

    if score >= 95:
        grade = "A+"
    elif score >= 85:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 60:
        grade = "C"
    elif score >= 40:
        grade = "D"
    else:
        grade = "F"

    if critical > 0:
        verdict = "CRITICAL RISK"
    elif high > 0:
        verdict = "HIGH RISK"
    elif medium > 0:
        verdict = "MODERATE RISK"
    else:
        verdict = "HARDENED / CLEAN"

    return score, grade, verdict


def _normalize_web_target(raw_target: str) -> tuple[str, str, str]:
    """Returns (url, hostname, cloud_keyword) from a user-supplied URL or domain."""
    val = (raw_target or "https://example.com").strip()
    url = val if "://" in val else f"https://{val}"
    parsed = urlparse(url)
    host = (parsed.hostname or "example.com").lower().strip(".")
    stem = host.removeprefix("www.").split(".")[0]
    keyword = stem if len(stem) >= 3 else host.replace(".", "-")
    return url, host, keyword


def _build_tool_args(
    tool_key: str,
    profile: str,
    target: str,
    demo: bool,
    temp_dir: Path,
) -> list[str]:
    """Constructs valid CLI flags per tool for both --demo and live target runs."""
    if demo:
        return ["--demo"]

    if tool_key in ("headers", "tls", "takeover", "cloud-audit", "map", "portscan"):
        url, host, keyword = _normalize_web_target(target)
        if tool_key == "headers":
            return [url]
        if tool_key == "tls":
            return [f"{host}:443", "--timeout", "5"]
        if tool_key == "takeover":
            return [host, "--deep-dns", "--timeout", "3.5"]
        if tool_key == "cloud-audit":
            return [keyword, "--timeout", "3.5"]
        if tool_key == "portscan":
            return [host, "--mode", "passive", "--origin", "--timeout", "2.5"]
        if tool_key == "map":
            return [url, "-m", "15"]

    target_dir = "."
    if profile == "host" and target and target.strip():
        target_dir = target.strip()

    if tool_key == "live-ir":
        return ["--quick"]
    if tool_key == "sig-scan":
        return [target_dir, "--max-size", "5"]
    if tool_key == "fim":
        existing_baseline = Path(target_dir) / ".fim_baseline.json"
        if existing_baseline.is_file():
            return ["check", target_dir, "-b", str(existing_baseline)]
        cwd_baseline = Path(".fim_baseline.json")
        if cwd_baseline.is_file():
            return ["check", target_dir, "-b", str(cwd_baseline)]
        temp_baseline = temp_dir / "audit_fim_baseline.json"
        return ["init", target_dir, "-b", str(temp_baseline)]

    return ["--demo"]


def run_chained_audit(
    profile: str,
    target: str | None = None,
    *,
    demo: bool = False,
    tools_dir: Path | None = None,
    audit_id: str | None = None,
    on_step: Callable[[int, int, str, str, dict | None], None] | None = None,
    cancel_check: Callable[[], bool] | None = None,
    timeout_per_tool: float = 45.0,
) -> dict:
    """
    Executes a multi-tool chained audit profile and compiles aggregated findings + reports.

    on_step callback signature: (step_index_1based, total_steps, tool_key, phase['start'|'done'], step_result_or_None)
    """
    prof_key = profile.strip().lower()
    if prof_key not in AUDIT_PROFILES:
        raise ValueError(f"Unknown audit profile '{profile}'. Choose from: {', '.join(AUDIT_PROFILES)}")

    prof = AUDIT_PROFILES[prof_key]
    resolved_tools_dir = tools_dir or (Path(__file__).resolve().parent / "tools")
    resolved_target = (target or "").strip() or (
        f"{prof['default_target']} (Demo Simulation)" if demo else prof["default_target"]
    )
    if demo and "(Demo" not in resolved_target:
        resolved_target = f"{resolved_target} (Demo Simulation)"

    audit_id = audit_id or uuid.uuid4().hex[:12]
    started_ts = time.time()
    tool_list = prof["tools"]
    total_steps = len(tool_list)
    step_results: list[dict] = []

    env = dict(os.environ)
    env.setdefault("PYTHONIOENCODING", "utf-8")
    env["PYTHONUNBUFFERED"] = "1"
    env.setdefault("NO_COLOR", "1")

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        for idx, tool_key in enumerate(tool_list, 1):
            if cancel_check and cancel_check():
                break

            tool_name, tool_team, rel_script = TOOL_REGISTRY[tool_key]
            script_path = resolved_tools_dir / rel_script
            args = _build_tool_args(tool_key, prof_key, target or prof["default_target"], demo, tmp_path)

            if on_step:
                on_step(idx, total_steps, tool_key, "start", None)

            t0 = time.time()
            output_text = ""
            exit_code = -1

            if not script_path.is_file():
                output_text = f"[!] Tool script not found: {script_path}\n"
            else:
                try:
                    proc = subprocess.run(
                        [sys.executable, str(script_path), *args],
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        timeout=timeout_per_tool,
                        env=env,
                    )
                    output_text = (proc.stdout or "") + (f"\n{proc.stderr}" if proc.stderr else "")
                    exit_code = proc.returncode
                except subprocess.TimeoutExpired:
                    output_text = f"[!] Tool '{tool_key}' exceeded {timeout_per_tool:.0f}s step timeout.\n"
                    exit_code = 124
                except Exception as exc:
                    output_text = f"[!] Execution error for '{tool_key}': {exc}\n"
                    exit_code = 1

            elapsed = round(time.time() - t0, 2)
            tel = extract_findings_telemetry(output_text)

            step_res = {
                "tool": tool_key,
                "tool_name": tool_name,
                "team": tool_team,
                "args": args,
                "exit_code": exit_code,
                "duration_sec": elapsed,
                "critical_count": tel["critical_count"],
                "high_count": tel["high_count"],
                "medium_count": tel["medium_count"],
                "mitre_tags": tel["mitre_tags"],
                "notable_lines": tel["notable_lines"],
                "output": output_text.strip(),
            }
            step_results.append(step_res)

            if on_step:
                on_step(idx, total_steps, tool_key, "done", step_res)

    total_crit = sum(s["critical_count"] for s in step_results)
    total_high = sum(s["high_count"] for s in step_results)
    total_med = sum(s["medium_count"] for s in step_results)
    all_mitre = sorted({tag for s in step_results for tag in s["mitre_tags"]})
    score, grade, verdict = compute_audit_score(total_crit, total_high, total_med)
    total_duration = round(time.time() - started_ts, 2)

    audit = {
        "id": audit_id,
        "profile": prof_key,
        "profile_title": prof["title"],
        "team": prof["team"],
        "target": resolved_target,
        "demo": demo,
        "score": score,
        "grade": grade,
        "verdict": verdict,
        "critical_count": total_crit,
        "high_count": total_high,
        "medium_count": total_med,
        "mitre_tags": all_mitre,
        "tools": step_results,
        "duration_sec": total_duration,
        "created_at": started_ts,
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
    }
    audit["html_report"] = render_html_report(audit)
    return audit


def render_html_report(audit: dict) -> str:
    """Renders a self-contained, Print-to-PDF ready Executive HTML Security Report."""
    crit = audit["critical_count"]
    high = audit["high_count"]
    med = audit["medium_count"]
    total_findings = max(1, crit + high + med)
    crit_pct = round((crit / total_findings) * 100, 1) if (crit + high + med) else 0
    high_pct = round((high / total_findings) * 100, 1) if (crit + high + med) else 0
    med_pct = round((med / total_findings) * 100, 1) if (crit + high + med) else 0

    grade = audit["grade"]
    grade_color = "#10b981" if grade in ("A+", "A") else ("#f59e0b" if grade in ("B", "C") else "#ef4444")

    mitre_pills = (
        "".join(f'<span class="mitre-pill">{html.escape(t)}</span>' for t in audit["mitre_tags"])
        or '<span class="muted">No MITRE ATT&amp;CK attack indicators triggered</span>'
    )

    tool_sections: list[str] = []
    for s in audit["tools"]:
        has_findings = (s["critical_count"] + s["high_count"] + s["medium_count"]) > 0
        open_attr = " open" if has_findings else ""
        team_badge = "OFFENSIVE" if s["team"] == "red" else "DEFENSIVE"
        team_cls = "badge-red" if s["team"] == "red" else "badge-blue"

        counts_html = ""
        if s["critical_count"]:
            counts_html += f'<span class="sev-pill sev-crit">{s["critical_count"]} CRIT</span>'
        if s["high_count"]:
            counts_html += f'<span class="sev-pill sev-high">{s["high_count"]} HIGH</span>'
        if s["medium_count"]:
            counts_html += f'<span class="sev-pill sev-med">{s["medium_count"]} MED</span>'
        if not counts_html:
            counts_html = '<span class="sev-pill sev-clean">CLEAN</span>'

        escaped_out = html.escape(s.get("output") or "(No stdout recorded)")
        cmd_preview = html.escape(f"athena {s['tool']} {' '.join(s['args'])}")

        tool_sections.append(
            f"""
      <details class="tool-block"{open_attr}>
        <summary class="tool-summary">
          <div class="tool-summary-left">
            <span class="team-tag {team_cls}">{team_badge}</span>
            <span class="tool-title">{html.escape(s['tool_name'])}</span>
            <code class="cmd-chip">{cmd_preview}</code>
          </div>
          <div class="tool-summary-right">
            {counts_html}
            <span class="dur-chip">{s['duration_sec']}s</span>
          </div>
        </summary>
        <div class="tool-body">
          <pre class="console-pre">{escaped_out}</pre>
        </div>
      </details>"""
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Athena Audit Report | {html.escape(audit['profile_title'])}</title>
  <style>
    :root {{
      --bg: #090a0f;
      --surface: #11131b;
      --surface-alt: #161924;
      --border: rgba(255, 255, 255, 0.09);
      --text: #f1f5f9;
      --muted: #94a3b8;
      --purple: #a855f7;
      --gold: #f59e0b;
      --crit: #ef4444;
      --high: #f97316;
      --med: #eab308;
      --clean: #10b981;
      --blue: #38bdf8;
    }}
    * {{ box-sizing: border-box; margin: 0; padding: 0; }}
    body {{
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.55;
      padding: 32px 20px;
    }}
    .report-shell {{ max-width: 1100px; margin: 0 auto; }}
    .exec-header {{
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      gap: 24px;
      flex-wrap: wrap;
      background: var(--surface);
      border: 1px solid var(--border);
      border-top: 3px solid var(--purple);
      border-radius: 12px;
      padding: 24px 28px;
      margin-bottom: 20px;
    }}
    .eyebrow {{
      font-size: 0.72rem;
      font-weight: 700;
      letter-spacing: 0.14em;
      text-transform: uppercase;
      color: var(--purple);
      margin-bottom: 6px;
    }}
    h1 {{ font-size: 1.6rem; font-weight: 700; letter-spacing: -0.02em; margin-bottom: 10px; }}
    .meta-grid {{
      display: flex;
      gap: 18px;
      flex-wrap: wrap;
      font-size: 0.85rem;
      color: var(--muted);
    }}
    .meta-grid strong {{ color: var(--text); }}
    .grade-panel {{
      display: flex;
      align-items: center;
      gap: 16px;
      background: var(--surface-alt);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 14px 20px;
    }}
    .grade-circle {{
      width: 58px;
      height: 58px;
      border-radius: 10px;
      display: flex;
      align-items: center;
      justify-content: center;
      font-size: 1.65rem;
      font-weight: 800;
      color: #fff;
      background: {grade_color};
    }}
    .score-meta {{ font-size: 0.82rem; color: var(--muted); }}
    .score-meta .verdict {{ font-size: 1rem; font-weight: 700; color: {grade_color}; }}
    .print-bar {{ display: flex; justify-content: flex-end; margin-bottom: 16px; gap: 10px; }}
    .btn-print {{
      background: var(--surface-alt);
      color: var(--text);
      border: 1px solid var(--border);
      padding: 8px 16px;
      border-radius: 8px;
      font-size: 0.85rem;
      font-weight: 600;
      cursor: pointer;
    }}
    .btn-print:hover {{ border-color: var(--purple); }}
    .kpi-grid {{
      display: grid;
      grid-template-columns: repeat(4, 1fr);
      gap: 14px;
      margin-bottom: 20px;
    }}
    .kpi-card {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 16px 18px;
    }}
    .kpi-label {{ font-size: 0.74rem; text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted); }}
    .kpi-num {{ font-size: 1.75rem; font-weight: 700; font-variant-numeric: tabular-nums; margin-top: 4px; }}
    .card {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 20px 24px;
      margin-bottom: 20px;
    }}
    .card h2 {{ font-size: 0.95rem; text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted); margin-bottom: 14px; }}
    .sev-bar {{
      display: flex;
      height: 10px;
      background: var(--surface-alt);
      border-radius: 999px;
      overflow: hidden;
      margin-bottom: 14px;
    }}
    .mitre-wrap {{ display: flex; flex-wrap: wrap; gap: 8px; }}
    .mitre-pill {{
      font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
      font-size: 0.78rem;
      padding: 4px 10px;
      border-radius: 6px;
      background: rgba(168, 85, 247, 0.14);
      border: 1px solid rgba(168, 85, 247, 0.35);
      color: #e9d5ff;
    }}
    .tool-block {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      margin-bottom: 12px;
      overflow: hidden;
    }}
    .tool-summary {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
      flex-wrap: wrap;
      padding: 14px 18px;
      cursor: pointer;
      list-style: none;
    }}
    .tool-summary::-webkit-details-marker {{ display: none; }}
    .tool-summary-left, .tool-summary-right {{ display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }}
    .tool-title {{ font-weight: 600; font-size: 0.95rem; }}
    .team-tag {{
      font-size: 0.68rem;
      font-weight: 700;
      padding: 2px 7px;
      border-radius: 4px;
      letter-spacing: 0.06em;
    }}
    .badge-red {{ background: rgba(239, 68, 68, 0.16); color: #fca5a5; border: 1px solid rgba(239, 68, 68, 0.35); }}
    .badge-blue {{ background: rgba(56, 189, 248, 0.16); color: #7dd3fc; border: 1px solid rgba(56, 189, 248, 0.35); }}
    .cmd-chip {{
      font-size: 0.76rem;
      color: var(--muted);
      background: var(--surface-alt);
      padding: 2px 8px;
      border-radius: 5px;
    }}
    .sev-pill {{
      font-size: 0.72rem;
      font-weight: 700;
      padding: 2px 8px;
      border-radius: 999px;
      font-variant-numeric: tabular-nums;
    }}
    .sev-crit {{ background: rgba(239, 68, 68, 0.18); color: #fca5a5; }}
    .sev-high {{ background: rgba(249, 115, 22, 0.18); color: #fdba74; }}
    .sev-med {{ background: rgba(234, 179, 8, 0.18); color: #fde047; }}
    .sev-clean {{ background: rgba(16, 185, 129, 0.18); color: #6ee7b7; }}
    .dur-chip {{ font-size: 0.78rem; color: var(--muted); font-family: monospace; }}
    .tool-body {{ border-top: 1px solid var(--border); padding: 14px 18px; background: #07080c; }}
    .console-pre {{
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.8rem;
      line-height: 1.5;
      color: #cbd5e1;
      white-space: pre-wrap;
      word-break: break-word;
    }}
    .muted {{ color: var(--muted); font-size: 0.85rem; }}
    .footer-note {{
      text-align: center;
      font-size: 0.78rem;
      color: var(--muted);
      margin-top: 28px;
      padding-top: 16px;
      border-top: 1px solid var(--border);
    }}
    @media (max-width: 720px) {{
      .kpi-grid {{ grid-template-columns: repeat(2, 1fr); }}
    }}
    @media print {{
      body {{ background: #ffffff; color: #0f172a; padding: 0; }}
      .print-bar {{ display: none !important; }}
      .exec-header, .kpi-card, .card, .tool-block {{
        background: #ffffff !important;
        border: 1px solid #cbd5e1 !important;
        color: #0f172a !important;
        break-inside: avoid;
      }}
      .grade-panel {{ background: #f8fafc !important; border: 1px solid #cbd5e1 !important; }}
      .tool-body {{ background: #f8fafc !important; }}
      .console-pre {{ color: #1e293b !important; font-size: 0.72rem; }}
      .meta-grid, .kpi-label, .card h2, .muted, .dur-chip {{ color: #475569 !important; }}
      .mitre-pill {{ background: #f1f5f9 !important; color: #334155 !important; border-color: #94a3b8 !important; }}
      .cmd-chip {{ background: #f1f5f9 !important; color: #334155 !important; }}
    }}
  </style>
</head>
<body>
  <div class="report-shell">
    <div class="print-bar">
      <button class="btn-print" onclick="window.print()">Print / Save as PDF</button>
    </div>

    <header class="exec-header">
      <div>
        <div class="eyebrow">Athena Purple Team Suite v2.2 • Executive Assessment</div>
        <h1>{html.escape(audit['profile_title'])}</h1>
        <div class="meta-grid">
          <span>Target: <strong>{html.escape(audit['target'])}</strong></span>
          <span>Profile: <strong>{html.escape(audit['profile'])}</strong></span>
          <span>Audit ID: <strong>{html.escape(audit['id'])}</strong></span>
          <span>Generated: <strong>{html.escape(audit['timestamp_utc'])}</strong></span>
          <span>Duration: <strong>{audit['duration_sec']}s</strong></span>
        </div>
      </div>

      <div class="grade-panel">
        <div class="grade-circle">{html.escape(grade)}</div>
        <div class="score-meta">
          <div>Posture Score: <strong>{audit['score']}/100</strong></div>
          <div class="verdict">{html.escape(audit['verdict'])}</div>
        </div>
      </div>
    </header>

    <section class="kpi-grid">
      <div class="kpi-card">
        <div class="kpi-label">Critical Findings</div>
        <div class="kpi-num" style="color: var(--crit);">{crit}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">High Findings</div>
        <div class="kpi-num" style="color: var(--high);">{high}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Medium Findings</div>
        <div class="kpi-num" style="color: var(--med);">{med}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Modules Executed</div>
        <div class="kpi-num" style="color: var(--blue);">{len(audit['tools'])}</div>
      </div>
    </section>

    <section class="card">
      <h2>Severity Distribution &amp; MITRE ATT&amp;CK Matrix</h2>
      <div class="sev-bar">
        <div style="width: {crit_pct}%; background: var(--crit);"></div>
        <div style="width: {high_pct}%; background: var(--high);"></div>
        <div style="width: {med_pct}%; background: var(--med);"></div>
      </div>
      <div class="mitre-wrap">{mitre_pills}</div>
    </section>

    <section>
      {''.join(tool_sections)}
    </section>

    <footer class="footer-note">
      Generated locally by Athena Purple Team Suite v2.2 (100% Pure Python Standard Library) • Authorized Security Testing Only.
    </footer>
  </div>
</body>
</html>
"""


def render_markdown_report(audit: dict) -> str:
    """Renders an Executive Markdown assessment report from chained audit results."""
    lines = [
        f"# 🦉 Athena Executive Audit Report - {audit['profile_title']}",
        "",
        f"- **Audit ID:** `{audit['id']}`",
        f"- **Profile:** `{audit['profile']}`",
        f"- **Target:** `{audit['target']}`",
        f"- **Timestamp:** `{audit['timestamp_utc']}`",
        f"- **Posture Grade & Score:** **{audit['grade']} ({audit['score']}/100)** - `{audit['verdict']}`",
        f"- **Findings Summary:** `{audit['critical_count']}` Critical | `{audit['high_count']}` High | `{audit['medium_count']}` Medium",
        f"- **MITRE ATT&CK Techniques:** `{', '.join(audit['mitre_tags']) or 'None'}`",
        "",
        "## Module Execution Breakdown",
        "",
        "| Module | Wing | Duration | Critical | High | Medium | Exit Code |",
        "|---|---|---|---|---|---|---|",
    ]
    for s in audit["tools"]:
        lines.append(
            f"| **{s['tool_name']}** (`{s['tool']}`) | `{s['team']}` | {s['duration_sec']}s | "
            f"{s['critical_count']} | {s['high_count']} | {s['medium_count']} | `{s['exit_code']}` |"
        )
    lines.append("")
    for s in audit["tools"]:
        lines.extend([
            f"### {s['tool_name']} (`athena {s['tool']} {' '.join(s['args'])}`)",
            "",
            "```text",
            s.get("output") or "(No output)",
            "```",
            "",
        ])
    return "\n".join(lines)


def write_audit_report(audit: dict, output_path: Path) -> Path:
    """Writes an audit report in HTML (.html), Markdown (.md), or JSON (.json) based on extension."""
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    suf = out.suffix.lower()
    if suf in (".html", ".htm"):
        out.write_text(audit.get("html_report") or render_html_report(audit), encoding="utf-8")
    elif suf == ".md":
        out.write_text(render_markdown_report(audit), encoding="utf-8")
    else:
        payload = {k: v for k, v in audit.items() if k != "html_report"}
        out.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return out
