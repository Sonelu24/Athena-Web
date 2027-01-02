#!/usr/bin/env python3
# Copyright (c) 2026 Alexandru Iosif Mocanu (Sonelu). All rights reserved.
"""
Athena v3.0 - Pure-Stdlib Mini-SIEM Finding Normalizer, IOC Extractor & Correlation Engine

Zero external dependencies (Python 3.10+ standard library only).
Shared identically between Athena-Web and Athena-CLI:
  1. Finding Normalizer : Parses stdout from all 20 Athena Red/Blue tools into
                          deduplicated structured findings with MITRE ATT&CK tags.
  2. IOC Extractor      : Extracts normalized IPv4/IPv6, domains, URLs, SHA-256,
                          MD5, CVEs, and emails while filtering loopback/noise.
  3. Correlation Engine : Evaluates CORR-001..CORR-005 declarative rules from
                          rules/soc_rules.json to synthesize multi-tool incidents
                          and dispatches alerts through extensions.ExtensionRegistry.
  4. Unified Sync       : Re-indexes merged CLI/Web SQLite runs idempotently.
"""

from __future__ import annotations

import hashlib
import html as html_lib
import ipaddress
import json
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from extensions import DEFAULT_WORKSPACE_ID, TenantContext, get_registry
from storage import HistoryStore, SEVERITY_RANK

DEFAULT_RULES_PATH = Path(__file__).resolve().parent / "rules" / "soc_rules.json"

ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
MITRE_RE = re.compile(r"\b(T1\d{3}(?:\.\d{3})?)\b")

SUMMARY_SKIP_RE = re.compile(
    r"^\s*(?:\[!\]\s*)?(?:SUMMARY|VERDICT|RISK SCORE|POSTURE GRADE|SCORE\s*:|\[[*+]\]|\s*={4,}|\s*-{4,})",
    re.I,
)

# Severity tag detectors (ordered highest -> lowest)
CRIT_FINDING_RE = re.compile(
    r"\[(?:CRITICAL|COMPROMISED)\s*\]|\[CVSS\s+[\d.]+\s+CRITICAL\]|\[CRITICAL\s+ALERT|CRITICAL\s*/\s*COMPROMISED|CRITICAL\s+CORS",
    re.I,
)
HIGH_FINDING_RE = re.compile(
    r"\[(?:HIGH|ALERT|VULN|MODIFIED|ADDED|DELETED|PERM\s+CHG)\s*\]|\[CVSS\s+[\d.]+\s+HIGH\s*\]|\bVULNERABLE\b|\bPUBLIC_LISTING\b",
    re.I,
)
MED_FINDING_RE = re.compile(
    r"\[(?:MEDIUM|MODERATE|WARN(?:ING)?|FAIL)\s*\]|\[CVSS\s+[\d.]+\s+(?:MEDIUM|MODERATE)\s*\]",
    re.I,
)
LOW_FINDING_RE = re.compile(r"\[LOW\s*\]|\[CVSS\s+[\d.]+\s+LOW\s*\]", re.I)

# IOC regexes
IPV4_RE = re.compile(r"(?<![\dA-Za-z_./])((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})(?![\d.])")
IPV6_RE = re.compile(
    r"(?<![0-9A-Fa-f:])("
    r"(?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{1,4}|"
    r"(?:[0-9A-Fa-f]{1,4}:){1,6}:[0-9A-Fa-f]{1,4}|"
    r"2001:db8:[0-9A-Fa-f:]+"
    r")(?![0-9A-Fa-f:])"
)
SHA256_RE = re.compile(r"\b([a-fA-F0-9]{64})\b")
MD5_RE = re.compile(r"\b([a-fA-F0-9]{32})\b")
CVE_RE = re.compile(r"\b(CVE-\d{4}-\d{4,7})\b", re.I)
URL_RE = re.compile(r"\b((?:https?|hxxps?)://[^\s\"'<>()\[\],;]+)", re.I)
EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]+\.[A-Za-z]{2,15})\b")
DOMAIN_RE = re.compile(r"(?<![/@\w.-])([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,12})(?![\w.-])")
PORT_REF_RE = re.compile(r"(?::|\bport\s+)(\d{1,5})(?:/(?:tcp|udp)\b|\b)", re.I)
FILEPATH_RE = re.compile(
    r"((?:[A-Za-z]:\\|/)[\w./\\-]{2,140}\.(?:php\d?|phtml|exe|dll|elf|so|sh|ps1|bat|cmd|vbs|py|js|jar|jsp|aspx|bin|sys|env|sql|conf|key|pem|zip|tar|gz))",
    re.I,
)

VALID_IOC_TLDS = {
    "com", "net", "org", "io", "dev", "eu", "ro", "uk", "de", "fr", "nl", "us", "ca", "au",
    "gov", "edu", "mil", "co", "ai", "app", "cloud", "xyz", "top", "site", "online", "info",
    "biz", "me", "tv", "cc", "ru", "cn", "jp", "kr", "br", "in", "it", "es", "ch", "se",
    "shop", "click", "gg", "pro", "tech", "security", "invalid", "test",
}
NOISE_DOMAINS = {
    "localhost", "json.schemastore.org", "www.w3.org", "s3.amazonaws.com",
    "storage.googleapis.com", "blob.core.windows.net", "digitaloceanspaces.com",
    "api.osv.dev", "api.pwnedpasswords.com", "internetdb.shodan.io", "crt.sh",
}
# True LAN/loopback networks (note: RFC 5737 TEST-NET ranges 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24
# are intentionally treated as external so --demo and lab exercises correlate accurately).
_LOCAL_NOISE_V4 = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("255.255.255.255/32"),
)
_LAN_PRIVATE_V4 = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
)
_LOCAL_NOISE_V6 = (
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("::/128"),
)
_LAN_PRIVATE_V6 = (
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)

# Canonical MITRE ATT&CK metadata for tactics & display
MITRE_CATALOG: dict[str, dict[str, str]] = {
    "T1110": {"tactic": "Credential Access", "name": "Brute Force"},
    "T1110.001": {"tactic": "Credential Access", "name": "Password Guessing"},
    "T1110.003": {"tactic": "Credential Access", "name": "Password Spraying"},
    "T1110.004": {"tactic": "Credential Access", "name": "Credential Stuffing"},
    "T1078": {"tactic": "Initial Access", "name": "Valid Accounts"},
    "T1548.003": {"tactic": "Privilege Escalation", "name": "Sudo and Sudo Caching"},
    "T1505.003": {"tactic": "Persistence", "name": "Web Shell"},
    "T1547.001": {"tactic": "Persistence", "name": "Registry Run Keys / Startup"},
    "T1053": {"tactic": "Persistence", "name": "Scheduled Task/Job"},
    "T1059": {"tactic": "Execution", "name": "Command and Scripting Interpreter"},
    "T1059.001": {"tactic": "Execution", "name": "PowerShell"},
    "T1071": {"tactic": "Command and Control", "name": "Application Layer Protocol"},
    "T1071.001": {"tactic": "Command and Control", "name": "Web Protocols"},
    "T1071.004": {"tactic": "Command and Control", "name": "DNS Tunneling"},
    "T1095": {"tactic": "Command and Control", "name": "Non-Application Layer Protocol"},
    "T1190": {"tactic": "Initial Access", "name": "Exploit Public-Facing Application"},
    "T1195.001": {"tactic": "Initial Access", "name": "Compromise Software Dependencies"},
    "T1566": {"tactic": "Initial Access", "name": "Phishing"},
    "T1046": {"tactic": "Discovery", "name": "Network Service Discovery"},
    "T1049": {"tactic": "Discovery", "name": "System Network Connections Discovery"},
    "T1057": {"tactic": "Discovery", "name": "Process Discovery"},
    "T1083": {"tactic": "Discovery", "name": "File and Directory Discovery"},
    "T1595": {"tactic": "Reconnaissance", "name": "Active Scanning"},
    "T1595.002": {"tactic": "Reconnaissance", "name": "Vulnerability Scanning"},
    "T1592": {"tactic": "Reconnaissance", "name": "Gather Victim Host Information"},
    "T1590": {"tactic": "Reconnaissance", "name": "Gather Victim Network Information"},
    "T1584.001": {"tactic": "Resource Development", "name": "Compromise Infrastructure: Domains"},
    "T1530": {"tactic": "Collection", "name": "Data from Cloud Storage"},
    "T1040": {"tactic": "Credential Access", "name": "Network Sniffing"},
    "T1041": {"tactic": "Exfiltration", "name": "Exfiltration Over C2 Channel"},
    "T1036": {"tactic": "Defense Evasion", "name": "Masquerading"},
    "T1550.001": {"tactic": "Lateral Movement", "name": "Application Access Token"},
    "T1552": {"tactic": "Credential Access", "name": "Unsecured Credentials"},
    "T1552.001": {"tactic": "Credential Access", "name": "Credentials In Files"},
    "T1552.005": {"tactic": "Credential Access", "name": "Cloud Instance Metadata API"},
    "T1557.002": {"tactic": "Credential Access", "name": "ARP Cache Poisoning"},
    "T1565.001": {"tactic": "Impact", "name": "Stored Data Manipulation"},
    "T1222": {"tactic": "Defense Evasion", "name": "File and Directory Permissions Modification"},
    "T1204": {"tactic": "Execution", "name": "User Execution"},
    "T1486": {"tactic": "Impact", "name": "Data Encrypted for Impact"},
    "T1490": {"tactic": "Impact", "name": "Inhibit System Recovery"},
    "T1610": {"tactic": "Execution", "name": "Deploy Container"},
}

TOOL_DEFAULT_MITRE: dict[str, str] = {
    "ssh": "T1110.001",
    "fim": "T1565.001",
    "phish": "T1566",
    "pcap": "T1046",
    "triage": "T1204",
    "ioc": "T1071",
    "php2shell-detect": "T1505.003",
    "live-ir": "T1059",
    "sig-scan": "T1505.003",
    "weblog": "T1190",
    "map": "T1595.002",
    "headers": "T1595.002",
    "breach": "T1110.004",
    "cve": "T1195.001",
    "jwt": "T1550.001",
    "tls": "T1592",
    "php2shell-audit": "T1190",
    "takeover": "T1584.001",
    "cloud-audit": "T1530",
    "portscan": "T1046",
}

DEFAULT_SOC_RULES: list[dict[str, Any]] = [
    {
        "id": "CORR-001",
        "name": "Cross-Sensor Attacker IP",
        "severity": "CRITICAL",
        "enabled": True,
        "min_distinct_sensors": 2,
        "blue_sensors": ["ssh", "weblog", "pcap", "php2shell-detect", "live-ir", "phish", "ioc"],
        "mitre_tags": ["T1110", "T1190", "T1071"],
    },
    {
        "id": "CORR-002",
        "name": "Multi-Stage Compromise Kill-Chain",
        "severity": "CRITICAL",
        "enabled": True,
        "web_sensors": ["weblog", "php2shell-detect", "sig-scan"],
        "host_sensors": ["live-ir", "fim"],
        "mitre_tags": ["T1190", "T1505.003", "T1059", "T1547.001"],
    },
    {
        "id": "CORR-003",
        "name": "Confirmed Binary or Path Threat",
        "severity": "CRITICAL",
        "enabled": True,
        "scanner_sensors": ["triage", "sig-scan"],
        "integrity_sensors": ["fim", "live-ir"],
        "mitre_tags": ["T1204", "T1059", "T1505.003"],
    },
    {
        "id": "CORR-004",
        "name": "Exposed Service and Host Socket Match (Purple)",
        "severity": "CRITICAL",
        "enabled": True,
        "high_risk_ports": [21, 23, 445, 1433, 1883, 2375, 3306, 3389, 5432, 5900, 6379, 9090, 9200, 10250, 11211, 27017],
        "mitre_tags": ["T1046", "T1190", "T1049"],
    },
    {
        "id": "CORR-005",
        "name": "Perimeter Drift Regression",
        "severity": "HIGH",
        "enabled": True,
        "mitre_tags": ["T1595", "T1592"],
    },
]


# ----------------------------------------------------------------- helpers
def strip_ansi(text: str) -> str:
    return ANSI_RE.sub("", text or "")


def refang_text(text: str) -> str:
    """Restores defanged URLs/domains (hxxp, [.]) into canonical searchable form."""
    out = re.sub(r"hxxps://", "https://", text, flags=re.I)
    out = re.sub(r"hxxp://", "http://", out, flags=re.I)
    out = out.replace("[.]", ".").replace("[:]", ":")
    return out


def is_noise_ip(ip_str: str) -> bool:
    """Returns True for loopback/unspecified/broadcast noise that should not be indexed as an IOC."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    if isinstance(ip_obj, ipaddress.IPv4Address):
        return any(ip_obj in net for net in _LOCAL_NOISE_V4)
    return any(ip_obj in net for net in _LOCAL_NOISE_V6)


def is_external_attacker_ip(ip_str: str) -> bool:
    """Returns True for routable/external IPs (including RFC 5737 documentation ranges used in demos)."""
    if is_noise_ip(ip_str):
        return False
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if isinstance(ip_obj, ipaddress.IPv4Address):
        return not any(ip_obj in net for net in _LAN_PRIVATE_V4)
    return not any(ip_obj in net for net in _LAN_PRIVATE_V6)


def load_soc_rules(rules_path: str | Path | None = None) -> list[dict[str, Any]]:
    """Loads declarative correlation rules from rules/soc_rules.json (with built-in fallback)."""
    p = Path(rules_path) if rules_path else DEFAULT_RULES_PATH
    if p.is_file():
        try:
            data = json.loads(p.read_text(encoding="utf-8-sig"))
            rules = data.get("rules")
            if isinstance(rules, list) and rules:
                return rules
        except Exception:
            pass
    return [dict(r) for r in DEFAULT_SOC_RULES]


def resolve_mitre_id(line: str, tool: str) -> str:
    """Extracts explicit MITRE ATT&CK ID from a finding line or falls back to canonical heuristics."""
    explicit = MITRE_RE.findall(line)
    if explicit:
        return explicit[0].upper()

    low = line.lower()
    if "compromised" in low or "account compromise" in low or "valid account" in low:
        return "T1078"
    if "spray" in low or "stuffing" in low:
        return "T1110.003"
    if "brute" in low or "failed" in low and tool == "ssh":
        return "T1110.001"
    if "sudo" in low or "privilege" in low:
        return "T1548.003"
    if "webshell" in low or "web shell" in low or "php" in low and "backdoor" in low:
        return "T1505.003"
    if "ransomware" in low or "shadow" in low:
        return "T1490" if "shadow" in low else "T1486"
    if "powershell" in low or "lolbin" in low:
        return "T1059.001"
    if "registry" in low or "persistence" in low or "cron" in low:
        return "T1547.001"
    if "arp" in low and "spoof" in low:
        return "T1557.002"
    if "dns" in low and "tunnel" in low:
        return "T1071.004"
    if "icmp" in low and "tunnel" in low:
        return "T1095"
    if "beacon" in low or "c2" in low:
        return "T1071.001"
    if "cleartext" in low or "plaintext" in low:
        return "T1040"
    if "exfil" in low or "outbound payload" in low:
        return "T1041"
    if "traversal" in low or "lfi" in low or "rfi" in low:
        return "T1083"
    if "ssrf" in low or "169.254.169.254" in low:
        return "T1552.005"
    if "docker" in low or "kubelet" in low:
        return "T1610"
    if "sqli" in low or "sql injection" in low or "redis" in low or "rce" in low:
        return "T1190"
    if "takeover" in low or "dangling" in low or "nxdomain" in low:
        return "T1584.001"
    if "bucket" in low or "public_listing" in low or "s3" in low:
        return "T1530"
    if "phish" in low or "spf" in low or "dmarc" in low or "lookalike" in low:
        return "T1566"
    if "permission" in low or "perm chg" in low:
        return "T1222"
    return TOOL_DEFAULT_MITRE.get(tool, "T1595")


def compute_finding_fingerprint(tool: str, severity: str, title: str, asset: str = "") -> str:
    """Produces a deterministic 24-hex fingerprint to deduplicate identical findings per job."""
    norm_title = re.sub(r"\s+", " ", title.strip().lower())
    norm_title = re.sub(r"\b\d{4}-\d{2}-\d{2}[t ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:z| utc)?\b", "", norm_title)
    raw = f"{tool.lower()}|{severity.upper()}|{norm_title[:160]}|{asset.lower().strip()}"
    return hashlib.sha256(raw.encode("utf-8", errors="ignore")).hexdigest()[:24]


def _extract_primary_asset(line: str, fallback_asset: str = "") -> str:
    clean = refang_text(line)
    for m in IPV4_RE.finditer(clean):
        if not is_noise_ip(m.group(1)):
            return m.group(1)
    for m in IPV6_RE.finditer(clean):
        if not is_noise_ip(m.group(1)):
            return m.group(1)
    m_cve = CVE_RE.search(clean)
    if m_cve:
        return m_cve.group(1).upper()
    m_path = FILEPATH_RE.search(clean)
    if m_path:
        return m_path.group(1)
    m_url = URL_RE.search(clean)
    if m_url:
        return m_url.group(1).rstrip(".,);]")[:160]
    m_dom = DOMAIN_RE.search(clean)
    if m_dom and m_dom.group(1).lower() not in NOISE_DOMAINS:
        tld = m_dom.group(1).rsplit(".", 1)[-1].lower()
        if tld in VALID_IOC_TLDS:
            return m_dom.group(1).lower()
    return fallback_asset


def _classify_line_severity(line: str) -> str | None:
    if CRIT_FINDING_RE.search(line):
        return "CRITICAL"
    if HIGH_FINDING_RE.search(line):
        return "HIGH"
    if MED_FINDING_RE.search(line):
        return "MEDIUM"
    if LOW_FINDING_RE.search(line):
        return "LOW"
    return None


def _clean_finding_title(line: str) -> str:
    cleaned = re.sub(r"^\s*[•*\-+]+\s*", "", line).strip()
    cleaned = re.sub(
        r"^\[(?:CRITICAL|HIGH|MEDIUM|MODERATE|LOW|ALERT|WARN(?:ING)?|FAIL|VULN|COMPROMISED)\s*\]\s*",
        "",
        cleaned,
        flags=re.I,
    )
    cleaned = re.sub(r"^\s*(?:├──|└──|\|-|`-)\s*", "", cleaned).strip()
    return cleaned[:240]


# ------------------------------------------------------ Finding Normalizer
def normalize_tool_output(
    *,
    job_id: str,
    tool: str,
    team: str,
    output: str,
    audit_id: str = "",
    default_asset: str = "",
    created_at: float | None = None,
    workspace_id: str = DEFAULT_WORKSPACE_ID,
) -> list[dict[str, Any]]:
    """Normalizes raw stdout from any of the 20 Athena tools into structured deduplicated findings."""
    if not output:
        return []

    clean_out = strip_ansi(output)
    lines = clean_out.splitlines()
    now = float(created_at or time.time())
    findings: list[dict[str, Any]] = []
    seen_fps: set[str] = set()

    for idx, raw_line in enumerate(lines):
        line = raw_line.strip()
        if not line or len(line) < 6:
            continue
        if SUMMARY_SKIP_RE.search(line) or "VERDICT:" in line or "Verdict:" in line:
            continue

        sev = _classify_line_severity(line)
        if not sev:
            continue

        # Capture immediate indented detail/banner line if present
        detail_parts = [line]
        if idx + 1 < len(lines):
            nxt = lines[idx + 1].strip()
            if nxt and (
                nxt.startswith(("Banner:", "└─", "|-", "Detail:", "Evidence:", "Remediation:"))
                or (lines[idx + 1].startswith("      ") and not _classify_line_severity(nxt) and not SUMMARY_SKIP_RE.search(nxt))
            ):
                detail_parts.append(nxt)

        combined = " | ".join(detail_parts)
        title = _clean_finding_title(line)
        if not title:
            continue

        asset = _extract_primary_asset(combined, fallback_asset=default_asset)
        mitre_id = resolve_mitre_id(combined, tool)
        fp = compute_finding_fingerprint(tool, sev, title, asset)
        if fp in seen_fps:
            continue
        seen_fps.add(fp)

        findings.append({
            "id": f"fnd_{hashlib.sha256(f'{workspace_id}:{job_id}:{fp}'.encode()).hexdigest()[:12]}",
            "workspace_id": workspace_id,
            "job_id": job_id,
            "audit_id": audit_id,
            "tool": tool,
            "team": team,
            "severity": sev,
            "title": title,
            "detail": combined[:580],
            "mitre_id": mitre_id,
            "asset": asset,
            "fingerprint": fp,
            "created_at": now,
        })

    return findings


# ----------------------------------------------------------- IOC Extractor
def extract_iocs(output: str) -> list[dict[str, str]]:
    """
    Extracts normalized IPv4/IPv6, domains, URLs, SHA-256, MD5, CVEs, and emails from output.
    Tracks the highest severity & context line per unique (ioc_type, value).
    """
    if not output:
        return []

    clean_out = strip_ansi(output)
    best: dict[tuple[str, str], dict[str, str]] = {}

    def _record(ioc_type: str, value: str, severity: str, context_line: str) -> None:
        key = (ioc_type, value)
        prev = best.get(key)
        if prev is None or SEVERITY_RANK.get(severity, 9) < SEVERITY_RANK.get(prev["severity"], 9):
            best[key] = {
                "ioc_type": ioc_type,
                "value": value,
                "severity": severity,
                "context_line": context_line[:260],
            }

    for raw_line in clean_out.splitlines():
        line = raw_line.strip()
        if not line or len(line) < 4:
            continue
        # Skip ASCII banner art lines
        if any(art in line for art in ("██", "╗", "╚", "E###", "W##########")):
            continue

        sev = _classify_line_severity(line) or "INFO"
        refanged = refang_text(line)

        # 1. SHA-256 hashes (extract before MD5 to avoid substring overlaps)
        sha256_spans: list[tuple[int, int]] = []
        for m in SHA256_RE.finditer(refanged):
            val = m.group(1).lower()
            sha256_spans.append(m.span(1))
            _record("sha256", val, sev, line)

        # 2. MD5 hashes (non-overlapping with SHA-256)
        for m in MD5_RE.finditer(refanged):
            s, e = m.span(1)
            if any(a <= s and e <= b for a, b in sha256_spans):
                continue
            _record("md5", m.group(1).lower(), sev, line)

        # 3. CVEs
        for m in CVE_RE.finditer(refanged):
            _record("cve", m.group(1).upper(), sev, line)

        # 4. IPv4
        for m in IPV4_RE.finditer(refanged):
            ip_val = m.group(1)
            # Guard against version strings like Apache/2.4.58.1 or Python/3.12.0.1
            start_idx = m.start(1)
            if start_idx > 0 and refanged[start_idx - 1] in ("/", "v", "V"):
                continue
            if not is_noise_ip(ip_val):
                _record("ip", ip_val, sev, line)

        # 5. IPv6
        for m in IPV6_RE.finditer(refanged):
            ip6_val = m.group(1).lower()
            try:
                norm6 = str(ipaddress.IPv6Address(ip6_val))
                if not is_noise_ip(norm6):
                    _record("ip", norm6, sev, line)
            except ValueError:
                pass

        # 6. URLs (+ host domain pivot)
        for m in URL_RE.finditer(refanged):
            u = m.group(1).rstrip(".,);]'\"")
            low_u = u.lower()
            if "127.0.0.1" in low_u or "localhost" in low_u or "json.schemastore.org" in low_u:
                continue
            _record("url", u, sev, line)
            host_part = low_u.split("://", 1)[1].split("/", 1)[0].split(":", 1)[0].rstrip(".")
            if "." in host_part and host_part not in NOISE_DOMAINS and not all(seg.isdigit() for seg in host_part.split(".")):
                if host_part.rsplit(".", 1)[-1] in VALID_IOC_TLDS:
                    _record("domain", host_part, sev, line)

        # 7. Emails (+ sender domain pivot)
        for m in EMAIL_RE.finditer(refanged):
            em = m.group(1).lower()
            dom_part = em.split("@", 1)[1]
            tld = dom_part.rsplit(".", 1)[-1]
            if tld in VALID_IOC_TLDS:
                _record("email", em, sev, line)
                if dom_part not in NOISE_DOMAINS:
                    _record("domain", dom_part, sev, line)

        # 8. Domains
        for m in DOMAIN_RE.finditer(refanged):
            dom = m.group(1).lower().rstrip(".")
            if dom in NOISE_DOMAINS or dom.startswith(("127.", "0.")):
                continue
            tld = dom.rsplit(".", 1)[-1]
            if tld not in VALID_IOC_TLDS:
                continue
            # Avoid numeric-only dotted tokens
            if all(seg.isdigit() for seg in dom.split(".")):
                continue
            _record("domain", dom, sev, line)

    out = list(best.values())
    out.sort(key=lambda x: (SEVERITY_RANK.get(x["severity"], 9), x["ioc_type"], x["value"]))
    return out


# ----------------------------------------------- Cross-Tool Correlation Engine
def _extract_filenames_from_findings(findings: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    """Maps normalized lowercase artifact filenames (e.g. 'avatar_upload.php') to findings."""
    by_name: dict[str, list[dict[str, Any]]] = {}
    for f in findings:
        text = f"{f.get('asset', '')} {f.get('title', '')} {f.get('detail', '')}"
        found_names: set[str] = set()
        for m in FILEPATH_RE.finditer(text):
            base = Path(m.group(1).replace("\\", "/")).name.lower()
            if len(base) >= 4:
                found_names.add(base)
        for m2 in re.finditer(
            r"\b([A-Za-z0-9_.-]{2,80}\.(?:php\d?|phtml|exe|dll|elf|so|sh|ps1|bat|cmd|vbs|bin|sys))\b",
            text,
            re.I,
        ):
            found_names.add(m2.group(1).lower())
        for name in found_names:
            by_name.setdefault(name, []).append(f)
    return by_name


def _extract_ports_from_findings(findings: list[dict[str, Any]]) -> dict[int, list[dict[str, Any]]]:
    """Maps TCP/UDP port numbers mentioned in findings to those findings."""
    by_port: dict[int, list[dict[str, Any]]] = {}
    for f in findings:
        text = f"{f.get('asset', '')} {f.get('title', '')} {f.get('detail', '')}"
        ports: set[int] = set()
        for m in PORT_REF_RE.finditer(text):
            p = int(m.group(1))
            if 1 <= p <= 65535:
                ports.add(p)
        for p in ports:
            by_port.setdefault(p, []).append(f)
    return by_port


def _notify_if_created(incident: dict[str, Any], was_created: bool, workspace_id: str) -> None:
    if was_created:
        ctx = TenantContext(workspace_id=workspace_id, actor="siem-engine", role="system")
        get_registry().dispatch_incident(incident, context=ctx)


def run_correlation(
    store: HistoryStore,
    *,
    workspace_id: str = DEFAULT_WORKSPACE_ID,
    rules_path: str | Path | None = None,
) -> dict[str, Any]:
    """
    Evaluates CORR-001 through CORR-005 over stored telemetry in `workspace_id`.
    Idempotently creates or updates SOC incidents and dispatches new ones via AlertSinks.
    """
    rules = {r["id"]: r for r in load_soc_rules(rules_path) if r.get("enabled", True)}
    all_findings = store.list_findings(limit=500, workspace_id=workspace_id)
    all_iocs = store.list_iocs(limit=500, workspace_id=workspace_id)

    created_count = 0
    updated_count = 0
    touched_incidents: list[dict[str, Any]] = []

    def _record_inc(inc: dict[str, Any], was_created: bool) -> None:
        nonlocal created_count, updated_count
        if was_created:
            created_count += 1
        else:
            updated_count += 1
        touched_incidents.append(inc)
        _notify_if_created(inc, was_created, workspace_id)

    # ------------------------------------------------------------------ CORR-001
    # Cross-Sensor Attacker IP: same external IP across >= 2 distinct Blue sensors
    r1 = rules.get("CORR-001")
    if r1:
        blue_sensors = set(r1.get("blue_sensors", []))
        min_sensors = int(r1.get("min_distinct_sensors", 2))
        for ioc in all_iocs:
            if ioc["ioc_type"] != "ip" or not is_external_attacker_ip(ioc["value"]):
                continue
            blue_links = [ln for ln in ioc["links"] if ln["tool"] in blue_sensors]
            distinct_tools = sorted({ln["tool"] for ln in blue_links})
            if len(distinct_tools) < min_sensors:
                continue
            # Require at least one non-INFO signal across those links or linked findings
            job_ids = sorted({ln["job_id"] for ln in blue_links})
            related_findings = [
                f for f in all_findings
                if f["job_id"] in job_ids and (ioc["value"] in f["detail"] or f["asset"] == ioc["value"])
            ]
            has_threat = any(ln["severity"] in ("CRITICAL", "HIGH", "MEDIUM") for ln in blue_links) or bool(related_findings)
            if not has_threat:
                continue

            mitre = sorted(set(r1.get("mitre_tags", [])) | {f["mitre_id"] for f in related_findings if f["mitre_id"]})
            inc, created = store.create_or_update_correlated_incident(
                rule_id="CORR-001",
                primary_ioc=ioc["value"],
                title=f"Cross-Sensor Attacker IP: {ioc['value']} ({', '.join(distinct_tools)})",
                severity=r1.get("severity", "CRITICAL"),
                mitre_tags=mitre,
                linked_job_ids=job_ids,
                linked_finding_ids=[f["id"] for f in related_findings],
                detail_note=f"IP {ioc['value']} observed across {len(distinct_tools)} Blue sensors: {', '.join(distinct_tools)}.",
                workspace_id=workspace_id,
            )
            _record_inc(inc, created)

    # ------------------------------------------------------------------ CORR-002
    # Multi-Stage Compromise Chain: web exploit/webshell + host persistence/process/FIM
    r2 = rules.get("CORR-002")
    if r2:
        web_sensors = set(r2.get("web_sensors", ["weblog", "php2shell-detect", "sig-scan"]))
        host_sensors = set(r2.get("host_sensors", ["live-ir", "fim"]))
        web_hits = [f for f in all_findings if f["tool"] in web_sensors and f["severity"] in ("CRITICAL", "HIGH")]
        host_hits = [f for f in all_findings if f["tool"] in host_sensors and f["severity"] in ("CRITICAL", "HIGH")]
        if web_hits and host_hits:
            combined = web_hits[:20] + host_hits[:20]
            web_tools = sorted({f["tool"] for f in web_hits})
            host_tools = sorted({f["tool"] for f in host_hits})
            mitre = sorted(set(r2.get("mitre_tags", [])) | {f["mitre_id"] for f in combined if f["mitre_id"]})
            inc, created = store.create_or_update_correlated_incident(
                rule_id="CORR-002",
                primary_ioc="killchain:web+host",
                title=f"Multi-Stage Compromise Chain ({'+'.join(web_tools)} -> {'+'.join(host_tools)})",
                severity=r2.get("severity", "CRITICAL"),
                mitre_tags=mitre,
                linked_job_ids=sorted({f["job_id"] for f in combined}),
                linked_finding_ids=[f["id"] for f in combined],
                detail_note=(
                    f"Correlated {len(web_hits)} web/shell alert(s) from {', '.join(web_tools)} "
                    f"with {len(host_hits)} host anomaly alert(s) from {', '.join(host_tools)}."
                ),
                workspace_id=workspace_id,
            )
            _record_inc(inc, created)

    # ------------------------------------------------------------------ CORR-003
    # Confirmed Binary / Path Threat: hash or file path flagged by triage/sig-scan AND fim/live-ir
    r3 = rules.get("CORR-003")
    if r3:
        scanners = set(r3.get("scanner_sensors", ["triage", "sig-scan"]))
        host_int = set(r3.get("integrity_sensors", ["fim", "live-ir"]))

        # 3A. Shared hash IOC (sha256 / md5)
        for ioc in all_iocs:
            if ioc["ioc_type"] not in ("sha256", "md5"):
                continue
            tools_set = set(ioc["tools"])
            if (tools_set & scanners) and (tools_set & host_int):
                job_ids = sorted({ln["job_id"] for ln in ioc["links"] if ln["tool"] in (scanners | host_int)})
                rel_f = [f for f in all_findings if f["job_id"] in job_ids]
                mitre = sorted(set(r3.get("mitre_tags", [])) | {f["mitre_id"] for f in rel_f if f["mitre_id"]})
                inc, created = store.create_or_update_correlated_incident(
                    rule_id="CORR-003",
                    primary_ioc=ioc["value"],
                    title=f"Confirmed Malicious Hash Across Host & Scanner: {ioc['value'][:16]}...",
                    severity=r3.get("severity", "CRITICAL"),
                    mitre_tags=mitre,
                    linked_job_ids=job_ids,
                    linked_finding_ids=[f["id"] for f in rel_f[:20]],
                    detail_note=f"Hash {ioc['value']} matched in both scanner ({sorted(tools_set & scanners)}) and host monitor ({sorted(tools_set & host_int)}).",
                    workspace_id=workspace_id,
                )
                _record_inc(inc, created)

        # 3B. Shared suspicious filename/path across scanner and integrity/IR findings
        scan_f = [f for f in all_findings if f["tool"] in scanners and f["severity"] in ("CRITICAL", "HIGH")]
        int_f = [f for f in all_findings if f["tool"] in host_int and f["severity"] in ("CRITICAL", "HIGH", "MEDIUM")]
        scan_names = _extract_filenames_from_findings(scan_f)
        int_names = _extract_filenames_from_findings(int_f)
        for fname in sorted(set(scan_names) & set(int_names)):
            matched = scan_names[fname] + int_names[fname]
            mitre = sorted(set(r3.get("mitre_tags", [])) | {f["mitre_id"] for f in matched if f["mitre_id"]})
            inc, created = store.create_or_update_correlated_incident(
                rule_id="CORR-003",
                primary_ioc=fname,
                title=f"Confirmed Binary/File Threat on Host: {fname}",
                severity=r3.get("severity", "CRITICAL"),
                mitre_tags=mitre,
                linked_job_ids=sorted({f["job_id"] for f in matched}),
                linked_finding_ids=[f["id"] for f in matched[:20]],
                detail_note=f"Artifact '{fname}' flagged by scanner and also observed in FIM / Live-IR telemetry.",
                workspace_id=workspace_id,
            )
            _record_inc(inc, created)

    # ------------------------------------------------------------------ CORR-004
    # Exposed Service + Host Socket / Hardening Match (Purple)
    r4 = rules.get("CORR-004")
    if r4:
        risk_ports = set(int(p) for p in r4.get("high_risk_ports", [3306, 6379, 445, 2375, 27017, 9200, 11211]))
        ps_findings = [f for f in all_findings if f["tool"] == "portscan" and f["severity"] in ("CRITICAL", "HIGH")]
        ir_findings = [f for f in all_findings if f["tool"] == "live-ir"]
        hardening_findings = [f for f in all_findings if f["tool"] in ("headers", "tls") and f["severity"] in ("CRITICAL", "HIGH")]

        ps_ports = _extract_ports_from_findings(ps_findings)
        ir_ports = _extract_ports_from_findings(ir_findings)

        # 4A. Exact port match between portscan and live-ir socket
        shared_ports = sorted(set(ps_ports) & set(ir_ports))
        for port in shared_ports:
            matched = ps_ports[port] + ir_ports[port]
            mitre = sorted(set(r4.get("mitre_tags", [])) | {f["mitre_id"] for f in matched if f["mitre_id"]})
            inc, created = store.create_or_update_correlated_incident(
                rule_id="CORR-004",
                primary_ioc=f"port:{port}",
                title=f"Purple Correlation: Exposed Port {port} Confirmed Active in Live-IR",
                severity="CRITICAL",
                mitre_tags=mitre,
                linked_job_ids=sorted({f["job_id"] for f in matched}),
                linked_finding_ids=[f["id"] for f in matched[:20]],
                detail_note=f"External portscan exposed port {port} matches active host socket telemetry from live-ir.",
                workspace_id=workspace_id,
            )
            _record_inc(inc, created)

        # 4B. High-risk exposed DB/container portscan finding + missing headers/TLS hardening
        exposed_high_risk = sorted(p for p in ps_ports if p in risk_ports and p not in shared_ports)
        if exposed_high_risk and hardening_findings:
            matched = [f for p in exposed_high_risk for f in ps_ports[p]] + hardening_findings[:10]
            ports_str = ",".join(str(p) for p in exposed_high_risk[:5])
            mitre = sorted(set(r4.get("mitre_tags", [])) | {f["mitre_id"] for f in matched if f["mitre_id"]})
            inc, created = store.create_or_update_correlated_incident(
                rule_id="CORR-004",
                primary_ioc=f"perimeter:ports:{ports_str}",
                title=f"Purple Perimeter Exposure: High-Risk Ports ({ports_str}) + Weak TLS/Headers",
                severity="HIGH",
                mitre_tags=mitre,
                linked_job_ids=sorted({f["job_id"] for f in matched}),
                linked_finding_ids=[f["id"] for f in matched[:20]],
                detail_note=f"Portscan flagged high-risk ports ({ports_str}) alongside {len(hardening_findings)} TLS/header gap(s).",
                workspace_id=workspace_id,
            )
            _record_inc(inc, created)

    # ------------------------------------------------------------------ CORR-005
    # Perimeter Drift Regression: repeated audits or repeated tool scans introduce new CRIT/HIGH findings
    r5 = rules.get("CORR-005")
    if r5:
        # 5A. Compare consecutive chained audits on identical (profile, target)
        audits = store.list_audits(limit=100, workspace_id=workspace_id)
        audits_by_key: dict[tuple[str, str], list[dict[str, Any]]] = {}
        for a in audits:
            key = (a["profile"].lower(), a["target"].strip().lower())
            audits_by_key.setdefault(key, []).append(a)
        for (prof, tgt), runs in audits_by_key.items():
            if len(runs) < 2:
                continue
            # list_audits is newest-first
            latest, prev = runs[0], runs[1]
            crit_delta = latest["critical_count"] - prev["critical_count"]
            high_delta = latest["high_count"] - prev["high_count"]
            if crit_delta > 0 or (crit_delta >= 0 and high_delta > 0):
                mitre = sorted(set(r5.get("mitre_tags", [])) | set(latest.get("mitre_tags", [])))
                inc, created = store.create_or_update_correlated_incident(
                    rule_id="CORR-005",
                    primary_ioc=f"audit:{prof}:{tgt}",
                    title=f"Perimeter Drift Regression on {tgt} ([{prof}] +{max(0, crit_delta)}C / +{max(0, high_delta)}H)",
                    severity="CRITICAL" if crit_delta > 0 else "HIGH",
                    mitre_tags=mitre,
                    linked_job_ids=[latest["id"], prev["id"]],
                    linked_finding_ids=[],
                    detail_note=(
                        f"Audit {latest['id']} (Grade {latest['grade']}, {latest['critical_count']}C/{latest['high_count']}H) "
                        f"regressed vs previous audit {prev['id']} (Grade {prev['grade']}, {prev['critical_count']}C/{prev['high_count']}H)."
                    ),
                    workspace_id=workspace_id,
                )
                _record_inc(inc, created)

        # 5B. Compare consecutive completed single-tool scans on same (tool, target_args)
        jobs = store.list_history(limit=200, workspace_id=workspace_id)
        jobs_by_key: dict[tuple[str, str], list[dict[str, Any]]] = {}
        for j in jobs:
            if j["status"] != "completed":
                continue
            arg_sig = " ".join(j.get("args") or []).strip().lower() or "default"
            jobs_by_key.setdefault((j["tool"], arg_sig), []).append(j)
        for (tool_k, arg_sig), runs in jobs_by_key.items():
            if len(runs) < 2:
                continue
            latest, prev = runs[0], runs[1]
            latest_f = [f for f in all_findings if f["job_id"] == latest["id"] and f["severity"] in ("CRITICAL", "HIGH")]
            prev_fps = {f["fingerprint"] for f in all_findings if f["job_id"] == prev["id"] and f["severity"] in ("CRITICAL", "HIGH")}
            new_high_f = [f for f in latest_f if f["fingerprint"] not in prev_fps]
            if new_high_f:
                has_crit = any(f["severity"] == "CRITICAL" for f in new_high_f)
                mitre = sorted(set(r5.get("mitre_tags", [])) | {f["mitre_id"] for f in new_high_f if f["mitre_id"]})
                inc, created = store.create_or_update_correlated_incident(
                    rule_id="CORR-005",
                    primary_ioc=f"scan:{tool_k}:{arg_sig[:80]}",
                    title=f"Scan Drift Regression in '{tool_k}' ({len(new_high_f)} new CRITICAL/HIGH finding(s))",
                    severity="CRITICAL" if has_crit else "HIGH",
                    mitre_tags=mitre,
                    linked_job_ids=[latest["id"], prev["id"]],
                    linked_finding_ids=[f["id"] for f in new_high_f[:20]],
                    detail_note=f"Job {latest['id']} introduced {len(new_high_f)} new CRITICAL/HIGH finding(s) vs baseline job {prev['id']}.",
                    workspace_id=workspace_id,
                )
                _record_inc(inc, created)

    return {
        "rules_evaluated": len(rules),
        "incidents_created": created_count,
        "incidents_updated": updated_count,
        "incidents": touched_incidents,
    }


# ----------------------------------------------- Telemetry Ingestion & Sync
def ingest_job_telemetry(
    store: HistoryStore,
    job: dict[str, Any],
    *,
    run_correlate: bool = True,
    workspace_id: str | None = None,
    rules_path: str | Path | None = None,
) -> dict[str, Any]:
    """Normalizes a finished job's stdout into findings + IOC links and optionally correlates."""
    ws = workspace_id or job.get("workspace_id") or DEFAULT_WORKSPACE_ID
    output = job.get("output") or ""
    args = job.get("args") or []
    default_asset = next((a for a in args if a and not a.startswith("-")), "")

    findings = normalize_tool_output(
        job_id=job["id"],
        tool=job["tool"],
        team=job["team"],
        output=output,
        audit_id=str(job.get("audit_id") or ""),
        default_asset=default_asset,
        created_at=job.get("finished_at") or job.get("created_at") or time.time(),
        workspace_id=ws,
    )
    iocs = extract_iocs(output)

    f_inserted = store.upsert_findings(findings, workspace_id=ws)
    ioc_linked = store.upsert_ioc_links(
        job["id"],
        job["tool"],
        job["team"],
        iocs,
        workspace_id=ws,
        seen_at=job.get("finished_at") or job.get("created_at") or time.time(),
    )

    corr_summary = (
        run_correlation(store, workspace_id=ws, rules_path=rules_path)
        if run_correlate
        else {"rules_evaluated": 0, "incidents_created": 0, "incidents_updated": 0, "incidents": []}
    )
    return {
        "job_id": job["id"],
        "findings_extracted": len(findings),
        "findings_inserted": f_inserted,
        "iocs_extracted": len(iocs),
        "iocs_linked": ioc_linked,
        "correlation": corr_summary,
    }


def ingest_audit_telemetry(
    store: HistoryStore,
    audit: dict[str, Any],
    *,
    run_correlate: bool = True,
    workspace_id: str | None = None,
    rules_path: str | Path | None = None,
) -> dict[str, Any]:
    """Indexes per-step stdout from a chained audit into findings & IOC links, then correlates."""
    ws = workspace_id or audit.get("workspace_id") or DEFAULT_WORKSPACE_ID
    total_f = 0
    total_i = 0
    for step in (audit.get("tools") or audit.get("steps") or []):
        if not isinstance(step, dict) or not step.get("tool"):
            continue
        step_job_id = f"{audit['id']}_{step['tool']}"
        res = ingest_job_telemetry(
            store,
            {
                "id": step_job_id,
                "audit_id": audit["id"],
                "workspace_id": ws,
                "tool": step["tool"],
                "team": step.get("team", "purple"),
                "args": [audit.get("target", "")],
                "output": step.get("output", ""),
                "created_at": audit.get("created_at") or time.time(),
            },
            run_correlate=False,
            workspace_id=ws,
        )
        total_f += res["findings_inserted"]
        total_i += res["iocs_linked"]

    corr_summary = (
        run_correlation(store, workspace_id=ws, rules_path=rules_path)
        if run_correlate
        else {"rules_evaluated": 0, "incidents_created": 0, "incidents_updated": 0, "incidents": []}
    )
    return {
        "audit_id": audit["id"],
        "findings_inserted": total_f,
        "iocs_linked": total_i,
        "correlation": corr_summary,
    }


def sync_databases(
    target_store: HistoryStore,
    source_db_path: str | Path,
    *,
    workspace_id: str = DEFAULT_WORKSPACE_ID,
    rules_path: str | Path | None = None,
) -> dict[str, Any]:
    """
    Merges another Athena SQLite DB (e.g. offline Kali DB or legacy history.db) into
    target_store idempotently, indexes all newly imported jobs, and runs correlation.
    """
    merge_res = target_store.merge_from_db(source_db_path, workspace_id=workspace_id)
    indexed_findings = 0
    indexed_iocs = 0

    for jid in merge_res["imported_job_ids"]:
        job = target_store.get_job(jid)
        if job and job.get("output"):
            ing = ingest_job_telemetry(target_store, job, run_correlate=False, workspace_id=workspace_id)
            indexed_findings += ing["findings_inserted"]
            indexed_iocs += ing["iocs_linked"]

    corr = run_correlation(target_store, workspace_id=workspace_id, rules_path=rules_path)
    return {
        **merge_res,
        "findings_indexed": indexed_findings,
        "iocs_linked": indexed_iocs,
        "correlation": corr,
    }


# -------------------------------------------- One-Click Intrusion Demo Scenario
DEMO_ATTACKER_IP = "203.0.113.77"
DEMO_WEBSHELL_SHA256 = "d4f8a21c90b7e34561a8f0c2e9d7b3a15c8e4f20a9b6c3d1e7f5a0b2c4d6e8f1"


def load_demo_scenario(
    store: HistoryStore,
    *,
    workspace_id: str = DEFAULT_WORKSPACE_ID,
    rules_path: str | Path | None = None,
) -> dict[str, Any]:
    """
    Loads a deterministic 6-sensor multi-stage breach simulation (ssh, weblog,
    php2shell-detect, pcap, live-ir, portscan) sharing attacker IOCs so CORR-001..004
    trigger immediately for showcase, training, and automated testing.
    """
    now = time.time()
    scenario_jobs = [
        {
            "id": f"demo_soc_{workspace_id}_ssh",
            "source": "demo-scenario",
            "tool": "ssh",
            "tool_name": "SSH & Auth Log Analyzer",
            "team": "blue",
            "args": ["/var/log/auth.log", "(demo-scenario)"],
            "status": "completed",
            "exit_code": 0,
            "created_at": now - 300,
            "finished_at": now - 299,
            "duration": 0.41,
            "output": (
                f"[CRITICAL] [COMPROMISED] SSH brute-force followed by accepted root login from {DEMO_ATTACKER_IP} [MITRE T1078]\n"
                f"[HIGH] Password spraying burst from {DEMO_ATTACKER_IP} targeting 14 accounts [MITRE T1110.003]\n"
            ),
        },
        {
            "id": f"demo_soc_{workspace_id}_weblog",
            "source": "demo-scenario",
            "tool": "weblog",
            "tool_name": "Web & WAF Log Forensics Hunter",
            "team": "blue",
            "args": ["/var/log/nginx/access.log", "(demo-scenario)"],
            "status": "completed",
            "exit_code": 0,
            "created_at": now - 240,
            "finished_at": now - 239,
            "duration": 0.52,
            "output": (
                f"[CRITICAL] SQL Injection (SQLi) [Evasion-Obfuscated] from {DEMO_ATTACKER_IP} -> GET /api/items?id=1%20UN/**/ION [HTTP 200] [MITRE T1190]\n"
                f"[CRITICAL] Periodic POST C2 beacon from {DEMO_ATTACKER_IP} -> /var/www/html/uploads/avatar_upload.php (6 hits, 30.0s interval) [MITRE T1505.003]\n"
                f"[HIGH] EXPOSED sensitive artifact /.env accessed by {DEMO_ATTACKER_IP} (HTTP 200, 1420B) [MITRE T1552.001]\n"
            ),
        },
        {
            "id": f"demo_soc_{workspace_id}_php2shell",
            "source": "demo-scenario",
            "tool": "sig-scan",
            "tool_name": "YARA-Style Signature Scanner",
            "team": "blue",
            "args": ["/var/www/html/uploads", "(demo-scenario)"],
            "status": "completed",
            "exit_code": 0,
            "created_at": now - 180,
            "finished_at": now - 179,
            "duration": 0.36,
            "output": (
                f"[CRITICAL] Rule PHP_Polyglot_WebShell matched /var/www/html/uploads/avatar_upload.php sha256={DEMO_WEBSHELL_SHA256} [MITRE T1505.003]\n"
                f"[HIGH] Embedded C2 callback hxxps://c2-drop[.]example/gate.php in /var/www/html/uploads/avatar_upload.php [MITRE T1071.001]\n"
            ),
        },
        {
            "id": f"demo_soc_{workspace_id}_pcap",
            "source": "demo-scenario",
            "tool": "pcap",
            "tool_name": "PCAP Threat Hunter",
            "team": "blue",
            "args": ["perimeter_capture.pcapng", "(demo-scenario)"],
            "status": "completed",
            "exit_code": 0,
            "created_at": now - 120,
            "finished_at": now - 119,
            "duration": 0.44,
            "output": (
                f"[ALERT] C2 Heartbeat 10.0.0.15 -> {DEMO_ATTACKER_IP}:4444 (12 beacons, every ~30.0s, jitter 1.2%) [MITRE T1071.001]\n"
                f"[ALERT] SYN scan from {DEMO_ATTACKER_IP} -> 10.0.0.15: 24 ports probed [MITRE T1046]\n"
            ),
        },
        {
            "id": f"demo_soc_{workspace_id}_liveir",
            "source": "demo-scenario",
            "tool": "live-ir",
            "tool_name": "Live IR Volatile Collector",
            "team": "blue",
            "args": ["--quick", "(demo-scenario)"],
            "status": "completed",
            "exit_code": 0,
            "created_at": now - 60,
            "finished_at": now - 59,
            "duration": 0.38,
            "output": (
                f"[CRITICAL] Suspicious Outbound C2 Socket (php-fpm, PID 4412) 10.0.0.15:52110 -> {DEMO_ATTACKER_IP}:4444 (ESTABLISHED) [MITRE T1049]\n"
                f"[HIGH] Suspicious Cron Persistence Entry executing /var/www/html/uploads/avatar_upload.php sha256={DEMO_WEBSHELL_SHA256} [MITRE T1053]\n"
                f"[HIGH] Active Listening Socket 0.0.0.0:6379 (redis-server, PID 1102) [MITRE T1049]\n"
            ),
        },
        {
            "id": f"demo_soc_{workspace_id}_portscan",
            "source": "demo-scenario",
            "tool": "portscan",
            "tool_name": "Stealth Origin & Port Auditor",
            "team": "red",
            "args": ["app.example.com", "--mode", "whisper", "(demo-scenario)"],
            "status": "completed",
            "exit_code": 0,
            "created_at": now - 30,
            "finished_at": now - 29,
            "duration": 0.61,
            "output": (
                "[CRITICAL] 203.0.113.50:6379/TCP (Redis) - Unauthenticated Redis accepts anonymous PING/commands [MITRE T1190]\n"
                "           Banner: +PONG\n"
                "[HIGH] 203.0.113.50:2375/TCP (Docker-API) - Unauthenticated Docker Engine API exposed [MITRE T1610]\n"
            ),
        },
    ]

    total_findings = 0
    total_iocs = 0
    for job in scenario_jobs:
        store.insert_job(job, workspace_id=workspace_id)
        ing = ingest_job_telemetry(store, job, run_correlate=False, workspace_id=workspace_id)
        total_findings += ing["findings_inserted"]
        total_iocs += ing["iocs_linked"]

    corr = run_correlation(store, workspace_id=workspace_id, rules_path=rules_path)
    return {
        "scenario": "Multi-Stage Web-to-Host Intrusion & Redis Exposure Simulation",
        "workspace_id": workspace_id,
        "jobs_loaded": len(scenario_jobs),
        "findings_indexed": total_findings,
        "iocs_linked": total_iocs,
        "correlation": corr,
        "overview": store.get_soc_overview(workspace_id=workspace_id),
    }


# ------------------------------------ Standalone Incident Case Report Renderers
def _fmt_utc(ts: float | None) -> str:
    if not ts:
        return "N/A"
    return datetime.fromtimestamp(float(ts), tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def render_incident_markdown(incident: dict[str, Any]) -> str:
    """Renders a standalone Incident Response Case Report in Markdown."""
    mitre_str = ", ".join(incident.get("mitre_tags") or []) or "None"
    jobs_str = ", ".join(f"`{j}`" for j in (incident.get("linked_job_ids") or [])) or "None"
    lines = [
        f"# Athena SOC Incident Case Report: {incident['id']}",
        "",
        f"- **Title:** {incident['title']}",
        f"- **Severity:** `{incident['severity']}`",
        f"- **Status:** `{incident['status']}`",
        f"- **Correlation Rule:** `{incident['rule_id']}`",
        f"- **Primary IOC / Entity:** `{incident.get('primary_ioc') or 'N/A'}`",
        f"- **Assignee:** `{incident.get('assignee') or 'Unassigned'}`",
        f"- **MITRE ATT&CK:** `{mitre_str}`",
        f"- **Linked Jobs:** {jobs_str}",
        f"- **Created (UTC):** `{_fmt_utc(incident.get('created_at'))}`",
        f"- **Updated (UTC):** `{_fmt_utc(incident.get('updated_at'))}`",
        f"- **Closed (UTC):** `{_fmt_utc(incident.get('closed_at'))}`",
        "",
        f"## Linked Correlated Findings ({len(incident.get('findings') or [])})",
        "",
    ]

    findings = incident.get("findings") or []
    if findings:
        lines.append("| Severity | Tool | MITRE | Asset | Finding |")
        lines.append("|---|---|---|---|---|")
        for f in findings:
            title_safe = str(f["title"]).replace("|", "/")
            lines.append(
                f"| **{f['severity']}** | `{f['tool']}` | `{f.get('mitre_id') or '-'}` | `{f.get('asset') or '-'}` | {title_safe} |"
            )
    else:
        lines.append("_No individual finding rows linked directly to this ticket._")

    lines.extend(["", f"## Investigation Timeline & Analyst Notes ({len(incident.get('notes') or [])})", ""])
    for n in incident.get("notes") or []:
        lines.append(f"- `{_fmt_utc(n.get('created_at'))}` **{n.get('author', 'analyst')}** (`{n.get('action', 'COMMENT')}`): {n.get('note', '')}")

    lines.append("")
    return "\n".join(lines)


def render_incident_html(incident: dict[str, Any]) -> str:
    """Renders a self-contained, Print-to-PDF ready Cobalt-Slate SOC Incident Case Report."""
    sev = str(incident.get("severity", "HIGH")).upper()
    sev_color = {
        "CRITICAL": "#ef4444",
        "HIGH": "#f97316",
        "MEDIUM": "#eab308",
        "LOW": "#38bdf8",
    }.get(sev, "#94a3b8")

    mitre_pills = "".join(
        f'<span class="pill">{html_lib.escape(m)}</span>' for m in (incident.get("mitre_tags") or [])
    ) or '<span class="muted">None</span>'

    finding_rows = []
    for f in incident.get("findings") or []:
        finding_rows.append(
            "<tr>"
            f"<td><span class='sev sev-{html_lib.escape(f['severity'].lower())}'>{html_lib.escape(f['severity'])}</span></td>"
            f"<td><code>{html_lib.escape(f['tool'])}</code></td>"
            f"<td><code>{html_lib.escape(f.get('mitre_id') or '-')}</code></td>"
            f"<td><code>{html_lib.escape(f.get('asset') or '-')}</code></td>"
            f"<td>{html_lib.escape(f['title'])}</td>"
            "</tr>"
        )
    findings_html = (
        "<table><thead><tr><th>Severity</th><th>Sensor</th><th>MITRE</th><th>Asset</th><th>Detail</th></tr></thead>"
        f"<tbody>{''.join(finding_rows)}</tbody></table>"
        if finding_rows
        else "<p class='muted'>No individual findings linked to this incident.</p>"
    )

    notes_html = "".join(
        "<div class='note'>"
        f"<div class='note-meta'><span>{html_lib.escape(_fmt_utc(n.get('created_at')))}</span>"
        f"<span><strong>{html_lib.escape(str(n.get('author', 'analyst')))}</strong> &middot; {html_lib.escape(str(n.get('action', 'COMMENT')))}</span></div>"
        f"<div class='note-body'>{html_lib.escape(str(n.get('note', '')))}</div>"
        "</div>"
        for n in (incident.get("notes") or [])
    ) or "<p class='muted'>No analyst notes recorded yet.</p>"

    return (
        "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
        f"<title>Athena SOC Case Report - {html_lib.escape(incident['id'])}</title>"
        "<style>"
        "body{margin:0;padding:28px;background:#090d16;color:#e2e8f0;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;line-height:1.55}"
        ".wrap{max-width:980px;margin:0 auto}"
        ".hdr{background:#0f172a;border:1px solid #1e293b;border-top:4px solid #2563eb;border-radius:10px;padding:22px;margin-bottom:20px}"
        ".eyebrow{font-size:11px;letter-spacing:.12em;text-transform:uppercase;color:#38bdf8;font-weight:700}"
        "h1{margin:6px 0 10px;font-size:22px;color:#f8fafc}"
        ".badges{display:flex;gap:8px;flex-wrap:wrap;margin-top:8px}"
        ".badge{padding:3px 10px;border-radius:999px;font-size:12px;font-weight:700;background:#1e293b;color:#e2e8f0;border:1px solid #334155}"
        f".badge-sev{{background:{sev_color}22;color:{sev_color};border-color:{sev_color}66}}"
        ".grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px;margin-bottom:20px}"
        ".card{background:#0f172a;border:1px solid #1e293b;border-radius:8px;padding:14px}"
        ".k{font-size:11px;text-transform:uppercase;letter-spacing:.08em;color:#94a3b8}"
        ".v{font-size:14px;font-weight:600;color:#f1f5f9;margin-top:4px;word-break:break-word}"
        ".section{background:#0f172a;border:1px solid #1e293b;border-radius:10px;padding:18px;margin-bottom:18px}"
        "h2{margin:0 0 12px;font-size:15px;color:#38bdf8;letter-spacing:.04em;text-transform:uppercase}"
        "table{width:100%;border-collapse:collapse;font-size:13px}"
        "th,td{padding:8px 10px;border-bottom:1px solid #1e293b;text-align:left;vertical-align:top}"
        "th{color:#94a3b8;font-size:11px;text-transform:uppercase}"
        ".sev{padding:2px 7px;border-radius:4px;font-size:11px;font-weight:700}"
        ".sev-critical{background:#ef444425;color:#f87171}.sev-high{background:#f9731625;color:#fb923c}"
        ".sev-medium{background:#eab30825;color:#facc15}.sev-low{background:#38bdf825;color:#38bdf8}"
        ".pill{display:inline-block;padding:2px 8px;margin:2px 4px 2px 0;border-radius:4px;background:#1d4ed826;border:1px solid #2563eb66;color:#93c5fd;font-size:12px;font-family:monospace}"
        ".note{border-left:3px solid #2563eb;padding:8px 12px;margin-bottom:10px;background:#111c33;border-radius:0 6px 6px 0}"
        ".note-meta{display:flex;justify-content:space-between;font-size:11px;color:#94a3b8;margin-bottom:4px}"
        ".note-body{font-size:13px;color:#e2e8f0}.muted{color:#64748b;font-size:13px}code{font-family:ui-monospace,Consolas,monospace;color:#7dd3fc}"
        "@media print{body{background:#fff;color:#0f172a}.hdr,.card,.section{background:#fff;border-color:#cbd5e1}h1,.v,.note-body{color:#0f172a}code{color:#1d4ed8}.note{background:#f8fafc}}"
        "</style></head><body><div class='wrap'>"
        "<div class='hdr'>"
        "<div class='eyebrow'>Athena Mini-SIEM &middot; Incident Response Case Report</div>"
        f"<h1>{html_lib.escape(incident['id'])} - {html_lib.escape(incident['title'])}</h1>"
        "<div class='badges'>"
        f"<span class='badge badge-sev'>{html_lib.escape(sev)}</span>"
        f"<span class='badge'>Status: {html_lib.escape(str(incident['status']))}</span>"
        f"<span class='badge'>Rule: {html_lib.escape(str(incident['rule_id']))}</span>"
        f"<span class='badge'>Assignee: {html_lib.escape(str(incident.get('assignee') or 'Unassigned'))}</span>"
        "</div></div>"
        "<div class='grid'>"
        f"<div class='card'><div class='k'>Primary IOC / Entity</div><div class='v'><code>{html_lib.escape(str(incident.get('primary_ioc') or 'N/A'))}</code></div></div>"
        f"<div class='card'><div class='k'>Created (UTC)</div><div class='v'>{html_lib.escape(_fmt_utc(incident.get('created_at')))}</div></div>"
        f"<div class='card'><div class='k'>Last Updated (UTC)</div><div class='v'>{html_lib.escape(_fmt_utc(incident.get('updated_at')))}</div></div>"
        f"<div class='card'><div class='k'>MITRE ATT&amp;CK</div><div class='v'>{mitre_pills}</div></div>"
        "</div>"
        f"<div class='section'><h2>Correlated Evidence ({len(incident.get('findings') or [])})</h2>{findings_html}</div>"
        f"<div class='section'><h2>Investigation Timeline ({len(incident.get('notes') or [])})</h2>{notes_html}</div>"
        "</div></body></html>"
    )


def export_incident_report(
    incident: dict[str, Any],
    fmt: str = "html",
    context: TenantContext | None = None,
) -> tuple[bytes, str, str]:
    """
    Exports an incident report as (bytes, content_type, extension).
    Checks registered extensions.ReportExporter plugins first (e.g. v3 Premium PDF/DOCX).
    """
    clean_fmt = (fmt or "html").strip().lower()
    plugin = get_registry().get_report_exporter(clean_fmt)
    if plugin is not None:
        return plugin.render(incident, context=context), plugin.content_type, clean_fmt
    if clean_fmt == "json":
        return json.dumps(incident, indent=2, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8", "json"
    if clean_fmt in ("md", "markdown"):
        return render_incident_markdown(incident).encode("utf-8"), "text/markdown; charset=utf-8", "md"
    return render_incident_html(incident).encode("utf-8"), "text/html; charset=utf-8", "html"

