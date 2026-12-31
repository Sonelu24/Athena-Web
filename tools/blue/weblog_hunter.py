#!/usr/bin/env python3
# Copyright (c) 2026 Alexandru Iosif Mocanu (Sonelu). All rights reserved.
"""
Web, WAF & API Access Log Forensics Hunter v3.0 (Blue Team - Web SOC & DFIR)

Parses Apache/Nginx Common & Combined, structured JSON (Nginx/Traefik/Cloudflare/ALB),
IIS W3C (#Fields:), and ModSecurity WAF logs - including rotated .gz archives, directories,
and stdin - with zero external dependencies:
  1. Multi-Pass Evasion Decoding:
     Normalizes double/triple URL encoding (%252e%252e%252f), %u00XX Unicode, HTML entities,
     SQL comment obfuscation (UN/**/ION), and Base64 query payloads before signature matching.
  2. High-Signal Attack Signatures (MITRE ATT&CK Mapped):
     Detects SQLi, XSS, LFI/Path Traversal, SSRF/Cloud Metadata (169.254.169.254), Log4Shell,
     SSTI, XXE/Deserialization, automated scanners (sqlmap/nuclei/ffuf), and secret file hits.
  3. Behavioral Exploitation & Exfiltration Analytics:
     Distinguishes blocked probes (403/404) from probable compromise (200/302/500 on attacks
     or /.env / backup.sql), detects bytes-sent exfiltration spikes, credential stuffing with
     chronological takeover confirmation, periodic webshell POST C2 beaconing, timestamp
     tampering gaps, and X-Forwarded-For spoofing attempts (--trust-proxy safe).
  4. Instant Response Artifacts (-o .json/.sarif/.md, --export-blocklist):
     Exports structured SOC telemetry + ready-to-apply Nginx, UFW, iptables, or Cloudflare
     IP blocklists.

MITRE ATT&CK: T1190 (Exploit Public-Facing Application), T1110.003 (Password Spraying),
              T1505.003 (Web Shell), T1083 (File & Directory Discovery),
              T1595.002 (Vulnerability Scanning), T1041 (Exfiltration Over C2),
              T1070.002 (Clear Linux or Mac System Logs)

For education and authorized security operations only. Uses only the Python standard library.
"""

import argparse
import base64
import gzip
import html as html_lib
import ipaddress
import json
import math
import re
import statistics
import sys
import urllib.parse
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

BANNER = r"""
                   :                                                           
           .      t#,      L.                      ,;                   :      
          ;W     ;##W.     EW:        ,ft        f#i              i     Ef     
         f#E    :#L:WE     E##;       t#E      .E#t              LE     E#t    
       .E#f    .KG  ,#D    E###t      t#E     i#W,              L#E     E#t    
      iWW;     EE    ;#f   E#fE#f     t#E    L#D.              G#W.     E#t    
     L##Lffi  f#.     t#i  E#t D#G    t#E  :K#Wfff;           D#K.      E#t fi 
    tLLG##L   :#G     GK   E#t  f#E.  t#E  i##WLLLLt         E#K.       E#t L#j
      ,W#i     ;#L   LW.   E#t   t#K: t#E   .E#L           .E#E.        E#t L#L
     j#E.       t#f f#:    E#t    ;#W,t#E     f#E:        .K#E          E#tf#E:
   .D#j          f#D#;     E#t     :K#D#E      ,WW;      .K#D           E###f  
  ,WK,            G#t      E#t      .E##E       .D#;    .W#G            E#K,   
  EG.              t       ..         G#E         tt   :W##########Wt   EL     
  ,                                    fE              :,,,,,,,,,,,,,.  :      
                                        ,                                      
            [ Web, WAF & API Access Log Forensics Hunter v3.0 ]
"""

COMBINED_RE = re.compile(
    r'^(?P<ip>[0-9a-fA-F.:]+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<uri>\S+)(?:\s+HTTP/[\d.]+)?"\s+'
    r'(?P<status>\d{3})\s+(?P<size>\d+|-)'
    r'(?:\s+"(?P<ref>[^"]*)"\s+"(?P<ua>[^"]*)"(?:\s+"(?P<xff>[^"]*)")?)?'
)

MODSEC_RE = re.compile(
    r'ModSecurity:.*?(?:Access denied with code (?P<status>\d{3})|Warning).*?'
    r'(?:\[id\s+"(?P<rule_id>[^"]+)"\])?.*?(?:\[msg\s+"(?P<msg>[^"]+)"\])?.*?'
    r'(?:\[uri\s+"(?P<uri>[^"]+)"\])?',
    re.I,
)
MODSEC_CLIENT_RE = re.compile(r'\[client\s+([0-9a-fA-F.:]+?)(?::\d+)?\]', re.I)

AUTH_PATH_RE = re.compile(
    r"/(?:wp-login\.php|login|signin|sign-in|auth|api/(?:v\d+/)?(?:auth|login|token)|oauth/token|admin/login)(?:$|[/?])",
    re.I,
)
WEBSHELL_PATH_RE = re.compile(
    r"/(?:uploads?|tmp|cache|images?|media|wp-content/uploads|assets)/[^\s?]+\.(?:php\d?|phtml|jsp|jspx|aspx?)(?:$|\?)",
    re.I,
)
SENSITIVE_FILE_RE = re.compile(
    r"(?:^|/)(?:\.env(?:\.[a-z0-9_-]+)?|\.git/(?:config|HEAD|index)|\.htpasswd|wp-config\.php(?:\.bak|\.old)?|"
    r"backup\.(?:sql|zip|tar\.gz)|dump\.sql|db\.sql|actuator/(?:env|heapdump|beans)|phpinfo\.php|server-status)(?:$|\?)",
    re.I,
)

SCANNER_UA_RE = re.compile(
    r"\b(?:sqlmap|nikto|nuclei|ffuf|gobuster|dirbuster|wpscan|masscan|zgrab|acunetix|nessus|openvas|hydra|wfuzz|feroxbuster|havij)\b",
    re.I,
)

# (category, mitre_id, base_severity, regex)
ATTACK_SIGNATURES: list[tuple[str, str, str, re.Pattern[str]]] = [
    (
        "SQL Injection (SQLi)",
        "T1190",
        "HIGH",
        re.compile(
            r"(?:\bunion\s+(?:all\s+)?select\b|(?:'|%27)\s*(?:or|and)\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+|"
            r"\binformation_schema\b|\bwaitfor\s+delay\b|\bsleep\s*\(\s*\d+|\bbenchmark\s*\(|\bpg_sleep\s*\(|\bxp_cmdshell\b)",
            re.I,
        ),
    ),
    (
        "Path Traversal / LFI / RFI",
        "T1083",
        "HIGH",
        re.compile(
            r"(?:\.\.[/\\].*(?:etc/passwd|etc/shadow|win\.ini|boot\.ini|proc/self/environ|web\.config)|"
            r"(?:\.\.[/\\]){2,}|(?:php|expect|phar|zip)://(?:filter|input|//)|file:///etc/)",
            re.I,
        ),
    ),
    (
        "Cross-Site Scripting (XSS)",
        "T1189",
        "MEDIUM",
        re.compile(
            r"(?:<\s*script\b|javascript\s*:|on(?:error|load|mouseover|focus)\s*=|<\s*svg\b[^>]*on\w+\s*=|document\.cookie)",
            re.I,
        ),
    ),
    (
        "SSRF / Cloud Metadata Theft",
        "T1552.005",
        "HIGH",
        re.compile(
            r"(?:169\.254\.169\.254|169\.254\.170\.2|metadata\.google\.internal|metadata\.azure\.internal|"
            r"(?:url|dest|next|redirect|target|fetch|proxy)=https?://(?:127\.0\.0\.1|localhost|0\.0\.0\.0|\[::1\])|"
            r"(?:gopher|dict)://)",
            re.I,
        ),
    ),
    (
        "RCE / Log4Shell / Command Injection",
        "T1059",
        "HIGH",
        re.compile(
            r"(?:\$\{jndi:(?:ldap|ldaps|rmi|dns|iiop)://|[;|`]\s*(?:cat|id|whoami|uname|wget|curl|nc|bash|sh|powershell)\b|"
            r"\$\(\s*(?:curl|wget|id|whoami|cat)\b|\b(?:cmd\.exe|/bin/(?:ba)?sh)\b)",
            re.I,
        ),
    ),
    (
        "Server-Side Template Injection (SSTI)",
        "T1190",
        "MEDIUM",
        re.compile(r"(?:\{\{\s*7\s*\*\s*7\s*\}\}|\{\{.*__class__.*__mro__|\$\{\s*7\s*\*\s*7\s*\})", re.I),
    ),
    (
        "XXE / Object Deserialization Probe",
        "T1190",
        "HIGH",
        re.compile(r"(?:<!DOCTYPE\s+\w+\s*\[|<!ENTITY\s+\w+\s+SYSTEM\b|\brO0ABX|\bO:\d+:\"[A-Za-z_])", re.I),
    ),
]

SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
B64_PARAM_RE = re.compile(r"[?&][A-Za-z0-9_]{1,20}=([A-Za-z0-9+/=_-]{12,180})(?:&|$)")
PCT_U_RE = re.compile(r"%u([0-9a-fA-F]{4})", re.I)


# ---------------------------------------------------------------------------
# 1. Multi-Pass Evasion Decoding & Normalization
# ---------------------------------------------------------------------------
def _decode_b64_query_hints(uri: str) -> str:
    """Safely inspects Base64-encoded query parameter values for hidden payloads."""
    decoded_chunks: list[str] = []
    for m in B64_PARAM_RE.finditer(uri):
        raw_val = m.group(1)
        if len(raw_val) % 4 == 1:
            continue
        padded = raw_val + ("=" * ((4 - len(raw_val) % 4) % 4))
        try:
            data = base64.urlsafe_b64decode(padded.encode("ascii"))
            if not data:
                continue
            # Only append if predominantly printable ASCII
            printable = sum(1 for b in data if 32 <= b < 127 or b in (9, 10, 13))
            if printable / len(data) >= 0.85:
                decoded_chunks.append(data.decode("ascii", errors="ignore"))
        except Exception:
            continue
    return " ".join(decoded_chunks)


def normalize_evasion_payload(raw_uri: str) -> tuple[str, bool]:
    """
    Applies multi-pass URL decoding, %uXXXX Unicode normalization, HTML unescape,
    inline SQL comment stripping, and Base64 parameter inspection.
    Returns (normalized_text, evasion_obfuscation_detected).
    """
    cur = raw_uri or ""
    evasion = False

    # Iterative URL unquote (up to 3 passes to defeat double/triple encoding)
    for pass_idx in range(3):
        nxt = urllib.parse.unquote(cur)
        if nxt == cur:
            break
        if pass_idx >= 1:
            evasion = True
        cur = nxt

    # IIS / legacy %u00XX Unicode escape decoding
    if PCT_U_RE.search(cur):
        evasion = True
        cur = PCT_U_RE.sub(lambda m: chr(int(m.group(1), 16)), cur)

    cur = html_lib.unescape(cur)

    # Strip inline SQL comment obfuscation (UN/**/ION -> UNION)
    if "/*" in cur and "*/" in cur:
        evasion = True
        cur = re.sub(r"/\*.*?\*/", "", cur)

    b64_extra = _decode_b64_query_hints(raw_uri or "")
    if b64_extra:
        cur = f"{cur} {b64_extra}"

    return cur, evasion


# ---------------------------------------------------------------------------
# 2. Multi-Format Log Parsers (Apache/Nginx, JSON, IIS W3C, ModSecurity)
# ---------------------------------------------------------------------------
def _parse_clf_ts(ts_str: str) -> float | None:
    """Parses CLF ('31/Dec/2026:12:00:01 +0000') or ISO-8601 timestamps into epoch float."""
    if not ts_str:
        return None
    s = ts_str.strip()
    for fmt in (
        "%d/%b/%Y:%H:%M:%S %z",
        "%d/%b/%Y:%H:%M:%S",
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%dT%H:%M:%S.%f%z",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S",
    ):
        try:
            dt = datetime.strptime(s.replace("Z", "+0000") if s.endswith("Z") else s, fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.timestamp()
        except ValueError:
            continue
    return None


_LAN_NETS_V4 = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("0.0.0.0/8"),
)
_LAN_NETS_V6 = (
    ipaddress.IPv6Network("::1/128"),
    ipaddress.IPv6Network("fc00::/7"),
    ipaddress.IPv6Network("fe80::/10"),
)


def _is_private_ip(ip_str: str) -> bool:
    """Returns True for RFC 1918/4193 LAN, loopback, or link-local addresses (keeps RFC 5737 demo IPs external)."""
    try:
        obj = ipaddress.ip_address(ip_str.strip())
        if isinstance(obj, ipaddress.IPv4Address):
            return any(obj in net for net in _LAN_NETS_V4)
        return any(obj in net for net in _LAN_NETS_V6)
    except ValueError:
        return False


def _is_valid_ip(ip_str: str) -> bool:
    try:
        ipaddress.ip_address(ip_str.strip())
        return True
    except ValueError:
        return False


def resolve_client_ip(remote_ip: str, xff: str | None, trust_proxy: bool) -> tuple[str, bool]:
    """
    Returns (attributed_ip, spoof_suspected).
    Detects external clients injecting forged internal X-Forwarded-For values (127.0.0.1 / RFC1918).
    """
    xff_clean = (xff or "").strip()
    spoof_suspected = False
    if xff_clean and xff_clean != "-":
        first_hop = xff_clean.split(",")[0].strip()
        if not trust_proxy:
            if _is_valid_ip(remote_ip) and not _is_private_ip(remote_ip) and _is_valid_ip(first_hop) and _is_private_ip(first_hop):
                spoof_suspected = True
            return remote_ip, spoof_suspected
        for candidate in (c.strip() for c in xff_clean.split(",")):
            if _is_valid_ip(candidate) and not _is_private_ip(candidate):
                return candidate, False
        if _is_valid_ip(first_hop):
            return first_hop, False
    return remote_ip, spoof_suspected


def parse_log_stream(lines: list[str], trust_proxy: bool = False) -> tuple[list[dict], Counter]:
    """Auto-detects and normalizes Apache/Nginx, JSON, IIS W3C, and ModSecurity log lines."""
    events: list[dict] = []
    formats_seen: Counter = Counter()
    iis_fields: list[str] = []

    for lineno, raw in enumerate(lines, 1):
        line = raw.strip()
        if not line:
            continue

        # IIS W3C header directives
        if line.startswith("#Fields:"):
            iis_fields = line.split(":", 1)[1].strip().split()
            continue
        if line.startswith("#"):
            continue

        # 1. Structured JSON logs (Nginx JSON, Traefik, Cloudflare, ALB)
        if line.startswith("{") and line.endswith("}"):
            try:
                obj = json.loads(line)
                if isinstance(obj, dict):
                    remote = str(
                        obj.get("remote_addr")
                        or obj.get("client_ip")
                        or obj.get("ClientIP")
                        or obj.get("ip")
                        or "0.0.0.0"
                    )
                    xff = str(
                        obj.get("http_x_forwarded_for")
                        or obj.get("x_forwarded_for")
                        or obj.get("CF-Connecting-IP")
                        or ""
                    )
                    req_field = str(obj.get("request") or "")
                    method = str(obj.get("method") or obj.get("request_method") or obj.get("ClientRequestMethod") or "")
                    uri = str(obj.get("uri") or obj.get("path") or obj.get("ClientRequestURI") or obj.get("url") or "")
                    if req_field and (not method or not uri):
                        parts = req_field.split()
                        if len(parts) >= 2:
                            method = method or parts[0]
                            uri = uri or parts[1]
                    status = int(obj.get("status") or obj.get("EdgeResponseStatus") or obj.get("code") or 0)
                    size = int(obj.get("body_bytes_sent") or obj.get("bytes") or obj.get("size") or 0)
                    ua = str(obj.get("http_user_agent") or obj.get("user_agent") or obj.get("ClientRequestUserAgent") or "")
                    ts_raw = str(obj.get("time_iso8601") or obj.get("timestamp") or obj.get("time") or "")
                    attr_ip, spoof = resolve_client_ip(remote, xff, trust_proxy)
                    formats_seen["JSON"] += 1
                    events.append({
                        "line": lineno,
                        "ip": attr_ip,
                        "remote_ip": remote,
                        "xff": xff,
                        "xff_spoof": spoof,
                        "ts": _parse_clf_ts(ts_raw),
                        "ts_raw": ts_raw,
                        "method": (method or "GET").upper(),
                        "uri": uri or "/",
                        "status": status,
                        "size": size,
                        "ua": ua,
                        "format": "JSON",
                        "waf_msg": "",
                    })
                    continue
            except (ValueError, TypeError):
                pass

        # 2. Apache / Nginx Combined & Common Log Format
        m = COMBINED_RE.match(line)
        if m:
            remote = m.group("ip")
            xff = m.group("xff") or ""
            attr_ip, spoof = resolve_client_ip(remote, xff, trust_proxy)
            size_s = m.group("size")
            formats_seen["Apache/Nginx"] += 1
            events.append({
                "line": lineno,
                "ip": attr_ip,
                "remote_ip": remote,
                "xff": xff,
                "xff_spoof": spoof,
                "ts": _parse_clf_ts(m.group("ts")),
                "ts_raw": m.group("ts"),
                "method": m.group("method").upper(),
                "uri": m.group("uri"),
                "status": int(m.group("status")),
                "size": int(size_s) if size_s.isdigit() else 0,
                "ua": m.group("ua") or "",
                "format": "Apache/Nginx",
                "waf_msg": "",
            })
            continue

        # 3. ModSecurity WAF Alert lines
        m_waf = MODSEC_RE.search(line)
        if m_waf:
            cli_m = MODSEC_CLIENT_RE.search(line)
            ip = cli_m.group(1) if cli_m else "0.0.0.0"
            formats_seen["ModSecurity"] += 1
            events.append({
                "line": lineno,
                "ip": ip,
                "remote_ip": ip,
                "xff": "",
                "xff_spoof": False,
                "ts": None,
                "ts_raw": "",
                "method": "WAF",
                "uri": m_waf.group("uri") or "/",
                "status": int(m_waf.group("status")) if m_waf.group("status") else 403,
                "size": 0,
                "ua": "",
                "format": "ModSecurity",
                "waf_msg": m_waf.group("msg") or f"Rule {m_waf.group('rule_id') or 'WAF'}",
            })
            continue

        # 4. Microsoft IIS W3C Extended Log Format
        if iis_fields:
            tokens = line.split()
            if len(tokens) == len(iis_fields):
                row = dict(zip(iis_fields, tokens))
                remote = row.get("c-ip", "0.0.0.0")
                stem = row.get("cs-uri-stem", "/")
                qry = row.get("cs-uri-query", "-")
                uri = f"{stem}?{qry}" if qry and qry != "-" else stem
                ts_raw = f"{row.get('date', '')} {row.get('time', '')}".strip()
                status = int(row["sc-status"]) if row.get("sc-status", "").isdigit() else 0
                size = int(row["sc-bytes"]) if row.get("sc-bytes", "").isdigit() else 0
                ua = row.get("cs(User-Agent)", "").replace("+", " ")
                formats_seen["IIS-W3C"] += 1
                events.append({
                    "line": lineno,
                    "ip": remote,
                    "remote_ip": remote,
                    "xff": "",
                    "xff_spoof": False,
                    "ts": _parse_clf_ts(ts_raw),
                    "ts_raw": ts_raw,
                    "method": row.get("cs-method", "GET").upper(),
                    "uri": uri,
                    "status": status,
                    "size": size,
                    "ua": ua,
                    "format": "IIS-W3C",
                    "waf_msg": "",
                })

    return events, formats_seen


def read_log_sources(target_path: Path) -> tuple[list[str], list[str]]:
    """Reads a single plain/.gz log file or recursively scans a directory of log archives."""
    files: list[Path] = []
    if target_path.is_file():
        files = [target_path]
    elif target_path.is_dir():
        for p in sorted(target_path.rglob("*")):
            if not p.is_file():
                continue
            name_low = p.name.lower()
            if (
                name_low.endswith((".log", ".gz", ".txt", ".json", ".jsonl"))
                or ".log." in name_low
            ):
                files.append(p)
    lines: list[str] = []
    loaded: list[str] = []
    for f in files:
        try:
            if f.suffix.lower() == ".gz":
                with gzip.open(f, "rt", encoding="utf-8", errors="replace") as gz:
                    lines.extend(gz.readlines())
            else:
                lines.extend(f.read_text(encoding="utf-8-sig", errors="replace").splitlines())
            loaded.append(str(f))
        except OSError:
            continue
    return lines, loaded


# ---------------------------------------------------------------------------
# 3. Behavioral Threat Hunting & Correlation Engine
# ---------------------------------------------------------------------------
def _max_sliding_window(timestamps: list[float], window_sec: int) -> int:
    if not timestamps:
        return 0
    ordered = sorted(timestamps)
    best = 1
    left = 0
    for right in range(len(ordered)):
        while ordered[right] - ordered[left] > window_sec:
            left += 1
        best = max(best, right - left + 1)
    return best


def analyze_web_events(events: list[dict], window_sec: int = 60, scan_threshold: int = 15) -> dict:
    """Runs evasion-decoded signature checks + behavioral breach/beacon/exfil/tamper analytics."""
    findings: list[dict] = []
    ip_scores: Counter = Counter()
    ip_attack_cats: dict[str, set[str]] = defaultdict(set)
    ip_404_paths: dict[str, set[str]] = defaultdict(set)
    ip_404_times: dict[str, list[float]] = defaultdict(list)
    ip_total_reqs: Counter = Counter()
    auth_fails: dict[str, list[float]] = defaultdict(list)
    auth_successes: dict[str, list[float]] = defaultdict(list)
    webshell_posts: dict[tuple[str, str], list[float]] = defaultdict(list)
    xff_spoofers: dict[str, set[str]] = defaultdict(set)

    # Compute baseline response size on benign 200 OK traffic
    ok_sizes = [e["size"] for e in events if e["status"] == 200 and e["size"] > 0]
    median_size = statistics.median(ok_sizes) if ok_sizes else 0.0

    # Timestamp tampering / gap tracking
    prev_ts: float | None = None
    tamper_gaps = 0
    backward_jumps = 0

    for ev in events:
        ip = ev["ip"]
        uri = ev["uri"]
        status = ev["status"]
        method = ev["method"]
        size = ev["size"]
        ts = ev["ts"]
        ip_total_reqs[ip] += 1

        if ts is not None and prev_ts is not None:
            delta = ts - prev_ts
            if delta < -300:
                backward_jumps += 1
            elif delta >= 21600:  # >= 6 hour silent gap
                tamper_gaps += 1
        if ts is not None:
            prev_ts = ts

        if ev.get("xff_spoof"):
            xff_spoofers[ip].add(ev.get("xff", ""))

        # Multi-pass decode URI + UA
        norm_uri, evasion_used = normalize_evasion_payload(uri)
        base_path = uri.split("?", 1)[0]

        # 1. Signature matching
        matched_here = False
        for cat, mitre, base_sev, rx in ATTACK_SIGNATURES:
            if rx.search(norm_uri):
                matched_here = True
                # Escalate to CRITICAL when server returned 200/302/500 (probable breach/info leak)
                compromised = status in (200, 206, 500)
                sev = "CRITICAL" if compromised else base_sev
                if evasion_used and sev == "MEDIUM":
                    sev = "HIGH"
                evasion_note = " [Evasion-Obfuscated]" if evasion_used else ""
                outcome = f"HTTP {status} (Probable Hit!)" if compromised else f"HTTP {status} (Attempt)"
                findings.append({
                    "severity": sev,
                    "category": cat,
                    "mitre": mitre,
                    "ip": ip,
                    "status": status,
                    "uri": uri[:120],
                    "detail": f"{cat}{evasion_note} from {ip} -> {method} {uri[:80]} [{outcome}, {size}B]",
                    "evasion": evasion_used,
                    "line": ev["line"],
                })
                ip_scores[ip] += 30 if sev == "CRITICAL" else (15 if sev == "HIGH" else 8)
                ip_attack_cats[ip].add(cat)
                break

        # 2. Sensitive secret/config artifact probing
        if SENSITIVE_FILE_RE.search(norm_uri):
            exposed = status in (200, 206)
            sev = "CRITICAL" if exposed else "MEDIUM"
            findings.append({
                "severity": sev,
                "category": "Sensitive File Exposure",
                "mitre": "T1552.001",
                "ip": ip,
                "status": status,
                "uri": uri[:120],
                "detail": (
                    f"{'EXPOSED' if exposed else 'Probed'} sensitive artifact {base_path} "
                    f"from {ip} (HTTP {status}, {size}B)"
                ),
                "evasion": evasion_used,
                "line": ev["line"],
            })
            ip_scores[ip] += 35 if exposed else 8
            ip_attack_cats[ip].add("Sensitive File")

        # 3. Automated offensive scanner User-Agent
        if ev["ua"] and SCANNER_UA_RE.search(ev["ua"]):
            tool_name = SCANNER_UA_RE.search(ev["ua"]).group(0)
            ip_attack_cats[ip].add(f"Scanner:{tool_name}")
            ip_scores[ip] += 6

        # 4. ModSecurity explicit WAF events
        if ev["format"] == "ModSecurity":
            findings.append({
                "severity": "HIGH",
                "category": "WAF Block / Alert",
                "mitre": "T1190",
                "ip": ip,
                "status": status,
                "uri": uri[:120],
                "detail": f"ModSecurity flagged {ip} on {uri[:80]} ({ev['waf_msg']})",
                "evasion": False,
                "line": ev["line"],
            })
            ip_scores[ip] += 12
            ip_attack_cats[ip].add("WAF Alert")

        # 5. Data exfiltration spike check
        if status in (200, 206) and size >= 50_000 and (matched_here or SENSITIVE_FILE_RE.search(norm_uri) or (median_size > 0 and size >= max(250_000, median_size * 8))):
            findings.append({
                "severity": "CRITICAL" if (matched_here or SENSITIVE_FILE_RE.search(norm_uri)) else "HIGH",
                "category": "Data Exfiltration Spike",
                "mitre": "T1041",
                "ip": ip,
                "status": status,
                "uri": uri[:120],
                "detail": f"Abnormal outbound payload ({size:,} bytes, median {int(median_size):,}B) served to {ip} via {uri[:70]}",
                "evasion": False,
                "line": ev["line"],
            })
            ip_scores[ip] += 25
            ip_attack_cats[ip].add("Data Exfil")

        # 6. Directory brute-force / 404 tracking
        if status in (403, 404):
            ip_404_paths[ip].add(base_path)
            if ts is not None:
                ip_404_times[ip].append(ts)

        # 7. Credential stuffing / auth login tracking
        if method == "POST" and AUTH_PATH_RE.search(base_path):
            if status in (401, 403):
                auth_fails[ip].append(ts if ts is not None else float(ev["line"]))
            elif status in (200, 302):
                auth_successes[ip].append(ts if ts is not None else float(ev["line"]))

        # 8. Webshell POST C2 beacon tracking
        if method == "POST" and (WEBSHELL_PATH_RE.search(uri) or re.search(r"[?&](?:cmd|c|exec|sh)=", uri, re.I)):
            webshell_posts[(ip, base_path)].append(ts if ts is not None else float(ev["line"]))

    # Behavioral Aggregations
    # A. X-Forwarded-For spoofing alerts
    for ip, spoofed_vals in xff_spoofers.items():
        findings.append({
            "severity": "HIGH",
            "category": "Proxy Header Spoofing",
            "mitre": "T1036",
            "ip": ip,
            "status": 0,
            "uri": "-",
            "detail": f"External client {ip} forged private X-Forwarded-For header ({', '.join(sorted(spoofed_vals)[:2])})",
            "evasion": True,
            "line": 0,
        })
        ip_scores[ip] += 15
        ip_attack_cats[ip].add("XFF Spoof")

    # B. Scanner / Dirbusting enumeration bursts
    for ip, paths in ip_404_paths.items():
        ratio = len(paths) / max(1, ip_total_reqs[ip])
        burst = _max_sliding_window(ip_404_times[ip], window_sec) if ip_404_times[ip] else len(paths)
        if len(paths) >= scan_threshold and (ratio >= 0.65 or burst >= scan_threshold):
            findings.append({
                "severity": "HIGH",
                "category": "Directory / Endpoint Enumeration",
                "mitre": "T1595.002",
                "ip": ip,
                "status": 404,
                "uri": f"{len(paths)} unique paths",
                "detail": f"Dirbuster/scanner burst from {ip}: {len(paths)} unique 403/404 paths ({int(ratio * 100)}% error rate)",
                "evasion": False,
                "line": 0,
            })
            ip_scores[ip] += 18
            ip_attack_cats[ip].add("Dir Enumeration")

    # C. Credential stuffing & chronological takeover correlation
    for ip, fail_ts in auth_fails.items():
        burst = _max_sliding_window(fail_ts, window_sec)
        if len(fail_ts) >= 5 or burst >= 5:
            earliest_fail = min(fail_ts)
            later_ok = [t for t in auth_successes.get(ip, []) if t > earliest_fail]
            sev = "CRITICAL" if later_ok else "HIGH"
            detail = (
                f"Credential stuffing from {ip}: {len(fail_ts)} failed POST logins followed by "
                f"{len(later_ok)} HTTP 200/302 login(s) (Account Compromise!)"
                if later_ok
                else f"Credential stuffing / brute-force from {ip}: {len(fail_ts)} failed auth POSTs (peak {burst}/{window_sec}s)"
            )
            findings.append({
                "severity": sev,
                "category": "Credential Stuffing / Auth Takeover" if later_ok else "Auth Brute-Force",
                "mitre": "T1078" if later_ok else "T1110.003",
                "ip": ip,
                "status": 200 if later_ok else 401,
                "uri": "auth endpoint",
                "detail": detail,
                "evasion": False,
                "line": 0,
            })
            ip_scores[ip] += 40 if later_ok else 16
            ip_attack_cats[ip].add("Auth Takeover" if later_ok else "Auth Brute")

    # D. Webshell POST C2 beaconing
    for (ip, path), times in webshell_posts.items():
        if len(times) >= 4:
            ordered = sorted(times)
            deltas = [ordered[i + 1] - ordered[i] for i in range(len(ordered) - 1)]
            mean_d = sum(deltas) / len(deltas)
            jitter_cv = (math.sqrt(sum((d - mean_d) ** 2 for d in deltas) / len(deltas)) / mean_d) if mean_d > 0 else 0.0
            if jitter_cv <= 0.30 or WEBSHELL_PATH_RE.search(path):
                findings.append({
                    "severity": "CRITICAL",
                    "category": "Webshell POST C2 Beacon",
                    "mitre": "T1505.003",
                    "ip": ip,
                    "status": 200,
                    "uri": path,
                    "detail": (
                        f"Periodic POST C2 beacon from {ip} -> {path} "
                        f"({len(times)} hits, avg interval {mean_d:.1f}s, jitter {jitter_cv * 100:.1f}%)"
                    ),
                    "evasion": False,
                    "line": 0,
                })
                ip_scores[ip] += 40
                ip_attack_cats[ip].add("Webshell C2")

    # E. Log tampering / timestamp anomaly
    if tamper_gaps > 0 or backward_jumps > 0:
        findings.append({
            "severity": "MEDIUM",
            "category": "Log Tampering / Timeline Anomaly",
            "mitre": "T1070.002",
            "ip": "LOCAL",
            "status": 0,
            "uri": "-",
            "detail": f"Detected {tamper_gaps} multi-hour silent gap(s) and {backward_jumps} backward timestamp jump(s)",
            "evasion": False,
            "line": 0,
        })

    # Deduplicate repetitive findings while preserving highest severity
    dedup: dict[tuple[str, str, str], dict] = {}
    for f in findings:
        key = (f["ip"], f["category"], f["uri"][:50])
        if key not in dedup or SEV_ORDER.get(f["severity"], 9) < SEV_ORDER.get(dedup[key]["severity"], 9):
            dedup[key] = f
    final_findings = sorted(dedup.values(), key=lambda x: (SEV_ORDER.get(x["severity"], 9), x["ip"], x["category"]))

    top_attackers = [
        {
            "ip": ip,
            "risk_score": score,
            "requests": ip_total_reqs[ip],
            "categories": sorted(ip_attack_cats[ip]),
        }
        for ip, score in ip_scores.most_common(15)
        if score >= 10
    ]

    return {
        "total_events": len(events),
        "unique_ips": len(ip_total_reqs),
        "median_ok_bytes": int(median_size),
        "findings": final_findings,
        "top_attackers": top_attackers,
        "critical_count": sum(1 for f in final_findings if f["severity"] == "CRITICAL"),
        "high_count": sum(1 for f in final_findings if f["severity"] == "HIGH"),
        "medium_count": sum(1 for f in final_findings if f["severity"] == "MEDIUM"),
        "mitre_tags": sorted({f["mitre"] for f in final_findings if f.get("mitre")}),
    }


# ---------------------------------------------------------------------------
# 4. Blocklist & Report Exporters
# ---------------------------------------------------------------------------
def build_blocklist(attackers: list[dict], fmt: str = "nginx") -> str:
    """Generates ready-to-apply firewall/WAF deny rules for public attacker IPs."""
    ips = [a["ip"] for a in attackers if _is_valid_ip(a["ip"]) and not _is_private_ip(a["ip"])]
    lines = [f"# Athena Weblog Hunter v3.0 Blocklist ({fmt.upper()}) - {len(ips)} IP(s)"]
    for ip in ips:
        if fmt == "nginx":
            lines.append(f"deny {ip};")
        elif fmt == "ufw":
            lines.append(f"sudo ufw insert 1 deny from {ip} to any")
        elif fmt == "iptables":
            cmd = "ip6tables" if ":" in ip else "iptables"
            lines.append(f"sudo {cmd} -I INPUT -s {ip} -j DROP")
        else:  # cloudflare / plain
            lines.append(f"(ip.src eq {ip})")
    return "\n".join(lines) + "\n"


def export_markdown(report: dict) -> str:
    lines = [
        "# Athena Web, WAF & API Forensics Report",
        "",
        f"- **Source:** `{report['source']}`",
        f"- **Events Parsed:** `{report['total_events']}` ({', '.join(report.get('formats', []))})",
        f"- **CRITICAL:** `{report['critical_count']}` | **HIGH:** `{report['high_count']}` | **MEDIUM:** `{report['medium_count']}`",
        "",
        "## Prioritized Threat Findings",
        "| Severity | MITRE | Source IP | Category | Detail |",
        "|---|---|---|---|---|",
    ]
    for f in report["findings"]:
        lines.append(f"| **{f['severity']}** | `{f['mitre']}` | `{f['ip']}` | {f['category']} | {f['detail']} |")
    return "\n".join(lines) + "\n"


def export_sarif(report: dict) -> dict:
    results = []
    for f in report["findings"]:
        lvl = "error" if f["severity"] in ("CRITICAL", "HIGH") else "warning"
        results.append({
            "ruleId": f"ATHENA-WEBLOG-{f['mitre'] or 'ALERT'}",
            "level": lvl,
            "message": {"text": f["detail"]},
            "properties": {"severity": f["severity"], "ip": f["ip"], "category": f["category"]},
        })
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {"name": "Athena Weblog Forensics Hunter", "version": "3.0"}},
            "results": results,
        }],
    }


# ---------------------------------------------------------------------------
# 5. Built-In Multi-Format Offline Demo Telemetry
# ---------------------------------------------------------------------------
DEMO_WEBLOG = """\
192.168.1.15 - - [31/Dec/2026:10:00:01 +0000] "GET / HTTP/1.1" 200 4210 "-" "Mozilla/5.0"
192.168.1.18 - - [31/Dec/2026:10:00:05 +0000] "GET /pricing HTTP/1.1" 200 3850 "-" "Mozilla/5.0"
198.51.100.77 - - [31/Dec/2026:10:01:02 +0000] "GET /download?file=%252e%252e%252f%252e%252e%252fetc%252fpasswd HTTP/1.1" 200 2941 "-" "curl/8.7" "127.0.0.1"
203.0.113.45 - - [31/Dec/2026:10:01:10 +0000] "GET /api/items?id=1%20UN/**/ION%20SEL/**/ECT%201,password%20FROM%20users HTTP/1.1" 200 1284500 "-" "sqlmap/1.8"
203.0.113.45 - - [31/Dec/2026:10:01:14 +0000] "GET /.env HTTP/1.1" 200 1420 "-" "nuclei/3.2"
198.51.100.90 - - [31/Dec/2026:10:02:00 +0000] "POST /api/login HTTP/1.1" 401 120 "-" "python-requests/2.31"
198.51.100.90 - - [31/Dec/2026:10:02:02 +0000] "POST /api/login HTTP/1.1" 401 120 "-" "python-requests/2.31"
198.51.100.90 - - [31/Dec/2026:10:02:04 +0000] "POST /api/login HTTP/1.1" 401 120 "-" "python-requests/2.31"
198.51.100.90 - - [31/Dec/2026:10:02:06 +0000] "POST /api/login HTTP/1.1" 401 120 "-" "python-requests/2.31"
198.51.100.90 - - [31/Dec/2026:10:02:08 +0000] "POST /api/login HTTP/1.1" 401 120 "-" "python-requests/2.31"
198.51.100.90 - - [31/Dec/2026:10:02:11 +0000] "POST /api/login HTTP/1.1" 200 680 "-" "python-requests/2.31"
{"time_iso8601":"2026-12-31T10:03:00Z","remote_addr":"192.0.2.66","method":"POST","uri":"/uploads/cache_sync.php?cmd=id","status":200,"body_bytes_sent":512,"http_user_agent":"Mozilla/5.0"}
{"time_iso8601":"2026-12-31T10:03:30Z","remote_addr":"192.0.2.66","method":"POST","uri":"/uploads/cache_sync.php?cmd=uname","status":200,"body_bytes_sent":480,"http_user_agent":"Mozilla/5.0"}
{"time_iso8601":"2026-12-31T10:04:00Z","remote_addr":"192.0.2.66","method":"POST","uri":"/uploads/cache_sync.php?cmd=whoami","status":200,"body_bytes_sent":490,"http_user_agent":"Mozilla/5.0"}
{"time_iso8601":"2026-12-31T10:04:30Z","remote_addr":"192.0.2.66","method":"POST","uri":"/uploads/cache_sync.php?cmd=ls","status":200,"body_bytes_sent":620,"http_user_agent":"Mozilla/5.0"}
192.0.2.99 - - [31/Dec/2026:10:05:00 +0000] "GET /proxy?url=http://169.254.169.254/latest/meta-data/ HTTP/1.1" 403 185 "-" "curl/8.4"
"""


def print_report(report: dict) -> None:
    print(BANNER)
    print(f"[*] Log Source     : {report['source']}")
    print(f"[*] Formats Parsed : {', '.join(report.get('formats', [])) or 'None'}  |  Events: {report['total_events']}  |  Unique IPs: {report['unique_ips']}")
    print("=" * 80)

    findings = report["findings"]
    if not findings:
        print("\n[+] CLEAN LOGS: No web exploitation, evasion, webshell beacons, or tampering detected.")
    else:
        print(f"\n[Prioritized Threat Findings ({len(findings)})]")
        for f in findings[:25]:
            tag = f"[{f['severity']}]"
            mitre = f" [MITRE {f['mitre']}]" if f.get("mitre") else ""
            print(f"  {tag:<10} {f['detail']}{mitre}")

    if report["top_attackers"]:
        print(f"\n[Top Malicious Source IPs ({len(report['top_attackers'])})]")
        for a in report["top_attackers"][:8]:
            cats = ", ".join(a["categories"][:4])
            print(f"  * {a['ip']:<18} | Risk: {a['risk_score']:>3} | Reqs: {a['requests']:>3} | Tactics: {cats}")

    print("\n" + "=" * 80)
    print(
        f"  SUMMARY: {report['critical_count']} CRITICAL | {report['high_count']} HIGH | "
        f"{report['medium_count']} MEDIUM | MITRE: {', '.join(report['mitre_tags']) or 'None'}"
    )
    print("=" * 80)


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    parser = argparse.ArgumentParser(
        description="Hunt SQLi, XSS, LFI, SSRF, evasion payloads, exfiltration spikes & webshell beacons in web logs."
    )
    parser.add_argument("target", nargs="?", help="Path to access.log, .gz archive, or directory of logs (or stdin)")
    parser.add_argument("--trust-proxy", action="store_true", help="Attribute client IP from X-Forwarded-For / CF-Connecting-IP")
    parser.add_argument("-w", "--window", type=int, default=60, help="Sliding time window in seconds (default: 60)")
    parser.add_argument("--scan-threshold", type=int, default=15, help="Unique 404/403 paths threshold for scanner burst (default: 15)")
    parser.add_argument("--export-blocklist", metavar="FILE", help="Write ready-to-apply IP blocklist to FILE")
    parser.add_argument(
        "--blocklist-format",
        choices=["nginx", "ufw", "iptables", "cloudflare"],
        default="nginx",
        help="Blocklist format for --export-blocklist (default: nginx)",
    )
    parser.add_argument("-o", "--output", help="Export full forensics report to .json, .sarif, or .md")
    parser.add_argument("--demo", action="store_true", help="Run built-in multi-format web attack forensics demo")
    args = parser.parse_args()

    if args.demo:
        lines = DEMO_WEBLOG.splitlines()
        source_label = "Built-In Hybrid Apache + JSON Incident Telemetry (--demo)"
    elif args.target:
        p = Path(args.target)
        if not p.exists():
            print(f"[!] Target not found: {p}", file=sys.stderr)
            return 1
        lines, loaded = read_log_sources(p)
        source_label = f"{p} ({len(loaded)} file(s))"
    elif not sys.stdin.isatty():
        lines = sys.stdin.read().splitlines()
        source_label = "stdin"
    else:
        parser.print_help()
        print("\nTip: Run with --demo or: python weblog_hunter.py /var/log/nginx/access.log")
        return 0

    events, fmt_counts = parse_log_stream(lines, trust_proxy=args.trust_proxy)
    analysis = analyze_web_events(events, window_sec=args.window, scan_threshold=args.scan_threshold)
    report = {
        "source": source_label,
        "formats": [f"{k}:{v}" for k, v in fmt_counts.most_common()],
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        **analysis,
    }

    print_report(report)

    if args.export_blocklist:
        bl = build_blocklist(report["top_attackers"], fmt=args.blocklist_format)
        Path(args.export_blocklist).write_text(bl, encoding="utf-8")
        print(f"[+] Exported {args.blocklist_format.upper()} blocklist to {args.export_blocklist}")

    if args.output:
        out = Path(args.output)
        sfx = out.suffix.lower()
        if sfx == ".md":
            out.write_text(export_markdown(report), encoding="utf-8")
        elif sfx == ".sarif":
            out.write_text(json.dumps(export_sarif(report), indent=2), encoding="utf-8")
        else:
            out.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"[+] Exported report to {out}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
