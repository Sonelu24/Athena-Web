#!/usr/bin/env python3
# Copyright (c) 2026 Alexandru Iosif Mocanu (Sonelu). All rights reserved.
"""
SSH & Auth Log Analyzer v3.0 (Blue Team - SOC & Intrusion Detection)
Detects brute-force bursts (sliding time-window analysis), password spraying / username
enumeration, chronological post-brute-force account compromise (fail_ts < success_ts),
and sudo privilege-escalation abuse across IPv4 & IPv6 in Linux OpenSSH (/var/log/auth.log,
rotated .gz archives, journalctl) and Windows Security Event Logs (Event ID 4625 & 4624),
with GeoIP/ASN attribution and JSON/CSV export.

MITRE ATT&CK: T1110.001 (Password Guessing), T1110.003 (Password Spraying),
              T1078 (Valid Accounts), T1548.003 (Sudo and Sudo Caching)
"""

import argparse
import csv
import gzip
import ipaddress
import json
import re
import sys
import urllib.request
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

# Dual-stack IPv4 + IPv6 OpenSSH & Sudo regexes
_TS_GROUP = r"(?P<ts>[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
_IP_GROUP = r"(?P<ip>[0-9a-fA-F.:]+)"

SSH_FAILED_RE = re.compile(
    rf"^{_TS_GROUP}?.*?Failed password for (?:invalid user )?(?P<user>\S+) from {_IP_GROUP}\b"
)
SSH_INVALID_ONLY_RE = re.compile(
    rf"^{_TS_GROUP}?.*?Invalid user (?P<user>\S+) from {_IP_GROUP}\b"
)
SSH_SUCCESS_RE = re.compile(
    rf"^{_TS_GROUP}?.*?Accepted (?:password|publickey|keyboard-interactive(?:/pam)?) for (?P<user>\S+) from {_IP_GROUP}\b"
)
SUDO_ABUSE_RE = re.compile(
    rf"^{_TS_GROUP}?.*?sudo(?:\[\d+\])?:\s+(?P<user>\S+)\s*:\s*(?P<reason>user NOT in sudoers|3 incorrect password attempts|command not allowed).*?(?:COMMAND=(?P<cmd>.+))?$",
    re.I,
)

# Windows Security Event Log (Event ID 4625 Failed Logon / 4624 Successful Logon - Key/Value & XML)
WIN_EID_RE = re.compile(r"(?:EventID[=:\s>\"']+|</?EventID>)(?P<eid>4625|4624)\b", re.IGNORECASE)
WIN_USER_RE = re.compile(
    r"(?:Account Name|TargetUserName)[\"=:\s>']+(?P<user>[A-Za-z0-9_.\-$]+)", re.IGNORECASE
)
WIN_IP_RE = re.compile(
    r"(?:Source Network Address|IpAddress)[\"=:\s>']+(?P<ip>[0-9a-fA-F.:]+)", re.IGNORECASE
)
ISO_TS_RE = re.compile(r"(?P<ts>\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)")
SYSLOG_TS_RE = re.compile(
    r"^(?P<mon>Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+(?P<day>\d{1,2})\s+(?P<h>\d{2}):(?P<m>\d{2}):(?P<s>\d{2})"
)
MONTH_MAP = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}

# Built-in hybrid Linux sshd (IPv4 + IPv6 + sudo) + Windows Event ID 4625/4624 sample log for --demo
DEMO_LOG = """\
Oct 15 10:01:01 prod-web01 sshd[1001]: Failed password for root from 203.0.113.45 port 50122 ssh2
Oct 15 10:01:03 prod-web01 sshd[1001]: Failed password for root from 203.0.113.45 port 50123 ssh2
Oct 15 10:01:05 prod-web01 sshd[1001]: Failed password for invalid user admin from 203.0.113.45 port 50124 ssh2
Oct 15 10:01:07 prod-web01 sshd[1001]: Failed password for invalid user test from 203.0.113.45 port 50125 ssh2
Oct 15 10:01:09 prod-web01 sshd[1001]: Failed password for invalid user oracle from 203.0.113.45 port 50126 ssh2
Oct 15 10:01:11 prod-web01 sshd[1001]: Failed password for root from 203.0.113.45 port 50127 ssh2
Oct 15 10:02:00 prod-web01 sshd[1002]: Failed password for alice from 192.168.1.20 port 40000 ssh2
Oct 15 10:02:10 prod-web01 sshd[1002]: Accepted password for alice from 192.168.1.20 port 40001 ssh2
Oct 15 10:05:00 prod-web01 sshd[1003]: Failed password for invalid user ubuntu from 198.51.100.7 port 60001 ssh2
Oct 15 10:05:02 prod-web01 sshd[1003]: Failed password for invalid user pi from 198.51.100.7 port 60002 ssh2
Oct 15 10:05:04 prod-web01 sshd[1003]: Failed password for invalid user git from 198.51.100.7 port 60003 ssh2
Oct 15 10:05:06 prod-web01 sshd[1003]: Failed password for invalid user deploy from 198.51.100.7 port 60004 ssh2
Oct 15 10:05:08 prod-web01 sshd[1003]: Failed password for bob from 198.51.100.7 port 60005 ssh2
Oct 15 10:05:10 prod-web01 sshd[1003]: Failed password for bob from 198.51.100.7 port 60006 ssh2
Oct 15 10:05:30 prod-web01 sshd[1003]: Accepted password for bob from 198.51.100.7 port 60007 ssh2
Oct 15 10:05:45 prod-web01 sudo: bob : user NOT in sudoers ; TTY=pts/0 ; PWD=/home/bob ; USER=root ; COMMAND=/bin/bash
2026-10-15T10:06:01+00:00 prod-web01 sshd[1010]: Failed password for root from 2001:db8:cafe::42 port 55001 ssh2
2026-10-15T10:06:03+00:00 prod-web01 sshd[1010]: Failed password for root from 2001:db8:cafe::42 port 55002 ssh2
2026-10-15T10:06:05+00:00 prod-web01 sshd[1010]: Failed password for root from 2001:db8:cafe::42 port 55003 ssh2
2026-10-15T10:06:07+00:00 prod-web01 sshd[1010]: Failed password for root from 2001:db8:cafe::42 port 55004 ssh2
2026-10-15T10:06:09+00:00 prod-web01 sshd[1010]: Failed password for root from 2001:db8:cafe::42 port 55005 ssh2
2026-10-15 10:08:10 WIN-DC01 Microsoft-Windows-Security-Auditing EventID=4625 TargetUserName=Administrator IpAddress=192.0.2.88 LogonType=10
2026-10-15 10:08:12 WIN-DC01 Microsoft-Windows-Security-Auditing EventID=4625 TargetUserName=svc_sql IpAddress=192.0.2.88 LogonType=10
2026-10-15 10:08:14 WIN-DC01 Microsoft-Windows-Security-Auditing EventID=4625 TargetUserName=svc_backup IpAddress=192.0.2.88 LogonType=10
2026-10-15 10:08:16 WIN-DC01 Microsoft-Windows-Security-Auditing EventID=4625 TargetUserName=adm_domain IpAddress=192.0.2.88 LogonType=10
2026-10-15 10:08:18 WIN-DC01 Microsoft-Windows-Security-Auditing EventID=4625 TargetUserName=Administrator IpAddress=192.0.2.88 LogonType=10
2026-10-15 10:08:22 WIN-DC01 Microsoft-Windows-Security-Auditing EventID=4624 TargetUserName=svc_backup IpAddress=192.0.2.88 LogonType=10
"""

OFFLINE_GEO_MAP = {
    "203.0.113.": "TEST-NET-3 (APNIC Doc Block / Simulated Hosting ASN)",
    "198.51.100.": "TEST-NET-2 (ARIN Doc Block / Simulated VPS ASN)",
    "192.0.2.": "TEST-NET-1 (IANA Doc Block / Simulated Botnet Node)",
    "2001:db8:": "RFC3849 IPv6 Doc Block / Simulated External ASN",
}


def _normalize_valid_ip(raw_ip: str) -> str | None:
    try:
        return str(ipaddress.ip_address(raw_ip.strip()))
    except ValueError:
        return None


def parse_timestamp(ts_str: str | None, default_year: int | None = None) -> float | None:
    """Converts syslog ('Oct 15 10:01:01') or ISO-8601 timestamps (with/without tz) into UTC epoch seconds."""
    if not ts_str:
        return None
    ts_str = ts_str.strip()
    if m := SYSLOG_TS_RE.match(ts_str):
        now = datetime.now(timezone.utc)
        yr = default_year or now.year
        mon = MONTH_MAP[m["mon"]]
        if default_year is None and mon > now.month + 1:
            yr -= 1
        dt = datetime(yr, mon, int(m["day"]), int(m["h"]), int(m["m"]), int(m["s"]), tzinfo=timezone.utc)
        return dt.timestamp()

    iso_clean = ts_str.replace("Z", "+00:00") if ts_str.endswith("Z") else ts_str
    try:
        dt = datetime.fromisoformat(iso_clean)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except ValueError:
        pass

    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(ts_str[:19], fmt).replace(tzinfo=timezone.utc).timestamp()
        except ValueError:
            continue
    return None


def max_burst_in_window(timestamps: list[float], window_seconds: int = 60) -> int:
    """Calculates the maximum number of failed logins within any sliding N-second window."""
    if not timestamps:
        return 0
    ordered = sorted(timestamps)
    best = 1
    left = 0
    for right in range(len(ordered)):
        while ordered[right] - ordered[left] > window_seconds:
            left += 1
        best = max(best, right - left + 1)
    return best


def resolve_geo_asn(ip: str, live_lookup: bool = False) -> str:
    """Returns network scope / GeoIP / ASN attribution for an IPv4 or IPv6 address."""
    for prefix, label in OFFLINE_GEO_MAP.items():
        if ip.lower().startswith(prefix):
            return label
    try:
        ip_obj = ipaddress.ip_address(ip)
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local:
            return "INTERNAL / RFC1918-ULA LAN"
    except ValueError:
        return "Unknown"

    if live_lookup:
        try:
            url = f"http://ip-api.com/json/{ip}?fields=status,countryCode,org,as"
            with urllib.request.urlopen(url, timeout=3.0) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                if data.get("status") == "success":
                    return f"{data.get('countryCode', '??')} - {data.get('as') or data.get('org', 'Unknown ASN')}"
        except Exception:
            pass
    return "External Public IPv6" if ":" in ip else "External Public IP"


def read_log_lines(path: Path) -> list[str]:
    """Reads plain, UTF-16, or rotated .gz auth logs (single file or directory of auth.log*)."""
    files: list[Path] = []
    if path.is_file():
        files = [path]
    elif path.is_dir():
        for p in sorted(path.rglob("*")):
            if p.is_file() and (p.suffix.lower() in (".log", ".gz", ".txt") or ".log." in p.name.lower()):
                files.append(p)
    lines: list[str] = []
    for f in files:
        if f.suffix.lower() == ".gz":
            with gzip.open(f, "rt", encoding="utf-8", errors="ignore") as gz:
                lines.extend(gz.readlines())
        else:
            raw_bytes = f.read_bytes()
            if raw_bytes.startswith((b"\xff\xfe", b"\xfe\xff")):
                lines.extend(raw_bytes.decode("utf-16", errors="ignore").splitlines())
            else:
                lines.extend(raw_bytes.decode("utf-8-sig", errors="ignore").splitlines())
    return lines


def parse_lines(lines: list[str]) -> dict:
    """Parses Linux sshd (IPv4/IPv6), sudo abuse, and Windows Event 4625/4624 lines."""
    failed: Counter = Counter()
    failed_users: dict[str, set[str]] = defaultdict(set)
    failed_times: dict[str, list[float]] = defaultdict(list)
    sources_by_ip: dict[str, set[str]] = defaultdict(set)
    successes: list[tuple[str, str, str, float | None, int]] = []
    sudo_alerts: list[dict] = []

    for idx, line in enumerate(lines, 1):
        eid_m = WIN_EID_RE.search(line)
        user_m = WIN_USER_RE.search(line)
        ip_m = WIN_IP_RE.search(line)
        if eid_m and user_m and ip_m:
            ip = _normalize_valid_ip(ip_m["ip"])
            if not ip:
                continue
            user, eid = user_m["user"], eid_m["eid"]
            sources_by_ip[ip].add(f"WinEvent:{eid}")
            ts_m = ISO_TS_RE.search(line)
            epoch = parse_timestamp(ts_m["ts"]) if ts_m else None
            if eid == "4625":
                failed[ip] += 1
                failed_users[ip].add(user)
                if epoch is not None:
                    failed_times[ip].append(epoch)
            else:
                successes.append((ip, user, "WinEvent:4624", epoch, idx))
        elif m := SSH_FAILED_RE.search(line):
            ip = _normalize_valid_ip(m["ip"])
            if not ip:
                continue
            user = m["user"]
            sources_by_ip[ip].add("Linux:sshd")
            failed[ip] += 1
            failed_users[ip].add(user)
            if (epoch := parse_timestamp(m["ts"])) is not None:
                failed_times[ip].append(epoch)
        elif m := SSH_INVALID_ONLY_RE.search(line):
            ip = _normalize_valid_ip(m["ip"])
            if not ip:
                continue
            user = m["user"]
            sources_by_ip[ip].add("Linux:sshd")
            failed[ip] += 1
            failed_users[ip].add(user)
            if (epoch := parse_timestamp(m["ts"])) is not None:
                failed_times[ip].append(epoch)
        elif m := SSH_SUCCESS_RE.search(line):
            ip = _normalize_valid_ip(m["ip"])
            if not ip:
                continue
            user = m["user"]
            sources_by_ip[ip].add("Linux:sshd")
            epoch = parse_timestamp(m["ts"])
            successes.append((ip, user, "Linux:sshd", epoch, idx))
        elif m := SUDO_ABUSE_RE.search(line):
            sudo_alerts.append({
                "user": m["user"],
                "reason": m["reason"].strip(),
                "command": (m["cmd"] or "").strip(),
                "ts": parse_timestamp(m["ts"]),
            })

    return {
        "failed": failed,
        "failed_users": failed_users,
        "failed_times": failed_times,
        "sources_by_ip": sources_by_ip,
        "successes": successes,
        "sudo_alerts": sudo_alerts,
    }


def detect_compromises(
    flagged_ip_set: set[str],
    failed_times: dict[str, list[float]],
    successes: list[tuple[str, str, str, float | None, int]],
) -> list[dict]:
    """Flags post-brute-force logins only when login occurred chronologically AFTER failures."""
    compromised = []
    for ip, user, src, succ_ts, _line_no in successes:
        if ip not in flagged_ip_set:
            continue
        f_times = failed_times.get(ip, [])
        if succ_ts is not None and f_times:
            if succ_ts < min(f_times):
                # Legitimate login preceded the failure burst -> do not false-positive
                continue
        compromised.append({"ip": ip, "user": user, "source": src})
    return compromised


def export_report(
    path: str,
    flagged_rows: list[dict],
    compromised: list[dict],
    sudo_alerts: list[dict],
    total_fails: int,
    window_sec: int,
) -> None:
    """Exports findings to JSON or CSV depending on file extension."""
    out_path = Path(path)
    if out_path.suffix.lower() == ".json":
        payload = {
            "total_failed_attempts": total_fails,
            "window_seconds": window_sec,
            "flagged_ips": flagged_rows,
            "compromised_logins": compromised,
            "sudo_alerts": sudo_alerts,
        }
        out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    else:
        with out_path.open("w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(
                f,
                fieldnames=[
                    "ip",
                    "failed_attempts",
                    "max_burst_in_window",
                    "attack_pattern",
                    "log_source",
                    "geo_asn",
                    "usernames_tried",
                    "later_success",
                ],
            )
            writer.writeheader()
            writer.writerows(flagged_rows)


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    parser = argparse.ArgumentParser(
        description="Detect IPv4/IPv6 SSH & Windows Event 4625 brute-force bursts, spraying, sudo abuse, and compromises."
    )
    parser.add_argument("logfile", nargs="?", help="Path to Linux auth.log, .gz archive, directory, or Windows Event log")
    parser.add_argument("-t", "--threshold", type=int, default=5, help="Failed attempts threshold (default: 5)")
    parser.add_argument(
        "-w", "--window", type=int, default=60, help="Sliding time-window in seconds for burst detection (default: 60)"
    )
    parser.add_argument("--geoip", action="store_true", help="Enable live GeoIP / ASN lookup for public IPs")
    parser.add_argument("-o", "--output", help="Export report to .json or .csv")
    parser.add_argument("--demo", action="store_true", help="Run built-in Linux sshd (IPv4/v6 + sudo) + Windows 4625/4624 demo")
    args = parser.parse_args()

    if args.demo:
        source = "Built-in Hybrid Demo Log (Linux sshd IPv4/v6 + sudo + Windows Event 4625/4624)"
        lines = DEMO_LOG.splitlines()
    elif args.logfile:
        source = args.logfile
        try:
            p = Path(args.logfile)
            if not p.exists():
                raise FileNotFoundError(f"File not found: {p}")
            lines = read_log_lines(p)
        except OSError as e:
            print(f"[!] Could not read {args.logfile}: {e}", file=sys.stderr)
            return 1
    else:
        parser.print_help()
        print("\nTip: Run with --demo to test with built-in Linux sshd & Windows 4625 logs!")
        return 0

    telemetry = parse_lines(lines)
    failed = telemetry["failed"]
    failed_users = telemetry["failed_users"]
    failed_times = telemetry["failed_times"]
    sources_by_ip = telemetry["sources_by_ip"]
    successes = telemetry["successes"]
    sudo_alerts = telemetry["sudo_alerts"]

    flagged_rows = []
    for ip, count in sorted(failed.items(), key=lambda x: -x[1]):
        burst = max_burst_in_window(failed_times[ip], args.window) if failed_times[ip] else count
        if burst >= args.threshold:
            users_sorted = sorted(failed_users[ip])
            tactic = "T1110.003 Password Spray" if len(users_sorted) >= 4 else "T1110.001 Brute Force"
            flagged_rows.append({
                "ip": ip,
                "failed_attempts": count,
                "max_burst_in_window": burst,
                "attack_pattern": tactic,
                "log_source": "/".join(sorted(sources_by_ip[ip])),
                "geo_asn": resolve_geo_asn(ip, live_lookup=args.geoip),
                "usernames_tried": ", ".join(users_sorted),
                "later_success": False,
            })

    flagged_ip_set = {r["ip"] for r in flagged_rows}
    compromised = detect_compromises(flagged_ip_set, failed_times, successes)
    comp_ips = {c["ip"] for c in compromised}
    for r in flagged_rows:
        r["later_success"] = r["ip"] in comp_ips

    print(f"[*] Telemetry Source : {source}")
    print(f"[*] Detection Rules  : Threshold >= {args.threshold} fails  |  Burst Window: {args.window}s")
    print(
        f"[*] Summary          : {sum(failed.values())} failed logins across {len(failed)} IP(s) "
        f"-> {len(flagged_rows)} flagged"
    )
    print("=" * 78)

    if flagged_rows:
        print(f"\n[Flagged Brute-Force & Password-Spraying Sources ({len(flagged_rows)})]")
        for r in flagged_rows:
            print(
                f"  * {r['ip']:<18} | Fails: {r['failed_attempts']:>2} (Peak {r['max_burst_in_window']}/{args.window}s) "
                f"| [{r['log_source']}] | {r['attack_pattern']}"
            )
            print(f"      |- Attribution : {r['geo_asn']}")
            print(f"      `- Accounts    : {r['usernames_tried']}")
    else:
        print("\n[+] No source IPs exceeded the failure or burst threshold.")

    if compromised:
        print(f"\n[CRITICAL ALERT: Post-Brute-Force Account Compromise ({len(compromised)}) - MITRE T1078]")
        for c in compromised:
            print(f"  * [COMPROMISED] Account '{c['user']}' logged in from flagged IP {c['ip']} ({c['source']})")

    if sudo_alerts:
        print(f"\n[HIGH ALERT: Sudo Privilege Escalation Anomalies ({len(sudo_alerts)}) - MITRE T1548.003]")
        for sa in sudo_alerts[:10]:
            cmd_txt = f" | CMD: {sa['command']}" if sa["command"] else ""
            print(f"  * [HIGH] User '{sa['user']}': {sa['reason']}{cmd_txt}")

    print("\n" + "=" * 78)

    if args.output:
        export_report(args.output, flagged_rows, compromised, sudo_alerts, sum(failed.values()), args.window)
        print(f"[+] Report exported to {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
