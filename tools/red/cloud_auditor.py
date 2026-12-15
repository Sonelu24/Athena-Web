#!/usr/bin/env python3
# Copyright (c) 2026 Alexandru Iosif Mocanu (Sonelu). All rights reserved.
"""
Cloud Bucket & Public Storage Exposure Auditor v2.0 (Red Team - Cloud Attack Surface & Misconfiguration Audit)

Combines five read-only cloud storage posture auditing engines in one tool:
  1. Multi-Cloud Storage Exposure Probing (4 Major Providers):
     Audits AWS S3, Google Cloud Storage (GCP), Microsoft Azure Blob Storage, and
     DigitalOcean Spaces via lightweight HTTP metadata requests (zero cloud CLI/SDK needed).
  2. Smart Keyword Permutation Engine:
     Generates RFC-compliant corporate storage name permutations (e.g. -backups, -dev,
     -staging, -prod, -logs, -assets, -data, -internal, -terraform) or loads custom wordlists (-i).
  3. Live XML Directory Listing Parser & Sensitive Artifact Flagger:
     Parses public XML listings (ListBucketResult / EnumerationResults) via ElementTree to
     tally exposed objects/bytes and flag high-risk filenames (.env, .sql, terraform.tfstate,
     .pem, .key, backups, logs, PII) without downloading object payloads.
  4. Webpage Cloud Asset Extractor (--from-url):
     Extracts referenced S3, GCP, Azure Blob, and DigitalOcean storage URLs directly from
     a target webpage's HTML/JS source and audits their public exposure posture.
  5. Concurrent Worker Pool & Reporting (-t, -o):
     Multi-threaded scanning via ThreadPoolExecutor with JSON (.json) and Markdown (.md)
     assessment reports and provider-specific remediation guidance.

MITRE ATT&CK: T1530 (Data from Cloud Storage Object),
              T1580 (Cloud Infrastructure Discovery),
              T1526 (Cloud Service Discovery)
OWASP Top 10: A01:2021 (Broken Access Control), A05:2021 (Security Misconfiguration)

For education and authorized security testing only. Uses only the Python standard library.
"""

import argparse
import json
import re
import ssl
import sys
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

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
           [ Cloud Bucket & Public Storage Exposure Auditor v2.0 ]
"""

USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Athena-Cloud-Auditor/2.0"

DEFAULT_SUFFIXES = [
    "",
    "backup",
    "backups",
    "dev",
    "staging",
    "prod",
    "logs",
    "assets",
    "static",
    "media",
    "data",
    "internal",
    "public",
    "uploads",
    "files",
    "db",
    "archive",
    "terraform",
]

AZURE_COMMON_CONTAINERS = [
    "public",
    "assets",
    "backups",
    "files",
    "web",
    "data",
    "logs",
]

DO_DEFAULT_REGIONS = ("nyc3", "fra1")

# High-risk filename patterns for read-only metadata flagging
SENSITIVE_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("Environment Secrets", re.compile(r"(?:^|/)\.env(?:\.[a-z0-9_\-]+)?$", re.I)),
    ("Terraform State", re.compile(r"terraform\.tfstate(?:\.backup)?$", re.I)),
    ("Private Key / Cert", re.compile(r"(?:id_rsa|id_ed25519|\.(?:pem|key|p12|pfx|jks|kdbx))$", re.I)),
    ("Database Dump", re.compile(r"\.(?:sql|sqlite|sqlite3|db|dump|mdb)(?:\.(?:gz|zip|bz2))?$", re.I)),
    ("Backup Archive", re.compile(r"(?:backup|dump|export|snapshot).*\.(?:zip|tar|tar\.gz|tgz|7z|rar|bak)$|\.(?:bak|old)$", re.I)),
    ("Config / Credentials", re.compile(r"(?:credentials|secrets?|wp-config\.php|appsettings\.json|config\.(?:json|ya?ml|ini|php)|\.htpasswd|\.npmrc|\.pypirc)$", re.I)),
    ("PII / Financial Data", re.compile(r"(?:users?|customers?|clients?|employees?|payroll|invoices?|billing|passwords?).*\.(?:csv|xlsx?|json|xml|txt|pdf)$", re.I)),
    ("Server / Auth Logs", re.compile(r"(?:auth|access|error|audit|debug).*\.log(?:\.\d+)?$", re.I)),
]

PROVIDER_REMEDIATION = {
    "AWS S3": "Enable S3 Block Public Access (account & bucket level), remove Principal '*' bucket policies, and disable legacy ACLs.",
    "GCP Storage": "Enable Uniform Bucket-Level Access and remove 'allUsers' and 'allAuthenticatedUsers' IAM bindings.",
    "Azure Blob": "Set 'Allow Blob public access' to Disabled on the Storage Account and switch container access level to Private.",
    "DigitalOcean Spaces": "Disable CDN/file listing on the Space and switch bucket permissions from Public to Restricted.",
}

# Regexes for --from-url passive extraction
URL_S3_RE = re.compile(
    r"https?://([a-z0-9][a-z0-9.\-]{1,61}[a-z0-9])\.s3(?:[.\-][a-z0-9\-]+)?\.amazonaws\.com",
    re.I,
)
URL_S3_PATH_RE = re.compile(
    r"https?://s3(?:[.\-][a-z0-9\-]+)?\.amazonaws\.com/([a-z0-9][a-z0-9.\-]{1,61}[a-z0-9])",
    re.I,
)
URL_GCP_RE = re.compile(
    r"https?://(?:storage\.googleapis\.com/([a-z0-9][a-z0-9._\-]{1,61}[a-z0-9])|([a-z0-9][a-z0-9.\-]{1,61}[a-z0-9])\.storage\.googleapis\.com)",
    re.I,
)
URL_AZURE_RE = re.compile(
    r"https?://([a-z0-9]{3,24})\.blob\.core\.windows\.net/([a-z0-9][a-z0-9\-]{1,61}[a-z0-9])",
    re.I,
)
URL_DO_RE = re.compile(
    r"https?://([a-z0-9][a-z0-9\-]{1,61}[a-z0-9])\.([a-z0-9]+)\.digitaloceanspaces\.com",
    re.I,
)


# ---------------------------------------------------------------------------
# 1. Normalization & Permutation Helpers
# ---------------------------------------------------------------------------
def sanitize_bucket_name(raw: str, allow_dots: bool = False) -> str:
    """Normalizes a candidate name into a valid lowercase bucket identifier."""
    clean = raw.strip().lower()
    if "://" in clean:
        clean = urlparse(clean).hostname or clean
    allowed = r"[^a-z0-9.\-]" if allow_dots else r"[^a-z0-9\-]"
    clean = re.sub(allowed, "-", clean)
    clean = re.sub(r"-{2,}", "-", clean).strip("-.")
    return clean[:63]


def sanitize_azure_account(raw: str) -> str:
    """Azure storage account names must be 3-24 lowercase alphanumeric characters only."""
    clean = re.sub(r"[^a-z0-9]", "", raw.strip().lower())
    return clean[:24]


def format_bytes(size: int) -> str:
    """Formats byte counts into compact human-readable units."""
    val = float(max(0, size))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if val < 1024.0 or unit == "TB":
            return f"{val:.1f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024.0
    return f"{size} B"


def generate_permutations(keyword: str, exact: bool = False, custom_words: list[str] | None = None) -> list[str]:
    """Generates RFC-compliant lowercase bucket candidate names from a brand/keyword."""
    base = sanitize_bucket_name(keyword)
    if not base or len(base) < 3:
        return []
    if exact:
        return [base]

    suffixes = custom_words if custom_words is not None else DEFAULT_SUFFIXES
    candidates: list[str] = []
    seen: set[str] = set()

    for suf in suffixes:
        s_clean = sanitize_bucket_name(suf)
        cand = base if not s_clean else f"{base}-{s_clean}"
        cand = cand[:63].strip("-")
        if len(cand) >= 3 and cand not in seen:
            seen.add(cand)
            candidates.append(cand)
    return candidates


# ---------------------------------------------------------------------------
# 2. XML Listing Parser & Sensitive Artifact Flagger
# ---------------------------------------------------------------------------
def classify_sensitive_key(key: str) -> str | None:
    """Returns the risk category if an object key matches a sensitive filename pattern."""
    for label, pattern in SENSITIVE_PATTERNS:
        if pattern.search(key):
            return label
    return None


def parse_xml_listing(xml_bytes: bytes, provider: str) -> dict:
    """
    Parses AWS S3 / GCP / DO ListBucketResult XML or Azure EnumerationResults XML.
    Returns object count, total bytes, sample keys, and flagged sensitive files.
    """
    objects: list[tuple[str, int]] = []
    is_truncated = False

    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError:
        return {
            "is_xml_listing": False,
            "object_count": 0,
            "total_bytes": 0,
            "is_truncated": False,
            "sensitive_files": [],
            "sample_files": [],
        }

    root_tag = root.tag.rsplit("}", 1)[-1].lower()
    if root_tag not in ("listbucketresult", "enumerationresults"):
        return {
            "is_xml_listing": False,
            "object_count": 0,
            "total_bytes": 0,
            "is_truncated": False,
            "sensitive_files": [],
            "sample_files": [],
        }

    # S3 / GCP / DigitalOcean XML structure
    if root_tag == "listbucketresult":
        for elem in root:
            tag = elem.tag.rsplit("}", 1)[-1]
            if tag == "IsTruncated" and (elem.text or "").strip().lower() == "true":
                is_truncated = True
            elif tag == "Contents":
                key = ""
                size = 0
                for child in elem:
                    ctag = child.tag.rsplit("}", 1)[-1]
                    if ctag == "Key" and child.text:
                        key = child.text.strip()
                    elif ctag == "Size" and child.text and child.text.strip().isdigit():
                        size = int(child.text.strip())
                if key:
                    objects.append((key, size))

    # Azure Blob XML structure (<EnumerationResults><Blobs><Blob><Name>...)
    elif root_tag == "enumerationresults":
        for blob in root.iter():
            if blob.tag.rsplit("}", 1)[-1] == "Blob":
                name = ""
                size = 0
                for child in blob:
                    ctag = child.tag.rsplit("}", 1)[-1]
                    if ctag == "Name" and child.text:
                        name = child.text.strip()
                    elif ctag == "Properties":
                        for prop in child:
                            if prop.tag.rsplit("}", 1)[-1] == "Content-Length" and prop.text and prop.text.strip().isdigit():
                                size = int(prop.text.strip())
                if name:
                    objects.append((name, size))
        for nm in root.iter():
            if nm.tag.rsplit("}", 1)[-1] == "NextMarker" and (nm.text or "").strip():
                is_truncated = True

    total_bytes = sum(sz for _, sz in objects)
    sensitive: list[dict] = []
    for key, sz in objects:
        cat = classify_sensitive_key(key)
        if cat:
            sensitive.append({"key": key, "size": sz, "category": cat})

    return {
        "is_xml_listing": True,
        "object_count": len(objects),
        "total_bytes": total_bytes,
        "is_truncated": is_truncated,
        "sensitive_files": sensitive[:10],
        "sample_files": [k for k, _ in objects[:5]],
    }


# ---------------------------------------------------------------------------
# 3. Read-Only Multi-Cloud HTTP Probing Engine
# ---------------------------------------------------------------------------
def _http_get_metadata(url: str, timeout: float = 4.0) -> tuple[int | None, bytes, dict]:
    """Performs a bounded read-only HTTP GET request (max 256 KB XML metadata)."""
    ctx = ssl.create_default_context()
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "application/xml,text/xml,*/*;q=0.8",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            body = resp.read(262144)
            return resp.status, body, dict(resp.headers.items())
    except urllib.error.HTTPError as he:
        try:
            body = he.read(65536)
        except Exception:
            body = b""
        return he.code, body, dict(he.headers.items()) if he.headers else {}
    except Exception:
        return None, b"", {}


def _evaluate_probe(
    provider: str,
    target_name: str,
    endpoint_url: str,
    status_code: int | None,
    body: bytes,
) -> dict:
    """Evaluates an HTTP response into a normalized cloud exposure finding."""
    remediation = PROVIDER_REMEDIATION.get(provider, "Restrict public access on this storage container.")
    body_text = body[:4096].decode("utf-8", errors="replace")

    if status_code == 200:
        parsed = parse_xml_listing(body, provider)
        if parsed["is_xml_listing"]:
            has_sensitive = len(parsed["sensitive_files"]) > 0
            severity = "CRITICAL" if has_sensitive else "HIGH"
            obj_label = f"{parsed['object_count']}{'+' if parsed['is_truncated'] else ''}"
            return {
                "provider": provider,
                "bucket": target_name,
                "url": endpoint_url,
                "http_status": 200,
                "status": "PUBLIC_LISTING",
                "severity": severity,
                "object_count": parsed["object_count"],
                "is_truncated": parsed["is_truncated"],
                "total_bytes": parsed["total_bytes"],
                "sensitive_files": parsed["sensitive_files"],
                "sample_files": parsed["sample_files"],
                "detail": f"Public XML listing enabled ({obj_label} objects, {format_bytes(parsed['total_bytes'])})",
                "remediation": remediation,
            }
        # HTTP 200 HTML/JSON (e.g. static website hosting enabled)
        return {
            "provider": provider,
            "bucket": target_name,
            "url": endpoint_url,
            "http_status": 200,
            "status": "PUBLIC_WEB",
            "severity": "MEDIUM",
            "object_count": 0,
            "is_truncated": False,
            "total_bytes": len(body),
            "sensitive_files": [],
            "sample_files": [],
            "detail": "Bucket responds HTTP 200 (public static website / non-XML response)",
            "remediation": "Verify whether public read access is intentional for this asset.",
        }

    if status_code in (401, 403):
        return {
            "provider": provider,
            "bucket": target_name,
            "url": endpoint_url,
            "http_status": status_code,
            "status": "PRIVATE_EXISTS",
            "severity": "INFO",
            "object_count": 0,
            "is_truncated": False,
            "total_bytes": 0,
            "sensitive_files": [],
            "sample_files": [],
            "detail": f"Bucket exists and enforces access control (HTTP {status_code} AccessDenied)",
            "remediation": "None required (verify IAM policies remain least-privilege).",
        }

    if status_code in (301, 307):
        return {
            "provider": provider,
            "bucket": target_name,
            "url": endpoint_url,
            "http_status": status_code,
            "status": "PRIVATE_EXISTS",
            "severity": "INFO",
            "object_count": 0,
            "is_truncated": False,
            "total_bytes": 0,
            "sensitive_files": [],
            "sample_files": [],
            "detail": f"Bucket exists in alternate region (HTTP {status_code} Redirect)",
            "remediation": "Audit regional endpoint directly if authorized.",
        }

    if status_code == 404 or "NoSuchBucket" in body_text or "ContainerNotFound" in body_text:
        return {
            "provider": provider,
            "bucket": target_name,
            "url": endpoint_url,
            "http_status": status_code or 404,
            "status": "NOT_FOUND",
            "severity": "NONE",
            "object_count": 0,
            "is_truncated": False,
            "total_bytes": 0,
            "sensitive_files": [],
            "sample_files": [],
            "detail": "Bucket does not exist (HTTP 404)",
            "remediation": "None required.",
        }

    return {
        "provider": provider,
        "bucket": target_name,
        "url": endpoint_url,
        "http_status": status_code,
        "status": "UNREACHABLE",
        "severity": "NONE",
        "object_count": 0,
        "is_truncated": False,
        "total_bytes": 0,
        "sensitive_files": [],
        "sample_files": [],
        "detail": f"No response / unreachable (HTTP {status_code or 'ERR'})",
        "remediation": "None required.",
    }


def probe_s3(bucket: str, timeout: float = 4.0) -> dict:
    url = f"https://{bucket}.s3.amazonaws.com/?list-type=2&max-keys=100"
    code, body, _ = _http_get_metadata(url, timeout=timeout)
    return _evaluate_probe("AWS S3", bucket, f"https://{bucket}.s3.amazonaws.com", code, body)


def probe_gcp(bucket: str, timeout: float = 4.0) -> dict:
    url = f"https://storage.googleapis.com/{bucket}?max-keys=100"
    code, body, _ = _http_get_metadata(url, timeout=timeout)
    return _evaluate_probe("GCP Storage", bucket, f"https://storage.googleapis.com/{bucket}", code, body)


def probe_azure(account: str, container: str, timeout: float = 4.0) -> dict:
    url = f"https://{account}.blob.core.windows.net/{container}?restype=container&comp=list&maxresults=100"
    code, body, _ = _http_get_metadata(url, timeout=timeout)
    return _evaluate_probe(
        "Azure Blob",
        f"{account}/{container}",
        f"https://{account}.blob.core.windows.net/{container}",
        code,
        body,
    )


def probe_do(bucket: str, region: str = "nyc3", timeout: float = 4.0) -> dict:
    url = f"https://{bucket}.{region}.digitaloceanspaces.com/?max-keys=100"
    code, body, _ = _http_get_metadata(url, timeout=timeout)
    return _evaluate_probe(
        "DigitalOcean Spaces",
        f"{bucket} ({region})",
        f"https://{bucket}.{region}.digitaloceanspaces.com",
        code,
        body,
    )


# ---------------------------------------------------------------------------
# 4. Passive Webpage Cloud Bucket URL Extractor (--from-url)
# ---------------------------------------------------------------------------
def extract_buckets_from_url(target_url: str, timeout: float = 5.0) -> list[tuple[str, str, str]]:
    """
    Fetches a webpage and extracts referenced AWS S3, GCP, Azure Blob, and DO Spaces
    endpoints as (provider_code, bucket_or_account, extra_param) tuples.
    """
    url = target_url if "://" in target_url else f"https://{target_url}"
    code, body, _ = _http_get_metadata(url, timeout=timeout)
    if not body:
        return []
    text = body.decode("utf-8", errors="replace")

    found: list[tuple[str, str, str]] = []
    seen: set[tuple[str, str, str]] = set()

    def _add(p: str, b: str, ex: str = "") -> None:
        item = (p, b.lower(), ex.lower())
        if item not in seen:
            seen.add(item)
            found.append(item)

    for m in URL_S3_RE.findall(text):
        _add("s3", m)
    for m in URL_S3_PATH_RE.findall(text):
        _add("s3", m)
    for m1, m2 in URL_GCP_RE.findall(text):
        _add("gcp", m1 or m2)
    for acct, cont in URL_AZURE_RE.findall(text):
        _add("azure", acct, cont)
    for bkt, reg in URL_DO_RE.findall(text):
        _add("do", bkt, reg)

    return found


# ---------------------------------------------------------------------------
# 5. Built-In Deterministic --demo Mode
# ---------------------------------------------------------------------------
def build_demo_report() -> dict:
    """Returns a realistic, 100% offline corporate cloud storage exposure audit for --demo."""
    findings = [
        {
            "provider": "AWS S3",
            "bucket": "example-corp-backups",
            "url": "https://example-corp-backups.s3.amazonaws.com",
            "http_status": 200,
            "status": "PUBLIC_LISTING",
            "severity": "CRITICAL",
            "object_count": 42,
            "is_truncated": False,
            "total_bytes": 193462272,
            "sensitive_files": [
                {"key": "db/prod_users_dump.sql.gz", "size": 148201472, "category": "Database Dump"},
                {"key": "deploy/.env.production", "size": 2140, "category": "Environment Secrets"},
                {"key": "infra/terraform.tfstate", "size": 84210, "category": "Terraform State"},
            ],
            "sample_files": ["db/prod_users_dump.sql.gz", "deploy/.env.production", "infra/terraform.tfstate"],
            "detail": "Public XML listing enabled (42 objects, 184.5 MB)",
            "remediation": PROVIDER_REMEDIATION["AWS S3"],
        },
        {
            "provider": "GCP Storage",
            "bucket": "example-corp-logs",
            "url": "https://storage.googleapis.com/example-corp-logs",
            "http_status": 200,
            "status": "PUBLIC_LISTING",
            "severity": "CRITICAL",
            "object_count": 19,
            "is_truncated": False,
            "total_bytes": 12897484,
            "sensitive_files": [
                {"key": "2026-11/auth-access-2026.log", "size": 6214000, "category": "Server / Auth Logs"},
            ],
            "sample_files": ["2026-11/auth-access-2026.log", "2026-11/nginx-edge.log"],
            "detail": "Public XML listing enabled (19 objects, 12.3 MB)",
            "remediation": PROVIDER_REMEDIATION["GCP Storage"],
        },
        {
            "provider": "Azure Blob",
            "bucket": "examplecorp/assets",
            "url": "https://examplecorp.blob.core.windows.net/assets",
            "http_status": 200,
            "status": "PUBLIC_LISTING",
            "severity": "HIGH",
            "object_count": 8,
            "is_truncated": False,
            "total_bytes": 4299161,
            "sensitive_files": [],
            "sample_files": ["brochure_2026.pdf", "internal_roadmap_q4.pdf", "logo_pack.zip"],
            "detail": "Public XML listing enabled (8 objects, 4.1 MB)",
            "remediation": PROVIDER_REMEDIATION["Azure Blob"],
        },
        {
            "provider": "AWS S3",
            "bucket": "example-corp-prod",
            "url": "https://example-corp-prod.s3.amazonaws.com",
            "http_status": 403,
            "status": "PRIVATE_EXISTS",
            "severity": "INFO",
            "object_count": 0,
            "is_truncated": False,
            "total_bytes": 0,
            "sensitive_files": [],
            "sample_files": [],
            "detail": "Bucket exists and enforces access control (HTTP 403 AccessDenied)",
            "remediation": "None required (verify IAM policies remain least-privilege).",
        },
        {
            "provider": "DigitalOcean Spaces",
            "bucket": "example-corp-media (nyc3)",
            "url": "https://example-corp-media.nyc3.digitaloceanspaces.com",
            "http_status": 403,
            "status": "PRIVATE_EXISTS",
            "severity": "INFO",
            "object_count": 0,
            "is_truncated": False,
            "total_bytes": 0,
            "sensitive_files": [],
            "sample_files": [],
            "detail": "Bucket exists and enforces access control (HTTP 403 AccessDenied)",
            "remediation": "None required (verify IAM policies remain least-privilege).",
        },
    ]

    return {
        "target_scope": "example-corp (Simulated Multi-Cloud Perimeter)",
        "providers": ["AWS S3", "GCP Storage", "Azure Blob", "DigitalOcean Spaces"],
        "probed_count": 54,
        "public_count": 3,
        "private_count": 2,
        "sensitive_artifact_count": 4,
        "findings": findings,
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
    }


# ---------------------------------------------------------------------------
# 6. Console Output & Report Exporters
# ---------------------------------------------------------------------------
def print_report(report: dict) -> None:
    """Prints a compact, single-screen Cloud Bucket Exposure Audit report."""
    print(f"[*] Target Scope : {report['target_scope']}")
    print(f"[*] Providers    : {', '.join(report['providers'])}  |  Endpoints Probed: {report['probed_count']}")
    print("=" * 80)

    exposed = [f for f in report["findings"] if f["status"] in ("PUBLIC_LISTING", "PUBLIC_WEB")]
    private = [f for f in report["findings"] if f["status"] == "PRIVATE_EXISTS"]

    print(f"\n[🚨 Exposed Public Cloud Storage ({len(exposed)} Found)]")
    if not exposed:
        print("  ✅ No publicly listable or exposed cloud buckets detected in this scope.")
    else:
        for f in exposed:
            badge = f"[{f['severity']}]"
            print(f"  • {badge:<10} {f['provider']:<19} {f['url']}")
            print(f"               ├─ Exposure : {f['detail']}")
            if f["sensitive_files"]:
                sens_str = ", ".join(f"{s['key']} ({s['category']})" for s in f["sensitive_files"][:3])
                extra = f" (+{len(f['sensitive_files']) - 3} more)" if len(f["sensitive_files"]) > 3 else ""
                print(f"               ├─ Flagged  : {sens_str}{extra}")
            elif f["sample_files"]:
                print(f"               ├─ Sample   : {', '.join(f['sample_files'][:3])}")
            print(f"               └─ Fix      : {f['remediation']}")

    if private:
        print(f"\n[🔒 Existing Private Buckets Confirmed ({len(private)} Locked - HTTP 403)]")
        for f in private[:6]:
            print(f"  • [PRIVATE]  {f['provider']:<19} {f['url']}  (HTTP {f['http_status']})")
        if len(private) > 6:
            print(f"  • ... (+{len(private) - 6} additional locked private buckets)")

    if exposed:
        verdict = "CRITICAL - PUBLIC CLOUD EXPOSURE DETECTED" if any(e["severity"] == "CRITICAL" for e in exposed) else "HIGH - PUBLIC BUCKET LISTING OPEN"
    else:
        verdict = "CLEAN - NO PUBLIC BUCKETS EXPOSED"

    print("\n" + "=" * 80)
    print(
        f"[!] SUMMARY : {report['public_count']} Public | {report['private_count']} Private (403) | "
        f"{report['sensitive_artifact_count']} Flagged Files | Verdict: {verdict}"
    )
    print("=" * 80)


def export_markdown(report: dict) -> str:
    """Generates a Markdown cloud security assessment report."""
    lines = [
        "# 🔴 Cloud Bucket & Public Storage Exposure Report",
        "",
        f"- **Target Scope:** `{report['target_scope']}`",
        f"- **Providers Audited:** `{', '.join(report['providers'])}`",
        f"- **Endpoints Probed:** `{report['probed_count']}`",
        f"- **Timestamp:** `{report['timestamp']}`",
        f"- **Public Exposures:** `{report['public_count']}` (`{report['sensitive_artifact_count']}` sensitive files flagged)",
        "",
        "## Discovered Cloud Storage Endpoints",
        "",
        "| Severity | Provider | Endpoint URL | Status | Details |",
        "|---|---|---|---|---|",
    ]
    for f in report["findings"]:
        if f["status"] == "NOT_FOUND":
            continue
        lines.append(
            f"| **{f['severity']}** | {f['provider']} | `{f['url']}` | `{f['status']}` | {f['detail']} |"
        )
    exposed = [f for f in report["findings"] if f["sensitive_files"]]
    if exposed:
        lines.extend(["", "## Flagged Sensitive Artifacts (Metadata Only)", ""])
        for f in exposed:
            lines.append(f"### `{f['url']}` ({f['provider']})")
            for s in f["sensitive_files"]:
                lines.append(f"- `{s['key']}` - **{s['category']}** ({format_bytes(s['size'])})")
            lines.append(f"- **Remediation:** {f['remediation']}")
            lines.append("")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# 7. CLI Entry Point
# ---------------------------------------------------------------------------
def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    parser = argparse.ArgumentParser(
        description="Cloud Bucket & Public Storage Exposure Auditor v2.0 (AWS S3, GCP, Azure Blob, DO Spaces)"
    )
    parser.add_argument("target", nargs="?", help="Brand/company keyword, exact bucket name, or URL (with --from-url)")
    parser.add_argument("-i", "--input", help="File containing bucket names or custom suffixes (one per line)")
    parser.add_argument(
        "-p", "--providers", default="s3,gcp,azure",
        help="Comma-separated providers: s3,gcp,azure,do (default: s3,gcp,azure)",
    )
    parser.add_argument("--exact", action="store_true", help="Check only the exact target name without permutations")
    parser.add_argument("--from-url", action="store_true", help="Extract & audit cloud bucket links from a webpage URL")
    parser.add_argument("-t", "--threads", type=int, default=20, help="Concurrent worker threads (default: 20)")
    parser.add_argument("--timeout", type=float, default=4.0, help="HTTP timeout in seconds (default: 4.0)")
    parser.add_argument("-o", "--output", help="Export report to JSON (.json) or Markdown (.md)")
    parser.add_argument("--demo", action="store_true", help="Run built-in offline multi-cloud exposure demonstration")
    args = parser.parse_args()

    if args.demo:
        report = build_demo_report()
        print_report(report)
        if args.output:
            out_path = Path(args.output)
            if out_path.suffix.lower() == ".md":
                out_path.write_text(export_markdown(report), encoding="utf-8")
            else:
                out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
            print(f"[+] Exported cloud audit report to {out_path}")
        return

    if not args.target and not args.input:
        parser.print_help()
        print("\n💡 Tip: Run with --demo or audit a keyword: python cloud_auditor.py example-corp -p s3,gcp,azure")
        sys.exit(0)

    provider_codes = [p.strip().lower() for p in args.providers.split(",") if p.strip()]
    provider_label_map = {
        "s3": "AWS S3",
        "gcp": "GCP Storage",
        "azure": "Azure Blob",
        "do": "DigitalOcean Spaces",
    }
    valid_providers = [p for p in provider_codes if p in provider_label_map] or ["s3", "gcp", "azure"]

    # Build probe jobs as (provider_code, target_name, extra)
    jobs: list[tuple[str, str, str]] = []
    scope_label = ""

    if args.from_url and args.target:
        scope_label = f"Web Extraction ({args.target})"
        jobs = extract_buckets_from_url(args.target, timeout=args.timeout + 1.0)
        if not jobs:
            print(f"[*] Target URL : {args.target}")
            print("[*] No cloud storage URLs (S3 / GCP / Azure / DO Spaces) found in page source.")
            return
        used_providers = sorted({provider_label_map[j[0]] for j in jobs})
    else:
        custom_list: list[str] | None = None
        if args.input:
            in_path = Path(args.input)
            if not in_path.is_file():
                print(f"[!] Input file not found: {in_path}", file=sys.stderr)
                sys.exit(1)
            custom_list = [
                line.strip()
                for line in in_path.read_text(encoding="utf-8-sig", errors="ignore").splitlines()
                if line.strip() and not line.strip().startswith("#")
            ]

        if args.target and custom_list is not None:
            candidates = generate_permutations(args.target, exact=False, custom_words=custom_list)
            scope_label = f"{args.target} + {Path(args.input).name}"
        elif custom_list is not None:
            candidates = [sanitize_bucket_name(c) for c in custom_list if len(sanitize_bucket_name(c)) >= 3]
            scope_label = f"{Path(args.input).name} ({len(candidates)} names)"
        else:
            candidates = generate_permutations(args.target, exact=args.exact)
            scope_label = f"{args.target} ({'exact' if args.exact else f'{len(candidates)} permutations'})"

        for cand in candidates:
            if "s3" in valid_providers:
                jobs.append(("s3", cand, ""))
            if "gcp" in valid_providers:
                jobs.append(("gcp", cand, ""))
            if "do" in valid_providers:
                for reg in DO_DEFAULT_REGIONS:
                    jobs.append(("do", cand, reg))

        if "azure" in valid_providers and candidates:
            # Probe Azure containers on the base account name (and up to 3 top candidates)
            azure_accounts: list[str] = []
            for cand in candidates[:4]:
                acct = sanitize_azure_account(cand)
                if len(acct) >= 3 and acct not in azure_accounts:
                    azure_accounts.append(acct)
            for acct in azure_accounts:
                for cont in AZURE_COMMON_CONTAINERS:
                    jobs.append(("azure", acct, cont))

        used_providers = [provider_label_map[p] for p in valid_providers]

    def _run_probe(job: tuple[str, str, str]) -> dict:
        pcode, name, extra = job
        if pcode == "s3":
            return probe_s3(name, timeout=args.timeout)
        if pcode == "gcp":
            return probe_gcp(name, timeout=args.timeout)
        if pcode == "azure":
            return probe_azure(name, extra, timeout=args.timeout)
        return probe_do(name, region=extra or "nyc3", timeout=args.timeout)

    with ThreadPoolExecutor(max_workers=max(1, min(args.threads, len(jobs) or 1))) as pool:
        all_results = list(pool.map(_run_probe, jobs))

    relevant = [r for r in all_results if r["status"] in ("PUBLIC_LISTING", "PUBLIC_WEB", "PRIVATE_EXISTS")]
    # Sort by severity priority: CRITICAL -> HIGH -> MEDIUM -> INFO
    sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "INFO": 3, "NONE": 4}
    relevant.sort(key=lambda r: (sev_rank.get(r["severity"], 9), r["provider"], r["bucket"]))

    public_count = sum(1 for r in relevant if r["status"] in ("PUBLIC_LISTING", "PUBLIC_WEB"))
    private_count = sum(1 for r in relevant if r["status"] == "PRIVATE_EXISTS")
    sens_count = sum(len(r["sensitive_files"]) for r in relevant)

    report = {
        "target_scope": scope_label,
        "providers": used_providers,
        "probed_count": len(jobs),
        "public_count": public_count,
        "private_count": private_count,
        "sensitive_artifact_count": sens_count,
        "findings": relevant,
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
    }

    print_report(report)

    if args.output:
        out_path = Path(args.output)
        if out_path.suffix.lower() == ".md":
            out_path.write_text(export_markdown(report), encoding="utf-8")
        else:
            out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"[+] Exported cloud audit report to {out_path}")


if __name__ == "__main__":
    main()
