#!/usr/bin/env python3
# Copyright (c) 2026 Alexandru Iosif Mocanu (Sonelu). All rights reserved.
"""
Web Security Header Scanner v3.0 (Red Team - HTTP Hardening, CSP, CORS & TLS Auditor)

Audits a website's HTTP security posture in a single pass (single URL or concurrent batch -i):
  1. Protective Security Headers (HSTS, CSP, X-Frame-Options, X-Content-Type-Options,
     Referrer-Policy, Permissions-Policy) + Cross-Origin Isolation Headers (COOP, COEP, CORP)
  2. Deep Content-Security-Policy (CSP) Directive Analysis ('unsafe-inline', 'unsafe-eval',
     wildcards '*', insecure 'http:'/'data:' script origins, missing 'frame-ancestors'/'base-uri')
  3. HSTS Preload Eligibility Audit (max-age >= 31536000, includeSubDomains, preload)
  4. 3-Vector Active CORS Misconfiguration Probe (arbitrary origin, 'Origin: null' bypass,
     and domain-prefix reflection 'https://<host>.evil-cors.example.com')
  5. HTTP -> HTTPS Redirect Enforcement & Inline TLS Protocol / Cert Expiry Check
  6. Server Version Leakage, Cookie Flags (Secure/HttpOnly/SameSite), Grade A+..F,
     and JSON / Styled Dark-Mode HTML Report Export (-o)

OWASP Top 10: A05:2021 (Security Misconfiguration), A02:2021 (Cryptographic Failures)
MITRE ATT&CK: T1595.002 (Vulnerability Scanning), T1592 (Gather Victim Host Information)
Uses only the Python standard library.
"""

import argparse
import html as html_lib
import http.server
import json
import os
import re
import socket
import ssl
import sys
import tempfile
import threading
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

CANARY_ORIGIN = "https://evil-cors-probe.example.com"

SECURITY_HEADERS = {
    "Strict-Transport-Security": (18, "forces HTTPS, protects against SSL stripping"),
    "Content-Security-Policy": (22, "mitigates XSS and data injection"),
    "X-Frame-Options": (12, "prevents clickjacking"),
    "X-Content-Type-Options": (10, "stops MIME-type sniffing"),
    "Referrer-Policy": (10, "limits referrer data leakage"),
    "Permissions-Policy": (10, "restricts browser features (camera, mic, ...)"),
    "Cross-Origin-Opener-Policy": (4, "isolates browsing context against Spectre/XS-Leaks"),
    "Cross-Origin-Resource-Policy": (4, "prevents unauthorized cross-origin resource reads"),
}
OPTIONAL_ISOLATION_HEADERS = {
    "Cross-Origin-Embedder-Policy": "enables crossOriginIsolated SharedArrayBuffer protection",
}
HTTPS_POINTS = 10
LEAKY_HEADERS = ["Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version", "X-Generator"]
PENALTY = 5


def _fetch_headers_with_origin(url: str, origin: str | None, timeout: float = 10.0):
    """Returns (final_url, status_code, headers) for a single GET with optional Origin header."""
    req_headers = {"User-Agent": "SecurityHeaderScanner/3.0"}
    if origin is not None:
        req_headers["Origin"] = origin
    request = urllib.request.Request(url, headers=req_headers)
    try:
        resp = urllib.request.urlopen(request, timeout=timeout)
    except urllib.error.HTTPError as e:
        resp = e
    except urllib.error.URLError as e:
        if "CERTIFICATE_VERIFY_FAILED" in str(e):
            unverified_ctx = ssl._create_unverified_context()
            try:
                resp = urllib.request.urlopen(request, timeout=timeout, context=unverified_ctx)
            except urllib.error.HTTPError as he:
                resp = he
        else:
            raise e
    with resp:
        return resp.geturl(), resp.getcode(), resp.headers


def fetch_with_cors_probe(url: str):
    """Return (final_url, status_code, headers) while sending the primary canary Origin header."""
    return _fetch_headers_with_origin(url, CANARY_ORIGIN)


def inspect_tls_inline(url: str) -> dict | None:
    """Inspects negotiated TLS version, cipher suite, and certificate expiry days for HTTPS URLs."""
    p = urlparse(url)
    if p.scheme.lower() != "https" or not p.hostname:
        return None
    port = p.port or 443
    for verify in (True, False):
        try:
            ctx = ssl.create_default_context() if verify else ssl._create_unverified_context()
            if not verify:
                ctx.check_hostname = False
            with socket.create_connection((p.hostname, port), timeout=5.0) as tcp:
                with ctx.wrap_socket(tcp, server_hostname=p.hostname) as tls:
                    ver = tls.version() or "Unknown"
                    cipher_info = tls.cipher()
                    cipher_name = cipher_info[0] if cipher_info else "Unknown"
                    cert = tls.getpeercert() or {}
                    not_after = cert.get("notAfter")
                    if not not_after:
                        der = tls.getpeercert(binary_form=True)
                        if der and hasattr(ssl, "_ssl") and hasattr(ssl._ssl, "_test_decode_cert"):
                            tmp = None
                            try:
                                with tempfile.NamedTemporaryFile("w", encoding="ascii", suffix=".pem", delete=False) as tf:
                                    tf.write(ssl.DER_cert_to_PEM_cert(der))
                                    tmp = tf.name
                                dec = ssl._ssl._test_decode_cert(tmp) or {}
                                not_after = dec.get("notAfter")
                            finally:
                                if tmp and os.path.exists(tmp):
                                    try:
                                        os.unlink(tmp)
                                    except OSError:
                                        pass
                    days_left = None
                    if not_after:
                        exp_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                        days_left = (exp_dt - datetime.now(timezone.utc)).days
                    return {"tls_version": ver, "cipher": cipher_name, "days_left": days_left}
        except ssl.SSLCertVerificationError:
            continue
        except Exception:
            return None
    return None


def audit_csp(csp_val: str | None) -> tuple[list[tuple[str, str]], int]:
    """Deeply parses CSP directives for weak sources, wildcards, and missing protections."""
    if not csp_val:
        return [], 0
    directives: dict[str, list[str]] = {}
    for raw_dir in csp_val.split(";"):
        parts = raw_dir.strip().split()
        if parts:
            directives[parts[0].lower()] = [tok.lower() for tok in parts[1:]]

    issues: list[tuple[str, str]] = []
    penalty = 0
    script_src = directives.get("script-src", directives.get("default-src", []))
    default_src = directives.get("default-src", [])

    if "'unsafe-inline'" in script_src or "'unsafe-eval'" in script_src:
        issues.append(("WARN", "CSP script-src/default-src permits 'unsafe-inline' or 'unsafe-eval' (-5)"))
        penalty += 5
    if "*" in script_src or "*" in default_src:
        issues.append(("FAIL", "CSP uses wildcard '*' in script-src/default-src, defeating XSS containment (-8)"))
        penalty += 8
    if any(tok == "http:" or tok.startswith("http://") for tok in script_src):
        issues.append(("WARN", "CSP permits plaintext 'http:' script sources (-4)"))
        penalty += 4
    if "data:" in script_src:
        issues.append(("WARN", "CSP permits 'data:' URI script execution (-4)"))
        penalty += 4
    if "frame-ancestors" not in directives:
        issues.append(("INFO", "CSP omits 'frame-ancestors' directive (modern clickjacking defense)"))
    if "base-uri" not in directives:
        issues.append(("INFO", "CSP omits 'base-uri' directive (base tag injection protection)"))
    if "object-src" not in directives and "'none'" not in default_src:
        issues.append(("INFO", "CSP omits \"object-src 'none'\" plugin restriction"))

    return issues, min(penalty, 15)


def audit_hsts_preload(hsts_val: str | None) -> tuple[str, str]:
    """Checks HSTS header against hstspreload.org criteria (max-age >= 31536000, includeSubDomains, preload)."""
    if not hsts_val:
        return "FAIL", "HSTS header missing (not eligible for browser preload list)"
    lower = hsts_val.lower()
    m = re.search(r"max-age\s*=\s*(\d+)", lower)
    max_age = int(m.group(1)) if m else 0
    missing = []
    if max_age < 31536000:
        missing.append(f"max-age={max_age} (< 31536000 / 1 yr)")
    if "includesubdomains" not in lower:
        missing.append("missing includeSubDomains")
    if "preload" not in lower:
        missing.append("missing preload directive")
    if not missing:
        return "PASS", f"HSTS Preload Eligible (max-age={max_age}, includeSubDomains, preload)"
    return "WARN", "HSTS present, but not preload-ready: " + ", ".join(missing)


def audit_cors(headers, tested_origin: str = CANARY_ORIGIN) -> tuple[str, str, int]:
    """Evaluates Access-Control-Allow-Origin & Allow-Credentials response to a tested Origin."""
    acao = (headers.get("Access-Control-Allow-Origin") or "").strip()
    acac = (headers.get("Access-Control-Allow-Credentials") or "").strip().lower() == "true"
    if not acao:
        return "PASS", "Restricted (no permissive Access-Control-Allow-Origin exposed)", 0
    if acao == tested_origin and acac:
        return (
            "FAIL",
            f"CRITICAL CORS Misconfiguration: reflects Origin ({tested_origin}) with Allow-Credentials: true",
            15,
        )
    if acao == tested_origin:
        return "WARN", f"Reflects arbitrary/untrusted Origin ({tested_origin}) in Access-Control-Allow-Origin", 10
    if acao == "*" and acac:
        return "FAIL", "Wildcard Access-Control-Allow-Origin: * combined with Allow-Credentials: true", 15
    if acao == "*":
        return "INFO", "Public wildcard Access-Control-Allow-Origin: * (safe only for public APIs)", 0
    return "PASS", f"Access-Control-Allow-Origin restricted to {acao}", 0


def audit_cors_matrix(url: str, primary_headers) -> tuple[str, str, int, list[dict]]:
    """Tests 3 CORS vectors: arbitrary origin, 'Origin: null', and domain-prefix reflection."""
    lvl1, msg1, pen1 = audit_cors(primary_headers, CANARY_ORIGIN)
    checks = [{"origin": CANARY_ORIGIN, "level": lvl1, "message": msg1, "penalty": pen1}]
    best = (lvl1, msg1, pen1)
    sev_rank = {"FAIL": 3, "WARN": 2, "INFO": 1, "PASS": 0}

    host = urlparse(url).hostname or "target.example"
    extra_origins = ["null", f"https://{host}.evil-cors.example.com"]
    for origin in extra_origins:
        try:
            _, _, hdrs = _fetch_headers_with_origin(url, origin, timeout=6.0)
            lvl, msg, pen = audit_cors(hdrs, origin)
            checks.append({"origin": origin, "level": lvl, "message": msg, "penalty": pen})
            if sev_rank.get(lvl, 0) > sev_rank.get(best[0], 0):
                best = (lvl, msg, pen)
        except Exception:
            continue

    return best[0], best[1], best[2], checks


def check_https_redirect(original_url: str, final_url: str) -> tuple[str, str]:
    """Checks whether plain HTTP redirects to HTTPS."""
    orig_p = urlparse(original_url)
    fin_p = urlparse(final_url)
    if orig_p.scheme.lower() == "http" and fin_p.scheme.lower() == "https":
        return "PASS", f"HTTP cleanly redirected to HTTPS ({final_url})"
    if orig_p.scheme.lower() == "http" and fin_p.scheme.lower() == "http":
        return "FAIL", "Served over unencrypted HTTP without automatic HTTPS redirect"
    return "PASS", "Direct HTTPS connection established"


def grade(score: int, fail_count: int = 0, https_enabled: bool = True) -> str:
    if score >= 95 and fail_count == 0 and https_enabled:
        return "A+"
    for cutoff, letter in [(90, "A"), (75, "B"), (60, "C"), (40, "D")]:
        if score >= cutoff:
            return letter
    return "F"


def check_cookies(set_cookie_values):
    results = []
    for raw in set_cookie_values:
        parts = [p.strip() for p in raw.split(";")]
        name = parts[0].split("=", 1)[0]
        attrs = [p.lower() for p in parts[1:]]
        missing = []
        if "secure" not in attrs:
            missing.append("Secure")
        if "httponly" not in attrs:
            missing.append("HttpOnly")
        if not any(a.startswith("samesite") for a in attrs):
            missing.append("SameSite")
        results.append((name, missing))
    return results


def export_report(results: list[dict], path: str) -> None:
    out = Path(path)
    if out.suffix.lower() == ".html":
        cards = []
        for r in results:
            hdr_rows = "".join(
                f"<tr><td>{html_lib.escape(h['name'])}</td><td>{h['status']}</td><td>{html_lib.escape(h['detail'])}</td></tr>"
                for h in r["headers"]
            )
            cards.append(
                f"<div class='card'><h2>{html_lib.escape(r['url'])} - Grade {r['grade']} ({r['score']}/100)</h2>"
                f"<p><b>HSTS Preload:</b> {html_lib.escape(r['hsts_preload'][1])}<br>"
                f"<b>CORS Policy:</b> {html_lib.escape(r['cors'][1])}</p>"
                f"<table><tr><th>Header</th><th>Status</th><th>Value / Finding</th></tr>{hdr_rows}</table></div>"
            )
        html_doc = (
            "<!DOCTYPE html><html><head><meta charset='utf-8'><title>Security Header Scan Report</title>"
            "<style>body{background:#0f172a;color:#e2e8f0;font-family:system-ui,sans-serif;padding:24px}"
            ".card{background:#1e293b;border:1px solid #334155;border-radius:8px;padding:16px;margin-bottom:20px}"
            "table{width:100%;border-collapse:collapse;margin-top:12px}th,td{padding:8px;border-bottom:1px solid #334155;text-align:left}</style>"
            f"</head><body><h1>Web Security Header Scanner v3.0 Report</h1>{''.join(cards)}</body></html>"
        )
        out.write_text(html_doc, encoding="utf-8")
    else:
        payload = results[0] if len(results) == 1 else {"scans": results}
        out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(f"[+] Exported security header report to {path}")


def scan(url: str, probe_all_cors: bool = True, quiet: bool = False) -> dict | None:
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    try:
        final_url, status, headers = fetch_with_cors_probe(url)
    except (urllib.error.URLError, TimeoutError, ValueError) as e:
        if not quiet:
            print(f"[!] Could not connect to {url}: {e}")
        return None

    score = 0
    fail_count = 0
    tls_info = inspect_tls_inline(final_url)

    header_findings = []
    for name, (points, why) in SECURITY_HEADERS.items():
        value = headers.get(name)
        if value:
            score += points
            header_findings.append({"name": name, "status": "PASS", "detail": value})
        else:
            fail_count += 1
            header_findings.append({"name": name, "status": "FAIL", "detail": f"missing - {why}"})

    for opt_name, opt_why in OPTIONAL_ISOLATION_HEADERS.items():
        val = headers.get(opt_name)
        if val:
            header_findings.append({"name": opt_name, "status": "PASS", "detail": val})
        else:
            header_findings.append({"name": opt_name, "status": "INFO", "detail": f"optional - {opt_why}"})

    csp_issues, csp_pen = audit_csp(headers.get("Content-Security-Policy"))
    score -= csp_pen
    fail_count += sum(1 for lvl, _ in csp_issues if lvl == "FAIL")

    https_enabled = final_url.startswith("https://")
    redir_lvl, redir_msg = check_https_redirect(url, final_url)
    if https_enabled:
        score += HTTPS_POINTS
    else:
        fail_count += 1

    hsts_lvl, hsts_msg = audit_hsts_preload(headers.get("Strict-Transport-Security"))
    if probe_all_cors:
        cors_lvl, cors_msg, cors_pen, cors_matrix = audit_cors_matrix(final_url, headers)
    else:
        cors_lvl, cors_msg, cors_pen = audit_cors(headers)
        cors_matrix = [{"origin": CANARY_ORIGIN, "level": cors_lvl, "message": cors_msg, "penalty": cors_pen}]
    score -= cors_pen
    if cors_lvl == "FAIL":
        fail_count += 1

    leaks = []
    info_headers = []
    for h in LEAKY_HEADERS:
        value = headers.get(h)
        if not value:
            continue
        if h == "Server" and not any(ch.isdigit() for ch in value):
            info_headers.append(f"{h}: {value}")
            continue
        leaks.append(f"{h}: {value}")
    score -= PENALTY * len(leaks)

    cookies = check_cookies(headers.get_all("Set-Cookie") or [])
    score = max(0, min(100, score))
    letter = grade(score, fail_count=fail_count, https_enabled=https_enabled)

    if not quiet:
        print(f"[*] Target URL  : {final_url} (HTTP {status})")
        if tls_info:
            days_str = f"{tls_info['days_left']} days left" if tls_info["days_left"] is not None else "valid"
            print(f"[*] TLS Posture : {tls_info['tls_version']} | Cipher: {tls_info['cipher']} | Cert: {days_str}")
        print("=" * 78)

        print("\n  [1] Security & Cross-Origin Isolation Headers:")
        for h in header_findings:
            print(f"  [{h['status']:<4}] {h['name']:<30} {h['detail'][:52]}")
        for lvl, msg in csp_issues:
            print(f"  [{lvl:<4}] {'CSP Analysis':<30} {msg}")
        print(f"  [{redir_lvl:<4}] {'HTTPS Transport':<30} {redir_msg}")

        print("\n  [2] HSTS Preload & 3-Vector Active CORS Probe:")
        print(f"  [{hsts_lvl:<4}] {hsts_msg}")
        print(f"  [{cors_lvl:<4}] {cors_msg}" + (f" (-{cors_pen})" if cors_pen else ""))

        print("\n  [3] Information Disclosure & Cookies:")
        for info_h in info_headers:
            print(f"  [INFO] {info_h} (generic banner, no version number exposed)")
        for lk in leaks:
            print(f"  [WARN] {lk} (reveals server/framework version, -{PENALTY})")
        if not leaks:
            print("  [PASS] No version-leaking headers exposed")

        for name, missing in cookies:
            if missing:
                print(f"  [WARN] Cookie '{name}': missing {', '.join(missing)}")
            else:
                print(f"  [PASS] Cookie '{name}': Secure, HttpOnly, SameSite all set")

        print("\n" + "=" * 78)
        print(f"  SCORE: {score}/100   |   GRADE: {letter}")
        print("=" * 78)

    return {
        "url": final_url,
        "status": status,
        "score": score,
        "grade": letter,
        "tls": tls_info,
        "headers": header_findings,
        "csp_issues": [{"level": l, "detail": m} for l, m in csp_issues],
        "https_redirect": [redir_lvl, redir_msg],
        "hsts_preload": [hsts_lvl, hsts_msg],
        "cors": [cors_lvl, cors_msg],
        "cors_matrix": cors_matrix,
        "leaks": leaks,
        "cookies": [{"name": n, "missing": m} for n, m in cookies],
    }


# -------------------------------------------------------------------- demo
class DemoHeaderHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        origin = self.headers.get("Origin", "")
        self.send_response(200)
        self.send_header("Strict-Transport-Security", "max-age=86400")
        self.send_header("Content-Security-Policy", "default-src * 'unsafe-inline'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Server", "Apache/2.4.58 (Ubuntu)")
        self.send_header("X-Powered-By", "PHP/8.3.11")
        if origin in (CANARY_ORIGIN, "null") or origin.endswith(".evil-cors.example.com"):
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
        self.send_header("Set-Cookie", "session_id=xyz987; Path=/")
        self.end_headers()
        self.wfile.write(b"OK")

    def log_message(self, *args):
        pass


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    parser = argparse.ArgumentParser(
        description="Audit HTTP security headers, COOP/CORP, CSP quality, 3-vector CORS, HSTS preload, and TLS posture."
    )
    parser.add_argument("urls", nargs="*", help="One or more URLs, e.g. https://example.com")
    parser.add_argument("-i", "--input-file", help="Path to file of URLs for concurrent batch scanning")
    parser.add_argument("-t", "--threads", type=int, default=8, help="Concurrent threads for batch mode (default: 8)")
    parser.add_argument("-o", "--output", help="Export scan report to .json or .html")
    parser.add_argument("--demo", action="store_true", help="Run against a built-in local misconfigured web server")
    args = parser.parse_args()

    results = []

    if args.demo:
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), DemoHeaderHandler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            res = scan(f"http://127.0.0.1:{server.server_address[1]}/")
            if res:
                results.append(res)
        finally:
            server.shutdown()
    elif args.input_file:
        p = Path(args.input_file)
        if not p.is_file():
            print(f"[!] Input file not found: {p}", file=sys.stderr)
            return 1
        targets = [ln.strip() for ln in p.read_text(encoding="utf-8-sig", errors="ignore").splitlines() if ln.strip() and not ln.strip().startswith("#")]
        with ThreadPoolExecutor(max_workers=max(1, min(args.threads, len(targets) or 1))) as pool:
            for res in pool.map(lambda u: scan(u, quiet=True), targets):
                if res:
                    results.append(res)
        print(f"[*] Batch Security Header Audit: {len(results)}/{len(targets)} target(s) scanned")
        print("=" * 78)
        for r in results:
            print(f"  * {r['url']:<42} | Grade: {r['grade']:<2} ({r['score']:>3}/100) | CORS: {r['cors'][0]}")
        print("=" * 78)
    elif args.urls:
        for u in args.urls:
            res = scan(u)
            if res:
                results.append(res)
    else:
        parser.print_help()
        print("\nTip: Run with --demo to test against a built-in misconfigured web server!")
        return 0

    if args.output and results:
        export_report(results, args.output)
    return 0 if results else 1


if __name__ == "__main__":
    sys.exit(main())
