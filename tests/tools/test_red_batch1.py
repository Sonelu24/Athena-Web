#!/usr/bin/env python3
# Copyright (c) 2026 Alexandru Iosif Mocanu (Sonelu). All rights reserved.
"""
Phase 0C Modular Verification Suite - Red Team Batch 1 (55 tests = 11 per tool)
Covers:
  1. red/site_mapper.py     (map)     - 11 tests
  2. red/header_scanner.py  (headers) - 11 tests
  3. red/breach_checker.py  (breach)  - 11 tests
  4. red/cve_scanner.py     (cve)     - 11 tests
  5. red/jwt_auditor.py     (jwt)     - 11 tests
"""

import csv
import hashlib
import hmac
import http.server
import io
import json
import tempfile
import threading
import time
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

from tests.tools import load_tool, run_tool_cli


def _start_http_server(handler_cls):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


class _MockURLResponse:
    def __init__(self, body: bytes, status: int = 200, headers: dict | None = None):
        self._body = body
        self.status = status
        self.headers = headers or {}

    def read(self, n: int = -1) -> bytes:
        return self._body if n < 0 else self._body[:n]

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


# ===========================================================================
# 1. Site Mapper (red/site_mapper.py) - 11 Tests
# ===========================================================================
class TestSiteMapper(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_tool("red/site_mapper.py")

    def test_01_normalize_and_same_site(self):
        self.assertEqual(
            self.mod.normalize("HTTPS://Example.COM/admin#section"),
            "https://example.com/admin",
        )
        self.assertTrue(self.mod.same_site("www.example.com", "example.com"))
        self.assertFalse(self.mod.same_site("evil.com", "example.com"))

    def test_02_page_parser_links_forms_scripts(self):
        p = self.mod.PageParser()
        p.feed(
            '<html><body><a href="/login">Login</a>'
            '<form method="post" action="/auth"><input></form>'
            '<script src="/static/app.js"></script></body></html>'
        )
        self.assertIn("/login", p.links)
        self.assertIn(("POST", "/auth"), p.forms)
        self.assertIn("/static/app.js", p.scripts)

    def test_03_fingerprint_tech_headers_and_html(self):
        hdrs = {
            "server": "nginx/1.24.0",
            "x-powered-by": "Express",
            "cf-ray": "8a1b2c3d-OTP",
            "x-amz-cf-id": "abc123",
        }
        html = '<div id="__NEXT_DATA__"></div><input name="csrfmiddlewaretoken">'
        tech = self.mod.fingerprint_tech(hdrs, html)
        self.assertIn("Server:nginx/1.24.0", tech)
        self.assertIn("PoweredBy:Express", tech)
        self.assertIn("Cloudflare", tech)
        self.assertIn("AWS CloudFront", tech)
        self.assertIn("Next.js", tech)
        self.assertIn("Django", tech)

    def test_04_detect_redirect_params(self):
        hits = self.mod.detect_redirect_params("https://site.test/login?next=/dash&id=42&redirect_uri=https://a.test")
        self.assertEqual(hits, ["next", "redirect_uri"])
        self.assertEqual(self.mod.detect_redirect_params("https://site.test/items?page=2&sort=asc"), [])

    def test_05_analyze_js_bundle_endpoints_and_secrets(self):
        js = (
            'const ep1 = "/api/v2/users/export";\n'
            'const ep2 = "/graphql";\n'
            'const awsKey = "AKIAIOSFODNN7EXAMPLE";\n'
            'const stripeKey = "sk_live_51AbCdEfGhIjKlMnOpQrSt";\n'
        )
        endpoints, secrets = self.mod.analyze_js_bundle("https://site.test/app.js", js)
        self.assertIn("/api/v2/users/export", endpoints)
        self.assertIn("/graphql", endpoints)
        self.assertGreaterEqual(len(secrets), 2)

    def test_06_soft_404_detection(self):
        sig = (200, "not found | app", 1000)
        self.assertTrue(self.mod.is_soft_404_match(404, "missing", sig))
        self.assertTrue(self.mod.is_soft_404_match(200, "<title>Not Found | App</title>" + ("x" * 980), sig))
        self.assertFalse(self.mod.is_soft_404_match(200, "<title>Admin Dashboard</title>" + ("a" * 3000), sig))

    def test_07_common_paths_expanded(self):
        self.assertGreaterEqual(len(self.mod.COMMON_PATHS), 55)
        for required in ("/.env", "/.git/HEAD", "/swagger.json", "/actuator/env", "/graphql"):
            self.assertIn(required, self.mod.COMMON_PATHS)

    def test_08_crawl_local_http_server_sourcemaps_and_redirects(self):
        class _CrawlHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/robots.txt":
                    body = b"User-agent: *\nDisallow: /secret-panel/\n"
                    ctype = "text/plain"
                elif self.path == "/sitemap.xml":
                    body = b"<urlset><url><loc>http://127.0.0.1/about</loc></url></urlset>"
                    ctype = "application/xml"
                elif self.path == "/app.js":
                    body = (
                        b'fetch("/api/v1/admin/tokens");\n'
                        b'const api_key = "demo_secret_token_9988776655";\n'
                        b"//# sourceMappingURL=app.js.map\n"
                    )
                    ctype = "application/javascript"
                elif self.path == "/app.js.map":
                    body = b'{"version":3,"sources":["src/app.ts"],"mappings":"AAAA"}'
                    ctype = "application/json"
                elif self.path.startswith("/login"):
                    body = b"<html><title>Login</title><body>Sign in</body></html>"
                    ctype = "text/html"
                elif self.path == "/":
                    body = (
                        b'<html><head><title>Home</title><script src="/app.js"></script></head>'
                        b'<body><a href="/login?next=/dashboard">Login</a>'
                        b'<div id="__NEXT_DATA__"></div></body></html>'
                    )
                    ctype = "text/html"
                else:
                    self.send_response(404)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Server", "AthenaMock/1.0")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        srv, base_url = _start_http_server(_CrawlHandler)
        try:
            res = self.mod.crawl(base_url, max_pages=10, max_depth=2, delay=0.0, probe_paths=[])
            self.assertTrue(any("/app.js.map" in sm for sm in res["sourcemaps"]))
            self.assertTrue(any("/login?next" in rs for rs in res["redirect_sinks"]))
            self.assertIn("/api/v1/admin/tokens", res["js_endpoints"])
            self.assertIn("Next.js", res["tech_stack"])
            self.assertTrue(any("/secret-panel/" in u for _, u in res["robots"]))
        finally:
            srv.shutdown()
            srv.server_close()

    def test_09_probe_hidden_paths_filters_soft404(self):
        spa_body = b"<html><title>SPA App</title><body>" + (b"x" * 600) + b"</body></html>"

        class _Soft404Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/admin/":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.end_headers()
                    self.wfile.write(b"<html><title>Admin Panel</title><body>" + (b"A" * 2000) + b"</body></html>")
                elif self.path == "/.env":
                    self.send_response(403)
                    self.end_headers()
                    self.wfile.write(b"Forbidden")
                else:
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.end_headers()
                    self.wfile.write(spa_body)

            def log_message(self, *args):
                pass

        srv, base_url = _start_http_server(_Soft404Handler)
        try:
            discovered, filtered, soft_active = self.mod.probe_hidden_paths(
                base_url, ["/admin/", "/.env", "/nonexistent-fake-path"], set()
            )
            self.assertTrue(soft_active)
            self.assertGreaterEqual(filtered, 1)
            urls = [u for _, _, u, _ in discovered]
            self.assertTrue(any(u.endswith("/admin/") for u in urls))
            self.assertTrue(any(u.endswith("/.env") for u in urls))
            self.assertFalse(any("nonexistent-fake-path" in u for u in urls))
        finally:
            srv.shutdown()
            srv.server_close()

    def test_10_save_report_json(self):
        sample = {
            "start": "http://127.0.0.1/",
            "pages": {"http://127.0.0.1/": 200},
            "broken": [],
            "forms": [],
            "files": [],
            "external": [],
            "emails": [],
            "js_endpoints": ["/api/v1/health"],
            "js_secrets": [],
            "sourcemaps": ["http://127.0.0.1/app.js.map"],
            "redirect_sinks": ["/login?next"],
            "tech_stack": ["Next.js"],
            "robots_entries": [],
            "sitemap_pages": [],
            "discovered": [],
            "soft_filtered": 0,
            "soft404_active": False,
            "subdomains": [],
        }
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "map.json"
            self.mod.save_report(sample, str(out))
            data = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(data["tech_stack"], ["Next.js"])
            self.assertEqual(data["sourcemaps"], ["http://127.0.0.1/app.js.map"])

    def test_11_cli_demo_exits_zero(self):
        proc = run_tool_cli("red/site_mapper.py", ["--demo"])
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        self.assertIn("Site", proc.stdout)


# ===========================================================================
# 2. Security Header Scanner (red/header_scanner.py) - 11 Tests
# ===========================================================================
class TestHeaderScanner(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_tool("red/header_scanner.py")

    def test_01_audit_csp_strict_clean(self):
        csp = "default-src 'self'; script-src 'self'; frame-ancestors 'none'; base-uri 'self'; object-src 'none'"
        issues, penalty = self.mod.audit_csp(csp)
        self.assertEqual(penalty, 0)
        self.assertEqual([lvl for lvl, _ in issues if lvl in ("WARN", "FAIL")], [])

    def test_02_audit_csp_unsafe_wildcard_http_data(self):
        csp = "default-src *; script-src 'unsafe-inline' 'unsafe-eval' http://cdn.example data:"
        issues, penalty = self.mod.audit_csp(csp)
        self.assertEqual(penalty, 15)  # capped at 15
        lvls = [lvl for lvl, _ in issues]
        self.assertIn("FAIL", lvls)
        self.assertIn("WARN", lvls)

    def test_03_audit_hsts_preload_eligible_vs_weak(self):
        lvl_ok, _ = self.mod.audit_hsts_preload("max-age=63072000; includeSubDomains; preload")
        self.assertEqual(lvl_ok, "PASS")
        lvl_warn, msg_warn = self.mod.audit_hsts_preload("max-age=86400")
        self.assertEqual(lvl_warn, "WARN")
        self.assertIn("preload", msg_warn)
        lvl_fail, _ = self.mod.audit_hsts_preload(None)
        self.assertEqual(lvl_fail, "FAIL")

    def test_04_audit_cors_arbitrary_and_credentials(self):
        lvl, _, pen = self.mod.audit_cors({
            "Access-Control-Allow-Origin": self.mod.CANARY_ORIGIN,
            "Access-Control-Allow-Credentials": "true",
        })
        self.assertEqual((lvl, pen), ("FAIL", 15))
        lvl2, _, pen2 = self.mod.audit_cors({"Access-Control-Allow-Origin": self.mod.CANARY_ORIGIN})
        self.assertEqual((lvl2, pen2), ("WARN", 10))
        lvl3, _, pen3 = self.mod.audit_cors({"Access-Control-Allow-Origin": "*"})
        self.assertEqual((lvl3, pen3), ("INFO", 0))

    def test_05_audit_cors_matrix_three_vectors(self):
        class _NullBypassHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                origin = self.headers.get("Origin", "")
                self.send_response(200)
                # Only vulnerable to Origin: null (not arbitrary origin)
                if origin == "null":
                    self.send_header("Access-Control-Allow-Origin", "null")
                    self.send_header("Access-Control-Allow-Credentials", "true")
                self.end_headers()
                self.wfile.write(b"OK")

            def log_message(self, *args):
                pass

        srv, base_url = _start_http_server(_NullBypassHandler)
        try:
            lvl, msg, pen, checks = self.mod.audit_cors_matrix(base_url, {})
            self.assertEqual(lvl, "FAIL")
            self.assertEqual(pen, 15)
            self.assertEqual(len(checks), 3)
            self.assertIn("null", msg)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_06_check_https_redirect(self):
        self.assertEqual(self.mod.check_https_redirect("http://a.test", "https://a.test")[0], "PASS")
        self.assertEqual(self.mod.check_https_redirect("http://a.test", "http://a.test")[0], "FAIL")
        self.assertEqual(self.mod.check_https_redirect("https://a.test", "https://a.test")[0], "PASS")

    def test_07_grade_a_plus_and_penalties(self):
        self.assertEqual(self.mod.grade(100, fail_count=0, https_enabled=True), "A+")
        self.assertEqual(self.mod.grade(96, fail_count=1, https_enabled=True), "A")
        self.assertEqual(self.mod.grade(100, fail_count=0, https_enabled=False), "A")
        self.assertEqual(self.mod.grade(78, fail_count=1, https_enabled=True), "B")
        self.assertEqual(self.mod.grade(30, fail_count=5, https_enabled=False), "F")

    def test_08_check_cookies_missing_flags(self):
        res = self.mod.check_cookies([
            "sid=abc; Path=/; HttpOnly",
            "csrf=xyz; Secure; HttpOnly; SameSite=Strict",
        ])
        self.assertEqual(res[0], ("sid", ["Secure", "SameSite"]))
        self.assertEqual(res[1], ("csrf", []))

    def test_09_scan_local_hardened_vs_vulnerable_server(self):
        class _HardenedHandler(http.server.BaseHTTPRequestHandler):
            server_version = "AthenaHardened"
            sys_version = ""

            def do_GET(self):
                self.send_response(200)
                self.send_header("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload")
                self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'self'; object-src 'none'")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
                self.send_header("Permissions-Policy", "geolocation=()")
                self.send_header("Cross-Origin-Opener-Policy", "same-origin")
                self.send_header("Cross-Origin-Resource-Policy", "same-origin")
                self.send_header("Cross-Origin-Embedder-Policy", "require-corp")
                self.end_headers()
                self.wfile.write(b"OK")

            def log_message(self, *args):
                pass

        srv, base_url = _start_http_server(_HardenedHandler)
        try:
            res = self.mod.scan(base_url, probe_all_cors=True, quiet=True)
            self.assertIsNotNone(res)
            hdr_map = {h["name"]: h["status"] for h in res["headers"]}
            self.assertEqual(hdr_map["Cross-Origin-Opener-Policy"], "PASS")
            self.assertEqual(hdr_map["Cross-Origin-Resource-Policy"], "PASS")
            self.assertEqual(hdr_map["Cross-Origin-Embedder-Policy"], "PASS")
            self.assertEqual(res["score"], 90)  # 100 minus 10 because localhost is HTTP
            self.assertEqual(len(res["cors_matrix"]), 3)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_10_export_json_and_html_report(self):
        sample = [{
            "url": "https://example.com/",
            "status": 200,
            "score": 95,
            "grade": "A+",
            "headers": [{"name": "HSTS", "status": "PASS", "detail": "max-age=63072000"}],
            "hsts_preload": ["PASS", "Eligible"],
            "cors": ["PASS", "Restricted"],
        }]
        with tempfile.TemporaryDirectory() as td:
            jpath = Path(td) / "hdr.json"
            hpath = Path(td) / "hdr.html"
            self.mod.export_report(sample, str(jpath))
            self.mod.export_report(sample, str(hpath))
            self.assertEqual(json.loads(jpath.read_text(encoding="utf-8"))["grade"], "A+")
            html_txt = hpath.read_text(encoding="utf-8")
            self.assertIn("Grade A+", html_txt)
            self.assertIn("Security Header Scanner", html_txt)

    def test_11_cli_batch_input_file_and_demo(self):
        proc = run_tool_cli("red/header_scanner.py", ["--demo"])
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        self.assertIn("GRADE:", proc.stdout)

        srv, base_url = _start_http_server(self.mod.DemoHeaderHandler)
        try:
            with tempfile.TemporaryDirectory() as td:
                urls_f = Path(td) / "targets.txt"
                urls_f.write_text(f"{base_url}/\n", encoding="utf-8")
                proc2 = run_tool_cli("red/header_scanner.py", ["-i", str(urls_f)])
                self.assertEqual(proc2.returncode, 0, msg=proc2.stderr)
                self.assertIn("Batch Security Header Audit: 1/1", proc2.stdout)
        finally:
            srv.shutdown()
            srv.server_close()


# ===========================================================================
# 3. Password Breach Checker (red/breach_checker.py) - 11 Tests
# ===========================================================================
class TestBreachChecker(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_tool("red/breach_checker.py")

    def setUp(self):
        self.mod._PREFIX_CACHE.clear()

    def test_01_mask_password_short_and_long(self):
        self.assertEqual(self.mod.mask_password("abc"), "***")
        self.assertEqual(self.mod.mask_password("abcd"), "****")
        self.assertEqual(self.mod.mask_password("MySecretPass99"), "My******99")

    def test_02_detect_weak_patterns_keyboard_walk(self):
        warns = self.mod.detect_weak_patterns("my_qwerty_token")
        self.assertTrue(any("Keyboard walk" in w for w in warns))

    def test_03_detect_weak_patterns_leetspeak_root(self):
        warns = self.mod.detect_weak_patterns("P@ssw0rd!")
        self.assertTrue(any("Leetspeak" in w for w in warns))

    def test_04_detect_weak_patterns_season_year_repeat(self):
        warns = self.mod.detect_weak_patterns("Summer2024aaa!")
        joined = " | ".join(warns)
        self.assertIn("season", joined.lower())
        self.assertIn("year", joined.lower())
        self.assertIn("Repeated", joined)

    def test_05_pwned_count_kanonymity_mocked_hibp(self):
        pw = "AthenaTestPwned123"
        sha1 = hashlib.sha1(pw.encode("utf-8")).hexdigest().upper()
        prefix, suffix = sha1[:5], sha1[5:]
        mock_body = f"{suffix}:4219\n00000000000000000000000000000000000:0\n".encode("utf-8")

        with mock.patch.object(self.mod.urllib.request, "urlopen", return_value=_MockURLResponse(mock_body)) as m_open:
            cnt, pfx = self.mod.pwned_count(pw)
            self.assertEqual(cnt, 4219)
            self.assertEqual(pfx, prefix)
            # Second call hits prefix cache without another HTTP request
            cnt2, _ = self.mod.pwned_count(pw)
            self.assertEqual(cnt2, 4219)
            self.assertEqual(m_open.call_count, 1)
            req_url = m_open.call_args[0][0].full_url
            self.assertTrue(req_url.endswith(f"/range/{prefix}"))
            self.assertNotIn(suffix, req_url)

    def test_06_pwned_count_clean_password_mocked(self):
        mock_body = b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:12\n"
        with mock.patch.object(self.mod.urllib.request, "urlopen", return_value=_MockURLResponse(mock_body)):
            cnt, pfx = self.mod.pwned_count("UniqueCleanPassphrase#91!")
            self.assertEqual(cnt, 0)
            self.assertEqual(len(pfx), 5)

    def test_07_analyze_password_compromised_verdict(self):
        with mock.patch.object(self.mod, "pwned_count", return_value=(1500, "ABCDE")):
            res = self.mod.analyze_password("CorrectHorseBatteryStaple!99")
            self.assertEqual(res["strength"], "CRITICAL / COMPROMISED")
            self.assertEqual(res["breach_count"], 1500)

    def test_08_analyze_password_offline_graceful_fallback(self):
        with mock.patch.object(self.mod, "pwned_count", side_effect=urllib.error.URLError("offline")):
            res = self.mod.analyze_password("X9$kL2#mP8!qR4@vN7^wZ")
            self.assertEqual(res["breach_count"], -1)
            self.assertEqual(res["sha1_prefix"], "OFFLINE")
            self.assertEqual(res["strength"], "VERY STRONG")

    def test_09_generate_credentials_csrng_requirements(self):
        pw, phrase = self.mod.generate_credentials()
        self.assertEqual(len(pw), 20)
        self.assertTrue(any(c.islower() for c in pw))
        self.assertTrue(any(c.isupper() for c in pw))
        self.assertTrue(any(c.isdigit() for c in pw))
        self.assertTrue(any(c in "!@#$%^&*-_=+" for c in pw))
        self.assertEqual(len(phrase.split("-")), 6)  # 5 words + 2-digit!

    def test_10_export_audit_json_and_csv(self):
        sample = [{
            "masked": "Pa******24",
            "length": 12,
            "sha1_prefix": "5BAA6",
            "raw_entropy_bits": 71.5,
            "effective_entropy_bits": 43.5,
            "strength": "CRITICAL / COMPROMISED",
            "breach_count": 999,
            "weak_patterns": ["Predictable year ('2024')"],
        }]
        with tempfile.TemporaryDirectory() as td:
            jf = Path(td) / "audit.json"
            cf = Path(td) / "audit.csv"
            self.mod.export_audit(sample, str(jf))
            self.mod.export_audit(sample, str(cf))
            self.assertEqual(json.loads(jf.read_text(encoding="utf-8"))["audited_count"], 1)
            rows = list(csv.DictReader(cf.read_text(encoding="utf-8").splitlines()))
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["breach_count"], "999")

    def test_11_cli_generate_offline(self):
        proc = run_tool_cli("red/breach_checker.py", ["--generate"])
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        self.assertIn("Random 20-char Password", proc.stdout)
        self.assertIn("5-Word Passphrase", proc.stdout)


# ===========================================================================
# 4. CVE Dependency Scanner (red/cve_scanner.py) - 11 Tests
# ===========================================================================
class TestCVEScanner(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_tool("red/cve_scanner.py")

    def test_01_cvss3_score_critical_and_medium(self):
        crit = self.mod.compute_cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        self.assertEqual(crit, 9.8)
        self.assertEqual(self.mod.score_to_severity(crit), "CRITICAL")
        med = self.mod.compute_cvss3_score("CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N")
        self.assertEqual(med, 5.4)
        self.assertEqual(self.mod.score_to_severity(med), "MEDIUM")
        self.assertIsNone(self.mod.compute_cvss3_score("INVALID"))

    def test_02_parse_requirements_and_pyproject(self):
        reqs = self.mod.parse_requirements("Flask[async]==2.2.0 # web\nrequests>=2.31.0\n# comment\n")
        self.assertEqual(reqs, [("PyPI", "Flask", "2.2.0"), ("PyPI", "requests", "2.31.0")])
        pyp = self.mod.parse_pyproject_toml(
            '[project]\ndependencies = ["Django==4.1.0"]\n[tool.poetry.dependencies]\npython = "^3.11"\nurllib3 = "^1.26.5"\n'
        )
        self.assertIn(("PyPI", "Django", "4.1.0"), pyp)
        self.assertIn(("PyPI", "urllib3", "1.26.5"), pyp)

    def test_03_parse_pipfile_and_poetry_lock(self):
        pipf = json.dumps({"default": {"flask": {"version": "==2.0.1"}}, "develop": {"pytest": {"version": "==7.4.0"}}})
        self.assertEqual(self.mod.parse_pipfile_lock(pipf), [("PyPI", "flask", "2.0.1"), ("PyPI", "pytest", "7.4.0")])
        poet = '[[package]]\nname = "jinja2"\nversion = "3.0.3"\n'
        self.assertEqual(self.mod.parse_poetry_lock(poet), [("PyPI", "jinja2", "3.0.3")])

    def test_04_parse_npm_package_and_lock(self):
        pkg = json.dumps({"dependencies": {"lodash": "^4.17.15"}, "devDependencies": {"express": "~4.17.1"}})
        self.assertEqual(self.mod.parse_package_json(pkg), [("npm", "lodash", "4.17.15"), ("npm", "express", "4.17.1")])
        lock = json.dumps({"packages": {"": {"name": "root"}, "node_modules/axios": {"version": "0.21.1"}}})
        self.assertEqual(self.mod.parse_package_lock_json(lock), [("npm", "axios", "0.21.1")])

    def test_05_parse_go_mod(self):
        gomod = (
            "module example.com/app\ngo 1.22\n"
            "require github.com/gin-gonic/gin v1.9.1\n"
            "require (\n\tgolang.org/x/net v0.17.0 // indirect\n\tgoogle.golang.org/grpc v1.58.0\n)\n"
        )
        deps = self.mod.parse_go_mod(gomod)
        self.assertIn(("Go", "github.com/gin-gonic/gin", "1.9.1"), deps)
        self.assertIn(("Go", "golang.org/x/net", "0.17.0"), deps)
        self.assertIn(("Go", "google.golang.org/grpc", "1.58.0"), deps)

    def test_06_parse_cargo_lock(self):
        cargo = '[[package]]\nname = "hyper"\nversion = "0.14.27"\n\n[[package]]\nname = "openssl"\nversion = "0.10.55"\n'
        deps = self.mod.parse_cargo_lock(cargo)
        self.assertEqual(deps, [("crates.io", "hyper", "0.14.27"), ("crates.io", "openssl", "0.10.55")])

    def test_07_parse_composer_lock(self):
        comp = json.dumps({
            "packages": [{"name": "symfony/http-kernel", "version": "v6.2.7"}],
            "packages-dev": [{"name": "phpunit/phpunit", "version": "10.1.0"}],
        })
        deps = self.mod.parse_composer_lock(comp)
        self.assertEqual(deps, [("Packagist", "symfony/http-kernel", "6.2.7"), ("Packagist", "phpunit/phpunit", "10.1.0")])

    def test_08_parse_yarn_lock(self):
        yarn = (
            '"@babel/core@^7.12.0":\n  version "7.12.10"\n\n'
            'lodash@^4.17.15:\n  version "4.17.20"\n'
        )
        deps = self.mod.parse_yarn_lock(yarn)
        self.assertEqual(deps, [("npm", "@babel/core", "7.12.10"), ("npm", "lodash", "4.17.20")])

    def test_09_parse_manifest_file_utf16_and_dispatch(self):
        with tempfile.TemporaryDirectory() as td:
            req_p = Path(td) / "requirements.txt"
            req_p.write_bytes("Flask==0.12.2\n".encode("utf-16"))
            self.assertEqual(self.mod.parse_manifest_file(req_p), [("PyPI", "Flask", "0.12.2")])
            go_p = Path(td) / "go.mod"
            go_p.write_text("require golang.org/x/crypto v0.14.0\n", encoding="utf-8")
            self.assertEqual(self.mod.parse_manifest_file(go_p), [("Go", "golang.org/x/crypto", "0.14.0")])

    def test_10_scan_dependencies_mocked_osv_and_min_severity(self):
        deps = [("PyPI", "Flask", "0.12.2"), ("PyPI", "markupsafe", "2.1.5")]
        mock_details = {
            "GHSA-crit": {"id": "GHSA-crit", "cve": "CVE-2026-0001", "cvss_score": 9.8, "severity": "CRITICAL", "fixed_in": "2.3.0", "summary": "Critical bug"},
            "GHSA-low": {"id": "GHSA-low", "cve": "CVE-2026-0002", "cvss_score": 3.1, "severity": "LOW", "fixed_in": "1.0.0", "summary": "Low bug"},
        }
        with mock.patch.object(self.mod, "query_osv_batch", return_value=[["GHSA-crit", "GHSA-low"], []]), \
             mock.patch.object(self.mod, "fetch_vuln_detail", side_effect=lambda vid: mock_details[vid]):
            with tempfile.TemporaryDirectory() as td:
                out_j = Path(td) / "out.json"
                buf = io.StringIO()
                with mock.patch("sys.stdout", buf):
                    rc = self.mod.scan_dependencies(deps, "requirements.txt", str(out_j), min_severity="HIGH")
                self.assertEqual(rc, 2)
                data = json.loads(out_j.read_text(encoding="utf-8"))
                vulns = data["packages"][0]["vulnerabilities"]
                self.assertEqual(len(vulns), 1)
                self.assertEqual(vulns[0]["cve"], "CVE-2026-0001")

    def test_11_export_report_sarif_md_json(self):
        sample = [{
            "package": "Flask",
            "version": "0.12.2",
            "ecosystem": "PyPI",
            "vulnerabilities": [{
                "cve": "CVE-2018-1000656",
                "cvss_score": 7.5,
                "severity": "HIGH",
                "fixed_in": "0.12.3",
                "summary": "DoS via unexpected memory usage",
            }],
        }]
        with tempfile.TemporaryDirectory() as td:
            sf = Path(td) / "r.sarif"
            mf = Path(td) / "r.md"
            jf = Path(td) / "r.json"
            self.mod.export_report(sample, "requirements.txt", str(sf), 'pip install --upgrade "Flask>=0.12.3"')
            self.mod.export_report(sample, "requirements.txt", str(mf), 'pip install --upgrade "Flask>=0.12.3"')
            self.mod.export_report(sample, "requirements.txt", str(jf), 'pip install --upgrade "Flask>=0.12.3"')
            sarif = json.loads(sf.read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "CVE-2018-1000656")
            self.assertIn("CVE-2018-1000656", mf.read_text(encoding="utf-8"))
            self.assertEqual(json.loads(jf.read_text(encoding="utf-8"))["source"], "requirements.txt")


# ===========================================================================
# 5. JWT Security Auditor (red/jwt_auditor.py) - 11 Tests
# ===========================================================================
class TestJWTAuditor(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_tool("red/jwt_auditor.py")

    def _make_jwt(self, header: dict, payload: dict, secret: bytes | None = b"my_strong_s3cr3t_9988!", alg_hash=hashlib.sha256) -> str:
        hb = self.mod.b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
        pb = self.mod.b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
        if secret is None:
            return f"{hb}.{pb}."
        sig = hmac.new(secret, f"{hb}.{pb}".encode("ascii"), alg_hash).digest()
        return f"{hb}.{pb}.{self.mod.b64url_encode(sig)}"

    def test_01_b64url_roundtrip_and_bearer_strip(self):
        raw = b'{"alg":"HS256","typ":"JWT"}'
        enc = self.mod.b64url_encode(raw)
        self.assertNotIn("=", enc)
        self.assertEqual(self.mod.b64url_decode(enc), raw)
        tok = self.mod.build_demo_jwt()
        parsed = self.mod.parse_jwt("Bearer " + tok)
        self.assertEqual(parsed["header"]["alg"], "HS256")
        self.assertFalse(parsed["is_jwe"])

    def test_02_parse_jwe_five_segments(self):
        hdr = self.mod.b64url_encode(json.dumps({"alg": "RSA-OAEP-256", "enc": "A256GCM"}).encode("utf-8"))
        jwe = f"{hdr}.encKey.iv.cipherText.authTag"
        parsed = self.mod.parse_jwt(jwe)
        self.assertTrue(parsed["is_jwe"])
        rep = self.mod.audit_jwt(parsed, [])
        self.assertTrue(any("JWE" in f["title"] for f in rep["findings"]))

    def test_03_parse_invalid_token_raises(self):
        with self.assertRaises(ValueError):
            self.mod.parse_jwt("only.two")

    def test_04_alg_none_critical_detection(self):
        tok = self._make_jwt({"alg": "none", "typ": "JWT"}, {"sub": "u1", "exp": int(time.time()) + 600}, secret=None)
        rep = self.mod.audit_jwt(self.mod.parse_jwt(tok), self.mod.DEFAULT_WEAK_SECRETS)
        self.assertTrue(any(f["severity"] == "CRITICAL" and "alg: none" in f["title"] for f in rep["findings"]))

    def test_05_hmac_weak_secret_cracking(self):
        tok = self._make_jwt({"alg": "HS512", "typ": "JWT"}, {"sub": "u2", "exp": int(time.time()) + 300}, secret=b"changeme", alg_hash=hashlib.sha512)
        rep = self.mod.audit_jwt(self.mod.parse_jwt(tok), self.mod.DEFAULT_WEAK_SECRETS)
        self.assertEqual(rep["weak_secret_found"], "changeme")
        self.assertTrue(any(f["severity"] == "CRITICAL" and "Weak HMAC" in f["title"] for f in rep["findings"]))

    def test_06_public_key_algorithm_confusion(self):
        pem_pub = b"-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END PUBLIC KEY-----\n"
        tok = self._make_jwt({"alg": "HS256", "typ": "JWT"}, {"sub": "admin", "exp": int(time.time()) + 600}, secret=pem_pub)
        rep = self.mod.audit_jwt(self.mod.parse_jwt(tok), [], pubkey_bytes=pem_pub)
        self.assertTrue(rep["public_key_audit"]["signed_with_public_key_hmac"])
        self.assertTrue(any("Algorithm Confusion Confirmed" in f["title"] for f in rep["findings"]))

    def test_07_jku_x5u_ssrf_critical_and_crit_header(self):
        tok = self._make_jwt(
            {
                "alg": "HS256",
                "jku": "http://127.0.0.1:8080/jwks.json",
                "x5u": "https://evil.example/cert.pem",
                "crit": ["exp"],
                "kid": "../../etc/passwd",
            },
            {"sub": "u1", "exp": int(time.time()) + 600, "iss": "a", "aud": "b", "jti": "1"},
        )
        rep = self.mod.audit_jwt(self.mod.parse_jwt(tok), [])
        by_title = {f["title"]: f["severity"] for f in rep["findings"]}
        self.assertTrue(any("jku" in t and s == "CRITICAL" for t, s in by_title.items()))
        self.assertTrue(any("x5u" in t and s == "HIGH" for t, s in by_title.items()))
        self.assertTrue(any("crit" in t and s == "MEDIUM" for t, s in by_title.items()))
        self.assertTrue(any("kid" in t and s == "HIGH" for t, s in by_title.items()))

    def test_08_exp_missing_expired_excessive_and_sensitive_claims(self):
        tok_no_exp = self._make_jwt({"alg": "HS256"}, {"sub": "u1", "password": "secret"})
        rep1 = self.mod.audit_jwt(self.mod.parse_jwt(tok_no_exp), [])
        self.assertTrue(any("Missing Expiration" in f["title"] for f in rep1["findings"]))
        self.assertTrue(any("Sensitive Data" in f["title"] for f in rep1["findings"]))

        tok_expired = self._make_jwt({"alg": "HS256"}, {"sub": "u1", "exp": int(time.time()) - 120})
        rep2 = self.mod.audit_jwt(self.mod.parse_jwt(tok_expired), [])
        self.assertTrue(any("Token Expired" in f["title"] for f in rep2["findings"]))

    def test_09_forge_poc_token_none_and_tamper_hmac(self):
        parsed = self.mod.parse_jwt(self.mod.build_demo_jwt())
        forged_none = self.mod.forge_poc_token(parsed, mode="none", tamper_specs=["role=root", "is_admin=true", "tier=9"])
        fp = self.mod.parse_jwt(forged_none)
        self.assertEqual(fp["header"]["alg"], "none")
        self.assertEqual(fp["signature_b64"], "")
        self.assertEqual(fp["payload"]["role"], "root")
        self.assertIs(fp["payload"]["is_admin"], True)
        self.assertEqual(fp["payload"]["tier"], 9)

        forged_hmac = self.mod.forge_poc_token(parsed, mode="hmac", tamper_specs=["role=owner"], secret="jwt_secret")
        fp2 = self.mod.parse_jwt(forged_hmac)
        self.assertEqual(
            self.mod.test_hmac_secrets(fp2["signing_input"], fp2["signature_b64"], "HS256", ["jwt_secret"]),
            "jwt_secret",
        )

    def test_10_jwks_audit_leaked_oct_and_private_params(self):
        bad_jwks = {
            "source": "mock-jwks",
            "keys": [
                {"kty": "oct", "kid": "sym-1", "k": "c2VjcmV0"},
                {"kty": "RSA", "kid": "rsa-leak", "n": "abc", "e": "AQAB", "d": "private_exp"},
            ],
        }
        ja = self.mod.fetch_and_audit_jwks("https://mock.test/jwks.json", token_kid="missing-kid", demo_jwks=bad_jwks)
        titles = [f["title"] for f in ja["findings"]]
        self.assertTrue(any("Symmetric Key Material" in t for t in titles))
        self.assertTrue(any("Private Key Parameters" in t for t in titles))
        self.assertTrue(any("Not Found in Active JWKS" in t for t in titles))

    def test_11_extract_jwts_and_cli_demo(self):
        tok = self.mod.build_demo_jwt()
        with tempfile.TemporaryDirectory() as td:
            har = Path(td) / "capture.har"
            har.write_text(f"Authorization: Bearer {tok}\nDuplicate: {tok}\n", encoding="utf-8")
            extracted = self.mod.extract_jwts_from_file(har)
            self.assertEqual(extracted, [tok])

        proc = run_tool_cli("red/jwt_auditor.py", ["--demo", "--forge-none", "--tamper", "role=root"])
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        self.assertIn("PoC Forged Token", proc.stdout)


if __name__ == "__main__":
    unittest.main()
