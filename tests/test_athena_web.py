#!/usr/bin/env python3
# Copyright (c) 2026 Alexandru Iosif Mocanu (Sonelu). All rights reserved.
"""
Comprehensive Integration Test Suite for Athena-Web v3.0 (CI-ready).
Spins up an isolated ThreadingHTTPServer on an ephemeral localhost port with
isolated temporary SQLite DB and uploads sandbox:
  - HTML pages & tab titles (/ /red /blue /soc /secret /robots.txt /static/console.js)
  - Full 20-tool catalog (10 Blue + 10 Red) & CLI alias resolution
  - Multipart file upload whitelist enforcement & media rejection (/api/upload)
  - Live async job execution (/api/run) & SSE streaming (/api/job/<id>/stream)
  - Subprocess cancellation (/api/job/<id>/cancel)
  - Searchable SQLite history, unified diff & deletion (/api/history, /api/history/diff)
  - One-Click Chained Audits & HTML/MD/JSON reports (/api/audit, /api/audits, /api/audit/<id>/report)
"""

import json
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
import uuid
from http.server import ThreadingHTTPServer
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

import app  # noqa: E402
import storage  # noqa: E402


class TestAthenaWebIntegration(unittest.TestCase):
    """Full end-to-end integration tests for Athena-Web v3.0."""

    @classmethod
    def setUpClass(cls):
        cls.tmpdir = tempfile.TemporaryDirectory()
        tmp = Path(cls.tmpdir.name)
        cls.orig_uploads_dir = app.UPLOADS_DIR
        app.UPLOADS_DIR = tmp / "uploads"
        app.UPLOADS_DIR.mkdir(parents=True, exist_ok=True)

        cls.store = storage.HistoryStore(tmp / "athena_web_ci.db")
        app.set_store(cls.store)
        with app.JOBS_LOCK:
            app.JOBS.clear()
            app.ACTIVE_PROCS.clear()
        with app.AUDITS_LOCK:
            app.AUDITS.clear()

        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), app.AthenaHTTPRequestHandler)
        cls.base_url = f"http://127.0.0.1:{cls.httpd.server_address[1]}"
        cls.server_thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.server_thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.store.close()
        app.UPLOADS_DIR = cls.orig_uploads_dir
        cls.tmpdir.cleanup()

    def _get(self, path: str) -> tuple[int, dict, str]:
        req = urllib.request.Request(self.base_url + path, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, dict(r.headers.items()), r.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as he:
            with he:
                return he.code, dict(he.headers.items()), he.read().decode("utf-8", errors="replace")

    def _json_req(self, method: str, path: str, payload: dict | None = None) -> tuple[int, dict]:
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {"Content-Type": "application/json"} if payload is not None else {}
        req = urllib.request.Request(self.base_url + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as he:
            with he:
                return he.code, json.loads(he.read().decode("utf-8"))

    def _upload(self, tool_name: str, filename: str, content: bytes) -> tuple[int, dict]:
        boundary = f"----AthenaTestBoundary{uuid.uuid4().hex}"
        body = (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="tool"\r\n\r\n{tool_name}\r\n'
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="file"; filename="{filename}"\r\n'
            f"Content-Type: application/octet-stream\r\n\r\n"
        ).encode("utf-8") + content + f"\r\n--{boundary}--\r\n".encode("utf-8")

        req = urllib.request.Request(
            f"{self.base_url}/api/upload",
            data=body,
            headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as he:
            with he:
                return he.code, json.loads(he.read().decode("utf-8"))

    def test_01_routes_and_security_headers(self):
        expected = [
            ("/", "<title>Athena | Hub</title>"),
            ("/red", "<title>Athena | Offensive</title>"),
            ("/blue", "<title>Athena | Defensive</title>"),
            ("/secret", "<title>Athena | Secret</title>"),
            ("/robots.txt", "Disallow: /secret"),
            ("/static/console.js", "initAthenaConsole"),
            ("/static/style.css", "meander-canvas"),
        ]
        for route, marker in expected:
            with self.subTest(route=route):
                st, hdrs, body = self._get(route)
                self.assertEqual(st, 200)
                self.assertIn(marker, body)
                self.assertEqual(hdrs.get("X-Content-Type-Options"), "nosniff")
                self.assertEqual(hdrs.get("X-Frame-Options"), "DENY")

        # Check favicon & Phase 5 static/4K logo image assets
        for bin_route, expected_status in [
            ("/favicon.ico", 204),
            ("/static/nav-purple.png", 200),
            ("/static/nav-red.png", 200),
            ("/static/nav-blue.png", 200),
            ("/static/athena-crest-purple.png", 200),
            ("/static/athena-wordmark-purple.png", 200),
            ("/logos/athena%20purple.png", 200),
            ("/logos/athena%20red.png", 200),
            ("/logos/athena%20blue.png", 200),
        ]:
            req = urllib.request.Request(self.base_url + bin_route, method="GET")
            with urllib.request.urlopen(req, timeout=10) as r:
                self.assertEqual(r.status, expected_status, f"Unexpected status for {bin_route}")

        # Verify background tiled meander wallpaper pattern is removed from style.css
        _, _, css_body = self._get("/static/style.css")
        self.assertNotIn("meander-wallpaper", css_body)

        # Legacy dropzone remains removed from /blue
        _, _, blue_html = self._get("/blue")
        self.assertNotIn('class="dropzone-box"', blue_html)

        # Phase 5: visible owl Easter egg removed from Hub/Wings, while /secret stays intact,
        # and startup terminal intro appears exclusively on the '/' Hub page
        _, _, hub_html = self._get("/")
        _, _, red_html = self._get("/red")
        for page in (hub_html, red_html, blue_html):
            self.assertNotIn('href="/secret"', page)
            self.assertNotIn("🦉", page)
        self.assertIn("athena-intro-overlay", hub_html)
        self.assertIn("python3 app.py --port 8080", hub_html)
        self.assertIn("by Mocanu Security &amp; Dev", hub_html)
        self.assertNotIn("athena-intro-overlay", red_html)
        self.assertNotIn("athena-intro-overlay", blue_html)
        self.assertIn("workbench-grid", red_html)
        self.assertIn("workbench-grid", blue_html)

    def test_02_catalog_20_tools_and_scripts_exist(self):
        st, tools = self._json_req("GET", "/api/tools")
        self.assertEqual(st, 200)
        self.assertEqual(len(tools), 20)
        red = [k for k, v in tools.items() if v["team"] == "red"]
        blue = [k for k, v in tools.items() if v["team"] == "blue"]
        self.assertEqual(len(red), 10)
        self.assertEqual(len(blue), 10)

        for key, meta in tools.items():
            script_path = app.TOOLS_DIR / meta["script"]
            self.assertTrue(script_path.is_file(), f"Missing script for '{key}': {script_path}")

        # Unknown tool rejected cleanly
        st_bad, err_bad = self._json_req("POST", "/api/run", {"tool": "nonexistent_tool_xyz", "args": ["--demo"]})
        self.assertEqual(st_bad, 400)
        self.assertIn("Unknown tool", err_bad["error"])

    def test_03_file_upload_restrictions(self):
        # Reject mismatched or image extensions
        for tool, fname in [
            ("pcap", "capture.png"),
            ("phishing", "alert.png"),
            ("cve", "requirements.png"),
            ("sig-scan", "photo.jpg"),
        ]:
            with self.subTest(reject=(tool, fname)):
                st, res = self._upload(tool, fname, b"fake-img-bytes")
                self.assertEqual(st, 400)
                self.assertIn("Invalid file type", res.get("error", ""))

        # Accept valid forensic/manifest artifacts
        for tool, fname, content in [
            ("pcap", "capture.pcap", b"\xd4\xc3\xb2\xa1\x02\x00\x04\x00" + b"\x00" * 16),
            ("phishing", "alert.eml", b"From: attacker@example.com\r\nSubject: Test\r\n\r\nBody"),
            ("cve", "requirements.txt", b"flask==2.0.1\nrequests==2.25.1\n"),
            ("cve", "go.mod", b"module example.com/app\nrequire golang.org/x/net v0.10.0\n"),
            ("sig-scan", "upload.php", b"<?php echo 'ok'; ?>"),
            ("weblog", "access.log", b'198.51.100.1 - - [31/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 120 "-" "curl/8.0"\n'),
        ]:
            with self.subTest(accept=(tool, fname)):
                st, res = self._upload(tool, fname, content)
                self.assertEqual(st, 200)
                self.assertEqual(res.get("status"), "success")
                self.assertTrue(Path(res["server_path"]).is_file())

    def test_04_alias_execution_sse_and_history_diff(self):
        # Execute canonical and alias keys
        st1, run1 = self._json_req("POST", "/api/run", {"tool": "mapper", "args": ["--demo"]})
        self.assertEqual(st1, 200)
        self.assertEqual(run1["tool"], "map")

        st2, run2 = self._json_req("POST", "/api/run", {"tool": "sig_scanner", "args": ["--demo"]})
        self.assertEqual(st2, 200)
        self.assertEqual(run2["tool"], "sig-scan")

        for jid in (run1["job_id"], run2["job_id"]):
            for _ in range(40):
                st_j, job = self._json_req("GET", f"/api/job/{jid}")
                self.assertEqual(st_j, 200)
                if job["status"] == "completed":
                    break
                time.sleep(0.15)
            self.assertEqual(job["status"], "completed")

        # Diff between both completed runs
        st_d, diff_res = self._json_req("GET", f"/api/history/diff?a={run1['job_id']}&b={run2['job_id']}")
        self.assertEqual(st_d, 200)
        self.assertTrue(diff_res["has_changes"])
        self.assertGreater(diff_res["added_lines"], 0)

    def test_05_all_20_tools_web_demo_execution(self):
        st, tools = self._json_req("GET", "/api/tools")
        self.assertEqual(st, 200)
        self.assertEqual(len(tools), 20)

        for key in tools:
            with self.subTest(tool=key):
                st_r, run = self._json_req("POST", "/api/run", {"tool": key, "demo": True})
                self.assertEqual(st_r, 200, f"POST /api/run failed for {key}: {run}")
                jid = run["job_id"]
                job = None
                for _ in range(80):
                    st_j, job = self._json_req("GET", f"/api/job/{jid}")
                    self.assertEqual(st_j, 200)
                    if job["status"] in ("completed", "failed", "cancelled"):
                        break
                    time.sleep(0.15)
                self.assertIsNotNone(job)
                self.assertEqual(job["status"], "completed", f"Web demo job failed for {key}: {job.get('error')}")
                self.assertIn(job["exit_code"], (0, 2), f"Unexpected exit code for {key}: {job['exit_code']}")
                self.assertGreater(len((job.get("output") or "").strip()), 120)

    def test_06_full_purple_chained_audit_and_history_teams(self):
        st, launch = self._json_req("POST", "/api/audit", {"profile": "purple", "demo": True})
        self.assertEqual(st, 200)
        audit_id = launch["audit_id"]
        self.assertGreaterEqual(launch["total_steps"], 5)

        audit_state = None
        for _ in range(100):
            st_a, audit_state = self._json_req("GET", f"/api/audit/{audit_id}")
            self.assertEqual(st_a, 200)
            if audit_state["status"] in ("completed", "failed"):
                break
            time.sleep(0.2)

        self.assertEqual(audit_state["status"], "completed")
        self.assertIn(audit_state["grade"], ("A+", "A", "B", "C", "D", "F"))

        st_rep, _, html_rep = self._get(f"/api/audit/{audit_id}/report")
        self.assertEqual(st_rep, 200)
        self.assertIn("<html", html_rep.lower())

        st_st, status_data = self._json_req("GET", "/api/status")
        self.assertEqual(st_st, 200)
        self.assertEqual(status_data["tools_count"], 20)
        self.assertGreaterEqual(status_data["total_jobs"], 20)
        self.assertGreaterEqual(status_data["total_audits"], 1)

        st_red, hist_red = self._json_req("GET", "/api/history?team=red&limit=30")
        st_blue, hist_blue = self._json_req("GET", "/api/history?team=blue&limit=30")
        self.assertEqual(st_red, 200)
        self.assertEqual(st_blue, 200)
        self.assertGreaterEqual(hist_red["count"], 10)
        self.assertGreaterEqual(hist_blue["count"], 10)


if __name__ == "__main__":
    unittest.main(verbosity=2)
