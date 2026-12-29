#!/usr/bin/env python3
# Copyright (c) 2026 Alexandru Iosif Mocanu (Sonelu). All rights reserved.
"""
Phase 3 Automated Integration Tests for Athena-Web v2.2:
- Hub audit launcher UI, live metrics, and Wing console SSE/Stop/History/Diff hooks
- /api/audit execution, progress polling, and SQLite audit persistence across restarts
- /api/audit/<id>/report serving HTML, attachment downloads, Markdown, and JSON
"""

import json
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

import app  # noqa: E402
import storage  # noqa: E402


class TestPhase3AuditAndUI(unittest.TestCase):
    """End-to-end tests for Athena-Web v2.2 Phase 3 UI & Audit endpoints."""

    @classmethod
    def setUpClass(cls):
        cls.tmpdir = tempfile.TemporaryDirectory()
        cls.db_path = Path(cls.tmpdir.name) / "athena_phase3.db"
        cls.store = storage.HistoryStore(cls.db_path)
        app.set_store(cls.store)
        with app.JOBS_LOCK:
            app.JOBS.clear()
            app.ACTIVE_PROCS.clear()
        with app.AUDITS_LOCK:
            app.AUDITS.clear()

        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), app.AthenaHTTPRequestHandler)
        cls.port = cls.httpd.server_address[1]
        cls.base_url = f"http://127.0.0.1:{cls.port}"
        cls.server_thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.server_thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.store.close()
        cls.tmpdir.cleanup()

    def _get(self, path: str) -> tuple[int, dict, str]:
        with urllib.request.urlopen(self.base_url + path, timeout=10) as r:
            return r.status, dict(r.headers.items()), r.read().decode("utf-8", errors="replace")

    def _post_json(self, path: str, payload: dict) -> tuple[int, dict]:
        req = urllib.request.Request(
            self.base_url + path,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as he:
            with he:
                return he.code, json.loads(he.read().decode("utf-8"))

    def test_01_ui_templates_and_shared_console_js(self):
        st_hub, _, hub_html = self._get("/")
        self.assertEqual(st_hub, 200)
        self.assertIn('id="audit-launcher"', hub_html)
        self.assertIn('id="metric-total-jobs"', hub_html)
        self.assertIn('id="metric-total-audits"', hub_html)
        self.assertIn("Athena Purple Team Suite v2.2", hub_html)

        for route in ("/red", "/blue"):
            st, _, page = self._get(route)
            self.assertEqual(st, 200)
            self.assertIn('id="btn-stop-job"', page)
            self.assertIn('id="btn-toggle-history"', page)
            self.assertIn('id="history-drawer"', page)
            self.assertIn('id="diff-viewer"', page)
            self.assertIn("/static/console.js", page)

        st_js, _, js_text = self._get("/static/console.js")
        self.assertEqual(st_js, 200)
        self.assertIn("EventSource", js_text)
        self.assertIn("/api/history/diff", js_text)
        self.assertIn("/cancel", js_text)

    def test_02_chained_audit_api_and_report_formats(self):
        # Reject unknown profile cleanly
        st_bad, err_bad = self._post_json("/api/audit", {"profile": "invalid_prof"})
        self.assertEqual(st_bad, 400)
        self.assertIn("Unknown audit profile", err_bad["error"])

        # Launch host --demo chained audit (3 fast local tools)
        st_ok, launch = self._post_json("/api/audit", {"profile": "host", "demo": True})
        self.assertEqual(st_ok, 200)
        audit_id = launch["audit_id"]
        self.assertEqual(launch["total_steps"], 3)

        audit_state = None
        for _ in range(50):
            _, _, body = self._get(f"/api/audit/{audit_id}")
            audit_state = json.loads(body)
            if audit_state["status"] in ("completed", "failed"):
                break
            time.sleep(0.25)

        self.assertIsNotNone(audit_state)
        self.assertEqual(audit_state["status"], "completed")
        self.assertIn(audit_state["grade"], ("A+", "A", "B", "C", "D", "F"))
        self.assertEqual(len(audit_state["tools"]), 3)
        self.assertGreater(audit_state["critical_count"], 0)
        self.assertIn("T1505.003", audit_state["mitre_tags"])

        # Verify SQLite persistence across simulated restart
        with app.AUDITS_LOCK:
            app.AUDITS.clear()

        _, _, status_body = self._get("/api/status")
        status_json = json.loads(status_body)
        self.assertEqual(status_json["total_audits"], 1)

        _, _, audits_body = self._get("/api/audits")
        audits_json = json.loads(audits_body)
        self.assertEqual(len(audits_json["items"]), 1)
        self.assertEqual(audits_json["items"][0]["id"], audit_id)

        # Verify HTML report rendering + download attachment header
        st_r, hdrs_r, html_rep = self._get(f"/api/audit/{audit_id}/report")
        self.assertEqual(st_r, 200)
        self.assertIn("text/html", hdrs_r.get("Content-Type", ""))
        self.assertIn("@media print", html_rep)
        self.assertIn("Defensive Host &amp; Webroot Triage", html_rep)

        st_dl, hdrs_dl, _ = self._get(f"/api/audit/{audit_id}/report?download=1")
        self.assertEqual(st_dl, 200)
        self.assertIn("attachment;", hdrs_dl.get("Content-Disposition", ""))

        # Verify Markdown & JSON report exports
        st_md, _, md_rep = self._get(f"/api/audit/{audit_id}/report?format=md")
        self.assertEqual(st_md, 200)
        self.assertIn("# 🦉 Athena Executive Audit Report", md_rep)

        st_js, _, json_rep = self._get(f"/api/audit/{audit_id}/report?format=json")
        self.assertEqual(st_js, 200)
        parsed = json.loads(json_rep)
        self.assertEqual(parsed["id"], audit_id)


if __name__ == "__main__":
    unittest.main(verbosity=2)
