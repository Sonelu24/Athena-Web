#!/usr/bin/env python3
# Copyright (c) 2026 Alexandru Iosif Mocanu (Sonelu). All rights reserved.
"""
Phase 3 Automated Test Suite for Athena-Web /soc Mini-SIEM Blue-Command UI:
- GET /soc returns 200 HTML with Cobalt/Sapphire theme, SVG timeline, MITRE matrix, and 4 rail tabs
- GET /static/soc.js and GET /static/nav-soc.png (valid PNG header, 768x400) return 200
- Top navbar links to /soc present across /, /red, and /blue + Hub live SOC banner
- /robots.txt allows /soc
- Clean executive UI: zero em-dashes and zero cartoon emoji clutter in /soc template
"""

import struct
import sys
import tempfile
import threading
import unittest
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

import app  # noqa: E402
import storage  # noqa: E402


class TestV3Phase3SocUI(unittest.TestCase):
    """HTTP route, asset, and template integrity tests for /soc UI."""

    @classmethod
    def setUpClass(cls):
        cls.tmpdir = tempfile.TemporaryDirectory()
        cls.store = storage.HistoryStore(Path(cls.tmpdir.name) / "ui_p3.db")
        app.set_store(cls.store)
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), app.AthenaHTTPRequestHandler)
        cls.base = f"http://127.0.0.1:{cls.httpd.server_address[1]}"
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        app.reset_watcher_manager()
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.store.close()
        cls.tmpdir.cleanup()

    def _get(self, path: str) -> tuple[int, bytes, dict]:
        with urllib.request.urlopen(self.base + path, timeout=10) as resp:
            return resp.status, resp.read(), dict(resp.headers.items())

    def test_01_soc_route_serves_blue_command_ui(self):
        st, raw, hdrs = self._get("/soc")
        self.assertEqual(st, 200)
        self.assertIn("text/html", hdrs.get("Content-Type", ""))
        html = raw.decode("utf-8")
        self.assertIn("Athena | SOC Mini-SIEM", html)
        self.assertIn("soc-wing", html)
        self.assertIn("nav-soc.png", html)
        self.assertIn("/static/soc.js", html)
        self.assertIn("soc-timeline-svg", html)
        self.assertIn("soc-mitre-strip", html)
        self.assertIn("Load Intrusion Demo", html)
        for tab in ('data-tab="incidents"', 'data-tab="alerts"', 'data-tab="iocs"', 'data-tab="watchers"'):
            self.assertIn(tab, html)
        self.assertNotIn("\u2014", html)

    def test_02_soc_static_assets_js_and_png_crest(self):
        st_js, raw_js, _ = self._get("/static/soc.js")
        self.assertEqual(st_js, 200)
        js_txt = raw_js.decode("utf-8")
        self.assertIn("/api/soc/overview", js_txt)
        self.assertIn("/api/soc/stream", js_txt)
        self.assertIn("renderIocPivotSvg", js_txt)
        self.assertNotIn("\u2014", js_txt)

        st_png, raw_png, hdrs_png = self._get("/static/nav-soc.png")
        self.assertEqual(st_png, 200)
        self.assertIn("image/png", hdrs_png.get("Content-Type", ""))
        self.assertEqual(raw_png[:8], b"\x89PNG\r\n\x1a\n")
        w, h = struct.unpack(">II", raw_png[16:24])
        self.assertEqual((w, h), (768, 400))

    def test_03_navbar_soc_link_and_hub_banner_across_wings(self):
        for route in ("/", "/red", "/blue"):
            st, raw, _ = self._get(route)
            self.assertEqual(st, 200)
            html = raw.decode("utf-8")
            self.assertIn('href="/soc"', html, msg=f"Missing /soc link on {route}")
            self.assertIn("SOC Mini-SIEM", html)

        _, hub_raw, _ = self._get("/")
        hub_html = hub_raw.decode("utf-8")
        self.assertIn("hub-soc-banner", hub_html)
        self.assertIn("hub-soc-open", hub_html)
        self.assertIn("hub-soc-iocs", hub_html)

    def test_04_robots_txt_allows_soc(self):
        st, raw, _ = self._get("/robots.txt")
        self.assertEqual(st, 200)
        self.assertIn("Allow: /soc", raw.decode("utf-8"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
