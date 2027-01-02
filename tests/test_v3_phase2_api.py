#!/usr/bin/env python3
# Copyright (c) 2026 Alexandru Iosif Mocanu (Sonelu). All rights reserved.
"""
Phase 2 Automated Test Suite for Athena-Web v3.0 Mini-SIEM REST API & Watchers:
- POST /api/soc/demo-scenario (idempotent 6-sensor breach simulation)
- GET /api/soc/overview, /api/soc/alerts, /api/soc/iocs, /api/soc/iocs/<val>
- Incident CRUD: GET/POST /api/soc/incidents, PATCH /api/soc/incidents/<id>, POST .../notes
- Case Reports: GET /api/soc/incidents/<id>/report?format=html|md|json (+ ReportExporter hook)
- Continuous Watchers: GET/POST/DELETE /api/soc/watchers + FIM modification detection
- Real-Time SSE: GET /api/soc/stream (snapshot + live incident_update push)
- Multi-tenant X-Athena-Workspace isolation across /api/soc/*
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
import extensions  # noqa: E402
import storage  # noqa: E402
import watchers  # noqa: E402


class TestV3Phase2SOCAPI(unittest.TestCase):
    """End-to-end tests for Athena-Web /api/soc/* REST API, watchers, and SSE stream."""

    @classmethod
    def setUpClass(cls):
        extensions.get_registry().reset()
        app.reset_watcher_manager()
        cls.tmpdir = tempfile.TemporaryDirectory()
        cls.db_path = Path(cls.tmpdir.name) / "athena_p2.db"
        cls.store = storage.HistoryStore(cls.db_path)
        app.set_store(cls.store)

        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), app.AthenaHTTPRequestHandler)
        cls.base = f"http://127.0.0.1:{cls.httpd.server_address[1]}"
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        app.reset_watcher_manager()
        extensions.get_registry().reset()
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.store.close()
        cls.tmpdir.cleanup()

    def _req(
        self,
        method: str,
        path: str,
        payload: dict | None = None,
        headers: dict[str, str] | None = None,
        expect_json: bool = True,
    ):
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        hdrs = dict(headers or {})
        if payload is not None:
            hdrs.setdefault("Content-Type", "application/json")
        req = urllib.request.Request(self.base + path, data=data, headers=hdrs, method=method)
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                raw = resp.read()
                body = json.loads(raw.decode("utf-8")) if expect_json else raw
                return resp.status, body, dict(resp.headers.items())
        except urllib.error.HTTPError as he:
            with he:
                raw = he.read()
                body = json.loads(raw.decode("utf-8")) if expect_json else raw
                return he.code, body, dict(he.headers.items())

    def test_01_demo_scenario_triggers_multi_rule_correlation(self):
        st, body, _ = self._req("POST", "/api/soc/demo-scenario", {})
        self.assertEqual(st, 200)
        self.assertEqual(body["jobs_loaded"], 6)
        self.assertGreater(body["findings_indexed"], 8)
        self.assertGreaterEqual(body["correlation"]["incidents_created"], 4)

        # Verify idempotency on second trigger
        st2, body2, _ = self._req("POST", "/api/soc/demo-scenario", {})
        self.assertEqual(st2, 200)
        self.assertEqual(body2["correlation"]["incidents_created"], 0)

    def test_02_soc_overview_kpis_and_mitre(self):
        st, ov, _ = self._req("GET", "/api/soc/overview")
        self.assertEqual(st, 200)
        self.assertEqual(ov["schema_version"], "3.0")
        self.assertGreaterEqual(ov["stats"]["open_incidents"], 4)
        self.assertGreaterEqual(ov["correlated_ioc_count"], 1)
        self.assertIn("T1505.003", ov["mitre_counts"])
        self.assertIn("active_watchers", ov)
        self.assertGreater(len(ov["timeline_buckets"]), 0)

    def test_03_soc_alerts_filtering_and_search(self):
        st, crit, _ = self._req("GET", "/api/soc/alerts?severity=CRITICAL")
        self.assertEqual(st, 200)
        self.assertGreater(crit["count"], 0)
        self.assertTrue(all(f["severity"] == "CRITICAL" for f in crit["items"]))

        st2, web_f, _ = self._req("GET", "/api/soc/alerts?tool=weblog&mitre=T1505.003")
        self.assertEqual(st2, 200)
        self.assertGreaterEqual(web_f["count"], 1)
        self.assertTrue(all(f["tool"] == "weblog" for f in web_f["items"]))

        st3, q_res, _ = self._req("GET", "/api/soc/alerts?q=Redis")
        self.assertEqual(st3, 200)
        self.assertGreaterEqual(q_res["count"], 1)

    def test_04_soc_iocs_table_and_single_ioc_pivot(self):
        st, iocs, _ = self._req("GET", "/api/soc/iocs?min_hits=2&type=ip")
        self.assertEqual(st, 200)
        vals = [i["value"] for i in iocs["items"]]
        self.assertIn("203.0.113.77", vals)

        st2, piv, _ = self._req("GET", "/api/soc/iocs/203.0.113.77")
        self.assertEqual(st2, 200)
        self.assertGreaterEqual(len(piv["tools"]), 4)
        for sensor in ("ssh", "weblog", "pcap", "live-ir"):
            self.assertIn(sensor, piv["tools"])

        st404, _, _ = self._req("GET", "/api/soc/iocs/nonexistent-ioc-xyz")
        self.assertEqual(st404, 404)

    def test_05_incident_crud_patch_and_notes_api(self):
        # Empty title rejected
        st_bad, _, _ = self._req("POST", "/api/soc/incidents", {"title": ""})
        self.assertEqual(st_bad, 400)

        # Create manual incident
        st_c, inc, _ = self._req("POST", "/api/soc/incidents", {
            "title": "Suspicious Admin Login",
            "severity": "HIGH",
            "primary_ioc": "198.51.100.44",
            "mitre_tags": ["T1078"],
            "note": "Escalated from alert triage",
        })
        self.assertEqual(st_c, 201)
        inc_id = inc["id"]

        # PATCH status + assignee
        st_p, upd, _ = self._req("PATCH", f"/api/soc/incidents/{inc_id}", {
            "status": "INVESTIGATING",
            "assignee": "alex",
            "note": "Verifying MFA logs",
        })
        self.assertEqual(st_p, 200)
        self.assertEqual(upd["status"], "INVESTIGATING")
        self.assertEqual(upd["assignee"], "alex")

        # Invalid status -> 400
        st_inv, _, _ = self._req("PATCH", f"/api/soc/incidents/{inc_id}", {"status": "BOGUS"})
        self.assertEqual(st_inv, 400)

        # Add analyst note
        st_n, note_res, _ = self._req("POST", f"/api/soc/incidents/{inc_id}/notes", {
            "author": "alex",
            "note": "Revoked active session token",
        })
        self.assertEqual(st_n, 201)
        self.assertEqual(note_res["incident_id"], inc_id)

        # Close ticket
        st_cl, closed, _ = self._req("PATCH", f"/api/soc/incidents/{inc_id}", {"status": "CLOSED"})
        self.assertEqual(st_cl, 200)
        self.assertEqual(closed["status"], "CLOSED")
        self.assertIsNotNone(closed["closed_at"])
        self.assertGreaterEqual(len(closed["notes"]), 4)

    def test_06_incident_report_html_md_json_and_plugin(self):
        _, inc_list, _ = self._req("GET", "/api/soc/incidents?rule_id=CORR-001")
        self.assertGreaterEqual(inc_list["count"], 1)
        inc_id = inc_list["items"][0]["id"]

        st_h, raw_html, hdrs_h = self._req("GET", f"/api/soc/incidents/{inc_id}/report?format=html&download=1", expect_json=False)
        self.assertEqual(st_h, 200)
        self.assertIn("text/html", hdrs_h.get("Content-Type", ""))
        self.assertIn("attachment", hdrs_h.get("Content-Disposition", ""))
        self.assertIn(inc_id, raw_html.decode("utf-8"))

        st_m, raw_md, _ = self._req("GET", f"/api/soc/incidents/{inc_id}/report?format=md", expect_json=False)
        self.assertEqual(st_m, 200)
        self.assertIn("# Athena SOC Incident Case Report", raw_md.decode("utf-8"))

        st_j, body_j, _ = self._req("GET", f"/api/soc/incidents/{inc_id}/report?format=json")
        self.assertEqual(st_j, 200)
        self.assertEqual(body_j["id"], inc_id)

        # Register custom ReportExporter plugin -> verify seamless override
        class _CustomPDF:
            format_name = "pdf"
            content_type = "application/pdf"

            def render(self, payload, context=None):
                return f"%PDF-1.7 {payload['id']}".encode("utf-8")

        extensions.get_registry().register_report_exporter(_CustomPDF())
        try:
            st_p, raw_pdf, hdrs_p = self._req("GET", f"/api/soc/incidents/{inc_id}/report?format=pdf", expect_json=False)
            self.assertEqual(st_p, 200)
            self.assertEqual(hdrs_p.get("Content-Type"), "application/pdf")
            self.assertIn(inc_id.encode("utf-8"), raw_pdf)
        finally:
            extensions.get_registry().reset()

    def test_07_soc_correlate_endpoint(self):
        st, corr, _ = self._req("POST", "/api/soc/correlate", {})
        self.assertEqual(st, 200)
        self.assertEqual(corr["rules_evaluated"], 5)

    def test_08_watchers_api_start_poll_and_delete(self):
        log_file = Path(self.tmpdir.name) / "watch_access.log"
        log_file.write_text(
            '198.51.100.201 - - [01/Jan/2027:10:00:01 +0000] "GET /api/items?id=1%20UNION%20SELECT%201,password%20FROM%20users HTTP/1.1" 200 1280 "-" "sqlmap/1.8"\n'
            '198.51.100.201 - - [01/Jan/2027:10:00:02 +0000] "GET /.env HTTP/1.1" 200 1024 "-" "nuclei"\n',
            encoding="utf-8",
        )
        st, w_rec, _ = self._req("POST", "/api/soc/watchers", {
            "tool": "weblog",
            "target": str(log_file),
            "interval": 1,
            "max_cycles": 2,
        })
        self.assertEqual(st, 201)
        wid = w_rec["id"]

        # Wait briefly for cycle 1 to ingest telemetry
        matched = None
        for _ in range(40):
            _, wlist, _ = self._req("GET", "/api/soc/watchers")
            matched = next((w for w in wlist["items"] if w["id"] == wid), None)
            if matched and matched["cycles"] >= 1 and matched["hits"] > 0:
                break
            time.sleep(0.15)
        self.assertIsNotNone(matched)
        self.assertGreaterEqual(matched["cycles"], 1)
        self.assertGreater(matched["hits"], 0)

        # Verify findings landed in /api/soc/alerts
        _, alerts, _ = self._req("GET", "/api/soc/alerts?q=198.51.100.201")
        self.assertGreaterEqual(alerts["count"], 1)

        # Delete watcher
        st_del, del_res, _ = self._req("DELETE", f"/api/soc/watchers/{wid}")
        self.assertEqual(st_del, 200)
        self.assertTrue(del_res["deleted"])

    def test_09_watchers_api_validation_errors(self):
        st1, _, _ = self._req("POST", "/api/soc/watchers", {"tool": "nmap", "target": "--demo"})
        self.assertEqual(st1, 400)
        st2, _, _ = self._req("POST", "/api/soc/watchers", {"tool": "ssh", "target": "/definitely/missing/auth.log"})
        self.assertEqual(st2, 400)
        st3, _, _ = self._req("DELETE", "/api/soc/watchers/watch_unknown")
        self.assertEqual(st3, 404)

    def test_10_soc_sse_stream_snapshot_and_live_event(self):
        # 1. Instant snapshot mode (?once=1)
        req = urllib.request.Request(self.base + "/api/soc/stream?once=1")
        with urllib.request.urlopen(req, timeout=10) as resp:
            self.assertIn("text/event-stream", resp.headers.get("Content-Type", ""))
            raw = resp.read().decode("utf-8")
        self.assertIn("event: snapshot", raw)
        self.assertIn('"schema_version": "3.0"', raw)

        # 2. Live push event when a new incident is created
        received: list[str] = []

        def _reader():
            r2 = urllib.request.Request(self.base + "/api/soc/stream")
            with urllib.request.urlopen(r2, timeout=10) as resp2:
                for line_b in resp2:
                    ln = line_b.decode("utf-8", errors="replace").strip()
                    if ln.startswith("event:"):
                        received.append(ln.split(":", 1)[1].strip())
                        if "incident_update" in received:
                            break

        t = threading.Thread(target=_reader, daemon=True)
        t.start()
        time.sleep(0.25)
        self._req("POST", "/api/soc/incidents", {"title": "SSE Live Test Ticket", "severity": "MEDIUM"})
        t.join(timeout=5.0)
        self.assertIn("snapshot", received)
        self.assertIn("incident_update", received)

    def test_11_workspace_header_isolation_across_soc_api(self):
        hdrs = {"X-Athena-Workspace": "client-xyz"}
        st, created, _ = self._req("POST", "/api/soc/incidents", {"title": "Client XYZ Private Alert"}, headers=hdrs)
        self.assertEqual(st, 201)

        _, xyz_list, _ = self._req("GET", "/api/soc/incidents", headers=hdrs)
        self.assertEqual(xyz_list["count"], 1)
        self.assertEqual(xyz_list["items"][0]["id"], created["id"])

        _, def_list, _ = self._req("GET", "/api/soc/incidents")
        self.assertFalse(any(i["id"] == created["id"] for i in def_list["items"]))

    def test_12_fim_watcher_cycle_detects_file_tampering(self):
        watch_dir = Path(self.tmpdir.name) / "fim_watch_dir"
        watch_dir.mkdir()
        target_f = watch_dir / "config.ini"
        target_f.write_text("mode=safe\n", encoding="utf-8")
        state_dir = Path(self.tmpdir.name) / "watch_state"

        # Cycle 1 initializes baseline
        c1 = watchers.run_watch_cycle(
            tool="fim",
            target=str(watch_dir),
            tools_dir=app.TOOLS_DIR,
            store=self.store,
            state_dir=state_dir,
        )
        self.assertEqual(c1["exit_code"], 0)

        # Modify file -> Cycle 2 detects unauthorized change!
        target_f.write_text("mode=compromised\n", encoding="utf-8")
        c2 = watchers.run_watch_cycle(
            tool="fim",
            target=str(watch_dir),
            tools_dir=app.TOOLS_DIR,
            store=self.store,
            last_output_hash=c1["output_hash"],
            state_dir=state_dir,
        )
        self.assertTrue(c2["changed"])
        self.assertGreaterEqual(c2["ingestion"]["findings_inserted"], 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
