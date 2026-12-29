#!/usr/bin/env python3
# Copyright (c) 2026 Alexandru Iosif Mocanu (Sonelu). All rights reserved.
"""
Phase 1 Automated Test Suite for Athena-Web v2.2:
- Thread-safe SQLite HistoryStore & telemetry extractor
- Unbuffered Popen real-time SSE streaming (/api/job/<id>/stream)
- Live subprocess cancellation (/api/job/<id>/cancel)
- Searchable history CRUD & unified diff (/api/history, /api/history/diff)
- Simulated server restart recovery from SQLite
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


class TestStorageTelemetry(unittest.TestCase):
    """Unit tests for SQLite storage and telemetry extraction."""

    def test_extract_telemetry_parses_severities_and_mitre(self):
        sample = """
[🚨 Detections]
  • [CRITICAL] (T1049 / T1071) Outbound C2 Socket
  • [HIGH    ] (T1547.001) Registry Run Key
  • [MEDIUM  ] Unusual Service Path
  • [CVSS 9.8 CRITICAL] PyYAML RCE
[!] VERDICT : CRITICAL - TAKEOVER VECTORS FOUND
"""
        tel = storage.extract_telemetry(sample)
        self.assertEqual(tel["critical_count"], 2)
        self.assertEqual(tel["high_count"], 1)
        self.assertEqual(tel["medium_count"], 1)
        self.assertEqual(tel["mitre_tags"], ["T1049", "T1071", "T1547.001"])

    def test_store_crud_and_search(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test.db"
            store = storage.HistoryStore(db_path)
            try:
                store.insert_job({
                    "id": "job1",
                    "tool": "sig-scan",
                    "tool_name": "YARA-Style Signature Scanner",
                    "team": "blue",
                    "args": ["--demo"],
                    "status": "running",
                    "output": "",
                    "created_at": 100.0,
                })
                store.finalize_job({
                    "id": "job1",
                    "status": "completed",
                    "exit_code": 0,
                    "output": "• [CRITICAL] PHP_Polyglot_WebShell (T1505.003)\n",
                    "duration": 0.42,
                    "finished_at": 100.42,
                })

                fetched = store.get_job("job1")
                self.assertIsNotNone(fetched)
                self.assertEqual(fetched["critical_count"], 1)
                self.assertEqual(fetched["mitre_tags"], ["T1505.003"])

                hits = store.list_history(team="blue", query="T1505.003")
                self.assertEqual(len(hits), 1)
                self.assertEqual(len(store.list_history(team="red")), 0)

                self.assertTrue(store.delete_job("job1"))
                self.assertIsNone(store.get_job("job1"))
            finally:
                store.close()


class TestPhase1WebAPI(unittest.TestCase):
    """Integration tests against a live isolated Athena-Web ThreadingHTTPServer."""

    @classmethod
    def setUpClass(cls):
        cls.tmpdir = tempfile.TemporaryDirectory()
        cls.db_path = Path(cls.tmpdir.name) / "athena_test.db"
        cls.store = storage.HistoryStore(cls.db_path)
        app.set_store(cls.store)
        with app.JOBS_LOCK:
            app.JOBS.clear()
            app.ACTIVE_PROCS.clear()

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

    def _request(self, method: str, path: str, payload: dict | None = None) -> tuple[int, dict]:
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {"Content-Type": "application/json"} if payload is not None else {}
        req = urllib.request.Request(self.base_url + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as he:
            with he:
                return he.code, json.loads(he.read().decode("utf-8"))

    def _read_sse_events(self, path: str, timeout: float = 12.0) -> list[tuple[str, dict]]:
        req = urllib.request.Request(self.base_url + path, method="GET")
        events: list[tuple[str, dict]] = []
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            self.assertEqual(resp.status, 200)
            self.assertIn("text/event-stream", resp.headers.get("Content-Type", ""))
            cur_event = None
            for raw_line in resp:
                line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
                if line.startswith("event:"):
                    cur_event = line.split(":", 1)[1].strip()
                elif line.startswith("data:") and cur_event:
                    data_obj = json.loads(line.split(":", 1)[1].strip())
                    events.append((cur_event, data_obj))
                    if cur_event == "done":
                        break
                    cur_event = None
        return events

    def test_01_status_reports_v22(self):
        st, body = self._request("GET", "/api/status")
        self.assertEqual(st, 200)
        self.assertEqual(body["version"], "2.2")
        self.assertEqual(body["tools_count"], 18)

    def test_02_sse_streaming_and_persistence(self):
        st, run_res = self._request("POST", "/api/run", {"tool": "sig-scan", "args": ["--demo"]})
        self.assertEqual(st, 200)
        job_id = run_res["job_id"]

        events = self._read_sse_events(f"/api/job/{job_id}/stream")
        event_names = [ev for ev, _ in events]
        self.assertIn("chunk", event_names)
        self.assertEqual(event_names[-1], "done")

        done_data = events[-1][1]
        self.assertEqual(done_data["status"], "completed")
        self.assertEqual(done_data["exit_code"], 0)
        self.assertGreater(done_data["critical_count"], 0)
        self.assertIn("T1505.003", done_data["mitre_tags"])

        streamed_text = "".join(data["chunk"] for ev, data in events if ev == "chunk")
        self.assertIn("PHP_Polyglot_WebShell", streamed_text)

        # Simulate server restart by clearing in-memory cache
        with app.JOBS_LOCK:
            app.JOBS.clear()

        # Verify SQLite recovery across /api/job/<id>, /api/history/<id>, and /api/job/<id>/stream
        st_j, job_rec = self._request("GET", f"/api/job/{job_id}")
        self.assertEqual(st_j, 200)
        self.assertIn("PHP_Polyglot_WebShell", job_rec["output"])

        st_h, hist_rec = self._request("GET", f"/api/history/{job_id}")
        self.assertEqual(st_h, 200)
        self.assertEqual(hist_rec["tool"], "sig-scan")

        replay_events = self._read_sse_events(f"/api/job/{job_id}/stream")
        self.assertEqual(replay_events[-1][0], "done")
        self.assertEqual(replay_events[-1][1]["id"], job_id)

    def test_03_history_search_and_unified_diff(self):
        _, r1 = self._request("POST", "/api/run", {"tool": "sig-scan", "args": ["--demo"]})
        _, r2 = self._request("POST", "/api/run", {"tool": "takeover", "args": ["--demo"]})
        id_a, id_b = r1["job_id"], r2["job_id"]

        self._read_sse_events(f"/api/job/{id_a}/stream")
        self._read_sse_events(f"/api/job/{id_b}/stream")

        # Filter by team & query
        st_b, list_blue = self._request("GET", "/api/history?team=blue&q=Ransomware")
        self.assertEqual(st_b, 200)
        self.assertGreaterEqual(list_blue["count"], 1)
        self.assertTrue(all(item["team"] == "blue" for item in list_blue["items"]))

        st_r, list_red = self._request("GET", "/api/history?team=red&q=GitHub")
        self.assertEqual(st_r, 200)
        self.assertGreaterEqual(list_red["count"], 1)
        self.assertTrue(all(item["team"] == "red" for item in list_red["items"]))

        # Diff two different runs
        st_diff, diff_res = self._request("GET", f"/api/history/diff?a={id_a}&b={id_b}")
        self.assertEqual(st_diff, 200)
        self.assertTrue(diff_res["has_changes"])
        self.assertGreater(diff_res["added_lines"], 0)
        self.assertGreater(diff_res["removed_lines"], 0)
        self.assertIn("--- sig-scan", diff_res["diff_text"])
        self.assertIn("+++ takeover", diff_res["diff_text"])

        # Diff identical run vs itself
        st_same, same_res = self._request("GET", f"/api/history/diff?a={id_a}&b={id_a}")
        self.assertEqual(st_same, 200)
        self.assertFalse(same_res["has_changes"])

    def test_04_cancel_running_job_and_history_delete(self):
        # Launch a probe against RFC 5737 TEST-NET-1 with a 15s timeout, then cancel immediately
        st, run_res = self._request("POST", "/api/run", {"tool": "tls", "args": ["192.0.2.1", "--timeout", "15"]})
        self.assertEqual(st, 200)
        job_id = run_res["job_id"]

        # Wait briefly until subprocess starts running
        for _ in range(20):
            _, cur = self._request("GET", f"/api/job/{job_id}")
            if cur["status"] == "running":
                break
            time.sleep(0.05)

        st_c, cancel_res = self._request("POST", f"/api/job/{job_id}/cancel", {})
        self.assertEqual(st_c, 200)
        self.assertEqual(cancel_res["status"], "cancelled")
        self.assertTrue(cancel_res["cancelled"])

        # Confirm worker settles quickly and SQLite persists 'cancelled'
        final_job = None
        for _ in range(30):
            _, final_job = self._request("GET", f"/api/history/{job_id}")
            if final_job["status"] == "cancelled" and final_job.get("finished_at") is not None:
                break
            time.sleep(0.1)
        self.assertIsNotNone(final_job)
        self.assertEqual(final_job["status"], "cancelled")
        self.assertIsNotNone(final_job["finished_at"])

        # Delete single job, verify 404 afterwards, then clear remaining team history
        st_d, del_res = self._request("DELETE", f"/api/history/{job_id}")
        self.assertEqual(st_d, 200)
        self.assertTrue(del_res["deleted"])

        st_404, _ = self._request("GET", f"/api/history/{job_id}")
        self.assertEqual(st_404, 404)

        st_clr, clr_res = self._request("DELETE", "/api/history?team=red")
        self.assertEqual(st_clr, 200)
        self.assertGreaterEqual(clr_res["deleted_count"], 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
