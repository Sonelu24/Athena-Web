#!/usr/bin/env python3
# Copyright (c) 2027 Alexandru Iosif Mocanu (Sonelu). All rights reserved.
"""
Phase 1 Automated Test Suite for Athena v3.0 Mini-SIEM Core (Athena-Web):
- Backward-compatible v2.2 -> v3.0 SQLite migration (zero data loss)
- Premium-ready workspace_id multi-tenant isolation
- Pure-stdlib Finding Normalizer, deduplication, MITRE ATT&CK mapping & IOC Extractor
- Cross-Tool Correlation Engine (CORR-001 through CORR-005) & idempotency
- Incident lifecycle, analyst notes timeline & AlertSink extension dispatch
- Unified multi-DB idempotent sync (remote Kali DB + legacy cli_history DB)
- Live Athena-Web /api/run auto-indexing & /api/status v3.0 telemetry
"""

import json
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

import app  # noqa: E402
import extensions  # noqa: E402
import siem_engine  # noqa: E402
import storage  # noqa: E402


class TestV3Phase1SIEM(unittest.TestCase):
    """Deep unit & integration tests for Athena v3.0 Phase 1 Mini-SIEM core."""

    def setUp(self):
        extensions.get_registry().reset()
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmpdir.name) / "athena_v3.db"
        self.store = storage.HistoryStore(self.db_path)

    def tearDown(self):
        extensions.get_registry().reset()
        self.store.close()
        self.tmpdir.cleanup()

    def _add_and_ingest(
        self,
        *,
        job_id: str,
        tool: str,
        team: str,
        output: str,
        args: list[str] | None = None,
        created_at: float | None = None,
        workspace_id: str = "default",
        run_correlate: bool = False,
    ) -> dict:
        ts = created_at or time.time()
        job = {
            "id": job_id,
            "workspace_id": workspace_id,
            "source": "web",
            "tool": tool,
            "tool_name": tool,
            "team": team,
            "args": args or ["--demo"],
            "status": "completed",
            "exit_code": 0,
            "output": output,
            "duration": 0.5,
            "created_at": ts,
            "finished_at": ts + 0.5,
        }
        self.store.insert_job(job, workspace_id=workspace_id)
        return siem_engine.ingest_job_telemetry(
            self.store, job, run_correlate=run_correlate, workspace_id=workspace_id
        )

    def test_01_v22_to_v30_migration_preserves_existing_rows(self):
        v22_path = Path(self.tmpdir.name) / "legacy_v22.db"
        conn = sqlite3.connect(str(v22_path))
        conn.executescript(
            """
            CREATE TABLE jobs (
                id TEXT PRIMARY KEY,
                tool TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                team TEXT NOT NULL,
                args_json TEXT NOT NULL,
                status TEXT NOT NULL,
                exit_code INTEGER,
                output TEXT NOT NULL DEFAULT '',
                critical_count INTEGER NOT NULL DEFAULT 0,
                high_count INTEGER NOT NULL DEFAULT 0,
                medium_count INTEGER NOT NULL DEFAULT 0,
                mitre_tags TEXT NOT NULL DEFAULT '[]',
                duration_sec REAL,
                created_at REAL NOT NULL,
                finished_at REAL
            );
            CREATE TABLE audits (
                id TEXT PRIMARY KEY,
                profile TEXT NOT NULL,
                target TEXT NOT NULL,
                grade TEXT NOT NULL,
                score INTEGER NOT NULL,
                critical_count INTEGER NOT NULL DEFAULT 0,
                high_count INTEGER NOT NULL DEFAULT 0,
                medium_count INTEGER NOT NULL DEFAULT 0,
                mitre_tags TEXT NOT NULL DEFAULT '[]',
                tools_json TEXT NOT NULL DEFAULT '[]',
                html_report TEXT NOT NULL DEFAULT '',
                created_at REAL NOT NULL
            );
            INSERT INTO jobs VALUES (
                'oldjob1', 'ssh', 'SSH Analyzer', 'blue', '["auth.log"]', 'completed',
                0, '[CRITICAL] Brute force from 203.0.113.10', 1, 0, 0, '["T1110"]', 0.3, 1000.0, 1000.3
            );
            INSERT INTO audits VALUES (
                'oldaud1', 'web', 'https://legacy.example', 'B', 82, 0, 1, 2, '["T1595"]', '["headers"]', '<html>ok</html>', 1001.0
            );
            """
        )
        conn.commit()
        conn.close()

        migrated = storage.HistoryStore(v22_path)
        try:
            self.assertEqual(migrated.get_schema_version(), "3.0")
            old_job = migrated.get_job("oldjob1")
            self.assertIsNotNone(old_job)
            self.assertEqual(old_job["workspace_id"], "default")
            self.assertEqual(old_job["tool"], "ssh")

            old_aud = migrated.get_audit("oldaud1")
            self.assertIsNotNone(old_aud)
            self.assertEqual(old_aud["workspace_id"], "default")
            self.assertEqual(old_aud["grade"], "B")
        finally:
            migrated.close()

    def test_02_workspace_isolation_premium_ready(self):
        self._add_and_ingest(
            job_id="ws_a1",
            tool="ssh",
            team="blue",
            output="[CRITICAL] Brute force from 203.0.113.10 [MITRE T1110.001]\n",
            workspace_id="tenant-alpha",
        )
        self._add_and_ingest(
            job_id="ws_b1",
            tool="weblog",
            team="blue",
            output="[CRITICAL] SQLi from 198.51.100.22 [MITRE T1190]\n",
            workspace_id="tenant-beta",
        )
        self.assertEqual(len(self.store.list_findings(workspace_id="tenant-alpha")), 1)
        self.assertEqual(len(self.store.list_findings(workspace_id="tenant-beta")), 1)
        self.assertEqual(len(self.store.list_findings(workspace_id="default")), 0)
        self.assertEqual(self.store.list_iocs(workspace_id="tenant-alpha")[0]["value"], "203.0.113.10")
        self.assertEqual(self.store.list_iocs(workspace_id="tenant-beta")[0]["value"], "198.51.100.22")

    def test_03_normalizer_deduplication_and_mitre_mapping(self):
        sample_out = (
            "\x1b[91m  [CRITICAL] Unauthenticated Redis on 203.0.113.50:6379\x1b[0m\n"
            "             Banner: +PONG\n"
            "  [CRITICAL] Unauthenticated Redis on 203.0.113.50:6379\n"
            "  [HIGH] Exposed MySQL port 3306\n"
            "  SUMMARY: 2 open | CRITICAL: 1 | HIGH: 1\n"
        )
        res1 = self._add_and_ingest(job_id="dedup1", tool="portscan", team="red", output=sample_out)
        self.assertEqual(res1["findings_extracted"], 2)
        self.assertEqual(res1["findings_inserted"], 2)

        # Re-ingesting identical job must insert 0 duplicates
        res2 = siem_engine.ingest_job_telemetry(
            self.store, self.store.get_job("dedup1"), run_correlate=False
        )
        self.assertEqual(res2["findings_inserted"], 0)
        findings = self.store.list_findings(job_id="dedup1")
        self.assertEqual(len(findings), 2)
        self.assertTrue(all(f["mitre_id"] for f in findings))

    def test_04_ioc_extractor_all_7_types_and_noise_filter(self):
        sha = "a" * 64
        md5 = "b" * 32
        text = (
            f"[CRITICAL] Attacker 203.0.113.45 and 2001:db8:85a3::50 reached hxxps://evil-c2[.]example/drop.php\n"
            f"[HIGH] Phish from bad@evil-phish.net linked to CVE-2026-109618 sha256={sha} md5={md5}\n"
            f"[INFO] Noise ignored: 127.0.0.1 0.0.0.0 ::1 localhost Apache/2.4.58.1 script.py index.html\n"
        )
        iocs = siem_engine.extract_iocs(text)
        by_type: dict[str, set[str]] = {}
        for item in iocs:
            by_type.setdefault(item["ioc_type"], set()).add(item["value"])

        self.assertIn("203.0.113.45", by_type.get("ip", set()))
        self.assertIn("2001:db8:85a3::50", by_type.get("ip", set()))
        self.assertNotIn("127.0.0.1", by_type.get("ip", set()))
        self.assertNotIn("0.0.0.0", by_type.get("ip", set()))
        self.assertNotIn("2.4.58.1", by_type.get("ip", set()))
        self.assertIn("https://evil-c2.example/drop.php", by_type.get("url", set()))
        self.assertIn("bad@evil-phish.net", by_type.get("email", set()))
        self.assertIn("evil-phish.net", by_type.get("domain", set()))
        self.assertNotIn("script.py", by_type.get("domain", set()))
        self.assertIn("CVE-2026-109618", by_type.get("cve", set()))
        self.assertEqual(by_type.get("sha256"), {sha})
        self.assertEqual(by_type.get("md5"), {md5})

    def test_05_corr_001_cross_sensor_attacker_ip(self):
        self._add_and_ingest(
            job_id="ssh_1",
            tool="ssh",
            team="blue",
            output="[CRITICAL] Brute-force & account compromise from 203.0.113.88 (root) [MITRE T1078]\n",
        )
        self._add_and_ingest(
            job_id="web_1",
            tool="weblog",
            team="blue",
            output="[CRITICAL] SQL Injection from 203.0.113.88 -> GET /api?id=1 [MITRE T1190]\n",
        )
        corr = siem_engine.run_correlation(self.store)
        self.assertEqual(corr["incidents_created"], 1)
        inc = corr["incidents"][0]
        self.assertEqual(inc["rule_id"], "CORR-001")
        self.assertEqual(inc["severity"], "CRITICAL")
        self.assertEqual(inc["primary_ioc"], "203.0.113.88")
        self.assertEqual(sorted(inc["linked_job_ids"]), ["ssh_1", "web_1"])

        # Re-running correlation must NOT duplicate the incident
        corr2 = siem_engine.run_correlation(self.store)
        self.assertEqual(corr2["incidents_created"], 0)
        self.assertEqual(len(self.store.list_incidents(rule_id="CORR-001")), 1)

    def test_06_corr_001_ignores_private_lan_ip(self):
        self._add_and_ingest(
            job_id="lan_1", tool="ssh", team="blue", output="[HIGH] Failed login from 192.168.1.50\n"
        )
        self._add_and_ingest(
            job_id="lan_2", tool="weblog", team="blue", output="[HIGH] 404 burst from 192.168.1.50\n"
        )
        siem_engine.run_correlation(self.store)
        self.assertEqual(self.store.list_incidents(rule_id="CORR-001"), [])

    def test_07_corr_002_multi_stage_kill_chain(self):
        self._add_and_ingest(
            job_id="kc_web",
            tool="php2shell-detect",
            team="blue",
            output="[CRITICAL] Dropped PHP webshell /var/www/html/cache.php [MITRE T1505.003]\n",
        )
        self._add_and_ingest(
            job_id="kc_ir",
            tool="live-ir",
            team="blue",
            output="[HIGH] Suspicious Cron Persistence Entry launching /tmp/stage.sh [MITRE T1053]\n",
        )
        siem_engine.run_correlation(self.store)
        incs = self.store.list_incidents(rule_id="CORR-002")
        self.assertEqual(len(incs), 1)
        self.assertEqual(incs[0]["severity"], "CRITICAL")
        self.assertIn("kc_web", incs[0]["linked_job_ids"])
        self.assertIn("kc_ir", incs[0]["linked_job_ids"])

    def test_08_corr_003_confirmed_binary_hash_and_filename(self):
        bad_sha = "f" * 64
        self._add_and_ingest(
            job_id="tri_1",
            tool="triage",
            team="blue",
            output=f"[CRITICAL] Packed ELF RWX payload /tmp/dropper.elf sha256={bad_sha} [MITRE T1204]\n",
        )
        self._add_and_ingest(
            job_id="fim_1",
            tool="fim",
            team="blue",
            output=f"[MODIFIED] /tmp/dropper.elf sha256={bad_sha} [MITRE T1565.001]\n",
        )
        siem_engine.run_correlation(self.store)
        incs = self.store.list_incidents(rule_id="CORR-003")
        self.assertGreaterEqual(len(incs), 1)
        primary_iocs = {i["primary_ioc"] for i in incs}
        self.assertIn(bad_sha, primary_iocs)
        self.assertIn("dropper.elf", primary_iocs)

    def test_09_corr_004_purple_portscan_and_live_ir_socket(self):
        self._add_and_ingest(
            job_id="ps_1",
            tool="portscan",
            team="red",
            output=(
                "[CRITICAL] 203.0.113.50:6379/TCP (Redis) - Unauthenticated Redis [MITRE T1190]\n"
                "[HIGH] 203.0.113.50:3306/TCP (MySQL) - Exposed MySQL database [MITRE T1190]\n"
            ),
        )
        self._add_and_ingest(
            job_id="ir_1",
            tool="live-ir",
            team="blue",
            output="[HIGH] Listening socket 0.0.0.0:6379 (redis-server) [MITRE T1049]\n",
        )
        self._add_and_ingest(
            job_id="tls_1",
            tool="tls",
            team="red",
            output="[HIGH] Deprecated Legacy Protocol Enabled (TLSv1.0)\n",
        )
        siem_engine.run_correlation(self.store)
        incs = self.store.list_incidents(rule_id="CORR-004")
        by_ioc = {i["primary_ioc"]: i for i in incs}
        self.assertIn("port:6379", by_ioc)
        self.assertEqual(by_ioc["port:6379"]["severity"], "CRITICAL")
        self.assertTrue(any(k.startswith("perimeter:ports:3306") for k in by_ioc))

    def test_10_corr_005_perimeter_drift_regression(self):
        # Consecutive audits: second audit degrades with +1 CRITICAL
        self.store.insert_audit({
            "id": "aud_old",
            "profile": "web",
            "target": "https://corp.example",
            "grade": "A",
            "score": 92,
            "critical_count": 0,
            "high_count": 1,
            "medium_count": 1,
            "mitre_tags": ["T1595"],
            "tools": ["headers", "tls"],
            "created_at": 1000.0,
        })
        self.store.insert_audit({
            "id": "aud_new",
            "profile": "web",
            "target": "https://corp.example",
            "grade": "D",
            "score": 45,
            "critical_count": 1,
            "high_count": 2,
            "medium_count": 1,
            "mitre_tags": ["T1595", "T1190"],
            "tools": ["headers", "tls"],
            "created_at": 2000.0,
        })
        # Consecutive single-tool scans introducing a new HIGH finding
        self._add_and_ingest(
            job_id="hdr_old",
            tool="headers",
            team="red",
            args=["https://corp.example"],
            output="[MEDIUM] Missing Referrer-Policy\n",
            created_at=1000.0,
        )
        self._add_and_ingest(
            job_id="hdr_new",
            tool="headers",
            team="red",
            args=["https://corp.example"],
            output="[MEDIUM] Missing Referrer-Policy\n[CRITICAL] CRITICAL CORS Misconfiguration reflects Origin\n",
            created_at=2000.0,
        )

        siem_engine.run_correlation(self.store)
        incs = self.store.list_incidents(rule_id="CORR-005")
        iocs = {i["primary_ioc"] for i in incs}
        self.assertIn("audit:web:https://corp.example", iocs)
        self.assertIn("scan:headers:https://corp.example", iocs)

    def test_11_incident_lifecycle_and_notes_timeline(self):
        inc = self.store.create_incident(
            title="Manual Triage Ticket",
            severity="HIGH",
            primary_ioc="203.0.113.99",
            mitre_tags=["T1190"],
            note="Opened from alert review",
        )
        self.assertEqual(inc["status"], "OPEN")
        self.assertIsNone(inc["closed_at"])

        inv = self.store.update_incident(inc["id"], status="INVESTIGATING", assignee="alex", note="Checking WAF logs")
        self.assertEqual(inv["status"], "INVESTIGATING")
        self.assertEqual(inv["assignee"], "alex")

        note_res = self.store.add_incident_note(inc["id"], "Blocked IP on edge firewall", author="alex")
        self.assertIsNotNone(note_res)

        closed = self.store.update_incident(inc["id"], status="CLOSED", author="alex", note="Confirmed mitigated")
        self.assertEqual(closed["status"], "CLOSED")
        self.assertIsNotNone(closed["closed_at"])
        self.assertGreaterEqual(len(closed["notes"]), 4)

        with self.assertRaises(ValueError):
            self.store.update_incident(inc["id"], status="INVALID_STATE")

    def test_12_delete_job_prunes_findings_and_orphan_iocs(self):
        self._add_and_ingest(
            job_id="del_1",
            tool="ssh",
            team="blue",
            output="[CRITICAL] Brute force from 198.51.100.77\n",
        )
        self.assertEqual(len(self.store.list_findings(job_id="del_1")), 1)
        self.assertEqual(len(self.store.list_iocs(query="198.51.100.77")), 1)

        self.assertTrue(self.store.delete_job("del_1"))
        self.assertEqual(self.store.list_findings(job_id="del_1"), [])
        self.assertEqual(self.store.list_iocs(query="198.51.100.77"), [])

    def test_13_extensions_registry_alert_sink_and_compliance(self):
        received: list[dict] = []

        class _MemSink:
            name = "memory-webhook"

            def emit_incident(self, incident, context=None):
                received.append({"incident": incident, "ws": context.workspace_id if context else None})
                return True

        class _BrokenSink:
            name = "broken-sink"

            def emit_incident(self, incident, context=None):
                raise RuntimeError("network unreachable")

        class _NIS2Mapper:
            framework = "NIS2"

            def map_finding(self, finding):
                return [{"control": "Art. 21(2)(b)", "title": "Incident Handling"}]

        class _PDFExporter:
            format_name = "pdf"
            content_type = "application/pdf"

            def render(self, payload, context=None):
                return b"%PDF-1.7 mock"

        reg = extensions.get_registry()
        reg.register_alert_sink(_MemSink())
        reg.register_alert_sink(_BrokenSink())
        reg.register_compliance_mapper(_NIS2Mapper())
        reg.register_report_exporter(_PDFExporter())

        # Trigger CORR-001 -> must dispatch to _MemSink and survive _BrokenSink error
        self._add_and_ingest(job_id="e1", tool="ssh", team="blue", output="[CRITICAL] Attack from 203.0.113.71\n")
        self._add_and_ingest(job_id="e2", tool="pcap", team="blue", output="[ALERT] Scan from 203.0.113.71\n", run_correlate=True)

        self.assertEqual(len(received), 1)
        self.assertEqual(received[0]["incident"]["rule_id"], "CORR-001")
        self.assertEqual(received[0]["ws"], "default")
        self.assertEqual(reg.get_report_exporter("pdf").render({}), b"%PDF-1.7 mock")
        self.assertIn("NIS2", reg.map_finding_compliance({"mitre_id": "T1190"}))
        self.assertEqual(reg.resolve_tenant({"X-Athena-Workspace": "acme-corp"}).workspace_id, "acme-corp")

    def test_14_soc_overview_and_ioc_pivot(self):
        self._add_and_ingest(job_id="ov1", tool="ssh", team="blue", output="[CRITICAL] Attack from 203.0.113.55 [MITRE T1110.001]\n")
        self._add_and_ingest(job_id="ov2", tool="weblog", team="blue", output="[HIGH] SQLi from 203.0.113.55 [MITRE T1190]\n", run_correlate=True)

        ov = self.store.get_soc_overview()
        self.assertEqual(ov["schema_version"], "3.0")
        self.assertEqual(ov["findings_by_severity"]["CRITICAL"], 1)
        self.assertEqual(ov["findings_by_severity"]["HIGH"], 1)
        self.assertGreaterEqual(ov["correlated_ioc_count"], 1)
        self.assertGreaterEqual(ov["stats"]["open_incidents"], 1)
        self.assertIn("T1110.001", ov["mitre_counts"])

        piv = self.store.get_ioc_pivot("203.0.113.55")
        self.assertIsNotNone(piv)
        self.assertEqual(sorted(piv["tools"]), ["ssh", "weblog"])

    def test_15_idempotent_db_sync_and_legacy_history_merge(self):
        # Create a secondary DB (simulating offline Kali runs)
        kali_db = Path(self.tmpdir.name) / "kali_athena.db"
        kstore = storage.HistoryStore(kali_db)
        try:
            kstore.insert_job({
                "id": "kali_job_1",
                "source": "cli",
                "tool": "ssh",
                "tool_name": "SSH Analyzer",
                "team": "blue",
                "args": ["auth.log"],
                "status": "completed",
                "exit_code": 0,
                "output": "[CRITICAL] Brute force from 198.51.100.66 [MITRE T1110.001]\n",
                "created_at": 500.0,
                "finished_at": 501.0,
            })
            kstore.insert_job({
                "id": "kali_job_2",
                "source": "cli",
                "tool": "weblog",
                "tool_name": "Weblog Hunter",
                "team": "blue",
                "args": ["access.log"],
                "status": "completed",
                "exit_code": 0,
                "output": "[CRITICAL] LFI from 198.51.100.66 -> /etc/passwd [MITRE T1083]\n",
                "created_at": 510.0,
                "finished_at": 511.0,
            })
        finally:
            kstore.close()

        sync1 = siem_engine.sync_databases(self.store, kali_db)
        self.assertEqual(sync1["jobs_imported"], 2)
        self.assertEqual(sync1["jobs_skipped"], 0)
        self.assertGreaterEqual(sync1["findings_indexed"], 2)
        self.assertGreaterEqual(sync1["correlation"]["incidents_created"], 1)

        # Second sync must be 100% idempotent
        sync2 = siem_engine.sync_databases(self.store, kali_db)
        self.assertEqual(sync2["jobs_imported"], 0)
        self.assertEqual(sync2["jobs_skipped"], 2)

        # Also test legacy cli_history-only DB merge
        leg_db = Path(self.tmpdir.name) / "legacy_history.db"
        lconn = sqlite3.connect(str(leg_db))
        lconn.executescript(
            """
            CREATE TABLE cli_history (
                id TEXT PRIMARY KEY, kind TEXT, command TEXT, team TEXT, args_json TEXT,
                exit_code INTEGER, duration_sec REAL, summary TEXT, details TEXT, created_at REAL
            );
            INSERT INTO cli_history VALUES (
                'leg1', 'tool', 'pcap', 'blue', '["--demo"]', 0, 0.2, 'exit=0',
                '[ALERT] SYN scan from 198.51.100.66', 600.0
            );
            """
        )
        lconn.commit()
        lconn.close()
        sync_leg = siem_engine.sync_databases(self.store, leg_db)
        self.assertEqual(sync_leg["jobs_imported"], 1)

    def test_16_live_web_api_auto_indexes_and_reports_siem_stats(self):
        app.set_store(self.store)
        with app.JOBS_LOCK:
            app.JOBS.clear()
            app.ACTIVE_PROCS.clear()

        httpd = ThreadingHTTPServer(("127.0.0.1", 0), app.AthenaHTTPRequestHandler)
        base = f"http://127.0.0.1:{httpd.server_address[1]}"
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        try:
            req = urllib.request.Request(
                base + "/api/run",
                data=json.dumps({"tool": "weblog", "args": ["--demo"]}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=10) as r:
                jid = json.loads(r.read().decode("utf-8"))["job_id"]

            for _ in range(50):
                with urllib.request.urlopen(base + f"/api/job/{jid}", timeout=5) as r:
                    st_j = json.loads(r.read().decode("utf-8"))
                if st_j["status"] == "completed":
                    break
                time.sleep(0.1)

            with urllib.request.urlopen(base + "/api/status", timeout=5) as r:
                status_body = json.loads(r.read().decode("utf-8"))

            self.assertEqual(status_body["schema_version"], "3.0")
            self.assertGreater(status_body["total_findings"], 0)
            self.assertGreater(status_body["total_iocs"], 0)
        finally:
            httpd.shutdown()
            httpd.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
