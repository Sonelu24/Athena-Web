#!/usr/bin/env python3
# Copyright (c) 2026 Alexandru Iosif Mocanu (Sonelu). All rights reserved.
"""Deep unit & adversarial tests for Blue Team Batch 2: ioc, php2shell-detect, live-ir, sig-scan, weblog (55 tests)."""

import gzip
import json
import tempfile
import unittest
import zipfile
from pathlib import Path

from tests.tools import load_tool, run_tool_cli


class TestBlueIOCExtractor(unittest.TestCase):
    """11 focused tests for blue/ioc_extractor.py (ioc)."""

    @classmethod
    def setUpClass(cls):
        cls.mod = load_tool("blue/ioc_extractor.py")

    def test_01_help_cli(self):
        p = run_tool_cli("blue/ioc_extractor.py", ["--help"])
        self.assertEqual(p.returncode, 0)
        self.assertIn("--stix", p.stdout)

    def test_02_demo_cli(self):
        p = run_tool_cli("blue/ioc_extractor.py", ["--demo"])
        self.assertEqual(p.returncode, 0)
        self.assertIn("DEFANGED", p.stdout)

    def test_03_refang_and_defang_roundtrip(self):
        refanged = self.mod.refang_text("hxxps://evil[.]example[.]com/a and user[@]bad[.]net")
        self.assertIn("https://evil.example.com/a", refanged)
        self.assertIn("user@bad.net", refanged)
        self.assertEqual(self.mod.defang_ioc("https://evil.com/x", "urls"), "hxxps://evil[.]com/x")

    def test_04_ipv4_scope_and_no_private(self):
        res_all = self.mod.extract_iocs("10.0.0.5 contacted 198.51.100.42", include_private_ips=True)
        res_ext = self.mod.extract_iocs("10.0.0.5 contacted 198.51.100.42", include_private_ips=False)
        self.assertEqual(len(res_all["ipv4"]), 2)
        self.assertEqual(len(res_ext["ipv4"]), 1)
        self.assertEqual(res_ext["ipv4"][0]["ip"], "198.51.100.42")

    def test_05_ipv6_extraction(self):
        res = self.mod.extract_iocs("C2 at 2001:db8:85a3::8a2e:370:7334 active")
        self.assertIn("2001:db8:85a3::8a2e:370:7334", res["ipv6"])

    def test_06_extended_tlds_and_ignored_file_exts(self):
        text = "Beacon at drop.phish.shop and portal.evil.click, ignore payload.exe and backup.zip"
        res = self.mod.extract_iocs(text)
        self.assertIn("drop.phish.shop", res["domains"])
        self.assertIn("portal.evil.click", res["domains"])
        self.assertNotIn("payload.exe", res["domains"])
        self.assertNotIn("backup.zip", res["domains"])

    def test_07_sha512_sha256_sha1_md5_non_overlapping(self):
        h512 = "a" * 128
        h256 = "b" * 64
        h1 = "c" * 40
        hmd5 = "d" * 32
        res = self.mod.extract_iocs(f"{h512} {h256} {h1} {hmd5}")
        self.assertEqual(res["hashes"]["sha512"], [h512])
        self.assertEqual(res["hashes"]["sha256"], [h256])
        self.assertEqual(res["hashes"]["sha1"], [h1])
        self.assertEqual(res["hashes"]["md5"], [hmd5])

    def test_08_asn_cve_and_mitre_extraction(self):
        res = self.mod.extract_iocs("Origin AS13335 and AS15169 exploited CVE-2026-109618 via T1505.003")
        self.assertEqual(res["asns"], ["AS13335", "AS15169"])
        self.assertIn("CVE-2026-109618", res["cves"])
        self.assertIn("T1505.003", res["mitre_attack"])

    def test_09_registry_paths_and_crypto_wallets(self):
        text = r"HKLM\Software\Run\Evil C:\Users\Public\a.exe /etc/cron.d/bad bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"
        res = self.mod.extract_iocs(text)
        self.assertEqual(len(res["registry_keys"]), 1)
        self.assertGreaterEqual(len(res["file_paths"]), 2)
        self.assertEqual(len(res["crypto_wallets"]), 1)

    def test_10_stix_21_bundle_export(self):
        with tempfile.TemporaryDirectory() as tmp:
            stix = Path(tmp) / "bundle.json"
            self.assertEqual(run_tool_cli("blue/ioc_extractor.py", ["--demo", "--stix", str(stix)]).returncode, 0)
            bundle = json.loads(stix.read_text(encoding="utf-8"))
            self.assertEqual(bundle["type"], "bundle")
            self.assertGreater(len(bundle["objects"]), 5)

    def test_11_json_and_csv_refang_export(self):
        with tempfile.TemporaryDirectory() as tmp:
            jout = Path(tmp) / "iocs.json"
            cout = Path(tmp) / "iocs.csv"
            self.assertEqual(run_tool_cli("blue/ioc_extractor.py", ["--demo", "--refang", "-o", str(jout)]).returncode, 0)
            self.assertEqual(run_tool_cli("blue/ioc_extractor.py", ["--demo", "-o", str(cout)]).returncode, 0)
            jdata = json.loads(jout.read_text(encoding="utf-8"))
            self.assertEqual(jdata["mode"], "refang")
            self.assertIn("type,value", cout.read_text(encoding="utf-8"))


class TestBluePHP2ShellDetector(unittest.TestCase):
    """11 focused tests for blue/php2shell_detector.py (php2shell-detect)."""

    @classmethod
    def setUpClass(cls):
        cls.mod = load_tool("blue/php2shell_detector.py")

    def test_01_help_cli(self):
        p = run_tool_cli("blue/php2shell_detector.py", ["--help"])
        self.assertEqual(p.returncode, 0)
        self.assertIn("--export-rules", p.stdout)

    def test_02_demo_cli(self):
        p = run_tool_cli("blue/php2shell_detector.py", ["--demo"])
        self.assertEqual(p.returncode, 0)
        self.assertIn("CVE-2026-109618", p.stdout)

    def test_03_oom_longjmp_rce_detection(self):
        log = (
            '198.51.100.1 - - [27/Oct/2026:08:00:00 +0000] "POST /app.php HTTP/1.1" 500 0 "-" "curl"\n'
            '[client 198.51.100.1:4444] PHP Fatal error: Allowed memory size of 134217728 bytes exhausted\n'
            'zend_mm_heap corrupted during longjmp\n'
        )
        alerts = self.mod.analyze_logs(log)
        self.assertTrue(any("CVE-2026-109618" in a["cve"] for a in alerts))

    def test_04_worker_uaf_upload_progress_detection(self):
        log = '203.0.113.9 - - [27/Oct/2026:08:00:00 +0000] "POST /a.php?PHP_SESSION_UPLOAD_PROGRESS=x HTTP/1.1" 500 0 "-" "c"\n'
        alerts = self.mod.analyze_logs(log)
        self.assertTrue(any("CVE-2026-109619" in a["cve"] for a in alerts))

    def test_05_php_cgi_cve_2024_4577_detection(self):
        log = '192.0.2.5 - - [27/Oct/2026:08:00:00 +0000] "POST /cgi-bin/php-cgi.exe?%ADd+allow_url_include=1 HTTP/1.1" 200 10 "-" "c"\n'
        alerts = self.mod.analyze_logs(log)
        self.assertTrue(any("2024-4577" in a["cve"] or "CGI" in a["cve"] for a in alerts))

    def test_06_multi_layer_php_static_deobfuscation(self):
        fixture = self.mod._build_demo_encoded_fixture()
        res = self.mod.deobfuscate_php(fixture)
        self.assertGreaterEqual(res["layers"], 3)
        iocs = res["iocs"]
        self.assertTrue(
            any("203.0.113.66" in u for u in iocs.get("urls", []))
            or "203.0.113.66" in iocs.get("ips", [])
            or "203.0.113.66" in res["decoded"]
        )

    def test_07_clean_php_webroot_zero_findings(self):
        findings = self.mod.scan_webroot_map({"/var/www/index.php": "<?php echo htmlspecialchars('hello'); ?>"})
        self.assertEqual(findings, [])

    def test_08_direct_system_superglobal_webshell_dir_scan(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "shell.php").write_text("<?php system($_GET['c']); ?>", encoding="utf-8")
            findings = self.mod.scan_webroot_dir(Path(tmp))
            self.assertGreaterEqual(len(findings), 1)

    def test_09_sigma_and_wazuh_rule_exports(self):
        with tempfile.TemporaryDirectory() as tmp:
            written = self.mod.export_rules(Path(tmp))
            names = [p.name for p in written]
            self.assertTrue(any(n.endswith(".yml") for n in names))
            self.assertTrue(any(n.endswith(".xml") for n in names))

    def test_10_json_output_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "php2shell.json"
            self.assertEqual(run_tool_cli("blue/php2shell_detector.py", ["--demo", "-o", str(out)]).returncode, 0)
            data = json.loads(out.read_text(encoding="utf-8"))
            self.assertIn("log_alerts", data)

    def test_11_clean_logs_zero_alerts(self):
        log = '192.168.1.5 - - [27/Oct/2026:08:00:00 +0000] "GET /index.php HTTP/1.1" 200 100 "-" "Mozilla"\n'
        self.assertEqual(self.mod.analyze_logs(log), [])


class TestBlueLiveIR(unittest.TestCase):
    """11 focused tests for blue/live_ir.py (live-ir)."""

    @classmethod
    def setUpClass(cls):
        cls.mod = load_tool("blue/live_ir.py")

    def test_01_help_cli(self):
        p = run_tool_cli("blue/live_ir.py", ["--help"])
        self.assertEqual(p.returncode, 0)
        self.assertIn("--bundle", p.stdout)

    def test_02_demo_cli(self):
        p = run_tool_cli("blue/live_ir.py", ["--demo"])
        self.assertEqual(p.returncode, 0)
        self.assertIn("SHA-256", p.stdout)

    def test_03_system_info_fields(self):
        info = self.mod.collect_system_info()
        for key in ("hostname", "os", "architecture", "current_user", "collected_utc"):
            self.assertIn(key, info)

    def test_04_private_and_loopback_helper(self):
        self.assertTrue(self.mod._is_private_or_loopback("127.0.0.1"))
        self.assertTrue(self.mod._is_private_or_loopback("10.0.0.5"))
        self.assertTrue(self.mod._is_private_or_loopback("::1"))
        self.assertFalse(self.mod._is_private_or_loopback("8.8.8.8"))

    def test_05_split_host_port_ipv4_and_ipv6(self):
        self.assertEqual(self.mod._split_host_port("192.168.1.1:443"), ("192.168.1.1", 443))
        self.assertEqual(self.mod._split_host_port("[::1]:8080"), ("::1", 8080))

    def test_06_detects_encoded_powershell_lolbin(self):
        snap = {
            "processes": [{"pid": 1234, "name": "powershell.exe", "cmdline": "powershell.exe -nop -enc SQBFAFgA"}],
            "connections": [],
            "persistence": [],
        }
        alerts = self.mod.analyze_snapshot(snap)
        self.assertTrue(any(a["mitre"] == "T1059.001" for a in alerts))

    def test_07_detects_temp_path_staging_execution(self):
        snap = {
            "processes": [{"pid": 2222, "name": "upd.exe", "path": r"C:\Users\Public\upd.exe", "cmdline": r"C:\Users\Public\upd.exe"}],
            "network": [],
            "persistence": [],
        }
        alerts = self.mod.analyze_snapshot(snap)
        self.assertTrue(len(alerts) >= 1)

    def test_08_detects_suspicious_c2_socket_port(self):
        snap = {
            "processes": [{"pid": 4000, "name": "beacon.elf", "path": "/tmp/beacon.elf", "cmdline": "/tmp/beacon.elf"}],
            "network": [{"proto": "TCP", "local_ip": "10.0.0.5", "local_port": 50000, "remote_ip": "8.8.4.4", "remote_port": 4444, "state": "ESTABLISHED", "pid": 4000}],
            "persistence": [],
        }
        alerts = self.mod.analyze_snapshot(snap)
        self.assertTrue(any("4444" in a["detail"] for a in alerts))

    def test_09_detects_suspicious_persistence(self):
        snap = {
            "processes": [],
            "network": [],
            "persistence": [{"location": "HKCU\\Run", "name": "Updater", "command": "powershell -w hidden http://evil.example/a.ps1"}],
        }
        alerts = self.mod.analyze_snapshot(snap)
        self.assertGreaterEqual(len(alerts), 1)

    def test_10_clean_snapshot_zero_alerts(self):
        snap = {
            "processes": [{"pid": 1, "name": "systemd", "path": "/sbin/init", "cmdline": "/sbin/init"}],
            "network": [{"proto": "TCP", "local_ip": "127.0.0.1", "local_port": 8080, "remote_ip": "0.0.0.0", "remote_port": 0, "state": "LISTEN", "pid": 1}],
            "persistence": [{"location": "cron", "name": "logrotate", "command": "/usr/sbin/logrotate"}],
        }
        self.assertEqual(self.mod.analyze_snapshot(snap), [])

    def test_11_forensic_zip_bundle_and_sha256_custody(self):
        rep = self.mod.build_demo_report()
        h1 = self.mod.compute_snapshot_sha256(rep["snapshot"])
        h2 = self.mod.compute_snapshot_sha256(rep["snapshot"])
        self.assertEqual(h1, h2)
        with tempfile.TemporaryDirectory() as tmp:
            zpath = Path(tmp) / "bundle.zip"
            self.mod.export_forensic_bundle(rep, zpath)
            with zipfile.ZipFile(zpath) as zf:
                names = zf.namelist()
                self.assertIn("SHA256SUMS.txt", names)
                self.assertIn("triage_report.json", names)
            self.assertIn("Live Incident Response", self.mod.export_markdown(rep))


class TestBlueSigScanner(unittest.TestCase):
    """11 focused tests for blue/sig_scanner.py (sig-scan)."""

    @classmethod
    def setUpClass(cls):
        cls.mod = load_tool("blue/sig_scanner.py")

    def test_01_help_and_list_rules_cli(self):
        p = run_tool_cli("blue/sig_scanner.py", ["--list-rules"])
        self.assertEqual(p.returncode, 0)
        self.assertIn("20", p.stdout)

    def test_02_demo_cli(self):
        p = run_tool_cli("blue/sig_scanner.py", ["--demo"])
        self.assertEqual(p.returncode, 0)
        self.assertIn("CRITICAL", p.stdout)

    def test_03_builtin_20_rules_loaded(self):
        rules = self.mod.load_rules()
        self.assertEqual(len(rules), 20)

    def test_04_hex_wildcards_jumps_and_nibbles(self):
        rx = self.mod.compile_hex_pattern("47 49 46 38 ?? 61 [1-3] 3? 3F")
        self.assertIsNotNone(rx.search(b"GIF89aXX<?php"))
        self.assertIsNone(rx.search(b"PNG89aXX<?php"))

    def test_05_text_pattern_nocase_and_utf16le_wide(self):
        rx = self.mod.compile_text_pattern("Mimikatz", nocase=True, wide=True)
        self.assertIsNotNone(rx.search(b"running MIMIKATZ now"))
        self.assertIsNotNone(rx.search("mimikatz".encode("utf-16-le")))

    def test_06_regex_pattern_flags(self):
        rx = self.mod.compile_regex_pattern(r"eval\s*\(\s*base64_decode", "i")
        self.assertIsNotNone(rx.search(b"EVAL ( BASE64_DECODE($x))"))

    def test_07_safe_condition_evaluator(self):
        self.assertTrue(self.mod.evaluate_condition("any of them", {"$a"}, ["$a", "$b"]))
        self.assertFalse(self.mod.evaluate_condition("all of them", {"$a"}, ["$a", "$b"]))
        self.assertTrue(self.mod.evaluate_condition("2 of ($x*)", {"$x1", "$x2"}, ["$x1", "$x2", "$x3"]))
        self.assertTrue(self.mod.evaluate_condition("$a and not $b", {"$a"}, ["$a", "$b"]))

    def test_08_custom_yara_parser(self):
        yar = """
        rule Custom_Backdoor {
            meta:
                severity = "HIGH"
                mitre = "T1505.003"
            strings:
                $a = "secret_gate_99" nocase
                $h = { DE AD ?? EF }
            condition:
                $a and $h
        }
        """
        rules = self.mod.parse_yara_text(yar)
        self.assertEqual(len(rules), 1)
        res = self.mod.scan_bytes(b"xx SECRET_GATE_99 \xde\xad\x42\xef", "t.bin", rules)
        self.assertEqual(len(res["hits"]), 1)

    def test_09_scan_bytes_php_webshell_offset(self):
        rules = self.mod.load_rules()
        res = self.mod.scan_bytes(b"<?php @eval(base64_decode($_POST['x'])); ?>", "shell.php", rules)
        self.assertGreaterEqual(len(res["hits"]), 1)
        self.assertIn("sha256", res)

    def test_10_benign_file_zero_matches(self):
        rules = self.mod.load_rules()
        res = self.mod.scan_bytes(b"Hello from a totally benign readme file.\n", "readme.txt", rules)
        self.assertEqual(res["hits"], [])

    def test_11_sarif_markdown_and_json_exports(self):
        rep = self.mod.build_demo_report(self.mod.load_rules())
        sarif = self.mod.export_sarif(rep)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertGreater(len(sarif["runs"][0]["results"]), 0)
        self.assertIn("YARA-Style Signature Scan Report", self.mod.export_markdown(rep))


class TestBlueWeblogHunter(unittest.TestCase):
    """11 focused tests for blue/weblog_hunter.py (weblog)."""

    @classmethod
    def setUpClass(cls):
        cls.mod = load_tool("blue/weblog_hunter.py")

    def test_01_help_cli(self):
        p = run_tool_cli("blue/weblog_hunter.py", ["--help"])
        self.assertEqual(p.returncode, 0)
        self.assertIn("--export-blocklist", p.stdout)

    def test_02_demo_cli(self):
        p = run_tool_cli("blue/weblog_hunter.py", ["--demo"])
        self.assertEqual(p.returncode, 0)
        self.assertIn("CRITICAL", p.stdout)
        self.assertIn("T1505.003", p.stdout)

    def test_03_multi_pass_evasion_decoding(self):
        norm1, ev1 = self.mod.normalize_evasion_payload("/dl?f=%252e%252e%252fetc%252fpasswd")
        self.assertTrue(ev1)
        self.assertIn("../etc/passwd", norm1)
        norm2, ev2 = self.mod.normalize_evasion_payload("/q?id=1 UN/**/ION SEL/**/ECT 1")
        self.assertTrue(ev2)
        self.assertIn("UNION SELECT", norm2)
        norm3, ev3 = self.mod.normalize_evasion_payload("/x?q=%u003cscript%u003e")
        self.assertTrue(ev3)
        self.assertIn("<script>", norm3)

    def test_04_multi_format_apache_json_iis_modsec(self):
        lines = [
            '198.51.100.1 - - [31/Dec/2026:10:00:00 +0000] "GET /a HTTP/1.1" 200 100 "-" "Mozilla"',
            '{"time_iso8601":"2026-12-31T10:00:01Z","remote_addr":"198.51.100.2","method":"GET","uri":"/b","status":200,"body_bytes_sent":50}',
            "#Fields: date time c-ip cs-method cs-uri-stem cs-uri-query sc-status sc-bytes cs(User-Agent)",
            "2026-12-31 10:00:02 198.51.100.3 GET /admin.asp id=1 403 120 sqlmap",
            '[Thu Dec 31 10:00:03] [client 198.51.100.4:5555] ModSecurity: Access denied with code 403 [id "942100"] [msg "SQLi"] [uri "/api"]',
        ]
        events, fmts = self.mod.parse_log_stream(lines)
        self.assertEqual(len(events), 4)
        self.assertEqual(set(fmts.keys()), {"Apache/Nginx", "JSON", "IIS-W3C", "ModSecurity"})

    def test_05_rotated_gz_and_directory_ingestion(self):
        with tempfile.TemporaryDirectory() as tmp:
            gz = Path(tmp) / "access.log.1.gz"
            with gzip.open(gz, "wt", encoding="utf-8") as fh:
                fh.write('203.0.113.5 - - [31/Dec/2026:10:00:00 +0000] "GET /.env HTTP/1.1" 200 500 "-" "curl"\n')
            lines, loaded = self.mod.read_log_sources(Path(tmp))
            self.assertEqual(len(loaded), 1)
            events, _ = self.mod.parse_log_stream(lines)
            res = self.mod.analyze_web_events(events)
            self.assertEqual(res["critical_count"], 1)

    def test_06_xff_spoofing_vs_trust_proxy(self):
        ip_untrusted, spoof = self.mod.resolve_client_ip("198.51.100.20", "127.0.0.1", trust_proxy=False)
        self.assertEqual(ip_untrusted, "198.51.100.20")
        self.assertTrue(spoof)
        ip_trusted, spoof2 = self.mod.resolve_client_ip("10.0.0.1", "203.0.113.99, 10.0.0.1", trust_proxy=True)
        self.assertEqual(ip_trusted, "203.0.113.99")
        self.assertFalse(spoof2)

    def test_07_sqli_200_vs_403_severity_escalation(self):
        lines = [
            '198.51.100.1 - - [31/Dec/2026:10:00:00 +0000] "GET /x?id=1%20UNION%20SELECT%201 HTTP/1.1" 200 200 "-" "curl"',
            '198.51.100.2 - - [31/Dec/2026:10:00:01 +0000] "GET /x?id=1%20UNION%20SELECT%201 HTTP/1.1" 403 200 "-" "curl"',
        ]
        events, _ = self.mod.parse_log_stream(lines)
        res = self.mod.analyze_web_events(events)
        by_ip = {f["ip"]: f["severity"] for f in res["findings"]}
        self.assertEqual(by_ip["198.51.100.1"], "CRITICAL")
        self.assertEqual(by_ip["198.51.100.2"], "HIGH")

    def test_08_data_exfiltration_bytes_spike(self):
        lines = [
            f'192.168.1.5 - - [31/Dec/2026:10:00:0{i} +0000] "GET /page{i} HTTP/1.1" 200 1200 "-" "Mozilla"'
            for i in range(5)
        ] + ['203.0.113.8 - - [31/Dec/2026:10:00:09 +0000] "GET /api/export HTTP/1.1" 200 950000 "-" "curl"']
        events, _ = self.mod.parse_log_stream(lines)
        res = self.mod.analyze_web_events(events)
        self.assertTrue(any(f["category"] == "Data Exfiltration Spike" for f in res["findings"]))

    def test_09_webshell_beacon_and_timestamp_tampering(self):
        lines = [
            '192.0.2.10 - - [31/Dec/2026:01:00:00 +0000] "POST /uploads/s.php HTTP/1.1" 200 100 "-" "Mozilla"',
            '192.0.2.10 - - [31/Dec/2026:01:00:20 +0000] "POST /uploads/s.php HTTP/1.1" 200 100 "-" "Mozilla"',
            '192.0.2.10 - - [31/Dec/2026:01:00:40 +0000] "POST /uploads/s.php HTTP/1.1" 200 100 "-" "Mozilla"',
            '192.0.2.10 - - [31/Dec/2026:01:01:00 +0000] "POST /uploads/s.php HTTP/1.1" 200 100 "-" "Mozilla"',
            '192.168.1.2 - - [31/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 100 "-" "Mozilla"',
        ]
        events, _ = self.mod.parse_log_stream(lines)
        res = self.mod.analyze_web_events(events)
        cats = {f["category"] for f in res["findings"]}
        self.assertIn("Webshell POST C2 Beacon", cats)
        self.assertIn("Log Tampering / Timeline Anomaly", cats)

    def test_10_dirbuster_404_enumeration_and_clean_logs(self):
        clean_ev, _ = self.mod.parse_log_stream(['192.168.1.5 - - [31/Dec/2026:10:00:00 +0000] "GET /home HTTP/1.1" 200 800 "-" "Mozilla"'])
        self.assertEqual(self.mod.analyze_web_events(clean_ev)["findings"], [])
        scan_lines = [
            f'203.0.113.77 - - [31/Dec/2026:10:00:{i:02d} +0000] "GET /secret_{i} HTTP/1.1" 404 120 "-" "ffuf/2.1"'
            for i in range(18)
        ]
        scan_ev, _ = self.mod.parse_log_stream(scan_lines)
        res = self.mod.analyze_web_events(scan_ev, scan_threshold=15)
        self.assertTrue(any(f["category"] == "Directory / Endpoint Enumeration" for f in res["findings"]))

    def test_11_blocklist_and_sarif_md_json_exports(self):
        with tempfile.TemporaryDirectory() as tmp:
            bl = Path(tmp) / "deny.conf"
            sar = Path(tmp) / "web.sarif"
            md = Path(tmp) / "web.md"
            self.assertEqual(
                run_tool_cli("blue/weblog_hunter.py", ["--demo", "--export-blocklist", str(bl), "--blocklist-format", "ufw", "-o", str(sar)]).returncode,
                0,
            )
            self.assertIn("ufw insert 1 deny from", bl.read_text(encoding="utf-8"))
            self.assertEqual(json.loads(sar.read_text(encoding="utf-8"))["version"], "2.1.0")
            self.assertEqual(run_tool_cli("blue/weblog_hunter.py", ["--demo", "-o", str(md)]).returncode, 0)
            self.assertIn("# Athena Web", md.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
