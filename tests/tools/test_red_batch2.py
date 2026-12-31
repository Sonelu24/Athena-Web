#!/usr/bin/env python3
# Copyright (c) 2026 Alexandru Iosif Mocanu (Sonelu). All rights reserved.
"""
Phase 0C Modular Verification Suite - Red Team Batch 2 (55 tests = 11 per tool)
Covers:
  6.  red/tls_inspector.py      (tls)             - 11 tests
  7.  red/php2shell_auditor.py  (php2shell-audit) - 11 tests
  8.  red/takeover_hunter.py    (takeover)        - 11 tests
  9.  red/cloud_auditor.py      (cloud-audit)     - 11 tests
  10. red/port_scanner.py       (portscan)        - 11 tests
"""

import csv
import json
import socket
import struct
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from tests.tools import load_tool, run_tool_cli


class _MockURLResponse:
    def __init__(self, body: bytes, status: int = 200):
        self._body = body
        self.status = status

    def read(self, n: int = -1) -> bytes:
        return self._body if n < 0 else self._body[:n]

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


def _make_dns_response(qname: str, qtype: int, rcode: int, answer_rdata: bytes | None = None, answer_type: int | None = None) -> bytes:
    """Builds a minimal RFC 1035 DNS response packet for unit testing."""
    def _enc(name: str) -> bytes:
        return b"".join(bytes([len(p)]) + p.encode("ascii") for p in name.strip(".").split(".") if p) + b"\x00"

    q_wire = _enc(qname)
    ancount = 1 if answer_rdata is not None else 0
    flags = 0x8180 | (rcode & 0x000F)
    hdr = struct.pack("!HHHHHH", 0x1234, flags, 1, ancount, 0, 0)
    question = q_wire + struct.pack("!HH", qtype, 1)
    if answer_rdata is None:
        return hdr + question
    # Use RFC 1035 compression pointer 0xC00C pointing back to question name at offset 12
    ans = struct.pack("!HHHIH", 0xC00C, answer_type or qtype, 1, 300, len(answer_rdata)) + answer_rdata
    return hdr + question + ans


def _spawn_mock_tcp_server(handler_fn):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    port = srv.getsockname()[1]

    def _run():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                break
            try:
                conn.settimeout(1.5)
                handler_fn(conn)
            except OSError:
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

    threading.Thread(target=_run, daemon=True).start()
    return srv, port


# ===========================================================================
# 6. TLS Certificate Inspector (red/tls_inspector.py) - 11 Tests
# ===========================================================================
class TestTLSInspector(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_tool("red/tls_inspector.py")

    def _base_tls_info(self, **overrides):
        info = {
            "target": "secure.example.com:443",
            "hostname": "secure.example.com",
            "port": 443,
            "verified_chain": True,
            "aia_incomplete_chain": False,
            "tls_version": "TLSv1.3",
            "cipher_name": "TLS_AES_256_GCM_SHA384",
            "cipher_bits": 256,
            "subject_cn": "secure.example.com",
            "subject_org": "Example",
            "issuer_cn": "ISRG Root X1",
            "issuer_org": "Let's Encrypt",
            "serial_number": "1234",
            "sha256_fingerprint_short": "AA:BB...",
            "not_before": "2026-01-01 00:00 UTC",
            "not_after": "2026-04-01 00:00 UTC",
            "days_remaining": 60,
            "total_validity_days": 90,
            "sans": ["secure.example.com"],
            "ocsp_urls": ["http://ocsp.example.com"],
            "crl_urls": [],
            "revocation_checks": [],
            "legacy_protocols": [],
            "accepted_ciphers": [],
            "ct_subdomains": [],
        }
        info.update(overrides)
        return info

    def test_01_parse_target_variants(self):
        self.assertEqual(self.mod.parse_target("https://app.example.com:8443/path"), ("app.example.com", 8443))
        self.assertEqual(self.mod.parse_target("api.example.com:9443"), ("api.example.com", 9443))
        self.assertEqual(self.mod.parse_target("example.com/test"), ("example.com", 443))

    def test_02_parse_rdn_flattening(self):
        rdn = ((("commonName", "example.com"),), (("organizationName", "Acme Inc"),))
        self.assertEqual(self.mod.parse_rdn(rdn), {"commonName": "example.com", "organizationName": "Acme Inc"})

    def test_03_evaluate_perfect_tls13_grade_a(self):
        rep = self.mod.evaluate_tls_security(self._base_tls_info())
        self.assertEqual(rep["score"], 100)
        self.assertIn("A", rep["grade"])
        self.assertEqual(rep["findings"], [])

    def test_04_evaluate_untrusted_self_signed(self):
        rep = self.mod.evaluate_tls_security(self._base_tls_info(verified_chain=False))
        self.assertTrue(any(f["severity"] == "CRITICAL" and "Untrusted" in f["title"] for f in rep["findings"]))
        self.assertLessEqual(rep["score"], 60)

    def test_05_evaluate_aia_incomplete_chain(self):
        rep = self.mod.evaluate_tls_security(self._base_tls_info(verified_chain=True, aia_incomplete_chain=True))
        self.assertTrue(any(f["severity"] == "LOW" and "AIA" in f["title"] for f in rep["findings"]))

    def test_06_evaluate_expired_and_imminent_expiry(self):
        rep_exp = self.mod.evaluate_tls_security(self._base_tls_info(days_remaining=-5))
        self.assertTrue(any(f["severity"] == "CRITICAL" and "Expired" in f["title"] for f in rep_exp["findings"]))
        rep_soon = self.mod.evaluate_tls_security(self._base_tls_info(days_remaining=7, total_validity_days=500))
        self.assertTrue(any(f["severity"] == "HIGH" and "Imminent" in f["title"] for f in rep_soon["findings"]))
        self.assertTrue(any(f["severity"] == "LOW" and "398-day" in f["detail"] for f in rep_soon["findings"]))

    def test_07_evaluate_legacy_tls_and_weak_ciphers(self):
        rep1 = self.mod.evaluate_tls_security(self._base_tls_info(legacy_protocols=["TLSv1.0"], tls_version="TLSv1.2", cipher_name="TLS_RSA_WITH_AES_128_CBC_SHA", cipher_bits=128))
        titles = [f["title"] for f in rep1["findings"]]
        self.assertTrue(any("Deprecated Legacy Protocol" in t for t in titles))
        self.assertTrue(any("Forward Secrecy" in t for t in titles))
        self.assertTrue(any("CBC-Mode" in t for t in titles))

        rep2 = self.mod.evaluate_tls_security(self._base_tls_info(cipher_name="RC4-MD5", cipher_bits=128))
        self.assertTrue(any(f["severity"] == "CRITICAL" and "Broken" in f["title"] for f in rep2["findings"]))

    def test_08_evaluate_enumerated_3des_sweet32(self):
        rep = self.mod.evaluate_tls_security(self._base_tls_info(
            accepted_ciphers=[{"family": "TLS 1.2 3DES (Weak)", "cipher": "DES-CBC3-SHA", "protocol": "TLSv1.2", "bits": 112}]
        ))
        self.assertTrue(any("Sweet32" in f["title"] for f in rep["findings"]))

    def test_09_query_crt_sh_mocked_and_dedup(self):
        payload = json.dumps([
            {"name_value": "*.example.com\napi.example.com\nadmin.example.com"},
            {"name_value": "api.example.com\nunrelated.other.org"},
        ]).encode("utf-8")
        with mock.patch.object(self.mod.urllib.request, "urlopen", return_value=_MockURLResponse(payload)):
            subs = self.mod.query_crt_sh("www.example.com")
            self.assertEqual(subs, ["admin.example.com", "api.example.com"])

    def test_10_check_revocation_reachability_mocked(self):
        with mock.patch.object(self.mod.urllib.request, "urlopen", side_effect=[_MockURLResponse(b"ok", 200), OSError("timeout")]):
            res = self.mod.check_revocation_reachability(["http://ocsp.a.test", "http://crl.a.test"])
            self.assertTrue(res[0]["reachable"])
            self.assertFalse(res[1]["reachable"])

    def test_11_cli_demo_and_json_export(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "tls.json"
            proc = run_tool_cli("red/tls_inspector.py", ["--demo", "-o", str(out)])
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            data = json.loads(out.read_text(encoding="utf-8"))
            self.assertIn("findings", data)
            self.assertGreater(len(data["findings"]), 0)


# ===========================================================================
# 7. PHP2Shell Exposure Auditor (red/php2shell_auditor.py) - 11 Tests
# ===========================================================================
class TestPHP2ShellAuditor(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_tool("red/php2shell_auditor.py")

    def test_01_parse_php_version_formats(self):
        self.assertEqual(self.mod.parse_php_version("X-Powered-By: PHP/8.3.14"), (8, 3, 14))
        self.assertEqual(self.mod.parse_php_version("FROM php:8.4.27-fpm-alpine"), (8, 4, 27))
        self.assertIsNone(self.mod.parse_php_version("Server: nginx/1.26.0"))

    def test_02_parse_php_ini_comments_and_sections(self):
        ini = "[PHP]\n; comment line\nexpose_php = Off ; inline\ndisable_functions = exec,system\n"
        parsed = self.mod.parse_php_ini(ini)
        self.assertEqual(parsed["expose_php"], "Off")
        self.assertEqual(parsed["disable_functions"], "exec,system")

    def test_03_evaluate_vulnerable_83_below_floor(self):
        rep = self.mod.evaluate_exposure("app.test", {"X-Powered-By": "PHP/8.3.14"}, {})
        self.assertTrue(any(f["severity"] == "CRITICAL" and "8.3.14 < 8.3.36" in f["title"] for f in rep["findings"]))

    def test_04_evaluate_patched_83_36_clean(self):
        hardened_ini = {
            "expose_php": "Off",
            "session.upload_progress.enabled": "Off",
            "zend.fatal_error_backtraces": "Off",
            "disable_functions": "exec,system,shell_exec",
        }
        rep = self.mod.evaluate_exposure("app.test", {"Server": "nginx"}, hardened_ini, dockerfile_text="FROM php:8.3.36-fpm")
        self.assertFalse(any(f["severity"] in ("CRITICAL", "HIGH") for f in rep["findings"]))

    def test_05_evaluate_eol_php74_critical(self):
        rep = self.mod.evaluate_exposure("legacy.test", {"X-Powered-By": "PHP/7.4.33"}, {})
        self.assertTrue(any(f["severity"] == "CRITICAL" and "End-of-Life" in f["title"] for f in rep["findings"]))

    def test_06_evaluate_apache_mod_php_sapi(self):
        rep = self.mod.evaluate_exposure("modphp.test", {"Server": "Apache/2.4.59 (Debian) PHP/8.3.36"}, {})
        self.assertTrue(any(f["severity"] == "HIGH" and "mod_php" in f["title"] for f in rep["findings"]))

    def test_07_evaluate_php_ini_weak_directives(self):
        ini = {
            "session.upload_progress.enabled": "On",
            "zend.fatal_error_backtraces": "On",
            "disable_functions": "",
        }
        rep = self.mod.evaluate_exposure("ini.test", {}, ini)
        titles = [f["title"] for f in rep["findings"]]
        self.assertTrue(any("Upload Progress" in t for t in titles))
        self.assertTrue(any("Backtraces" in t for t in titles))
        self.assertTrue(any("disable_functions" in t for t in titles))

    def test_08_audit_composer_data_eol_and_unpatched_platform(self):
        issues = self.mod.audit_composer_data({
            "require": {"php": "^8.1 || ^8.3"},
            "config": {"platform": {"php": "8.3.14"}},
        })
        self.assertEqual(len(issues), 2)
        self.assertTrue(all(i["severity"] == "HIGH" for i in issues))

    def test_09_evaluate_dockerfile_banner_detection(self):
        rep = self.mod.evaluate_exposure("docker.test", {}, {}, dockerfile_text="FROM php:8.4.10-apache\nRUN apt-get install libapache2-mod-php")
        self.assertEqual(rep["detected_php_version"], "8.4.10")
        self.assertTrue(any(f["severity"] == "CRITICAL" for f in rep["findings"]))
        self.assertTrue(any("mod_php" in f["title"] for f in rep["findings"]))

    def test_10_export_report_json_and_csv(self):
        rep = self.mod.evaluate_exposure("demo.test", self.mod.DEMO_HEADERS, self.mod.parse_php_ini(self.mod.DEMO_PHP_INI))
        with tempfile.TemporaryDirectory() as td:
            jf = Path(td) / "php.json"
            cf = Path(td) / "php.csv"
            self.mod.export_report(rep, str(jf))
            self.mod.export_report([rep], str(cf))
            self.assertEqual(json.loads(jf.read_text(encoding="utf-8"))["detected_php_version"], "8.3.14")
            rows = list(csv.DictReader(cf.read_text(encoding="utf-8").splitlines()))
            self.assertEqual(len(rows), 1)

    def test_11_cli_demo_and_write_hardened_ini(self):
        with tempfile.TemporaryDirectory() as td:
            ini_out = Path(td) / "99-php2shell-hardening.ini"
            proc = run_tool_cli("red/php2shell_auditor.py", ["--demo", "--write-hardened-ini", str(ini_out)])
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertTrue(ini_out.is_file())
            self.assertIn("session.upload_progress.enabled = Off", ini_out.read_text(encoding="utf-8"))


# ===========================================================================
# 8. Subdomain Takeover Hunter (red/takeover_hunter.py) - 11 Tests
# ===========================================================================
class TestTakeoverHunter(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_tool("red/takeover_hunter.py")

    def test_01_parse_clean_domain(self):
        self.assertEqual(self.mod.parse_clean_domain("https://Sub.Example.COM:8443/login."), "sub.example.com")
        self.assertEqual(self.mod.parse_clean_domain("docs.example.com."), "docs.example.com")

    def test_02_dns_name_encode_decode_and_compression(self):
        wire = self.mod.encode_dns_name("docs.example.com")
        self.assertEqual(wire, b"\x04docs\x07example\x03com\x00")
        # Build packet with a compressed pointer referencing offset 0
        pkt = wire + b"\x03api\xc0\x05"
        name, next_off = self.mod.decode_dns_name(pkt, len(wire))
        self.assertEqual(name, "api.example.com")
        self.assertEqual(next_off, len(pkt))

    def test_03_build_dns_query_and_parse_response_cname_a_txt_mx(self):
        tid, qpkt = self.mod.build_dns_query("docs.example.com", self.mod.QTYPE_CNAME, txid=0x4242)
        self.assertEqual(tid, 0x4242)
        self.assertGreater(len(qpkt), 12)

        a_pkt = _make_dns_response("docs.example.com", self.mod.QTYPE_A, 0, socket.inet_aton("93.184.216.34"))
        parsed_a = self.mod.parse_dns_response(a_pkt)
        self.assertEqual(parsed_a["rcode_name"], "NOERROR")
        self.assertEqual(parsed_a["answers"][0]["value"], "93.184.216.34")

        nx_pkt = _make_dns_response("dead.example.com", self.mod.QTYPE_A, 3)
        self.assertEqual(self.mod.parse_dns_response(nx_pkt)["rcode_name"], "NXDOMAIN")

        txt_data = b"\x0ev=spf1 -all ok"
        txt_pkt = _make_dns_response("example.com", self.mod.QTYPE_TXT, 0, txt_data)
        self.assertEqual(self.mod.parse_dns_response(txt_pkt)["answers"][0]["value"], "v=spf1 -all ok")

    def test_04_match_provider_by_cname_coverage(self):
        self.assertEqual(self.mod.match_provider_by_cname("acme.github.io")["provider"], "GitHub Pages")
        self.assertEqual(self.mod.match_provider_by_cname("acme.s3.amazonaws.com")["provider"], "AWS S3 Bucket")
        self.assertEqual(self.mod.match_provider_by_cname("acme.azurewebsites.net")["provider"], "Microsoft Azure App Service")
        self.assertEqual(self.mod.match_provider_by_cname("acme.herokuapp.com")["provider"], "Heroku")
        self.assertEqual(self.mod.match_provider_by_cname("acme.vercel.app")["provider"], "Vercel")
        self.assertIsNone(self.mod.match_provider_by_cname("www.custom-corp.internal"))

    def test_05_audit_single_subdomain_nxdomain_azure_vulnerable(self):
        fake_trace = {
            "subdomain": "portal.example.com",
            "cname_chain": ["old-portal.azurewebsites.net"],
            "final_cname": "old-portal.azurewebsites.net",
            "resolved_ips": [],
            "final_rcode": 3,
            "final_rcode_name": "NXDOMAIN",
        }
        with mock.patch.object(self.mod, "trace_cname_chain", return_value=fake_trace):
            res = self.mod.audit_single_subdomain("portal.example.com")
            self.assertEqual(res["status"], "VULNERABLE")
            self.assertEqual(res["severity"], "CRITICAL")

    def test_06_audit_single_subdomain_dangling_custom_nxdomain(self):
        fake_trace = {
            "subdomain": "old.example.com",
            "cname_chain": ["retired.vendor.invalid"],
            "final_cname": "retired.vendor.invalid",
            "resolved_ips": [],
            "final_rcode": 3,
            "final_rcode_name": "NXDOMAIN",
        }
        with mock.patch.object(self.mod, "trace_cname_chain", return_value=fake_trace):
            res = self.mod.audit_single_subdomain("old.example.com")
            self.assertEqual(res["status"], "DANGLING_NXDOMAIN")
            self.assertEqual(res["severity"], "HIGH")

    def test_07_audit_single_subdomain_http_fingerprint_github_pages(self):
        fake_trace = {
            "subdomain": "docs.example.com",
            "cname_chain": ["org-old.github.io"],
            "final_cname": "org-old.github.io",
            "resolved_ips": ["185.199.108.153"],
            "final_rcode": 0,
            "final_rcode_name": "NOERROR",
        }
        with mock.patch.object(self.mod, "trace_cname_chain", return_value=fake_trace), \
             mock.patch.object(self.mod, "probe_http_banner", return_value=(404, "There isn't a GitHub Pages site here.")):
            res = self.mod.audit_single_subdomain("docs.example.com")
            self.assertEqual(res["status"], "VULNERABLE")
            self.assertEqual(res["severity"], "CRITICAL")
            self.assertEqual(res["provider"], "GitHub Pages")

    def test_08_audit_single_subdomain_active_safe_cloud(self):
        fake_trace = {
            "subdomain": "docs.example.com",
            "cname_chain": ["org-live.github.io"],
            "final_cname": "org-live.github.io",
            "resolved_ips": ["185.199.108.153"],
            "final_rcode": 0,
            "final_rcode_name": "NOERROR",
        }
        with mock.patch.object(self.mod, "trace_cname_chain", return_value=fake_trace), \
             mock.patch.object(self.mod, "probe_http_banner", return_value=(200, "<html>Welcome to Live Docs</html>")):
            res = self.mod.audit_single_subdomain("docs.example.com")
            self.assertEqual(res["status"], "SAFE")

    def test_09_audit_deep_dns_dangling_ns_mx_spf(self):
        def _fake_query(dom, qtype=5, resolver="1.1.1.1", timeout=3.0):
            if dom == "example.com" and qtype == self.mod.QTYPE_NS:
                return {"rcode": 0, "rcode_name": "NOERROR", "answers": [{"type": self.mod.QTYPE_NS, "value": "ns1.dead-ns.invalid"}]}
            if dom == "example.com" and qtype == self.mod.QTYPE_MX:
                return {"rcode": 0, "rcode_name": "NOERROR", "answers": [{"type": self.mod.QTYPE_MX, "value": "10 mx.dead-mail.invalid"}]}
            if dom == "example.com" and qtype == self.mod.QTYPE_TXT:
                return {"rcode": 0, "rcode_name": "NOERROR", "answers": [{"type": self.mod.QTYPE_TXT, "value": "v=spf1 include:dead-spf.invalid ~all"}]}
            return {"rcode": 3, "rcode_name": "NXDOMAIN", "answers": []}

        with mock.patch.object(self.mod, "query_dns", side_effect=_fake_query):
            findings = self.mod.audit_deep_dns("example.com")
            types = {f["record_type"] for f in findings}
            self.assertIn("NS", types)
            self.assertIn("MX", types)
            self.assertIn("SPF (TXT)", types)

    def test_10_export_markdown_report(self):
        md = self.mod.export_markdown(self.mod.build_demo_report())
        self.assertIn("Subdomain Takeover", md)
        self.assertIn("GitHub Pages", md)

    def test_11_cli_demo_and_json_export(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "takeover.json"
            proc = run_tool_cli("red/takeover_hunter.py", ["--demo", "-o", str(out)])
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            data = json.loads(out.read_text(encoding="utf-8"))
            self.assertGreater(len(data["results"]), 0)


# ===========================================================================
# 9. Cloud Bucket Auditor (red/cloud_auditor.py) - 11 Tests
# ===========================================================================
class TestCloudAuditor(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_tool("red/cloud_auditor.py")

    def test_01_sanitize_bucket_and_azure_names(self):
        self.assertEqual(self.mod.sanitize_bucket_name("https://Acme_Corp.Example.com/"), "acme-corp-example-com")
        self.assertEqual(self.mod.sanitize_azure_account("Acme-Corp_2026!"), "acmecorp2026")

    def test_02_format_bytes_units(self):
        self.assertEqual(self.mod.format_bytes(512), "512 B")
        self.assertEqual(self.mod.format_bytes(2048), "2.0 KB")
        self.assertEqual(self.mod.format_bytes(5 * 1024 * 1024), "5.0 MB")

    def test_03_generate_permutations_default_exact_custom(self):
        default_p = self.mod.generate_permutations("acme")
        self.assertGreaterEqual(len(default_p), 15)
        self.assertIn("acme-backups", default_p)
        self.assertEqual(self.mod.generate_permutations("acme", exact=True), ["acme"])
        self.assertEqual(self.mod.generate_permutations("acme", custom_words=["", "logs", "logs"]), ["acme", "acme-logs"])

    def test_04_classify_sensitive_key_categories(self):
        self.assertEqual(self.mod.classify_sensitive_key("app/.env.production"), "Environment Secrets")
        self.assertEqual(self.mod.classify_sensitive_key("infra/terraform.tfstate"), "Terraform State")
        self.assertEqual(self.mod.classify_sensitive_key("keys/id_rsa"), "Private Key / Cert")
        self.assertEqual(self.mod.classify_sensitive_key("db/prod_dump.sql.gz"), "Database Dump")
        self.assertEqual(self.mod.classify_sensitive_key("exports/customers_2026.csv"), "PII / Financial Data")
        self.assertIsNone(self.mod.classify_sensitive_key("static/img/logo.png"))

    def test_05_parse_xml_listing_s3_and_truncated(self):
        xml = (
            b'<?xml version="1.0" encoding="UTF-8"?>'
            b'<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
            b"<IsTruncated>true</IsTruncated>"
            b"<Contents><Key>prod/.env</Key><Size>1200</Size></Contents>"
            b"<Contents><Key>assets/logo.png</Key><Size>4000</Size></Contents>"
            b"</ListBucketResult>"
        )
        parsed = self.mod.parse_xml_listing(xml, "AWS S3")
        self.assertTrue(parsed["is_xml_listing"])
        self.assertTrue(parsed["is_truncated"])
        self.assertEqual(parsed["object_count"], 2)
        self.assertEqual(parsed["total_bytes"], 5200)
        self.assertEqual(len(parsed["sensitive_files"]), 1)
        self.assertEqual(parsed["sensitive_files"][0]["key"], "prod/.env")

    def test_06_parse_xml_listing_azure_blobs(self):
        xml = (
            b'<?xml version="1.0" encoding="utf-8"?>'
            b"<EnumerationResults><Blobs>"
            b"<Blob><Name>backups/db.sql</Name><Properties><Content-Length>90000</Content-Length></Properties></Blob>"
            b"</Blobs><NextMarker>page2</NextMarker></EnumerationResults>"
        )
        parsed = self.mod.parse_xml_listing(xml, "Azure Blob")
        self.assertTrue(parsed["is_xml_listing"])
        self.assertTrue(parsed["is_truncated"])
        self.assertEqual(parsed["object_count"], 1)
        self.assertEqual(parsed["sensitive_files"][0]["category"], "Database Dump")

    def test_07_evaluate_probe_all_states(self):
        xml_sens = b"<ListBucketResult><Contents><Key>.env</Key><Size>100</Size></Contents></ListBucketResult>"
        xml_plain = b"<ListBucketResult><Contents><Key>index.html</Key><Size>100</Size></Contents></ListBucketResult>"
        self.assertEqual(self.mod._evaluate_probe("AWS S3", "b", "u", 200, xml_sens)["severity"], "CRITICAL")
        self.assertEqual(self.mod._evaluate_probe("AWS S3", "b", "u", 200, xml_plain)["severity"], "HIGH")
        self.assertEqual(self.mod._evaluate_probe("AWS S3", "b", "u", 200, b"<html>hi</html>")["status"], "PUBLIC_WEB")
        self.assertEqual(self.mod._evaluate_probe("AWS S3", "b", "u", 403, b"AccessDenied")["status"], "PRIVATE_EXISTS")
        self.assertEqual(self.mod._evaluate_probe("AWS S3", "b", "u", 301, b"")["status"], "PRIVATE_EXISTS")
        self.assertEqual(self.mod._evaluate_probe("AWS S3", "b", "u", 404, b"NoSuchBucket")["status"], "NOT_FOUND")
        self.assertEqual(self.mod._evaluate_probe("AWS S3", "b", "u", None, b"")["status"], "UNREACHABLE")

    def test_08_extract_buckets_from_url_all_four_providers(self):
        html = (
            b'<img src="https://acme-media.s3.us-east-1.amazonaws.com/a.png">'
            b'<a href="https://s3.amazonaws.com/acme-legacy/f.zip">dl</a>'
            b'<img src="https://storage.googleapis.com/acme-gcp-assets/b.png">'
            b'<script src="https://acmecorp.blob.core.windows.net/public/app.js"></script>'
            b'<img src="https://acme-space.fra1.digitaloceanspaces.com/c.png">'
        )
        with mock.patch.object(self.mod, "_http_get_metadata", return_value=(200, html, {})):
            found = self.mod.extract_buckets_from_url("https://acme.example")
            self.assertIn(("s3", "acme-media", ""), found)
            self.assertIn(("s3", "acme-legacy", ""), found)
            self.assertIn(("gcp", "acme-gcp-assets", ""), found)
            self.assertIn(("azure", "acmecorp", "public"), found)
            self.assertIn(("do", "acme-space", "fra1"), found)

    def test_09_probe_s3_mocked_integration(self):
        with mock.patch.object(self.mod, "_http_get_metadata", return_value=(403, b"<Error><Code>AccessDenied</Code></Error>", {})):
            res = self.mod.probe_s3("acme-private-bucket")
            self.assertEqual(res["status"], "PRIVATE_EXISTS")
            self.assertEqual(res["provider"], "AWS S3")

    def test_10_export_markdown_report(self):
        md = self.mod.export_markdown(self.mod.build_demo_report())
        self.assertIn("Cloud Bucket & Public Storage", md)
        self.assertIn("AWS S3", md)

    def test_11_cli_demo_and_json_export(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "cloud.json"
            proc = run_tool_cli("red/cloud_auditor.py", ["--demo", "-o", str(out)])
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            data = json.loads(out.read_text(encoding="utf-8"))
            self.assertGreater(len(data["findings"]), 0)


# ===========================================================================
# 10. Stealth Port & Origin Auditor (red/port_scanner.py) - 11 Tests
# ===========================================================================
class TestPortScanner(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_tool("red/port_scanner.py")

    def test_01_parse_target_spec_url_domain_ip_ipv6_cidr(self):
        self.assertEqual(self.mod.parse_target_spec("https://App.Example.com:8443/path")["hostname"], "app.example.com")
        self.assertEqual(self.mod.parse_target_spec("app.example.com:8080")["hostname"], "app.example.com")
        self.assertEqual(self.mod.parse_target_spec("127.0.0.1")["ips"], ["127.0.0.1"])
        self.assertEqual(self.mod.parse_target_spec("[::1]")["ips"], ["::1"])
        cidr = self.mod.parse_target_spec("10.0.0.0/30")
        self.assertEqual(cidr["kind"], "cidr")
        self.assertEqual(cidr["ips"], ["10.0.0.1", "10.0.0.2"])
        trunc = self.mod.parse_target_spec("10.0.0.0/22", max_cidr_hosts=5)
        self.assertTrue(trunc["truncated"])
        self.assertEqual(len(trunc["ips"]), 5)

    def test_02_parse_ports_presets_ranges_and_errors(self):
        self.assertEqual(self.mod.parse_ports("high-risk"), self.mod.HIGH_RISK_PORTS)
        self.assertEqual(self.mod.parse_ports("top"), self.mod.TOP_PORTS)
        self.assertEqual(self.mod.parse_ports("22,80,8000-8002,80"), [22, 80, 8000, 8001, 8002])
        with self.assertRaises(ValueError):
            self.mod.parse_ports("70000")
        with self.assertRaises(ValueError):
            self.mod.parse_ports("100-50")

    def test_03_parse_jitter_ranges(self):
        self.assertEqual(self.mod.parse_jitter("0.2-0.8"), (0.2, 0.8))
        self.assertEqual(self.mod.parse_jitter("1.2-0.3"), (0.3, 1.2))
        self.assertEqual(self.mod.parse_jitter("0.5"), (0.5, 0.5))
        self.assertEqual(self.mod.parse_jitter(None), (0.35, 1.15))

    def test_04_detect_cdn_waf_cidr_and_ptr(self):
        self.assertEqual(self.mod.detect_cdn_waf("104.16.10.5", ptr_name=""), "Cloudflare")
        self.assertEqual(self.mod.detect_cdn_waf("151.101.1.69", ptr_name=""), "Fastly")
        self.assertEqual(self.mod.detect_cdn_waf("93.184.216.34", ptr_name="server-1.cloudfront.net"), "AWS CloudFront")
        self.assertIsNone(self.mod.detect_cdn_waf("93.184.216.34", ptr_name="origin.example.com"))

    def test_05_extract_spf_origin_ips_and_unmask_origin(self):
        spf = self.mod.extract_spf_origin_ips(["v=spf1 ip4:93.184.216.34/32 ip6:2606:2800:220:1::1 -all", "google-site-verification=123"])
        self.assertEqual(spf, ["93.184.216.34", "2606:2800:220:1::1"])

        def _fake_dns(name, qtype, resolver="1.1.1.1", timeout=2.5):
            if qtype == self.mod.QTYPE_TXT:
                return ["v=spf1 ip4:93.184.216.34 ip4:104.16.10.5 -all"]
            if qtype == self.mod.QTYPE_MX:
                return [{"preference": 10, "exchange": "mail.example.com"}]
            if name == "mail.example.com" and qtype == self.mod.QTYPE_A:
                return ["1.2.3.4"]
            return []

        with mock.patch.object(self.mod, "query_dns_wire", side_effect=_fake_dns), \
             mock.patch.object(self.mod, "detect_cdn_waf", side_effect=lambda ip, **kw: "Cloudflare" if ip.startswith("104.16.") else None):
            leaks = self.mod.unmask_origin_ips("example.com", edge_ips={"104.16.10.5"}, allow_external_api=False)
            leak_ips = {item["ip"] for item in leaks}
            self.assertIn("93.184.216.34", leak_ips)
            self.assertIn("1.2.3.4", leak_ips)
            self.assertNotIn("104.16.10.5", leak_ips)

    def test_06_safe_protocol_probes_redis_docker_memcached_ftp_mysql(self):
        # 1. Unauth Redis (+PONG)
        def _redis_ok(conn):
            if b"PING" in conn.recv(64):
                conn.sendall(b"+PONG\r\n")

        # 2. Unauth Docker API
        def _docker_ok(conn):
            conn.recv(256)
            conn.sendall(b'HTTP/1.0 200 OK\r\n\r\n{"ApiVersion":"1.45","Version":"26.1"}')

        # 3. Unauth Memcached
        def _mem_ok(conn):
            conn.recv(64)
            conn.sendall(b"STAT pid 1234\r\nSTAT version 1.6.22\r\nEND\r\n")

        # 4. Anonymous FTP
        def _ftp_anon(conn):
            conn.sendall(b"220 vsFTPd 3.0.5 ready\r\n")
            conn.recv(64)
            conn.sendall(b"331 Please specify password\r\n")
            conn.recv(64)
            conn.sendall(b"230 Login successful.\r\n")

        # 5. MySQL protocol v10 greeting
        def _mysql_greet(conn):
            conn.sendall(b"\x20\x00\x00\x00\x0a8.0.36-MariaDB\x00" + b"\x00" * 16)

        cases = [
            (_redis_ok, 6379, "CRITICAL", "Redis"),
            (_docker_ok, 2375, "CRITICAL", "Docker-API"),
            (_mem_ok, 11211, "HIGH", "Memcached"),
            (_ftp_anon, 21, "HIGH", "FTP"),
            (_mysql_greet, 3306, "HIGH", "MySQL"),
        ]
        for fn, virtual_port, expected_sev, expected_svc in cases:
            srv, real_port = _spawn_mock_tcp_server(fn)
            try:
                with socket.create_connection(("127.0.0.1", real_port), timeout=2.0) as cli:
                    cli.settimeout(2.0)
                    info = self.mod._analyze_open_socket(cli, "127.0.0.1", virtual_port, 2.0)
                    self.assertEqual(info["severity"], expected_sev, msg=f"Port {virtual_port}: {info}")
                    self.assertEqual(info["service"], expected_svc)
            finally:
                srv.close()

    def test_07_probe_tcp_port_open_closed_rst_and_timeout(self):
        srv, open_port = _spawn_mock_tcp_server(lambda c: c.sendall(b"SSH-2.0-OpenSSH_9.6\r\n"))
        # Reserve and immediately close a socket to obtain a guaranteed closed RST port
        tmp_s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        tmp_s.bind(("127.0.0.1", 0))
        closed_port = tmp_s.getsockname()[1]
        tmp_s.close()
        try:
            r_open = self.mod.probe_tcp_port("127.0.0.1", open_port, timeout=1.5)
            self.assertEqual(r_open["state"], "open")
            r_closed = self.mod.probe_tcp_port("127.0.0.1", closed_port, timeout=3.5)
            self.assertEqual(r_closed["state"], "closed_rst")

            with mock.patch.object(socket.socket, "connect", side_effect=socket.timeout("timed out")):
                r_to = self.mod.probe_tcp_port("127.0.0.1", 80, timeout=0.2)
                self.assertEqual(r_to["state"], "filtered_timeout")
        finally:
            srv.close()

    def test_08_tarpit_canary_detector_triggers(self):
        srvs = []
        ports = []
        try:
            for _ in range(3):
                s, p = _spawn_mock_tcp_server(lambda c: None)
                srvs.append(s)
                ports.append(p)
            with mock.patch.object(self.mod, "CANARY_TARPIT_PORTS", tuple(ports)):
                self.assertTrue(self.mod.detect_tarpit("127.0.0.1", [22, 80, 443, 8080], timeout=1.0))
        finally:
            for s in srvs:
                s.close()
        # Once all 3 canary listeners are closed, detect_tarpit must return False
        with mock.patch.object(self.mod, "CANARY_TARPIT_PORTS", tuple(ports)):
            self.assertFalse(self.mod.detect_tarpit("127.0.0.1", [22, 80, 443, 8080], timeout=0.5))

    def test_09_run_scan_target_passive_mode_zero_probes(self):
        fake_intel = {"ports": [80, 443], "cpes": [], "vulns": ["CVE-2024-0001"], "tags": [], "hostnames": [], "source": "MockDB"}
        with mock.patch.object(self.mod, "query_internetdb", return_value=fake_intel), \
             mock.patch.object(self.mod, "detect_cdn_waf", return_value=None), \
             mock.patch.object(self.mod, "probe_tcp_port") as m_probe:
            rep = self.mod.run_scan_target("93.184.216.34", [80, 443], mode="passive", allow_external_api=True)
            self.assertEqual(m_probe.call_count, 0)
            self.assertEqual(rep["passive_intel"]["93.184.216.34"]["ports"], [80, 443])

    def test_10_diff_baseline_and_sarif_markdown_export(self):
        old_rep = {"open_ports": [{"ip": "127.0.0.1", "port": 22, "service": "SSH"}, {"ip": "127.0.0.1", "port": 80, "service": "HTTP"}]}
        new_rep = {
            "target": "127.0.0.1",
            "mode": "fast",
            "cdn_waf": None,
            "timestamp": "2026-12-31 00:00:00 UTC",
            "origin_leaks": [],
            "open_ports": [
                {"ip": "127.0.0.1", "port": 22, "proto": "TCP", "service": "SSH", "severity": "INFO", "mitre": "T1046", "exposure": "SSH open"},
                {"ip": "127.0.0.1", "port": 6379, "proto": "TCP", "service": "Redis", "severity": "CRITICAL", "mitre": "T1190", "exposure": "Unauth Redis"},
            ],
        }
        with tempfile.TemporaryDirectory() as td:
            bp = Path(td) / "base.json"
            bp.write_text(json.dumps(old_rep), encoding="utf-8")
            diff = self.mod.diff_baseline(bp, new_rep)
            self.assertEqual(diff["unchanged_count"], 1)
            self.assertEqual(diff["new_exposed"][0]["port"], 6379)
            self.assertEqual(diff["remediated_closed"][0]["port"], 80)

        sarif = self.mod.export_sarif(new_rep)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["results"]), 1)
        self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "ATHENA-PORTSCAN-6379")
        md = self.mod.export_markdown(new_rep)
        self.assertIn("6379/TCP", md)

    def test_11_cli_demo_and_sarif_export(self):
        with tempfile.TemporaryDirectory() as td:
            out_sarif = Path(td) / "portscan.sarif"
            proc = run_tool_cli("red/port_scanner.py", ["--demo", "-o", str(out_sarif)])
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertIn("CRITICAL", proc.stdout)
            sarif = json.loads(out_sarif.read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertGreaterEqual(len(sarif["runs"][0]["results"]), 3)


if __name__ == "__main__":
    unittest.main()
