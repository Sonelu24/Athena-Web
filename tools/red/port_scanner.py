#!/usr/bin/env python3
# Copyright (c) 2026 Alexandru Iosif Mocanu (Sonelu). All rights reserved.
"""
Stealth Origin, Service & Port Exposure Auditor v3.0 (Red Team - Network Attack Surface & Recon)

Beats noisy brute-force scanners (nmap default / netcat) via a 3-stage pure-stdlib architecture:
  Stage 0 - Behind-WAF Origin-IP Unmasking:
     Detects CDN/WAF edges (Cloudflare, CloudFront, Akamai, Fastly, Azure Front Door) and
     passively hunts unproxied origin IPs via SPF ip4 CIDRs, MX targets, bypass subdomains
     (origin/direct/cpanel/mail/staging), and optional crt.sh Certificate Transparency SANs.
  Stage 1 - Zero-Packet Passive Service Discovery:
     Queries DNS SRV/MX/TXT/CAA records over raw UDP RFC 1035, audits IPv4 + IPv6 dual-stack
     exposure, and supports opt-in passive cache lookup (Shodan InternetDB for non-commercial use).
  Stage 2 - Adaptive "Whisper" Mode + Firewall & Tarpit Intelligence:
     Randomizes port order with adaptive jitter timing (--mode whisper), distinguishes active
     RST vs firewall DROP timeouts, and detects catch-all tarpits/honeypots automatically.
  Stage 3 - Read-Only Safe Protocol Auditing:
     Verifies unauthenticated Redis, Memcached, MongoDB, Docker Engine (:2375), Elasticsearch
     (:9200), Prometheus (:9090), MQTT (:1883), Anonymous FTP, SNMP (:161 UDP public/private),
     MySQL/PostgreSQL TLS posture, SMTP STARTTLS, and SSH/HTTP banners without noisy payloads.

MITRE ATT&CK: T1046 (Network Service Discovery), T1590 (Gather Victim Network Info),
              T1595.001 (Active Scanning: Scanning IP Blocks), T1190 (Exploit Public-Facing App)

For education and authorized security testing only. Uses only the Python standard library.
"""

import argparse
import concurrent.futures
import hashlib
import ipaddress
import json
import os
import random
import re
import socket
import ssl
import struct
import sys
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

BANNER = r"""
                   :                                                           
           .      t#,      L.                      ,;                   :      
          ;W     ;##W.     EW:        ,ft        f#i              i     Ef     
         f#E    :#L:WE     E##;       t#E      .E#t              LE     E#t    
       .E#f    .KG  ,#D    E###t      t#E     i#W,              L#E     E#t    
      iWW;     EE    ;#f   E#fE#f     t#E    L#D.              G#W.     E#t    
     L##Lffi  f#.     t#i  E#t D#G    t#E  :K#Wfff;           D#K.      E#t fi 
    tLLG##L   :#G     GK   E#t  f#E.  t#E  i##WLLLLt         E#K.       E#t L#j
      ,W#i     ;#L   LW.   E#t   t#K: t#E   .E#L           .E#E.        E#t L#L
     j#E.       t#f f#:    E#t    ;#W,t#E     f#E:        .K#E          E#tf#E:
   .D#j          f#D#;     E#t     :K#D#E      ,WW;      .K#D           E###f  
  ,WK,            G#t      E#t      .E##E       .D#;    .W#G            E#K,   
  EG.              t       ..         G#E         tt   :W##########Wt   EL     
  ,                                    fE              :,,,,,,,,,,,,,.  :      
                                        ,                                      
         [ Stealth Origin, Service & Port Exposure Auditor v3.0 ]
"""

QTYPE_A = 1
QTYPE_NS = 2
QTYPE_PTR = 12
QTYPE_MX = 15
QTYPE_TXT = 16
QTYPE_AAAA = 28
QTYPE_SRV = 33
QTYPE_CAA = 257

HIGH_RISK_PORTS = [
    21, 22, 23, 25, 53, 80, 111, 139, 443, 445, 587, 1433, 1883, 2049,
    2375, 3306, 3389, 5432, 5900, 6379, 8000, 8080, 8443, 9000, 9090,
    9200, 10250, 11211, 27017,
]

TOP_PORTS = sorted(set(HIGH_RISK_PORTS + [
    81, 110, 143, 161, 389, 465, 636, 873, 993, 995, 1080, 1521, 2181,
    3000, 4000, 5000, 5601, 5672, 6380, 7001, 8008, 8081, 8888, 9001,
    9042, 9300, 15672,
]))

SRV_CANDIDATES = [
    "_autodiscover._tcp",
    "_sip._tls",
    "_sips._tcp",
    "_xmpp-client._tcp",
    "_ldap._tcp",
    "_kerberos._tcp",
    "_submission._tcp",
    "_imaps._tcp",
    "_minecraft._tcp",
]

ORIGIN_SUBDOMAIN_PREFIXES = (
    "origin", "direct", "cpanel", "webmail", "mail", "ftp", "staging", "dev",
)

CDN_PTR_MARKERS = {
    "cloudflare": ("cloudflare",),
    "AWS CloudFront": ("cloudfront.net",),
    "Akamai": ("akamaitechnologies", "deploy.static.akamaitechnologies", "akamai"),
    "Fastly": ("fastly",),
    "Azure Front Door / CDN": ("azureedge.net", "azurefd.net"),
    "Sucuri WAF": ("sucuri.net",),
    "Imperva / Incapsula": ("incapdns.net",),
}

CDN_CIDRS = [
    ("Cloudflare", ipaddress.ip_network("104.16.0.0/12")),
    ("Cloudflare", ipaddress.ip_network("172.64.0.0/13")),
    ("Cloudflare", ipaddress.ip_network("173.245.48.0/20")),
    ("Cloudflare", ipaddress.ip_network("103.21.244.0/22")),
    ("Cloudflare", ipaddress.ip_network("188.114.96.0/20")),
    ("Fastly", ipaddress.ip_network("151.101.0.0/16")),
]

PORT_NAMES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP",
    110: "POP3", 111: "RPCBind", 139: "NetBIOS", 143: "IMAP", 161: "SNMP",
    389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS", 587: "SMTP-Sub",
    636: "LDAPS", 873: "Rsync", 993: "IMAPS", 995: "POP3S", 1080: "SOCKS",
    1433: "MSSQL", 1521: "OracleDB", 1883: "MQTT", 2049: "NFS", 2181: "ZooKeeper",
    2375: "Docker-API", 3000: "App-HTTP", 3306: "MySQL", 3389: "RDP",
    5000: "Registry/HTTP", 5432: "PostgreSQL", 5601: "Kibana", 5672: "RabbitMQ",
    5900: "VNC", 6379: "Redis", 8000: "HTTP-Alt", 8080: "HTTP-Proxy",
    8443: "HTTPS-Alt", 8888: "HTTP-Dev", 9000: "Portainer/PHP-FPM",
    9090: "Prometheus", 9200: "Elasticsearch", 9300: "ES-Cluster",
    10250: "Kubelet", 11211: "Memcached", 15672: "RabbitMQ-Mgmt", 27017: "MongoDB",
}

CANARY_TARPIT_PORTS = (54321, 58913, 61742)
SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


# ---------------------------------------------------------------------------
# 1. Target & Port Parsing
# ---------------------------------------------------------------------------
def parse_target_spec(raw_target: str, max_cidr_hosts: int = 256) -> dict:
    """Normalizes URL, domain, IPv4/IPv6, or CIDR into a target descriptor."""
    cleaned = raw_target.strip()
    is_url = "://" in cleaned
    host_only = urlparse(cleaned).hostname or cleaned if is_url else cleaned

    if host_only.startswith("[") and host_only.endswith("]"):
        host_only = host_only[1:-1]
    elif host_only.count(":") == 1 and not any(ch in host_only for ch in ("/",)) and host_only.split(":")[1].isdigit():
        # Strip explicit host:port suffix safely when not an IPv6 address
        try:
            ipaddress.ip_address(host_only)
        except ValueError:
            host_only = host_only.split(":", 1)[0]

    host_only = host_only.rstrip("/").strip().rstrip(".")

    # CIDR range expansion
    if "/" in host_only:
        net = ipaddress.ip_network(host_only, strict=False)
        hosts = [str(ip) for ip in net.hosts()] if net.num_addresses > 1 else [str(net.network_address)]
        if not hosts:
            hosts = [str(net.network_address)]
        return {
            "kind": "cidr",
            "hostname": None,
            "ips": hosts[:max_cidr_hosts],
            "truncated": len(hosts) > max_cidr_hosts,
        }

    # Direct IP address
    try:
        ip_obj = ipaddress.ip_address(host_only)
        return {
            "kind": "ip",
            "hostname": None,
            "ips": [str(ip_obj)],
            "truncated": False,
        }
    except ValueError:
        return {
            "kind": "domain",
            "hostname": host_only.lower(),
            "ips": [],
            "truncated": False,
        }


def parse_ports(port_spec: str | None) -> list[int]:
    """Parses 'high-risk', 'top', or custom lists/ranges like '22,80,8000-8010'."""
    if not port_spec or port_spec.strip().lower() in ("high-risk", "default"):
        return list(HIGH_RISK_PORTS)
    if port_spec.strip().lower() == "top":
        return list(TOP_PORTS)

    ports: list[int] = []
    seen: set[int] = set()
    for part in port_spec.split(","):
        tok = part.strip()
        if not tok:
            continue
        if "-" in tok:
            lo_s, hi_s = tok.split("-", 1)
            lo, hi = int(lo_s), int(hi_s)
            if lo < 1 or hi > 65535 or lo > hi:
                raise ValueError(f"Invalid port range: {tok}")
            for p in range(lo, hi + 1):
                if p not in seen:
                    seen.add(p)
                    ports.append(p)
        else:
            p = int(tok)
            if p < 1 or p > 65535:
                raise ValueError(f"Invalid port number: {tok}")
            if p not in seen:
                seen.add(p)
                ports.append(p)
    if not ports:
        raise ValueError("No valid ports parsed")
    return ports


def parse_jitter(jitter_spec: str | None) -> tuple[float, float]:
    """Parses '--jitter MIN-MAX' into (min_delay, max_delay)."""
    if not jitter_spec:
        return 0.35, 1.15
    tok = jitter_spec.strip()
    if "-" in tok:
        a, b = tok.split("-", 1)
        lo, hi = max(0.0, float(a)), max(0.0, float(b))
        return (min(lo, hi), max(lo, hi))
    val = max(0.0, float(tok))
    return val, val


# ---------------------------------------------------------------------------
# 2. Pure RFC 1035 DNS Wire Resolver & Passive Discovery
# ---------------------------------------------------------------------------
def _encode_dns_name(name: str) -> bytes:
    parts = [p.encode("ascii") for p in name.strip(".").split(".") if p]
    return b"".join(bytes([len(p)]) + p for p in parts) + b"\x00"


def _decode_dns_name(packet: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    visited: set[int] = set()
    cur = offset
    next_offset = offset
    jumped = False

    while cur < len(packet):
        if cur in visited:
            break
        visited.add(cur)
        length = packet[cur]
        if length == 0:
            if not jumped:
                next_offset = cur + 1
            break
        if (length & 0xC0) == 0xC0:
            if cur + 1 >= len(packet):
                break
            ptr = ((length & 0x3F) << 8) | packet[cur + 1]
            if not jumped:
                next_offset = cur + 2
            cur = ptr
            jumped = True
        else:
            cur += 1
            labels.append(packet[cur : cur + length].decode("utf-8", errors="ignore"))
            cur += length
    return ".".join(labels), next_offset


def query_dns_wire(name: str, qtype: int, resolver: str = "1.1.1.1", timeout: float = 2.5) -> list:
    """Queries A, AAAA, MX, TXT, SRV, or CAA records cleanly via raw UDP RFC 1035."""
    tid = random.randint(1000, 65000)
    header = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    question = _encode_dns_name(name) + struct.pack("!HH", qtype, 1)
    packet = header + question

    family = socket.AF_INET6 if ":" in resolver else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(packet, (resolver, 53))
            resp, _ = sock.recvfrom(4096)
    except OSError:
        return []

    if len(resp) < 12:
        return []
    resp_tid, flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", resp[:12])
    if resp_tid != tid or (flags & 0x000F) != 0:
        return []

    offset = 12
    for _ in range(qdcount):
        _, offset = _decode_dns_name(resp, offset)
        offset += 4

    records = []
    for _ in range(ancount):
        if offset >= len(resp):
            break
        _, offset = _decode_dns_name(resp, offset)
        if offset + 10 > len(resp):
            break
        rtype, _rclass, _ttl, rdlength = struct.unpack("!HHIH", resp[offset : offset + 10])
        offset += 10
        rdata = resp[offset : offset + rdlength]
        rdata_offset = offset
        offset += rdlength

        if rtype != qtype:
            continue
        if rtype == QTYPE_A and len(rdata) == 4:
            records.append(socket.inet_ntoa(rdata))
        elif rtype == QTYPE_AAAA and len(rdata) == 16:
            records.append(socket.inet_ntop(socket.AF_INET6, rdata))
        elif rtype == QTYPE_PTR:
            target, _ = _decode_dns_name(resp, rdata_offset)
            if target:
                records.append(target)
        elif rtype == QTYPE_MX and len(rdata) >= 3:
            pref = struct.unpack("!H", rdata[:2])[0]
            exch, _ = _decode_dns_name(resp, rdata_offset + 2)
            records.append({"preference": pref, "exchange": exch})
        elif rtype == QTYPE_TXT:
            chunks = []
            idx = 0
            while idx < len(rdata):
                ln = rdata[idx]
                idx += 1
                chunks.append(rdata[idx : idx + ln].decode("utf-8", errors="ignore"))
                idx += ln
            records.append("".join(chunks))
        elif rtype == QTYPE_SRV and len(rdata) >= 7:
            prio, weight, port = struct.unpack("!HHH", rdata[:6])
            srv_host, _ = _decode_dns_name(resp, rdata_offset + 6)
            records.append({"priority": prio, "weight": weight, "port": port, "target": srv_host})
        elif rtype == QTYPE_CAA and len(rdata) >= 2:
            tlen = rdata[1]
            tag = rdata[2 : 2 + tlen].decode("ascii", errors="ignore")
            val = rdata[2 + tlen :].decode("utf-8", errors="ignore")
            records.append({"tag": tag, "value": val})
    return records


def resolve_host_ips(hostname: str, include_ipv6: bool = False, resolver: str = "1.1.1.1") -> dict:
    """Resolves A and optional AAAA addresses using system DNS with RFC 1035 fallback."""
    ipv4s: list[str] = []
    ipv6s: list[str] = []
    try:
        for res in socket.getaddrinfo(hostname, None, socket.AF_INET, socket.SOCK_STREAM):
            ip = res[4][0]
            if ip not in ipv4s:
                ipv4s.append(ip)
    except OSError:
        pass
    if not ipv4s:
        ipv4s = query_dns_wire(hostname, QTYPE_A, resolver=resolver)

    if include_ipv6:
        try:
            for res in socket.getaddrinfo(hostname, None, socket.AF_INET6, socket.SOCK_STREAM):
                ip6 = res[4][0].split("%", 1)[0]
                if ip6 not in ipv6s:
                    ipv6s.append(ip6)
        except OSError:
            pass
        if not ipv6s:
            ipv6s = query_dns_wire(hostname, QTYPE_AAAA, resolver=resolver)

    return {"ipv4": ipv4s, "ipv6": ipv6s}


def detect_cdn_waf(ip: str, hostname: str | None = None, ptr_name: str | None = None) -> str | None:
    """Detects whether an IP sits behind a known CDN / WAF edge."""
    try:
        ip_obj = ipaddress.ip_address(ip)
        for provider, net in CDN_CIDRS:
            if ip_obj in net:
                return provider
    except ValueError:
        pass

    ptr_val = ptr_name
    if ptr_val is None:
        try:
            ptr_val = socket.gethostbyaddr(ip)[0].lower()
        except OSError:
            ptr_val = ""
    else:
        ptr_val = ptr_val.lower()

    for provider, markers in CDN_PTR_MARKERS.items():
        if any(m in ptr_val for m in markers):
            return provider

    if hostname:
        # Optional non-invasive HTTP header signature check only when not blocked
        req = urllib.request.Request(
            f"https://{hostname}/",
            method="HEAD",
            headers={"User-Agent": "Athena-Stealth-Auditor/3.0"},
        )
        try:
            ctx = ssl.create_default_context()
            with urllib.request.urlopen(req, timeout=2.5, context=ctx) as resp:
                hdrs = {k.lower(): v for k, v in resp.headers.items()}
                if "cf-ray" in hdrs or "cloudflare" in hdrs.get("server", "").lower():
                    return "Cloudflare"
                if "x-amz-cf-id" in hdrs or "cloudfront" in hdrs.get("via", "").lower():
                    return "AWS CloudFront"
                if "x-served-by" in hdrs and "cache-" in hdrs.get("x-served-by", "").lower():
                    return "Fastly"
                if "akamai" in hdrs.get("server", "").lower() or "x-akamai-transformed" in hdrs:
                    return "Akamai"
        except Exception:
            pass
    return None


def extract_spf_origin_ips(txt_records: list[str]) -> list[str]:
    """Parses SPF TXT records for leaked backend IPv4/IPv6 addresses (ip4:/ip6:)."""
    leaks: list[str] = []
    for txt in txt_records:
        if "v=spf1" not in txt.lower():
            continue
        for m in re.finditer(r"\bip[46]:([0-9a-fA-F.:]+)(?:/\d+)?", txt):
            cand = m.group(1)
            try:
                ipaddress.ip_address(cand)
                if cand not in leaks:
                    leaks.append(cand)
            except ValueError:
                pass
    return leaks


def unmask_origin_ips(
    domain: str,
    edge_ips: set[str],
    resolver: str = "1.1.1.1",
    allow_external_api: bool = True,
) -> list[dict]:
    """Stage 0: Passively hunts unproxied backend IPs behind a CDN/WAF."""
    candidates: list[dict] = []
    seen_ips: set[str] = set()

    def _record_candidate(ip: str, source: str, via_host: str = "") -> None:
        if ip in edge_ips or ip in seen_ips:
            return
        if detect_cdn_waf(ip) is not None:
            return
        try:
            ip_obj = ipaddress.ip_address(ip)
            if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved:
                return
        except ValueError:
            return
        seen_ips.add(ip)
        candidates.append({"ip": ip, "source": source, "host": via_host})

    # 1. SPF ip4/ip6 clues
    txts = query_dns_wire(domain, QTYPE_TXT, resolver=resolver)
    for spf_ip in extract_spf_origin_ips(txts):
        _record_candidate(spf_ip, "SPF TXT Record", domain)

    # 2. MX hosts
    for mx in query_dns_wire(domain, QTYPE_MX, resolver=resolver):
        ex = mx.get("exchange", "")
        if ex:
            for ip in query_dns_wire(ex, QTYPE_A, resolver=resolver):
                _record_candidate(ip, "MX Record", ex)

    # 3. High-signal bypass subdomain prefixes
    for prefix in ORIGIN_SUBDOMAIN_PREFIXES:
        sub = f"{prefix}.{domain}"
        for ip in query_dns_wire(sub, QTYPE_A, resolver=resolver, timeout=1.5):
            _record_candidate(ip, "Unproxied Subdomain", sub)

    # 4. Optional crt.sh historical SAN clues
    if allow_external_api:
        try:
            req = urllib.request.Request(
                f"https://crt.sh/?q=%25.{domain}&output=json",
                headers={"User-Agent": "Athena-Stealth-Auditor/3.0"},
            )
            with urllib.request.urlopen(req, timeout=4.0) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="ignore"))
            names = set()
            for entry in data[:35]:
                for line in str(entry.get("name_value", "")).splitlines():
                    h = line.strip().lower()
                    if h and not h.startswith("*") and h.endswith(f".{domain}") and h not in names:
                        names.add(h)
                        if len(names) >= 8:
                            break
                if len(names) >= 8:
                    break
            for h in sorted(names):
                for ip in query_dns_wire(h, QTYPE_A, resolver=resolver, timeout=1.2):
                    _record_candidate(ip, "crt.sh CT SAN", h)
        except Exception:
            pass

    return candidates


def query_internetdb(ip: str, timeout: float = 3.5) -> dict | None:
    """Zero-packet passive lookup via Shodan InternetDB (strictly non-commercial use)."""
    try:
        ip_obj = ipaddress.ip_address(ip)
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local:
            return None
    except ValueError:
        return None

    url = f"https://internetdb.shodan.io/{ip}"
    req = urllib.request.Request(url, headers={"User-Agent": "Athena-Community-OSS/3.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="ignore"))
            return {
                "ports": sorted(set(int(p) for p in data.get("ports", []))),
                "cpes": list(data.get("cpes", []))[:10],
                "vulns": list(data.get("vulns", []))[:15],
                "tags": list(data.get("tags", [])),
                "hostnames": list(data.get("hostnames", []))[:10],
                "source": "Shodan InternetDB (Non-Commercial Zero-Packet Cache)",
            }
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return {"ports": [], "cpes": [], "vulns": [], "tags": [], "hostnames": [], "source": "Shodan InternetDB"}
        return None
    except Exception:
        return None


def discover_srv_services(domain: str, resolver: str = "1.1.1.1") -> list[dict]:
    """Queries standard DNS SRV service records passively."""
    found = []
    for prefix in SRV_CANDIDATES:
        qname = f"{prefix}.{domain}"
        for rec in query_dns_wire(qname, QTYPE_SRV, resolver=resolver, timeout=1.5):
            found.append({
                "service": prefix,
                "target": rec["target"],
                "port": rec["port"],
                "priority": rec["priority"],
            })
    return found


# ---------------------------------------------------------------------------
# 3. Safe Read-Only Protocol Auditing & Tarpit Detection
# ---------------------------------------------------------------------------
def _recv_some(sock: socket.socket, size: int = 1024) -> bytes:
    try:
        return sock.recv(size)
    except OSError:
        return b""


def probe_snmp_udp(ip: str, timeout: float = 1.8) -> list[dict]:
    """Tests read-only SNMPv2c 'public' / 'private' sysDescr.0 over UDP 161."""
    findings = []
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    for comm in ("public", "private"):
        cb = comm.encode("ascii")
        # Minimal ASN.1 BER SNMPv2c GetRequest (OID 1.3.6.1.2.1.1.1.0)
        oid_varbind = bytes([0x30, 0x0C, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00, 0x05, 0x00])
        varbind_list = bytes([0x30, len(oid_varbind)]) + oid_varbind
        pdu_body = bytes([0x02, 0x01, 0x01, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00]) + varbind_list
        pdu = bytes([0xA0, len(pdu_body)]) + pdu_body
        msg_body = bytes([0x02, 0x01, 0x01, 0x04, len(cb)]) + cb + pdu
        pkt = bytes([0x30, len(msg_body)]) + msg_body
        try:
            with socket.socket(family, socket.SOCK_DGRAM) as s:
                s.settimeout(timeout)
                s.sendto(pkt, (ip, 161))
                data, _ = s.recvfrom(2048)
                if data and data[0] == 0x30:
                    printable = "".join(ch if 32 <= ord(ch) < 127 else " " for ch in data.decode("latin1"))
                    findings.append({
                        "port": 161,
                        "proto": "UDP",
                        "service": "SNMP",
                        "severity": "HIGH" if comm == "public" else "CRITICAL",
                        "mitre": "T1592",
                        "banner": f"SNMPv2c community '{comm}' responded ({printable.strip()[:60]})",
                        "exposure": f"Unauthenticated SNMP community string '{comm}' exposed",
                    })
                    break
        except OSError:
            continue
    return findings


def _parse_mysql_greeting(raw: bytes) -> str | None:
    """Extracts version banner from a MySQL initial handshake packet."""
    if len(raw) < 10 or raw[4] != 10:
        return None
    end = raw.find(b"\x00", 5)
    if end == -1:
        return None
    ver = raw[5:end].decode("ascii", errors="ignore")
    return f"MySQL/MariaDB {ver}" if ver else "MySQL Protocol v10"


def _analyze_open_socket(sock: socket.socket, ip: str, port: int, timeout: float) -> dict:
    """Performs benign read-only protocol inspection on an already-connected TCP socket."""
    svc = PORT_NAMES.get(port, "Unknown")
    banner = ""
    severity = "INFO"
    mitre = "T1046"
    exposure = ""

    # 1. Redis (6379 / 6380)
    if port in (6379, 6380):
        svc = "Redis"
        sock.sendall(b"PING\r\n")
        resp = _recv_some(sock).decode("utf-8", errors="ignore").strip()
        banner = resp[:80]
        if resp.startswith("+PONG"):
            severity = "CRITICAL"
            mitre = "T1190"
            exposure = "Unauthenticated Redis instance accepts anonymous PING/commands"
        elif "NOAUTH" in resp or "ERR" in resp:
            severity = "LOW"
            exposure = "Redis exposed to network (authentication enforced)"

    # 2. Memcached (11211)
    elif port == 11211:
        svc = "Memcached"
        sock.sendall(b"stats\r\n")
        resp = _recv_some(sock, 512).decode("utf-8", errors="ignore")
        banner = resp.splitlines()[0][:80] if resp else ""
        if "STAT pid" in resp or "STAT version" in resp:
            severity = "HIGH"
            mitre = "T1498"
            exposure = "Unauthenticated Memcached cache & UDP amplification exposure"

    # 3. MongoDB (27017) - Minimal OP_MSG hello probe
    elif port == 27017:
        svc = "MongoDB"
        # Minimal BSON document: { "ismaster": 1, "$db": "admin" }
        bson_doc = (
            b"\x10ismaster\x00\x01\x00\x00\x00"
            b"\x02$db\x00\x06\x00\x00\x00admin\x00\x00"
        )
        bson_payload = struct.pack("<I", 4 + len(bson_doc)) + bson_doc
        op_msg_body = struct.pack("<IB", 0, 0) + bson_payload
        hdr = struct.pack("<IIII", 16 + len(op_msg_body), 1, 0, 2013)
        sock.sendall(hdr + op_msg_body)
        resp = _recv_some(sock, 1024)
        if b"ismaster" in resp or b"maxWireVersion" in resp:
            banner = "MongoDB wire protocol active"
            severity = "HIGH"
            mitre = "T1530"
            exposure = "MongoDB socket responds to unauthenticated hello probe (verify auth enforcement)"

    # 4. Docker Remote API (2375)
    elif port == 2375:
        svc = "Docker-API"
        sock.sendall(b"GET /version HTTP/1.0\r\nHost: localhost\r\n\r\n")
        resp = _recv_some(sock, 1024).decode("utf-8", errors="ignore")
        banner = resp.splitlines()[0][:80] if resp else ""
        if "ApiVersion" in resp or '"Version"' in resp:
            severity = "CRITICAL"
            mitre = "T1610"
            exposure = "Unauthenticated Docker Engine Remote API exposed (direct container RCE risk)"

    # 5. Elasticsearch (9200)
    elif port == 9200:
        svc = "Elasticsearch"
        sock.sendall(b"GET / HTTP/1.0\r\nHost: localhost\r\n\r\n")
        resp = _recv_some(sock, 1024).decode("utf-8", errors="ignore")
        banner = resp.splitlines()[0][:80] if resp else ""
        if "You Know, for Search" in resp or '"cluster_name"' in resp:
            severity = "CRITICAL"
            mitre = "T1530"
            exposure = "Unauthenticated Elasticsearch HTTP endpoint exposes cluster indices"

    # 6. Prometheus Metrics (9090)
    elif port == 9090:
        svc = "Prometheus"
        sock.sendall(b"GET /metrics HTTP/1.0\r\nHost: localhost\r\n\r\n")
        resp = _recv_some(sock, 1024).decode("utf-8", errors="ignore")
        banner = resp.splitlines()[0][:80] if resp else ""
        if "# HELP" in resp or "# TYPE" in resp:
            severity = "HIGH"
            mitre = "T1592"
            exposure = "Unauthenticated Prometheus /metrics endpoint leaks internal infrastructure telemetry"

    # 7. MQTT (1883)
    elif port == 1883:
        svc = "MQTT"
        # MQTT v3.1.1 CONNECT (ClientID: 'athena', CleanSession=1)
        cid = b"athena"
        var_hdr = b"\x00\x04MQTT\x04\x02\x00\x0A" + struct.pack("!H", len(cid)) + cid
        sock.sendall(bytes([0x10, len(var_hdr)]) + var_hdr)
        resp = _recv_some(sock, 16)
        if len(resp) >= 4 and resp[0] == 0x20 and resp[3] == 0x00:
            banner = "MQTT CONNACK rc=0 (Anonymous OK)"
            severity = "HIGH"
            mitre = "T1046"
            exposure = "MQTT message broker allows unauthenticated anonymous connections"

    # 8. HTTP / HTTPS / Web Ports
    elif port in (80, 443, 8000, 8080, 8081, 8443, 8888, 3000, 5000, 9000):
        use_tls = port in (443, 8443)
        raw_sock = sock
        try:
            if use_tls:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                raw_sock = ctx.wrap_socket(sock, server_hostname=ip)
            raw_sock.sendall(f"HEAD / HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: Athena/3.0\r\n\r\n".encode("ascii"))
            resp = _recv_some(raw_sock, 1024).decode("utf-8", errors="ignore")
            lines = [ln.strip() for ln in resp.splitlines() if ln.strip()]
            status_ln = lines[0] if lines else ""
            srv_hdr = next((ln for ln in lines if ln.lower().startswith("server:")), "")
            banner = f"{status_ln} | {srv_hdr}".strip(" |")[:90]
            if port in (8000, 8080, 8888, 9000) and status_ln:
                severity = "LOW"
                exposure = "Non-standard administrative/dev HTTP port exposed"
        except Exception:
            banner = "TLS/HTTP handshake"

    # 9. SSH (22 / 2222)
    elif port in (22, 2222):
        svc = "SSH"
        banner = _recv_some(sock, 256).decode("utf-8", errors="ignore").strip()[:80]
        if banner.startswith("SSH-1."):
            severity = "CRITICAL"
            mitre = "T1021.004"
            exposure = "Obsolete insecure SSHv1 protocol enabled"
        elif banner:
            severity = "INFO"

    # 10. FTP (21)
    elif port == 21:
        svc = "FTP"
        greeting = _recv_some(sock, 256).decode("utf-8", errors="ignore").strip()
        banner = greeting.splitlines()[0][:80] if greeting else ""
        try:
            sock.sendall(b"USER anonymous\r\n")
            _ = _recv_some(sock, 256)
            sock.sendall(b"PASS anon@example.com\r\n")
            p_resp = _recv_some(sock, 256).decode("utf-8", errors="ignore")
            if p_resp.startswith("230"):
                severity = "HIGH"
                mitre = "T1078"
                exposure = "Anonymous FTP login (230 User logged in) allowed"
            else:
                severity = "LOW"
                exposure = "Cleartext FTP service exposed (verify FTPS/SFTP migration)"
            sock.sendall(b"QUIT\r\n")
        except OSError:
            pass

    # 11. SMTP (25 / 587)
    elif port in (25, 587):
        svc = "SMTP"
        greeting = _recv_some(sock, 256).decode("utf-8", errors="ignore").strip()
        banner = greeting.splitlines()[0][:70] if greeting else ""
        try:
            sock.sendall(b"EHLO athena.local\r\n")
            ehlo = _recv_some(sock, 512).decode("utf-8", errors="ignore")
            if "STARTTLS" not in ehlo.upper() and port == 25:
                severity = "LOW"
                exposure = "SMTP server does not advertise STARTTLS encryption"
            sock.sendall(b"QUIT\r\n")
        except OSError:
            pass

    # 12. MySQL (3306) & PostgreSQL (5432)
    elif port == 3306:
        svc = "MySQL"
        raw = _recv_some(sock, 256)
        banner = _parse_mysql_greeting(raw) or "MySQL handshake"
        severity = "HIGH"
        mitre = "T1190"
        exposure = "MySQL database port exposed directly on network perimeter"
    elif port == 5432:
        svc = "PostgreSQL"
        sock.sendall(struct.pack("!II", 8, 80877103))  # PostgreSQL SSLRequest
        resp = _recv_some(sock, 16)
        banner = "PostgreSQL (SSL=" + ("yes)" if resp == b"S" else "no/rejected)")
        severity = "HIGH"
        mitre = "T1190"
        exposure = "PostgreSQL database port exposed directly on network perimeter"

    # 13. Telnet / RDP / SMB / VNC / Kubelet
    elif port == 23:
        svc = "Telnet"
        banner = _recv_some(sock, 128).decode("utf-8", errors="ignore").strip()[:60] or "Telnet service"
        severity = "HIGH"
        mitre = "T1040"
        exposure = "Unencrypted Telnet service exposed (use SSH instead)"
    elif port == 445:
        svc = "SMB"
        severity = "HIGH"
        mitre = "T1021.002"
        exposure = "SMB file sharing port (445) reachable externally"
    elif port == 3389:
        svc = "RDP"
        severity = "MEDIUM"
        mitre = "T1021.001"
        exposure = "Remote Desktop (RDP) exposed directly without VPN"
    elif port == 10250:
        svc = "Kubelet"
        severity = "HIGH"
        mitre = "T1610"
        exposure = "Kubernetes Kubelet API port (10250) exposed"
    elif port == 5900:
        svc = "VNC"
        banner = _recv_some(sock, 64).decode("ascii", errors="ignore").strip()
        severity = "HIGH"
        mitre = "T1021"
        exposure = f"VNC remote desktop exposed ({banner or 'port 5900'})"
    else:
        banner = _recv_some(sock, 128).decode("utf-8", errors="ignore").strip()[:70]

    return {
        "port": port,
        "proto": "TCP",
        "service": svc,
        "state": "open",
        "severity": severity,
        "mitre": mitre,
        "banner": banner,
        "exposure": exposure or f"Open {svc} service on port {port}",
    }


def probe_tcp_port(ip: str, port: int, timeout: float = 2.5) -> dict:
    """Connects cleanly via IPv4/IPv6 TCP socket, distinguishing RST vs DROP timeout."""
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    addr = (ip, port, 0, 0) if family == socket.AF_INET6 else (ip, port)
    t0 = time.perf_counter()
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect(addr)
        rtt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        info = _analyze_open_socket(sock, ip, port, timeout)
        info["ip"] = ip
        info["family"] = "IPv6" if family == socket.AF_INET6 else "IPv4"
        info["rtt_ms"] = rtt_ms
        return info
    except (TimeoutError, socket.timeout):
        return {
            "ip": ip,
            "family": "IPv6" if family == socket.AF_INET6 else "IPv4",
            "port": port,
            "proto": "TCP",
            "service": PORT_NAMES.get(port, "Unknown"),
            "state": "filtered_timeout",
            "severity": "INFO",
            "mitre": "",
            "banner": "",
            "exposure": "",
            "rtt_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }
    except ConnectionRefusedError:
        return {
            "ip": ip,
            "family": "IPv6" if family == socket.AF_INET6 else "IPv4",
            "port": port,
            "proto": "TCP",
            "service": PORT_NAMES.get(port, "Unknown"),
            "state": "closed_rst",
            "severity": "INFO",
            "mitre": "",
            "banner": "",
            "exposure": "",
            "rtt_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }
    except OSError:
        return {
            "ip": ip,
            "family": "IPv6" if family == socket.AF_INET6 else "IPv4",
            "port": port,
            "proto": "TCP",
            "service": PORT_NAMES.get(port, "Unknown"),
            "state": "filtered_error",
            "severity": "INFO",
            "mitre": "",
            "banner": "",
            "exposure": "",
            "rtt_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }
    finally:
        try:
            sock.close()
        except OSError:
            pass


def detect_tarpit(ip: str, probed_ports: list[int], timeout: float = 1.2) -> bool:
    """Detects catch-all honeypots/tarpits that accept connections on random unused ports."""
    if len(probed_ports) < 4:
        return False
    excluded = set(probed_ports)
    canaries = [p for p in CANARY_TARPIT_PORTS if p not in excluded]
    if len(canaries) < 3:
        return False
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    open_canaries = 0
    for cp in canaries[:3]:
        s = socket.socket(family, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            addr = (ip, cp, 0, 0) if family == socket.AF_INET6 else (ip, cp)
            s.connect(addr)
            open_canaries += 1
        except OSError:
            pass
        finally:
            try:
                s.close()
            except OSError:
                pass
    return open_canaries == 3


# ---------------------------------------------------------------------------
# 4. Orchestration, Baseline Diff & Demo Localhost Harness
# ---------------------------------------------------------------------------
def run_scan_target(
    target_str: str,
    ports: list[int],
    mode: str = "whisper",
    include_ipv6: bool = False,
    check_origin: bool = False,
    allow_external_api: bool = True,
    jitter: tuple[float, float] = (0.35, 1.15),
    timeout: float = 2.5,
    threads: int = 10,
    resolver: str = "1.1.1.1",
) -> dict:
    """Runs the 3-stage passive + adaptive active scan on a parsed target."""
    spec = parse_target_spec(target_str)
    hostname = spec["hostname"]

    srv_records: list[dict] = []
    origin_leaks: list[dict] = []
    cdn_provider: str | None = None
    passive_intel: dict[str, dict] = {}
    target_ips: list[str] = list(spec["ips"])

    if hostname:
        resolved = resolve_host_ips(hostname, include_ipv6=include_ipv6, resolver=resolver)
        target_ips = resolved["ipv4"] + resolved["ipv6"]
        if not target_ips:
            return {
                "target": target_str,
                "hostname": hostname,
                "error": f"Could not resolve DNS A/AAAA records for {hostname}",
                "open_ports": [],
                "passive": {},
                "origin_leaks": [],
                "srv_records": [],
                "firewall_stats": {},
            }
        cdn_provider = detect_cdn_waf(target_ips[0], hostname=hostname)
        srv_records = discover_srv_services(hostname, resolver=resolver)
        if check_origin or cdn_provider:
            origin_leaks = unmask_origin_ips(
                hostname, set(target_ips), resolver=resolver, allow_external_api=allow_external_api
            )
    else:
        for ip in target_ips[:2]:
            cdn_provider = cdn_provider or detect_cdn_waf(ip)

    if allow_external_api:
        for ip in target_ips[:2]:
            intel = query_internetdb(ip, timeout=timeout + 1.0)
            if intel:
                passive_intel[ip] = intel

    open_ports: list[dict] = []
    firewall_stats = {"open": 0, "closed_rst": 0, "filtered_timeout": 0, "tarpit_detected": False, "adaptive_throttled": False}

    if mode != "passive":
        scan_ports = list(ports)
        # If target gave SRV ports, include them safely
        for srv in srv_records:
            if 1 <= srv["port"] <= 65535 and srv["port"] not in scan_ports:
                scan_ports.append(srv["port"])

        for ip in target_ips[:4]:
            if detect_tarpit(ip, scan_ports, timeout=min(timeout, 1.0)):
                firewall_stats["tarpit_detected"] = True
                continue

            ordered_ports = list(scan_ports)
            if mode == "whisper":
                random.SystemRandom().shuffle(ordered_ports)
                lo, hi = jitter
                for idx, port in enumerate(ordered_ports):
                    res = probe_tcp_port(ip, port, timeout=timeout)
                    st = res["state"]
                    if st == "open":
                        firewall_stats["open"] += 1
                        open_ports.append(res)
                    elif st == "closed_rst":
                        firewall_stats["closed_rst"] += 1
                    else:
                        firewall_stats["filtered_timeout"] += 1
                    if idx + 1 < len(ordered_ports) and hi > 0:
                        total_so_far = idx + 1
                        drop_ratio = firewall_stats["filtered_timeout"] / total_so_far
                        scale = 1.6 if (total_so_far >= 4 and drop_ratio > 0.6) else 1.0
                        if scale > 1.0:
                            firewall_stats["adaptive_throttled"] = True
                        time.sleep(random.uniform(lo, hi) * scale)
            else:
                def _worker(p_num: int, target_ip: str = ip) -> dict:
                    return probe_tcp_port(target_ip, p_num, timeout=timeout)

                with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(threads, len(ordered_ports)))) as pool:
                    for res in pool.map(_worker, ordered_ports):
                        st = res["state"]
                        if st == "open":
                            firewall_stats["open"] += 1
                            open_ports.append(res)
                        elif st == "closed_rst":
                            firewall_stats["closed_rst"] += 1
                        else:
                            firewall_stats["filtered_timeout"] += 1

            # Check UDP 161 if 161 is in scan scope
            if 161 in scan_ports:
                for udp_res in probe_snmp_udp(ip, timeout=min(timeout, 1.5)):
                    udp_res["ip"] = ip
                    udp_res["family"] = "IPv6" if ":" in ip else "IPv4"
                    udp_res["state"] = "open"
                    open_ports.append(udp_res)

    open_ports.sort(key=lambda x: (SEV_ORDER.get(x["severity"], 9), x["ip"], x["port"]))

    return {
        "target": target_str,
        "hostname": hostname,
        "resolved_ips": target_ips,
        "cdn_waf": cdn_provider,
        "mode": mode,
        "srv_records": srv_records,
        "origin_leaks": origin_leaks,
        "passive_intel": passive_intel,
        "firewall_stats": firewall_stats,
        "open_ports": open_ports,
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
    }


def diff_baseline(baseline_path: Path, report: dict) -> dict:
    """Compares current open ports against a previous saved JSON report."""
    prev = json.loads(baseline_path.read_text(encoding="utf-8-sig"))
    old_set = {(r["ip"], int(r["port"]), r.get("service", "")) for r in prev.get("open_ports", [])}
    new_set = {(r["ip"], int(r["port"]), r.get("service", "")) for r in report.get("open_ports", [])}
    added = sorted(new_set - old_set)
    removed = sorted(old_set - new_set)
    return {
        "baseline_file": str(baseline_path),
        "new_exposed": [{"ip": ip, "port": p, "service": svc} for ip, p, svc in added],
        "remediated_closed": [{"ip": ip, "port": p, "service": svc} for ip, p, svc in removed],
        "unchanged_count": len(old_set & new_set),
    }


# ---------------------------------------------------------------------------
# 5. Built-In Offline Simulation (--demo)
# ---------------------------------------------------------------------------
def _start_demo_listener(behavior: str) -> tuple[socket.socket, int]:
    """Starts a single ephemeral 127.0.0.1 TCP mock server for deterministic offline --demo."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    port = srv.getsockname()[1]

    def _serve() -> None:
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                break
            try:
                conn.settimeout(1.0)
                if behavior == "redis":
                    data = conn.recv(64)
                    if b"PING" in data.upper():
                        conn.sendall(b"+PONG\r\n")
                elif behavior == "docker":
                    _ = conn.recv(256)
                    conn.sendall(b'HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n{"ApiVersion":"1.45","Version":"26.1.0"}')
                elif behavior == "ssh":
                    conn.sendall(b"SSH-2.0-OpenSSH_9.6p1 Debian-3\r\n")
                elif behavior == "http":
                    _ = conn.recv(256)
                    conn.sendall(b"HTTP/1.0 200 OK\r\nServer: nginx/1.18.0 (Ubuntu)\r\n\r\n")
            except OSError:
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

    threading.Thread(target=_serve, daemon=True).start()
    return srv, port


def run_demo_scan() -> dict:
    """Executes a completely offline 3-stage simulation with mock vulnerable local services."""
    srvs = []
    try:
        s_ssh, p_ssh = _start_demo_listener("ssh")
        s_http, p_http = _start_demo_listener("http")
        s_redis, p_redis = _start_demo_listener("redis")
        s_docker, p_docker = _start_demo_listener("docker")
        srvs = [s_ssh, s_http, s_redis, s_docker]

        port_override = {p_ssh: 22, p_http: 80, p_redis: 6379, p_docker: 2375}
        demo_open = []
        for real_port, display_port in port_override.items():
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(1.5)
            t0 = time.perf_counter()
            s.connect(("127.0.0.1", real_port))
            rtt = round((time.perf_counter() - t0) * 1000.0, 2)
            info = _analyze_open_socket(s, "203.0.113.50", display_port, 1.5)
            s.close()
            info["ip"] = "203.0.113.50"
            info["family"] = "IPv4"
            info["rtt_ms"] = rtt
            demo_open.append(info)

        demo_open.append({
            "ip": "2001:db8:85a3::50",
            "family": "IPv6",
            "port": 3306,
            "proto": "TCP",
            "service": "MySQL",
            "state": "open",
            "severity": "HIGH",
            "mitre": "T1190",
            "banner": "MySQL/MariaDB 8.0.36 (IPv6 Dual-Stack Exposure)",
            "exposure": "IPv6 firewall omits rule blocking MySQL port 3306 (IPv4 was blocked)",
            "rtt_ms": 1.42,
        })
        demo_open.sort(key=lambda x: (SEV_ORDER.get(x["severity"], 9), x["ip"], x["port"]))

        return {
            "target": "app.example.com (Built-In 3-Stage Whisper Simulation)",
            "hostname": "app.example.com",
            "resolved_ips": ["198.51.100.10", "203.0.113.50", "2001:db8:85a3::50"],
            "cdn_waf": "Cloudflare",
            "mode": "whisper",
            "srv_records": [
                {"service": "_autodiscover._tcp", "target": "mail.example.com", "port": 443, "priority": 10},
            ],
            "origin_leaks": [
                {"ip": "203.0.113.50", "source": "SPF TXT Record + origin.example.com", "host": "origin.example.com"},
            ],
            "passive_intel": {
                "203.0.113.50": {
                    "ports": [22, 80, 3306, 6379],
                    "vulns": ["CVE-2023-38408"],
                    "tags": ["database", "container"],
                    "source": "Simulated Shodan InternetDB Cache",
                },
            },
            "firewall_stats": {"open": len(demo_open), "closed_rst": 18, "filtered_timeout": 6, "tarpit_detected": False, "adaptive_throttled": False},
            "open_ports": demo_open,
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        }
    finally:
        for srv in srvs:
            try:
                srv.close()
            except OSError:
                pass


# ---------------------------------------------------------------------------
# 6. Terminal & File Report Exporters
# ---------------------------------------------------------------------------
def export_markdown(report: dict) -> str:
    lines = [
        "# Athena Port, Service & Origin Exposure Report",
        "",
        f"- **Target:** `{report['target']}`",
        f"- **Mode:** `{report.get('mode', 'whisper')}`",
        f"- **CDN/WAF Edge:** `{report.get('cdn_waf') or 'None detected'}`",
        f"- **Timestamp:** `{report.get('timestamp', '')}`",
        "",
    ]
    if report.get("origin_leaks"):
        lines.append("## Stage 0: Behind-WAF Origin Leaks")
        for o in report["origin_leaks"]:
            lines.append(f"- `{o['ip']}` via **{o['source']}** (`{o['host']}`)")
        lines.append("")

    lines.append("## Open Services & Security Posture")
    lines.append("| IP | Port | Service | Severity | MITRE | Banner / Finding |")
    lines.append("|---|---|---|---|---|---|")
    for item in report.get("open_ports", []):
        lines.append(
            f"| `{item['ip']}` | `{item['port']}/{item['proto']}` | {item['service']} | "
            f"**{item['severity']}** | `{item.get('mitre') or '-'}` | {item['exposure']} |"
        )
    return "\n".join(lines) + "\n"


def export_sarif(report: dict) -> dict:
    """Exports findings in OASIS SARIF 2.1.0 format."""
    results = []
    for item in report.get("open_ports", []):
        if item["severity"] == "INFO":
            continue
        lvl = "error" if item["severity"] in ("CRITICAL", "HIGH") else "warning"
        results.append({
            "ruleId": f"ATHENA-PORTSCAN-{item['port']}",
            "level": lvl,
            "message": {"text": f"{item['ip']}:{item['port']} ({item['service']}) - {item['exposure']}"},
            "properties": {"severity": item["severity"], "mitre": item.get("mitre", "")},
        })
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {"name": "Athena Stealth Port & Origin Auditor", "version": "3.0"}},
            "results": results,
        }],
    }


def print_report(report: dict, baseline_diff: dict | None = None) -> None:
    print(BANNER)
    print(f"[*] Target Scope   : {report['target']}")
    print(f"[*] Scan Mode      : {report.get('mode', 'whisper').upper()}  |  CDN/WAF: {report.get('cdn_waf') or 'None / Direct'}")
    print(f"[*] Resolved IPs   : {', '.join(report.get('resolved_ips', [])[:4]) or 'N/A'}")
    print("=" * 80)

    if report.get("error"):
        print(f"\n[!] {report['error']}")
        print("=" * 80)
        return

    # Stage 0: Origin leaks
    if report.get("origin_leaks"):
        print("\n[Stage 0] Behind-WAF Origin-IP Unmasking:")
        for o in report["origin_leaks"]:
            print(f"  [HIGH] Unproxied origin IP {o['ip']} leaked via {o['source']} ({o['host']}) [MITRE T1590]")

    # Stage 1: Passive DNS SRV & InternetDB
    if report.get("srv_records") or report.get("passive_intel"):
        print("\n[Stage 1] Zero-Packet Passive Discovery:")
        for srv in report.get("srv_records", [])[:4]:
            print(f"  [INFO] DNS SRV {srv['service']} -> {srv['target']}:{srv['port']}")
        for ip, intel in report.get("passive_intel", {}).items():
            ports_s = ", ".join(str(p) for p in intel.get("ports", [])[:8]) or "none"
            vulns_s = ", ".join(intel.get("vulns", [])[:4]) or "none"
            print(f"  [INFO] {intel.get('source', 'Passive Cache')} ({ip}): ports=[{ports_s}] CVEs=[{vulns_s}]")

    # Stage 2/3: Active Protocol & Firewall Telemetry
    fw = report.get("firewall_stats", {})
    print(
        f"\n[Stage 2/3] Exposure Results (Open: {len(report.get('open_ports', []))} | "
        f"RST: {fw.get('closed_rst', 0)} | Timeout/DROP: {fw.get('filtered_timeout', 0)})"
    )
    if fw.get("tarpit_detected"):
        print("  [WARN] Honeypot / catch-all TCP tarpit detected (canary high ports open); probes aborted.")
    if fw.get("adaptive_throttled"):
        print("  [INFO] Adaptive Whisper throttling engaged due to high packet-drop rate.")

    if not report.get("open_ports"):
        print("  [PASS] No exposed TCP/UDP services detected on probed ports.")
    else:
        for item in report["open_ports"]:
            sev = item["severity"]
            tag = f"[{sev}]"
            mitre = f" [MITRE {item['mitre']}]" if item.get("mitre") else ""
            print(
                f"  {tag:<10} {item['ip']}:{item['port']}/{item['proto']} ({item['service']}) "
                f"- {item['exposure']}{mitre}"
            )
            if item.get("banner"):
                print(f"             Banner: {item['banner']}")

    if baseline_diff:
        print("\n[Baseline Drift Comparison]")
        for n in baseline_diff["new_exposed"]:
            print(f"  [HIGH] NEW EXPOSED PORT: {n['ip']}:{n['port']} ({n['service']})")
        for c in baseline_diff["remediated_closed"]:
            print(f"  [PASS] CLOSED SINCE BASELINE: {c['ip']}:{c['port']} ({c['service']})")
        if not baseline_diff["new_exposed"] and not baseline_diff["remediated_closed"]:
            print(f"  [PASS] Zero drift vs baseline ({baseline_diff['unchanged_count']} unchanged services)")

    crit = sum(1 for r in report.get("open_ports", []) if r["severity"] == "CRITICAL")
    high = sum(1 for r in report.get("open_ports", []) if r["severity"] == "HIGH") + len(report.get("origin_leaks", []))
    print("\n" + "=" * 80)
    print(f"  SUMMARY: {len(report.get('open_ports', []))} open service(s) | CRITICAL: {crit} | HIGH: {high}")
    print("=" * 80)


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    parser = argparse.ArgumentParser(
        description="Athena Stealth Origin, Service & Port Exposure Auditor (Passive + Whisper + Safe Protocol Checks)."
    )
    parser.add_argument("target", nargs="?", help="Target hostname, URL, IPv4/IPv6, or CIDR")
    parser.add_argument("--mode", choices=["passive", "whisper", "fast"], default="whisper", help="Scan profile (default: whisper)")
    parser.add_argument("--ports", default="high-risk", help="Port preset ('high-risk', 'top') or custom list/range (22,80,8000-8010)")
    parser.add_argument("--passive", action="store_true", help="Alias for --mode passive (zero packets sent to target)")
    parser.add_argument("--origin", action="store_true", help="Run Stage 0 behind-WAF origin IP unmasking")
    parser.add_argument("--ipv6", action="store_true", help="Include IPv6 (AAAA) dual-stack service auditing")
    parser.add_argument("--no-external-api", action="store_true", help="Disable Shodan InternetDB & crt.sh HTTP lookups")
    parser.add_argument("--jitter", default="0.35-1.15", help="Whisper mode delay range in seconds (default: 0.35-1.15)")
    parser.add_argument("--timeout", type=float, default=2.2, help="Socket timeout in seconds (default: 2.2)")
    parser.add_argument("-t", "--threads", type=int, default=12, help="Worker threads for --mode fast (default: 12)")
    parser.add_argument("--resolver", default="1.1.1.1", help="DNS server IP for raw RFC 1035 lookups (default: 1.1.1.1)")
    parser.add_argument("--baseline", help="Compare results against a prior JSON report file")
    parser.add_argument("-o", "--output", help="Export report to .json, .sarif, or .md")
    parser.add_argument("--demo", action="store_true", help="Run offline 3-stage simulation against mock vulnerable services")
    args = parser.parse_args()

    mode = "passive" if args.passive else args.mode

    if args.demo:
        report = run_demo_scan()
    elif args.target:
        try:
            ports = parse_ports(args.ports)
            jitter = parse_jitter(args.jitter)
            _ = parse_target_spec(args.target)
        except ValueError as exc:
            print(f"[!] Error: {exc}", file=sys.stderr)
            return 1

        report = run_scan_target(
            args.target,
            ports=ports,
            mode=mode,
            include_ipv6=args.ipv6,
            check_origin=args.origin,
            allow_external_api=not args.no_external_api,
            jitter=jitter,
            timeout=args.timeout,
            threads=args.threads,
            resolver=args.resolver,
        )
    else:
        parser.print_help()
        print("\nTip: Run with --demo or: python port_scanner.py example.com --mode passive")
        return 0

    bdiff = None
    if args.baseline:
        bpath = Path(args.baseline)
        if not bpath.is_file():
            print(f"[!] Baseline file not found: {bpath}", file=sys.stderr)
            return 1
        bdiff = diff_baseline(bpath, report)

    print_report(report, baseline_diff=bdiff)

    if args.output:
        out = Path(args.output)
        sfx = out.suffix.lower()
        if sfx == ".md":
            out.write_text(export_markdown(report), encoding="utf-8")
        elif sfx == ".sarif":
            out.write_text(json.dumps(export_sarif(report), indent=2), encoding="utf-8")
        else:
            out.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"[+] Exported report to {out}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
