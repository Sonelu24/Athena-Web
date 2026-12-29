# 🦉 Athena-Web - Full-Stack Purple Team Security Platform

```text
      █████╗ ████████╗██╗  ██╗███████╗███╗   ██╗ █████╗ 
     ██╔══██╗╚══██╔══╝██║  ██║██╔════╝████╗  ██║██╔══██╗
     ███████║   ██║   ███████║█████╗  ██╔██╗ ██║███████║
     ██╔══██║   ██║   ██╔══██║██╔══╝  ██║╚██╗██║██╔══██║
     ██║  ██║   ██║   ██║  ██║███████╗██║ ╚████║██║  ██║
     ╚═╝  ╚═╝   ╚═╝   ╚═╝  ╚═╝╚══════╝╚═╝  ╚═══╝╚═╝  ╚═╝
              [ Athena Purple Team Suite v2.2 ]
       -- Full-Stack Localhost SOC & Recon Platform --
```

[![CI](https://github.com/Sonelu24/Athena-Web/actions/workflows/ci.yml/badge.svg)](https://github.com/Sonelu24/Athena-Web/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-purple.svg)](LICENSE)
[![Python: 3.10+](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](https://www.python.org/)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero%20(Pure%20Stdlib)-brightgreen.svg)](#architecture)
[![Localhost Air-Gapped](https://img.shields.io/badge/Security-Air--Gapped%20Localhost-red.svg)](#security--privacy)

**Athena-Web** is an interactive, browser-based cybersecurity control center that unifies penetration testing, attack surface mapping, and digital forensics into a cohesive **Purple Team Platform**.

Featuring an enterprise Matte Obsidian aesthetic with **an animated terminal-to-shield intro sequence and bespoke 4K vector logos**, Athena-Web provides real-time asynchronous tool execution, live streaming terminal outputs, drag-and-drop forensic artifact triage, one-click chained audits, and Executive Print-to-PDF reports - **powered 100% by the Python standard library with zero external pip dependencies**.

> 💻 **Prefer the Command Line?** Check out [**Athena-CLI**](https://github.com/Sonelu24/Athena-CLI) - our companion terminal suite with an interactive TUI menu, 18 standalone subcommands, and native Kali Linux integration.

![Athena-Web Live Demo](docs/Athenapresentation.gif)

---

## 🏛️ Visual Architecture & Dual Wings

Athena-Web separates cybersecurity operations into three specialized views:

### 1. 🟣 The Hub (`/`)
- **Atmosphere:** Matte Obsidian & deep imperial purple radial backdrop with a drawn Bronze/Purple Greek key rule.
- **Animated Intro & Branding:** Linux terminal launch sequence transitioning into the layered Shield crest and sliding `ATHENA` wordmark (with navbar **Replay**).
- **Mission Control:** Live status badge, SQLite scan/audit counters, One-Click Chained Audit runner, and split portals to enter either wing.

![Athena Hub](docs/Athenapurple.png)

### 2. 🔴 The Offensive Wing • The Spear (`/red`)
- **Atmosphere:** Matte Obsidian & crimson radial gradient with a searchable 9-module left rail and wide syntax-highlighted terminal.
- **Offensive Modules:**
  - `mapper`: Web attack surface crawler & hidden endpoint discoverer.
  - `headers`: HTTP security header auditor & CORS posture scanner (Grade A+ to F).
  - `breach`: k-Anonymity password exposure verifier via HaveIBeenPwned API.
  - `cve`: Software dependency vulnerability scanner (OSV.dev & NIST NVD).
  - `jwt`: JWT security auditor (alg:none bypass & HMAC secret recovery).
  - `tls`: TLS certificate expiry, cipher suite, and intermediate CA inspector.
  - `php2shell-audit`: Web upload form exposure & extension bypass auditor.
  - `takeover`: Raw RFC 1035 DNS CNAME tracer, 25+ cloud takeover fingerprints & dangling NS/MX/SPF auditor.
  - `cloud-audit`: Multi-cloud read-only auditor for AWS S3, GCP Storage, Azure Blob & DigitalOcean Spaces XML listings.
- **Live Console:** Monospace terminal with real-time job streaming, copy, and `.txt` report export.

![Athena Offensive Wing](docs/Athenared.png)

### 3. 🔵 The Defensive Wing • The Aegis Shield (`/blue`)
- **Atmosphere:** Matte Obsidian & deep navy radial gradient with a searchable 9-module left rail and wide incident response console.
- **Defensive Modules:**
  - `ssh`: Linux auth.log & Windows security log brute-force attack triage.
  - `fim`: File Integrity Monitor with SHA-256 baselining & tamper detection.
  - `phishing`: Forensic email analyzer (SPF/DKIM/DMARC auth & lookalike domains).
  - `pcap`: Binary packet capture threat hunter (zero Scapy/Wireshark required).
  - `malware`: Shannon entropy auditor & PE/ELF static binary triage.
  - `ioc`: Threat indicator extractor & URL defanger (`hxxp[://]`).
  - `php2shell-detect`: Webroot scanner & access log webshell hunter.
  - `live-ir`: Cross-platform Windows/Linux live IR collector capturing active sockets, running processes, LOLBins & persistence with SHA-256 chain of custody.
  - `sig-scan`: Pure-Python YARA `.yar` parser & 20 built-in SOC rules for polyglot web shells, reverse shells & ransomware.
- **Direct Forensic Artifact Upload:** Upload buttons on each forensic tool card with multi-layer file extension validation (PCAP, EML, logs, baselines, binaries).

![Athena Defensive Wing](docs/athenablue.png)

---

## ⚡ Architecture & Design Principles

- **Zero External Dependencies:** Built entirely with Python's built-in `http.server.ThreadingHTTPServer`, `sqlite3`, `subprocess`, `difflib`, `urllib`, `json`, `hashlib`, and `email.message_from_bytes`. Zero `pip install` commands required.
- **Persistent SQLite History & Unified Diffs:** Stores all tool runs and chained audits locally in WAL-mode SQLite (`data/athena_history.db`), with search filtering and unified diff comparisons across runs.
- **Real-Time SSE Streaming & Live Cancellation:** Executes tools via unbuffered `subprocess.Popen` streaming line-by-line over Server-Sent Events (`/api/job/<id>/stream`), with one-click cancellation (`POST /api/job/<id>/cancel`).
- **One-Click Chained Audits & Print-to-PDF HTML Reports:** Chains `web`, `host`, and `purple` profiles into graded Executive HTML/Markdown/JSON reports.
- **Strictly Localhost & Air-Gapped:** Binds strictly to `127.0.0.1:8080` by default (configurable via `--port` or `ATHENA_PORT`). Handled incident logs, passwords, memory dumps, and captured PCAPs never transmit to external cloud services.
- **Pure Vanilla Frontend:** Clean HTML5, CSS3, and modern Vanilla JavaScript without external frameworks, CDNs, or node_modules.

---

## 🚀 Quickstart

### Option 1: Local Python (Zero Dependencies)
```bash
git clone https://github.com/Sonelu24/Athena-Web.git
cd Athena-Web

# Start the web server (defaults to http://127.0.0.1:8080; pass --port 8081 to customize)
python app.py
```

### Option 2: Hardened Non-Root Docker Container
```bash
# Using Docker Compose (binds strictly to 127.0.0.1:8080 with persistent ./data SQLite volume)
docker compose up --build

# Or build & run directly with Docker
docker build -t athena-web .
docker run --rm -p 127.0.0.1:8080:8080 -v ./data:/app/data athena-web
```

### Access the Platform
Open your browser to:
```
http://127.0.0.1:8080
```

---

## 🔌 REST API Endpoints

Athena-Web includes an air-gapped REST API for automation and script integration:

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/status` | System health check, SQLite job/audit counts, server time |
| `GET` | `/api/tools` | Complete catalog of all 18 Red & Blue tools and metadata |
| `POST` | `/api/run` | Execute a tool asynchronously (`{"tool": "jwt", "args": ["--demo"]}`) |
| `GET` | `/api/job/<job_id>` | Poll job state, exit code, telemetry counts, and captured output |
| `GET` | `/api/job/<job_id>/stream` | Real-time Server-Sent Events (SSE) output stream |
| `POST` | `/api/job/<job_id>/cancel` | Terminate a running subprocess cleanly |
| `GET` | `/api/history` | Search & list persisted SQLite scans (`?team=red\|blue&q=...`) |
| `GET` | `/api/history/diff` | Unified diff between two historical scans (`?a=<id>&b=<id>`) |
| `DELETE` | `/api/history/<job_id>` | Delete one history entry (or `DELETE /api/history` to clear) |
| `POST` | `/api/audit` | Launch a chained audit (`{"profile": "web\|host\|purple", "demo": true}`) |
| `GET` | `/api/audits` | List saved chained audits |
| `GET` | `/api/audit/<audit_id>/report` | Serve rendered Executive HTML report (`?download=1`, `?format=md\|json`) |
| `POST` | `/api/upload` | Multipart file upload endpoint saving artifacts to local `uploads/` sandbox |

---

## ⚖️ Legal & Ethical Notice

Athena is developed strictly for authorized cybersecurity education, academic research, CTF competitions, and professional penetration testing / SOC operations conducted under explicit, written permission. 

Scanning, probing, or testing credentials against systems without prior legal authorization violates computer crime laws, including the Computer Fraud and Abuse Act (CFAA) and equivalent international statutes. The authors disclaim all liability for misuse.

---

## 📄 License & Attribution

- **Author:** Alexandru Iosif Mocanu (Sonelu)  
- **Website:** [Mocanu Security & Dev](https://mocanusecdev.eu)  
- **License:** Distributed under the **MIT License**. See [`LICENSE`](LICENSE) for details.  
- **Copyright:** &copy; 2026 Alexandru Iosif Mocanu (Sonelu). All rights reserved.
