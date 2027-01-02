# 🦉 Athena-Web - Full-Stack Purple Team Security Platform & Mini-SIEM

```text
      █████╗ ████████╗██╗  ██╗███████╗███╗   ██╗ █████╗ 
     ██╔══██╗╚══██╔══╝██║  ██║██╔════╝████╗  ██║██╔══██╗
     ███████║   ██║   ███████║█████╗  ██╔██╗ ██║███████║
     ██╔══██║   ██║   ██╔══██║██╔══╝  ██║╚██╗██║██╔══██║
     ██║  ██║   ██║   ██║  ██║███████╗██║ ╚████║██║  ██║
     ╚═╝  ╚═╝   ╚═╝   ╚═╝  ╚═╝╚══════╝╚═╝  ╚═══╝╚═╝  ╚═╝
              [ Athena Purple Team Suite v3.0 ]
     -- Full-Stack Localhost SOC, Mini-SIEM & Recon --
```

[![CI](https://github.com/Sonelu24/Athena-Web/actions/workflows/ci.yml/badge.svg)](https://github.com/Sonelu24/Athena-Web/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-purple.svg)](LICENSE)
[![Python: 3.10+](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](https://www.python.org/)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero%20(Pure%20Stdlib)-brightgreen.svg)](#architecture--design-principles)
[![Docker Ready](https://img.shields.io/badge/Docker-Non--Root%20Container-2496ED.svg)](#option-2-hardened-non-root-docker-container)
[![Localhost Air-Gapped](https://img.shields.io/badge/Security-Air--Gapped%20Localhost-red.svg)](#architecture--design-principles)

**Athena-Web** is an interactive, browser-based cybersecurity control center and local **Mini-SIEM** that unifies **20 offensive & defensive security tools**, cross-tool event correlation, incident case management, and live local watchers into one cohesive **Purple Team Platform**.

Featuring an enterprise Matte Obsidian aesthetic with **an animated terminal-to-shield intro sequence, bespoke 4K vector crests, and a dedicated Cobalt/Sapphire Blue SOC command console (`/soc`)**, Athena-Web provides real-time SSE streaming outputs, drag-and-drop forensic artifact triage, one-click chained audits, IOC pivot graphs, and Print-to-PDF reports - **powered 100% by the Python standard library with zero external pip dependencies**.

> 💻 **Prefer the Command Line?** Check out [**Athena-CLI**](https://github.com/Sonelu24/Athena-CLI) - our companion terminal suite with 20 standalone subcommands, `athena soc` case management, `athena watch` local sensors, native Kali Linux integration, and automatic shared SQLite sync (`~/.athena/athena.db`).

![Athena-Web Live Demo](docs/athena.gif)

---

## 🏛️ Visual Architecture & Four Operations Views

Athena-Web separates Purple Team operations into four dedicated workbenches:

### 1. 🟣 The Hub (`/`)
- **Atmosphere:** Matte Obsidian & deep imperial purple radial backdrop with a drawn Bronze/Purple Greek key rule.
- **Animated Intro & Branding:** Linux terminal launch sequence transitioning into the layered Shield crest and sliding `ATHENA` wordmark (with navbar **Replay**).
- **Mission Control:** Live status badge, SQLite scan/audit counters, live **Blue Command SOC Mini-SIEM** telemetry banner, One-Click Chained Audit runner, and direct portals to the Offensive Wing, Defensive Wing, and SOC Mini-SIEM.

![Athena Hub](docs/Athenapurple.jpg)

### 2. 🔴 The Offensive Wing • The Spear (`/red`)
- **Atmosphere:** Matte Obsidian & crimson radial gradient with a searchable 10-module left rail and wide syntax-highlighted terminal.
- **10 Offensive Modules:**
  - `map`: Web attack surface crawler, JS bundle endpoint/secret extractor & Soft-404 fingerprinter.
  - `headers`: HTTP security header auditor, HSTS preload & active CORS reflection scanner (Grade A+ to F).
  - `breach`: k-Anonymity password exposure verifier via HaveIBeenPwned API with batch & generator modes.
  - `cve`: 6-format dependency vulnerability scanner (OSV.dev & NIST NVD) with CVSS v3.1 & SARIF export.
  - `jwt`: JWT security auditor (`alg: none`, `RS256->HS256` confusion, live JWKS & HMAC recovery).
  - `tls`: TLS certificate expiry, cipher enumeration, `crt.sh` CT recon & OCSP/CRL revocation inspector.
  - `php2shell-audit`: Passive PHP2Shell exposure, `composer.json` constraint & upload bypass auditor.
  - `takeover`: Raw RFC 1035 DNS CNAME tracer, 25+ cloud takeover fingerprints & dangling NS/MX/SPF auditor.
  - `cloud-audit`: Multi-cloud read-only auditor for AWS S3, GCP Storage, Azure Blob & DigitalOcean Spaces.
  - `portscan`: 3-stage stealth origin-IP unmasker, passive DNS SRV/InternetDB, adaptive Whisper jitter & safe protocol verifier.
- **Live Console:** Monospace terminal with real-time SSE job streaming, cancellation, history diffs, and `.txt` export.

![Athena Offensive Wing](docs/Athenared.jpg)

### 3. 🔵 The Defensive Wing • The Aegis Shield (`/blue`)
- **Atmosphere:** Matte Obsidian & deep navy radial gradient with a searchable 10-module left rail and wide incident response console.
- **10 Defensive Modules:**
  - `ssh`: Linux `auth.log` & Windows Security Event `4625`/`4624` brute-force and password-spraying triage.
  - `fim`: File Integrity Monitor with tamper-proof HMAC-SHA256 baselines & permission tracking.
  - `phishing`: Forensic email analyzer (SPF/DKIM/DMARC, PSL lookalike domains & HTML phishing heuristics).
  - `pcap`: Binary `.pcap`/`.pcapng` & IPv6 packet capture threat hunter (zero Scapy/Wireshark required).
  - `malware`: Deep PE/ELF section parser, Shannon entropy auditor & auto-generated YARA rule creator.
  - `ioc`: Threat indicator extractor, URL defanger (`hxxp[://]`) & OASIS STIX 2.1 bundle exporter.
  - `php2shell-detect`: 10-layer static PHP deobfuscator, webroot scanner & Sigma/Wazuh rule generator.
  - `live-ir`: Cross-platform Windows/Linux live IR collector capturing active sockets, LOLBins & persistence with SHA-256 bundles.
  - `sig-scan`: Pure-Python YARA `.yar` parser & 20 built-in SOC rules for polyglot web shells, reverse shells & ransomware.
  - `weblog`: Multi-format (Apache/Nginx/JSON/IIS/ModSecurity/`.gz`) web & WAF forensics hunter with 3-pass evasion decoding & C2 beacon analytics.
- **Direct Forensic Artifact Upload:** Upload buttons on forensic tool cards with multi-layer extension validation (PCAP, EML, logs, baselines, binaries).

![Athena Defensive Wing](docs/athenablue.jpg)

### 4. 🛡️ Blue Command • SOC Mini-SIEM (`/soc`)
- **Atmosphere:** Unified Cobalt / Sapphire Blue (`#2563eb` / `#38bdf8`) & Matte Slate Obsidian enterprise SOC console with crisp vector iconography and zero third-party JS libraries.
- **Cross-Tool Correlation Engine (`rules/soc_rules.json`):** Automatically normalizes every scan from `/red`, `/blue`, chained audits, watchers, and `Athena-CLI`, extracts shared IOCs, and links multi-stage intrusions via 5 correlation rules (`CORR-001`..`CORR-005`).
- **Pure-Vanilla Visual Analytics (`static/soc.js`):**
  - Live KPI strip (`Open Incidents`, `Critical Alerts`, `Correlated IOCs`, `MITRE Techniques`, `Active Watchers`).
  - Inline SVG **Severity Timeline Chart** with hover tooltips and bucket inspection.
  - Interactive **MITRE ATT&CK Matrix Strip** (click any `T1xxx` technique to live-filter the alert stream).
  - Interactive radial **IOC Pivot Graph** visualizing cross-tool relationships across IPs, domains, hashes, URLs, and CVEs.
- **Incident Ticket Queue & Case Reports:** Full triage lifecycle (`OPEN`, `INVESTIGATING`, `CONTAINED`, `CLOSED`, `FALSE_POSITIVE`), persistent analyst notes timeline, one-click **"Load Intrusion Demo"** simulation, and standalone **Print-to-PDF HTML / Markdown / JSON Incident Case Reports**.
- **Opt-In Continuous Local Watchers:** Create and stop local sensor watchers (`ssh`, `weblog`, `fim`, `sig-scan`, `php2shell-detect`) right inside `/soc` with real-time `/api/soc/stream` SSE updates.

![Athena SOC Mini-SIEM](docs/athenasoc.jpg)

---

## ⚡ Architecture & Design Principles

- **Zero External Dependencies:** Built entirely with Python's built-in `http.server.ThreadingHTTPServer`, `sqlite3`, `subprocess`, `difflib`, `urllib`, `json`, `hashlib`, and `email.message_from_bytes`. Zero `pip install` commands required.
- **Unified CLI <-> Web WAL SQLite Persistence:** Defaults to `~/.athena/athena.db` (configurable via `ATHENA_DB_PATH`) with automatic backward-compatible `v2.2 -> v3.0` schema migration, storing jobs, chained audits, normalized findings, indexed IOCs, correlated incidents, analyst notes, and watchers.
- **Real-Time SSE Streaming & Live Cancellation:** Executes tools via unbuffered `subprocess.Popen` streaming line-by-line over Server-Sent Events (`/api/job/<id>/stream`), with one-click cancellation (`POST /api/job/<id>/cancel`).
- **One-Click Chained Audits & Print-to-PDF HTML Reports:** Chains `web`, `host`, and `purple` profiles into graded Executive HTML/Markdown/JSON reports.
- **Strictly Localhost & Air-Gapped:** Binds strictly to `127.0.0.1:8080` by default (configurable via `--port` or `ATHENA_PORT`). Handled incident logs, passwords, memory dumps, and captured PCAPs never transmit to external cloud services.
- **Clean Extension Seam (`extensions.py`):** Abstract hooks (`StorageBackend`, `AlertSink`, `ReportExporter`, `TenantResolver`, `ComplianceMapper`) keep the MIT open-source core lightweight while enabling clean external plugins.
- **266 Automated Tests + Docker Smoke CI:** Verified across Ubuntu & Windows on Python 3.10 & 3.12 plus live non-root container health checks.

---

## 🚀 Installation & Quickstart

### Option 1: Local Python (Windows, Linux & Kali - Zero Dependencies)
Requires only Python 3.10+ (no virtual environments or `pip install` needed):

```bash
git clone https://github.com/Sonelu24/Athena-Web.git
cd Athena-Web

# Start the web server (defaults to http://127.0.0.1:8080)
python3 app.py

# Optional: customize port or SQLite database path
python3 app.py --port 8081
# or via environment variables: ATHENA_PORT=8081 ATHENA_DB_PATH=/custom/athena.db
```

*(On Windows PowerShell/CMD, run `python app.py`.)*

### Option 2: Hardened Non-Root Docker Container
Athena-Web ships with a production-ready, non-root `Dockerfile` (UID `1000` user `athena`, built-in `/api/status` healthcheck, `no-new-privileges:true`) and `docker-compose.yml` verified continuously in CI:

```bash
git clone https://github.com/Sonelu24/Athena-Web.git
cd Athena-Web

# Recommended: Docker Compose (binds strictly to 127.0.0.1:8080 with persistent ./data & ./uploads volumes)
docker compose up -d --build

# View logs or stop
docker compose logs -f
docker compose down
```

Or build and run directly with Docker CLI:
```bash
docker build -t athena-web:v3.0 .

# Linux / macOS / Kali
docker run -d --name athena-web --security-opt no-new-privileges:true \
  -p 127.0.0.1:8080:8080 -v "$PWD/data:/app/data" -v "$PWD/uploads:/app/uploads" athena-web:v3.0

# Windows PowerShell
docker run -d --name athena-web --security-opt no-new-privileges:true `
  -p 127.0.0.1:8080:8080 -v "${PWD}/data:/app/data" -v "${PWD}/uploads:/app/uploads" athena-web:v3.0
```

### Updating & CLI <-> Web Sync
- **Updating safely (zero data loss):** Run `git pull` (and `docker compose up -d --build` if using Docker). Existing `v2.2` SQLite databases automatically migrate to `v3.0` on startup.
- **Unified CLI <-> Web Sync:** When running locally, `Athena-CLI` and `Athena-Web` automatically share `~/.athena/athena.db`. If running `Athena-Web` in Docker, set `ATHENA_DB_PATH=./data/athena.db` when running `athena` locally or merge remote Kali databases with `athena soc sync --db /path/to/kali_athena.db`.

### Access the Platform
Open your browser to:
- **Hub:** `http://127.0.0.1:8080/`
- **SOC Mini-SIEM:** `http://127.0.0.1:8080/soc`
- **Offensive Wing:** `http://127.0.0.1:8080/red`
- **Defensive Wing:** `http://127.0.0.1:8080/blue`

---

## 🔌 REST API Endpoints

Athena-Web includes an air-gapped REST API for automation, CLI synchronization, and SOC workflows:

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/status` | System health check, version (`3.0`), SQLite job/audit/SOC counts |
| `GET` | `/api/tools` | Complete catalog of all 20 Red & Blue tools and metadata |
| `POST` | `/api/run` | Execute a tool asynchronously (`{"tool": "portscan", "args": ["--demo"]}`) |
| `GET` | `/api/job/<job_id>` | Poll job state, exit code, telemetry counts, and captured output |
| `GET` | `/api/job/<job_id>/stream` | Real-time Server-Sent Events (SSE) output stream |
| `POST` | `/api/job/<job_id>/cancel` | Terminate a running subprocess cleanly |
| `GET` | `/api/history` | Search & list persisted SQLite scans (`?team=red\|blue&q=...`) |
| `GET` | `/api/history/diff` | Unified diff between two historical scans (`?a=<id>&b=<id>`) |
| `DELETE` | `/api/history/<job_id>` | Delete one history entry (or `DELETE /api/history` to clear) |
| `POST` | `/api/audit` | Launch a chained audit (`{"profile": "web\|host\|purple", "demo": true}`) |
| `GET` | `/api/audits` | List saved chained audits |
| `GET` | `/api/audit/<audit_id>/report` | Serve Executive HTML report (`?download=1`, `?format=md\|json`) |
| `POST` | `/api/upload` | Multipart file upload endpoint saving artifacts to local `uploads/` sandbox |
| `GET` | `/api/soc/overview` | Mini-SIEM KPIs, severity timeline buckets, MITRE counts & active watchers |
| `GET` | `/api/soc/alerts` | Search & filter normalized findings (`?severity=&tool=&mitre=&q=`) |
| `GET` | `/api/soc/iocs` | Cross-tool indexed IOC pivot table (`?ioc_type=&min_tools=&q=`) |
| `GET` / `POST` | `/api/soc/incidents` | List correlated incidents or manually open a new incident ticket |
| `GET` / `PATCH` | `/api/soc/incidents/<id>` | Inspect incident evidence or update status / severity / assignee |
| `POST` | `/api/soc/incidents/<id>/notes` | Append a timestamped analyst investigation note |
| `GET` | `/api/soc/incidents/<id>/report` | Export standalone Incident Case Report (`?format=html\|md\|json`, `?download=1`) |
| `POST` | `/api/soc/correlate` | Re-run correlation rules (`CORR-001`..`CORR-005`) over stored telemetry |
| `POST` | `/api/soc/demo-scenario` | Load built-in 6-tool multi-stage intrusion showcase into `/soc` |
| `GET` / `POST` / `DELETE` | `/api/soc/watchers` | List, launch, or stop continuous local sensor watchers (`/api/soc/watchers/<id>`) |
| `GET` | `/api/soc/stream` | Real-time SOC Server-Sent Events (SSE) stream for live watcher alerts |

---

## ⚖️ Legal & Ethical Notice

Athena is developed strictly for authorized cybersecurity education, academic research, CTF competitions, and professional penetration testing / SOC operations conducted under explicit, written permission.

Scanning, probing, or testing credentials against systems without prior legal authorization violates computer crime laws, including the Computer Fraud and Abuse Act (CFAA) and equivalent international statutes. The authors disclaim all liability for misuse.

---

## 📄 License & Attribution

- **Author:** Alexandru Iosif Mocanu (Sonelu)  
- **Website:** [Mocanu Security & Dev](https://mocanusecdev.eu)  
- **License:** Distributed under the **MIT License**. See [`LICENSE`](LICENSE) for details.  
- **Copyright:** &copy; 2027 Alexandru Iosif Mocanu (Sonelu). All rights reserved.
