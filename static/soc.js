// Copyright (c) 2026 Alexandru Iosif Mocanu (Sonelu). All rights reserved.
// Athena v3.0 Mini-SIEM Frontend Controller (100% Pure Vanilla JS + Inline SVG)

(function () {
  "use strict";

  const state = {
    tab: "incidents",
    overview: null,
    incidents: [],
    alerts: [],
    iocs: [],
    watchers: [],
    allowedWatchTools: ["fim", "php2shell-detect", "sig-scan", "ssh", "weblog"],
    selectedIncidentId: null,
    selectedIocValue: null,
    activeMitreFilter: "",
    sseLog: [],
    sse: null,
  };

  function esc(str) {
    return String(str == null ? "" : str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function fmtTs(epoch) {
    if (!epoch) return "N/A";
    try {
      return new Date(Number(epoch) * 1000).toLocaleString([], {
        month: "short",
        day: "numeric",
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
      });
    } catch (_) {
      return String(epoch);
    }
  }

  let toastTimer = null;
  function showToast(msg, isError) {
    const el = document.getElementById("soc-toast");
    if (!el) return;
    el.textContent = msg;
    el.className = "soc-toast is-visible" + (isError ? " is-error" : "");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => {
      el.classList.remove("is-visible");
    }, 3400);
  }

  async function apiJson(path, opts) {
    const res = await fetch(path, opts);
    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    return data;
  }

  // ------------------------------------------------------------------ KPIs & SVG Charts
  function renderOverview(ov) {
    if (!ov) return;
    state.overview = ov;
    const st = ov.stats || {};
    const sev = ov.findings_by_severity || {};
    const mitreMap = ov.mitre_counts || {};

    const setTxt = (id, v) => {
      const el = document.getElementById(id);
      if (el) el.textContent = String(v);
    };
    setTxt("kpi-open-incidents", st.open_incidents || 0);
    setTxt("kpi-critical-alerts", sev.CRITICAL || 0);
    setTxt("kpi-correlated-iocs", ov.correlated_ioc_count || 0);
    setTxt("kpi-mitre-count", Object.keys(mitreMap).length);
    setTxt("kpi-active-watchers", ov.active_watchers || 0);

    setTxt("badge-incidents", st.total_incidents || 0);
    setTxt("badge-alerts", st.total_findings || 0);
    setTxt("badge-iocs", st.total_iocs || 0);
    setTxt("badge-watchers", ov.total_watchers != null ? ov.total_watchers : state.watchers.length);

    renderSeverityTimeline(ov.timeline_buckets || []);
    renderMitreMatrix(mitreMap);
  }

  function renderSeverityTimeline(buckets) {
    const svg = document.getElementById("soc-timeline-svg");
    const tooltip = document.getElementById("soc-chart-tooltip");
    if (!svg) return;

    const W = 600;
    const H = 170;
    const padL = 32;
    const padR = 14;
    const padT = 16;
    const padB = 26;
    const chartW = W - padL - padR;
    const chartH = H - padT - padB;

    if (!buckets.length) {
      svg.innerHTML =
        `<line x1="${padL}" y1="${H - padB}" x2="${W - padR}" y2="${H - padB}" stroke="rgba(148,163,184,0.22)" stroke-width="1"/>` +
        `<text x="${W / 2}" y="${H / 2}" text-anchor="middle" fill="#64748b" font-size="12" font-family="monospace">No timeline events yet - run any tool or Load Intrusion Demo</text>`;
      return;
    }

    const totals = buckets.map((b) => (b.CRITICAL || 0) + (b.HIGH || 0) + (b.MEDIUM || 0) + (b.LOW || 0));
    const maxVal = Math.max(1, ...totals);
    const barSlot = chartW / buckets.length;
    const barW = Math.max(12, Math.min(32, barSlot * 0.62));

    let parts = [];
    // Grid lines
    for (let g = 0; g <= 3; g++) {
      const y = padT + (chartH * g) / 3;
      const lbl = Math.round(maxVal * (1 - g / 3));
      parts.push(`<line x1="${padL}" y1="${y.toFixed(1)}" x2="${W - padR}" y2="${y.toFixed(1)}" stroke="rgba(148,163,184,0.12)" stroke-dasharray="3,3"/>`);
      parts.push(`<text x="${padL - 6}" y="${(y + 3).toFixed(1)}" text-anchor="end" fill="#64748b" font-size="9" font-family="monospace">${lbl}</text>`);
    }

    const colors = [
      ["LOW", "#38bdf8"],
      ["MEDIUM", "#eab308"],
      ["HIGH", "#f97316"],
      ["CRITICAL", "#ef4444"],
    ];

    buckets.forEach((b, idx) => {
      const cx = padL + idx * barSlot + (barSlot - barW) / 2;
      let yCursor = padT + chartH;
      colors.forEach(([key, col]) => {
        const val = b[key] || 0;
        if (!val) return;
        const h = Math.max(2, (val / maxVal) * chartH);
        yCursor -= h;
        parts.push(`<rect x="${cx.toFixed(1)}" y="${yCursor.toFixed(1)}" width="${barW.toFixed(1)}" height="${h.toFixed(1)}" rx="2" fill="${col}" opacity="0.9"/>`);
      });

      // Transparent hover hit area
      parts.push(
        `<rect class="soc-bar-hit" data-idx="${idx}" x="${(padL + idx * barSlot).toFixed(1)}" y="${padT}" width="${barSlot.toFixed(1)}" height="${chartH}" fill="transparent" style="cursor:pointer"/>`
      );

      if (idx === 0 || idx === Math.floor(buckets.length / 2) || idx === buckets.length - 1) {
        const tLbl = b.start_ts ? new Date(b.start_ts * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) : `B${idx + 1}`;
        parts.push(`<text x="${(cx + barW / 2).toFixed(1)}" y="${H - 8}" text-anchor="middle" fill="#64748b" font-size="9" font-family="monospace">${esc(tLbl)}</text>`);
      }
    });

    svg.innerHTML = parts.join("");

    // Bind hover tooltip cleanly
    svg.querySelectorAll(".soc-bar-hit").forEach((rect) => {
      rect.addEventListener("mouseenter", (ev) => {
        const i = Number(rect.getAttribute("data-idx"));
        const b = buckets[i];
        if (!b || !tooltip) return;
        tooltip.style.display = "block";
        tooltip.innerHTML =
          `<div style="font-weight:700;color:#93c5fd;margin-bottom:3px;">${esc(fmtTs(b.start_ts))}</div>` +
          `<div>CRIT: <strong>${b.CRITICAL || 0}</strong> &bull; HIGH: <strong>${b.HIGH || 0}</strong> &bull; MED: <strong>${b.MEDIUM || 0}</strong> &bull; LOW: <strong>${b.LOW || 0}</strong></div>`;
      });
      rect.addEventListener("mousemove", (ev) => {
        if (!tooltip) return;
        const wrap = document.getElementById("soc-timeline-wrap").getBoundingClientRect();
        tooltip.style.left = Math.min(wrap.width - 210, Math.max(8, ev.clientX - wrap.left + 12)) + "px";
        tooltip.style.top = Math.max(6, ev.clientY - wrap.top - 42) + "px";
      });
      rect.addEventListener("mouseleave", () => {
        if (tooltip) tooltip.style.display = "none";
      });
    });
  }

  function renderMitreMatrix(mitreCounts) {
    const el = document.getElementById("soc-mitre-strip");
    const clrBtn = document.getElementById("btn-clear-mitre");
    if (!el) return;
    const entries = Object.entries(mitreCounts || {});
    if (clrBtn) clrBtn.style.display = state.activeMitreFilter ? "inline-flex" : "none";

    if (!entries.length) {
      el.innerHTML = `<div class="soc-empty-inline">No MITRE ATT&amp;CK techniques recorded yet. Run a scan or click Load Intrusion Demo.</div>`;
      return;
    }

    el.innerHTML = entries
      .map(([tid, cnt]) => {
        const active = state.activeMitreFilter === tid ? " is-selected" : "";
        return `<button type="button" class="soc-mitre-pill${active}" onclick="toggleMitreFilter('${esc(tid)}')" title="Filter alerts by ${esc(tid)}">
          <span class="mitre-code">${esc(tid)}</span>
          <span class="mitre-cnt tabular">${cnt}</span>
        </button>`;
      })
      .join("");
  }

  window.toggleMitreFilter = function (tid) {
    state.activeMitreFilter = state.activeMitreFilter === tid ? "" : tid;
    if (state.overview) renderMitreMatrix(state.overview.mitre_counts || {});
    switchSocTab("alerts");
  };

  window.clearMitreFilter = function () {
    state.activeMitreFilter = "";
    if (state.overview) renderMitreMatrix(state.overview.mitre_counts || {});
    refreshActiveTab();
  };

  // ------------------------------------------------------------------ Tab Management
  function configureFiltersForTab(tab) {
    const search = document.getElementById("soc-search-input");
    const sel = document.getElementById("soc-secondary-filter");
    const wrap = document.getElementById("soc-rail-filters");
    if (!search || !sel || !wrap) return;

    wrap.style.display = tab === "watchers" ? "none" : "flex";
    search.value = "";
    if (tab === "incidents") {
      search.placeholder = "Search incidents, IOC, rule...";
      sel.innerHTML = `
        <option value="">All Statuses</option>
        <option value="OPEN">OPEN</option>
        <option value="INVESTIGATING">INVESTIGATING</option>
        <option value="CONTAINED">CONTAINED</option>
        <option value="CLOSED">CLOSED</option>
        <option value="FALSE_POSITIVE">FALSE_POSITIVE</option>`;
    } else if (tab === "alerts") {
      search.placeholder = "Search alerts, asset, sensor...";
      sel.innerHTML = `
        <option value="">All Severities</option>
        <option value="CRITICAL">CRITICAL</option>
        <option value="HIGH">HIGH</option>
        <option value="MEDIUM">MEDIUM</option>
        <option value="LOW">LOW</option>`;
    } else if (tab === "iocs") {
      search.placeholder = "Search IP, domain, hash, CVE...";
      sel.innerHTML = `
        <option value="">All IOC Types</option>
        <option value="ip">IP Address</option>
        <option value="domain">Domain</option>
        <option value="url">URL</option>
        <option value="sha256">SHA-256</option>
        <option value="md5">MD5</option>
        <option value="cve">CVE</option>
        <option value="email">Email</option>`;
    }
  }

  window.switchSocTab = function (tab) {
    state.tab = tab;
    document.querySelectorAll(".soc-tab-btn").forEach((b) => {
      b.classList.toggle("is-active", b.getAttribute("data-tab") === tab);
    });
    configureFiltersForTab(tab);
    refreshActiveTab();
  };

  window.onSocFilterChange = function () {
    refreshActiveTab();
  };

  async function refreshAll() {
    try {
      const ov = await apiJson("/api/soc/overview");
      renderOverview(ov);
    } catch (err) {
      console.error("Overview error:", err);
    }
    await refreshActiveTab();
  }

  async function refreshActiveTab() {
    const q = (document.getElementById("soc-search-input")?.value || "").trim();
    const sec = document.getElementById("soc-secondary-filter")?.value || "";

    try {
      if (state.tab === "incidents") {
        const params = new URLSearchParams({ limit: "80" });
        if (sec) params.set("status", sec);
        if (q) params.set("q", q);
        const data = await apiJson(`/api/soc/incidents?${params.toString()}`);
        state.incidents = data.items || [];
        renderIncidentsQueue();
        if (state.selectedIncidentId && state.incidents.some((i) => i.id === state.selectedIncidentId)) {
          await loadIncidentDetail(state.selectedIncidentId);
        } else if (state.incidents.length) {
          await loadIncidentDetail(state.incidents[0].id);
        } else {
          renderEmptyWorkspace("No Incidents in Queue", "Run security scans or click Load Intrusion Demo to generate correlated incidents.");
        }
      } else if (state.tab === "alerts") {
        const params = new URLSearchParams({ limit: "120" });
        if (sec) params.set("severity", sec);
        if (state.activeMitreFilter) params.set("mitre", state.activeMitreFilter);
        if (q) params.set("q", q);
        const data = await apiJson(`/api/soc/alerts?${params.toString()}`);
        state.alerts = data.items || [];
        renderAlertsRailAndWorkspace();
      } else if (state.tab === "iocs") {
        const params = new URLSearchParams({ limit: "100" });
        if (sec) params.set("type", sec);
        if (q) params.set("q", q);
        const data = await apiJson(`/api/soc/iocs?${params.toString()}`);
        state.iocs = data.items || [];
        renderIocQueue();
        if (state.selectedIocValue && state.iocs.some((i) => i.value === state.selectedIocValue)) {
          await loadIocPivot(state.selectedIocValue);
        } else if (state.iocs.length) {
          await loadIocPivot(state.iocs[0].value);
        } else {
          renderEmptyWorkspace("No IOCs Indexed Yet", "IOCs are automatically extracted from all Red and Blue team scan runs.");
        }
      } else if (state.tab === "watchers") {
        const data = await apiJson("/api/soc/watchers");
        state.watchers = data.items || [];
        if (data.allowed_tools) state.allowedWatchTools = data.allowed_tools;
        renderWatchersView();
      }
    } catch (err) {
      showToast(`Failed loading ${state.tab}: ${err.message}`, true);
    }
  }

  function renderEmptyWorkspace(title, msg) {
    const pane = document.getElementById("soc-workspace-panel");
    if (!pane) return;
    pane.innerHTML = `<div class="soc-empty-state"><h3>${esc(title)}</h3><p>${esc(msg)}</p></div>`;
  }

  // ------------------------------------------------------------------ Tab 1: Incidents
  function renderIncidentsQueue() {
    const list = document.getElementById("soc-queue-list");
    if (!list) return;
    if (!state.incidents.length) {
      list.innerHTML = `<div class="soc-empty-inline">No incidents match the current filter.</div>`;
      return;
    }
    list.innerHTML = state.incidents
      .map((inc) => {
        const active = inc.id === state.selectedIncidentId ? " is-active" : "";
        const sevCls = `sev-${(inc.severity || "info").toLowerCase()}`;
        const stCls = `st-${(inc.status || "open").toLowerCase()}`;
        return `<button type="button" class="soc-queue-item${active}" onclick="selectIncident('${esc(inc.id)}')">
          <div class="soc-q-top">
            <span class="soc-q-id">${esc(inc.id)}</span>
            <span class="soc-chip ${sevCls}">${esc(inc.severity)}</span>
            <span class="soc-chip ${stCls}">${esc(inc.status)}</span>
          </div>
          <div class="soc-q-title">${esc(inc.title)}</div>
          <div class="soc-q-meta">
            <span>${esc(inc.rule_id)}</span>
            <span>${esc(inc.primary_ioc || "Manual")}</span>
          </div>
        </button>`;
      })
      .join("");
  }

  window.selectIncident = async function (incId) {
    state.selectedIncidentId = incId;
    renderIncidentsQueue();
    await loadIncidentDetail(incId);
  };

  async function loadIncidentDetail(incId) {
    state.selectedIncidentId = incId;
    renderIncidentsQueue();
    const pane = document.getElementById("soc-workspace-panel");
    if (!pane) return;

    try {
      const inc = await apiJson(`/api/soc/incidents/${encodeURIComponent(incId)}`);
      const sevCls = `sev-${(inc.severity || "info").toLowerCase()}`;
      const stCls = `st-${(inc.status || "open").toLowerCase()}`;
      const mitreHtml = (inc.mitre_tags || []).length
        ? inc.mitre_tags.map((m) => `<button type="button" class="soc-mitre-pill mini" onclick="toggleMitreFilter('${esc(m)}')">${esc(m)}</button>`).join("")
        : `<span class="soc-muted">None</span>`;

      const findings = inc.findings || [];
      const findingsHtml = findings.length
        ? `<div class="soc-table-wrap"><table class="soc-table">
            <thead><tr><th>Severity</th><th>Sensor</th><th>MITRE</th><th>Asset</th><th>Evidence</th></tr></thead>
            <tbody>${findings
              .map((f) => {
                const assetBtn = f.asset
                  ? `<button type="button" class="soc-link-code" onclick="pivotToIoc('${esc(f.asset)}')">${esc(f.asset)}</button>`
                  : `<span class="soc-muted">-</span>`;
                return `<tr>
                  <td><span class="soc-chip sev-${esc(f.severity.toLowerCase())}">${esc(f.severity)}</span></td>
                  <td><span class="soc-sensor-tag team-${esc(f.team)}">${esc(f.tool)}</span></td>
                  <td><code>${esc(f.mitre_id || "-")}</code></td>
                  <td>${assetBtn}</td>
                  <td>${esc(f.title)}</td>
                </tr>`;
              })
              .join("")}</tbody></table></div>`
        : `<div class="soc-empty-inline">No individual findings linked to this incident ticket.</div>`;

      const notes = inc.notes || [];
      const notesHtml = notes.length
        ? notes
            .map(
              (n) => `<div class="soc-note-item">
                <div class="soc-note-meta">
                  <span><strong>${esc(n.author)}</strong> &bull; <code>${esc(n.action)}</code></span>
                  <span class="tabular">${esc(fmtTs(n.created_at))}</span>
                </div>
                <div class="soc-note-body">${esc(n.note)}</div>
              </div>`
            )
            .join("")
        : `<div class="soc-empty-inline">No analyst notes yet.</div>`;

      const primaryIocEl = inc.primary_ioc
        ? `<button type="button" class="soc-link-code" onclick="pivotToIoc('${esc(inc.primary_ioc)}')">${esc(inc.primary_ioc)}</button>`
        : `<span class="soc-muted">N/A</span>`;

      pane.innerHTML = `
        <div class="soc-case-header">
          <div class="soc-case-top">
            <div>
              <div class="soc-case-id-row">
                <span class="soc-case-id">${esc(inc.id)}</span>
                <span class="soc-chip ${sevCls}">${esc(inc.severity)}</span>
                <span class="soc-chip ${stCls}">${esc(inc.status)}</span>
                <span class="soc-chip st-rule">${esc(inc.rule_id)}</span>
              </div>
              <h2 class="soc-case-title">${esc(inc.title)}</h2>
            </div>
            <div class="soc-report-btns">
              <a class="terminal-btn" href="/api/soc/incidents/${encodeURIComponent(inc.id)}/report?format=html" target="_blank" rel="noopener">Open Report</a>
              <a class="terminal-btn" href="/api/soc/incidents/${encodeURIComponent(inc.id)}/report?format=html&download=1">.html</a>
              <a class="terminal-btn" href="/api/soc/incidents/${encodeURIComponent(inc.id)}/report?format=md&download=1">.md</a>
              <a class="terminal-btn" href="/api/soc/incidents/${encodeURIComponent(inc.id)}/report?format=json&download=1">.json</a>
            </div>
          </div>

          <div class="soc-case-meta-grid">
            <div><span class="soc-meta-k">Primary IOC</span><div class="soc-meta-v">${primaryIocEl}</div></div>
            <div><span class="soc-meta-k">Assignee</span><div class="soc-meta-v">${esc(inc.assignee || "Unassigned")}</div></div>
            <div><span class="soc-meta-k">Linked Jobs</span><div class="soc-meta-v tabular">${(inc.linked_job_ids || []).length} run(s)</div></div>
            <div><span class="soc-meta-k">Updated</span><div class="soc-meta-v tabular">${esc(fmtTs(inc.updated_at))}</div></div>
          </div>

          <div class="soc-workflow-bar">
            <span class="soc-wf-label">Workflow:</span>
            <button type="button" class="soc-wf-btn" onclick="transitionIncident('${esc(inc.id)}','INVESTIGATING')">Investigate</button>
            <button type="button" class="soc-wf-btn" onclick="transitionIncident('${esc(inc.id)}','CONTAINED')">Contain</button>
            <button type="button" class="soc-wf-btn is-close" onclick="transitionIncident('${esc(inc.id)}','CLOSED')">Close</button>
            <button type="button" class="soc-wf-btn" onclick="transitionIncident('${esc(inc.id)}','FALSE_POSITIVE')">False Positive</button>
            <div class="soc-assign-inline">
              <input type="text" id="soc-assignee-input" placeholder="Assign analyst..." value="${esc(inc.assignee || "")}">
              <button type="button" class="terminal-btn" onclick="saveIncidentAssignee('${esc(inc.id)}')">Assign</button>
            </div>
          </div>
        </div>

        <div class="soc-case-section">
          <div class="soc-section-title">MITRE ATT&amp;CK Techniques</div>
          <div class="soc-mitre-inline">${mitreHtml}</div>
        </div>

        <div class="soc-case-section">
          <div class="soc-section-title">Correlated Multi-Tool Evidence (${findings.length})</div>
          ${findingsHtml}
        </div>

        <div class="soc-case-section">
          <div class="soc-section-title">Analyst Investigation Timeline (${notes.length})</div>
          <div class="soc-notes-list">${notesHtml}</div>
          <form class="soc-note-form" onsubmit="submitIncidentNote(event,'${esc(inc.id)}')">
            <input type="text" id="soc-note-author" class="soc-note-author" placeholder="Analyst" value="${esc(inc.assignee || "analyst")}">
            <input type="text" id="soc-note-text" class="soc-note-input" placeholder="Record triage action, firewall block, or remediation evidence..." required>
            <button type="submit" class="btn-soc-primary">Add Note</button>
          </form>
        </div>
      `;
    } catch (err) {
      renderEmptyWorkspace("Unable to load incident", err.message);
    }
  }

  window.transitionIncident = async function (incId, newStatus) {
    try {
      await apiJson(`/api/soc/incidents/${encodeURIComponent(incId)}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status: newStatus }),
      });
      showToast(`${incId} transitioned to ${newStatus}`);
      await refreshAll();
    } catch (err) {
      showToast(`Status update failed: ${err.message}`, true);
    }
  };

  window.saveIncidentAssignee = async function (incId) {
    const assignee = (document.getElementById("soc-assignee-input")?.value || "").trim();
    try {
      await apiJson(`/api/soc/incidents/${encodeURIComponent(incId)}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ assignee }),
      });
      showToast(`Assigned ${incId} to ${assignee || "unassigned"}`);
      await refreshAll();
    } catch (err) {
      showToast(`Assign failed: ${err.message}`, true);
    }
  };

  window.submitIncidentNote = async function (ev, incId) {
    ev.preventDefault();
    const author = (document.getElementById("soc-note-author")?.value || "analyst").trim();
    const note = (document.getElementById("soc-note-text")?.value || "").trim();
    if (!note) return;
    try {
      await apiJson(`/api/soc/incidents/${encodeURIComponent(incId)}/notes`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ author, note }),
      });
      showToast(`Added note to ${incId}`);
      await loadIncidentDetail(incId);
    } catch (err) {
      showToast(`Note failed: ${err.message}`, true);
    }
  };

  // ------------------------------------------------------------------ Tab 2: Alert Stream
  function renderAlertsRailAndWorkspace() {
    const list = document.getElementById("soc-queue-list");
    const pane = document.getElementById("soc-workspace-panel");
    if (!list || !pane) return;

    const filterNote = state.activeMitreFilter ? ` (MITRE: ${state.activeMitreFilter})` : "";
    if (!state.alerts.length) {
      list.innerHTML = `<div class="soc-empty-inline">No alerts match${esc(filterNote)}.</div>`;
      renderEmptyWorkspace("No Matching Alerts", "Adjust filters or run a Red/Blue module to populate normalized alerts.");
      return;
    }

    // Compact summary in left rail by sensor
    const bySensor = {};
    state.alerts.forEach((a) => {
      bySensor[a.tool] = (bySensor[a.tool] || 0) + 1;
    });
    list.innerHTML = Object.entries(bySensor)
      .sort((a, b) => b[1] - a[1])
      .map(
        ([tool, cnt]) => `<button type="button" class="soc-queue-item" onclick="filterAlertsByTool('${esc(tool)}')">
          <div class="soc-q-top">
            <span class="soc-q-id">${esc(tool)}</span>
            <span class="soc-tab-badge tabular">${cnt}</span>
          </div>
          <div class="soc-q-meta"><span>Click to filter sensor</span></div>
        </button>`
      )
      .join("");

    pane.innerHTML = `
      <div class="soc-case-section" style="border:none;padding:0;margin:0;background:transparent;">
        <div class="soc-card-head" style="margin-bottom:0.85rem;">
          <div>
            <div class="soc-card-title">Normalized Alert Stream (${state.alerts.length})${esc(filterNote)}</div>
            <div class="soc-card-sub">Deduplicated findings across all 20 Athena Red &amp; Blue sensors</div>
          </div>
          ${state.activeMitreFilter ? `<button type="button" class="terminal-btn" onclick="clearMitreFilter()">Clear ${esc(state.activeMitreFilter)}</button>` : ""}
        </div>
        <div class="soc-table-wrap">
          <table class="soc-table">
            <thead><tr><th>Severity</th><th>Sensor</th><th>MITRE</th><th>Asset</th><th>Finding</th><th>Action</th></tr></thead>
            <tbody>${state.alerts
              .map(
                (f) => `<tr>
                  <td><span class="soc-chip sev-${esc(f.severity.toLowerCase())}">${esc(f.severity)}</span></td>
                  <td><span class="soc-sensor-tag team-${esc(f.team)}">${esc(f.tool)}</span></td>
                  <td><code>${esc(f.mitre_id || "-")}</code></td>
                  <td>${f.asset ? `<button type="button" class="soc-link-code" onclick="pivotToIoc('${esc(f.asset)}')">${esc(f.asset)}</button>` : "-"}</td>
                  <td><div class="soc-alert-title">${esc(f.title)}</div></td>
                  <td><button type="button" class="terminal-btn" onclick="escalateFinding('${esc(f.id)}')">Escalate</button></td>
                </tr>`
              )
              .join("")}</tbody>
          </table>
        </div>
      </div>`;
  }

  window.filterAlertsByTool = function (tool) {
    const inp = document.getElementById("soc-search-input");
    if (inp) {
      inp.value = tool;
      refreshActiveTab();
    }
  };

  window.escalateFinding = async function (findingId) {
    const f = state.alerts.find((x) => x.id === findingId);
    if (!f) return;
    try {
      const created = await apiJson("/api/soc/incidents", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          title: `[${f.tool}] ${f.title}`,
          severity: f.severity,
          rule_id: "ESCALATED",
          primary_ioc: f.asset || "",
          mitre_tags: f.mitre_id ? [f.mitre_id] : [],
          linked_job_ids: [f.job_id],
          linked_finding_ids: [f.id],
          note: `Escalated from Alert Stream (${f.tool})`,
        }),
      });
      showToast(`Created incident ${created.id}`);
      state.selectedIncidentId = created.id;
      switchSocTab("incidents");
    } catch (err) {
      showToast(`Escalate failed: ${err.message}`, true);
    }
  };

  // ------------------------------------------------------------------ Tab 3: IOC Pivot Graph
  function renderIocQueue() {
    const list = document.getElementById("soc-queue-list");
    if (!list) return;
    if (!state.iocs.length) {
      list.innerHTML = `<div class="soc-empty-inline">No IOCs match current filter.</div>`;
      return;
    }
    list.innerHTML = state.iocs
      .map((ioc) => {
        const active = ioc.value === state.selectedIocValue ? " is-active" : "";
        return `<button type="button" class="soc-queue-item${active}" onclick="selectIoc('${esc(ioc.value)}')">
          <div class="soc-q-top">
            <span class="soc-chip st-rule">${esc(ioc.ioc_type.toUpperCase())}</span>
            <span class="soc-chip sev-${esc((ioc.max_severity || "info").toLowerCase())}">${ioc.hit_count} hit(s)</span>
          </div>
          <div class="soc-q-title" style="font-family:var(--font-mono);font-size:0.78rem;word-break:break-all;">${esc(ioc.value)}</div>
          <div class="soc-q-meta"><span>${esc((ioc.tools || []).join(", "))}</span></div>
        </button>`;
      })
      .join("");
  }

  window.selectIoc = async function (val) {
    state.selectedIocValue = val;
    renderIocQueue();
    await loadIocPivot(val);
  };

  window.pivotToIoc = async function (val) {
    state.selectedIocValue = val;
    state.tab = "iocs";
    document.querySelectorAll(".soc-tab-btn").forEach((b) => {
      b.classList.toggle("is-active", b.getAttribute("data-tab") === "iocs");
    });
    configureFiltersForTab("iocs");
    const data = await apiJson("/api/soc/iocs?limit=100");
    state.iocs = data.items || [];
    renderIocQueue();
    await loadIocPivot(val);
  };

  function renderIocPivotSvg(piv) {
    const W = 680;
    const H = 260;
    const cx = W / 2;
    const cy = H / 2;
    const links = piv.links || [];
    const byTool = {};
    links.forEach((ln) => {
      if (!byTool[ln.tool]) byTool[ln.tool] = ln;
    });
    const nodes = Object.values(byTool);
    const radius = Math.min(185, Math.max(105, 85 + nodes.length * 14));

    const sevStroke = { CRITICAL: "#ef4444", HIGH: "#f97316", MEDIUM: "#eab308", LOW: "#38bdf8", INFO: "#64748b" };
    let edgesSvg = [];
    let nodesSvg = [];

    nodes.forEach((n, idx) => {
      const angle = (idx / Math.max(1, nodes.length)) * Math.PI * 2 - Math.PI / 2;
      const nx = cx + Math.cos(angle) * radius;
      const ny = cy + Math.sin(angle) * (radius * 0.56);
      const col = sevStroke[n.severity] || "#38bdf8";

      edgesSvg.push(
        `<line x1="${cx}" y1="${cy}" x2="${nx.toFixed(1)}" y2="${ny.toFixed(1)}" stroke="${col}" stroke-width="1.8" stroke-opacity="0.65" stroke-dasharray="4,3"/>`
      );
      nodesSvg.push(
        `<g transform="translate(${nx.toFixed(1)},${ny.toFixed(1)})">` +
          `<rect x="-54" y="-18" width="108" height="36" rx="8" fill="#0f172a" stroke="${col}" stroke-width="1.5"/>` +
          `<text x="0" y="-2" text-anchor="middle" fill="#f1f5f9" font-size="11" font-weight="700" font-family="monospace">${esc(n.tool)}</text>` +
          `<text x="0" y="11" text-anchor="middle" fill="${col}" font-size="9" font-family="monospace">${esc(n.severity)}</text>` +
        `</g>`
      );
    });

    const centerLbl = piv.value.length > 26 ? piv.value.slice(0, 23) + "..." : piv.value;
    return `<svg class="soc-pivot-svg" viewBox="0 0 ${W} ${H}" role="img" aria-label="IOC Entity Pivot Graph">
      <defs>
        <radialGradient id="iocHubGlow"><stop offset="0%" stop-color="#2563eb" stop-opacity="0.45"/><stop offset="100%" stop-color="#2563eb" stop-opacity="0"/></radialGradient>
      </defs>
      <circle cx="${cx}" cy="${cy}" r="66" fill="url(#iocHubGlow)"/>
      ${edgesSvg.join("")}
      ${nodesSvg.join("")}
      <g transform="translate(${cx},${cy})">
        <rect x="-86" y="-24" width="172" height="48" rx="10" fill="#111d38" stroke="#38bdf8" stroke-width="2"/>
        <text x="0" y="-4" text-anchor="middle" fill="#38bdf8" font-size="9" font-weight="700" font-family="monospace">${esc(piv.ioc_type.toUpperCase())} ENTITY</text>
        <text x="0" y="12" text-anchor="middle" fill="#f8fafc" font-size="11" font-weight="700" font-family="monospace">${esc(centerLbl)}</text>
      </g>
    </svg>`;
  }

  async function loadIocPivot(val) {
    const pane = document.getElementById("soc-workspace-panel");
    if (!pane) return;
    try {
      const piv = await apiJson(`/api/soc/iocs/${encodeURIComponent(val)}`);
      const rows = (piv.links || [])
        .map(
          (ln) => `<tr>
            <td><span class="soc-chip sev-${esc((ln.severity || "info").toLowerCase())}">${esc(ln.severity)}</span></td>
            <td><span class="soc-sensor-tag team-${esc(ln.team)}">${esc(ln.tool)}</span></td>
            <td><code>${esc(ln.job_id)}</code></td>
            <td class="tabular">${esc(fmtTs(ln.seen_at))}</td>
            <td style="font-family:var(--font-mono);font-size:0.75rem;">${esc(ln.context_line)}</td>
          </tr>`
        )
        .join("");

      pane.innerHTML = `
        <div class="soc-case-section">
          <div class="soc-card-head" style="margin-bottom:0.75rem;">
            <div>
              <div class="soc-card-title">IOC Pivot Graph &bull; <code>${esc(piv.value)}</code></div>
              <div class="soc-card-sub">Observed across ${piv.tools.length} sensor(s) (${piv.hit_count} total link(s)) &bull; First seen ${esc(fmtTs(piv.first_seen))}</div>
            </div>
            <span class="soc-chip st-rule">${esc(piv.ioc_type.toUpperCase())}</span>
          </div>
          <div class="soc-pivot-canvas">${renderIocPivotSvg(piv)}</div>
        </div>
        <div class="soc-case-section">
          <div class="soc-section-title">Linked Sensor Sightings (${(piv.links || []).length})</div>
          <div class="soc-table-wrap">
            <table class="soc-table">
              <thead><tr><th>Severity</th><th>Sensor</th><th>Job ID</th><th>Seen</th><th>Context Line</th></tr></thead>
              <tbody>${rows}</tbody>
            </table>
          </div>
        </div>`;
    } catch (err) {
      renderEmptyWorkspace("IOC Pivot Not Found", `Entity '${val}' is not indexed in the IOC table (${err.message}).`);
    }
  }

  // ------------------------------------------------------------------ Tab 4: Watchers
  function renderWatchersView() {
    const list = document.getElementById("soc-queue-list");
    const pane = document.getElementById("soc-workspace-panel");
    if (!list || !pane) return;

    list.innerHTML = state.watchers.length
      ? state.watchers
          .map(
            (w) => `<div class="soc-queue-item">
              <div class="soc-q-top">
                <span class="soc-q-id">${esc(w.tool)}</span>
                <span class="soc-chip ${w.status === "running" ? "st-open" : "st-closed"}">${esc(w.status.toUpperCase())}</span>
              </div>
              <div class="soc-q-title" style="font-family:var(--font-mono);font-size:0.76rem;">${esc(w.target)}</div>
              <div class="soc-q-meta">
                <span>${w.cycles} cycle(s) &bull; ${w.hits} hit(s)</span>
                <button type="button" class="terminal-btn" onclick="stopWatcher('${esc(w.id)}')">Stop</button>
              </div>
            </div>`
          )
          .join("")
      : `<div class="soc-empty-inline">No active local watchers. Start one on the right.</div>`;

    const toolOpts = state.allowedWatchTools
      .map((t) => `<option value="${esc(t)}">${esc(t)}</option>`)
      .join("");

    const sseRows = state.sseLog.length
      ? state.sseLog
          .slice(0, 15)
          .map((e) => `<div class="soc-sse-row"><span class="tabular">${esc(e.ts)}</span> <code>${esc(e.event)}</code> <span>${esc(e.summary)}</span></div>`)
          .join("")
      : `<div class="soc-empty-inline">Listening on /api/soc/stream for real-time watcher hits and incident transitions...</div>`;

    pane.innerHTML = `
      <div class="soc-case-section">
        <div class="soc-section-title">Start Opt-In Local Sensor Watcher</div>
        <form class="soc-watcher-form" onsubmit="startWatcherSubmit(event)">
          <select id="watch-tool" class="soc-filter-select">${toolOpts}</select>
          <input type="text" id="watch-target" class="audit-input" placeholder="Local path (e.g. /var/log/auth.log) or --demo" value="--demo" required>
          <input type="number" id="watch-interval" class="soc-interval-input" min="2" max="3600" value="15" title="Poll interval (seconds)">
          <button type="submit" class="btn-soc-primary">Start Watcher</button>
        </form>
        <div class="soc-card-sub" style="margin-top:0.5rem;">Polls strictly local targets using Python stdlib, indexing new alerts into SQLite and pushing live SSE updates.</div>
      </div>

      <div class="soc-case-section">
        <div class="soc-section-title">Real-Time SSE Event Feed (/api/soc/stream)</div>
        <div class="soc-sse-feed" id="soc-sse-feed">${sseRows}</div>
      </div>`;
  }

  window.startWatcherSubmit = async function (ev) {
    ev.preventDefault();
    const tool = document.getElementById("watch-tool").value;
    const target = document.getElementById("watch-target").value.trim();
    const interval = Number(document.getElementById("watch-interval").value) || 15;
    try {
      const rec = await apiJson("/api/soc/watchers", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ tool, target, interval }),
      });
      showToast(`Started ${rec.tool} watcher (${rec.id})`);
      await refreshAll();
    } catch (err) {
      showToast(`Watcher error: ${err.message}`, true);
    }
  };

  window.stopWatcher = async function (wid) {
    try {
      await apiJson(`/api/soc/watchers/${encodeURIComponent(wid)}`, { method: "DELETE" });
      showToast(`Stopped watcher ${wid}`);
      await refreshAll();
    } catch (err) {
      showToast(`Stop watcher failed: ${err.message}`, true);
    }
  };

  // ------------------------------------------------------------------ Global Actions & Modal
  window.loadIntrusionDemo = async function () {
    const btn = document.getElementById("btn-load-demo");
    if (btn) btn.disabled = true;
    try {
      const res = await apiJson("/api/soc/demo-scenario", { method: "POST", body: "{}" });
      const c = res.correlation || {};
      showToast(`Intrusion Demo loaded: ${res.jobs_loaded} sensors, ${c.incidents_created} new / ${c.incidents_updated} updated incident(s)`);
      await refreshAll();
    } catch (err) {
      showToast(`Demo load failed: ${err.message}`, true);
    } finally {
      if (btn) btn.disabled = false;
    }
  };

  window.triggerCorrelation = async function () {
    try {
      const corr = await apiJson("/api/soc/correlate", { method: "POST", body: "{}" });
      showToast(`Correlation complete (${corr.rules_evaluated} rules): ${corr.incidents_created} new, ${corr.incidents_updated} updated`);
      await refreshAll();
    } catch (err) {
      showToast(`Correlation failed: ${err.message}`, true);
    }
  };

  window.openNewIncidentModal = function () {
    const m = document.getElementById("new-incident-modal");
    if (m) m.style.display = "flex";
  };

  window.closeNewIncidentModal = function () {
    const m = document.getElementById("new-incident-modal");
    if (m) m.style.display = "none";
  };

  window.submitNewIncident = async function (ev) {
    ev.preventDefault();
    const title = document.getElementById("new-inc-title").value.trim();
    const severity = document.getElementById("new-inc-severity").value;
    const primary_ioc = document.getElementById("new-inc-ioc").value.trim();
    const mitreRaw = document.getElementById("new-inc-mitre").value.trim();
    const assignee = document.getElementById("new-inc-assignee").value.trim();
    const note = document.getElementById("new-inc-note").value.trim();
    const mitre_tags = mitreRaw ? mitreRaw.split(",").map((s) => s.trim().toUpperCase()).filter(Boolean) : [];
    try {
      const inc = await apiJson("/api/soc/incidents", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ title, severity, primary_ioc, mitre_tags, assignee, note }),
      });
      closeNewIncidentModal();
      document.getElementById("new-incident-form").reset();
      state.selectedIncidentId = inc.id;
      showToast(`Created incident ${inc.id}`);
      switchSocTab("incidents");
    } catch (err) {
      showToast(`Create failed: ${err.message}`, true);
    }
  };

  // ------------------------------------------------------------------ Live SSE Stream
  function connectSocStream() {
    if (typeof EventSource === "undefined") return;
    if (state.sse) state.sse.close();
    const lbl = document.getElementById("soc-sse-label");
    const es = new EventSource("/api/soc/stream");
    state.sse = es;

    es.addEventListener("snapshot", (ev) => {
      try {
        const data = JSON.parse(ev.data);
        if (data.overview) renderOverview(data.overview);
        if (data.watchers) state.watchers = data.watchers;
        if (lbl) lbl.textContent = "Live SSE • Connected";
      } catch (_) {}
    });

    es.addEventListener("watcher_hit", (ev) => {
      try {
        const d = JSON.parse(ev.data);
        state.sseLog.unshift({
          ts: new Date().toLocaleTimeString(),
          event: "watcher_hit",
          summary: `${d.tool} (${d.target}): +${d.findings_inserted} finding(s), +${d.iocs_linked} IOC(s)`,
        });
        showToast(`Watcher hit (${d.tool}): +${d.findings_inserted} finding(s)`);
        refreshAll();
      } catch (_) {}
    });

    es.addEventListener("incident_update", (ev) => {
      try {
        const d = JSON.parse(ev.data);
        state.sseLog.unshift({
          ts: new Date().toLocaleTimeString(),
          event: "incident_update",
          summary: d.action ? `${d.action}${d.incident_id ? " " + d.incident_id : ""}` : "SOC queue updated",
        });
        refreshAll();
      } catch (_) {}
    });

    es.onerror = () => {
      if (lbl) lbl.textContent = "Live SSE • Reconnecting...";
    };
  }

  document.addEventListener("DOMContentLoaded", () => {
    configureFiltersForTab("incidents");
    refreshAll();
    connectSocStream();
  });
})();
