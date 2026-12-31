// Shared Console Runtime for Athena-Web (Red & Blue Workbenches)
// Features: SSE real-time streaming, syntax highlights, live job cancel,
// SQLite scan history, unified diff viewer, split-pane tool rail, and file uploads.

(function () {
  let activeJobId = null;
  let activeStream = null;
  let pollInterval = null;
  let rawTerminalText = "";
  let consoleConfig = { team: "red", defaultTool: "map", allowedExtensions: {} };

  function escapeHtml(str) {
    return String(str || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function highlightLine(safe) {
    if (!safe) return "";
    let out = safe
      .replace(/(\bT1\d{3}(?:\.\d{3})?\b)/g, '<span class="mitre-pill">$1</span>')
      .replace(/(\[CRITICAL\]|\bCRITICAL\b)/g, '<span class="sev-crit">$1</span>')
      .replace(/(\[HIGH\]|\bHIGH\b)/g, '<span class="sev-high">$1</span>')
      .replace(/(\[MEDIUM\]|\bMEDIUM\b)/g, '<span class="sev-med">$1</span>')
      .replace(/(\[SAFE\]|\[PASS\]|\[\+\]|\bLOW\b)/g, '<span class="sev-ok">$1</span>')
      .replace(/(\[\*\])/g, '<span class="sev-info">$1</span>')
      .replace(/(\[!\])/g, '<span class="sev-crit">$1</span>');
    return out;
  }

  function setTerminalText(text) {
    const term = document.getElementById("terminal-body");
    if (!term) return;
    rawTerminalText = String(text || "");
    const lines = rawTerminalText.split("\n");
    term.innerHTML = lines.map(function (ln) {
      return highlightLine(escapeHtml(ln));
    }).join("\n");
  }

  function appendTerminalChunk(chunk) {
    rawTerminalText += String(chunk || "");
    setTerminalText(rawTerminalText);
    const term = document.getElementById("terminal-body");
    if (term) term.scrollTop = term.scrollHeight;
  }

  function setBadge(text, cls) {
    const badge = document.getElementById("job-status-badge");
    if (!badge) return;
    badge.textContent = text;
    badge.className = "terminal-badge" + (cls ? ` ${cls}` : "");
  }

  function setStopEnabled(enabled) {
    const btn = document.getElementById("btn-stop-job");
    if (btn) btn.disabled = !enabled;
  }

  function closeStreamAndPoll() {
    if (activeStream) {
      activeStream.close();
      activeStream = null;
    }
    if (pollInterval) {
      clearInterval(pollInterval);
      pollInterval = null;
    }
  }

  function formatDurationAndCounts(job) {
    const dur = job.duration != null ? `${job.duration}s` : (job.duration_sec != null ? `${job.duration_sec}s` : "");
    const parts = [];
    if (job.critical_count) parts.push(`${job.critical_count} CRIT`);
    if (job.high_count) parts.push(`${job.high_count} HIGH`);
    if (job.medium_count) parts.push(`${job.medium_count} MED`);
    const idShort = (job.id || activeJobId || "").substring(0, 8);
    const tail = [dur, parts.join("/")].filter(Boolean).join(" • ");
    const label = document.getElementById("job-id-label");
    if (label) {
      label.textContent = `JOB: ${idShort}${tail ? " • " + tail : ""}`;
    }
  }

  function applyFinalJobState(job) {
    setStopEnabled(false);
    closeStreamAndPoll();
    formatDurationAndCounts(job);

    if (job.status === "cancelled") {
      setBadge("CANCELLED", "cancelled");
    } else if (job.status === "failed") {
      setBadge("FAILED", "failed");
    } else {
      setBadge(`COMPLETED (exit ${job.exit_code})`, job.exit_code === 0 ? "completed" : "failed");
    }

    const drawer = document.getElementById("history-drawer");
    if (drawer && drawer.style.display !== "none") {
      refreshHistory();
    }
  }

  function startPollingFallback(jobId, term) {
    if (pollInterval) clearInterval(pollInterval);
    pollInterval = setInterval(async () => {
      try {
        const jRes = await fetch(`/api/job/${jobId}`);
        if (!jRes.ok) return;
        const job = await jRes.json();
        setTerminalText(job.output || "[*] Running...");
        if (term) term.scrollTop = term.scrollHeight;
        if (["completed", "failed", "cancelled"].includes(job.status)) {
          applyFinalJobState(job);
        }
      } catch (e) {
        console.error("Poll error:", e);
      }
    }, 350);
  }

  async function runTool(toolKey, args) {
    const term = document.getElementById("terminal-body");
    const jobLabel = document.getElementById("job-id-label");

    closeStreamAndPoll();
    setTerminalText(`[*] Launching ${toolKey} (${JSON.stringify(args)})...\n`);
    setBadge("RUNNING", "running");
    setStopEnabled(false);

    try {
      const res = await fetch("/api/run", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ tool: toolKey, args: args }),
      });
      const data = await res.json();
      if (data.error) {
        appendTerminalChunk(`[!] Error: ${data.error}\n`);
        setBadge("FAILED", "failed");
        return;
      }

      activeJobId = data.job_id;
      if (jobLabel) jobLabel.textContent = `JOB: ${activeJobId.substring(0, 8)}`;
      setStopEnabled(true);

      if (typeof EventSource !== "undefined") {
        let firstChunk = true;
        const es = new EventSource(`/api/job/${activeJobId}/stream`);
        activeStream = es;

        es.addEventListener("chunk", (ev) => {
          try {
            const payload = JSON.parse(ev.data);
            if (payload.chunk) {
              if (firstChunk) {
                setTerminalText("");
                firstChunk = false;
              }
              appendTerminalChunk(payload.chunk);
            }
          } catch (e) {
            console.error("SSE chunk parse error:", e);
          }
        });

        es.addEventListener("done", (ev) => {
          try {
            const job = JSON.parse(ev.data);
            if (job.output && firstChunk) {
              setTerminalText(job.output);
            }
            applyFinalJobState(job);
          } catch (e) {
            closeStreamAndPoll();
            setStopEnabled(false);
          }
        });

        es.onerror = () => {
          if (activeStream === es) {
            es.close();
            activeStream = null;
            startPollingFallback(activeJobId, term);
          }
        };
      } else {
        startPollingFallback(activeJobId, term);
      }
    } catch (err) {
      appendTerminalChunk(`[!] Network/Execution failure: ${err.message}\n`);
      setBadge("FAILED", "failed");
      setStopEnabled(false);
    }
  }

  async function stopActiveJob() {
    if (!activeJobId) return;
    setStopEnabled(false);
    setBadge("CANCELLING...", "cancelled");
    try {
      const res = await fetch(`/api/job/${activeJobId}/cancel`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "{}",
      });
      if (!res.ok) return;
      const data = await res.json();
      if (!activeStream && !pollInterval) {
        setBadge((data.status || "CANCELLED").toUpperCase(), "cancelled");
      }
    } catch (e) {
      console.error("Cancel failed:", e);
    }
  }

  function clearTerminal() {
    closeStreamAndPoll();
    setStopEnabled(false);
    activeJobId = null;
    setTerminalText("[*] Console cleared. Ready for next operation.\n");
    setBadge("IDLE", "");
    const label = document.getElementById("job-id-label");
    if (label) label.textContent = "JOB: none";
  }

  function copyTerminal() {
    const text = rawTerminalText || (document.getElementById("terminal-body")?.textContent || "");
    navigator.clipboard.writeText(text).then(() => {
      setBadge("COPIED", "completed");
      setTimeout(() => {
        const b = document.getElementById("job-status-badge");
        if (b && b.textContent === "COPIED") setBadge("IDLE", "");
      }, 1500);
    });
  }

  function downloadReport() {
    const text = rawTerminalText || (document.getElementById("terminal-body")?.textContent || "");
    const blob = new Blob([text], { type: "text/plain;charset=utf-8" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `athena-${consoleConfig.team}-report-${Date.now()}.txt`;
    a.click();
  }

  async function uploadToolFile(toolKey, file) {
    if (!file) return;
    const pill = document.getElementById(`status-${toolKey}`);
    const hidden = document.getElementById(`input-${toolKey}`);
    const fileInput = document.getElementById(`file-${toolKey}`);

    const fileName = file.name.toLowerCase();
    const allowed = consoleConfig.allowedExtensions[toolKey] || [];
    const isValid = allowed.some((ext) => {
      if (ext.startsWith(".")) return fileName.endsWith(ext);
      return fileName === ext || fileName.endsWith("/" + ext) || fileName.endsWith("\\" + ext);
    });

    if (!isValid) {
      if (pill) {
        pill.style.display = "flex";
        pill.className = "file-status-pill failed";
        pill.textContent = `Rejected: '${file.name}' (allowed: ${allowed.join(", ")})`;
      }
      if (fileInput) fileInput.value = "";
      return;
    }

    if (pill) {
      pill.style.display = "flex";
      pill.className = "file-status-pill uploading";
      pill.textContent = `Uploading ${file.name}...`;
    }

    const fd = new FormData();
    fd.append("file", file);
    fd.append("tool", toolKey);

    try {
      const res = await fetch("/api/upload", { method: "POST", body: fd });
      const data = await res.json();
      const serverPath = data.server_path || data.path;
      if (res.ok && data.status === "success" && serverPath) {
        if (hidden) hidden.value = serverPath;
        if (pill) {
          pill.className = "file-status-pill ready";
          const kb = Math.round(data.size_bytes / 1024);
          pill.textContent = `Ready: ${file.name} (${kb} KB)`;
        }
      } else {
        if (pill) {
          pill.className = "file-status-pill failed";
          pill.textContent = data.error || "Upload rejected";
        }
        if (fileInput) fileInput.value = "";
      }
    } catch (err) {
      if (pill) {
        pill.className = "file-status-pill failed";
        pill.textContent = `Error: ${err.message}`;
      }
      if (fileInput) fileInput.value = "";
    }
  }

  function toggleHistoryDrawer() {
    const drawer = document.getElementById("history-drawer");
    if (!drawer) return;
    const isHidden = drawer.style.display === "none" || drawer.style.display === "";
    drawer.style.display = isHidden ? "block" : "none";
    if (isHidden) refreshHistory();
  }

  async function refreshHistory() {
    const listEl = document.getElementById("history-list");
    const searchEl = document.getElementById("history-search-input");
    if (!listEl) return;
    const q = searchEl ? searchEl.value.trim() : "";
    const params = new URLSearchParams({ team: consoleConfig.team, limit: "25" });
    if (q) params.set("q", q);

    try {
      const res = await fetch(`/api/history?${params.toString()}`);
      const data = await res.json();
      const items = data.items || [];
      if (!items.length) {
        listEl.innerHTML = `<div class="history-row"><span style="color:var(--text-muted);">No saved ${consoleConfig.team} team scans found in SQLite history.</span></div>`;
        return;
      }

      listEl.innerHTML = "";
      for (const item of items) {
        const row = document.createElement("div");
        row.className = "history-row";

        const meta = document.createElement("div");
        meta.className = "history-meta";

        const ts = new Date((item.created_at || 0) * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
        const counts = [];
        if (item.critical_count) counts.push(`${item.critical_count}C`);
        if (item.high_count) counts.push(`${item.high_count}H`);
        if (item.medium_count) counts.push(`${item.medium_count}M`);
        const sevLabel = counts.length ? `[${counts.join("/")}]` : `[${item.status.toUpperCase()}]`;

        const argsPreview = (item.args || []).join(" ").slice(0, 24);
        meta.innerHTML = `<strong>${escapeHtml(item.tool)}</strong> <span style="color:var(--text-muted);">${escapeHtml(argsPreview)}</span> <span>${escapeHtml(sevLabel)}</span> <span style="color:var(--text-dark);">${escapeHtml(ts)}</span>`;

        const actions = document.createElement("div");
        actions.className = "history-actions";

        const loadBtn = document.createElement("button");
        loadBtn.className = "terminal-btn";
        loadBtn.textContent = "Load";
        loadBtn.onclick = () => loadHistoryJob(item.id);

        const diffBtn = document.createElement("button");
        diffBtn.className = "terminal-btn";
        diffBtn.textContent = "Diff";
        diffBtn.title = "Compare this saved run against the currently loaded terminal output";
        diffBtn.onclick = () => diffWithHistory(item.id);

        const delBtn = document.createElement("button");
        delBtn.className = "terminal-btn btn-stop";
        delBtn.textContent = "Delete";
        delBtn.onclick = () => deleteHistoryJob(item.id);

        actions.append(loadBtn, diffBtn, delBtn);
        row.append(meta, actions);
        listEl.appendChild(row);
      }
    } catch (e) {
      listEl.innerHTML = `<div class="history-row">Error loading history: ${escapeHtml(e.message)}</div>`;
    }
  }

  async function loadHistoryJob(jobId) {
    closeStreamAndPoll();
    const res = await fetch(`/api/history/${jobId}`);
    if (!res.ok) return;
    const job = await res.json();
    activeJobId = job.id;
    const term = document.getElementById("terminal-body");
    setTerminalText(job.output || "(No output saved)");
    if (term) term.scrollTop = 0;
    setStopEnabled(false);
    formatDurationAndCounts(job);
    const cls = job.status === "cancelled" ? "cancelled" : (job.exit_code === 0 ? "completed" : "failed");
    setBadge(`HISTORY (${job.status.toUpperCase()})`, cls);
  }

  async function diffWithHistory(otherJobId) {
    const diffBox = document.getElementById("diff-viewer");
    if (!diffBox) return;
    if (!activeJobId) {
      diffBox.style.display = "block";
      diffBox.innerHTML = `<span class="diff-hdr">[*] Load or run a scan in the terminal first, then click [Diff] on a past run to compare them.</span>`;
      return;
    }

    const res = await fetch(`/api/history/diff?a=${encodeURIComponent(otherJobId)}&b=${encodeURIComponent(activeJobId)}`);
    const data = await res.json();
    diffBox.style.display = "block";
    if (!res.ok) {
      diffBox.textContent = data.error || "Failed to generate diff";
      return;
    }
    if (!data.has_changes) {
      diffBox.innerHTML = `<span class="diff-hdr">[=] Outputs are identical (+0 / -0 lines).</span>`;
      return;
    }

    const header = `<div class="diff-hdr" style="margin-bottom:4px;">Unified Diff (${data.added_lines} added, ${data.removed_lines} removed)</div>`;
    const renderedLines = (data.diff_lines || []).map((ln) => {
      const safe = escapeHtml(ln);
      if (ln.startsWith("+") && !ln.startsWith("+++")) return `<div class="diff-add">${safe}</div>`;
      if (ln.startsWith("-") && !ln.startsWith("---")) return `<div class="diff-del">${safe}</div>`;
      if (ln.startsWith("@@") || ln.startsWith("---") || ln.startsWith("+++")) return `<div class="diff-hdr">${safe}</div>`;
      return `<div>${safe}</div>`;
    });
    diffBox.innerHTML = header + renderedLines.join("");
  }

  async function deleteHistoryJob(jobId) {
    await fetch(`/api/history/${jobId}`, { method: "DELETE" });
    refreshHistory();
  }

  async function clearWingHistory() {
    await fetch(`/api/history?team=${encodeURIComponent(consoleConfig.team)}`, { method: "DELETE" });
    const diffBox = document.getElementById("diff-viewer");
    if (diffBox) diffBox.style.display = "none";
    refreshHistory();
  }

  function selectWorkbenchTool(toolKey) {
    const cards = document.querySelectorAll(".tool-card[data-tool]");
    const railBtns = document.querySelectorAll(".tool-rail-item[data-tool]");
    cards.forEach((c) => {
      c.classList.toggle("is-active", c.getAttribute("data-tool") === toolKey);
    });
    railBtns.forEach((b) => {
      b.classList.toggle("is-active", b.getAttribute("data-tool") === toolKey);
    });
  }

  function filterWorkbenchTools(query) {
    const q = String(query || "").trim().toLowerCase();
    const railBtns = document.querySelectorAll(".tool-rail-item[data-tool]");
    let firstVisible = null;
    railBtns.forEach((b) => {
      const text = (b.textContent || "").toLowerCase() + " " + (b.getAttribute("data-tool") || "").toLowerCase();
      const match = !q || text.includes(q);
      b.style.display = match ? "flex" : "none";
      if (match && !firstVisible) firstVisible = b.getAttribute("data-tool");
    });
    if (firstVisible) {
      const activeBtn = document.querySelector(".tool-rail-item.is-active");
      if (!activeBtn || activeBtn.style.display === "none") {
        selectWorkbenchTool(firstVisible);
      }
    }
  }

  function toggleAllModulesView() {
    const stack = document.getElementById("tools-stack");
    const btn = document.getElementById("btn-toggle-view-mode");
    if (!stack) return;
    const isFocus = stack.classList.toggle("focus-mode");
    if (btn) {
      btn.textContent = isFocus ? "Show All 10 Modules" : "Focus Active Module";
    }
  }

  function syncDynamicStatusLabel() {
    const el = document.getElementById("server-status-label");
    if (el && window.location && window.location.host) {
      el.textContent = `${window.location.host} • 20 Modules`;
    }
  }

  window.initAthenaConsole = function (cfg) {
    consoleConfig = Object.assign(consoleConfig, cfg || {});
    syncDynamicStatusLabel();
    const initialBody = document.getElementById("terminal-body")?.textContent || "";
    if (initialBody) setTerminalText(initialBody);
    if (consoleConfig.defaultTool) selectWorkbenchTool(consoleConfig.defaultTool);

    const searchEl = document.getElementById("history-search-input");
    if (searchEl) {
      let timer = null;
      searchEl.addEventListener("input", () => {
        clearTimeout(timer);
        timer = setTimeout(refreshHistory, 220);
      });
    }
  };

  window.runTool = runTool;
  window.stopActiveJob = stopActiveJob;
  window.clearTerminal = clearTerminal;
  window.copyTerminal = copyTerminal;
  window.downloadReport = downloadReport;
  window.uploadToolFile = uploadToolFile;
  window.toggleHistoryDrawer = toggleHistoryDrawer;
  window.refreshHistory = refreshHistory;
  window.clearWingHistory = clearWingHistory;
  window.selectWorkbenchTool = selectWorkbenchTool;
  window.filterWorkbenchTools = filterWorkbenchTools;
  window.toggleAllModulesView = toggleAllModulesView;
})();
