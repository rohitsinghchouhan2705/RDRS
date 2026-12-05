(() => {
  const POLL_INTERVAL_MS = 3000;
  const STALE_THRESHOLD_MS = 10000;

  let lastSuccessTs = Date.now();
  let cpuEntropyChart = null;

  const els = {
    healthDot: document.getElementById("healthDot"),
    watchedPathsLabel: document.getElementById("watchedPathsLabel"),
    simModeBadge: document.getElementById("simModeBadge"),
    monitorStateBadge: document.getElementById("monitorStateBadge"),
    pollStatusLabel: document.getElementById("pollStatusLabel"),
    connectionBanner: document.getElementById("connectionBanner"),
    staleBanner: document.getElementById("staleBanner"),
    threatScoreValue: document.getElementById("threatScoreValue"),
    severityBadge: document.getElementById("severityBadge"),
    threatScoreBar: document.getElementById("threatScoreBar"),
    scoreExplanation: document.getElementById("scoreExplanation"),
    signalsContainer: document.getElementById("signalsContainer"),
    eventStatsSummary: document.getElementById("eventStatsSummary"),
    chartEmptyState: document.getElementById("chartEmptyState"),
    alertsTableBody: document.getElementById("alertsTableBody"),
    alertCountBadge: document.getElementById("alertCountBadge"),
    topFilesTableBody: document.getElementById("topFilesTableBody"),
    eventsTableBody: document.getElementById("eventsTableBody"),
    eventsCountBadge: document.getElementById("eventsCountBadge"),
    incidentsTableBody: document.getElementById("incidentsTableBody"),
    incidentCountBadge: document.getElementById("incidentCountBadge"),
    scanBtn: document.getElementById("scanBtn"),
    refreshBtn: document.getElementById("refreshBtn"),
  };

  function escapeHtml(value) {
    if (value === null || value === undefined) return "";
    return String(value)
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;")
      .replaceAll("'", "&#39;");
  }

  function formatTime(isoString) {
    if (!isoString) return "--";
    const dt = new Date(isoString);
    return Number.isNaN(dt.getTime()) ? isoString : dt.toLocaleTimeString();
  }

  function severityStyle(severity) {
    if (severity === "Critical") return { badge: "text-bg-danger", bar: "bg-danger" };
    if (severity === "Warning") return { badge: "text-bg-warning", bar: "bg-warning" };
    return { badge: "text-bg-success", bar: "bg-success" };
  }

  async function fetchJson(url, options) {
    const resp = await fetch(url, options);
    if (!resp.ok) {
      throw new Error(`HTTP ${resp.status} for ${url}`);
    }
    return resp.json();
  }

  function renderStatus(statusData) {
    els.watchedPathsLabel.textContent = `Watching: ${(statusData.watched_paths || []).join(", ")}`;
    els.simModeBadge.textContent = statusData.simulation_mode
      ? "SIMULATION MODE"
      : "ACTIVE MODE";
    els.monitorStateBadge.textContent = statusData.monitoring_running
      ? "Monitor: RUNNING"
      : "Monitor: STOPPED";
    els.monitorStateBadge.className = statusData.monitoring_running
      ? "badge text-bg-success"
      : "badge text-bg-secondary";

    const score = Number(statusData.current_score || 0);
    const severity = statusData.severity || "Normal";
    const styles = severityStyle(severity);

    els.threatScoreValue.textContent = String(score);
    els.severityBadge.textContent = severity;
    els.severityBadge.className = `badge fs-6 px-3 py-2 ${styles.badge}`;
    els.threatScoreBar.style.width = `${Math.min(100, Math.max(0, score))}%`;
    els.threatScoreBar.className = `progress-bar ${styles.bar}`;
    els.scoreExplanation.textContent = statusData.explanation || "Monitoring active.";
    els.eventStatsSummary.textContent = `Total events: ${statusData.total_events || 0}`;

    const signals = statusData.triggered_signals || [];
    if (signals.length === 0) {
      els.signalsContainer.innerHTML =
        '<span class="badge text-bg-secondary">No active signals evaluated yet</span>';
      return;
    }

    els.signalsContainer.innerHTML = signals
      .map((sig) => {
        const cls = sig.triggered ? "text-bg-danger" : "text-bg-dark border border-secondary";
        const label = `${escapeHtml(sig.signal)} (+${sig.triggered ? sig.contribution : 0}/${sig.weight})`;
        return `<span class="badge ${cls}" title="${escapeHtml(sig.reason)}">${label}</span>`;
      })
      .join("");
  }

  function renderAlerts(alertsData) {
    const items = alertsData.alerts || [];
    els.alertCountBadge.textContent = String(items.length);
    if (items.length === 0) {
      els.alertsTableBody.innerHTML =
        '<tr><td colspan="5" class="text-center text-secondary py-4">No alerts recorded.</td></tr>';
      return;
    }
    els.alertsTableBody.innerHTML = items
      .map((a) => {
        const st = severityStyle(a.severity);
        const ackBtn =
          a.status === "new"
            ? `<button class="btn btn-xs btn-outline-light btn-sm py-0 px-2 ack-btn" data-id="${a.id}">Ack</button>`
            : '<span class="badge text-bg-secondary">acknowledged</span>';
        return `
          <tr>
            <td class="small text-secondary">${escapeHtml(formatTime(a.timestamp))}</td>
            <td><span class="badge ${st.badge}">${escapeHtml(a.severity)}</span></td>
            <td class="fw-semibold">${escapeHtml(a.score)}</td>
            <td class="small">${escapeHtml(a.message)}</td>
            <td>${ackBtn}</td>
          </tr>
        `;
      })
      .join("");
  }

  function renderTopFiles(metricsData) {
    const items = metricsData.top_modified_files || [];
    if (items.length === 0) {
      els.topFilesTableBody.innerHTML =
        '<tr><td colspan="3" class="text-center text-secondary py-4">No file modifications recorded.</td></tr>';
      return;
    }
    els.topFilesTableBody.innerHTML = items
      .map((f) => {
        const ent =
          f.max_entropy !== null && f.max_entropy !== undefined
            ? Number(f.max_entropy).toFixed(2)
            : "--";
        const entClass = f.max_entropy !== null && f.max_entropy >= 7.2 ? "text-danger fw-bold" : "";
        return `
          <tr>
            <td class="rdrs-path-cell" title="${escapeHtml(f.file_path)}">${escapeHtml(f.file_path)}</td>
            <td class="text-end">${escapeHtml(f.event_count)}</td>
            <td class="text-end ${entClass}">${ent}</td>
          </tr>
        `;
      })
      .join("");
  }

  function renderEvents(eventsData) {
    const items = eventsData.events || [];
    els.eventsCountBadge.textContent = String(items.length);
    if (items.length === 0) {
      els.eventsTableBody.innerHTML =
        '<tr><td colspan="5" class="text-center text-secondary py-4">No file events observed in sandbox yet.</td></tr>';
      return;
    }
    els.eventsTableBody.innerHTML = items
      .map((e) => {
        const ent =
          e.entropy !== null && e.entropy !== undefined
            ? Number(e.entropy).toFixed(2)
            : escapeHtml(e.entropy_status);
        const entCls = e.entropy !== null && e.entropy >= 7.2 ? "text-danger fw-semibold" : "text-secondary";
        return `
          <tr>
            <td class="small text-secondary">${escapeHtml(formatTime(e.timestamp))}</td>
            <td><span class="badge text-bg-dark border border-secondary">${escapeHtml(e.event_type)}</span></td>
            <td class="rdrs-path-cell" title="${escapeHtml(e.file_path)}">${escapeHtml(e.file_path)}</td>
            <td class="small">${escapeHtml(e.file_extension || "-")}</td>
            <td class="text-end small ${entCls}">${ent}</td>
          </tr>
        `;
      })
      .join("");
  }

  function renderIncidents(reportsData) {
    const items = reportsData.incidents || [];
    els.incidentCountBadge.textContent = String(items.length);
    if (items.length === 0) {
      els.incidentsTableBody.innerHTML =
        '<tr><td colspan="5" class="text-center text-secondary py-4">No Critical incidents recorded.</td></tr>';
      return;
    }
    els.incidentsTableBody.innerHTML = items
      .map((inc) => {
        const procLabel = inc.suspect_process_name
          ? `${escapeHtml(inc.suspect_process_name)} (${inc.suspect_process_pid || "?"})`
          : `<span class="text-secondary">${escapeHtml(inc.suspect_process_status || "unavailable")}</span>`;
        return `
          <tr>
            <td class="fw-semibold">#${inc.id}</td>
            <td><span class="badge text-bg-danger">${escapeHtml(inc.severity)} (${inc.score})</span></td>
            <td>${inc.affected_file_count}</td>
            <td class="small">${procLabel}</td>
            <td>
              <div class="btn-group btn-group-sm">
                <a class="btn btn-outline-info py-0 px-2" href="/reports/${inc.id}/download?fmt=json" target="_blank">JSON</a>
                <a class="btn btn-outline-light py-0 px-2" href="/reports/${inc.id}/download?fmt=csv" target="_blank">CSV</a>
              </div>
            </td>
          </tr>
        `;
      })
      .join("");
  }

  function renderChart(metricsData) {
    const series = metricsData.series || [];
    if (series.length === 0 || typeof Chart === "undefined") {
      els.chartEmptyState.classList.remove("d-none");
      return;
    }
    els.chartEmptyState.classList.add("d-none");

    const labels = series.map((p) => p.label);
    const cpuData = series.map((p) => p.cpu_percent);
    const entData = series.map((p) => p.avg_entropy);

    if (!cpuEntropyChart) {
      const ctx = document.getElementById("cpuEntropyChart");
      cpuEntropyChart = new Chart(ctx, {
        type: "line",
        data: {
          labels,
          datasets: [
            {
              label: "Max Process CPU %",
              data: cpuData,
              borderColor: "#38bdf8",
              backgroundColor: "rgba(56, 189, 248, 0.15)",
              yAxisID: "yCpu",
              tension: 0.25,
              spanGaps: true,
            },
            {
              label: "Avg File Entropy (0–8)",
              data: entData,
              borderColor: "#f43f5e",
              backgroundColor: "rgba(244, 63, 94, 0.15)",
              yAxisID: "yEnt",
              tension: 0.25,
              spanGaps: true,
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          animation: false,
          scales: {
            yCpu: {
              type: "linear",
              position: "left",
              min: 0,
              max: 100,
              grid: { color: "rgba(255,255,255,0.06)" },
            },
            yEnt: {
              type: "linear",
              position: "right",
              min: 0,
              max: 8,
              grid: { drawOnChartArea: false },
            },
            x: {
              grid: { color: "rgba(255,255,255,0.04)" },
            },
          },
        },
      });
    } else {
      cpuEntropyChart.data.labels = labels;
      cpuEntropyChart.data.datasets[0].data = cpuData;
      cpuEntropyChart.data.datasets[1].data = entData;
      cpuEntropyChart.update();
    }
  }

  async function refreshAll() {
    try {
      const [statusData, alertsData, eventsData, reportsData, metricsData] =
        await Promise.all([
          fetchJson("/status"),
          fetchJson("/alerts?limit=25"),
          fetchJson("/events?limit=40"),
          fetchJson("/reports?limit=20"),
          fetchJson("/metrics/dashboard"),
        ]);

      lastSuccessTs = Date.now();
      els.connectionBanner.classList.add("d-none");
      els.staleBanner.classList.add("d-none");
      els.healthDot.classList.remove("degraded");
      els.pollStatusLabel.textContent = `Last sync: ${new Date().toLocaleTimeString()}`;

      renderStatus(statusData);
      renderAlerts(alertsData);
      renderEvents(eventsData);
      renderIncidents(reportsData);
      renderTopFiles(metricsData);
      renderChart(metricsData);
    } catch (err) {
      els.healthDot.classList.add("degraded");
      els.connectionBanner.textContent = `API error: ${err.message}`;
      els.connectionBanner.classList.remove("d-none");
      if (Date.now() - lastSuccessTs > STALE_THRESHOLD_MS) {
        els.staleBanner.classList.remove("d-none");
      }
    }
  }

  els.refreshBtn.addEventListener("click", refreshAll);

  els.scanBtn.addEventListener("click", async () => {
    els.scanBtn.disabled = true;
    els.scanBtn.textContent = "Scanning...";
    try {
      await fetchJson("/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({}),
      });
      await refreshAll();
    } catch (err) {
      els.connectionBanner.textContent = `Scan failed: ${err.message}`;
      els.connectionBanner.classList.remove("d-none");
    } finally {
      els.scanBtn.disabled = false;
      els.scanBtn.textContent = "Scan Sandbox";
    }
  });

  els.alertsTableBody.addEventListener("click", async (event) => {
    const btn = event.target.closest(".ack-btn");
    if (!btn) return;
    const alertId = btn.getAttribute("data-id");
    try {
      await fetchJson(`/alerts/${alertId}/acknowledge`, { method: "POST" });
      await refreshAll();
    } catch (err) {
      els.connectionBanner.textContent = `Acknowledge failed: ${err.message}`;
      els.connectionBanner.classList.remove("d-none");
    }
  });

  refreshAll();
  setInterval(refreshAll, POLL_INTERVAL_MS);
})();
