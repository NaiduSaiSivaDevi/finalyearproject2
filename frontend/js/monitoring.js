(function () {
  if (!initLayout("Observability Hub", "Prometheus · Grafana · ELK · Cloud Monitoring")) {
    return;
  }

  const charts = {};
  let refreshTimer = null;
  let lastOverview = null;
  let alertRuleMeta = null;

  function formatUptime(sec) {
    const s = Math.max(0, Math.floor(sec || 0));
    const d = Math.floor(s / 86400);
    const h = Math.floor((s % 86400) / 3600);
    const m = Math.floor((s % 3600) / 60);
    const r = s % 60;
    if (d > 0) return `${d}d ${h}h ${m}m`;
    if (h > 0) return `${h}h ${m}m ${r}s`;
    if (m > 0) return `${m}m ${r}s`;
    return `${r}s`;
  }

  function formatBytes(bytes) {
    if (bytes === null || bytes === undefined) return "N/A";
    const gb = bytes / (1024 ** 3);
    if (gb >= 1) return `${gb.toFixed(2)} GB`;
    const mb = bytes / (1024 ** 2);
    if (mb >= 1) return `${mb.toFixed(1)} MB`;
    return `${(bytes / 1024).toFixed(1)} KB`;
  }

  function shortTimeLabel(iso) {
    if (!iso) return "";
    const d = new Date(iso.endsWith("Z") ? iso : `${iso}Z`);
    const range = document.getElementById("obs-range").value;
    if (range === "7d") {
      return d.toLocaleDateString(undefined, { month: "short", day: "numeric" });
    }
    if (range === "24h") {
      return d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
    }
    return d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  }

  function meterClass(pct) {
    if (pct === null || pct === undefined) return "";
    if (pct >= 90) return "crit";
    if (pct >= 75) return "warn";
    return "ok";
  }

  function chartPalette() {
    const dark = document.body.classList.contains("theme-dark");
    return {
      text: dark ? "#94A3B8" : "#64748B",
      grid: dark ? "rgba(148,163,184,0.12)" : "rgba(15,23,42,0.08)",
      tooltipBg: dark ? "#0B1426" : "#0F172A",
    };
  }

  function upsertLineChart(id, labels, datasets, yOptions = {}) {
    const canvas = document.getElementById(id);
    if (!canvas || typeof Chart === "undefined") return;
    if (charts[id]) {
      charts[id].destroy();
    }
    const p = chartPalette();
    charts[id] = new Chart(canvas, {
      type: "line",
      data: { labels, datasets },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        interaction: { mode: "index", intersect: false },
        plugins: {
          legend: { labels: { color: p.text, boxWidth: 12, font: { size: 11.5 } } },
          tooltip: {
            backgroundColor: p.tooltipBg,
            titleColor: "#F8FAFC",
            bodyColor: "#CBD5E1",
            borderColor: "#38BDF8",
            borderWidth: 1,
          },
        },
        scales: {
          x: { ticks: { color: p.text, maxTicksLimit: 8, font: { size: 11 } }, grid: { color: p.grid } },
          y: { ticks: { color: p.text, font: { size: 11 } }, grid: { color: p.grid }, ...yOptions },
        },
      },
    });
  }

  function upsertBarChart(id, labels, values, label, color) {
    const canvas = document.getElementById(id);
    if (!canvas || typeof Chart === "undefined") return;
    if (charts[id]) charts[id].destroy();
    const p = chartPalette();
    charts[id] = new Chart(canvas, {
      type: "bar",
      data: {
        labels,
        datasets: [{ label, data: values, backgroundColor: color, borderRadius: 6, maxBarThickness: 42 }],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          legend: { labels: { color: p.text, font: { size: 11.5 } } },
          tooltip: { backgroundColor: p.tooltipBg, titleColor: "#F8FAFC", bodyColor: "#CBD5E1" },
        },
        scales: {
          x: { ticks: { color: p.text, font: { size: 11 } }, grid: { display: false } },
          y: { beginAtZero: true, ticks: { color: p.text, precision: 0 }, grid: { color: p.grid } },
        },
      },
    });
  }

  function renderCharts(overview) {
    const ts = overview.timeseries?.points || [];
    const labels = ts.map((pt) => shortTimeLabel(pt.timestamp));

    upsertLineChart(
      "chart-resources",
      labels,
      [
        {
          label: "CPU %",
          data: ts.map((pt) => pt.cpu_usage_pct),
          borderColor: "#38BDF8",
          backgroundColor: "rgba(56,189,248,0.14)",
          tension: 0.3,
          fill: true,
          spanGaps: true,
        },
        {
          label: "Memory %",
          data: ts.map((pt) => pt.memory_usage_pct),
          borderColor: "#A78BFA",
          backgroundColor: "rgba(167,139,250,0.12)",
          tension: 0.3,
          fill: true,
          spanGaps: true,
        },
        {
          label: "Disk %",
          data: ts.map((pt) => pt.disk_usage_pct),
          borderColor: "#F59E0B",
          backgroundColor: "rgba(245,158,11,0.06)",
          tension: 0.3,
          fill: false,
          spanGaps: true,
        },
      ],
      { min: 0, max: 100 }
    );

    upsertLineChart(
      "chart-network",
      labels,
      [
        {
          label: "TX (KB/s)",
          data: ts.map((pt) => pt.network_sent_kbps || 0),
          borderColor: "#10B981",
          backgroundColor: "rgba(16,185,129,0.14)",
          tension: 0.3,
          fill: true,
        },
        {
          label: "RX (KB/s)",
          data: ts.map((pt) => pt.network_recv_kbps || 0),
          borderColor: "#3B82F6",
          backgroundColor: "rgba(59,130,246,0.12)",
          tension: 0.3,
          fill: true,
        },
      ],
      { beginAtZero: true }
    );

    upsertLineChart(
      "chart-api-perf",
      labels,
      [
        {
          label: "Avg Latency (ms)",
          data: ts.map((pt) => pt.api_avg_latency_ms || 0),
          borderColor: "#06B6D4",
          backgroundColor: "rgba(6,182,212,0.14)",
          tension: 0.3,
          fill: true,
        },
        {
          label: "Error Rate (%)",
          data: ts.map((pt) => pt.error_rate_pct || 0),
          borderColor: "#EF4444",
          backgroundColor: "rgba(239,68,68,0.1)",
          tension: 0.3,
          fill: false,
        },
      ],
      { beginAtZero: true }
    );

    const statusObj = overview.api?.status_breakdown || {};
    const statusLabels = Object.keys(statusObj).sort();
    const statusColors = statusLabels.map((code) => {
      if (code.startsWith("5")) return "#EF4444";
      if (code.startsWith("4")) return "#F59E0B";
      if (code.startsWith("3")) return "#3B82F6";
      return "#10B981";
    });
    upsertBarChart(
      "chart-status-codes",
      statusLabels.length ? statusLabels : ["No traffic"],
      statusLabels.length ? statusLabels.map((k) => statusObj[k]) : [0],
      "HTTP Responses",
      statusLabels.length ? statusColors : ["#64748B"]
    );
  }

  function renderOverview(data) {
    lastOverview = data;
    const srv = data.server || {};
    const api = data.api || {};
    const db = data.db || {};
    const health = data.overall_health || "healthy";

    const pill = document.getElementById("obs-health-pill");
    pill.className = `obs-health-pill obs-health-${health}`;
    pill.innerHTML = `<span class="status-dot" style="background:currentColor;"></span><span>System ${escapeHtml(health)}</span>`;

    document.getElementById("obs-source-tag").textContent =
      `Source: ${data.timeseries?.source || "local"} · ${data.timeseries?.range || "1h"}`;

    // KPI Cards
    document.getElementById("k-services").textContent = `${data.active_services_count}/${data.total_services_count}`;
    document.getElementById("k-uptime").textContent = `Uptime: ${formatUptime(srv.uptime_seconds)}`;

    const cpu = srv.cpu_usage_pct;
    const mem = srv.memory_usage_pct;
    const disk = srv.disk_usage_pct;
    document.getElementById("k-cpu").textContent = cpu !== null && cpu !== undefined ? `${cpu}%` : "N/A";
    document.getElementById("k-cpu-sub").textContent = srv.psutil_available ? `${escapeHtml(srv.hostname || "host")}` : "Install psutil for CPU";
    const cpuBar = document.getElementById("meter-cpu");
    cpuBar.style.width = `${Math.min(100, cpu || 0)}%`;
    cpuBar.className = `meter-fill ${meterClass(cpu)}`;

    document.getElementById("k-mem").textContent = mem !== null && mem !== undefined ? `${mem}%` : "N/A";
    document.getElementById("k-mem-sub").textContent =
      srv.memory_total_gb ? `${srv.memory_used_gb} / ${srv.memory_total_gb} GB` : "Install psutil for RAM";
    const memBar = document.getElementById("meter-mem");
    memBar.style.width = `${Math.min(100, mem || 0)}%`;
    memBar.className = `meter-fill ${meterClass(mem)}`;

    document.getElementById("k-disk").textContent = disk !== null && disk !== undefined ? `${disk}%` : "N/A";
    document.getElementById("k-disk-sub").textContent =
      srv.disk_total_gb ? `${srv.disk_used_gb} / ${srv.disk_total_gb} GB` : "Unavailable";
    const diskBar = document.getElementById("meter-disk");
    diskBar.style.width = `${Math.min(100, disk || 0)}%`;
    diskBar.className = `meter-fill ${meterClass(disk)}`;

    document.getElementById("k-net").textContent = `${srv.network_recv_kbps || 0} / ${srv.network_sent_kbps || 0}`;
    document.getElementById("k-net-sub").textContent = `Total RX ${formatBytes(srv.network_bytes_recv)} · TX ${formatBytes(srv.network_bytes_sent)}`;

    document.getElementById("k-latency").textContent = `${api.avg_response_time_ms || 0} ms`;
    document.getElementById("k-latency-sub").textContent = `P95: ${api.p95_response_time_ms || 0} ms · ${api.requests_per_minute || 0} req/min`;

    document.getElementById("k-requests").textContent = String(api.total_requests || 0);
    document.getElementById("k-errors-sub").textContent = `${api.error_count || 0} errors (${api.error_rate_pct || 0}%)`;

    document.getElementById("k-alerts").textContent = String(db.active_alerts || 0);
    const sev = db.alerts_by_severity || {};
    document.getElementById("k-alerts-sub").textContent = `${sev.Critical || 0} Crit · ${sev.High || 0} High · ${sev.Medium || 0} Med`;

    // Services matrix
    document.getElementById("services-grid").innerHTML = (data.services || [])
      .map(
        (s) => `
        <div class="service-item">
          <div class="service-item-top">
            <span class="service-name"><span class="svc-dot ${escapeHtml(s.status)}"></span>${escapeHtml(s.name)}</span>
            <span class="pill pill-${escapeHtml(s.status)}">${escapeHtml(s.status.replace(/_/g, " "))}</span>
          </div>
          <div class="service-cat">${escapeHtml(s.category)}</div>
          <div class="service-detail">${escapeHtml(s.detail)}</div>
          ${s.url && s.status === "connected" ? `<a href="${escapeHtml(s.url)}" target="_blank" rel="noopener" style="font-size:11.5px;color:#38BDF8;font-weight:600;">Open Service &#8599;</a>` : ""}
        </div>`
      )
      .join("");

    // Server metadata table
    document.getElementById("server-meta").innerHTML = `
      <tr><th>Hostname</th><td>${escapeHtml(srv.hostname)}</td></tr>
      <tr><th>Operating System</th><td>${escapeHtml(srv.os)}</td></tr>
      <tr><th>Python Runtime</th><td>${escapeHtml(srv.python_version)}</td></tr>
      <tr><th>Process ID</th><td>${escapeHtml(srv.pid)}</td></tr>
      <tr><th>Uptime</th><td>${formatUptime(srv.uptime_seconds)}</td></tr>
      <tr><th>In-Flight Requests</th><td>${api.in_flight_requests || 0}</td></tr>
      <tr><th>Auth Events (Session)</th><td>OK: ${api.auth_events?.login_success || 0} · Failed: ${api.auth_events?.login_failed || 0} · Logout: ${api.auth_events?.logout || 0}</td></tr>
    `;

    // Top endpoints table
    const endpoints = api.top_endpoints || [];
    document.getElementById("endpoints-body").innerHTML = endpoints.length
      ? endpoints
          .map(
            (e) => `
        <tr>
          <td><code class="code-inline">${escapeHtml(e.endpoint)}</code></td>
          <td>${e.requests}</td>
          <td>${e.errors}</td>
          <td>${e.avg_ms} ms</td>
          <td>${e.max_ms} ms</td>
        </tr>`
          )
          .join("")
      : `<tr><td colspan="5">No API request telemetry recorded yet.</td></tr>`;

    // Open alerts preview
    const openAlerts = data.open_alerts || [];
    document.getElementById("overview-alerts-body").innerHTML = openAlerts.length
      ? openAlerts
          .map(
            (a) => `
        <tr>
          <td><span class="pill pill-${escapeHtml(a.severity.toLowerCase())}">${escapeHtml(a.severity)}</span></td>
          <td><strong>${escapeHtml(a.title)}</strong></td>
          <td>${escapeHtml(a.message)}</td>
          <td>${formatDate(a.created_at)}</td>
          <td><button class="btn btn-secondary btn-sm" type="button" onclick="ackAlert(${a.id})">Acknowledge</button></td>
        </tr>`
          )
          .join("")
      : `<tr><td colspan="5">No active unacknowledged alerts.</td></tr>`;

    // Recent logs preview
    const logs = data.recent_logs || [];
    document.getElementById("overview-logs-body").innerHTML = logs.length
      ? logs
          .map(
            (l) => `
        <tr>
          <td>${formatDate(l.timestamp)}</td>
          <td><span class="pill pill-info">${escapeHtml(l.category || "application")}</span></td>
          <td><strong>${escapeHtml(l.event_type)}</strong></td>
          <td><span class="pill pill-${escapeHtml((l.severity || "info").toLowerCase())}">${escapeHtml(l.severity)}</span></td>
          <td>${escapeHtml(l.description)}</td>
        </tr>`
          )
          .join("")
      : `<tr><td colspan="5">No logs recorded in this timeframe.</td></tr>`;

    renderGrafanaAndProm(data.integrations || {});
    renderCloudMonitoring(data.integrations?.cloud || { providers: [] });
    renderCharts(data);
  }

  function renderGrafanaAndProm(integrations) {
    const prom = integrations.prometheus || {};
    const grafana = integrations.grafana || {};
    const elk = integrations.elk || {};
    const apiBase = getApiBase();

    document.getElementById("prom-integration-card").innerHTML = `
      <div class="card-header">
        <h3 class="card-title">Prometheus Metrics</h3>
        <span class="pill pill-${escapeHtml(prom.status || "not_configured")}">${escapeHtml((prom.status || "not_configured").replace(/_/g, " "))}</span>
      </div>
      <p style="font-size:13px;margin-bottom:10px;">${escapeHtml(prom.detail || "Not configured.")}</p>
      <div style="font-size:12.5px;display:flex;flex-direction:column;gap:6px;">
        <div><strong>Scrape Endpoint:</strong> <code class="code-inline">${escapeHtml(apiBase)}/metrics</code></div>
        <div><strong>Config File:</strong> <code class="code-inline">monitoring/prometheus/prometheus.yml</code></div>
        <div><strong>Alert Rules:</strong> <code class="code-inline">monitoring/prometheus/alert_rules.yml</code></div>
      </div>
      ${prom.url && prom.connected ? `<div style="margin-top:12px;"><a class="btn btn-primary btn-sm" href="${escapeHtml(prom.url)}" target="_blank" rel="noopener">Open Prometheus UI &#8599;</a></div>` : ""}
    `;

    document.getElementById("grafana-integration-card").innerHTML = `
      <div class="card-header">
        <h3 class="card-title">Grafana Dashboards</h3>
        <span class="pill pill-${escapeHtml(grafana.status || "not_configured")}">${escapeHtml((grafana.status || "not_configured").replace(/_/g, " "))}</span>
      </div>
      <p style="font-size:13px;margin-bottom:10px;">${escapeHtml(grafana.detail || "Not configured.")}</p>
      <div style="font-size:12.5px;display:flex;flex-direction:column;gap:6px;">
        <div><strong>Dashboard JSON:</strong> <code class="code-inline">monitoring/grafana/dashboards/cloudguard-observability.json</code></div>
        <div><strong>Provisioning:</strong> <code class="code-inline">monitoring/grafana/provisioning/</code></div>
        <div><strong>ELK Status:</strong> ES=${escapeHtml(elk.elasticsearch?.status || "-")} · Logstash=${escapeHtml(elk.logstash?.status || "-")} · Kibana=${escapeHtml(elk.kibana?.status || "-")}</div>
      </div>
      ${grafana.dashboard_url && grafana.connected ? `<div style="margin-top:12px;"><a class="btn btn-primary btn-sm" href="${escapeHtml(grafana.dashboard_url)}" target="_blank" rel="noopener">Open Grafana Dashboard &#8599;</a></div>` : ""}
    `;

    const embedArea = document.getElementById("grafana-embed-area");
    if (grafana.connected && grafana.dashboard_url) {
      const theme = document.body.classList.contains("theme-dark") ? "dark" : "light";
      const iframeSrc = `${grafana.dashboard_url}?kiosk&theme=${theme}`;
      embedArea.innerHTML = `<div class="grafana-frame-wrap"><iframe src="${escapeHtml(iframeSrc)}" title="Grafana Observability Dashboard"></iframe></div>`;
    } else {
      embedArea.innerHTML = `
        <div class="banner banner-warning" style="margin:0;">
          <strong>Grafana Not Connected:</strong> Live Grafana embedding is disabled until a real Grafana server is running and <code class="code-inline">GRAFANA_URL</code> is configured in <code class="code-inline">backend/.env</code> (or via <code class="code-inline">docker compose up -d</code>). Use the real-time charts in the <strong>Overview</strong> tab in the meantime.
        </div>`;
    }
  }

  function renderCloudMonitoring(cloud) {
    const grid = document.getElementById("cloud-monitoring-grid");
    const providers = cloud.providers || [];
    if (!providers.length) {
      grid.innerHTML = `<div class="card">No cloud monitoring integrations available.</div>`;
      return;
    }

    grid.innerHTML = providers
      .map(
        (p) => `
      <div class="card">
        <div class="card-header">
          <div>
            <h3 class="card-title">${escapeHtml(p.name)}</h3>
            <div style="font-size:12px;color:var(--text-secondary);">SDK: ${p.sdk_installed ? "Installed" : "Not installed"}${p.region ? ` · Region: ${escapeHtml(p.region)}` : ""}</div>
          </div>
          <span class="pill pill-${escapeHtml(p.status)}">${escapeHtml(p.status.replace(/_/g, " "))}</span>
        </div>
        <p style="font-size:13px;margin-bottom:10px;">${escapeHtml(p.detail)}</p>
        <div style="font-size:11.5px;color:var(--text-secondary);">Required environment variables:</div>
        <div class="env-chips">
          ${(p.required_env || []).map((env) => `<span class="env-chip">${escapeHtml(env)}</span>`).join("")}
        </div>
        <div style="margin-top:14px;">
          ${
            p.connected && p.metrics && p.metrics.length
              ? `<div class="table-wrap"><table><thead><tr><th>Metric</th><th>Resource</th><th>Value</th><th>Unit</th></tr></thead><tbody>${p.metrics
                  .map(
                    (m) => `<tr><td>${escapeHtml(m.metric)}</td><td><code class="code-inline">${escapeHtml(m.resource)}</code></td><td>${m.value ?? "-"}</td><td>${escapeHtml(m.unit)}</td></tr>`
                  )
                  .join("")}</tbody></table></div>`
              : `<div style="font-size:12px;padding:10px;border:1px dashed var(--border-color);border-radius:8px;color:var(--text-secondary);">No live metrics — valid cloud credentials and SDK connectivity required. Dummy data is never shown.</div>`
          }
        </div>
      </div>`
      )
      .join("");
  }

  async function loadAlertsAndRules() {
    try {
      const [alerts, rules, meta, channels] = await Promise.all([
        apiRequest("/api/alerts"),
        apiRequest("/api/monitoring/alert-rules"),
        alertRuleMeta ? Promise.resolve(alertRuleMeta) : apiRequest("/api/monitoring/alert-rules/meta"),
        apiRequest("/api/monitoring/notifications"),
      ]);
      alertRuleMeta = meta;

      const metricSelect = document.getElementById("ar-metric");
      if (metricSelect && !metricSelect.options.length) {
        metricSelect.innerHTML = (meta.metrics || [])
          .map((m) => `<option value="${escapeHtml(m.key)}">${escapeHtml(m.label)}</option>`)
          .join("");
      }

      document.getElementById("alert-history-body").innerHTML = alerts.length
        ? alerts
            .map(
              (a) => `
          <tr>
            <td>${formatDate(a.created_at)}</td>
            <td><span class="pill pill-${escapeHtml(a.severity.toLowerCase())}">${escapeHtml(a.severity)}</span></td>
            <td><strong>${escapeHtml(a.title)}</strong></td>
            <td><code class="code-inline">${escapeHtml(a.source)}</code></td>
            <td>${escapeHtml(a.message)}</td>
            <td>${a.is_acknowledged ? `<span class="pill pill-resolved">Acknowledged</span>` : `<button class="btn btn-secondary btn-sm" type="button" onclick="ackAlert(${a.id})">Acknowledge</button>`}</td>
          </tr>`
            )
            .join("")
        : `<tr><td colspan="6">No alerts recorded in history.</td></tr>`;

      document.getElementById("alert-rules-body").innerHTML = rules.length
        ? rules
            .map(
              (r) => `
          <tr>
            <td><strong>${escapeHtml(r.name)}</strong></td>
            <td><code class="code-inline">${escapeHtml(r.metric_key)}</code></td>
            <td>${escapeHtml(r.operator)} ${r.threshold}</td>
            <td><span class="pill pill-${escapeHtml(r.severity.toLowerCase())}">${escapeHtml(r.severity)}</span></td>
            <td><span class="pill pill-${r.is_enabled ? "allow" : "neutral"}">${r.is_enabled ? "Enabled" : "Paused"}</span></td>
            <td>${r.last_triggered_at ? formatDate(r.last_triggered_at) : "Never"}</td>
            <td style="white-space:nowrap;">
              <button class="btn btn-secondary btn-sm" type="button" onclick="toggleRule(${r.id}, ${!r.is_enabled})">${r.is_enabled ? "Pause" : "Enable"}</button>
              <button class="btn btn-danger btn-sm" type="button" onclick="deleteRule(${r.id})">Delete</button>
            </td>
          </tr>`
            )
            .join("")
        : `<tr><td colspan="7">No alert rules configured.</td></tr>`;

      document.getElementById("notif-channels-body").innerHTML = channels.length
        ? channels
            .map(
              (c) => `
          <tr>
            <td><strong>${escapeHtml(c.name)}</strong></td>
            <td><span class="pill pill-info">${escapeHtml(c.channel_type)}</span></td>
            <td><code class="code-inline">${escapeHtml(c.target)}</code></td>
            <td><span class="pill pill-${escapeHtml(c.min_severity.toLowerCase())}">${escapeHtml(c.min_severity)}+</span></td>
            <td>${escapeHtml(c.last_status || "Not tested")}</td>
            <td style="white-space:nowrap;">
              <button class="btn btn-secondary btn-sm" type="button" onclick="testChannel(${c.id})">Test</button>
              <button class="btn btn-danger btn-sm" type="button" onclick="deleteChannel(${c.id})">Delete</button>
            </td>
          </tr>`
            )
            .join("")
        : `<tr><td colspan="6">No notification channels configured. Configure webhooks, Slack, or SMTP below (or via .env).</td></tr>`;
    } catch (err) {
      showBanner("page-banner", err.message, "error");
    }
  }

  async function loadOverview() {
    const range = document.getElementById("obs-range").value;
    try {
      const data = await apiRequest(`/api/monitoring/overview?range=${encodeURIComponent(range)}`);
      renderOverview(data);
    } catch (err) {
      showBanner("page-banner", err.message, "error");
    }
  }

  function applyAutoRefresh() {
    if (refreshTimer) {
      clearInterval(refreshTimer);
      refreshTimer = null;
    }
    const sec = Number(document.getElementById("obs-autorefresh").value || 0);
    if (sec > 0) {
      refreshTimer = setInterval(() => {
        loadOverview();
      }, sec * 1000);
    }
  }

  window.ackAlert = async (id) => {
    try {
      await apiRequest(`/api/alerts/${id}/acknowledge`, { method: "PUT" });
      showBanner("page-banner", "Alert acknowledged.", "success");
      await Promise.all([loadOverview(), loadAlertsAndRules()]);
    } catch (err) {
      showBanner("page-banner", err.message, "error");
    }
  };

  window.toggleRule = async (id, is_enabled) => {
    try {
      await apiRequest(`/api/monitoring/alert-rules/${id}`, {
        method: "PUT",
        body: JSON.stringify({ is_enabled }),
      });
      loadAlertsAndRules();
    } catch (err) {
      showBanner("page-banner", err.message, "error");
    }
  };

  window.deleteRule = async (id) => {
    if (!confirm("Delete this alert rule?")) return;
    try {
      await apiRequest(`/api/monitoring/alert-rules/${id}`, { method: "DELETE" });
      loadAlertsAndRules();
    } catch (err) {
      showBanner("page-banner", err.message, "error");
    }
  };

  window.testChannel = async (id) => {
    try {
      const res = await apiRequest(`/api/monitoring/notifications/${id}/test`, { method: "POST" });
      showBanner(
        "page-banner",
        res.ok ? `Notification sent (${res.status}).` : `Test delivery failed: ${res.status}`,
        res.ok ? "success" : "warning"
      );
      loadAlertsAndRules();
    } catch (err) {
      showBanner("page-banner", err.message, "error");
    }
  };

  window.deleteChannel = async (id) => {
    if (!confirm("Delete this notification channel?")) return;
    try {
      await apiRequest(`/api/monitoring/notifications/${id}`, { method: "DELETE" });
      loadAlertsAndRules();
    } catch (err) {
      showBanner("page-banner", err.message, "error");
    }
  };

  // Tabs
  document.querySelectorAll(".obs-tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".obs-tab").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".obs-panel").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      const target = document.getElementById(`panel-${btn.dataset.tab}`);
      if (target) target.classList.add("active");
      if (btn.dataset.tab === "alerts") {
        loadAlertsAndRules();
      } else if (lastOverview) {
        renderCharts(lastOverview);
      }
    });
  });

  // Forms
  document.getElementById("alert-rule-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await apiRequest("/api/monitoring/alert-rules", {
        method: "POST",
        body: JSON.stringify({
          name: document.getElementById("ar-name").value.trim(),
          metric_key: document.getElementById("ar-metric").value,
          operator: document.getElementById("ar-op").value,
          threshold: Number(document.getElementById("ar-threshold").value),
          severity: document.getElementById("ar-sev").value,
          cooldown_seconds: Number(document.getElementById("ar-cooldown").value || 300),
          is_enabled: true,
        }),
      });
      e.target.reset();
      showBanner("page-banner", "Alert rule created.", "success");
      loadAlertsAndRules();
    } catch (err) {
      showBanner("page-banner", err.message, "error");
    }
  });

  document.getElementById("notif-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await apiRequest("/api/monitoring/notifications", {
        method: "POST",
        body: JSON.stringify({
          name: document.getElementById("nf-name").value.trim(),
          channel_type: document.getElementById("nf-type").value,
          target: document.getElementById("nf-target").value.trim(),
          min_severity: document.getElementById("nf-sev").value,
          is_enabled: true,
        }),
      });
      e.target.reset();
      showBanner("page-banner", "Notification channel saved.", "success");
      loadAlertsAndRules();
    } catch (err) {
      showBanner("page-banner", err.message, "error");
    }
  });

  // Controls
  document.getElementById("obs-range").addEventListener("change", loadOverview);
  document.getElementById("obs-autorefresh").addEventListener("change", applyAutoRefresh);
  document.getElementById("obs-refresh-btn").addEventListener("click", () => {
    loadOverview();
    loadAlertsAndRules();
  });
  document.getElementById("obs-eval-btn").addEventListener("click", async () => {
    try {
      const res = await apiRequest("/api/monitoring/alert-rules/evaluate", { method: "POST" });
      showBanner(
        "page-banner",
        `Evaluated alert rules: ${res.triggered_count} new alert(s) triggered.`,
        res.triggered_count > 0 ? "warning" : "success"
      );
      await Promise.all([loadOverview(), loadAlertsAndRules()]);
    } catch (err) {
      showBanner("page-banner", err.message, "error");
    }
  });

  // Theme sync for Chart.js & Grafana iframe
  window.addEventListener("cg-theme-change", () => {
    if (lastOverview) {
      renderCharts(lastOverview);
      renderGrafanaAndProm(lastOverview.integrations || {});
    }
  });

  // Initial load
  loadOverview();
  loadAlertsAndRules();
  applyAutoRefresh();
})();
