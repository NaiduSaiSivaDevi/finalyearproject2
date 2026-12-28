(function () {
  if (!initLayout("Monitoring & Observability", "Prometheus · Grafana · ELK · Cloud Monitoring")) {
    return;
  }

  const charts = {};
  let refreshTimer = null;
  let lastOverview = null;
  let alertRuleMeta = null;
  let currentMode = localStorage.getItem("cg_mon_mode") === "demo" ? "demo" : "live";

  const VALID_VIEWS = new Set(["overview", "infrastructure", "metrics", "grafana", "cloud", "alerts", "health", "settings"]);

  function getActiveView() {
    const v = new URLSearchParams(window.location.search).get("view") || "overview";
    return VALID_VIEWS.has(v) ? v : "overview";
  }

  function switchView(view, updateUrl = true) {
    const target = VALID_VIEWS.has(view) ? view : "overview";
    document.querySelectorAll(".obs-tab").forEach((b) => b.classList.toggle("active", b.dataset.view === target));
    document.querySelectorAll(".obs-panel").forEach((p) => p.classList.toggle("active", p.id === `panel-${target}`));
    if (updateUrl) {
      const url = new URL(window.location.href);
      url.searchParams.set("view", target);
      window.history.replaceState({}, "", url.toString());
    }
    if (target === "alerts") loadAlertCenter();
    if (target === "cloud") loadCloudConfigs();
    if (target === "grafana") loadGrafanaCatalog();
    if (target === "settings") loadPreferencesIntoForm();
    if (lastOverview && target === "overview") renderCharts(lastOverview);
  }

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
    if (range === "7d") return d.toLocaleDateString(undefined, { month: "short", day: "numeric" });
    if (range === "24h" || range === "custom") return d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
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
    if (charts[id]) charts[id].destroy();
    const p = chartPalette();
    charts[id] = new Chart(canvas, {
      type: "line",
      data: { labels, datasets },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        interaction: { mode: "index", intersect: false },
        plugins: {
          legend: { labels: { color: p.text, boxWidth: 11, font: { size: 11.5 } } },
          tooltip: { backgroundColor: p.tooltipBg, titleColor: "#F8FAFC", bodyColor: "#CBD5E1", borderColor: "#38BDF8", borderWidth: 1 },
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
      data: { labels, datasets: [{ label, data: values, backgroundColor: color, borderRadius: 6, maxBarThickness: 42 }] },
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

  function updateModeButtons() {
    const isDemo = currentMode === "demo";
    document.getElementById("mode-live-btn").className = `mode-btn ${!isDemo ? "active-live" : ""}`;
    document.getElementById("mode-demo-btn").className = `mode-btn ${isDemo ? "active-demo" : ""}`;
    document.getElementById("reset-demo-btn").style.display = isDemo ? "inline-flex" : "none";
    document.querySelectorAll(".data-flag").forEach((el) => {
      el.innerHTML = isDemo ? `<span class="demo-badge">DEMO DATA</span>` : "";
    });
    const host = document.getElementById("demo-banner-host");
    host.innerHTML = isDemo
      ? `<div class="demo-banner"><div><strong>DEMO MODE ACTIVE:</strong> Displaying isolated sample metrics, logs, and alerts labeled <span class="demo-badge">DEMO DATA</span>. Never mixed with production data or real cloud infrastructure.</div></div>`
      : "";
  }

  function renderCharts(data) {
    const ts = data.timeseries?.points || [];
    const labels = ts.map((pt) => shortTimeLabel(pt.timestamp));

    upsertLineChart("chart-resources", labels, [
      { label: "CPU %", data: ts.map((pt) => pt.cpu_usage_pct), borderColor: "#38BDF8", backgroundColor: "rgba(56,189,248,0.14)", tension: 0.3, fill: true, spanGaps: true },
      { label: "Memory %", data: ts.map((pt) => pt.memory_usage_pct), borderColor: "#A78BFA", backgroundColor: "rgba(167,139,250,0.12)", tension: 0.3, fill: true, spanGaps: true },
    ], { min: 0, max: 100 });

    upsertLineChart("chart-network", labels, [
      { label: "Upload TX (KB/s)", data: ts.map((pt) => pt.network_sent_kbps || 0), borderColor: "#10B981", backgroundColor: "rgba(16,185,129,0.14)", tension: 0.3, fill: true },
      { label: "Download RX (KB/s)", data: ts.map((pt) => pt.network_recv_kbps || 0), borderColor: "#3B82F6", backgroundColor: "rgba(59,130,246,0.12)", tension: 0.3, fill: true },
    ], { beginAtZero: true });

    upsertLineChart("chart-rpm", labels, [
      { label: "Requests/min", data: ts.map((pt) => pt.requests_per_minute ?? pt.request_count ?? 0), borderColor: "#6366F1", backgroundColor: "rgba(99,102,241,0.14)", tension: 0.3, fill: true },
    ], { beginAtZero: true });

    upsertLineChart("chart-api-perf", labels, [
      { label: "Avg (ms)", data: ts.map((pt) => pt.api_avg_latency_ms || 0), borderColor: "#06B6D4", backgroundColor: "rgba(6,182,212,0.14)", tension: 0.3, fill: true },
      { label: "P95 (ms)", data: ts.map((pt) => pt.api_p95_latency_ms || 0), borderColor: "#F59E0B", fill: false, tension: 0.3 },
      { label: "P99 (ms)", data: ts.map((pt) => pt.api_p99_latency_ms || 0), borderColor: "#EF4444", fill: false, tension: 0.3 },
    ], { beginAtZero: true });

    const classes = data.api?.status_classes;
    if (classes) {
      upsertBarChart("chart-status-codes", ["2xx OK", "4xx Client", "5xx Server"], [classes["2xx"] || 0, classes["4xx"] || 0, classes["5xx"] || 0], "HTTP Responses", ["#10B981", "#F59E0B", "#EF4444"]);
    } else {
      const statusObj = data.api?.status_breakdown || {};
      const sl = Object.keys(statusObj).sort();
      upsertBarChart("chart-status-codes", sl.length ? sl : ["No traffic"], sl.length ? sl.map((k) => statusObj[k]) : [0], "Responses", "#3B82F6");
    }

    upsertLineChart("chart-security", labels, [
      { label: "Security Events", data: ts.map((pt) => pt.security_events ?? 0), borderColor: "#F97316", backgroundColor: "rgba(249,115,22,0.16)", tension: 0.3, fill: true },
    ], { beginAtZero: true });
  }

  function renderServicesMarkup(services, isDemo) {
    return (services || [])
      .map(
        (s) => `
      <div class="service-item">
        <div class="service-item-top">
          <span class="service-name"><span class="svc-dot ${escapeHtml(s.status)}"></span>${escapeHtml(s.name)}</span>
          <span class="pill pill-${escapeHtml(s.status)}">${escapeHtml(s.status.replace(/_/g, " "))}</span>
        </div>
        <div class="service-cat">${escapeHtml(s.category)}${isDemo ? ' · <span class="demo-badge">DEMO</span>' : ""}</div>
        <div class="service-detail">${escapeHtml(s.detail || "")}</div>
        ${s.url && s.status === "connected" ? `<a href="${escapeHtml(s.url)}" target="_blank" rel="noopener" style="font-size:11.5px;color:#38BDF8;font-weight:600;">Open Service &#8599;</a>` : ""}
      </div>`
      )
      .join("");
  }

  function renderOverview(data) {
    lastOverview = data;
    const isDemo = !!data.is_demo;
    const srv = data.server || {};
    const api = data.api || {};
    const db = data.db || {};
    const health = data.overall_health || "healthy";

    const pill = document.getElementById("obs-health-pill");
    pill.className = `obs-health-pill obs-health-${health}`;
    pill.innerHTML = `<span class="status-dot" style="background:currentColor;"></span><span>${escapeHtml(health.toUpperCase())}${isDemo ? " (DEMO)" : ""}</span>`;
    document.getElementById("obs-source-tag").textContent = `${isDemo ? "DEMO DATA" : data.timeseries?.source || "live"} · ${data.timeseries?.range || "1h"}`;
    document.getElementById("badge-res").textContent = isDemo ? "DEMO DATA" : "Live";
    document.getElementById("badge-net").textContent = isDemo ? "DEMO DATA" : "RX / TX";
    document.getElementById("badge-svc").textContent = isDemo ? "DEMO DATA" : "Live Probes";
    document.getElementById("metrics-source-badge").textContent = isDemo ? "DEMO DATA" : (data.timeseries?.source || "local");

    document.getElementById("k-health").textContent = health.toUpperCase();
    document.getElementById("k-uptime").textContent = `Uptime: ${formatUptime(srv.uptime_seconds)}`;
    document.getElementById("k-services").textContent = `${data.active_services_count}/${data.total_services_count}`;
    document.getElementById("k-services-sub").textContent = isDemo ? "Simulated status" : "Healthy / Total";

    const cpu = srv.cpu_usage_pct;
    const mem = srv.memory_usage_pct;
    const disk = srv.disk_usage_pct;
    document.getElementById("k-cpu").textContent = cpu !== null && cpu !== undefined ? `${cpu}%` : "N/A";
    document.getElementById("k-cpu-sub").textContent = srv.hostname || "host";
    document.getElementById("meter-cpu").style.width = `${Math.min(100, cpu || 0)}%`;
    document.getElementById("meter-cpu").className = `meter-fill ${meterClass(cpu)}`;

    document.getElementById("k-mem").textContent = mem !== null && mem !== undefined ? `${mem}%` : "N/A";
    document.getElementById("k-mem-sub").textContent = srv.memory_total_gb ? `${srv.memory_used_gb} / ${srv.memory_total_gb} GB` : "Install psutil";
    document.getElementById("meter-mem").style.width = `${Math.min(100, mem || 0)}%`;
    document.getElementById("meter-mem").className = `meter-fill ${meterClass(mem)}`;

    document.getElementById("k-requests").textContent = String(api.total_requests || 0);
    document.getElementById("k-rpm").textContent = `${api.requests_per_minute || 0} req/min`;
    document.getElementById("k-err-rate").textContent = `${api.error_rate_pct || 0}%`;
    document.getElementById("k-errors-sub").textContent = `${api.error_count || 0} errors (${api.unauthorized_count || 0} unauth)`;
    document.getElementById("k-latency").textContent = `${api.avg_response_time_ms || 0} ms`;
    document.getElementById("k-lat-pcts").textContent = `P95: ${api.p95_response_time_ms || 0}ms · P99: ${api.p99_response_time_ms || 0}ms`;
    document.getElementById("k-alerts").textContent = String(db.active_alerts || 0);
    const sev = db.alerts_by_severity || {};
    document.getElementById("k-alerts-sub").textContent = `${sev.CRITICAL ?? sev.Critical ?? 0} Crit · ${sev.HIGH ?? sev.High ?? 0} High`;

    // Infrastructure panel
    document.getElementById("inf-disk").textContent = disk !== null && disk !== undefined ? `${disk}%` : "N/A";
    document.getElementById("inf-disk-sub").textContent = srv.disk_total_gb ? `${srv.disk_used_gb} / ${srv.disk_total_gb} GB` : "Unavailable";
    document.getElementById("meter-disk").style.width = `${Math.min(100, disk || 0)}%`;
    document.getElementById("meter-disk").className = `meter-fill ${meterClass(disk)}`;
    document.getElementById("inf-net").textContent = `${srv.network_recv_kbps || 0} / ${srv.network_sent_kbps || 0} KB/s`;
    document.getElementById("inf-net-sub").textContent = `RX ${formatBytes(srv.network_bytes_recv)} · TX ${formatBytes(srv.network_bytes_sent)}`;
    document.getElementById("inf-conn").textContent = String(api.active_connections ?? api.in_flight_requests ?? 0);

    document.getElementById("server-meta").innerHTML = `
      <tr><th>Hostname</th><td>${escapeHtml(srv.hostname)}</td></tr>
      <tr><th>Operating System</th><td>${escapeHtml(srv.os)}</td></tr>
      <tr><th>Python Runtime</th><td>${escapeHtml(srv.python_version)}</td></tr>
      <tr><th>Process ID</th><td>${escapeHtml(srv.pid)}</td></tr>
      <tr><th>Uptime</th><td>${formatUptime(srv.uptime_seconds)}</td></tr>
      <tr><th>Auth Events</th><td>OK: ${api.auth_events?.login_success || 0} · Failed: ${api.auth_events?.login_failed || 0} · Logout: ${api.auth_events?.logout || 0}</td></tr>
    `;

    // Metrics explorer endpoints
    const apiBase = getApiBase();
    document.getElementById("scrape-url").textContent = `${apiBase || window.location.origin}/metrics`;
    const endpoints = api.top_endpoints || [];
    document.getElementById("endpoints-body").innerHTML = endpoints.length
      ? endpoints.map((e) => `<tr><td><code class="code-inline">${escapeHtml(e.endpoint)}</code></td><td>${e.requests}</td><td>${e.errors}</td><td>${e.avg_ms} ms</td><td>${e.max_ms} ms</td></tr>`).join("")
      : `<tr><td colspan="5">No API telemetry recorded yet.</td></tr>`;

    // Services grids
    const svcHtml = renderServicesMarkup(data.services, isDemo);
    document.getElementById("services-grid").innerHTML = svcHtml;
    document.getElementById("health-services-grid").innerHTML = svcHtml;

    // Recent logs
    const logs = data.recent_logs || [];
    document.getElementById("overview-logs-body").innerHTML = logs.length
      ? logs.map((l) => `
        <tr>
          <td style="white-space:nowrap;">${formatDate(l.timestamp)}</td>
          <td><code class="code-inline">${escapeHtml(l.service || "cloudguard-api")}</code></td>
          <td><span class="pill pill-info">${escapeHtml(l.category || "application")}</span></td>
          <td><strong>${escapeHtml(l.event_type)}</strong>${l.is_demo ? ' <span class="demo-badge">DEMO</span>' : ""}</td>
          <td><span class="pill pill-${escapeHtml((l.severity || "info").toLowerCase())}">${escapeHtml(l.severity)}</span></td>
          <td>${escapeHtml(l.description)}</td>
        </tr>`).join("")
      : `<tr><td colspan="6">No events in this timeframe.</td></tr>`;

    renderCharts(data);
    updateModeButtons();
  }

  function buildRangeQuery() {
    const range = document.getElementById("obs-range").value;
    const qs = new URLSearchParams({ range, mode: currentMode });
    if (range === "custom") {
      const s = document.getElementById("custom-start").value;
      const e = document.getElementById("custom-end").value;
      if (s) qs.set("start", new Date(s).toISOString());
      if (e) qs.set("end", new Date(e).toISOString());
    }
    return qs.toString();
  }

  async function loadOverview() {
    try {
      const data = await apiRequest(`/api/monitoring/overview?${buildRangeQuery()}`);
      renderOverview(data);
    } catch (err) {
      showBanner("page-banner", err.message, "error");
    }
  }

  async function loadGrafanaCatalog() {
    try {
      const data = await apiRequest("/api/monitoring/grafana/dashboards");
      const graf = data.grafana || {};
      const prom = lastOverview?.integrations?.prometheus || {};

      document.getElementById("prom-integration-card").innerHTML = `
        <div class="card-header"><h3 class="card-title">Prometheus</h3><span class="pill pill-${escapeHtml(prom.status || "not_configured")}">${escapeHtml((prom.status || "not_configured").replace(/_/g, " "))}</span></div>
        <p style="font-size:13px;">${escapeHtml(prom.detail || "Configure PROMETHEUS_URL to enable live PromQL queries.")}</p>
        <div style="font-size:12px;margin-top:8px;">Config: <code class="code-inline">monitoring/prometheus/prometheus.yml</code></div>
      `;
      document.getElementById("grafana-integration-card").innerHTML = `
        <div class="card-header"><h3 class="card-title">Grafana</h3><span class="pill pill-${escapeHtml(graf.status || "not_configured")}">${escapeHtml((graf.status || "not_configured").replace(/_/g, " "))}</span></div>
        <p style="font-size:13px;">${escapeHtml(graf.detail || "Configure GRAFANA_URL to embed live dashboards.")}</p>
        <div style="font-size:12px;margin-top:8px;">4 auto-provisioned dashboards ready in <code class="code-inline">monitoring/grafana/dashboards/</code></div>
      `;
      document.getElementById("grafana-dashboard-cards").innerHTML = (data.dashboards || [])
        .map((d) => `
          <div class="card">
            <div class="card-header"><h3 class="card-title">${escapeHtml(d.title)}</h3><span class="card-badge">${escapeHtml(d.uid)}</span></div>
            <p style="font-size:12.5px;color:var(--text-secondary);margin-bottom:10px;">${escapeHtml(d.description)}</p>
            <div style="font-size:11.5px;margin-bottom:10px;"><code class="code-inline">monitoring/grafana/dashboards/${escapeHtml(d.file)}</code></div>
            ${d.url ? `<button class="btn btn-primary btn-sm" type="button" onclick="embedGrafana('${escapeHtml(d.url)}')">Load Embed</button> <a class="btn btn-secondary btn-sm" href="${escapeHtml(d.url)}" target="_blank" rel="noopener">Open &#8599;</a>` : `<span class="pill pill-not_connected">Not Connected</span>`}
          </div>`)
        .join("");

      const embed = document.getElementById("grafana-embed-area");
      if (graf.connected && data.dashboards?.[0]?.url) {
        window.embedGrafana(data.dashboards[0].url);
      } else {
        embed.innerHTML = `<div class="empty-state">Grafana is <strong>Not Connected</strong>. Start the monitoring stack via <code class="code-inline">docker compose -f docker-compose.monitoring.yml up -d</code> and set <code class="code-inline">GRAFANA_URL</code>.</div>`;
      }
    } catch (err) {
      showBanner("page-banner", err.message, "error");
    }
  }

  window.embedGrafana = (url) => {
    const theme = document.body.classList.contains("theme-dark") ? "dark" : "light";
    document.getElementById("grafana-embed-area").innerHTML = `<div class="grafana-frame-wrap"><iframe src="${escapeHtml(url)}?kiosk&theme=${theme}" title="Grafana Dashboard"></iframe></div>`;
  };

  async function loadCloudConfigs() {
    try {
      const [configs, liveCloud] = await Promise.all([
        apiRequest("/api/monitoring/integrations/config"),
        apiRequest("/api/monitoring/cloud"),
      ]);
      const cloudMap = {};
      (liveCloud.providers || []).forEach((p) => { cloudMap[p.provider] = p; });
      const cloudConfigs = configs.filter((c) => c.category === "cloud");

      document.getElementById("cloud-monitoring-grid").innerHTML = cloudConfigs.map((c) => {
        const live = cloudMap[c.provider] || {};
        const isConnected = !!live.connected;
        const fieldsHtml = [
          ...(c.config_fields || []).map((f) => `<div class="form-group"><label>${escapeHtml(f)}</label><input data-cfg="${escapeHtml(f)}" value="${escapeHtml(c.config?.[f] || "")}" placeholder="${escapeHtml(f)}" /></div>`),
          ...(c.secret_fields || []).map((f) => `<div class="form-group"><label>${escapeHtml(f)} (encrypted)</label><input type="password" data-sec="${escapeHtml(f)}" placeholder="${c.has_credentials ? "Stored securely — leave blank to keep" : "Enter secret"}" /></div>`),
        ].join("");
        return `
          <div class="card">
            <div class="card-header">
              <div>
                <h3 class="card-title">${escapeHtml(c.display_name)}</h3>
                <div style="font-size:11.5px;color:var(--text-secondary);">Last test: ${c.last_tested_at ? formatDate(c.last_tested_at) : "Never"} · Last sync: ${c.last_synced_at ? formatDate(c.last_synced_at) : "Never"}</div>
              </div>
              <span class="pill pill-${escapeHtml(isConnected ? "connected" : "not_connected")}">${isConnected ? "Connected" : "Not Connected"}</span>
            </div>
            <p style="font-size:12.5px;margin-bottom:10px;color:var(--text-secondary);">${escapeHtml(live.detail || c.last_status_message || "Not configured.")}</p>
            <form onsubmit="saveCloudIntegration(event, '${escapeHtml(c.provider)}')">
              ${fieldsHtml}
              <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:8px;">
                <button class="btn btn-primary btn-sm" type="submit">Save (Admin)</button>
                <button class="btn btn-secondary btn-sm" type="button" onclick="testIntegration('${escapeHtml(c.provider)}')">Test Connection</button>
              </div>
            </form>
            ${isConnected && live.metrics?.length ? `<div class="table-wrap" style="margin-top:12px;"><table><thead><tr><th>Metric</th><th>Resource</th><th>Value</th></tr></thead><tbody>${live.metrics.map((m) => `<tr><td>${escapeHtml(m.metric)}</td><td>${escapeHtml(m.resource)}</td><td>${m.value ?? "-"} ${escapeHtml(m.unit)}</td></tr>`).join("")}</tbody></table></div>` : `<div class="empty-state" style="margin-top:12px;padding:12px;">Not Connected — live cloud metrics require valid credentials and SDK verification.</div>`}
          </div>`;
      }).join("");
    } catch (err) {
      showBanner("page-banner", err.message, "error");
    }
  }

  window.saveCloudIntegration = async (e, provider) => {
    e.preventDefault();
    const form = e.currentTarget;
    const config = {};
    const credentials = {};
    form.querySelectorAll("[data-cfg]").forEach((inp) => { config[inp.dataset.cfg] = inp.value.trim(); });
    form.querySelectorAll("[data-sec]").forEach((inp) => { if (inp.value.trim()) credentials[inp.dataset.sec] = inp.value.trim(); });
    try {
      await apiRequest(`/api/monitoring/integrations/${provider}/config`, {
        method: "PUT",
        body: JSON.stringify({ is_enabled: true, config, credentials: Object.keys(credentials).length ? credentials : undefined }),
      });
      showToast(`${provider.toUpperCase()} config saved (encrypted).`, "success");
      loadCloudConfigs();
    } catch (err) {
      showToast(err.message, "error");
    }
  };

  window.testIntegration = async (provider) => {
    try {
      const res = await apiRequest(`/api/monitoring/integrations/${provider}/test`, { method: "POST" });
      showToast(`${provider.toUpperCase()}: ${res.status} — ${res.detail}`, res.connected ? "success" : "warning");
      loadCloudConfigs();
      loadOverview();
    } catch (err) {
      showToast(err.message, "error");
    }
  };

  async function loadAlertCenter() {
    const statusFilter = document.getElementById("ah-status-filter").value;
    const sevFilter = document.getElementById("ah-sev-filter").value;
    const qs = new URLSearchParams({ mode: currentMode });
    if (statusFilter) qs.set("status", statusFilter);
    if (sevFilter) qs.set("severity", sevFilter);

    try {
      const [hist, rules, meta, channels] = await Promise.all([
        apiRequest(`/api/monitoring/alert-history?${qs.toString()}`),
        apiRequest("/api/monitoring/alert-rules"),
        alertRuleMeta ? Promise.resolve(alertRuleMeta) : apiRequest("/api/monitoring/alert-rules/meta"),
        apiRequest("/api/monitoring/notifications"),
      ]);
      alertRuleMeta = meta;
      const ms = document.getElementById("ar-metric");
      if (ms && !ms.options.length) {
        ms.innerHTML = (meta.metrics || []).map((m) => `<option value="${escapeHtml(m.key)}">${escapeHtml(m.label)}</option>`).join("");
      }

      const items = hist.items || [];
      document.getElementById("alert-history-body").innerHTML = items.length
        ? items.map((a) => `
          <tr>
            <td><span class="pill pill-${escapeHtml(a.severity.toLowerCase())}">${escapeHtml(a.severity)}</span></td>
            <td>${escapeHtml(a.category || "-")}</td>
            <td><strong>${escapeHtml(a.title)}</strong>${a.is_demo ? ' <span class="demo-badge">DEMO</span>' : ""}</td>
            <td>${a.occurrence_count || 1}x</td>
            <td><span class="pill pill-${a.status === "resolved" ? "resolved" : a.status === "acknowledged" ? "warning" : "deny"}">${escapeHtml(a.status)}</span></td>
            <td style="white-space:nowrap;">${formatDate(a.last_seen_at || a.created_at)}</td>
            <td>${escapeHtml(a.description || a.message || "")}</td>
            <td style="white-space:nowrap;">
              ${a.status === "open" ? `<button class="btn btn-secondary btn-sm" type="button" onclick="alertAction(${a.id}, 'acknowledge', ${!!a.is_demo})">Ack</button>` : ""}
              ${a.status !== "resolved" ? `<button class="btn btn-primary btn-sm" type="button" onclick="alertAction(${a.id}, 'resolve', ${!!a.is_demo})">Resolve</button>` : ""}
            </td>
          </tr>`).join("")
        : `<tr><td colspan="8"><div class="empty-state">No alerts match these filters.</div></td></tr>`;

      document.getElementById("alert-rules-body").innerHTML = rules.map((r) => `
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
        </tr>`).join("");

      document.getElementById("notif-channels-body").innerHTML = channels.length
        ? channels.map((c) => `
          <tr>
            <td><strong>${escapeHtml(c.name)}</strong></td>
            <td><span class="pill pill-info">${escapeHtml(c.channel_type)}</span></td>
            <td><code class="code-inline">${escapeHtml(c.target)}</code></td>
            <td>${escapeHtml(c.min_severity)}+</td>
            <td>${escapeHtml(c.last_status || "Untested")}</td>
            <td style="white-space:nowrap;">
              <button class="btn btn-secondary btn-sm" type="button" onclick="testChannel(${c.id})">Test</button>
              <button class="btn btn-danger btn-sm" type="button" onclick="deleteChannel(${c.id})">Delete</button>
            </td>
          </tr>`).join("")
        : `<tr><td colspan="6">No notification channels configured.</td></tr>`;
    } catch (err) {
      showBanner("page-banner", err.message, "error");
    }
  }

  window.alertAction = async (id, action, isDemo) => {
    try {
      const path = isDemo ? `/api/monitoring/demo/alerts/${id}/${action}` : `/api/monitoring/alert-history/${id}/${action}`;
      await apiRequest(path, { method: "POST" });
      showToast(`Alert ${action}d.`, "success");
      loadAlertCenter();
      loadOverview();
    } catch (err) {
      showToast(err.message, "error");
    }
  };

  window.toggleRule = async (id, is_enabled) => {
    try {
      await apiRequest(`/api/monitoring/alert-rules/${id}`, { method: "PUT", body: JSON.stringify({ is_enabled }) });
      showToast("Rule updated.", "success");
      loadAlertCenter();
    } catch (err) {
      showToast(err.message, "error");
    }
  };

  window.deleteRule = async (id) => {
    if (!confirm("Delete this alert rule?")) return;
    try {
      await apiRequest(`/api/monitoring/alert-rules/${id}`, { method: "DELETE" });
      showToast("Rule deleted.", "success");
      loadAlertCenter();
    } catch (err) {
      showToast(err.message, "error");
    }
  };

  window.testChannel = async (id) => {
    try {
      const res = await apiRequest(`/api/monitoring/notifications/${id}/test`, { method: "POST" });
      showToast(res.ok ? "Test sent." : `Failed: ${res.status}`, res.ok ? "success" : "warning");
      loadAlertCenter();
    } catch (err) {
      showToast(err.message, "error");
    }
  };

  window.deleteChannel = async (id) => {
    if (!confirm("Delete this notification channel?")) return;
    try {
      await apiRequest(`/api/monitoring/notifications/${id}`, { method: "DELETE" });
      showToast("Channel deleted.", "success");
      loadAlertCenter();
    } catch (err) {
      showToast(err.message, "error");
    }
  };

  async function setMode(nextMode) {
    currentMode = nextMode;
    localStorage.setItem("cg_mon_mode", nextMode);
    updateModeButtons();
    try {
      await apiRequest("/api/monitoring/mode", { method: "PUT", body: JSON.stringify({ mode: nextMode }) });
    } catch {
      // Keep local preference if API update fails
    }
    showToast(`Switched to ${nextMode.toUpperCase()} MODE`, nextMode === "demo" ? "warning" : "success");
    loadOverview();
    loadAlertCenter();
  }

  async function loadPreferencesIntoForm() {
    try {
      const p = await apiRequest("/api/monitoring/mode");
      document.getElementById("pref-mode").value = p.mode || currentMode;
      document.getElementById("pref-range").value = p.default_range || "1h";
      document.getElementById("pref-refresh").value = String(p.refresh_interval_sec ?? 15);
    } catch {}
  }

  function applyAutoRefresh() {
    if (refreshTimer) { clearInterval(refreshTimer); refreshTimer = null; }
    const sec = Number(document.getElementById("obs-autorefresh").value || 0);
    if (sec > 0) refreshTimer = setInterval(loadOverview, sec * 1000);
  }

  // Event wiring
  document.querySelectorAll(".obs-tab").forEach((b) => b.addEventListener("click", () => switchView(b.dataset.view)));
  document.getElementById("mode-live-btn").addEventListener("click", () => setMode("live"));
  document.getElementById("mode-demo-btn").addEventListener("click", () => setMode("demo"));
  document.getElementById("reset-demo-btn").addEventListener("click", async () => {
    try {
      await apiRequest("/api/monitoring/demo/reset", { method: "POST" });
      showToast("Demo data reset to fresh scenario.", "success");
      loadOverview();
      loadAlertCenter();
    } catch (err) {
      showToast(err.message, "error");
    }
  });
  document.getElementById("obs-range").addEventListener("change", (e) => {
    const isCustom = e.target.value === "custom";
    document.getElementById("custom-range-bar").classList.toggle("visible", isCustom);
    if (!isCustom) loadOverview();
  });
  document.getElementById("apply-custom-range").addEventListener("click", loadOverview);
  document.getElementById("obs-autorefresh").addEventListener("change", applyAutoRefresh);
  document.getElementById("obs-refresh-btn").addEventListener("click", () => { loadOverview(); loadAlertCenter(); });
  document.getElementById("obs-eval-btn").addEventListener("click", async () => {
    if (currentMode === "demo") {
      showToast("Alert rule evaluation runs on Live Mode metrics only.", "warning");
      return;
    }
    try {
      const res = await apiRequest("/api/monitoring/alert-rules/evaluate", { method: "POST" });
      showToast(`Evaluated rules: ${res.triggered_count} alert(s) triggered.`, res.triggered_count ? "warning" : "success");
      loadOverview();
      loadAlertCenter();
    } catch (err) {
      showToast(err.message, "error");
    }
  });
  document.getElementById("ah-status-filter").addEventListener("change", loadAlertCenter);
  document.getElementById("ah-sev-filter").addEventListener("change", loadAlertCenter);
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
      showToast("Alert rule created.", "success");
      loadAlertCenter();
    } catch (err) {
      showToast(err.message, "error");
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
      showToast("Notification channel saved.", "success");
      loadAlertCenter();
    } catch (err) {
      showToast(err.message, "error");
    }
  });
  document.getElementById("pref-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const mode = document.getElementById("pref-mode").value;
    const default_range = document.getElementById("pref-range").value;
    const refresh_interval_sec = Number(document.getElementById("pref-refresh").value);
    try {
      await apiRequest("/api/monitoring/mode", { method: "PUT", body: JSON.stringify({ mode, default_range, refresh_interval_sec }) });
      currentMode = mode;
      localStorage.setItem("cg_mon_mode", mode);
      document.getElementById("obs-range").value = default_range;
      document.getElementById("obs-autorefresh").value = String(refresh_interval_sec);
      updateModeButtons();
      applyAutoRefresh();
      showToast("Preferences saved.", "success");
      loadOverview();
    } catch (err) {
      showToast(err.message, "error");
    }
  });
  window.addEventListener("cg-theme-change", () => { if (lastOverview) renderCharts(lastOverview); });

  // Sync mode preference from server on first load
  apiRequest("/api/monitoring/mode")
    .then((p) => {
      if (p.mode === "demo" || p.mode === "live") {
        currentMode = p.mode;
        localStorage.setItem("cg_mon_mode", currentMode);
      }
      if (p.default_range) document.getElementById("obs-range").value = p.default_range;
      if (p.refresh_interval_sec !== undefined) document.getElementById("obs-autorefresh").value = String(p.refresh_interval_sec);
    })
    .catch(() => {})
    .finally(() => {
      updateModeButtons();
      switchView(getActiveView(), false);
      loadOverview();
      applyAutoRefresh();
    });
})();
