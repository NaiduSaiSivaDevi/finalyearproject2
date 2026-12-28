# CloudGuard — Zero Trust Security & Enterprise Cloud Observability Platform

Full-stack platform combining **Zero Trust cloud access security** with **enterprise monitoring & observability**: **Prometheus, Grafana (4 auto-provisioned dashboards), ELK Stack (Elasticsearch, Logstash, Kibana), Multi-Cloud Monitoring (AWS CloudWatch, Azure Monitor, Google Cloud Monitoring), Alert Center with deduplication, and an isolated Demo Mode**.

## Architecture Overview

```text
Browser (Static SaaS UI in frontend/)
  ├── Overview & Security Ops (dashboard, providers, scanner, findings, policies, optimization, reports, users)
  ├── Monitoring & Observability (monitoring.html?view=overview|infrastructure|metrics|grafana|cloud|alerts|health|settings)
  └── Log Explorer (logs.html)
          │  (same-origin /api/* on Vercel & vercel dev; http://127.0.0.1:8001 locally)
          ▼
FastAPI Backend (backend/main.py)
  ├── Pure-ASGI ObservabilityMiddleware (X-Request-ID, Prometheus counters/histograms, 401/403/5xx logging)
  ├── Auth & RBAC (JWT Bearer, Admin & Analyst roles)
  ├── backend/observability/
  │   ├── metrics.py               # CPU, RAM, disk, network, uptime, Avg/P95/P99 latency, 2xx/4xx/5xx, /metrics
  │   ├── prometheus_client_api.py # Live Prometheus HTTP API & Grafana health probes
  │   ├── elk_logger.py            # Secret-redacted JSON logger, async Logstash/ES shipper, ES query + SQLite fallback
  │   ├── cloud_monitoring.py      # Real AWS CloudWatch, Azure Monitor, GCP Monitoring (zero fake metrics)
  │   ├── alerting.py              # Alert threshold evaluator, deduplication, Webhook/Slack/SMTP dispatcher
  │   ├── secrets.py               # Fernet encryption for stored credentials & log secret redaction
  │   └── demo_data.py             # Strictly isolated DEMO MODE generator (never mixed with Live Mode/DB)
  └── Database (SQLite locally, PostgreSQL/Supabase in production)

External / Self-Hosted Monitoring Stack (docker-compose.monitoring.yml — separate from Vercel)
  ├── Prometheus (:9090) + Node Exporter (:9100)
  ├── Grafana (:3000) — 4 provisioned dashboards + Prometheus & Elasticsearch datasources
  └── ELK Stack — Elasticsearch (:9200), Logstash (:5000 / TCP :5044), Kibana (:5601)
```

## Installation (Local Development)

### 1. Backend
```powershell
cd d:\finalyearproject\finalproject\backend
python -m venv .venv
.\.venv\Scripts\activate
pip install -r requirements.txt
# Optional — only if connecting real cloud accounts:
# pip install -r requirements-cloud.txt
copy .env.example .env
uvicorn main:app --reload --host 127.0.0.1 --port 8001
```
- API Docs: `http://127.0.0.1:8001/docs`
- Prometheus Scrape Endpoint: `http://127.0.0.1:8001/metrics`
- Health Endpoint: `http://127.0.0.1:8001/api/monitoring/health`

### 2. Frontend
```powershell
cd d:\finalyearproject\finalproject\frontend
node serve.mjs
```
- Login: `http://localhost:5600/login.html`
- Monitoring & Observability: `http://localhost:5600/monitoring.html`
- Log Explorer: `http://localhost:5600/logs.html`

### Demo Login Accounts (RBAC)
- **Administrator:** `admin` (or `admin@cloudguard.io`) / `admin123` (full config & user management)
- **Security Analyst:** `analyst` (or `analyst@cloudguard.io`) / `analyst123` (view & investigate monitoring/logs/alerts)

## Docker Compose Setup (Monitoring Stack)

Keep Docker monitoring services **separate from Vercel serverless hosting**. Run them on your local machine, VM, or cloud server:

```powershell
cd d:\finalyearproject\finalproject
copy .env.example .env
# Edit .env and set strong JWT_SECRET_KEY, GRAFANA_ADMIN_PASSWORD, and CREDENTIALS_ENCRYPTION_KEY
docker compose -f docker-compose.monitoring.yml up -d
```

All admin ports in `docker-compose.monitoring.yml` bind to `127.0.0.1` by default so Prometheus (`9090`), Node Exporter (`9100`), Elasticsearch (`9200`), Logstash (`5000`/`5044`), Kibana (`5601`), and Grafana (`3000`) are never exposed publicly without a reverse proxy/auth layer.

- Full app + monitoring compose file also exists at `docker-compose.yml` (`docker compose up -d --build`).

## Prometheus Configuration
- Config: `monitoring/prometheus/prometheus.yml` (15s global / 10s backend scrape interval; retention via `PROMETHEUS_RETENTION`, default `15d`).
- Alert rules: `monitoring/prometheus/alert_rules.yml`.
- Metrics collected: CPU, RAM, disk, network RX/TX KB/s, uptime, HTTP request count, Avg/P95/P99 latency histogram, `2xx`/`4xx`/`5xx`, `401`/`403` unauthorized counter, active in-flight connections, auth events, active alerts.
- Set `METRICS_SCRAPE_TOKEN` to protect `GET /metrics` with Bearer authentication.

## Grafana Dashboards (Auto-Provisioned)
Provisioning files: `monitoring/grafana/provisioning/datasources/datasources.yml` & `dashboards/dashboards.yml`.

4 dedicated dashboards in `monitoring/grafana/dashboards/`:
1. **Infrastructure Overview** (`infrastructure-overview.json`) — CPU, RAM, disk gauges/timeseries, network upload/download, uptime.
2. **API Performance** (`api-performance.json`) — request count, Avg/P95/P99 latency, HTTP 2xx/4xx/5xx rate, top endpoints.
3. **Security Monitoring** (`security-monitoring.json`) — failed auth, successful logins, 401/403 unauthorized requests, ES security logs.
4. **Service Health** (`service-health.json`) — backend, Prometheus, node-exporter availability, in-flight requests.
(Plus combined `cloudguard-observability.json`.)

Time filters supported: `5m`, `15m`, `1h`, `24h`, `7d`, and custom ranges. Both dark and light themes are supported in the CloudGuard UI.

## ELK Stack Setup
- `monitoring/elasticsearch/config/elasticsearch.yml` (single-node dev config — enable TLS & auth before production exposure!).
- `monitoring/logstash/config/logstash.yml` & `pipeline/logstash.conf` (HTTP `:5000` & TCP `:5044` JSON pipelines writing `cloudguard-logs-%{+YYYY.MM.dd}`).
- `monitoring/kibana/config/kibana.yml` (`http://127.0.0.1:5601`).
- Every log carries `timestamp`, `request_id`, `level` (`CRITICAL`, `ERROR`, `WARNING`, `INFO`, `DEBUG`), `service`, `category`, `message`, and redacted `details`. Passwords, Bearer tokens, API keys, and secrets are automatically scrubbed.

## Cloud Monitoring Integrations
Configure in **Cloud Integrations** (Admin only; encrypted at rest with Fernet via `CREDENTIALS_ENCRYPTION_KEY`) or via environment variables (`backend/requirements-cloud.txt` required):
- **AWS CloudWatch:** `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_DEFAULT_REGION`
- **Azure Monitor:** `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET`, `AZURE_SUBSCRIPTION_ID`
- **Google Cloud Monitoring:** `GCP_PROJECT_ID`, `GOOGLE_APPLICATION_CREDENTIALS` (or encrypted service account JSON via UI)

When unconfigured or unreachable, providers honestly report **Not Connected** — dummy cloud metrics are never fabricated.

## Demo Mode vs Live Mode
- Switch cleanly between **Demo Mode** and **Live Mode** in the Monitoring & Log Explorer toolbars (or under **Settings**).
- **Demo Mode** uses `backend/observability/demo_data.py` (strictly isolated in memory; never touches production DB tables; every item is tagged `DEMO DATA`; cloud providers remain explicitly `Not Connected`).
- Includes realistic warning CPU, high RAM, API latency spike, failed login attempts, critical active alert, and resolved alerts.
- Click **Reset Demo Data** anytime to regenerate fresh timestamps and alert states.

## Environment Variables
| Variable | Purpose |
| --- | --- |
| `DATABASE_URL` | PostgreSQL/Supabase URI (production) or SQLite (local default) |
| `JWT_SECRET_KEY` | Strong secret for signing JWT tokens |
| `CREDENTIALS_ENCRYPTION_KEY` | Fernet key or passphrase for encrypting stored integration credentials |
| `SEED_ADMIN_PASSWORD` / `SEED_ANALYST_PASSWORD` | Optional overrides for initial seeded demo accounts |
| `PROMETHEUS_URL` / `GRAFANA_URL` | External Prometheus & Grafana URLs |
| `METRICS_SCRAPE_TOKEN` | Optional Bearer token guarding `/metrics` |
| `PROMETHEUS_RETENTION` | Retention time passed to Prometheus container (`15d`) |
| `ELASTICSEARCH_URL` / `LOGSTASH_URL` / `KIBANA_URL` | External ELK URLs |
| `ELASTICSEARCH_INDEX` / `ELASTICSEARCH_USERNAME` / `ELASTICSEARCH_PASSWORD` | ES index prefix and optional basic auth |
| `ALERT_WEBHOOK_URL` / `SLACK_WEBHOOK_URL` / `SMTP_*` | Optional alert notification endpoints |

## Production Deployment (Vercel + External Monitoring)
- `vercel.json` deploys **Vercel Services**: `frontend` (`root: "frontend"`) and `backend` (`root: "backend"`, `framework: "fastapi"`).
- Do **not** deploy Prometheus/Grafana/ELK containers onto Vercel serverless. Host `docker-compose.monitoring.yml` on a dedicated VM/cloud server and set `PROMETHEUS_URL`, `GRAFANA_URL`, `ELASTICSEARCH_URL`, `LOGSTASH_URL`, and `KIBANA_URL` in Vercel Environment Variables.
- Set `DATABASE_URL` (PostgreSQL/Supabase pooler URI), `JWT_SECRET_KEY`, and `CREDENTIALS_ENCRYPTION_KEY` in **Vercel Project Settings → Environment Variables**.

## Database Tables Added (Non-Destructive)
Existing tables are preserved untouched. New tables created safely via `create_all` (+ safe `ALTER TABLE` check adding `system_logs.request_id`):
- `metric_snapshots`
- `system_logs`
- `alert_rules`
- `alert_history` (with `dedup_key`, `occurrence_count`, `status`, `acknowledged_by`, `resolved_by`)
- `notification_channels`
- `monitoring_integrations` (stores encrypted credentials)
- `service_status`
- `monitoring_preferences`

## Troubleshooting
- **Login returns HTTP 500 on Vercel:** Open `https://<your-domain>/api/monitoring/health` to confirm `"database"` mode (`postgresql_configured` or `sqlite_ephemeral_tmp`) and check Vercel → Deployments → Logs for any invalid `DATABASE_URL` or import error.
- **Monitoring shows `Not Connected`:** Expected in Live Mode when `PROMETHEUS_URL` / `GRAFANA_URL` / `ELASTICSEARCH_URL` or cloud credentials are unset or unreachable. Toggle **Demo Mode** to preview the populated UI without external credentials.
- **Grafana embed blank:** Verify `GRAFANA_URL` is reachable over HTTPS from the user's browser and `GF_SECURITY_ALLOW_EMBEDDING=true` is enabled.
- **Missing CPU/RAM in Live Mode:** Ensure `psutil` is installed in the backend runtime.
