# CloudGuard — Zero Trust Cloud Security & Observability Platform

Full-stack web application built with **HTML5, CSS3, Vanilla JavaScript, Chart.js** (frontend), **Python FastAPI + SQLAlchemy + SQLite/PostgreSQL** (backend), and an integrated enterprise observability stack featuring **Prometheus, Grafana, ELK Stack (Elasticsearch, Logstash, Kibana),** and **Multi-Cloud Monitoring** (AWS CloudWatch, Azure Monitor, Google Cloud Monitoring).

## Project Structure

```text
finalproject/
├── docker-compose.yml              # Full stack: Backend, Prometheus, Node Exporter, Grafana, Elasticsearch, Logstash, Kibana
├── .env.example                    # Docker Compose environment template
├── backend/
│   ├── Dockerfile
│   ├── main.py                     # FastAPI app, observability middleware, background metric sampler & alert evaluator
│   ├── database.py
│   ├── models.py                   # Includes MetricSnapshot, SystemLog, AlertRule, NotificationChannel
│   ├── schemas.py
│   ├── auth.py                     # Strict JWT Bearer authentication & RBAC
│   ├── requirements.txt            # Core backend + prometheus-client + psutil + httpx
│   ├── requirements-cloud.txt      # Optional AWS/Azure/GCP monitoring SDKs
│   ├── .env.example                # Backend environment template
│   ├── observability/
│   │   ├── metrics.py              # Prometheus registry, psutil/disk/network metrics, HTTP telemetry, snapshots
│   │   ├── prometheus_client_api.py# Live Prometheus HTTP API & Grafana health probes
│   │   ├── elk_logger.py           # Structured JSON logger, async Logstash/ES shipper, ES query + SQLite fallback
│   │   ├── cloud_monitoring.py     # Real AWS CloudWatch, Azure Monitor, GCP Monitoring checks (zero fake metrics)
│   │   └── alerting.py             # Threshold evaluator & Webhook / Slack / SMTP notification dispatcher
│   ├── routes/
│   │   ├── auth_routes.py          # Login (username or email), logout, register, /me
│   │   ├── observability_routes.py # /metrics, /api/monitoring/*, /api/logs/summary, /api/logs/export
│   │   ├── ops_routes.py           # Alerts, optimization, health, metrics, logs, reports, users
│   │   ├── dashboard_routes.py
│   │   ├── provider_routes.py
│   │   ├── scanner_routes.py
│   │   └── policy_routes.py
│   ├── scanner/
│   ├── policies/
│   ├── reports/
│   └── services/
├── monitoring/
│   ├── prometheus/
│   │   ├── prometheus.yml          # Scrapes cloudguard-api (/metrics), prometheus, node-exporter
│   │   └── alert_rules.yml         # CPU, RAM, disk, backend down, API error rate, latency, failed login rules
│   ├── grafana/
│   │   ├── provisioning/
│   │   │   ├── datasources/datasources.yml
│   │   │   └── dashboards/dashboards.yml
│   │   └── dashboards/cloudguard-observability.json
│   ├── elasticsearch/config/elasticsearch.yml
│   ├── logstash/config/logstash.yml
│   ├── logstash/pipeline/logstash.conf
│   └── kibana/config/kibana.yml
└── frontend/
    ├── index.html                  # Redirects to login.html or dashboard.html
    ├── login.html                  # Admin Login (supports username or email)
    ├── dashboard.html              # Existing Zero Trust Security Dashboard
    ├── monitoring.html             # Centralized Observability Hub (Overview, Grafana, Cloud, Alerts)
    ├── logs.html                   # ELK Stack Log Management UI (search, category/severity/time filters, JSON, CSV export)
    ├── providers.html / scanner.html / findings.html / policies.html / optimization.html / reports.html / users.html
    ├── serve.mjs
    ├── css/styles.css
    └── js/
        ├── api.js
        ├── layout.js
        └── monitoring.js
```

## Quick Start (Local Development)

### 1. Backend (Python 3.10+)
```powershell
cd d:\finalyearproject\finalproject\backend
python -m venv .venv
.\.venv\Scripts\activate
pip install -r requirements.txt
# Optional — only if connecting real cloud monitoring credentials:
# pip install -r requirements-cloud.txt
copy .env.example .env
uvicorn main:app --reload --host 127.0.0.1 --port 8001
```
- API Docs: `http://127.0.0.1:8001/docs`
- Prometheus Scrape Endpoint: `http://127.0.0.1:8001/metrics`
- Health Check: `http://127.0.0.1:8001/api/monitoring/health`

### 2. Frontend (HTML5 / CSS3 / Vanilla JS)
```powershell
cd d:\finalyearproject\finalproject\frontend
node serve.mjs
```
- Login URL: `http://localhost:5600/login.html`
- Centralized Observability Hub: `http://localhost:5600/monitoring.html`
- ELK Log Management: `http://localhost:5600/logs.html`

> If your backend runs on port `8000` instead of `8001`, expand **API Server Settings** on `login.html` and save `http://127.0.0.1:8000`.

### Seeded Demo Accounts
- **Admin:** `admin` (or `admin@cloudguard.io`) / `admin123`
- **Analyst:** `analyst` (or `analyst@cloudguard.io`) / `analyst123`

## Full Observability Stack via Docker Compose

Launch **Backend + Prometheus + Node Exporter + Grafana + Elasticsearch + Logstash + Kibana**:

```powershell
cd d:\finalyearproject\finalproject
copy .env.example .env
# Edit .env and set strong JWT_SECRET_KEY and GRAFANA_ADMIN_PASSWORD
docker compose up -d --build
```

| Service | Default URL | Notes |
| --- | --- | --- |
| CloudGuard Backend | `http://127.0.0.1:8001` | Exposes `/metrics` and REST API |
| Prometheus | `http://127.0.0.1:9090` | Scrapes backend & node-exporter, loads `alert_rules.yml` |
| Node Exporter | `http://127.0.0.1:9100` | Host OS metrics for Prometheus |
| Grafana | `http://127.0.0.1:3000` | Auto-provisioned `CloudGuard Observability` dashboard |
| Elasticsearch | `http://127.0.0.1:9200` | Single-node dev store (`cloudguard-logs-*`) |
| Logstash | `http://127.0.0.1:5000` / TCP `5044` | JSON ingestion pipeline |
| Kibana | `http://127.0.0.1:5601` | Log visualization & discovery |

> **Security Note:** `monitoring/elasticsearch/config/elasticsearch.yml` disables `xpack.security` for local single-node development. Enable TLS and authentication before deploying to production, and set `METRICS_SCRAPE_TOKEN` if exposing `/metrics` outside a private network.

## Cloud Monitoring Setup (Real Credentials Only)

Cloud Monitoring never emits fake metrics or falsely reports `connected`. Set real credentials in `.env`, install `backend/requirements-cloud.txt`, and restart the backend:

- **AWS CloudWatch:** `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_DEFAULT_REGION`
- **Azure Monitor:** `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET`, `AZURE_SUBSCRIPTION_ID`
- **Google Cloud Monitoring:** `GCP_PROJECT_ID`, `GOOGLE_APPLICATION_CREDENTIALS` (path to valid service account JSON)

## Alerting & Notifications

- Default threshold rules are seeded automatically (CPU > 85% / 95%, RAM > 85%, Disk > 90%, API error rate > 5%, avg API latency > 500ms, repeated failed logins >= 5 in 15m).
- Admins can add, pause/enable, delete, and manually evaluate rules in **Observability Hub → Alerts & Notifications**.
- Configure **Webhook**, **Slack Incoming Webhook**, or **SMTP Email** channels in the UI or via `ALERT_WEBHOOK_URL`, `SLACK_WEBHOOK_URL`, and `SMTP_*` environment variables.

## Key Observability Endpoints

- `GET /metrics` — Prometheus exposition format (CPU, RAM, disk, network, uptime, requests, errors, latency, auth events, alerts)
- `GET /api/monitoring/overview?range=5m|1h|24h|7d` — Centralized health, services, KPIs, time series, open alerts, recent logs
- `GET /api/monitoring/timeseries?range=5m|1h|24h|7d` — Queries live Prometheus when connected, otherwise persisted SQLite `metric_snapshots`
- `GET /api/monitoring/integrations` — Live status probes for Prometheus, Grafana, Elasticsearch, Logstash, Kibana, and Cloud Monitoring
- `GET /api/monitoring/cloud` / `GET /api/monitoring/cloud/{aws|azure|gcp}` — Cloud monitoring status & live metrics
- `GET/POST/PUT/DELETE /api/monitoring/alert-rules` & `POST /api/monitoring/alert-rules/evaluate`
- `GET/POST/PUT/DELETE /api/monitoring/notifications` & `POST /api/monitoring/notifications/{id}/test`
- `GET /api/logs` — Supports `search`, `severity`, `category`, `minutes`, `limit`, `offset`
- `GET /api/logs/summary?range=5m|1h|24h|7d` & `GET /api/logs/export` (CSV)

## Graceful Fallback Behavior

When external services (Prometheus, Grafana, Elasticsearch, Logstash, Kibana, or Cloud Monitoring) are not configured or unreachable, the UI accurately displays `not configured` / `unreachable` and uses real local FastAPI, `psutil`, disk, and SQLite telemetry/logs. No dummy cloud or Prometheus metrics are fabricated.
