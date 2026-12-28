"""Strictly isolated DEMO MODE observability data generator.

- Never writes to or reads from production database tables.
- Every record is explicitly marked with `is_demo: True` and `data_mode: "demo"`.
- Supports deterministic reset via `reset_demo_state()`.
"""

from datetime import datetime, timedelta
import math
import threading
from typing import Any, Dict, List, Optional

_lock = threading.Lock()
_demo_seed_ts: datetime = datetime.utcnow()
_demo_alerts: List[Dict[str, Any]] = []


def _build_initial_demo_alerts(base_ts: datetime) -> List[Dict[str, Any]]:
    return [
        {
            "id": 9001,
            "dedup_key": "demo:cpu:critical",
            "category": "High CPU utilization",
            "title": "[DEMO] Critical CPU Spike on api-node-02",
            "severity": "CRITICAL",
            "source": "DEMO Prometheus",
            "description": "DEMO DATA: Host CPU reached 94.2% (threshold > 90%) during simulated traffic burst.",
            "status": "open",
            "occurrence_count": 3,
            "acknowledged_by": None,
            "resolved_by": None,
            "created_at": (base_ts - timedelta(minutes=18)).isoformat(),
            "last_seen_at": (base_ts - timedelta(minutes=2)).isoformat(),
            "acknowledged_at": None,
            "resolved_at": None,
            "is_demo": True,
        },
        {
            "id": 9002,
            "dedup_key": "demo:memory:high",
            "category": "High memory utilization",
            "title": "[DEMO] High Memory Usage (88.4%)",
            "severity": "HIGH",
            "source": "DEMO Node Exporter",
            "description": "DEMO DATA: RAM utilization remained above 85% for 12 minutes on worker-01.",
            "status": "open",
            "occurrence_count": 2,
            "acknowledged_by": None,
            "resolved_by": None,
            "created_at": (base_ts - timedelta(minutes=34)).isoformat(),
            "last_seen_at": (base_ts - timedelta(minutes=5)).isoformat(),
            "acknowledged_at": None,
            "resolved_at": None,
            "is_demo": True,
        },
        {
            "id": 9003,
            "dedup_key": "demo:auth:anomaly",
            "category": "Authentication anomalies",
            "title": "[DEMO] Repeated Failed Login Attempts",
            "severity": "HIGH",
            "source": "DEMO Auth Monitor",
            "description": "DEMO DATA: 7 failed login attempts detected from 203.0.113.42 in 10 minutes.",
            "status": "open",
            "occurrence_count": 7,
            "acknowledged_by": None,
            "resolved_by": None,
            "created_at": (base_ts - timedelta(minutes=14)).isoformat(),
            "last_seen_at": (base_ts - timedelta(minutes=3)).isoformat(),
            "acknowledged_at": None,
            "resolved_at": None,
            "is_demo": True,
        },
        {
            "id": 9004,
            "dedup_key": "demo:api:latency",
            "category": "High API latency",
            "title": "[DEMO] API P95 Latency Warning",
            "severity": "MEDIUM",
            "source": "DEMO FastAPI Telemetry",
            "description": "DEMO DATA: P95 latency on GET /api/findings rose to 612ms (threshold > 500ms).",
            "status": "acknowledged",
            "occurrence_count": 4,
            "acknowledged_by": "admin@cloudguard.io",
            "resolved_by": None,
            "created_at": (base_ts - timedelta(hours=1, minutes=20)).isoformat(),
            "last_seen_at": (base_ts - timedelta(minutes=45)).isoformat(),
            "acknowledged_at": (base_ts - timedelta(minutes=40)).isoformat(),
            "resolved_at": None,
            "is_demo": True,
        },
        {
            "id": 9005,
            "dedup_key": "demo:disk:low",
            "category": "Low disk space",
            "title": "[DEMO] Log Volume Disk Above 78%",
            "severity": "LOW",
            "source": "DEMO Node Exporter",
            "description": "DEMO DATA: /var/log partition crossed 78% utilization; rotation scheduled.",
            "status": "resolved",
            "occurrence_count": 1,
            "acknowledged_by": "analyst@cloudguard.io",
            "resolved_by": "admin@cloudguard.io",
            "created_at": (base_ts - timedelta(hours=6)).isoformat(),
            "last_seen_at": (base_ts - timedelta(hours=5, minutes=30)).isoformat(),
            "acknowledged_at": (base_ts - timedelta(hours=5, minutes=20)).isoformat(),
            "resolved_at": (base_ts - timedelta(hours=4, minutes=45)).isoformat(),
            "is_demo": True,
        },
        {
            "id": 9006,
            "dedup_key": "demo:es:restart",
            "category": "Elasticsearch unavailable",
            "title": "[DEMO] Brief Elasticsearch Shard Reallocation",
            "severity": "MEDIUM",
            "source": "DEMO ELK Health",
            "description": "DEMO DATA: Cluster entered yellow state during nightly snapshot, now green.",
            "status": "resolved",
            "occurrence_count": 1,
            "acknowledged_by": "admin@cloudguard.io",
            "resolved_by": "system",
            "created_at": (base_ts - timedelta(hours=14)).isoformat(),
            "last_seen_at": (base_ts - timedelta(hours=13, minutes=50)).isoformat(),
            "acknowledged_at": (base_ts - timedelta(hours=13, minutes=45)).isoformat(),
            "resolved_at": (base_ts - timedelta(hours=13, minutes=20)).isoformat(),
            "is_demo": True,
        },
    ]


def _ensure_demo_initialized() -> None:
    global _demo_alerts
    if not _demo_alerts:
        _demo_alerts = _build_initial_demo_alerts(_demo_seed_ts)


def reset_demo_state() -> Dict[str, Any]:
    global _demo_seed_ts, _demo_alerts
    with _lock:
        _demo_seed_ts = datetime.utcnow()
        _demo_alerts = _build_initial_demo_alerts(_demo_seed_ts)
    return {"reset": True, "timestamp": _demo_seed_ts.isoformat(), "is_demo": True}


def get_demo_alerts() -> List[Dict[str, Any]]:
    with _lock:
        _ensure_demo_initialized()
        return [dict(a) for a in _demo_alerts]


def update_demo_alert(alert_id: int, action: str, actor_email: str) -> Optional[Dict[str, Any]]:
    now = datetime.utcnow().isoformat()
    with _lock:
        _ensure_demo_initialized()
        for a in _demo_alerts:
            if a["id"] == alert_id:
                if action == "acknowledge":
                    a["status"] = "acknowledged"
                    a["acknowledged_by"] = actor_email
                    a["acknowledged_at"] = now
                elif action == "resolve":
                    a["status"] = "resolved"
                    a["resolved_by"] = actor_email
                    a["resolved_at"] = now
                    if not a["acknowledged_at"]:
                        a["acknowledged_by"] = actor_email
                        a["acknowledged_at"] = now
                return dict(a)
    return None


def _generate_timeseries(minutes: int, start_dt: Optional[datetime] = None, end_dt: Optional[datetime] = None) -> List[Dict[str, Any]]:
    now = end_dt or datetime.utcnow()
    begin = start_dt or (now - timedelta(minutes=minutes))
    span_sec = max(60.0, (now - begin).total_seconds())
    count = 36
    step = span_sec / max(count - 1, 1)

    points: List[Dict[str, Any]] = []
    for i in range(count):
        ts = begin + timedelta(seconds=step * i)
        phase = i / max(count - 1, 1)
        # Warning-level CPU peak near recent window, elevated RAM, API latency spike
        cpu = round(64.0 + 18.0 * math.sin(phase * math.pi * 2.2) + (11.0 if i > count - 7 else 0.0), 1)
        cpu = max(32.0, min(94.2, cpu))
        mem = round(79.0 + 7.5 * math.sin(phase * math.pi * 1.4 + 0.6) + (2.5 if i > count - 10 else 0.0), 1)
        mem = max(62.0, min(91.4, mem))
        disk = round(71.2 + phase * 3.8, 1)
        tx = round(142.0 + 68.0 * abs(math.sin(phase * math.pi * 3.1)), 1)
        rx = round(235.0 + 96.0 * abs(math.cos(phase * math.pi * 2.6)), 1)
        avg_lat = round(185.0 + 95.0 * abs(math.sin(phase * math.pi * 2.5)) + (165.0 if i in (count - 8, count - 7, count - 6) else 0.0), 1)
        p95_lat = round(avg_lat * 1.52, 1)
        p99_lat = round(avg_lat * 2.05, 1)
        rpm = round(118.0 + 44.0 * math.sin(phase * math.pi * 2.0) + (26.0 if i > count - 6 else 0.0), 1)
        req_total = int(1200 + i * 115)
        err_rate = round(1.8 + (3.4 if i in (count - 7, count - 6, count - 3) else 0.6 * abs(math.sin(i))), 2)
        err_cnt = int(round((err_rate / 100.0) * max(rpm, 10)))
        sec_events = int(1 + (4 if i in (count - 6, count - 5, count - 4) else (i % 3 == 0)))
        points.append(
            {
                "timestamp": ts.isoformat(),
                "cpu_usage_pct": cpu,
                "memory_usage_pct": mem,
                "disk_usage_pct": disk,
                "network_sent_kbps": tx,
                "network_recv_kbps": rx,
                "api_avg_latency_ms": avg_lat,
                "api_p95_latency_ms": p95_lat,
                "api_p99_latency_ms": p99_lat,
                "requests_per_minute": rpm,
                "request_count": req_total,
                "error_count": err_cnt,
                "error_rate_pct": err_rate,
                "security_events": sec_events,
                "is_demo": True,
            }
        )
    return points


def get_demo_logs(
    *,
    search: Optional[str] = None,
    severity: Optional[str] = None,
    category: Optional[str] = None,
    service: Optional[str] = None,
    minutes: Optional[int] = None,
    limit: int = 100,
    offset: int = 0,
) -> Dict[str, Any]:
    now = datetime.utcnow()
    raw = [
        (2, "CRITICAL", "infrastructure", "CPU_SATURATION", "node-exporter", "system", None, "/host/cpu", 503, 940.2, "DEMO DATA: Host api-node-02 CPU utilization exceeded 94%.", {"cpu_pct": 94.2, "host": "api-node-02"}),
        (3, "WARNING", "authentication", "LOGIN_FAILED", "cloudguard-api", "unknown-bot", "POST", "/api/auth/login", 401, 42.1, "DEMO DATA: Invalid credentials from 203.0.113.42 (attempt 7 of 7).", {"client_ip": "203.0.113.42", "attempt": 7}),
        (5, "ERROR", "api_error", "HTTP_502_UPSTREAM", "cloudguard-api", "analyst@cloudguard.io", "GET", "/api/monitoring/cloud/aws", 502, 1210.4, "DEMO DATA: Simulated upstream timeout during CloudWatch demo probe.", {"provider": "aws"}),
        (7, "WARNING", "infrastructure", "MEMORY_HIGH", "node-exporter", "system", None, "/host/memory", None, None, "DEMO DATA: Memory utilization at 88.4% on worker-01.", {"memory_pct": 88.4}),
        (9, "WARNING", "authorization", "RBAC_DENIED", "cloudguard-api", "analyst@cloudguard.io", "DELETE", "/api/users/1", 403, 18.6, "DEMO DATA: Analyst attempted admin-only user deletion (blocked by RBAC).", {"required_role": "admin"}),
        (11, "WARNING", "api_performance", "HIGH_LATENCY", "cloudguard-api", "admin@cloudguard.io", "GET", "/api/findings", 200, 612.8, "DEMO DATA: Response exceeded 500ms latency threshold.", {"p95_ms": 612.8}),
        (14, "INFO", "authentication", "LOGIN_SUCCESS", "cloudguard-api", "admin@cloudguard.io", "POST", "/api/auth/login", 200, 38.5, "DEMO DATA: Administrator authenticated successfully.", {"role": "admin"}),
        (18, "ERROR", "database", "DB_POOL_WAIT", "cloudguard-api", "system", None, "db://pool", None, 410.0, "DEMO DATA: Brief connection pool saturation recovered in 410ms.", {"pool_size": 10}),
        (24, "INFO", "security", "ZERO_TRUST_DENY", "zero-trust-engine", "contractor@example.com", "WRITE", "s3://prod-finance", 403, 12.4, "DEMO DATA: Denied unverified non-MFA write to confidential storage.", {"policy": "ZT-MFA-Enforcement"}),
        (31, "INFO", "security", "SCAN_COMPLETED", "scanner", "analyst@cloudguard.io", "POST", "/api/scans", 200, 142.3, "DEMO DATA: AWS demo configuration scan finished with 6 findings.", {"findings": 6}),
        (45, "WARNING", "elk", "ES_YELLOW_CLUSTER", "elasticsearch", "system", "GET", "/_cluster/health", 200, 29.0, "DEMO DATA: Elasticsearch briefly reported yellow during shard move.", {"cluster": "cloudguard-elk"}),
        (65, "DEBUG", "application", "PROM_SCRAPE_OK", "prometheus", "scraper", "GET", "/metrics", 200, 6.2, "DEMO DATA: Scraped 48 metric families cleanly.", {"samples": 48}),
        (110, "INFO", "server", "SERVER_STARTED", "cloudguard-api", "system", None, "/startup", None, None, "DEMO DATA: CloudGuard observability engine initialized (Demo Mode).", {"mode": "demo"}),
    ]

    items: List[Dict[str, Any]] = []
    for idx, (mins_ago, sev, cat, ev, svc, user, method, path, status, lat, msg, details) in enumerate(raw):
        ts = now - timedelta(minutes=mins_ago)
        if minutes and mins_ago > minutes:
            continue
        item = {
            "id": f"demo-{idx + 1}",
            "request_id": f"req-demo-{1000 + idx}",
            "timestamp": ts.isoformat(),
            "category": cat,
            "event_type": ev,
            "service": svc,
            "user": user,
            "resource": path,
            "method": method,
            "status_code": status,
            "decision": str(status) if status else "-",
            "latency_ms": lat,
            "severity": sev,
            "description": msg,
            "source": "demo_data",
            "is_demo": True,
            "details": {**details, "data_mode": "DEMO DATA"},
        }
        if severity and item["severity"].upper() != severity.strip().upper():
            continue
        if category and item["category"].lower() != category.strip().lower():
            continue
        if service and item["service"].lower() != service.strip().lower():
            continue
        if search:
            q = search.strip().lower()
            hay = f"{item['event_type']} {item['user']} {item['resource']} {item['description']} {item['service']} {item['category']} {item['request_id']}".lower()
            if q not in hay:
                continue
        items.append(item)

    total = len(items)
    return {
        "data_source": "demo_data",
        "data_mode": "demo",
        "is_demo": True,
        "elk_connected": False,
        "total": total,
        "items": items[offset : offset + limit],
    }


def get_demo_overview(range_label: str = "1h", minutes: int = 60, start_dt: Optional[datetime] = None, end_dt: Optional[datetime] = None) -> Dict[str, Any]:
    points = _generate_timeseries(minutes, start_dt, end_dt)
    latest = points[-1]
    alerts = get_demo_alerts()
    open_alerts = [a for a in alerts if a["status"] != "resolved"]
    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for a in open_alerts:
        sev_counts[a["severity"]] = sev_counts.get(a["severity"], 0) + 1

    services = [
        {"name": "Frontend", "category": "Core", "status": "healthy", "latency_ms": 14.2, "detail": "DEMO DATA: Static SaaS UI responding normally.", "is_demo": True},
        {"name": "Backend API", "category": "Core", "status": "degraded", "latency_ms": latest["api_avg_latency_ms"], "detail": "DEMO DATA: Elevated latency warning on /api/findings.", "is_demo": True},
        {"name": "Database", "category": "Core", "status": "healthy", "latency_ms": 4.8, "detail": "DEMO DATA: Connection pool active (4/10 in use).", "is_demo": True},
        {"name": "Prometheus", "category": "Metrics", "status": "healthy", "latency_ms": 11.5, "detail": "DEMO DATA: Simulated scrape interval 15s (not live Prometheus).", "is_demo": True},
        {"name": "Grafana", "category": "Dashboards", "status": "healthy", "latency_ms": 22.0, "detail": "DEMO DATA: 4 dashboard previews available (not live Grafana).", "is_demo": True},
        {"name": "Elasticsearch", "category": "ELK Stack", "status": "healthy", "latency_ms": 19.4, "detail": "DEMO DATA: Simulated cluster health green.", "is_demo": True},
        {"name": "Logstash", "category": "ELK Stack", "status": "healthy", "latency_ms": 8.2, "detail": "DEMO DATA: Simulated JSON ingestion pipeline active.", "is_demo": True},
        {"name": "Kibana", "category": "ELK Stack", "status": "healthy", "latency_ms": 28.0, "detail": "DEMO DATA: Simulated log explorer available.", "is_demo": True},
        {"name": "AWS CloudWatch", "category": "Cloud (DEMO)", "status": "not_connected", "latency_ms": None, "detail": "DEMO MODE: Sample cloud data is NEVER presented as real AWS infrastructure.", "is_demo": True},
        {"name": "Azure Monitor", "category": "Cloud (DEMO)", "status": "not_connected", "latency_ms": None, "detail": "DEMO MODE: Sample cloud data is NEVER presented as real Azure infrastructure.", "is_demo": True},
        {"name": "Google Cloud Monitoring", "category": "Cloud (DEMO)", "status": "not_connected", "latency_ms": None, "detail": "DEMO MODE: Sample cloud data is NEVER presented as real GCP infrastructure.", "is_demo": True},
    ]

    logs_payload = get_demo_logs(minutes=max(minutes, 120), limit=10)

    return {
        "data_mode": "demo",
        "is_demo": True,
        "banner": "DEMO MODE — Displaying realistic simulated metrics, logs, and alerts. Switch to Live Mode for actual connected infrastructure.",
        "overall_health": "degraded",
        "active_services_count": sum(1 for s in services if s["status"] == "healthy"),
        "total_services_count": len(services),
        "services": services,
        "server": {
            "hostname": "demo-api-node-02",
            "os": "Linux 6.6 (DEMO)",
            "python_version": "3.12 (DEMO)",
            "pid": 1024,
            "uptime_seconds": 418520,
            "psutil_available": True,
            "cpu_usage_pct": latest["cpu_usage_pct"],
            "memory_usage_pct": latest["memory_usage_pct"],
            "memory_used_gb": 14.1,
            "memory_total_gb": 16.0,
            "disk_usage_pct": latest["disk_usage_pct"],
            "disk_used_gb": 74.8,
            "disk_total_gb": 100.0,
            "network_bytes_sent": 4_820_112_384,
            "network_bytes_recv": 9_140_221_952,
            "network_sent_kbps": latest["network_sent_kbps"],
            "network_recv_kbps": latest["network_recv_kbps"],
            "is_demo": True,
        },
        "api": {
            "total_requests": latest["request_count"],
            "error_count": 148,
            "server_error_count": 29,
            "unauthorized_count": 19,
            "error_rate_pct": latest["error_rate_pct"],
            "server_error_rate_pct": 0.56,
            "in_flight_requests": 14,
            "active_connections": 14,
            "requests_per_minute": latest["requests_per_minute"],
            "avg_response_time_ms": latest["api_avg_latency_ms"],
            "p95_response_time_ms": latest["api_p95_latency_ms"],
            "p99_response_time_ms": latest["api_p99_latency_ms"],
            "status_breakdown": {"200": 4890, "201": 118, "401": 19, "403": 9, "404": 14, "500": 18, "502": 11},
            "status_classes": {"2xx": 5008, "4xx": 42, "5xx": 29},
            "top_endpoints": [
                {"endpoint": "GET /api/dashboard/summary", "requests": 1640, "errors": 4, "avg_ms": 48.2, "max_ms": 142.0},
                {"endpoint": "GET /api/findings", "requests": 920, "errors": 12, "avg_ms": 384.5, "max_ms": 612.8},
                {"endpoint": "POST /api/auth/login", "requests": 610, "errors": 19, "avg_ms": 41.0, "max_ms": 96.4},
                {"endpoint": "GET /api/monitoring/overview", "requests": 580, "errors": 2, "avg_ms": 74.1, "max_ms": 188.2},
                {"endpoint": "POST /api/zero-trust/evaluate", "requests": 440, "errors": 7, "avg_ms": 23.4, "max_ms": 61.9},
            ],
            "auth_events": {"login_success": 591, "login_failed": 19, "logout": 84},
            "is_demo": True,
        },
        "db": {
            "active_alerts": len(open_alerts),
            "alerts_by_severity": sev_counts,
            "total_scans": 24,
            "total_policy_evaluations": 440,
            "is_demo": True,
        },
        "integrations": {
            "prometheus": {"configured": False, "connected": False, "status": "demo", "detail": "DEMO DATA: Simulated Prometheus metrics active.", "is_demo": True},
            "grafana": {"configured": False, "connected": False, "status": "demo", "detail": "DEMO DATA: Live Grafana embed disabled in Demo Mode.", "is_demo": True},
            "elk": {
                "elasticsearch": {"status": "demo", "connected": False, "detail": "DEMO DATA: Simulated logs."},
                "logstash": {"status": "demo", "connected": False, "detail": "DEMO DATA: Simulated pipeline."},
                "kibana": {"status": "demo", "connected": False, "detail": "DEMO DATA: Simulated explorer."},
            },
            "cloud": {
                "connected_count": 0,
                "total_providers": 3,
                "providers": [
                    {"provider": "aws", "name": "AWS CloudWatch", "status": "not_connected", "connected": False, "sdk_installed": False, "configured": False, "required_env": ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_DEFAULT_REGION"], "metrics": [], "detail": "DEMO MODE: Sample cloud metrics are intentionally NOT presented as real AWS infrastructure.", "is_demo": True},
                    {"provider": "azure", "name": "Azure Monitor", "status": "not_connected", "connected": False, "sdk_installed": False, "configured": False, "required_env": ["AZURE_TENANT_ID", "AZURE_CLIENT_ID", "AZURE_CLIENT_SECRET", "AZURE_SUBSCRIPTION_ID"], "metrics": [], "detail": "DEMO MODE: Sample cloud metrics are intentionally NOT presented as real Azure infrastructure.", "is_demo": True},
                    {"provider": "gcp", "name": "Google Cloud Monitoring", "status": "not_connected", "connected": False, "sdk_installed": False, "configured": False, "required_env": ["GOOGLE_APPLICATION_CREDENTIALS", "GCP_PROJECT_ID"], "metrics": [], "detail": "DEMO MODE: Sample cloud metrics are intentionally NOT presented as real GCP infrastructure.", "is_demo": True},
                ],
            },
        },
        "timeseries": {
            "source": "demo_data",
            "is_demo": True,
            "range": range_label,
            "minutes": minutes,
            "points": points,
        },
        "open_alerts": open_alerts,
        "recent_logs": logs_payload["items"],
        "logs_source": "demo_data",
    }
