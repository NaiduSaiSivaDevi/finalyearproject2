"""Optional HTTP client for live Prometheus & Grafana integration checks and queries."""

import json
import os
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional

ALLOWED_PROMQL_METRICS = {
    "cpu": "cloudguard_system_cpu_usage_percent",
    "memory": "cloudguard_system_memory_usage_percent",
    "disk": "cloudguard_system_disk_usage_percent",
    "net_sent_kbps": "cloudguard_system_network_sent_kbps",
    "net_recv_kbps": "cloudguard_system_network_recv_kbps",
    "uptime": "cloudguard_server_uptime_seconds",
    "requests_rate": "sum(rate(cloudguard_http_requests_total[5m])) * 60",
    "error_rate": "(sum(rate(cloudguard_http_errors_total[5m])) / clamp_min(sum(rate(cloudguard_http_requests_total[5m])), 0.0001)) * 100",
    "avg_latency_ms": "(sum(rate(cloudguard_http_request_duration_seconds_sum[5m])) / clamp_min(sum(rate(cloudguard_http_request_duration_seconds_count[5m])), 0.0001)) * 1000",
}


def _http_get_json(url: str, timeout: float = 2.0) -> Optional[Dict[str, Any]]:
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def get_prometheus_url() -> str:
    return (os.getenv("PROMETHEUS_URL") or "").strip().rstrip("/")


def get_grafana_url() -> str:
    return (os.getenv("GRAFANA_URL") or "").strip().rstrip("/")


def check_prometheus_status() -> Dict[str, Any]:
    url = get_prometheus_url()
    if not url:
        return {
            "configured": False,
            "connected": False,
            "status": "not_configured",
            "url": None,
            "detail": "PROMETHEUS_URL not set. Exposing /metrics endpoint and using local real-time telemetry.",
        }
    try:
        data = _http_get_json(f"{url}/api/v1/status/runtimeinfo", timeout=2.0)
        return {
            "configured": True,
            "connected": data is not None and data.get("status") == "success",
            "status": "connected" if (data and data.get("status") == "success") else "error",
            "url": url,
            "detail": "Prometheus HTTP API reachable.",
        }
    except Exception as exc:
        return {
            "configured": True,
            "connected": False,
            "status": "unreachable",
            "url": url,
            "detail": f"Configured Prometheus server unreachable: {exc}",
        }


def check_grafana_status() -> Dict[str, Any]:
    url = get_grafana_url()
    if not url:
        return {
            "configured": False,
            "connected": False,
            "status": "not_configured",
            "url": None,
            "dashboard_url": None,
            "detail": "GRAFANA_URL not set. Provisioned Grafana dashboard JSON is ready in monitoring/grafana/.",
        }
    try:
        data = _http_get_json(f"{url}/api/health", timeout=2.0)
        healthy = bool(data and data.get("database") == "ok")
        return {
            "configured": True,
            "connected": healthy,
            "status": "connected" if healthy else "degraded",
            "url": url,
            "dashboard_url": f"{url}/d/cloudguard-observability/cloudguard-observability",
            "version": data.get("version") if data else None,
            "detail": "Grafana API healthy." if healthy else "Grafana reachable but database not ok.",
        }
    except Exception as exc:
        return {
            "configured": True,
            "connected": False,
            "status": "unreachable",
            "url": url,
            "dashboard_url": f"{url}/d/cloudguard-observability/cloudguard-observability",
            "detail": f"Configured Grafana server unreachable: {exc}",
        }


def query_prometheus_instant(metric_alias: str) -> Dict[str, Any]:
    url = get_prometheus_url()
    if not url:
        return {"connected": False, "detail": "PROMETHEUS_URL not configured", "result": []}
    expr = ALLOWED_PROMQL_METRICS.get(metric_alias)
    if not expr:
        raise ValueError(f"Unsupported metric alias '{metric_alias}'. Allowed: {sorted(ALLOWED_PROMQL_METRICS)}")
    params = urllib.parse.urlencode({"query": expr})
    data = _http_get_json(f"{url}/api/v1/query?{params}", timeout=3.0)
    return {
        "connected": True,
        "metric": metric_alias,
        "expr": expr,
        "result": (data or {}).get("data", {}).get("result", []),
    }


def query_prometheus_range(metric_alias: str, minutes: int) -> Optional[List[Dict[str, Any]]]:
    url = get_prometheus_url()
    expr = ALLOWED_PROMQL_METRICS.get(metric_alias)
    if not url or not expr:
        return None
    import time

    end = int(time.time())
    start = end - (minutes * 60)
    step = max(15, int((minutes * 60) / 60))
    params = urllib.parse.urlencode({"query": expr, "start": start, "end": end, "step": step})
    try:
        data = _http_get_json(f"{url}/api/v1/query_range?{params}", timeout=3.0)
        results = (data or {}).get("data", {}).get("result", [])
        if not results:
            return None
        values = results[0].get("values", [])
        return [{"ts": float(v[0]), "value": float(v[1])} for v in values]
    except Exception:
        return None
