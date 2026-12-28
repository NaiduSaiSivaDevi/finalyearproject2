"""Real-time system & application metrics collector with Prometheus exposition support."""

from collections import deque
from datetime import datetime, timedelta
import os
import platform
import re
import shutil
import socket
import threading
import time
from typing import Any, Deque, Dict, List, Optional

try:
    import psutil
except ImportError:  # pragma: no cover
    psutil = None

try:
    from prometheus_client import (
        CONTENT_TYPE_LATEST,
        CollectorRegistry,
        Counter,
        Gauge,
        Histogram,
        generate_latest,
    )

    PROMETHEUS_CLIENT_AVAILABLE = True
except ImportError:  # pragma: no cover
    PROMETHEUS_CLIENT_AVAILABLE = False
    CONTENT_TYPE_LATEST = "text/plain; version=0.0.4; charset=utf-8"

START_TIME = time.time()
_NUMERIC_SEGMENT_RE = re.compile(r"/\d+(?=/|$)")

# Thread-safe in-memory telemetry buffers for real-time local metrics
_lock = threading.Lock()
_latencies_ms: Deque[float] = deque(maxlen=1000)
_recent_events: Deque[Dict[str, Any]] = deque(maxlen=5000)
_snapshots: Deque[Dict[str, Any]] = deque(maxlen=2000)

_counters: Dict[str, Any] = {
    "total_requests": 0,
    "error_requests": 0,      # 4xx + 5xx
    "server_errors": 0,       # 5xx
    "unauthorized_count": 0,  # 401 + 403
    "status_classes": {"2xx": 0, "4xx": 0, "5xx": 0},
    "in_flight": 0,
    "by_status": {},
    "by_endpoint": {},
    "auth_events": {"login_success": 0, "login_failed": 0, "logout": 0},
}

_last_net_sample: Dict[str, Any] = {
    "ts": None,
    "bytes_sent": None,
    "bytes_recv": None,
    "sent_kbps": 0.0,
    "recv_kbps": 0.0,
}

# Prometheus registry & metrics (isolated registry avoids duplicate registration on reloads)
if PROMETHEUS_CLIENT_AVAILABLE:
    REGISTRY = CollectorRegistry()
    HTTP_REQUESTS_TOTAL = Counter(
        "cloudguard_http_requests_total",
        "Total HTTP requests handled by CloudGuard API",
        ["method", "path", "status_code"],
        registry=REGISTRY,
    )
    HTTP_ERRORS_TOTAL = Counter(
        "cloudguard_http_errors_total",
        "Total HTTP error responses (4xx and 5xx)",
        ["method", "path", "status_code"],
        registry=REGISTRY,
    )
    HTTP_REQUEST_DURATION = Histogram(
        "cloudguard_http_request_duration_seconds",
        "HTTP request latency in seconds",
        ["method", "path"],
        buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0),
        registry=REGISTRY,
    )
    HTTP_IN_FLIGHT = Gauge(
        "cloudguard_http_in_flight_requests",
        "Number of HTTP requests currently in flight",
        registry=REGISTRY,
    )
    SERVER_UPTIME = Gauge(
        "cloudguard_server_uptime_seconds",
        "CloudGuard API process uptime in seconds",
        registry=REGISTRY,
    )
    SYS_CPU_PCT = Gauge(
        "cloudguard_system_cpu_usage_percent",
        "Host CPU utilization percentage",
        registry=REGISTRY,
    )
    SYS_MEM_PCT = Gauge(
        "cloudguard_system_memory_usage_percent",
        "Host RAM utilization percentage",
        registry=REGISTRY,
    )
    SYS_MEM_USED_BYTES = Gauge(
        "cloudguard_system_memory_used_bytes",
        "Host RAM used in bytes",
        registry=REGISTRY,
    )
    SYS_MEM_TOTAL_BYTES = Gauge(
        "cloudguard_system_memory_total_bytes",
        "Host RAM total in bytes",
        registry=REGISTRY,
    )
    SYS_DISK_PCT = Gauge(
        "cloudguard_system_disk_usage_percent",
        "Host root disk utilization percentage",
        registry=REGISTRY,
    )
    SYS_DISK_USED_BYTES = Gauge(
        "cloudguard_system_disk_used_bytes",
        "Host root disk used in bytes",
        registry=REGISTRY,
    )
    SYS_DISK_TOTAL_BYTES = Gauge(
        "cloudguard_system_disk_total_bytes",
        "Host root disk total in bytes",
        registry=REGISTRY,
    )
    SYS_NET_SENT_TOTAL = Counter(
        "cloudguard_system_network_bytes_sent_total",
        "Host network bytes sent delta counter",
        registry=REGISTRY,
    )
    SYS_NET_RECV_TOTAL = Counter(
        "cloudguard_system_network_bytes_recv_total",
        "Host network bytes received delta counter",
        registry=REGISTRY,
    )
    SYS_NET_SENT_KBPS = Gauge(
        "cloudguard_system_network_sent_kbps",
        "Current host network transmit rate in KB/s",
        registry=REGISTRY,
    )
    SYS_NET_RECV_KBPS = Gauge(
        "cloudguard_system_network_recv_kbps",
        "Current host network receive rate in KB/s",
        registry=REGISTRY,
    )
    AUTH_EVENTS_TOTAL = Counter(
        "cloudguard_auth_events_total",
        "Authentication events recorded by CloudGuard",
        ["event"],
        registry=REGISTRY,
    )
    HTTP_UNAUTHORIZED_TOTAL = Counter(
        "cloudguard_http_unauthorized_total",
        "Total unauthorized or forbidden HTTP responses (401/403)",
        ["status_code"],
        registry=REGISTRY,
    )
    SERVICE_UP_GAUGE = Gauge(
        "cloudguard_service_up",
        "Availability status of CloudGuard services (1=healthy, 0=down/not connected)",
        ["service"],
        registry=REGISTRY,
    )
    ALERTS_ACTIVE_GAUGE = Gauge(
        "cloudguard_alerts_active_total",
        "Unacknowledged alerts currently active in CloudGuard",
        ["severity"],
        registry=REGISTRY,
    )
    DB_SCANS_GAUGE = Gauge(
        "cloudguard_scans_total",
        "Total cloud configuration scans recorded",
        registry=REGISTRY,
    )
    DB_POLICY_EVALS_GAUGE = Gauge(
        "cloudguard_policy_evaluations_total",
        "Total Zero Trust policy evaluations recorded",
        registry=REGISTRY,
    )
else:  # pragma: no cover
    REGISTRY = None


def normalize_path(path: str) -> str:
    """Collapse numeric IDs in URL paths to bound Prometheus label cardinality."""
    clean = path.split("?", 1)[0]
    return _NUMERIC_SEGMENT_RE.sub("/{id}", clean)


def request_started() -> None:
    with _lock:
        _counters["in_flight"] += 1
    if PROMETHEUS_CLIENT_AVAILABLE:
        HTTP_IN_FLIGHT.inc()


def record_http_request(method: str, path: str, status_code: int, duration_seconds: float) -> None:
    norm_path = normalize_path(path)
    duration_ms = round(duration_seconds * 1000.0, 3)
    now = time.time()
    status_str = str(status_code)

    with _lock:
        _counters["in_flight"] = max(0, _counters["in_flight"] - 1)
        _counters["total_requests"] += 1
        if status_code >= 400:
            _counters["error_requests"] += 1
        if status_code >= 500:
            _counters["server_errors"] += 1
            _counters["status_classes"]["5xx"] += 1
        elif status_code >= 400:
            _counters["status_classes"]["4xx"] += 1
        elif 200 <= status_code < 300:
            _counters["status_classes"]["2xx"] += 1
        if status_code in (401, 403):
            _counters["unauthorized_count"] += 1

        _counters["by_status"][status_str] = _counters["by_status"].get(status_str, 0) + 1
        ep = _counters["by_endpoint"].setdefault(
            f"{method} {norm_path}",
            {"count": 0, "errors": 0, "total_ms": 0.0, "max_ms": 0.0},
        )
        ep["count"] += 1
        if status_code >= 400:
            ep["errors"] += 1
        ep["total_ms"] += duration_ms
        ep["max_ms"] = max(ep["max_ms"], duration_ms)

        _latencies_ms.append(duration_ms)
        _recent_events.append(
            {"ts": now, "status": status_code, "latency_ms": duration_ms}
        )

    if PROMETHEUS_CLIENT_AVAILABLE:
        HTTP_IN_FLIGHT.dec()
        HTTP_REQUESTS_TOTAL.labels(method=method, path=norm_path, status_code=status_str).inc()
        HTTP_REQUEST_DURATION.labels(method=method, path=norm_path).observe(duration_seconds)
        if status_code >= 400:
            HTTP_ERRORS_TOTAL.labels(method=method, path=norm_path, status_code=status_str).inc()
        if status_code in (401, 403):
            HTTP_UNAUTHORIZED_TOTAL.labels(status_code=status_str).inc()


def record_auth_event(event: str) -> None:
    event_key = event.lower()
    with _lock:
        _counters["auth_events"][event_key] = _counters["auth_events"].get(event_key, 0) + 1
    if PROMETHEUS_CLIENT_AVAILABLE:
        AUTH_EVENTS_TOTAL.labels(event=event_key).inc()


def _percentile(values: List[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(round((pct / 100.0) * (len(ordered) - 1)))))
    return round(ordered[idx], 2)


def get_system_metrics() -> Dict[str, Any]:
    """Collect real host CPU, RAM, disk, and network metrics (returns None where unavailable)."""
    now = time.time()
    uptime_seconds = round(now - START_TIME, 2)

    cpu_pct: Optional[float] = None
    mem_pct: Optional[float] = None
    mem_used_gb: Optional[float] = None
    mem_total_gb: Optional[float] = None
    mem_used_bytes: Optional[int] = None
    mem_total_bytes: Optional[int] = None
    disk_pct: Optional[float] = None
    disk_used_gb: Optional[float] = None
    disk_total_gb: Optional[float] = None
    disk_used_bytes: Optional[int] = None
    disk_total_bytes: Optional[int] = None
    net_sent_bytes: Optional[int] = None
    net_recv_bytes: Optional[int] = None
    net_sent_kbps = 0.0
    net_recv_kbps = 0.0

    # Disk usage works even without psutil via stdlib shutil.disk_usage
    try:
        disk_root = os.path.abspath(os.sep)
        du = shutil.disk_usage(disk_root)
        disk_total_bytes = int(du.total)
        disk_used_bytes = int(du.used)
        disk_pct = round((du.used / du.total) * 100.0, 2) if du.total > 0 else 0.0
        disk_used_gb = round(du.used / (1024**3), 2)
        disk_total_gb = round(du.total / (1024**3), 2)
    except Exception:
        pass

    if psutil is not None:
        try:
            cpu_pct = round(float(psutil.cpu_percent(interval=None)), 2)
            # First call to cpu_percent(interval=None) can return 0.0; sample once briefly if so
            if cpu_pct == 0.0:
                cpu_pct = round(float(psutil.cpu_percent(interval=0.05)), 2)
        except Exception:
            cpu_pct = None

        try:
            vm = psutil.virtual_memory()
            mem_pct = round(float(vm.percent), 2)
            mem_used_bytes = int(vm.used)
            mem_total_bytes = int(vm.total)
            mem_used_gb = round(vm.used / (1024**3), 2)
            mem_total_gb = round(vm.total / (1024**3), 2)
        except Exception:
            pass

        try:
            net = psutil.net_io_counters()
            if net:
                net_sent_bytes = int(net.bytes_sent)
                net_recv_bytes = int(net.bytes_recv)
                with _lock:
                    prev_ts = _last_net_sample["ts"]
                    prev_sent = _last_net_sample["bytes_sent"]
                    prev_recv = _last_net_sample["bytes_recv"]
                    if prev_ts is not None and now > prev_ts and prev_sent is not None and prev_recv is not None:
                        dt = now - prev_ts
                        d_sent = max(0, net_sent_bytes - prev_sent)
                        d_recv = max(0, net_recv_bytes - prev_recv)
                        net_sent_kbps = round((d_sent / 1024.0) / dt, 2)
                        net_recv_kbps = round((d_recv / 1024.0) / dt, 2)
                        _last_net_sample["sent_kbps"] = net_sent_kbps
                        _last_net_sample["recv_kbps"] = net_recv_kbps
                        if PROMETHEUS_CLIENT_AVAILABLE:
                            if d_sent > 0:
                                SYS_NET_SENT_TOTAL.inc(d_sent)
                            if d_recv > 0:
                                SYS_NET_RECV_TOTAL.inc(d_recv)
                    else:
                        net_sent_kbps = _last_net_sample["sent_kbps"]
                        net_recv_kbps = _last_net_sample["recv_kbps"]
                    _last_net_sample["ts"] = now
                    _last_net_sample["bytes_sent"] = net_sent_bytes
                    _last_net_sample["bytes_recv"] = net_recv_bytes
        except Exception:
            pass

    if PROMETHEUS_CLIENT_AVAILABLE:
        SERVER_UPTIME.set(uptime_seconds)
        if cpu_pct is not None:
            SYS_CPU_PCT.set(cpu_pct)
        if mem_pct is not None:
            SYS_MEM_PCT.set(mem_pct)
        if mem_used_bytes is not None:
            SYS_MEM_USED_BYTES.set(mem_used_bytes)
        if mem_total_bytes is not None:
            SYS_MEM_TOTAL_BYTES.set(mem_total_bytes)
        if disk_pct is not None:
            SYS_DISK_PCT.set(disk_pct)
        if disk_used_bytes is not None:
            SYS_DISK_USED_BYTES.set(disk_used_bytes)
        if disk_total_bytes is not None:
            SYS_DISK_TOTAL_BYTES.set(disk_total_bytes)
        SYS_NET_SENT_KBPS.set(net_sent_kbps)
        SYS_NET_RECV_KBPS.set(net_recv_kbps)

    return {
        "hostname": socket.gethostname(),
        "os": f"{platform.system()} {platform.release()}",
        "python_version": platform.python_version(),
        "pid": os.getpid(),
        "uptime_seconds": uptime_seconds,
        "psutil_available": psutil is not None,
        "cpu_usage_pct": cpu_pct,
        "memory_usage_pct": mem_pct,
        "memory_used_gb": mem_used_gb,
        "memory_total_gb": mem_total_gb,
        "disk_usage_pct": disk_pct,
        "disk_used_gb": disk_used_gb,
        "disk_total_gb": disk_total_gb,
        "network_bytes_sent": net_sent_bytes,
        "network_bytes_recv": net_recv_bytes,
        "network_sent_kbps": net_sent_kbps,
        "network_recv_kbps": net_recv_kbps,
    }


def get_api_stats() -> Dict[str, Any]:
    now = time.time()
    with _lock:
        total = _counters["total_requests"]
        errors = _counters["error_requests"]
        server_errors = _counters["server_errors"]
        unauthorized = _counters["unauthorized_count"]
        status_classes = dict(_counters["status_classes"])
        in_flight = _counters["in_flight"]
        by_status = dict(_counters["by_status"])
        latencies = list(_latencies_ms)
        recent_5m = [e for e in _recent_events if now - e["ts"] <= 300]
        top_endpoints = sorted(
            [
                {
                    "endpoint": k,
                    "requests": v["count"],
                    "errors": v["errors"],
                    "avg_ms": round(v["total_ms"] / max(v["count"], 1), 2),
                    "max_ms": round(v["max_ms"], 2),
                }
                for k, v in _counters["by_endpoint"].items()
            ],
            key=lambda x: x["requests"],
            reverse=True,
        )[:12]
        auth_events = dict(_counters["auth_events"])

    avg_ms = round(sum(latencies) / len(latencies), 2) if latencies else 0.0
    p95_ms = _percentile(latencies, 95)
    p99_ms = _percentile(latencies, 99)
    err_rate = round((errors / total) * 100.0, 2) if total > 0 else 0.0
    server_err_rate = round((server_errors / total) * 100.0, 2) if total > 0 else 0.0
    req_per_min = round(len(recent_5m) / 5.0, 2)

    return {
        "total_requests": total,
        "error_count": errors,
        "server_error_count": server_errors,
        "unauthorized_count": unauthorized,
        "status_classes": status_classes,
        "error_rate_pct": err_rate,
        "server_error_rate_pct": server_err_rate,
        "in_flight_requests": in_flight,
        "active_connections": in_flight,
        "requests_per_minute": req_per_min,
        "avg_response_time_ms": avg_ms,
        "p95_response_time_ms": p95_ms,
        "p99_response_time_ms": p99_ms,
        "status_breakdown": by_status,
        "top_endpoints": top_endpoints,
        "auth_events": auth_events,
    }


def update_db_gauges(db) -> Dict[str, int]:
    """Refresh Prometheus gauges from real database counts."""
    from models import AccessDecision, Alert, Scan

    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    open_alerts = db.query(Alert).filter(Alert.is_acknowledged == False).all()  # noqa: E712
    for a in open_alerts:
        sev = a.severity if a.severity in counts else "Low"
        counts[sev] += 1

    total_scans = db.query(Scan).count()
    total_evals = db.query(AccessDecision).count()

    if PROMETHEUS_CLIENT_AVAILABLE:
        for sev, cnt in counts.items():
            ALERTS_ACTIVE_GAUGE.labels(severity=sev).set(cnt)
        DB_SCANS_GAUGE.set(total_scans)
        DB_POLICY_EVALS_GAUGE.set(total_evals)

    return {
        "active_alerts": sum(counts.values()),
        "alerts_by_severity": counts,
        "total_scans": total_scans,
        "total_policy_evaluations": total_evals,
    }


def capture_snapshot(db=None) -> Dict[str, Any]:
    """Capture a real point-in-time snapshot into memory and optionally persist to SQLite."""
    sys_m = get_system_metrics()
    api_m = get_api_stats()
    snap = {
        "timestamp": datetime.utcnow().isoformat(),
        "cpu_usage_pct": sys_m["cpu_usage_pct"],
        "memory_usage_pct": sys_m["memory_usage_pct"],
        "disk_usage_pct": sys_m["disk_usage_pct"],
        "network_sent_kbps": sys_m["network_sent_kbps"],
        "network_recv_kbps": sys_m["network_recv_kbps"],
        "api_avg_latency_ms": api_m["avg_response_time_ms"],
        "api_p95_latency_ms": api_m["p95_response_time_ms"],
        "request_count": api_m["total_requests"],
        "error_count": api_m["error_count"],
        "error_rate_pct": api_m["error_rate_pct"],
    }
    with _lock:
        _snapshots.append(snap)

    if db is not None:
        try:
            from models import MetricSnapshot

            db.add(
                MetricSnapshot(
                    cpu_usage_pct=snap["cpu_usage_pct"],
                    memory_usage_pct=snap["memory_usage_pct"],
                    disk_usage_pct=snap["disk_usage_pct"],
                    network_sent_kbps=snap["network_sent_kbps"],
                    network_recv_kbps=snap["network_recv_kbps"],
                    api_avg_latency_ms=snap["api_avg_latency_ms"],
                    api_p95_latency_ms=snap["api_p95_latency_ms"],
                    request_count=snap["request_count"],
                    error_count=snap["error_count"],
                    error_rate_pct=snap["error_rate_pct"],
                )
            )
            db.commit()
        except Exception:
            db.rollback()
    return snap


def get_local_timeseries(db, minutes: int) -> List[Dict[str, Any]]:
    """Return real persisted + in-memory metric snapshots for the requested time window."""
    cutoff = datetime.utcnow() - timedelta(minutes=minutes)
    rows: List[Dict[str, Any]] = []
    if db is not None:
        try:
            from models import MetricSnapshot

            db_rows = (
                db.query(MetricSnapshot)
                .filter(MetricSnapshot.timestamp >= cutoff)
                .order_by(MetricSnapshot.timestamp.asc())
                .limit(500)
                .all()
            )
            for r in db_rows:
                rows.append(
                    {
                        "timestamp": r.timestamp.isoformat(),
                        "cpu_usage_pct": r.cpu_usage_pct,
                        "memory_usage_pct": r.memory_usage_pct,
                        "disk_usage_pct": r.disk_usage_pct,
                        "network_sent_kbps": r.network_sent_kbps,
                        "network_recv_kbps": r.network_recv_kbps,
                        "api_avg_latency_ms": r.api_avg_latency_ms,
                        "api_p95_latency_ms": r.api_p95_latency_ms,
                        "request_count": r.request_count,
                        "error_count": r.error_count,
                        "error_rate_pct": r.error_rate_pct,
                    }
                )
        except Exception:
            pass

    if not rows:
        cutoff_iso = cutoff.isoformat()
        with _lock:
            rows = [s for s in _snapshots if s["timestamp"] >= cutoff_iso]

    if not rows:
        rows = [capture_snapshot(db=db)]
    return rows


def render_prometheus_metrics(db=None) -> tuple[bytes, str]:
    """Refresh system/db gauges and emit Prometheus exposition payload."""
    get_system_metrics()
    if db is not None:
        try:
            update_db_gauges(db)
        except Exception:
            pass

    if PROMETHEUS_CLIENT_AVAILABLE:
        return generate_latest(REGISTRY), CONTENT_TYPE_LATEST

    # Minimal standards-compliant fallback exposition when prometheus_client is absent
    sys_m = get_system_metrics()
    api_m = get_api_stats()
    lines = [
        "# HELP cloudguard_server_uptime_seconds CloudGuard API process uptime in seconds",
        "# TYPE cloudguard_server_uptime_seconds gauge",
        f"cloudguard_server_uptime_seconds {sys_m['uptime_seconds']}",
        "# HELP cloudguard_http_requests_total Total HTTP requests handled",
        "# TYPE cloudguard_http_requests_total counter",
        f"cloudguard_http_requests_total {api_m['total_requests']}",
        "# HELP cloudguard_http_errors_total Total HTTP error responses",
        "# TYPE cloudguard_http_errors_total counter",
        f"cloudguard_http_errors_total {api_m['error_count']}",
    ]
    if sys_m["cpu_usage_pct"] is not None:
        lines += [
            "# HELP cloudguard_system_cpu_usage_percent Host CPU utilization percent",
            "# TYPE cloudguard_system_cpu_usage_percent gauge",
            f"cloudguard_system_cpu_usage_percent {sys_m['cpu_usage_pct']}",
        ]
    if sys_m["memory_usage_pct"] is not None:
        lines += [
            "# HELP cloudguard_system_memory_usage_percent Host RAM utilization percent",
            "# TYPE cloudguard_system_memory_usage_percent gauge",
            f"cloudguard_system_memory_usage_percent {sys_m['memory_usage_pct']}",
        ]
    if sys_m["disk_usage_pct"] is not None:
        lines += [
            "# HELP cloudguard_system_disk_usage_percent Host disk utilization percent",
            "# TYPE cloudguard_system_disk_usage_percent gauge",
            f"cloudguard_system_disk_usage_percent {sys_m['disk_usage_pct']}",
        ]
    payload = ("\n".join(lines) + "\n").encode("utf-8")
    return payload, CONTENT_TYPE_LATEST
