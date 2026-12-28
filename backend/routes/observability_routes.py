"""Enterprise Observability API routes: Prometheus /metrics, Grafana dashboards, ELK logs, Cloud integrations, Alert Center, and isolated DEMO MODE."""

import csv
from datetime import datetime
import io
import json
import os
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session

from auth import get_current_user, require_admin
from database import DATABASE_MODE, get_db
from models import (
    Alert,
    AlertHistory,
    AlertRule,
    AuditLog,
    MonitoringIntegration,
    MonitoringPreference,
    NotificationChannel,
    ServiceStatus,
    User,
)
from observability.alerting import (
    ALLOWED_METRICS,
    ALLOWED_OPERATORS,
    dispatch_notification_channel,
    evaluate_alert_rules,
)
from observability.cloud_monitoring import (
    get_cloud_monitoring_overview,
    get_cloud_provider_monitoring,
)
from observability.demo_data import (
    get_demo_alerts,
    get_demo_logs,
    get_demo_overview,
    reset_demo_state,
    update_demo_alert,
)
from observability.elk_logger import (
    check_elk_status,
    emit_log,
    query_logs,
    summarize_logs,
)
from observability.metrics import (
    get_api_stats,
    get_local_timeseries,
    get_system_metrics,
    render_prometheus_metrics,
    update_db_gauges,
)
from observability.prometheus_client_api import (
    check_grafana_status,
    check_prometheus_status,
    get_grafana_url,
    query_prometheus_instant,
    query_prometheus_range,
)
from observability.secrets import encrypt_credentials
from schemas import (
    AlertHistoryRead,
    AlertRuleCreate,
    AlertRuleRead,
    AlertRuleUpdate,
    IntegrationConfigUpdate,
    MonitoringPreferenceUpdate,
    NotificationChannelCreate,
    NotificationChannelRead,
    NotificationChannelUpdate,
)

router = APIRouter(tags=["Observability & Monitoring"])

RANGE_TO_MINUTES = {
    "5m": 5,
    "15m": 15,
    "1h": 60,
    "24h": 1440,
    "7d": 10080,
}

GRAFANA_DASHBOARDS = [
    {"uid": "cloudguard-infrastructure", "title": "Infrastructure Overview", "file": "infrastructure-overview.json", "description": "CPU, RAM, disk, network upload/download, and server uptime."},
    {"uid": "cloudguard-api-performance", "title": "API Performance", "file": "api-performance.json", "description": "Request count, Avg/P95/P99 latency, HTTP 2xx/4xx/5xx, and endpoint stats."},
    {"uid": "cloudguard-security-monitoring", "title": "Security Monitoring", "file": "security-monitoring.json", "description": "Failed auth attempts, login activity, 401/403 unauthorized requests, and security events."},
    {"uid": "cloudguard-service-health", "title": "Service Health", "file": "service-health.json", "description": "Backend, frontend, database, Prometheus, and Elasticsearch availability."},
]

SUPPORTED_INTEGRATIONS = {
    "aws": {"display_name": "AWS CloudWatch", "category": "cloud", "config_fields": ["region"], "secret_fields": ["access_key_id", "secret_access_key"]},
    "azure": {"display_name": "Azure Monitor", "category": "cloud", "config_fields": ["subscription_id"], "secret_fields": ["tenant_id", "client_id", "client_secret"]},
    "gcp": {"display_name": "Google Cloud Monitoring", "category": "cloud", "config_fields": ["project_id"], "secret_fields": ["service_account_json"]},
    "prometheus": {"display_name": "Prometheus", "category": "observability", "config_fields": ["url"], "secret_fields": ["scrape_token"]},
    "grafana": {"display_name": "Grafana", "category": "observability", "config_fields": ["url"], "secret_fields": ["api_token"]},
    "elasticsearch": {"display_name": "Elasticsearch", "category": "elk", "config_fields": ["url", "index"], "secret_fields": ["username", "password"]},
    "logstash": {"display_name": "Logstash", "category": "elk", "config_fields": ["url"], "secret_fields": []},
    "kibana": {"display_name": "Kibana", "category": "elk", "config_fields": ["url"], "secret_fields": []},
}


def _parse_time_window(range_str: str, start: Optional[str] = None, end: Optional[str] = None):
    key = (range_str or "1h").strip().lower()
    if key == "custom" and (start or end):
        start_dt = datetime.fromisoformat(start.replace("Z", "+00:00")).replace(tzinfo=None) if start else None
        end_dt = datetime.fromisoformat(end.replace("Z", "+00:00")).replace(tzinfo=None) if end else datetime.utcnow()
        minutes = max(5, int((end_dt - start_dt).total_seconds() / 60)) if start_dt else 60
        return "custom", minutes, start_dt, end_dt
    if key in RANGE_TO_MINUTES:
        return key, RANGE_TO_MINUTES[key], None, None
    raise HTTPException(
        status_code=400,
        detail=f"Invalid range '{range_str}'. Allowed: {', '.join(RANGE_TO_MINUTES)}, custom",
    )


def _check_metrics_token(request: Request) -> None:
    expected = (os.getenv("METRICS_SCRAPE_TOKEN") or "").strip()
    if not expected:
        return
    auth_header = request.headers.get("Authorization") or ""
    if auth_header != f"Bearer {expected}":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid scrape token")


# ---------------- PROMETHEUS SCRAPE ENDPOINT ----------------
@router.get("/metrics", include_in_schema=True)
def prometheus_metrics(request: Request, db: Session = Depends(get_db)):
    _check_metrics_token(request)
    payload, content_type = render_prometheus_metrics(db=db)
    return Response(content=payload, media_type=content_type)


# ---------------- MODE & DEMO DATA ----------------
@router.get("/api/monitoring/mode")
def get_monitoring_mode(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    pref = db.query(MonitoringPreference).filter(MonitoringPreference.user_email == current_user.email).first()
    if not pref:
        return {"mode": "live", "default_range": "1h", "refresh_interval_sec": 15}
    return {
        "mode": pref.mode,
        "default_range": pref.default_range,
        "refresh_interval_sec": pref.refresh_interval_sec,
    }


@router.put("/api/monitoring/mode")
def update_monitoring_mode(
    payload: MonitoringPreferenceUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    pref = db.query(MonitoringPreference).filter(MonitoringPreference.user_email == current_user.email).first()
    if not pref:
        pref = MonitoringPreference(user_email=current_user.email)
        db.add(pref)
    if payload.mode is not None:
        m = payload.mode.strip().lower()
        if m not in {"demo", "live"}:
            raise HTTPException(status_code=400, detail="mode must be 'demo' or 'live'")
        pref.mode = m
    if payload.default_range is not None:
        if payload.default_range not in RANGE_TO_MINUTES:
            raise HTTPException(status_code=400, detail=f"default_range must be one of {list(RANGE_TO_MINUTES)}")
        pref.default_range = payload.default_range
    if payload.refresh_interval_sec is not None:
        pref.refresh_interval_sec = payload.refresh_interval_sec
    db.commit()
    return {
        "mode": pref.mode,
        "default_range": pref.default_range,
        "refresh_interval_sec": pref.refresh_interval_sec,
    }


@router.post("/api/monitoring/demo/reset")
def reset_demo_monitoring_data(_: User = Depends(get_current_user)):
    return reset_demo_state()


@router.post("/api/monitoring/demo/alerts/{alert_id}/acknowledge")
def ack_demo_alert(alert_id: int, current_user: User = Depends(get_current_user)):
    updated = update_demo_alert(alert_id, "acknowledge", current_user.email)
    if not updated:
        raise HTTPException(status_code=404, detail="Demo alert not found")
    return updated


@router.post("/api/monitoring/demo/alerts/{alert_id}/resolve")
def resolve_demo_alert(alert_id: int, current_user: User = Depends(get_current_user)):
    updated = update_demo_alert(alert_id, "resolve", current_user.email)
    if not updated:
        raise HTTPException(status_code=404, detail="Demo alert not found")
    return updated


# ---------------- GRAFANA DASHBOARD CATALOG ----------------
@router.get("/api/monitoring/grafana/dashboards")
def list_grafana_dashboards(_: User = Depends(get_current_user)):
    graf = check_grafana_status()
    base = get_grafana_url()
    items = []
    for d in GRAFANA_DASHBOARDS:
        items.append(
            {
                **d,
                "url": f"{base}/d/{d['uid']}" if (graf["connected"] and base) else None,
            }
        )
    return {"grafana": graf, "dashboards": items}


# ---------------- INTEGRATIONS & HEALTH MATRIX ----------------
def _persist_service_statuses(db: Session, services: List[Dict[str, Any]]) -> None:
    try:
        now = datetime.utcnow()
        for s in services:
            row = db.query(ServiceStatus).filter(ServiceStatus.service_name == s["name"]).first()
            if not row:
                row = ServiceStatus(service_name=s["name"], category=s["category"], status=s["status"])
                db.add(row)
            row.category = s["category"]
            row.status = s["status"]
            row.detail = s.get("detail")
            row.checked_at = now
        db.commit()
    except Exception:
        db.rollback()


@router.get("/api/monitoring/integrations")
def monitoring_integrations(db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    prom = check_prometheus_status()
    grafana = check_grafana_status()
    elk = check_elk_status()
    cloud = get_cloud_monitoring_overview(db=db)
    return {
        "prometheus": prom,
        "grafana": grafana,
        "elasticsearch": elk["elasticsearch"],
        "logstash": elk["logstash"],
        "kibana": elk["kibana"],
        "cloud_monitoring": cloud,
    }


@router.get("/api/monitoring/integrations/config")
def list_integration_configs(db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    rows = {r.provider: r for r in db.query(MonitoringIntegration).all()}
    result = []
    for key, meta in SUPPORTED_INTEGRATIONS.items():
        row = rows.get(key)
        cfg = {}
        if row and row.config_json:
            try:
                cfg = json.loads(row.config_json)
            except Exception:
                cfg = {}
        result.append(
            {
                "provider": key,
                "display_name": row.display_name if row else meta["display_name"],
                "category": meta["category"],
                "config_fields": meta["config_fields"],
                "secret_fields": meta["secret_fields"],
                "config": cfg,
                "has_credentials": bool(row and row.encrypted_credentials),
                "is_enabled": bool(row.is_enabled) if row else False,
                "status": row.status if row else "not_configured",
                "last_status_message": row.last_status_message if row else "Not configured yet.",
                "last_tested_at": row.last_tested_at.isoformat() if (row and row.last_tested_at) else None,
                "last_synced_at": row.last_synced_at.isoformat() if (row and row.last_synced_at) else None,
            }
        )
    return result


@router.put("/api/monitoring/integrations/{provider}/config")
def save_integration_config(
    provider: str,
    payload: IntegrationConfigUpdate,
    db: Session = Depends(get_db),
    admin_user: User = Depends(require_admin),
):
    key = provider.strip().lower()
    if key not in SUPPORTED_INTEGRATIONS:
        raise HTTPException(status_code=400, detail=f"Unsupported provider '{provider}'")
    meta = SUPPORTED_INTEGRATIONS[key]
    row = db.query(MonitoringIntegration).filter(MonitoringIntegration.provider == key).first()
    if not row:
        row = MonitoringIntegration(provider=key, display_name=payload.display_name or meta["display_name"])
        db.add(row)
    elif payload.display_name:
        row.display_name = payload.display_name

    # Filter non-secret config to allowed fields
    safe_cfg = {k: v for k, v in (payload.config or {}).items() if k in meta["config_fields"]}
    row.config_json = json.dumps(safe_cfg)
    row.is_enabled = payload.is_enabled

    if payload.credentials:
        cleaned_creds = {k: str(v).strip() for k, v in payload.credentials.items() if k in meta["secret_fields"] and str(v).strip()}
        if cleaned_creds:
            row.encrypted_credentials = encrypt_credentials(cleaned_creds)

    row.status = "not_configured" if not payload.is_enabled else "pending_test"
    row.last_status_message = "Configuration saved. Run Test Connection to verify live connectivity."
    db.add(
        AuditLog(
            actor_email=admin_user.email,
            action="INTEGRATION_CONFIG_UPDATED",
            resource=f"integration:{key}",
            decision="ALLOW",
            severity="Info",
            details=f"Updated {meta['display_name']} integration config (secrets encrypted).",
        )
    )
    db.commit()
    return {
        "provider": key,
        "display_name": row.display_name,
        "config": safe_cfg,
        "has_credentials": bool(row.encrypted_credentials),
        "is_enabled": row.is_enabled,
        "status": row.status,
        "last_status_message": row.last_status_message,
    }


@router.post("/api/monitoring/integrations/{provider}/test")
def test_integration_connection(
    provider: str,
    db: Session = Depends(get_db),
    admin_user: User = Depends(require_admin),
):
    key = provider.strip().lower()
    if key not in SUPPORTED_INTEGRATIONS:
        raise HTTPException(status_code=400, detail=f"Unsupported provider '{provider}'")
    now = datetime.utcnow()

    if key in {"aws", "azure", "gcp"}:
        res = get_cloud_provider_monitoring(key, db=db)
        connected = bool(res.get("connected"))
        status_str = res.get("status", "error")
        msg = res.get("detail", "")
    elif key == "prometheus":
        res = check_prometheus_status()
        connected, status_str, msg = res["connected"], res["status"], res["detail"]
    elif key == "grafana":
        res = check_grafana_status()
        connected, status_str, msg = res["connected"], res["status"], res["detail"]
    else:
        elk = check_elk_status()[key]
        connected, status_str, msg = elk["connected"], elk["status"], elk["detail"]

    row = db.query(MonitoringIntegration).filter(MonitoringIntegration.provider == key).first()
    if row:
        row.status = status_str
        row.last_status_message = msg
        row.last_tested_at = now
        if connected:
            row.last_synced_at = now
        db.commit()

    emit_log(
        db,
        event_type="INTEGRATION_TESTED",
        message=f"Tested {key} integration: {status_str} — {msg}",
        category="infrastructure",
        level="INFO" if connected else "WARNING",
        actor_email=admin_user.email,
        service=f"integration-{key}",
    )
    return {
        "provider": key,
        "connected": connected,
        "status": status_str,
        "detail": msg,
        "tested_at": now.isoformat(),
    }


@router.delete("/api/monitoring/integrations/{provider}/config", status_code=status.HTTP_204_NO_CONTENT)
def delete_integration_config(
    provider: str,
    db: Session = Depends(get_db),
    _: User = Depends(require_admin),
):
    key = provider.strip().lower()
    row = db.query(MonitoringIntegration).filter(MonitoringIntegration.provider == key).first()
    if row:
        db.delete(row)
        db.commit()
    return None


# ---------------- TIMESERIES & OVERVIEW ----------------
@router.get("/api/monitoring/timeseries")
def monitoring_timeseries(
    range: str = Query("1h", alias="range"),
    mode: str = Query("live"),
    start: Optional[str] = None,
    end: Optional[str] = None,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    range_label, minutes, start_dt, end_dt = _parse_time_window(range, start, end)
    if (mode or "live").strip().lower() == "demo":
        demo = get_demo_overview(range_label, minutes, start_dt, end_dt)
        return demo["timeseries"]

    prom = check_prometheus_status()
    if prom["connected"]:
        cpu_pts = query_prometheus_range("cpu", minutes)
        mem_pts = query_prometheus_range("memory", minutes)
        disk_pts = query_prometheus_range("disk", minutes)
        sent_pts = query_prometheus_range("net_sent_kbps", minutes)
        recv_pts = query_prometheus_range("net_recv_kbps", minutes)
        lat_pts = query_prometheus_range("avg_latency_ms", minutes)
        err_pts = query_prometheus_range("error_rate", minutes)
        req_pts = query_prometheus_range("requests_rate", minutes)
        if cpu_pts or mem_pts or req_pts:
            base = cpu_pts or mem_pts or req_pts or []

            def _val_at(series, idx):
                return round(series[idx]["value"], 2) if series and idx < len(series) else None

            points = [
                {
                    "timestamp": datetime.utcfromtimestamp(base[i]["ts"]).isoformat(),
                    "cpu_usage_pct": _val_at(cpu_pts, i),
                    "memory_usage_pct": _val_at(mem_pts, i),
                    "disk_usage_pct": _val_at(disk_pts, i),
                    "network_sent_kbps": _val_at(sent_pts, i) or 0.0,
                    "network_recv_kbps": _val_at(recv_pts, i) or 0.0,
                    "api_avg_latency_ms": _val_at(lat_pts, i) or 0.0,
                    "error_rate_pct": _val_at(err_pts, i) or 0.0,
                    "request_count": _val_at(req_pts, i) or 0.0,
                }
                for i in range(len(base))
            ]
            return {"source": "prometheus", "is_demo": False, "range": range_label, "minutes": minutes, "points": points}

    points = get_local_timeseries(db, minutes)
    return {"source": "local_metrics_fallback", "is_demo": False, "range": range_label, "minutes": minutes, "points": points}


@router.get("/api/monitoring/prometheus/query")
def prometheus_query_proxy(metric: str = Query(...), _: User = Depends(get_current_user)):
    try:
        return query_prometheus_instant(metric)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.get("/api/monitoring/overview")
def monitoring_overview(
    range: str = Query("1h", alias="range"),
    mode: str = Query("live"),
    start: Optional[str] = None,
    end: Optional[str] = None,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    range_label, minutes, start_dt, end_dt = _parse_time_window(range, start, end)
    if (mode or "live").strip().lower() == "demo":
        return get_demo_overview(range_label, minutes, start_dt, end_dt)

    sys_m = get_system_metrics()
    api_m = get_api_stats()
    db_m = update_db_gauges(db)
    prom = check_prometheus_status()
    grafana = check_grafana_status()
    elk = check_elk_status()
    cloud = get_cloud_monitoring_overview(db=db)
    ts_payload = monitoring_timeseries(range=range, mode="live", start=start, end=end, db=db)

    hist_open = (
        db.query(AlertHistory)
        .filter(AlertHistory.status.in_(["open", "acknowledged"]))
        .order_by(AlertHistory.created_at.desc())
        .limit(12)
        .all()
    )
    open_alerts_payload = [
        {
            "id": a.id,
            "title": a.title,
            "category": a.category,
            "severity": a.severity,
            "source": a.source,
            "description": a.description,
            "message": a.description,
            "status": a.status,
            "occurrence_count": a.occurrence_count,
            "created_at": a.created_at.isoformat(),
            "last_seen_at": a.last_seen_at.isoformat(),
            "is_demo": False,
        }
        for a in hist_open
    ]
    if not open_alerts_payload:
        legacy_open = (
            db.query(Alert)
            .filter(Alert.is_acknowledged == False)  # noqa: E712
            .order_by(Alert.created_at.desc())
            .limit(10)
            .all()
        )
        open_alerts_payload = [
            {
                "id": a.id,
                "title": a.title,
                "category": "Security",
                "severity": a.severity.upper(),
                "source": a.source,
                "description": a.message,
                "message": a.message,
                "status": "open",
                "occurrence_count": 1,
                "created_at": a.created_at.isoformat(),
                "is_demo": False,
                "legacy": True,
            }
            for a in legacy_open
        ]

    recent_logs = query_logs(db, minutes=minutes, limit=12, offset=0)

    overall_health = "healthy"
    crit_alerts = db_m["alerts_by_severity"].get("Critical", 0)
    high_alerts = db_m["alerts_by_severity"].get("High", 0)
    if (
        crit_alerts > 0
        or (sys_m["cpu_usage_pct"] is not None and sys_m["cpu_usage_pct"] > 95)
        or (sys_m["memory_usage_pct"] is not None and sys_m["memory_usage_pct"] > 95)
        or api_m["server_error_rate_pct"] > 10
    ):
        overall_health = "critical"
    elif (
        high_alerts > 0
        or (sys_m["cpu_usage_pct"] is not None and sys_m["cpu_usage_pct"] > 85)
        or (sys_m["memory_usage_pct"] is not None and sys_m["memory_usage_pct"] > 85)
        or api_m["error_rate_pct"] > 5
    ):
        overall_health = "degraded"

    services = [
        {"name": "Frontend", "category": "Core", "status": "connected", "detail": "Same-origin static UI active"},
        {"name": "Backend API", "category": "Core", "status": "connected", "detail": f"PID {sys_m['pid']} · uptime {sys_m['uptime_seconds']}s"},
        {"name": "Database", "category": "Core", "status": "connected", "detail": DATABASE_MODE},
        {"name": "Prometheus", "category": "Metrics", "status": prom["status"], "detail": prom["detail"], "url": prom.get("url")},
        {"name": "Grafana", "category": "Dashboards", "status": grafana["status"], "detail": grafana["detail"], "url": grafana.get("dashboard_url") or grafana.get("url")},
        {"name": "Elasticsearch", "category": "ELK Stack", "status": elk["elasticsearch"]["status"], "detail": elk["elasticsearch"]["detail"], "url": elk["elasticsearch"].get("url")},
        {"name": "Logstash", "category": "ELK Stack", "status": elk["logstash"]["status"], "detail": elk["logstash"]["detail"], "url": elk["logstash"].get("url")},
        {"name": "Kibana", "category": "ELK Stack", "status": elk["kibana"]["status"], "detail": elk["kibana"]["detail"], "url": elk["kibana"].get("url")},
    ]
    for cp in cloud["providers"]:
        services.append(
            {
                "name": cp["name"],
                "category": "Cloud Monitoring",
                "status": cp["status"],
                "detail": cp["detail"],
            }
        )

    _persist_service_statuses(db, services)
    active_services_count = sum(1 for s in services if s["status"] == "connected")

    return {
        "data_mode": "live",
        "is_demo": False,
        "overall_health": overall_health,
        "active_services_count": active_services_count,
        "total_services_count": len(services),
        "services": services,
        "server": sys_m,
        "api": api_m,
        "db": db_m,
        "integrations": {
            "prometheus": prom,
            "grafana": grafana,
            "elk": elk,
            "cloud": cloud,
        },
        "timeseries": ts_payload,
        "open_alerts": open_alerts_payload,
        "recent_logs": recent_logs["items"],
        "logs_source": recent_logs["data_source"],
    }


# ---------------- CLOUD MONITORING ----------------
@router.get("/api/monitoring/cloud")
def cloud_monitoring_all(db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    return get_cloud_monitoring_overview(db=db)


@router.get("/api/monitoring/cloud/{provider}")
def cloud_monitoring_single(provider: str, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    try:
        return get_cloud_provider_monitoring(provider, db=db)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


# ---------------- ALERT HISTORY (ACKNOWLEDGE / RESOLVE / DEDUP) ----------------
@router.get("/api/monitoring/alert-history")
def list_alert_history(
    mode: str = Query("live"),
    status_filter: Optional[str] = Query(None, alias="status"),
    severity: Optional[str] = None,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    if (mode or "live").strip().lower() == "demo":
        items = get_demo_alerts()
        if status_filter:
            items = [a for a in items if a["status"].lower() == status_filter.lower()]
        if severity:
            items = [a for a in items if a["severity"].upper() == severity.upper()]
        return {"data_mode": "demo", "is_demo": True, "items": items}

    q = db.query(AlertHistory)
    if status_filter:
        q = q.filter(AlertHistory.status == status_filter.lower())
    if severity:
        q = q.filter(AlertHistory.severity == severity.upper())
    rows = q.order_by(AlertHistory.created_at.desc()).limit(200).all()
    items = [
        {
            "id": r.id,
            "dedup_key": r.dedup_key,
            "category": r.category,
            "title": r.title,
            "severity": r.severity,
            "source": r.source,
            "description": r.description,
            "status": r.status,
            "occurrence_count": r.occurrence_count,
            "acknowledged_by": r.acknowledged_by,
            "resolved_by": r.resolved_by,
            "created_at": r.created_at.isoformat(),
            "last_seen_at": r.last_seen_at.isoformat(),
            "acknowledged_at": r.acknowledged_at.isoformat() if r.acknowledged_at else None,
            "resolved_at": r.resolved_at.isoformat() if r.resolved_at else None,
            "is_demo": False,
        }
        for r in rows
    ]
    # Also include legacy Alert table rows if AlertHistory has none
    if not items and not status_filter:
        for a in db.query(Alert).order_by(Alert.created_at.desc()).limit(100).all():
            items.append(
                {
                    "id": a.id,
                    "dedup_key": None,
                    "category": "Security",
                    "title": a.title,
                    "severity": a.severity.upper(),
                    "source": a.source,
                    "description": a.message,
                    "status": "acknowledged" if a.is_acknowledged else "open",
                    "occurrence_count": 1,
                    "acknowledged_by": None,
                    "resolved_by": None,
                    "created_at": a.created_at.isoformat(),
                    "last_seen_at": a.created_at.isoformat(),
                    "acknowledged_at": None,
                    "resolved_at": None,
                    "is_demo": False,
                    "legacy": True,
                }
            )
    return {"data_mode": "live", "is_demo": False, "items": items}


@router.post("/api/monitoring/alert-history/{alert_id}/acknowledge")
def acknowledge_alert_history(alert_id: int, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    row = db.query(AlertHistory).filter(AlertHistory.id == alert_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Alert history record not found")
    row.status = "acknowledged"
    row.acknowledged_by = current_user.email
    row.acknowledged_at = datetime.utcnow()
    db.commit()
    return {"id": row.id, "status": row.status, "acknowledged_by": row.acknowledged_by}


@router.post("/api/monitoring/alert-history/{alert_id}/resolve")
def resolve_alert_history(alert_id: int, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    row = db.query(AlertHistory).filter(AlertHistory.id == alert_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Alert history record not found")
    now = datetime.utcnow()
    row.status = "resolved"
    row.resolved_by = current_user.email
    row.resolved_at = now
    if not row.acknowledged_at:
        row.acknowledged_by = current_user.email
        row.acknowledged_at = now
    db.commit()
    return {"id": row.id, "status": row.status, "resolved_by": row.resolved_by}


# ---------------- ALERT RULES ----------------
@router.get("/api/monitoring/alert-rules/meta")
def alert_rule_metadata(_: User = Depends(get_current_user)):
    return {
        "metrics": [{"key": k, "label": v} for k, v in ALLOWED_METRICS.items()],
        "operators": sorted(ALLOWED_OPERATORS),
        "severities": ["CRITICAL", "HIGH", "MEDIUM", "LOW"],
    }


@router.get("/api/monitoring/alert-rules", response_model=list[AlertRuleRead])
def list_alert_rules(db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    return db.query(AlertRule).order_by(AlertRule.id.asc()).all()


@router.post("/api/monitoring/alert-rules", response_model=AlertRuleRead, status_code=status.HTTP_201_CREATED)
def create_alert_rule(payload: AlertRuleCreate, db: Session = Depends(get_db), admin_user: User = Depends(require_admin)):
    if payload.metric_key not in ALLOWED_METRICS:
        raise HTTPException(status_code=400, detail=f"metric_key must be one of {sorted(ALLOWED_METRICS)}")
    if payload.operator not in ALLOWED_OPERATORS:
        raise HTTPException(status_code=400, detail=f"operator must be one of {sorted(ALLOWED_OPERATORS)}")
    if payload.severity.upper() not in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
        raise HTTPException(status_code=400, detail="severity must be CRITICAL, HIGH, MEDIUM, or LOW")
    if db.query(AlertRule).filter(AlertRule.name == payload.name).first():
        raise HTTPException(status_code=400, detail="An alert rule with that name already exists")
    rule = AlertRule(**payload.model_dump())
    db.add(rule)
    db.add(AuditLog(actor_email=admin_user.email, action="ALERT_RULE_CREATED", resource=payload.name, decision="ALLOW", severity="INFO", details=f"Created rule: {payload.metric_key} {payload.operator} {payload.threshold} ({payload.severity})."))
    db.commit()
    db.refresh(rule)
    return rule


@router.put("/api/monitoring/alert-rules/{rule_id}", response_model=AlertRuleRead)
def update_alert_rule(rule_id: int, payload: AlertRuleUpdate, db: Session = Depends(get_db), admin_user: User = Depends(require_admin)):
    rule = db.query(AlertRule).filter(AlertRule.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=404, detail="Alert rule not found")
    updates = payload.model_dump(exclude_unset=True)
    if "metric_key" in updates and updates["metric_key"] not in ALLOWED_METRICS:
        raise HTTPException(status_code=400, detail="Invalid metric_key")
    if "operator" in updates and updates["operator"] not in ALLOWED_OPERATORS:
        raise HTTPException(status_code=400, detail="Invalid operator")
    if "severity" in updates and updates["severity"].upper() not in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
        raise HTTPException(status_code=400, detail="Invalid severity")
    for k, v in updates.items():
        setattr(rule, k, v)
    db.add(AuditLog(actor_email=admin_user.email, action="ALERT_RULE_UPDATED", resource=rule.name, decision="ALLOW", severity="INFO", details=f"Updated alert rule '{rule.name}'."))
    db.commit()
    db.refresh(rule)
    return rule


@router.delete("/api/monitoring/alert-rules/{rule_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_alert_rule(rule_id: int, db: Session = Depends(get_db), admin_user: User = Depends(require_admin)):
    rule = db.query(AlertRule).filter(AlertRule.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=404, detail="Alert rule not found")
    db.add(AuditLog(actor_email=admin_user.email, action="ALERT_RULE_DELETED", resource=rule.name, decision="ALLOW", severity="WARNING", details=f"Deleted alert rule '{rule.name}'."))
    db.delete(rule)
    db.commit()
    return None


@router.post("/api/monitoring/alert-rules/evaluate")
def run_alert_evaluation(db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    bundle = {**get_system_metrics(), **get_api_stats()}
    triggered = evaluate_alert_rules(db, bundle)
    return {"evaluated": True, "triggered_count": len(triggered), "triggered": triggered}


# ---------------- NOTIFICATION CHANNELS ----------------
@router.get("/api/monitoring/notifications", response_model=list[NotificationChannelRead])
def list_notification_channels(db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    return db.query(NotificationChannel).order_by(NotificationChannel.id.asc()).all()


@router.post("/api/monitoring/notifications", response_model=NotificationChannelRead, status_code=status.HTTP_201_CREATED)
def create_notification_channel(payload: NotificationChannelCreate, db: Session = Depends(get_db), admin_user: User = Depends(require_admin)):
    if payload.channel_type not in {"webhook", "slack", "email_smtp"}:
        raise HTTPException(status_code=400, detail="channel_type must be webhook, slack, or email_smtp")
    if payload.min_severity.upper() not in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
        raise HTTPException(status_code=400, detail="Invalid min_severity")
    ch = NotificationChannel(**payload.model_dump())
    db.add(ch)
    db.add(AuditLog(actor_email=admin_user.email, action="NOTIFICATION_CHANNEL_CREATED", resource=payload.name, decision="ALLOW", severity="INFO", details=f"Configured notification channel '{payload.name}' ({payload.channel_type})."))
    db.commit()
    db.refresh(ch)
    return ch


@router.put("/api/monitoring/notifications/{channel_id}", response_model=NotificationChannelRead)
def update_notification_channel(channel_id: int, payload: NotificationChannelUpdate, db: Session = Depends(get_db), _: User = Depends(require_admin)):
    ch = db.query(NotificationChannel).filter(NotificationChannel.id == channel_id).first()
    if not ch:
        raise HTTPException(status_code=404, detail="Notification channel not found")
    for k, v in payload.model_dump(exclude_unset=True).items():
        setattr(ch, k, v)
    db.commit()
    db.refresh(ch)
    return ch


@router.delete("/api/monitoring/notifications/{channel_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_notification_channel(channel_id: int, db: Session = Depends(get_db), _: User = Depends(require_admin)):
    ch = db.query(NotificationChannel).filter(NotificationChannel.id == channel_id).first()
    if not ch:
        raise HTTPException(status_code=404, detail="Notification channel not found")
    db.delete(ch)
    db.commit()
    return None


@router.post("/api/monitoring/notifications/{channel_id}/test")
def test_notification_channel(channel_id: int, db: Session = Depends(get_db), admin_user: User = Depends(require_admin)):
    ch = db.query(NotificationChannel).filter(NotificationChannel.id == channel_id).first()
    if not ch:
        raise HTTPException(status_code=404, detail="Notification channel not found")
    payload = {
        "id": 0,
        "title": "CloudGuard Test Notification",
        "severity": "INFO",
        "metric_key": "test",
        "current_value": 0,
        "threshold": 0,
        "message": f"Test notification triggered by {admin_user.email}.",
        "timestamp": datetime.utcnow().isoformat() + "Z",
    }
    ok, status_msg = dispatch_notification_channel(ch, payload)
    ch.last_status = status_msg
    ch.last_sent_at = datetime.utcnow()
    db.commit()
    emit_log(db, event_type="NOTIFICATION_TEST", message=f"Test sent to channel '{ch.name}': {status_msg}", category="server", level="INFO" if ok else "WARNING", actor_email=admin_user.email)
    return {"ok": ok, "status": status_msg, "channel": ch.name}


# ---------------- ENHANCED LOG SUMMARY & EXPORT ----------------
@router.get("/api/logs/summary")
def logs_summary(
    range: str = Query("24h", alias="range"),
    mode: str = Query("live"),
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    _, minutes, _, _ = _parse_time_window(range)
    if (mode or "live").strip().lower() == "demo":
        res = get_demo_logs(minutes=minutes, limit=1000)
        by_cat: Dict[str, int] = {}
        by_sev: Dict[str, int] = {}
        api_err = auth_fail = sec = 0
        for item in res["items"]:
            by_cat[item["category"]] = by_cat.get(item["category"], 0) + 1
            by_sev[item["severity"]] = by_sev.get(item["severity"], 0) + 1
            if item["category"] in {"api_error", "failed_request"}:
                api_err += 1
            if item["event_type"] == "LOGIN_FAILED":
                auth_fail += 1
            if item["category"] in {"security", "authorization"}:
                sec += 1
        return {
            "data_source": "demo_data",
            "data_mode": "demo",
            "is_demo": True,
            "elk_connected": False,
            "window_minutes": minutes,
            "total": res["total"],
            "api_errors": api_err,
            "auth_failures": auth_fail,
            "security_events": sec,
            "by_category": by_cat,
            "by_severity": by_sev,
        }
    return summarize_logs(db, minutes=minutes)


@router.get("/api/logs/export")
def logs_export(
    search: Optional[str] = None,
    severity: Optional[str] = None,
    category: Optional[str] = None,
    service: Optional[str] = None,
    request_id: Optional[str] = None,
    range: Optional[str] = Query(None, alias="range"),
    start: Optional[str] = None,
    end: Optional[str] = None,
    mode: str = Query("live"),
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    minutes = None
    if range and range != "custom":
        _, minutes, _, _ = _parse_time_window(range)
    if (mode or "live").strip().lower() == "demo":
        res = get_demo_logs(search=search, severity=severity, category=category, service=service, minutes=minutes, limit=1000)
    else:
        res = query_logs(db, search=search, severity=severity, category=category, service=service, request_id=request_id, minutes=minutes, start_iso=start, end_iso=end, limit=1000, offset=0)

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["Timestamp", "Request ID", "Service", "Category", "Event Type", "Severity", "User", "Resource", "Decision/Status", "Latency(ms)", "Source", "Description"])
    for item in res["items"]:
        writer.writerow([
            item.get("timestamp", ""),
            item.get("request_id", ""),
            item.get("service", ""),
            item.get("category", ""),
            item.get("event_type", ""),
            item.get("severity", ""),
            item.get("user", ""),
            item.get("resource", ""),
            item.get("decision", ""),
            item.get("latency_ms", ""),
            item.get("source", ""),
            item.get("description", ""),
        ])
    buf.seek(0)
    filename = f"cloudguard_logs_{mode}_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.csv"
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
