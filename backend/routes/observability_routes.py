"""Enterprise Observability API routes: Prometheus /metrics, Grafana/ELK status, Cloud Monitoring, Alert Rules & Notifications."""

import csv
from datetime import datetime
import io
import os
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session

from auth import get_current_user, require_admin
from database import get_db
from models import Alert, AlertRule, AuditLog, NotificationChannel, User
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
    query_prometheus_instant,
    query_prometheus_range,
)
from schemas import (
    AlertRuleCreate,
    AlertRuleRead,
    AlertRuleUpdate,
    NotificationChannelCreate,
    NotificationChannelRead,
    NotificationChannelUpdate,
)

router = APIRouter(tags=["Observability & Monitoring"])

RANGE_TO_MINUTES = {
    "5m": 5,
    "1h": 60,
    "24h": 1440,
    "7d": 10080,
}


def _parse_range_minutes(range_str: str) -> int:
    key = (range_str or "1h").strip().lower()
    if key in RANGE_TO_MINUTES:
        return RANGE_TO_MINUTES[key]
    raise HTTPException(
        status_code=400,
        detail=f"Invalid range '{range_str}'. Allowed values: {', '.join(RANGE_TO_MINUTES)}",
    )


def _check_metrics_token(request: Request) -> None:
    expected = (os.getenv("METRICS_SCRAPE_TOKEN") or "").strip()
    if not expected:
        return
    auth_header = request.headers.get("Authorization") or ""
    if auth_header != f"Bearer {expected}":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid scrape token",
        )


# ---------------- PROMETHEUS SCRAPE ENDPOINT ----------------
@router.get("/metrics", include_in_schema=True)
def prometheus_metrics(request: Request, db: Session = Depends(get_db)):
    _check_metrics_token(request)
    payload, content_type = render_prometheus_metrics(db=db)
    return Response(content=payload, media_type=content_type)


# ---------------- INTEGRATIONS & OVERVIEW ----------------
@router.get("/api/monitoring/integrations")
def monitoring_integrations(_: User = Depends(get_current_user)):
    prom = check_prometheus_status()
    grafana = check_grafana_status()
    elk = check_elk_status()
    cloud = get_cloud_monitoring_overview()
    return {
        "prometheus": prom,
        "grafana": grafana,
        "elasticsearch": elk["elasticsearch"],
        "logstash": elk["logstash"],
        "kibana": elk["kibana"],
        "cloud_monitoring": cloud,
    }


@router.get("/api/monitoring/timeseries")
def monitoring_timeseries(
    range: str = Query("1h", alias="range"),
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    minutes = _parse_range_minutes(range)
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
            return {"source": "prometheus", "range": range, "minutes": minutes, "points": points}

    points = get_local_timeseries(db, minutes)
    return {"source": "local_metrics_fallback", "range": range, "minutes": minutes, "points": points}


@router.get("/api/monitoring/prometheus/query")
def prometheus_query_proxy(
    metric: str = Query(..., description="Whitelisted metric alias"),
    _: User = Depends(get_current_user),
):
    try:
        return query_prometheus_instant(metric)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.get("/api/monitoring/overview")
def monitoring_overview(
    range: str = Query("1h", alias="range"),
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    minutes = _parse_range_minutes(range)
    sys_m = get_system_metrics()
    api_m = get_api_stats()
    db_m = update_db_gauges(db)
    prom = check_prometheus_status()
    grafana = check_grafana_status()
    elk = check_elk_status()
    cloud = get_cloud_monitoring_overview()
    ts_payload = monitoring_timeseries(range=range, db=db)

    alerts_open = (
        db.query(Alert)
        .filter(Alert.is_acknowledged == False)  # noqa: E712
        .order_by(Alert.created_at.desc())
        .limit(10)
        .all()
    )
    recent_logs = query_logs(db, minutes=minutes, limit=12, offset=0)

    # Determine honest overall health status from real signals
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
        {"name": "FastAPI Backend", "category": "Core", "status": "connected", "detail": f"PID {sys_m['pid']} · uptime {sys_m['uptime_seconds']}s"},
        {"name": "SQLite Database", "category": "Core", "status": "connected", "detail": "Local database healthy"},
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

    active_services_count = sum(1 for s in services if s["status"] == "connected")

    return {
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
        "open_alerts": [
            {
                "id": a.id,
                "title": a.title,
                "severity": a.severity,
                "source": a.source,
                "message": a.message,
                "is_acknowledged": a.is_acknowledged,
                "created_at": a.created_at.isoformat(),
            }
            for a in alerts_open
        ],
        "recent_logs": recent_logs["items"],
        "logs_source": recent_logs["data_source"],
    }


# ---------------- CLOUD MONITORING ----------------
@router.get("/api/monitoring/cloud")
def cloud_monitoring_all(_: User = Depends(get_current_user)):
    return get_cloud_monitoring_overview()


@router.get("/api/monitoring/cloud/{provider}")
def cloud_monitoring_single(provider: str, _: User = Depends(get_current_user)):
    try:
        return get_cloud_provider_monitoring(provider)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


# ---------------- ALERT RULES ----------------
@router.get("/api/monitoring/alert-rules/meta")
def alert_rule_metadata(_: User = Depends(get_current_user)):
    return {
        "metrics": [{"key": k, "label": v} for k, v in ALLOWED_METRICS.items()],
        "operators": sorted(ALLOWED_OPERATORS),
        "severities": ["Critical", "High", "Medium", "Low"],
    }


@router.get("/api/monitoring/alert-rules", response_model=list[AlertRuleRead])
def list_alert_rules(db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    return db.query(AlertRule).order_by(AlertRule.id.asc()).all()


@router.post("/api/monitoring/alert-rules", response_model=AlertRuleRead, status_code=status.HTTP_201_CREATED)
def create_alert_rule(
    payload: AlertRuleCreate,
    db: Session = Depends(get_db),
    admin_user: User = Depends(require_admin),
):
    if payload.metric_key not in ALLOWED_METRICS:
        raise HTTPException(status_code=400, detail=f"metric_key must be one of {sorted(ALLOWED_METRICS)}")
    if payload.operator not in ALLOWED_OPERATORS:
        raise HTTPException(status_code=400, detail=f"operator must be one of {sorted(ALLOWED_OPERATORS)}")
    if payload.severity not in {"Critical", "High", "Medium", "Low"}:
        raise HTTPException(status_code=400, detail="severity must be Critical, High, Medium, or Low")
    if db.query(AlertRule).filter(AlertRule.name == payload.name).first():
        raise HTTPException(status_code=400, detail="An alert rule with that name already exists")

    rule = AlertRule(**payload.model_dump())
    db.add(rule)
    db.add(
        AuditLog(
            actor_email=admin_user.email,
            action="ALERT_RULE_CREATED",
            resource=payload.name,
            decision="ALLOW",
            severity="Info",
            details=f"Created rule: {payload.metric_key} {payload.operator} {payload.threshold} ({payload.severity}).",
        )
    )
    db.commit()
    db.refresh(rule)
    return rule


@router.put("/api/monitoring/alert-rules/{rule_id}", response_model=AlertRuleRead)
def update_alert_rule(
    rule_id: int,
    payload: AlertRuleUpdate,
    db: Session = Depends(get_db),
    admin_user: User = Depends(require_admin),
):
    rule = db.query(AlertRule).filter(AlertRule.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=404, detail="Alert rule not found")
    updates = payload.model_dump(exclude_unset=True)
    if "metric_key" in updates and updates["metric_key"] not in ALLOWED_METRICS:
        raise HTTPException(status_code=400, detail="Invalid metric_key")
    if "operator" in updates and updates["operator"] not in ALLOWED_OPERATORS:
        raise HTTPException(status_code=400, detail="Invalid operator")
    if "severity" in updates and updates["severity"] not in {"Critical", "High", "Medium", "Low"}:
        raise HTTPException(status_code=400, detail="Invalid severity")
    for k, v in updates.items():
        setattr(rule, k, v)
    db.add(
        AuditLog(
            actor_email=admin_user.email,
            action="ALERT_RULE_UPDATED",
            resource=rule.name,
            decision="ALLOW",
            severity="Info",
            details=f"Updated alert rule '{rule.name}'.",
        )
    )
    db.commit()
    db.refresh(rule)
    return rule


@router.delete("/api/monitoring/alert-rules/{rule_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_alert_rule(
    rule_id: int,
    db: Session = Depends(get_db),
    admin_user: User = Depends(require_admin),
):
    rule = db.query(AlertRule).filter(AlertRule.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=404, detail="Alert rule not found")
    db.add(
        AuditLog(
            actor_email=admin_user.email,
            action="ALERT_RULE_DELETED",
            resource=rule.name,
            decision="ALLOW",
            severity="Warning",
            details=f"Deleted alert rule '{rule.name}'.",
        )
    )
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
def create_notification_channel(
    payload: NotificationChannelCreate,
    db: Session = Depends(get_db),
    admin_user: User = Depends(require_admin),
):
    if payload.channel_type not in {"webhook", "slack", "email_smtp"}:
        raise HTTPException(status_code=400, detail="channel_type must be webhook, slack, or email_smtp")
    if payload.min_severity not in {"Critical", "High", "Medium", "Low"}:
        raise HTTPException(status_code=400, detail="Invalid min_severity")
    ch = NotificationChannel(**payload.model_dump())
    db.add(ch)
    db.add(
        AuditLog(
            actor_email=admin_user.email,
            action="NOTIFICATION_CHANNEL_CREATED",
            resource=payload.name,
            decision="ALLOW",
            severity="Info",
            details=f"Configured notification channel '{payload.name}' ({payload.channel_type}).",
        )
    )
    db.commit()
    db.refresh(ch)
    return ch


@router.put("/api/monitoring/notifications/{channel_id}", response_model=NotificationChannelRead)
def update_notification_channel(
    channel_id: int,
    payload: NotificationChannelUpdate,
    db: Session = Depends(get_db),
    _: User = Depends(require_admin),
):
    ch = db.query(NotificationChannel).filter(NotificationChannel.id == channel_id).first()
    if not ch:
        raise HTTPException(status_code=404, detail="Notification channel not found")
    for k, v in payload.model_dump(exclude_unset=True).items():
        setattr(ch, k, v)
    db.commit()
    db.refresh(ch)
    return ch


@router.delete("/api/monitoring/notifications/{channel_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_notification_channel(
    channel_id: int,
    db: Session = Depends(get_db),
    _: User = Depends(require_admin),
):
    ch = db.query(NotificationChannel).filter(NotificationChannel.id == channel_id).first()
    if not ch:
        raise HTTPException(status_code=404, detail="Notification channel not found")
    db.delete(ch)
    db.commit()
    return None


@router.post("/api/monitoring/notifications/{channel_id}/test")
def test_notification_channel(
    channel_id: int,
    db: Session = Depends(get_db),
    admin_user: User = Depends(require_admin),
):
    ch = db.query(NotificationChannel).filter(NotificationChannel.id == channel_id).first()
    if not ch:
        raise HTTPException(status_code=404, detail="Notification channel not found")
    payload = {
        "id": 0,
        "title": "CloudGuard Test Notification",
        "severity": "Info",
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
    emit_log(
        db,
        event_type="NOTIFICATION_TEST",
        message=f"Test sent to channel '{ch.name}': {status_msg}",
        category="server",
        level="Info" if ok else "Warning",
        actor_email=admin_user.email,
    )
    return {"ok": ok, "status": status_msg, "channel": ch.name}


# ---------------- ENHANCED LOG SUMMARY & EXPORT ----------------
@router.get("/api/logs/summary")
def logs_summary(
    range: str = Query("24h", alias="range"),
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    minutes = _parse_range_minutes(range)
    return summarize_logs(db, minutes=minutes)


@router.get("/api/logs/export")
def logs_export(
    search: Optional[str] = None,
    severity: Optional[str] = None,
    category: Optional[str] = None,
    range: Optional[str] = Query(None, alias="range"),
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    minutes = _parse_range_minutes(range) if range else None
    res = query_logs(db, search=search, severity=severity, category=category, minutes=minutes, limit=1000, offset=0)

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["Timestamp", "Category", "Event Type", "Severity", "User", "Resource", "Decision/Status", "Latency(ms)", "Source", "Description"])
    for item in res["items"]:
        writer.writerow(
            [
                item.get("timestamp", ""),
                item.get("category", ""),
                item.get("event_type", ""),
                item.get("severity", ""),
                item.get("user", ""),
                item.get("resource", ""),
                item.get("decision", ""),
                item.get("latency_ms", ""),
                item.get("source", ""),
                item.get("description", ""),
            ]
        )
    buf.seek(0)
    filename = f"cloudguard_logs_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.csv"
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
