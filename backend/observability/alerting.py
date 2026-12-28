"""Configurable alert threshold evaluator and notification dispatcher."""

from datetime import datetime, timedelta
import json
import os
import smtplib
import urllib.request
from email.message import EmailMessage
from typing import Any, Dict, List, Optional

from observability.elk_logger import emit_log

SEVERITY_RANK = {"Low": 1, "Medium": 2, "Warning": 2, "High": 3, "Critical": 4}
ALLOWED_OPERATORS = {"gt", "gte", "lt", "lte"}
ALLOWED_METRICS = {
    "cpu_usage_pct": "CPU Usage (%)",
    "memory_usage_pct": "Memory Usage (%)",
    "disk_usage_pct": "Disk Usage (%)",
    "api_avg_latency_ms": "Avg API Latency (ms)",
    "api_p95_latency_ms": "P95 API Latency (ms)",
    "api_error_rate_pct": "API Error Rate (%)",
    "failed_auth_15m": "Failed Logins (15m)",
}


def _compare(value: float, operator: str, threshold: float) -> bool:
    if operator == "gt":
        return value > threshold
    if operator == "gte":
        return value >= threshold
    if operator == "lt":
        return value < threshold
    if operator == "lte":
        return value <= threshold
    return False


def _send_webhook(url: str, payload: Dict[str, Any], timeout: float = 3.0) -> tuple[bool, str]:
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return (200 <= resp.status < 300), f"http_{resp.status}"
    except Exception as exc:
        return False, f"error: {exc}"


def _send_smtp(recipient: str, subject: str, body: str) -> tuple[bool, str]:
    host = (os.getenv("SMTP_HOST") or "").strip()
    port = int(os.getenv("SMTP_PORT") or "587")
    user = (os.getenv("SMTP_USER") or "").strip()
    password = os.getenv("SMTP_PASSWORD") or ""
    sender = (os.getenv("SMTP_FROM") or user or "alerts@cloudguard.local").strip()

    if not host:
        return False, "smtp_not_configured"
    try:
        msg = EmailMessage()
        msg["From"] = sender
        msg["To"] = recipient
        msg["Subject"] = subject
        msg.set_content(body)
        with smtplib.SMTP(host, port, timeout=5) as server:
            server.starttls()
            if user and password:
                server.login(user, password)
            server.send_message(msg)
        return True, "sent"
    except Exception as exc:
        return False, f"error: {exc}"


def dispatch_notification_channel(channel, alert_payload: Dict[str, Any]) -> tuple[bool, str]:
    ctype = channel.channel_type.lower()
    if ctype == "slack":
        payload = {
            "text": f"[{alert_payload['severity'].upper()}] {alert_payload['title']} — {alert_payload['message']}"
        }
        return _send_webhook(channel.target, payload)
    if ctype == "webhook":
        return _send_webhook(channel.target, alert_payload)
    if ctype == "email_smtp":
        return _send_smtp(
            channel.target,
            f"[CloudGuard {alert_payload['severity']}] {alert_payload['title']}",
            alert_payload["message"],
        )
    return False, f"unsupported_channel_type:{ctype}"


def dispatch_alert_notifications(db, alert_payload: Dict[str, Any]) -> List[Dict[str, Any]]:
    from models import NotificationChannel

    results: List[Dict[str, Any]] = []
    alert_rank = SEVERITY_RANK.get(alert_payload["severity"], 1)

    channels = db.query(NotificationChannel).filter(NotificationChannel.is_enabled == True).all()  # noqa: E712
    for ch in channels:
        min_rank = SEVERITY_RANK.get(ch.min_severity, 3)
        if alert_rank < min_rank:
            continue
        ok, status_msg = dispatch_notification_channel(ch, alert_payload)
        ch.last_status = status_msg
        ch.last_sent_at = datetime.utcnow()
        results.append({"channel": ch.name, "type": ch.channel_type, "ok": ok, "status": status_msg})

    # Optional env-level fallback webhooks
    env_webhook = (os.getenv("ALERT_WEBHOOK_URL") or "").strip()
    if env_webhook:
        ok, status_msg = _send_webhook(env_webhook, alert_payload)
        results.append({"channel": "env:ALERT_WEBHOOK_URL", "type": "webhook", "ok": ok, "status": status_msg})

    env_slack = (os.getenv("SLACK_WEBHOOK_URL") or "").strip()
    if env_slack:
        ok, status_msg = _send_webhook(
            env_slack,
            {"text": f"[{alert_payload['severity'].upper()}] {alert_payload['title']} — {alert_payload['message']}"},
        )
        results.append({"channel": "env:SLACK_WEBHOOK_URL", "type": "slack", "ok": ok, "status": status_msg})

    if channels:
        db.commit()
    return results


def evaluate_alert_rules(db, metrics_bundle: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Evaluate enabled alert rules against real metrics, honoring cooldown periods."""
    from models import Alert, AlertRule, AuditLog

    now = datetime.utcnow()
    fifteen_min_ago = now - timedelta(minutes=15)
    failed_auth_15m = (
        db.query(AuditLog)
        .filter(AuditLog.action == "LOGIN_FAILED", AuditLog.created_at >= fifteen_min_ago)
        .count()
    )

    values: Dict[str, Optional[float]] = {
        "cpu_usage_pct": metrics_bundle.get("cpu_usage_pct"),
        "memory_usage_pct": metrics_bundle.get("memory_usage_pct"),
        "disk_usage_pct": metrics_bundle.get("disk_usage_pct"),
        "api_avg_latency_ms": metrics_bundle.get("avg_response_time_ms"),
        "api_p95_latency_ms": metrics_bundle.get("p95_response_time_ms"),
        "api_error_rate_pct": metrics_bundle.get("error_rate_pct"),
        "failed_auth_15m": float(failed_auth_15m),
    }

    triggered: List[Dict[str, Any]] = []
    rules = db.query(AlertRule).filter(AlertRule.is_enabled == True).all()  # noqa: E712

    for rule in rules:
        current_val = values.get(rule.metric_key)
        if current_val is None:
            continue
        if not _compare(float(current_val), rule.operator, float(rule.threshold)):
            continue
        if rule.last_triggered_at and (now - rule.last_triggered_at).total_seconds() < rule.cooldown_seconds:
            continue

        rule.last_triggered_at = now
        metric_label = ALLOWED_METRICS.get(rule.metric_key, rule.metric_key)
        msg = f"{metric_label} is {round(float(current_val), 2)} (threshold: {rule.operator} {rule.threshold})."
        alert_obj = Alert(
            title=rule.name,
            severity=rule.severity,
            source="observability_rule",
            message=msg,
            is_read=False,
            is_acknowledged=False,
        )
        db.add(alert_obj)
        db.commit()
        db.refresh(alert_obj)

        alert_payload = {
            "id": alert_obj.id,
            "title": rule.name,
            "severity": rule.severity,
            "metric_key": rule.metric_key,
            "current_value": round(float(current_val), 2),
            "threshold": rule.threshold,
            "message": msg,
            "timestamp": now.isoformat() + "Z",
        }

        emit_log(
            db,
            event_type="ALERT_TRIGGERED",
            message=f"{rule.name}: {msg}",
            category="security" if rule.metric_key == "failed_auth_15m" else "server",
            level=rule.severity if rule.severity in {"Critical", "High"} else "Warning",
            service="alert-engine",
            details=alert_payload,
        )

        if rule.notify_channels:
            alert_payload["notifications"] = dispatch_alert_notifications(db, alert_payload)
        triggered.append(alert_payload)

    return triggered
